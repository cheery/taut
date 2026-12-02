//! Real Linux kernel Landlock integration tests for `exec_path:`, `tcp_bind:`, and `tcp_connect:`.
//!
//! Verifies on the host kernel (Landlock ABI >= 4):
//! 1. `exec_path:` grants read+execute access to non-`/usr` runtime paths (such as `.venv` or
//!    `node_modules/.bin`) while keeping writes to `exec_path:` blocked (`EACCES`) and denying
//!    execution when `exec_path:` is omitted.
//! 2. `tcp_bind:` and `tcp_connect:` enforce real kernel `LANDLOCK_RULE_NET_PORT` isolation:
//!    a node can bind/connect on its declared local port while binding or connecting to any
//!    undeclared port (including outbound internet ports) is blocked by the kernel with `EACCES`.
//! 3. `taut diff` and `INSPECT` surface port-scoped TCP and `exec_path:` transparently.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use taut::canvas::Canvas;
use taut::diff::{RiskLevel, diff_canvases};
use taut::freezer::SignalGroupController;
use taut::landlock;
use taut::supervisor::Supervisor;

#[test]
fn exec_path_and_landlock_net_port_rules_enforced_by_kernel() {
    let abi = landlock::abi_version().expect("landlock ABI");
    assert!(
        abi >= 4,
        "this host must support Landlock ABI >= 4 for net port rules (got ABI {abi})"
    );

    let root = std::env::temp_dir().join(format!("taut-p6-6-exec-net-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let runtime_dir = root.join("custom-venv/bin");
    let state_dir = root.join("state");
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    // Create a custom executable outside `/usr` (simulating `.venv/bin/python` or `node_modules/.bin/vite`).
    let helper = runtime_dir.join("hello-tool");
    fs::write(&helper, "#!/bin/sh\necho custom-runtime-ok\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();

    // Pick two free ephemeral localhost ports (one allowed, one forbidden).
    let allowed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed_listener.local_addr().unwrap().port();
    drop(allowed_listener);

    let forbidden_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let forbidden_port = forbidden_listener.local_addr().unwrap().port();
    // Keep `forbidden_listener` bound so a connect attempt would succeed if Landlock did NOT block it!

    let canvas_src = format!(
        "node: blocked_exec\n\
         exec: /bin/sh -c\n\
         state_dir: {state}\n\
         ro_path: {rt}\n\
         \n\
         node: allowed_exec\n\
         exec: /bin/sh -c\n\
         state_dir: {state}\n\
         exec_path: {rt}\n\
         \n\
         node: port_scoped\n\
         exec: /usr/bin/python3 -c\n\
         state_dir: {state}\n\
         tcp_bind: {allowed}\n\
         tcp_connect: {allowed}\n",
        state = state_dir.display(),
        rt = runtime_dir.display(),
        allowed = allowed_port,
    );
    let canvas = Canvas::parse(&canvas_src).expect("parse canvas");

    // Verify `diff_canvases` surfaces port-scoped TCP and exec_path as `[WARN]` (not `[HIGH]` unrestricted internet).
    let empty = Canvas::new();
    let diff = diff_canvases(&empty, &canvas);
    let diff_text = diff.format_cards();
    assert_eq!(diff.max_risk(), RiskLevel::Warn, "{diff_text}");
    assert!(
        diff_text.contains(&format!("port-scoped (bind {allowed_port}; connect {allowed_port}; other TCP blocked)")),
        "{diff_text}"
    );
    assert!(diff_text.contains("host_exec:"), "{diff_text}");
    assert!(
        diff_text.contains(&format!("allows binding TCP port(s): {allowed_port}")),
        "{diff_text}"
    );

    let mut sup = Supervisor::new(canvas, SignalGroupController);

    // Verify INSPECT surfaces `tcp_bind`, `tcp_connect`, and `effective_exec_paths`.
    let insp_port = sup.format_inspect_card("port_scoped").unwrap();
    assert!(insp_port.contains(&format!("tcp_bind: {allowed_port}")), "{insp_port}");
    assert!(insp_port.contains(&format!("tcp_connect: {allowed_port}")), "{insp_port}");
    let insp_exec = sup.format_inspect_card("allowed_exec").unwrap();
    assert!(
        insp_exec.contains(&runtime_dir.display().to_string()),
        "{insp_exec}"
    );

    // 1. `ro_path` alone does NOT grant execute -> Landlock blocks running `hello-tool`!
    let deny_exec = sup
        .probe_node_card(
            "blocked_exec",
            &helper.display().to_string(),
            Duration::from_secs(3),
        )
        .expect("probe blocked_exec");
    assert!(
        deny_exec.contains("status: failed") && deny_exec.contains("Permission denied"),
        "ro_path must not grant execute: {deny_exec}"
    );

    // 2. `exec_path` grants execute cleanly, while writes to `exec_path` stay blocked (`EACCES`)!
    let ok_exec = sup
        .probe_node_card(
            "allowed_exec",
            &helper.display().to_string(),
            Duration::from_secs(3),
        )
        .expect("probe allowed_exec");
    assert!(
        ok_exec.contains("status: ok") && ok_exec.contains("custom-runtime-ok"),
        "exec_path must allow executing helper: {ok_exec}"
    );
    let deny_write_exec = sup
        .probe_node_card(
            "allowed_exec",
            &format!("echo pwn > {}/pwned.txt", runtime_dir.display()),
            Duration::from_secs(3),
        )
        .expect("probe write to exec_path");
    assert!(
        deny_write_exec.contains("status: failed")
            && deny_write_exec.contains("Permission denied"),
        "exec_path must stay read-only (no writes): {deny_write_exec}"
    );

    // 3. `tcp_bind` + `tcp_connect` allows the declared port and blocks EVERY other port!
    let py_probe = [
        "import socket",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
        &format!("s.bind(('127.0.0.1', {allowed_port}))"),
        "s.listen(1)",
        &format!("c = socket.create_connection(('127.0.0.1', {allowed_port}), timeout=2)"),
        "conn, _ = s.accept()",
        "c.sendall(b'ping')",
        "assert conn.recv(4) == b'ping'",
        "conn.close(); c.close(); s.close()",
        "print('allowed_port: ok')",
        "try:",
        "    b2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
        &format!("    b2.bind(('127.0.0.1', {forbidden_port}))"),
        "    print('forbidden_bind: UNEXPECTED_OK')",
        "except PermissionError:",
        "    print('forbidden_bind: blocked')",
        "try:",
        &format!("    socket.create_connection(('127.0.0.1', {forbidden_port}), timeout=2)"),
        "    print('forbidden_connect: UNEXPECTED_OK')",
        "except PermissionError:",
        "    print('forbidden_connect: blocked')",
    ]
    .join("\n");
    let net_out = sup
        .probe_node_card("port_scoped", &py_probe, Duration::from_secs(5))
        .expect("probe port_scoped");
    assert!(
        net_out.contains("status: ok")
            && net_out.contains("allowed_port: ok")
            && net_out.contains("forbidden_bind: blocked")
            && net_out.contains("forbidden_connect: blocked"),
        "expected port-scoped Landlock enforcement:\n{net_out}"
    );

    drop(forbidden_listener);
    let _ = sup.shutdown_all();
    let _ = fs::remove_dir_all(&root);
}
