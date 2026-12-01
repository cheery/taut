//! P4.5 End-to-End Test: Port/Card Type Contracts & Stricter `seccomp: pure` Profile
//!
//! Verifies at the supervisor and Linux kernel boundaries:
//! 1. Typed Reactor ports (`in: x:int`, `out: out:int`) validate both seeds and emitted outputs
//!    at runtime, recording `contract_error` faults on violations and surfacing types in `INSPECT`.
//! 2. `seccomp: pure` runs Pure Taut-native services & Reactors cleanly over inherited
//!    `SOCK_SEQPACKET` fds while intercepting BOTH child process spawning (`fork`/`clone`) AND
//!    new socket creation (`socket`) directly in the kernel with `EPERM (1)` (versus `seccomp:
//!    baseline` where spawning succeeds and Landlock blocks TCP connect with `EACCES (13)`).
//! 3. `taut verify` reports `sandbox: landlock+seccomp-pure`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::{pull_external, send_command};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn demo_node_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_demo_node"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p4-5-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct DaemonGuard {
    child: Child,
    sock: PathBuf,
}

impl DaemonGuard {
    fn spawn(canvas_path: &Path, sock: PathBuf) -> Self {
        let child = Command::new(taut_bin())
            .args([
                "daemon",
                canvas_path.to_str().unwrap(),
                "--sock",
                sock.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn taut daemon");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if sock.exists() && send_command(&sock, "STATUS").is_ok() {
                return Self { child, sock };
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!("control socket {} did not become ready", sock.display());
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn typed_port_contracts_and_pure_seccomp_profile_enforced() {
    let root = unique_dir("contracts-pure");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("p4_5.canvas");
    let demo = demo_node_bin();

    let canvas_src = format!(
        "\
node: pure_svc
cmd: {} service
seccomp: pure
verify_card: ping
verify_expect: count=1
cooldown_ms: 0

node: base_svc
cmd: {} service
seccomp: baseline
cooldown_ms: 0

node: int_src
cmd: {} reactor pass
seccomp: pure
in: x:int
out: out:int
cooldown_ms: 0

node: adder
cmd: {} reactor add5
seccomp: pure
in: in:int
out: out:int
cooldown_ms: 0

node: bad_emitter
cmd: {} reactor pass
seccomp: pure
in: x:str
out: out:int
cooldown_ms: 0

wire: int_src.out -> adder.in
",
        demo.display(),
        demo.display(),
        demo.display(),
        demo.display(),
        demo.display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    // 1. `taut verify` passes `pure_svc` and reports `sandbox: landlock+seccomp-pure`!
    let v_out = Command::new(taut_bin())
        .args(["verify", canvas_path.to_str().unwrap(), "--node", "pure_svc"])
        .output()
        .expect("verify pure_svc");
    let v_txt = String::from_utf8_lossy(&v_out.stdout);
    assert!(v_out.status.success(), "{v_txt}");
    assert!(v_txt.contains("sandbox: landlock+seccomp-pure"), "{v_txt}");

    // 2. Live daemon: differential kernel proof of `seccomp: pure` vs `seccomp: baseline`!
    let daemon = DaemonGuard::spawn(&canvas_path, sock.clone());

    // 2A. Under `seccomp: pure`: normal IPC works, but `try-spawn` and `try-socket` return EPERM (1)!
    {
        let h = pull_external(&sock, "pure_svc").expect("pull pure_svc");
        h.send_card("ping").unwrap();
        let ping_rep = h.recv_card().unwrap().unwrap();
        assert!(ping_rep.contains("count=1"), "{ping_rep}");

        h.send_card("try-spawn").unwrap();
        assert_eq!(
            h.recv_card().unwrap().unwrap(),
            "DENIED errno=1",
            "seccomp: pure must block fork/clone with EPERM (1)"
        );

        h.send_card("try-socket").unwrap();
        assert_eq!(
            h.recv_card().unwrap().unwrap(),
            "DENIED errno=1",
            "seccomp: pure must block socket() with EPERM (1) before Landlock EACCES (13)"
        );
    }

    // 2B. Under `seccomp: baseline`: spawning `/bin/true` succeeds and TCP connect hits Landlock EACCES (13)!
    {
        let h = pull_external(&sock, "base_svc").expect("pull base_svc");
        h.send_card("try-spawn").unwrap();
        assert_eq!(h.recv_card().unwrap().unwrap(), "OK spawned");

        h.send_card("try-socket").unwrap();
        assert_eq!(
            h.recv_card().unwrap().unwrap(),
            "DENIED errno=13",
            "baseline allows socket() and blocks TCP connect via Landlock EACCES (13)"
        );
    }

    // 3. `INSPECT` displays typed ports and `seccomp: pure`.
    let insp = send_command(&sock, "INSPECT int_src").expect("INSPECT int_src");
    assert!(insp.contains("seccomp: pure"), "{insp}");
    assert!(insp.contains("in_ports: x:int"), "{insp}");
    assert!(insp.contains("out_ports: out:int"), "{insp}");

    // 4. Valid typed Reactor wave runs cleanly under `seccomp: pure`!
    let ok_react = send_command(&sock, "REACT 0,0 int_src.x=10").expect("REACT valid");
    assert!(ok_react.starts_with("OK react"), "{ok_react}");
    assert!(ok_react.contains("out: out=15"), "{ok_react}");

    // 5. Invalid input seed rejected by input port contract (`int`) + recorded in FAULTS!
    let bad_in = send_command(&sock, "REACT 0,0 int_src.x=not_a_number").expect("REACT bad input");
    assert!(
        bad_in.starts_with("ERR ")
            && bad_in.contains("contract violation")
            && bad_in.contains("int_src.x"),
        "{bad_in}"
    );

    // 6. Invalid emitted output rejected by output port contract (`out:int`) + recorded in FAULTS!
    let bad_out = send_command(&sock, "REACT 0,0 bad_emitter.x=oops").expect("REACT bad output");
    assert!(
        bad_out.starts_with("ERR ")
            && bad_out.contains("contract violation")
            && bad_out.contains("bad_emitter.out"),
        "{bad_out}"
    );

    let faults = send_command(&sock, "FAULTS").expect("FAULTS");
    assert!(faults.contains("kind: contract_error"), "{faults}");
    assert!(faults.contains("source: int_src"), "{faults}");
    assert!(faults.contains("source: bad_emitter"), "{faults}");

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
