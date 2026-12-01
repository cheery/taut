//! P4.3 End-to-End Test: Calm Live Terminal Dashboard (`taut top`)
//!
//! Verifies:
//! 1. `taut top --once` renders a clean, structured Canvas overview showing backend, Andon,
//!    Kanban WIP, Running/Frozen/Stopped footprint counts, live leases, and recent events.
//! 2. `taut top` in live `WATCH`-driven mode reacts immediately to Canvas events (`PIN`/`ANDON`),
//!    renders updated frames (including `ANDON: HALTED`), and exits cleanly when the daemon
//!    shuts down (zero hanging processes).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::control::send_command;

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn demo_node_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_demo_node"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p4-3-{label}-{}-{}",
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

    fn shutdown_and_wait(mut self) {
        let _ = send_command(&self.sock, "SHUTDOWN");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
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
fn taut_top_once_and_live_watch_mode_render_calm_overview() {
    let root = unique_dir("top");
    let sock = root.join("taut.sock");
    let canvas_path = root.join("top.canvas");
    let demo = demo_node_bin();

    let canvas_src = format!(
        "\
canvas: calm-demo
max_pinned: 2

node: store
cmd: {} stateful-service
state_dir: {}
pulls: none
memory_max: 64M
cooldown_ms: 2000

node: worker
cmd: {} client store hold
pulls: store
pinned: true

node: idle_svc
cmd: {} service
pulls: none
pinned: false
",
        demo.display(),
        root.join("store-state").display(),
        demo.display(),
        demo.display(),
    );
    fs::write(&canvas_path, canvas_src).expect("write canvas");

    let daemon = DaemonGuard::spawn(&canvas_path, sock.clone());

    // Wait until worker -> store are both running.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let s = send_command(&sock, "STATUS").unwrap();
        if s.contains("node: store\nstate: running") && s.contains("leases: 1") {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for store:\n{s}");
        std::thread::sleep(Duration::from_millis(20));
    }

    // 1. Verify `taut top --once` renders clean snapshot with footprint, WIP, leases, and events.
    let once_out = Command::new(taut_bin())
        .args(["top", "--once", "--sock", sock.to_str().unwrap()])
        .output()
        .expect("run taut top --once");
    let once_txt = String::from_utf8_lossy(&once_out.stdout);
    assert!(once_out.status.success(), "{once_txt}");
    assert!(once_txt.contains("TAUT CANVAS"), "{once_txt}");
    assert!(once_txt.contains("ANDON: CLEAR"), "{once_txt}");
    assert!(once_txt.contains("WIP: 1/2"), "{once_txt}");
    assert!(
        once_txt.contains("Footprint: 2 running  0 frozen  1 stopped"),
        "{once_txt}"
    );
    assert!(once_txt.contains("RECENT EVENTS"), "{once_txt}");
    assert!(once_txt.contains("pull_granted"), "{once_txt}");

    // 2. Spawn live `taut top --no-color`, trigger ANDON_PULL, then SHUTDOWN daemon ->
    //    `taut top` must capture the live Andon halt frame and exit cleanly on daemon EOF!
    let live_child = Command::new(taut_bin())
        .args([
            "top",
            "--no-color",
            "--interval-ms",
            "500",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live taut top");

    // Give live `taut top` a moment to subscribe to WATCH.
    std::thread::sleep(Duration::from_millis(80));
    assert!(send_command(&sock, "ANDON_PULL operator-check")
        .unwrap()
        .starts_with("OK andon pulled"));
    std::thread::sleep(Duration::from_millis(100));

    // Shut down daemon -> closes WATCH stream -> `taut top` exits cleanly!
    daemon.shutdown_and_wait();

    let live_out = live_child.wait_with_output().expect("wait taut top");
    let live_txt = String::from_utf8_lossy(&live_out.stdout);
    assert!(live_out.status.success(), "{live_txt}");
    assert!(live_txt.contains("ANDON: HALTED"), "{live_txt}");
    assert!(live_txt.contains("operator-check"), "{live_txt}");

    let _ = fs::remove_dir_all(&root);
}
