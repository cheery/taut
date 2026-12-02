//! P6.1 End-to-End Test: Fast Real-Repo Snapshots (`snapshot_exclude` & Hardlink-CoW Deduplication)
//!
//! Verifies:
//! 1. `snapshot_exclude: target, .git` is parsed, validated (rejecting `..` / absolute paths),
//!    and surfaced in `taut inspect <node>`.
//! 2. `taut snapshot` excludes `target/` and `.git/` from snapshot storage and deduplicates
//!    unchanged source files across consecutive snapshots (`dedup_hardlinks: 1`).
//! 3. `taut tx-begin` -> mutate source + build cache -> `taut tx-rollback` atomically reverts
//!    tracked source files while preserving excluded `target/` and `.git/` in-place untouched.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use taut::canvas::Canvas;

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p6-1-{label}-{}-{}",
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

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(taut_bin())
            .args(["shutdown", "--sock", self.sock.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for_sock(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for control socket {}", sock.display());
}

#[test]
fn real_repo_snapshot_exclude_hardlink_dedup_and_tx_rollback() {
    // Static Poka-Yoke: invalid exclude patterns are rejected upfront.
    assert!(Canvas::parse("node: a\ncmd: /bin/true\nsnapshot_exclude: ../escape\n").is_err());
    assert!(Canvas::parse("node: a\ncmd: /bin/true\nsnapshot_exclude: /etc\n").is_err());

    let root = unique_dir("repo-snap");
    let sock = root.join("taut.sock");
    let snaps = root.join("snaps");
    let repo_dir = root.join("my-repo");
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::create_dir_all(repo_dir.join("target/debug")).unwrap();
    fs::create_dir_all(repo_dir.join(".git")).unwrap();

    fs::write(repo_dir.join("src/app.rs"), "pub fn ver() -> u32 { 1 }\n").unwrap();
    fs::write(repo_dir.join("src/stable.rs"), "pub const K: &str = \"keep\";\n").unwrap();
    fs::write(repo_dir.join("target/debug/app.o"), "cached-obj-v1").unwrap();
    fs::write(repo_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let canvas_path = root.join("repo.canvas");
    fs::write(
        &canvas_path,
        format!(
            "\
canvas: dev

node: repo
exec: /bin/sh -c
state_dir: {}
snapshot_exclude: target, .git
cooldown_ms: 200
",
            repo_dir.display()
        ),
    )
    .unwrap();

    let child = Command::new(taut_bin())
        .args([
            "daemon",
            canvas_path.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--snapshots",
            snaps.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");
    let daemon = DaemonGuard {
        child,
        sock: sock.clone(),
    };
    wait_for_sock(&sock);

    // 1. `taut inspect repo` surfaces `snapshot_exclude: target, .git`.
    let insp = Command::new(taut_bin())
        .args(["inspect", "repo", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp.status.success(), "{insp_out}");
    assert!(insp_out.contains("snapshot_exclude: target, .git"), "{insp_out}");

    // 2. First snapshot captures ONLY the 2 source files (not target/ or .git/).
    let s1 = Command::new(taut_bin())
        .args(["snapshot", "repo", "v1", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let s1_out = String::from_utf8_lossy(&s1.stdout);
    assert!(s1.status.success(), "{s1_out}");
    assert!(s1_out.contains("files: 2"), "{s1_out}");
    assert!(s1_out.contains("dedup_hardlinks: 0"), "{s1_out}");

    // 3. Edit app.rs via `taut call`, take second snapshot -> stable.rs is hardlink-deduplicated!
    let edit1 = Command::new(taut_bin())
        .args([
            "call",
            "repo",
            "printf 'pub fn ver() -> u32 { 2 }\\n' > src/app.rs",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(edit1.status.success());

    let s2 = Command::new(taut_bin())
        .args(["snapshot", "repo", "v2", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let s2_out = String::from_utf8_lossy(&s2.stdout);
    assert!(s2.status.success(), "{s2_out}");
    assert!(s2_out.contains("files: 2"), "{s2_out}");
    assert!(s2_out.contains("dedup_hardlinks: 1"), "{s2_out}");

    // 4. Transactional step: begin tx, break src/app.rs AND update target/debug/app.o, then rollback!
    let tx_b = Command::new(taut_bin())
        .args(["tx-begin", "repo", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(tx_b.status.success());

    let mutate = Command::new(taut_bin())
        .args([
            "call",
            "repo",
            "printf 'BROKEN SYNTAX' > src/app.rs && printf 'cached-obj-v2' > target/debug/app.o",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(mutate.status.success());

    let tx_rb = Command::new(taut_bin())
        .args(["tx-rollback", "repo", "--sock", sock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(tx_rb.status.success());

    // Source reverted cleanly to v2, while excluded target/ (with v2 cache!) and .git/ survived untouched!
    assert_eq!(
        fs::read_to_string(repo_dir.join("src/app.rs")).unwrap(),
        "pub fn ver() -> u32 { 2 }\n"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("target/debug/app.o")).unwrap(),
        "cached-obj-v2"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join(".git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );

    drop(daemon);
    let _ = fs::remove_dir_all(&root);
}
