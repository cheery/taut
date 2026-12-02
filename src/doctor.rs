//! Plain-English host readiness diagnostics (`taut doctor`) and Poka-Yoke Canvas node addition
//! helpers (`render_node_card`, atomic verified staging).

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::bundle::{default_store_dir, list_bundles};
use crate::canvas::{Canvas, resolve_sibling_binary};
use crate::control::{default_socket_path, send_command};
use crate::diff::{CanvasDiff, diff_canvases};
use crate::freezer::{ProcessController, probe_cgroup_root};
use crate::landlock;
use crate::systemd::default_user_unit_dir;
use crate::verify::{VerifyOptions, VerifyReport, verify_canvas};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckStatus::Ok => "ok",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub tip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn ok_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Ok)
            .count()
    }

    pub fn warn_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count()
    }

    pub fn fail_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count()
    }

    pub fn has_failures(&self) -> bool {
        self.fail_count() > 0
    }

    pub fn format_cards(&self) -> String {
        let overall = if self.fail_count() > 0 {
            "issues_found"
        } else if self.warn_count() > 0 {
            "ready_with_notes"
        } else {
            "ready"
        };

        let mut cards = vec![format!(
            "doctor: {overall}\nok: {}\nwarn: {}\nfail: {}",
            self.ok_count(),
            self.warn_count(),
            self.fail_count()
        )];

        for c in &self.checks {
            let mut lines = vec![
                format!("check: {}", c.name),
                format!("status: {}", c.status.as_str()),
                format!("detail: {}", c.detail),
            ];
            if let Some(ref tip) = c.tip {
                lines.push(format!("tip: {tip}"));
            }
            cards.push(lines.join("\n"));
        }

        cards.join("\n\n")
    }
}

/// Run a non-destructive plain-English host & installation readiness audit.
pub fn run_doctor(sock_override: Option<&Path>, store_override: Option<&Path>) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Landlock LSM availability
    checks.push(match landlock::abi_version() {
        Ok(abi) if abi >= 4 => DoctorCheck {
            name: "landlock",
            status: CheckStatus::Ok,
            detail: format!(
                "Landlock ABI {abi} available (filesystem, TCP, and IPC confinement active)"
            ),
            tip: None,
        },
        Ok(abi) => DoctorCheck {
            name: "landlock",
            status: CheckStatus::Warn,
            detail: format!("Landlock ABI {abi} available (filesystem confinement active; TCP rules require ABI >= 4)"),
            tip: Some("upgrade to Linux 6.7+ for kernel-enforced TCP blocking".to_string()),
        },
        Err(e) => DoctorCheck {
            name: "landlock",
            status: CheckStatus::Fail,
            detail: format!("Landlock unavailable ({e})"),
            tip: Some("enable CONFIG_SECURITY_LANDLOCK (Linux 5.13+) for default sandboxing".to_string()),
        },
    });

    // 2. seccomp-bpf availability
    let arch_ok = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
    let proc_seccomp = fs::read_to_string("/proc/self/status")
        .ok()
        .map(|s| s.lines().any(|l| l.starts_with("Seccomp:")))
        .unwrap_or(false);
    checks.push(if arch_ok && proc_seccomp {
        DoctorCheck {
            name: "seccomp_bpf",
            status: CheckStatus::Ok,
            detail: "seccomp-bpf supported (baseline and strict pure profiles ready)".to_string(),
            tip: None,
        }
    } else {
        DoctorCheck {
            name: "seccomp_bpf",
            status: CheckStatus::Warn,
            detail: "seccomp-bpf unavailable on this host/architecture".to_string(),
            tip: Some("nodes will require 'seccomp: off' if the kernel lacks CONFIG_SECCOMP_FILTER".to_string()),
        }
    });

    // 3. Rootless cgroup v2 delegation
    let cg_root = detect_writable_cgroup();
    let has_systemd_run = resolve_sibling_binary("systemd-run").is_some();
    checks.push(match cg_root {
        Some((path, controllers)) => DoctorCheck {
            name: "cgroup_v2",
            status: CheckStatus::Ok,
            detail: format!(
                "writable delegated cgroup v2 at {} (controllers: {})",
                path.display(),
                if controllers.is_empty() {
                    "core freeze/kill".to_string()
                } else {
                    controllers.join(", ")
                }
            ),
            tip: None,
        },
        None if has_systemd_run => DoctorCheck {
            name: "cgroup_v2",
            status: CheckStatus::Warn,
            detail: "not delegated in this interactive shell (uses signal-pgid fallback here)"
                .to_string(),
            tip: Some(
                "install as a user service (`taut service install <canvas> --enable`) or launch via `systemd-run --user --scope -p Delegate=yes -- taut ...` for real cgroup.freeze and memory/CPU budgets"
                    .to_string(),
            ),
        },
        None => DoctorCheck {
            name: "cgroup_v2",
            status: CheckStatus::Warn,
            detail: "no writable cgroup v2 subtree detected (using signal-pgid fallback)"
                .to_string(),
            tip: Some(
                "run under a delegated systemd user slice (Delegate=yes) to enable cgroup.freeze and resource limits"
                    .to_string(),
            ),
        },
    });

    // 4. Companion binaries (`taut_shim` and `taut_mcp`)
    let shim = resolve_sibling_binary("taut_shim");
    let mcp = resolve_sibling_binary("taut_mcp");
    checks.push(match (shim, mcp) {
        (Some(s), Some(m)) => DoctorCheck {
            name: "binaries",
            status: CheckStatus::Ok,
            detail: format!("taut_shim ({}), taut_mcp ({})", s.display(), m.display()),
            tip: None,
        },
        (s, m) => {
            let mut missing = Vec::new();
            if s.is_none() {
                missing.push("taut_shim");
            }
            if m.is_none() {
                missing.push("taut_mcp");
            }
            DoctorCheck {
                name: "binaries",
                status: CheckStatus::Warn,
                detail: format!("missing companion binary: {}", missing.join(", ")),
                tip: Some(
                    "run `cargo build` or `cargo install --path .` so taut_shim and taut_mcp live next to taut"
                        .to_string(),
                ),
            }
        }
    });

    // 5. Content-addressed bundle store
    let store_res = match store_override {
        Some(p) => Ok(p.to_path_buf()),
        None => default_store_dir(),
    };
    checks.push(match store_res {
        Ok(store) if !store.exists() => DoctorCheck {
            name: "bundle_store",
            status: CheckStatus::Ok,
            detail: format!("empty (will be created on first pack/import at {})", store.display()),
            tip: None,
        },
        Ok(store) => match list_bundles(&store) {
            Ok(items) => DoctorCheck {
                name: "bundle_store",
                status: CheckStatus::Ok,
                detail: format!("{} bundle(s) in {}", items.len(), store.display()),
                tip: None,
            },
            Err(e) => DoctorCheck {
                name: "bundle_store",
                status: CheckStatus::Warn,
                detail: format!("unable to read bundle store '{}': {e}", store.display()),
                tip: Some("check permissions on $TAUT_STORE or ~/.local/share/taut/store".to_string()),
            },
        },
        Err(e) => DoctorCheck {
            name: "bundle_store",
            status: CheckStatus::Warn,
            detail: format!("could not resolve default store path ({e})"),
            tip: Some("set $TAUT_STORE or $HOME".to_string()),
        },
    });

    // 6. Live daemon / control socket health
    let sock = sock_override
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    checks.push(if sock.exists() {
        let perm_warn = fs::metadata(&sock)
            .ok()
            .map(|m| (m.mode() & 0o077) != 0)
            .unwrap_or(false);
        match send_command(&sock, "STATUS") {
            Ok(status) => {
                let first_card = status.split("\n\n").next().unwrap_or("");
                let summary = first_card.lines().collect::<Vec<_>>().join(", ");
                if perm_warn {
                    DoctorCheck {
                        name: "daemon",
                        status: CheckStatus::Warn,
                        detail: format!(
                            "running at {} ({summary}) — socket has broad permissions",
                            sock.display()
                        ),
                        tip: Some(format!("restrict socket permissions: chmod 0600 {}", sock.display())),
                    }
                } else {
                    DoctorCheck {
                        name: "daemon",
                        status: CheckStatus::Ok,
                        detail: format!("running at {} ({summary})", sock.display()),
                        tip: None,
                    }
                }
            }
            Err(e) => DoctorCheck {
                name: "daemon",
                status: CheckStatus::Warn,
                detail: format!("socket {} exists but is unreachable ({e})", sock.display()),
                tip: Some(format!(
                    "daemon may have stopped uncleanly; remove stale socket `{}` and restart",
                    sock.display()
                )),
            },
        }
    } else {
        DoctorCheck {
            name: "daemon",
            status: CheckStatus::Ok,
            detail: format!("not running (socket {} not present)", sock.display()),
            tip: Some(
                "start with `taut daemon <canvas>` or `taut service install <canvas> --enable`"
                    .to_string(),
            ),
        }
    });

    // 7. Optional systemd --user unit status
    checks.push(match default_user_unit_dir() {
        Ok(dir) => {
            let unit = dir.join("taut.service");
            if unit.is_file() {
                DoctorCheck {
                    name: "systemd_service",
                    status: CheckStatus::Ok,
                    detail: format!("installed at {}", unit.display()),
                    tip: None,
                }
            } else {
                DoctorCheck {
                    name: "systemd_service",
                    status: CheckStatus::Ok,
                    detail: "not installed yet (optional)".to_string(),
                    tip: Some(
                        "install with `taut service install <canvas> --enable` for automatic login startup"
                            .to_string(),
                    ),
                }
            }
        }
        Err(_) => DoctorCheck {
            name: "systemd_service",
            status: CheckStatus::Ok,
            detail: "user systemd directory not configured".to_string(),
            tip: None,
        },
    });

    DoctorReport { checks }
}

fn detect_writable_cgroup() -> Option<(PathBuf, Vec<String>)> {
    let content = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in content.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let rel_trimmed = rel.trim_start_matches('/');
            let full = PathBuf::from("/sys/fs/cgroup").join(rel_trimmed);
            if probe_cgroup_root(&full).is_ok() {
                let controllers = fs::read_to_string(full.join("cgroup.controllers"))
                    .ok()
                    .map(|s| s.split_whitespace().map(str::to_string).collect())
                    .unwrap_or_default();
                return Some((full, controllers));
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub enum NodeEntrySource {
    Exec(String),
    Cmd(String),
    Bundle(String),
}

#[derive(Debug, Clone)]
pub struct AddNodeOptions {
    pub canvas_path: PathBuf,
    pub name: String,
    pub source: NodeEntrySource,
    pub state_dir: Option<String>,
    pub snapshot_exclude: Vec<String>,
    pub ro_paths: Vec<String>,
    pub rw_paths: Vec<String>,
    pub allow_tcp: bool,
    pub seccomp: Option<String>,
    pub pulls: Option<String>,
    pub memory_max: Option<String>,
    pub pids_max: Option<String>,
    pub cpu_max: Option<String>,
    pub cooldown_ms: Option<u64>,
    pub pinned: bool,
    pub verify_card: Option<String>,
    pub verify_expect: Option<String>,
    pub dry_run: bool,
    pub skip_verify: bool,
}

#[derive(Debug)]
pub struct AddNodeOutcome {
    pub card_text: String,
    pub diff: CanvasDiff,
    pub verify_report: Option<VerifyReport>,
    pub applied: bool,
}

/// Render a clean, minimal `.canvas` node card containing only explicit / non-default fields.
pub fn render_node_card(opts: &AddNodeOptions) -> String {
    let mut lines = vec![format!("node: {}", opts.name)];
    match &opts.source {
        NodeEntrySource::Exec(c) => lines.push(format!("exec: {c}")),
        NodeEntrySource::Cmd(c) => lines.push(format!("cmd: {c}")),
        NodeEntrySource::Bundle(b) => lines.push(format!("bundle: {b}")),
    }
    if let Some(ref sd) = opts.state_dir {
        lines.push(format!("state_dir: {sd}"));
    }
    if !opts.snapshot_exclude.is_empty() {
        lines.push(format!(
            "snapshot_exclude: {}",
            opts.snapshot_exclude.join(", ")
        ));
    }
    for ro in &opts.ro_paths {
        lines.push(format!("ro_path: {ro}"));
    }
    for rw in &opts.rw_paths {
        lines.push(format!("rw_path: {rw}"));
    }
    if opts.allow_tcp {
        lines.push("allow_tcp: true".to_string());
    }
    if let Some(ref sc) = opts.seccomp {
        lines.push(format!("seccomp: {sc}"));
    }
    if let Some(ref pulls) = opts.pulls {
        lines.push(format!("pulls: {pulls}"));
    }
    if let Some(ref m) = opts.memory_max {
        lines.push(format!("memory_max: {m}"));
    }
    if let Some(ref p) = opts.pids_max {
        lines.push(format!("pids_max: {p}"));
    }
    if let Some(ref c) = opts.cpu_max {
        lines.push(format!("cpu_max: {c}"));
    }
    if let Some(ms) = opts.cooldown_ms {
        lines.push(format!("cooldown_ms: {ms}"));
    }
    if opts.pinned {
        lines.push("pinned: true".to_string());
    }
    if let Some(ref vc) = opts.verify_card {
        lines.push(format!("verify_card: {vc}"));
    }
    if let Some(ref ve) = opts.verify_expect {
        lines.push(format!("verify_expect: {ve}"));
    }
    lines.join("\n")
}

/// Poka-Yoke node addition:
/// 1. Validates the existing Canvas (including any `include:` files) and rejects duplicate names.
/// 2. Stages the updated `.canvas` in a sibling temp file and validates the full composed graph.
/// 3. Computes the plain-language permission & escalation diff.
/// 4. Runs zero-residue `verify_canvas` on the new node (unless `skip_verify`), refusing to modify
///    the user's `.canvas` if verification fails.
/// 5. Atomically replaces `<canvas_path>` (unless `dry_run`).
pub fn add_node_to_canvas<C: ProcessController>(
    opts: &AddNodeOptions,
    controller: C,
) -> io::Result<AddNodeOutcome> {
    if opts.name.is_empty() || opts.name.contains(char::is_whitespace) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid node name '{}'", opts.name),
        ));
    }

    let old_canvas = Canvas::from_file(&opts.canvas_path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if old_canvas.nodes.contains_key(&opts.name) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "node '{}' already exists in '{}'",
                opts.name,
                opts.canvas_path.display()
            ),
        ));
    }

    let orig_text = fs::read_to_string(&opts.canvas_path)?;
    let card_text = render_node_card(opts);
    let mut updated_text = orig_text;
    if !updated_text.ends_with('\n') {
        updated_text.push('\n');
    }
    if !updated_text.ends_with("\n\n") {
        updated_text.push('\n');
    }
    updated_text.push_str(&card_text);
    updated_text.push('\n');

    let parent = opts
        .canvas_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".taut-add-{}-{nonce}.canvas", std::process::id()));
    fs::write(&tmp_path, &updated_text)?;

    let parsed_res = Canvas::from_file(&tmp_path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    let new_canvas = match parsed_res {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    let diff = diff_canvases(&old_canvas, &new_canvas);

    let verify_report = if opts.skip_verify {
        None
    } else {
        let vopts = VerifyOptions {
            node_filter: Some(opts.name.clone()),
            ..VerifyOptions::default()
        };
        match verify_canvas(&new_canvas, controller, &vopts) {
            Ok(rep) => Some(rep),
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
    };

    let verify_passed = verify_report
        .as_ref()
        .map(|r| r.all_passed())
        .unwrap_or(true);

    if !verify_passed || opts.dry_run {
        let _ = fs::remove_file(&tmp_path);
        return Ok(AddNodeOutcome {
            card_text,
            diff,
            verify_report,
            applied: false,
        });
    }

    if let Err(e) = fs::rename(&tmp_path, &opts.canvas_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok(AddNodeOutcome {
        card_text,
        diff,
        verify_report,
        applied: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freezer::SignalGroupController;

    #[test]
    fn doctor_reports_landlock_and_seccomp_cleanly() {
        let report = run_doctor(Some(Path::new("/tmp/taut-nonexistent-doc.sock")), None);
        let cards = report.format_cards();
        assert!(cards.contains("check: landlock\nstatus: ok"), "{cards}");
        assert!(cards.contains("check: seccomp_bpf\nstatus: ok"), "{cards}");
        assert!(!report.has_failures(), "{cards}");
    }

    #[test]
    fn add_node_verifies_before_saving_and_leaves_canvas_untouched_on_failure() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("taut-add-unit-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let canvas_path = root.join("work.canvas");
        let orig = "canvas: work\n\nnode: base\ncmd: /bin/true\n";
        fs::write(&canvas_path, orig).unwrap();

        // Failing node (missing binary) must NOT modify work.canvas!
        let bad_opts = AddNodeOptions {
            canvas_path: canvas_path.clone(),
            name: "ghost".to_string(),
            source: NodeEntrySource::Cmd("/nonexistent/taut-ghost-bin".to_string()),
            state_dir: None,
            snapshot_exclude: Vec::new(),
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
            allow_tcp: false,
            seccomp: None,
            pulls: None,
            memory_max: None,
            pids_max: None,
            cpu_max: None,
            cooldown_ms: None,
            pinned: false,
            verify_card: None,
            verify_expect: None,
            dry_run: false,
            skip_verify: false,
        };
        let bad_out = add_node_to_canvas(&bad_opts, SignalGroupController).unwrap();
        assert!(!bad_out.applied);
        assert!(!bad_out.verify_report.as_ref().unwrap().all_passed());
        assert_eq!(
            fs::read_to_string(&canvas_path).unwrap(),
            orig,
            "failed add must leave original .canvas untouched"
        );

        // Passing node verifies and commits atomically!
        let good_opts = AddNodeOptions {
            name: "ok-node".to_string(),
            source: NodeEntrySource::Cmd("/bin/true".to_string()),
            ..bad_opts
        };
        let good_out = add_node_to_canvas(&good_opts, SignalGroupController).unwrap();
        assert!(good_out.applied);
        assert!(good_out.verify_report.as_ref().unwrap().all_passed());
        let saved = fs::read_to_string(&canvas_path).unwrap();
        assert!(saved.contains("node: ok-node\ncmd: /bin/true"), "{saved}");

        let _ = fs::remove_dir_all(&root);
    }
}
