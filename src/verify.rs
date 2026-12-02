//! Effortless, zero-residue install & contract verification (`taut verify`).
//!
//! Runs a disposable dry-run launch and optional contract smoke test for every node (or a single
//! `--node <name>`) inside an ephemeral temporary directory:
//! - Redirects every declared `state_dir` into an isolated temp subtree (never touches host state).
//! - Strips declared host `rw_path` grants so dry-run verification cannot mutate host files.
//! - Applies Landlock confinement and safe default cgroup v2 resource limits when unset.
//! - Surfaces captured `stderr_tail` and faults clearly on failure, then guarantees full cleanup
//!   of all processes, cgroups, and temporary files (`host_residue: none`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::bundle;
use crate::canvas::{Canvas, NodeSpec, SandboxMode, SeccompMode};
use crate::diff::summarize_node_permissions;
use crate::freezer::ProcessController;
use crate::sha256;
use crate::supervisor::{NodeState, Supervisor};

const DEFAULT_VERIFY_MEM_MAX: u64 = 256 * 1024 * 1024;
const DEFAULT_VERIFY_PIDS_MAX: u64 = 64;

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub node_filter: Option<String>,
    pub timeout: Duration,
    pub launch_soak: Duration,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            node_filter: None,
            timeout: Duration::from_secs(3),
            launch_soak: Duration::from_millis(150),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeVerifyResult {
    pub node: String,
    pub passed: bool,
    pub mode: &'static str,
    pub sandbox: &'static str,
    pub permissions: String,
    pub elapsed_ms: u128,
    pub reply: Option<String>,
    pub error: Option<String>,
    pub faults: Vec<String>,
    pub hint: Option<String>,
    pub stderr_tail: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub backend: String,
    pub results: Vec<NodeVerifyResult>,
    pub host_residue_clean: bool,
}

impl VerifyReport {
    pub fn all_passed(&self) -> bool {
        self.host_residue_clean && !self.results.is_empty() && self.results.iter().all(|r| r.passed)
    }

    pub fn format_cards(&self) -> String {
        let passed = self.results.iter().filter(|r| r.passed).count();
        let failed = self.results.len() - passed;
        let overall = if self.all_passed() { "pass" } else { "fail" };
        let residue = if self.host_residue_clean {
            "none"
        } else {
            "cleanup_error"
        };

        let mut cards = Vec::with_capacity(self.results.len() + 1);
        cards.push(format!(
            "verify: {overall}\nbackend: {}\nchecked: {}\npassed: {passed}\nfailed: {failed}\nhost_residue: {residue}",
            self.backend,
            self.results.len()
        ));

        for r in &self.results {
            let mut lines = vec![
                format!("node: {}", r.node),
                format!("result: {}", if r.passed { "pass" } else { "fail" }),
                format!("mode: {}", r.mode),
                format!("sandbox: {}", r.sandbox),
                format!("permissions: {}", r.permissions),
                format!("elapsed_ms: {}", r.elapsed_ms),
            ];
            if let Some(ref rep) = r.reply {
                let single = rep.lines().next().unwrap_or("").trim();
                if !single.is_empty() {
                    lines.push(format!("reply: {single}"));
                }
            }
            if let Some(ref err) = r.error {
                lines.push(format!("error: {err}"));
            }
            if !r.faults.is_empty() {
                lines.push("faults:".to_string());
                for f in &r.faults {
                    lines.push(format!("  {f}"));
                }
            }
            if let Some(ref hint) = r.hint {
                lines.push(format!("hint: {hint}"));
            }
            if !r.stderr_tail.is_empty() {
                lines.push("stderr_tail:".to_string());
                for l in &r.stderr_tail {
                    lines.push(format!("  {l}"));
                }
            }
            cards.push(lines.join("\n"));
        }

        cards.join("\n\n")
    }
}

struct TempSandboxGuard {
    root: PathBuf,
}

impl TempSandboxGuard {
    fn create() -> io::Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "taut-verify-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn cleanup(self) -> bool {
        let root = self.root.clone();
        drop(self);
        !root.exists()
    }
}

impl Drop for TempSandboxGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Verify a parsed Canvas (or a single node via `opts.node_filter`) inside a completely
/// disposable sandboxed environment with zero host residue.
pub fn verify_canvas<C: ProcessController>(
    canvas: &Canvas,
    controller: C,
    opts: &VerifyOptions,
) -> io::Result<VerifyReport> {
    let levels = canvas
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    if canvas.nodes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "canvas contains no nodes to verify",
        ));
    }

    if let Some(ref target) = opts.node_filter
        && !canvas.nodes.contains_key(target)
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown node '{target}' in canvas"),
        ));
    }

    let sandbox = TempSandboxGuard::create()?;
    let state_root = sandbox.path().join("state");
    fs::create_dir_all(&state_root)?;

    // Build ephemeral dry-run Canvas: redirect every state_dir into temp sandbox, strip host
    // rw_paths (guaranteeing zero host residue), enforce safe default limits, clear pins/cooldown.
    let mut dry_canvas = Canvas::new();
    dry_canvas.max_pinned = None;
    dry_canvas.wires = canvas.wires.clone();
    for (name, spec) in &canvas.nodes {
        let mut dry = spec.clone();
        dry.pinned = false;
        dry.cooldown = Duration::ZERO;
        dry.rw_paths.clear();
        if dry.state_dir.is_some() {
            dry.state_dir = Some(state_root.join(name));
        }
        if dry.limits.memory_max.is_none() {
            dry.limits.memory_max = Some(DEFAULT_VERIFY_MEM_MAX);
        }
        if dry.limits.pids_max.is_none() {
            dry.limits.pids_max = Some(DEFAULT_VERIFY_PIDS_MAX);
        }
        dry_canvas.add_node(dry);
    }

    // Order target nodes deterministically by topological level (leaves first), then name.
    let mut targets: Vec<(usize, String)> = canvas
        .nodes
        .keys()
        .filter(|n| opts.node_filter.as_deref().is_none_or(|f| f == n.as_str()))
        .map(|n| (levels.get(n).copied().unwrap_or(0), n.clone()))
        .collect();
    targets.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let backend = controller.backend_name().to_string();
    let mut sup = Supervisor::new(dry_canvas, controller);
    let mut results = Vec::with_capacity(targets.len());

    for (_, node_name) in targets {
        let spec = &canvas.nodes[&node_name];
        let permissions = summarize_node_permissions(spec);
        let sandbox_str = match (spec.sandbox, spec.seccomp) {
            (SandboxMode::Landlock, SeccompMode::Pure) => "landlock+seccomp-pure",
            (SandboxMode::Landlock, SeccompMode::Baseline) => "landlock+seccomp",
            (SandboxMode::Landlock, SeccompMode::Off) => "landlock",
            (SandboxMode::Off, SeccompMode::Pure) => "seccomp-pure",
            (SandboxMode::Off, SeccompMode::Baseline) => "seccomp",
            (SandboxMode::Off, SeccompMode::Off) => "off",
        };
        let started = Instant::now();

        // 1. Preflight check: full bundle integrity (if bundled), executable exists, and sha256 matches.
        let bundle_ok = match spec.bundle_dir {
            Some(ref bdir) => bundle::verify_bundle_dir(bdir, spec.bundle_sha256.as_deref()).map(|_| ()),
            None => Ok(()),
        };
        let preflight_res = bundle_ok.and_then(|()| match spec.sha256 {
            Some(ref expected) => sha256::verify_executable_sha256(&spec.program, expected).map(|_| ()),
            None => sha256::resolve_executable(&spec.program).map(|_| ()),
        });
        if let Err(reason) = preflight_res {
            let err_str = reason.to_string();
            let hint = diagnose_verify_hint(spec, "preflight", Some(&err_str), &[], &[]);
            results.push(NodeVerifyResult {
                node: node_name,
                passed: false,
                mode: "preflight",
                sandbox: sandbox_str,
                permissions,
                elapsed_ms: started.elapsed().as_millis(),
                reply: None,
                error: Some(err_str),
                faults: Vec::new(),
                hint,
                stderr_tail: Vec::new(),
            });
            continue;
        }

        // Start from a clean ephemeral state root (including transitive dependencies!)
        // and clear any prior Andon halt so each node is verified in complete isolation.
        let _ = sup.clear_andon();
        if state_root.exists() {
            let _ = fs::remove_dir_all(&state_root);
        }
        fs::create_dir_all(&state_root)?;

        let faults_before = sup.faults().len();

        let res = if let Some(ref card) = spec.verify_card {
            // 2A. Active contract smoke test via direct SOCK_SEQPACKET probe.
            match sup.probe_node_card(&node_name, card, opts.timeout) {
                Ok(reply) => {
                    let stderr_tail = sup.node_stderr_lines(&node_name).unwrap_or_default();
                    let new_faults = collect_new_faults(&sup, faults_before);
                    if is_failure_card(&reply) {
                        let err_str = format!("component returned failure card: {reply}");
                        let hint = diagnose_verify_hint(
                            spec,
                            "contract",
                            Some(&err_str),
                            &new_faults,
                            &stderr_tail,
                        );
                        NodeVerifyResult {
                            node: node_name,
                            passed: false,
                            mode: "contract",
                            sandbox: sandbox_str,
                            permissions,
                            elapsed_ms: started.elapsed().as_millis(),
                            reply: Some(reply),
                            error: Some(err_str),
                            faults: new_faults,
                            hint,
                            stderr_tail,
                        }
                    } else if let Some(ref expect) = spec.verify_expect
                        && !reply.contains(expect.as_str())
                    {
                        let err_str =
                            format!("reply did not contain expected substring '{expect}'");
                        let hint = diagnose_verify_hint(
                            spec,
                            "contract",
                            Some(&err_str),
                            &new_faults,
                            &stderr_tail,
                        );
                        NodeVerifyResult {
                            node: node_name,
                            passed: false,
                            mode: "contract",
                            sandbox: sandbox_str,
                            permissions,
                            elapsed_ms: started.elapsed().as_millis(),
                            reply: Some(reply),
                            error: Some(err_str),
                            faults: new_faults,
                            hint,
                            stderr_tail,
                        }
                    } else {
                        NodeVerifyResult {
                            node: node_name,
                            passed: true,
                            mode: "contract",
                            sandbox: sandbox_str,
                            permissions,
                            elapsed_ms: started.elapsed().as_millis(),
                            reply: Some(reply),
                            error: None,
                            faults: Vec::new(),
                            hint: None,
                            stderr_tail,
                        }
                    }
                }
                Err(e) => {
                    let stderr_tail = sup.node_stderr_lines(&node_name).unwrap_or_default();
                    let new_faults = collect_new_faults(&sup, faults_before);
                    let err_str = e.to_string();
                    let hint = diagnose_verify_hint(
                        spec,
                        "contract",
                        Some(&err_str),
                        &new_faults,
                        &stderr_tail,
                    );
                    NodeVerifyResult {
                        node: node_name,
                        passed: false,
                        mode: "contract",
                        sandbox: sandbox_str,
                        permissions,
                        elapsed_ms: started.elapsed().as_millis(),
                        reply: None,
                        error: Some(err_str),
                        faults: new_faults,
                        hint,
                        stderr_tail,
                    }
                }
            }
        } else {
            // 2B. Launch & readiness smoke test: spawn under Landlock + cgroup, soak briefly,
            // verify zero crashes/faults/Andon, then quiesce & reap cleanly.
            let mut err_msg: Option<String> = None;
            if let Err(e) = sup.pin(&node_name) {
                err_msg = Some(format!("failed to launch: {e}"));
            } else {
                let soak_end = Instant::now() + opts.launch_soak.min(opts.timeout);
                while Instant::now() < soak_end {
                    if let Err(e) = sup.step(Duration::from_millis(15)) {
                        err_msg = Some(format!("supervisor step error: {e}"));
                        break;
                    }
                    if let Some(a) = sup.andon_state() {
                        err_msg = Some(format!("andon triggered ({}: {})", a.source, a.reason));
                        break;
                    }
                    if sup.faults().len() > faults_before {
                        let latest = sup.faults().back().unwrap();
                        err_msg = Some(format!("[{}/{}] {}", latest.source, latest.kind, latest.message));
                        break;
                    }
                    if matches!(sup.node_state(&node_name), Some(NodeState::Stopped)) {
                        // Clean exit (status 0) with zero faults is valid for one-shot nodes.
                        break;
                    }
                }
                let _ = sup.unpin(&node_name);
                if let Err(e) = sup.shutdown_all()
                    && err_msg.is_none()
                {
                    err_msg = Some(format!("teardown failed: {e}"));
                }
                if err_msg.is_none() && sup.faults().len() > faults_before {
                    let latest = sup.faults().back().unwrap();
                    err_msg = Some(format!(
                        "[{}/{}] {}",
                        latest.source, latest.kind, latest.message
                    ));
                }
            }

            let stderr_tail = sup.node_stderr_lines(&node_name).unwrap_or_default();
            let new_faults = collect_new_faults(&sup, faults_before);
            let hint = if err_msg.is_some() {
                diagnose_verify_hint(
                    spec,
                    "launch",
                    err_msg.as_deref(),
                    &new_faults,
                    &stderr_tail,
                )
            } else {
                None
            };
            NodeVerifyResult {
                node: node_name,
                passed: err_msg.is_none(),
                mode: "launch",
                sandbox: sandbox_str,
                permissions,
                elapsed_ms: started.elapsed().as_millis(),
                reply: None,
                error: err_msg,
                faults: if hint.is_some() || !new_faults.is_empty() {
                    new_faults
                } else {
                    Vec::new()
                },
                hint,
                stderr_tail,
            }
        };

        results.push(res);
    }

    let _ = sup.shutdown_all();
    drop(sup);
    let host_residue_clean = sandbox.cleanup();

    Ok(VerifyReport {
        backend,
        results,
        host_residue_clean,
    })
}

fn collect_new_faults<C: ProcessController>(sup: &Supervisor<C>, before: usize) -> Vec<String> {
    sup.faults()
        .iter()
        .skip(before)
        .map(|f| format!("[{}/{}] {}", f.source, f.kind, f.message))
        .collect()
}

fn diagnose_verify_hint(
    spec: &NodeSpec,
    mode: &str,
    error: Option<&str>,
    faults: &[String],
    stderr_tail: &[String],
) -> Option<String> {
    let combined = format!(
        "{}\n{}\n{}",
        error.unwrap_or(""),
        faults.join("\n"),
        stderr_tail.join("\n")
    );
    if combined.contains("cgroup") {
        return Some(
            "cgroup v2 error — run via `systemd-run --user --scope -p Delegate=yes -- taut ...` or install as a `systemd --user` service"
                .to_string(),
        );
    }
    if combined.contains("pull_rejected") || combined.contains("pull denied") {
        return Some(
            "capability pull denied — declare the target node in 'pulls:' (default is pulls: none)"
                .to_string(),
        );
    }
    if combined.contains("Permission denied") || combined.contains("EACCES") {
        if !spec.rw_paths.is_empty() {
            return Some(
                "verify strips host rw_path grants for zero host residue — write scratch files inside $TAUT_STATE_DIR"
                    .to_string(),
            );
        }
        return Some(
            "blocked by Landlock sandbox — ensure writes stay in $TAUT_STATE_DIR, or declare ro_path/rw_path/exec_path or tcp_bind/tcp_connect"
                .to_string(),
        );
    }
    if combined.contains("Operation not permitted") || combined.contains("EPERM") {
        return Some(
            "blocked by seccomp-bpf filter — review 'seccomp: pure' vs 'seccomp: baseline'"
                .to_string(),
        );
    }
    if mode == "preflight" {
        if combined.contains("mismatch") {
            return Some(
                "cryptographic SHA-256 or bundle Merkle digest mismatch — re-pin with 'taut hash' or re-pack the bundle"
                    .to_string(),
            );
        }
        if combined.contains("not found") || combined.contains("No such file") {
            return Some(
                "executable or bundle not found — check the path in cmd:/exec:/bundle: or build the binary first"
                    .to_string(),
            );
        }
    }
    None
}

fn is_failure_card(reply: &str) -> bool {
    reply.starts_with("ERR ")
        || reply.starts_with("DENIED ")
        || reply.starts_with("status: failed")
        || reply.starts_with("status: spawn_error")
        || reply.starts_with("status: wait_error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freezer::SignalGroupController;

    #[test]
    fn verify_rejects_missing_executable_with_zero_residue() {
        let canvas = Canvas::parse(
            "node: ghost\ncmd: /nonexistent/taut-missing-bin\nstate_dir: /tmp/taut-should-never-be-created\n",
        )
        .expect("parse");
        let report =
            verify_canvas(&canvas, SignalGroupController, &VerifyOptions::default()).unwrap();
        assert!(!report.all_passed());
        assert!(report.host_residue_clean);
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].mode, "preflight");
        assert!(!report.results[0].passed);
        assert!(
            !Path::new("/tmp/taut-should-never-be-created").exists(),
            "verify must never create declared host state_dir"
        );
    }
}
