//! Safe Canvas reload preview, structural diffing, and plain-language capability/risk summaries.
//!
//! Designed for both human beginners and human oversight of AI-edited `.canvas` files:
//! translates kernel confinement fields (`sandbox`, `seccomp`, `allow_tcp`, `rw_path`, `ro_path`,
//! `pulls`, `sha256`, resource budgets) into readable permissions and loud escalation warnings.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::canvas::{Canvas, NodeSpec, PullPolicy, SandboxMode, SeccompMode, Wire};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    None,
    Warn,
    High,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::None => "none",
            RiskLevel::Warn => "warn",
            RiskLevel::High => "high",
        }
    }

    pub fn tag(&self) -> &'static str {
        match self {
            RiskLevel::None => "INFO",
            RiskLevel::Warn => "WARN",
            RiskLevel::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskWarning {
    pub level: RiskLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeChangeKind {
    Added,
    Updated,
    Removed,
    Unchanged,
}

impl NodeChangeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeChangeKind::Added => "added",
            NodeChangeKind::Updated => "updated",
            NodeChangeKind::Removed => "removed",
            NodeChangeKind::Unchanged => "unchanged",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDiff {
    pub name: String,
    pub change: NodeChangeKind,
    pub field_changes: Vec<String>,
    pub permissions_summary: String,
    pub escalations: Vec<RiskWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanvasDiff {
    pub wip_change: Option<(Option<usize>, Option<usize>)>,
    pub wires_added: Vec<Wire>,
    pub wires_removed: Vec<Wire>,
    pub nodes: Vec<NodeDiff>,
    /// Optional runtime WIP validation error computed against a live supervisor.
    pub wip_check_error: Option<String>,
}

impl CanvasDiff {
    pub fn added_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.change == NodeChangeKind::Added)
            .count()
    }

    pub fn updated_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.change == NodeChangeKind::Updated)
            .count()
    }

    pub fn removed_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.change == NodeChangeKind::Removed)
            .count()
    }

    pub fn unchanged_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.change == NodeChangeKind::Unchanged)
            .count()
    }

    pub fn has_changes(&self) -> bool {
        self.wip_change.is_some()
            || !self.wires_added.is_empty()
            || !self.wires_removed.is_empty()
            || self
                .nodes
                .iter()
                .any(|n| n.change != NodeChangeKind::Unchanged)
    }

    pub fn escalation_count(&self) -> usize {
        self.nodes.iter().map(|n| n.escalations.len()).sum()
    }

    pub fn max_risk(&self) -> RiskLevel {
        self.nodes
            .iter()
            .flat_map(|n| n.escalations.iter())
            .map(|w| w.level)
            .max()
            .unwrap_or(RiskLevel::None)
    }

    /// Render the diff as plain-text Taut cards with plain-language permission & risk summaries.
    pub fn format_cards(&self) -> String {
        let status = if self.has_changes() {
            "changes_detected"
        } else {
            "no_changes"
        };
        let mut header = vec![
            format!("diff: {status}"),
            format!("added: {}", self.added_count()),
            format!("updated: {}", self.updated_count()),
            format!("removed: {}", self.removed_count()),
            format!("unchanged: {}", self.unchanged_count()),
            format!("risk_level: {}", self.max_risk().as_str()),
            format!("escalations: {}", self.escalation_count()),
        ];

        if let Some((old_wip, new_wip)) = self.wip_change {
            header.push(format!(
                "wip_limit: {} -> {}",
                fmt_wip(old_wip),
                fmt_wip(new_wip)
            ));
        }
        if let Some(ref err) = self.wip_check_error {
            header.push(format!("wip_check: error ({err})"));
        }
        if !self.wires_added.is_empty() {
            let list: Vec<String> = self.wires_added.iter().map(fmt_wire).collect();
            header.push(format!("wires_added: {}", list.join(", ")));
        }
        if !self.wires_removed.is_empty() {
            let list: Vec<String> = self.wires_removed.iter().map(fmt_wire).collect();
            header.push(format!("wires_removed: {}", list.join(", ")));
        }

        let unchanged_names: Vec<&str> = self
            .nodes
            .iter()
            .filter(|n| n.change == NodeChangeKind::Unchanged)
            .map(|n| n.name.as_str())
            .collect();
        if !unchanged_names.is_empty() {
            header.push(format!("unchanged_nodes: {}", unchanged_names.join(", ")));
        }

        let mut cards = vec![header.join("\n")];

        for nd in &self.nodes {
            if nd.change == NodeChangeKind::Unchanged {
                continue;
            }
            let mut lines = vec![
                format!("node: {}", nd.name),
                format!("change: {}", nd.change.as_str()),
            ];
            if !nd.field_changes.is_empty() {
                lines.push(format!("changes: {}", nd.field_changes.join("; ")));
            }
            if nd.change != NodeChangeKind::Removed {
                lines.push(format!("permissions: {}", nd.permissions_summary));
            }
            for warn in &nd.escalations {
                lines.push(format!("warning: [{}] {}", warn.level.tag(), warn.message));
            }
            cards.push(lines.join("\n"));
        }

        cards.join("\n\n")
    }
}

/// Produce a concise, jargon-free permission summary for a node so beginners and AI overseers
/// can understand its host access at a glance.
pub fn summarize_node_permissions(spec: &NodeSpec) -> String {
    let mut parts = Vec::new();

    if spec.allow_tcp {
        parts.push("internet: allowed (TCP)".to_string());
    } else if !spec.tcp_bind.is_empty() || !spec.tcp_connect.is_empty() {
        let mut net_bits = Vec::new();
        if !spec.tcp_bind.is_empty() {
            let ports: Vec<String> = spec.tcp_bind.iter().map(u16::to_string).collect();
            net_bits.push(format!("bind {}", ports.join(",")));
        }
        if !spec.tcp_connect.is_empty() {
            let ports: Vec<String> = spec.tcp_connect.iter().map(u16::to_string).collect();
            net_bits.push(format!("connect {}", ports.join(",")));
        }
        parts.push(format!(
            "internet: port-scoped ({}; other TCP blocked)",
            net_bits.join("; ")
        ));
    } else {
        parts.push("internet: blocked".to_string());
    }

    let iso = match (spec.sandbox, spec.seccomp) {
        (SandboxMode::Off, _) => "isolation: OFF (unrestricted host filesystem!)".to_string(),
        (SandboxMode::Landlock, SeccompMode::Pure) => {
            "isolation: strict (landlock + seccomp-pure)".to_string()
        }
        (SandboxMode::Landlock, SeccompMode::Baseline) => {
            "isolation: standard (landlock + seccomp-baseline)".to_string()
        }
        (SandboxMode::Landlock, SeccompMode::Off) => {
            "isolation: weakened (landlock only, seccomp off)".to_string()
        }
    };
    parts.push(iso);

    let writes = if spec.rw_paths.is_empty() {
        match &spec.state_dir {
            Some(sd) => format!("writes: private folder only ({})", sd.display()),
            None => "writes: none (read-only)".to_string(),
        }
    } else {
        let host_rw: Vec<String> = spec
            .rw_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        match &spec.state_dir {
            Some(sd) => format!(
                "writes: host paths ({}) + private folder ({})",
                host_rw.join(", "),
                sd.display()
            ),
            None => format!("writes: host paths ({})", host_rw.join(", ")),
        }
    };
    parts.push(writes);

    let extra_ro = user_ro_paths(spec);
    if !extra_ro.is_empty() {
        let list: Vec<String> = extra_ro.iter().map(|p| p.display().to_string()).collect();
        parts.push(format!("host_reads: {}", list.join(", ")));
    }
    if !spec.exec_paths.is_empty() {
        let list: Vec<String> = spec
            .exec_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        parts.push(format!("host_exec: {}", list.join(", ")));
    }

    let calls = match &spec.pulls {
        PullPolicy::Any => "can_call: ANY node (unrestricted)".to_string(),
        PullPolicy::AllowList(v) if v.is_empty() => "can_call: none".to_string(),
        PullPolicy::AllowList(v) => format!("can_call: {}", v.join(", ")),
    };
    parts.push(calls);

    if let Some(ref bsha) = spec.bundle_sha256 {
        parts.push(format!("integrity: bundle sha256:{}", short_hash(bsha)));
    } else if let Some(ref sha) = spec.sha256 {
        parts.push(format!("integrity: pinned sha256:{}", short_hash(sha)));
    } else {
        parts.push("integrity: unpinned".to_string());
    }

    parts.join("; ")
}

/// Compute a full structural & capability-risk diff from `current` to `next`.
pub fn diff_canvases(current: &Canvas, next: &Canvas) -> CanvasDiff {
    let wip_change = if current.max_pinned != next.max_pinned {
        Some((current.max_pinned, next.max_pinned))
    } else {
        None
    };

    let wires_added: Vec<Wire> = next
        .wires
        .iter()
        .filter(|w| !current.wires.contains(w))
        .cloned()
        .collect();
    let wires_removed: Vec<Wire> = current
        .wires
        .iter()
        .filter(|w| !next.wires.contains(w))
        .cloned()
        .collect();

    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for k in current.nodes.keys() {
        all_names.insert(k.as_str());
    }
    for k in next.nodes.keys() {
        all_names.insert(k.as_str());
    }

    let mut nodes = Vec::with_capacity(all_names.len());
    for name in all_names {
        match (current.nodes.get(name), next.nodes.get(name)) {
            (None, Some(new_spec)) => {
                let escalations = detect_added_risks(new_spec);
                nodes.push(NodeDiff {
                    name: name.to_string(),
                    change: NodeChangeKind::Added,
                    field_changes: Vec::new(),
                    permissions_summary: summarize_node_permissions(new_spec),
                    escalations,
                });
            }
            (Some(_), None) => {
                nodes.push(NodeDiff {
                    name: name.to_string(),
                    change: NodeChangeKind::Removed,
                    field_changes: Vec::new(),
                    permissions_summary: String::new(),
                    escalations: Vec::new(),
                });
            }
            (Some(old_spec), Some(new_spec)) => {
                if old_spec == new_spec {
                    nodes.push(NodeDiff {
                        name: name.to_string(),
                        change: NodeChangeKind::Unchanged,
                        field_changes: Vec::new(),
                        permissions_summary: summarize_node_permissions(new_spec),
                        escalations: Vec::new(),
                    });
                } else {
                    let field_changes = describe_field_changes(old_spec, new_spec);
                    let escalations = detect_update_risks(old_spec, new_spec);
                    nodes.push(NodeDiff {
                        name: name.to_string(),
                        change: NodeChangeKind::Updated,
                        field_changes,
                        permissions_summary: summarize_node_permissions(new_spec),
                        escalations,
                    });
                }
            }
            (None, None) => {}
        }
    }

    CanvasDiff {
        wip_change,
        wires_added,
        wires_removed,
        nodes,
        wip_check_error: None,
    }
}

fn detect_added_risks(spec: &NodeSpec) -> Vec<RiskWarning> {
    let mut warnings = Vec::new();
    if spec.sandbox == SandboxMode::Off {
        warnings.push(RiskWarning {
            level: RiskLevel::High,
            message: "disables filesystem sandbox (sandbox: off — unrestricted host access)"
                .to_string(),
        });
    }
    if spec.seccomp == SeccompMode::Off {
        warnings.push(RiskWarning {
            level: RiskLevel::High,
            message: "disables syscall filter (seccomp: off)".to_string(),
        });
    }
    if spec.allow_tcp {
        warnings.push(RiskWarning {
            level: RiskLevel::High,
            message: "grants internet / TCP network access".to_string(),
        });
    } else {
        if !spec.tcp_bind.is_empty() {
            let ports: Vec<String> = spec.tcp_bind.iter().map(u16::to_string).collect();
            warnings.push(RiskWarning {
                level: RiskLevel::Warn,
                message: format!("allows binding TCP port(s): {}", ports.join(", ")),
            });
        }
        if !spec.tcp_connect.is_empty() {
            let ports: Vec<String> = spec.tcp_connect.iter().map(u16::to_string).collect();
            warnings.push(RiskWarning {
                level: RiskLevel::Warn,
                message: format!("allows connecting to TCP port(s): {}", ports.join(", ")),
            });
        }
    }
    for rw in &spec.rw_paths {
        warnings.push(RiskWarning {
            level: RiskLevel::High,
            message: format!("grants write access to host path '{}'", rw.display()),
        });
    }
    if matches!(spec.pulls, PullPolicy::Any) {
        warnings.push(RiskWarning {
            level: RiskLevel::High,
            message: "grants unrestricted access to call ANY tool on the Canvas (pulls: any)"
                .to_string(),
        });
    }
    for ro in user_ro_paths(spec) {
        warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: format!("grants read access to host path '{}'", ro.display()),
        });
    }
    for ex in &spec.exec_paths {
        warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: format!("grants execute access to host path '{}'", ex.display()),
        });
    }
    if let PullPolicy::AllowList(targets) = &spec.pulls
        && !targets.is_empty()
    {
        warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: format!("allows calling node(s): {}", targets.join(", ")),
        });
    }
    warnings
}

fn detect_update_risks(old: &NodeSpec, new: &NodeSpec) -> Vec<RiskWarning> {
    let mut warnings = Vec::new();

    if old.sandbox != SandboxMode::Off && new.sandbox == SandboxMode::Off {
        warnings.push(RiskWarning {
            level: RiskLevel::High,
            message: "disables filesystem sandbox (landlock -> off)".to_string(),
        });
    }
    match (old.seccomp, new.seccomp) {
        (SeccompMode::Baseline | SeccompMode::Pure, SeccompMode::Off) => {
            warnings.push(RiskWarning {
                level: RiskLevel::High,
                message: format!(
                    "disables syscall filter ({} -> off)",
                    seccomp_str(old.seccomp)
                ),
            });
        }
        (SeccompMode::Pure, SeccompMode::Baseline) => {
            warnings.push(RiskWarning {
                level: RiskLevel::Warn,
                message: "relaxes syscall filter (pure -> baseline; allows spawning subprocesses)"
                    .to_string(),
            });
        }
        _ => {}
    }
    if !old.allow_tcp && new.allow_tcp {
        warnings.push(RiskWarning {
            level: RiskLevel::High,
            message: "grants internet / TCP network access (allow_tcp: false -> true)".to_string(),
        });
    } else if !new.allow_tcp {
        let added_bind: Vec<String> = new
            .tcp_bind
            .iter()
            .filter(|p| !old.tcp_bind.contains(p))
            .map(u16::to_string)
            .collect();
        if !added_bind.is_empty() {
            warnings.push(RiskWarning {
                level: RiskLevel::Warn,
                message: format!("allows binding new TCP port(s): {}", added_bind.join(", ")),
            });
        }
        let added_conn: Vec<String> = new
            .tcp_connect
            .iter()
            .filter(|p| !old.tcp_connect.contains(p))
            .map(u16::to_string)
            .collect();
        if !added_conn.is_empty() {
            warnings.push(RiskWarning {
                level: RiskLevel::Warn,
                message: format!(
                    "allows connecting to new TCP port(s): {}",
                    added_conn.join(", ")
                ),
            });
        }
    }

    for rw in &new.rw_paths {
        if !old.rw_paths.contains(rw) {
            warnings.push(RiskWarning {
                level: RiskLevel::High,
                message: format!("grants write access to host path '{}'", rw.display()),
            });
        }
    }

    let old_ro = user_ro_paths(old);
    for ro in user_ro_paths(new) {
        if !old_ro.contains(&ro) {
            warnings.push(RiskWarning {
                level: RiskLevel::Warn,
                message: format!("grants read access to host path '{}'", ro.display()),
            });
        }
    }
    for ex in &new.exec_paths {
        if !old.exec_paths.contains(ex) {
            warnings.push(RiskWarning {
                level: RiskLevel::Warn,
                message: format!("grants execute access to host path '{}'", ex.display()),
            });
        }
    }

    match (&old.pulls, &new.pulls) {
        (PullPolicy::AllowList(_), PullPolicy::Any) => {
            warnings.push(RiskWarning {
                level: RiskLevel::High,
                message: "grants unrestricted access to call ANY tool on the Canvas (pulls: any)"
                    .to_string(),
            });
        }
        (PullPolicy::AllowList(old_list), PullPolicy::AllowList(new_list)) => {
            for target in new_list {
                if !old_list.contains(target) {
                    warnings.push(RiskWarning {
                        level: RiskLevel::Warn,
                        message: format!("allows calling new node '{target}'"),
                    });
                }
            }
        }
        _ => {}
    }

    if (old.sha256.is_some() || old.bundle_sha256.is_some())
        && new.sha256.is_none()
        && new.bundle_sha256.is_none()
    {
        warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: "removes SHA-256 binary/bundle integrity pin".to_string(),
        });
    }

    match (old.limits.memory_max, new.limits.memory_max) {
        (Some(o), None) => warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: format!("removes memory_max limit (was {o} bytes)"),
        }),
        (Some(o), Some(n)) if n > o => warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: format!("raises memory_max limit ({o} -> {n} bytes)"),
        }),
        _ => {}
    }
    match (old.limits.pids_max, new.limits.pids_max) {
        (Some(o), None) => warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: format!("removes pids_max limit (was {o})"),
        }),
        (Some(o), Some(n)) if n > o => warnings.push(RiskWarning {
            level: RiskLevel::Warn,
            message: format!("raises pids_max limit ({o} -> {n})"),
        }),
        _ => {}
    }

    warnings
}

fn describe_field_changes(old: &NodeSpec, new: &NodeSpec) -> Vec<String> {
    let mut changes = Vec::new();
    let bundle_changed = old.bundle_sha256 != new.bundle_sha256 || old.bundle_dir != new.bundle_dir;
    if bundle_changed {
        let o = old
            .bundle_sha256
            .as_deref()
            .map(short_hash)
            .unwrap_or("none");
        let n = new
            .bundle_sha256
            .as_deref()
            .map(short_hash)
            .unwrap_or("none");
        changes.push(format!("bundle: {o} -> {n}"));
    }
    if (!bundle_changed && old.program != new.program) || old.args != new.args {
        changes.push("cmd/args changed".to_string());
    }
    if !bundle_changed && old.sha256 != new.sha256 {
        let o = old.sha256.as_deref().map(short_hash).unwrap_or("unpinned");
        let n = new.sha256.as_deref().map(short_hash).unwrap_or("unpinned");
        changes.push(format!("sha256: {o} -> {n}"));
    }
    if old.pinned != new.pinned {
        changes.push(format!("pinned: {} -> {}", old.pinned, new.pinned));
    }
    if old.sandbox != new.sandbox {
        changes.push(format!(
            "sandbox: {} -> {}",
            sandbox_str(old.sandbox),
            sandbox_str(new.sandbox)
        ));
    }
    if old.seccomp != new.seccomp {
        changes.push(format!(
            "seccomp: {} -> {}",
            seccomp_str(old.seccomp),
            seccomp_str(new.seccomp)
        ));
    }
    if old.allow_tcp != new.allow_tcp {
        changes.push(format!("allow_tcp: {} -> {}", old.allow_tcp, new.allow_tcp));
    }
    if old.tcp_bind != new.tcp_bind {
        changes.push("tcp_bind changed".to_string());
    }
    if old.tcp_connect != new.tcp_connect {
        changes.push("tcp_connect changed".to_string());
    }
    if old.state_dir != new.state_dir {
        changes.push("state_dir changed".to_string());
    }
    if old.snapshot_exclude != new.snapshot_exclude {
        changes.push("snapshot_exclude changed".to_string());
    }
    if user_ro_paths(old) != user_ro_paths(new) {
        changes.push("ro_path changed".to_string());
    }
    if old.rw_paths != new.rw_paths {
        changes.push("rw_path changed".to_string());
    }
    if old.exec_paths != new.exec_paths {
        changes.push("exec_path changed".to_string());
    }
    if old.pulls != new.pulls {
        changes.push(format!(
            "pulls: {} -> {}",
            fmt_pulls(&old.pulls),
            fmt_pulls(&new.pulls)
        ));
    }
    if old.limits.memory_max != new.limits.memory_max {
        changes.push(format!(
            "memory_max: {} -> {}",
            fmt_opt_u64(old.limits.memory_max),
            fmt_opt_u64(new.limits.memory_max)
        ));
    }
    if old.limits.pids_max != new.limits.pids_max {
        changes.push(format!(
            "pids_max: {} -> {}",
            fmt_opt_u64(old.limits.pids_max),
            fmt_opt_u64(new.limits.pids_max)
        ));
    }
    if old.limits.cpu_max != new.limits.cpu_max {
        changes.push("cpu_max changed".to_string());
    }
    if old.cooldown != new.cooldown {
        changes.push(format!(
            "cooldown_ms: {} -> {}",
            old.cooldown.as_millis(),
            new.cooldown.as_millis()
        ));
    }
    if old.in_ports != new.in_ports
        || old.out_ports != new.out_ports
        || old.in_port_types != new.in_port_types
        || old.out_port_types != new.out_port_types
    {
        changes.push("ports changed".to_string());
    }
    if old.andon_on_crash != new.andon_on_crash || old.andon_on_reject != new.andon_on_reject {
        changes.push("andon triggers changed".to_string());
    }
    if !bundle_changed && old.env != new.env {
        changes.push("env changed".to_string());
    }
    if old.verify_card != new.verify_card || old.verify_expect != new.verify_expect {
        changes.push("verify contract changed".to_string());
    }
    if changes.is_empty() {
        changes.push("spec updated".to_string());
    }
    changes
}

fn user_ro_paths(spec: &NodeSpec) -> Vec<PathBuf> {
    spec.ro_paths
        .iter()
        .filter(|p| spec.bundle_dir.as_ref() != Some(*p))
        .cloned()
        .collect()
}

fn short_hash(hex: &str) -> &str {
    &hex[..hex.len().min(12)]
}

fn sandbox_str(s: SandboxMode) -> &'static str {
    match s {
        SandboxMode::Landlock => "landlock",
        SandboxMode::Off => "off",
    }
}

fn seccomp_str(s: SeccompMode) -> &'static str {
    match s {
        SeccompMode::Baseline => "baseline",
        SeccompMode::Pure => "pure",
        SeccompMode::Off => "off",
    }
}

fn fmt_pulls(p: &PullPolicy) -> String {
    match p {
        PullPolicy::Any => "any".to_string(),
        PullPolicy::AllowList(v) if v.is_empty() => "none".to_string(),
        PullPolicy::AllowList(v) => v.join(","),
    }
}

fn fmt_wip(w: Option<usize>) -> String {
    match w {
        Some(n) => n.to_string(),
        None => "unlimited".to_string(),
    }
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "unlimited".to_string(),
    }
}

fn fmt_wire(w: &Wire) -> String {
    if w.after_time > 0 {
        format!(
            "{}.{} -> {}.{} after {}",
            w.from_node, w.from_port, w.to_node, w.to_port, w.after_time
        )
    } else {
        format!(
            "{}.{} -> {}.{}",
            w.from_node, w.from_port, w.to_node, w.to_port
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_detects_plain_language_permission_escalations_and_unchanged_nodes() {
        let old = Canvas::parse(
            r#"
canvas: work
max_pinned: 2

node: safe-a
cmd: /bin/true
state_dir: /tmp/a
memory_max: 64M

node: safe-b
cmd: /bin/true
seccomp: pure
"#,
        )
        .unwrap();

        let next = Canvas::parse(
            r#"
canvas: work
max_pinned: 3

node: safe-a
cmd: /bin/true
state_dir: /tmp/a
memory_max: 64M

node: safe-b
cmd: /bin/true
seccomp: baseline
allow_tcp: true
rw_path: /tmp/host-docs

node: net-bot
cmd: /bin/true
allow_tcp: true
pulls: any
"#,
        )
        .unwrap();

        let d = diff_canvases(&old, &next);
        assert!(d.has_changes());
        assert_eq!(d.added_count(), 1);
        assert_eq!(d.updated_count(), 1);
        assert_eq!(d.removed_count(), 0);
        assert_eq!(d.unchanged_count(), 1);
        assert_eq!(d.max_risk(), RiskLevel::High);

        let cards = d.format_cards();
        assert!(cards.contains("diff: changes_detected"), "{cards}");
        assert!(cards.contains("risk_level: high"), "{cards}");
        assert!(cards.contains("wip_limit: 2 -> 3"), "{cards}");
        assert!(cards.contains("unchanged_nodes: safe-a"), "{cards}");
        assert!(cards.contains("[HIGH] grants internet / TCP network access"), "{cards}");
        assert!(
            cards.contains("[HIGH] grants write access to host path '/tmp/host-docs'"),
            "{cards}"
        );
        assert!(
            cards.contains("[HIGH] grants unrestricted access to call ANY tool"),
            "{cards}"
        );
        assert!(
            cards.contains("[WARN] relaxes syscall filter (pure -> baseline"),
            "{cards}"
        );
    }

    #[test]
    fn identical_canvases_report_no_changes_and_zero_risk() {
        let c = Canvas::parse("node: a\ncmd: /bin/true\nstate_dir: /tmp/a\n").unwrap();
        let d = diff_canvases(&c, &c);
        assert!(!d.has_changes());
        assert_eq!(d.max_risk(), RiskLevel::None);
        assert_eq!(d.escalation_count(), 0);
        let cards = d.format_cards();
        assert!(cards.contains("diff: no_changes"), "{cards}");
        assert!(cards.contains("risk_level: none"), "{cards}");
    }
}
