//! Declarative Canvas graph definition, card-based parser, and static DAG validation.
//!
//! A Canvas file lists an optional Canvas header card (`canvas:` / `max_pinned:`)
//! followed by blank-line-separated node cards:
//!
//! ```text
//! canvas: default
//! max_pinned: 2
//!
//! node: store
//! cmd: ./demo_node stateful-service
//! state_dir: /tmp/taut-store
//! pulls: none
//! memory_max: 64M
//! pids_max: 16
//! cpu_max: 50%
//! cooldown_ms: 500
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::bundle;
use crate::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    /// Enforce Linux Landlock confinement (no hidden writes, TCP denied unless opted in, IPC scoped).
    #[default]
    Landlock,
    /// Explicitly disable Landlock confinement.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeccompMode {
    /// Enforce static Linux `seccomp-bpf` baseline filter blocking high-risk kernel syscalls.
    #[default]
    Baseline,
    /// Stricter filter for Pure Taut-native components: baseline + no fork/clone, no new sockets,
    /// and no filesystem mutation syscalls.
    Pure,
    /// Explicitly disable seccomp-bpf syscall filtering.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortType {
    /// Unconstrained value (default when no `:type` annotation is provided).
    #[default]
    Any,
    Str,
    Int,
    Float,
    Bool,
    Json,
}

impl PortType {
    pub fn parse(s: &str) -> Result<Self, ParseError> {
        match s.trim() {
            "any" => Ok(PortType::Any),
            "str" | "string" => Ok(PortType::Str),
            "int" | "i64" => Ok(PortType::Int),
            "float" | "f64" => Ok(PortType::Float),
            "bool" => Ok(PortType::Bool),
            "json" => Ok(PortType::Json),
            other => Err(ParseError {
                message: format!(
                    "unknown port type '{other}' (expected any, str, int, float, bool, or json)"
                ),
            }),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PortType::Any => "any",
            PortType::Str => "str",
            PortType::Int => "int",
            PortType::Float => "float",
            PortType::Bool => "bool",
            PortType::Json => "json",
        }
    }

    pub fn is_wire_compatible(from: PortType, to: PortType) -> bool {
        from == PortType::Any || to == PortType::Any || from == to
    }

    pub fn validate_value(&self, val: &str) -> Result<(), String> {
        match self {
            PortType::Any | PortType::Str => Ok(()),
            PortType::Int => val
                .trim()
                .parse::<i64>()
                .map(|_| ())
                .map_err(|_| format!("expected int, got '{val}'")),
            PortType::Float => val
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|_| ())
                .ok_or_else(|| format!("expected finite float, got '{val}'")),
            PortType::Bool => match val.trim() {
                "true" | "false" => Ok(()),
                _ => Err(format!("expected bool ('true' or 'false'), got '{val}'")),
            },
            PortType::Json => json::parse(val.trim())
                .map(|_| ())
                .map_err(|e| format!("expected valid json, got '{val}' ({e})")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullPolicy {
    /// Explicit capability whitelist (empty = `pulls: none`, the secure default-deny policy).
    AllowList(Vec<String>),
    /// Explicitly opt-in unconstrained runtime pulls (`pulls: any`).
    Any,
}

impl Default for PullPolicy {
    fn default() -> Self {
        PullPolicy::AllowList(Vec::new())
    }
}

impl PullPolicy {
    pub fn allows(&self, target: &str) -> bool {
        match self {
            PullPolicy::Any => true,
            PullPolicy::AllowList(list) => list.iter().any(|t| t == target),
        }
    }

    pub fn allow_list(&self) -> Option<&[String]> {
        match self {
            PullPolicy::AllowList(list) => Some(list.as_slice()),
            PullPolicy::Any => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceLimits {
    /// Maximum memory in bytes (`memory.max`).
    pub memory_max: Option<u64>,
    /// Maximum number of processes/threads (`pids.max`).
    pub pids_max: Option<u64>,
    /// CPU quota and period in microseconds (`cpu.max`: `(quota_us, period_us)`).
    pub cpu_max: Option<(u64, u64)>,
}

impl ResourceLimits {
    pub fn is_empty(&self) -> bool {
        self.memory_max.is_none() && self.pids_max.is_none() && self.cpu_max.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wire {
    pub from_node: String,
    pub from_port: String,
    pub to_node: String,
    pub to_port: String,
    /// Optional Lingua Franca logical delay (`after <dt>`). `0` = instantaneous (zero-delay).
    pub after_time: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSpec {
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub pinned: bool,
    pub cooldown: Duration,
    /// Explicit local-state directory granted to this component (`TAUT_STATE_DIR`).
    pub state_dir: Option<PathBuf>,
    /// Relative paths or directory/file names skipped during snapshots and preserved across restores
    /// (e.g. `target`, `node_modules`, `.git`).
    pub snapshot_exclude: Vec<String>,
    /// Additional explicit read-only paths granted under Landlock.
    pub ro_paths: Vec<PathBuf>,
    /// Additional explicit read-write paths granted under Landlock.
    pub rw_paths: Vec<PathBuf>,
    /// Additional explicit read+execute paths granted under Landlock (e.g. `.venv`, `node_modules/.bin`, `~/.nvm/...`).
    pub exec_paths: Vec<PathBuf>,
    /// Whether Landlock allows unrestricted TCP bind/connect (false = deny TCP except declared port rules).
    pub allow_tcp: bool,
    /// Specific TCP ports allowed for `bind(2)` under Landlock ABI >= 4 while other ports stay blocked.
    pub tcp_bind: Vec<u16>,
    /// Specific TCP ports allowed for `connect(2)` under Landlock ABI >= 4 while other ports stay blocked.
    pub tcp_connect: Vec<u16>,
    pub sandbox: SandboxMode,
    /// Linux seccomp-bpf syscall filter mode (`baseline` by default).
    pub seccomp: SeccompMode,
    /// Optional pinned lowercase 64-char SHA-256 hex digest of the executable verified before `exec`.
    pub sha256: Option<String>,
    /// Optional content-addressed Taut bundle directory (`bundle:` field).
    pub bundle_dir: Option<PathBuf>,
    /// Optional pinned root Merkle SHA-256 of the Taut bundle verified before `exec`.
    pub bundle_sha256: Option<String>,
    /// Capability pull policy (default-deny `AllowList([])` unless targets or `any` are declared).
    pub pulls: PullPolicy,
    /// Automatically pull the Canvas Andon cord if this node crashes unexpectedly.
    pub andon_on_crash: bool,
    /// Automatically pull the Canvas Andon cord if this node triggers a PullRejected violation.
    pub andon_on_reject: bool,
    /// Optional cgroup v2 resource limits (`memory.max`, `pids.max`, `cpu.max`).
    pub limits: ResourceLimits,
    /// Declared Reactor input ports (`in: a, b` or typed `in: a:int, b:str`).
    pub in_ports: Vec<String>,
    /// Declared Reactor output ports (`out: y` or typed `out: sum:int, detail:str`).
    pub out_ports: Vec<String>,
    /// Optional declared contract types for input ports (missing = `PortType::Any`).
    pub in_port_types: BTreeMap<String, PortType>,
    /// Optional declared contract types for output ports (missing = `PortType::Any`).
    pub out_port_types: BTreeMap<String, PortType>,
    /// Optional smoke-test request card sent by `taut verify` over `SOCK_SEQPACKET`.
    pub verify_card: Option<String>,
    /// Optional expected substring in the `verify_card` reply.
    pub verify_expect: Option<String>,
}

impl NodeSpec {
    pub fn new(name: impl Into<String>, program: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            pinned: false,
            cooldown: Duration::ZERO,
            state_dir: None,
            snapshot_exclude: Vec::new(),
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
            exec_paths: Vec::new(),
            allow_tcp: false,
            tcp_bind: Vec::new(),
            tcp_connect: Vec::new(),
            sandbox: SandboxMode::Landlock,
            seccomp: SeccompMode::Baseline,
            sha256: None,
            bundle_dir: None,
            bundle_sha256: None,
            pulls: PullPolicy::default(),
            andon_on_crash: false,
            andon_on_reject: false,
            limits: ResourceLimits::default(),
            in_ports: Vec::new(),
            out_ports: Vec::new(),
            in_port_types: BTreeMap::new(),
            out_port_types: BTreeMap::new(),
            verify_card: None,
            verify_expect: None,
        }
    }

    pub fn in_port_type(&self, port: &str) -> PortType {
        self.in_port_types.get(port).copied().unwrap_or(PortType::Any)
    }

    pub fn out_port_type(&self, port: &str) -> PortType {
        self.out_port_types.get(port).copied().unwrap_or(PortType::Any)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Canvas {
    pub nodes: BTreeMap<String, NodeSpec>,
    /// Optional Kanban WIP limit on simultaneously pinned root nodes.
    pub max_pinned: Option<usize>,
    /// Directed Reactor port-to-port dataflow wires (`from.port -> to.port [after N]`).
    pub wires: Vec<Wire>,
    /// Canonical paths of `.canvas` files pulled in via `include:` directives.
    pub included_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "canvas parse error: {}", self.message)
    }
}

impl std::error::Error for ParseError {}

impl Canvas {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_node(&mut self, spec: NodeSpec) -> &mut Self {
        self.nodes.insert(spec.name.clone(), spec);
        self
    }

    /// Validate declared `pulls` edges (no missing targets, no static cycles), check `max_pinned`,
    /// and return Reactor-style topological levels (`leaf = 0`, `node = 1 + max(level(dep))`).
    pub fn validate(&self) -> Result<BTreeMap<String, usize>, ParseError> {
        if let Some(limit) = self.max_pinned {
            let pinned_count = self.nodes.values().filter(|n| n.pinned).count();
            if pinned_count > limit {
                return Err(ParseError {
                    message: format!(
                        "pinned roots ({pinned_count}) exceed canvas max_pinned ({limit})"
                    ),
                });
            }
        }
        for (name, spec) in &self.nodes {
            if let Some(targets) = spec.pulls.allow_list() {
                for target in targets {
                    if !self.nodes.contains_key(target) {
                        return Err(ParseError {
                            message: format!(
                                "node '{name}' declares pull of unknown node '{target}'"
                            ),
                        });
                    }
                    if target == name {
                        return Err(ParseError {
                            message: format!("static pull cycle detected: {name} -> {name}"),
                        });
                    }
                }
            }
        }

        let mut levels: BTreeMap<String, usize> = BTreeMap::new();
        let mut visiting: Vec<String> = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();

        for name in self.nodes.keys() {
            if !visited.contains(name) {
                dfs_level(name, &self.nodes, &mut visiting, &mut visited, &mut levels)?;
            }
        }

        // Validate Reactor port wires and zero-delay causality DAG.
        self.reactor_levels()?;

        Ok(levels)
    }

    /// Validate all Reactor `wires` (ports exist, no zero-delay causality cycles) and compute
    /// Lingua Franca reaction levels (`source = 0`, `downstream = 1 + max(upstream)` for zero-delay wires).
    /// Delayed wires (`after_time > 0`) advance logical time and are permitted to form feedback loops.
    pub fn reactor_levels(&self) -> Result<BTreeMap<String, usize>, ParseError> {
        // Build reverse adjacency (to_node -> zero-delay upstream nodes) while validating ports.
        let mut upstream: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in self.nodes.keys() {
            upstream.insert(name.clone(), Vec::new());
        }

        for w in &self.wires {
            let from_spec = self.nodes.get(&w.from_node).ok_or_else(|| ParseError {
                message: format!("wire references unknown source node '{}'", w.from_node),
            })?;
            let to_spec = self.nodes.get(&w.to_node).ok_or_else(|| ParseError {
                message: format!("wire references unknown target node '{}'", w.to_node),
            })?;
            if !from_spec.out_ports.iter().any(|p| p == &w.from_port) {
                return Err(ParseError {
                    message: format!(
                        "wire references undeclared output port '{}.{}'",
                        w.from_node, w.from_port
                    ),
                });
            }
            if !to_spec.in_ports.iter().any(|p| p == &w.to_port) {
                return Err(ParseError {
                    message: format!(
                        "wire references undeclared input port '{}.{}'",
                        w.to_node, w.to_port
                    ),
                });
            }
            let from_ty = from_spec.out_port_type(&w.from_port);
            let to_ty = to_spec.in_port_type(&w.to_port);
            if !PortType::is_wire_compatible(from_ty, to_ty) {
                return Err(ParseError {
                    message: format!(
                        "wire type mismatch: {}.{} ({}) -> {}.{} ({})",
                        w.from_node,
                        w.from_port,
                        from_ty.as_str(),
                        w.to_node,
                        w.to_port,
                        to_ty.as_str()
                    ),
                });
            }
            if w.after_time == 0 {
                if w.from_node == w.to_node {
                    return Err(ParseError {
                        message: format!(
                            "zero-delay reactor causality cycle: {} -> {} (add 'after <dt>')",
                            w.from_node, w.to_node
                        ),
                    });
                }
                upstream
                    .entry(w.to_node.clone())
                    .or_default()
                    .push(w.from_node.clone());
            }
        }

        let mut levels: BTreeMap<String, usize> = BTreeMap::new();
        let mut visiting: Vec<String> = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();

        for name in self.nodes.keys() {
            if !visited.contains(name) {
                dfs_reactor_level(name, &upstream, &mut visiting, &mut visited, &mut levels)?;
            }
        }
        Ok(levels)
    }

    /// Parse and statically validate a declarative Canvas string consisting of blank-line-separated cards.
    ///
    /// Note: Canvases containing `include:` directives must be loaded via [`Canvas::from_file`].
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let parsed = parse_single_file(input, None)?;
        if !parsed.includes.is_empty() {
            return Err(ParseError {
                message: "canvas 'include:' requires loading from a file path (use Canvas::from_file)"
                    .to_string(),
            });
        }
        let mut canvas = Self::new();
        if parsed.explicit_max_pinned {
            canvas.max_pinned = parsed.max_pinned;
        }
        canvas.wires = parsed.wires;
        for spec in parsed.nodes {
            if canvas.nodes.contains_key(&spec.name) {
                return Err(ParseError {
                    message: format!("duplicate node '{}'", spec.name),
                });
            }
            canvas.nodes.insert(spec.name.clone(), spec);
        }
        canvas.validate()?;
        Ok(canvas)
    }

    /// Load, compose (`include:`), and statically validate a declarative `.canvas` file from disk.
    ///
    /// Relative `include:` paths resolve relative to the directory of the file containing the directive
    /// (with `~/` expanded via `$HOME`). Include cycles are rejected statically, diamond includes are
    /// loaded once idempotently, and duplicate node names across distinct files are rejected.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ParseError> {
        let mut canvas = Self::new();
        let mut active_stack = Vec::new();
        let mut visited = BTreeSet::new();
        parse_file_recursive(path.as_ref(), true, &mut active_stack, &mut visited, &mut canvas)?;
        canvas.validate()?;
        Ok(canvas)
    }
}

struct ParsedCanvasFile {
    max_pinned: Option<usize>,
    explicit_max_pinned: bool,
    includes: Vec<String>,
    wires: Vec<Wire>,
    nodes: Vec<NodeSpec>,
}

fn parse_file_recursive(
    path: &Path,
    is_root: bool,
    active_stack: &mut Vec<PathBuf>,
    visited: &mut BTreeSet<PathBuf>,
    canvas: &mut Canvas,
) -> Result<(), ParseError> {
    let canonical = fs::canonicalize(path).map_err(|e| ParseError {
        message: format!("failed to open canvas '{}': {e}", path.display()),
    })?;
    if let Some(pos) = active_stack.iter().position(|p| p == &canonical) {
        let mut chain: Vec<String> = active_stack[pos..]
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        chain.push(canonical.display().to_string());
        return Err(ParseError {
            message: format!("canvas include cycle detected: {}", chain.join(" -> ")),
        });
    }
    if visited.contains(&canonical) {
        return Ok(());
    }

    let src = fs::read_to_string(&canonical).map_err(|e| ParseError {
        message: format!("failed to read canvas '{}': {e}", canonical.display()),
    })?;
    let base_dir = canonical.parent().unwrap_or_else(|| Path::new("."));

    active_stack.push(canonical.clone());
    let parsed = parse_single_file(&src, Some(&canonical))?;

    // Resolve included kits first so root `max_pinned` overrides inherited defaults cleanly.
    for inc_raw in &parsed.includes {
        let inc_path = resolve_include_path(inc_raw, base_dir)?;
        parse_file_recursive(&inc_path, false, active_stack, visited, canvas)?;
    }

    if parsed.explicit_max_pinned && (is_root || canvas.max_pinned.is_none()) {
        canvas.max_pinned = parsed.max_pinned;
    }
    canvas.wires.extend(parsed.wires);
    for spec in parsed.nodes {
        if canvas.nodes.contains_key(&spec.name) {
            active_stack.pop();
            return Err(ParseError {
                message: format!(
                    "duplicate node '{}' (conflict in '{}')",
                    spec.name,
                    canonical.display()
                ),
            });
        }
        canvas.nodes.insert(spec.name.clone(), spec);
    }

    active_stack.pop();
    visited.insert(canonical.clone());
    if !is_root {
        canvas.included_files.push(canonical);
    }
    Ok(())
}

fn resolve_include_path(raw: &str, base_dir: &Path) -> Result<PathBuf, ParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ParseError {
            message: "empty 'include' field".to_string(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = std::env::var_os("HOME").ok_or_else(|| ParseError {
            message: format!("cannot expand '~/' in include '{trimmed}': HOME is not set"),
        })?;
        return Ok(PathBuf::from(home).join(rest));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(base_dir.join(p))
    }
}

fn parse_single_file(input: &str, source_file: Option<&Path>) -> Result<ParsedCanvasFile, ParseError> {
    let mut out = ParsedCanvasFile {
        max_pinned: None,
        explicit_max_pinned: false,
        includes: Vec::new(),
        wires: Vec::new(),
        nodes: Vec::new(),
    };
    let mut current_lines: Vec<&str> = Vec::new();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !current_lines.is_empty() {
                apply_card(&mut out, &current_lines, source_file)?;
                current_lines.clear();
            }
        } else {
            current_lines.push(line);
        }
    }

    if !current_lines.is_empty() {
        apply_card(&mut out, &current_lines, source_file)?;
    }

    Ok(out)
}

fn apply_card(
    out: &mut ParsedCanvasFile,
    lines: &[&str],
    source_file: Option<&Path>,
) -> Result<(), ParseError> {
    let is_canvas_card = lines.iter().any(|l| {
        l.starts_with("canvas:")
            || l.starts_with("max_pinned:")
            || l.starts_with("wire:")
            || l.starts_with("include:")
    }) && !lines.iter().any(|l| l.starts_with("node:"));

    if is_canvas_card {
        for line in lines {
            let (key, val) = line.split_once(':').ok_or_else(|| ParseError {
                message: format!("expected 'key: value', got '{line}'"),
            })?;
            match key.trim() {
                "canvas" => {}
                "max_pinned" => {
                    let v = val.trim();
                    if v == "unlimited" {
                        out.max_pinned = None;
                    } else {
                        let n: usize = v.parse().map_err(|_| ParseError {
                            message: format!("invalid integer for max_pinned: '{v}'"),
                        })?;
                        out.max_pinned = Some(n);
                    }
                    out.explicit_max_pinned = true;
                }
                "include" => {
                    let v = val.trim();
                    if v.is_empty() {
                        return Err(ParseError {
                            message: "empty 'include' field".to_string(),
                        });
                    }
                    out.includes.push(v.to_string());
                }
                "wire" => {
                    out.wires.push(parse_wire(val.trim())?);
                }
                other => {
                    return Err(ParseError {
                        message: format!("unknown canvas field '{other}'"),
                    });
                }
            }
        }
        return Ok(());
    }

    let spec = parse_card(lines, source_file)?;
    if out.nodes.iter().any(|n| n.name == spec.name) {
        return Err(ParseError {
            message: format!("duplicate node '{}'", spec.name),
        });
    }
    out.nodes.push(spec);
    Ok(())
}

/// Resolve a sibling Taut helper binary (such as `taut_shim`) next to the current executable,
/// falling back to `PATH`. Supports `cargo test` (`target/<profile>/deps/`) automatically.
pub fn resolve_sibling_binary(name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let direct = dir.join(name);
        if direct.is_file() {
            return Some(fs::canonicalize(&direct).unwrap_or(direct));
        }
        if dir.file_name().and_then(|s| s.to_str()) == Some("deps")
            && let Some(parent) = dir.parent()
        {
            let up = parent.join(name);
            if up.is_file() {
                return Some(fs::canonicalize(&up).unwrap_or(up));
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }
    None
}

fn resolve_taut_shim_program() -> String {
    resolve_sibling_binary("taut_shim")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "taut_shim".to_string())
}

fn dfs_reactor_level(
    node: &str,
    upstream: &BTreeMap<String, Vec<String>>,
    visiting: &mut Vec<String>,
    visited: &mut BTreeSet<String>,
    levels: &mut BTreeMap<String, usize>,
) -> Result<usize, ParseError> {
    if let Some(pos) = visiting.iter().position(|n| n == node) {
        let mut cycle: Vec<&str> = visiting[pos..].iter().map(String::as_str).collect();
        cycle.push(node);
        return Err(ParseError {
            message: format!(
                "zero-delay reactor causality cycle: {} (add 'after <dt>')",
                cycle.join(" <- ")
            ),
        });
    }
    if let Some(&lvl) = levels.get(node) {
        return Ok(lvl);
    }

    visiting.push(node.to_string());
    let mut max_up: Option<usize> = None;
    if let Some(ups) = upstream.get(node) {
        for u in ups {
            let ul = dfs_reactor_level(u, upstream, visiting, visited, levels)?;
            max_up = Some(max_up.map_or(ul, |cur| cur.max(ul)));
        }
    }
    visiting.pop();
    visited.insert(node.to_string());

    let my_level = match max_up {
        None => 0,
        Some(u) => u + 1,
    };
    levels.insert(node.to_string(), my_level);
    Ok(my_level)
}

fn parse_wire(val: &str) -> Result<Wire, ParseError> {
    let (lhs, rhs_full) = val.split_once("->").ok_or_else(|| ParseError {
        message: format!("expected 'from.port -> to.port [after N]', got '{val}'"),
    })?;
    let (from_node, from_port) = lhs.trim().split_once('.').ok_or_else(|| ParseError {
        message: format!("expected 'node.port' on left of '->', got '{}'", lhs.trim()),
    })?;

    let (rhs_endpoint, after_time) = if let Some((ep, delay_str)) = rhs_full.split_once(" after ") {
        let dt: u64 = delay_str.trim().parse().map_err(|_| ParseError {
            message: format!("invalid integer after 'after': '{}'", delay_str.trim()),
        })?;
        (ep.trim(), dt)
    } else {
        (rhs_full.trim(), 0u64)
    };

    let (to_node, to_port) = rhs_endpoint.split_once('.').ok_or_else(|| ParseError {
        message: format!("expected 'node.port' on right of '->', got '{rhs_endpoint}'"),
    })?;

    Ok(Wire {
        from_node: from_node.trim().to_string(),
        from_port: from_port.trim().to_string(),
        to_node: to_node.trim().to_string(),
        to_port: to_port.trim().to_string(),
        after_time,
    })
}

fn dfs_level(
    node: &str,
    nodes: &BTreeMap<String, NodeSpec>,
    visiting: &mut Vec<String>,
    visited: &mut BTreeSet<String>,
    levels: &mut BTreeMap<String, usize>,
) -> Result<usize, ParseError> {
    if let Some(pos) = visiting.iter().position(|n| n == node) {
        let mut cycle: Vec<&str> = visiting[pos..].iter().map(String::as_str).collect();
        cycle.push(node);
        return Err(ParseError {
            message: format!("static pull cycle detected: {}", cycle.join(" -> ")),
        });
    }
    if let Some(&lvl) = levels.get(node) {
        return Ok(lvl);
    }

    visiting.push(node.to_string());
    let mut max_dep: Option<usize> = None;
    if let Some(spec) = nodes.get(node)
        && let Some(deps) = spec.pulls.allow_list()
    {
        for dep in deps {
            let dep_lvl = dfs_level(dep, nodes, visiting, visited, levels)?;
            max_dep = Some(max_dep.map_or(dep_lvl, |cur| cur.max(dep_lvl)));
        }
    }
    visiting.pop();
    visited.insert(node.to_string());

    let my_level = match max_dep {
        None => 0,
        Some(d) => d + 1,
    };
    levels.insert(node.to_string(), my_level);
    Ok(my_level)
}

fn parse_card(lines: &[&str], source_file: Option<&Path>) -> Result<NodeSpec, ParseError> {
    let mut name: Option<String> = None;
    let mut program: Option<String> = None;
    let mut has_cmd = false;
    let mut has_exec = false;
    let mut args: Vec<String> = Vec::new();
    let mut explicit_args = false;
    let mut env: Vec<(String, String)> = Vec::new();
    let mut pinned = false;
    let mut cooldown_ms: u64 = 0;
    let mut state_dir: Option<PathBuf> = None;
    let mut snapshot_exclude: Vec<String> = Vec::new();
    let mut ro_paths: Vec<PathBuf> = Vec::new();
    let mut rw_paths: Vec<PathBuf> = Vec::new();
    let mut exec_paths: Vec<PathBuf> = Vec::new();
    let mut allow_tcp = false;
    let mut tcp_bind: Vec<u16> = Vec::new();
    let mut tcp_connect: Vec<u16> = Vec::new();
    let mut sandbox = SandboxMode::Landlock;
    let mut seccomp = SeccompMode::Baseline;
    let mut sha256: Option<String> = None;
    let mut bundle_spec: Option<String> = None;
    let mut pulls = PullPolicy::default();
    let mut andon_on_crash = false;
    let mut andon_on_reject = false;
    let mut limits = ResourceLimits::default();
    let mut in_ports: Vec<String> = Vec::new();
    let mut out_ports: Vec<String> = Vec::new();
    let mut in_port_types: BTreeMap<String, PortType> = BTreeMap::new();
    let mut out_port_types: BTreeMap<String, PortType> = BTreeMap::new();
    let mut verify_card: Option<String> = None;
    let mut verify_expect: Option<String> = None;

    for line in lines {
        let (key, val) = line.split_once(':').ok_or_else(|| ParseError {
            message: format!("expected 'key: value', got '{line}'"),
        })?;
        let key = key.trim();
        let val = val.trim();

        match key {
            "node" => {
                if val.is_empty() || val.contains(char::is_whitespace) {
                    return Err(ParseError {
                        message: format!("invalid node name '{val}'"),
                    });
                }
                name = Some(val.to_string());
            }
            "cmd" => {
                let mut parts = split_cmd_args(val)?.into_iter();
                let mut prog = parts.next().ok_or_else(|| ParseError {
                    message: "empty 'cmd' field".to_string(),
                })?;
                if prog == "taut_shim" {
                    prog = resolve_taut_shim_program();
                }
                program = Some(prog);
                args = parts.collect();
                explicit_args = true;
                has_cmd = true;
            }
            "exec" => {
                let parts = split_cmd_args(val)?;
                if parts.is_empty() {
                    return Err(ParseError {
                        message: "empty 'exec' field".to_string(),
                    });
                }
                program = Some(resolve_taut_shim_program());
                let mut shim_args = Vec::with_capacity(parts.len() + 2);
                shim_args.push("exec".to_string());
                shim_args.push("--".to_string());
                shim_args.extend(parts);
                args = shim_args;
                explicit_args = true;
                has_exec = true;
            }
            "args" => {
                args = split_cmd_args(val)?;
                explicit_args = true;
            }
            "bundle" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'bundle' field".to_string(),
                    });
                }
                bundle_spec = Some(val.to_string());
            }
            "pinned" => {
                pinned = parse_bool("pinned", val)?;
            }
            "cooldown_ms" => {
                cooldown_ms = val.parse::<u64>().map_err(|_| ParseError {
                    message: format!("invalid integer for cooldown_ms: '{val}'"),
                })?;
            }
            "env" => {
                let (k, v) = val.split_once('=').ok_or_else(|| ParseError {
                    message: format!("expected 'KEY=VALUE' in env, got '{val}'"),
                })?;
                env.push((k.trim().to_string(), v.to_string()));
            }
            "state_dir" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'state_dir' field".to_string(),
                    });
                }
                state_dir = Some(expand_tilde_path(val)?);
            }
            "snapshot_exclude" => {
                for tok in val.split(|c: char| c == ',' || c.is_whitespace()) {
                    let t = tok.trim().trim_end_matches('/');
                    if t.is_empty() {
                        continue;
                    }
                    if t.starts_with('/')
                        || t.contains('\\')
                        || t.split('/').any(|p| p.is_empty() || p == "." || p == "..")
                    {
                        return Err(ParseError {
                            message: format!(
                                "invalid snapshot_exclude pattern '{t}' (must be a clean relative path or name)"
                            ),
                        });
                    }
                    if !snapshot_exclude.iter().any(|x| x == t) {
                        snapshot_exclude.push(t.to_string());
                    }
                }
            }
            "ro_path" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'ro_path' field".to_string(),
                    });
                }
                ro_paths.push(expand_tilde_path(val)?);
            }
            "rw_path" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'rw_path' field".to_string(),
                    });
                }
                rw_paths.push(expand_tilde_path(val)?);
            }
            "exec_path" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'exec_path' field".to_string(),
                    });
                }
                exec_paths.push(expand_tilde_path(val)?);
            }
            "allow_tcp" => {
                allow_tcp = parse_bool("allow_tcp", val)?;
            }
            "tcp_bind" => {
                parse_tcp_ports("tcp_bind", val, &mut tcp_bind)?;
            }
            "tcp_connect" => {
                parse_tcp_ports("tcp_connect", val, &mut tcp_connect)?;
            }
            "sandbox" => {
                sandbox = match val {
                    "landlock" => SandboxMode::Landlock,
                    "off" => SandboxMode::Off,
                    other => {
                        return Err(ParseError {
                            message: format!(
                                "invalid sandbox mode '{other}' (expected 'landlock' or 'off')"
                            ),
                        });
                    }
                };
            }
            "seccomp" => {
                seccomp = match val {
                    "baseline" => SeccompMode::Baseline,
                    "pure" => SeccompMode::Pure,
                    "off" => SeccompMode::Off,
                    other => {
                        return Err(ParseError {
                            message: format!(
                                "invalid seccomp mode '{other}' (expected 'baseline', 'pure', or 'off')"
                            ),
                        });
                    }
                };
            }
            "sha256" => {
                let norm = val.to_ascii_lowercase();
                if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ParseError {
                        message: format!(
                            "invalid sha256 digest '{val}' (expected 64 hexadecimal characters)"
                        ),
                    });
                }
                sha256 = Some(norm);
            }
            "pulls" => {
                if val == "any" {
                    pulls = PullPolicy::Any;
                } else {
                    let mut list = match pulls {
                        PullPolicy::AllowList(v) => v,
                        PullPolicy::Any => Vec::new(),
                    };
                    if val != "none" && !val.is_empty() {
                        for tok in val.split(|c: char| c == ',' || c.is_whitespace()) {
                            let t = tok.trim();
                            if !t.is_empty() && !list.iter().any(|x| x == t) {
                                list.push(t.to_string());
                            }
                        }
                    }
                    pulls = PullPolicy::AllowList(list);
                }
            }
            "andon_on_crash" => {
                andon_on_crash = parse_bool("andon_on_crash", val)?;
            }
            "andon_on_reject" => {
                andon_on_reject = parse_bool("andon_on_reject", val)?;
            }
            "memory_max" => {
                limits.memory_max = Some(parse_byte_size(val)?);
            }
            "pids_max" => {
                let n: u64 = val.parse().map_err(|_| ParseError {
                    message: format!("invalid integer for pids_max: '{val}'"),
                })?;
                if n == 0 {
                    return Err(ParseError {
                        message: "pids_max must be >= 1".to_string(),
                    });
                }
                limits.pids_max = Some(n);
            }
            "cpu_max" => {
                limits.cpu_max = Some(parse_cpu_max(val)?);
            }
            "in" => {
                for tok in val.split(|c: char| c == ',' || c.is_whitespace()) {
                    let t = tok.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let (port_name, ptype) = parse_typed_port(t)?;
                    if !in_ports.iter().any(|p| p == port_name) {
                        in_ports.push(port_name.to_string());
                    }
                    if ptype != PortType::Any {
                        in_port_types.insert(port_name.to_string(), ptype);
                    }
                }
            }
            "out" => {
                for tok in val.split(|c: char| c == ',' || c.is_whitespace()) {
                    let t = tok.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let (port_name, ptype) = parse_typed_port(t)?;
                    if !out_ports.iter().any(|p| p == port_name) {
                        out_ports.push(port_name.to_string());
                    }
                    if ptype != PortType::Any {
                        out_port_types.insert(port_name.to_string(), ptype);
                    }
                }
            }
            "verify_card" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'verify_card' field".to_string(),
                    });
                }
                verify_card = Some(val.to_string());
            }
            "verify_expect" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'verify_expect' field".to_string(),
                    });
                }
                verify_expect = Some(val.to_string());
            }
            other => {
                return Err(ParseError {
                    message: format!("unknown field '{other}'"),
                });
            }
        }
    }

    let name = name.ok_or_else(|| ParseError {
        message: "card missing required 'node' field".to_string(),
    })?;

    if has_cmd && has_exec {
        return Err(ParseError {
            message: format!("node '{name}' cannot specify both 'cmd' and 'exec'"),
        });
    }

    let mut bundle_dir: Option<PathBuf> = None;
    let mut bundle_sha256: Option<String> = None;

    if let Some(ref bspec) = bundle_spec {
        if has_cmd || has_exec || program.is_some() {
            return Err(ParseError {
                message: format!(
                    "node '{name}' cannot combine 'bundle' with 'cmd' or 'exec'"
                ),
            });
        }
        let resolved_spec: String = if !bspec.starts_with("sha256:")
            && !Path::new(bspec).is_absolute()
            && let Some(src_dir) = source_file.and_then(|p| p.parent())
            && src_dir.join(bspec).is_dir()
        {
            src_dir.join(bspec).to_string_lossy().into_owned()
        } else {
            bspec.clone()
        };
        let (dir, expected_sha) =
            bundle::resolve_bundle_ref(&resolved_spec, None).map_err(|e| ParseError {
                message: format!("node '{name}' bundle error: {e}"),
            })?;
        let manifest = bundle::load_bundle_manifest(&dir).map_err(|e| ParseError {
            message: format!("node '{name}' bundle manifest error: {e}"),
        })?;
        let entry_path = dir.join(&manifest.entry);
        program = Some(entry_path.to_string_lossy().into_owned());
        if sha256.is_none() {
            sha256 = Some(manifest.entry_sha256.clone());
        }
        if !explicit_args
            && let Some(ref m_args) = manifest.args
        {
            args = split_cmd_args(m_args)?;
        }
        if verify_card.is_none() {
            verify_card = manifest.verify_card.clone();
        }
        if verify_expect.is_none() && verify_card.is_some() {
            verify_expect = manifest.verify_expect.clone();
        }
        if limits.memory_max.is_none()
            && let Some(ref mem) = manifest.memory_max
        {
            limits.memory_max = Some(parse_byte_size(mem)?);
        }
        if limits.pids_max.is_none()
            && let Some(ref p) = manifest.pids_max
        {
            let n: u64 = p.parse().map_err(|_| ParseError {
                message: format!("invalid bundle pids_max '{p}'"),
            })?;
            limits.pids_max = Some(n);
        }
        if limits.cpu_max.is_none()
            && let Some(ref c) = manifest.cpu_max
        {
            limits.cpu_max = Some(parse_cpu_max(c)?);
        }
        ro_paths.push(dir.clone());
        env.push((
            bundle::TAUT_BUNDLE_DIR_ENV.to_string(),
            dir.to_string_lossy().into_owned(),
        ));
        if manifest.has_libs {
            env.push((
                "LD_LIBRARY_PATH".to_string(),
                dir.join("lib").to_string_lossy().into_owned(),
            ));
        }
        bundle_sha256 = Some(expected_sha.unwrap_or(manifest.bundle_sha256));
        bundle_dir = Some(dir);
    }

    let program = program.ok_or_else(|| ParseError {
        message: format!("node '{name}' missing required 'cmd', 'exec', or 'bundle' field"),
    })?;
    if verify_expect.is_some() && verify_card.is_none() {
        return Err(ParseError {
            message: format!("node '{name}' sets 'verify_expect' without 'verify_card'"),
        });
    }
    if seccomp == SeccompMode::Pure && (allow_tcp || !tcp_bind.is_empty() || !tcp_connect.is_empty())
    {
        return Err(ParseError {
            message: format!(
                "node '{name}' cannot combine 'seccomp: pure' with TCP access (pure blocks socket syscalls)"
            ),
        });
    }

    Ok(NodeSpec {
        name,
        program,
        args,
        env,
        pinned,
        cooldown: Duration::ZERO.max(Duration::from_millis(cooldown_ms)),
        state_dir,
        snapshot_exclude,
        ro_paths,
        rw_paths,
        exec_paths,
        allow_tcp,
        tcp_bind,
        tcp_connect,
        sandbox,
        seccomp,
        sha256,
        bundle_dir,
        bundle_sha256,
        pulls,
        andon_on_crash,
        andon_on_reject,
        limits,
        in_ports,
        out_ports,
        in_port_types,
        out_port_types,
        verify_card,
        verify_expect,
    })
}

fn parse_typed_port(tok: &str) -> Result<(&str, PortType), ParseError> {
    if let Some((name, ty_str)) = tok.split_once(':') {
        let name = name.trim();
        if name.is_empty() {
            return Err(ParseError {
                message: format!("empty port name in '{tok}'"),
            });
        }
        let ptype = PortType::parse(ty_str)?;
        Ok((name, ptype))
    } else {
        Ok((tok, PortType::Any))
    }
}

fn parse_bool(field: &str, val: &str) -> Result<bool, ParseError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(ParseError {
            message: format!("invalid boolean for {field}: '{other}'"),
        }),
    }
}

fn expand_tilde_path(val: &str) -> Result<PathBuf, ParseError> {
    if val == "~" {
        let home = std::env::var_os("HOME").ok_or_else(|| ParseError {
            message: format!("cannot expand '~' in '{val}': HOME is not set"),
        })?;
        Ok(PathBuf::from(home))
    } else if let Some(rest) = val.strip_prefix("~/") {
        let home = std::env::var_os("HOME").ok_or_else(|| ParseError {
            message: format!("cannot expand '~/' in '{val}': HOME is not set"),
        })?;
        Ok(PathBuf::from(home).join(rest))
    } else {
        Ok(PathBuf::from(val))
    }
}

fn parse_tcp_ports(field: &str, val: &str, out: &mut Vec<u16>) -> Result<(), ParseError> {
    let mut added = false;
    for tok in val.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let port: u16 = t.parse().map_err(|_| ParseError {
            message: format!("invalid TCP port '{t}' for {field} (expected 1..=65535)"),
        })?;
        if port == 0 {
            return Err(ParseError {
                message: format!("invalid TCP port '0' for {field} (expected 1..=65535)"),
            });
        }
        if !out.contains(&port) {
            out.push(port);
        }
        added = true;
    }
    if !added {
        return Err(ParseError {
            message: format!("empty '{field}' field (expected one or more TCP ports 1..=65535)"),
        });
    }
    out.sort_unstable();
    Ok(())
}

/// Parse a byte size like `64M`, `512K`, `2G`, or raw byte integer.
pub fn parse_byte_size(val: &str) -> Result<u64, ParseError> {
    let s = val.trim();
    if s.is_empty() {
        return Err(ParseError {
            message: "empty memory_max value".to_string(),
        });
    }
    let (num_str, mult) = match s.as_bytes().last().copied() {
        Some(b'K' | b'k') => (&s[..s.len() - 1], 1024u64),
        Some(b'M' | b'm') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'G' | b'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    let n: u64 = num_str.parse().map_err(|_| ParseError {
        message: format!("invalid memory_max '{val}' (expected e.g. 64M, 512K, 1G, or bytes)"),
    })?;
    if n == 0 {
        return Err(ParseError {
            message: "memory_max must be > 0".to_string(),
        });
    }
    n.checked_mul(mult).ok_or_else(|| ParseError {
        message: format!("memory_max overflow: '{val}'"),
    })
}

/// Parse `cpu_max` as either a percentage (`50%`, `200%`) or explicit `<quota_us> <period_us>`.
pub fn parse_cpu_max(val: &str) -> Result<(u64, u64), ParseError> {
    let s = val.trim();
    if let Some(pct_str) = s.strip_suffix('%') {
        let pct: u64 = pct_str.trim().parse().map_err(|_| ParseError {
            message: format!("invalid cpu_max percentage '{val}'"),
        })?;
        if pct == 0 {
            return Err(ParseError {
                message: "cpu_max percentage must be >= 1%".to_string(),
            });
        }
        let period = 100_000u64;
        let quota = pct.checked_mul(1_000).ok_or_else(|| ParseError {
            message: format!("cpu_max overflow: '{val}'"),
        })?;
        return Ok((quota, period));
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() == 2 {
        let quota: u64 = parts[0].parse().map_err(|_| ParseError {
            message: format!("invalid cpu_max quota in '{val}'"),
        })?;
        let period: u64 = parts[1].parse().map_err(|_| ParseError {
            message: format!("invalid cpu_max period in '{val}'"),
        })?;
        if quota == 0 || period == 0 {
            return Err(ParseError {
                message: "cpu_max quota and period must be > 0".to_string(),
            });
        }
        return Ok((quota, period));
    }
    Err(ParseError {
        message: format!("invalid cpu_max '{val}' (expected e.g. '50%' or '50000 100000')"),
    })
}

fn split_cmd_args(input: &str) -> Result<Vec<String>, ParseError> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if let Some(q) = quote {
        return Err(ParseError {
            message: format!("unterminated quote ({q}) in cmd"),
        });
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stateful_landlocked_canvas_and_topological_levels() {
        let src = r#"
# 3-hop DAG: a -> relay -> store
node: store
cmd: /usr/bin/env demo-service
cooldown_ms: 500
state_dir: /tmp/taut-state-store
ro_path: /etc/hosts
sandbox: landlock
pulls: none

node: relay
cmd: /usr/bin/env demo-relay
pulls: store

node: a
cmd: /usr/bin/env demo-client
pinned: true
pulls: relay
sandbox: off
allow_tcp: true
"#;
        let canvas = Canvas::parse(src).expect("parse canvas");
        let levels = canvas.validate().expect("validate DAG");
        assert_eq!(levels["store"], 0);
        assert_eq!(levels["relay"], 1);
        assert_eq!(levels["a"], 2);
        assert_eq!(canvas.nodes["store"].pulls, PullPolicy::AllowList(vec![]));
        assert_eq!(
            canvas.nodes["relay"].pulls,
            PullPolicy::AllowList(vec!["store".to_string()])
        );
        assert_eq!(canvas.nodes["store"].seccomp, SeccompMode::Baseline);
    }

    #[test]
    fn default_deny_pulls_sha256_and_seccomp_parsing() {
        let valid_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let src = format!(
            "\
node: leaf
cmd: /bin/true
sha256: {}

node: broker
cmd: /bin/true
pulls: any
seccomp: off
",
            valid_hash.to_uppercase()
        );
        let c = Canvas::parse(&src).expect("parse hardening fields");
        assert_eq!(c.nodes["leaf"].pulls, PullPolicy::AllowList(vec![]));
        assert!(!c.nodes["leaf"].pulls.allows("broker"));
        assert_eq!(c.nodes["leaf"].sha256.as_deref(), Some(valid_hash));
        assert_eq!(c.nodes["leaf"].seccomp, SeccompMode::Baseline);

        assert_eq!(c.nodes["broker"].pulls, PullPolicy::Any);
        assert!(c.nodes["broker"].pulls.allows("leaf"));
        assert_eq!(c.nodes["broker"].seccomp, SeccompMode::Off);

        let bad = Canvas::parse("node: a\ncmd: /bin/true\nsha256: not-a-hash\n");
        assert!(bad.is_err());
    }

    #[test]
    fn validates_typed_port_wire_contracts_and_pure_seccomp_invariants() {
        let ok_src = "\
node: src
cmd: /bin/true
in: x:int, flag:bool, cfg:json
out: y:int
seccomp: pure

node: dst
cmd: /bin/true
in: a:int
out: msg:str

wire: src.y -> dst.a
";
        let c = Canvas::parse(ok_src).expect("valid typed canvas");
        assert_eq!(c.nodes["src"].seccomp, SeccompMode::Pure);
        assert_eq!(c.nodes["src"].in_port_type("x"), PortType::Int);
        assert_eq!(c.nodes["src"].in_port_type("flag"), PortType::Bool);
        assert_eq!(c.nodes["src"].in_port_type("cfg"), PortType::Json);
        assert!(PortType::Int.validate_value("42").is_ok());
        assert!(PortType::Int.validate_value("abc").is_err());
        assert!(PortType::Bool.validate_value("true").is_ok());
        assert!(PortType::Bool.validate_value("yes").is_err());
        assert!(PortType::Json.validate_value(r#"{"k":1}"#).is_ok());
        assert!(PortType::Json.validate_value("{bad").is_err());

        // Incompatible wire types (str -> int) must fail statically!
        let mismatch = "\
node: a
cmd: /bin/true
out: out:str

node: b
cmd: /bin/true
in: in:int

wire: a.out -> b.in
";
        let err = Canvas::parse(mismatch).unwrap_err();
        assert!(err.message.contains("wire type mismatch"), "{err}");

        // seccomp: pure + allow_tcp: true contradiction must fail statically!
        let contradiction = "\
node: a
cmd: /bin/true
seccomp: pure
allow_tcp: true
";
        let err2 = Canvas::parse(contradiction).unwrap_err();
        assert!(err2.message.contains("cannot combine 'seccomp: pure'"), "{err2}");
    }

    #[test]
    fn rejects_static_pull_cycle() {
        let src = r#"
node: a
cmd: /bin/true
pulls: b

node: b
cmd: /bin/true
pulls: a
"#;
        let err = Canvas::parse(src).unwrap_err();
        assert!(err.message.contains("static pull cycle"), "{err}");
    }

    #[test]
    fn rejects_initial_pins_exceeding_max_pinned() {
        let src = r#"
canvas: default
max_pinned: 1

node: a
cmd: /bin/true
pinned: true

node: b
cmd: /bin/true
pinned: true
"#;
        let err = Canvas::parse(src).unwrap_err();
        assert!(err.message.contains("exceed canvas max_pinned"), "{err}");
    }

    #[test]
    fn parses_resource_limits() {
        let src = r#"
node: bounded
cmd: /bin/true
memory_max: 64M
pids_max: 16
cpu_max: 50%
"#;
        let canvas = Canvas::parse(src).expect("parse limits");
        let l = canvas.nodes["bounded"].limits;
        assert_eq!(l.memory_max, Some(64 * 1024 * 1024));
        assert_eq!(l.pids_max, Some(16));
        assert_eq!(l.cpu_max, Some((50_000, 100_000)));
    }

    #[test]
    fn validates_reactor_diamond_and_rejects_zero_delay_cycle() {
        let diamond = r#"
node: source
cmd: /bin/true
in: x
out: out

node: left
cmd: /bin/true
in: in
out: out

node: right
cmd: /bin/true
in: in
out: out

node: merge
cmd: /bin/true
in: a, b
out: out

wire: source.out -> left.in
wire: source.out -> right.in
wire: left.out -> merge.a
wire: right.out -> merge.b
wire: merge.out -> source.x after 10
"#;
        let canvas = Canvas::parse(diamond).expect("parse diamond with delayed feedback");
        let lvls = canvas.reactor_levels().expect("reactor levels");
        assert_eq!(lvls["source"], 0);
        assert_eq!(lvls["left"], 1);
        assert_eq!(lvls["right"], 1);
        assert_eq!(lvls["merge"], 2);

        let cyclic = r#"
node: a
cmd: /bin/true
in: i
out: o

node: b
cmd: /bin/true
in: i
out: o

wire: a.o -> b.i
wire: b.o -> a.i
"#;
        let err = Canvas::parse(cyclic).unwrap_err();
        assert!(err.message.contains("zero-delay reactor causality cycle"), "{err}");
    }

    #[test]
    fn parses_exec_shorthand_and_rejects_ambiguous_entry() {
        let src = r#"
node: shell
exec: /bin/sh -c
"#;
        let canvas = Canvas::parse(src).expect("parse exec shorthand");
        let n = &canvas.nodes["shell"];
        assert!(
            n.program == "taut_shim" || n.program.ends_with("/taut_shim"),
            "unexpected program: {}",
            n.program
        );
        assert_eq!(n.args, vec!["exec", "--", "/bin/sh", "-c"]);

        let both = "node: bad\ncmd: /bin/true\nexec: /bin/sh -c\n";
        let err = Canvas::parse(both).unwrap_err();
        assert!(err.message.contains("both 'cmd' and 'exec'"), "{err}");
    }

    #[test]
    fn composes_includes_handles_diamonds_and_rejects_cycles_and_dupes() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("taut-canvas-inc-{}-{nonce}", std::process::id()));
        let kits = root.join("kits");
        fs::create_dir_all(&kits).expect("mkdir kits");

        // Common kit included by both a.canvas and b.canvas (diamond include).
        fs::write(
            kits.join("common.canvas"),
            "canvas: common\nmax_pinned: 5\n\nnode: base\ncmd: /bin/true\nout: val:int\n",
        )
        .unwrap();
        fs::write(
            kits.join("a.canvas"),
            "include: common.canvas\n\nnode: worker_a\ncmd: /bin/true\npulls: base\nin: x:int\n",
        )
        .unwrap();
        fs::write(
            kits.join("b.canvas"),
            "include: common.canvas\n\nnode: worker_b\ncmd: /bin/true\npulls: base\n",
        )
        .unwrap();
        let main_path = root.join("main.canvas");
        fs::write(
            &main_path,
            "canvas: main\nmax_pinned: 2\ninclude: kits/a.canvas\ninclude: kits/b.canvas\nwire: base.val -> worker_a.x\n",
        )
        .unwrap();

        let composed = Canvas::from_file(&main_path).expect("compose diamond includes");
        assert_eq!(composed.max_pinned, Some(2));
        assert_eq!(composed.nodes.len(), 3);
        assert!(composed.nodes.contains_key("base"));
        assert!(composed.nodes.contains_key("worker_a"));
        assert!(composed.nodes.contains_key("worker_b"));
        assert_eq!(composed.included_files.len(), 3);
        assert_eq!(composed.wires.len(), 1);

        // `Canvas::parse` rejects `include:` with a clear message.
        let parse_err = Canvas::parse("include: kits/a.canvas\n").unwrap_err();
        assert!(parse_err.message.contains("Canvas::from_file"), "{parse_err}");

        // Include cycle detection (`cyc_a -> cyc_b -> cyc_a`).
        fs::write(root.join("cyc_a.canvas"), "include: cyc_b.canvas\n").unwrap();
        fs::write(root.join("cyc_b.canvas"), "include: cyc_a.canvas\n").unwrap();
        let cyc_err = Canvas::from_file(root.join("cyc_a.canvas")).unwrap_err();
        assert!(cyc_err.message.contains("include cycle"), "{cyc_err}");

        // Duplicate node across distinct files rejected.
        fs::write(
            root.join("dup.canvas"),
            "include: kits/common.canvas\n\nnode: base\ncmd: /bin/true\n",
        )
        .unwrap();
        let dup_err = Canvas::from_file(root.join("dup.canvas")).unwrap_err();
        assert!(dup_err.message.contains("duplicate node 'base'"), "{dup_err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_exec_path_and_tcp_port_rules_and_rejects_invalid() {
        let canvas = Canvas::parse(
            "node: web\n\
             exec: /bin/sh -c\n\
             exec_path: /opt/venv\n\
             exec_path: /opt/node/bin\n\
             tcp_bind: 5173, 5173\n\
             tcp_connect: 8000, 5173\n",
        )
        .expect("parse exec_path and tcp ports");
        let web = &canvas.nodes["web"];
        assert_eq!(
            web.exec_paths,
            vec![PathBuf::from("/opt/venv"), PathBuf::from("/opt/node/bin")]
        );
        assert!(!web.allow_tcp);
        assert_eq!(web.tcp_bind, vec![5173]);
        assert_eq!(web.tcp_connect, vec![5173, 8000]);

        let zero_err = Canvas::parse("node: bad\ncmd: /bin/true\ntcp_bind: 0\n").unwrap_err();
        assert!(zero_err.message.contains("1..=65535"), "{zero_err}");

        let pure_err =
            Canvas::parse("node: bad\ncmd: /bin/true\nseccomp: pure\ntcp_bind: 8000\n")
                .unwrap_err();
        assert!(pure_err.message.contains("seccomp: pure"), "{pure_err}");
    }

    #[test]
    fn state_dir_expands_tilde_like_other_paths() {
        let home = PathBuf::from(std::env::var_os("HOME").expect("HOME set in test env"));
        let canvas = Canvas::parse(
            "node: api\n\
             cmd: /bin/true\n\
             state_dir: ~/.local/state/taut-test/api\n\
             ro_path: ~/projects/demo\n\
             \n\
             node: home_only\n\
             cmd: /bin/true\n\
             state_dir: ~\n",
        )
        .expect("parse tilde state_dir");
        assert_eq!(
            canvas.nodes["api"].state_dir,
            Some(home.join(".local/state/taut-test/api"))
        );
        assert_eq!(canvas.nodes["api"].ro_paths, vec![home.join("projects/demo")]);
        assert_eq!(canvas.nodes["home_only"].state_dir, Some(home));
    }
}
