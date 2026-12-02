//! External control plane command dispatch and plain-text Canvas card formatters.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

use crate::canvas::{Canvas, PortType, PullPolicy, SandboxMode, SeccompMode};
use crate::control::format_event_card;
use crate::diff::summarize_node_permissions;
use crate::freezer::ProcessController;
use crate::landlock::LandlockPolicy;
use crate::linux;

use super::reactor::{format_kv_map, parse_react_command};
use super::{MAX_STDERR_DRAIN_CHUNKS, NodeState, ReviewAction, Supervisor};

impl<C: ProcessController> Supervisor<C> {
    pub fn format_reviews_cards(&self) -> String {
        if self.reviews.is_empty() {
            return "reviews: 0\npending: 0".to_string();
        }
        let mut cards = vec![format!(
            "reviews: {}\npending: {}",
            self.reviews.len(),
            self.pending_review_count()
        )];
        for r in &self.reviews {
            let mut lines = vec![
                format!("review_id: {}", r.id),
                format!("status: {}", r.status.as_str()),
                format!("kind: {}", r.kind_str()),
                format!("source: {}", r.source),
                format!("summary: {}", r.summary),
            ];
            match &r.action {
                ReviewAction::Reload {
                    canvas_path,
                    risk_level,
                    escalations,
                    ..
                } => {
                    lines.push(format!("canvas_path: {}", canvas_path.display()));
                    lines.push(format!("risk_level: {risk_level}"));
                    lines.push(format!("escalations: {escalations}"));
                }
                ReviewAction::Decision { detail } => {
                    if !detail.is_empty() {
                        lines.push(format!("detail: {detail}"));
                    }
                }
            }
            if let Some(ref note) = r.resolution_note {
                lines.push(format!("resolution: {note}"));
            }
            cards.push(lines.join("\n"));
        }
        cards.join("\n\n")
    }

    pub fn format_review_detail_card(&self, id: u64) -> io::Result<String> {
        let Some(r) = self.reviews.iter().find(|r| r.id == id) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown review #{id}"),
            ));
        };
        let mut lines = vec![
            format!("review_id: {}", r.id),
            format!("status: {}", r.status.as_str()),
            format!("kind: {}", r.kind_str()),
            format!("source: {}", r.source),
            format!("summary: {}", r.summary),
        ];
        if let Some(ref note) = r.resolution_note {
            lines.push(format!("resolution: {note}"));
        }
        match &r.action {
            ReviewAction::Reload {
                canvas_path,
                diff_cards,
                risk_level,
                escalations,
                ..
            } => {
                lines.push(format!("canvas_path: {}", canvas_path.display()));
                lines.push(format!("risk_level: {risk_level}"));
                lines.push(format!("escalations: {escalations}"));
                Ok(format!("{}\n\n{diff_cards}", lines.join("\n")))
            }
            ReviewAction::Decision { detail } => {
                if !detail.is_empty() {
                    lines.push(format!("detail: {detail}"));
                }
                Ok(lines.join("\n"))
            }
        }
    }

    pub fn format_faults_cards(&self) -> String {
        if self.faults.is_empty() {
            return "faults: 0".to_string();
        }
        self.faults
            .iter()
            .map(|f| {
                let mut lines = vec![
                    format!("fault: {}", f.seq),
                    format!("source: {}", f.source),
                    format!("kind: {}", f.kind),
                    format!("message: {}", f.message),
                ];
                if !f.stderr_tail.is_empty() {
                    lines.push("stderr_tail:".to_string());
                    for l in &f.stderr_tail {
                        lines.push(format!("  {l}"));
                    }
                }
                lines.join("\n")
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    pub fn format_node_logs_card(&self, name: &str) -> io::Result<String> {
        let idx = self.lookup(name)?;
        let lines = self.nodes[idx].stderr_buf.all_lines();
        if lines.is_empty() {
            Ok(format!("node: {name}\nlines: 0"))
        } else {
            Ok(format!(
                "node: {name}\nlines: {}\n\n{}",
                lines.len(),
                lines.join("\n")
            ))
        }
    }


    pub fn format_andon_card(&self) -> String {
        match &self.andon {
            None => "andon: clear".to_string(),
            Some(a) => {
                let frozen = if a.frozen_nodes.is_empty() {
                    "none".to_string()
                } else {
                    a.frozen_nodes.join(", ")
                };
                let mut out = format!(
                    "andon: halted\nsource: {}\nreason: {}\nfrozen_nodes: {}",
                    a.source, a.reason, frozen
                );
                if !a.stderr_tail.is_empty() {
                    out.push_str("\nstderr_tail:");
                    for line in &a.stderr_tail {
                        out.push_str(&format!("\n  {line}"));
                    }
                }
                out
            }
        }
    }


    pub fn format_status_cards(&self) -> String {
        let mut cards = Vec::with_capacity(self.nodes.len() + 1);
        let andon_line = match &self.andon {
            None => "andon: clear".to_string(),
            Some(a) => format!("andon: halted ({}: {})", a.source, a.reason),
        };
        let wip_line = match self.wip_limit {
            Some(limit) => format!("wip: {}/{limit}", self.pinned_count()),
            None => format!("wip: {}/unlimited", self.pinned_count()),
        };
        let mut header_lines = vec![
            format!("backend: {}", self.controller.backend_name()),
            andon_line,
            wip_line,
            format!("faults: {}", self.faults.len()),
        ];
        let pending_reviews = self.pending_review_count();
        if pending_reviews > 0 {
            header_lines.push(format!("pending_reviews: {pending_reviews}"));
        }
        if let Some(last) = self.faults.back() {
            header_lines.push(format!(
                "last_fault: [{}/{}] {}",
                last.source, last.kind, last.message
            ));
        }
        if let Some(ref jerr) = self.journal_last_error {
            header_lines.push(format!("journal_error: {jerr}"));
        }
        cards.push(header_lines.join("\n"));

        for node in &self.nodes {
            let (state_str, pid_line) = match node.state {
                NodeState::Stopped => ("stopped", None),
                NodeState::Running { pid } => ("running", Some(pid)),
                NodeState::Frozen { pid, .. } => ("frozen", Some(pid)),
                NodeState::Quiescing { pid, .. } => ("quiescing", Some(pid)),
                NodeState::Stopping { pid, .. } => ("stopping", Some(pid)),
            };
            let mut lines = vec![
                format!("node: {}", node.spec.name),
                format!("state: {state_str}"),
            ];
            if let Some(pid) = pid_line {
                lines.push(format!("pid: {pid}"));
            }
            lines.push(format!("pinned: {}", node.pinned));
            lines.push(format!("leases: {}", node.inbound_leases.len()));
            if let Some(ref sd) = node.spec.state_dir {
                lines.push(format!("state_dir: {}", sd.display()));
            }
            if let Some(mem) = node.spec.limits.memory_max {
                lines.push(format!("memory_max: {mem}"));
            }
            if let Some(cur) = self.controller.memory_current(&node.spec.name) {
                lines.push(format!("memory_current: {cur}"));
            }
            if let Some(cpu_us) = self.controller.cpu_usage_usec(&node.spec.name, pid_line) {
                lines.push(format!("cpu_usage_usec: {cpu_us}"));
            }
            if let Some(pids) = node.spec.limits.pids_max {
                lines.push(format!("pids_max: {pids}"));
            }
            if let Some((q, p)) = node.spec.limits.cpu_max {
                lines.push(format!("cpu_max: {q} {p}"));
            }
            if let Some((tx_id, base_snap)) = self.node_active_tx(&node.spec.name) {
                lines.push(format!("tx: {tx_id} (base={base_snap})"));
            }
            if let Some(snap_id) = self.last_snapshots.get(&node.spec.name) {
                lines.push(format!("last_snapshot: {snap_id}"));
            }
            if !node.stderr_buf.is_empty() {
                lines.push(format!("stderr_lines: {}", node.stderr_buf.len()));
                if let Some(last_line) = node.stderr_buf.last_line() {
                    lines.push(format!("last_stderr: {last_line}"));
                }
            }
            if let Some(ref err) = node.last_error {
                lines.push(format!("last_error: {err}"));
            }
            cards.push(lines.join("\n"));
        }

        cards.join("\n\n")
    }

    /// Execute a single disposable smoke-test probe against `node_name`:
    /// grants a temporary capability lease, spawns/thaws the node under Landlock + cgroup,
    /// sends `card` directly over `SOCK_SEQPACKET`, drives `step()` until a reply or fault
    /// arrives (allowing transitive pulls), and cleanly quiesces/tears down the lease.

    pub fn format_graph_cards(&self) -> String {
        let mut canvas_view = Canvas::new();
        for node in &self.nodes {
            canvas_view.add_node(node.spec.clone());
        }
        let levels = canvas_view.validate().unwrap_or_default();

        // Build active outgoing pull adjacency from live kernel leases.
        let mut active_out: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (to_idx, node) in self.nodes.iter().enumerate() {
            for lease in &node.inbound_leases {
                if let Some(&from_idx) = self.index.get(&lease.from) {
                    active_out.entry(from_idx).or_default().push(to_idx);
                }
            }
        }

        // Compute GC reachability from pinned root nodes over active pull edges.
        let mut reachable = vec![false; self.nodes.len()];
        let mut stack: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.pinned.then_some(i))
            .collect();
        while let Some(cur) = stack.pop() {
            if reachable[cur] {
                continue;
            }
            reachable[cur] = true;
            if let Some(nexts) = active_out.get(&cur) {
                for &nxt in nexts {
                    if !reachable[nxt] {
                        stack.push(nxt);
                    }
                }
            }
        }

        // Sort nodes deterministically by (topological_level, name).
        let mut order: Vec<(usize, &str, usize)> = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let lvl = levels.get(&n.spec.name).copied().unwrap_or(0);
                (lvl, n.spec.name.as_str(), i)
            })
            .collect();
        order.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

        let mut cards = Vec::with_capacity(order.len());
        for (lvl, _, idx) in order {
            let node = &self.nodes[idx];
            let declared = match &node.spec.pulls {
                PullPolicy::Any => "any".to_string(),
                PullPolicy::AllowList(v) if v.is_empty() => "none".to_string(),
                PullPolicy::AllowList(v) => v.join(", "),
            };
            let active = match active_out.get(&idx) {
                Some(targets) if !targets.is_empty() => {
                    let mut names: Vec<&str> = targets
                        .iter()
                        .map(|&t| self.nodes[t].spec.name.as_str())
                        .collect();
                    names.sort();
                    names.dedup();
                    names.join(", ")
                }
                _ => "none".to_string(),
            };
            cards.push(format!(
                "node: {}\nlevel: {}\ngc_root: {}\ngc_reachable: {}\ndeclared_pulls: {}\nactive_pulls: {}\ninbound_leases: {}",
                node.spec.name,
                lvl,
                node.pinned,
                reachable[idx],
                declared,
                active,
                node.inbound_leases.len()
            ));
        }

        cards.join("\n\n")
    }

    /// Render all recorded session events as blank-line-separated plain-text cards.
    pub fn format_events_cards(&self) -> String {
        if self.events.is_empty() {
            return "events: 0".to_string();
        }
        self.events
            .iter()
            .enumerate()
            .map(|(i, ev)| format_event_card(i + 1, ev))
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// Render a comprehensive single-card inspection of `name`: lifecycle state, command,
    /// effective Landlock paths, seccomp mode, SHA-256 pinning, capability pulls, active leases,
    /// Reactor ports/wires, resource budgets, transaction/snapshot state, and recent faults.
    pub fn format_inspect_card(&self, name: &str) -> io::Result<String> {
        let idx = self.lookup(name)?;
        let node = &self.nodes[idx];
        let spec = &node.spec;

        let (state_str, pid_opt) = match node.state {
            NodeState::Stopped => ("stopped", None),
            NodeState::Running { pid } => ("running", Some(pid)),
            NodeState::Frozen { pid, .. } => ("frozen", Some(pid)),
            NodeState::Quiescing { pid, .. } => ("quiescing", Some(pid)),
            NodeState::Stopping { pid, .. } => ("stopping", Some(pid)),
        };

        let mut lines = vec![
            format!("node: {}", spec.name),
            format!("state: {state_str}"),
        ];
        if let Some(pid) = pid_opt {
            lines.push(format!("pid: {pid}"));
        }
        lines.push(format!("pinned: {}", node.pinned));
        lines.push(format!("cooldown_ms: {}", spec.cooldown.as_millis()));

        let cmd_str = if spec.args.is_empty() {
            spec.program.clone()
        } else {
            format!("{} {}", spec.program, spec.args.join(" "))
        };
        lines.push(format!("cmd: {cmd_str}"));
        lines.push(format!(
            "sha256: {}",
            spec.sha256.as_deref().unwrap_or("unpinned")
        ));
        if let Some(ref bdir) = spec.bundle_dir {
            let bhash = spec.bundle_sha256.as_deref().unwrap_or("unknown");
            lines.push(format!("bundle: sha256:{bhash} ({})", bdir.display()));
        }

        let sandbox_str = match spec.sandbox {
            SandboxMode::Landlock => "landlock",
            SandboxMode::Off => "off",
        };
        let seccomp_str = match spec.seccomp {
            SeccompMode::Baseline => "baseline",
            SeccompMode::Pure => "pure",
            SeccompMode::Off => "off",
        };
        lines.push(format!("sandbox: {sandbox_str}"));
        lines.push(format!("seccomp: {seccomp_str}"));
        lines.push(format!("allow_tcp: {}", spec.allow_tcp));
        if !spec.tcp_bind.is_empty() {
            let ports: Vec<String> = spec.tcp_bind.iter().map(u16::to_string).collect();
            lines.push(format!("tcp_bind: {}", ports.join(", ")));
        }
        if !spec.tcp_connect.is_empty() {
            let ports: Vec<String> = spec.tcp_connect.iter().map(u16::to_string).collect();
            lines.push(format!("tcp_connect: {}", ports.join(", ")));
        }
        lines.push(format!("permissions: {}", summarize_node_permissions(spec)));

        let state_dir_str = spec
            .state_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_string());
        lines.push(format!("state_dir: {state_dir_str}"));
        if !spec.snapshot_exclude.is_empty() {
            lines.push(format!(
                "snapshot_exclude: {}",
                spec.snapshot_exclude.join(", ")
            ));
        }

        // Effective Landlock paths (baseline component paths + declared ro/rw + state_dir).
        let mut policy = LandlockPolicy::for_component(&spec.program);
        if let Some(ref bdir) = spec.bundle_dir {
            let lib_dir = bdir.join("lib");
            if lib_dir.is_dir() {
                policy.exec_paths.push(lib_dir);
            }
        }
        policy.exec_paths.extend(spec.exec_paths.iter().cloned());
        policy.ro_paths.extend(spec.ro_paths.iter().cloned());
        policy.rw_paths.extend(spec.rw_paths.iter().cloned());
        if let Some(ref sd) = spec.state_dir {
            policy.rw_paths.push(sd.clone());
        }
        let exec_list = if policy.exec_paths.is_empty() {
            "none".to_string()
        } else {
            policy
                .exec_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let ro_list = if policy.ro_paths.is_empty() {
            "none".to_string()
        } else {
            policy
                .ro_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let rw_list = if policy.rw_paths.is_empty() {
            "none".to_string()
        } else {
            policy
                .rw_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        lines.push(format!("effective_exec_paths: {exec_list}"));
        lines.push(format!("effective_ro_paths: {ro_list}"));
        lines.push(format!("effective_rw_paths: {rw_list}"));

        let pulls_str = match &spec.pulls {
            PullPolicy::Any => "any".to_string(),
            PullPolicy::AllowList(v) if v.is_empty() => "none".to_string(),
            PullPolicy::AllowList(v) => v.join(", "),
        };
        lines.push(format!("declared_pulls: {pulls_str}"));

        if node.inbound_leases.is_empty() {
            lines.push("inbound_leases: 0 (none)".to_string());
        } else {
            let mut callers: Vec<&str> = node
                .inbound_leases
                .iter()
                .map(|l| l.from.as_str())
                .collect();
            callers.sort();
            lines.push(format!(
                "inbound_leases: {} ({})",
                node.inbound_leases.len(),
                callers.join(", ")
            ));
        }

        if !spec.in_ports.is_empty() {
            let formatted: Vec<String> = spec
                .in_ports
                .iter()
                .map(|p| match spec.in_port_type(p) {
                    PortType::Any => p.clone(),
                    ty => format!("{p}:{}", ty.as_str()),
                })
                .collect();
            lines.push(format!("in_ports: {}", formatted.join(", ")));
        }
        if !spec.out_ports.is_empty() {
            let formatted: Vec<String> = spec
                .out_ports
                .iter()
                .map(|p| match spec.out_port_type(p) {
                    PortType::Any => p.clone(),
                    ty => format!("{p}:{}", ty.as_str()),
                })
                .collect();
            lines.push(format!("out_ports: {}", formatted.join(", ")));
        }
        let node_wires: Vec<String> = self
            .wires
            .iter()
            .filter(|w| w.from_node == spec.name || w.to_node == spec.name)
            .map(|w| {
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
            })
            .collect();
        if !node_wires.is_empty() {
            lines.push(format!("wires: {}", node_wires.join("; ")));
        }

        if let Some(ref vc) = spec.verify_card {
            lines.push(format!("verify_card: {vc}"));
        }
        if let Some(ref ve) = spec.verify_expect {
            lines.push(format!("verify_expect: {ve}"));
        }

        lines.push(format!(
            "memory_max: {}",
            spec.limits
                .memory_max
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unlimited".to_string())
        ));
        if let Some(cur) = self.controller.memory_current(&spec.name) {
            lines.push(format!("memory_current: {cur}"));
        }
        if let Some(cpu_us) = self.controller.cpu_usage_usec(&spec.name, pid_opt) {
            lines.push(format!("cpu_usage_usec: {cpu_us}"));
        }
        lines.push(format!(
            "pids_max: {}",
            spec.limits
                .pids_max
                .map(|n| n.to_string())
                .unwrap_or_else(|| "unlimited".to_string())
        ));
        lines.push(format!(
            "cpu_max: {}",
            spec.limits
                .cpu_max
                .map(|(q, p)| format!("{q} {p}"))
                .unwrap_or_else(|| "unlimited".to_string())
        ));

        lines.push(format!("andon_on_crash: {}", spec.andon_on_crash));
        lines.push(format!("andon_on_reject: {}", spec.andon_on_reject));

        if let Some((tx_id, base_snap)) = self.node_active_tx(&spec.name) {
            lines.push(format!("tx: {tx_id} (base={base_snap})"));
        }
        if let Some(snap_id) = self.last_snapshots.get(&spec.name) {
            lines.push(format!("last_snapshot: {snap_id}"));
        }

        lines.push(format!("stderr_lines: {}", node.stderr_buf.len()));
        if let Some(last_line) = node.stderr_buf.last_line() {
            lines.push(format!("last_stderr: {last_line}"));
        }
        if let Some(ref err) = node.last_error {
            lines.push(format!("last_error: {err}"));
        }

        let node_faults: Vec<_> = self
            .faults
            .iter()
            .filter(|f| f.source == spec.name)
            .collect();
        lines.push(format!("recent_faults: {}", node_faults.len()));
        if let Some(latest) = node_faults.last() {
            lines.push(format!(
                "latest_fault: [{}] {}",
                latest.kind, latest.message
            ));
        }

        Ok(lines.join("\n"))
    }

    /// Reconcile every node's actual state against its current demand (pinned + inbound leases).

    pub(super) fn broadcast_control_events(&mut self) {
        if let Some(ref mut journal) = self.journal {
            match journal.flush_events(&self.events) {
                Ok(_) => {
                    self.journal_last_error = None;
                }
                Err(e) => {
                    let err_str = e.to_string();
                    if self.journal_last_error.as_deref() != Some(err_str.as_str()) {
                        self.journal_last_error = Some(err_str);
                        self.record_supervisor_io_error("journal.flush", &e);
                    }
                }
            }
        }
        if let Some(ref mut ctl) = self.control {
            let errs = ctl.broadcast_new_events(&self.events);
            for (watcher_id, err) in errs {
                if !matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) {
                    self.record_supervisor_io_error(
                        &format!("control.watch_send({watcher_id})"),
                        &err,
                    );
                }
            }
        }
    }

    pub(super) fn handle_external_control_client(&mut self, conn_id: u64) -> io::Result<()> {
        let Some(fd) = self.control.as_mut().and_then(|c| c.take_pending(conn_id)) else {
            return Ok(());
        };
        let bytes = match linux::recv_packet_with_fds(fd.as_raw_fd()) {
            Ok(Some((bytes, _))) => bytes,
            Ok(None) => return Ok(()),
            Err(e) => {
                self.record_supervisor_io_error("control.recv", &e);
                self.broadcast_control_events();
                return Ok(());
            }
        };
        let raw_cmd = String::from_utf8_lossy(&bytes);
        let cmd = raw_cmd.trim();

        if cmd == "WATCH" {
            self.broadcast_control_events();
            if let Err(e) = linux::send_text(fd.as_raw_fd(), "OK watching") {
                self.record_supervisor_io_error("control.watch_ack", &e);
                self.broadcast_control_events();
                return Ok(());
            }
            let len = self.events.len();
            if let Some(ref mut ctl) = self.control {
                ctl.add_watcher(fd, len);
            }
            return Ok(());
        }

        if let Some(target_name) = cmd.strip_prefix("PULL ") {
            let target_name = target_name.trim();
            self.handle_external_pull_request(fd.as_raw_fd(), target_name)?;
            self.broadcast_control_events();
            return Ok(());
        }

        let reply = if cmd == "STATUS" {
            for idx in 0..self.nodes.len() {
                if self.nodes[idx].stderr_fd.is_some() {
                    self.drain_node_stderr(idx, MAX_STDERR_DRAIN_CHUNKS);
                }
            }
            self.format_status_cards()
        } else if cmd == "GRAPH" {
            self.format_graph_cards()
        } else if cmd == "FAULTS" {
            self.format_faults_cards()
        } else if cmd == "REVIEWS" {
            self.format_reviews_cards()
        } else if let Some(id_str) = cmd.strip_prefix("REVIEW ") {
            match id_str.trim().parse::<u64>() {
                Ok(id) => match self.format_review_detail_card(id) {
                    Ok(card) => card,
                    Err(e) => format!("ERR {e}"),
                },
                Err(_) => format!("ERR invalid review id '{}'", id_str.trim()),
            }
        } else if let Some(rest) = cmd.strip_prefix("PROPOSE_RELOAD ") {
            let (before_sum, summary) = match rest.split_once(" -- ") {
                Some((lhs, rhs)) => (lhs.trim(), Some(rhs.trim())),
                None => (rest.trim(), None),
            };
            let mut parts = before_sum.splitn(2, char::is_whitespace);
            match (parts.next(), parts.next().map(str::trim).filter(|s| !s.is_empty())) {
                (Some(source), Some(path_str)) => match Canvas::from_file(path_str)
                    .map_err(|e| e.to_string())
                    .and_then(|proposed| {
                        self.propose_reload(source, PathBuf::from(path_str), proposed, summary)
                            .map_err(|e| e.to_string())
                    }) {
                    Ok(item) => {
                        let (risk, esc) = match &item.action {
                            ReviewAction::Reload {
                                risk_level,
                                escalations,
                                ..
                            } => (risk_level.as_str(), *escalations),
                            _ => ("none", 0),
                        };
                        format!(
                            "OK review_proposed\nreview_id: {}\nkind: reload\nrisk_level: {risk}\nescalations: {esc}\nsummary: {}",
                            item.id, item.summary
                        )
                    }
                    Err(e) => format!("ERR {e}"),
                },
                _ => "ERR usage: PROPOSE_RELOAD <source> <canvas_path> [-- <summary>]".to_string(),
            }
        } else if let Some(rest) = cmd.strip_prefix("PROPOSE_DECISION ") {
            let mut parts = rest.trim().splitn(2, char::is_whitespace);
            match (parts.next(), parts.next().map(str::trim)) {
                (Some(source), Some(body)) if !body.is_empty() => {
                    let (summary, detail) = match body.split_once(" | ") {
                        Some((s, d)) => (s.trim(), d.trim()),
                        None => (body, ""),
                    };
                    match self.propose_decision(source, summary, detail) {
                        Ok(item) => format!(
                            "OK review_proposed\nreview_id: {}\nkind: decision\nsummary: {}",
                            item.id, item.summary
                        ),
                        Err(e) => format!("ERR {e}"),
                    }
                }
                _ => "ERR usage: PROPOSE_DECISION <source> <summary> | <detail>".to_string(),
            }
        } else if let Some(rest) = cmd.strip_prefix("APPROVE ") {
            let mut parts = rest.trim().splitn(2, char::is_whitespace);
            match parts.next().and_then(|s| s.parse::<u64>().ok()) {
                Some(id) => {
                    let note = parts.next().map(str::trim).filter(|s| !s.is_empty());
                    match self.approve_review(id, note) {
                        Ok((item, Some(sum))) => format!(
                            "OK approved\nreview_id: {}\nkind: reload\nadded: {}\nupdated: {}\nremoved: {}\nescalations: {}\nundo_available: {}",
                            item.id, sum.added, sum.updated, sum.removed, sum.escalations, sum.undo_available
                        ),
                        Ok((item, None)) => format!(
                            "OK approved\nreview_id: {}\nkind: {}\nsummary: {}",
                            item.id,
                            item.kind_str(),
                            item.summary
                        ),
                        Err(e) => format!("ERR {e}"),
                    }
                }
                None => "ERR usage: APPROVE <review_id> [note]".to_string(),
            }
        } else if let Some(rest) = cmd.strip_prefix("REJECT ") {
            let mut parts = rest.trim().splitn(2, char::is_whitespace);
            match parts.next().and_then(|s| s.parse::<u64>().ok()) {
                Some(id) => {
                    let reason = parts.next().map(str::trim).filter(|s| !s.is_empty());
                    match self.reject_review(id, reason) {
                        Ok(item) => format!(
                            "OK rejected\nreview_id: {}\nkind: {}\nreason: {}",
                            item.id,
                            item.kind_str(),
                            item.resolution_note.as_deref().unwrap_or("rejected")
                        ),
                        Err(e) => format!("ERR {e}"),
                    }
                }
                None => "ERR usage: REJECT <review_id> [reason]".to_string(),
            }
        } else if cmd == "SESSION" {
            self.format_session_card()
        } else if cmd == "CHECKPOINT" {
            match self.save_session() {
                Ok(_) => format!("OK checkpoint saved\n{}", self.format_session_card()),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(node) = cmd.strip_prefix("INSPECT ") {
            let node = node.trim();
            if let Some(&idx) = self.index.get(node) {
                self.drain_node_stderr(idx, MAX_STDERR_DRAIN_CHUNKS);
            }
            match self.format_inspect_card(node) {
                Ok(card) => card,
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(node) = cmd.strip_prefix("LOGS ") {
            let node = node.trim();
            if let Some(&idx) = self.index.get(node) {
                self.drain_node_stderr(idx, MAX_STDERR_DRAIN_CHUNKS);
            }
            match self.format_node_logs_card(node) {
                Ok(card) => card,
                Err(e) => format!("ERR {e}"),
            }
        } else if cmd == "ANDON" {
            self.format_andon_card()
        } else if let Some(reason) = cmd.strip_prefix("ANDON_PULL ") {
            let reason = reason.trim();
            match self.pull_andon("operator", reason) {
                Ok(()) => format!("OK andon pulled\n{}", self.format_andon_card()),
                Err(e) => format!("ERR {e}"),
            }
        } else if cmd == "ANDON_CLEAR" {
            match self.clear_andon() {
                Ok(resumed) => {
                    let list = if resumed.is_empty() {
                        "none".to_string()
                    } else {
                        resumed.join(", ")
                    };
                    format!("OK andon cleared\nresumed_nodes: {list}")
                }
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(val) = cmd.strip_prefix("WIP ") {
            let v = val.trim();
            if v == "unlimited" {
                self.set_wip_limit(None);
                format!("OK wip: {}/unlimited", self.pinned_count())
            } else {
                match v.parse::<usize>() {
                    Ok(n) => {
                        self.set_wip_limit(Some(n));
                        format!("OK wip: {}/{n}", self.pinned_count())
                    }
                    Err(_) => format!("ERR invalid wip limit '{v}' (expected integer or 'unlimited')"),
                }
            }
        } else if cmd == "EVENTS" {
            self.format_events_cards()
        } else if cmd == "SHUTDOWN" {
            if let Some(ref mut ctl) = self.control {
                ctl.shutdown_requested = true;
            }
            "OK shutting down".to_string()
        } else if let Some(node) = cmd.strip_prefix("PIN ") {
            let node = node.trim();
            match self.pin(node) {
                Ok(()) => format!("OK pinned {node}"),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(node) = cmd.strip_prefix("UNPIN ") {
            let node = node.trim();
            match self.unpin(node) {
                Ok(()) => format!("OK unpinned {node}"),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(path) = cmd
            .strip_prefix("DIFF ")
            .or_else(|| cmd.strip_prefix("RELOAD_DRY_RUN "))
        {
            let path = path.trim();
            match Canvas::from_file(path) {
                Ok(next) => self.preview_reload(&next).format_cards(),
                Err(e) => format!("ERR {e}"),
            }
        } else if cmd == "RELOAD_UNDO" {
            match self.undo_reload() {
                Ok(sum) => format!(
                    "OK reload_undone\nadded: {}\nupdated: {}\nremoved: {}\nhistory_remaining: {}",
                    sum.added,
                    sum.updated,
                    sum.removed,
                    self.canvas_history_len()
                ),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(path) = cmd.strip_prefix("RELOAD ") {
            let path = path.trim();
            match Canvas::from_file(path)
                .map_err(|e| e.to_string())
                .and_then(|next| self.reload_canvas(next).map_err(|e| e.to_string()))
            {
                Ok(sum) => format!(
                    "OK reloaded\nadded: {}\nupdated: {}\nremoved: {}\nescalations: {}\nundo_available: {}",
                    sum.added, sum.updated, sum.removed, sum.escalations, sum.undo_available
                ),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("SNAPSHOT ") {
            let mut parts = rest.split_whitespace();
            match parts.next() {
                Some(node) => {
                    let label = parts.next().unwrap_or("manual");
                    match self.create_snapshot(node, label) {
                        Ok(meta) => format!(
                            "OK snapshot\nsnap_id: {}\nnode: {}\nfiles: {}\nbytes: {}\ndedup_hardlinks: {}",
                            meta.id, meta.node, meta.files, meta.bytes, meta.dedup_hardlinks
                        ),
                        Err(e) => format!("ERR {e}"),
                    }
                }
                None => "ERR usage: SNAPSHOT <node> [label]".to_string(),
            }
        } else if let Some(node) = cmd.strip_prefix("SNAPSHOTS ") {
            let node = node.trim();
            match self.list_snapshots(node) {
                Ok(list) if list.is_empty() => format!("snapshots: 0\nnode: {node}"),
                Ok(list) => list
                    .into_iter()
                    .map(|m| {
                        format!(
                            "snap_id: {}\nnode: {}\nlabel: {}\nfiles: {}\nbytes: {}",
                            m.id, m.node, m.label, m.files, m.bytes
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n"),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("RESTORE ") {
            let mut parts = rest.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some(node), Some(snap_id)) => match self.restore_snapshot(node, snap_id) {
                    Ok(()) => format!("OK restored {node} {snap_id}"),
                    Err(e) => format!("ERR {e}"),
                },
                _ => "ERR usage: RESTORE <node> <snap_id>".to_string(),
            }
        } else if let Some(rest) = cmd.strip_prefix("REACT ") {
            match parse_react_command(rest) {
                Ok((start_tag, max_time, seeds)) => {
                    match self.reactor_execute(start_tag, seeds, max_time) {
                        Ok(records) if records.is_empty() => "OK react\nreactions: 0".to_string(),
                        Ok(records) => {
                            let mut cards = vec![format!(
                                "OK react\nreactions: {}",
                                records.len()
                            )];
                            for r in records {
                                cards.push(format!(
                                    "tag: {}\nlevel: {}\nnode: {}\nin: {}\nout: {}",
                                    r.tag,
                                    r.level,
                                    r.node,
                                    format_kv_map(&r.inputs),
                                    format_kv_map(&r.outputs)
                                ));
                            }
                            cards.join("\n\n")
                        }
                        Err(e) => format!("ERR {e}"),
                    }
                }
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("TX_BEGIN_SUBGRAPH ") {
            let root = rest.trim();
            match self.tx_begin_subgraph(root) {
                Ok((tx_id, snaps)) => format_tx_group_reply("OK tx_begin", tx_id, "base_snap", &snaps),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(rest) = cmd.strip_prefix("TX_BEGIN ") {
            let nodes: Vec<&str> = rest.split_whitespace().collect();
            match self.tx_begin_group(&nodes) {
                Ok((tx_id, snaps)) => format_tx_group_reply("OK tx_begin", tx_id, "base_snap", &snaps),
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(target) = cmd.strip_prefix("TX_COMMIT ") {
            let target = target.trim();
            match self.tx_commit_group(target) {
                Ok((tx_id, snaps)) => {
                    format_tx_group_reply("OK tx_commit", tx_id, "commit_snap", &snaps)
                }
                Err(e) => format!("ERR {e}"),
            }
        } else if let Some(target) = cmd.strip_prefix("TX_ROLLBACK ") {
            let target = target.trim();
            match self.tx_rollback_group(target) {
                Ok((tx_id, snaps)) => {
                    format_tx_group_reply("OK tx_rollback", tx_id, "restored_snap", &snaps)
                }
                Err(e) => format!("ERR {e}"),
            }
        } else {
            format!("ERR unknown command '{cmd}'")
        };

        if let Err(e) = linux::send_text(fd.as_raw_fd(), &reply) {
            self.record_supervisor_io_error("control.reply", &e);
            self.broadcast_control_events();
        }
        Ok(())
    }
}

fn format_tx_group_reply(
    header: &str,
    tx_id: u64,
    snap_key: &str,
    snaps: &BTreeMap<String, String>,
) -> String {
    if snaps.len() == 1 {
        let (node, snap) = snaps.iter().next().unwrap();
        format!("{header}\nnode: {node}\ntx_id: {tx_id}\n{snap_key}: {snap}")
    } else {
        let members: Vec<String> = snaps.iter().map(|(n, s)| format!("{n}={s}")).collect();
        format!(
            "{header}\ntx_id: {tx_id}\nnodes: {}\n{snap_key}s: {}",
            snaps.keys().cloned().collect::<Vec<_>>().join(", "),
            members.join(", ")
        )
    }
}

