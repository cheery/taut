//! Deterministic Lingua Franca Reactor coordinator and disposable node smoke-probe.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::canvas::Canvas;
use crate::card::{Card, LogicalTag};
use crate::freezer::ProcessController;
use crate::linux::{self, POLLIN, PollFd};

use super::{Lease, NodeState, ReactionRecord, Supervisor, SupervisorEvent};

impl<C: ProcessController> Supervisor<C> {
    pub fn probe_node_card(
        &mut self,
        node_name: &str,
        card: &str,
        timeout: Duration,
    ) -> io::Result<String> {
        self.require_no_andon()?;
        let idx = self.lookup(node_name)?;

        let (lease_r, lease_w) = linux::lease_pipe()?;
        let (sup_data, child_data) = linux::seqpacket_pair()?;
        let lease_id = self.next_lease_id;
        self.next_lease_id += 1;

        self.nodes[idx].inbound_leases.push(Lease {
            id: lease_id,
            from: "verify".to_string(),
            read_fd: lease_r,
        });

        let probe_res: io::Result<String> = (|| {
            self.reconcile_node(idx)?;
            let target_ctrl = self.nodes[idx]
                .ctrl_fd
                .as_ref()
                .ok_or_else(|| {
                    io::Error::other(format!("node '{node_name}' control socket unavailable"))
                })?
                .as_raw_fd();
            linux::send_packet_with_fds(target_ctrl, b"ACCEPT verify", &[child_data.as_raw_fd()])?;
            drop(child_data);

            linux::send_text(sup_data.as_raw_fd(), card)?;

            let deadline = Instant::now() + timeout;
            loop {
                self.step(Duration::from_millis(10))?;

                let mut pfd = [PollFd {
                    fd: sup_data.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                }];
                if linux::poll_fds(&mut pfd, 0)? > 0 && pfd[0].revents != 0 {
                    match linux::recv_packet_with_fds(sup_data.as_raw_fd())? {
                        Some((bytes, _)) => {
                            return Ok(String::from_utf8_lossy(&bytes).into_owned());
                        }
                        None => {
                            // Give pidfd/stderr a brief turn to surface crash reason if node died.
                            let _ = self.step(Duration::from_millis(10));
                            let detail = self.nodes[idx]
                                .last_error
                                .clone()
                                .unwrap_or_else(|| "closed channel before replying".to_string());
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, detail));
                        }
                    }
                }

                if let Some(ref andon) = self.andon {
                    return Err(io::Error::other(format!(
                        "andon triggered ({}: {})",
                        andon.source, andon.reason
                    )));
                }
                if matches!(self.nodes[idx].state, NodeState::Stopped) {
                    let detail = self.nodes[idx]
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "exited before replying".to_string());
                    return Err(io::Error::other(detail));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("verify probe timed out after {}ms", timeout.as_millis()),
                    ));
                }
            }
        })();

        drop(sup_data);
        drop(lease_w);
        if let Err(e) = self.drop_lease(idx, lease_id) {
            self.record_supervisor_io_error(&format!("verify.drop_lease({node_name})"), &e);
        }
        self.shutdown_all()?;
        probe_res
    }

    /// Execute a deterministic Lingua Franca Reactor wave starting from `seeds` at `start_tag`
    /// up to logical time `max_time` (inclusive).
    ///
    /// - Pull-activates each reactor node on demand (spawn or thaw under Landlock + cgroup v2).
    /// - Runs all triggered reactors at the same topological level **in parallel** across real OS
    ///   processes, waiting at a strict level barrier before dispatching level `L + 1`.
    /// - Routes `out.<port>` cards along declared Canvas `wires` (zero-delay at same tag, or
    ///   `after_time > 0` at `(t + after_time, 0)`).
    /// - Releases temporary reactor leases when the wave completes so unpinned reactors enter
    ///   normal `cgroup.freeze` hysteresis.
    pub fn reactor_execute(
        &mut self,
        start_tag: LogicalTag,
        seeds: Vec<(String, String, String)>,
        max_time: u64,
    ) -> io::Result<Vec<ReactionRecord>> {
        self.require_no_andon()?;

        // Compute deterministic Reactor topological levels from current Canvas wires.
        let mut canvas_view = Canvas::new();
        for node in &self.nodes {
            canvas_view.add_node(node.spec.clone());
        }
        canvas_view.wires = self.wires.clone();
        let levels = canvas_view
            .reactor_levels()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let max_level = levels.values().copied().max().unwrap_or(0);

        // Superdense event queue: LogicalTag -> node_name -> port_name -> value.
        let mut queue: BTreeMap<LogicalTag, BTreeMap<String, BTreeMap<String, String>>> =
            BTreeMap::new();
        for (node, port, val) in seeds {
            let idx = self.lookup(&node)?;
            if !self.nodes[idx].spec.in_ports.iter().any(|p| p == &port) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("node '{node}' has no declared input port '{port}'"),
                ));
            }
            let ptype = self.nodes[idx].spec.in_port_type(&port);
            if let Err(reason) = ptype.validate_value(&val) {
                let msg = format!("contract violation: input '{node}.{port}' {reason}");
                self.record_fault(&node, "contract_error", &msg, Vec::new());
                self.broadcast_control_events();
                return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
            }
            queue
                .entry(start_tag)
                .or_default()
                .entry(node)
                .or_default()
                .insert(port, val);
        }

        // Hold temporary reactor leases for the duration of this logical wave.
        let mut temp_leases: Vec<(usize, u64, OwnedFd)> = Vec::new();
        let mut records: Vec<ReactionRecord> = Vec::new();

        let wave_result: io::Result<()> = (|| {
            while let Some((&tag, _)) = queue.first_key_value() {
                if tag.time > max_time {
                    break;
                }

                for lvl in 0..=max_level {
                    // Collect all nodes at this exact topological level ready at `tag`.
                    let ready_nodes: Vec<(String, BTreeMap<String, String>)> = {
                        let Some(by_node) = queue.get_mut(&tag) else {
                            break;
                        };
                        let matching: Vec<String> = by_node
                            .keys()
                            .filter(|n| levels.get(*n).copied().unwrap_or(0) == lvl)
                            .cloned()
                            .collect();
                        matching
                            .into_iter()
                            .filter_map(|n| by_node.remove(&n).map(|ports| (n, ports)))
                            .collect()
                    };

                    if ready_nodes.is_empty() {
                        continue;
                    }

                    // 1. Dispatch all nodes at level `lvl` concurrently (parallel OS processes!).
                    struct InFlight {
                        node: String,
                        inputs: BTreeMap<String, String>,
                        data_fd: OwnedFd,
                        reply: Option<String>,
                    }
                    let mut inflight: Vec<InFlight> = Vec::with_capacity(ready_nodes.len());

                    for (node_name, inputs) in ready_nodes {
                        let idx = self.lookup(&node_name)?;
                        if !temp_leases.iter().any(|(i, _, _)| *i == idx) {
                            let (lease_r, lease_w) = linux::lease_pipe()?;
                            let lease_id = self.next_lease_id;
                            self.next_lease_id += 1;
                            self.nodes[idx].inbound_leases.push(Lease {
                                id: lease_id,
                                from: "reactor".to_string(),
                                read_fd: lease_r,
                            });
                            temp_leases.push((idx, lease_id, lease_w));
                            self.reconcile_node(idx)?;
                        }

                        let (sup_data, child_data) = linux::seqpacket_pair()?;
                        let target_ctrl = self.nodes[idx]
                            .ctrl_fd
                            .as_ref()
                            .ok_or_else(|| {
                                io::Error::other(format!("reactor '{node_name}' control unavailable"))
                            })?
                            .as_raw_fd();
                        linux::send_packet_with_fds(
                            target_ctrl,
                            b"ACCEPT reactor",
                            &[child_data.as_raw_fd()],
                        )?;
                        drop(child_data);

                        let mut card = Card::new()
                            .with_header("op", "react")
                            .with_header("tag", tag.to_string());
                        for (port, val) in &inputs {
                            card = card.with_header(format!("in.{port}"), val);
                        }
                        linux::send_text(sup_data.as_raw_fd(), &card.render())?;

                        inflight.push(InFlight {
                            node: node_name,
                            inputs,
                            data_fd: sup_data,
                            reply: None,
                        });
                    }

                    // 2. Strict level barrier: wait until ALL parallel nodes at level `lvl` reply.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while inflight.iter().any(|f| f.reply.is_none()) {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("reactor level {lvl} barrier timed out at tag {tag}"),
                            ));
                        }
                        let mut pfds: Vec<PollFd> = Vec::new();
                        let mut idxs: Vec<usize> = Vec::new();
                        for (i, f) in inflight.iter().enumerate() {
                            if f.reply.is_none() {
                                pfds.push(PollFd {
                                    fd: f.data_fd.as_raw_fd(),
                                    events: POLLIN,
                                    revents: 0,
                                });
                                idxs.push(i);
                            }
                        }
                        let timeout_ms = rem.as_millis().min(500) as i32;
                        if linux::poll_fds(&mut pfds, timeout_ms)? > 0 {
                            for (pfd, &i) in pfds.iter().zip(idxs.iter()) {
                                if pfd.revents == 0 {
                                    continue;
                                }
                                match linux::recv_packet_with_fds(inflight[i].data_fd.as_raw_fd())? {
                                    Some((bytes, _)) => {
                                        let txt = String::from_utf8_lossy(&bytes).into_owned();
                                        inflight[i].reply = Some(txt);
                                    }
                                    None => {
                                        return Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            format!(
                                                "reactor '{}' closed channel before replying at tag {tag}",
                                                inflight[i].node
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    }

                    // 3. Process outputs in canonical node order and route along wires.
                    for item in inflight {
                        let raw_reply = item.reply.unwrap_or_default();
                        let parsed = Card::parse(&raw_reply);
                        if let Some(err) = parsed.header("error") {
                            return Err(io::Error::other(format!(
                                "reactor '{}' failed at tag {tag}: {err}",
                                item.node
                            )));
                        }
                        let mut outputs: BTreeMap<String, String> = BTreeMap::new();
                        let node_idx = self.lookup(&item.node)?;
                        for (k, v) in &parsed.headers {
                            if let Some(port) = k.strip_prefix("out.") {
                                // Enforce declared output interface & port contract type!
                                if !self.nodes[node_idx].spec.out_ports.iter().any(|p| p == port) {
                                    let msg = format!(
                                        "contract violation: '{}' emitted undeclared output port '{port}' at tag {tag}",
                                        item.node
                                    );
                                    self.record_fault(&item.node, "contract_error", &msg, Vec::new());
                                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                                }
                                let ptype = self.nodes[node_idx].spec.out_port_type(port);
                                if let Err(reason) = ptype.validate_value(v) {
                                    let msg = format!(
                                        "contract violation: output '{}.{port}' {reason} at tag {tag}",
                                        item.node
                                    );
                                    self.record_fault(&item.node, "contract_error", &msg, Vec::new());
                                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                                }
                                outputs.insert(port.to_string(), v.clone());
                            }
                        }

                        // Route emitted outputs along declared Canvas wires.
                        for (port, val) in &outputs {
                            for w in &self.wires {
                                if w.from_node == item.node && w.from_port == *port {
                                    let dst_tag = tag.after(w.after_time);
                                    queue
                                        .entry(dst_tag)
                                        .or_default()
                                        .entry(w.to_node.clone())
                                        .or_default()
                                        .insert(w.to_port.clone(), val.clone());
                                }
                            }
                        }

                        let in_str = format_kv_map(&item.inputs);
                        let out_str = format_kv_map(&outputs);
                        self.events.push(SupervisorEvent::ReactorReaction {
                            tag,
                            level: lvl,
                            node: item.node.clone(),
                            inputs: in_str,
                            outputs: out_str,
                        });
                        records.push(ReactionRecord {
                            tag,
                            level: lvl,
                            node: item.node,
                            inputs: item.inputs,
                            outputs,
                        });
                    }
                }

                queue.remove(&tag);
            }
            Ok(())
        })();

        // Release temporary reactor leases cleanly so idle reactors enter cgroup.freeze hysteresis.
        for (idx, lease_id, lease_w) in temp_leases {
            drop(lease_w);
            if let Err(e) = self.drop_lease(idx, lease_id) {
                let name = self.nodes[idx].spec.name.clone();
                self.record_supervisor_io_error(&format!("reactor.drop_lease({name})"), &e);
            }
        }
        if let Err(ref e) = wave_result {
            self.record_fault("reactor", "reactor_error", e.to_string(), Vec::new());
        }
        self.broadcast_control_events();

        wave_result?;
        Ok(records)
    }

}

pub(super) fn format_kv_map(map: &BTreeMap<String, String>) -> String {
    if map.is_empty() {
        return "none".to_string();
    }
    map.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `REACT <tag> [until=<max_t>] <node.port=value> [...]`.
pub(super) fn parse_react_command(rest: &str) -> Result<(LogicalTag, u64, Vec<(String, String, String)>), String> {
    let mut tokens = rest.split_whitespace();
    let tag_tok = tokens
        .next()
        .ok_or_else(|| "usage: REACT <time[,microstep]> [until=<max_t>] <node.port=val> ...".to_string())?;
    let start_tag = LogicalTag::parse(tag_tok)
        .ok_or_else(|| format!("invalid logical tag '{tag_tok}'"))?;
    let mut max_time = start_tag.time;
    let mut seeds = Vec::new();

    for tok in tokens {
        if let Some(u) = tok.strip_prefix("until=") {
            max_time = u
                .parse::<u64>()
                .map_err(|_| format!("invalid until value '{u}'"))?;
        } else if let Some((lhs, val)) = tok.split_once('=') {
            let (node, port) = lhs
                .split_once('.')
                .ok_or_else(|| format!("expected 'node.port=value', got '{tok}'"))?;
            seeds.push((node.to_string(), port.to_string(), val.to_string()));
        } else {
            return Err(format!("invalid REACT token '{tok}'"));
        }
    }
    if seeds.is_empty() {
        return Err("REACT requires at least one <node.port=value> seed".to_string());
    }
    Ok((start_tag, max_time, seeds))
}

