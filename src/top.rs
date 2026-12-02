//! Calm, zero-dependency live terminal dashboard (`taut top`).
//!
//! Multiplexes `WATCH` events via `poll()` (zero busy-polling, immediate event wakeup) and
//! renders a low-noise overview of Canvas footprint (Running / Frozen / Stopped, memory usage),
//! Kanban WIP slots, Andon cord status, node table, and recent events.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

use crate::control::{open_watch, recv_watch_card, send_command};
use crate::linux::{self, POLLERR, POLLHUP, POLLIN, PollFd};

const MAX_RECENT_EVENTS: usize = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeRow {
    pub name: String,
    pub state: String,
    pub pid: Option<String>,
    pub pinned: bool,
    pub leases: usize,
    pub memory_current: Option<u64>,
    pub memory_max: Option<u64>,
    pub cpu_usage_usec: Option<u64>,
    pub tx: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanvasSnapshot {
    pub backend: String,
    pub andon: String,
    pub wip: String,
    pub faults: usize,
    pub pending_reviews: usize,
    pub last_fault: Option<String>,
    pub journal_error: Option<String>,
    pub nodes: Vec<NodeRow>,
}

impl CanvasSnapshot {
    pub fn is_andon_halted(&self) -> bool {
        self.andon.starts_with("halted")
    }

    pub fn footprint_counts(&self) -> (usize, usize, usize, usize) {
        let mut running = 0usize;
        let mut frozen = 0usize;
        let mut stopped = 0usize;
        let mut other = 0usize;
        for n in &self.nodes {
            match n.state.as_str() {
                "running" => running += 1,
                "frozen" => frozen += 1,
                "stopped" => stopped += 1,
                _ => other += 1,
            }
        }
        (running, frozen, stopped, other)
    }

    pub fn total_memory_current(&self) -> Option<u64> {
        let mut any = false;
        let mut sum = 0u64;
        for n in &self.nodes {
            if let Some(cur) = n.memory_current {
                any = true;
                sum = sum.saturating_add(cur);
            }
        }
        any.then_some(sum)
    }

    pub fn total_cpu_usage_usec(&self) -> Option<u64> {
        let mut any = false;
        let mut sum = 0u64;
        for n in &self.nodes {
            if let Some(us) = n.cpu_usage_usec {
                any = true;
                sum = sum.saturating_add(us);
            }
        }
        any.then_some(sum)
    }
}

/// Parse multi-card `STATUS` response text into a structured [`CanvasSnapshot`].
pub fn parse_status_cards(raw: &str) -> CanvasSnapshot {
    let mut snap = CanvasSnapshot::default();
    for card in raw.split("\n\n").map(str::trim).filter(|c| !c.is_empty()) {
        let mut fields = BTreeMap::new();
        for line in card.lines() {
            if let Some((k, v)) = line.split_once(':') {
                fields.insert(k.trim(), v.trim());
            }
        }
        if let Some(&backend) = fields.get("backend") {
            snap.backend = backend.to_string();
            snap.andon = fields.get("andon").copied().unwrap_or("clear").to_string();
            snap.wip = fields.get("wip").copied().unwrap_or("0/unlimited").to_string();
            snap.faults = fields
                .get("faults")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            snap.pending_reviews = fields
                .get("pending_reviews")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            snap.last_fault = fields.get("last_fault").map(|s| (*s).to_string());
            snap.journal_error = fields.get("journal_error").map(|s| (*s).to_string());
        } else if let Some(&name) = fields.get("node") {
            snap.nodes.push(NodeRow {
                name: name.to_string(),
                state: fields.get("state").copied().unwrap_or("unknown").to_string(),
                pid: fields.get("pid").map(|s| (*s).to_string()),
                pinned: fields.get("pinned").copied() == Some("true"),
                leases: fields
                    .get("leases")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
                memory_current: fields.get("memory_current").and_then(|s| s.parse().ok()),
                memory_max: fields.get("memory_max").and_then(|s| s.parse().ok()),
                cpu_usage_usec: fields.get("cpu_usage_usec").and_then(|s| s.parse().ok()),
                tx: fields.get("tx").map(|s| (*s).to_string()),
                last_error: fields.get("last_error").map(|s| (*s).to_string()),
            });
        }
    }
    snap
}

/// Compress a multi-line `SupervisorEvent` card into a calm single-line summary.
pub fn summarize_event_card(card: &str) -> Option<String> {
    let mut fields = BTreeMap::new();
    for line in card.lines() {
        if let Some((k, v)) = line.split_once(':') {
            fields.insert(k.trim(), v.trim());
        }
    }
    let seq = fields.get("seq").copied()?;
    let ev = fields.get("event").copied()?;
    let detail = match ev {
        "spawned" | "frozen" | "thawed" | "stopping" | "killed" | "quiesced" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let pid = fields.get("pid").copied().unwrap_or("?");
            format!("{node} (pid={pid})")
        }
        "quiescing" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let reason = fields.get("reason").copied().unwrap_or("");
            format!("{node} ({reason})")
        }
        "exited" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let status = fields.get("status").copied().unwrap_or("?");
            format!("{node} (status={status})")
        }
        "confined" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let sd = fields.get("state_dir").copied().unwrap_or("none");
            format!("{node} (state={sd})")
        }
        "pull_granted" | "lease_released" => {
            let from = fields.get("from").copied().unwrap_or("?");
            let to = fields.get("to").copied().unwrap_or("?");
            let id = fields.get("lease_id").copied().unwrap_or("?");
            format!("{from} -> {to} (lease={id})")
        }
        "pull_rejected" => {
            let from = fields.get("from").copied().unwrap_or("?");
            let to = fields.get("to").copied().unwrap_or("?");
            let reason = fields.get("reason").copied().unwrap_or("");
            format!("{from} -x-> {to} ({reason})")
        }
        "andon_pulled" => {
            let src = fields.get("source").copied().unwrap_or("?");
            let reason = fields.get("reason").copied().unwrap_or("");
            format!("{src}: {reason}")
        }
        "andon_cleared" => {
            let resumed = fields.get("resumed_nodes").copied().unwrap_or("none");
            format!("resumed={resumed}")
        }
        "wip_limit_hit" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let cur = fields.get("current").copied().unwrap_or("?");
            let lim = fields.get("limit").copied().unwrap_or("?");
            format!("{node} ({cur}/{lim})")
        }
        "oom_killed" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let mem = fields.get("memory_max").copied().unwrap_or("?");
            format!("{node} (memory_max={mem})")
        }
        "snapshot_created" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let id = fields.get("snap_id").copied().unwrap_or("?");
            format!("{node} ({id})")
        }
        "state_restored" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let id = fields.get("snap_id").copied().unwrap_or("?");
            format!("{node} <- {id}")
        }
        "tx_started" | "tx_committed" | "tx_rolled_back" => {
            let node = fields.get("node").copied().unwrap_or("?");
            let tx = fields.get("tx_id").copied().unwrap_or("?");
            format!("{node} (tx={tx})")
        }
        "reactor_reaction" => {
            let tag = fields.get("tag").copied().unwrap_or("?");
            let node = fields.get("node").copied().unwrap_or("?");
            let out = fields.get("out").copied().unwrap_or("none");
            format!("tag={tag} {node} -> {out}")
        }
        "session_saved" | "session_restored" => {
            let pinned = fields.get("pinned").copied().unwrap_or("none");
            format!("pinned={pinned}")
        }
        "supervisor_error" => {
            let ctx = fields.get("context").copied().unwrap_or("?");
            let err = fields.get("error").copied().unwrap_or("");
            format!("{ctx}: {err}")
        }
        "review_proposed" => {
            let id = fields.get("review_id").copied().unwrap_or("?");
            let kind = fields.get("kind").copied().unwrap_or("?");
            let risk = fields.get("risk_level").copied().unwrap_or("none");
            let summary = fields.get("summary").copied().unwrap_or("");
            format!("#{id} [{kind}/risk={risk}] {summary}")
        }
        "review_resolved" => {
            let id = fields.get("review_id").copied().unwrap_or("?");
            let outcome = fields.get("outcome").copied().unwrap_or("?");
            let note = fields.get("note").copied().unwrap_or("");
            format!("#{id} {outcome} ({note})")
        }
        _ => String::new(),
    };
    Some(format!("#{seq:<4} {ev:<17} {detail}").trim_end().to_string())
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1}G", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1}M", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.0}K", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes}B")
    }
}

pub fn format_cpu_time(usec: u64) -> String {
    if usec == 0 {
        "0ms".to_string()
    } else if usec < 1_000 {
        "<1ms".to_string()
    } else if usec < 1_000_000 {
        format!("{}ms", usec / 1_000)
    } else if usec < 60_000_000 {
        format!("{:.2}s", usec as f64 / 1_000_000.0)
    } else {
        let total_secs = usec / 1_000_000;
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        format!("{mins}m{secs:02}s")
    }
}

/// Render a calm, 80-column-friendly Canvas overview frame.
pub fn render_dashboard(snap: &CanvasSnapshot, recent_events: &[String], use_ansi: bool) -> String {
    let (bold, dim, green, cyan, red, yellow, reset) = if use_ansi {
        (
            "\x1b[1m",
            "\x1b[2m",
            "\x1b[32m",
            "\x1b[36m",
            "\x1b[1;31m",
            "\x1b[33m",
            "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let (running, frozen, stopped, other) = snap.footprint_counts();
    let mem_total = snap
        .total_memory_current()
        .map(format_bytes)
        .unwrap_or_else(|| "-".to_string());
    let cpu_total = snap
        .total_cpu_usage_usec()
        .map(format_cpu_time)
        .unwrap_or_else(|| "-".to_string());

    let andon_badge = if snap.is_andon_halted() {
        format!("{red}ANDON: {}{reset}", snap.andon.to_uppercase())
    } else {
        format!("{green}ANDON: CLEAR{reset}")
    };
    let faults_badge = if snap.faults > 0 {
        format!("{yellow}FAULTS: {}{reset}", snap.faults)
    } else {
        "FAULTS: 0".to_string()
    };

    let mut header_line = format!(
        "{bold}TAUT CANVAS{reset}  [{}]  {andon_badge}  WIP: {}  {faults_badge}",
        snap.backend, snap.wip
    );
    if snap.pending_reviews > 0 {
        header_line.push_str(&format!("  {yellow}REVIEWS: {}{reset}", snap.pending_reviews));
    }
    let mut out = Vec::new();
    out.push(header_line);

    let mut footprint = format!(
        "Footprint: {running} running  {frozen} frozen  {stopped} stopped"
    );
    if other > 0 {
        footprint.push_str(&format!("  {other} transitioning"));
    }
    footprint.push_str(&format!("  |  Mem: {mem_total}  |  CPU: {cpu_total}"));
    out.push(footprint);

    if let Some(ref lf) = snap.last_fault {
        out.push(format!("{yellow}Last fault: {lf}{reset}"));
    }
    if let Some(ref je) = snap.journal_error {
        out.push(format!("{red}Journal error: {je}{reset}"));
    }

    out.push("-".repeat(78));
    out.push(format!(
        "{bold}{:<16} {:<10} {:<7} {:<4} {:<6} {:<13} {:<8} {}{reset}",
        "NODE", "STATE", "PID", "PIN", "LEASES", "MEM", "CPU", "DETAIL"
    ));

    for n in &snap.nodes {
        let state_colored = match n.state.as_str() {
            "running" => format!("{green}{:<10}{reset}", n.state),
            "frozen" => format!("{cyan}{:<10}{reset}", n.state),
            "stopped" => format!("{dim}{:<10}{reset}", n.state),
            _ => format!("{yellow}{:<10}{reset}", n.state),
        };
        let pid_str = n.pid.as_deref().unwrap_or("-");
        let pin_str = if n.pinned { "yes" } else { "no" };
        let mem_str = match (n.memory_current, n.memory_max) {
            (Some(c), Some(m)) => format!("{}/{}", format_bytes(c), format_bytes(m)),
            (Some(c), None) => format_bytes(c),
            (None, Some(m)) => format!("-/{}", format_bytes(m)),
            (None, None) => "-".to_string(),
        };
        let cpu_str = n
            .cpu_usage_usec
            .map(format_cpu_time)
            .unwrap_or_else(|| "-".to_string());
        let detail = if let Some(ref err) = n.last_error {
            format!("{red}err: {}{reset}", truncate_str(err, 32))
        } else if let Some(ref tx) = n.tx {
            format!("tx={tx}")
        } else {
            "-".to_string()
        };
        out.push(format!(
            "{:<16} {state_colored} {:<7} {:<4} {:<6} {:<13} {:<8} {detail}",
            truncate_str(&n.name, 16),
            pid_str,
            pin_str,
            n.leases,
            mem_str,
            cpu_str,
        ));
    }

    out.push(String::new());
    out.push(format!("{bold}RECENT EVENTS{reset}"));
    if recent_events.is_empty() {
        out.push(format!("  {dim}(none yet){reset}"));
    } else {
        for ev in recent_events {
            out.push(format!("  {ev}"));
        }
    }

    out.join("\n")
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Seed the recent-event ring buffer from `EVENTS` on the running daemon.
fn fetch_recent_events(sock: &Path) -> VecDeque<String> {
    let mut ring = VecDeque::with_capacity(MAX_RECENT_EVENTS);
    if let Ok(raw) = send_command(sock, "EVENTS") {
        for card in raw.split("\n\n").map(str::trim).filter(|c| !c.is_empty()) {
            if let Some(line) = summarize_event_card(card) {
                if ring.len() >= MAX_RECENT_EVENTS {
                    ring.pop_front();
                }
                ring.push_back(line);
            }
        }
    }
    ring
}

/// Run the calm live `taut top` dashboard (or a single clean frame when `once == true`).
pub fn run_top(
    sock: &Path,
    once: bool,
    interval: Duration,
    use_ansi: bool,
) -> io::Result<()> {
    let mut recent = fetch_recent_events(sock);
    let raw_status = send_command(sock, "STATUS")?;
    let snap = parse_status_cards(&raw_status);

    let stdout = io::stdout();
    let mut out = stdout.lock();

    if once {
        let lines: Vec<String> = recent.iter().cloned().collect();
        writeln!(out, "{}", render_dashboard(&snap, &lines, use_ansi))?;
        out.flush()?;
        return Ok(());
    }

    linux::install_shutdown_handlers();
    let watch_fd = open_watch(sock)?;
    let timeout_ms = interval.as_millis().clamp(50, i32::MAX as u128) as i32;

    loop {
        let raw_status = match send_command(sock, "STATUS") {
            Ok(s) => s,
            Err(_) => break,
        };
        let snap = parse_status_cards(&raw_status);
        let lines: Vec<String> = recent.iter().cloned().collect();
        let frame = render_dashboard(&snap, &lines, use_ansi);

        if use_ansi {
            write!(out, "\x1b[2J\x1b[H{frame}\n\n\x1b[2m[Ctrl-C to exit]\x1b[0m\n")?;
        } else {
            writeln!(out, "{frame}\n")?;
        }
        out.flush()?;

        if linux::shutdown_requested() {
            break;
        }

        let mut pfd = [PollFd {
            fd: watch_fd.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        }];
        match linux::poll_fds(&mut pfd, timeout_ms) {
            Ok(0) => {}
            Ok(_) => {
                if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                    // Drain all queued watch cards before re-rendering once.
                    loop {
                        match recv_watch_card(&watch_fd)? {
                            None => return Ok(()),
                            Some(card) => {
                                if let Some(line) = summarize_event_card(&card) {
                                    if recent.len() >= MAX_RECENT_EVENTS {
                                        recent.pop_front();
                                    }
                                    recent.push_back(line);
                                }
                            }
                        }
                        let mut check = [PollFd {
                            fd: watch_fd.as_raw_fd(),
                            events: POLLIN,
                            revents: 0,
                        }];
                        if linux::poll_fds(&mut check, 0).unwrap_or(0) == 0 {
                            break;
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if linux::shutdown_requested() {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_cards_summarizes_events_and_renders_calm_dashboard() {
        let status = "\
backend: cgroup-v2
andon: clear
wip: 1/2
faults: 0

node: store
state: running
pid: 1001
pinned: false
leases: 1
memory_max: 67108864
memory_current: 4194304
cpu_usage_usec: 120000

node: py-tools
state: frozen
pid: 1002
pinned: false
leases: 0
memory_max: 268435456
memory_current: 10485760
cpu_usage_usec: 30000

node: worker
state: stopped
pinned: true
leases: 0
";
        let snap = parse_status_cards(status);
        assert_eq!(snap.backend, "cgroup-v2");
        assert_eq!(snap.wip, "1/2");
        assert_eq!(snap.footprint_counts(), (1, 1, 1, 0));
        assert_eq!(snap.total_memory_current(), Some(14 * 1024 * 1024));
        assert_eq!(snap.total_cpu_usage_usec(), Some(150_000));
        assert_eq!(format_cpu_time(0), "0ms");
        assert_eq!(format_cpu_time(500), "<1ms");
        assert_eq!(format_cpu_time(150_000), "150ms");
        assert_eq!(format_cpu_time(1_250_000), "1.25s");
        assert_eq!(format_cpu_time(125_000_000), "2m05s");

        let ev = summarize_event_card("seq: 7\nevent: pull_granted\nfrom: worker\nto: store\nlease_id: 2")
            .expect("summarize event");
        assert!(ev.contains("#7") && ev.contains("pull_granted") && ev.contains("worker -> store"));

        let rendered = render_dashboard(&snap, &[ev], false);
        assert!(rendered.contains("TAUT CANVAS  [cgroup-v2]  ANDON: CLEAR  WIP: 1/2  FAULTS: 0"), "{rendered}");
        assert!(rendered.contains("Footprint: 1 running  1 frozen  1 stopped  |  Mem: 14.0M  |  CPU: 150ms"), "{rendered}");
        assert!(rendered.contains("4.0M/64.0M"), "{rendered}");
        assert!(rendered.contains("120ms"), "{rendered}");
        assert!(rendered.contains("10.0M/256.0M"), "{rendered}");
    }
}
