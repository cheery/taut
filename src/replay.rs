//! Automated Kaizen Replay (`taut replay`).
//!
//! Parses a plain-text Kaizen session journal (`--log`), resolves the exact historical
//! snapshots per Local-Stateful node as of `--from <seq>`, restores them (into a disposable
//! zero-residue sandbox by default, or live `state_dir`s with `--apply`), and deterministically
//! re-runs either:
//! - a single step (`--call <node> <card>`) — e.g. retrying a failed step with modified input,
//! - a Lingua Franca Reactor wave (`--react <spec>`, or auto-extracted directly from the
//!   journal's `reactor_reaction` trace at/after `--from <seq>`, with bit-for-bit trace diff),
//! - or a pure historical snapshot rewind verification.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::canvas::Canvas;
use crate::card::LogicalTag;
use crate::freezer::ProcessController;
use crate::journal::Journal;
use crate::snapshot::SnapshotStore;
use crate::supervisor::{ReactionRecord, Supervisor};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub seq: usize,
    pub t_ms: u128,
    pub event: String,
    pub fields: BTreeMap<String, String>,
}

impl JournalEntry {
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }
}

/// Parse a Kaizen session journal file into structured [`JournalEntry`] records.
pub fn parse_journal_file(path: &Path) -> io::Result<Vec<JournalEntry>> {
    let cards = Journal::read_cards(path)?;
    parse_journal_cards(&cards)
}

pub fn parse_journal_cards(cards: &[String]) -> io::Result<Vec<JournalEntry>> {
    let mut entries = Vec::with_capacity(cards.len());
    for card in cards {
        let mut seq: Option<usize> = None;
        let mut t_ms: u128 = 0;
        let mut event: Option<String> = None;
        let mut fields = BTreeMap::new();

        for raw in card.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                match k {
                    "seq" => {
                        seq = v.parse::<usize>().ok();
                    }
                    "t_ms" => {
                        t_ms = v.parse::<u128>().unwrap_or(0);
                    }
                    "event" => {
                        event = Some(v.to_string());
                    }
                    other => {
                        fields.insert(other.to_string(), v.to_string());
                    }
                }
            }
        }

        if let (Some(seq), Some(event)) = (seq, event) {
            entries.push(JournalEntry {
                seq,
                t_ms,
                event,
                fields,
            });
        }
    }
    Ok(entries)
}

/// Resolve the latest active snapshot ID for every Local-Stateful node as of `seq <= from_seq`.
pub fn resolve_snapshots_at(entries: &[JournalEntry], from_seq: usize) -> BTreeMap<String, String> {
    let mut snaps = BTreeMap::new();
    for e in entries {
        if e.seq > from_seq {
            break;
        }
        let Some(node) = e.field("node") else {
            continue;
        };
        let snap_id = match e.event.as_str() {
            "snapshot_created" | "state_restored" => e.field("snap_id"),
            "tx_started" => e.field("base_snap"),
            "tx_committed" => e.field("commit_snap"),
            "tx_rolled_back" => e.field("restored_snap"),
            _ => None,
        };
        if let Some(id) = snap_id
            && !id.is_empty()
        {
            snaps.insert(node.to_string(), id.to_string());
        }
    }
    snaps
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedWave {
    pub start_tag: LogicalTag,
    pub max_time: u64,
    pub seeds: Vec<(String, String, String)>,
    pub original_trace: Vec<String>,
}

/// Extract the first contiguous `reactor_reaction` wave at or after `from_seq` from a journal.
pub fn extract_reactor_wave(entries: &[JournalEntry], from_seq: usize) -> Option<ExtractedWave> {
    let mut wave: Vec<&JournalEntry> = Vec::new();
    let mut started = false;
    for e in entries {
        if e.seq < from_seq {
            continue;
        }
        if e.event == "reactor_reaction" {
            started = true;
            wave.push(e);
        } else if started {
            // On-demand spawns/thaws of downstream reactors can interleave between levels
            // inside a single wave; any other event (e.g. lease_released, frozen, exited)
            // marks the end of the wave.
            if !matches!(e.event.as_str(), "spawned" | "confined" | "thawed") {
                break;
            }
        }
    }
    if wave.is_empty() {
        return None;
    }

    let first_tag = LogicalTag::parse(wave[0].field("tag")?)?;
    let mut max_time = first_tag.time;
    let mut seeds: Vec<(String, String, String)> = Vec::new();
    let mut original_trace: Vec<String> = Vec::with_capacity(wave.len());

    for e in &wave {
        let tag_str = e.field("tag").unwrap_or("0,0");
        let tag = LogicalTag::parse(tag_str)?;
        if tag.time > max_time {
            max_time = tag.time;
        }
        let lvl: usize = e.field("level").and_then(|s| s.parse().ok()).unwrap_or(0);
        let node = e.field("node").unwrap_or("");
        let in_str = e.field("in").unwrap_or("none");
        let out_str = e.field("out").unwrap_or("none");

        // Capture root seeds at the wave's starting logical tag and topological level 0.
        if tag == first_tag && lvl == 0 && in_str != "none" {
            for pair in in_str.split(',') {
                if let Some((port, val)) = pair.trim().split_once('=') {
                    seeds.push((
                        node.to_string(),
                        port.trim().to_string(),
                        val.trim().to_string(),
                    ));
                }
            }
        }
        original_trace.push(format!("{tag}|L{lvl}|{node}|in:{in_str}|out:{out_str}"));
    }

    if seeds.is_empty() {
        return None;
    }

    Some(ExtractedWave {
        start_tag: first_tag,
        max_time,
        seeds,
        original_trace,
    })
}

#[derive(Debug, Clone)]
pub enum ReplayAction {
    /// Auto-detect: replay reactor wave at/after `from_seq` if present, else verify snapshot rewind.
    Auto,
    /// Re-run a direct step card against `node` on the rewound state.
    Call { node: String, card: String },
    /// Re-run a Reactor wave with explicit (optionally modified) tag/until/seeds.
    React {
        start_tag: LogicalTag,
        max_time: u64,
        seeds: Vec<(String, String, String)>,
    },
}

#[derive(Debug, Clone)]
pub struct ReplayOptions {
    pub from_seq: usize,
    pub snapshots_dir: Option<PathBuf>,
    pub action: ReplayAction,
    pub apply: bool,
    pub timeout: Duration,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            from_seq: 1,
            snapshots_dir: None,
            action: ReplayAction::Auto,
            apply: false,
            timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub passed: bool,
    pub mode: &'static str,
    pub from_seq: usize,
    pub applied: bool,
    pub host_residue_clean: bool,
    pub backend: String,
    pub elapsed_ms: u128,
    pub restored_snapshots: BTreeMap<String, String>,
    pub call_node: Option<String>,
    pub call_card: Option<String>,
    pub reply: Option<String>,
    pub reactions: Vec<ReactionRecord>,
    pub trace_match: Option<&'static str>,
    pub error: Option<String>,
    pub stderr_tail: Vec<String>,
}

impl ReplayReport {
    pub fn format_cards(&self) -> String {
        let status = if self.passed { "pass" } else { "fail" };
        let residue = if self.applied {
            "applied_to_host"
        } else if self.host_residue_clean {
            "none"
        } else {
            "cleanup_error"
        };
        let snaps = if self.restored_snapshots.is_empty() {
            "none".to_string()
        } else {
            self.restored_snapshots
                .iter()
                .map(|(n, s)| format!("{n}={s}"))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mut header = vec![
            format!("replay: {status}"),
            format!("mode: {}", self.mode),
            format!("from_seq: {}", self.from_seq),
            format!("applied: {}", self.applied),
            format!("host_residue: {residue}"),
            format!("restored_snapshots: {snaps}"),
            format!("backend: {}", self.backend),
            format!("elapsed_ms: {}", self.elapsed_ms),
        ];
        if self.mode == "reactor" {
            header.push(format!("reactions: {}", self.reactions.len()));
            if let Some(tm) = self.trace_match {
                header.push(format!("trace_match: {tm}"));
            }
        }
        if let Some(ref err) = self.error {
            header.push(format!("error: {err}"));
        }
        if !self.stderr_tail.is_empty() {
            header.push("stderr_tail:".to_string());
            for l in &self.stderr_tail {
                header.push(format!("  {l}"));
            }
        }

        let mut cards = vec![header.join("\n")];

        if let (Some(node), Some(card)) = (&self.call_node, &self.call_card) {
            let mut detail = vec![format!("node: {node}"), format!("card: {card}")];
            if let Some(ref rep) = self.reply {
                detail.push(format!("reply: {rep}"));
            }
            cards.push(detail.join("\n"));
        }

        for r in &self.reactions {
            cards.push(format!(
                "tag: {}\nlevel: {}\nnode: {}\nin: {}\nout: {}",
                r.tag,
                r.level,
                r.node,
                format_kv(&r.inputs),
                format_kv(&r.outputs)
            ));
        }

        cards.join("\n\n")
    }
}

struct TempReplaySandbox {
    root: PathBuf,
}

impl TempReplaySandbox {
    fn create() -> io::Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "taut-replay-{}-{nonce}",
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

impl Drop for TempReplaySandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Rewind to the exact logged snapshot state at `opts.from_seq` from `journal_path` and
/// deterministically replay a step or Reactor wave (isolated dry-run by default; live with `--apply`).
pub fn replay_from_journal<C: ProcessController>(
    journal_path: &Path,
    canvas: &Canvas,
    controller: C,
    opts: &ReplayOptions,
) -> io::Result<ReplayReport> {
    let started = Instant::now();
    canvas
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let entries = parse_journal_file(journal_path)?;
    if entries.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("journal '{}' contains no event cards", journal_path.display()),
        ));
    }

    let resolved_snaps = resolve_snapshots_at(&entries, opts.from_seq);
    let journal_wave = extract_reactor_wave(&entries, opts.from_seq);

    // Prepare isolated sandbox (unless --apply explicitly targets live host state_dirs).
    let sandbox = if opts.apply {
        None
    } else {
        Some(TempReplaySandbox::create()?)
    };

    let mut run_canvas = Canvas::new();
    run_canvas.max_pinned = None;
    run_canvas.wires = canvas.wires.clone();
    for (name, spec) in &canvas.nodes {
        let mut s = spec.clone();
        s.pinned = false;
        s.cooldown = Duration::ZERO;
        if let Some(ref sb) = sandbox {
            s.rw_paths.clear();
            if s.state_dir.is_some() {
                s.state_dir = Some(sb.path().join("state").join(name));
            }
        }
        run_canvas.add_node(s);
    }

    // Restore every resolved snapshot for nodes present in the Canvas (if snapshots_dir provided).
    let mut restored_snapshots = BTreeMap::new();
    if let Some(ref snap_dir) = opts.snapshots_dir {
        let store = SnapshotStore::new(snap_dir)?;
        for (node, snap_id) in &resolved_snaps {
            if let Some(spec) = run_canvas.nodes.get(node)
                && let Some(ref state_dir) = spec.state_dir
            {
                store.restore_with_excludes(node, state_dir, snap_id, &spec.snapshot_exclude)?;
                restored_snapshots.insert(node.clone(), snap_id.clone());
            }
        }
    } else if !resolved_snaps.is_empty() && matches!(opts.action, ReplayAction::Call { .. } | ReplayAction::Auto) {
        // Only require --snapshots if the journal actually had snapshots to restore AND no reactor wave was found,
        // or if the user explicitly expects state rewind for a stateful call.
        if journal_wave.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "journal references snapshots at seq <= {} ({:?}) — pass --snapshots <dir> to rewind state",
                    opts.from_seq, resolved_snaps
                ),
            ));
        }
    }

    let backend = controller.backend_name().to_string();
    let mut sup = Supervisor::new(run_canvas, controller);

    let report = match &opts.action {
        ReplayAction::Call { node, card } => {
            match sup.probe_node_card(node, card, opts.timeout) {
                Ok(reply) => {
                    let failed = is_failure_card(&reply);
                    let stderr_tail = sup.node_stderr_lines(node).unwrap_or_default();
                    ReplayReport {
                        passed: !failed,
                        mode: "call",
                        from_seq: opts.from_seq,
                        applied: opts.apply,
                        host_residue_clean: true,
                        backend,
                        elapsed_ms: started.elapsed().as_millis(),
                        restored_snapshots,
                        call_node: Some(node.clone()),
                        call_card: Some(card.clone()),
                        reply: Some(reply.clone()),
                        reactions: Vec::new(),
                        trace_match: None,
                        error: failed.then(|| format!("replayed step returned failure card: {reply}")),
                        stderr_tail,
                    }
                }
                Err(e) => {
                    let stderr_tail = sup.node_stderr_lines(node).unwrap_or_default();
                    ReplayReport {
                        passed: false,
                        mode: "call",
                        from_seq: opts.from_seq,
                        applied: opts.apply,
                        host_residue_clean: true,
                        backend,
                        elapsed_ms: started.elapsed().as_millis(),
                        restored_snapshots,
                        call_node: Some(node.clone()),
                        call_card: Some(card.clone()),
                        reply: None,
                        reactions: Vec::new(),
                        trace_match: None,
                        error: Some(e.to_string()),
                        stderr_tail,
                    }
                }
            }
        }
        ReplayAction::React {
            start_tag,
            max_time,
            seeds,
        } => {
            let orig_trace = journal_wave.as_ref().map(|w| w.original_trace.as_slice());
            run_reactor_replay(
                &mut sup,
                *start_tag,
                *max_time,
                seeds.clone(),
                orig_trace,
                opts.from_seq,
                opts.apply,
                backend,
                started,
                restored_snapshots,
            )
        }
        ReplayAction::Auto => {
            if let Some(wave) = journal_wave {
                run_reactor_replay(
                    &mut sup,
                    wave.start_tag,
                    wave.max_time,
                    wave.seeds,
                    Some(&wave.original_trace),
                    opts.from_seq,
                    opts.apply,
                    backend,
                    started,
                    restored_snapshots,
                )
            } else {
                ReplayReport {
                    passed: !restored_snapshots.is_empty(),
                    mode: "restore",
                    from_seq: opts.from_seq,
                    applied: opts.apply,
                    host_residue_clean: true,
                    backend,
                    elapsed_ms: started.elapsed().as_millis(),
                    restored_snapshots: restored_snapshots.clone(),
                    call_node: None,
                    call_card: None,
                    reply: None,
                    reactions: Vec::new(),
                    trace_match: None,
                    error: restored_snapshots.is_empty().then(|| {
                        format!(
                            "no snapshots or reactor wave found at/around seq {}; pass --call or --react",
                            opts.from_seq
                        )
                    }),
                    stderr_tail: Vec::new(),
                }
            }
        }
    };

    let _ = sup.shutdown_all();
    drop(sup);

    let host_residue_clean = match sandbox {
        Some(sb) => sb.cleanup(),
        None => true,
    };

    let mut report = report;
    report.host_residue_clean = host_residue_clean;
    if !opts.apply && !host_residue_clean {
        report.passed = false;
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn run_reactor_replay<C: ProcessController>(
    sup: &mut Supervisor<C>,
    start_tag: LogicalTag,
    max_time: u64,
    seeds: Vec<(String, String, String)>,
    original_trace: Option<&[String]>,
    from_seq: usize,
    applied: bool,
    backend: String,
    started: Instant,
    restored_snapshots: BTreeMap<String, String>,
) -> ReplayReport {
    match sup.reactor_execute(start_tag, seeds, max_time) {
        Ok(records) => {
            let replayed_trace: Vec<String> = records
                .iter()
                .map(|r| {
                    format!(
                        "{}|L{}|{}|in:{}|out:{}",
                        r.tag,
                        r.level,
                        r.node,
                        format_kv(&r.inputs),
                        format_kv(&r.outputs)
                    )
                })
                .collect();
            let trace_match = original_trace.map(|orig| {
                if orig == replayed_trace.as_slice() {
                    "identical"
                } else {
                    "diverged"
                }
            });
            ReplayReport {
                passed: true,
                mode: "reactor",
                from_seq,
                applied,
                host_residue_clean: true,
                backend,
                elapsed_ms: started.elapsed().as_millis(),
                restored_snapshots,
                call_node: None,
                call_card: None,
                reply: None,
                reactions: records,
                trace_match,
                error: None,
                stderr_tail: Vec::new(),
            }
        }
        Err(e) => ReplayReport {
            passed: false,
            mode: "reactor",
            from_seq,
            applied,
            host_residue_clean: true,
            backend,
            elapsed_ms: started.elapsed().as_millis(),
            restored_snapshots,
            call_node: None,
            call_card: None,
            reply: None,
            reactions: Vec::new(),
            trace_match: None,
            error: Some(e.to_string()),
            stderr_tail: Vec::new(),
        },
    }
}

/// Parse a Reactor spec string `<tag> [until=<max_t>] <node.port=val> [...]`.
pub fn parse_react_spec(
    spec: &str,
) -> Result<(LogicalTag, u64, Vec<(String, String, String)>), String> {
    let mut tokens = spec.split_whitespace();
    let tag_tok = tokens.next().ok_or_else(|| {
        "expected '<time[,microstep]> [until=<max_t>] <node.port=val> ...'".to_string()
    })?;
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
                .ok_or_else(|| format!("expected 'node.port=val', got '{tok}'"))?;
            seeds.push((node.to_string(), port.to_string(), val.to_string()));
        } else {
            return Err(format!("invalid react token '{tok}'"));
        }
    }
    if seeds.is_empty() {
        return Err("react spec requires at least one <node.port=val> seed".to_string());
    }
    Ok((start_tag, max_time, seeds))
}

fn format_kv(map: &BTreeMap<String, String>) -> String {
    if map.is_empty() {
        return "none".to_string();
    }
    map.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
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

    #[test]
    fn resolves_pre_failure_snapshots_and_extracts_reactor_wave_from_journal() {
        let cards = vec![
            "t_ms: 10\nseq: 1\nevent: snapshot_created\nnode: store\nsnap_id: snap-0001-base\nlabel: base".to_string(),
            "t_ms: 20\nseq: 2\nevent: tx_started\nnode: store\ntx_id: 1\nbase_snap: snap-0002-tx1-base".to_string(),
            "t_ms: 30\nseq: 3\nevent: tx_committed\nnode: store\ntx_id: 1\ncommit_snap: snap-0003-tx1-commit".to_string(),
            "t_ms: 40\nseq: 4\nevent: reactor_reaction\ntag: 0,0\nlevel: 0\nnode: source\nin: x=10\nout: out=10".to_string(),
            "t_ms: 50\nseq: 5\nevent: reactor_reaction\ntag: 0,0\nlevel: 1\nnode: merge\nin: a=20, b=15\nout: sum=35".to_string(),
            "t_ms: 60\nseq: 6\nevent: reactor_reaction\ntag: 10,0\nlevel: 0\nnode: source\nin: x=35\nout: out=35".to_string(),
        ];

        let entries = parse_journal_cards(&cards).expect("parse journal");
        assert_eq!(entries.len(), 6);

        let at_1 = resolve_snapshots_at(&entries, 1);
        assert_eq!(at_1.get("store").map(String::as_str), Some("snap-0001-base"));

        let at_2 = resolve_snapshots_at(&entries, 2);
        assert_eq!(
            at_2.get("store").map(String::as_str),
            Some("snap-0002-tx1-base")
        );

        let at_3 = resolve_snapshots_at(&entries, 3);
        assert_eq!(
            at_3.get("store").map(String::as_str),
            Some("snap-0003-tx1-commit")
        );

        let wave = extract_reactor_wave(&entries, 4).expect("extract wave");
        assert_eq!(wave.start_tag, LogicalTag::new(0, 0));
        assert_eq!(wave.max_time, 10);
        assert_eq!(
            wave.seeds,
            vec![("source".to_string(), "x".to_string(), "10".to_string())]
        );
        assert_eq!(wave.original_trace.len(), 3);
    }
}
