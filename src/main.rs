use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use taut::canvas::Canvas;
use taut::freezer::{CgroupV2Controller, ProcessController, SignalGroupController, probe_cgroup_root};
use taut::supervisor::Supervisor;

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("run") => {
            let canvas_path = args.get(2).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: taut run <canvas_file> [--cgroup-root <dir>]",
                )
            })?;
            let cgroup_arg = parse_flag(&args[3..], "--cgroup-root").map(PathBuf::from);
            let src = fs::read_to_string(canvas_path)?;
            let canvas = Canvas::parse(&src).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

            if let Some(cg_root) = cgroup_arg.or_else(detect_writable_cgroup_root) {
                eprintln!("[taut] freezer backend: cgroup-v2 ({})", cg_root.display());
                let controller = CgroupV2Controller::new(cg_root)?;
                run_loop(canvas, controller)
            } else {
                eprintln!(
                    "[taut] freezer backend: signal-pgid-fallback (tip: run via `systemd-run --user --scope -p Delegate=yes -- taut run ...` for real cgroup.freeze)"
                );
                run_loop(canvas, SignalGroupController)
            }
        }
        _ => {
            eprintln!("Taut — Rootless Pull-Based Canvas Supervisor (Spike 1)");
            eprintln!("Usage:");
            eprintln!("  taut run <canvas_file> [--cgroup-root <dir>]");
            std::process::exit(2);
        }
    }
}

fn parse_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().map(|s| s.as_str());
        }
    }
    None
}

fn detect_writable_cgroup_root() -> Option<PathBuf> {
    let content = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in content.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let rel_trimmed = rel.trim_start_matches('/');
            let full = PathBuf::from("/sys/fs/cgroup").join(rel_trimmed);
            if probe_cgroup_root(&full).is_ok() {
                return Some(full);
            }
        }
    }
    None
}

fn run_loop<C: ProcessController>(canvas: Canvas, controller: C) -> io::Result<()> {
    let mut sup = Supervisor::new(canvas, controller);
    sup.reconcile_all()?;
    let mut printed = 0usize;

    loop {
        sup.step(Duration::from_millis(100))?;
        let events = sup.events();
        for ev in &events[printed..] {
            eprintln!("[taut] {ev:?}");
        }
        printed = events.len();

        if !sup.is_any_active() {
            eprintln!("[taut] all canvas nodes stopped; exiting cleanly.");
            break;
        }
    }
    Ok(())
}
