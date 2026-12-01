use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use taut::canvas::Canvas;
use taut::control::{default_socket_path, open_watch, recv_watch_card, send_command};
use taut::freezer::{CgroupV2Controller, ProcessController, SignalGroupController, probe_cgroup_root};
use taut::linux;
use taut::supervisor::Supervisor;

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("run") => {
            let canvas_path = require_arg(&args, 2, "taut run <canvas_file> [--cgroup-root <dir>]")?;
            let cgroup_arg = parse_flag(&args[3..], "--cgroup-root").map(PathBuf::from);
            let canvas = load_canvas(canvas_path)?;
            with_backend(cgroup_arg, |controller| run_oneshot(canvas, controller))
        }
        Some("daemon") => {
            let canvas_path = require_arg(
                &args,
                2,
                "taut daemon <canvas_file> [--sock <path>] [--cgroup-root <dir>]",
            )?;
            let sock_path = parse_flag(&args[3..], "--sock")
                .map(PathBuf::from)
                .unwrap_or_else(default_socket_path);
            let cgroup_arg = parse_flag(&args[3..], "--cgroup-root").map(PathBuf::from);
            let canvas = load_canvas(canvas_path)?;
            with_backend(cgroup_arg, |controller| {
                run_daemon(canvas, controller, sock_path)
            })
        }
        Some("status") => {
            let sock = sock_from_args(&args[2..]);
            let reply = send_command(&sock, "STATUS")?;
            println!("{reply}");
            Ok(())
        }
        Some("events") => {
            let sock = sock_from_args(&args[2..]);
            let reply = send_command(&sock, "EVENTS")?;
            println!("{reply}");
            Ok(())
        }
        Some("pin") => {
            let node = require_arg(&args, 2, "taut pin <node> [--sock <path>]")?;
            let sock = sock_from_args(&args[3..]);
            let reply = send_command(&sock, &format!("PIN {node}"))?;
            println!("{reply}");
            exit_if_err(&reply);
            Ok(())
        }
        Some("unpin") => {
            let node = require_arg(&args, 2, "taut unpin <node> [--sock <path>]")?;
            let sock = sock_from_args(&args[3..]);
            let reply = send_command(&sock, &format!("UNPIN {node}"))?;
            println!("{reply}");
            exit_if_err(&reply);
            Ok(())
        }
        Some("reload") => {
            let canvas_path = require_arg(&args, 2, "taut reload <canvas_file> [--sock <path>]")?;
            let abs = fs::canonicalize(canvas_path).unwrap_or_else(|_| PathBuf::from(canvas_path));
            let sock = sock_from_args(&args[3..]);
            let reply = send_command(&sock, &format!("RELOAD {}", abs.display()))?;
            println!("{reply}");
            exit_if_err(&reply);
            Ok(())
        }
        Some("watch") => {
            let sock = sock_from_args(&args[2..]);
            let fd = open_watch(&sock)?;
            while let Some(card) = recv_watch_card(&fd)? {
                println!("{card}\n");
            }
            Ok(())
        }
        Some("shutdown") => {
            let sock = sock_from_args(&args[2..]);
            let reply = send_command(&sock, "SHUTDOWN")?;
            println!("{reply}");
            exit_if_err(&reply);
            Ok(())
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

fn print_usage() {
    eprintln!("Taut — Rootless Pull-Based Canvas Supervisor");
    eprintln!("Usage:");
    eprintln!("  taut run <canvas_file> [--cgroup-root <dir>]");
    eprintln!("  taut daemon <canvas_file> [--sock <path>] [--cgroup-root <dir>]");
    eprintln!("  taut status [--sock <path>]");
    eprintln!("  taut pin <node> [--sock <path>]");
    eprintln!("  taut unpin <node> [--sock <path>]");
    eprintln!("  taut reload <canvas_file> [--sock <path>]");
    eprintln!("  taut events [--sock <path>]");
    eprintln!("  taut watch [--sock <path>]");
    eprintln!("  taut shutdown [--sock <path>]");
}

fn require_arg<'a>(args: &'a [String], idx: usize, usage: &str) -> io::Result<&'a str> {
    args.get(idx)
        .map(|s| s.as_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("usage: {usage}")))
}

fn exit_if_err(reply: &str) {
    if reply.starts_with("ERR ") {
        std::process::exit(1);
    }
}

fn sock_from_args(args: &[String]) -> PathBuf {
    parse_flag(args, "--sock")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path)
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

fn load_canvas(path: &str) -> io::Result<Canvas> {
    let src = fs::read_to_string(path)?;
    Canvas::parse(&src).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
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

fn with_backend<F>(cgroup_arg: Option<PathBuf>, f: F) -> io::Result<()>
where
    F: FnOnce(BoxController) -> io::Result<()>,
{
    if let Some(cg_root) = cgroup_arg.or_else(detect_writable_cgroup_root) {
        eprintln!("[taut] freezer backend: cgroup-v2 ({})", cg_root.display());
        let controller = CgroupV2Controller::new(cg_root)?;
        f(BoxController::Cgroup(controller))
    } else {
        eprintln!(
            "[taut] freezer backend: signal-pgid-fallback (tip: run via `systemd-run --user --scope -p Delegate=yes -- taut ...` for real cgroup.freeze)"
        );
        f(BoxController::Signal(SignalGroupController))
    }
}

enum BoxController {
    Cgroup(CgroupV2Controller),
    Signal(SignalGroupController),
}

impl ProcessController for BoxController {
    fn attach(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.attach(node, pid),
            BoxController::Signal(s) => s.attach(node, pid),
        }
    }
    fn freeze(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.freeze(node, pid),
            BoxController::Signal(s) => s.freeze(node, pid),
        }
    }
    fn thaw(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.thaw(node, pid),
            BoxController::Signal(s) => s.thaw(node, pid),
        }
    }
    fn terminate(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.terminate(node, pid),
            BoxController::Signal(s) => s.terminate(node, pid),
        }
    }
    fn kill(&mut self, node: &str, pid: u32) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.kill(node, pid),
            BoxController::Signal(s) => s.kill(node, pid),
        }
    }
    fn cleanup(&mut self, node: &str) -> io::Result<()> {
        match self {
            BoxController::Cgroup(c) => c.cleanup(node),
            BoxController::Signal(s) => s.cleanup(node),
        }
    }
    fn backend_name(&self) -> &'static str {
        match self {
            BoxController::Cgroup(c) => c.backend_name(),
            BoxController::Signal(s) => s.backend_name(),
        }
    }
}

fn run_oneshot<C: ProcessController>(canvas: Canvas, controller: C) -> io::Result<()> {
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

fn run_daemon<C: ProcessController>(
    canvas: Canvas,
    controller: C,
    sock_path: PathBuf,
) -> io::Result<()> {
    linux::install_shutdown_handlers();

    let mut sup = Supervisor::new(canvas, controller);
    sup.bind_control(&sock_path)?;
    eprintln!("[taut] control socket: {}", sock_path.display());
    sup.reconcile_all()?;
    let mut printed = 0usize;

    loop {
        sup.step(Duration::from_millis(100))?;
        let events = sup.events();
        for ev in &events[printed..] {
            eprintln!("[taut] {ev:?}");
        }
        printed = events.len();

        if sup.is_shutdown_requested() || linux::shutdown_requested() {
            eprintln!("[taut] shutting down Canvas cleanly...");
            sup.shutdown_all()?;
            break;
        }
    }
    Ok(())
}
