//! Declarative Canvas graph definition and card-based parser.
//!
//! A Canvas file lists nodes as blank-line-separated text cards:
//!
//! ```text
//! node: store
//! cmd: ./demo_node stateful-service
//! state_dir: /tmp/taut-store
//! sandbox: landlock
//! cooldown_ms: 500
//!
//! node: a
//! cmd: ./demo_node client store oneshot
//! pinned: true
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    /// Enforce Linux Landlock confinement (no hidden writes, TCP denied unless opted in, IPC scoped).
    #[default]
    Landlock,
    /// Explicitly disable Landlock confinement.
    Off,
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
    /// Additional explicit read-only paths granted under Landlock.
    pub ro_paths: Vec<PathBuf>,
    /// Additional explicit read-write paths granted under Landlock.
    pub rw_paths: Vec<PathBuf>,
    /// Whether Landlock blocks TCP bind/connect (false = deny TCP, true = External-Effect net allowed).
    pub allow_tcp: bool,
    pub sandbox: SandboxMode,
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
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
            allow_tcp: false,
            sandbox: SandboxMode::Landlock,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Canvas {
    pub nodes: BTreeMap<String, NodeSpec>,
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

    /// Parse a declarative Canvas file consisting of blank-line-separated node cards.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let mut canvas = Self::new();
        let mut current_lines: Vec<&str> = Vec::new();

        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.starts_with('#') {
                continue;
            }
            if line.is_empty() {
                if !current_lines.is_empty() {
                    let spec = parse_card(&current_lines)?;
                    if canvas.nodes.contains_key(&spec.name) {
                        return Err(ParseError {
                            message: format!("duplicate node '{}'", spec.name),
                        });
                    }
                    canvas.nodes.insert(spec.name.clone(), spec);
                    current_lines.clear();
                }
            } else {
                current_lines.push(line);
            }
        }

        if !current_lines.is_empty() {
            let spec = parse_card(&current_lines)?;
            if canvas.nodes.contains_key(&spec.name) {
                return Err(ParseError {
                    message: format!("duplicate node '{}'", spec.name),
                });
            }
            canvas.nodes.insert(spec.name.clone(), spec);
        }

        Ok(canvas)
    }
}

fn parse_card(lines: &[&str]) -> Result<NodeSpec, ParseError> {
    let mut name: Option<String> = None;
    let mut program: Option<String> = None;
    let mut args: Vec<String> = Vec::new();
    let mut env: Vec<(String, String)> = Vec::new();
    let mut pinned = false;
    let mut cooldown_ms: u64 = 0;
    let mut state_dir: Option<PathBuf> = None;
    let mut ro_paths: Vec<PathBuf> = Vec::new();
    let mut rw_paths: Vec<PathBuf> = Vec::new();
    let mut allow_tcp = false;
    let mut sandbox = SandboxMode::Landlock;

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
                let mut parts = val.split_whitespace();
                let prog = parts.next().ok_or_else(|| ParseError {
                    message: "empty 'cmd' field".to_string(),
                })?;
                program = Some(prog.to_string());
                args = parts.map(ToString::to_string).collect();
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
                state_dir = Some(PathBuf::from(val));
            }
            "ro_path" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'ro_path' field".to_string(),
                    });
                }
                ro_paths.push(PathBuf::from(val));
            }
            "rw_path" => {
                if val.is_empty() {
                    return Err(ParseError {
                        message: "empty 'rw_path' field".to_string(),
                    });
                }
                rw_paths.push(PathBuf::from(val));
            }
            "allow_tcp" => {
                allow_tcp = parse_bool("allow_tcp", val)?;
            }
            "sandbox" => {
                sandbox = match val {
                    "landlock" => SandboxMode::Landlock,
                    "off" => SandboxMode::Off,
                    other => {
                        return Err(ParseError {
                            message: format!("invalid sandbox mode '{other}' (expected 'landlock' or 'off')"),
                        });
                    }
                };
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
    let program = program.ok_or_else(|| ParseError {
        message: format!("node '{name}' missing required 'cmd' field"),
    })?;

    Ok(NodeSpec {
        name,
        program,
        args,
        env,
        pinned,
        cooldown: Duration::from_millis(cooldown_ms),
        state_dir,
        ro_paths,
        rw_paths,
        allow_tcp,
        sandbox,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stateful_landlocked_canvas() {
        let src = r#"
# Demo canvas
node: b
cmd: /usr/bin/env demo-service --fast
cooldown_ms: 500
state_dir: /tmp/taut-state-b
ro_path: /etc/hosts
sandbox: landlock
env: MODE=service

node: a
cmd: /usr/bin/env demo-client
pinned: true
sandbox: off
allow_tcp: true
"#;
        let canvas = Canvas::parse(src).expect("parse canvas");
        assert_eq!(canvas.nodes.len(), 2);

        let b = &canvas.nodes["b"];
        assert!(!b.pinned);
        assert_eq!(b.cooldown, Duration::from_millis(500));
        assert_eq!(b.state_dir, Some(PathBuf::from("/tmp/taut-state-b")));
        assert_eq!(b.ro_paths, vec![PathBuf::from("/etc/hosts")]);
        assert_eq!(b.sandbox, SandboxMode::Landlock);
        assert!(!b.allow_tcp);

        let a = &canvas.nodes["a"];
        assert!(a.pinned);
        assert_eq!(a.sandbox, SandboxMode::Off);
        assert!(a.allow_tcp);
    }
}
