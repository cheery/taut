//! Declarative Canvas graph definition and card-based parser.
//!
//! A Canvas file lists nodes as blank-line-separated text cards:
//!
//! ```text
//! node: b
//! cmd: ./demo_node service
//! cooldown_ms: 500
//!
//! node: a
//! cmd: ./demo_node client
//! pinned: true
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSpec {
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub pinned: bool,
    pub cooldown: Duration,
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
                pinned = match val {
                    "true" => true,
                    "false" => false,
                    other => {
                        return Err(ParseError {
                            message: format!("invalid boolean for pinned: '{other}'"),
                        });
                    }
                };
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_two_node_canvas() {
        let src = r#"
# Demo canvas
node: b
cmd: /usr/bin/env demo-service --fast
cooldown_ms: 500
env: MODE=service

node: a
cmd: /usr/bin/env demo-client
pinned: true
"#;
        let canvas = Canvas::parse(src).expect("parse canvas");
        assert_eq!(canvas.nodes.len(), 2);

        let b = &canvas.nodes["b"];
        assert!(!b.pinned);
        assert_eq!(b.cooldown, Duration::from_millis(500));
        assert_eq!(b.program, "/usr/bin/env");
        assert_eq!(b.args, vec!["demo-service", "--fast"]);
        assert_eq!(b.env, vec![("MODE".to_string(), "service".to_string())]);

        let a = &canvas.nodes["a"];
        assert!(a.pinned);
        assert_eq!(a.cooldown, Duration::ZERO);
    }
}
