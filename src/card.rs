//! Canonical plain-text Card format and Lingua Franca superdense logical timestamps `(t, m)`.
//!
//! Format (framed atomically over `AF_UNIX` `SOCK_SEQPACKET`):
//! ```text
//! op: react
//! tag: 100,0
//! in.a: 20
//! in.b: 15
//!
//! optional free-form body
//! ```

use std::collections::BTreeMap;
use std::fmt;

/// Lingua Franca superdense logical timestamp `(time, microstep)`.
/// Ordered lexicographically: `(t1, m1) < (t2, m2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LogicalTag {
    pub time: u64,
    pub microstep: u32,
}

impl LogicalTag {
    pub const fn new(time: u64, microstep: u32) -> Self {
        Self { time, microstep }
    }

    pub const fn zero() -> Self {
        Self {
            time: 0,
            microstep: 0,
        }
    }

    /// Advance logical time by `delta` (`delta == 0` stays at same tag; `delta > 0` resets microstep to 0).
    pub const fn after(self, delta: u64) -> Self {
        if delta == 0 {
            self
        } else {
            Self {
                time: self.time.saturating_add(delta),
                microstep: 0,
            }
        }
    }

    pub const fn next_microstep(self) -> Self {
        Self {
            time: self.time,
            microstep: self.microstep.saturating_add(1),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Some((t, m)) = s.split_once(',') {
            Some(Self {
                time: t.trim().parse().ok()?,
                microstep: m.trim().parse().ok()?,
            })
        } else {
            Some(Self {
                time: s.parse().ok()?,
                microstep: 0,
            })
        }
    }
}

impl fmt::Display for LogicalTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{}", self.time, self.microstep)
    }
}

/// Canonical plain-text Card (`key: value` sorted headers + optional `\n\n` body).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Card {
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl Card {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    pub fn with_body(mut self, body: impl Into<String>) -> Self {
        self.body = body.into();
        self
    }

    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers.get(key).map(String::as_str)
    }

    pub fn tag(&self) -> Option<LogicalTag> {
        self.header("tag").and_then(LogicalTag::parse)
    }

    pub fn parse(input: &str) -> Self {
        let (head, body) = match input.split_once("\n\n") {
            Some((h, b)) => (h, b.to_string()),
            None => (input, String::new()),
        };
        let mut headers = BTreeMap::new();
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        Self { headers, body }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for (i, (k, v)) in self.headers.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
        }
        if !self.body.is_empty() {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&self.body);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_tag_ordering_and_card_roundtrip() {
        let t0 = LogicalTag::new(0, 0);
        let t0m1 = t0.next_microstep();
        let t10 = t0.after(10);
        assert!(t0 < t0m1);
        assert!(t0m1 < t10);
        assert_eq!(LogicalTag::parse("10,0"), Some(t10));

        let card = Card::new()
            .with_header("op", "react")
            .with_header("tag", t0.to_string())
            .with_header("in.a", "20")
            .with_header("in.b", "15")
            .with_body("payload");
        let rendered = card.render();
        let reparsed = Card::parse(&rendered);
        assert_eq!(card, reparsed);
        assert_eq!(reparsed.tag(), Some(t0));
    }
}
