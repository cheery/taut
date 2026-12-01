//! Plain-text Canvas session checkpoint persistence (Zero Lock-in & Resume Where You Left Off).
//!
//! Stores live Canvas runtime state across daemon restarts in a human-readable card file:
//! - `version: 1`
//! - `saved_unix_ms: <epoch_ms>`
//! - `wip_limit: <n | unlimited>`
//! - `pinned: <comma-separated node names | none>`
//! - `snapshot.<node>: <snap_id>`
//!
//! Writes atomically via a sibling temporary file + `fs::rename` so a crash mid-write
//! never corrupts the previously committed session checkpoint.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionState {
    pub version: u32,
    pub saved_unix_ms: u128,
    pub wip_limit: Option<usize>,
    pub pinned: Vec<String>,
    pub snapshots: BTreeMap<String, String>,
}

impl SessionState {
    pub fn new(
        wip_limit: Option<usize>,
        mut pinned: Vec<String>,
        snapshots: BTreeMap<String, String>,
    ) -> Self {
        pinned.sort();
        pinned.dedup();
        let saved_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        Self {
            version: 1,
            saved_unix_ms,
            wip_limit,
            pinned,
            snapshots,
        }
    }

    /// Render the session state as a plain-text UTF-8 card.
    pub fn render(&self) -> String {
        let wip = match self.wip_limit {
            Some(n) => n.to_string(),
            None => "unlimited".to_string(),
        };
        let pinned = if self.pinned.is_empty() {
            "none".to_string()
        } else {
            self.pinned.join(", ")
        };
        let mut lines = vec![
            format!("version: {}", self.version),
            format!("saved_unix_ms: {}", self.saved_unix_ms),
            format!("wip_limit: {wip}"),
            format!("pinned: {pinned}"),
        ];
        for (node, snap_id) in &self.snapshots {
            lines.push(format!("snapshot.{node}: {snap_id}"));
        }
        lines.push(String::new());
        lines.join("\n")
    }

    /// Parse a saved plain-text session card.
    pub fn parse(src: &str) -> io::Result<Self> {
        let mut version: Option<u32> = None;
        let mut saved_unix_ms: u128 = 0;
        let mut wip_limit: Option<usize> = None;
        let mut pinned: Vec<String> = Vec::new();
        let mut snapshots: BTreeMap<String, String> = BTreeMap::new();

        for (lineno, raw) in src.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, val)) = line.split_once(':') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("session line {}: expected 'key: value'", lineno + 1),
                ));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "version" => {
                    let v = val.parse::<u32>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid session version '{val}'"),
                        )
                    })?;
                    if v != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported session version {v}"),
                        ));
                    }
                    version = Some(v);
                }
                "saved_unix_ms" => {
                    saved_unix_ms = val.parse::<u128>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid saved_unix_ms '{val}'"),
                        )
                    })?;
                }
                "wip_limit" => {
                    if val == "unlimited" {
                        wip_limit = None;
                    } else {
                        let n = val.parse::<usize>().map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid wip_limit '{val}'"),
                            )
                        })?;
                        wip_limit = Some(n);
                    }
                }
                "pinned" => {
                    pinned.clear();
                    if val != "none" && !val.is_empty() {
                        for item in val.split(',') {
                            let name = item.trim();
                            if !name.is_empty() {
                                pinned.push(name.to_string());
                            }
                        }
                    }
                }
                other => {
                    if let Some(node) = other.strip_prefix("snapshot.") {
                        if !node.is_empty() && !val.is_empty() {
                            snapshots.insert(node.to_string(), val.to_string());
                        }
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown session field '{other}'"),
                        ));
                    }
                }
            }
        }

        let version = version.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing session version field")
        })?;
        pinned.sort();
        pinned.dedup();
        Ok(Self {
            version,
            saved_unix_ms,
            wip_limit,
            pinned,
            snapshots,
        })
    }

    /// Atomically write the session card to `path` (staging temp file + rename).
    pub fn save_atomic(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("taut.session");
        let tmp_name = format!(".{file_name}.tmp-{}", std::process::id());
        let tmp_path = path.with_file_name(tmp_name);
        fs::write(&tmp_path, self.render())?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Load a session checkpoint from `path`, returning `Ok(None)` if the file does not exist.
    pub fn load_if_exists(path: &Path) -> io::Result<Option<Self>> {
        match fs::read_to_string(path) {
            Ok(src) => Self::parse(&src).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_state_roundtrip_and_atomic_persistence() {
        let mut snaps = BTreeMap::new();
        snaps.insert("store".to_string(), "snap-0002-tx1-commit".to_string());
        snaps.insert("cache".to_string(), "snap-0001-base".to_string());
        let state = SessionState::new(
            Some(3),
            vec!["worker".to_string(), "store".to_string(), "worker".to_string()],
            snaps,
        );

        let path = std::env::temp_dir().join(format!(
            "taut-session-unit-{}.session",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);

        assert_eq!(SessionState::load_if_exists(&path).unwrap(), None);
        state.save_atomic(&path).expect("save session");

        let loaded = SessionState::load_if_exists(&path)
            .expect("load session")
            .expect("session exists");
        assert_eq!(loaded.version, 1);
        assert_eq!(loaded.wip_limit, Some(3));
        assert_eq!(loaded.pinned, vec!["store".to_string(), "worker".to_string()]);
        assert_eq!(
            loaded.snapshots.get("store").map(String::as_str),
            Some("snap-0002-tx1-commit")
        );
        assert_eq!(
            loaded.snapshots.get("cache").map(String::as_str),
            Some("snap-0001-base")
        );

        let _ = fs::remove_file(&path);
    }
}
