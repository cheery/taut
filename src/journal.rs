//! Append-only Kaizen session event journal stored as blank-line-separated plain-text cards.
//!
//! Each card records sequence number, elapsed milliseconds since session start, and event
//! fields so sessions can be audited, diffed, or replayed deterministically.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::control::format_event_card;
use crate::supervisor::SupervisorEvent;

pub struct Journal {
    path: PathBuf,
    file: File,
    started_at: Instant,
    written: usize,
}

impl Journal {
    /// Open or create an append-only Kaizen event journal at `path`.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self::from_file(path, file))
    }

    /// Construct a journal backed by an already-opened `File` handle.
    pub fn from_file(path: impl Into<PathBuf>, file: File) -> Self {
        Self {
            path: path.into(),
            file,
            started_at: Instant::now(),
            written: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Flush all newly recorded supervisor events (starting from `self.written`) as text cards.
    pub fn flush_events(&mut self, events: &[SupervisorEvent]) -> io::Result<usize> {
        if self.written >= events.len() {
            return Ok(0);
        }
        let elapsed_ms = self.started_at.elapsed().as_millis();
        let mut count = 0usize;
        for (idx, ev) in events.iter().enumerate().skip(self.written) {
            let card = format_event_card(idx + 1, ev);
            writeln!(self.file, "t_ms: {elapsed_ms}\n{card}\n")?;
            count += 1;
        }
        self.file.flush()?;
        self.written = events.len();
        Ok(count)
    }

    /// Parse a saved journal file back into individual text cards.
    pub fn read_cards(path: &Path) -> io::Result<Vec<String>> {
        let content = fs::read_to_string(path)?;
        let cards = content
            .split("\n\n")
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(ToString::to_string)
            .collect();
        Ok(cards)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_appends_and_reads_event_cards() {
        let path = std::env::temp_dir().join(format!("taut-journal-test-{}.log", std::process::id()));
        let _ = fs::remove_file(&path);

        let mut j = Journal::open(&path).expect("open journal");
        let events = vec![
            SupervisorEvent::Spawned {
                node: "store".into(),
                pid: 42,
            },
            SupervisorEvent::SnapshotCreated {
                node: "store".into(),
                snap_id: "snap-0001".into(),
                label: "base".into(),
            },
        ];
        assert_eq!(j.flush_events(&events).unwrap(), 2);
        // Second flush with no new events writes 0.
        assert_eq!(j.flush_events(&events).unwrap(), 0);

        let cards = Journal::read_cards(&path).expect("read cards");
        assert_eq!(cards.len(), 2);
        assert!(cards[0].contains("event: spawned\nnode: store\npid: 42"));
        assert!(cards[1].contains("event: snapshot_created\nnode: store\nsnap_id: snap-0001"));

        let _ = fs::remove_file(&path);
    }
}
