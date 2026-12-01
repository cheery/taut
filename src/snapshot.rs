//! Rootless, filesystem-agnostic state snapshot store for Local-Stateful Canvas nodes.
//!
//! Works cleanly on `ext4`, `xfs`, `tmpfs`, or `btrfs` without requiring root or userns:
//! - Snapshots copy a node's explicit `state_dir` into a staging directory and atomically
//!   rename it into `<snapshot_root>/<node>/<snap_id>/`.
//! - Restores stage a fresh copy into a sibling directory and swap it atomically into
//!   `state_dir` so a failed restore never corrupts existing state.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub id: String,
    pub node: String,
    pub label: String,
    pub created_unix_ms: u128,
    pub files: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SnapshotStore {
    root: PathBuf,
    next_seq: u64,
}

impl SnapshotStore {
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root, next_seq: 1 })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Create an atomic snapshot of `state_dir` for `node` with an optional human/tx `label`.
    pub fn create(&mut self, node: &str, state_dir: &Path, label: &str) -> io::Result<SnapshotMeta> {
        validate_segment("node", node)?;
        let clean_label = sanitize_label(label);

        let node_snaps = self.root.join(node);
        fs::create_dir_all(&node_snaps)?;

        let id = self.allocate_id(&node_snaps, &clean_label);
        let staging = node_snaps.join(format!(".staging-{id}-{}", std::process::id()));
        let final_dir = node_snaps.join(&id);

        let _ = fs::remove_dir_all(&staging);
        let data_dst = staging.join("data");
        fs::create_dir_all(&data_dst)?;

        let mut files = 0usize;
        let mut bytes = 0u64;
        if state_dir.exists() {
            copy_dir_recursive(state_dir, &data_dst, &mut files, &mut bytes)?;
        }

        let created_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);

        let meta = SnapshotMeta {
            id: id.clone(),
            node: node.to_string(),
            label: clean_label,
            created_unix_ms,
            files,
            bytes,
        };

        let meta_card = format!(
            "snap_id: {}\nnode: {}\nlabel: {}\ncreated_unix_ms: {}\nfiles: {}\nbytes: {}\n",
            meta.id, meta.node, meta.label, meta.created_unix_ms, meta.files, meta.bytes
        );
        fs::write(staging.join("meta.card"), meta_card)?;

        // Atomic commit of the snapshot directory.
        fs::rename(&staging, &final_dir)?;
        Ok(meta)
    }

    /// Atomically restore `state_dir` from an existing snapshot `snap_id` for `node`.
    pub fn restore(&self, node: &str, state_dir: &Path, snap_id: &str) -> io::Result<()> {
        validate_segment("node", node)?;
        validate_segment("snap_id", snap_id)?;

        let snap_data = self.root.join(node).join(snap_id).join("data");
        if !snap_data.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("snapshot '{snap_id}' not found for node '{node}'"),
            ));
        }

        let parent = state_dir.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let nonce = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let staging = parent.join(format!(".taut-restore-stage-{nonce}"));
        let backup = parent.join(format!(".taut-restore-old-{nonce}"));

        fs::create_dir_all(&staging)?;
        let mut files = 0;
        let mut bytes = 0;
        if let Err(e) = copy_dir_recursive(&snap_data, &staging, &mut files, &mut bytes) {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }

        // Swap old state_dir out and restored staging dir in.
        let had_old = state_dir.exists();
        if had_old {
            fs::rename(state_dir, &backup)?;
        }
        if let Err(e) = fs::rename(&staging, state_dir) {
            // Roll back swap if final rename failed.
            if had_old {
                let _ = fs::rename(&backup, state_dir);
            }
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        if had_old {
            let _ = fs::remove_dir_all(&backup);
        }
        Ok(())
    }

    /// List all committed snapshots for `node`, sorted chronologically by ID.
    pub fn list(&self, node: &str) -> io::Result<Vec<SnapshotMeta>> {
        validate_segment("node", node)?;
        let node_snaps = self.root.join(node);
        if !node_snaps.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&node_snaps)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || !entry.file_type()?.is_dir() {
                continue;
            }
            let meta_path = entry.path().join("meta.card");
            if let Ok(content) = fs::read_to_string(&meta_path)
                && let Some(meta) = parse_meta_card(&content)
            {
                out.push(meta);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn allocate_id(&mut self, node_snaps: &Path, label: &str) -> String {
        loop {
            let seq = self.next_seq;
            self.next_seq += 1;
            let candidate = if label.is_empty() {
                format!("snap-{seq:04}")
            } else {
                format!("snap-{seq:04}-{label}")
            };
            if !node_snaps.join(&candidate).exists() {
                return candidate;
            }
        }
    }
}

fn validate_segment(field: &str, seg: &str) -> io::Result<()> {
    if seg.is_empty()
        || seg.contains('/')
        || seg.contains('\\')
        || seg == "."
        || seg == ".."
        || seg.starts_with('.')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {field} '{seg}'"),
        ));
    }
    Ok(())
}

fn sanitize_label(label: &str) -> String {
    label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect()
}

fn copy_dir_recursive(src: &Path, dst: &Path, files: &mut usize, bytes: &mut u64) -> io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            fs::create_dir_all(&to)?;
            copy_dir_recursive(&from, &to, files, bytes)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(&from)?;
            std::os::unix::fs::symlink(target, &to)?;
            *files += 1;
        } else if ty.is_file() {
            let n = fs::copy(&from, &to)?;
            *files += 1;
            *bytes += n;
        }
    }
    Ok(())
}

fn parse_meta_card(content: &str) -> Option<SnapshotMeta> {
    let mut id = None;
    let mut node = None;
    let mut label = String::new();
    let mut created_unix_ms = 0u128;
    let mut files = 0usize;
    let mut bytes = 0u64;

    for line in content.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "snap_id" => id = Some(v.to_string()),
            "node" => node = Some(v.to_string()),
            "label" => label = v.to_string(),
            "created_unix_ms" => created_unix_ms = v.parse().unwrap_or(0),
            "files" => files = v.parse().unwrap_or(0),
            "bytes" => bytes = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    Some(SnapshotMeta {
        id: id?,
        node: node?,
        label,
        created_unix_ms,
        files,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_create_modify_and_restore_roundtrip() {
        let root = std::env::temp_dir().join(format!("taut-snap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let state_dir = root.join("state");
        let snap_root = root.join("snaps");
        fs::create_dir_all(&state_dir).unwrap();

        fs::write(state_dir.join("counter.txt"), "1\n").unwrap();
        let mut store = SnapshotStore::new(&snap_root).unwrap();

        let s1 = store.create("store", &state_dir, "clean").unwrap();
        assert_eq!(s1.id, "snap-0001-clean");
        assert_eq!(s1.files, 1);

        // Mutate state & add junk file.
        fs::write(state_dir.join("counter.txt"), "999\n").unwrap();
        fs::write(state_dir.join("corrupt.tmp"), "bad").unwrap();

        // Restore s1 -> state reverts cleanly, junk file disappears!
        store.restore("store", &state_dir, &s1.id).unwrap();
        assert_eq!(fs::read_to_string(state_dir.join("counter.txt")).unwrap(), "1\n");
        assert!(!state_dir.join("corrupt.tmp").exists());

        let listed = store.list("store").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, s1.id);

        let _ = fs::remove_dir_all(&root);
    }
}
