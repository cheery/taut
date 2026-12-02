//! Rootless, filesystem-agnostic state snapshot store for Local-Stateful Canvas nodes.
//!
//! Works cleanly on `ext4`, `xfs`, `tmpfs`, or `btrfs` without requiring root or userns:
//! - Snapshots capture a node's explicit `state_dir` into a staging directory (skipping any
//!   declared `snapshot_exclude` paths such as `target`, `node_modules`, `.git`), deduplicate
//!   unchanged files against the previous snapshot via verified hardlinks (`fs::hard_link`),
//!   and atomically rename into `<snapshot_root>/<node>/<snap_id>/`.
//! - Restores stage a fresh independent copy (`fs::copy`, never hardlinked to immutable
//!   snapshots) into a sibling directory, preserve any excluded build/cache/VCS trees in-place
//!   via O(1) `fs::rename`, and swap atomically into `state_dir` so a failed restore never
//!   corrupts existing state.

use std::fs::{self, File};
use std::io::{self, Read};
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
    /// Number of unchanged files deduplicated via hardlinks to the preceding snapshot.
    pub dedup_hardlinks: usize,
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
        self.create_with_excludes(node, state_dir, label, &[])
    }

    /// Create an atomic snapshot of `state_dir` skipping any paths matching `excludes`,
    /// deduplicating unchanged files against the most recent snapshot via verified hardlinks.
    pub fn create_with_excludes(
        &mut self,
        node: &str,
        state_dir: &Path,
        label: &str,
        excludes: &[String],
    ) -> io::Result<SnapshotMeta> {
        validate_segment("node", node)?;
        let clean_label = sanitize_label(label);

        let node_snaps = self.root.join(node);
        fs::create_dir_all(&node_snaps)?;

        let prev_data_dir = self.latest_snapshot_data_dir(node);

        let id = self.allocate_id(&node_snaps, &clean_label);
        let staging = node_snaps.join(format!(".staging-{id}-{}", std::process::id()));
        let final_dir = node_snaps.join(&id);

        let _ = fs::remove_dir_all(&staging);
        let data_dst = staging.join("data");
        fs::create_dir_all(&data_dst)?;

        let mut stats = CopyStats::default();
        if state_dir.exists() {
            if let Err(e) = snapshot_dir_recursive(
                state_dir,
                Path::new(""),
                &data_dst,
                prev_data_dir.as_deref(),
                excludes,
                &mut stats,
            ) {
                let _ = fs::remove_dir_all(&staging);
                return Err(e);
            }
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
            files: stats.files,
            bytes: stats.bytes,
            dedup_hardlinks: stats.dedup_hardlinks,
        };

        let meta_card = format!(
            "snap_id: {}\nnode: {}\nlabel: {}\ncreated_unix_ms: {}\nfiles: {}\nbytes: {}\ndedup_hardlinks: {}\n",
            meta.id,
            meta.node,
            meta.label,
            meta.created_unix_ms,
            meta.files,
            meta.bytes,
            meta.dedup_hardlinks
        );
        fs::write(staging.join("meta.card"), meta_card)?;

        // Atomic commit of the snapshot directory.
        fs::rename(&staging, &final_dir)?;
        Ok(meta)
    }

    /// Atomically restore `state_dir` from an existing snapshot `snap_id` for `node`.
    pub fn restore(&self, node: &str, state_dir: &Path, snap_id: &str) -> io::Result<()> {
        self.restore_with_excludes(node, state_dir, snap_id, &[])
    }

    /// Atomically restore `state_dir` from `snap_id`, preserving any live paths matching `excludes`
    /// in place (e.g. `target`, `node_modules`, `.git`) via O(1) directory renames.
    ///
    /// Always copies snapshot files (`fs::copy`, never `fs::hard_link`) so subsequent mutations
    /// in `state_dir` can never modify immutable snapshot archives.
    pub fn restore_with_excludes(
        &self,
        node: &str,
        state_dir: &Path,
        snap_id: &str,
        excludes: &[String],
    ) -> io::Result<()> {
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
        let mut stats = CopyStats::default();
        if let Err(e) = copy_dir_recursive(&snap_data, &staging, &mut stats) {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }

        // Swap old state_dir out into `backup`.
        let had_old = state_dir.exists();
        if had_old {
            fs::rename(state_dir, &backup)?;
        }

        // Preserve any excluded paths (build/cache/VCS trees) from `backup` into `staging` via O(1) rename.
        let mut moved_excludes: Vec<(PathBuf, PathBuf)> = Vec::new();
        if had_old && !excludes.is_empty() {
            if let Err(e) = preserve_excluded_entries(
                &backup,
                &staging,
                Path::new(""),
                excludes,
                &mut moved_excludes,
            ) {
                for (orig_in_backup, moved_in_staging) in moved_excludes.into_iter().rev() {
                    let _ = fs::rename(moved_in_staging, orig_in_backup);
                }
                let _ = fs::rename(&backup, state_dir);
                let _ = fs::remove_dir_all(&staging);
                return Err(e);
            }
        }

        if let Err(e) = fs::rename(&staging, state_dir) {
            // Roll back swap if final rename failed.
            for (orig_in_backup, moved_in_staging) in moved_excludes.into_iter().rev() {
                let _ = fs::rename(moved_in_staging, orig_in_backup);
            }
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

    fn latest_snapshot_data_dir(&self, node: &str) -> Option<PathBuf> {
        let list = self.list(node).ok()?;
        let last = list.last()?;
        let data = self.root.join(node).join(&last.id).join("data");
        data.is_dir().then_some(data)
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

#[derive(Default)]
struct CopyStats {
    files: usize,
    bytes: u64,
    dedup_hardlinks: usize,
}

fn is_excluded(rel_path: &Path, entry_name: &str, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let rel_str = rel_path.to_string_lossy();
    for pat in excludes {
        if pat.contains('/') {
            if rel_str == pat.as_str() {
                return true;
            }
        } else if entry_name == pat.as_str() {
            return true;
        }
    }
    false
}

fn snapshot_dir_recursive(
    src_root: &Path,
    rel_dir: &Path,
    dst_dir: &Path,
    prev_data_root: Option<&Path>,
    excludes: &[String],
    stats: &mut CopyStats,
) -> io::Result<()> {
    let cur_src = if rel_dir.as_os_str().is_empty() {
        src_root.to_path_buf()
    } else {
        src_root.join(rel_dir)
    };
    for entry in fs::read_dir(&cur_src)? {
        let entry = entry?;
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        let rel_entry = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&fname)
        } else {
            rel_dir.join(&fname)
        };
        if is_excluded(&rel_entry, &fname_str, excludes) {
            continue;
        }
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst_dir.join(&fname);
        if ty.is_dir() {
            fs::create_dir_all(&to)?;
            snapshot_dir_recursive(src_root, &rel_entry, &to, prev_data_root, excludes, stats)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(&from)?;
            std::os::unix::fs::symlink(target, &to)?;
            stats.files += 1;
        } else if ty.is_file() {
            let mut linked = false;
            let mut file_len = 0u64;
            if let Some(prev_root) = prev_data_root {
                let prev_file = prev_root.join(&rel_entry);
                if let Ok(Some(len)) = check_identical_regular_file(&from, &prev_file)
                    && fs::hard_link(&prev_file, &to).is_ok()
                {
                    linked = true;
                    file_len = len;
                    stats.dedup_hardlinks += 1;
                }
            }
            if !linked {
                file_len = fs::copy(&from, &to)?;
            }
            stats.files += 1;
            stats.bytes += file_len;
        }
    }
    Ok(())
}

/// Return `Ok(Some(len))` iff `a` and `b` are both regular files with identical byte contents.
fn check_identical_regular_file(a: &Path, b: &Path) -> io::Result<Option<u64>> {
    let Ok(meta_b) = fs::symlink_metadata(b) else {
        return Ok(None);
    };
    if !meta_b.file_type().is_file() {
        return Ok(None);
    }
    let meta_a = fs::metadata(a)?;
    if meta_a.len() != meta_b.len() {
        return Ok(None);
    }
    let mut fa = File::open(a)?;
    let mut fb = File::open(b)?;
    let mut buf_a = [0u8; 65536];
    let mut buf_b = [0u8; 65536];
    loop {
        let na = fa.read(&mut buf_a)?;
        if na == 0 {
            return Ok(Some(meta_a.len()));
        }
        fb.read_exact(&mut buf_b[..na])?;
        if buf_a[..na] != buf_b[..na] {
            return Ok(None);
        }
    }
}

/// Move excluded entries from `backup_root` into `staging_root` via O(1) `fs::rename` so excluded
/// caches/build artifacts/VCS dirs survive rollback without copying.
fn preserve_excluded_entries(
    backup_root: &Path,
    staging_root: &Path,
    rel_dir: &Path,
    excludes: &[String],
    moved: &mut Vec<(PathBuf, PathBuf)>,
) -> io::Result<()> {
    let cur_backup = if rel_dir.as_os_str().is_empty() {
        backup_root.to_path_buf()
    } else {
        backup_root.join(rel_dir)
    };
    let cur_staging = if rel_dir.as_os_str().is_empty() {
        staging_root.to_path_buf()
    } else {
        staging_root.join(rel_dir)
    };
    if !cur_staging.is_dir() {
        return Ok(());
    }

    for entry in fs::read_dir(&cur_backup)? {
        let entry = entry?;
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        let rel_entry = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&fname)
        } else {
            rel_dir.join(&fname)
        };
        let from = entry.path();
        let to = cur_staging.join(&fname);
        if is_excluded(&rel_entry, &fname_str, excludes) {
            if to.exists() {
                if to.is_dir() {
                    fs::remove_dir_all(&to)?;
                } else {
                    fs::remove_file(&to)?;
                }
            }
            fs::rename(&from, &to)?;
            moved.push((from, to));
        } else if entry.file_type()?.is_dir() && to.is_dir() {
            preserve_excluded_entries(backup_root, staging_root, &rel_entry, excludes, moved)?;
        }
    }
    Ok(())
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

fn copy_dir_recursive(src: &Path, dst: &Path, stats: &mut CopyStats) -> io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            fs::create_dir_all(&to)?;
            copy_dir_recursive(&from, &to, stats)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(&from)?;
            std::os::unix::fs::symlink(target, &to)?;
            stats.files += 1;
        } else if ty.is_file() {
            let n = fs::copy(&from, &to)?;
            stats.files += 1;
            stats.bytes += n;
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
    let mut dedup_hardlinks = 0usize;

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
            "dedup_hardlinks" => dedup_hardlinks = v.parse().unwrap_or(0),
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
        dedup_hardlinks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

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

    #[test]
    fn snapshot_excludes_build_dirs_preserves_them_on_restore_and_deduplicates_hardlinks() {
        let root = std::env::temp_dir().join(format!("taut-snap-cow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let state_dir = root.join("repo");
        let snap_root = root.join("snaps");
        fs::create_dir_all(state_dir.join("src")).unwrap();
        fs::create_dir_all(state_dir.join("target/debug")).unwrap();
        fs::create_dir_all(state_dir.join("packages/ui/node_modules/pkg")).unwrap();

        fs::write(state_dir.join("src/main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        fs::write(state_dir.join("src/unchanged.rs"), "pub const X: i32 = 42;\n").unwrap();
        fs::write(state_dir.join("target/debug/big.bin"), "build-cache-1").unwrap();
        fs::write(
            state_dir.join("packages/ui/node_modules/pkg/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();

        let excludes = vec!["target".to_string(), "node_modules".to_string()];
        let mut store = SnapshotStore::new(&snap_root).unwrap();

        // 1. First snapshot captures ONLY the 2 source files (skips target/ and node_modules/).
        let s1 = store
            .create_with_excludes("repo", &state_dir, "v1", &excludes)
            .unwrap();
        assert_eq!(s1.files, 2);
        assert_eq!(s1.dedup_hardlinks, 0);
        assert!(!snap_root.join("repo").join(&s1.id).join("data/target").exists());
        assert!(
            !snap_root
                .join("repo")
                .join(&s1.id)
                .join("data/packages/ui/node_modules")
                .exists()
        );

        // 2. Modify `main.rs` and `target/debug/big.bin`, leave `unchanged.rs` untouched -> s2 hardlinks `unchanged.rs`!
        fs::write(state_dir.join("src/main.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
        fs::write(state_dir.join("target/debug/big.bin"), "build-cache-2").unwrap();

        let s2 = store
            .create_with_excludes("repo", &state_dir, "v2", &excludes)
            .unwrap();
        assert_eq!(s2.files, 2);
        assert_eq!(s2.dedup_hardlinks, 1, "unchanged.rs should hardlink to s1");

        let s1_ino = fs::metadata(snap_root.join("repo").join(&s1.id).join("data/src/unchanged.rs"))
            .unwrap()
            .ino();
        let s2_ino = fs::metadata(snap_root.join("repo").join(&s2.id).join("data/src/unchanged.rs"))
            .unwrap()
            .ino();
        assert_eq!(s1_ino, s2_ino, "s1 and s2 unchanged.rs must share inode");

        // 3. Restore s1: `main.rs` reverts to v1, BOTH excluded `target/` (v2 cache!) and nested
        //    `node_modules/` are preserved in-place, AND restored `unchanged.rs` has its OWN inode!
        store
            .restore_with_excludes("repo", &state_dir, &s1.id, &excludes)
            .unwrap();
        assert!(
            fs::read_to_string(state_dir.join("src/main.rs"))
                .unwrap()
                .contains("v1")
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("target/debug/big.bin")).unwrap(),
            "build-cache-2",
            "excluded target/ must be preserved untouched across restore"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("packages/ui/node_modules/pkg/index.js")).unwrap(),
            "module.exports = 1;\n",
            "nested excluded node_modules/ must be preserved across restore"
        );

        let restored_ino = fs::metadata(state_dir.join("src/unchanged.rs"))
            .unwrap()
            .ino();
        assert_ne!(
            restored_ino, s1_ino,
            "restore must break hardlinks so live writes never corrupt immutable snapshots"
        );

        // Mutating restored `unchanged.rs` must leave s1 and s2 completely intact!
        fs::write(state_dir.join("src/unchanged.rs"), "MUTATED\n").unwrap();
        assert_eq!(
            fs::read_to_string(snap_root.join("repo").join(&s1.id).join("data/src/unchanged.rs"))
                .unwrap(),
            "pub const X: i32 = 42;\n"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
