//! Content-Addressed Taut Bundles (`store/sha256-<digest>/`).
//!
//! A compact, zero-lock-in, distro-portable executable bundle format requiring zero user
//! namespaces, zero AppArmor profiles, and zero external daemons:
//!
//! ```text
//! <store>/sha256-<bundle_sha256>/
//! ├── manifest.card    # Plain UTF-8 descriptor + per-file SHA-256 integrity table
//! ├── bin/<entry>      # Main executable
//! ├── lib/<*.so*>      # Optional bundled shared libraries (auto-wired via LD_LIBRARY_PATH)
//! └── share/<assets>   # Optional read-only data files (exposed via TAUT_BUNDLE_DIR)
//! ```
//!
//! Every file under `bin/`, `lib/`, and `share/` is SHA-256 hashed; the deterministic root
//! `bundle_sha256` hashes the canonical manifest body (all metadata fields plus the sorted
//! `file.<rel_path>: <file_sha256>` table), binding both metadata and file payloads cryptographically.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sha256::{resolve_executable, sha256_bytes, sha256_file};

pub const TAUT_STORE_ENV: &str = "TAUT_STORE";
pub const TAUT_BUNDLE_DIR_ENV: &str = "TAUT_BUNDLE_DIR";
pub const TAUT_BUNDLE_SIG_NAMESPACE: &str = "taut-bundle";
pub const DEFAULT_MAX_TAR_ENTRIES: usize = 1024;
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    /// Maximum total tar headers (files + directories) accepted in one archive.
    pub max_entries: usize,
    /// Maximum size of `manifest.card` in bytes (prevents RAM spikes before parsing).
    pub max_manifest_bytes: u64,
    /// Maximum cumulative extracted payload bytes across the entire archive.
    pub max_total_bytes: u64,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_TAR_ENTRIES,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_total_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    pub version: u32,
    pub name: String,
    pub bundle_sha256: String,
    pub entry: String,
    pub entry_sha256: String,
    pub args: Option<String>,
    pub has_libs: bool,
    pub verify_card: Option<String>,
    pub verify_expect: Option<String>,
    pub memory_max: Option<String>,
    pub pids_max: Option<String>,
    pub cpu_max: Option<String>,
    /// Map of relative path (e.g. `bin/demo_node`, `lib/libfoo.so`, `share/cfg.txt`) -> SHA-256 hex.
    pub files: BTreeMap<String, String>,
}

impl BundleManifest {
    /// Deterministic canonical body hashed to produce `bundle_sha256`.
    /// Covers all manifest metadata (`version`, `name`, `entry`, `args`, `has_libs`, verify
    /// contracts, resource budgets) AND the sorted per-file SHA-256 table so tampering with ANY
    /// manifest field or any bundled file immediately invalidates `bundle_sha256`.
    pub fn canonical_body(&self) -> String {
        let mut lines = vec![
            format!("version: {}", self.version),
            format!("name: {}", self.name),
            format!("entry: {}", self.entry),
            format!("entry_sha256: {}", self.entry_sha256),
            format!("has_libs: {}", self.has_libs),
        ];
        if let Some(ref a) = self.args {
            lines.push(format!("args: {a}"));
        }
        if let Some(ref vc) = self.verify_card {
            lines.push(format!("verify_card: {vc}"));
        }
        if let Some(ref ve) = self.verify_expect {
            lines.push(format!("verify_expect: {ve}"));
        }
        if let Some(ref m) = self.memory_max {
            lines.push(format!("memory_max: {m}"));
        }
        if let Some(ref p) = self.pids_max {
            lines.push(format!("pids_max: {p}"));
        }
        if let Some(ref c) = self.cpu_max {
            lines.push(format!("cpu_max: {c}"));
        }
        for (rel, digest) in &self.files {
            lines.push(format!("file.{rel}: {digest}"));
        }
        lines.push(String::new());
        lines.join("\n")
    }

    pub fn compute_digest(&self) -> String {
        sha256_bytes(self.canonical_body().as_bytes())
    }

    pub fn render(&self) -> String {
        format!(
            "bundle_sha256: {}\n{}",
            self.bundle_sha256,
            self.canonical_body()
        )
    }

    pub fn parse(src: &str) -> io::Result<Self> {
        let mut version: Option<u32> = None;
        let mut name: Option<String> = None;
        let mut bundle_sha256: Option<String> = None;
        let mut entry: Option<String> = None;
        let mut entry_sha256: Option<String> = None;
        let mut args: Option<String> = None;
        let mut has_libs = false;
        let mut verify_card: Option<String> = None;
        let mut verify_expect: Option<String> = None;
        let mut memory_max: Option<String> = None;
        let mut pids_max: Option<String> = None;
        let mut cpu_max: Option<String> = None;
        let mut files = BTreeMap::new();

        for (lineno, raw) in src.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("manifest line {}: expected 'key: value'", lineno + 1),
                ));
            };
            let k = k.trim();
            let v = v.trim();
            match k {
                "version" => {
                    let ver = v.parse::<u32>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("invalid version '{v}'"))
                    })?;
                    if ver != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported bundle manifest version {ver}"),
                        ));
                    }
                    version = Some(ver);
                }
                "name" => name = Some(v.to_string()),
                "bundle_sha256" => bundle_sha256 = Some(validate_hex64("bundle_sha256", v)?),
                "entry" => {
                    validate_rel_path(v)?;
                    entry = Some(v.to_string());
                }
                "entry_sha256" => entry_sha256 = Some(validate_hex64("entry_sha256", v)?),
                "args" => args = Some(v.to_string()),
                "has_libs" => {
                    has_libs = match v {
                        "true" => true,
                        "false" => false,
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid has_libs '{other}'"),
                            ));
                        }
                    };
                }
                "verify_card" => verify_card = Some(v.to_string()),
                "verify_expect" => verify_expect = Some(v.to_string()),
                "memory_max" => memory_max = Some(v.to_string()),
                "pids_max" => pids_max = Some(v.to_string()),
                "cpu_max" => cpu_max = Some(v.to_string()),
                other => {
                    if let Some(rel) = other.strip_prefix("file.") {
                        validate_rel_path(rel)?;
                        let hex = validate_hex64(other, v)?;
                        files.insert(rel.to_string(), hex);
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown bundle manifest field '{other}'"),
                        ));
                    }
                }
            }
        }

        let version = version.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "bundle manifest missing version")
        })?;
        let name = name.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "bundle manifest missing name")
        })?;
        let bundle_sha256 = bundle_sha256.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "bundle manifest missing bundle_sha256",
            )
        })?;
        let entry = entry.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "bundle manifest missing entry")
        })?;
        let entry_sha256 = entry_sha256.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "bundle manifest missing entry_sha256",
            )
        })?;

        Ok(Self {
            version,
            name,
            bundle_sha256,
            entry,
            entry_sha256,
            args,
            has_libs,
            verify_card,
            verify_expect,
            memory_max,
            pids_max,
            cpu_max,
            files,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub name: String,
    pub binary: PathBuf,
    pub store_dir: PathBuf,
    pub args: Option<String>,
    pub libs: Vec<PathBuf>,
    pub assets: Vec<PathBuf>,
    pub bundle_libs: bool,
    pub verify_card: Option<String>,
    pub verify_expect: Option<String>,
    pub memory_max: Option<String>,
    pub pids_max: Option<String>,
    pub cpu_max: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PackedBundle {
    pub manifest: BundleManifest,
    pub dir: PathBuf,
    pub total_bytes: u64,
    pub deduplicated: bool,
}

#[derive(Debug, Clone)]
pub struct ExportedBundle {
    pub manifest: BundleManifest,
    pub archive_path: PathBuf,
    pub archive_bytes: u64,
    pub archive_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub principal: String,
    pub sig_path: PathBuf,
    pub detail: String,
}

/// Default detached OpenSSH signature sidecar path (`<archive>.sig`).
pub fn default_sig_path(archive_path: &Path) -> PathBuf {
    let mut os = archive_path.as_os_str().to_os_string();
    os.push(".sig");
    PathBuf::from(os)
}

/// Default content-addressed bundle store (`$TAUT_STORE`, `$XDG_DATA_HOME/taut/store`,
/// or `~/.local/share/taut/store`).
pub fn default_store_dir() -> io::Result<PathBuf> {
    if let Ok(s) = std::env::var(TAUT_STORE_ENV)
        && !s.trim().is_empty()
    {
        return Ok(PathBuf::from(s));
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg).join("taut").join("store"));
    }
    let home = std::env::var("HOME").map_err(|_| {
        io::Error::new(io::ErrorKind::NotFound, "HOME environment variable not set")
    })?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("taut")
        .join("store"))
}

/// Resolve a `bundle:` specifier (`sha256:<64-hex>` or local bundle directory path).
/// Returns `(bundle_dir, Option<expected_bundle_sha256>)`.
pub fn resolve_bundle_ref(spec: &str, store_override: Option<&Path>) -> io::Result<(PathBuf, Option<String>)> {
    let trimmed = spec.trim();
    if let Some(hex) = trimmed.strip_prefix("sha256:") {
        let norm = validate_hex64("bundle", hex)?;
        let store = match store_override {
            Some(p) => p.to_path_buf(),
            None => default_store_dir()?,
        };
        let dir = store.join(format!("sha256-{norm}"));
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "bundle 'sha256:{norm}' not found in store '{}'",
                    store.display()
                ),
            ));
        }
        Ok((dir, Some(norm)))
    } else {
        let p = PathBuf::from(trimmed);
        if !p.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("bundle directory not found: '{}'", p.display()),
            ));
        }
        Ok((fs::canonicalize(&p).unwrap_or(p), None))
    }
}

/// Pack an executable (plus optional shared libraries & read-only assets) into an immutable,
/// content-addressed Taut bundle directory `<store>/sha256-<digest>/`.
pub fn pack_bundle(opts: &PackOptions) -> io::Result<PackedBundle> {
    if opts.name.is_empty()
        || !opts
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid bundle name '{}'", opts.name),
        ));
    }

    let resolved_bin = resolve_executable(&opts.binary.to_string_lossy())?;
    let bin_file_name = resolved_bin
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid binary filename"))?;

    fs::create_dir_all(&opts.store_dir)?;
    let staging = opts
        .store_dir
        .join(format!(".staging-pack-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(staging.join("bin"))?;

    let mut files = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    // 1. Copy main executable into `bin/<name>` with mode 0755.
    let entry_rel = format!("bin/{bin_file_name}");
    let entry_dst = staging.join(&entry_rel);
    total_bytes += fs::copy(&resolved_bin, &entry_dst)?;
    fs::set_permissions(&entry_dst, fs::Permissions::from_mode(0o755))?;
    let entry_sha256 = sha256_file(&entry_dst)?;
    files.insert(entry_rel.clone(), entry_sha256.clone());

    // 2. Collect shared libraries (explicit `--lib` + optional auto-detected `--bundle-libs`).
    let mut all_libs: Vec<PathBuf> = opts.libs.clone();
    if opts.bundle_libs {
        for detected in discover_non_core_libs(&resolved_bin)? {
            if !all_libs.iter().any(|p| p == &detected) {
                all_libs.push(detected);
            }
        }
    }
    let has_libs = !all_libs.is_empty();
    if has_libs {
        fs::create_dir_all(staging.join("lib"))?;
        for lib_src in &all_libs {
            let fname = lib_src
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid library path '{}'", lib_src.display()),
                    )
                })?;
            let rel = format!("lib/{fname}");
            let dst = staging.join(&rel);
            total_bytes += fs::copy(lib_src, &dst)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
            files.insert(rel, sha256_file(&dst)?);
        }
    }

    // 3. Copy optional read-only assets into `share/<filename>`.
    if !opts.assets.is_empty() {
        fs::create_dir_all(staging.join("share"))?;
        for asset_src in &opts.assets {
            let fname = asset_src
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid asset path '{}'", asset_src.display()),
                    )
                })?;
            let rel = format!("share/{fname}");
            let dst = staging.join(&rel);
            total_bytes += fs::copy(asset_src, &dst)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))?;
            files.insert(rel, sha256_file(&dst)?);
        }
    }

    // 4. Compute deterministic Merkle root `bundle_sha256` covering all metadata & packed files.
    let mut manifest = BundleManifest {
        version: 1,
        name: opts.name.clone(),
        bundle_sha256: String::new(),
        entry: entry_rel,
        entry_sha256,
        args: opts.args.clone(),
        has_libs,
        verify_card: opts.verify_card.clone(),
        verify_expect: opts.verify_expect.clone(),
        memory_max: opts.memory_max.clone(),
        pids_max: opts.pids_max.clone(),
        cpu_max: opts.cpu_max.clone(),
        files,
    };
    let bundle_sha256 = manifest.compute_digest();
    manifest.bundle_sha256 = bundle_sha256.clone();
    fs::write(staging.join("manifest.card"), manifest.render())?;

    // 5. Commit atomically to `<store>/sha256-<bundle_sha256>/` (deduplicating identical bundles).
    let final_dir = opts.store_dir.join(format!("sha256-{bundle_sha256}"));
    if final_dir.is_dir() {
        let _ = fs::remove_dir_all(&staging);
        // Verify the existing deduplicated bundle is intact.
        verify_bundle_dir(&final_dir, Some(&bundle_sha256))?;
        return Ok(PackedBundle {
            manifest,
            dir: final_dir,
            total_bytes,
            deduplicated: true,
        });
    }

    fs::rename(&staging, &final_dir)?;
    Ok(PackedBundle {
        manifest,
        dir: final_dir,
        total_bytes,
        deduplicated: false,
    })
}

/// Load `manifest.card` from a bundle directory without hashing every file yet.
pub fn load_bundle_manifest(bundle_dir: &Path) -> io::Result<BundleManifest> {
    let manifest_path = bundle_dir.join("manifest.card");
    let src = fs::read_to_string(&manifest_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to read bundle manifest '{}': {e}",
                manifest_path.display()
            ),
        )
    })?;
    BundleManifest::parse(&src)
}

/// Cryptographically verify EVERY file in `bundle_dir` against `manifest.card` AND verify
/// the deterministic Merkle root `bundle_sha256` (and optional pinned `expected_bundle_sha256`).
pub fn verify_bundle_dir(
    bundle_dir: &Path,
    expected_bundle_sha256: Option<&str>,
) -> io::Result<BundleManifest> {
    let manifest = load_bundle_manifest(bundle_dir)?;

    if let Some(expected) = expected_bundle_sha256
        && manifest.bundle_sha256 != expected
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "bundle digest mismatch in '{}': expected {expected}, manifest has {}",
                bundle_dir.display(),
                manifest.bundle_sha256
            ),
        ));
    }

    let Some(entry_listed) = manifest.files.get(&manifest.entry) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "bundle manifest entry '{}' missing from file table",
                manifest.entry
            ),
        ));
    };
    if entry_listed != &manifest.entry_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bundle manifest entry_sha256 does not match file table",
        ));
    }

    let computed_root = manifest.compute_digest();
    if computed_root != manifest.bundle_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "bundle Merkle digest mismatch: manifest claims {}, computed {computed_root}",
                manifest.bundle_sha256
            ),
        ));
    }

    for (rel, expected_hex) in &manifest.files {
        let full = bundle_dir.join(rel);
        let actual_hex = sha256_file(&full).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("bundle file '{}' unreadable: {e}", full.display()),
            )
        })?;
        if &actual_hex != expected_hex {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "bundle integrity mismatch for '{rel}': expected {expected_hex}, got {actual_hex}"
                ),
            ));
        }
    }

    Ok(manifest)
}

/// List all bundles stored in `store_dir`, sorted by `(name, bundle_sha256)`.
pub fn list_bundles(store_dir: &Path) -> io::Result<Vec<(PathBuf, BundleManifest)>> {
    if !store_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(store_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir()
            && path.join("manifest.card").is_file()
            && let Ok(manifest) = load_bundle_manifest(&path)
        {
            out.push((path, manifest));
        }
    }
    out.sort_by(|a, b| {
        a.1.name
            .cmp(&b.1.name)
            .then_with(|| a.1.bundle_sha256.cmp(&b.1.bundle_sha256))
    });
    Ok(out)
}

pub fn compute_bundle_digest(files: &BTreeMap<String, String>) -> String {
    let mut index = Vec::new();
    for (rel, digest) in files {
        index.extend_from_slice(rel.as_bytes());
        index.push(0);
        index.extend_from_slice(digest.as_bytes());
        index.push(b'\n');
    }
    sha256_bytes(&index)
}

/// Export a verified content-addressed Taut bundle into a deterministic, standard POSIX `ustar`
/// `.tar` archive (`sha256-<merkle>/manifest.card`, `bin/...`, `lib/...`, `share/...`).
///
/// Verifies every file and the Merkle digest before exporting, writes atomically via a sibling
/// temporary file, and produces reproducible archives (sorted entries, normalized metadata).
pub fn export_bundle_tar(
    bundle_dir: &Path,
    expected_bundle_sha256: Option<&str>,
    out_path: &Path,
) -> io::Result<ExportedBundle> {
    let manifest = verify_bundle_dir(bundle_dir, expected_bundle_sha256)?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp-{}-{nonce}",
        out_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bundle.tar"),
        std::process::id()
    );
    let tmp_path = out_path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    let root_prefix = format!("sha256-{}", manifest.bundle_sha256);

    let write_res = (|| -> io::Result<()> {
        let mut out = File::create(&tmp_path)?;

        // 1. Write deterministic manifest.card first.
        let manifest_path = bundle_dir.join("manifest.card");
        write_tar_file_entry(&mut out, &format!("{root_prefix}/manifest.card"), &manifest_path, 0o644)?;

        // 2. Write every verified bundle file in deterministic sorted order.
        for rel in manifest.files.keys() {
            let src = bundle_dir.join(rel);
            let mode = if rel.starts_with("bin/") || rel.starts_with("lib/") {
                0o755
            } else {
                0o644
            };
            write_tar_file_entry(&mut out, &format!("{root_prefix}/{rel}"), &src, mode)?;
        }

        // 3. Standard POSIX tar EOF: two 512-byte zero blocks.
        let eof = [0u8; 1024];
        out.write_all(&eof)?;
        out.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    fs::rename(&tmp_path, out_path)?;
    let archive_bytes = fs::metadata(out_path)?.len();
    let archive_sha256 = sha256_file(out_path)?;

    Ok(ExportedBundle {
        manifest,
        archive_path: out_path.to_path_buf(),
        archive_bytes,
        archive_sha256,
    })
}

/// Sign a portable `.taut.tar` bundle archive using OpenSSH `ssh-keygen -Y sign` in the
/// dedicated `taut-bundle` namespace (zero hand-rolled cryptography).
///
/// Writes a detached standard OpenSSH `SSHSIG` file atomically to `sig_out` (or `<archive>.sig`).
pub fn sign_bundle_tar(
    archive_path: &Path,
    key_path: &Path,
    sig_out: Option<&Path>,
) -> io::Result<PathBuf> {
    if !archive_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("bundle archive not found: '{}'", archive_path.display()),
        ));
    }
    if !key_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("SSH signing key not found: '{}'", key_path.display()),
        ));
    }

    let target_sig = sig_out
        .map(PathBuf::from)
        .unwrap_or_else(|| default_sig_path(archive_path));

    let input = File::open(archive_path)?;
    let out = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-f",
            &key_path.to_string_lossy(),
            "-n",
            TAUT_BUNDLE_SIG_NAMESPACE,
        ])
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to invoke ssh-keygen for signing: {e}"),
            )
        })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(io::Error::other(format!(
            "ssh-keygen -Y sign failed ({}): {stderr}",
            out.status
        )));
    }
    if !out.stdout.starts_with(b"-----BEGIN SSH SIGNATURE-----") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ssh-keygen produced unexpected signature output",
        ));
    }

    if let Some(parent) = target_sig.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp-{}-{nonce}",
        target_sig
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bundle.sig"),
        std::process::id()
    );
    let tmp_path = target_sig
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    fs::write(&tmp_path, &out.stdout)?;
    if let Err(e) = fs::rename(&tmp_path, &target_sig) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(target_sig)
}

/// Cryptographically verify a detached OpenSSH signature (`ssh-keygen -Y verify`) over a `.taut.tar`
/// archive against an OpenSSH `allowed_signers` file in the `taut-bundle` namespace.
///
/// If `expected_signer` is `None`, automatically resolves the matching trusted principal via
/// `ssh-keygen -Y find-principals` before verifying.
pub fn verify_bundle_tar_signature(
    archive_path: &Path,
    sig_path: &Path,
    allowed_signers: &Path,
    expected_signer: Option<&str>,
) -> io::Result<VerifiedSignature> {
    if !archive_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("bundle archive not found: '{}'", archive_path.display()),
        ));
    }
    if !sig_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("bundle signature file not found: '{}'", sig_path.display()),
        ));
    }
    if !allowed_signers.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "allowed_signers file not found: '{}'",
                allowed_signers.display()
            ),
        ));
    }

    let principal = match expected_signer {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            let find_out = Command::new("ssh-keygen")
                .args([
                    "-Y",
                    "find-principals",
                    "-s",
                    &sig_path.to_string_lossy(),
                    "-f",
                    &allowed_signers.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("failed to invoke ssh-keygen find-principals: {e}"),
                    )
                })?;
            if !find_out.status.success() {
                let stderr = String::from_utf8_lossy(&find_out.stderr).trim().to_string();
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "bundle signer is not trusted by '{}': {stderr}",
                        allowed_signers.display()
                    ),
                ));
            }
            let stdout = String::from_utf8_lossy(&find_out.stdout);
            stdout
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "no trusted principal in '{}' matched signature '{}'",
                            allowed_signers.display(),
                            sig_path.display()
                        ),
                    )
                })?
        }
    };

    let input = File::open(archive_path)?;
    let verify_out = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            &allowed_signers.to_string_lossy(),
            "-I",
            &principal,
            "-n",
            TAUT_BUNDLE_SIG_NAMESPACE,
            "-s",
            &sig_path.to_string_lossy(),
        ])
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to invoke ssh-keygen verify: {e}"),
            )
        })?;

    if !verify_out.status.success() {
        let stderr = String::from_utf8_lossy(&verify_out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&verify_out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("bundle OpenSSH signature verification failed for '{principal}': {detail}"),
        ));
    }

    let detail = String::from_utf8_lossy(&verify_out.stdout)
        .lines()
        .next()
        .unwrap_or("Good signature")
        .trim()
        .to_string();

    Ok(VerifiedSignature {
        principal,
        sig_path: sig_path.to_path_buf(),
        detail,
    })
}

struct StagingCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Import a single-file POSIX `ustar` `.tar` bundle into `store_dir` using default tar-bomb limits.
pub fn import_bundle_tar(
    archive_path: &Path,
    store_dir: &Path,
    expected_bundle_sha256: Option<&str>,
) -> io::Result<PackedBundle> {
    import_bundle_tar_with_limits(
        archive_path,
        store_dir,
        expected_bundle_sha256,
        ImportLimits::default(),
    )
}

/// Import a single-file POSIX `ustar` `.tar` bundle into `store_dir` with explicit resource limits.
///
/// Enforces strict Poka-Yoke & anti-tar-bomb safety:
/// - Rejects non-regular archive inputs, corrupted tar checksums, symlinks/hardlinks/special
///   files, path traversal (`..`), duplicate archive entries, unexpected files outside
///   `manifest.card`/`bin/`/`lib/`/`share/`, and unlisted smuggled files.
/// - Rejects tar bombs upfront: enforces `max_entries` (inode/header flood), `max_manifest_bytes`
///   (RAM spike), `max_total_bytes` (disk flood), non-zero directory sizes, and O(1) rejection of
///   any entry whose declared `size` exceeds remaining bytes in the archive file.
/// - Verifies every file SHA-256 and the Merkle root `bundle_sha256` (plus optional
///   `expected_bundle_sha256`) inside an isolated staging directory before atomically committing
///   into `<store_dir>/sha256-<merkle>/`.
pub fn import_bundle_tar_with_limits(
    archive_path: &Path,
    store_dir: &Path,
    expected_bundle_sha256: Option<&str>,
    limits: ImportLimits,
) -> io::Result<PackedBundle> {
    let expected_norm = match expected_bundle_sha256 {
        Some(raw) => {
            let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
            Some(validate_hex64("expect", hex)?)
        }
        None => None,
    };

    let archive_meta = fs::metadata(archive_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to stat bundle archive '{}': {e}", archive_path.display()),
        )
    })?;
    if !archive_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "bundle archive '{}' is not a regular file",
                archive_path.display()
            ),
        ));
    }
    let archive_len = archive_meta.len();

    fs::create_dir_all(store_dir)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = store_dir.join(format!(".staging-import-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&staging)?;
    let mut guard = StagingCleanupGuard::new(staging.clone());

    let mut file = File::open(archive_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to open bundle archive '{}': {e}", archive_path.display()),
        )
    })?;

    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    let mut total_bytes: u64 = 0;
    let mut extracted_bytes: u64 = 0;
    let mut bytes_consumed: u64 = 0;
    let mut entry_count: usize = 0;
    let mut header = [0u8; 512];
    let mut top_prefix: Option<String> = None;

    loop {
        let got = read_exact_or_eof(&mut file, &mut header)?;
        if got == 0 {
            break;
        }
        if got < 512 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated tar header in bundle archive",
            ));
        }
        bytes_consumed = bytes_consumed.saturating_add(512);
        if header.iter().all(|&b| b == 0) {
            // Reached end-of-archive zero block.
            break;
        }

        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "tar bomb guard: archive exceeds maximum entry count ({})",
                    limits.max_entries
                ),
            ));
        }

        verify_tar_checksum(&header)?;
        let raw_name = parse_tar_path(&header)?;
        let size = parse_tar_octal(&header[124..136], "size")?;
        let mode_raw = parse_tar_octal(&header[100..108], "mode")? as u32;
        let typeflag = header[156];

        let padded_size = size
            .checked_add(511)
            .map(|v| (v / 512) * 512)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tar bomb guard: entry '{raw_name}' size {size} overflows"),
                )
            })?;
        let end_offset = bytes_consumed.checked_add(padded_size).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("tar bomb guard: entry '{raw_name}' size {size} overflows archive offset"),
            )
        })?;
        if end_offset > archive_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "tar bomb guard: entry '{raw_name}' declares size {size} exceeding remaining archive bytes ({})",
                    archive_len.saturating_sub(bytes_consumed)
                ),
            ));
        }

        match typeflag {
            b'5' => {
                if size != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "tar bomb guard: directory entry '{raw_name}' has non-zero size {size}"
                        ),
                    ));
                }
                // Directory entry: validate path safety and skip (directories are created on demand).
                let _ = normalize_tar_bundle_path(&raw_name, true, &mut top_prefix)?;
                continue;
            }
            b'0' | 0 => {
                let rel = normalize_tar_bundle_path(&raw_name, false, &mut top_prefix)?;
                if rel == "manifest.card" && size > limits.max_manifest_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "tar bomb guard: manifest.card size ({size} bytes) exceeds limit ({} bytes)",
                            limits.max_manifest_bytes
                        ),
                    ));
                }
                extracted_bytes = extracted_bytes.checked_add(size).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tar bomb guard: cumulative extracted size overflow",
                    )
                })?;
                if extracted_bytes > limits.max_total_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "tar bomb guard: extracted size ({extracted_bytes} bytes) exceeds limit ({} bytes)",
                            limits.max_total_bytes
                        ),
                    ));
                }
                if !seen_files.insert(rel.clone()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("duplicate entry '{rel}' in bundle archive"),
                    ));
                }
                let dst = staging.join(&rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                copy_exact_tar_payload(&mut file, &dst, size)?;
                bytes_consumed = end_offset;
                let sanitized_mode = if rel.starts_with("bin/") || rel.starts_with("lib/") {
                    0o755
                } else if mode_raw & 0o111 != 0 && rel != "manifest.card" {
                    0o755
                } else {
                    0o644
                };
                fs::set_permissions(&dst, fs::Permissions::from_mode(sanitized_mode))?;
                if rel != "manifest.card" {
                    total_bytes += size;
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unsupported or unsafe tar entry type '{}' for '{}' (only regular files and directories are allowed)",
                        other as char, raw_name
                    ),
                ));
            }
        }
    }

    if !seen_files.contains("manifest.card") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bundle archive missing required 'manifest.card'",
        ));
    }

    // Cryptographically verify every file and the Merkle root BEFORE touching the store.
    let manifest = verify_bundle_dir(&staging, expected_norm.as_deref())?;

    // Reject any extra unlisted files smuggled into the archive.
    for rel in &seen_files {
        if rel != "manifest.card" && !manifest.files.contains_key(rel) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("bundle archive contains unlisted file '{rel}' not declared in manifest.card"),
            ));
        }
    }

    let final_dir = store_dir.join(format!("sha256-{}", manifest.bundle_sha256));
    if final_dir.is_dir() {
        verify_bundle_dir(&final_dir, Some(&manifest.bundle_sha256))?;
        // Staging cleaned up automatically when `guard` drops.
        return Ok(PackedBundle {
            manifest,
            dir: final_dir,
            total_bytes,
            deduplicated: true,
        });
    }

    fs::rename(&staging, &final_dir)?;
    guard.disarm();
    Ok(PackedBundle {
        manifest,
        dir: final_dir,
        total_bytes,
        deduplicated: false,
    })
}

fn write_tar_file_entry(
    out: &mut File,
    archive_path: &str,
    src_path: &Path,
    mode: u32,
) -> io::Result<()> {
    let size = fs::metadata(src_path)?.len();
    let header = build_ustar_header(archive_path, size, mode)?;
    out.write_all(&header)?;

    let mut src = File::open(src_path)?;
    let mut buf = [0u8; 65536];
    let mut written = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        written += n as u64;
    }
    if written != size {
        return Err(io::Error::other(format!(
            "file '{}' changed size during tar export ({written} != {size})",
            src_path.display()
        )));
    }
    let rem = (size % 512) as usize;
    if rem != 0 {
        let pad = [0u8; 512];
        out.write_all(&pad[..512 - rem])?;
    }
    Ok(())
}

fn build_ustar_header(path: &str, size: u64, mode: u32) -> io::Result<[u8; 512]> {
    let (prefix, name) = split_ustar_path(path)?;
    let mut h = [0u8; 512];

    h[..name.len()].copy_from_slice(name.as_bytes());
    write_octal_field(&mut h[100..108], mode as u64)?;
    write_octal_field(&mut h[108..116], 0)?; // uid
    write_octal_field(&mut h[116..124], 0)?; // gid
    write_octal_field(&mut h[124..136], size)?;
    write_octal_field(&mut h[136..148], 0)?; // mtime (deterministic)
    h[148..156].fill(b' '); // checksum placeholder
    h[156] = b'0'; // regular file
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }

    let cksum: u32 = h.iter().map(|&b| b as u32).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    h[148..156].copy_from_slice(cksum_str.as_bytes());
    Ok(h)
}

fn split_ustar_path(path: &str) -> io::Result<(&str, &str)> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    // Find a '/' split point where prefix <= 155 bytes and name <= 100 bytes.
    for (idx, ch) in path.char_indices().rev() {
        if ch == '/' {
            let prefix = &path[..idx];
            let name = &path[idx + 1..];
            if !name.is_empty() && prefix.len() <= 155 && name.len() <= 100 {
                return Ok((prefix, name));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("bundle tar path exceeds POSIX ustar limit: '{path}'"),
    ))
}

fn write_octal_field(dst: &mut [u8], val: u64) -> io::Result<()> {
    let width = dst.len() - 1;
    let formatted = format!("{val:0width$o}", width = width);
    if formatted.len() > width {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("value {val} exceeds tar octal field width {width}"),
        ));
    }
    dst[..width].copy_from_slice(formatted.as_bytes());
    dst[width] = 0;
    Ok(())
}

fn verify_tar_checksum(h: &[u8; 512]) -> io::Result<()> {
    let expected = parse_tar_octal(&h[148..156], "checksum")?;
    let mut sum: u64 = 0;
    for (i, &b) in h.iter().enumerate() {
        if (148..156).contains(&i) {
            sum += b' ' as u64;
        } else {
            sum += b as u64;
        }
    }
    if sum != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupted tar header checksum (expected {expected:o}, computed {sum:o})"),
        ));
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8], label: &str) -> io::Result<u64> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-UTF-8 tar {label} field"),
            )
        })?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid octal tar {label} '{s}'"),
        )
    })
}

fn parse_tar_path(h: &[u8; 512]) -> io::Result<String> {
    let name_end = h[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let name = std::str::from_utf8(&h[..name_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 tar entry name"))?;
    let is_ustar = &h[257..262] == b"ustar";
    if is_ustar {
        let pre_end = h[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        if pre_end > 0 {
            let prefix = std::str::from_utf8(&h[345..345 + pre_end]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 tar ustar prefix")
            })?;
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name.to_string())
}

fn normalize_tar_bundle_path(
    raw: &str,
    is_dir: bool,
    top_prefix: &mut Option<String>,
) -> io::Result<String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsafe tar entry path '{raw}'"),
        ));
    }
    let mut s = raw.trim_start_matches("./");
    if is_dir {
        s = s.trim_end_matches('/');
    }
    if s.split('/').any(|part| part == "..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("path traversal rejected in tar entry '{raw}'"),
        ));
    }
    if is_dir && s.is_empty() {
        return Ok(String::new());
    }

    // Strip a consistent top-level `sha256-<64-hex>/` wrapper directory if present.
    let stripped = if let Some((first, rest)) = s.split_once('/') {
        if let Some(hex) = first.strip_prefix("sha256-")
            && validate_hex64("tar_prefix", hex).is_ok()
        {
            match top_prefix {
                Some(prev) if prev != first => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("inconsistent top-level bundle directories '{prev}' vs '{first}'"),
                    ));
                }
                None => *top_prefix = Some(first.to_string()),
                _ => {}
            }
            rest
        } else {
            s
        }
    } else if is_dir
        && let Some(hex) = s.strip_prefix("sha256-")
        && validate_hex64("tar_prefix", hex).is_ok()
    {
        if top_prefix.is_none() {
            *top_prefix = Some(s.to_string());
        }
        return Ok(String::new());
    } else {
        s
    };

    if is_dir {
        if matches!(stripped, "" | "bin" | "lib" | "share") {
            return Ok(stripped.to_string());
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected directory '{raw}' in bundle archive"),
        ));
    }

    if stripped == "manifest.card" {
        return Ok("manifest.card".to_string());
    }
    validate_rel_path(stripped)?;
    // Enforce flat single-level files inside `bin/<name>`, `lib/<name>`, `share/<name>`.
    if stripped.matches('/').count() != 1 || stripped.ends_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid bundle file path '{raw}'"),
        ));
    }
    Ok(stripped.to_string())
}

fn read_exact_or_eof(r: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn copy_exact_tar_payload(file: &mut File, dst: &Path, size: u64) -> io::Result<()> {
    let mut out = File::create(dst)?;
    let mut rem = size;
    let mut buf = [0u8; 65536];
    while rem > 0 {
        let chunk = (rem as usize).min(buf.len());
        file.read_exact(&mut buf[..chunk])?;
        out.write_all(&buf[..chunk])?;
        rem -= chunk as u64;
    }
    let pad_rem = (size % 512) as usize;
    if pad_rem != 0 {
        let mut pad = [0u8; 512];
        file.read_exact(&mut pad[..512 - pad_rem])?;
    }
    Ok(())
}

/// Discover non-core dynamically linked `.so` libraries via `ldd` (skips glibc/ld-linux core).
fn discover_non_core_libs(binary: &Path) -> io::Result<Vec<PathBuf>> {
    let out = Command::new("ldd").arg(binary).output()?;
    if !out.status.success() {
        // Statically linked binary (`not a dynamic executable`) -> zero extra libs needed!
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut libs = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let path_part = if let Some((_, rhs)) = trimmed.split_once("=>") {
            rhs.split_whitespace().next()
        } else {
            None
        };
        let Some(p_str) = path_part else {
            continue;
        };
        if !p_str.starts_with('/') {
            continue;
        }
        let p = PathBuf::from(p_str);
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if is_core_libc_soname(fname) {
            continue;
        }
        if p.is_file() && !libs.iter().any(|x| x == &p) {
            libs.push(p);
        }
    }
    Ok(libs)
}

fn is_core_libc_soname(fname: &str) -> bool {
    const CORE_PREFIXES: &[&str] = &[
        "linux-vdso.so",
        "ld-linux",
        "libc.so",
        "libm.so",
        "libdl.so",
        "librt.so",
        "libpthread.so",
        "libresolv.so",
        "libgcc_s.so",
    ];
    CORE_PREFIXES.iter().any(|pre| fname.starts_with(pre))
}

fn validate_hex64(field: &str, val: &str) -> io::Result<String> {
    let norm = val.to_ascii_lowercase();
    if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid sha256 digest for '{field}': '{val}'"),
        ));
    }
    Ok(norm)
}

fn validate_rel_path(rel: &str) -> io::Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains("..")
        || rel.contains('\\')
        || !(rel.starts_with("bin/") || rel.starts_with("lib/") || rel.starts_with("share/"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid bundle relative path '{rel}'"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_deduplicates_verifies_and_detects_asset_tampering() {
        let tmp = std::env::temp_dir().join(format!("taut-bundle-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let store = tmp.join("store");
        let asset = tmp.join("greeting.txt");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&asset, "hello-from-bundle\n").unwrap();

        let opts = PackOptions {
            name: "true-tool".to_string(),
            binary: PathBuf::from("/bin/true"),
            store_dir: store.clone(),
            args: None,
            libs: Vec::new(),
            assets: vec![asset.clone()],
            bundle_libs: false,
            verify_card: None,
            verify_expect: None,
            memory_max: Some("32M".to_string()),
            pids_max: Some("8".to_string()),
            cpu_max: None,
        };

        let p1 = pack_bundle(&opts).expect("pack 1");
        assert!(!p1.deduplicated);
        assert!(p1.dir.join("manifest.card").is_file());
        assert!(p1.dir.join("share/greeting.txt").is_file());

        // Packing identical inputs deduplicates to the exact same content-addressed digest!
        let p2 = pack_bundle(&opts).expect("pack 2");
        assert!(p2.deduplicated);
        assert_eq!(p1.manifest.bundle_sha256, p2.manifest.bundle_sha256);

        let listed = list_bundles(&store).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1.name, "true-tool");

        // Full verification passes on intact bundle.
        verify_bundle_dir(&p1.dir, Some(&p1.manifest.bundle_sha256)).expect("verify intact");

        // Tampering a single byte in a bundled asset MUST fail cryptographic verification!
        fs::write(p1.dir.join("share/greeting.txt"), "tampered!\n").unwrap();
        let err = verify_bundle_dir(&p1.dir, Some(&p1.manifest.bundle_sha256)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("bundle integrity mismatch"), "{err}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tar_export_is_deterministic_and_import_rejects_traversal_symlinks_and_tampering() {
        let tmp = std::env::temp_dir().join(format!("taut-bundle-tar-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let store_a = tmp.join("store-a");
        let store_b = tmp.join("store-b");
        let asset = tmp.join("note.txt");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&asset, "portable-payload\n").unwrap();

        let packed = pack_bundle(&PackOptions {
            name: "port-tool".to_string(),
            binary: PathBuf::from("/bin/true"),
            store_dir: store_a.clone(),
            args: None,
            libs: Vec::new(),
            assets: vec![asset],
            bundle_libs: false,
            verify_card: None,
            verify_expect: None,
            memory_max: None,
            pids_max: None,
            cpu_max: None,
        })
        .expect("pack");

        let tar1 = tmp.join("exp1.tar");
        let tar2 = tmp.join("exp2.tar");
        let e1 = export_bundle_tar(&packed.dir, Some(&packed.manifest.bundle_sha256), &tar1)
            .expect("export 1");
        let e2 = export_bundle_tar(&packed.dir, Some(&packed.manifest.bundle_sha256), &tar2)
            .expect("export 2");
        assert_eq!(e1.archive_sha256, e2.archive_sha256, "exports must be reproducible");

        // Import cleanly into fresh store_b and verify deduplication on second import.
        let imp1 = import_bundle_tar(&tar1, &store_b, Some(&packed.manifest.bundle_sha256))
            .expect("import 1");
        assert!(!imp1.deduplicated);
        assert_eq!(imp1.manifest.bundle_sha256, packed.manifest.bundle_sha256);
        let imp2 = import_bundle_tar(&tar1, &store_b, None).expect("import 2");
        assert!(imp2.deduplicated);

        // 1. Reject symlink entry inside crafted tar (leaving zero staging residue).
        let store_bad = tmp.join("store-bad");
        let symlink_tar = tmp.join("symlink.tar");
        {
            let mut h = build_ustar_header("share/link", 0, 0o777).unwrap();
            h[156] = b'2'; // symlink
            h[148..156].fill(b' ');
            let cksum: u32 = h.iter().map(|&b| b as u32).sum();
            h[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
            let mut f = File::create(&symlink_tar).unwrap();
            f.write_all(&h).unwrap();
            f.write_all(&[0u8; 1024]).unwrap();
        }
        let err = import_bundle_tar(&symlink_tar, &store_bad, None).unwrap_err();
        assert!(err.to_string().contains("unsafe tar entry type"), "{err}");

        // 2. Reject path traversal entry inside crafted tar.
        let trav_tar = tmp.join("traversal.tar");
        {
            let h = build_ustar_header("../escape.txt", 0, 0o644).unwrap();
            let mut f = File::create(&trav_tar).unwrap();
            f.write_all(&h).unwrap();
            f.write_all(&[0u8; 1024]).unwrap();
        }
        let err = import_bundle_tar(&trav_tar, &store_bad, None).unwrap_err();
        assert!(err.to_string().contains("path traversal"), "{err}");

        // 3. Verify zero staging residue in store_bad after failed imports.
        let leftover: Vec<_> = fs::read_dir(&store_bad).unwrap().collect();
        assert!(leftover.is_empty(), "expected zero staging residue, got {leftover:?}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tar_bomb_guards_reject_entry_flood_lying_size_oversized_manifest_and_total_cap() {
        let tmp = std::env::temp_dir().join(format!("taut-tar-bomb-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let store = tmp.join("store");

        // 1. Entry-count flood bomb (10 tiny 0-byte files with max_entries = 4).
        let flood_tar = tmp.join("flood.tar");
        {
            let mut f = File::create(&flood_tar).unwrap();
            for i in 0..10 {
                let h = build_ustar_header(&format!("share/f{i}.txt"), 0, 0o644).unwrap();
                f.write_all(&h).unwrap();
            }
            f.write_all(&[0u8; 1024]).unwrap();
        }
        let err = import_bundle_tar_with_limits(
            &flood_tar,
            &store,
            None,
            ImportLimits {
                max_entries: 4,
                ..ImportLimits::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("maximum entry count"), "{err}");

        // 2. Lying header size (claims 100 MB inside a 1.5 KB archive) rejected in O(1).
        let lying_tar = tmp.join("lying.tar");
        {
            let mut f = File::create(&lying_tar).unwrap();
            let h = build_ustar_header("share/huge.bin", 100 * 1024 * 1024, 0o644).unwrap();
            f.write_all(&h).unwrap();
            f.write_all(&[0u8; 1024]).unwrap();
        }
        let err = import_bundle_tar(&lying_tar, &store, None).unwrap_err();
        assert!(
            err.to_string().contains("exceeding remaining archive bytes"),
            "{err}"
        );

        // 3. Oversized manifest.card RAM-spike guard.
        let big_manifest_tar = tmp.join("big-manifest.tar");
        {
            let mut f = File::create(&big_manifest_tar).unwrap();
            let payload = vec![b'a'; 2048];
            let h = build_ustar_header("manifest.card", payload.len() as u64, 0o644).unwrap();
            f.write_all(&h).unwrap();
            f.write_all(&payload).unwrap();
            f.write_all(&[0u8; 1024]).unwrap();
        }
        let err = import_bundle_tar_with_limits(
            &big_manifest_tar,
            &store,
            None,
            ImportLimits {
                max_manifest_bytes: 512,
                ..ImportLimits::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("manifest.card size"), "{err}");

        // 4. Total extracted byte budget guard.
        let cap_tar = tmp.join("cap.tar");
        {
            let mut f = File::create(&cap_tar).unwrap();
            let payload = vec![b'z'; 4096];
            let h = build_ustar_header("share/blob.bin", payload.len() as u64, 0o644).unwrap();
            f.write_all(&h).unwrap();
            f.write_all(&payload).unwrap();
            f.write_all(&[0u8; 1024]).unwrap();
        }
        let err = import_bundle_tar_with_limits(
            &cap_tar,
            &store,
            None,
            ImportLimits {
                max_total_bytes: 1024,
                ..ImportLimits::default()
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("extracted size") && err.to_string().contains("exceeds limit"),
            "{err}"
        );

        // Zero staging residue across all 4 rejected tar bombs!
        let leftover: Vec<_> = fs::read_dir(&store).unwrap().collect();
        assert!(leftover.is_empty(), "expected zero staging residue, got {leftover:?}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
