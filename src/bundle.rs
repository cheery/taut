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
//! `bundle_sha256` is the SHA-256 of the sorted `<rel_path>\0<file_sha256>\n` index.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::sha256::{resolve_executable, sha256_bytes, sha256_file};

pub const TAUT_STORE_ENV: &str = "TAUT_STORE";
pub const TAUT_BUNDLE_DIR_ENV: &str = "TAUT_BUNDLE_DIR";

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
    pub fn render(&self) -> String {
        let mut lines = vec![
            format!("version: {}", self.version),
            format!("name: {}", self.name),
            format!("bundle_sha256: {}", self.bundle_sha256),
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

    // 4. Compute deterministic Merkle root `bundle_sha256` over all packed files.
    let bundle_sha256 = compute_bundle_digest(&files);
    let manifest = BundleManifest {
        version: 1,
        name: opts.name.clone(),
        bundle_sha256: bundle_sha256.clone(),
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

    let computed_root = compute_bundle_digest(&manifest.files);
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
}
