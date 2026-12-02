//! P5.3 End-to-End Test: Single-File Portable Bundles (`taut bundle export` / `import`)
//!
//! Verifies:
//! 1. `taut pack` -> `taut bundle export` produces a standard POSIX `.tar` archive readable
//!    by standard Linux `tar -tf` (Zero Lock-in).
//! 2. `taut bundle import --expect sha256:<digest>` transfers the bundle into an independent
//!    store, deduplicates cleanly on re-import, and executes under `taut verify` with Landlock +
//!    `seccomp-bpf` + read-only `$TAUT_BUNDLE_DIR` assets.
//! 3. Tampering with a single byte inside the exported `.tar` archive causes `taut bundle import`
//!    to fail loudly with cryptographic integrity verification and zero residue in the target store.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn taut_shim_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut_shim"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p5-3-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn extract_card_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}: ");
    text.lines()
        .find_map(|l| l.strip_prefix(&prefix).map(str::trim))
}

#[test]
fn portable_bundle_export_import_verify_and_tamper_rejection() {
    let root = unique_dir("portable-tar");
    let store_a = root.join("machine-a-store");
    let store_b = root.join("machine-b-store");
    let store_c = root.join("machine-c-store");
    let asset = root.join("greeting.txt");
    let archive = root.join("bundle-transfer.taut.tar");
    fs::write(&asset, "portable-across-machines\n").unwrap();

    // 1. Pack `taut_shim` + asset into machine A's store.
    let pack = Command::new(taut_bin())
        .args([
            "pack",
            taut_shim_bin().to_str().unwrap(),
            "--name",
            "bundle-greeter",
            "--store",
            store_a.to_str().unwrap(),
            "--args",
            "exec -- /bin/sh -c",
            "--asset",
            asset.to_str().unwrap(),
            "--verify-card",
            "cat \"$TAUT_BUNDLE_DIR/share/greeting.txt\"",
            "--verify-expect",
            "portable-across-machines",
            "--memory-max",
            "64M",
            "--pids-max",
            "16",
        ])
        .output()
        .expect("run taut pack");
    let pack_out = String::from_utf8_lossy(&pack.stdout);
    assert!(pack.status.success(), "{pack_out}");
    let bundle_ref = extract_card_field(&pack_out, "bundle")
        .expect("bundle ref")
        .to_string();
    assert!(bundle_ref.starts_with("sha256:"), "{bundle_ref}");

    // 2. Export to a single-file `.tar` archive from machine A's store.
    let exp = Command::new(taut_bin())
        .args([
            "bundle",
            "export",
            &bundle_ref,
            "--store",
            store_a.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap(),
        ])
        .output()
        .expect("run taut bundle export");
    let exp_out = String::from_utf8_lossy(&exp.stdout);
    assert!(exp.status.success(), "{exp_out}");
    assert!(exp_out.contains("bundle_export: ok"), "{exp_out}");
    assert!(archive.is_file(), "expected archive {}", archive.display());

    // 3. Zero Lock-in check: standard Linux `tar -tf` reads the archive cleanly!
    let tar_list = Command::new("tar")
        .args(["-tf", archive.to_str().unwrap()])
        .output()
        .expect("run system tar -tf");
    let tar_stdout = String::from_utf8_lossy(&tar_list.stdout);
    assert!(tar_list.status.success(), "{tar_stdout}");
    assert!(tar_stdout.contains("manifest.card"), "{tar_stdout}");
    assert!(tar_stdout.contains("bin/taut_shim"), "{tar_stdout}");
    assert!(tar_stdout.contains("share/greeting.txt"), "{tar_stdout}");

    // 4. Import into machine B's fresh store with `--expect sha256:...`.
    let imp = Command::new(taut_bin())
        .args([
            "bundle",
            "import",
            archive.to_str().unwrap(),
            "--store",
            store_b.to_str().unwrap(),
            "--expect",
            &bundle_ref,
        ])
        .output()
        .expect("run taut bundle import");
    let imp_out = String::from_utf8_lossy(&imp.stdout);
    assert!(imp.status.success(), "{imp_out}");
    assert!(imp_out.contains("bundle_import: ok"), "{imp_out}");
    assert!(imp_out.contains(&format!("bundle: {bundle_ref}")), "{imp_out}");
    assert!(imp_out.contains("deduplicated: false"), "{imp_out}");

    // Re-importing the same archive deduplicates cleanly.
    let imp2 = Command::new(taut_bin())
        .args([
            "bundle",
            "import",
            archive.to_str().unwrap(),
            "--store",
            store_b.to_str().unwrap(),
        ])
        .output()
        .expect("run second taut bundle import");
    let imp2_out = String::from_utf8_lossy(&imp2.stdout);
    assert!(imp2.status.success(), "{imp2_out}");
    assert!(imp2_out.contains("deduplicated: true"), "{imp2_out}");

    // 5. Run `taut verify` against machine B's store ONLY (completely independent of machine A!).
    let canvas_path = root.join("portable.canvas");
    fs::write(
        &canvas_path,
        format!("canvas: machine-b\n\nnode: greeter\nbundle: {bundle_ref}\n"),
    )
    .unwrap();
    let verify = Command::new(taut_bin())
        .env("TAUT_STORE", &store_b)
        .args(["verify", canvas_path.to_str().unwrap()])
        .output()
        .expect("run taut verify on imported bundle");
    let v_out = String::from_utf8_lossy(&verify.stdout);
    assert!(verify.status.success(), "{v_out}");
    assert!(v_out.contains("verify: pass"), "{v_out}");
    assert!(v_out.contains("sandbox: landlock+seccomp"), "{v_out}");
    assert!(v_out.contains("host_residue: none"), "{v_out}");

    // 6a. Flip a byte inside `manifest.card` (first occurrence) -> Merkle digest mismatch with zero residue!
    let mut raw_tar = fs::read(&archive).unwrap();
    let needle = b"portable-across-machines";
    let first_pos = raw_tar
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("find manifest verify_expect in tar");
    let mut tampered_manifest = raw_tar.clone();
    tampered_manifest[first_pos] = b'X';
    let tampered_m_path = root.join("tampered-manifest.taut.tar");
    fs::write(&tampered_m_path, &tampered_manifest).unwrap();

    let bad_m = Command::new(taut_bin())
        .args([
            "bundle",
            "import",
            tampered_m_path.to_str().unwrap(),
            "--store",
            store_c.to_str().unwrap(),
        ])
        .output()
        .expect("run import on manifest-tampered tar");
    assert!(!bad_m.status.success(), "manifest-tampered archive must be rejected");
    let bad_m_err = String::from_utf8_lossy(&bad_m.stderr);
    assert!(
        bad_m_err.contains("bundle Merkle digest mismatch"),
        "expected Merkle mismatch error, got: {bad_m_err}"
    );

    // 6b. Flip a byte inside the archived asset payload (last occurrence) -> per-file integrity mismatch!
    let last_pos = raw_tar
        .windows(needle.len())
        .rposition(|w| w == needle)
        .expect("find asset payload in tar");
    assert_ne!(first_pos, last_pos, "expected distinct manifest and asset offsets");
    raw_tar[last_pos] = b'X';
    let tampered = root.join("tampered.taut.tar");
    fs::write(&tampered, &raw_tar).unwrap();

    let bad_imp = Command::new(taut_bin())
        .args([
            "bundle",
            "import",
            tampered.to_str().unwrap(),
            "--store",
            store_c.to_str().unwrap(),
        ])
        .output()
        .expect("run import on tampered tar");
    assert!(!bad_imp.status.success(), "tampered archive must be rejected");
    let bad_err = String::from_utf8_lossy(&bad_imp.stderr);
    assert!(
        bad_err.contains("bundle integrity mismatch"),
        "expected integrity mismatch error, got: {bad_err}"
    );
    let leftover: Vec<_> = fs::read_dir(&store_c).unwrap().collect();
    assert!(
        leftover.is_empty(),
        "tampered import must leave zero residue in target store, got: {leftover:?}"
    );

    let _ = fs::remove_dir_all(&root);
}
