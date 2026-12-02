//! P6.5 End-to-End Test: OpenSSH-Signed Portable Bundles (`ssh-keygen -Y`)
//!
//! Verifies:
//! 1. `taut bundle export --sign-key <ed25519>` exports and signs a `.taut.tar` bundle in the
//!    dedicated `taut-bundle` OpenSSH namespace (`<archive>.sig`).
//! 2. `taut bundle verify-sig` and `taut bundle import --allowed-signers <file>` automatically
//!    discover and verify the trusted principal (`alice@local`) before unpacking any tar bytes.
//! 3. Untrusted keys (`mallory`), wrong-namespace signatures (`-n git` replay), wrong `--signer`
//!    pins, and tampered archives are all rejected with zero residue in the target store.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn taut_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_taut"))
}

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taut-p6-5-{label}-{}-{}",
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
fn openssh_signed_bundles_verify_and_reject_untrusted_wrong_namespace_and_tampered() {
    let root = unique_dir("openssh-sign");
    let store_a = root.join("store-a");
    let store_b = root.join("store-b");
    let store_bad = root.join("store-bad");
    let alice_key = root.join("alice_ed25519");
    let mallory_key = root.join("mallory_ed25519");
    let allowed_signers = root.join("allowed_signers");
    let archive = root.join("signed-tool.taut.tar");
    let sig_default = root.join("signed-tool.taut.tar.sig");

    // 1. Generate ephemeral Ed25519 keys for Alice (trusted) and Mallory (untrusted).
    for key in [&alice_key, &mallory_key] {
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()])
            .status()
            .expect("generate ed25519 key");
        assert!(st.success(), "ssh-keygen failed for {}", key.display());
    }
    let alice_pub = fs::read_to_string(root.join("alice_ed25519.pub")).unwrap();
    fs::write(&allowed_signers, format!("alice@local {}", alice_pub.trim())).unwrap();

    // 2. Pack `/bin/true` into store_a and export + sign with Alice's key in one step.
    let pack = Command::new(taut_bin())
        .args([
            "pack",
            "/bin/true",
            "--name",
            "signed-true",
            "--store",
            store_a.to_str().unwrap(),
        ])
        .output()
        .expect("run taut pack");
    let pack_out = String::from_utf8_lossy(&pack.stdout);
    assert!(pack.status.success(), "{pack_out}");
    let bundle_ref = extract_card_field(&pack_out, "bundle")
        .expect("bundle ref")
        .to_string();

    let exp = Command::new(taut_bin())
        .args([
            "bundle",
            "export",
            &bundle_ref,
            "--store",
            store_a.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap(),
            "--sign-key",
            alice_key.to_str().unwrap(),
        ])
        .output()
        .expect("run signed export");
    let exp_out = String::from_utf8_lossy(&exp.stdout);
    assert!(exp.status.success(), "{exp_out}");
    assert!(exp_out.contains("bundle_export: ok"), "{exp_out}");
    assert!(exp_out.contains("signature: "), "{exp_out}");
    assert!(sig_default.is_file(), "expected {}", sig_default.display());

    // 3. `taut bundle verify-sig` passes and resolves `alice@local`.
    let vsig = Command::new(taut_bin())
        .args([
            "bundle",
            "verify-sig",
            archive.to_str().unwrap(),
            "--allowed-signers",
            allowed_signers.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-sig");
    let vsig_out = String::from_utf8_lossy(&vsig.stdout);
    assert!(vsig.status.success(), "{vsig_out}");
    assert!(vsig_out.contains("bundle_sig_verify: pass"), "{vsig_out}");
    assert!(vsig_out.contains("signer: alice@local"), "{vsig_out}");

    // 4. `taut bundle import --allowed-signers` verifies signature and imports cleanly!
    let imp = Command::new(taut_bin())
        .args([
            "bundle",
            "import",
            archive.to_str().unwrap(),
            "--store",
            store_b.to_str().unwrap(),
            "--allowed-signers",
            allowed_signers.to_str().unwrap(),
        ])
        .output()
        .expect("run signed import");
    let imp_out = String::from_utf8_lossy(&imp.stdout);
    assert!(imp.status.success(), "{imp_out}");
    assert!(imp_out.contains("bundle_import: ok"), "{imp_out}");
    assert!(imp_out.contains("signed_by: alice@local"), "{imp_out}");

    // 5. Reject untrusted signer (`mallory`).
    let mallory_sig = root.join("mallory.sig");
    let m_sign = Command::new(taut_bin())
        .args([
            "bundle",
            "sign",
            archive.to_str().unwrap(),
            "--key",
            mallory_key.to_str().unwrap(),
            "--sig",
            mallory_sig.to_str().unwrap(),
        ])
        .output()
        .expect("sign with mallory");
    assert!(m_sign.status.success());

    let bad_untrusted = Command::new(taut_bin())
        .args([
            "bundle",
            "import",
            archive.to_str().unwrap(),
            "--store",
            store_bad.to_str().unwrap(),
            "--allowed-signers",
            allowed_signers.to_str().unwrap(),
            "--sig",
            mallory_sig.to_str().unwrap(),
        ])
        .output()
        .expect("import untrusted");
    assert!(!bad_untrusted.status.success(), "untrusted signer must fail");

    // 6. Reject wrong-namespace replay (`-n git` signed by Alice's real key!).
    let wrong_ns_sig = root.join("wrong-ns.sig");
    let input = fs::File::open(&archive).unwrap();
    let ns_out = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-f",
            alice_key.to_str().unwrap(),
            "-n",
            "git",
        ])
        .stdin(Stdio::from(input))
        .output()
        .expect("sign in git namespace");
    assert!(ns_out.status.success());
    fs::write(&wrong_ns_sig, &ns_out.stdout).unwrap();

    let bad_ns = Command::new(taut_bin())
        .args([
            "bundle",
            "verify-sig",
            archive.to_str().unwrap(),
            "--allowed-signers",
            allowed_signers.to_str().unwrap(),
            "--sig",
            wrong_ns_sig.to_str().unwrap(),
        ])
        .output()
        .expect("verify wrong namespace");
    assert!(
        !bad_ns.status.success(),
        "git-namespace signature must not validate as taut-bundle"
    );

    // 7. Reject wrong `--signer` identity pin.
    let bad_signer = Command::new(taut_bin())
        .args([
            "bundle",
            "verify-sig",
            archive.to_str().unwrap(),
            "--allowed-signers",
            allowed_signers.to_str().unwrap(),
            "--signer",
            "bob@local",
        ])
        .output()
        .expect("verify wrong signer");
    assert!(!bad_signer.status.success());

    // 8. Reject tampered archive BEFORE extraction (zero store_bad creation/residue!).
    let mut tampered_bytes = fs::read(&archive).unwrap();
    tampered_bytes[0] ^= 0xff;
    let tampered_tar = root.join("tampered.taut.tar");
    fs::write(&tampered_tar, &tampered_bytes).unwrap();
    let bad_tamper = Command::new(taut_bin())
        .args([
            "bundle",
            "import",
            tampered_tar.to_str().unwrap(),
            "--store",
            store_bad.to_str().unwrap(),
            "--allowed-signers",
            allowed_signers.to_str().unwrap(),
            "--sig",
            sig_default.to_str().unwrap(),
        ])
        .output()
        .expect("import tampered");
    assert!(!bad_tamper.status.success());
    assert!(
        !store_bad.exists(),
        "failed signature check must never even create target store directory"
    );

    let _ = fs::remove_dir_all(&root);
}
