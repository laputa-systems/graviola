//! The CPU controls mean the same for Graviola's own code and for the
//! verified-garbage backend, and a production process honours none of the
//! test-only ones. Run it with and without `--features verified-garbage`, in
//! debug and in release; the table of controls is in docs/vg-hardening.md.
//!
//! Each case runs a child process, so that it sets an environment variable
//! before Graviola first reads it.

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use std::process::{Command, Output};

use graviola::aead::ChaCha20Poly1305;
use graviola::hashing::Sha384;
use graviola::key_agreement::p384::{PrivateKey, PublicKey};
use graviola::signing::ecdsa::{P384, SigningKey, VerifyingKey};

/// What the required-feature floor is called in the environment, per
/// architecture: features Graviola refuses to run without in every build.
/// `adx` is omitted because a build with `VALGRIND_BUG_494162` does not
/// require it.
#[cfg(target_arch = "x86_64")]
const REQUIRED: &[&str] = &["aes", "pclmulqdq", "bmi1", "avx", "avx2"];
#[cfg(target_arch = "aarch64")]
const REQUIRED: &[&str] = &["neon", "aes", "pmull", "sha2"];

/// Features Graviola's own code chooses among, which verified-garbage's
/// dispatch does not read.
#[cfg(target_arch = "x86_64")]
const OPTIONAL: &[&str] = &["bmi2", "avx512f", "vaes", "vpclmulqdq", "sha"];
#[cfg(target_arch = "aarch64")]
const OPTIONAL: &[&str] = &["sha3"];

/// Every public entry point verified-garbage backs: P-384 key generation and
/// ECDH, ECDSA signing and verification, ChaCha20-Poly1305.
fn exercise() {
    let a = PrivateKey::new_random().unwrap();
    let b = PrivateKey::new_random().unwrap();
    let a_pub = PublicKey::from_x962_uncompressed(&a.public_key_uncompressed()).unwrap();
    let b_pub = PublicKey::from_x962_uncompressed(&b.public_key_uncompressed()).unwrap();
    let ab = a.diffie_hellman(&b_pub).unwrap();
    let ba = b.diffie_hellman(&a_pub).unwrap();
    assert_eq!(ab.0, ba.0);

    let key = SigningKey::<P384>::generate().unwrap();
    let mut signature = [0u8; 96];
    key.sign::<Sha384>(&[b"message"], &mut signature).unwrap();
    VerifyingKey::<P384>::from_x962_uncompressed(&key.private_key.public_key_uncompressed())
        .unwrap()
        .verify::<Sha384>(&[b"message"], &signature)
        .unwrap();

    let mut sealed = ab.0;
    let cipher = ChaCha20Poly1305::new(sealed[..32].try_into().unwrap());
    let mut tag = [0u8; 16];
    cipher.encrypt(&[1; 12], b"aad", &mut sealed, &mut tag);
    assert_ne!(sealed, ab.0);
    cipher.decrypt(&[1; 12], b"aad", &mut sealed, &tag).unwrap();
    assert_eq!(sealed, ab.0);
}

/// The child half of every case below: ignored, so that only a parent runs it.
#[test]
#[ignore = "run by the cases that set an environment variable first"]
fn child() {
    exercise();
    println!("CHILD verified-garbage-active={}", graviola::util::verified_garbage_active());
}

fn run_child(env: &[(&str, &str)]) -> Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "child", "--nocapture", "--test-threads=1"])
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn active(output: &Output) -> bool {
    let out = stdout(output);
    assert!(output.status.success(), "child failed: {out}{}", stderr(output));
    if out.contains("CHILD verified-garbage-active=true") {
        true
    } else if out.contains("CHILD verified-garbage-active=false") {
        false
    } else {
        panic!("child printed no backend: {out}")
    }
}

#[test]
fn backend_is_verified_garbage_exactly_when_built_with_it() {
    assert_eq!(active(&run_child(&[])), cfg!(feature = "verified-garbage"));
}

/// verified-garbage's `VG_CPU_FEATURES` is a test control that any crate in
/// the build can switch on through feature unification. A process that sets it
/// runs Graviola's code, whatever it asks for, and every operation still works.
#[test]
fn verified_garbage_declines_its_forcing_variable() {
    for value in ["none", "avx2", "ssse3,aes", "no-such-feature", ""] {
        assert!(
            !active(&run_child(&[("VG_CPU_FEATURES", value)])),
            "VG_CPU_FEATURES={value:?} must not select verified-garbage"
        );
    }
}

/// Forcing off a feature Graviola requires stops both backends alike, at the
/// entry to the API, in a build with debug assertions; in a release build the
/// control does not exist.
#[test]
fn required_feature_forced_off_stops_every_backend() {
    for feature in REQUIRED {
        let name = format!("GRAVIOLA_CPU_DISABLE_{feature}");
        let output = run_child(&[(name.as_str(), "1")]);
        if cfg!(debug_assertions) {
            assert!(!output.status.success(), "{name} did not stop the child");
            assert!(
                stderr(&output).contains("graviola requires"),
                "{name}: unexpected failure: {}",
                stderr(&output)
            );
        } else {
            active(&output);
        }
    }
}

/// A feature only Graviola's own code chooses among changes nothing for the
/// operations verified-garbage backs.
#[test]
fn optional_feature_forced_off_leaves_the_operations_working() {
    for feature in OPTIONAL {
        let name = format!("GRAVIOLA_CPU_DISABLE_{feature}");
        let output = run_child(&[(name.as_str(), "1")]);
        assert_eq!(
            active(&output),
            cfg!(feature = "verified-garbage"),
            "{name} changed the backend"
        );
    }
}
