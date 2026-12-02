// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use graviola::hashing::{Hash, Sha512};
use graviola::signing::ecdsa::{Curve, P256, P384, P521, SigningKey, VerifyingKey};

fn package_signature<C: Curve>(pkcs8: &[u8]) {
    let key = SigningKey::<C>::from_pkcs8_der(pkcs8).unwrap();
    let mut spki = [0; 256];
    let verifier = VerifyingKey::<C>::from_spki_der(key.to_spki_der(&mut spki).unwrap()).unwrap();
    let message = b"package control stream";
    let digest = Sha512::hash(message);
    let mut signature = [0; 140];
    let sig = key.sign_asn1_digest(&digest, &mut signature).unwrap();
    verifier.verify_asn1::<Sha512>(&[message], sig).unwrap();
    let sig = key.sign_asn1::<Sha512>(&[message], &mut signature).unwrap();
    verifier.verify_asn1_digest(&digest, sig).unwrap();
    let changed = Sha512::hash(b"changed");
    assert!(verifier.verify_asn1_digest(&changed, sig).is_err());
    assert!(verifier.verify_asn1_digest(&digest, &sig[1..]).is_err());
}

#[test]
fn package_sha512_digests_work_on_both_curves() {
    package_signature::<P256>(include_bytes!("../src/high/ecdsa/secp256r1.pkcs8.der"));
    package_signature::<P384>(include_bytes!("../src/high/ecdsa/secp384r1.pkcs8.der"));
    package_signature::<P521>(include_bytes!("../src/mid/testdata/apk-p521.pkcs8.der"));
}

#[test]
fn spki_curve_must_match_the_requested_key() {
    let spki = include_bytes!("../src/high/asn1/testdata/spki-ec-nistp256.bin");
    assert!(VerifyingKey::<P256>::from_spki_der(spki).is_ok());
    assert!(VerifyingKey::<P384>::from_spki_der(spki).is_err());
}
