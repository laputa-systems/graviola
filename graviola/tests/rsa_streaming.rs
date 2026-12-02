// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use graviola::hashing::{Hash, Sha256, Sha384, Sha512};
use graviola::signing::rsa::{SigningKey, VerifyingKey};

#[test]
fn prehashed_signatures_match_the_message_api() {
    let key = SigningKey::from_pkcs1_der(include_bytes!("../src/high/rsa/rsa2048.der")).unwrap();
    let mut spki = [0; 1024];
    let encoded = key.public_key().to_spki_der(&mut spki).unwrap();
    let verifier = VerifyingKey::from_spki_der(encoded).unwrap();
    assert_eq!(verifier.modulus_len_bytes(), key.modulus_len_bytes());
    let message = b"package control stream";
    let mut expected = [0; 256];
    let mut actual = [0; 256];
    for (digest, changed_digest, signature) in [
        (
            Sha256::hash(message),
            Sha256::hash(b"changed"),
            key.sign_pkcs1_sha256(&mut expected, message)
                .unwrap()
                .to_vec(),
        ),
        (
            Sha384::hash(message),
            Sha384::hash(b"changed"),
            key.sign_pkcs1_sha384(&mut expected, message)
                .unwrap()
                .to_vec(),
        ),
        (
            Sha512::hash(message),
            Sha512::hash(b"changed"),
            key.sign_pkcs1_sha512(&mut expected, message)
                .unwrap()
                .to_vec(),
        ),
    ] {
        let prehashed = key.sign_pkcs1_digest(&mut actual, &digest).unwrap();
        assert_eq!(prehashed, signature);
        verifier.verify_pkcs1_digest(&signature, &digest).unwrap();
        let changed = verifier.verify_pkcs1_digest(&signature, &changed_digest);
        assert!(changed.is_err());
    }
}

#[test]
fn spki_must_contain_one_rsa_public_key() {
    let ec = include_bytes!("../src/high/asn1/testdata/spki-ec-nistp256.bin");
    let rsa = include_bytes!("../src/high/asn1/testdata/spki-rsa-2k.bin");
    assert!(VerifyingKey::from_spki_der(ec).is_err());
    let key = VerifyingKey::from_spki_der(rsa).unwrap();
    assert_eq!(key.modulus_len_bytes(), 256);
    let mut trailing = rsa.to_vec();
    trailing.push(0);
    assert!(VerifyingKey::from_spki_der(&trailing).is_err());
}

#[test]
fn verify_legacy_alpine_package_signature() {
    let spki = include_bytes!("../src/testdata/alpine-rsa.spki.der");
    let key = VerifyingKey::from_spki_der(spki).unwrap();
    let signature = include_bytes!("../src/testdata/alpine-keys-2.4-r0.signature");
    let mut digest = [
        0x0b, 0x93, 0x4b, 0xf0, 0x2a, 0x65, 0x1b, 0x5e, 0xe7, 0x1a, 0xaf, 0xb8, 0xdc, 0x83, 0x34,
        0x9b, 0xc6, 0x9d, 0xce, 0x5f,
    ];
    key.verify_legacy_pkcs1_sha1_digest(signature, &digest)
        .unwrap();
    digest[0] ^= 1;
    let changed = key.verify_legacy_pkcs1_sha1_digest(signature, &digest);
    assert!(changed.is_err());
}
