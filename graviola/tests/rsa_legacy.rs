use graviola::public_key_encryption::rsa::{OaepDigest, OaepParameters, OaepPrivateKey, OaepPublicKey};

#[test]
fn legacy_import_preserves_strict_constructors_and_odd_width_operations() {
    let fixtures: [(&[u8], &[u8]); 2] = [
        (include_bytes!("fixtures/rsa-legacy-512.pkcs8.der"), include_bytes!("fixtures/rsa-legacy-512.spki.der")),
        (include_bytes!("fixtures/rsa-legacy-513.pkcs8.der"), include_bytes!("fixtures/rsa-legacy-513.spki.der")),
    ];
    let params = OaepParameters { digest: OaepDigest::Sha1, mgf1_digest: OaepDigest::Sha1 };
    for (private_der, public_der) in fixtures {
        assert!(OaepPrivateKey::from_pkcs8_der(private_der).is_err());
        assert!(OaepPublicKey::from_spki_der(public_der).is_err());
        let private = OaepPrivateKey::from_pkcs8_der_legacy(private_der).unwrap();
        let public = OaepPublicKey::from_spki_der_legacy(public_der).unwrap();
        let mut ciphertext = [0u8; 128];
        let mut plaintext = [0u8; 128];
        for _ in 0..32 {
            let ct = public.encrypt(b"legacy", b"", params, &mut ciphertext).unwrap();
            assert_eq!(private.decrypt(ct, b"", params, &mut plaintext).unwrap(), b"legacy");
        }
    }
}

#[test]
fn legacy_import_one_byte_factor_keeps_strict_floor_and_crt() {
    let in_range = include_bytes!("fixtures/small-inrange.pkcs1.der");
    let bad_crt = include_bytes!("fixtures/small-inrange-bad-crt.pkcs1.der");
    assert!(OaepPrivateKey::from_pkcs1_der_legacy(in_range).is_ok());
    assert!(OaepPrivateKey::from_pkcs1_der_legacy(bad_crt).is_err());
    // Derived from the public rsa4096.pkcs8.der fixture, e = 65537, q = 3.
    for der in [include_bytes!("fixtures/small-tiny.pkcs1.der").as_slice(),
                include_bytes!("fixtures/small-tiny-swapped.pkcs1.der").as_slice()] {
        assert!(OaepPrivateKey::from_pkcs1_der(der).is_err());
        let private = OaepPrivateKey::from_pkcs1_der_legacy(der).unwrap();
        let public = private.public_key();
        let params = OaepParameters { digest: OaepDigest::Sha256, mgf1_digest: OaepDigest::Sha256 };
        let mut ciphertext = vec![0u8; private.modulus_len_bytes()];
        let mut plaintext = vec![0u8; private.modulus_len_bytes()];
        for _ in 0..8 {
            let encrypted = public.encrypt(b"one byte factor", b"", params, &mut ciphertext).unwrap();
            assert_eq!(private.decrypt(encrypted, b"", params, &mut plaintext).unwrap(), b"one byte factor");
        }
    }
}
