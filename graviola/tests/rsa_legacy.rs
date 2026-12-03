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
