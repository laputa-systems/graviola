use graviola::Error;
use graviola::public_key_encryption::rsa::{OaepDigest, OaepParameters, OaepPrivateKey};

// Valid vector tcId 9 from Wycheproof d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9.
#[test]
fn wycheproof_sha256_mgf1_sha1_label() {
    let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let ciphertext = include_bytes!("fixtures/wycheproof-oaep-sha256-sha1-9.ct");
    let label: Vec<u8> = (0..20).collect();
    let params = OaepParameters { digest: OaepDigest::Sha256, mgf1_digest: OaepDigest::Sha1 };
    let mut output = [0u8; 256];
    assert_eq!(key.decrypt(ciphertext, &label, params, &mut output).unwrap(), b"123400");
}

// Ciphertexts produced by stock Node 26.12.0 publicEncrypt with the fixture
// key, OAEP label "node label", and plaintext "stock Node interoperability".
#[test]
fn stock_node_ciphertexts_and_roundtrips() {
    let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let vectors: &[(OaepDigest, &[u8])] = &[
        (OaepDigest::Sha1, include_bytes!("fixtures/stock-node-sha1.ct")),
        (OaepDigest::Sha256, include_bytes!("fixtures/stock-node-sha256.ct")),
        (OaepDigest::Sha384, include_bytes!("fixtures/stock-node-sha384.ct")),
        (OaepDigest::Sha512, include_bytes!("fixtures/stock-node-sha512.ct")),
        (OaepDigest::Sha3_256, include_bytes!("fixtures/stock-node-sha3-256.ct")),
        (OaepDigest::Sha3_384, include_bytes!("fixtures/stock-node-sha3-384.ct")),
        (OaepDigest::Sha3_512, include_bytes!("fixtures/stock-node-sha3-512.ct")),
    ];
    for &(digest, ciphertext) in vectors {
        let params = OaepParameters { digest, mgf1_digest: digest };
        let mut out = [0; 256];
        assert_eq!(key.decrypt(ciphertext, b"node label", params, &mut out).unwrap(), b"stock Node interoperability");
        let mut encrypted = [0; 256];
        let ciphertext = key.public_key().encrypt(b"producer roundtrip", b"node label", params, &mut encrypted).unwrap();
        assert_eq!(key.decrypt(ciphertext, b"node label", params, &mut out).unwrap(), b"producer roundtrip");
        out.fill(0xa5);
        assert_eq!(key.decrypt(ciphertext, b"wrong label", params, &mut out), Err(Error::DecryptFailed));
        assert_eq!(key.decrypt(&ciphertext[1..], b"node label", params, &mut out), Err(Error::DecryptFailed));
        assert_eq!(out, [0xa5; 256]);
    }
}

// Valid empty-message vectors tcId 1 from Wycheproof d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9.
#[test]
fn wycheproof_sha1_and_sha2_empty_messages() {
    let vectors: &[(OaepDigest, &[u8], &[u8])] = &[
        (OaepDigest::Sha1, include_bytes!("fixtures/wycheproof-sha1_mgf1sha1.pk8"), include_bytes!("fixtures/wycheproof-sha1_mgf1sha1-1.ct")),
        (OaepDigest::Sha256, include_bytes!("fixtures/wycheproof-sha256_mgf1sha256.pk8"), include_bytes!("fixtures/wycheproof-sha256_mgf1sha256-1.ct")),
        (OaepDigest::Sha384, include_bytes!("fixtures/wycheproof-sha384_mgf1sha384.pk8"), include_bytes!("fixtures/wycheproof-sha384_mgf1sha384-1.ct")),
        (OaepDigest::Sha512, include_bytes!("fixtures/wycheproof-sha512_mgf1sha512.pk8"), include_bytes!("fixtures/wycheproof-sha512_mgf1sha512-1.ct")),
    ];
    for &(digest, der, ciphertext) in vectors {
        let key = OaepPrivateKey::from_pkcs8_der(der).unwrap();
        let mut out = [0; 256];
        let params = OaepParameters { digest, mgf1_digest: digest };
        assert_eq!(key.decrypt(ciphertext, b"", params, &mut out).unwrap(), b"");
    }
}

// Generic malformed padding vectors tcIds 16, 18 and 19 from Wycheproof
// d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9, covering the padding and delimiter.
#[test]
fn wycheproof_invalid_padding_is_uniform_and_does_not_write_plaintext() {
    let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let vectors: &[&[u8]] = &[
        include_bytes!("fixtures/wycheproof-oaep-sha256-sha1-16.ct"),
        include_bytes!("fixtures/wycheproof-oaep-sha256-sha1-18.ct"),
        include_bytes!("fixtures/wycheproof-oaep-sha256-sha1-19.ct"),
    ];
    let params = OaepParameters { digest: OaepDigest::Sha256, mgf1_digest: OaepDigest::Sha1 };
    for ciphertext in vectors {
        let mut out = [0xa5; 256];
        assert_eq!(key.decrypt(ciphertext, b"", params, &mut out), Err(Error::DecryptFailed));
        assert_eq!(out, [0xa5; 256]);
    }
}

// Valid SHA-256 tcId 1 vectors from Wycheproof d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9.
#[test]
fn wycheproof_larger_rsa_keys() {
    let vectors: &[(&[u8], &[u8])] = &[
        (include_bytes!("fixtures/wycheproof-3072-sha256.pk8"), include_bytes!("fixtures/wycheproof-3072-sha256-1.ct")),
        (include_bytes!("fixtures/wycheproof-4096-sha256.pk8"), include_bytes!("fixtures/wycheproof-4096-sha256-1.ct")),
    ];
    let params = OaepParameters { digest: OaepDigest::Sha256, mgf1_digest: OaepDigest::Sha256 };
    for &(der, ciphertext) in vectors {
        let key = OaepPrivateKey::from_pkcs8_der(der).unwrap();
        let mut out = [0; 512];
        assert_eq!(key.decrypt(ciphertext, b"", params, &mut out).unwrap(), b"");
    }
}

#[test]
fn encryption_enforces_oaep_message_and_output_limits() {
    let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let params = OaepParameters { digest: OaepDigest::Sha512, mgf1_digest: OaepDigest::Sha512 };
    let mut out = [0; 256];
    let ciphertext = key.public_key().encrypt(&[7; 126], b"", params, &mut out).unwrap();
    let mut decoded = [0; 256];
    assert_eq!(key.decrypt(ciphertext, b"", params, &mut decoded).unwrap(), &[7; 126]);
    assert_eq!(key.public_key().encrypt(&[7; 127], b"", params, &mut out), Err(Error::WrongLength));
    assert_eq!(key.public_key().encrypt(b"", b"", params, &mut out[..255]), Err(Error::WrongLength));
}
