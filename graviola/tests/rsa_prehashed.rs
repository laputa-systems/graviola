use graviola::hashing::{Hash, Sha256};
use graviola::hashing::sha3::Sha3_384Context;
use graviola::public_key_encryption::rsa::OaepPrivateKey;
use graviola::signing::rsa::{PssSignSalt, PssVerifySalt, SignatureDigest};

#[test]
fn stock_prehashed_signatures_and_salt_lengths() {
    let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let public = key.public_key();
    let message = b"prehashed RSA interoperability";
    let sha256 = Sha256::hash(message);
    let mut sha3 = Sha3_384Context::new();
    sha3.update(message);
    let sha3 = sha3.finish();
    let vectors: &[(SignatureDigest, &[u8], &[u8], &[(usize, &[u8])])] = &[
        (SignatureDigest::Sha256, sha256.as_ref(), include_bytes!("fixtures/stock-sha256-pkcs1.sig"), &[
            (0, include_bytes!("fixtures/stock-sha256-pss-0.sig")),
            (32, include_bytes!("fixtures/stock-sha256-pss-32.sig")),
            (222, include_bytes!("fixtures/stock-sha256-pss-222.sig")),
        ]),
        (SignatureDigest::Sha3_384, &sha3, include_bytes!("fixtures/stock-sha3-384-pkcs1.sig"), &[
            (0, include_bytes!("fixtures/stock-sha3-384-pss-0.sig")),
            (48, include_bytes!("fixtures/stock-sha3-384-pss-48.sig")),
            (206, include_bytes!("fixtures/stock-sha3-384-pss-206.sig")),
        ]),
    ];
    for &(digest, hash, pkcs1, pss) in vectors {
        public.verifying_key().verify_pkcs1_prehashed(digest, hash, pkcs1).unwrap();
        let mut signature = [0u8; 256];
        assert_eq!(key.signing_key().sign_pkcs1_prehashed(digest, hash, &mut signature).unwrap(), pkcs1);
        for &(salt, signature) in pss {
            public.verifying_key().verify_pss_prehashed(digest, hash, signature, PssVerifySalt::Exact(salt)).unwrap();
            public.verifying_key().verify_pss_prehashed(digest, hash, signature, PssVerifySalt::Auto).unwrap();
            let mut generated = [0u8; 256];
            let signed = key.signing_key().sign_pss_prehashed(digest, hash, PssSignSalt::Exact(salt), &mut generated).unwrap();
            public.verifying_key().verify_pss_prehashed(digest, hash, signed, PssVerifySalt::Exact(salt)).unwrap();
        }
    }
}

#[test]
fn published_wycheproof_signatures() {
    use graviola::public_key_encryption::rsa::OaepPublicKey;
    let hash = Sha256::hash(b"");
    let pkcs1 = OaepPublicKey::from_spki_der(include_bytes!("fixtures/wycheproof-pkcs1-sha256-public.der")).unwrap();
    pkcs1.verifying_key().verify_pkcs1_prehashed(SignatureDigest::Sha256, hash.as_ref(),
        include_bytes!("fixtures/wycheproof-pkcs1-sha256-1.sig")).unwrap();
    let pss = OaepPublicKey::from_spki_der(include_bytes!("fixtures/wycheproof-pss-sha256-public.der")).unwrap();
    pss.verifying_key().verify_pss_prehashed(SignatureDigest::Sha256, hash.as_ref(),
        include_bytes!("fixtures/wycheproof-pss-sha256-1.sig"), PssVerifySalt::Digest).unwrap();
}

#[test]
fn stock_pss_signatures_with_non_byte_aligned_moduli() {
    let vectors: &[(&[u8], &[u8])] = &[
        (include_bytes!("fixtures/stock-rsa-2049.pk8"), include_bytes!("fixtures/stock-rsa-2049-pss.sig")),
        (include_bytes!("fixtures/stock-rsa-2050.pk8"), include_bytes!("fixtures/stock-rsa-2050-pss.sig")),
        (include_bytes!("fixtures/stock-rsa-2055.pk8"), include_bytes!("fixtures/stock-rsa-2055-pss.sig")),
        (include_bytes!("fixtures/stock-rsa-2056.pk8"), include_bytes!("fixtures/stock-rsa-2056-pss.sig")),
    ];
    let hash = Sha256::hash(b"unaligned RSA modulus");
    for &(der, signature) in vectors {
        let key = OaepPrivateKey::from_pkcs8_der(der).unwrap();
        let public = key.public_key();
        public.verifying_key().verify_pss_prehashed(SignatureDigest::Sha256, hash.as_ref(), signature, PssVerifySalt::Auto).unwrap();
        let mut out = [0; 1024];
        let generated = key.signing_key().sign_pss_prehashed(SignatureDigest::Sha256, hash.as_ref(), PssSignSalt::Maximum, &mut out).unwrap();
        public.verifying_key().verify_pss_prehashed(SignatureDigest::Sha256, hash.as_ref(), generated, PssVerifySalt::Auto).unwrap();
    }
}

#[test]
fn stock_signature_with_leading_zero_is_modulus_length() {
    let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/stock-rsa-2050.pk8")).unwrap();
    let hash = Sha256::hash(include_bytes!("fixtures/stock-rsa-2050-leading-zero.msg"));
    let expected = include_bytes!("fixtures/stock-rsa-2050-leading-zero.sig");
    assert_eq!(expected[0], 0);
    let mut out = [0u8; 257];
    assert_eq!(key.signing_key().sign_pkcs1_prehashed(SignatureDigest::Sha256, hash.as_ref(), &mut out).unwrap(), expected);
}

#[test]
fn prehash_and_pss_salt_boundaries() {
    use graviola::Error;
    let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let hash = Sha256::hash(b"prehashed RSA interoperability");
    let signature = include_bytes!("fixtures/stock-sha256-pss-32.sig");
    let public = key.public_key();
    assert_eq!(public.verifying_key().verify_pss_prehashed(SignatureDigest::Sha256, hash.as_ref(), signature, PssVerifySalt::Exact(0)), Err(Error::BadSignature));
    assert_eq!(public.verifying_key().verify_pss_prehashed(SignatureDigest::Sha256, &hash.as_ref()[..31], signature, PssVerifySalt::Auto), Err(Error::WrongLength));
    let mut out = [0xa5; 256];
    assert_eq!(key.signing_key().sign_pss_prehashed(SignatureDigest::Sha256, hash.as_ref(), PssSignSalt::Exact(223), &mut out), Err(Error::OutOfRange));
    assert_eq!(out, [0xa5; 256]);
}

#[test]
fn published_valid_and_invalid_signatures_for_supported_digests() {
    use graviola::hashing::sha3::{Sha3_256Context, Sha3_512Context};
    use graviola::hashing::{Sha384, Sha512};
    use graviola::public_key_encryption::rsa::OaepPublicKey;
    let document: serde_json::Value = serde_json::from_str(include_str!("fixtures/rsa-signature-wycheproof.json")).unwrap();
    for vector in document["vectors"].as_array().unwrap() {
        let algorithm = vector["algorithm"].as_str().unwrap();
        let digest = match algorithm {
            "sha256" => SignatureDigest::Sha256, "sha384" => SignatureDigest::Sha384,
            "sha512" => SignatureDigest::Sha512, "sha3_256" => SignatureDigest::Sha3_256,
            "sha3_384" => SignatureDigest::Sha3_384, "sha3_512" => SignatureDigest::Sha3_512,
            _ => panic!("unexpected digest"),
        };
        let key = OaepPublicKey::from_spki_der(&hex::decode(vector["public"].as_str().unwrap()).unwrap()).unwrap();
        for case in vector["cases"].as_array().unwrap() {
            let message = hex::decode(case["msg"].as_str().unwrap()).unwrap();
            let signature = hex::decode(case["sig"].as_str().unwrap()).unwrap();
            let hash = match algorithm {
                "sha256" => Sha256::hash(&message).as_ref().to_vec(),
                "sha384" => Sha384::hash(&message).as_ref().to_vec(),
                "sha512" => Sha512::hash(&message).as_ref().to_vec(),
                "sha3_256" => { let mut h = Sha3_256Context::new(); h.update(&message); h.finish().to_vec() },
                "sha3_384" => { let mut h = Sha3_384Context::new(); h.update(&message); h.finish().to_vec() },
                "sha3_512" => { let mut h = Sha3_512Context::new(); h.update(&message); h.finish().to_vec() },
                _ => unreachable!(),
            };
            let actual = if vector["padding"] == "pss" {
                key.verifying_key().verify_pss_prehashed(digest, &hash, &signature,
                    PssVerifySalt::Exact(vector["salt"].as_u64().unwrap() as usize))
            } else {
                key.verifying_key().verify_pkcs1_prehashed(digest, &hash, &signature)
            };
            assert_eq!(actual.is_ok(), case["valid"].as_bool().unwrap(), "{algorithm} tcId {}", case["id"]);
        }
    }
}

#[test]
fn pkcs1_type1_recovers_published_signature_and_roundtrips() {
    let published = graviola::public_key_encryption::rsa::OaepPublicKey::from_spki_der(
        include_bytes!("fixtures/wycheproof-pkcs1-sha256-public.der")).unwrap();
    let mut recovered = [0u8; 256];
    let mut expected_published = hex::decode("3031300d060960864801650304020105000420").unwrap();
    expected_published.extend_from_slice(Sha256::hash(b"").as_ref());
    assert_eq!(published.verifying_key().recover_pkcs1_message(
        include_bytes!("fixtures/wycheproof-pkcs1-sha256-1.sig"), &mut recovered).unwrap(), expected_published);
    let leading_key = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/stock-rsa-2050.pk8")).unwrap();
    let leading_signature = include_bytes!("fixtures/stock-rsa-2050-leading-zero.sig");
    assert_eq!(leading_signature[0], 0);
    let leading_hash = Sha256::hash(include_bytes!("fixtures/stock-rsa-2050-leading-zero.msg"));
    let mut expected_leading = hex::decode("3031300d060960864801650304020105000420").unwrap();
    expected_leading.extend_from_slice(leading_hash.as_ref());
    assert_eq!(leading_key.public_key().verifying_key().recover_pkcs1_message(
        &leading_signature[1..], &mut recovered).unwrap(), expected_leading);
    assert!(leading_key.public_key().verifying_key().verify_pkcs1_prehashed(
        SignatureDigest::Sha256, leading_hash.as_ref(), &leading_signature[1..]).is_err());
    let private = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let public = private.public_key();
    let hash = Sha256::hash(b"abc");
    let mut expected = hex::decode("3031300d060960864801650304020105000420").unwrap();
    expected.extend_from_slice(hash.as_ref());
    let mut signature = [0u8; 256];
    let signed = private.signing_key().sign_pkcs1_message(&expected, &mut signature).unwrap();
    let mut output = [0u8; 256];
    assert_eq!(public.verifying_key().recover_pkcs1_message(signed, &mut output).unwrap(), expected);
    public.verifying_key().verify_pkcs1_prehashed(SignatureDigest::Sha256, hash.as_ref(), signed).unwrap();
    let mut invalid = signature;
    invalid[0] ^= 1;
    output.fill(0xa5);
    assert!(public.verifying_key().recover_pkcs1_message(&invalid, &mut output).is_err());
    assert_eq!(output, [0xa5; 256]);
    assert!(private.signing_key().sign_pkcs1_message(&[0; 246], &mut signature).is_err());
}

#[test]
fn stock_pss_distinct_mgf1_and_minimum_salt() {
    use graviola::public_key_encryption::rsa::OaepDigest;
    use graviola::signing::rsa::PssParameters;
    let key = OaepPrivateKey::from_pkcs1_der(include_bytes!("fixtures/stock-pss-mgf384.pk1")).unwrap();
    let public = key.public_key();
    let hash = Sha256::hash(include_bytes!("fixtures/stock-pss-mgf384.msg"));
    let params = PssParameters { digest: SignatureDigest::Sha256, mgf1_digest: OaepDigest::Sha384 };
    let signature = include_bytes!("fixtures/stock-pss-mgf384.sig");
    public.verifying_key().verify_pss_prehashed_with_mgf1(params, hash.as_ref(), signature, PssVerifySalt::AtLeast(32)).unwrap();
    assert!(public.verifying_key().verify_pss_prehashed_with_mgf1(params, hash.as_ref(), signature, PssVerifySalt::AtLeast(33)).is_err());
    assert!(public.verifying_key().verify_pss_prehashed(SignatureDigest::Sha256, hash.as_ref(), signature, PssVerifySalt::Auto).is_err());
    let mut output = [0u8; 256];
    for salt in [0, 32, 48] {
        let signed = key.signing_key().sign_pss_prehashed_with_mgf1(params, hash.as_ref(), PssSignSalt::Exact(salt), &mut output).unwrap();
        public.verifying_key().verify_pss_prehashed_with_mgf1(params, hash.as_ref(), signed, PssVerifySalt::Exact(salt)).unwrap();
        assert_eq!(public.verifying_key().verify_pss_prehashed_with_mgf1(params, hash.as_ref(), signed, PssVerifySalt::AtLeast(32)).is_ok(), salt >= 32);
    }
}
