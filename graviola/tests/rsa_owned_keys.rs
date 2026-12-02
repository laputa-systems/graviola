use graviola::public_key_encryption::rsa::{OaepPrivateKey, OaepPublicKey};

#[test]
fn stock_der_key_formats_and_projection() {
    let private = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
    let absent_private = OaepPrivateKey::from_pkcs8_der(include_bytes!("fixtures/rsa-pkcs8-absent-parameters.der")).unwrap();
    let spki = include_bytes!("fixtures/rsa-spki.der");
    let public = OaepPublicKey::from_spki_der(spki).unwrap();
    let absent = OaepPublicKey::from_spki_der(include_bytes!("fixtures/rsa-spki-absent-parameters.der")).unwrap();
    let mut output = [0; 8192];
    assert_eq!(public.to_spki_der(&mut output).unwrap(), spki);
    assert_eq!(absent.to_spki_der(&mut output).unwrap(), spki);
    assert_eq!(private.public_key().to_spki_der(&mut output).unwrap(), spki);
    assert_eq!(absent_private.public_key().to_spki_der(&mut output).unwrap(), spki);
    let private_der = private.to_pkcs1_der(&mut output).unwrap().to_vec();
    let reparsed = OaepPrivateKey::from_pkcs1_der(&private_der).unwrap();
    assert_eq!(reparsed.public_key().to_spki_der(&mut output).unwrap(), spki);
    let pkcs8 = private.to_pkcs8_der(&mut output).unwrap().to_vec();
    assert_eq!(OaepPrivateKey::from_pkcs8_der(&pkcs8).unwrap().public_key().to_spki_der(&mut output).unwrap(), spki);
}

#[test]
fn stock_rsa_key_with_swapped_prime_order() {
    use graviola::public_key_encryption::rsa::{OaepDigest, OaepParameters};
    let original = include_bytes!("fixtures/rsa-primes-swapped.der");
    let private = OaepPrivateKey::from_pkcs1_der(original).unwrap();
    let mut encoded = [0; 8192];
    assert_eq!(private.to_pkcs1_der(&mut encoded).unwrap(), original);
    let params = OaepParameters { digest: OaepDigest::Sha256, mgf1_digest: OaepDigest::Sha1 };
    let label: Vec<u8> = (0..20).collect();
    let mut output = [0; 256];
    assert_eq!(private.decrypt(include_bytes!("fixtures/wycheproof-oaep-sha256-sha1-9.ct"), &label, params, &mut output).unwrap(), b"123400");
}

#[test]
fn rejects_inconsistent_private_key_components() {
    let der = include_bytes!("fixtures/rsa-inconsistent-coefficient.der");
    assert!(OaepPrivateKey::from_pkcs1_der(der).is_err());
}

#[test]
fn rejects_trailing_spki_data() {
    let mut spki = include_bytes!("fixtures/rsa-spki.der").to_vec();
    spki.push(0);
    assert!(OaepPublicKey::from_spki_der(&spki).is_err());
}

#[test]
fn rejects_out_of_range_private_exponent() {
    assert!(OaepPrivateKey::from_pkcs1_der(include_bytes!("fixtures/rsa-large-d.der")).is_err());
}
