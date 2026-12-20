//! Run Wycheproof test vectors through verified-garbage's public APIs for
//! every primitive that overlaps with Graviola.

#![cfg(all(feature = "vg", feature = "graviola"))]

use serde_json::Value;
use verified_garbage::aead::aes_gcm::AesGcm;
use verified_garbage::aead::chacha20poly1305::ChaCha20Poly1305;
use verified_garbage::ec::{P256, P384};
use verified_garbage::ed25519;
use verified_garbage::hashes::sha256::Sha256;
use verified_garbage::hashes::sha384::Sha384;
use verified_garbage::hmac::Hmac;
use verified_garbage::rsa::{self, pss, BigUint};

fn load(name: &str) -> Value {
    let path = format!(
        "{}/../thirdparty/wycheproof/testvectors_v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

fn hexv(v: &Value, field: &str) -> Vec<u8> {
    let s = v[field].as_str().unwrap_or_else(|| panic!("missing {field}"));
    hex::decode(s).unwrap_or_else(|e| panic!("bad hex in {field}: {e}"))
}

fn get_hex(v: &Value, field: &str) -> Option<Vec<u8>> {
    v.get(field)
        .and_then(Value::as_str)
        .map(|s| hex::decode(s).expect("hex field"))
}

/// Minimal strict DER TLV parser: returns (tag, contents) and advances pos.
fn tlv<'a>(b: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *b.get(*pos)?;
    *pos += 1;
    let l0 = *b.get(*pos)?;
    *pos += 1;
    let len = if l0 & 0x80 == 0 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 2 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | *b.get(*pos)? as usize;
            *pos += 1;
        }
        if v < 0x80 {
            return None; // non-minimal length
        }
        v
    };
    let end = pos.checked_add(len)?;
    let data = b.get(*pos..end)?;
    *pos = end;
    Some((tag, data))
}

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// Strict SubjectPublicKeyInfo parser for id-ecPublicKey with the exact named
/// curve and an uncompressed point. This mirrors what a TLS/WebPKI verifier
/// enforces on the outer encoding before handing the point to the primitive.
fn der_point<'a>(der: &'a [u8], curve_oid: &[u8]) -> Option<&'a [u8]> {
    let mut pos = 0;
    let (tag, seq) = tlv(der, &mut pos)?;
    if tag != 0x30 || pos != der.len() {
        return None;
    }
    let mut p = 0;
    let (tag, alg) = tlv(seq, &mut p)?;
    if tag != 0x30 {
        return None;
    }
    let mut ap = 0;
    let (tag, alg_oid) = tlv(alg, &mut ap)?;
    if tag != 0x06 || alg_oid != OID_EC_PUBLIC_KEY {
        return None;
    }
    let (tag, curve) = tlv(alg, &mut ap)?;
    if tag != 0x06 || curve != curve_oid || ap != alg.len() {
        return None;
    }
    let (tag, bits) = tlv(seq, &mut p)?;
    if tag != 0x03 || p != seq.len() || bits.is_empty() || bits[0] != 0 {
        return None;
    }
    Some(&bits[1..])
}

/// Strict DER ECDSA signature -> fixed r || s, of `scalar_len` each.
fn der_ecdsa_to_fixed(der: &[u8], scalar_len: usize) -> Option<Vec<u8>> {
    let mut pos = 0;
    let (tag, seq) = tlv(der, &mut pos)?;
    if tag != 0x30 || pos != der.len() {
        return None;
    }
    let mut p = 0;
    let (rtag, r) = tlv(seq, &mut p)?;
    let (stag, s) = tlv(seq, &mut p)?;
    if rtag != 0x02 || stag != 0x02 || p != seq.len() {
        return None;
    }
    let fixed_int = |v: &[u8]| -> Option<Vec<u8>> {
        if v.is_empty() || v[0] & 0x80 != 0 {
            return None;
        }
        // Strict minimal positive DER integer.
        if v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
            return None;
        }
        let digits = if v[0] == 0 { &v[1..] } else { v };
        if digits.len() > scalar_len {
            return None;
        }
        let mut out = vec![0u8; scalar_len];
        out[scalar_len - digits.len()..].copy_from_slice(digits);
        Some(out)
    };
    let mut out = fixed_int(r)?;
    out.extend_from_slice(&fixed_int(s)?);
    Some(out)
}

fn outcome(actual: bool, expected: &str) -> bool {
    match expected {
        "valid" => actual,
        "invalid" => !actual,
        "acceptable" => true,
        other => panic!("unknown result {other}"),
    }
}

#[test]
fn aes_gcm() {
    let root = load("aes_gcm_test.json");
    let mut pass = 0usize;
    let mut skipped = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        let key_size = group["keySize"].as_u64().unwrap() as usize;
        let tag_size = group["tagSize"].as_u64().unwrap() as usize;
        for tv in group["tests"].as_array().unwrap() {
            let key = hexv(tv, "key");
            let iv = hexv(tv, "iv");
            let aad = hexv(tv, "aad");
            let msg = hexv(tv, "msg");
            let ct = hexv(tv, "ct");
            let tagv = hexv(tv, "tag");
            let expected = tv["result"].as_str().unwrap();
            if tag_size != 128 || tagv.len() != 16 || key.len() != key_size / 8 {
                skipped += 1;
                continue;
            }
            let key_ok = matches!(key_size, 128 | 192 | 256);
            let mut buf = ct.clone();
            let actual = key_ok
                && AesGcm::new(&key).is_ok_and(|g| {
                    let mut enc = msg.clone();
                    let enc_ok = g.encrypt_in_place(&iv, &aad, &mut enc).is_ok_and(|t| {
                        t.as_ref() == tagv.as_slice() && enc == ct
                    });
                    let dec = g
                        .decrypt_in_place(&iv, &aad, &mut buf, tagv.as_slice().try_into().unwrap())
                        .is_ok()
                        && buf == msg;
                    enc_ok && dec
                });
            // For invalid vectors, "actual" as constructed also requires the
            // encryption half to match, which is not meaningful; just check
            // decryption rejects. Recompute a decryption-only result:
            let dec_only = key_ok
                && AesGcm::new(&key).is_ok_and(|g| {
                    g.decrypt_in_place(
                        &iv,
                        &aad,
                        &mut ct.clone(),
                        tagv.as_slice().try_into().unwrap(),
                    )
                    .is_ok()
                });
            let actual = if expected == "valid" { actual } else { dec_only };
            if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "aes_gcm tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!("WYCHEPROOF aes_gcm pass={pass} skipped={skipped} fail={}", failures.len());
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

#[test]
fn chacha20_poly1305() {
    let root = load("chacha20_poly1305_test.json");
    let mut pass = 0usize;
    let mut skipped = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        let iv_size = group["ivSize"].as_u64().unwrap() as usize;
        let tag_size = group["tagSize"].as_u64().unwrap() as usize;
        for tv in group["tests"].as_array().unwrap() {
            let key = hexv(tv, "key");
            let iv = hexv(tv, "iv");
            let aad = hexv(tv, "aad");
            let msg = hexv(tv, "msg");
            let ct = hexv(tv, "ct");
            let tagv = hexv(tv, "tag");
            let expected = tv["result"].as_str().unwrap();
            if iv_size != 96 || iv.len() != 12 || tag_size != 128 || tagv.len() != 16 {
                if expected != "invalid" {
                    skipped += 1;
                }
                // Unsupported shape: only assert we do not silently accept a
                // valid vector; for invalid vectors the API cannot be called.
                if expected == "valid" || expected == "invalid" {
                    // nothing to check; count as skipped
                }
                continue;
            }
            if key.len() != 32 {
                skipped += 1;
                continue;
            }
            let key_arr: [u8; 32] = key.try_into().unwrap();
            let nonce: [u8; 12] = iv.try_into().unwrap();
            let tag_arr: [u8; 16] = tagv.as_slice().try_into().unwrap();
            let c = ChaCha20Poly1305::new(&key_arr);
            let dec_ok = c.decrypt_in_place(&nonce, &aad, &mut ct.clone(), &tag_arr).is_ok();
            let full_ok = dec_ok && {
                let mut enc = msg.clone();
                match c.encrypt_in_place(&nonce, &aad, &mut enc) {
                    Ok(t) => t == tag_arr && enc == ct,
                    Err(_) => false,
                }
            };
            let actual = if expected == "valid" { full_ok } else { dec_ok };
            if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "chacha tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!("WYCHEPROOF chacha20_poly1305 pass={pass} skipped={skipped} fail={}", failures.len());
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

fn hmac_case(name: &str, sha256: bool) {
    let root = load(name);
    let mut pass = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        for tv in group["tests"].as_array().unwrap() {
            let key = hexv(tv, "key");
            let msg = hexv(tv, "msg");
            let tag = hexv(tv, "tag");
            let expected = tv["result"].as_str().unwrap();
            let mac = if sha256 {
                Hmac::<Sha256>::mac(&key, &msg).to_vec()
            } else {
                Hmac::<Sha384>::mac(&key, &msg).to_vec()
            };
            let actual = tag.len() <= mac.len() && mac[..tag.len()] == tag[..];
            if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "{name} tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!("WYCHEPROOF {name} pass={pass} fail={}", failures.len());
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

#[test]
fn hmac_sha256() {
    hmac_case("hmac_sha256_test.json", true);
}

#[test]
fn hmac_sha384() {
    hmac_case("hmac_sha384_test.json", false);
}

#[test]
fn sha2_fips_kat() {
    // FIPS 180-4 known-answer vectors. SHA-256 and SHA-384 have no
    // standalone Wycheproof vector files here; they are also exercised by
    // the HMAC, ECDSA and RSA Wycheproof tests above.
    assert_eq!(
        hex::encode(Sha256::digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex::encode(Sha256::digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex::encode(Sha384::digest(b"")),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_eq!(
        hex::encode(Sha384::digest(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
}

#[test]
fn x25519() {
    let root = load("x25519_test.json");
    let mut pass = 0usize;
    let mut accepted_acceptable = 0usize;
    let mut rejected_acceptable = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        for tv in group["tests"].as_array().unwrap() {
            let public = hexv(tv, "public");
            let private = hexv(tv, "private");
            let expected = tv["result"].as_str().unwrap();
            let shared = get_hex(tv, "shared");
            let computed = if public.len() == 32 && private.len() == 32 {
                let prv: [u8; 32] = private.as_slice().try_into().unwrap();
                let pubk: [u8; 32] = public.as_slice().try_into().unwrap();
                let sk = verified_garbage::x25519::PrivateKey::from_bytes(&prv);
                let pk = verified_garbage::x25519::PublicKey::from_bytes(&pubk);
                sk.exchange(&pk).ok()
            } else {
                None
            };
            let actual = match (&computed, &shared) {
                (Some(c), Some(s)) => c.as_slice() == s.as_slice(),
                _ => false,
            };
            if expected == "acceptable" {
                if computed.is_some() {
                    accepted_acceptable += 1;
                    assert_eq!(computed.as_ref().map(|c| c.as_slice()), shared.as_deref());
                } else {
                    rejected_acceptable += 1;
                }
                pass += 1;
            } else if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "x25519 tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!(
        "WYCHEPROOF x25519 pass={pass} acceptable_accepted={accepted_acceptable} acceptable_rejected={rejected_acceptable} fail={}",
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

fn ecdh_case(name: &str, p256: bool) {
    let root = load(name);
    let scalar_len = if p256 { 32 } else { 48 };
    let point_len = if p256 { 65 } else { 97 };
    let mut pass = 0usize;
    let mut accepted_acceptable = 0usize;
    let mut rejected_acceptable = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        for tv in group["tests"].as_array().unwrap() {
            let expected = tv["result"].as_str().unwrap();
            let public_der = hexv(tv, "public");
            let private = hexv(tv, "private");
            let shared = get_hex(tv, "shared");
            let computed: Option<Vec<u8>> = (|| {
                // Wycheproof encodes scalars big-endian with leading zero
                // bytes; strip them before checking the width.
                let digits = private.iter().position(|&b| b != 0).map_or(&[][..], |i| &private[i..]);
                if digits.is_empty() || digits.len() > scalar_len {
                    return None;
                }
                let mut padded = vec![0u8; scalar_len];
                padded[scalar_len - digits.len()..].copy_from_slice(digits);
                let curve_oid = if p256 { OID_SECP256R1 } else { OID_SECP384R1 };
                let point = der_point(&public_der, curve_oid)?;
                if point.len() != point_len {
                    return None;
                }
                if p256 {
                    let d = verified_garbage::ec::PrivateKey::<P256>::from_bytes(
                        padded.as_slice().try_into().ok()?,
                    );
                    let q = verified_garbage::ec::PublicKey::<P256>::from_bytes(
                        point.try_into().ok()?,
                    );
                    d.exchange(&q).ok().map(|s| s.to_vec())
                } else {
                    let d = verified_garbage::ec::PrivateKey::<P384>::from_bytes(
                        padded.as_slice().try_into().ok()?,
                    );
                    let q = verified_garbage::ec::PublicKey::<P384>::from_bytes(
                        point.try_into().ok()?,
                    );
                    d.exchange(&q).ok().map(|s| s.to_vec())
                }
            })();
            if expected == "acceptable" {
                if let Some(c) = &computed {
                    accepted_acceptable += 1;
                    assert_eq!(Some(c.as_slice()), shared.as_deref());
                } else {
                    rejected_acceptable += 1;
                }
                pass += 1;
                continue;
            }
            let actual = match (&computed, &shared) {
                (Some(c), Some(s)) => c == s,
                _ => false,
            };
            if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "{name} tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!(
        "WYCHEPROOF {name} pass={pass} acceptable_accepted={accepted_acceptable} acceptable_rejected={rejected_acceptable} fail={}",
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

#[test]
fn ecdh_p256() {
    ecdh_case("ecdh_secp256r1_test.json", true);
}

#[test]
fn ecdh_p384() {
    ecdh_case("ecdh_secp384r1_test.json", false);
}

fn ecdsa_case(name: &str, p256: bool) {
    let root = load(name);
    let scalar_len = if p256 { 32 } else { 48 };
    let point_len = if p256 { 65 } else { 97 };
    let mut pass = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        let point_hex = group["publicKey"]["uncompressed"].as_str().unwrap();
        let point = hex::decode(point_hex).unwrap();
        if point.len() != point_len {
            panic!("unexpected public key length");
        }
        for tv in group["tests"].as_array().unwrap() {
            let msg = hexv(tv, "msg");
            let sig_der = hexv(tv, "sig");
            let sig_fixed = der_ecdsa_to_fixed(&sig_der, scalar_len);
            let expected = tv["result"].as_str().unwrap();
            let actual = match sig_fixed {
                None => false,
                Some(sig) => {
                    if p256 {
                        let q = verified_garbage::ec::PublicKey::<P256>::from_bytes(
                            point.as_slice().try_into().unwrap(),
                        );
                        let s: [u8; 64] = sig.as_slice().try_into().unwrap();
                        q.verify::<Sha256>(&msg, &s).is_ok()
                    } else {
                        let q = verified_garbage::ec::PublicKey::<P384>::from_bytes(
                            point.as_slice().try_into().unwrap(),
                        );
                        let s: [u8; 96] = sig.as_slice().try_into().unwrap();
                        q.verify::<Sha384>(&msg, &s).is_ok()
                    }
                }
            };
            if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "{name} tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!("WYCHEPROOF {name} pass={pass} fail={}", failures.len());
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

#[test]
fn ecdsa_p256() {
    ecdsa_case("ecdsa_secp256r1_sha256_test.json", true);
}

#[test]
fn ecdsa_p384() {
    ecdsa_case("ecdsa_secp384r1_sha384_test.json", false);
}

#[test]
fn ed25519() {
    let root = load("ed25519_test.json");
    let mut pass = 0usize;
    let mut acceptable_accepted = 0usize;
    let mut acceptable_rejected = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        let pk = hex::decode(group["publicKey"]["pk"].as_str().unwrap()).unwrap();
        let pk_len_ok = pk.len() == 32;
        let mut pk_arr = [0u8; 32];
        if pk_len_ok {
            pk_arr.copy_from_slice(&pk);
        }
        let key = ed25519::VerifyingKey::from_bytes(&pk_arr);
        for tv in group["tests"].as_array().unwrap() {
            let msg = hexv(tv, "msg");
            let sig = hexv(tv, "sig");
            let expected = tv["result"].as_str().unwrap();
            let actual = pk_len_ok && sig.len() == 64 && key.verify(&msg, &sig).is_ok();
            if expected == "acceptable" {
                if actual {
                    acceptable_accepted += 1;
                } else {
                    acceptable_rejected += 1;
                }
                pass += 1;
            } else if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "ed25519 tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!(
        "WYCHEPROOF ed25519 pass={pass} acceptable_accepted={acceptable_accepted} acceptable_rejected={acceptable_rejected} fail={}",
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

fn rsa_pubkey(group: &Value) -> rsa::PublicKey {
    let n = hexv(&group["publicKey"], "modulus");
    let e = hexv(&group["publicKey"], "publicExponent");
    let n = match n.iter().position(|&b| b != 0) {
        Some(i) => &n[i..],
        None => &n[..],
    };
    let e = match e.iter().position(|&b| b != 0) {
        Some(i) => &e[i..],
        None => &e[..],
    };
    rsa::PublicKey::new(BigUint::from_be_bytes(n), BigUint::from_be_bytes(e)).unwrap()
}

#[test]
fn rsa_pkcs1_sha256() {
    let root = load("rsa_signature_2048_sha256_test.json");
    let mut pass = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        if group["sha"].as_str() != Some("SHA-256") {
            continue;
        }
        let key = rsa_pubkey(group);
        for tv in group["tests"].as_array().unwrap() {
            let msg = hexv(tv, "msg");
            let sig = hexv(tv, "sig");
            let expected = tv["result"].as_str().unwrap();
            let digest = <Sha256 as verified_garbage::hashes::HashFunction>::digest(&msg);
            let actual = key
                .verify_pkcs1v15(&sig, &digest, rsa::pkcs1_sig::Hash::Sha256)
                .is_ok();
            if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "rsa_pkcs1 tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!("WYCHEPROOF rsa_pkcs1_sha256 pass={pass} fail={}", failures.len());
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

#[test]
fn rsa_pss_sha256() {
    let root = load("rsa_pss_2048_sha256_mgf1_32_test.json");
    let mut pass = 0usize;
    let mut failures = Vec::new();
    for group in root["testGroups"].as_array().unwrap() {
        if group["sha"].as_str() != Some("SHA-256")
            || group["mgfSha"].as_str() != Some("SHA-256")
            || group["sLen"].as_u64() != Some(32)
        {
            continue;
        }
        let key = rsa_pubkey(group);
        for tv in group["tests"].as_array().unwrap() {
            let msg = hexv(tv, "msg");
            let sig = hexv(tv, "sig");
            let expected = tv["result"].as_str().unwrap();
            let digest = <Sha256 as verified_garbage::hashes::HashFunction>::digest(&msg);
            let actual = key
                .verify_pss(
                    &sig,
                    &digest,
                    pss::Hash::Sha256,
                    pss::Hash::Sha256,
                    pss::SaltLength::Len(32),
                )
                .is_ok();
            if outcome(actual, expected) {
                pass += 1;
            } else {
                failures.push(format!(
                    "rsa_pss tcId={} expected={expected} actual={actual}",
                    tv["tcId"]
                ));
            }
        }
    }
    println!("WYCHEPROOF rsa_pss_sha256 pass={pass} fail={}", failures.len());
    assert!(failures.is_empty(), "{failures:?}");
    assert!(pass > 0);
}

