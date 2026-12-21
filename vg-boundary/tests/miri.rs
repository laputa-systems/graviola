//! Fixed adversarial calls for Miri: the glue's own unsafe code (slices
//! from raw parts, pools, `assume_init`) and every region the shim touches
//! are checked against Rust's aliasing and bounds rules. Under Miri the
//! assembly is stubbed (zeros out, result `STUB`), so results are not
//! checked; run with --test-threads=1, as the stub result is global. Natively
//! these are smoke tests of the same paths.

use verified_garbage as vg;
use vg_boundary::check::set_stub_result;

const LENS: [usize; 8] = [0, 1, 15, 16, 17, 63, 64, 65];

/// `n` bytes starting one byte into an allocation, so not word aligned.
fn odd(n: usize) -> Vec<u8> {
    (0..n + 1).map(|i| i as u8).collect()
}

fn with_results(f: impl Fn()) {
    for r in [1, 0] {
        set_stub_result(r);
        f();
    }
    set_stub_result(1);
}

#[test]
fn hashes_and_macs() {
    for n in LENS {
        let b = odd(n);
        let d = &b[1..];
        let _ = vg::hashes::sha256::Sha256::digest(d);
        let mut h = vg::hashes::sha384::Sha384::new();
        h.update(&d[..n / 2]);
        h.update(&d[n / 2..]);
        let _ = h.finalize();
        let _ = vg::hashes::sha512::Sha512::digest(d);
        let _ = vg::hashes::sha3::Sha3_256::digest(d);
        let mut x = vg::hashes::sha3::Shake256::new();
        x.update(d);
        let mut out = vec![0; n + 3];
        x.finalize(&mut out[1..]);
        let _ = vg::hmac::Hmac::<vg::hashes::sha256::Sha256>::mac(d, d);
        with_results(|| {
            let _ = vg::hmac::Hmac::<vg::hashes::sha256::Sha256>::verify_mac(d, d, d);
        });
        let k = vg::kdf::hkdf::Hkdf::<vg::hashes::sha256::Sha256>::new(Some(d), d);
        for m in [0, 1, 32, 33, 255 * 32, 255 * 32 + 1] {
            let mut okm = vec![0; m];
            let _ = k.expand(d, &mut okm);
        }
    }
}

#[test]
fn aeads() {
    use vg::aead::aes_gcm::AesGcm;
    use vg::aead::chacha20poly1305::ChaCha20Poly1305;
    let key = [7u8; 32];
    for kl in [16, 32] {
        let c = AesGcm::new(&key[..kl]).unwrap();
        for n in LENS {
            let b = odd(n);
            let pt = &b[1..];
            for nonce in [&b"123456789012"[..], &b"1"[..], &b"12345678901234567"[..]] {
                let mut data = pt.to_vec();
                let tag = c.encrypt_in_place(nonce, pt, &mut data).unwrap();
                let parts = [&pt[..n / 3], &pt[n / 3..]];
                let mut out = vec![0; n];
                let _ = c.encrypt(nonce, pt, &parts, &mut out);
                let mut e = c.encryptor(nonce).unwrap();
                e.update_aad(pt).unwrap();
                let mut s = pt.to_vec();
                let _ = e.update(&mut s);
                let _ = e.finalize();
                with_results(|| {
                    let mut back = data.clone();
                    let _ = c.decrypt_in_place(nonce, pt, &mut back, &tag);
                    let mut o = vec![0; n];
                    let _ = c.decrypt(nonce, pt, &data, &tag, &mut o);
                    let mut short = vec![0; n + 1];
                    let _ = c.decrypt(nonce, pt, &data, &tag, &mut short);
                });
            }
        }
    }
    let c = ChaCha20Poly1305::new(&key);
    let nonce = [1u8; 12];
    for n in LENS {
        let b = odd(n);
        let pt = &b[1..];
        let mut data = pt.to_vec();
        let tag = c.encrypt_in_place(&nonce, pt, &mut data).unwrap();
        let parts = [&pt[..n / 2], &pt[n / 2..]];
        let mut out = vec![0; n];
        let _ = c.encrypt(&nonce, pt, &parts, &mut out);
        with_results(|| {
            let mut back = data.clone();
            let _ = c.decrypt_in_place(&nonce, pt, &mut back, &tag);
            let mut o = vec![0; n];
            let _ = c.decrypt(&nonce, pt, &data, &tag, &mut o);
        });
    }
}

#[test]
fn stream_ciphers() {
    let key = [3u8; 32];
    let ctr = [4u8; 16];
    for n in LENS {
        let mut b = odd(n);
        vg::cipher::chacha20::ChaCha20::new(&key, &ctr).apply_keystream(&mut b[1..]);
        let mut a = vg::cipher::aes::AesCtr::new(&key, &ctr).unwrap();
        let whole = n / 16 * 16;
        let _ = a.apply_keystream(&mut b[1..1 + whole]);
        a.apply_keystream_final(&mut b[1 + whole..]);
        let mut p = vg::poly1305::Poly1305::new(&key);
        p.update(&b[1..]);
        let _ = p.finalize();
    }
}

#[test]
fn signatures_and_key_agreement() {
    use vg::ec::{P256, P384, PrivateKey, PublicKey};
    use vg::hashes::{sha256::Sha256, sha384::Sha384};
    let sk = vg::x25519::PrivateKey::from_bytes(&[9; 32]);
    let pk = sk.public_key();
    with_results(|| {
        let _ = sk.exchange(&pk);
    });
    let ed = vg::ed25519::SigningKey::from_seed(&[5; 32]);
    let msg = odd(65);
    let sig = ed.sign(&msg[1..]);
    for n in [0, 63, 64, 65] {
        let s: Vec<u8> = sig.iter().copied().cycle().take(n).collect();
        with_results(|| {
            let _ = ed.verifying_key().verify(&msg[1..], &s);
        });
    }
    with_results(|| {
        let k = PrivateKey::<P256>::from_bytes(&[1; 32]);
        if let Ok(p) = k.public_key() {
            if let Ok(s) = k.sign::<Sha256>(&msg[1..]) {
                let _ = p.verify::<Sha256>(&msg[1..], &s);
            }
            let _ = k.exchange(&p);
        }
        let k = PrivateKey::<P384>::from_bytes(&[1; 48]);
        let peer = PublicKey::<P384>::from_bytes(&[4; 97]);
        let _ = k.exchange(&peer);
        let _ = peer.verify::<Sha384>(&msg[1..], &[0; 96]);
    });
}

#[test]
fn rsa_and_mlkem() {
    use vg::rsa::{BigUint, PrivateKey, PublicKey, pkcs1_sig, pss};
    let n = odd(256);
    let e = [1u8, 0, 1];
    let mut m = n[1..].to_vec();
    m[0] |= 0x80;
    m[255] |= 1;
    // The glue asserts that the precomputation succeeds for a modulus it
    // accepted, so the stub must report success here.
    set_stub_result(1);
    if let Ok(pk) = PublicKey::new(BigUint::from_be_bytes(&m), BigUint::from_be_bytes(&e)) {
        for sl in [0, 255, 256, 257] {
            let s = vec![1u8; sl];
            let _ = pk.verify_pkcs1v15(&s, &[0; 32], pkcs1_sig::Hash::Sha256);
            let _ = pk.verify_pss(&s, &[0; 32], pss::Hash::Sha256, pss::Hash::Sha256, pss::SaltLength::Any);
        }
        let shared = std::sync::Arc::new(pk.clone());
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let pk = shared.clone();
                std::thread::spawn(move || {
                    let s = vec![1u8; 256];
                    let _ = pk.verify_pkcs1v15(&s, &[0; 32], pkcs1_sig::Hash::Sha256);
                    let _ = pk.verify_pss(&s, &[0; 32], pss::Hash::Sha256, pss::Hash::Sha256, pss::SaltLength::Any);
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
    }
    if let Ok(sk) = PrivateKey::from_components(BigUint::from_be_bytes(&m), BigUint::from_be_bytes(&e), BigUint::from_be_bytes(&m[1..])) {
        let _ = sk.sign_pkcs1v15(&[0; 32], pkcs1_sig::Hash::Sha256);
        let _ = sk.sign_pss(&[0; 32], pss::Hash::Sha256, pss::Hash::Sha256, 32);
    }
    use vg::mlkem768::DecapsulationKey768;
    with_results(|| {
        if let Ok(dk) = DecapsulationKey768::from_seed(&[2; 64])
            && let Ok((_, ct)) = dk.encapsulation_key().encapsulate()
        {
            let _ = dk.decapsulate(&ct);
        }
    });
}
