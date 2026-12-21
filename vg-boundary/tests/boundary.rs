//! Adversarial lengths, alignments and read-only aliasing through the public
//! APIs the long-lived stack uses. Every dispatcher call goes through the
//! checking shim, which panics on a contract violation; inputs end at a guard
//! page, so an over-read by the glue or the assembly faults. Results are
//! compared with Graviola where it has the primitive (not under Miri, where
//! the assembly is stubbed).

use proptest::prelude::*;
use verified_garbage as vg;
use vg_boundary::Guarded;

macro_rules! same {
    ($a:expr, $b:expr) => {
        if !cfg!(miri) {
            match (&$a, &$b) {
                (a, b) => prop_assert_eq!(a, b),
            }
        }
    };
}

macro_rules! holds {
    ($a:expr) => {
        if !cfg!(miri) {
            prop_assert!($a);
        }
    };
}

/// Any length up to `max`, with block and word boundaries drawn often.
fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    let edges: Vec<usize> = [0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513]
        .into_iter()
        .filter(|&n| n <= max)
        .collect();
    let edge = prop::sample::select(edges).prop_flat_map(|n| proptest::collection::vec(any::<u8>(), n));
    prop_oneof![
        3 => proptest::collection::vec(any::<u8>(), 0..=max),
        1 => edge,
    ]
}

fn arr<const N: usize>() -> impl Strategy<Value = [u8; N]> {
    proptest::collection::vec(any::<u8>(), N).prop_map(|v| v.try_into().unwrap())
}

#[cfg(not(miri))]
fn grav_hash<H: graviola::hashing::Hash>(data: &[u8]) -> Vec<u8> {
    H::hash(data).as_ref().to_vec()
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn sha2_one_shot_and_split(data in bytes(2048), cut in any::<prop::sample::Index>()) {
        use vg::hashes::HashFunction;
        let g = Guarded::new(&data);
        let d = g.as_slice();
        let c = cut.index(d.len() + 1);
        macro_rules! check {
            ($vg:ty, $gr:ty) => {{
                let one = <$vg>::digest(d);
                let mut h = <$vg as HashFunction>::new();
                h.update(&d[..c]);
                h.update(&d[c..]);
                same!(one.as_ref(), h.finalize().as_ref());
                #[cfg(not(miri))]
                same!(one.as_ref().to_vec(), grav_hash::<$gr>(d));
            }};
        }
        check!(vg::hashes::sha256::Sha256, graviola::hashing::Sha256);
        check!(vg::hashes::sha384::Sha384, graviola::hashing::Sha384);
        check!(vg::hashes::sha512::Sha512, graviola::hashing::Sha512);
    }

    #[test]
    fn sha3_and_shake_split(data in bytes(1024), cut in any::<prop::sample::Index>(), out_len in 0usize..600) {
        let g = Guarded::new(&data);
        let d = g.as_slice();
        let c = cut.index(d.len() + 1);
        let one = vg::hashes::sha3::Sha3_256::digest(d);
        let mut h = vg::hashes::sha3::Sha3_256::new();
        h.update(&d[..c]);
        h.update(&d[c..]);
        same!(one, h.finalize());
        let mut a = Guarded::new(&vec![0; out_len]);
        let mut x = vg::hashes::sha3::Shake256::new();
        x.update(d);
        x.finalize(a.as_mut_slice());
        let mut b = vec![0; out_len];
        let mut y = vg::hashes::sha3::Shake256::new();
        y.update(&d[..c]);
        y.update(&d[c..]);
        let mut r = y.finalize_xof();
        let split = c.min(out_len);
        r.squeeze(&mut b[..split]);
        r.squeeze(&mut b[split..]);
        same!(a.as_slice(), &b[..]);
    }

    #[test]
    fn hmac_and_verify_lengths(key in bytes(300), data in bytes(1024), mac_len in 0usize..100) {
        use vg::hmac::Hmac;
        let k = Guarded::new(&key);
        let g = Guarded::new(&data);
        let t256 = Hmac::<vg::hashes::sha256::Sha256>::mac(k.as_slice(), g.as_slice());
        let t384 = Hmac::<vg::hashes::sha384::Sha384>::mac(k.as_slice(), g.as_slice());
        #[cfg(not(miri))]
        {
            let mut o = graviola::hashing::hmac::Hmac::<graviola::hashing::Sha256>::new(k.as_slice());
            o.update(g.as_slice());
            same!(t256.as_ref(), o.finish().as_ref());
            let mut o = graviola::hashing::hmac::Hmac::<graviola::hashing::Sha384>::new(k.as_slice());
            o.update(g.as_slice());
            same!(t384.as_ref(), o.finish().as_ref());
        }
        let probe: Vec<u8> = t256.as_ref().iter().copied().cycle().take(mac_len).collect();
        let p = Guarded::new(&probe);
        let r = Hmac::<vg::hashes::sha256::Sha256>::verify_mac(k.as_slice(), g.as_slice(), p.as_slice());
        holds!(r.is_ok() == (mac_len == 32));
    }

    #[test]
    fn hkdf_expand_prefixes(salt in bytes(100), ikm in bytes(100), info in bytes(300), n in 0usize..8300, m in 0usize..8300) {
        use vg::kdf::hkdf::Hkdf;
        let s = Guarded::new(&salt);
        let i = Guarded::new(&ikm);
        let f = Guarded::new(&info);
        let h = Hkdf::<vg::hashes::sha256::Sha256>::new(Some(s.as_slice()), i.as_slice());
        let (lo, hi) = (n.min(m), n.max(m));
        let mut a = Guarded::new(&vec![0; lo]);
        let mut b = Guarded::new(&vec![0; hi]);
        let ra = h.expand(f.as_slice(), a.as_mut_slice());
        let rb = h.expand(f.as_slice(), b.as_mut_slice());
        prop_assert_eq!(ra.is_ok(), lo <= 255 * 32);
        prop_assert_eq!(rb.is_ok(), hi <= 255 * 32);
        if rb.is_ok() {
            same!(a.as_slice(), &b.as_slice()[..lo]);
        }
    }

    #[test]
    fn aes_gcm_against_graviola(
        long in any::<bool>(), key in arr::<32>(), nonce in arr::<12>(), odd_nonce in bytes(80),
        aad in bytes(300), pt in bytes(700), pieces in proptest::collection::vec(any::<prop::sample::Index>(), 0..8),
        flip in any::<prop::sample::Index>(), chunk in 1usize..100,
    ) {
        use vg::aead::aes_gcm::AesGcm;
        let key = if long { &key[..] } else { &key[..16] };
        let c = AesGcm::new(key).unwrap();
        let n = Guarded::new(&nonce);
        let a = Guarded::new(&aad);
        let mut data = Guarded::new(&pt);
        let tag = c.encrypt_in_place(n.as_slice(), a.as_slice(), data.as_mut_slice()).unwrap();
        #[cfg(not(miri))]
        {
            let o = graviola::aead::AesGcm::new(key);
            let mut want = pt.clone();
            let mut wtag = [0; 16];
            o.encrypt(&nonce, &aad, &mut want, &mut wtag);
            same!(data.as_slice(), &want[..]);
            same!(&tag[..], &wtag[..]);
        }
        let mut cuts: Vec<usize> = pieces.iter().map(|i| i.index(pt.len() + 1)).collect();
        cuts.sort();
        let mut parts = Vec::new();
        let mut last = 0;
        for &cut in &cuts {
            parts.push(&pt[last..cut]);
            last = cut;
        }
        parts.push(&pt[last..]);
        let mut out = Guarded::new(&vec![0; pt.len()]);
        let tag2 = c.encrypt(n.as_slice(), a.as_slice(), &parts, out.as_mut_slice()).unwrap();
        same!(out.as_slice(), data.as_slice());
        same!(tag2, tag);
        let mut stream = Guarded::new(&pt);
        let mut e = c.encryptor(n.as_slice()).unwrap();
        e.update_aad(a.as_slice()).unwrap();
        for piece in stream.as_mut_slice().chunks_mut(chunk * 16) {
            e.update(piece).unwrap();
        }
        same!(e.finalize(), tag);
        same!(stream.as_slice(), data.as_slice());
        let ct = Guarded::new(data.as_slice());
        let mut plain = Guarded::new(&vec![0; pt.len()]);
        c.decrypt(n.as_slice(), a.as_slice(), ct.as_slice(), &tag, plain.as_mut_slice()).unwrap();
        same!(plain.as_slice(), &pt[..]);
        let mut bad = tag;
        bad[flip.index(16)] ^= 1;
        let mut back = Guarded::new(data.as_slice());
        let r = c.decrypt_in_place(n.as_slice(), a.as_slice(), back.as_mut_slice(), &bad);
        holds!(r.is_err());
        same!(back.as_slice(), data.as_slice());
        if !odd_nonce.is_empty() {
            let on = Guarded::new(&odd_nonce);
            let mut d2 = Guarded::new(&pt);
            let t = c.encrypt_in_place(on.as_slice(), a.as_slice(), d2.as_mut_slice()).unwrap();
            let r = c.decrypt_in_place(on.as_slice(), a.as_slice(), d2.as_mut_slice(), &t);
            holds!(r.is_ok());
            same!(d2.as_slice(), &pt[..]);
        }
    }

    #[test]
    fn aes_gcm_read_aliasing(key in arr::<16>(), buf in bytes(400), na in any::<prop::sample::Index>(), nb in any::<prop::sample::Index>()) {
        use vg::aead::aes_gcm::AesGcm;
        prop_assume!(buf.len() > 12);
        let c = AesGcm::new(&key).unwrap();
        let g = Guarded::new(&buf);
        let s = g.as_slice();
        let x = na.index(s.len() - 12);
        let nonce = &s[x..x + 12];
        let y = nb.index(s.len());
        let aad = &s[y..];
        let parts = [&s[..y], aad];
        let mut out = Guarded::new(&vec![0; s.len()]);
        let tag = c.encrypt(nonce, aad, &parts, out.as_mut_slice()).unwrap();
        let mut back = Guarded::new(&vec![0; s.len()]);
        c.decrypt(nonce, aad, out.as_slice(), &tag, back.as_mut_slice()).unwrap();
        same!(back.as_slice(), s);
    }

    #[test]
    fn chacha20poly1305_against_graviola(
        key in arr::<32>(), nonce in arr::<12>(), aad in bytes(300), pt in bytes(700),
        pieces in proptest::collection::vec(any::<prop::sample::Index>(), 0..8), flip in any::<prop::sample::Index>(),
    ) {
        use vg::aead::chacha20poly1305::ChaCha20Poly1305;
        let c = ChaCha20Poly1305::new(&key);
        let a = Guarded::new(&aad);
        let mut data = Guarded::new(&pt);
        let tag = c.encrypt_in_place(&nonce, a.as_slice(), data.as_mut_slice()).unwrap();
        #[cfg(not(miri))]
        {
            let o = graviola::aead::ChaCha20Poly1305::new(key);
            let mut want = pt.clone();
            let mut wtag = [0; 16];
            o.encrypt(&nonce, &aad, &mut want, &mut wtag);
            same!(data.as_slice(), &want[..]);
            same!(tag, wtag);
        }
        let mut cuts: Vec<usize> = pieces.iter().map(|i| i.index(pt.len() + 1)).collect();
        cuts.sort();
        let mut parts = Vec::new();
        let mut last = 0;
        for &cut in &cuts {
            parts.push(&pt[last..cut]);
            last = cut;
        }
        parts.push(&pt[last..]);
        let mut out = Guarded::new(&vec![0; pt.len()]);
        let tag2 = c.encrypt(&nonce, a.as_slice(), &parts, out.as_mut_slice()).unwrap();
        same!(out.as_slice(), data.as_slice());
        same!(tag2, tag);
        let ct = Guarded::new(data.as_slice());
        let mut plain = Guarded::new(&vec![0; pt.len()]);
        c.decrypt(&nonce, a.as_slice(), ct.as_slice(), &tag, plain.as_mut_slice()).unwrap();
        same!(plain.as_slice(), &pt[..]);
        let mut bad = tag;
        bad[flip.index(16)] ^= 0x80;
        let mut back = Guarded::new(data.as_slice());
        let r = c.decrypt_in_place(&nonce, a.as_slice(), back.as_mut_slice(), &bad);
        holds!(r.is_err());
        holds!(back.as_slice().iter().all(|&b| b == 0));
        let mut short = Guarded::new(&vec![0; pt.len() + 1]);
        prop_assert!(c.decrypt(&nonce, a.as_slice(), ct.as_slice(), &tag, short.as_mut_slice()).is_err());
    }

    #[test]
    fn stream_ciphers_and_poly1305_chunking(key in arr::<32>(), ctr in arr::<16>(), data in bytes(1000), chunk in 1usize..200) {
        let mut one = Guarded::new(&data);
        let mut c = vg::cipher::chacha20::ChaCha20::new(&key, &ctr);
        c.apply_keystream(one.as_mut_slice());
        let mut two = data.clone();
        let mut c = vg::cipher::chacha20::ChaCha20::new(&key, &ctr);
        for p in two.chunks_mut(chunk) {
            c.apply_keystream(p);
        }
        same!(one.as_slice(), &two[..]);

        let mut one = Guarded::new(&data);
        vg::cipher::aes::AesCtr::new(&key, &ctr).unwrap().apply_keystream_final(one.as_mut_slice());
        let mut two = data.clone();
        let mut c = vg::cipher::aes::AesCtr::new(&key, &ctr).unwrap();
        let whole = two.len() / 16 * 16;
        let (head, tail) = two.split_at_mut(whole);
        for p in head.chunks_mut(chunk * 16) {
            c.apply_keystream(p).unwrap();
        }
        c.apply_keystream_final(tail);
        same!(one.as_slice(), &two[..]);

        let g = Guarded::new(&data);
        let t = vg::poly1305::Poly1305::mac(&key, g.as_slice());
        let mut p = vg::poly1305::Poly1305::new(&key);
        for piece in data.chunks(chunk) {
            p.update(piece);
        }
        same!(p.finalize(), t);
    }

    #[test]
    fn x25519_against_graviola(a in arr::<32>(), b in arr::<32>()) {
        let sk = vg::x25519::PrivateKey::from_bytes(&a);
        let pk = vg::x25519::PublicKey::from_bytes(&b);
        let r = sk.exchange(&pk);
        #[cfg(not(miri))]
        {
            use graviola::key_agreement::x25519;
            let o = x25519::StaticPrivateKey::from_array(&a).diffie_hellman(&x25519::PublicKey::from_array(&b));
            same!(r.is_ok(), o.is_ok());
            if let (Ok(x), Ok(y)) = (&r, &o) {
                same!(&x[..], &y.0[..]);
            }
            same!(sk.public_key().as_bytes(), &x25519::StaticPrivateKey::from_array(&a).public_key().as_bytes());
        }
    }

    #[test]
    fn ed25519_against_graviola(seed in arr::<32>(), msg in bytes(1200), sig_len in 0usize..140, flip in any::<prop::sample::Index>()) {
        let m = Guarded::new(&msg);
        let sk = vg::ed25519::SigningKey::from_seed(&seed);
        let sig = sk.sign(m.as_slice());
        #[cfg(not(miri))]
        {
            let o = graviola::signing::eddsa::Ed25519SigningKey::from_bytes(&seed).unwrap();
            same!(sig, o.sign(&msg));
        }
        let s = Guarded::new(&sig);
        holds!(sk.verifying_key().verify(m.as_slice(), s.as_slice()).is_ok());
        let mut bad = sig;
        bad[flip.index(64)] ^= 1;
        holds!(sk.verifying_key().verify(m.as_slice(), &bad).is_err());
        let odd: Vec<u8> = sig.iter().copied().cycle().take(sig_len).collect();
        let o = Guarded::new(&odd);
        let r = sk.verifying_key().verify(m.as_slice(), o.as_slice());
        holds!(r.is_ok() == (sig_len == 64));
    }

    #[test]
    fn ecdsa_and_ecdh(d256 in arr::<32>(), d384 in arr::<48>(), q in bytes(100), sig in bytes(100), msg in bytes(500)) {
        use vg::ec::{P256, P384, PrivateKey, PublicKey};
        use vg::hashes::{sha256::Sha256, sha384::Sha384};
        let m = Guarded::new(&msg);
        macro_rules! curve {
            ($c:ty, $h:ty, $d:expr, $pk:literal, $sig:literal) => {{
                let sk = PrivateKey::<$c>::from_bytes(&$d);
                if let Ok(pk) = sk.public_key() {
                    let s = sk.sign::<$h>(m.as_slice()).unwrap();
                    holds!(pk.verify::<$h>(m.as_slice(), &s).is_ok());
                    let shared = sk.exchange(&pk);
                    holds!(shared.is_ok());
                    let junk: [u8; $sig] = core::array::from_fn(|i| sig.get(i).copied().unwrap_or(i as u8));
                    let _ = pk.verify::<$h>(m.as_slice(), &junk);
                }
                let raw: [u8; $pk] = core::array::from_fn(|i| q.get(i).copied().unwrap_or(4));
                let peer = PublicKey::<$c>::from_bytes(&raw);
                let _ = sk.exchange(&peer);
                let junk: [u8; $sig] = core::array::from_fn(|i| sig.get(i).copied().unwrap_or(0));
                let _ = peer.verify::<$h>(m.as_slice(), &junk);
            }};
        }
        curve!(P256, Sha256, d256, 65, 64);
        curve!(P384, Sha384, d384, 97, 96);
    }

    #[test]
    fn rsa_public_key_loading(n in bytes(1100), e in bytes(12), sig in bytes(1100), digest in bytes(70)) {
        use vg::rsa::{BigUint, PublicKey, pkcs1_sig, pss};
        let ng = Guarded::new(&n);
        let eg = Guarded::new(&e);
        let Ok(pk) = PublicKey::new(BigUint::from_be_bytes(ng.as_slice()), BigUint::from_be_bytes(eg.as_slice())) else {
            return Ok(());
        };
        let s = Guarded::new(&sig);
        let d = Guarded::new(&digest);
        let _ = pk.verify_pkcs1v15(s.as_slice(), d.as_slice(), pkcs1_sig::Hash::Sha256);
        let _ = pk.verify_pss(s.as_slice(), d.as_slice(), pss::Hash::Sha256, pss::Hash::Sha256, pss::SaltLength::Any);
    }

    #[test]
    fn rsa_private_key_loading(n in bytes(300), e in bytes(9), d in bytes(300), p in bytes(150), q in bytes(150)) {
        use vg::rsa::{BigUint, PrivateKey};
        let b = |x: &Vec<u8>| Guarded::new(x);
        let (ng, eg, dg, pg, qg) = (b(&n), b(&e), b(&d), b(&p), b(&q));
        fn u(g: &Guarded) -> BigUint<'_> {
            BigUint::from_be_bytes(g.as_slice())
        }
        let _ = PrivateKey::from_components(u(&ng), u(&eg), u(&dg));
        let _ = PrivateKey::from_primes(u(&ng), u(&eg), u(&dg), u(&pg), u(&qg));
        let _ = PrivateKey::from_crt(u(&ng), u(&eg), u(&dg), u(&pg), u(&qg), u(&pg), u(&qg), u(&pg));
    }

    #[test]
    fn mlkem768_roundtrip_and_rejection(seed in arr::<64>(), junk in bytes(1088), ek_junk in bytes(1184)) {
        use vg::mlkem768::{DecapsulationKey768, EncapsulationKey768};
        let dk = DecapsulationKey768::from_seed(&seed).unwrap();
        let (k, ct) = dk.encapsulation_key().encapsulate().unwrap();
        same!(dk.decapsulate(&ct).unwrap(), k);
        let bad: [u8; 1088] = core::array::from_fn(|i| junk.get(i).copied().unwrap_or(ct[i]));
        let r = dk.decapsulate(&bad);
        holds!(r.is_ok());
        let ek: [u8; 1184] = core::array::from_fn(|i| ek_junk.get(i).copied().unwrap_or(0xff));
        if let Ok(e) = EncapsulationKey768::from_bytes(&ek) {
            let _ = e.encapsulate();
        }
    }
}

#[test]
fn rsa_sign_verify_lengths() {
    use vg::rsa::{BigUint, PublicKey, keygen, pkcs1_sig, pss};
    if cfg!(miri) {
        return;
    }
    let sk = keygen::generate(2048, BigUint::from_be_bytes(&[1, 0, 1])).unwrap();
    let c = sk.components();
    let pk = PublicKey::new(c[0], c[1]).unwrap();
    let k = sk.modulus_len();
    for digest_len in [0, 1, 19, 20, 31, 32, 33, 48, 64, 65] {
        let digest = Guarded::new(&vec![7; digest_len]);
        let s1 = sk.sign_pkcs1v15(digest.as_slice(), pkcs1_sig::Hash::Sha256);
        let s2 = sk.sign_pss(digest.as_slice(), pss::Hash::Sha256, pss::Hash::Sha256, 32);
        assert_eq!(s1.is_ok(), digest_len == 32);
        assert_eq!(s2.is_ok(), digest_len == 32);
        if let (Ok(s1), Ok(s2)) = (s1, s2) {
            for sig_len in [0, 1, k - 1, k, k + 1, 2 * k] {
                let a: Vec<u8> = s1.iter().copied().cycle().take(sig_len).collect();
                let b: Vec<u8> = s2.iter().copied().cycle().take(sig_len).collect();
                let (a, b) = (Guarded::new(&a), Guarded::new(&b));
                let r1 = pk.verify_pkcs1v15(a.as_slice(), digest.as_slice(), pkcs1_sig::Hash::Sha256);
                let r2 = pk.verify_pss(b.as_slice(), digest.as_slice(), pss::Hash::Sha256, pss::Hash::Sha256, pss::SaltLength::Any);
                assert_eq!(r1.is_ok(), sig_len == k);
                assert_eq!(r2.is_ok(), sig_len == k);
            }
        }
    }
}

