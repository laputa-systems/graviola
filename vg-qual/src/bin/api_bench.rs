//! Graviola public-API timings for the primitives the verified-garbage feature
//! moves; build once with and once without `graviola/verified-garbage`.

use std::hint::black_box;
use std::time::Instant;

use graviola::aead::ChaCha20Poly1305;
use graviola::hashing::Sha384;
use graviola::key_agreement::p384;
use graviola::signing::ecdsa::{P384, SigningKey, VerifyingKey};

fn time(name: &str, iters: u32, mut f: impl FnMut()) {
    for _ in 0..iters / 10 + 1 {
        f();
    }
    let mut best = f64::MAX;
    let mut samples = Vec::new();
    for _ in 0..7 {
        let start = Instant::now();
        for _ in 0..iters {
            f();
        }
        let ns = start.elapsed().as_nanos() as f64 / iters as f64;
        samples.push(ns);
        best = best.min(ns);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("API_BENCH name={name} median_ns={:.1} best_ns={best:.1}", samples[3]);
}

fn main() {
    let peer = p384::PrivateKey::new_random().unwrap().public_key_uncompressed();
    time("p384-keygen", 200, || {
        let k = p384::PrivateKey::new_random().unwrap();
        black_box(k.public_key_uncompressed());
    });
    time("p384-ephemeral-ecdh", 200, || {
        let k = p384::PrivateKey::new_random().unwrap();
        black_box(k.public_key_uncompressed());
        let p = p384::PublicKey::from_x962_uncompressed(&peer).unwrap();
        black_box(k.diffie_hellman(&p).unwrap().0);
    });
    let sk = SigningKey::<P384>::generate().unwrap();
    let mut pubkey = [0u8; 97];
    pubkey.copy_from_slice(&sk.private_key.public_key_uncompressed());
    let msg = [0x5au8; 256];
    let mut sig = [0u8; 96];
    let sig = sk.sign::<Sha384>(&[&msg], &mut sig).unwrap().to_vec();
    time("p384-ecdsa-sign", 200, || {
        let mut out = [0u8; 96];
        black_box(sk.sign::<Sha384>(&[&msg], &mut out).unwrap().len());
    });
    let vk = VerifyingKey::<P384>::from_x962_uncompressed(&pubkey).unwrap();
    time("p384-ecdsa-verify", 200, || {
        vk.verify::<Sha384>(&[&msg], &sig).unwrap();
    });
    time("p384-ecdsa-parse+verify", 200, || {
        let vk = VerifyingKey::<P384>::from_x962_uncompressed(&pubkey).unwrap();
        vk.verify::<Sha384>(&[&msg], &sig).unwrap();
    });
    let aead = ChaCha20Poly1305::new([7u8; 32]);
    for len in [64usize, 1024, 16384] {
        let mut buf = vec![0x11u8; len];
        let iters = (2_000_000 / (len as u32 + 256)).max(50);
        time(&format!("chacha20poly1305-seal/{len}"), iters, || {
            let mut tag = [0u8; 16];
            aead.encrypt(&[1u8; 12], b"aad", &mut buf, &mut tag);
            black_box(tag);
        });
        let mut tag = [0u8; 16];
        let plain = vec![0x22u8; len];
        let mut ct = plain.clone();
        aead.encrypt(&[2u8; 12], b"aad", &mut ct, &mut tag);
        time(&format!("chacha20poly1305-open/{len}"), iters, || {
            let mut b = ct.clone();
            aead.decrypt(&[2u8; 12], b"aad", &mut b, &tag).unwrap();
            black_box(b);
        });
    }
}
