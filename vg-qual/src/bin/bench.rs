//! Interleaved micro-benchmarks: verified-garbage vs Graviola on the
//! overlapping primitives, in the style of graviola-bench (black_box,
//! fixed-size inputs, throughput where meaningful).
//!
//! Providers alternate order every round (VG first in even rounds, Graviola
//! first in odd rounds) so that host drift affects both.  `/proc/loadavg` is
//! recorded for every round and the run is labelled busy when load1 > 8.

use std::hint::black_box;
use std::time::Instant;

use graviola::hashing::{Hash as _, Sha256 as GSha256, Sha384 as GSha384};
use graviola::signing::ecdsa::{P256 as GP256, P384 as GP384, SigningKey as GSigningKey, VerifyingKey as GVerifyingKey};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use verified_garbage as vg;

type Op = Box<dyn FnMut()>;

struct Bench {
    name: &'static str,
    bytes: u64,
    iters: u64,
    vg: Op,
    grav: Op,
}

const MSG: &[u8] = b"verified-garbage qualification benchmark message";
const P256_SCALAR_A: [u8; 32] = [0x11; 32];
const P256_SCALAR_B: [u8; 32] = [0x22; 32];
const P384_SCALAR_A: [u8; 48] = [0x33; 48];
const P384_SCALAR_B: [u8; 48] = [0x44; 48];
const X25519_A: [u8; 32] = [0x53; 32];
const X25519_B: [u8; 32] = [0x2a; 32];
const ED25519_SEED: [u8; 32] = [0x42; 32];

fn scaled(base: u64) -> u64 {
    let scale: f64 = std::env::var("VG_QUAL_BENCH_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1.0);
    ((base as f64 * scale).ceil() as u64).max(1)
}

fn loadavg() -> (f64, f64, f64) {
    let text = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut it = text.split_whitespace();
    let p = |i: &mut dyn Iterator<Item = &str>| -> f64 {
        i.next().and_then(|s| s.parse().ok()).unwrap_or(0.0)
    };
    (p(&mut it), p(&mut it), p(&mut it))
}

fn median(xs: &mut [f64]) -> f64 {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = xs.len();
    if n % 2 == 1 {
        xs[n / 2]
    } else {
        (xs[n / 2 - 1] + xs[n / 2]) / 2.0
    }
}

fn time_op(f: &mut dyn FnMut(), iters: u64) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let ns = start.elapsed().as_nanos() as f64;
    ns / iters as f64
}

fn sha256_bench() -> Bench {
    const N: usize = 64 * 1024;
    let data = vec![0xa5u8; N];
    let vg_data = data.clone();
    let grav_data = data;
    Bench {
        name: "sha256/64KiB",
        bytes: N as u64,
        iters: scaled(500),
        vg: Box::new(move || {
            black_box(vg::hashes::sha256::Sha256::digest(&vg_data));
        }),
        grav: Box::new(move || {
            black_box(GSha256::hash(&grav_data));
        }),
    }
}

fn sha384_bench() -> Bench {
    const N: usize = 64 * 1024;
    let data = vec![0x5au8; N];
    let vg_data = data.clone();
    let grav_data = data;
    Bench {
        name: "sha384/64KiB",
        bytes: N as u64,
        iters: scaled(400),
        vg: Box::new(move || {
            black_box(vg::hashes::sha384::Sha384::digest(&vg_data));
        }),
        grav: Box::new(move || {
            black_box(GSha384::hash(&grav_data));
        }),
    }
}

fn hmac_sha256_bench() -> Bench {
    const N: usize = 8 * 1024;
    let key = [0x01u8; 32];
    let data = vec![0x77u8; N];
    let vg_data = data.clone();
    let grav_data = data;
    Bench {
        name: "hmac-sha256/8KiB",
        bytes: N as u64,
        iters: scaled(2000),
        vg: Box::new(move || {
            let mut h = vg::hmac::Hmac::<vg::hashes::sha256::Sha256>::new(&key);
            h.update(&vg_data);
            black_box(h.finalize());
        }),
        grav: Box::new(move || {
            let mut h = graviola::hashing::hmac::Hmac::<GSha256>::new(key);
            h.update(&grav_data);
            black_box(h.finish());
        }),
    }
}

fn hmac_sha384_bench() -> Bench {
    const N: usize = 8 * 1024;
    let key = [0x02u8; 32];
    let data = vec![0x88u8; N];
    let vg_data = data.clone();
    let grav_data = data;
    Bench {
        name: "hmac-sha384/8KiB",
        bytes: N as u64,
        iters: scaled(1800),
        vg: Box::new(move || {
            let mut h = vg::hmac::Hmac::<vg::hashes::sha384::Sha384>::new(&key);
            h.update(&vg_data);
            black_box(h.finalize());
        }),
        grav: Box::new(move || {
            let mut h = graviola::hashing::hmac::Hmac::<GSha384>::new(key);
            h.update(&grav_data);
            black_box(h.finish());
        }),
    }
}

fn aes_gcm_bench(bits: usize) -> Bench {
    const N: usize = 8 * 1024;
    let key = [0x3cu8; 32];
    let nonce = [0x96u8; 12];
    let aad = [0xaau8; 32];
    let plain = vec![0x42u8; N];
    let vg_key = &key[..bits / 8];
    let vg_cipher = vg::aead::aes_gcm::AesGcm::new(vg_key).unwrap();
    let grav_cipher = graviola::aead::AesGcm::new(vg_key);
    let mut vg_buf = plain.clone();
    let mut grav_buf = plain;
    Bench {
        name: if bits == 128 {
            "aes128-gcm-seal/8KiB"
        } else {
            "aes256-gcm-seal/8KiB"
        },
        bytes: N as u64,
        iters: scaled(5000),
        vg: Box::new(move || {
            let tag = vg_cipher
                .encrypt_in_place(&nonce, &aad, &mut vg_buf)
                .unwrap();
            black_box(tag);
        }),
        grav: Box::new(move || {
            let mut tag = [0u8; 16];
            grav_cipher.encrypt(&nonce, &aad, &mut grav_buf, &mut tag);
            black_box(tag);
        }),
    }
}

fn chacha20poly1305_bench() -> Bench {
    const N: usize = 8 * 1024;
    let key = [0x7eu8; 32];
    let nonce = [0x12u8; 12];
    let aad = [0xbcu8; 32];
    let plain = vec![0x24u8; N];
    let vg_cipher = vg::aead::chacha20poly1305::ChaCha20Poly1305::new(&key);
    let grav_cipher = graviola::aead::ChaCha20Poly1305::new(key);
    let mut vg_buf = plain.clone();
    let mut grav_buf = plain;
    Bench {
        name: "chacha20poly1305-seal/8KiB",
        bytes: N as u64,
        iters: scaled(5000),
        vg: Box::new(move || {
            let tag = vg_cipher
                .encrypt_in_place(&nonce, &aad, &mut vg_buf)
                .unwrap();
            black_box(tag);
        }),
        grav: Box::new(move || {
            let mut tag = [0u8; 16];
            grav_cipher.encrypt(&nonce, &aad, &mut grav_buf, &mut tag);
            black_box(tag);
        }),
    }
}

fn x25519_bench() -> Bench {
    let vg_a = vg::x25519::PrivateKey::from_bytes(&X25519_A);
    let vg_b_pub_bytes = *vg::x25519::PrivateKey::from_bytes(&X25519_B)
        .public_key()
        .as_bytes();
    let vg_peer = vg::x25519::PublicKey::from_bytes(&vg_b_pub_bytes);

    let grav_a = graviola::key_agreement::x25519::StaticPrivateKey::from_array(&X25519_A);
    let grav_peer = graviola::key_agreement::x25519::PublicKey::from_array(&vg_b_pub_bytes);
    assert_eq!(
        vg_a.exchange(&vg_peer).unwrap(),
        grav_a.diffie_hellman(&grav_peer).unwrap().as_bytes()
    );
    Bench {
        name: "x25519-ecdh",
        bytes: 0,
        iters: scaled(300),
        vg: Box::new(move || {
            black_box(vg_a.exchange(&vg_peer).unwrap());
        }),
        grav: Box::new(move || {
            black_box(grav_a.diffie_hellman(&grav_peer).unwrap().as_bytes());
        }),
    }
}

fn p256_ecdh_bench() -> Bench {
    let vg_a = vg::ec::PrivateKey::<vg::ec::P256>::from_bytes(&P256_SCALAR_A);
    let vg_b_pub = *vg::ec::PrivateKey::<vg::ec::P256>::from_bytes(&P256_SCALAR_B)
        .public_key()
        .unwrap()
        .as_bytes();
    let vg_peer = vg::ec::PublicKey::<vg::ec::P256>::from_bytes(&vg_b_pub);

    let grav_a = graviola::key_agreement::p256::StaticPrivateKey::from_bytes(&P256_SCALAR_A).unwrap();
    let grav_peer = graviola::key_agreement::p256::PublicKey::from_x962_uncompressed(&vg_b_pub).unwrap();
    assert_eq!(
        vg_a.exchange(&vg_peer).unwrap().as_slice(),
        &grav_a.diffie_hellman(&grav_peer).unwrap().0
    );
    Bench {
        name: "p256-ecdh",
        bytes: 0,
        iters: scaled(250),
        vg: Box::new(move || {
            black_box(vg_a.exchange(&vg_peer).unwrap());
        }),
        grav: Box::new(move || {
            black_box(grav_a.diffie_hellman(&grav_peer).unwrap().0);
        }),
    }
}

fn p384_ecdh_bench() -> Bench {
    let vg_a = vg::ec::PrivateKey::<vg::ec::P384>::from_bytes(&P384_SCALAR_A);
    let vg_b_pub = *vg::ec::PrivateKey::<vg::ec::P384>::from_bytes(&P384_SCALAR_B)
        .public_key()
        .unwrap()
        .as_bytes();
    let vg_peer = vg::ec::PublicKey::<vg::ec::P384>::from_bytes(&vg_b_pub);

    let grav_a = graviola::key_agreement::p384::StaticPrivateKey::from_bytes(&P384_SCALAR_A).unwrap();
    let grav_peer = graviola::key_agreement::p384::PublicKey::from_x962_uncompressed(&vg_b_pub).unwrap();
    assert_eq!(
        vg_a.exchange(&vg_peer).unwrap().as_slice(),
        &grav_a.diffie_hellman(&grav_peer).unwrap().0
    );
    Bench {
        name: "p384-ecdh",
        bytes: 0,
        iters: scaled(120),
        vg: Box::new(move || {
            black_box(vg_a.exchange(&vg_peer).unwrap());
        }),
        grav: Box::new(move || {
            black_box(grav_a.diffie_hellman(&grav_peer).unwrap().0);
        }),
    }
}

fn p256_ecdsa_benches() -> [Bench; 2] {
    use vg::ec::{P256, PrivateKey as VgPriv, PublicKey as VgPub};

    let vg_sk = VgPriv::<P256>::from_bytes(&P256_SCALAR_A);
    let vg_pub_bytes = *vg_sk.public_key().unwrap().as_bytes();
    let vg_pk = VgPub::<P256>::from_bytes(&vg_pub_bytes);

    let grav_static =
        graviola::key_agreement::p256::StaticPrivateKey::from_bytes(&P256_SCALAR_A).unwrap();
    assert_eq!(grav_static.public_key_uncompressed(), vg_pub_bytes);
    let grav_sk = GSigningKey::<GP256> {
        private_key: grav_static,
    };
    let grav_pk = GVerifyingKey::<GP256>::from_x962_uncompressed(&vg_pub_bytes).unwrap();

    let sig = vg_sk.sign::<vg::hashes::sha256::Sha256>(MSG).unwrap();
    grav_pk.verify::<GSha256>(&[MSG], &sig).unwrap();
    let mut grav_sig = [0u8; 64];
    let glen = grav_sk.sign::<GSha256>(&[MSG], &mut grav_sig).unwrap().len();
    assert_eq!(glen, 64);
    vg_pk.verify::<vg::hashes::sha256::Sha256>(MSG, &grav_sig).unwrap();

    let vg_verify = Bench {
        name: "p256-ecdsa-verify",
        bytes: 0,
        iters: scaled(150),
        vg: Box::new(move || {
            vg_pk.verify::<vg::hashes::sha256::Sha256>(MSG, &sig).unwrap();
            black_box(());
        }),
        grav: Box::new(move || {
            grav_pk.verify::<GSha256>(&[MSG], &sig).unwrap();
            black_box(());
        }),
    };
    let vg_sign = Bench {
        name: "p256-ecdsa-sign",
        bytes: 0,
        iters: scaled(150),
        vg: Box::new(move || {
            black_box(vg_sk.sign::<vg::hashes::sha256::Sha256>(MSG).unwrap());
        }),
        grav: Box::new(move || {
            let mut out = [0u8; 64];
            let len = grav_sk.sign::<GSha256>(&[MSG], &mut out).unwrap().len();
            black_box(&mut out[..len]);
        }),
    };
    [vg_verify, vg_sign]
}

fn p384_ecdsa_benches() -> [Bench; 2] {
    use vg::ec::{P384, PrivateKey as VgPriv, PublicKey as VgPub};

    let vg_sk = VgPriv::<P384>::from_bytes(&P384_SCALAR_A);
    let vg_pub_bytes = *vg_sk.public_key().unwrap().as_bytes();
    let vg_pk = VgPub::<P384>::from_bytes(&vg_pub_bytes);

    let grav_static =
        graviola::key_agreement::p384::StaticPrivateKey::from_bytes(&P384_SCALAR_A).unwrap();
    assert_eq!(grav_static.public_key_uncompressed(), vg_pub_bytes);
    let grav_sk = GSigningKey::<GP384> {
        private_key: grav_static,
    };
    let grav_pk = GVerifyingKey::<GP384>::from_x962_uncompressed(&vg_pub_bytes).unwrap();

    let sig = vg_sk.sign::<vg::hashes::sha384::Sha384>(MSG).unwrap();
    grav_pk.verify::<GSha384>(&[MSG], &sig).unwrap();
    let mut grav_sig = [0u8; 96];
    let glen = grav_sk.sign::<GSha384>(&[MSG], &mut grav_sig).unwrap().len();
    assert_eq!(glen, 96);
    vg_pk.verify::<vg::hashes::sha384::Sha384>(MSG, &grav_sig).unwrap();

    let vg_verify = Bench {
        name: "p384-ecdsa-verify",
        bytes: 0,
        iters: scaled(80),
        vg: Box::new(move || {
            vg_pk.verify::<vg::hashes::sha384::Sha384>(MSG, &sig).unwrap();
            black_box(());
        }),
        grav: Box::new(move || {
            grav_pk.verify::<GSha384>(&[MSG], &sig).unwrap();
            black_box(());
        }),
    };
    let vg_sign = Bench {
        name: "p384-ecdsa-sign",
        bytes: 0,
        iters: scaled(80),
        vg: Box::new(move || {
            black_box(vg_sk.sign::<vg::hashes::sha384::Sha384>(MSG).unwrap());
        }),
        grav: Box::new(move || {
            let mut out = [0u8; 96];
            let len = grav_sk.sign::<GSha384>(&[MSG], &mut out).unwrap().len();
            black_box(&mut out[..len]);
        }),
    };
    [vg_verify, vg_sign]
}

fn ed25519_benches() -> [Bench; 2] {
    use graviola::signing::eddsa::{Ed25519SigningKey, Ed25519VerifyingKey};

    let vg_sk = vg::ed25519::SigningKey::from_seed(&ED25519_SEED);
    let vg_vk = *vg_sk.verifying_key();
    let pub_bytes = *vg_vk.as_bytes();

    // PKCS#8 v1 OneAsymmetricKey wrapping the RFC 8410 CurvePrivateKey.
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    pkcs8.extend_from_slice(&ED25519_SEED);
    let grav_sk = Ed25519SigningKey::from_pkcs8_der(&pkcs8).unwrap();
    assert_eq!(grav_sk.public_key().as_bytes(), pub_bytes);
    let grav_vk = Ed25519VerifyingKey::from_bytes(&pub_bytes).unwrap();

    let sig = vg_sk.sign(MSG);
    assert_eq!(sig, grav_sk.sign(MSG));
    grav_vk.verify(&sig, MSG).unwrap();
    vg_vk.verify(MSG, &sig).unwrap();

    let vg_verify = Bench {
        name: "ed25519-verify",
        bytes: 0,
        iters: scaled(200),
        vg: Box::new(move || {
            vg_vk.verify(MSG, &sig).unwrap();
            black_box(());
        }),
        grav: Box::new(move || {
            grav_vk.verify(&sig, MSG).unwrap();
            black_box(());
        }),
    };
    let vg_sign = Bench {
        name: "ed25519-sign",
        bytes: 0,
        iters: scaled(400),
        vg: Box::new(move || {
            black_box(vg_sk.sign(MSG));
        }),
        grav: Box::new(move || {
            black_box(grav_sk.sign(MSG));
        }),
    };
    [vg_verify, vg_sign]
}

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
        v
    };
    let end = pos.checked_add(len)?;
    let data = b.get(*pos..end)?;
    *pos = end;
    Some((tag, data))
}

fn pkcs8_octets(der: &[u8]) -> Vec<u8> {
    let mut pos = 0;
    let (tag, seq) = tlv(der, &mut pos).unwrap();
    assert_eq!(tag, 0x30);
    assert_eq!(pos, der.len());
    let mut p = 0;
    let (tag, _ver) = tlv(seq, &mut p).unwrap();
    assert_eq!(tag, 0x02);
    let (tag, _alg) = tlv(seq, &mut p).unwrap();
    assert_eq!(tag, 0x30);
    let (tag, inner) = tlv(seq, &mut p).unwrap();
    assert_eq!(tag, 0x04);
    inner.to_vec()
}

fn trim_zero(v: &[u8]) -> Vec<u8> {
    let first = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    v[first..].to_vec()
}

/// Parse PKCS#1 RSAPrivateKey into [n, e, d, p, q, dP, dQ, qInv].
fn rsa_components(pkcs1: &[u8]) -> [Vec<u8>; 8] {
    let mut pos = 0;
    let (tag, seq) = tlv(pkcs1, &mut pos).unwrap();
    assert_eq!(tag, 0x30);
    let mut p = 0;
    let (tag, _ver) = tlv(seq, &mut p).unwrap();
    assert_eq!(tag, 0x02);
    let mut out: [Vec<u8>; 8] = std::array::from_fn(|_| Vec::new());
    for slot in &mut out {
        let (tag, v) = tlv(seq, &mut p).unwrap();
        assert_eq!(tag, 0x02);
        *slot = trim_zero(v);
    }
    out
}

fn rsa_benches() -> [Bench; 3] {
    use vg::rsa::{BigUint, pkcs1_sig, pss};

    let path = format!("{}/certs/rsa-2048/end.key", env!("CARGO_MANIFEST_DIR"));
    let pem = std::fs::read(&path).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&pem).unwrap();
    let pkcs8 = match &key {
        PrivateKeyDer::Pkcs8(d) => d.secret_pkcs8_der().to_vec(),
        _ => panic!("expected PKCS#8 RSA key"),
    };
    let pkcs1 = pkcs8_octets(&pkcs8);
    let [n, e, d, p, q, dp, dq, qinv] = rsa_components(&pkcs1);
    let vg_sk = vg::rsa::PrivateKey::from_crt(
        BigUint::from_be_bytes(&n),
        BigUint::from_be_bytes(&e),
        BigUint::from_be_bytes(&d),
        BigUint::from_be_bytes(&p),
        BigUint::from_be_bytes(&q),
        BigUint::from_be_bytes(&dp),
        BigUint::from_be_bytes(&dq),
        BigUint::from_be_bytes(&qinv),
    )
    .unwrap();
    let vg_pk = vg::rsa::PublicKey::new(
        BigUint::from_be_bytes(&n),
        BigUint::from_be_bytes(&e),
    )
    .unwrap();

    let grav_sk = graviola::signing::rsa::SigningKey::from_pkcs8_der(&pkcs8).unwrap();
    let grav_pk = grav_sk.public_key();
    assert_eq!(vg_sk.modulus_len(), 256);
    assert_eq!(grav_sk.modulus_len_bytes(), 256);

    // PKCS#1 v1.5 SHA-256 signature round-trip across providers.
    let vg_sig = {
        let digest = vg::hashes::sha256::Sha256::digest(MSG);
        vg_sk
            .sign_pkcs1v15(&digest, pkcs1_sig::Hash::Sha256)
            .unwrap()
    };
    let mut grav_sig = [0u8; 256];
    let grav_sig_len = grav_sk
        .sign_pkcs1_sha256(&mut grav_sig, MSG)
        .unwrap()
        .len();
    assert_eq!(grav_sig_len, 256);
    assert_eq!(vg_sig, grav_sig);
    vg_pk
        .verify_pkcs1v15(&vg_sig, &vg::hashes::sha256::Sha256::digest(MSG), pkcs1_sig::Hash::Sha256)
        .unwrap();
    grav_pk.verify_pkcs1_sha256(&vg_sig, MSG).unwrap();

    // RSA-PSS SHA-256 signature produced by Graviola, verified by both.
    let mut pss_sig = [0u8; 256];
    assert_eq!(
        grav_sk
            .sign_pss_sha256(&mut pss_sig, MSG)
            .unwrap()
            .len(),
        256
    );
    vg_pk
        .verify_pss(
            &pss_sig,
            &vg::hashes::sha256::Sha256::digest(MSG),
            pss::Hash::Sha256,
            pss::Hash::Sha256,
            pss::SaltLength::Len(32),
        )
        .unwrap();
    grav_pk.verify_pss_sha256(&pss_sig, MSG).unwrap();

    let vg_pk1 = vg::rsa::PublicKey::new(
        BigUint::from_be_bytes(&n),
        BigUint::from_be_bytes(&e),
    )
    .unwrap();
    let vg_pk2 = vg::rsa::PublicKey::new(
        BigUint::from_be_bytes(&n),
        BigUint::from_be_bytes(&e),
    )
    .unwrap();
    let grav_pk1 = grav_sk.public_key();
    let grav_pk2 = grav_sk.public_key();
    let vg_sig_vg = vg_sig.clone();
    let vg_sig_grav = vg_sig;
    let verify_pkcs1 = Bench {
        name: "rsa2048-pkcs1-sha256-verify",
        bytes: 0,
        iters: scaled(250),
        vg: Box::new(move || {
            let digest = vg::hashes::sha256::Sha256::digest(MSG);
            black_box(
                vg_pk1
                    .verify_pkcs1v15(&vg_sig_vg, &digest, pkcs1_sig::Hash::Sha256)
                    .is_ok(),
            );
        }),
        grav: Box::new(move || {
            black_box(grav_pk1.verify_pkcs1_sha256(&vg_sig_grav, MSG).is_ok());
        }),
    };
    let verify_pss = Bench {
        name: "rsa2048-pss-sha256-verify",
        bytes: 0,
        iters: scaled(250),
        vg: Box::new(move || {
            let digest = vg::hashes::sha256::Sha256::digest(MSG);
            black_box(
                vg_pk2
                    .verify_pss(
                        &pss_sig,
                        &digest,
                        pss::Hash::Sha256,
                        pss::Hash::Sha256,
                        pss::SaltLength::Len(32),
                    )
                    .is_ok(),
            );
        }),
        grav: Box::new(move || {
            black_box(grav_pk2.verify_pss_sha256(&pss_sig, MSG).is_ok());
        }),
    };
    let sign_pkcs1 = Bench {
        name: "rsa2048-pkcs1-sha256-sign",
        bytes: 0,
        iters: scaled(10),
        vg: Box::new(move || {
            let digest = vg::hashes::sha256::Sha256::digest(MSG);
            black_box(
                vg_sk
                    .sign_pkcs1v15(&digest, pkcs1_sig::Hash::Sha256)
                    .unwrap(),
            );
        }),
        grav: Box::new(move || {
            let mut out = [0u8; 256];
            let len = grav_sk.sign_pkcs1_sha256(&mut out, MSG).unwrap().len();
            black_box(&mut out[..len]);
        }),
    };
    [verify_pkcs1, verify_pss, sign_pkcs1]
}

fn main() {
    let rounds: usize = std::env::var("VG_QUAL_BENCH_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5)
        .max(1);

    let mut benches: Vec<Bench> = Vec::new();
    benches.push(sha256_bench());
    benches.push(sha384_bench());
    benches.push(hmac_sha256_bench());
    benches.push(hmac_sha384_bench());
    benches.push(aes_gcm_bench(128));
    benches.push(aes_gcm_bench(256));
    benches.push(chacha20poly1305_bench());
    benches.push(x25519_bench());
    benches.push(p256_ecdh_bench());
    benches.push(p384_ecdh_bench());
    benches.extend(p256_ecdsa_benches());
    benches.extend(p384_ecdsa_benches());
    benches.extend(ed25519_benches());
    benches.extend(rsa_benches());

    let (l1, l5, l15) = loadavg();
    println!(
        "BENCH_CONFIG arch={} os={} rounds={} vg_cpu_features_env={:?} vg_cpu_env_feature={} loadavg_start={:.2}/{:.2}/{:.2}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        rounds,
        std::env::var("VG_CPU_FEATURES").ok(),
        cfg!(feature = "vg-cpu-env"),
        l1,
        l5,
        l15
    );

    // Warm up lazy dispatch/CPU detection and any first-use state.
    for b in &mut benches {
        (b.vg)();
        (b.grav)();
    }

    let mut vg_ns: Vec<Vec<f64>> = vec![Vec::new(); benches.len()];
    let mut grav_ns: Vec<Vec<f64>> = vec![Vec::new(); benches.len()];
    let mut max_load1 = 0.0f64;

    for round in 0..rounds {
        let (start1, start5, start15) = loadavg();
        let mut round_max = start1;
        for (i, b) in benches.iter_mut().enumerate() {
            let (v, g, order) = if round % 2 == 0 {
                let v = time_op(&mut *b.vg, b.iters);
                let g = time_op(&mut *b.grav, b.iters);
                (v, g, "vg,grav")
            } else {
                let g = time_op(&mut *b.grav, b.iters);
                let v = time_op(&mut *b.vg, b.iters);
                (v, g, "grav,vg")
            };
            vg_ns[i].push(v);
            grav_ns[i].push(g);
            let (end1, _, _) = loadavg();
            round_max = round_max.max(end1);
            println!(
                "BENCH_ROUND round={round} load1_start={start1:.2} load1_end={end1:.2} busy_host={} order={order} bench={} vg_ns={v:.3} grav_ns={g:.3}",
                end1 > 8.0 || start1 > 8.0,
                b.name
            );
        }
        let (end1, end5, end15) = loadavg();
        println!(
            "BENCH_ROUND_END round={round} load1={end1:.2} load5={end5:.2} load15={end15:.2} round_load1_max={round_max:.2} busy_host={}",
            end1 > 8.0 || start1 > 8.0 || round_max > 8.0
        );
        max_load1 = max_load1.max(start1).max(end1).max(round_max);
        println!(
            "BENCH_ROUND_START round={round} load1={start1:.2} load5={start5:.2} load15={start15:.2}"
        );
    }

    for (i, b) in benches.iter().enumerate() {
        let mut vs = vg_ns[i].clone();
        let mut gs = grav_ns[i].clone();
        let v = median(&mut vs);
        let g = median(&mut gs);
        if b.bytes > 0 {
            let mib = b.bytes as f64 * 1e9 / (1024.0 * 1024.0);
            println!(
                "BENCH_SUMMARY name={} bytes={} iters={} rounds={} busy_host={} load1_max={:.2} vg_ns={:.3} grav_ns={:.3} ratio_vg_over_grav={:.3} vg_MiB_s={:.1} grav_MiB_s={:.1}",
                b.name,
                b.bytes,
                b.iters,
                rounds,
                max_load1 > 8.0,
                max_load1,
                v,
                g,
                v / g,
                mib / v,
                mib / g
            );
        } else {
            println!(
                "BENCH_SUMMARY name={} bytes=0 iters={} rounds={} busy_host={} load1_max={:.2} vg_ns={:.3} grav_ns={:.3} ratio_vg_over_grav={:.3} vg_ops_s={:.0} grav_ops_s={:.0}",
                b.name,
                b.iters,
                rounds,
                max_load1 > 8.0,
                max_load1,
                v,
                g,
                v / g,
                1e9 / v,
                1e9 / g
            );
        }
    }
    let (end1, end5, end15) = loadavg();
    println!(
        "BENCH_HOST load1={end1:.2} load5={end5:.2} load15={end15:.2} max_load1={max_load1:.2} busy_host={}",
        max_load1 > 8.0
    );
}
