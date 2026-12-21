// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! A consumer-shaped binary that reaches every primitive the verified-garbage
//! feature moves: P-384 key generation and ECDH, and ChaCha20-Poly1305.

use graviola::aead::ChaCha20Poly1305;
use graviola::key_agreement::p384::{PrivateKey, PublicKey};

fn main() {
    let a = PrivateKey::new_random().expect("p384 key");
    let b = PrivateKey::new_random().expect("p384 key");
    let a_pub = PublicKey::from_x962_uncompressed(&a.public_key_uncompressed()).expect("a public key");
    let b_pub = PublicKey::from_x962_uncompressed(&b.public_key_uncompressed()).expect("b public key");
    let ab = a.diffie_hellman(&b_pub).expect("a to b");
    let ba = b.diffie_hellman(&a_pub).expect("b to a");
    assert_eq!(ab.0, ba.0, "p384 ecdh disagrees");

    let mut key = [0u8; 32];
    key.copy_from_slice(&ab.0[..32]);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = [7u8; 12];
    let mut buf = *b"verified garbage consumer";
    let mut tag = [0u8; 16];
    cipher.encrypt(&nonce, b"aad", &mut buf, &mut tag);
    cipher.decrypt(&nonce, b"aad", &mut buf, &tag).expect("chacha20poly1305 round trip");
    assert_eq!(&buf, b"verified garbage consumer");
    #[cfg(feature = "sha384-control")]
    println!("sha384 {:02x?}", verified_garbage::hashes::sha384::Sha384::digest(&buf));
    println!("vg-consumer ok verified-garbage-active={}", graviola::util::verified_garbage_active());
}
