// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! The verified-garbage primitives that `p384` and `chacha20poly1305` run
//! when the `verified-garbage` feature is enabled.
//!
//! Each function is a safe call of verified-garbage's public API; the
//! verified assembly is reached only through it.

use verified_garbage::aead::chacha20poly1305::ChaCha20Poly1305;
use verified_garbage::ec::{P384, PrivateKey, PublicKey};
use verified_garbage::hashes::sha384::Sha384;

/// `Q = dG` in X9.62 uncompressed encoding, or `None` if `d` is not in
/// `[1, n - 1]`.
pub(crate) fn p384_public_key(d: &[u8; 48]) -> Option<[u8; 97]> {
    PrivateKey::<P384>::from_bytes(d)
        .public_key()
        .ok()
        .map(|q| *q.as_bytes())
}

/// The x coordinate of `d * peer`, or `None` if `d` is not in `[1, n - 1]`
/// or `peer` is not a valid uncompressed public key.
pub(crate) fn p384_diffie_hellman(d: &[u8; 48], peer: &[u8; 97]) -> Option<[u8; 48]> {
    PrivateKey::<P384>::from_bytes(d)
        .exchange(&PublicKey::from_bytes(peer))
        .ok()
}

/// Whether `r || s` verifies for the integer `e` (already derived from the
/// message hash and below `n`) with the uncompressed public key `q`.
///
/// verified-garbage takes the leftmost 384 bits of a hash as `e`; a 48-byte
/// `e` is used whole, so this is exactly FIPS 186-5 6.4.2 steps 4 to 8.
pub(crate) fn p384_ecdsa_verify(q: &[u8; 97], e: &[u8; 48], signature: &[u8; 96]) -> bool {
    PublicKey::<P384>::from_bytes(q)
        .verify_prehashed::<Sha384>(e, signature)
        .is_ok()
}

/// RFC 8439 ChaCha20-Poly1305 sealing in place, returning the tag.
pub(crate) fn chacha20poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    ChaCha20Poly1305::new(key)
        .encrypt_in_place(nonce, aad, data)
        .expect("ChaCha20-Poly1305 message longer than RFC 8439 allows")
}

/// RFC 8439 ChaCha20-Poly1305 opening in place. On failure `data` is zeroed.
pub(crate) fn chacha20poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    match ChaCha20Poly1305::new(key).decrypt_in_place(nonce, aad, data, tag) {
        Ok(()) => true,
        Err(_) => {
            data.fill(0x00);
            false
        }
    }
}
