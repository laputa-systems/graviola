// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! The verified-garbage primitives that `p384` and `chacha20poly1305` run
//! when the `verified-garbage` feature is enabled.
//!
//! Each function is a safe call of verified-garbage's public API; the
//! verified assembly is reached only through it, and only inside [`call`].

use verified_garbage::aead::chacha20poly1305::ChaCha20Poly1305;
use verified_garbage::ec::{P384, PrivateKey, PublicKey};
use verified_garbage::hashes::sha384::Sha384;

/// Whether Graviola runs verified-garbage for the primitives that move to it,
/// and not its own code.
///
/// `VG_CPU_FEATURES` makes verified-garbage drop CPU features from its
/// dispatch so that tests run each implementation on one machine. It does
/// that only where `cpu-features-env` is enabled, and that is a test control:
/// Cargo unifies features across a workspace, so a sibling crate or a
/// resolver 1 build can turn it on in a production binary, and Graviola
/// cannot see it from here. A process that sets the variable therefore runs
/// Graviola's own code, which no environment variable steers in a release
/// build (`GRAVIOLA_CPU_DISABLE_*` is a debug-assertions control). Unit tests
/// run verified-garbage regardless, to test its forced dispatch.
pub(crate) fn enabled() -> bool {
    #[cfg(test)]
    return true;
    #[cfg(not(test))]
    {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| std::env::var_os("VG_CPU_FEATURES").is_none())
    }
}

/// Runs `f`, a call of verified-garbage, in the CPU state its dispatchers
/// require, leaving the caller's state as it was: on x86-64, MXCSR's control
/// bits at their default and its status flags untouched (see
/// [`crate::low::with_default_mxcsr`]). On AArch64 verified-garbage requires
/// no such state: it turns PSTATE.DIT on for secret work and back off itself,
/// where it detects FEAT_DIT, which it asks the operating system only with
/// its `std` feature.
fn call<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(target_arch = "x86_64")]
    return crate::low::with_default_mxcsr(f);
    #[cfg(not(target_arch = "x86_64"))]
    f()
}

/// `Q = dG` in X9.62 uncompressed encoding, or `None` if `d` is not in
/// `[1, n - 1]`.
pub(crate) fn p384_public_key(d: &[u8; 48]) -> Option<[u8; 97]> {
    call(|| PrivateKey::<P384>::from_bytes(d).public_key().ok().map(|q| *q.as_bytes()))
}

/// The x coordinate of `d * peer`, or `None` if `d` is not in `[1, n - 1]`
/// or `peer` is not a valid uncompressed public key.
pub(crate) fn p384_diffie_hellman(d: &[u8; 48], peer: &[u8; 97]) -> Option<[u8; 48]> {
    call(|| PrivateKey::<P384>::from_bytes(d).exchange(&PublicKey::from_bytes(peer)).ok())
}

/// Whether `r || s` verifies for the integer `e` (already derived from the
/// message hash and below `n`) with the uncompressed public key `q`.
///
/// verified-garbage takes the leftmost 384 bits of a hash as `e`; a 48-byte
/// `e` is used whole, so this is exactly FIPS 186-5 6.4.2 steps 4 to 8.
pub(crate) fn p384_ecdsa_verify(q: &[u8; 97], e: &[u8; 48], signature: &[u8; 96]) -> bool {
    call(|| PublicKey::<P384>::from_bytes(q).verify_prehashed::<Sha384>(e, signature).is_ok())
}

/// RFC 8439 ChaCha20-Poly1305 sealing in place, returning the tag.
pub(crate) fn chacha20poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    call(|| ChaCha20Poly1305::new(key).encrypt_in_place(nonce, aad, data))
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
    // Whether the tag verified is the output of decryption: public.
    let opened = crate::low::ct::into_public(call(|| {
        ChaCha20Poly1305::new(key).decrypt_in_place(nonce, aad, data, tag)
    }));
    match opened {
        Ok(()) => true,
        Err(_) => {
            data.fill(0x00);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn detects_dit_at_run_time() {
        assert_eq!(
            verified_garbage_cpu::detect::dit().is_some(),
            std::arch::is_aarch64_feature_detected!("dit")
        );
    }
}
