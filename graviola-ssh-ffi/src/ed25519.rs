// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use graviola::signing::eddsa::{Ed25519SigningKey, Ed25519VerifyingKey};
use std::slice;

/// Derives an Ed25519 public key from a private seed.
///
/// # Safety
/// `seed` and `public` must address 32 readable and writable bytes respectively
/// and must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_ed25519_public(seed: *const u8, public: *mut u8) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if seed.is_null() || public.is_null() || !graviola::util::is_cpu_supported() {
            return 0;
        }
        // SAFETY: the caller guarantees a readable 32-byte seed.
        let seed = unsafe { &*seed.cast::<[u8; 32]>() };
        let Ok(key) = Ed25519SigningKey::from_bytes(seed) else { return 0 };
        let derived = key.public_key().as_bytes();
        // SAFETY: the caller guarantees 32 writable bytes disjoint from seed.
        unsafe { core::ptr::copy_nonoverlapping(derived.as_ptr(), public, derived.len()) };
        1
    })).unwrap_or(0)
}

/// Signs a message with a seed and its matching Ed25519 public key.
///
/// # Safety
/// `key` must address 64 readable bytes containing the seed and public key.
/// `message` must address `len` readable bytes when nonzero. `signature` must
/// address 64 writable bytes disjoint from the inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_ed25519_sign(
    key: *const u8, message: *const u8, len: usize, signature: *mut u8,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if key.is_null() || (len != 0 && message.is_null()) || signature.is_null()
            || len > isize::MAX as usize || !graviola::util::is_cpu_supported()
        {
            return 0;
        }
        // SAFETY: the caller guarantees a readable 64-byte key.
        let key = unsafe { &*key.cast::<[u8; 64]>() };
        let Ok(private) = Ed25519SigningKey::from_bytes(&key[..32]) else { return 0 };
        if private.public_key().as_bytes() != key[32..] { return 0; }
        let message = if len == 0 {
            &[][..]
        } else {
            // SAFETY: the caller guarantees `len` readable bytes.
            unsafe { slice::from_raw_parts(message, len) }
        };
        let signed = private.sign(message);
        // SAFETY: the caller guarantees 64 writable signature bytes disjoint from inputs.
        unsafe { core::ptr::copy_nonoverlapping(signed.as_ptr(), signature, signed.len()) };
        1
    })).unwrap_or(0)
}

/// Verifies a detached Ed25519 signature.
///
/// # Safety
/// `public` and `signature` must address 32 and 64 readable bytes respectively.
/// `message` must address `len` readable bytes when nonzero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_ed25519_verify(
    public: *const u8, signature: *const u8, message: *const u8, len: usize,
) -> i32 {
    std::panic::catch_unwind(|| {
        if public.is_null() || signature.is_null() || (len != 0 && message.is_null())
            || len > isize::MAX as usize || !graviola::util::is_cpu_supported()
        {
            return 0;
        }
        // SAFETY: the caller guarantees 32 readable public-key bytes.
        let public = unsafe { &*public.cast::<[u8; 32]>() };
        // SAFETY: the caller guarantees 64 readable signature bytes.
        let signature = unsafe { &*signature.cast::<[u8; 64]>() };
        let message = if len == 0 {
            &[][..]
        } else {
            // SAFETY: the caller guarantees `len` readable bytes.
            unsafe { slice::from_raw_parts(message, len) }
        };
        Ed25519VerifyingKey::from_bytes(public)
            .and_then(|key| key.verify(signature, message))
            .is_ok() as i32
    }).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_empty_message() {
        let seed = [0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60];
        let expected_public = [0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a];
        let expected_signature = [0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b];
        let mut public = core::mem::MaybeUninit::<[u8; 32]>::uninit();
        // SAFETY: the arrays have the required lengths and are disjoint.
        assert_eq!(unsafe { graviola_ssh_ed25519_public(seed.as_ptr(), public.as_mut_ptr().cast()) }, 1);
        // SAFETY: successful derivation initializes all 32 public-key bytes.
        let public = unsafe { public.assume_init() };
        assert_eq!(public, expected_public);
        let mut key = [0; 64];
        key[..32].copy_from_slice(&seed);
        key[32..].copy_from_slice(&public);
        let mut signature = core::mem::MaybeUninit::<[u8; 64]>::uninit();
        // SAFETY: the key and signature are valid and disjoint; the message is empty.
        assert_eq!(unsafe { graviola_ssh_ed25519_sign(key.as_ptr(), core::ptr::null(), 0, signature.as_mut_ptr().cast()) }, 1);
        // SAFETY: successful signing initializes all 64 signature bytes.
        let signature = unsafe { signature.assume_init() };
        assert_eq!(signature, expected_signature);
        // SAFETY: public and signature have their required lengths; the message is empty.
        assert_eq!(unsafe { graviola_ssh_ed25519_verify(public.as_ptr(), signature.as_ptr(), core::ptr::null(), 0) }, 1);
    }
}
