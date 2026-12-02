// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

mod chachapoly;
mod ed25519;

use graviola::aead::AesGcm;
use graviola::key_agreement::x25519::{PublicKey, StaticPrivateKey};
use std::slice;

#[cfg(panic = "abort")]
compile_error!("the Graviola SSH FFI requires panic=unwind");

pub struct SshGcm(AesGcm);

impl core::fmt::Debug for SshGcm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SshGcm").finish_non_exhaustive()
    }
}

/// # Safety
/// `key` must point to `key_len` readable bytes when its length is 16 or 32.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_gcm_new(key: *const u8, key_len: usize) -> *mut SshGcm {
    std::panic::catch_unwind(|| {
        if key.is_null() || !matches!(key_len, 16 | 32) || !graviola::util::is_cpu_supported() {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller guarantees the key allocation is readable.
        let key = unsafe { slice::from_raw_parts(key, key_len) };
        Box::into_raw(Box::new(SshGcm(AesGcm::new(key))))
    }).unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `ctx` must be live. Nonce and tag must address 12 readable and 16 writable
/// bytes. AAD must address `aad_len` readable bytes when nonzero.
/// Data must address `len` writable bytes.
/// The writable buffers must not overlap each other, the inputs or the context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_gcm_encrypt(
    ctx: *const SshGcm, nonce: *const u8, aad: *const u8, aad_len: usize,
    data: *mut u8, len: usize, tag: *mut u8,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx.is_null() || nonce.is_null() || (aad_len != 0 && aad.is_null()) || data.is_null() || tag.is_null()
            || !matches!(aad_len, 0 | 4) || len > isize::MAX as usize || len > u32::MAX as usize
        {
            return 0;
        }
        // SAFETY: the caller guarantees a live context.
        let ctx = unsafe { &*ctx };
        // SAFETY: the caller guarantees 12 readable nonce bytes.
        let nonce = unsafe { &*nonce.cast::<[u8; 12]>() };
        let aad = if aad_len == 0 {
            &[][..]
        } else {
            // SAFETY: the caller guarantees `aad_len` readable AAD bytes.
            unsafe { slice::from_raw_parts(aad, aad_len) }
        };
        // SAFETY: the caller guarantees `len` writable, disjoint bytes.
        let data = unsafe { slice::from_raw_parts_mut(data, len) };
        let mut computed_tag = [0u8; 16];
        ctx.0.encrypt(nonce, aad, data, &mut computed_tag);
        // SAFETY: the caller guarantees 16 writable bytes disjoint from inputs and data.
        unsafe { core::ptr::copy_nonoverlapping(computed_tag.as_ptr(), tag, computed_tag.len()) };
        1
    })).unwrap_or(0)
}

/// # Safety
/// `ctx` must be live. Nonce and tag must address 12 and 16 readable bytes.
/// AAD must address `aad_len` readable bytes when nonzero. Data must address
/// `len` writable bytes and not overlap
/// the inputs or the context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_gcm_decrypt(
    ctx: *const SshGcm, nonce: *const u8, aad: *const u8, aad_len: usize,
    data: *mut u8, len: usize, tag: *const u8,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx.is_null() || nonce.is_null() || (aad_len != 0 && aad.is_null()) || data.is_null() || tag.is_null()
            || !matches!(aad_len, 0 | 4) || len > isize::MAX as usize || len > u32::MAX as usize
        {
            return 0;
        }
        // SAFETY: the caller guarantees a live context.
        let ctx = unsafe { &*ctx };
        // SAFETY: the caller guarantees 12 readable nonce bytes.
        let nonce = unsafe { &*nonce.cast::<[u8; 12]>() };
        let aad = if aad_len == 0 {
            &[][..]
        } else {
            // SAFETY: the caller guarantees `aad_len` readable AAD bytes.
            unsafe { slice::from_raw_parts(aad, aad_len) }
        };
        // SAFETY: the caller guarantees `len` writable, disjoint bytes.
        let data = unsafe { slice::from_raw_parts_mut(data, len) };
        // SAFETY: the caller guarantees 16 readable tag bytes disjoint from data.
        let tag = unsafe { &*tag.cast::<[u8; 16]>() };
        i32::from(ctx.0.decrypt(nonce, aad, data, tag).is_ok())
    })).unwrap_or(0)
}

/// # Safety
/// `ctx` must be null or a live pointer returned by `graviola_ssh_gcm_new`,
/// and no other references to it may remain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_gcm_free(ctx: *mut SshGcm) {
    if ctx.is_null() {
        return;
    }
    if std::panic::catch_unwind(|| {
        // SAFETY: the caller transfers ownership of the original allocation.
        drop(unsafe { Box::from_raw(ctx) });
    }).is_err() {
        std::process::abort();
    }
}

/// Computes X25519 and returns 0 for an all-zero shared secret or other failure.
///
/// # Safety
/// `key` and `peer` must each address 32 readable bytes. `output` must address
/// 32 writable bytes and must not overlap either input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_x25519(
    key: *const u8, peer: *const u8, output: *mut u8,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if key.is_null() || peer.is_null() || output.is_null() || !graviola::util::is_cpu_supported() {
            return 0;
        }
        // SAFETY: the caller guarantees 32 readable private-key bytes.
        let key = unsafe { &*key.cast::<[u8; 32]>() };
        // SAFETY: the caller guarantees 32 readable peer-key bytes.
        let peer = unsafe { &*peer.cast::<[u8; 32]>() };
        let private = StaticPrivateKey::from_array(key);
        let public = PublicKey::from_array(peer);
        let Ok(shared) = private.diffie_hellman(&public) else { return 0 };
        // SAFETY: the caller guarantees 32 writable output bytes disjoint from inputs.
        unsafe { core::ptr::copy_nonoverlapping(shared.0.as_ptr(), output, shared.0.len()) };
        1
    })).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcm_ffi_matches_graviola_for_both_key_sizes() {
        for (key_len, aad_len) in [(16, 0), (16, 4), (32, 0), (32, 4)] {
            let key = [7u8; 32];
            let nonce = [3u8; 12];
            let aad = [0, 0, 0, 16];
            let plaintext = [42u8; 16];
            let mut expected = plaintext;
            let mut expected_tag = [0; 16];
            AesGcm::new(&key[..key_len]).encrypt(&nonce, &aad[..aad_len], &mut expected, &mut expected_tag);
            // SAFETY: the key is readable for the requested length.
            let ctx = unsafe { graviola_ssh_gcm_new(key.as_ptr(), key_len) };
            assert!(!ctx.is_null());
            let mut data = plaintext;
            let mut tag = [0; 16];
            // SAFETY: all buffers are live, correctly sized and disjoint.
            assert_eq!(unsafe { graviola_ssh_gcm_encrypt(ctx, nonce.as_ptr(), aad.as_ptr(), aad_len, data.as_mut_ptr(), data.len(), tag.as_mut_ptr()) }, 1);
            assert_eq!(data, expected);
            assert_eq!(tag, expected_tag);
            // SAFETY: all buffers are live, correctly sized and disjoint.
            assert_eq!(unsafe { graviola_ssh_gcm_decrypt(ctx, nonce.as_ptr(), aad.as_ptr(), aad_len, data.as_mut_ptr(), data.len(), tag.as_ptr()) }, 1);
            assert_eq!(data, plaintext);
            // SAFETY: the context is live and no references remain.
            unsafe { graviola_ssh_gcm_free(ctx) };
        }
    }

    #[test]
    fn empty_input_and_invalid_key_length() {
        let key = [0u8; 16];
        // SAFETY: invalid lengths are rejected before the key is read.
        assert!(unsafe { graviola_ssh_gcm_new(core::ptr::null(), 0) }.is_null());
        // SAFETY: the key is readable for its full length.
        let ctx = unsafe { graviola_ssh_gcm_new(key.as_ptr(), key.len()) };
        assert!(!ctx.is_null());
        let nonce = [0; 12];
        let mut data = [];
        let mut tag = core::mem::MaybeUninit::<[u8; 16]>::uninit();
        // SAFETY: all nonempty buffers are valid and disjoint; AAD is empty.
        assert_eq!(unsafe { graviola_ssh_gcm_encrypt(ctx, nonce.as_ptr(), core::ptr::null(), 0, data.as_mut_ptr(), 0, tag.as_mut_ptr().cast()) }, 1);
        // SAFETY: successful encryption initializes all 16 tag bytes.
        let tag = unsafe { tag.assume_init() };
        assert_eq!(tag, [0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7, 0x45, 0x5a]);
        // SAFETY: the context is live and no references remain.
        unsafe { graviola_ssh_gcm_free(ctx) };
    }


    #[test]
    fn x25519_rfc7748() {
        let key = [0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e, 0xdd, 0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4];
        let peer = [0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f, 0x7c, 0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c];
        let mut output = core::mem::MaybeUninit::<[u8; 32]>::uninit();
        // SAFETY: all arrays have 32 bytes and the writable output is disjoint.
        assert_eq!(unsafe { graviola_ssh_x25519(key.as_ptr(), peer.as_ptr(), output.as_mut_ptr().cast()) }, 1);
        // SAFETY: successful X25519 initializes all 32 output bytes.
        let output = unsafe { output.assume_init() };
        assert_eq!(output, [0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08, 0x4f, 0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52]);
    }

}
