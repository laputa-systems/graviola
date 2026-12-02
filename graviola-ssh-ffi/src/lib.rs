// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use graviola::aead::AesGcm;
use std::slice;

#[cfg(panic = "abort")]
compile_error!("the Graviola SSH FFI requires panic=unwind");

pub struct SshGcm(AesGcm);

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
        // SAFETY: the caller guarantees each allocation and disjoint writable buffers.
        let (ctx, nonce, aad, data, tag) = unsafe {
            (&*ctx, &*nonce.cast::<[u8; 12]>(),
             if aad_len == 0 { &[][..] } else { slice::from_raw_parts(aad, aad_len) },
             slice::from_raw_parts_mut(data, len), &mut *tag.cast::<[u8; 16]>())
        };
        ctx.0.encrypt(nonce, aad, data, tag);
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
        // SAFETY: the caller guarantees each allocation and disjoint writable data.
        let (ctx, nonce, aad, data, tag) = unsafe {
            (&*ctx, &*nonce.cast::<[u8; 12]>(),
             if aad_len == 0 { &[][..] } else { slice::from_raw_parts(aad, aad_len) },
             slice::from_raw_parts_mut(data, len), &*tag.cast::<[u8; 16]>())
        };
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
            // SAFETY: all buffers are live, correctly sized and disjoint.
            unsafe {
                let ctx = graviola_ssh_gcm_new(key.as_ptr(), key_len);
                assert!(!ctx.is_null());
                let mut data = plaintext;
                let mut tag = [0; 16];
                assert_eq!(graviola_ssh_gcm_encrypt(ctx, nonce.as_ptr(), aad.as_ptr(), aad_len, data.as_mut_ptr(), data.len(), tag.as_mut_ptr()), 1);
                assert_eq!(data, expected);
                assert_eq!(tag, expected_tag);
                assert_eq!(graviola_ssh_gcm_decrypt(ctx, nonce.as_ptr(), aad.as_ptr(), aad_len, data.as_mut_ptr(), data.len(), tag.as_ptr()), 1);
                assert_eq!(data, plaintext);
                graviola_ssh_gcm_free(ctx);
            }
        }
    }
}
