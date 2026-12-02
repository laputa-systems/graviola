// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use graviola::aead::SshChaCha20Poly1305;
use std::slice;

pub struct SshChaChaPoly(SshChaCha20Poly1305);

impl core::fmt::Debug for SshChaChaPoly {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SshChaChaPoly").finish_non_exhaustive()
    }
}

/// Creates an OpenSSH ChaCha20-Poly1305 context.
///
/// # Safety
/// `key` must address 64 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_chacha_new(key: *const u8) -> *mut SshChaChaPoly {
    std::panic::catch_unwind(|| {
        if key.is_null() || !graviola::util::is_cpu_supported() { return core::ptr::null_mut(); }
        // SAFETY: the caller guarantees 64 readable key bytes.
        let key = unsafe { &*key.cast::<[u8; 64]>() };
        Box::into_raw(Box::new(SshChaChaPoly(SshChaCha20Poly1305::new(key))))
    }).unwrap_or(core::ptr::null_mut())
}

/// Decrypts an unauthenticated SSH packet length.
///
/// # Safety
/// `ctx` must be live, `input` must address four readable bytes, and `output`
/// must address four writable bytes disjoint from the context and input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_chacha_length(
    ctx: *const SshChaChaPoly, seq: u32, input: *const u8, output: *mut u8,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx.is_null() || input.is_null() || output.is_null() { return 0; }
        // SAFETY: the caller guarantees a live context.
        let ctx = unsafe { &*ctx };
        // SAFETY: the caller guarantees four readable input bytes.
        let input = unsafe { &*input.cast::<[u8; 4]>() };
        let length = ctx.0.decrypt_length(seq, *input);
        // SAFETY: the caller guarantees four writable bytes disjoint from inputs.
        unsafe { core::ptr::copy_nonoverlapping(length.as_ptr(), output, length.len()) };
        1
    })).unwrap_or(0)
}

/// Encrypts an SSH packet or an OpenSSH key file in place.
///
/// # Safety
/// `ctx` must be live; `data` must address `len` initialized writable bytes;
/// `tag` must address 16 writable bytes. Writable regions must be disjoint
/// from each other and from the context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_chacha_seal(
    ctx: *const SshChaChaPoly, seq: u32, aad_len: usize, data: *mut u8, len: usize, tag: *mut u8,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx.is_null() || data.is_null() || tag.is_null() || len > isize::MAX as usize
            || !matches!(aad_len, 0 | 4) || (aad_len == 0 && seq != 0) || len < aad_len
        { return 0; }
        // SAFETY: the caller guarantees a live context.
        let ctx = unsafe { &*ctx };
        // SAFETY: the caller guarantees initialized writable data disjoint from ctx and tag.
        let data = unsafe { slice::from_raw_parts_mut(data, len) };
        let mut computed_tag = [0u8; 16];
        if aad_len == 0 {
            ctx.0.seal_key_file(data, &mut computed_tag);
        } else if ctx.0.seal(seq, data, &mut computed_tag).is_err() {
            return 0;
        }
        // SAFETY: the caller guarantees 16 writable tag bytes disjoint from inputs.
        unsafe { core::ptr::copy_nonoverlapping(computed_tag.as_ptr(), tag, computed_tag.len()) };
        1
    })).unwrap_or(0)
}

/// Authenticates and decrypts an SSH packet or an OpenSSH key file in place.
///
/// # Safety
/// `ctx` must be live; `data` must address `len` initialized writable bytes;
/// `tag` must address 16 readable bytes. Data must be disjoint from tag and ctx.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_chacha_open(
    ctx: *const SshChaChaPoly, seq: u32, aad_len: usize, data: *mut u8, len: usize, tag: *const u8,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx.is_null() || data.is_null() || tag.is_null() || len > isize::MAX as usize
            || !matches!(aad_len, 0 | 4) || (aad_len == 0 && seq != 0) || len < aad_len
        { return 0; }
        // SAFETY: the caller guarantees a live context.
        let ctx = unsafe { &*ctx };
        // SAFETY: the caller guarantees initialized writable data disjoint from ctx and tag.
        let data = unsafe { slice::from_raw_parts_mut(data, len) };
        // SAFETY: the caller guarantees 16 readable tag bytes disjoint from data.
        let tag = unsafe { &*tag.cast::<[u8; 16]>() };
        let result = if aad_len == 0 { ctx.0.open_key_file(data, tag) } else { ctx.0.open(seq, data, tag) };
        i32::from(result.is_ok())
    })).unwrap_or(0)
}

/// Frees an OpenSSH ChaCha20-Poly1305 context.
///
/// # Safety
/// `ctx` must be null or a live context returned by `graviola_ssh_chacha_new`,
/// with no remaining references.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn graviola_ssh_chacha_free(ctx: *mut SshChaChaPoly) {
    if ctx.is_null() { return; }
    if std::panic::catch_unwind(|| {
        // SAFETY: the caller transfers ownership of the original allocation.
        drop(unsafe { Box::from_raw(ctx) });
    }).is_err() {
        std::process::abort();
    }
}
