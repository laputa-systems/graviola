//! Negative controls: the shim rejects calls that break a contract bullet,
//! before the assembly runs, and accepts a call that keeps them all.

use std::panic::{AssertUnwindSafe, catch_unwind};

use vg_asm::dispatch;
use verified_garbage_cpu::Dit;

fn dit() -> Dit<'static> {
    // SAFETY: these calls handle only public test data.
    unsafe { Dit::assume() }
}

#[cfg(target_arch = "x86_64")]
const GCM_CTX_WORDS: usize = 129;
#[cfg(target_arch = "aarch64")]
const GCM_CTX_WORDS: usize = 49;

/// The panic message of `f`, which must panic.
fn violation(f: impl FnOnce()) -> String {
    let e = catch_unwind(AssertUnwindSafe(f)).expect_err("the shim accepted a call that breaks its contract");
    let msg = e
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(msg.starts_with("VG boundary violation"), "{msg}");
    msg
}

#[test]
fn accepts_a_call_that_keeps_the_contract() {
    let key = [1u8; 32];
    let nonce = [2u8; 12];
    let mut data = [3u8; 100];
    let mut tag = [0u8; 16];
    // SAFETY: every region is a distinct local of the stated length.
    unsafe {
        dispatch::chacha20poly1305::vg_chacha20_poly1305_seal_auto(
            dit(), &key, &nonce, data.as_ptr(), 0, data.as_mut_ptr(), data.len(), &mut tag,
        )
    };
    #[cfg(not(miri))]
    assert_ne!(tag, [0; 16]);
}

#[test]
fn rejects_unequal_lengths() {
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let tag = [0u8; 16];
    let src = [0u8; 64];
    let mut dst = [0u8; 64];
    // SAFETY: the shim rejects this contract breach before the assembly runs.
    let msg = violation(|| unsafe {
        dispatch::chacha20poly1305::vg_chacha20_poly1305_open_to_auto(
            dit(), &key, &nonce, src.as_ptr(), 0, src.as_ptr(), 64, dst.as_mut_ptr(), 63, &tag,
        );
    });
    assert!(msg.contains("`dst_len` must equal `len`"), "{msg}");
}

#[test]
fn rejects_a_written_buffer_that_overlaps_another() {
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let mut buf = [0u8; 64];
    let p = buf.as_mut_ptr();
    // SAFETY: the shim rejects this contract breach before the assembly runs.
    let msg = violation(|| unsafe {
        dispatch::chacha20poly1305::vg_chacha20_poly1305_seal_auto(
            dit(), &key, &nonce, p, 0, p, 32, p.add(8).cast::<[u8; 16]>(),
        );
    });
    assert!(msg.contains("overlaps"), "{msg}");
}

#[test]
fn rejects_a_partial_in_place_overlap() {
    let ctx = [0u64; GCM_CTX_WORDS];
    let nonce = [0u8; 12];
    let mut buf = [0u8; 65];
    let mut tag = [0u8; 16];
    let p = buf.as_mut_ptr();
    // SAFETY: the shim rejects this contract breach before the assembly runs.
    let msg = violation(|| unsafe {
        dispatch::gcm::vg_aes_gcm_seal_contiguous_prepared_auto(
            dit(), &ctx, 10, nonce.as_ptr(), 12, nonce.as_ptr(), 0, p.cast_const(), p.add(1), 64, &mut tag,
        );
    });
    assert!(msg.contains("partially overlap"), "{msg}");
}

#[test]
fn rejects_a_value_out_of_range() {
    let key = [0u8; 32];
    let mut schedule = [0u8; 240];
    // SAFETY: the shim rejects this contract breach before the assembly runs.
    let msg = violation(|| unsafe {
        dispatch::aes::vg_aes_expand_key_auto(dit(), key.as_ptr(), 20, schedule.as_mut_ptr().cast());
    });
    assert!(msg.contains("must be 16, 24 or 32"), "{msg}");
}

#[test]
fn rejects_a_table_that_is_not_the_crates() {
    let fake = [0usize; 6];
    let prk = [0u8; 32];
    let mut key = [0u8; 384];
    // SAFETY: the shim rejects this contract breach before the assembly runs.
    let msg = violation(|| unsafe {
        dispatch::hkdf::vg_hkdf_key_auto(dit(), prk.as_ptr(), prk.len(), &mut key, fake.as_ptr().cast());
    });
    assert!(msg.contains("tables"), "{msg}");
}

#[test]
fn rejects_a_wrong_precomputation_length() {
    let n = [0xffu8; 256];
    let e = [1u8, 0, 1];
    let digest = [0u8; 32];
    let sig = [0u8; 256];
    let mut scratch = vec![0u64; 8 * 32 + 48];
    let pre = vec![0u64; 63];
    // SAFETY: the shim rejects this contract breach before the assembly runs.
    let msg = violation(|| unsafe {
        dispatch::rsa_pkcs1_sig::vg_rsa_pkcs1_verify_precomputed_auto(
            dit(), n.as_ptr(), 256, e.as_ptr(), 3, 3, digest.as_ptr(), 32, sig.as_ptr(), 256,
            scratch.as_mut_ptr(), scratch.len(), pre.as_ptr(), pre.len(),
        );
    });
    assert!(msg.contains("`pre_len` must be"), "{msg}");
}

#[inline(never)]
fn dead_frame() -> usize {
    let x = [0u8; 8192];
    core::hint::black_box(&x).as_ptr() as usize + 4096
}

/// Miri has no machine stack below the caller, and reading the dead frame is
/// undefined behaviour there, so this control runs natively only.
#[test]
#[cfg_attr(miri, ignore)]
fn rejects_a_buffer_in_the_stack_the_assembly_uses() {
    let below = dead_frame() as *const [u8; 32];
    let nonce = [0u8; 12];
    let mut data = [0u8; 16];
    let mut tag = [0u8; 16];
    // SAFETY: the shim rejects this contract breach before the assembly runs.
    let msg = violation(|| unsafe {
        dispatch::chacha20poly1305::vg_chacha20_poly1305_seal_auto(
            dit(), below, &nonce, nonce.as_ptr(), 0, data.as_mut_ptr(), 16, &mut tag,
        );
    });
    assert!(msg.contains("stack"), "{msg}");
}

/// Run alone: `cargo test --test negative -- --ignored over_read`. The shim
/// reads the 17th byte of a 16-byte buffer that ends at a guard page, so the
/// process dies with SIGSEGV (natively) or Miri reports the out-of-bounds read.
#[test]
#[ignore]
fn over_read_faults() {
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let mut data = vg_boundary::Guarded::new(&[0u8; 16]);
    let mut tag = [0u8; 16];
    // SAFETY: deliberately broken: the shim's read of byte 17 must fault first.
    unsafe {
        dispatch::chacha20poly1305::vg_chacha20_poly1305_seal_auto(
            dit(), &key, &nonce, nonce.as_ptr(), 0, data.as_mut_slice().as_mut_ptr(), 17, &mut tag,
        );
    }
}
