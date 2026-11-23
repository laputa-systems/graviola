// Written for Graviola, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
//
// HiAE: a high-throughput AEAD built from sixteen 128-bit AES-state blocks.
//
// ref: https://datatracker.ietf.org/doc/draft-pham-cfrg-hiae/
//
// Rather than physically shifting the state after every block, each block
// operation is parameterised on a compile-time rotation offset `O`: logical
// block `j` lives at `s[(j + O) % 16]`. Sixteen consecutive blocks return the
// rotation to zero, so whole 256-byte chunks are fully unrolled with constant
// indices, and the (at most sixteen block) tail picks the offset at run time.
//
// HiAE only ever uses AES rounds as `round(x) ^ k`, with no round-key
// schedule. `aesenc` applies SubBytes, ShiftRows and MixColumns to its first
// operand and then XORs the second, so the XOR that the AArch64 kernel does
// with a separate `veor` after `aesmc(aese(x, 0))` is folded into the
// instruction's key operand here.

use core::arch::x86_64::*;

use crate::low::zeroise;

pub(crate) use super::cpu::HaveAesAvx as Cpu;

const C0: [u8; 16] = [
    0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
];
const C1: [u8; 16] = [
    0x4a, 0x40, 0x93, 0x82, 0x22, 0x99, 0xf3, 0x1d, 0x00, 0x82, 0xef, 0xa9, 0x8e, 0xc4, 0xe6, 0xc8,
];

type State = [__m128i; 16];

pub(crate) fn encrypt(
    _cpu: Cpu,
    key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    inout: &mut [u8],
    tag_out: &mut [u8; 16],
) {
    // SAFETY: `_cpu` is proof of the `aes` & `avx` cpu features
    unsafe { _encrypt(key, nonce, aad, inout, tag_out) }
}

pub(crate) fn decrypt(
    _cpu: Cpu,
    key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    inout: &mut [u8],
    tag_out: &mut [u8; 16],
) {
    // SAFETY: `_cpu` is proof of the `aes` & `avx` cpu features
    unsafe { _decrypt(key, nonce, aad, inout, tag_out) }
}

pub(crate) fn mac(
    _cpu: Cpu,
    key: &[u8; 32],
    nonce: &[u8; 16],
    data: &[u8],
    tag_out: &mut [u8; 16],
) {
    // SAFETY: `_cpu` is proof of the `aes` & `avx` cpu features
    unsafe { _mac(key, nonce, data, tag_out) }
}

#[target_feature(enable = "aes,avx")]
fn _encrypt(
    key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    inout: &mut [u8],
    tag_out: &mut [u8; 16],
) {
    let mut s = init(key, nonce);
    absorb(&mut s, aad);
    encrypt_data(&mut s, inout);
    finalize(&mut s, aad.len(), inout.len(), tag_out);
    zeroise(&mut s[..]);
}

#[target_feature(enable = "aes,avx")]
fn _decrypt(
    key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    inout: &mut [u8],
    tag_out: &mut [u8; 16],
) {
    let mut s = init(key, nonce);
    absorb(&mut s, aad);
    decrypt_data(&mut s, inout);
    finalize(&mut s, aad.len(), inout.len(), tag_out);
    zeroise(&mut s[..]);
}

#[target_feature(enable = "aes,avx")]
fn _mac(key: &[u8; 32], nonce: &[u8; 16], data: &[u8], tag_out: &mut [u8; 16]) {
    let mut s = init(key, nonce);
    absorb(&mut s, data);
    finalize(&mut s, data.len(), 0, tag_out);
    zeroise(&mut s[..]);
}

/// Invokes `$f::<O>($args)` for each offset `O` in `0..16`, in order.
macro_rules! each_offset {
    ($f:ident ( $($a:expr),* )) => {{
        $f::<0>($($a),*);
        $f::<1>($($a),*);
        $f::<2>($($a),*);
        $f::<3>($($a),*);
        $f::<4>($($a),*);
        $f::<5>($($a),*);
        $f::<6>($($a),*);
        $f::<7>($($a),*);
        $f::<8>($($a),*);
        $f::<9>($($a),*);
        $f::<10>($($a),*);
        $f::<11>($($a),*);
        $f::<12>($($a),*);
        $f::<13>($($a),*);
        $f::<14>($($a),*);
        $f::<15>($($a),*);
    }};
}

/// Invokes `$f::<O>($args)` where `O` is `$k % 16`, chosen at run time.
macro_rules! at_offset {
    ($k:expr, $f:ident ( $($a:expr),* )) => {
        match $k % 16 {
            0 => $f::<0>($($a),*),
            1 => $f::<1>($($a),*),
            2 => $f::<2>($($a),*),
            3 => $f::<3>($($a),*),
            4 => $f::<4>($($a),*),
            5 => $f::<5>($($a),*),
            6 => $f::<6>($($a),*),
            7 => $f::<7>($($a),*),
            8 => $f::<8>($($a),*),
            9 => $f::<9>($($a),*),
            10 => $f::<10>($($a),*),
            11 => $f::<11>($($a),*),
            12 => $f::<12>($($a),*),
            13 => $f::<13>($($a),*),
            14 => $f::<14>($($a),*),
            _ => $f::<15>($($a),*),
        }
    };
}

#[target_feature(enable = "avx")]
fn load(b: &[u8; 16]) -> __m128i {
    // SAFETY: `b` is 16 bytes and readable; `_mm_loadu_si128` has no alignment req.
    unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
}

#[target_feature(enable = "avx")]
fn store(b: &mut [u8; 16], v: __m128i) {
    // SAFETY: `b` is 16 bytes and writable; `_mm_storeu_si128` has no alignment req.
    unsafe { _mm_storeu_si128(b.as_mut_ptr().cast(), v) }
}

/// Returns block `O` of `buf`, which must hold at least `O + 1` blocks.
fn block<const O: usize>(buf: &[u8]) -> &[u8; 16] {
    buf[16 * O..16 * O + 16].try_into().unwrap()
}

fn block_mut<const O: usize>(buf: &mut [u8]) -> &mut [u8; 16] {
    (&mut buf[16 * O..16 * O + 16]).try_into().unwrap()
}

/// One AES round (SubBytes, ShiftRows, MixColumns) of `a`, then XOR with `k`.
#[target_feature(enable = "aes,avx")]
fn aesenc(a: __m128i, k: __m128i) -> __m128i {
    _mm_aesenc_si128(a, k)
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn update<const O: usize>(s: &mut State, m: __m128i) {
    let t = aesenc(_mm_xor_si128(s[O % 16], s[(1 + O) % 16]), m);
    s[O % 16] = aesenc(s[(13 + O) % 16], t);
    s[(3 + O) % 16] = _mm_xor_si128(s[(3 + O) % 16], m);
    s[(13 + O) % 16] = _mm_xor_si128(s[(13 + O) % 16], m);
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn encrypt_block<const O: usize>(s: &mut State, m: __m128i) -> __m128i {
    let c = aesenc(_mm_xor_si128(s[O % 16], s[(1 + O) % 16]), m);
    s[O % 16] = aesenc(s[(13 + O) % 16], c);
    let c = _mm_xor_si128(c, s[(9 + O) % 16]);
    s[(3 + O) % 16] = _mm_xor_si128(s[(3 + O) % 16], m);
    s[(13 + O) % 16] = _mm_xor_si128(s[(13 + O) % 16], m);
    c
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn decrypt_block<const O: usize>(s: &mut State, c: __m128i) -> __m128i {
    let x = _mm_xor_si128(s[O % 16], s[(1 + O) % 16]);
    let m = _mm_xor_si128(s[(9 + O) % 16], c);
    s[O % 16] = aesenc(s[(13 + O) % 16], m);
    let m = aesenc(x, m);
    s[(3 + O) % 16] = _mm_xor_si128(s[(3 + O) % 16], m);
    s[(13 + O) % 16] = _mm_xor_si128(s[(13 + O) % 16], m);
    m
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn absorb_at<const O: usize>(s: &mut State, buf: &[u8]) {
    update::<O>(s, load(block::<O>(buf)));
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn encrypt_at<const O: usize>(s: &mut State, buf: &mut [u8]) {
    let b = block_mut::<O>(buf);
    let c = encrypt_block::<O>(s, load(b));
    store(b, c);
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn decrypt_at<const O: usize>(s: &mut State, buf: &mut [u8]) {
    let b = block_mut::<O>(buf);
    let m = decrypt_block::<O>(s, load(b));
    store(b, m);
}

/// Absorbs a final block of `partial.len()` (1..16) bytes, zero-padded.
#[target_feature(enable = "aes,avx")]
#[inline]
fn absorb_partial<const O: usize>(s: &mut State, partial: &[u8]) {
    let mut buf = [0u8; 16];
    buf[..partial.len()].copy_from_slice(partial);
    update::<O>(s, load(&buf));
    zeroise(&mut buf[..]);
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn encrypt_partial<const O: usize>(s: &mut State, partial: &mut [u8]) {
    let n = partial.len();
    let mut buf = [0u8; 16];
    buf[..n].copy_from_slice(partial);
    let c = encrypt_block::<O>(s, load(&buf));
    store(&mut buf, c);
    partial.copy_from_slice(&buf[..n]);
    zeroise(&mut buf[..]);
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn decrypt_partial<const O: usize>(s: &mut State, partial: &mut [u8]) {
    let n = partial.len();
    let mut buf = [0u8; 16];
    let mut mask = [0u8; 16];
    buf[..n].copy_from_slice(partial);
    mask[..n].fill(0xff);

    let keystream = aesenc(
        _mm_xor_si128(s[O % 16], s[(1 + O) % 16]),
        _mm_xor_si128(load(&buf), s[(9 + O) % 16]),
    );
    let m = _mm_and_si128(keystream, load(&mask));
    update::<O>(s, m);

    store(&mut buf, m);
    partial.copy_from_slice(&buf[..n]);
    zeroise(&mut buf[..]);
}

#[target_feature(enable = "aes,avx")]
#[inline]
fn init_update(s: &mut State, c0: __m128i, c1: __m128i) {
    update::<0>(s, c0);
    update::<1>(s, c1);
    update::<2>(s, c0);
    update::<3>(s, c1);
    update::<4>(s, c0);
    update::<5>(s, c1);
    update::<6>(s, c0);
    update::<7>(s, c1);
    update::<8>(s, c0);
    update::<9>(s, c1);
    update::<10>(s, c0);
    update::<11>(s, c1);
    update::<12>(s, c0);
    update::<13>(s, c1);
    update::<14>(s, c0);
    update::<15>(s, c1);
}

#[target_feature(enable = "aes,avx")]
fn init(key: &[u8; 32], nonce: &[u8; 16]) -> State {
    let c0 = load(&C0);
    let c1 = load(&C1);
    let k0 = load(key[..16].try_into().unwrap());
    let k1 = load(key[16..].try_into().unwrap());
    let n = load(nonce);
    let z = _mm_setzero_si128();

    let mut s = [
        c0,
        k0,
        c0,
        n,
        z,
        k0,
        z,
        c1,
        k1,
        z,
        _mm_xor_si128(n, k1),
        c0,
        c1,
        k1,
        z,
        _mm_xor_si128(c0, c1),
    ];

    init_update(&mut s, k0, k1);
    init_update(&mut s, k0, k1);
    s
}

#[target_feature(enable = "aes,avx")]
fn absorb(s: &mut State, data: &[u8]) {
    let (chunks, rest) = data.as_chunks::<256>();
    for chunk in chunks {
        each_offset!(absorb_at(s, &chunk[..]));
    }

    let nfull = rest.len() / 16;
    for k in 0..nfull {
        at_offset!(k, absorb_at(s, rest));
    }

    let partial = &rest[16 * nfull..];
    let mut blocks = nfull;
    if !partial.is_empty() {
        at_offset!(nfull, absorb_partial(s, partial));
        blocks += 1;
    }
    s.rotate_left(blocks % 16);
}

#[target_feature(enable = "aes,avx")]
fn encrypt_data(s: &mut State, inout: &mut [u8]) {
    let (chunks, rest) = inout.as_chunks_mut::<256>();
    for chunk in chunks {
        each_offset!(encrypt_at(s, &mut chunk[..]));
    }

    let nfull = rest.len() / 16;
    for k in 0..nfull {
        at_offset!(k, encrypt_at(s, &mut rest[..]));
    }

    let partial = &mut rest[16 * nfull..];
    let mut blocks = nfull;
    if !partial.is_empty() {
        at_offset!(nfull, encrypt_partial(s, partial));
        blocks += 1;
    }
    s.rotate_left(blocks % 16);
}

#[target_feature(enable = "aes,avx")]
fn decrypt_data(s: &mut State, inout: &mut [u8]) {
    let (chunks, rest) = inout.as_chunks_mut::<256>();
    for chunk in chunks {
        each_offset!(decrypt_at(s, &mut chunk[..]));
    }

    let nfull = rest.len() / 16;
    for k in 0..nfull {
        at_offset!(k, decrypt_at(s, &mut rest[..]));
    }

    let partial = &mut rest[16 * nfull..];
    let mut blocks = nfull;
    if !partial.is_empty() {
        at_offset!(nfull, decrypt_partial(s, partial));
        blocks += 1;
    }
    s.rotate_left(blocks % 16);
}

#[target_feature(enable = "aes,avx")]
fn finalize(s: &mut State, ad_len: usize, msg_len: usize, tag_out: &mut [u8; 16]) {
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(ad_len as u64).wrapping_mul(8).to_le_bytes());
    lens[8..].copy_from_slice(&(msg_len as u64).wrapping_mul(8).to_le_bytes());
    let t = load(&lens);
    init_update(s, t, t);
    init_update(s, t, t);

    let mut tag = s[0];
    for block in &s[1..] {
        tag = _mm_xor_si128(tag, *block);
    }
    store(tag_out, tag);
}
