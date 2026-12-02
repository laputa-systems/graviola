// Written for Graviola by Joe Birr-Pixton, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! The SHA3 hash function and SHAKE construction.
//!
//! See <https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.202.pdf>

use core::ops::Range;

use crate::low::{
    Blockwise, KECCAK_RC, sha3_keccak_f1600, sha3_keccak2_f1600, sha3_keccak4_f1600,
    sha3_keccak6of8_f1600, sha3_keccak8_f1600, sha3_shake256_8x_one_block,
};

macro_rules! sha3_context {
    ($name:ident, $algorithm:literal, $rate:expr, $output:expr) => {
        #[doc = concat!("A context for incremental computation of ", $algorithm, ".")]
        #[derive(Clone)]
        pub struct $name {
            sponge: Sponge<$rate, SHA_PAD_BYTE>,
        }

        impl $name {
            #[doc = concat!("Start a new ", $algorithm, " hash computation.")]
            pub const fn new() -> Self {
                Self { sponge: Sponge::new() }
            }

            /// Add `bytes` to the ongoing hash computation.
            pub fn update(&mut self, bytes: &[u8]) {
                self.sponge.absorb(bytes);
            }

            #[doc = concat!("Complete the ", $algorithm, " computation, returning the hash output.")]
            pub fn finish(self) -> [u8; Self::OUTPUT_SZ] {
                let mut digest = [0u8; Self::OUTPUT_SZ];
                self.sponge.finish_into(&mut digest);
                digest
            }

            #[doc = concat!("The output size of ", $algorithm, ".")]
            pub const OUTPUT_SZ: usize = $output;
        }
    };
}

sha3_context!(Sha3_224Context, "SHA3-224", SHA3_224_R_BYTES, 28);
sha3_context!(Sha3_256Context, "SHA3-256", SHA3_256_R_BYTES, 32);
sha3_context!(Sha3_384Context, "SHA3-384", SHA3_384_R_BYTES, 48);
sha3_context!(Sha3_512Context, "SHA3-512", SHA3_512_R_BYTES, 64);

/// This is SHAKE128.
///
/// This has one-shot input behaviour (all input must be provided to the
/// constructor [`Shake128::new`]) and incremental output behaviour.
pub struct Shake128 {
    sponge: SqueezingSponge<SHAKE_128_R_BYTES>,
    buffer: [u8; SHAKE_128_R_BYTES],
    buffer_offset: usize,
}

impl Shake128 {
    /// Create a new SHAKE128 instance using `message` as input.
    ///
    /// The items of `message` are processed in order, as if concatenated.
    pub fn new(message: &[&[u8]]) -> Self {
        Self {
            sponge: Sponge::<SHAKE_128_R_BYTES, SHAKE_PAD_BYTE>::new_for_message(message),
            buffer: [0u8; SHAKE_128_R_BYTES],
            buffer_offset: SHAKE_128_R_BYTES,
        }
    }

    fn from_sponge(sponge: Shake128Sponge) -> Self {
        Self {
            sponge: sponge.absorb_final(),
            buffer: [0u8; SHAKE_128_R_BYTES],
            buffer_offset: SHAKE_128_R_BYTES,
        }
    }

    /// Read data from this instance into `output`.
    ///
    /// This does not fail.  It always fills `output`.
    pub fn read(&mut self, output: &mut [u8]) {
        self.sponge
            .shake_read(output, &mut self.buffer, &mut self.buffer_offset);
    }
}

/// A cloneable context for incrementally absorbing a SHAKE128 message.
///
/// ```
/// use graviola::hashing::sha3::Shake128Context;
///
/// let mut context = Shake128Context::new();
/// context.update(b"message prefix");
/// context.update(b" and suffix");
/// let mut output = [0; 32];
/// context.into_reader().read(&mut output);
/// ```
#[derive(Clone)]
pub struct Shake128Context {
    sponge: Shake128Sponge,
}

impl Shake128Context {
    /// Start a new SHAKE128 computation.
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::<SHAKE_128_R_BYTES, SHAKE_PAD_BYTE>::new(),
        }
    }

    /// Add `bytes` to the ongoing message.
    pub fn update(&mut self, bytes: &[u8]) {
        self.sponge.absorb(bytes);
    }

    /// Finish absorbing and return a reader for the SHAKE128 output stream.
    #[must_use = "read the returned SHAKE output stream"]
    pub fn into_reader(self) -> Shake128 {
        Shake128::from_sponge(self.sponge)
    }
}

impl Default for Shake128Context {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Shake128Context {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake128Context").finish_non_exhaustive()
    }
}

pub(crate) type Sha3_256Sponge = Sponge<SHA3_256_R_BYTES, SHA_PAD_BYTE>;
pub(crate) type Sha3_512Sponge = Sponge<SHA3_512_R_BYTES, SHA_PAD_BYTE>;
pub(crate) type Shake128Sponge = Sponge<SHAKE_128_R_BYTES, SHAKE_PAD_BYTE>;
pub(crate) type Shake128SqueezingSponge = SqueezingSponge<SHAKE_128_R_BYTES>;
pub(crate) type Shake256Sponge = Sponge<SHAKE_256_R_BYTES, SHAKE_PAD_BYTE>;

/// This is SHAKE256.
///
/// This has one-shot input behaviour (all input must be provided to the
/// constructor [`Shake256::new`]) and incremental output behaviour.
pub struct Shake256 {
    sponge: SqueezingSponge<SHAKE_256_R_BYTES>,
    buffer: [u8; SHAKE_256_R_BYTES],
    buffer_offset: usize,
}

impl Shake256 {
    /// Create a new SHAKE256 instance using `message` as input.
    ///
    /// The items of `message` are processed in order, as if concatenated.
    pub fn new(message: &[&[u8]]) -> Self {
        Self {
            sponge: Sponge::<SHAKE_256_R_BYTES, SHAKE_PAD_BYTE>::new_for_message(message),
            buffer: [0u8; SHAKE_256_R_BYTES],
            buffer_offset: SHAKE_256_R_BYTES,
        }
    }

    /// Read data from this instance into `output`.
    ///
    /// This does not fail.  It always fills `output`.
    pub fn read(&mut self, output: &mut [u8]) {
        self.sponge
            .shake_read(output, &mut self.buffer, &mut self.buffer_offset);
    }

    /// Make a SHAKE256 instance from `sponge`, which has absorbed the whole message.
    pub(crate) fn from_sponge(sponge: Shake256Sponge) -> Self {
        Self {
            sponge: sponge.absorb_final(),
            buffer: [0u8; SHAKE_256_R_BYTES],
            buffer_offset: SHAKE_256_R_BYTES,
        }
    }

    /// Compute seven SHAKE256 outputs in one go, optionally progressing an eighth.
    ///
    /// Each item of `inputs` has the same requirements as for [`Self::one_shot_sextet`].
    ///
    /// If `spare` is provided, absorb its block using the eighth lane and return
    /// the updated sponge. The sponge must be at a block boundary.
    pub(crate) fn one_shot_septet(
        inputs: &[[u8; 40]; 7],
        outputs: &mut [[u8; 128]; 7],
        spare: Option<(Shake256Sponge, &[u8; SHAKE_256_R_BYTES])>,
    ) -> Option<Shake256Sponge> {
        debug_assert!(inputs.iter().all(|inp| inp[33] == SHAKE_PAD_BYTE));

        let mut sponge = spare.map(|(mut sponge, block)| {
            debug_assert_eq!(sponge.buffer.used(), 0);
            sponge.xor_block(block);
            sponge
        });
        sha3_shake256_8x_one_block(
            &inputs.each_ref(),
            outputs,
            sponge.as_mut().map(|sponge| &mut sponge.sponge.s),
            Self::one_shot_fallback,
        );
        sponge
    }

    /// Compute six SHAKE256 outputs in one go.
    ///
    /// Each item of `inputs` shall be 40 bytes in length, which accommodates ML-KEM's `SamplePolyCBD`
    /// requirements of 33 bytes.  The 34th byte shall be `SHAKE_PAD_BYTE` and the remainder shall be
    /// zeroes.
    ///
    /// The permutation has spare lanes, so if `spare` is provided then one of them is used
    /// to squeeze one block from that SHAKE128 sponge into the accompanying buffer.
    pub(crate) fn one_shot_sextet(
        inputs: &[&[u8; 40]; 6],
        outputs: &mut [[u8; 128]; 6],
        spare: Option<(&mut Shake128SqueezingSponge, &mut [u8; SHAKE_128_R_BYTES])>,
    ) {
        debug_assert!(inputs.iter().all(|inp| inp[33] == SHAKE_PAD_BYTE));

        match spare {
            Some((sponge, output)) => {
                // `sponge` is owed a keccak-f, which the spare lane provides.
                sha3_shake256_8x_one_block(
                    inputs,
                    outputs,
                    Some(&mut sponge.s),
                    Self::one_shot_fallback,
                );
                sponge.squeeze_current(output);
            }
            None => sha3_shake256_8x_one_block(inputs, outputs, None, Self::one_shot_fallback),
        }
    }

    /// Fallback for [`sha3_shake256_8x_one_block`], using the general-purpose keccak-f muxes.
    fn one_shot_fallback<const N: usize>(
        inputs: &[&[u8; 40]; N],
        outputs: &mut [[u8; 128]; N],
        spare_permute: Option<&mut [u64; 25]>,
    ) {
        let mut states = [[0u64; 25]; 8];
        for (state, input) in states.iter_mut().zip(inputs) {
            for (s, inp) in state.iter_mut().zip(input.as_chunks::<8>().0) {
                *s = u64::from_le_bytes(*inp);
            }
            state[SHAKE_256_R_BYTES / size_of::<u64>() - 1] = 0x8000_0000_0000_0000;
        }

        match spare_permute {
            Some(spare) => {
                states[7] = *spare;
                sha3_keccak8_f1600(&mut states, &KECCAK_RC);
                *spare = states[7];
            }
            None if N <= 6 => sha3_keccak6of8_f1600(&mut states, &KECCAK_RC),
            None => sha3_keccak8_f1600(&mut states, &KECCAK_RC),
        }

        for (state, output) in states.iter().zip(outputs.iter_mut()) {
            for (ch, s) in output.as_chunks_mut::<8>().0.iter_mut().zip(state) {
                *ch = s.to_le_bytes();
            }
        }
        crate::low::zeroise(states.as_flattened_mut());
    }
}

/// A cloneable context for incrementally absorbing a SHAKE256 message.
///
/// ```
/// use graviola::hashing::sha3::Shake256Context;
///
/// let mut context = Shake256Context::new();
/// context.update(b"message prefix");
/// context.update(b" and suffix");
/// let mut output = [0; 64];
/// context.into_reader().read(&mut output);
/// ```
#[derive(Clone)]
pub struct Shake256Context {
    sponge: Shake256Sponge,
}

impl Shake256Context {
    /// Start a new SHAKE256 computation.
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::<SHAKE_256_R_BYTES, SHAKE_PAD_BYTE>::new(),
        }
    }

    /// Add `bytes` to the ongoing message.
    pub fn update(&mut self, bytes: &[u8]) {
        self.sponge.absorb(bytes);
    }

    /// Finish absorbing and return a reader for the SHAKE256 output stream.
    #[must_use = "read the returned SHAKE output stream"]
    pub fn into_reader(self) -> Shake256 {
        Shake256::from_sponge(self.sponge)
    }
}

impl Default for Shake256Context {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Shake256Context {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake256Context").finish_non_exhaustive()
    }
}

/// A sponge in the squeezing phase.
///
/// `s` is always owed a keccak-f before its next output, so squeezing
/// never computes a permutation whose output goes unused.
#[derive(Clone)]
pub(crate) struct SqueezingSponge<const R: usize> {
    s: [u64; 25],
}

impl<const R: usize> SqueezingSponge<R> {
    fn wipe(&mut self) {
        crate::low::zeroise(&mut self.s);
    }

    /// Resume squeezing from `s`, which is owed a keccak-f.
    pub(crate) fn from_owed_state(s: [u64; 25]) -> Self {
        Self { s }
    }

    /// Squeeze into `output`.
    pub(crate) fn squeeze(&mut self, output: &mut [u8]) {
        for chunk in output.chunks_mut(R) {
            sha3_keccak_f1600(&mut self.s, &KECCAK_RC);
            self.squeeze_current(chunk);
        }
    }

    /// Squeeze into `output`, which must be below `R` in length.
    fn single_squeeze(&mut self, output: &mut [u8]) {
        debug_assert!(output.len() < R);
        sha3_keccak_f1600(&mut self.s, &KECCAK_RC);
        self.squeeze_current(output);
    }

    fn squeeze_current(&mut self, output: &mut [u8]) {
        // Whole words are written with fixed-size stores; only the final partial
        // word (if any) needs a variable-length copy.
        let (words, partial) = output.as_chunks_mut::<8>();
        for (word, s) in words.iter_mut().zip(self.s.iter()) {
            *word = s.to_le_bytes();
        }
        if !partial.is_empty() {
            partial.copy_from_slice(&self.s[words.len()].to_le_bytes()[..partial.len()]);
        }
    }

    fn shake_read(&mut self, output: &mut [u8], buffer: &mut [u8; R], buffer_offset: &mut usize) {
        let output = match *buffer_offset == buffer.len() {
            true => output,
            false => {
                let chunk = Ord::min(R - *buffer_offset, output.len());
                let (output, rest) = output.split_at_mut(chunk);
                output.copy_from_slice(&buffer[*buffer_offset..*buffer_offset + chunk]);
                *buffer_offset += chunk;
                rest
            }
        };

        if output.is_empty() {
            return;
        }

        let whole_chunks = output.len() / R;
        let (whole, tail) = output.split_at_mut(whole_chunks * R);
        self.squeeze(whole);

        if !tail.is_empty() {
            self.squeeze(buffer);
            let chunk = Ord::min(R, tail.len());
            tail.copy_from_slice(&buffer[..chunk]);
            *buffer_offset = chunk;
        }
    }
}

pub(crate) struct SqueezingSponge4xShake128 {
    states: [[u64; 25]; 4],
}

impl SqueezingSponge4xShake128 {
    /// Makes four new `SqueezingSponge`s by processing four SHAKE128 inputs.
    ///
    /// Each item of `input` shall be 40 bytes in length, which matches ML-KEM's requirements
    /// of 34 bytes.  The 35th byte shall be `SHAKE_PAD_BYTE` and the remainder shall be zeroes.
    pub(crate) fn new(inputs: &[[u8; 40]; 4]) -> Self {
        debug_assert!(inputs.iter().all(|inp| inp[34] == SHAKE_PAD_BYTE));

        // This is gnarly, for the benefit of avoiding a SHAKE_128_R_BYTES-byte buffer which is
        // mostly zeroes, and then decoding the buffer into 64-bit words.
        let mut s = [0; 25];

        s[SHAKE_128_R_BYTES / size_of::<u64>() - 1] = 0x8000_0000_0000_0000;

        let mut states = [
            {
                let (chunks, _) = inputs[0].as_chunks::<8>();
                for (i, inp) in chunks.iter().enumerate() {
                    s[i] = u64::from_le_bytes(*inp);
                }
                s
            },
            {
                let (chunks, _) = inputs[1].as_chunks::<8>();
                for (i, inp) in chunks.iter().enumerate() {
                    s[i] = u64::from_le_bytes(*inp);
                }
                s
            },
            {
                let (chunks, _) = inputs[2].as_chunks::<8>();
                for (i, inp) in chunks.iter().enumerate() {
                    s[i] = u64::from_le_bytes(*inp);
                }
                s
            },
            {
                let (chunks, _) = inputs[3].as_chunks::<8>();
                for (i, inp) in chunks.iter().enumerate() {
                    s[i] = u64::from_le_bytes(*inp);
                }
                s
            },
        ];

        sha3_keccak4_f1600(&mut states, &KECCAK_RC);

        Self { states }
    }

    pub(crate) fn squeeze(
        mut self,
        output: &mut [[u8; SHAKE_128_R_BYTES * 3]; 4],
    ) -> [SqueezingSponge<SHAKE_128_R_BYTES>; 4] {
        // nb. we're doing three blocks.  The states are post-absorb, so the sequence should be:
        //
        // - squeeze, keccak-f, squeeze, keccak-f, squeeze
        //
        // This leaves a trailing keccak-f owing, as `SqueezingSponge` expects.

        fn squeeze_rate(
            states: &[[u64; 25]; 4],
            output: &mut [[u8; SHAKE_128_R_BYTES * 3]; 4],
            span: Range<usize>,
        ) {
            for j in 0..4 {
                debug_assert!(span.len().is_multiple_of(8));
                let (chunks, _) = output[j][span.clone()].as_chunks_mut::<8>();
                for (i, ch) in chunks.iter_mut().enumerate() {
                    ch.copy_from_slice(&states[j][i].to_le_bytes());
                }
            }
        }

        squeeze_rate(&self.states, output, 0..SHAKE_128_R_BYTES);
        sha3_keccak4_f1600(&mut self.states, &KECCAK_RC);
        squeeze_rate(
            &self.states,
            output,
            SHAKE_128_R_BYTES..SHAKE_128_R_BYTES * 2,
        );
        sha3_keccak4_f1600(&mut self.states, &KECCAK_RC);
        squeeze_rate(
            &self.states,
            output,
            SHAKE_128_R_BYTES * 2..SHAKE_128_R_BYTES * 3,
        );

        self.states.map(SqueezingSponge::from_owed_state)
    }
}

#[derive(Clone)]
pub(crate) struct Sponge<const R: usize, const PAD: u8> {
    sponge: SqueezingSponge<R>,
    buffer: Blockwise<R>,
}

impl<const R: usize, const PAD: u8> Sponge<R, PAD> {
    pub(crate) const fn new() -> Self {
        Self {
            sponge: SqueezingSponge { s: [0; _] },
            buffer: Blockwise::new(),
        }
    }

    pub(crate) fn new_for_message(message: &[&[u8]]) -> SqueezingSponge<R> {
        let mut s = Self::new();
        for m in message {
            s.absorb(m);
        }
        s.absorb_final()
    }

    pub(crate) fn absorb(&mut self, bytes: &[u8]) {
        let bytes = self.buffer.add_leading(bytes);

        if let Some(mut block) = self.buffer.take() {
            self.absorb_block(&block);
            crate::low::zeroise(&mut block);
        }

        let (blocks, remainder) = bytes.as_chunks();
        for block in blocks {
            self.absorb_block(block);
        }

        self.buffer.add_trailing(remainder);
    }

    #[must_use]
    fn absorb_final(mut self) -> SqueezingSponge<R> {
        self.pad_final();
        self.sponge
    }

    /// Finish absorbing, then squeeze into `output`, which must be below `R` in length.
    ///
    /// Unlike `absorb_final()` this works in place: moving the state between
    /// the final xor and its keccak-f defeats store-to-load forwarding.
    pub(crate) fn finish_into(mut self, output: &mut [u8]) {
        self.pad_final();
        self.sponge.single_squeeze(output);
    }

    /// Absorb the final, padded, block.
    ///
    /// Its keccak-f is owed by `self.sponge`.
    fn pad_final(&mut self) {
        match R - self.buffer.used() {
            1 => {
                self.buffer.add_leading(&[PAD | 0x80]);
            }
            2 => {
                self.buffer.add_leading(&[PAD, 0x80]);
            }
            n => {
                self.buffer.add(&[PAD]);
                self.buffer.add_leading(&R_ZEROES[..n - 2]);
                self.buffer.add_leading(&[0x80]);
            }
        }
        let mut padded = self.buffer.take().unwrap();
        self.xor_block(&padded);
        crate::low::zeroise(&mut padded);
    }

    fn absorb_block(&mut self, block: &[u8; R]) {
        self.xor_block(block);
        sha3_keccak_f1600(&mut self.sponge.s, &KECCAK_RC);
    }

    /// Absorb `block` into `self`, while `other` squeezes its next block into `output`.
    ///
    /// The two share one two-way keccak-f.  `self` must be at a block boundary:
    /// nothing may be buffered from a previous `absorb()`.
    pub(crate) fn absorb_block_and_squeeze<const R2: usize>(
        &mut self,
        block: &[u8; R],
        other: &mut SqueezingSponge<R2>,
        output: &mut [u8; R2],
    ) {
        debug_assert_eq!(self.buffer.used(), 0);
        self.xor_block(block);
        sha3_keccak2_f1600(&mut self.sponge.s, &mut other.s, &KECCAK_RC);
        other.squeeze_current(output);
    }

    /// Finish absorbing, then squeeze into `output`, which must be below `R` in length.
    /// Meanwhile, `other` absorbs `block`.
    ///
    /// The two share one two-way keccak-f.  `other` must be at a block boundary:
    /// nothing may be buffered from a previous `absorb()`.
    pub(crate) fn finish_into_and_absorb_block<const R2: usize, const PAD2: u8>(
        mut self,
        output: &mut [u8],
        other: &mut Sponge<R2, PAD2>,
        block: &[u8; R2],
    ) {
        debug_assert!(output.len() < R);
        debug_assert_eq!(other.buffer.used(), 0);
        self.pad_final();
        other.xor_block(block);
        sha3_keccak2_f1600(&mut self.sponge.s, &mut other.sponge.s, &KECCAK_RC);
        self.sponge.squeeze_current(output);
    }

    fn xor_block(&mut self, block: &[u8; R]) {
        let (chunks, _) = block.as_chunks::<8>();
        for (i, block) in chunks.iter().enumerate() {
            self.sponge.s[i] ^= u64::from_le_bytes(*block);
        }
    }
}

const R_ZEROES: [u8; SHAKE_128_R_BYTES] = [0; SHAKE_128_R_BYTES];

pub(crate) const SHAKE_128_R_BYTES: usize = (1600 - 256) / 8;
pub(crate) const SHAKE_256_R_BYTES: usize = (1600 - 512) / 8;

pub(crate) const SHA3_224_R_BYTES: usize = (1600 - 448) / 8;
pub(crate) const SHA3_256_R_BYTES: usize = (1600 - 512) / 8;
pub(crate) const SHA3_384_R_BYTES: usize = (1600 - 768) / 8;
pub(crate) const SHA3_512_R_BYTES: usize = (1600 - 1024) / 8;

/// This is 0b01_1 in keccak bit ordering.
///
/// `01` is the SHA3 domain separation constant, `1` is the multi-rate
/// padding bit.
const SHA_PAD_BYTE: u8 = 0b0000_0110;

/// This is 0b1111_1 in keccak bit ordering.
///
/// `1111` is the SHAKE domain separation constant, `1` is the multi-rate
/// padding bit.
pub(crate) const SHAKE_PAD_BYTE: u8 = 0b0001_1111;

impl Drop for SqueezingSponge4xShake128 {
    fn drop(&mut self) {
        crate::low::zeroise(self.states.as_flattened_mut());
    }
}

impl<const R: usize> Drop for SqueezingSponge<R> {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Drop for Shake128 {
    fn drop(&mut self) {
        crate::low::zeroise(&mut self.buffer);
    }
}

impl Drop for Shake256 {
    fn drop(&mut self) {
        crate::low::zeroise(&mut self.buffer);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test::*;

    trait Sha3TestContext {
        fn digest(message: &[u8]) -> Vec<u8>;
    }

    impl Sha3TestContext for Sha3_224Context {
        fn digest(message: &[u8]) -> Vec<u8> {
            let mut ctx = Self::new();
            ctx.update(message);
            ctx.finish().to_vec()
        }
    }

    impl Sha3TestContext for Sha3_384Context {
        fn digest(message: &[u8]) -> Vec<u8> {
            let mut ctx = Self::new();
            ctx.update(message);
            ctx.finish().to_vec()
        }
    }

    #[test]
    fn wipe_clears_sponge_state() {
        let mut sponge = Shake128Sponge::new_for_message(&[b"secret"]);
        sponge.wipe();
        assert_eq!(sponge.s, [0; 25]);
    }

    #[test]
    fn hello() {
        let mut ctx = Sha3_256Context::new();
        ctx.update(b"hello");
        assert_eq!(&ctx.finish(),
                   b"\x33\x38\xbe\x69\x4f\x50\xc5\xf3\x38\x81\x49\x86\xcd\xf0\x68\x64\x53\xa8\x88\xb8\x4f\x42\x4d\x79\x2a\xf4\xb9\x20\x23\x98\xf3\x92");

        let mut ctx = Sha3_512Context::new();
        ctx.update(b"hello");
        assert_eq!(&ctx.finish(),
            b"\x75\xd5\x27\xc3\x68\xf2\xef\xe8\x48\xec\xf6\xb0\x73\xa3\x67\x67\x80\x08\x05\xe9\xee\xf2\xb1\x85\x7d\x5f\x98\x4f\x03\x6e\xb6\xdf\x89\x1d\x75\xf7\x2d\x9b\x15\x45\x18\xc1\xcd\x58\x83\x52\x86\xd1\xda\x9a\x38\xde\xba\x3d\xe9\x8b\x5a\x53\xe5\xed\x78\xa8\x49\x76");
    }

    #[test]
    fn sha3_224_and_384_known_answers_and_clone_independence() {
        let mut a = Sha3_224Context::new();
        a.update(b"prefix");
        let mut b = a.clone();
        a.update(b" left");
        b.update(b" right");
        assert_eq!(a.finish().as_slice(), Sha3_224Context::digest(b"prefix left"));
        assert_eq!(b.finish().as_slice(), Sha3_224Context::digest(b"prefix right"));

        assert_eq!(hex::encode(Sha3_224Context::new().finish()), "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7");
        assert_eq!(hex::encode(Sha3_384Context::new().finish()), "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004");

        let message: Vec<u8> = (0..SHA3_224_R_BYTES * 2 + 1).map(|i| (i * 13) as u8).collect();
        let mut one_shot = Sha3_224Context::new();
        one_shot.update(&message);
        let expected = one_shot.finish();
        let mut chunked = Sha3_224Context::new();
        for part in message.chunks(17) {
            chunked.update(part);
        }
        assert_eq!(chunked.finish(), expected);

        let mut a = Sha3_384Context::new();
        a.update(b"prefix");
        let mut b = a.clone();
        a.update(b" left");
        b.update(b" right");
        assert_eq!(a.finish().as_slice(), Sha3_384Context::digest(b"prefix left"));
        assert_eq!(b.finish().as_slice(), Sha3_384Context::digest(b"prefix right"));

        let message: Vec<u8> = (0..SHA3_384_R_BYTES * 2 + 1).map(|i| (i * 13) as u8).collect();
        let mut one_shot = Sha3_384Context::new();
        one_shot.update(&message);
        let expected = one_shot.finish();
        let mut chunked = Sha3_384Context::new();
        for part in message.chunks(19) {
            chunked.update(part);
        }
        assert_eq!(chunked.finish(), expected);
    }

    #[test]
    fn sha3_256_and_512_clone_independence() {
        let mut a = Sha3_256Context::new();
        a.update(b"prefix");
        let mut b = a.clone();
        a.update(b" left");
        b.update(b" right");
        let mut expected = Sha3_256Context::new();
        expected.update(b"prefix left");
        assert_eq!(a.finish(), expected.finish());
        let mut expected = Sha3_256Context::new();
        expected.update(b"prefix right");
        assert_eq!(b.finish(), expected.finish());

        let mut a = Sha3_512Context::new();
        a.update(b"prefix");
        let mut b = a.clone();
        a.update(b" left");
        b.update(b" right");
        let mut expected = Sha3_512Context::new();
        expected.update(b"prefix left");
        assert_eq!(a.finish(), expected.finish());
        let mut expected = Sha3_512Context::new();
        expected.update(b"prefix right");
        assert_eq!(b.finish(), expected.finish());
    }

    #[test]
    fn sha3_256_all_lengths() {
        // see cifra `vector_length` and associated
        let mut outer = Sha3_256Context::new();

        for len in 0..1024 {
            let mut inner = Sha3_256Context::new();

            for _ in 0..len {
                inner.update(&[len as u8]);
            }

            outer.update(&inner.finish());
        }

        assert_eq!(&outer.finish(),
                   b"\xf7\xed\xf7\x2b\x34\x8c\xb4\xab\x5e\xe7\x4f\x6c\xae\xaf\x11\xad\xe2\x2f\x04\x65\x84\x8e\x5c\xaa\x14\x38\x7f\xd4\xeb\xdb\x9d\x70");
    }

    #[test]
    fn sha3_512_all_lengths() {
        let mut outer = Sha3_512Context::new();

        for len in 0..1024 {
            let mut inner = Sha3_512Context::new();

            for _ in 0..len {
                inner.update(&[len as u8]);
            }

            outer.update(&inner.finish());
        }

        assert_eq!(&outer.finish(),
                   b"\x3a\x98\x11\x17\xbc\x2f\xa3\x3b\x00\x51\x71\xf8\x80\x86\x33\x7f\x4f\x6c\xe9\xd1\x5c\xb7\x38\xc0\x9b\xe2\x8a\xb6\xd5\x38\xba\xbf\
                     \x7b\xc5\x4e\xbf\x3d\xdb\x53\x4a\x9c\x3c\x10\x85\xe7\x18\x3d\x46\xa5\x8c\xbc\xb0\x15\xb0\xdf\x50\x7a\xad\x0e\xdf\xf3\x54\x8e\xfd");
    }

    #[test]
    fn shake_incremental_read() {
        // Read SHAKE output in a big chunk, and then incrementally with a variety
        // of chunk sizes.
        //
        // The outputs must agree.
        let mut long = [0u8; 4096];
        Shake128::new(&[b"hello"]).read(&mut long);

        let mut short = [0u8; 511];
        let mut s = Shake128::new(&[b"hello"]);
        let mut i = 0;
        let mut len = 1;
        while (i + len) < long.len() {
            s.read(&mut short[..len]);

            assert_eq!(&long[i..i + len], &short[..len]);
            i += len;
            len = ((len + 1) * 2) % short.len();
        }
    }

    #[test]
    fn shake128_context_clone_and_multirate_known_answer() {
        let message: Vec<u8> = (0..SHAKE_128_R_BYTES * 2 + 5)
            .map(|i| (i * 13 + 7) as u8)
            .collect();
        let mut context = Shake128Context::new();
        context.update(&message[..SHAKE_128_R_BYTES - 3]);
        let mut fork = context.clone();
        for part in message[SHAKE_128_R_BYTES - 3..].chunks(17) {
            context.update(part);
            fork.update(part);
        }

        let mut output = vec![0; SHAKE_128_R_BYTES * 2 + 1];
        let mut reader = context.into_reader();
        for part in output.chunks_mut(43) {
            reader.read(part);
        }
        assert_eq!(
            hex::encode(output),
            "f9ed00f650b46fe12ba07dc58d24fc7f7d2e59891f8fe68696b87d6b08f78ace8c359d68f898f58fbd21a0703553cd76b28c13c850a312e912bc44e5d71d286d3b1a3e9cc743851b529fd1f90844e94f06854ff0749cbd69babfa81c9804abb0ce421dce3e40403bbf911062d446010407fc4e5f37a1f40f9ce9f006342157d0c4514951fefa97dade9742a381b92bc3450e0ae6a903da9b6ab0ae742902bf8cd376a1489c31a938d5a8fc0ec96085b2912da548780395ae8fb1ca14673d81e2189937b905c35c36be0ec881a2e3d2040b24a7a5283e7477aef602f834f8c4a4d3fcb3f7d06cd64594a1fa9db27e41f2e4861c54c1c6361beff49453d6834778a0a57b3af152d1cefda943c5ec6fc79dc6a6f3ea43cab1c6338c4924bf17b9e879187cb6d982396c7a108a01249c562bec5988a4cf86432f7d25a422fa934a529789abca7fd71298faa7ee6a74c7c584d2"
        );

        let mut forked_input = message;
        forked_input.push(b'!');
        fork.update(b"!");
        let mut expected = vec![0; SHAKE_128_R_BYTES * 2 + 1];
        let mut expected_reader = Shake128::new(&[&forked_input]);
        expected_reader.read(&mut expected);
        let mut fork_output = vec![0; expected.len()];
        let mut fork_reader = fork.into_reader();
        for part in fork_output.chunks_mut(29) {
            fork_reader.read(part);
        }
        assert_eq!(fork_output, expected);
    }

    #[test]
    fn shake256_context_clone_and_multirate_known_answer() {
        let message: Vec<u8> = (0..SHAKE_256_R_BYTES * 2 + 5)
            .map(|i| (i * 13 + 7) as u8)
            .collect();
        let mut context = Shake256Context::new();
        context.update(&message[..SHAKE_256_R_BYTES - 3]);
        let mut fork = context.clone();
        for part in message[SHAKE_256_R_BYTES - 3..].chunks(17) {
            context.update(part);
            fork.update(part);
        }

        let mut output = vec![0; SHAKE_256_R_BYTES * 2 + 1];
        let mut reader = context.into_reader();
        for part in output.chunks_mut(43) {
            reader.read(part);
        }
        assert_eq!(
            hex::encode(output),
            "affac64e94fb106f00a89801b1476b28fd0c3a6f1018c019753f55b24c39a625ebc7813c0e4ec9669a065db2ff7cbea05ad0fe80b4c628c1d2471c72bf61e28021eb0878a90be0776c586d486130cf2cab60a83a16a96c8fb7811feb35447d059f3da0dd3c6e708060eb890164121831c34200e07488019c0e009c1f9ef803d96f0eb840803f801e442bd57b1569432892f503d8d4a3f45da5a3c0b6521339940348420e2dabf9a8c63920de1ec5f1b761f8be56e4ea6237478a69bdc236a18aeb143a1c1f529b8ab13c4abf0da2d803c0f487a658bfd76b283914b2f7eefd8739ab57d2e1f74c8a0c4a30cd230898d739e7e211420e04e88afec704f0862de57dc257ef12c8f6f2e78f89fe380a62aaf1"
        );

        let mut forked_input = message;
        forked_input.push(b'!');
        fork.update(b"!");
        let mut expected = vec![0; SHAKE_256_R_BYTES * 2 + 1];
        let mut expected_reader = Shake256::new(&[&forked_input]);
        expected_reader.read(&mut expected);
        let mut fork_output = vec![0; expected.len()];
        let mut fork_reader = fork.into_reader();
        for part in fork_output.chunks_mut(29) {
            fork_reader.read(part);
        }
        assert_eq!(fork_output, expected);
    }

    #[test]
    fn keccak2_matches_single() {
        // Keccak-f1600 of the all-zero state, from the Keccak team's KeccakF-1600-IntermediateValues.txt.
        const ZERO_PERMUTED_0: u64 = 0xF1258F7940E1DDE7;

        // Distinct, asymmetric states, so swapped or mixed lanes are detected.
        let mut pair = [[0u64; 25]; 2];
        for (i, w) in pair[1].iter_mut().enumerate() {
            *w = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        let mut singles = pair;

        for _ in 0..4 {
            let [a0, a1] = &mut pair;
            sha3_keccak2_f1600(a0, a1, &KECCAK_RC);
            for s in singles.iter_mut() {
                sha3_keccak_f1600(s, &KECCAK_RC);
            }
            assert_eq!(pair, singles);
        }

        let mut zero = [[0u64; 25]; 2];
        let [z0, z1] = &mut zero;
        sha3_keccak2_f1600(z0, z1, &KECCAK_RC);
        assert_eq!(zero[0][0], ZERO_PERMUTED_0);
        assert_eq!(zero[0], zero[1]);
    }

    #[test]
    fn absorb_block_and_squeeze_matches_single() {
        // Shaped like ML-KEM encaps: H(ek) absorbs while SHAKE128(rho || 2 || 2) squeezes.
        let ek: [u8; 1184] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let rho = &ek[1152..];

        let mut h = Sponge::<SHA3_256_R_BYTES, SHA_PAD_BYTE>::new();
        let mut a22 = Shake128Sponge::new_for_message(&[rho, &[2, 2]]);
        let mut a22_bytes = [[0u8; SHAKE_128_R_BYTES]; 4];

        let (blocks, rest) = ek.as_chunks::<SHA3_256_R_BYTES>();
        for (block, out) in blocks.iter().zip(a22_bytes[..3].iter_mut()) {
            h.absorb_block_and_squeeze(block, &mut a22, out);
        }
        h.absorb(&ek[3 * SHA3_256_R_BYTES..blocks.len() * SHA3_256_R_BYTES]);
        h.absorb(rest);
        let mut h_ek = [0u8; 32];
        h.finish_into(&mut h_ek);

        // Check that squeezing continues from the updated state.
        a22.squeeze(&mut a22_bytes[3]);

        let mut ctx = Sha3_256Context::new();
        ctx.update(&ek);
        assert_eq!(h_ek, ctx.finish());

        let mut expect = [0u8; SHAKE_128_R_BYTES * 4];
        Shake128::new(&[rho, &[2, 2]]).read(&mut expect);
        assert_eq!(a22_bytes.as_flattened(), &expect[..]);
    }

    #[test]
    fn finish_into_and_absorb_block_matches_single() {
        // Shaped like ML-KEM decaps: G(m' || h) finishes while J(z || c) absorbs its first block.
        let m_h: [u8; 64] = core::array::from_fn(|i| (i * 5 + 1) as u8);
        let z_c: [u8; 1120] = core::array::from_fn(|i| (i * 11 + 9) as u8);

        let mut g = Sponge::<SHA3_512_R_BYTES, SHA_PAD_BYTE>::new();
        g.absorb(&m_h);
        let mut j = Shake256Sponge::new();
        let (first, rest) = z_c.split_first_chunk::<SHAKE_256_R_BYTES>().unwrap();
        let mut kr = [0u8; 64];
        g.finish_into_and_absorb_block(&mut kr, &mut j, first);
        j.absorb(rest);
        let mut k_bar = [0u8; 32];
        Shake256::from_sponge(j).read(&mut k_bar);

        let mut ctx = Sha3_512Context::new();
        ctx.update(&m_h);
        assert_eq!(kr, ctx.finish());

        let mut expect = [0u8; 32];
        Shake256::new(&[&z_c]).read(&mut expect);
        assert_eq!(k_bar, expect);
    }

    #[test]
    fn one_shot_sextet_matches_single() {
        // build the six 40-byte inputs in the format `one_shot_sextet` requires:
        // SEED || index || SHAKE_PAD_BYTE || zeroes
        let mut inputs = [[0u8; 40]; 6];
        for (n, inp) in inputs.iter_mut().enumerate() {
            inp[..32].copy_from_slice(SEED);
            inp[32] = n as u8;
            inp[33] = SHAKE_PAD_BYTE;
        }

        let inputs = inputs.each_ref();

        // A SHAKE128 sponge for the spare lane, squeezed twice there and then once more.
        let mut spare_sponge = Shake128Sponge::new_for_message(&[b"spare"]);
        let mut spare_out = [[0u8; SHAKE_128_R_BYTES]; 3];

        for spare in [None, Some(0), Some(1)] {
            let mut batched = [[0u8; 128]; 6];
            Shake256::one_shot_sextet(
                &inputs,
                &mut batched,
                spare.map(|i| (&mut spare_sponge, &mut spare_out[i])),
            );

            for (n, inp) in inputs.iter().enumerate() {
                // the absorbed message is the 33 bytes preceding the pad byte
                let mut single = [0u8; 128];
                Shake256::new(&[&inp[..33]]).read(&mut single);
                assert_eq!(batched[n], single);
            }
        }

        spare_sponge.squeeze(&mut spare_out[2]);
        let mut expect = [0u8; SHAKE_128_R_BYTES * 3];
        Shake128::new(&[b"spare"]).read(&mut expect);
        assert_eq!(spare_out.as_flattened(), &expect[..]);
    }

    #[test]
    fn one_shot_septet_matches_single() {
        let mut inputs = [[0u8; 40]; 7];
        for (n, inp) in inputs.iter_mut().enumerate() {
            inp[..32].copy_from_slice(SEED);
            inp[32] = n as u8;
            inp[33] = SHAKE_PAD_BYTE;
        }

        // the eighth message spans several blocks, and isn't block-aligned.
        let mut long = [0u8; 1120];
        for (i, b) in long.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut single = [0u8; 32];
        Shake256::new(&[&long]).read(&mut single);

        let mut batched = [[0u8; 128]; 7];
        assert!(Shake256::one_shot_septet(&inputs, &mut batched, None).is_none());

        // The spare lane can absorb the first block into a fresh sponge, or a
        // later block into a sponge that has already absorbed some whole blocks.
        for already_absorbed in [0, 1, 3] {
            let (head, rest) = long.split_at(SHAKE_256_R_BYTES * already_absorbed);
            let (block, rest) = rest.split_first_chunk::<SHAKE_256_R_BYTES>().unwrap();
            let mut sponge = Shake256Sponge::new();
            sponge.absorb(head);

            let mut batched = [[0u8; 128]; 7];
            let mut sponge =
                Shake256::one_shot_septet(&inputs, &mut batched, Some((sponge, block))).unwrap();

            for (n, inp) in inputs.iter().enumerate() {
                let mut single = [0u8; 128];
                Shake256::new(&[&inp[..33]]).read(&mut single);
                assert_eq!(batched[n], single);
            }

            sponge.absorb(rest);
            let mut eighth = [0u8; 32];
            Shake256::from_sponge(sponge).read(&mut eighth);
            assert_eq!(eighth, single, "already_absorbed = {already_absorbed}");
        }
    }

    #[test]
    fn squeezing_sponge_4x_shake128_matches_single() {
        // four 40-byte inputs: SEED || i || j || SHAKE_PAD_BYTE || zeroes, with each
        // lane given a distinct message so any lane mix-up would be caught.
        let mut inputs = [[0u8; 40]; 4];
        for (n, inp) in inputs.iter_mut().enumerate() {
            inp[..32].copy_from_slice(SEED);
            inp[32] = n as u8;
            inp[33] = (n as u8) ^ 0x5a;
            inp[34] = SHAKE_PAD_BYTE;
        }

        // batched: three rate-blocks up front, then continue via the returned sponges.
        let mut batched = [[0u8; SHAKE_128_R_BYTES * 3]; 4];
        let sponges = SqueezingSponge4xShake128::new(&[inputs[0], inputs[1], inputs[2], inputs[3]])
            .squeeze(&mut batched);

        const TAIL: usize = SHAKE_128_R_BYTES * 2;
        for (n, (input, mut sponge)) in inputs.iter().zip(sponges).enumerate() {
            // single reference: absorb the 34-byte message, read the same total length.
            let mut single = [0u8; SHAKE_128_R_BYTES * 3 + TAIL];
            Shake128::new(&[&input[..34]]).read(&mut single);

            // the three eagerly-squeezed blocks must match
            assert_eq!(&batched[n][..], &single[..SHAKE_128_R_BYTES * 3]);

            // and squeezing further must continue the same stream
            let mut tail = [0u8; TAIL];
            sponge.squeeze(&mut tail);
            assert_eq!(&tail[..], &single[SHAKE_128_R_BYTES * 3..]);
        }
    }

    const SEED: &[u8; 32] = b"Damn right its better than yours";

    #[test]
    fn cavp_sha3() {
        #[derive(Debug)]
        enum Kind {
            None,
            Sha3_256,
            Sha3_512,
        }

        #[derive(Debug)]
        struct Cavp {
            kind: Kind,
            len: usize,
            message: Vec<u8>,
        }

        impl Default for Cavp {
            fn default() -> Self {
                Self {
                    kind: Kind::None,
                    len: 0,
                    message: Vec::new(),
                }
            }
        }

        impl CavpSink for Cavp {
            fn on_meta(&mut self, meta: &str) {
                self.kind = match meta {
                    "L = 256" => Kind::Sha3_256,
                    "L = 512" => Kind::Sha3_512,
                    _ => panic!("unhandled {meta:?}"),
                };
            }

            fn on_value(&mut self, name: &str, value: Value<'_>) {
                match name {
                    "Len" => self.len = (value.int() / 8) as usize,
                    "Msg" => self.message = value.bytes(),
                    "MD" => match self.kind {
                        Kind::None => {}
                        Kind::Sha3_256 => {
                            let mut h = Sha3_256Context::new();
                            h.update(&self.message[..self.len]);
                            assert_eq!(value.bytes(), h.finish());
                        }
                        Kind::Sha3_512 => {
                            let mut h = Sha3_512Context::new();
                            h.update(&self.message[..self.len]);
                            assert_eq!(value.bytes(), h.finish());
                        }
                    },
                    _ => {
                        todo!("{self:?} value {name} = {value:?}");
                    }
                }
            }
        }

        process_cavp(
            "../thirdparty/cavp/sha3/SHA3_256ShortMsg.rsp",
            &mut Cavp::default(),
        );
        process_cavp(
            "../thirdparty/cavp/sha3/SHA3_256LongMsg.rsp",
            &mut Cavp::default(),
        );
        process_cavp(
            "../thirdparty/cavp/sha3/SHA3_512ShortMsg.rsp",
            &mut Cavp::default(),
        );
        process_cavp(
            "../thirdparty/cavp/sha3/SHA3_512LongMsg.rsp",
            &mut Cavp::default(),
        );
    }

    #[test]
    fn cavp_shake() {
        #[derive(Debug)]
        enum Kind {
            None,
            Shake128,
            Shake256,
        }

        #[derive(Debug)]
        struct Cavp {
            kind: Kind,
            len: usize,
            message: Vec<u8>,
        }

        impl Default for Cavp {
            fn default() -> Self {
                Self {
                    kind: Kind::None,
                    len: 0,
                    message: Vec::new(),
                }
            }
        }

        impl CavpSink for Cavp {
            fn on_meta(&mut self, meta: &str) {
                match meta {
                    "Input Length = 128" => self.len = 16,
                    "Input Length = 256" => self.len = 32,
                    _ => {}
                }
            }

            fn on_value(&mut self, name: &str, value: Value<'_>) {
                match name {
                    "COUNT" | "Outputlen" => {}
                    "Msg" => self.message = value.bytes(),
                    "Len" => self.len = (value.int() / 8) as usize,
                    "Output" => match self.kind {
                        Kind::None => {}
                        Kind::Shake128 => {
                            let mut buffer = vec![0; value.bytes().len()];
                            Shake128::new(&[&self.message[..self.len]]).read(&mut buffer);
                            assert_eq!(value.bytes(), buffer);
                        }
                        Kind::Shake256 => {
                            let mut buffer = vec![0; value.bytes().len()];
                            Shake256::new(&[&self.message[..self.len]]).read(&mut buffer);
                            assert_eq!(value.bytes(), buffer);
                        }
                    },
                    _ => {
                        todo!("{self:?} value {name} = {value:?}");
                    }
                }
            }
        }

        process_cavp(
            "../thirdparty/cavp/sha3/SHAKE128ShortMsg.rsp",
            &mut Cavp {
                kind: Kind::Shake128,
                ..Cavp::default()
            },
        );
        process_cavp(
            "../thirdparty/cavp/sha3/SHAKE128LongMsg.rsp",
            &mut Cavp {
                kind: Kind::Shake128,
                ..Cavp::default()
            },
        );
        process_cavp(
            "../thirdparty/cavp/sha3/SHAKE128VariableOut.rsp",
            &mut Cavp {
                kind: Kind::Shake128,
                ..Cavp::default()
            },
        );

        process_cavp(
            "../thirdparty/cavp/sha3/SHAKE256ShortMsg.rsp",
            &mut Cavp {
                kind: Kind::Shake256,
                ..Cavp::default()
            },
        );
        process_cavp(
            "../thirdparty/cavp/sha3/SHAKE256LongMsg.rsp",
            &mut Cavp {
                kind: Kind::Shake256,
                ..Cavp::default()
            },
        );
        process_cavp(
            "../thirdparty/cavp/sha3/SHAKE256VariableOut.rsp",
            &mut Cavp {
                kind: Kind::Shake256,
                ..Cavp::default()
            },
        );
    }
}
