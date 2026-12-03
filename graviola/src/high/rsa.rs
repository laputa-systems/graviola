// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

pub use rsa_priv::KeySize;

use crate::Error;
use crate::error::KeyFormatError;
use crate::high::asn1::{self, Type, pkix};
use crate::high::hash::{self, Hash};
use crate::high::{pkcs1, pkcs8};
use crate::low::Entry;
use crate::low::PosInt;
use crate::low::zeroise;
use crate::mid::rng::SystemRandom;
#[cfg(any(test, feature = "experimental-wide-rsa"))]
use crate::mid::rng::RandomSource;
use crate::mid::{rsa_priv, rsa_pub};

// Keep the existing normal-width key inline so ordinary key imports do not
// gain an allocation; wide storage is proportional to the requested width.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(super) enum PublicKey {
    Standard(rsa_pub::RsaPublicKey),
    #[cfg(any(test, feature = "experimental-wide-rsa"))]
    Wide(WidePublicComponents),
}

#[derive(Debug)]
/// An RSA verification public key.
pub struct VerifyingKey(pub(super) PublicKey);

// Request-sized storage for wide public-key operations.
#[derive(Debug)]
#[cfg(any(test, feature = "experimental-wide-rsa"))]
pub(super) struct WidePublicComponents {
    modulus: Vec<u64>,
    exponent: Vec<u8>,
    modulus_bytes: usize,
}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
struct WideScratch(Vec<u64>);

#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl WideScratch {
    fn generate_prime(bits: usize, words: usize, candidates: &mut dyn RandomSource,
                      witnesses: &mut dyn RandomSource) -> Result<Self, Error> {
        let bytes = bits.checked_add(7).ok_or(Error::OutOfRange)? / 8;
        if bytes < 2 || bytes > words.checked_mul(8).ok_or(Error::OutOfRange)? { return Err(Error::OutOfRange); }
        let mut buffer = WideSecretBytes(wide_bytes(bytes)?);
        loop {
            candidates.fill(&mut buffer.0)?;
            let unused = bytes * 8 - bits;
            buffer.0[0] &= u8::MAX >> unused;
            buffer.0[0] |= 0b1100_0000 >> unused;
            if unused == 7 { buffer.0[1] |= 0x80; }
            buffer.0[bytes - 1] |= 1;
            let mut candidate = Self::zero(words)?;
            for (index, byte) in buffer.0.iter().rev().enumerate() {
                candidate.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
            }
            if candidate.probable_prime(rsa_priv::generation_miller_rabin_rounds(bits), witnesses)? { return Ok(candidate); }
        }
    }

    #[cfg(test)]
    fn copy(&self) -> Result<Self, Error> {
        let mut copy = Self::zero(self.0.len())?;
        copy.0.copy_from_slice(&self.0);
        Ok(copy)
    }

    fn word(words: usize, value: u64) -> Result<Self, Error> {
        let mut result = Self::zero(words)?;
        *result.0.first_mut().ok_or(Error::OutOfRange)? = value;
        Ok(result)
    }

    fn sub(&self, other: &Self) -> Result<Self, Error> {
        let mut result = Self::zero(self.0.len())?;
        crate::low::bignum_optsub(&mut result.0, &self.0, &other.0, 1);
        Ok(result)
    }

    #[cfg(test)]
    fn add_mod(&self, other: &Self, modulus: &Self) -> Result<Self, Error> {
        let mut result = Self::zero(self.0.len())?;
        crate::low::bignum_modadd(&mut result.0, &self.0, &other.0, &modulus.0);
        Ok(result)
    }

    #[cfg(test)]
    fn shr_one(&self) -> Result<Self, Error> {
        let mut result = Self::zero(self.0.len())?;
        crate::low::bignum_shr_small(&mut result.0, &self.0, 1);
        Ok(result)
    }

    #[cfg(test)]
    fn add_shr_one(&self, other: &Self) -> Result<Self, Error> {
        let mut sum = Self::zero(self.0.len())?;
        let carry = crate::low::bignum_add(&mut sum.0, &self.0, &other.0);
        let mut result = sum.shr_one()?;
        *result.0.last_mut().ok_or(Error::OutOfRange)? |= carry << 63;
        Ok(result)
    }

    // Request-sized adaptation of PosInt::invert_vartime; no new inverse
    // algorithm is introduced. Its variable-time behavior remains gated.
    #[cfg(test)]
    fn invert_vartime(&self, modulus: &Self) -> Result<Option<Self>, Error> {
        if self.0.len() != modulus.0.len() || self.0.is_empty() { return Err(Error::WrongLength); }
        let words = self.0.len();
        let zero = Self::zero(words)?;
        if crate::low::bignum_eq(&self.0, &zero.0) || crate::low::bignum_eq(&modulus.0, &zero.0)
            || (self.0[0] & 1 == 0 && modulus.0[0] & 1 == 0) { return Ok(None); }
        let mut u = self.copy()?;
        let mut v = modulus.copy()?;
        let mut a = Self::word(words, 1)?;
        let mut b = Self::zero(words)?;
        let mut c = Self::zero(words)?;
        let mut d = Self::word(words, 1)?;
        loop {
            if u.0[0] & 1 != 0 && v.0[0] & 1 != 0 {
                if crate::low::bignum_cmp_lt(&v.0, &u.0) != 0 {
                    u = u.sub(&v)?;
                    a = a.add_mod(&c, modulus)?;
                    b = b.add_mod(&d, self)?;
                } else {
                    v = v.sub(&u)?;
                    c = c.add_mod(&a, modulus)?;
                    d = d.add_mod(&b, self)?;
                }
            }
            if u.0[0] & 1 == 0 {
                u = u.shr_one()?;
                if a.0[0] & 1 != 0 || b.0[0] & 1 != 0 {
                    a = a.add_shr_one(modulus)?;
                    b = b.add_shr_one(self)?;
                } else { a = a.shr_one()?; b = b.shr_one()?; }
            } else {
                v = v.shr_one()?;
                if c.0[0] & 1 != 0 || d.0[0] & 1 != 0 {
                    c = c.add_shr_one(modulus)?;
                    d = d.add_shr_one(self)?;
                } else { c = c.shr_one()?; d = d.shr_one()?; }
            }
            if crate::low::bignum_eq(&v.0, &zero.0) {
                return if crate::low::bignum_bitsize(&u.0) == 1 { Ok(Some(a)) } else { Ok(None) };
            }
        }
    }

}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl WideScratch {
    fn zero(words: usize) -> Result<Self, Error> {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(words).map_err(|_| Error::OutOfRange)?;
        buffer.resize(words, 0);
        Ok(Self(buffer))
    }
}

pub(super) fn wide_bytes(len: usize) -> Result<Vec<u8>, Error> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(len).map_err(|_| Error::OutOfRange)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl Drop for WideScratch {
    fn drop(&mut self) { zeroise(&mut self.0); }
}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl Drop for WidePublicComponents {
    fn drop(&mut self) { zeroise(&mut self.modulus); }
}

// This is only an encoding intermediate, not a validated private key.
// The caller must check all RSA relationships and primality before use.
#[cfg(any(test, feature = "experimental-wide-rsa"))]
struct WidePrivateComponents {
    public: WidePublicComponents,
    d: WideScratch,
    p: WideScratch,
    q: WideScratch,
    dp: WideScratch,
    dq: WideScratch,
    iqmp: WideScratch,
}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
struct WideSecretBytes(Vec<u8>);
#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl Drop for WideSecretBytes {
    fn drop(&mut self) { zeroise(&mut self.0); }
}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl WideScratch {
    fn from_positive_integer(value: &asn1::Integer<'_>, words: usize) -> Result<Self, Error> {
        if value.is_negative() { return Err(Error::OutOfRange); }
        let bytes = value.as_ref();
        let bytes = &bytes[bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len())..];
        if bytes.is_empty() || bytes.len() > words.checked_mul(8).ok_or(Error::OutOfRange)? {
            return Err(Error::OutOfRange);
        }
        let mut result = Self::zero(words)?;
        for (index, byte) in bytes.iter().rev().enumerate() {
            result.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        Ok(result)
    }

    fn as_asn1_bytes(&self) -> Result<WideSecretBytes, Error> {
        let len = self.0.len().checked_mul(8).and_then(|n| n.checked_add(1)).ok_or(Error::OutOfRange)?;
        let mut bytes = WideSecretBytes(wide_bytes(len)?);
        for (index, word) in self.0.iter().enumerate() {
            let offset = len - (index + 1) * 8;
            bytes.0[offset..offset + 8].copy_from_slice(&word.to_be_bytes());
        }
        Ok(bytes)
    }

    // Fixed public-width adaptation of PosInt::reduce_even. The caller must
    // supply a modulus greater than one; this path is not side-channel qualified.
    fn reduce_even(&self, modulus: &Self) -> Result<Self, Error> {
        let words = modulus.0.len();
        let mut result = Self::zero(words)?;
        let mut next = Self::zero(words)?;
        let mut addend = Self::zero(words)?;
        for &word in self.0.iter().rev() {
            for bit in (0..64).rev() {
                crate::low::bignum_modadd(&mut next.0, &result.0, &result.0, &modulus.0);
                addend.0[0] = (word >> bit) & 1;
                crate::low::bignum_modadd(&mut result.0, &next.0, &addend.0, &modulus.0);
            }
        }
        Ok(result)
    }

    fn product(&self, other: &Self) -> Result<Self, Error> {
        let words = self.0.len().checked_add(other.0.len()).ok_or(Error::OutOfRange)?;
        let mut product = Self::zero(words)?;
        crate::low::bignum_mul(&mut product.0, &self.0, &other.0);
        Ok(product)
    }

    // Montgomery exponentiation with work fixed to the supplied public width.
    // Inputs must be the same width and self must be reduced modulo modulus.
    fn mod_pow(&self, exponent: &Self, modulus: &Self) -> Result<Self, Error> {
        let words = modulus.0.len();
        if self.0.len() != words || exponent.0.len() != words { return Err(Error::WrongLength); }
        let mut montifier = Self::zero(words)?;
        let mut scratch = Self::zero(words)?;
        crate::low::bignum_montifier(&mut montifier.0, &modulus.0, &mut scratch.0);
        let mut base = Self::zero(words)?;
        crate::low::bignum_montmul(&mut base.0, &self.0, &montifier.0, &modulus.0);
        let mut one = Self::zero(words)?;
        one.0[0] = 1;
        let mut accum = Self::zero(words)?;
        crate::low::bignum_montmul(&mut accum.0, &one.0, &montifier.0, &modulus.0);
        drop(one);
        drop(montifier);
        let mut square = Self::zero(words)?;
        let mut multiplied = Self::zero(words)?;
        for &word in exponent.0.iter().rev() {
            for bit in (0..64).rev() {
                crate::low::bignum_montmul(&mut square.0, &accum.0, &accum.0, &modulus.0);
                crate::low::bignum_montmul(&mut multiplied.0, &square.0, &base.0, &modulus.0);
                crate::low::bignum_mux((word >> bit) & 1, &mut accum.0, &multiplied.0, &square.0);
            }
        }
        crate::low::bignum_demont(&mut scratch.0, &accum.0, &modulus.0);
        Ok(scratch)
    }

    fn square_mod(&self, modulus: &Self) -> Result<Self, Error> {
        let words = modulus.0.len();
        let mut montifier = Self::zero(words)?;
        let mut scratch = Self::zero(words)?;
        crate::low::bignum_montifier(&mut montifier.0, &modulus.0, &mut scratch.0);
        let mut value = Self::zero(words)?;
        crate::low::bignum_montmul(&mut value.0, &self.0, &montifier.0, &modulus.0);
        drop(montifier);
        let mut square = Self::zero(words)?;
        crate::low::bignum_montmul(&mut square.0, &value.0, &value.0, &modulus.0);
        drop(value);
        crate::low::bignum_demont(&mut scratch.0, &square.0, &modulus.0);
        Ok(scratch)
    }

    fn multiply_mod(&self, other: &Self, modulus: &Self) -> Result<Self, Error> {
        let words = modulus.0.len();
        if self.0.len() != words || other.0.len() != words { return Err(Error::WrongLength); }
        let mut montifier = Self::zero(words)?;
        let mut scratch = Self::zero(words)?;
        crate::low::bignum_montifier(&mut montifier.0, &modulus.0, &mut scratch.0);
        let mut left = Self::zero(words)?;
        let mut right = Self::zero(words)?;
        crate::low::bignum_montmul(&mut left.0, &self.0, &montifier.0, &modulus.0);
        crate::low::bignum_montmul(&mut right.0, &other.0, &montifier.0, &modulus.0);
        let mut product = Self::zero(words)?;
        crate::low::bignum_montmul(&mut product.0, &left.0, &right.0, &modulus.0);
        crate::low::bignum_demont(&mut scratch.0, &product.0, &modulus.0);
        Ok(scratch)
    }

    // Same small-prime screening and Miller-Rabin procedure as the existing
    // generator. Candidate-dependent work remains outside release assurance.
    fn probable_prime(&self, rounds: usize, rng: &mut dyn RandomSource) -> Result<bool, Error> {
        let words = self.0.len();
        if rounds == 0 || self.0.first().is_none_or(|word| word & 1 == 0) { return Err(Error::OutOfRange); }
        // Small primes can divide the screening product themselves. Decide
        // this bounded range exactly before screening and Miller–Rabin, which
        // has no suitable witness when the candidate is 3.
        if crate::low::bignum_bitsize(&self.0) <= 10 {
            let value = self.0[0];
            if value < 3 { return Ok(false); }
            let mut divisor = 3;
            while divisor <= value / divisor {
                if value.is_multiple_of(divisor) { return Ok(false); }
                divisor += 2;
            }
            return Ok(true);
        }
        if rsa_priv::small_prime_product().len() > words.checked_mul(8).ok_or(Error::OutOfRange)? {
            return Err(Error::OutOfRange);
        }
        let mut small = Self::zero(words)?;
        for (index, byte) in rsa_priv::small_prime_product().iter().rev().enumerate() {
            small.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        let mut gcd_scratch = Self::zero(words.checked_mul(2).ok_or(Error::OutOfRange)?)?;
        if !crate::low::bignum_coprime(&self.0, &small.0, &mut gcd_scratch.0) { return Ok(false); }
        drop(gcd_scratch);
        drop(small);
        let mut one = Self::zero(words)?;
        one.0[0] = 1;
        if crate::low::bignum_cmp_lt(&one.0, &self.0) == 0 { return Err(Error::OutOfRange); }
        let mut w1 = Self::zero(words)?;
        crate::low::bignum_optsub(&mut w1.0, &self.0, &one.0, 1);
        let a = crate::low::bignum_ctz(&w1.0);
        let mut odd = Self::zero(words)?;
        crate::low::bignum_shr_small(&mut odd.0, &w1.0[a / 64..], (a % 64) as u8);
        let bits = crate::low::bignum_bitsize(&self.0);
        let bytes = bits.checked_add(7).ok_or(Error::OutOfRange)? / 8;
        let mut random = WideSecretBytes(wide_bytes(bytes)?);
        let mut remaining = rounds;
        while remaining > 0 {
            rng.fill(&mut random.0)?;
            if bits & 7 != 0 { random.0[0] &= (1u8 << (bits & 7)) - 1; }
            let mut base = Self::zero(words)?;
            for (index, byte) in random.0.iter().rev().enumerate() {
                base.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
            }
            if crate::low::bignum_cmp_lt(&one.0, &base.0) == 0
                || crate::low::bignum_cmp_lt(&base.0, &w1.0) == 0 { continue; }
            let mut z = base.mod_pow(&odd, self)?;
            if !crate::low::bignum_eq(&z.0, &one.0) && !crate::low::bignum_eq(&z.0, &w1.0) {
                let mut passes = false;
                for _ in 1..a {
                    z = z.square_mod(self)?;
                    if crate::low::bignum_eq(&z.0, &w1.0) { passes = true; break; }
                    if crate::low::bignum_eq(&z.0, &one.0) { return Ok(false); }
                }
                if !passes { return Ok(false); }
            }
            remaining -= 1;
        }
        Ok(true)
    }
}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl WidePrivateComponents {
    // Experimental only: the caller must validate the key before using it.
    fn blinded_private_op_unqualified(&self, input: &[u8], output: &mut [u8], rng: &mut dyn RandomSource) -> Result<(), Error> {
        let k = self.public.modulus_bytes;
        if input.len() > k || output.len() != k { return Err(Error::WrongLength); }
        let words = self.public.modulus.len();
        let mut modulus = WideScratch::zero(words)?;
        modulus.0.copy_from_slice(&self.public.modulus);
        let mut message = WideScratch::zero(words)?;
        for (index, byte) in input.iter().rev().enumerate() {
            message.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        if crate::low::bignum_cmp_lt(&message.0, &modulus.0) == 0 { return Err(Error::OutOfRange); }
        let mut random = WideSecretBytes(wide_bytes(k)?);
        let mut factor = WideScratch::zero(words)?;
        let mut gcd_scratch = WideScratch::zero(words.checked_mul(2).ok_or(Error::OutOfRange)?)?;
        loop {
            rng.fill(&mut random.0)?;
            factor.0.fill(0);
            for (index, byte) in random.0.iter().rev().enumerate() {
                factor.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
            }
            if crate::low::bignum_cmp_lt(&factor.0, &modulus.0) != 0
                && crate::low::bignum_coprime(&factor.0, &modulus.0, &mut gcd_scratch.0) { break; }
        }
        let mut inverse = WideScratch::zero(words)?;
        let mut inverse_scratch = WideScratch::zero(words.checked_mul(3).ok_or(Error::OutOfRange)?)?;
        crate::low::bignum_modinv(&mut inverse.0, &factor.0, &modulus.0, &mut inverse_scratch.0);
        let mut power_bytes = WideSecretBytes(wide_bytes(k)?);
        self.public.public_op(&random.0, &mut power_bytes.0)?;
        let mut power = WideScratch::zero(words)?;
        for (index, byte) in power_bytes.0.iter().rev().enumerate() {
            power.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        let blinded = message.multiply_mod(&power, &modulus)?;
        let blinded_result = blinded.mod_pow(&self.d, &modulus)?;
        let result = blinded_result.multiply_mod(&inverse, &modulus)?;
        let mut result_bytes = WideSecretBytes(wide_bytes(k)?);
        for (index, byte) in result_bytes.0.iter_mut().rev().enumerate() {
            *byte = (result.0[index / 8] >> ((index % 8) * 8)) as u8;
        }
        let mut checked = WideSecretBytes(wide_bytes(k)?);
        self.public.public_op(&result_bytes.0, &mut checked.0)?;
        let mut normalized = WideSecretBytes(wide_bytes(k)?);
        normalized.0[k - input.len()..].copy_from_slice(input);
        if !crate::low::ct_equal(&checked.0, &normalized.0) { return Err(Error::DecryptFailed); }
        output.copy_from_slice(&result_bytes.0);
        Ok(())
    }

    // Experimental request-sized adaptation of the existing producer. It is
    // not exposed as a SigningKey until private-operation assurance is met.
    fn generate_unqualified(bits: usize, exponent: u32, candidates: &mut dyn RandomSource,
                            witnesses: &mut dyn RandomSource) -> Result<Self, Error> {
        if !(2048..=i32::MAX as usize).contains(&bits) || exponent < 3 || exponent & 1 == 0 {
            return Err(Error::OutOfRange);
        }
        let words = bits.checked_add(63).ok_or(Error::OutOfRange)? / 64;
        loop {
            let mut p = WideScratch::generate_prime(bits.div_ceil(2), words, candidates, witnesses)?;
            let mut q = WideScratch::generate_prime(bits / 2, words, candidates, witnesses)?;
            if crate::low::bignum_eq(&p.0, &q.0) { return Err(Error::RngFailed); }
            if crate::low::bignum_cmp_lt(&p.0, &q.0) != 0 { core::mem::swap(&mut p, &mut q); }
            let product = p.product(&q)?;
            if product.0[words..].iter().any(|&word| word != 0) { return Err(Error::OutOfRange); }
            let mut n = WideScratch::zero(words)?;
            n.0.copy_from_slice(&product.0[..words]);
            drop(product);
            let one = WideScratch::word(words, 1)?;
            let pm1 = p.sub(&one)?;
            let qm1 = q.sub(&one)?;
            drop(one);
            let phi = pm1.product(&qm1)?;
            let mut d = WideScratch::zero(words)?;
            if !rsa_priv::invert_public_exponent(exponent, &phi.0[..words], &mut d.0)? { continue; }
            drop(phi);
            let dp = d.reduce_even(&pm1)?;
            drop(pm1);
            let dq = d.reduce_even(&qm1)?;
            drop(qm1);
            let mut iqmp = WideScratch::zero(words)?;
            let mut inverse_scratch = WideScratch::zero(words.checked_mul(3).ok_or(Error::OutOfRange)?)?;
            crate::low::bignum_modinv(&mut iqmp.0, &q.0, &p.0, &mut inverse_scratch.0);
            drop(inverse_scratch);
            let modulus = core::mem::take(&mut n.0);
            let modulus_bits = crate::low::bignum_bitsize(&modulus);
            if modulus_bits != bits { return Err(Error::OutOfRange); }
            let encoded = exponent.to_be_bytes();
            let first = encoded.iter().position(|&byte| byte != 0).ok_or(Error::OutOfRange)?;
            let mut public_exponent = wide_bytes(encoded.len() - first)?;
            public_exponent.copy_from_slice(&encoded[first..]);
            return Ok(Self {
                public: WidePublicComponents { modulus, exponent: public_exponent, modulus_bytes: modulus_bits.div_ceil(8) },
                d, p, q, dp, dq, iqmp,
            });
        }
    }

    // For testing the dynamic arithmetic only. This does not validate the key,
    // blind private operations, or establish side-channel safety.
    #[cfg(test)]
    fn private_op_unvalidated(&self, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        let k = self.public.modulus_bytes;
        if input.len() > k || output.len() != k { return Err(Error::WrongLength); }
        let words = self.public.modulus.len();
        let mut value = WideScratch::zero(words)?;
        for (index, byte) in input.iter().rev().enumerate() {
            value.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        if crate::low::bignum_cmp_lt(&value.0, &self.public.modulus) == 0 { return Err(Error::OutOfRange); }
        let mut modulus = WideScratch::zero(words)?;
        modulus.0.copy_from_slice(&self.public.modulus);
        let value = value.mod_pow(&self.d, &modulus)?;
        let mut result = WideSecretBytes(wide_bytes(k)?);
        for (index, byte) in result.0.iter_mut().rev().enumerate() {
            *byte = (value.0[index / 8] >> ((index % 8) * 8)) as u8;
        }
        let mut checked = WideSecretBytes(wide_bytes(k)?);
        self.public.public_op(&result.0, &mut checked.0)?;
        let mut normalized = WideSecretBytes(wide_bytes(k)?);
        normalized.0[k - input.len()..].copy_from_slice(input);
        if !crate::low::ct_equal(&checked.0, &normalized.0) { return Err(Error::DecryptFailed); }
        output.copy_from_slice(&result.0);
        Ok(())
    }

    fn factors_match_modulus(&self) -> Result<bool, Error> {
        let product = self.p.product(&self.q)?;
        Ok(crate::low::bignum_eq(&product.0, &self.public.modulus))
    }

    fn crt_consistent(&self) -> Result<bool, Error> {
        let words = self.public.modulus.len();
        let mut one = WideScratch::zero(words)?;
        one.0[0] = 1;
        if self.p.0[0] & 1 == 0 || self.q.0[0] & 1 == 0
            || crate::low::bignum_cmp_lt(&one.0, &self.p.0) == 0
            || crate::low::bignum_cmp_lt(&one.0, &self.q.0) == 0
            || crate::low::bignum_eq(&self.p.0, &self.q.0)
            || !self.factors_match_modulus()?
            || crate::low::bignum_cmp_lt(&self.d.0, &self.public.modulus) == 0 {
            return Ok(false);
        }
        let mut pm1 = WideScratch::zero(words)?;
        let mut qm1 = WideScratch::zero(words)?;
        crate::low::bignum_optsub(&mut pm1.0, &self.p.0, &one.0, 1);
        crate::low::bignum_optsub(&mut qm1.0, &self.q.0, &one.0, 1);
        if crate::low::bignum_cmp_lt(&self.dp.0, &pm1.0) == 0
            || crate::low::bignum_cmp_lt(&self.dq.0, &qm1.0) == 0
            || crate::low::bignum_cmp_lt(&self.iqmp.0, &self.p.0) == 0
            || !crate::low::bignum_eq(&self.d.reduce_even(&pm1)?.0, &self.dp.0)
            || !crate::low::bignum_eq(&self.d.reduce_even(&qm1)?.0, &self.dq.0) {
            return Ok(false);
        }
        let mut e = WideScratch::zero(words)?;
        for (index, byte) in self.public.exponent.iter().rev().enumerate() {
            e.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        Ok(crate::low::bignum_eq(&self.dp.product(&e.reduce_even(&pm1)?)?.reduce_even(&pm1)?.0, &one.0)
            && crate::low::bignum_eq(&self.dq.product(&e.reduce_even(&qm1)?)?.reduce_even(&qm1)?.0, &one.0)
            && crate::low::bignum_eq(&self.q.product(&self.iqmp)?.reduce_even(&self.p)?.0, &one.0))
    }

    fn validate(&self, rng: &mut dyn RandomSource) -> Result<bool, Error> {
        if !self.crt_consistent()? { return Ok(false); }
        Ok(self.p.probable_prime(64, rng)? && self.q.probable_prime(64, rng)?)
    }

    fn decode_unvalidated(decoded: &pkix::RSAPrivateKey<'_>) -> Result<Self, Error> {
        if !matches!(decoded.version, pkix::Version::two_prime) { return Err(Error::OutOfRange); }
        let public = WidePublicComponents::decode(&pkix::RSAPublicKey {
            modulus: decoded.modulus.clone(), publicExponent: decoded.publicExponent.clone(),
        })?;
        // Imported factors can be unbalanced, so do not infer a secret factor
        // width from the modulus. Every private component uses public width.
        let words = public.modulus.len();
        Ok(Self {
            d: WideScratch::from_positive_integer(&decoded.privateExponent, words)?,
            p: WideScratch::from_positive_integer(&decoded.prime1, words)?,
            q: WideScratch::from_positive_integer(&decoded.prime2, words)?,
            dp: WideScratch::from_positive_integer(&decoded.exponent1, words)?,
            dq: WideScratch::from_positive_integer(&decoded.exponent2, words)?,
            iqmp: WideScratch::from_positive_integer(&decoded.coefficient, words)?,
            public,
        })
    }

    fn encode_unvalidated<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let mut n = WideScratch::zero(self.public.modulus.len())?;
        n.0.copy_from_slice(&self.public.modulus);
        let n = n.as_asn1_bytes()?;
        let d = self.d.as_asn1_bytes()?;
        let p = self.p.as_asn1_bytes()?;
        let q = self.q.as_asn1_bytes()?;
        let dp = self.dp.as_asn1_bytes()?;
        let dq = self.dq.as_asn1_bytes()?;
        let iqmp = self.iqmp.as_asn1_bytes()?;
        let exponent = self.public.exponent_as_asn1()?;
        let key = pkix::RSAPrivateKey {
            version: pkix::Version::two_prime,
            modulus: asn1::Integer::new(&n.0),
            publicExponent: asn1::Integer::new(&exponent),
            privateExponent: asn1::Integer::new(&d.0),
            prime1: asn1::Integer::new(&p.0),
            prime2: asn1::Integer::new(&q.0),
            exponent1: asn1::Integer::new(&dp.0),
            exponent2: asn1::Integer::new(&dq.0),
            coefficient: asn1::Integer::new(&iqmp.0),
        };
        let used = key.encode(&mut asn1::Encoder::new(output)).map_err(Error::Asn1Error)?;
        Ok(&output[..used])
    }
}

#[cfg(any(test, feature = "experimental-wide-rsa"))]
impl WidePublicComponents {
    fn decode(decoded: &pkix::RSAPublicKey<'_>) -> Result<Self, Error> {
        if decoded.modulus.is_negative() { return Err(Error::OutOfRange); }
        let bytes = decoded.modulus.as_ref();
        let bytes = &bytes[bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len())..];
        let bits = bytes.len().checked_mul(8)
            .and_then(|bits| bits.checked_sub(bytes.first()?.leading_zeros() as usize))
            .ok_or(Error::OutOfRange)?;
        // Match the signed width used by the Node reference generator; the
        // decoder must never perform an unchecked or unbounded allocation.
        if !(2048..=i32::MAX as usize).contains(&bits) || bytes.last().is_none_or(|b| b & 1 == 0) {
            return Err(Error::OutOfRange);
        }
        if decoded.publicExponent.is_negative() { return Err(Error::OutOfRange); }
        let exponent = decoded.publicExponent.as_ref();
        let exponent = &exponent[exponent.iter().position(|&b| b != 0).unwrap_or(exponent.len())..];
        if exponent.is_empty() || exponent.last().is_none_or(|b| b & 1 == 0)
            || (exponent.len() == 1 && exponent[0] < 3)
            || exponent.len() > bytes.len() || (exponent.len() == bytes.len() && exponent >= bytes) {
            return Err(Error::OutOfRange);
        }
        let mut exponent_copy = wide_bytes(exponent.len())?;
        exponent_copy.copy_from_slice(exponent);
        let words = bytes.len().checked_add(7).ok_or(Error::OutOfRange)? / 8;
        let mut modulus = Vec::new();
        modulus.try_reserve_exact(words).map_err(|_| Error::OutOfRange)?;
        modulus.resize(words, 0u64);
        for (index, byte) in bytes.iter().rev().enumerate() {
            modulus[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        Ok(Self { modulus, exponent: exponent_copy, modulus_bytes: bytes.len() })
    }

    pub(super) fn modulus_bits(&self) -> usize {
        (self.modulus.len() - 1) * 64 + (64 - self.modulus[self.modulus.len() - 1].leading_zeros() as usize)
    }

    pub(super) fn public_op(&self, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        if input.len() > self.modulus_bytes || output.len() != self.modulus_bytes {
            return Err(Error::WrongLength);
        }
        let words = self.modulus.len();
        let mut value = WideScratch::zero(words)?;
        for (index, byte) in input.iter().rev().enumerate() {
            value.0[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        if crate::low::bignum_cmp_lt(&value.0, &self.modulus) == 0 {
            return Err(Error::OutOfRange);
        }
        let mut montifier = WideScratch::zero(words)?;
        let mut temporary = WideScratch::zero(words)?;
        crate::low::bignum_montifier(&mut montifier.0, &self.modulus, &mut temporary.0);
        let mut base = WideScratch::zero(words)?;
        crate::low::bignum_montmul(&mut base.0, &value.0, &montifier.0, &self.modulus);
        value.0.fill(0);
        value.0[0] = 1;
        let mut accum = WideScratch::zero(words)?;
        crate::low::bignum_montmul(&mut accum.0, &value.0, &montifier.0, &self.modulus);
        for &byte in &self.exponent {
            for bit in (0..8).rev() {
                crate::low::bignum_montmul(&mut temporary.0, &accum.0, &accum.0, &self.modulus);
                core::mem::swap(&mut accum, &mut temporary);
                if byte & (1 << bit) != 0 {
                    crate::low::bignum_montmul(&mut temporary.0, &accum.0, &base.0, &self.modulus);
                    core::mem::swap(&mut accum, &mut temporary);
                }
            }
        }
        crate::low::bignum_demont(&mut value.0, &accum.0, &self.modulus);
        for (index, byte) in output.iter_mut().rev().enumerate() {
            *byte = (value.0[index / 8] >> ((index % 8) * 8)) as u8;
        }
        Ok(())
    }

    fn exponent_as_asn1(&self) -> Result<Vec<u8>, Error> {
        let pad = usize::from(self.exponent[0] & 0x80 != 0);
        let mut encoded = wide_bytes(self.exponent.len().checked_add(pad).ok_or(Error::OutOfRange)?)?;
        encoded[pad..].copy_from_slice(&self.exponent);
        Ok(encoded)
    }

    fn encode_pkcs1<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let len = self.modulus.len().checked_mul(8).and_then(|n| n.checked_add(1)).ok_or(Error::OutOfRange)?;
        let mut modulus = Vec::new();
        modulus.try_reserve_exact(len).map_err(|_| Error::OutOfRange)?;
        modulus.resize(len, 0u8);
        for (index, word) in self.modulus.iter().enumerate() {
            let offset = len - (index + 1) * 8;
            modulus[offset..offset + 8].copy_from_slice(&word.to_be_bytes());
        }
        let exponent = self.exponent_as_asn1()?;
        let key = pkix::RSAPublicKey {
            modulus: asn1::Integer::new(&modulus),
            publicExponent: asn1::Integer::new(&exponent),
        };
        let used = key.encode(&mut asn1::Encoder::new(output)).map_err(Error::Asn1Error)?;
        Ok(&output[..used])
    }
}

impl VerifyingKey {
    pub(super) fn standard(&self) -> Result<&rsa_pub::RsaPublicKey, Error> {
        match &self.0 {
            PublicKey::Standard(key) => Ok(key),
            #[cfg(any(test, feature = "experimental-wide-rsa"))]
            PublicKey::Wide(_) => Err(Error::OutOfRange),
        }
    }

    pub(super) fn modulus_len_bytes(&self) -> usize {
        match &self.0 {
            PublicKey::Standard(key) => key.modulus_len_bytes(),
            #[cfg(any(test, feature = "experimental-wide-rsa"))]
            PublicKey::Wide(key) => key.modulus_bytes,
        }
    }
    /// Decodes an RSA public verification key from PKCS#1 DER format.
    ///
    /// This format is defined in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#appendix-A.1.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn from_pkcs1_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs1_der_with_legacy(bytes, false)
    }

    pub(super) fn from_pkcs1_der_with_legacy(bytes: &[u8], legacy: bool) -> Result<Self, Error> {
        let _entry = Entry::new_public();
        let decoded = pkix::RSAPublicKey::from_bytes(bytes).map_err(Error::Asn1Error)?;

        if decoded.modulus.is_negative() {
            return Err(Error::OutOfRange);
        }

        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        if decoded.modulus.as_ref().iter().skip_while(|byte| **byte == 0).count() > rsa_pub::MAX_PUBLIC_MODULUS_BYTES {
            // Strict callers retain the existing u32 exponent contract.
            if !legacy && decoded.publicExponent.as_usize().ok().and_then(|e| u32::try_from(e).ok()).is_none() {
                return Err(Error::OutOfRange);
            }
            return Ok(Self(PublicKey::Wide(WidePublicComponents::decode(&decoded)?)));
        }

        let n = PosInt::from_bytes(decoded.modulus.as_ref())?;
        if decoded.publicExponent.is_negative() { return Err(Error::OutOfRange); }
        let e = PosInt::from_bytes(decoded.publicExponent.as_ref())?;

        let pub_key = rsa_pub::RsaPublicKey::new_import(n, e, legacy)?;

        Ok(Self(PublicKey::Standard(pub_key)))
    }

    /// Decode an RSA `SubjectPublicKeyInfo` DER value.
    pub fn from_spki_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_spki_der_with_legacy(bytes, false)
    }

    pub(super) fn from_spki_der_with_legacy(bytes: &[u8], legacy: bool) -> Result<Self, Error> {
        let _entry = Entry::new_public();
        let decoded = pkix::SubjectPublicKeyInfo::from_bytes(bytes).map_err(Error::Asn1Error)?;
        if decoded.algorithm.algorithm != asn1::oid::rsaEncryption
            || !matches!(decoded.algorithm.parameters, None | Some(asn1::Any::Null(asn1::Null))) {
            return Err(KeyFormatError::MismatchedSpkiAlgorithm.into());
        }
        Self::from_pkcs1_der_with_legacy(decoded.subjectPublicKey.as_octets(), legacy)
    }

    /// Encodes this RSA verification key in SubjectPublicKeyInfo DER format.
    ///
    /// The `SubjectPublicKeyInfo.algorithm` identifier is `rsaEncryption`.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_spki_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_public();

        let mut standard_buffer = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES * 2 + 64];
        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        let wide_len = self.modulus_len_bytes().checked_mul(2).and_then(|n| n.checked_add(64)).ok_or(Error::OutOfRange)?;
        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        let mut wide_buffer = Vec::new();
        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        let pub_key_buffer = if matches!(self.0, PublicKey::Wide(_)) {
            wide_buffer.try_reserve_exact(wide_len).map_err(|_| Error::OutOfRange)?;
            wide_buffer.resize(wide_len, 0);
            self.to_pkcs1_der(&mut wide_buffer)?
        } else {
            self.to_pkcs1_der(&mut standard_buffer)?
        };
        #[cfg(not(any(test, feature = "experimental-wide-rsa")))]
        let pub_key_buffer = self.to_pkcs1_der(&mut standard_buffer)?;

        let spki = pkix::SubjectPublicKeyInfo {
            algorithm: pkix::AlgorithmIdentifier {
                algorithm: asn1::oid::rsaEncryption.clone(),
                parameters: Some(asn1::Any::Null(asn1::Null)),
            },
            subjectPublicKey: asn1::BitString::new(pub_key_buffer),
        };

        let len = spki
            .encode(&mut asn1::Encoder::new(output))
            .map_err(Error::Asn1Error)?;
        Ok(&output[..len])
    }

    /// Encodes this RSA verification key to PKCS#1 DER format.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_pkcs1_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_public();

        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        let key = match &self.0 {
            PublicKey::Standard(key) => key,
            PublicKey::Wide(key) => return key.encode_pkcs1(output),
        };
        #[cfg(not(any(test, feature = "experimental-wide-rsa")))]
        let PublicKey::Standard(key) = &self.0;
        let mut buffer = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES + 1];
        let public_modulus = key.n.to_bytes_asn1(&mut buffer)?;
        let mut exponent_buffer = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES + 1];
        let public_exponent = key.e.to_bytes_asn1(&mut exponent_buffer)?;

        let pub_key = pkix::RSAPublicKey {
            modulus: asn1::Integer::new(public_modulus),
            publicExponent: asn1::Integer::new(public_exponent),
        };
        let used = pub_key
            .encode(&mut asn1::Encoder::new(output))
            .map_err(Error::Asn1Error)?;
        Ok(&output[..used])
    }

    /// Verifies `signature`, using RSASSA-PKCS1-v1_5 with SHA-256.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-256 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    pub fn verify_pkcs1_sha256(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        let hash = hash::Sha256::hash(message);
        self._verify_pkcs1(signature, pkcs1::DIGESTINFO_SHA256, hash.as_ref())
    }

    /// Verifies `signature`, using RSASSA-PKCS1-v1_5 with SHA-384.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-384 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    pub fn verify_pkcs1_sha384(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        let hash = hash::Sha384::hash(message);
        self._verify_pkcs1(signature, pkcs1::DIGESTINFO_SHA384, hash.as_ref())
    }

    /// Verifies `signature`, using RSASSA-PKCS1-v1_5 with SHA-512.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-512 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    pub fn verify_pkcs1_sha512(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        let hash = hash::Sha512::hash(message);
        self._verify_pkcs1(signature, pkcs1::DIGESTINFO_SHA512, hash.as_ref())
    }

    fn _verify_pkcs1(
        &self,
        signature: &[u8],
        digest_info: &[u8],
        hash: &[u8],
    ) -> Result<(), Error> {
        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        if let PublicKey::Wide(key) = &self.0 {
            if signature.len() != key.modulus_bytes { return Err(Error::BadSignature); }
            let mut actual = wide_bytes(key.modulus_bytes)?;
            key.public_op(signature, &mut actual).map_err(|_| Error::BadSignature)?;
            let mut expected = wide_bytes(key.modulus_bytes)?;
            pkcs1::encode_pkcs1_sig(&mut expected, digest_info, hash);
            return if crate::low::ct_equal(&actual, &expected) { Ok(()) } else { Err(Error::BadSignature) };
        }
        // RFC8017 8.2.2 step 1: the signature must be exactly `k` octets.
        if signature.len() != self.standard()?.modulus_len_bytes()
            || self.standard()?.modulus_len_bytes() < digest_info.len() + hash.len() + 11 {
            return Err(Error::BadSignature);
        }
        let c = PosInt::from_bytes(signature).map_err(|_| Error::BadSignature)?;
        let m = self.standard()?.public_op(c).map_err(|_| Error::BadSignature)?;

        let mut m_bytes = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m_bytes = m.to_bytes(&mut m_bytes)?;

        let mut actual_m = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let actual_m = &mut actual_m[..self.standard()?.modulus_len_bytes()];
        pkcs1::encode_pkcs1_sig(actual_m, digest_info, hash);

        let k = actual_m.len();
        if m_bytes.len() < k || m_bytes[..m_bytes.len() - k].iter().any(|&b| b != 0) {
            return Err(Error::BadSignature);
        }
        match actual_m == &m_bytes[m_bytes.len() - k..] {
            true => Ok(()),
            false => Err(Error::BadSignature),
        }
    }

    /// Verifies `signature`, using RSASSA-PSS with SHA-256.
    ///
    /// `saltLength` is fixed as 32 bytes; this is the most common
    /// option when used with SHA-256.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-256 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn verify_pss_sha256(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        if matches!(self.0, PublicKey::Wide(_)) {
            return self.verify_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha256, hash::Sha256::hash(message).as_ref(), signature, super::rsa_prehashed::PssVerifySalt::Digest);
        }
        if self.standard()?.n.len_bits() % 64 != 0 {
            return self.verify_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha256, hash::Sha256::hash(message).as_ref(), signature, super::rsa_prehashed::PssVerifySalt::Digest);
        }
        self._verify_pss::<hash::Sha256>(signature, message)
    }

    /// Verifies `signature`, using RSASSA-PSS with SHA-384.
    ///
    /// `saltLength` is fixed as 48 bytes; this is the most common
    /// option when used with SHA-384.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-384 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn verify_pss_sha384(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        if matches!(self.0, PublicKey::Wide(_)) {
            return self.verify_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha384, hash::Sha384::hash(message).as_ref(), signature, super::rsa_prehashed::PssVerifySalt::Digest);
        }
        if self.standard()?.n.len_bits() % 64 != 0 {
            return self.verify_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha384, hash::Sha384::hash(message).as_ref(), signature, super::rsa_prehashed::PssVerifySalt::Digest);
        }
        self._verify_pss::<hash::Sha384>(signature, message)
    }

    /// Verifies `signature`, using RSASSA-PSS with SHA-512.
    ///
    /// `saltLength` is fixed as 64 bytes; this is the most common
    /// option when used with SHA-512.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-512 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn verify_pss_sha512(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        #[cfg(any(test, feature = "experimental-wide-rsa"))]
        if matches!(self.0, PublicKey::Wide(_)) {
            return self.verify_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha512, hash::Sha512::hash(message).as_ref(), signature, super::rsa_prehashed::PssVerifySalt::Digest);
        }
        if self.standard()?.n.len_bits() % 64 != 0 {
            return self.verify_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha512, hash::Sha512::hash(message).as_ref(), signature, super::rsa_prehashed::PssVerifySalt::Digest);
        }
        self._verify_pss::<hash::Sha512>(signature, message)
    }

    fn _verify_pss<H: Hash>(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let hash = H::hash(message);

        // RFC8017 8.1.2 step 1: the signature must be exactly `k` octets.
        if signature.len() != self.standard()?.modulus_len_bytes() {
            return Err(Error::BadSignature);
        }
        let c = PosInt::from_bytes(signature).map_err(|_| Error::BadSignature)?;
        let m = self.standard()?.public_op(c).map_err(|_| Error::BadSignature)?;

        let mut m_bytes = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m_bytes_len = m.to_bytes(&mut m_bytes)?.len();

        pkcs1::verify_pss_sig::<H>(&mut m_bytes[..m_bytes_len], hash.as_ref())
    }
}

/// Experimental request-sized RSA signing key.
///
/// This API is not qualified for production: generation and imported-key
/// validation have secret-dependent behavior, and private operations require
/// independent side-channel review. Memory and runtime grow with the public
/// modulus width. Callers must bound untrusted widths before calling this API;
/// allocation reservation cannot prevent operating-system overcommit failures.
/// Allocation failures are reported as `OutOfRange`.
#[cfg(any(test, feature = "experimental-wide-rsa"))]
#[cfg_attr(all(test, not(feature = "experimental-wide-rsa")), allow(unreachable_pub))]
pub struct WideSigningKey(WidePrivateComponents);

#[cfg(any(test, feature = "experimental-wide-rsa"))]
#[cfg_attr(all(test, not(feature = "experimental-wide-rsa")), allow(unreachable_pub))]
impl WideSigningKey {
    /// Generate a key using the requested modulus width and odd public exponent.
    pub fn generate_with_parameters(bits: usize, exponent: u32) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        let key = WidePrivateComponents::generate_unqualified(bits, exponent, &mut SystemRandom, &mut SystemRandom)?;
        if !key.crt_consistent()? { return Err(Error::OutOfRange); }
        Ok(Self(key))
    }

    /// Decode and validate a two-prime PKCS#1 RSA private key.
    pub fn from_pkcs1_der(bytes: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        let decoded = pkix::RSAPrivateKey::from_bytes(bytes).map_err(Error::Asn1Error)?;
        let key = WidePrivateComponents::decode_unvalidated(&decoded)?;
        if !key.validate(&mut SystemRandom)? { return Err(Error::OutOfRange); }
        Ok(Self(key))
    }

    /// Decode and validate a PKCS#8 RSA private key.
    ///
    /// Trailing bytes are rejected. If a PKCS#8 v2 public key is present,
    /// it must match the private key's public components.
    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        pkix::OneAsymmetricKey::from_bytes(bytes).map_err(Error::Asn1Error)?;
        let envelope = pkcs8::Key::decode(bytes, &asn1::oid::rsaEncryption, Some(asn1::Any::Null(asn1::Null)))
            .or_else(|_| pkcs8::Key::decode(bytes, &asn1::oid::rsaEncryption, None))?;
        if let Some(public) = envelope.public_key() {
            let public = pkix::RSAPublicKey::from_bytes(public).map_err(Error::Asn1Error)?;
            let public = WidePublicComponents::decode(&public)?;
            let private = pkix::RSAPrivateKey::from_bytes(envelope.private_key()).map_err(Error::Asn1Error)?;
            let private_public = WidePublicComponents::decode(&pkix::RSAPublicKey {
                modulus: private.modulus.clone(), publicExponent: private.publicExponent.clone(),
            })?;
            if public.exponent != private_public.exponent
                || !crate::low::bignum_eq(&public.modulus, &private_public.modulus) {
                return Err(KeyFormatError::MismatchedPkcs8PublicKey.into());
            }
        }
        Self::from_pkcs1_der(envelope.private_key())
    }

    /// Encode the private key as PKCS#1 DER into `output`.
    pub fn to_pkcs1_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let len = match self.0.encode_unvalidated(output) {
            Ok(encoded) => encoded.len(),
            Err(error) => { zeroise(output); return Err(error); }
        };
        Ok(&output[..len])
    }

    /// Encode the private key as PKCS#8 DER into `output`.
    pub fn to_pkcs8_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let len = self.0.public.modulus_bytes.checked_mul(8).and_then(|n| n.checked_add(128)).ok_or(Error::OutOfRange)?;
        let mut inner = WideSecretBytes(wide_bytes(len)?);
        let encoded = self.0.encode_unvalidated(&mut inner.0)?;
        let len = match pkcs8::Key::construct(encoded, None, asn1::oid::rsaEncryption.clone(), Some(asn1::Any::Null(asn1::Null))).encode(output) {
            Ok(encoded) => encoded.len(),
            Err(error) => { zeroise(output); return Err(error); }
        };
        Ok(&output[..len])
    }

    /// Construct the matching public key, returning an allocation error if it cannot be copied.
    pub fn try_public_key(&self) -> Result<VerifyingKey, Error> {
        let _entry = Entry::new_public();
        let source = &self.0.public;
        let mut modulus = Vec::new();
        modulus.try_reserve_exact(source.modulus.len()).map_err(|_| Error::OutOfRange)?;
        modulus.extend_from_slice(&source.modulus);
        Ok(VerifyingKey(PublicKey::Wide(WidePublicComponents {
            modulus, exponent: {
                let mut exponent = wide_bytes(source.exponent.len())?;
                exponent.copy_from_slice(&source.exponent);
                exponent
            }, modulus_bytes: source.modulus_bytes,
        })))
    }

    /// Return the modulus length in bytes, which is also the signature length.
    pub fn modulus_len_bytes(&self) -> usize { self.0.public.modulus_bytes }

    /// Sign a message using RSASSA-PKCS1-v1_5 with SHA-256.
    ///
    /// `signature` must have at least [`Self::modulus_len_bytes`] bytes.
    /// Returns `WrongLength` when the buffer is too small.
    pub fn sign_pkcs1_sha256<'a>(&self, signature: &'a mut [u8], message: &[u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let k = self.0.public.modulus_bytes;
        if signature.len() < k { return Err(Error::WrongLength); }
        let mut encoded = WideSecretBytes(wide_bytes(k)?);
        let digest = hash::Sha256::hash(message);
        pkcs1::encode_pkcs1_sig(&mut encoded.0, pkcs1::DIGESTINFO_SHA256, digest.as_ref());
        self.0.blinded_private_op_unqualified(&encoded.0, &mut signature[..k], &mut SystemRandom)?;
        Ok(&signature[..k])
    }

    /// Sign a precomputed digest using RSA-PSS and an independently chosen MGF1 hash.
    ///
    /// `signature` must have at least [`Self::modulus_len_bytes`] bytes.
    pub fn sign_pss_prehashed_with_mgf1<'a>(
        &self, params: super::rsa_prehashed::PssParameters, digest: &[u8],
        salt: super::rsa_prehashed::PssSignSalt, signature: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        super::rsa_prehashed::validate_hash(params.digest, digest)?;
        let (k, em_len, mask) = super::rsa_prehashed::modulus_and_em_len(self.0.public.modulus_bits())?;
        if signature.len() < k { return Err(Error::WrongLength); }
        let mut encoded = WideSecretBytes(wide_bytes(k)?);
        super::rsa_prehashed::emsa_pss_encode(params, digest, salt, mask, &mut encoded.0[k - em_len..])?;
        self.0.blinded_private_op_unqualified(&encoded.0, &mut signature[..k], &mut SystemRandom)?;
        Ok(&signature[..k])
    }

    /// Decrypt RSAES-OAEP ciphertext, writing plaintext only after validation.
    pub fn decrypt_oaep<'a>(
        &self, ciphertext: &[u8], label: &[u8], params: crate::high::oaep::OaepParameters,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
        let _entry = Entry::new_secret();
        let k = self.modulus_len_bytes();
        let h = params.digest.size();
        if ciphertext.len() != k || k < 2 * h + 2 { return Err(Error::DecryptFailed); }
        let mut encoded = WideSecretBytes(wide_bytes(k)?);
        self.0.blinded_private_op_unqualified(ciphertext, &mut encoded.0, &mut SystemRandom)
            .map_err(|_| Error::DecryptFailed)?;
        crate::low::ct::secret_slice(&encoded.0);
        let (leading, tail) = encoded.0.split_at_mut(1);
        let (seed, db) = tail.split_at_mut(h);
        super::oaep::mgf1_xor(params.mgf1_digest, db, seed);
        super::oaep::mgf1_xor(params.mgf1_digest, seed, db);
        struct LabelHash([u8; 64]);
        impl Drop for LabelHash { fn drop(&mut self) { zeroise(&mut self.0); } }
        let mut label_hash = LabelHash([0u8; 64]);
        params.digest.hash(&[label], &mut label_hash.0);
        let mut valid = leading[0].ct_eq(&0) & db[..h].ct_eq(&label_hash.0[..h]);
        let mut looking = Choice::from(1);
        let mut start = 0u32;
        for (index, byte) in db[h..].iter().enumerate() {
            let zero = byte.ct_eq(&0);
            let one = byte.ct_eq(&1);
            valid &= !looking | zero | one;
            start = u32::conditional_select(&start, &((index + 1) as u32), looking & one);
            looking &= !one;
        }
        valid &= !looking;
        if !crate::low::ct::into_public(bool::from(valid)) { return Err(Error::DecryptFailed); }
        let start = crate::low::ct::into_public(start) as usize;
        let message = &db[h + start..];
        if output.len() < message.len() { return Err(Error::WrongLength); }
        output[..message.len()].copy_from_slice(message);
        crate::low::ct::public_slice(&output[..message.len()]);
        Ok(&output[..message.len()])
    }
}

/// An RSA signing private key.
///
/// Keys supported by this library have public moduli between
/// 2048- and 8192-bits.  Only two-prime RSA keys are supported.
///
/// You can generate a new key using [`SigningKey::generate()`], and then
/// serialize it using [`SigningKey::to_pkcs1_der()`] or [`SigningKey::to_pkcs8_der()`].
///
/// ```
/// use graviola::signing::rsa::{KeySize, SigningKey};
/// use tempfile::TempDir;
/// let key = SigningKey::generate(KeySize::Rsa2048)?;
/// let mut buffer = [0u8; 2048];
/// let buffer = key.to_pkcs8_der(&mut buffer)?;
/// let tmp_dir = TempDir::new()?;
/// std::fs::write(tmp_dir.path().join("key.der"), buffer)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// You can decode an existing key using [`SigningKey::from_pkcs1_der()`]
/// or [`SigningKey::from_pkcs8_der()`], depending on the format you have it in.
pub struct SigningKey(pub(super) rsa_priv::RsaPrivateKey);

impl SigningKey {
    /// Generates a new RSA signing key.
    ///
    /// `size` is the desired key size.  This library supports a selection of common key sizes.
    ///
    /// Key generation is a slow process, especially for larger key sizes.  As an indication,
    /// an 2048-bit key takes about 30 milliseconds, while an 8192-bit key may take 15 seconds or more.
    /// The time required is non-deterministic, and does not have an upper bound.
    ///
    /// # Warning
    /// Unlike other private key operations in Graviola, RSA key generation is not side-channel safe.
    /// Avoid generating keys in untrusted multi-tenant or physical environments.
    pub fn generate(size: KeySize) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        rsa_priv::RsaPrivateKey::generate(size, &mut SystemRandom, &mut SystemRandom)
            .map(SigningKey)
    }

    /// Generate a key with a 2048 to 8192 bit modulus and an odd exponent of at least 3.
    ///
    /// The time required is unbounded. As with [`Self::generate`], this operation is
    /// not side-channel safe; avoid untrusted multi-tenant or physical environments.
    pub fn generate_with_parameters(bits: usize, exponent: u32) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        rsa_priv::RsaPrivateKey::generate_with_parameters(
            bits, exponent, &mut SystemRandom, &mut SystemRandom,
        ).map(SigningKey)
    }

    /// Decodes an RSA signing key from PKCS#1 DER format.
    ///
    /// This format is defined in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#appendix-A.1.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn from_pkcs1_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs1_der_with_legacy(bytes, false)
    }

    pub(super) fn from_pkcs1_der_with_legacy(bytes: &[u8], legacy: bool) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        let decoded = pkix::RSAPrivateKey::from_bytes(bytes).map_err(Error::Asn1Error)?;

        if !matches!(decoded.version, pkix::Version::two_prime) {
            return Err(Error::OutOfRange);
        }

        if [&decoded.modulus, &decoded.privateExponent, &decoded.prime1, &decoded.prime2,
            &decoded.exponent1, &decoded.exponent2, &decoded.coefficient]
            .iter().any(|integer| integer.is_negative()) {
            return Err(Error::OutOfRange);
        }

        let n = PosInt::from_bytes(decoded.modulus.as_ref())?;
        if decoded.publicExponent.is_negative() { return Err(Error::OutOfRange); }
        let e = PosInt::from_bytes(decoded.publicExponent.as_ref())?;

        let p = PosInt::from_bytes(decoded.prime1.as_ref())?;
        let q = PosInt::from_bytes(decoded.prime2.as_ref())?;
        let d = PosInt::from_bytes(decoded.privateExponent.as_ref())?;
        let dp = PosInt::from_bytes(decoded.exponent1.as_ref())?;
        let dq = PosInt::from_bytes(decoded.exponent2.as_ref())?;
        let iqmp = PosInt::from_bytes(decoded.coefficient.as_ref())?;

        let priv_key = rsa_priv::RsaPrivateKey::import(p, q, d, dp, dq, iqmp, n, e, legacy)?;
        Ok(Self(priv_key))
    }

    /// Encodes an RSA signing key to PKCS#1 DER format.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_pkcs1_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();

        let mut buf = rsa_priv::RsaComponentsBuffer::default();
        let components = self.0.encode_components(&mut buf)?;

        let used = pkix::RSAPrivateKey {
            version: pkix::Version::two_prime,
            modulus: asn1::Integer::new(components.public_modulus),
            publicExponent: asn1::Integer::new(components.public_exponent),
            prime1: asn1::Integer::new(components.p),
            prime2: asn1::Integer::new(components.q),
            privateExponent: asn1::Integer::new(components.d),
            exponent1: asn1::Integer::new(components.dp),
            exponent2: asn1::Integer::new(components.dq),
            coefficient: asn1::Integer::new(components.iqmp),
        }
        .encode(&mut asn1::Encoder::new(output))
        .map_err(Error::Asn1Error)?;

        output.get(..used).ok_or(Error::WrongLength)
    }

    // this is an over-estimate
    const MAX_PKCS1_BUFFER_LEN: usize = rsa_priv::RsaComponentsBuffer::LEN + 128;

    /// Encodes an RSA signing key to PKCS#8 DER format.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_pkcs8_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();

        let mut pkcs1_buffer = [0u8; Self::MAX_PKCS1_BUFFER_LEN];

        let rc = pkcs8::Key::construct(
            self.to_pkcs1_der(&mut pkcs1_buffer)?,
            None,
            asn1::oid::rsaEncryption.clone(),
            Some(asn1::Any::Null(asn1::Null)),
        )
        .encode(output);

        zeroise(&mut pkcs1_buffer);

        rc
    }

    /// Decodes an RSA signing key from PKCS#8 DER format.
    ///
    /// This format is defined in
    /// [RFC5208](https://datatracker.ietf.org/doc/html/rfc5208#section-5)
    /// (and earlier standards, including the original PKCS#8 standard).
    ///
    /// `privateKeyAlgorithm` inside this encoding must be `rsaEncryption`.
    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs8_der_with_legacy(bytes, false)
    }

    pub(super) fn from_pkcs8_der_with_legacy(bytes: &[u8], legacy: bool) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        pkcs8::Key::decode(
            bytes,
            &asn1::oid::rsaEncryption,
            Some(asn1::Any::Null(asn1::Null)),
        )
        .or_else(|_| pkcs8::Key::decode(bytes, &asn1::oid::rsaEncryption, None))
        .and_then(|k| Self::from_pkcs1_der_with_legacy(k.private_key(), legacy))
    }

    /// Returns the matching public key.
    pub fn public_key(&self) -> VerifyingKey {
        let _entry = Entry::new_public();
        VerifyingKey(PublicKey::Standard(self.0.public_key()))
    }

    /// Returns the public modulus length, in bytes.
    pub fn modulus_len_bytes(&self) -> usize {
        let _entry = Entry::new_public();
        self.0.public_key().modulus_len_bytes()
    }

    /// Signs `message`, using RSASSA-PKCS1-v1_5 with SHA-256.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PKCS1-v1_5 is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pkcs1_sha256<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let hash = hash::Sha256::hash(message);
        self._sign_pkcs1(signature, pkcs1::DIGESTINFO_SHA256, hash.as_ref())
    }

    /// Signs `message`, using RSASSA-PKCS1-v1_5 with SHA-384.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PKCS1-v1_5 is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pkcs1_sha384<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let hash = hash::Sha384::hash(message);
        self._sign_pkcs1(signature, pkcs1::DIGESTINFO_SHA384, hash.as_ref())
    }

    /// Signs `message`, using RSASSA-PKCS1-v1_5 with SHA-512.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PKCS1-v1_5 is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pkcs1_sha512<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let hash = hash::Sha512::hash(message);
        self._sign_pkcs1(signature, pkcs1::DIGESTINFO_SHA512, hash.as_ref())
    }

    /// Signs `message`, using RSASSA-PSS with SHA-256.
    ///
    /// `saltLength` is fixed as 32 bytes; this is the most common
    /// option when used with SHA-256.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pss_sha256<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        if self.0.public_key().n.len_bits() % 64 != 0 {
            return self.sign_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha256, hash::Sha256::hash(message).as_ref(), super::rsa_prehashed::PssSignSalt::Digest, signature);
        }
        self._sign_pss::<hash::Sha256>(signature, message)
    }

    /// Signs `message`, using RSASSA-PSS with SHA-384.
    ///
    /// `saltLength` is fixed as 48 bytes; this is the most common
    /// option when used with SHA-384.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pss_sha384<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        if self.0.public_key().n.len_bits() % 64 != 0 {
            return self.sign_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha384, hash::Sha384::hash(message).as_ref(), super::rsa_prehashed::PssSignSalt::Digest, signature);
        }
        self._sign_pss::<hash::Sha384>(signature, message)
    }

    /// Signs `message`, using RSASSA-PSS with SHA-512.
    ///
    /// `saltLength` is fixed as 64 bytes; this is the most common
    /// option when used with SHA-512.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pss_sha512<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        if self.0.public_key().n.len_bits() % 64 != 0 {
            return self.sign_pss_prehashed(super::rsa_prehashed::SignatureDigest::Sha512, hash::Sha512::hash(message).as_ref(), super::rsa_prehashed::PssSignSalt::Digest, signature);
        }
        self._sign_pss::<hash::Sha512>(signature, message)
    }

    fn _sign_pkcs1<'a>(
        &self,
        signature: &'a mut [u8],
        digest_info: &[u8],
        hash: &[u8],
    ) -> Result<&'a [u8], Error> {
        if signature.len() < self.0.modulus_len_bytes()
            || self.0.modulus_len_bytes() < digest_info.len() + hash.len() + 11 {
            return Err(Error::OutOfRange);
        }

        let mut m = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m = &mut m[..self.0.modulus_len_bytes()];
        pkcs1::encode_pkcs1_sig(m, digest_info, hash);

        let m = PosInt::from_bytes(m)?;
        let c = self.0.private_op(&m).map_err(|_| Error::BadSignature)?;
        let mut bytes = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let bytes = c.to_bytes(&mut bytes)?;
        let k = self.0.modulus_len_bytes();
        let take = bytes.len().min(k);
        if bytes[..bytes.len() - take].iter().any(|&b| b != 0) {
            return Err(Error::BadSignature);
        }
        signature[..k - take].fill(0);
        signature[k - take..k].copy_from_slice(&bytes[bytes.len() - take..]);
        Ok(&signature[..k])
    }

    fn _sign_pss<'a, H: Hash>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        if signature.len() < self.0.modulus_len_bytes() {
            return Err(Error::OutOfRange);
        }

        let hash = H::hash(message);
        if self.0.modulus_len_bytes() < 2 * hash.as_ref().len() + 2 {
            return Err(Error::OutOfRange);
        }

        let mut m = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m = &mut m[..self.0.modulus_len_bytes()];

        pkcs1::encode_pss_sig::<H>(m, &mut SystemRandom, hash.as_ref())?;
        let m = PosInt::from_bytes(m)?;
        let c = self.0.private_op(&m).map_err(|_| Error::BadSignature)?;
        c.to_bytes(signature)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn wide_generated_prime_uses_all_witnesses() {
        struct Witnesses<'a>(usize, &'a [u8]);
        impl RandomSource for Witnesses<'_> {
            fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
                out.fill(0);
                self.0 += 1;
                if self.0 == 3 || self.0 == 4 {
                    out.copy_from_slice(self.1);
                    if self.0 == 3 { *out.last_mut().ok_or(Error::WrongLength)? -= 1; }
                } else {
                    *out.last_mut().ok_or(Error::WrongLength)? = if self.0 <= 2 { (self.0 - 1) as u8 } else { 2 };
                }
                Ok(())
            }
        }
        let fixture = include_str!("../testdata/rsa.phi-not-coprime-e.2048.txt");
        let bytes: Vec<u8> = fixture.split_whitespace().flat_map(|line| {
            (0..line.len()).step_by(2).map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
        }).collect();
        let mut candidates = crate::mid::rng::SliceRandomSource(&bytes[..128]);
        let mut witnesses = Witnesses(0, &bytes[..128]);
        let candidate = WideScratch::generate_prime(1024, 32, &mut candidates, &mut witnesses).unwrap();
        assert_eq!(witnesses.0, 68);
        let mut witnesses = Witnesses(0, &bytes[..128]);
        assert!(candidate.probable_prime(rsa_priv::generation_miller_rabin_rounds(2049), &mut witnesses).unwrap());
        assert_eq!(witnesses.0, 132);
    }

    #[test]
    fn stock_wide_private_components_roundtrip_without_accepting_key() {
        let stock = include_bytes!("rsa/rsa8256.stock.pkcs1.der");
        let decoded = pkix::RSAPrivateKey::from_bytes(stock).unwrap();
        let mut key = WidePrivateComponents::decode_unvalidated(&decoded).unwrap();
        assert_eq!(key.public.modulus.len(), 129);
        assert_eq!(key.d.0.len(), 129);
        assert_eq!(key.p.0.len(), 129);
        assert!(key.factors_match_modulus().unwrap());
        assert!(key.crt_consistent().unwrap());
        let one = WideScratch::word(129, 1).unwrap();
        let phi = key.p.sub(&one).unwrap().product(&key.q.sub(&one).unwrap()).unwrap();
        let mut exponent = WideScratch::zero(phi.0.len()).unwrap();
        for (i, b) in key.public.exponent.iter().rev().enumerate() { exponent.0[i / 8] |= u64::from(*b) << ((i % 8) * 8); }
        let inverse = exponent.invert_vartime(&phi).unwrap().unwrap();
        assert!(crate::low::bignum_eq(&inverse.reduce_even(&key.p.sub(&one).unwrap()).unwrap().0, &key.dp.0));
        assert!(crate::low::bignum_eq(&inverse.reduce_even(&key.q.sub(&one).unwrap()).unwrap().0, &key.dq.0));
        assert!(key.p.probable_prime(1, &mut SystemRandom).unwrap());
        assert!(key.q.probable_prime(1, &mut SystemRandom).unwrap());
        assert_eq!(key.p.probable_prime(1, &mut crate::mid::rng::SliceRandomSource(&[])), Err(Error::RngFailed));
        let mut result = [0u8; 1032];
        key.private_op_unvalidated(&[42], &mut result).unwrap();
        assert_eq!(&result, include_bytes!("rsa/rsa8256.stock.private-raw.bin"));
        let mut blinding_factor = [0u8; 1032];
        blinding_factor[1031] = 2;
        key.blinded_private_op_unqualified(&[42], &mut result, &mut crate::mid::rng::SliceRandomSource(&blinding_factor)).unwrap();
        assert_eq!(&result, include_bytes!("rsa/rsa8256.stock.private-raw.bin"));
        result.fill(0xa5);
        assert_eq!(key.blinded_private_op_unqualified(&[42], &mut result, &mut crate::mid::rng::SliceRandomSource(&[])), Err(Error::RngFailed));
        assert!(result.iter().all(|&byte| byte == 0xa5));
        key.d.0[0] ^= 2;
        result.fill(0xa5);
        assert_eq!(key.private_op_unvalidated(&[42], &mut result), Err(Error::DecryptFailed));
        assert!(result.iter().all(|&byte| byte == 0xa5));
        assert_eq!(key.blinded_private_op_unqualified(&[42], &mut result, &mut crate::mid::rng::SliceRandomSource(&blinding_factor)), Err(Error::DecryptFailed));
        assert!(result.iter().all(|&byte| byte == 0xa5));
        key.d.0[0] ^= 2;
        let mut encoded = [0u8; 8192];
        assert_eq!(key.encode_unvalidated(&mut encoded).unwrap(), stock);
        key.dp.0[0] ^= 2;
        assert!(!key.crt_consistent().unwrap());
        key.dp.0[0] ^= 2;
        key.dq.0[0] ^= 2;
        assert!(!key.crt_consistent().unwrap());
        key.dq.0[0] ^= 2;
        key.iqmp.0[0] ^= 2;
        assert!(!key.crt_consistent().unwrap());
        key.iqmp.0[0] ^= 2;
        key.d.0[0] ^= 2;
        assert!(!key.crt_consistent().unwrap());
        key.d.0[0] ^= 2;
        key.p.0[0] ^= 2;
        assert!(!key.factors_match_modulus().unwrap());
        assert!(!key.crt_consistent().unwrap());
        let invalid = key.encode_unvalidated(&mut encoded).unwrap();
        assert!(matches!(WideSigningKey::from_pkcs1_der(invalid), Err(Error::OutOfRange)));
        assert!(matches!(SigningKey::from_pkcs1_der(stock), Err(Error::OutOfRange)));
    }

    #[test]
    fn stock_wide_private_components_validate_full_rounds() {
        let stock = include_bytes!("rsa/rsa8256.stock.pkcs1.der");
        let key = WideSigningKey::from_pkcs1_der(stock).unwrap();
        let public = key.try_public_key().unwrap();
        let mut signature = [0u8; 1032];
        let signature = key.sign_pkcs1_sha256(&mut signature, b"wide rsa interop").unwrap();
        assert_eq!(signature, include_bytes!("rsa/rsa8256.stock.pkcs1.sig"));
        public.verify_pkcs1_sha256(signature, b"wide rsa interop").unwrap();
        let params = super::super::rsa_prehashed::PssParameters {
            digest: super::super::rsa_prehashed::SignatureDigest::Sha256,
            mgf1_digest: crate::high::oaep::OaepDigest::Sha256,
        };
        let digest = hash::Sha256::hash(b"wide rsa interop");
        let mut pss = [0u8; 1032];
        key.sign_pss_prehashed_with_mgf1(params, digest.as_ref(), super::super::rsa_prehashed::PssSignSalt::Exact(32), &mut pss).unwrap();
        public.verify_pss_prehashed_with_mgf1(params, digest.as_ref(), &pss, super::super::rsa_prehashed::PssVerifySalt::Exact(32)).unwrap();
        let oaep = crate::high::oaep::OaepParameters {
            digest: crate::high::oaep::OaepDigest::Sha256,
            mgf1_digest: crate::high::oaep::OaepDigest::Sha256,
        };
        let ciphertext = include_bytes!("rsa/rsa8256.stock.oaep.bin");
        let mut plaintext = [0u8; 64];
        assert_eq!(key.decrypt_oaep(ciphertext, b"wide label", oaep, &mut plaintext).unwrap(), b"wide oaep stock");
        plaintext.fill(0xa5);
        assert!(matches!(key.decrypt_oaep(ciphertext, b"wrong label", oaep, &mut plaintext), Err(Error::DecryptFailed)));
        assert!(plaintext.iter().all(|&byte| byte == 0xa5));
        let mut short = [0xa5; 2];
        assert!(matches!(key.decrypt_oaep(ciphertext, b"wide label", oaep, &mut short), Err(Error::WrongLength)));
        assert_eq!(short, [0xa5; 2]);
        let mut encoded = [0u8; 8192];
        assert_eq!(key.to_pkcs1_der(&mut encoded).unwrap(), stock);
        let mut pkcs8 = [0u8; 8192];
        let pkcs8 = key.to_pkcs8_der(&mut pkcs8).unwrap();
        let parsed = pkcs8::Key::decode(pkcs8, &asn1::oid::rsaEncryption, Some(asn1::Any::Null(asn1::Null))).unwrap();
        assert_eq!(parsed.private_key(), stock);
    }

    #[test]
    fn wide_import_accepts_unbalanced_prime_factors_in_both_orders() {
        // Derived from the public Node test fixtures rsa8192.unbalanced.jwk.json
        // and rsa-legacy-keys.json (1024-bit entry), with e = 65537.
        for der in [
            include_bytes!("../../tests/fixtures/512.pkcs1.der").as_slice(),
            include_bytes!("../../tests/fixtures/512-swapped.pkcs1.der").as_slice(),
            include_bytes!("../../tests/fixtures/tiny.pkcs1.der").as_slice(),
            include_bytes!("../../tests/fixtures/tiny-swapped.pkcs1.der").as_slice(),
            include_bytes!("../../tests/fixtures/mr-boundary.pkcs1.der").as_slice(),
            include_bytes!("../../tests/fixtures/mr-boundary-swapped.pkcs1.der").as_slice(),
        ] {
            let key = WideSigningKey::from_pkcs1_der(der).unwrap();
            let public = key.try_public_key().unwrap();
            let mut output = vec![0u8; key.modulus_len_bytes()];
            let signature = key.sign_pkcs1_sha256(&mut output, b"unequal factors").unwrap();
            public.verify_pkcs1_sha256(signature, b"unequal factors").unwrap();
            let decoded = pkix::RSAPrivateKey::from_bytes(der).unwrap();
            let mut components = WidePrivateComponents::decode_unvalidated(&decoded).unwrap();
            components.dp.0[0] ^= 2;
            assert!(!components.crt_consistent().unwrap());
            components.dp.0[0] ^= 2;
            components.d.0[0] ^= 2;
            output.fill(0xa5);
            assert_eq!(components.private_op_unvalidated(&[42], &mut output), Err(Error::DecryptFailed));
            assert!(output.iter().all(|&byte| byte == 0xa5));
        }
    }

    #[test]
    fn wide_import_checks_primality_after_consistent_crt() {
        // Composite p = 3 * the public 4097-bit fixture prime; all CRT
        // relationships are internally consistent for (p - 1) * (q - 1).
        let der = include_bytes!("../../tests/fixtures/composite.pkcs1.der");
        let decoded = pkix::RSAPrivateKey::from_bytes(der).unwrap();
        let components = WidePrivateComponents::decode_unvalidated(&decoded).unwrap();
        assert!(components.crt_consistent().unwrap());
        assert!(!components.validate(&mut SystemRandom).unwrap());
        assert!(matches!(WideSigningKey::from_pkcs1_der(der), Err(Error::OutOfRange)));
    }

    #[test]
    fn wide_small_primes_are_decided_exactly() {
        for (value, expected) in [(1, false), (3, true), (5, true), (9, false),
                                  (15, false), (743, true), (1021, true), (1023, false)] {
            let candidate = WideScratch::word(16, value).unwrap();
            assert_eq!(candidate.probable_prime(64, &mut crate::mid::rng::SliceRandomSource(&[])), Ok(expected));
        }
        let candidate = WideScratch::word(16, 1031).unwrap();
        assert_eq!(candidate.probable_prime(64, &mut crate::mid::rng::SliceRandomSource(&[])), Err(Error::RngFailed));
    }

    #[test]
    fn wide_prime_check_rejects_base_two_pseudoprime() {
        struct BaseThree;
        impl RandomSource for BaseThree {
            fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
                output.fill(0);
                *output.last_mut().ok_or(Error::WrongLength)? = 3;
                Ok(())
            }
        }
        // 2^67 - 1 is composite but passes a base-two strong probable-prime test.
        let candidate = asn1::Integer::new(&[0x07, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let candidate = WideScratch::from_positive_integer(&candidate, 16).unwrap();
        assert_eq!(candidate.probable_prime(1, &mut BaseThree), Ok(false));
    }

    #[test]
    fn request_sized_generation_odd_width_and_exponent() {
        struct PartialFailure;
        impl RandomSource for PartialFailure {
            fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
                let half = output.len() / 2;
                output[..half].fill(0xa5);
                Err(Error::RngFailed)
            }
        }
        for exponent in [3, 65539, u32::MAX] {
            let key = WidePrivateComponents::generate_unqualified(2049, exponent, &mut SystemRandom, &mut SystemRandom).unwrap();
            assert_eq!(key.public.modulus_bits(), 2049);
            assert_eq!(key.public.exponent, exponent.to_be_bytes().iter().skip_while(|&&b| b == 0).copied().collect::<Vec<_>>());
            assert!(key.crt_consistent().unwrap());
            let mut signature = vec![0u8; key.public.modulus_bytes];
            key.private_op_unvalidated(&[42], &mut signature).unwrap();
            let mut checked = vec![0u8; signature.len()];
            key.public.public_op(&signature, &mut checked).unwrap();
            assert_eq!(checked.last(), Some(&42));
            assert!(checked[..checked.len() - 1].iter().all(|&byte| byte == 0));
            if exponent == u32::MAX {
                let key = WideSigningKey(key);
                let mut pkcs1 = [0u8; 4096];
                let pkcs1 = key.to_pkcs1_der(&mut pkcs1).unwrap();
                let parsed = pkix::RSAPrivateKey::from_bytes(pkcs1).unwrap();
                assert_eq!(parsed.publicExponent.as_usize().unwrap(), u32::MAX as usize);
                let mut pkcs8 = [0u8; 4096];
                let pkcs8 = key.to_pkcs8_der(&mut pkcs8).unwrap();
                let inner = pkcs8::Key::decode(pkcs8, &asn1::oid::rsaEncryption, Some(asn1::Any::Null(asn1::Null))).unwrap();
                assert_eq!(pkix::RSAPrivateKey::from_bytes(inner.private_key()).unwrap().publicExponent.as_usize().unwrap(), u32::MAX as usize);
                let public = key.try_public_key().unwrap();
                let mut spki = [0u8; 512];
                let spki = public.to_spki_der(&mut spki).unwrap();
                let public_info = pkix::SubjectPublicKeyInfo::from_bytes(spki).unwrap();
                assert_eq!(pkix::RSAPublicKey::from_bytes(public_info.subjectPublicKey.as_octets()).unwrap().publicExponent.as_usize().unwrap(), u32::MAX as usize);
                WideSigningKey::from_pkcs1_der(pkcs1).unwrap();
            }
        }
        assert!(matches!(WidePrivateComponents::generate_unqualified(2047, 65537, &mut SystemRandom, &mut SystemRandom), Err(Error::OutOfRange)));
        assert!(matches!(WidePrivateComponents::generate_unqualified(2049, 2, &mut SystemRandom, &mut SystemRandom), Err(Error::OutOfRange)));
        assert!(matches!(WidePrivateComponents::generate_unqualified(2049, 3, &mut crate::mid::rng::SliceRandomSource(&[]), &mut SystemRandom), Err(Error::RngFailed)));
        assert!(matches!(WidePrivateComponents::generate_unqualified(2049, 3, &mut PartialFailure, &mut SystemRandom), Err(Error::RngFailed)));
        let stock = include_bytes!("rsa/rsa8256.stock.pkcs1.der");
        let decoded = pkix::RSAPrivateKey::from_bytes(stock).unwrap();
        let key = WidePrivateComponents::decode_unvalidated(&decoded).unwrap();
        assert_eq!(key.p.probable_prime(1, &mut PartialFailure), Err(Error::RngFailed));
    }

    #[test]
    fn request_sized_signing_api_roundtrip() {
        let key = WideSigningKey::generate_with_parameters(2049, 3).unwrap();
        assert_eq!(key.modulus_len_bytes(), 257);
        let public = key.try_public_key().unwrap();
        let mut too_short = [0xa5u8; 32];
        assert!(key.to_pkcs1_der(&mut too_short).is_err());
        assert!(too_short.iter().all(|&byte| byte == 0));
        too_short.fill(0xa5);
        assert!(key.to_pkcs8_der(&mut too_short).is_err());
        assert!(too_short.iter().all(|&byte| byte == 0));
        let mut signature = [0u8; 257];
        key.sign_pkcs1_sha256(&mut signature, b"request-sized key").unwrap();
        public.verify_pkcs1_sha256(&signature, b"request-sized key").unwrap();
        assert_eq!(public.verify_pkcs1_sha256(&signature, b"different"), Err(Error::BadSignature));
        let params = super::super::rsa_prehashed::PssParameters {
            digest: super::super::rsa_prehashed::SignatureDigest::Sha256,
            mgf1_digest: crate::high::oaep::OaepDigest::Sha256,
        };
        let digest = hash::Sha256::hash(b"request-sized pss");
        let mut pss = [0u8; 257];
        key.sign_pss_prehashed_with_mgf1(params, digest.as_ref(), super::super::rsa_prehashed::PssSignSalt::Maximum, &mut pss).unwrap();
        public.verify_pss_prehashed_with_mgf1(params, digest.as_ref(), &pss, super::super::rsa_prehashed::PssVerifySalt::Auto).unwrap();
        let mut der = [0u8; 4096];
        let der = key.to_pkcs8_der(&mut der).unwrap();
        let imported = WideSigningKey::from_pkcs8_der(der).unwrap();
        imported.try_public_key().unwrap().verify_pkcs1_sha256(&signature, b"request-sized key").unwrap();
        let mut trailing = der.to_vec();
        trailing.push(0);
        assert!(matches!(WideSigningKey::from_pkcs8_der(&trailing), Err(Error::Asn1Error(asn1::Error::UnexpectedTrailingData))));
        let mut private_der = [0u8; 4096];
        let private_der = key.to_pkcs1_der(&mut private_der).unwrap();
        let mut public_der = [0u8; 512];
        let public_der = public.to_pkcs1_der(&mut public_der).unwrap();
        let mut v2 = [0u8; 4096];
        let envelope = pkcs8::Key::construct(private_der, Some(public_der), asn1::oid::rsaEncryption.clone(), Some(asn1::Any::Null(asn1::Null)));
        let v2 = envelope.encode(&mut v2).unwrap();
        WideSigningKey::from_pkcs8_der(v2).unwrap();
        let mut mismatched_public = public_der.to_vec();
        *mismatched_public.last_mut().unwrap() = 5;
        let mut bad_v2 = [0u8; 4096];
        let bad = pkcs8::Key::construct(private_der, Some(&mismatched_public), asn1::oid::rsaEncryption.clone(), Some(asn1::Any::Null(asn1::Null))).encode(&mut bad_v2).unwrap();
        assert!(matches!(WideSigningKey::from_pkcs8_der(bad), Err(Error::KeyFormatError(KeyFormatError::MismatchedPkcs8PublicKey))));
    }

    #[test]
    fn legacy_high_exponent_encodings_remain_positive() {
        let key = SigningKey::generate_with_parameters(2048, u32::MAX).unwrap();
        let mut private = [0u8; 4096];
        let private = key.to_pkcs1_der(&mut private).unwrap();
        assert_eq!(pkix::RSAPrivateKey::from_bytes(private).unwrap().publicExponent.as_usize().unwrap(), u32::MAX as usize);
        let mut public = [0u8; 512];
        let public = key.public_key().to_spki_der(&mut public).unwrap();
        let spki = pkix::SubjectPublicKeyInfo::from_bytes(public).unwrap();
        assert_eq!(pkix::RSAPublicKey::from_bytes(spki.subjectPublicKey.as_octets()).unwrap().publicExponent.as_usize().unwrap(), u32::MAX as usize);
    }

    #[test]
    fn large_private_der_and_pkcs8_roundtrip_lengths() {
        // Exercise the DER representation boundary without generating an
        // enormous key or treating these synthetic components as a valid key.
        let mut modulus = vec![0u8; 65537];
        modulus[1] = 0x80;
        modulus[65536] = 1;
        let one = asn1::Integer::new(&[1]);
        let exponent = asn1::Integer::new(&[3]);
        let private = pkix::RSAPrivateKey {
            version: pkix::Version::two_prime,
            modulus: asn1::Integer::new(&modulus),
            publicExponent: exponent,
            privateExponent: one.clone(), prime1: one.clone(), prime2: one.clone(),
            exponent1: one.clone(), exponent2: one.clone(), coefficient: one,
        };
        let mut pkcs1 = vec![0u8; 66000];
        let len = private.encode(&mut asn1::Encoder::new(&mut pkcs1)).unwrap();
        pkcs1.truncate(len);
        let parsed = pkix::RSAPrivateKey::from_bytes(&pkcs1).unwrap();
        assert_eq!(parsed.modulus.as_ref(), &modulus);
        let mut wrapped = vec![0u8; 67000];
        let wrapped = pkcs8::Key::construct(&pkcs1, None, asn1::oid::rsaEncryption.clone(), Some(asn1::Any::Null(asn1::Null))).encode(&mut wrapped).unwrap();
        let parsed = pkix::OneAsymmetricKey::from_bytes(wrapped).unwrap();
        assert_eq!(parsed.privateKey.as_octets(), pkcs1);
    }

    #[test]
    #[ignore = "large RSA key generation is intentionally exercised separately"]
    fn request_sized_generation_8256() {
        let key = WideSigningKey::generate_with_parameters(8256, 65537).unwrap();
        assert_eq!(key.0.public.modulus_bits(), 8256);
        assert!(key.0.crt_consistent().unwrap());
        let mut der = vec![0u8; 16 * 1024];
        let der = key.to_pkcs1_der(&mut der).unwrap();
        let decoded = pkix::RSAPrivateKey::from_bytes(der).unwrap();
        assert!(WidePrivateComponents::decode_unvalidated(&decoded).unwrap().crt_consistent().unwrap());
        let mut signature = [0u8; 1032];
        key.sign_pkcs1_sha256(&mut signature, b"wide generation").unwrap();
        key.try_public_key().unwrap().verify_pkcs1_sha256(&signature, b"wide generation").unwrap();
    }

    #[test]
    fn stock_wide_public_components_roundtrip() {
        // Generated by stock Node 26.14.0; the raw result and both signatures
        // were produced by that same implementation with this public key.
        let stock = include_bytes!("rsa/rsa8256.stock.spki.der");
        let spki = pkix::SubjectPublicKeyInfo::from_bytes(stock).unwrap();
        let original = spki.subjectPublicKey.as_octets();
        let decoded = pkix::RSAPublicKey::from_bytes(original).unwrap();
        let mut key = WidePublicComponents::decode(&decoded).unwrap();
        assert_eq!(key.modulus.len(), 129);
        assert_eq!(key.exponent, [1, 0, 1]);
        let mut encoded = [0u8; 2048];
        assert_eq!(key.encode_pkcs1(&mut encoded).unwrap(), original);
        let mut result = [0u8; 1032];
        key.public_op(&[42], &mut result).unwrap();
        assert_eq!(&result, include_bytes!("rsa/rsa8256.stock.raw.bin"));
        key.exponent = vec![3];
        key.public_op(&[42], &mut result).unwrap();
        assert!(result[..1029].iter().all(|&byte| byte == 0));
        assert_eq!(&result[1029..], &[0x01, 0x21, 0x68]);
        assert_eq!(key.public_op(&[0; 1033], &mut result), Err(Error::WrongLength));
        assert_eq!(key.public_op(&[0xff; 1032], &mut result), Err(Error::OutOfRange));
        let public = VerifyingKey::from_spki_der(stock).unwrap();
        let mut spki_output = [0u8; 2048];
        assert_eq!(public.to_spki_der(&mut spki_output).unwrap(), stock);
        let message = b"wide rsa interop";
        let signature = include_bytes!("rsa/rsa8256.stock.pkcs1.sig");
        let pss = include_bytes!("rsa/rsa8256.stock.pss.sig");
        public.verify_pkcs1_sha256(signature, message).unwrap();
        public.verify_pkcs1_prehashed(super::super::rsa_prehashed::SignatureDigest::Sha256, hash::Sha256::hash(message).as_ref(), signature).unwrap();
        assert_eq!(public.verify_pkcs1_sha256(signature, b"different"), Err(Error::BadSignature));
        public.verify_pss_sha256(pss, message).unwrap();
        assert_eq!(public.verify_pss_sha256(pss, b"different"), Err(Error::BadSignature));
        let oaep = crate::high::oaep::OaepPublicKey::from_spki_der(stock).unwrap();
        let params = crate::high::oaep::OaepParameters {
            digest: crate::high::oaep::OaepDigest::Sha256,
            mgf1_digest: crate::high::oaep::OaepDigest::Sha256,
        };
        let mut ciphertext = [0u8; 1032];
        assert_eq!(oaep.encrypt(message, b"test label", params, &mut ciphertext).unwrap().len(), 1032);
        assert!(matches!(oaep.encrypt(message, b"", params, &mut ciphertext[..1031]), Err(Error::WrongLength)));
    }

    #[test]
    fn public_key_dispatches_across_8192_bit_boundary() {
        for bits in 8192usize..=8199 {
            let mut modulus = vec![0u8; bits.div_ceil(8) + 1];
            let significant = bits.div_ceil(8);
            let offset = modulus.len() - significant;
            modulus[offset] = 1 << ((bits - 1) % 8);
            *modulus.last_mut().unwrap() = 1;
            let e = rsa_pub::positive_exponent_bytes(65537);
            let key = pkix::RSAPublicKey {
                modulus: asn1::Integer::new(&modulus),
                publicExponent: asn1::Integer::new(&e),
            };
            let mut encoded = [0u8; 1200];
            let len = key.encode(&mut asn1::Encoder::new(&mut encoded)).unwrap();
            let parsed = VerifyingKey::from_pkcs1_der(&encoded[..len]).unwrap();
            assert_eq!(matches!(parsed.0, PublicKey::Wide(_)), bits > 8192);
            let mut roundtrip = [0u8; 1200];
            assert_eq!(parsed.to_pkcs1_der(&mut roundtrip).unwrap(), &encoded[..len]);
        }
    }

    #[test]
    fn wide_pss_maximum_salt_uses_request_sized_buffer() {
        let params = super::super::rsa_prehashed::PssParameters {
            digest: super::super::rsa_prehashed::SignatureDigest::Sha256,
            mgf1_digest: crate::high::oaep::OaepDigest::Sha256,
        };
        let digest = hash::Sha256::hash(b"large salt");
        let mut encoded = vec![0u8; 2048];
        super::super::rsa_prehashed::emsa_pss_encode(params, digest.as_ref(), super::super::rsa_prehashed::PssSignSalt::Maximum, 0x7f, &mut encoded).unwrap();
        super::super::rsa_prehashed::emsa_pss_verify(params, digest.as_ref(), super::super::rsa_prehashed::PssVerifySalt::Exact(2014), 0x7f, &mut encoded).unwrap();
    }

    fn check_all_algs(buf: &mut [u8], private: &SigningKey, public: &VerifyingKey) {
        let sig = private.sign_pkcs1_sha256(buf, b"hello").unwrap();
        public.verify_pkcs1_sha256(sig, b"hello").unwrap();

        let sig = private.sign_pkcs1_sha384(buf, b"hello").unwrap();
        public.verify_pkcs1_sha384(sig, b"hello").unwrap();

        let sig = private.sign_pkcs1_sha512(buf, b"hello").unwrap();
        public.verify_pkcs1_sha512(sig, b"hello").unwrap();

        let sig = private.sign_pss_sha256(buf, b"hello").unwrap();
        public.verify_pss_sha256(sig, b"hello").unwrap();

        let sig = private.sign_pss_sha384(buf, b"hello").unwrap();
        public.verify_pss_sha384(sig, b"hello").unwrap();

        let sig = private.sign_pss_sha512(buf, b"hello").unwrap();
        public.verify_pss_sha512(sig, b"hello").unwrap();
    }

    #[test]
    fn pairwise_rsa2048_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa2048.der")).unwrap();

        check_all_algs(&mut [0u8; 256], &private_key, &private_key.public_key());
    }

    #[test]
    fn signature_must_be_modulus_length() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa2048.der")).unwrap();
        let public_key = private_key.public_key();

        // this signature happens to start with a zero byte
        let mut buf = [0u8; 256];
        let sig = private_key
            .sign_pkcs1_sha256(&mut buf, b"message 651")
            .unwrap();
        assert_eq!(sig[0], 0x00);
        public_key.verify_pkcs1_sha256(sig, b"message 651").unwrap();
        assert_eq!(
            public_key
                .verify_pkcs1_sha256(&sig[1..], b"message 651")
                .unwrap_err(),
            Error::BadSignature
        );
        assert_eq!(
            public_key
                .verify_pkcs1_sha256(&[&[0x00], sig].concat(), b"message 651")
                .unwrap_err(),
            Error::BadSignature
        );

        // likewise
        let sig = hex::decode("002865f20380212218334539ddbb9b1a2a151eadfd446f873e470e1aefc15e89a6f677c7ed82c64c16d248eb1601988c6c1349bf86a770235ab27a179b7e0640eb7135f9f24ae1c98b87e9d185988653553fe663c7f192b1f90a5f7e3229693163d005b9145a8b6d2648b5ed7db75f688130c0b4111bbd30bd8c3a49e51927ab0cca026b9fea8092facc43bf73b026c7c913c9fcdbf8ca45a8afb18ed3bc4b69b65888bcb9e8cb7ab2eceecde921bc3587803aa846bb747bb159c8fa4947e69cdb5dd48009f99a91f5cb1afbee278a03fd27a5f568a5c3790e7bc6cf7a54777994596c00e27b00260c79f4c36ded8a5ac544a16e35c903b81f4697c4eab9a945").unwrap();
        public_key.verify_pss_sha256(&sig, b"hello").unwrap();
        assert_eq!(
            public_key
                .verify_pss_sha256(&sig[1..], b"hello")
                .unwrap_err(),
            Error::BadSignature
        );
        assert_eq!(
            public_key
                .verify_pss_sha256(&[&[0x00], &sig[..]].concat(), b"hello")
                .unwrap_err(),
            Error::BadSignature
        );
    }

    #[test]
    fn pairwise_rsa2048_sign_verify_pkcs8() {
        let private_key =
            SigningKey::from_pkcs8_der(include_bytes!("rsa/rsa2048.pkcs8.der")).unwrap();

        check_all_algs(&mut [0u8; 256], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_rsa3072_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa3072.der")).unwrap();

        check_all_algs(&mut [0u8; 384], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_rsa4096_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa4096.der")).unwrap();

        check_all_algs(&mut [0u8; 512], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_rsa6144_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa6144.der")).unwrap();

        check_all_algs(&mut [0u8; 768], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_rsa8192_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa8192.der")).unwrap();

        check_all_algs(&mut [0u8; 1024], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_key_formatting() {
        check_pkcs1(include_bytes!("rsa/rsa2048.der"));
        check_pkcs1(include_bytes!("rsa/rsa3072.der"));
        check_pkcs1(include_bytes!("rsa/rsa4096.der"));
        check_pkcs1(include_bytes!("rsa/rsa6144.der"));
        check_pkcs1(include_bytes!("rsa/rsa8192.der"));

        check_pkcs8(include_bytes!("rsa/rsa2048.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa3072.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa4096.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa6144.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa8192.pkcs8.der"));
    }

    fn check_pkcs1(pkcs1_der: &[u8]) {
        let decoded = SigningKey::from_pkcs1_der(pkcs1_der).unwrap();
        let mut buffer = [0u8; SigningKey::MAX_PKCS1_BUFFER_LEN];
        let encoded = decoded.to_pkcs1_der(&mut buffer).unwrap();
        assert_eq!(encoded, pkcs1_der);
    }

    fn check_pkcs8(pkcs8_der: &[u8]) {
        let decoded = SigningKey::from_pkcs8_der(pkcs8_der).unwrap();
        let mut buffer = [0u8; SigningKey::MAX_PKCS1_BUFFER_LEN];
        let encoded = decoded.to_pkcs8_der(&mut buffer).unwrap();
        assert_eq!(encoded, pkcs8_der);
    }

    #[test]
    fn generated_odd_size_key_roundtrips_and_signs() {
        let key = SigningKey::generate_with_parameters(2049, 65539).unwrap();
        let mut encoded = [0; SigningKey::MAX_PKCS1_BUFFER_LEN];
        let der = key.to_pkcs1_der(&mut encoded).unwrap();
        let reparsed = SigningKey::from_pkcs1_der(der).unwrap();
        let oaep = crate::high::oaep::OaepPrivateKey::from_pkcs1_der(der).unwrap();
        let params = crate::high::oaep::OaepParameters {
            digest: crate::high::oaep::OaepDigest::Sha256,
            mgf1_digest: crate::high::oaep::OaepDigest::Sha256,
        };
        for _ in 0..16 {
        let mut ciphertext = [0; 1024];
        let ciphertext = oaep.public_key().encrypt(b"rsa generation", b"", params, &mut ciphertext).unwrap();
        let mut plaintext = [0; 1024];
        assert_eq!(oaep.decrypt(ciphertext, b"", params, &mut plaintext).unwrap(), b"rsa generation");
        }
        let mut signature = [0; 1024];
        let sig = reparsed.sign_pkcs1_sha256(&mut signature, b"rsa generation").unwrap();
        reparsed.public_key().verify_pkcs1_sha256(sig, b"rsa generation").unwrap();
        check_all_algs(&mut signature, &reparsed, &reparsed.public_key());
    }

    #[test]
    fn key_generation_smoke_test() {
        let mut sizes = vec![2048, 3072];

        if std::env::var_os("SLOW_TESTS").is_some() {
            sizes.extend_from_slice(&[4096, 6144, 8192]);
        }

        for size in sizes {
            println!("generating {size:?}...");
            let start = std::time::Instant::now();
            let key = SigningKey::generate(KeySize::try_from(size).unwrap()).unwrap();
            println!("generated (took {}ms)", start.elapsed().as_millis());
            check_all_algs(&mut [0u8; 1024], &key, &key.public_key());
        }
    }
}
