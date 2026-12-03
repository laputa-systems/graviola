// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use super::rsa_pub::{MAX_PUBLIC_MODULUS_BYTES, RsaPublicKey};
use crate::error::Error;
use crate::low;
use crate::mid::rng::RandomSource;

mod generate;
mod inverse;
pub use generate::KeySize;

pub(crate) use inverse::invert_public_exponent;

#[cfg(any(test, feature = "experimental-wide-rsa"))]
pub(crate) use generate::generation_miller_rabin_rounds;

#[cfg(any(test, feature = "experimental-wide-rsa"))]
pub(crate) fn small_prime_product() -> &'static [u8] { generate::PRODUCT_OF_SMALL_PRIMES }

enum InputOrder {
    Canonical,
    Swapped(Box<SecretRsaPosIntModP>),
}

// Keep the non-secret public key as a prefix so the drop contract can be
// checked across the entire private portion of this structure.
#[repr(C)]
pub(crate) struct RsaPrivateKey {
    public: RsaPublicKey,
    input_order: InputOrder,

    p: SecretRsaPosIntModP,
    q: SecretRsaPosIntModP,
    d: SecretRsaPosIntD,
    dp: SecretRsaPosIntModP,
    dq: SecretRsaPosIntModP,
    iqmp: SecretRsaPosIntModP,

    iqmp_mont: SecretRsaPosIntModP,
    p_montifier: SecretRsaPosIntModP,
    q_montifier: SecretRsaPosIntModP,
    p0: u64,
    q0: u64,
}

impl RsaPrivateKey {
    pub(crate) fn new(
        p: RsaPosIntModP,
        q: RsaPosIntModP,
        d: RsaPosIntD,
        dp: RsaPosIntModP,
        dq: RsaPosIntModP,
        iqmp: RsaPosIntModP,
        n: RsaPosIntModN,
        e: u32,
    ) -> Result<Self, Error> {
        Self::new_with_legacy(p, q, d, dp, dq, iqmp, n, RsaPosIntModN::word(e.into()), false)
    }

    fn new_with_legacy(
        p: RsaPosIntModP, q: RsaPosIntModP, d: RsaPosIntD,
        dp: RsaPosIntModP, dq: RsaPosIntModP, iqmp: RsaPosIntModP,
        n: RsaPosIntModN, e: RsaPosIntModN, legacy: bool,
    ) -> Result<Self, Error> {
        let p_len = p.len_bytes();
        let minimum = if legacy { 1 } else { MIN_PRIVATE_MODULUS_BYTES };
        if p.is_even()
            || q.is_even()
            || p.less_than(&RsaPosIntModP::word(3))
            || q.less_than(&RsaPosIntModP::word(3))
            || !(minimum..=MAX_PRIVATE_MODULUS_BYTES).contains(&p_len)
        {
            return Err(Error::OutOfRange);
        }

        let public = RsaPublicKey::new_import(n, e, legacy)?;
        let p_montifier: SecretRsaPosIntModP = p.montifier().into();
        let q_montifier = q.montifier().into();
        let iqmp_mont = iqmp.to_montgomery(&p_montifier, &p).into();
        let p0 = p.mont_neg_inverse();
        let q0 = q.mont_neg_inverse();

        let p = p.into();
        let q = q.into();
        let d = d.into();
        let dp = dp.into();
        let dq = dq.into();
        let iqmp = iqmp.into();

        Ok(Self {
            input_order: InputOrder::Canonical,
            public,
            p,
            q,
            d,
            dp,
            dq,
            iqmp,
            iqmp_mont,
            p_montifier,
            q_montifier,
            p0,
            q0,
        })
    }

    pub(crate) fn import(
        mut p: RsaPosIntModP,
        mut q: RsaPosIntModP,
        d: RsaPosIntD,
        mut dp: RsaPosIntModP,
        mut dq: RsaPosIntModP,
        mut iqmp: RsaPosIntModP,
        n: RsaPosIntModN,
        e: RsaPosIntModN,
        legacy: bool,
    ) -> Result<Self, Error> {
        let minimum = if legacy { 1 } else { MIN_PRIVATE_MODULUS_BYTES };
        if p.is_even() || q.is_even() || p.equals(&q)
            || p.less_than(&RsaPosIntModP::word(3)) || q.less_than(&RsaPosIntModP::word(3))
            || !(minimum..=MAX_PRIVATE_MODULUS_BYTES).contains(&p.len_bytes())
            || !(minimum..=MAX_PRIVATE_MODULUS_BYTES).contains(&q.len_bytes())
            || e.is_even() || e.less_than(&RsaPosIntModN::word(3)) || !e.less_than(&n)
            || (!legacy && e.len_bits() > 32) {
            return Err(Error::OutOfRange);
        }
        let product: RsaPosIntModN = low::PosInt::mul(&p, &q);
        if !product.equals(&n) || !d.less_than(&n) { return Err(Error::OutOfRange); }
        let one = RsaPosIntModP::one();
        let pm1 = p.sub(&one);
        let qm1 = q.sub(&one);
        if !dp.less_than(&pm1) || !dq.less_than(&qm1) || !iqmp.less_than(&p)
            || !d.reduce_even(&pm1).equals(&dp) || !d.reduce_even(&qm1).equals(&dq) {
            return Err(Error::OutOfRange);
        }
        let ep: RsaPosIntD = low::PosInt::mul(&dp, &e.reduce_even(&pm1));
        let eq: RsaPosIntD = low::PosInt::mul(&dq, &e.reduce_even(&qm1));
        let mut inverse_check: RsaPosIntD = low::PosInt::mul(&q, &iqmp);
        inverse_check.expand(&n);
        if !ep.reduce_even(&pm1).equals(&one) || !eq.reduce_even(&qm1).equals(&one)
            || !inverse_check.reduce_product_bounded(&p, &p.montifier(), &q).equals(&one) {
            return Err(Error::OutOfRange);
        }
        if !generate::validate_import_prime(&p, &mut super::rng::SystemRandom)?
            || !generate::validate_import_prime(&q, &mut super::rng::SystemRandom)? {
            return Err(Error::OutOfRange);
        }
        let input_order = if p.less_than(&q) {
            core::mem::swap(&mut p, &mut q);
            core::mem::swap(&mut dp, &mut dq);
            let original = Box::new(iqmp.into());
            iqmp = q.mod_inverse(&p);
            InputOrder::Swapped(original)
        } else {
            InputOrder::Canonical
        };
        let mut key = Self::new_with_legacy(p, q, d, dp, dq, iqmp, n, e, legacy)?;
        key.input_order = input_order;
        Ok(key)
    }

    pub(crate) fn generate(
        size: KeySize,
        candidate_source: &mut dyn RandomSource,
        witness_source: &mut dyn RandomSource,
    ) -> Result<Self, Error> {
        generate::generate_key(size, candidate_source, witness_source)
    }

    pub(crate) fn generate_with_parameters(
        bits: usize,
        exponent: u32,
        candidate_source: &mut dyn RandomSource,
        witness_source: &mut dyn RandomSource,
    ) -> Result<Self, Error> {
        generate::generate_key_with_parameters(bits, exponent, candidate_source, witness_source)
    }

    pub(crate) fn public_key(&self) -> RsaPublicKey {
        self.public.clone()
    }

    pub(crate) fn modulus_len_bytes(&self) -> usize {
        self.public.modulus_len_bytes()
    }

    pub(crate) fn encode_components<'a>(
        &self,
        buffer: &'a mut RsaComponentsBuffer,
    ) -> Result<RsaComponents<'a>, Error> {
        let (public_modulus, buffer) = buffer.0.split_at_mut(MAX_PUBLIC_MODULUS_BYTES + 1);
        let (public_exponent, buffer) = buffer.split_at_mut(MAX_PUBLIC_MODULUS_BYTES + 1);
        let (p, buffer) = buffer.split_at_mut(MAX_PRIVATE_MODULUS_BYTES + 1);
        let (q, buffer) = buffer.split_at_mut(MAX_PRIVATE_MODULUS_BYTES + 1);
        let (d, buffer) = buffer.split_at_mut(MAX_PUBLIC_MODULUS_BYTES + 1);
        let (dp, buffer) = buffer.split_at_mut(MAX_PRIVATE_MODULUS_BYTES + 1);
        let (dq, buffer) = buffer.split_at_mut(MAX_PRIVATE_MODULUS_BYTES + 1);
        let (iqmp, _) = buffer.split_at_mut(MAX_PRIVATE_MODULUS_BYTES + 1);

        let public_modulus = self.public.n.to_bytes_asn1(public_modulus)?;
        let public_exponent = self.public.e.to_bytes_asn1(public_exponent)?;

        let (key_p, key_q, key_dp, key_dq, key_iqmp) = match &self.input_order {
            InputOrder::Canonical => (&self.p, &self.q, &self.dp, &self.dq, &self.iqmp),
            InputOrder::Swapped(original) => (&self.q, &self.p, &self.dq, &self.dp, original.as_ref()),
        };
        let p = key_p.to_bytes_asn1(p)?;
        let q = key_q.to_bytes_asn1(q)?;
        let d = self.d.to_bytes_asn1(d)?;
        let dp = key_dp.to_bytes_asn1(dp)?;
        let dq = key_dq.to_bytes_asn1(dq)?;
        let iqmp = key_iqmp.to_bytes_asn1(iqmp)?;

        // We are exporting this key; it is leaving the confines of this
        // library and becoming public data.
        low::ct::public_slice(p);
        low::ct::public_slice(q);
        low::ct::public_slice(d);
        low::ct::public_slice(dp);
        low::ct::public_slice(dq);
        low::ct::public_slice(iqmp);

        Ok(RsaComponents {
            public_modulus,
            public_exponent,
            p,
            q,
            d,
            dp,
            dq,
            iqmp,
        })
    }

    pub(crate) fn blinded_private_op(&self, c: &RsaPosIntModN) -> Result<SecretRsaPosIntD, Error> {
        if !c.less_than(&self.public.n) { return Err(Error::DecryptFailed); }
        let mut random = [0u8; MAX_PUBLIC_MODULUS_BYTES];
        let k = self.modulus_len_bytes();
        let r = loop {
            if super::rng::SystemRandom.fill(&mut random[..k]).is_err() {
                low::zeroise(&mut random);
                return Err(Error::DecryptFailed);
            }
            let candidate: SecretRsaPosIntD = low::PosInt::from_bytes_at_width(&random[..k], &self.public.n)?.into();
            if low::ct::into_public(candidate.less_than(&self.public.n))
                && low::ct::into_public(candidate.is_coprime(&self.public.n)) { break candidate; }
        };
        low::zeroise(&mut random);
        let inverse: SecretRsaPosIntD = r.mod_inverse(&self.public.n).into();
        let factor: SecretRsaPosIntD = self.public.public_op_reduced((*r).clone()).into();
        let blinded: SecretRsaPosIntD = self.public.multiply_reduced(c.clone(), &factor).into();
        let result = self.private_op_secret(&blinded)?;
        let message: SecretRsaPosIntD = self.public.multiply_reduced((*result).clone(), &inverse).into();
        let checked = low::ct::into_public(self.public.public_op_reduced((*message).clone()));
        if checked.equals(c) { Ok(message) } else { Err(Error::DecryptFailed) }
    }

    pub(crate) fn private_op_secret(&self, c: &RsaPosIntModN) -> Result<SecretRsaPosIntD, Error> {
        if !low::ct::into_public(c.less_than(&self.public.n)) { return Err(Error::DecryptFailed); }
        let mut fixed: SecretRsaPosIntD = c.clone().into();
        fixed.expand(&self.public.n);
        let cmp: SecretRsaPosIntModP = fixed.reduce_product_bounded(&self.p, &self.p_montifier, &self.q).into();
        let m1: SecretRsaPosIntModP = cmp.mod_exp(&self.dp, &self.p, &self.p_montifier, self.p0).into();
        let cmq: SecretRsaPosIntModP = fixed.reduce_product_bounded(&self.q, &self.q_montifier, &self.p).into();
        let mut m2: SecretRsaPosIntModP = cmq.mod_exp(&self.dq, &self.q, &self.q_montifier, self.q0).into();
        // q < p, so m2 < p. Match p's word width for the CRT subtraction.
        m2.expand(&self.p);
        let h: SecretRsaPosIntModP = m1.sub_mod(&m2, &self.p).mont_mul(&self.iqmp_mont, &self.p, self.p0).into();
        let product: SecretRsaPosIntD = low::PosInt::mul(&self.q, &h).into();
        let wide: SecretRsaPosIntD = m2.widen().into();
        let m: SecretRsaPosIntD = wide.add_at_width(&product, &self.public.n).into();
        let checked = low::ct::into_public(self.public.public_op_reduced((*m).clone()));
        if low::ct::into_public(checked.equals(c)) { Ok(m) } else { Err(Error::DecryptFailed) }
    }

    /// returns c ^ d mod n
    ///
    /// (albeit via CRT)
    pub(crate) fn private_op(&self, c: &RsaPosIntModN) -> Result<RsaPosIntModN, Error> {
        if !c.less_than(&self.public.n) {
            return Err(Error::OutOfRange);
        }

        // A note about blinding:
        //
        // In this library, we only perform RSA signatures, where `c` is
        // public information, there is little use for base blinding.
        //
        // Exponent and modulus blinding are _also_ relatively unnecessary,
        // since our `PosInt::mod_exp` is side-channel silent.
        // See the commentary there for why I think that is the case.

        // i.   Let m_1 = c^dP mod p and m_2 = c^dQ mod q.
        // (do reductions of c first, so the mod exp can be done at
        // width of p or q rather than pq.)
        let mut fixed = c.clone();
        fixed.expand(&self.public.n);
        let cmp = fixed.reduce_product_bounded(&self.p, &self.p_montifier, &self.q);
        let m_1 = cmp.mod_exp(&self.dp, &self.p, &self.p_montifier, self.p0);
        let cmq = fixed.reduce_product_bounded(&self.q, &self.q_montifier, &self.p);
        let mut m_2 = cmq.mod_exp(&self.dq, &self.q, &self.q_montifier, self.q0);
        // q < p, so m_2 < p. Match p's word width for the CRT subtraction.
        m_2.expand(&self.p);

        // ii. If u > 2, let m_i = c^(d_i) mod r_i, i = 3, ..., u.
        // (we don't support multiprime rsa)

        // iii. Let h = (m_1 - m_2) * qInv mod p.
        let h = m_1
            .sub_mod(&m_2, &self.p)
            .mont_mul(&self.iqmp_mont, &self.p, self.p0);

        // iv.  Let m = m_2 + q * h.
        let m = m_2.widen().add(&low::PosInt::mul(&self.q, &h));
        let m = low::ct::into_public(m);

        // validate the result as a fault attack countermeasure,
        // at the same time it validates our working above, and
        // the key halves against each other
        let c2 = self.public.public_op(m.clone())?;
        if c2.equals(c) {
            Ok(m)
        } else {
            Err(Error::DecryptFailed)
        }
    }
}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        // Drop and erase the optional saved private coefficient before clearing
        // its pointer. Automatic field drop still clears the remaining values.
        self.input_order = InputOrder::Canonical;
        low::zeroise_value(&mut self.p0);
        low::zeroise_value(&mut self.q0);
    }
}

pub(crate) struct RsaComponents<'a> {
    pub(crate) public_modulus: &'a [u8],
    pub(crate) public_exponent: &'a [u8],
    pub(crate) p: &'a [u8],
    pub(crate) q: &'a [u8],
    pub(crate) d: &'a [u8],
    pub(crate) dp: &'a [u8],
    pub(crate) dq: &'a [u8],
    pub(crate) iqmp: &'a [u8],
}

pub(crate) struct RsaComponentsBuffer([u8; Self::LEN]);

impl RsaComponentsBuffer {
    pub(crate) const LEN: usize =
        // public modulus and private exponent
        (MAX_PUBLIC_MODULUS_BYTES + 1) * 2 +
            // public exponent
            (MAX_PUBLIC_MODULUS_BYTES + 1) +
            // private moduli and crt components
            (MAX_PRIVATE_MODULUS_BYTES + 1) * 5;
}

impl Drop for RsaComponentsBuffer {
    fn drop(&mut self) {
        low::zeroise(&mut self.0);
    }
}

impl Default for RsaComponentsBuffer {
    fn default() -> Self {
        Self([0u8; Self::LEN])
    }
}

const MAX_PRIVATE_MODULUS_BITS: usize = 4096;
const MAX_PRIVATE_MODULUS_WORDS: usize = MAX_PRIVATE_MODULUS_BITS / 64;
pub(crate) const MAX_PRIVATE_MODULUS_BYTES: usize = MAX_PRIVATE_MODULUS_BITS / 8;

const MIN_PRIVATE_MODULUS_BITS: usize = 1024;
const MIN_PRIVATE_MODULUS_BYTES: usize = MIN_PRIVATE_MODULUS_BITS / 8;

type SecretRsaPosIntModP = low::SecretPosInt<MAX_PRIVATE_MODULUS_WORDS>;
pub(crate) type SecretRsaPosIntD = low::SecretPosInt<{ MAX_PRIVATE_MODULUS_WORDS * 2 }>;
type RsaPosIntModP = low::PosInt<MAX_PRIVATE_MODULUS_WORDS>;
type RsaPosIntD = low::PosInt<{ MAX_PRIVATE_MODULUS_WORDS * 2 }>;
type RsaPosIntModN = low::PosInt<{ MAX_PRIVATE_MODULUS_WORDS * 2 }>;
