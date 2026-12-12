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
use crate::mid::{rsa_priv, rsa_pub};

#[derive(Debug)]
pub(super) enum PublicKey {
    Standard(rsa_pub::RsaPublicKey),
    Wide(WidePublicComponents),
}

#[derive(Debug)]
/// An RSA verification public key.
pub struct VerifyingKey(pub(super) PublicKey);

// Request-sized storage for the wide public-key path. This is kept private
// until wide public operations are available: accepting a verification key
// that cannot verify would make the public API misleading.
#[derive(Debug)]
pub(super) struct WidePublicComponents {
    modulus: Vec<u64>,
    exponent: u32,
    modulus_bytes: usize,
}

struct WideScratch(Vec<u64>);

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

impl Drop for WideScratch {
    fn drop(&mut self) { zeroise(&mut self.0); }
}

// This is only an encoding intermediate, not a validated private key.
// The caller must check all RSA relationships and primality before use.
struct WidePrivateComponents {
    public: WidePublicComponents,
    d: WideScratch,
    p: WideScratch,
    q: WideScratch,
    dp: WideScratch,
    dq: WideScratch,
    iqmp: WideScratch,
}

struct WideSecretBytes(Vec<u8>);
impl Drop for WideSecretBytes {
    fn drop(&mut self) { zeroise(&mut self.0); }
}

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
}

impl WidePrivateComponents {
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
        let exponent = self.public.exponent.to_be_bytes();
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

impl Drop for WidePublicComponents {
    fn drop(&mut self) { zeroise(&mut self.modulus); }
}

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
        let exponent: u32 = decoded.publicExponent.as_usize().map_err(Error::Asn1Error)?
            .try_into().map_err(|_| Error::OutOfRange)?;
        if exponent < 3 || exponent & 1 == 0 { return Err(Error::OutOfRange); }
        let words = bytes.len().checked_add(7).ok_or(Error::OutOfRange)? / 8;
        let mut modulus = Vec::new();
        modulus.try_reserve_exact(words).map_err(|_| Error::OutOfRange)?;
        modulus.resize(words, 0u64);
        for (index, byte) in bytes.iter().rev().enumerate() {
            modulus[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        Ok(Self { modulus, exponent, modulus_bytes: bytes.len() })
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
        for bit in (0..=self.exponent.ilog2()).rev() {
            crate::low::bignum_montmul(&mut temporary.0, &accum.0, &accum.0, &self.modulus);
            core::mem::swap(&mut accum, &mut temporary);
            if self.exponent & (1 << bit) != 0 {
                crate::low::bignum_montmul(&mut temporary.0, &accum.0, &base.0, &self.modulus);
                core::mem::swap(&mut accum, &mut temporary);
            }
        }
        crate::low::bignum_demont(&mut value.0, &accum.0, &self.modulus);
        for (index, byte) in output.iter_mut().rev().enumerate() {
            *byte = (value.0[index / 8] >> ((index % 8) * 8)) as u8;
        }
        Ok(())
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
        let exponent = self.exponent.to_be_bytes();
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
            PublicKey::Wide(_) => Err(Error::OutOfRange),
        }
    }

    pub(super) fn modulus_len_bytes(&self) -> usize {
        match &self.0 {
            PublicKey::Standard(key) => key.modulus_len_bytes(),
            PublicKey::Wide(key) => key.modulus_bytes,
        }
    }
    /// Decodes an RSA public verification key from PKCS#1 DER format.
    ///
    /// This format is defined in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#appendix-A.1.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn from_pkcs1_der(bytes: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_public();
        let decoded = pkix::RSAPublicKey::from_bytes(bytes).map_err(Error::Asn1Error)?;

        if decoded.modulus.is_negative() {
            return Err(Error::OutOfRange);
        }

        if decoded.modulus.as_ref().len() > rsa_pub::MAX_PUBLIC_MODULUS_BYTES + 1 {
            // Decode with request-sized storage now; wide verification stays
            // unavailable until its arithmetic path is implemented.
            return Ok(Self(PublicKey::Wide(WidePublicComponents::decode(&decoded)?)));
        }

        let n = PosInt::from_bytes(decoded.modulus.as_ref())?;
        let e = decoded
            .publicExponent
            .as_usize()
            .map_err(Error::Asn1Error)?;
        let e = e.try_into().map_err(|_| Error::OutOfRange)?;

        let pub_key = rsa_pub::RsaPublicKey::new(n, e)?;

        Ok(Self(PublicKey::Standard(pub_key)))
    }

    /// Decode an RSA `SubjectPublicKeyInfo` DER value.
    pub fn from_spki_der(bytes: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_public();
        let decoded = pkix::SubjectPublicKeyInfo::from_bytes(bytes).map_err(Error::Asn1Error)?;
        if decoded.algorithm.algorithm != asn1::oid::rsaEncryption
            || !matches!(decoded.algorithm.parameters, None | Some(asn1::Any::Null(asn1::Null))) {
            return Err(KeyFormatError::MismatchedSpkiAlgorithm.into());
        }
        Self::from_pkcs1_der(decoded.subjectPublicKey.as_octets())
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

        let wide_len = self.modulus_len_bytes().checked_add(64).ok_or(Error::OutOfRange)?;
        let mut wide_buffer = Vec::new();
        let mut standard_buffer = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES + 64];
        let pub_key_buffer = if matches!(self.0, PublicKey::Wide(_)) {
            wide_buffer.try_reserve_exact(wide_len).map_err(|_| Error::OutOfRange)?;
            wide_buffer.resize(wide_len, 0);
            self.to_pkcs1_der(&mut wide_buffer)?
        } else {
            self.to_pkcs1_der(&mut standard_buffer)?
        };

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

        let key = match &self.0 {
            PublicKey::Standard(key) => key,
            PublicKey::Wide(key) => return key.encode_pkcs1(output),
        };
        let mut buffer = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES + 1];
        let public_modulus = key.n.to_bytes_asn1(&mut buffer)?;
        let public_exponent = key.e.to_be_bytes();

        let pub_key = pkix::RSAPublicKey {
            modulus: asn1::Integer::new(public_modulus),
            publicExponent: asn1::Integer::new(&public_exponent),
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
        if let PublicKey::Wide(key) = &self.0 {
            if signature.len() != key.modulus_bytes { return Err(Error::BadSignature); }
            let mut actual = wide_bytes(key.modulus_bytes)?;
            key.public_op(signature, &mut actual).map_err(|_| Error::BadSignature)?;
            let mut expected = wide_bytes(key.modulus_bytes)?;
            pkcs1::encode_pkcs1_sig(&mut expected, digest_info, hash);
            return if crate::low::ct_equal(&actual, &expected) { Ok(()) } else { Err(Error::BadSignature) };
        }
        // RFC8017 8.2.2 step 1: the signature must be exactly `k` octets.
        if signature.len() != self.standard()?.modulus_len_bytes() {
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
        let e = decoded
            .publicExponent
            .as_usize()
            .map_err(Error::Asn1Error)?;
        let e = e.try_into().map_err(|_| Error::OutOfRange)?;

        let p = PosInt::from_bytes(decoded.prime1.as_ref())?;
        let q = PosInt::from_bytes(decoded.prime2.as_ref())?;
        let d = PosInt::from_bytes(decoded.privateExponent.as_ref())?;
        let dp = PosInt::from_bytes(decoded.exponent1.as_ref())?;
        let dq = PosInt::from_bytes(decoded.exponent2.as_ref())?;
        let iqmp = PosInt::from_bytes(decoded.coefficient.as_ref())?;

        let priv_key = rsa_priv::RsaPrivateKey::import(p, q, d, dp, dq, iqmp, n, e)?;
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
        let _entry = Entry::new_secret();
        pkcs8::Key::decode(
            bytes,
            &asn1::oid::rsaEncryption,
            Some(asn1::Any::Null(asn1::Null)),
        )
        .or_else(|_| pkcs8::Key::decode(bytes, &asn1::oid::rsaEncryption, None))
        .and_then(|k| Self::from_pkcs1_der(k.private_key()))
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
        if signature.len() < self.0.modulus_len_bytes() {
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
    fn stock_wide_private_components_roundtrip_without_accepting_key() {
        let stock = include_bytes!("rsa/rsa8256.stock.pkcs1.der");
        let decoded = pkix::RSAPrivateKey::from_bytes(stock).unwrap();
        let key = WidePrivateComponents::decode_unvalidated(&decoded).unwrap();
        assert_eq!(key.public.modulus.len(), 129);
        assert_eq!(key.d.0.len(), 129);
        assert_eq!(key.p.0.len(), 129);
        let mut encoded = [0u8; 8192];
        assert_eq!(key.encode_unvalidated(&mut encoded).unwrap(), stock);
        assert!(matches!(SigningKey::from_pkcs1_der(stock), Err(Error::OutOfRange)));
    }

    #[test]
    fn stock_wide_public_components_roundtrip() {
        let stock = include_bytes!("rsa/rsa8256.stock.spki.der");
        let spki = pkix::SubjectPublicKeyInfo::from_bytes(stock).unwrap();
        let original = spki.subjectPublicKey.as_octets();
        let decoded = pkix::RSAPublicKey::from_bytes(original).unwrap();
        let mut key = WidePublicComponents::decode(&decoded).unwrap();
        assert_eq!(key.modulus.len(), 129);
        assert_eq!(key.exponent, 65537);
        let mut encoded = [0u8; 2048];
        assert_eq!(key.encode_pkcs1(&mut encoded).unwrap(), original);
        let mut result = [0u8; 1032];
        key.public_op(&[42], &mut result).unwrap();
        assert_eq!(&result, include_bytes!("rsa/rsa8256.stock.raw.bin"));
        key.exponent = 3;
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
        assert_eq!(public.verify_pkcs1_sha256(signature, b"different"), Err(Error::BadSignature));
        public.verify_pss_sha256(pss, message).unwrap();
        assert_eq!(public.verify_pss_sha256(pss, b"different"), Err(Error::BadSignature));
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
