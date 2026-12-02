// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::Error;
use crate::high::asn1;
use crate::mid::p256;
use crate::mid::p384;
use crate::mid::p521;
use crate::mid::rng::RandomSource;
use crate::mid::util;

/// A generalisation of elliptic curves for use with ECDSA.
pub trait Curve: private::Sealed {
    /// Private key type for this curve.
    type PrivateKey: PrivateKey<Self>;

    /// Public key type for this curve.
    type PublicKey: PublicKey<Self>;

    /// Scalar type for this curve.
    type Scalar: Scalar<Self>;

    /// The curve's OID when used in PKCS#8 key formats.
    fn oid() -> asn1::ObjectId;

    /// Generate a random `PrivateKey`
    fn generate_random_key(rng: &mut dyn RandomSource) -> Result<Self::PrivateKey, Error>;
}

/// A generic elliptic curve private key scalar, on curve `C`.
#[allow(unreachable_pub)]
pub trait PrivateKey<C: Curve + ?Sized> {
    /// Decode a private key from `bytes`.
    ///
    /// `bytes` may be larger or smaller than the size of `n`: excess bytes
    /// must be zero.  If given a variable-sized input, this is deemed a
    /// non-secret property.  Prefer to use fixed-sized inputs.
    ///
    /// An error is returned if the magnitude of the value is larger than
    /// `n` (ie, the input is never reduced mod n),  or the value is zero.
    fn from_bytes(bytes: &[u8]) -> Result<Self, Error>
    where
        Self: Sized;

    /// Encode this private key's value into `out`.
    ///
    /// The written prefix of `out` is returned.
    fn encode<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error>;

    /// Return the x coordinate of this key's public half.
    ///
    /// Note this is returned as a scalar, so this may involve
    /// a `mod p` to `mod n` reduction.  This is not useful outside
    /// of ECDSA.
    fn public_key_x_scalar(&self) -> C::Scalar;

    /// Output an uncompressed encoding of this key's public half.
    ///
    /// The return value is the written prefix of `out`.
    #[allow(dead_code)] // ??? false positive
    fn public_key_encode_uncompressed<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error>;

    /// Validate an encoded public key against this private key.
    fn validate_public_key(&self, encoded: &[u8]) -> Result<(), Error> {
        let mut buffer = [0u8; MAX_UNCOMPRESSED_PUBLIC_KEY_LEN];
        if self.public_key_encode_uncompressed(&mut buffer)? == encoded {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// Validate an encoded public key and retain its encoding where supported.
    fn record_public_key(&mut self, encoded: &[u8]) -> Result<(), Error> {
        self.validate_public_key(encoded)
    }

    /// The raw RSA signing operation: `(e + r * d) / k`, where self aka `d`.
    fn raw_ecdsa_sign(&self, k: &Self, e: &C::Scalar, r: &C::Scalar) -> C::Scalar;
}

/// A generic elliptic curve public key point, on curve `C`.
#[allow(unreachable_pub)]
pub trait PublicKey<C: Curve + ?Sized> {
    /// Decode a point from its uncompressed encoding.
    ///
    /// `bytes` must be precisely `LEN_BYTES` in length.
    ///
    /// An error is returned for the wrong length, wrong indicator
    /// byte, a coordinate not below the field prime, or if the
    /// resulting point is not on the curve.
    fn from_x962_uncompressed(bytes: &[u8]) -> Result<Self, Error>
    where
        Self: Sized;

    /// Decode an X9.62 public point in a supported encoding.
    fn from_x962(bytes: &[u8]) -> Result<Self, Error>
    where
        Self: Sized,
    {
        Self::from_x962_uncompressed(bytes)
    }

    /// Raw ECDSA verification primitive.
    fn raw_ecdsa_verify(&self, r: &C::Scalar, s: &C::Scalar, e: &C::Scalar) -> Result<(), Error>;
}

/// A generic elliptic curve scalar, on curve `C`.
#[allow(unreachable_pub)]
pub trait Scalar<C: Curve + ?Sized> {
    /// Length of an encoded scalar.
    const LEN_BYTES: usize;

    /// Bit length of the curve's subgroup order.
    const ORDER_BITS: usize;

    /// Convert a digest to the ECDSA integer representative.
    ///
    /// This takes the leftmost `ORDER_BITS` from the digest and reduces that
    /// integer modulo the curve order, as RFC 6979 requires.
    fn from_hash(hash: &[u8]) -> Self
    where
        Self: Sized,
    {
        let mut bits = [0u8; MAX_SCALAR_LEN];
        let truncated = util::bits2int(hash, Self::ORDER_BITS, &mut bits);
        Self::from_bytes_reduced(truncated)
    }

    /// Decode a scalar from `bytes`.
    ///
    /// `bytes` may be larger or smaller than the size of `n`: excess bytes
    /// must be zero.  If given a variable-sized input, this is deemed a
    /// non-secret property.  Prefer to use fixed-sized inputs.
    ///
    /// An error is returned if the magnitude of the value is larger than
    /// `n` (ie, the input is never reduced mod n),  or the value is zero.
    fn from_bytes_checked(bytes: &[u8]) -> Result<Self, Error>
    where
        Self: Sized;

    /// Decode a scalar from `bytes`, reducing it `mod n`.
    ///
    /// This may return a zero scalar (for any even multiple of `n`);
    /// this can be checked with `is_zero`.
    fn from_bytes_reduced(bytes: &[u8]) -> Self;

    /// Return true if this scalar is zero.
    fn is_zero(&self) -> bool;

    /// Write a fixed-length encoding of the scalar to the front of `target`.
    ///
    /// `Self::LEN_BYTES` gives the number of bytes written.
    fn write_bytes(&self, target: &mut [u8]);
}

mod private {
    pub trait Sealed {}
}

// enough for P-521
pub(crate) const MAX_SCALAR_LEN: usize = 66;
pub(crate) const MAX_UNCOMPRESSED_PUBLIC_KEY_LEN: usize = 133;

/// This is the elliptic curve "P-256".
///
/// P-256 is also known as "NISTP256", "prime256v1", or "secp256r1".
///
/// See [SEC1](https://www.secg.org/sec1-v2.pdf) for one definition.
pub struct P256;

impl Curve for P256 {
    type PrivateKey = p256::StaticPrivateKey;
    type PublicKey = p256::PublicKey;
    type Scalar = p256::Scalar;

    fn oid() -> asn1::ObjectId {
        asn1::oid::id_prime256v1.clone()
    }

    fn generate_random_key(rng: &mut dyn RandomSource) -> Result<p256::StaticPrivateKey, Error> {
        p256::StaticPrivateKey::generate(rng)
    }
}

impl private::Sealed for P256 {}

impl PrivateKey<P256> for p256::StaticPrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes)
    }

    fn encode<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if let Some(out) = out.get_mut(0..32) {
            out.copy_from_slice(&self.as_bytes());
            Ok(out)
        } else {
            Err(Error::OutOfRange)
        }
    }

    fn public_key_x_scalar(&self) -> p256::Scalar {
        self.public_key_x_scalar()
    }

    fn public_key_encode_uncompressed<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if let Some(out) = out.get_mut(0..p256::PublicKey::BYTES) {
            out.copy_from_slice(&self.public_key_uncompressed());
            Ok(out)
        } else {
            Err(Error::OutOfRange)
        }
    }

    fn raw_ecdsa_sign(&self, k: &Self, e: &p256::Scalar, r: &p256::Scalar) -> p256::Scalar {
        self.raw_ecdsa_sign(k, e, r)
    }
}

impl PublicKey<P256> for p256::PublicKey {
    fn from_x962_uncompressed(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_x962_uncompressed(bytes)
    }

    fn raw_ecdsa_verify(
        &self,
        r: &p256::Scalar,
        s: &p256::Scalar,
        e: &p256::Scalar,
    ) -> Result<(), Error> {
        self.raw_ecdsa_verify(r, s, e)
    }
}

impl Scalar<P256> for p256::Scalar {
    const LEN_BYTES: usize = Self::BYTES;
    const ORDER_BITS: usize = 256;

    fn from_bytes_checked(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes_checked(bytes)
    }

    fn from_bytes_reduced(bytes: &[u8]) -> Self {
        Self::from_bytes_reduced(bytes).unwrap()
    }

    fn is_zero(&self) -> bool {
        self.is_zero()
    }

    fn write_bytes(&self, target: &mut [u8]) {
        target.copy_from_slice(&self.as_bytes());
    }
}

/// This is the elliptic curve "P-384".
///
/// P-384 is also known as "NISTP384", or "secp384r1".
///
/// See [SEC1](https://www.secg.org/sec1-v2.pdf) for one definition.
pub struct P384;

impl Curve for P384 {
    type PrivateKey = p384::StaticPrivateKey;
    type PublicKey = p384::PublicKey;
    type Scalar = p384::Scalar;

    fn oid() -> asn1::ObjectId {
        asn1::oid::secp384r1.clone()
    }

    fn generate_random_key(rng: &mut dyn RandomSource) -> Result<p384::StaticPrivateKey, Error> {
        p384::StaticPrivateKey::generate(rng)
    }
}

impl private::Sealed for P384 {}

impl PrivateKey<P384> for p384::StaticPrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes)
    }

    fn encode<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if let Some(out) = out.get_mut(0..48) {
            out.copy_from_slice(&self.as_bytes());
            Ok(out)
        } else {
            Err(Error::OutOfRange)
        }
    }

    fn public_key_x_scalar(&self) -> p384::Scalar {
        self.public_key_x_scalar()
    }

    fn public_key_encode_uncompressed<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if let Some(out) = out.get_mut(0..p384::PublicKey::BYTES) {
            out.copy_from_slice(&self.public_key_uncompressed());
            Ok(out)
        } else {
            Err(Error::OutOfRange)
        }
    }

    fn raw_ecdsa_sign(&self, k: &Self, e: &p384::Scalar, r: &p384::Scalar) -> p384::Scalar {
        self.raw_ecdsa_sign(k, e, r)
    }
}

impl PublicKey<P384> for p384::PublicKey {
    fn from_x962_uncompressed(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_x962_uncompressed(bytes)
    }

    fn raw_ecdsa_verify(
        &self,
        r: &p384::Scalar,
        s: &p384::Scalar,
        e: &p384::Scalar,
    ) -> Result<(), Error> {
        self.raw_ecdsa_verify(r, s, e)
    }
}

impl Scalar<P384> for p384::Scalar {
    const LEN_BYTES: usize = Self::BYTES;
    const ORDER_BITS: usize = 384;

    fn from_bytes_checked(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes_checked(bytes)
    }

    fn from_bytes_reduced(bytes: &[u8]) -> Self {
        Self::from_bytes_reduced(bytes).unwrap()
    }

    fn is_zero(&self) -> bool {
        self.is_zero()
    }

    fn write_bytes(&self, target: &mut [u8]) {
        target.copy_from_slice(&self.as_bytes());
    }
}

/// This is the elliptic curve "P-521" (secp521r1).
#[derive(Clone, Copy, Debug)]
pub struct P521;

impl Curve for P521 {
    type PrivateKey = P521PrivateKey;
    type PublicKey = P521PublicKey;
    type Scalar = P521Scalar;

    fn oid() -> asn1::ObjectId {
        asn1::oid::secp521r1.clone()
    }

    fn generate_random_key(rng: &mut dyn RandomSource) -> Result<Self::PrivateKey, Error> {
        let mut candidate = [0u8; p521::Scalar::BYTES];
        for _ in 0..64 {
            if let Err(error) = rng.fill(&mut candidate) {
                crate::low::zeroise(&mut candidate);
                return Err(error);
            }
            let scalar = p521::Scalar::from_candidate(&candidate);
            crate::low::zeroise(&mut candidate);
            if let Ok(scalar) = scalar {
                return Ok(P521PrivateKey {
                    scalar,
                    encoding: PointEncoding::Uncompressed,
                });
            }
        }
        crate::low::zeroise(&mut candidate);
        Err(Error::RngFailed)
    }
}

impl private::Sealed for P521 {}

/// A P-521 ECDSA private key.
#[derive(Debug)]
pub struct P521PrivateKey {
    scalar: p521::Scalar,
    encoding: PointEncoding,
}

#[derive(Clone, Copy, Debug)]
enum PointEncoding {
    Compressed,
    Uncompressed,
}

fn encode_p521_point<'a>(
    point: &[u8; 133],
    encoding: PointEncoding,
    out: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    match encoding {
        PointEncoding::Uncompressed => {
            let out = out.get_mut(..133).ok_or(Error::OutOfRange)?;
            out.copy_from_slice(point);
            Ok(out)
        }
        PointEncoding::Compressed => {
            let out = out.get_mut(..67).ok_or(Error::OutOfRange)?;
            out[0] = 2 | (point[132] & 1);
            out[1..].copy_from_slice(&point[1..67]);
            Ok(out)
        }
    }
}

impl P521PrivateKey {
    /// Return the corresponding public key as a 133-byte X9.62 uncompressed point.
    ///
    /// # Panics
    ///
    /// Panics if scalar multiplication fails to produce a finite point.
    pub fn public_key_uncompressed(&self) -> [u8; 133] {
        p521::public_key_uncompressed(&self.scalar)
    }

    /// Encode the public point in the form preserved from the imported key.
    /// Keys without an embedded public point use uncompressed encoding.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfRange`] if `out` is too short.
    ///
    /// # Panics
    ///
    /// Panics if scalar multiplication fails to produce a finite point.
    pub fn public_key_x962<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        encode_p521_point(&self.public_key_uncompressed(), self.encoding, out)
    }
}

impl PrivateKey<P521> for P521PrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            scalar: p521::Scalar::from_bytes_checked(bytes)?,
            encoding: PointEncoding::Uncompressed,
        })
    }

    fn encode<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let out = out
            .get_mut(..p521::Scalar::BYTES)
            .ok_or(Error::OutOfRange)?;
        let mut encoded = self.scalar.as_bytes();
        out.copy_from_slice(&encoded);
        crate::low::zeroise(&mut encoded);
        Ok(out)
    }

    fn public_key_x_scalar(&self) -> P521Scalar {
        P521Scalar(p521::public_key_x_scalar(&self.scalar))
    }

    fn public_key_encode_uncompressed<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let out = out.get_mut(..133).ok_or(Error::OutOfRange)?;
        out.copy_from_slice(&self.public_key_uncompressed());
        Ok(out)
    }

    fn validate_public_key(&self, encoded: &[u8]) -> Result<(), Error> {
        let encoding = match (encoded.first(), encoded.len()) {
            (Some(2 | 3), 67) => PointEncoding::Compressed,
            (Some(4), 133) => PointEncoding::Uncompressed,
            _ => return Err(Error::BadSignature),
        };
        let mut buffer = [0u8; 133];
        if encode_p521_point(&self.public_key_uncompressed(), encoding, &mut buffer)? != encoded {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    fn record_public_key(&mut self, encoded: &[u8]) -> Result<(), Error> {
        self.validate_public_key(encoded)?;
        self.encoding = if encoded.len() == 67 {
            PointEncoding::Compressed
        } else {
            PointEncoding::Uncompressed
        };
        Ok(())
    }

    fn raw_ecdsa_sign(&self, k: &Self, e: &P521Scalar, r: &P521Scalar) -> P521Scalar {
        P521Scalar(self.scalar.raw_ecdsa_sign(&k.scalar, &e.0, &r.0))
    }
}

/// A validated P-521 ECDSA public key.
#[derive(Clone, Debug)]
pub struct P521PublicKey {
    point: [u64; 27],
    encoding: PointEncoding,
}

impl P521PublicKey {
    /// Return this key as a 133-byte X9.62 uncompressed point.
    ///
    /// # Panics
    ///
    /// Panics if the validated point becomes the point at infinity.
    pub fn as_bytes_uncompressed(&self) -> [u8; 133] {
        p521::encode_public_point(&self.point)
    }

    /// Encode the public point in the form preserved from the imported key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfRange`] if `out` is too short.
    ///
    /// # Panics
    ///
    /// Panics if the validated point becomes the point at infinity.
    pub fn as_bytes_x962<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        encode_p521_point(&self.as_bytes_uncompressed(), self.encoding, out)
    }
}

impl PublicKey<P521> for P521PublicKey {
    fn from_x962_uncompressed(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            point: p521::decode_public_point(bytes)?,
            encoding: PointEncoding::Uncompressed,
        })
    }

    fn from_x962(bytes: &[u8]) -> Result<Self, Error> {
        match (bytes.first(), bytes.len()) {
            (Some(2 | 3), 67) => Ok(Self {
                point: p521::decode_public_point_compressed(bytes)?,
                encoding: PointEncoding::Compressed,
            }),
            _ => Self::from_x962_uncompressed(bytes),
        }
    }

    fn raw_ecdsa_verify(
        &self,
        r: &P521Scalar,
        s: &P521Scalar,
        e: &P521Scalar,
    ) -> Result<(), Error> {
        p521::raw_ecdsa_verify(&self.point, &r.0, &s.0, &e.0)
    }
}

/// A P-521 ECDSA scalar.
#[derive(Debug)]
pub struct P521Scalar(p521::Scalar);

impl Scalar<P521> for P521Scalar {
    const LEN_BYTES: usize = p521::Scalar::BYTES;
    const ORDER_BITS: usize = p521::Scalar::ORDER_BITS;

    fn from_bytes_checked(bytes: &[u8]) -> Result<Self, Error> {
        p521::Scalar::from_bytes_checked(bytes).map(Self)
    }

    fn from_bytes_reduced(bytes: &[u8]) -> Self {
        P521Scalar(p521::Scalar::from_bytes_reduced(bytes).expect("bounded ECDSA digest"))
    }

    fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    fn write_bytes(&self, target: &mut [u8]) {
        let target = target
            .get_mut(..Self::LEN_BYTES)
            .expect("target must fit scalar");
        let mut encoded = self.0.as_bytes();
        target.copy_from_slice(&encoded);
        crate::low::zeroise(&mut encoded);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test::*;

    #[test]
    fn private_key_encode_error() {
        let key = p256::StaticPrivateKey::new_random().unwrap();
        let mut out = [0; 31];
        assert!(key.encode(&mut out).is_err());
        let mut out = [0; 64];
        assert!(key.public_key_encode_uncompressed(&mut out).is_err());

        let key = p384::StaticPrivateKey::new_random().unwrap();
        let mut out = [0; 47];
        assert!(key.encode(&mut out).is_err());
        let mut out = [0; 96];
        assert!(key.public_key_encode_uncompressed(&mut out).is_err());

        let key = <P521 as Curve>::PrivateKey::from_bytes(&[1]).unwrap();
        let mut out = [0; 65];
        assert!(key.public_key_encode_uncompressed(&mut out).is_err());
    }

    #[test]
    fn p521_generic_signing_key_round_trip() {
        use crate::high::ecdsa::{SigningKey, VerifyingKey};
        use crate::high::hash::Sha512;

        let signing_key = SigningKey::<P521>::from_pkcs8_der(include_bytes!(
            "../mid/testdata/apk-p521.pkcs8.der"
        ))
        .unwrap();
        let mut point = [0u8; 133];
        assert_eq!(signing_key.private_key.public_key_uncompressed().len(), 133);
        let spki = {
            let mut buf = [0u8; 180];
            let encoded = signing_key.to_spki_der(&mut buf).unwrap();
            encoded.to_vec()
        };
        let encoded_point = signing_key
            .private_key
            .public_key_encode_uncompressed(&mut point)
            .unwrap();
        assert_eq!(encoded_point, signing_key.private_key.public_key_uncompressed());
        let verifying_key = VerifyingKey::<P521>::from_spki_der(&spki).unwrap();
        assert_eq!(verifying_key.public_key.as_bytes_uncompressed(), point);
        let mut signature = [0u8; 140];
        let signature = signing_key
            .sign_asn1::<Sha512>(&[b"typed p521 api"], &mut signature)
            .unwrap();
        verifying_key
            .verify_asn1::<Sha512>(&[b"typed p521 api"], signature)
            .unwrap();
        assert!(
            verifying_key
                .verify_asn1::<Sha512>(&[b"altered"], signature)
                .is_err()
        );
    }

    #[test]
    fn p521_compressed_key_import_preserves_encoding_and_checks_private_point() {
        use crate::high::asn1::{self, Type};
        use crate::high::ecdsa::{SigningKey, VerifyingKey};
        use crate::high::hash::Sha512;

        let original = SigningKey::<P521>::from_pkcs8_der(include_bytes!(
            "../mid/testdata/apk-p521.pkcs8.der"
        )).unwrap();
        let uncompressed = original.private_key.public_key_uncompressed();
        let mut compressed = [0u8; 67];
        compressed[0] = 2 | (uncompressed[132] & 1);
        compressed[1..].copy_from_slice(&uncompressed[1..67]);
        assert!(VerifyingKey::<P521>::from_x962_uncompressed(&compressed).is_err());

        let spki = asn1::pkix::SubjectPublicKeyInfo {
            algorithm: asn1::pkix::AlgorithmIdentifier {
                algorithm: asn1::oid::id_ecPublicKey.clone(),
                parameters: Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
            },
            subjectPublicKey: asn1::BitString::new(&compressed),
        };
        let mut spki_buffer = [0u8; 180];
        let spki_len = spki.encode(&mut asn1::Encoder::new(&mut spki_buffer)).unwrap();
        let public = VerifyingKey::<P521>::from_spki_der(&spki_buffer[..spki_len]).unwrap();
        let mut out = [0u8; 133];
        assert_eq!(public.public_key.as_bytes_x962(&mut out).unwrap(), compressed);
        assert_eq!(public.public_key.as_bytes_uncompressed(), uncompressed);
        assert!(public.public_key.as_bytes_x962(&mut out[..66]).is_err());

        let mut scalar = [0u8; 66];
        original.private_key.encode(&mut scalar).unwrap();
        let sec1 = asn1::pkix::EcPrivateKey {
            version: asn1::pkix::EcPrivateKeyVer::ecPrivkeyVer1,
            privateKey: asn1::OctetString::new(&scalar),
            parameters: asn1::oid::secp521r1.clone().into(),
            publicKey: asn1::BitString::new(&compressed).into(),
        };
        let mut sec1_buffer = [0u8; 256];
        let sec1_len = sec1.encode(&mut asn1::Encoder::new(&mut sec1_buffer)).unwrap();
        let private = SigningKey::<P521>::from_sec1_der(&sec1_buffer[..sec1_len]).unwrap();
        assert_eq!(private.private_key.public_key_x962(&mut out).unwrap(), compressed);
        let pkcs8 = crate::high::pkcs8::Key::construct(
            &sec1_buffer[..sec1_len],
            Some(&uncompressed),
            asn1::oid::id_ecPublicKey.clone(),
            Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
        );
        let mut pkcs8_buffer = [0u8; 512];
        let pkcs8 = pkcs8.encode(&mut pkcs8_buffer).unwrap();
        let wrapped = SigningKey::<P521>::from_pkcs8_der(pkcs8).unwrap();
        assert_eq!(wrapped.private_key.public_key_x962(&mut out).unwrap(), compressed);
        let mut signature = [0u8; 140];
        let signature = private.sign_asn1::<Sha512>(&[b"compressed key"], &mut signature).unwrap();
        public.verify_asn1::<Sha512>(&[b"compressed key"], signature).unwrap();

        compressed[0] ^= 1;
        let wrong_outer = crate::high::pkcs8::Key::construct(
            &sec1_buffer[..sec1_len],
            Some(&compressed),
            asn1::oid::id_ecPublicKey.clone(),
            Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
        );
        let wrong_outer = wrong_outer.encode(&mut pkcs8_buffer).unwrap();
        assert!(SigningKey::<P521>::from_pkcs8_der(wrong_outer).is_err());
        let wrong = asn1::pkix::EcPrivateKey {
            version: asn1::pkix::EcPrivateKeyVer::ecPrivkeyVer1,
            privateKey: asn1::OctetString::new(&scalar),
            parameters: asn1::oid::secp521r1.clone().into(),
            publicKey: asn1::BitString::new(&compressed).into(),
        };
        let wrong_len = wrong.encode(&mut asn1::Encoder::new(&mut sec1_buffer)).unwrap();
        assert!(SigningKey::<P521>::from_sec1_der(&sec1_buffer[..wrong_len]).is_err());

        let without_public = asn1::pkix::EcPrivateKey {
            version: asn1::pkix::EcPrivateKeyVer::ecPrivkeyVer1,
            privateKey: asn1::OctetString::new(&scalar),
            parameters: asn1::oid::secp521r1.clone().into(),
            publicKey: asn1::Context::absent(),
        };
        let no_public_len = without_public.encode(&mut asn1::Encoder::new(&mut sec1_buffer)).unwrap();
        let no_public = SigningKey::<P521>::from_sec1_der(&sec1_buffer[..no_public_len]).unwrap();
        assert_eq!(no_public.private_key.public_key_x962(&mut out).unwrap(), uncompressed);
        compressed[0] ^= 1;
        let pkcs8 = crate::high::pkcs8::Key::construct(
            &sec1_buffer[..no_public_len],
            Some(&compressed),
            asn1::oid::id_ecPublicKey.clone(),
            Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
        );
        let pkcs8 = pkcs8.encode(&mut pkcs8_buffer).unwrap();
        let no_public = SigningKey::<P521>::from_pkcs8_der(pkcs8).unwrap();
        assert_eq!(no_public.private_key.public_key_x962(&mut out).unwrap(), uncompressed);
        let original_sec1 = original.to_sec1_der(&mut sec1_buffer).unwrap();
        let pkcs8 = crate::high::pkcs8::Key::construct(
            original_sec1,
            Some(&compressed),
            asn1::oid::id_ecPublicKey.clone(),
            Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
        );
        let pkcs8 = pkcs8.encode(&mut pkcs8_buffer).unwrap();
        let uncompressed_inner = SigningKey::<P521>::from_pkcs8_der(pkcs8).unwrap();
        assert_eq!(uncompressed_inner.private_key.public_key_x962(&mut out).unwrap(), uncompressed);
    }

    #[test]
    fn cavp_pkv() {
        #[derive(Debug, Default)]
        struct State {
            curve: String,
            px: Vec<u8>,
            py: Vec<u8>,
        }

        impl CavpSink for State {
            fn on_meta(&mut self, meta: &str) {
                self.curve = meta.to_string();
            }

            fn on_value(&mut self, name: &str, value: Value<'_>) {
                match name {
                    "Qx" => self.px = value.bytes(),
                    "Qy" => self.py = value.bytes(),
                    "Result" => match self.curve.as_ref() {
                        "P-256" => {
                            pad(&mut self.px, 32);
                            pad(&mut self.py, 32);
                            let mut point = vec![0x04];
                            point.extend_from_slice(&self.px);
                            point.extend_from_slice(&self.py);
                            let res = <P256 as Curve>::PublicKey::from_x962_uncompressed(&point);

                            match value.str().chars().next() {
                                Some('F') => {
                                    res.unwrap_err();
                                }
                                Some('P') => {
                                    res.unwrap();
                                }
                                _ => {}
                            };
                        }
                        "P-384" => {
                            pad(&mut self.px, 48);
                            pad(&mut self.py, 48);
                            let mut point = vec![0x04];
                            point.extend_from_slice(&self.px);
                            point.extend_from_slice(&self.py);
                            let res = <P384 as Curve>::PublicKey::from_x962_uncompressed(&point);

                            match value.str().chars().next() {
                                Some('F') => {
                                    res.unwrap_err();
                                }
                                Some('P') => {
                                    res.unwrap();
                                }
                                _ => {}
                            };
                        }
                        _ => {
                            println!("unhandled curve {}", self.curve);
                        }
                    },
                    _ => {}
                }
            }
        }

        process_cavp("../thirdparty/cavp/ecdsa/PKV.rsp", &mut State::default());
    }

    #[test]
    fn cavp_keypair() {
        #[derive(Debug, Default)]
        struct State {
            curve: String,
            d: Vec<u8>,
            px: Vec<u8>,
            py: Vec<u8>,
        }

        impl CavpSink for State {
            fn on_meta(&mut self, meta: &str) {
                if meta.starts_with("P-") {
                    self.curve = meta.to_string();
                }
            }

            fn on_value(&mut self, name: &str, value: Value<'_>) {
                match name {
                    "d" => self.d = value.bytes(),
                    "Qx" => self.px = value.bytes(),
                    "Qy" => {
                        self.py = value.bytes();

                        match self.curve.as_ref() {
                            "P-256" => {
                                pad(&mut self.px, 32);
                                pad(&mut self.py, 32);
                                let mut point = vec![0x04];
                                point.extend_from_slice(&self.px);
                                point.extend_from_slice(&self.py);

                                let res = <P256 as Curve>::PrivateKey::from_bytes(&self.d).unwrap();
                                let mut buffer = [0u8; 65];
                                let got = res.public_key_encode_uncompressed(&mut buffer).unwrap();
                                assert_eq!(point, got);
                            }
                            "P-384" => {
                                pad(&mut self.px, 48);
                                pad(&mut self.py, 48);
                                let mut point = vec![0x04];
                                point.extend_from_slice(&self.px);
                                point.extend_from_slice(&self.py);

                                let res = <P384 as Curve>::PrivateKey::from_bytes(&self.d).unwrap();
                                let mut buffer = [0u8; 97];
                                let got = res.public_key_encode_uncompressed(&mut buffer).unwrap();
                                assert_eq!(point, got);
                            }
                            _ => {
                                println!("unhandled curve {}", self.curve);
                            }
                        };
                    }
                    _ => {}
                }
            }
        }

        process_cavp(
            "../thirdparty/cavp/ecdsa/KeyPair.rsp",
            &mut State::default(),
        );
    }

    fn pad(v: &mut Vec<u8>, l: usize) {
        while v.len() < l {
            v.insert(0, 0x00);
        }
    }
}
