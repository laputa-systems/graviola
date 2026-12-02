// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use core::fmt;

use super::util;
use crate::low;
use crate::Error;

/// A scalar modulo the P-521 subgroup order.
#[derive(Default)]
pub(crate) struct Scalar([u64; 9]);

impl Scalar {
    pub(crate) const BYTES: usize = 66;
    pub(crate) const ORDER_BITS: usize = 521;

    const ORDER: [u64; 9] = [
        0xbb6f_b71e_9138_6409,
        0x3bb5_c9b8_899c_47ae,
        0x7fcc_0148_f709_a5d0,
        0x5186_8783_bf2f_966b,
        0xffff_ffff_ffff_fffa,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_0000_01ff,
    ];

    const ORDER_R2: [u64; 9] = [
        0x137c_d04d_cf15_dd04,
        0xf707_badc_e554_7ea3,
        0x12a7_8d38_7945_73ff,
        0xd372_1ef5_57f7_5e06,
        0xdd6e_23d8_2e49_c7db,
        0xcff3_d142_b775_6e3e,
        0x5bcc_6d61_a8e5_67bc,
        0x2d8e_03d1_492d_0d45,
        0x0000_0000_0000_003d,
    ];

    /// Decode a scalar from a big-endian integer.
    ///
    /// Leading zero bytes are accepted. The value must be in `1..n`.
    pub(crate) fn from_bytes_checked(bytes: &[u8]) -> Result<Self, Error> {
        let full = Self(util::big_endian_slice_any_size_to_u64x9(bytes).ok_or(Error::WrongLength)?);
        full.into_range_check()
    }

    /// Decode a canonical fixed-width scalar.
    pub(crate) fn from_array_checked(bytes: &[u8; Self::BYTES]) -> Result<Self, Error> {
        let full = Self(util::big_endian_slice_any_size_to_u64x9(bytes).ok_or(Error::WrongLength)?);
        full.into_range_check()
    }

    /// Decode a big-endian integer, reducing it modulo the P-521 subgroup order.
    pub(crate) fn from_bytes_reduced(bytes: &[u8]) -> Result<Self, Error> {
        let full = Self(util::big_endian_slice_any_size_to_u64x9(bytes).ok_or(Error::WrongLength)?);
        Ok(full.reduce_mod_n())
    }

    /// Convert an ECDSA digest using RFC 6979's `bits2int` and `bits2octets` rules.
    pub(crate) fn from_hash(bytes: &[u8]) -> Result<Self, Error> {
        let mut truncated = [0u8; Self::BYTES];
        let bits = util::bits2int(bytes, Self::ORDER_BITS, &mut truncated);
        let result = Self::from_bytes_reduced(bits);
        low::zeroise(&mut truncated);
        result
    }

    /// Convert an RFC 6979 nonce candidate with `bits2int`, without reducing it.
    pub(crate) fn from_candidate(bytes: &[u8]) -> Result<Self, Error> {
        let mut truncated = [0u8; Self::BYTES];
        let bits = util::bits2int(bytes, Self::ORDER_BITS, &mut truncated);
        let result = Self::from_bytes_checked(bits);
        low::zeroise(&mut truncated);
        result
    }

    fn into_range_check(self) -> Result<Self, Error> {
        let reduced = self.reduce_mod_n();
        if !reduced.private_eq(&self) || self.is_zero() {
            Err(Error::OutOfRange)
        } else {
            Ok(self)
        }
    }

    /// Return the canonical 66-byte big-endian encoding.
    pub(crate) fn as_bytes(&self) -> [u8; Self::BYTES] {
        let mut encoded = util::u64x9_to_big_endian(&self.0);
        let mut result = [0u8; Self::BYTES];
        result.copy_from_slice(&encoded[encoded.len() - Self::BYTES..]);
        low::zeroise(&mut encoded);
        result
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.private_eq(&Self::default())
    }

    fn private_eq(&self, other: &Self) -> bool {
        low::bignum_eq(&self.0, &other.0)
    }

    fn reduce_mod_n(&self) -> Self {
        let mut reduced = Self::default();
        low::bignum_mod_n521_9(&mut reduced.0, &self.0);
        reduced
    }

    fn as_mont(&self) -> Self {
        let mut result = Self::default();
        low::bignum_montmul(&mut result.0, &self.0, &Self::ORDER_R2, &Self::ORDER);
        result
    }

    fn demont(&self) -> Self {
        let mut result = Self::default();
        low::bignum_demont(&mut result.0, &self.0, &Self::ORDER);
        result
    }

    fn mont_mul(&self, other: &Self) -> Self {
        let mut result = Self::default();
        low::bignum_montmul(&mut result.0, &self.0, &other.0, &Self::ORDER);
        result
    }

    fn add(&self, other: &Self) -> Self {
        let mut result = Self::default();
        low::bignum_modadd(&mut result.0, &self.0, &other.0, &Self::ORDER);
        result
    }

    fn inv(&self) -> Self {
        let mut result = Self::default();
        let mut temporary = [0u64; 27];
        low::bignum_modinv(&mut result.0, &self.0, &Self::ORDER, &mut temporary);
        low::zeroise(&mut temporary);
        result
    }

    fn raw_ecdsa_sign(&self, nonce: &Self, digest: &Self, r: &Self) -> Self {
        let product = self.as_mont().mont_mul(&r.as_mont());
        let numerator = product.add(&digest.as_mont());
        nonce.inv().as_mont().mont_mul(&numerator).demont()
    }
}

fn derive_public_key(private_key: &Scalar) -> Option<[u8; 133]> {
    const BASE_POINT: [u64; 27] = [
        0xf97e_7e31_c2e5_bd66,
        0x3348_b3c1_856a_429b,
        0xfe1d_c127_a2ff_a8de,
        0xa14b_5e77_efe7_5928,
        0xf828_af60_6b4d_3dba,
        0x9c64_8139_053f_b521,
        0x9e3e_cb66_2395_b442,
        0x858e_06b7_0404_e9cd,
        0x0000_0000_0000_00c6,
        0x88be_9476_9fd1_6650,
        0x353c_7086_a272_c240,
        0xc550_b901_3fad_0761,
        0x97ee_7299_5ef4_2640,
        0x17af_bd17_273e_662c,
        0x98f5_4449_579b_4468,
        0x5c8a_5fb4_2c7d_1bd9,
        0x3929_6a78_9a3b_c004,
        0x0000_0000_0000_0118,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let mut jacobian = [0u64; 27];
    low::p521_jscalarmul(&mut jacobian, &private_key.0, &BASE_POINT);

    let mut z = [0u64; 9];
    z.copy_from_slice(&jacobian[18..]);
    let mut public_key = [0u8; 133];
    if low::bignum_eq(&z, &[0u64; 9]) {
        low::zeroise(&mut z);
        low::zeroise(&mut jacobian);
        return None;
    }

    let mut z_inverse = [0u64; 9];
    let mut z_inverse_squared = [0u64; 9];
    let mut z_inverse_cubed = [0u64; 9];
    let mut x = [0u64; 9];
    let mut y = [0u64; 9];
    low::bignum_inv_p521(&mut z_inverse, &z);
    low::bignum_mul_p521(&mut z_inverse_squared, &z_inverse, &z_inverse);
    low::bignum_mul_p521(&mut z_inverse_cubed, &z_inverse_squared, &z_inverse);
    low::bignum_mul_p521(&mut x, &jacobian[..9].try_into().unwrap(), &z_inverse_squared);
    low::bignum_mul_p521(&mut y, &jacobian[9..18].try_into().unwrap(), &z_inverse_cubed);

    let mut encoded_x = util::u64x9_to_big_endian(&x);
    let mut encoded_y = util::u64x9_to_big_endian(&y);
    public_key[0] = 4;
    public_key[1..67].copy_from_slice(&encoded_x[6..]);
    public_key[67..].copy_from_slice(&encoded_y[6..]);

    low::zeroise(&mut encoded_x);
    low::zeroise(&mut encoded_y);
    low::zeroise(&mut x);
    low::zeroise(&mut y);
    low::zeroise(&mut z_inverse_cubed);
    low::zeroise(&mut z_inverse_squared);
    low::zeroise(&mut z_inverse);
    low::zeroise(&mut z);
    low::zeroise(&mut jacobian);
    Some(public_key)
}

/// Sign a SHA-512 digest with P-521 and an RFC 6979 nonce.
pub(crate) fn sign_sha512_rfc6979(
    private_key: &Scalar,
    digest: &[u8],
) -> Result<[u8; 132], Error> {
    use crate::high::hash::{Hash, Sha512};
    use crate::high::hmac_drbg::HmacDrbg;
    use crate::mid::rng::RandomSource;

    if digest.len() != Sha512::zeroed_output().as_ref().len() {
        return Err(Error::WrongLength);
    }
    let e = Scalar::from_hash(digest)?;
    let mut encoded_private_key = private_key.as_bytes();
    let encoded_e = e.as_bytes();
    let mut rng = HmacDrbg::<Sha512>::new(&encoded_private_key, &encoded_e, &[]);
    low::zeroise(&mut encoded_private_key);

    let mut candidate = [0u8; Scalar::BYTES];
    for _ in 0..64 {
        if let Err(error) = rng.fill(&mut candidate) {
            low::zeroise(&mut candidate);
            return Err(error);
        }
        let nonce = Scalar::from_candidate(&candidate);
        low::zeroise(&mut candidate);
        let Ok(nonce) = nonce else {
            continue;
        };
        let Some(point) = derive_public_key(&nonce) else {
            continue;
        };
        let r = Scalar::from_bytes_reduced(&point[1..67])?;
        if r.is_zero() {
            continue;
        }
        let s = private_key.raw_ecdsa_sign(&nonce, &e, &r);
        if s.is_zero() {
            continue;
        }

        let mut signature = [0u8; 132];
        signature[..Scalar::BYTES].copy_from_slice(&r.as_bytes());
        signature[Scalar::BYTES..].copy_from_slice(&s.as_bytes());
        return Ok(signature);
    }
    low::zeroise(&mut candidate);
    Err(Error::RngFailed)
}

impl Drop for Scalar {
    fn drop(&mut self) {
        low::zeroise(&mut self.0);
    }
}

impl fmt::Debug for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scalar").finish_non_exhaustive()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::high::asn1::{self, Type};

    fn field_prime_minus_order() -> [u8; Scalar::BYTES] {
        let mut difference = [0u8; Scalar::BYTES];
        difference[33..].copy_from_slice(&[
            0x05, 0xae, 0x79, 0x78, 0x7c, 0x40, 0xd0, 0x69, 0x94, 0x80, 0x33, 0xfe, 0xb7, 0x08,
            0xf6, 0x5a, 0x2f, 0xc4, 0x4a, 0x36, 0x47, 0x76, 0x63, 0xb8, 0x51, 0x44, 0x90, 0x48,
            0xe1, 0x6e, 0xc7, 0x9b, 0xf6,
        ]);
        difference
    }

    #[test]
    fn scalar_encoding_and_range_checks() {
        let encoded_order = util::u64x9_to_big_endian(&Scalar::ORDER);
        let order_bytes: [u8; Scalar::BYTES] = encoded_order[6..].try_into().unwrap();
        assert_eq!(Scalar::from_bytes_checked(&order_bytes).err(), Some(Error::OutOfRange));

        let mut order_minus_one = order_bytes;
        order_minus_one[65] -= 1;
        let scalar = Scalar::from_array_checked(&order_minus_one).unwrap();
        assert_eq!(scalar.as_bytes(), order_minus_one);
        assert!(!scalar.is_zero());

        let mut extra_zeroes = [0u8; Scalar::BYTES + 3];
        extra_zeroes[3..].copy_from_slice(&order_minus_one);
        let extended = Scalar::from_bytes_checked(&extra_zeroes).unwrap();
        assert_eq!(extended.as_bytes(), order_minus_one);

        assert_eq!(Scalar::from_bytes_checked(&[0; Scalar::BYTES]).err(), Some(Error::OutOfRange));
        assert_eq!(Scalar::from_bytes_checked(&[]).err(), Some(Error::OutOfRange));
        assert_eq!(Scalar::from_bytes_checked(&[1; Scalar::BYTES + 7]).err(), Some(Error::WrongLength));
    }

    #[test]
    fn reduce_field_prime_by_group_order() {
        // P-521's field prime is 2^521 - 1, distinct from the subgroup order.
        let mut field_prime = [0xff; Scalar::BYTES];
        field_prime[0] = 0x01;
        let scalar = Scalar::from_bytes_reduced(&field_prime).unwrap();
        assert_eq!(scalar.as_bytes(), field_prime_minus_order());
        assert_eq!(
            Scalar::from_bytes_checked(&field_prime).err(),
            Some(Error::OutOfRange)
        );
    }

    #[test]
    fn p384_field_prime_uses_each_curves_group_order() {
        let p384_field_prime = hex::decode(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
        )
        .unwrap();

        let p521_scalar = Scalar::from_bytes_reduced(&p384_field_prime).unwrap();
        assert_eq!(
            &p521_scalar.as_bytes()[Scalar::BYTES - p384_field_prime.len()..],
            p384_field_prime.as_slice()
        );

        let p384_scalar = crate::mid::p384::Scalar::from_bytes_reduced(&p384_field_prime).unwrap();
        assert_ne!(p384_scalar.as_bytes().as_slice(), p384_field_prime.as_slice());
    }

    #[test]
    fn rfc6979_bits2int_521_bit_boundary() {
        let digest = [0xff; Scalar::BYTES];
        let scalar = Scalar::from_hash(&digest).unwrap();
        assert_eq!(scalar.as_bytes(), field_prime_minus_order());
        assert_eq!(
            Scalar::from_candidate(&digest).err(),
            Some(Error::OutOfRange)
        );

        let short_digest = [0xff; 64];
        let short_scalar = Scalar::from_hash(&short_digest).unwrap();
        let mut expected = [0u8; Scalar::BYTES];
        expected[2..].copy_from_slice(&short_digest);
        assert_eq!(short_scalar.as_bytes(), expected);
    }

    #[test]
    fn rfc6979_p521_sha512_sample_nonce() {
        use crate::high::hash::{Hash, Sha512};
        use crate::high::hmac_drbg::HmacDrbg;
        use crate::mid::rng::RandomSource;

        let private_key = hex::decode(concat!(
            "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C",
            "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83",
            "538"
        ))
        .unwrap();
        let digest = Sha512::hash(b"sample");
        let e = Scalar::from_hash(digest.as_ref()).unwrap();
        let mut drbg = HmacDrbg::<Sha512>::new(&private_key, &e.as_bytes(), &[]);
        let mut candidate = [0u8; Scalar::BYTES];
        drbg.fill(&mut candidate).unwrap();
        let nonce = Scalar::from_candidate(&candidate).unwrap();

        let expected = hex::decode(concat!(
            "01DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F1019",
            "8B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBF",
            "FD3"
        ))
        .unwrap();
        assert_eq!(nonce.as_bytes().as_slice(), expected);
    }

    #[test]
    fn apk_p521_pkcs8_public_key_matches_spki() {
        use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
        use aws_lc_rs::signature::{
            ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        };

        let pkcs8 = include_bytes!("testdata/apk-p521.pkcs8.der");
        let key = crate::high::pkcs8::Key::decode(
            pkcs8,
            &asn1::oid::id_ecPublicKey,
            Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
        )
        .unwrap();
        let sec1 = asn1::pkix::EcPrivateKey::from_bytes(key.private_key()).unwrap();
        let private_key = Scalar::from_bytes_checked(sec1.privateKey.as_octets()).unwrap();
        let actual = derive_public_key(&private_key).unwrap();
        assert_eq!(actual[0], 4);
        if let Some(embedded_point) = sec1.publicKey.inner() {
            assert_eq!(actual.as_slice(), embedded_point.as_octets());
        }

        let expected_spki = include_bytes!("testdata/apk-p521.spki.der");
        let expected = asn1::pkix::SubjectPublicKeyInfo::from_bytes(expected_spki).unwrap();
        assert_eq!(actual.as_slice(), expected.subjectPublicKey.as_octets());

        let mut actual_spki = [0u8; 200];
        let spki = asn1::pkix::SubjectPublicKeyInfo {
            algorithm: asn1::pkix::AlgorithmIdentifier {
                algorithm: asn1::oid::id_ecPublicKey.clone(),
                parameters: Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
            },
            subjectPublicKey: asn1::BitString::new(&actual),
        };
        let actual_len = spki
            .encode(&mut asn1::Encoder::new(&mut actual_spki))
            .unwrap();
        assert_eq!(&actual_spki[..actual_len], expected_spki);

        let released = EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, pkcs8).unwrap();
        assert_eq!(actual.as_slice(), released.public_key().as_ref());
        let released_spki: PublicKeyX509Der<'_> = released.public_key().as_der().unwrap();
        assert_eq!(expected_spki.as_slice(), released_spki.as_ref());
    }

    #[test]
    fn rfc6979_p521_sha512_signature_matches_vector_and_aws_lc() {
        use aws_lc_rs::signature::{ECDSA_P521_SHA512_ASN1, UnparsedPublicKey};
        use crate::high::hash::{Hash, Sha512};

        let private_key = hex::decode(concat!(
            "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C",
            "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83",
            "538"
        ))
        .unwrap();
        let private_key = Scalar::from_bytes_checked(&private_key).unwrap();
        let digest = Sha512::hash(b"sample");
        let signature = sign_sha512_rfc6979(&private_key, digest.as_ref()).unwrap();
        assert_eq!(
            signature.as_slice(),
            hex::decode(concat!(
                "00C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1",
                "74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E37",
                "7FA00617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2",
                "82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A",
                "67A"
            ))
            .unwrap()
        );

        let public_key = derive_public_key(&private_key).unwrap();
        let mut r_storage = [0u8; Scalar::BYTES + 1];
        let mut s_storage = [0u8; Scalar::BYTES + 1];
        let r = asn1::Integer::new_positive(&mut r_storage, &signature[..Scalar::BYTES]);
        let s = asn1::Integer::new_positive(&mut s_storage, &signature[Scalar::BYTES..]);
        let value = asn1::pkix::EcdsaSigValue { r, s };
        let mut der_signature = [0u8; 140];
        let der_len = value
            .encode(&mut asn1::Encoder::new(&mut der_signature))
            .unwrap();
        UnparsedPublicKey::new(&ECDSA_P521_SHA512_ASN1, public_key)
            .verify(b"sample", &der_signature[..der_len])
            .unwrap();
    }

    #[test]
    fn apk_p521_private_key_signs_and_aws_lc_verifies() {
        use aws_lc_rs::signature::{ECDSA_P521_SHA512_ASN1, UnparsedPublicKey};
        use crate::high::hash::{Hash, Sha512};

        let pkcs8 = include_bytes!("testdata/apk-p521.pkcs8.der");
        let key = crate::high::pkcs8::Key::decode(
            pkcs8,
            &asn1::oid::id_ecPublicKey,
            Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
        )
        .unwrap();
        let sec1 = asn1::pkix::EcPrivateKey::from_bytes(key.private_key()).unwrap();
        let private_key = Scalar::from_bytes_checked(sec1.privateKey.as_octets()).unwrap();
        let message = b"APK P-521 fixture signing";
        let digest = Sha512::hash(message);
        let signature = sign_sha512_rfc6979(&private_key, digest.as_ref()).unwrap();
        assert_eq!(
            signature,
            sign_sha512_rfc6979(&private_key, digest.as_ref()).unwrap()
        );

        let public_key = derive_public_key(&private_key).unwrap();
        let mut r_storage = [0u8; Scalar::BYTES + 1];
        let mut s_storage = [0u8; Scalar::BYTES + 1];
        let r = asn1::Integer::new_positive(&mut r_storage, &signature[..Scalar::BYTES]);
        let s = asn1::Integer::new_positive(&mut s_storage, &signature[Scalar::BYTES..]);
        let value = asn1::pkix::EcdsaSigValue { r, s };
        let mut der_signature = [0u8; 140];
        let der_len = value
            .encode(&mut asn1::Encoder::new(&mut der_signature))
            .unwrap();
        UnparsedPublicKey::new(&ECDSA_P521_SHA512_ASN1, public_key)
            .verify(message, &der_signature[..der_len])
            .unwrap();
    }
}
