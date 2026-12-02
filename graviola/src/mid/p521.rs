// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use core::fmt;

use super::util;
use crate::Error;
use crate::low;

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

const FIELD_PRIME: [u64; 9] = [
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    0x1ff,
];

const CURVE_B: [u64; 9] = [
    0xef45_1fd4_6b50_3f00,
    0x3573_df88_3d2c_34f1,
    0x1652_c0bd_3bb1_bf07,
    0x5619_3951_ec7e_937b,
    0xb8b4_8991_8ef1_09e1,
    0xa2da_725b_99b3_15f3,
    0x929a_21a0_b685_40ee,
    0x953e_b961_8e1c_9a1f,
    0x0000_0000_0000_0051,
];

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
    #[cfg(test)]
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
    #[cfg(test)]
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

    pub(crate) fn raw_ecdsa_sign(&self, nonce: &Self, digest: &Self, r: &Self) -> Self {
        let product = self.as_mont().mont_mul(&r.as_mont());
        let numerator = product.add(&digest.as_mont());
        nonce.inv().as_mont().mont_mul(&numerator).demont()
    }
}

fn derive_public_key(private_key: &Scalar) -> Option<[u8; 133]> {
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
    low::bignum_mul_p521(
        &mut x,
        &jacobian[..9].try_into().unwrap(),
        &z_inverse_squared,
    );
    low::bignum_mul_p521(
        &mut y,
        &jacobian[9..18].try_into().unwrap(),
        &z_inverse_cubed,
    );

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

pub(crate) fn public_key_uncompressed(private_key: &Scalar) -> [u8; 133] {
    derive_public_key(private_key).expect("nonzero private scalar has a public point")
}

pub(crate) fn public_key_x_scalar(private_key: &Scalar) -> Scalar {
    let encoded = public_key_uncompressed(private_key);
    Scalar::from_bytes_reduced(&encoded[1..67]).expect("fixed-width coordinate")
}

pub(crate) fn encode_public_point(point: &[u64; 27]) -> [u8; 133] {
    let (x, y) = affine_coordinates(point).expect("validated public point is finite");
    let mut encoded_x = util::u64x9_to_big_endian(&x);
    let mut encoded_y = util::u64x9_to_big_endian(&y);
    let mut output = [0u8; 133];
    output[0] = 4;
    output[1..67].copy_from_slice(&encoded_x[6..]);
    output[67..].copy_from_slice(&encoded_y[6..]);
    low::zeroise(&mut encoded_y);
    low::zeroise(&mut encoded_x);
    output
}

pub(crate) fn decode_public_point(encoded: &[u8]) -> Result<[u64; 27], Error> {
    if encoded.len() != 133 || encoded[0] != 4 {
        return Err(Error::BadSignature);
    }
    let x: [u64; 9] =
        util::big_endian_slice_any_size_to_u64x9(&encoded[1..67]).ok_or(Error::BadSignature)?;
    let y: [u64; 9] =
        util::big_endian_slice_any_size_to_u64x9(&encoded[67..]).ok_or(Error::BadSignature)?;
    if !coordinate_is_canonical(&x) || !coordinate_is_canonical(&y) {
        return Err(Error::BadSignature);
    }

    // Check y^2 = x^3 - 3x + b mod p before passing coordinates to the
    // verified scalar-multiplication routine, whose input contract requires
    // an on-curve point.
    let mut y2 = [0; 9];
    let mut curve_rhs = curve_rhs(&x);
    low::bignum_mul_p521(&mut y2, &y, &y);
    let valid = low::bignum_eq(&curve_rhs, &y2);

    low::zeroise(&mut curve_rhs);
    low::zeroise(&mut y2);
    if !valid {
        return Err(Error::BadSignature);
    }

    let mut point = [0; 27];
    point[..9].copy_from_slice(&x);
    point[9..18].copy_from_slice(&y);
    point[18] = 1;
    Ok(point)
}

pub(crate) fn decode_public_point_compressed(encoded: &[u8]) -> Result<[u64; 27], Error> {
    if encoded.len() != 67 || !matches!(encoded[0], 2 | 3) {
        return Err(Error::BadSignature);
    }
    let x = util::big_endian_slice_any_size_to_u64x9(&encoded[1..])
        .ok_or(Error::BadSignature)?;
    if !coordinate_is_canonical(&x) {
        return Err(Error::BadSignature);
    }

    let curve_rhs = curve_rhs(&x);

    // P-521 sqrt uses the fixed exponent (p + 1) / 4 = 2^519, as in
    // https://github.com/RustCrypto/elliptic-curves/blob/e6b9f475e83b627abca7ef4ef17791540845522f/p521/src/arithmetic/field.rs
    let mut y = curve_rhs;
    for _ in 0..519 {
        let mut square = [0; 9];
        low::bignum_mul_p521(&mut square, &y, &y);
        y = square;
    }
    let mut square = [0; 9];
    low::bignum_mul_p521(&mut square, &y, &y);
    if !low::bignum_eq(&square, &curve_rhs) {
        return Err(Error::BadSignature);
    }
    if (y[0] & 1) != u64::from(encoded[0] & 1) {
        let mut negated = [0; 9];
        low::bignum_modsub(&mut negated, &[0; 9], &y, &FIELD_PRIME);
        y = negated;
    }
    if (y[0] & 1) != u64::from(encoded[0] & 1) {
        return Err(Error::BadSignature);
    }
    let encoded_y = util::u64x9_to_big_endian(&y);
    let mut uncompressed = [0u8; 133];
    uncompressed[0] = 4;
    uncompressed[1..67].copy_from_slice(&encoded[1..]);
    uncompressed[67..].copy_from_slice(&encoded_y[6..]);
    decode_public_point(&uncompressed)
}

fn curve_rhs(x: &[u64; 9]) -> [u64; 9] {
    let mut x2 = [0; 9];
    let mut x3 = [0; 9];
    let mut twice_x = [0; 9];
    let mut three_x = [0; 9];
    let mut rhs = [0; 9];
    let mut result = [0; 9];
    low::bignum_mul_p521(&mut x2, x, x);
    low::bignum_mul_p521(&mut x3, &x2, x);
    low::bignum_modadd(&mut twice_x, x, x, &FIELD_PRIME);
    low::bignum_modadd(&mut three_x, &twice_x, x, &FIELD_PRIME);
    low::bignum_modadd(&mut rhs, &x3, &CURVE_B, &FIELD_PRIME);
    low::bignum_modsub(&mut result, &rhs, &three_x, &FIELD_PRIME);
    low::zeroise(&mut rhs);
    low::zeroise(&mut three_x);
    low::zeroise(&mut twice_x);
    low::zeroise(&mut x3);
    low::zeroise(&mut x2);
    result
}

fn coordinate_is_canonical(coordinate: &[u64; 9]) -> bool {
    coordinate[8] <= FIELD_PRIME[8] && !low::bignum_eq(coordinate, &FIELD_PRIME)
}

fn point_is_infinity(point: &[u64; 27]) -> bool {
    low::bignum_eq(&point[18..27], &[0; 9])
}

fn affine_coordinates(point: &[u64; 27]) -> Option<([u64; 9], [u64; 9])> {
    let mut z_inverse = [0; 9];
    let mut z_inverse_squared = [0; 9];
    let mut z_inverse_cubed = [0; 9];
    let mut x = [0; 9];
    let mut y = [0; 9];
    if point_is_infinity(point) {
        return None;
    }
    low::bignum_inv_p521(&mut z_inverse, point[18..27].try_into().unwrap());
    low::bignum_mul_p521(&mut z_inverse_squared, &z_inverse, &z_inverse);
    low::bignum_mul_p521(&mut z_inverse_cubed, &z_inverse_squared, &z_inverse);
    low::bignum_mul_p521(&mut x, point[..9].try_into().unwrap(), &z_inverse_squared);
    low::bignum_mul_p521(&mut y, point[9..18].try_into().unwrap(), &z_inverse_cubed);
    low::zeroise(&mut z_inverse_cubed);
    low::zeroise(&mut z_inverse_squared);
    low::zeroise(&mut z_inverse);
    Some((x, y))
}

fn same_affine_point(left: &[u64; 27], right: &[u64; 27]) -> bool {
    let (Some((left_x, left_y)), Some((right_x, right_y))) =
        (affine_coordinates(left), affine_coordinates(right))
    else {
        return false;
    };
    low::bignum_eq(&left_x, &right_x) && low::bignum_eq(&left_y, &right_y)
}

fn inverse_affine_points(left: &[u64; 27], right: &[u64; 27]) -> bool {
    let (Some((left_x, left_y)), Some((right_x, right_y))) =
        (affine_coordinates(left), affine_coordinates(right))
    else {
        return false;
    };
    if !low::bignum_eq(&left_x, &right_x) {
        return false;
    }
    let mut y_sum = [0; 9];
    low::bignum_modadd(&mut y_sum, &left_y, &right_y, &FIELD_PRIME);
    let inverse = low::bignum_eq(&y_sum, &[0; 9]);
    low::zeroise(&mut y_sum);
    inverse
}

/// Verify a DER-encoded ECDSA signature over a completed SHA-2 digest.
#[cfg(test)]
pub(crate) fn verify_asn1_digest(
    encoded_public_key: &[u8],
    digest: &crate::high::hash::HashOutput,
    signature: &[u8],
) -> Result<(), Error> {
    use crate::high::asn1::{self, Type};

    let public_point = decode_public_point(encoded_public_key)?;
    let parsed =
        asn1::pkix::EcdsaSigValue::from_bytes(signature).map_err(|_| Error::BadSignature)?;
    if parsed.r.is_negative() || parsed.s.is_negative() {
        return Err(Error::BadSignature);
    }
    let r = Scalar::from_bytes_checked(parsed.r.as_ref()).map_err(|_| Error::BadSignature)?;
    let s = Scalar::from_bytes_checked(parsed.s.as_ref()).map_err(|_| Error::BadSignature)?;
    let e = Scalar::from_hash(digest.as_ref()).map_err(|_| Error::BadSignature)?;
    raw_ecdsa_verify(&public_point, &r, &s, &e)
}

pub(crate) fn raw_ecdsa_verify(
    public_point: &[u64; 27],
    r: &Scalar,
    s: &Scalar,
    e: &Scalar,
) -> Result<(), Error> {
    let s_inverse = s.inv().as_mont();
    let u1 = s_inverse.mont_mul(&e.as_mont()).demont();
    let u2 = s_inverse.mont_mul(&r.as_mont()).demont();

    let mut left = [0; 27];
    let mut right = [0; 27];
    low::p521_jscalarmul(&mut left, &u1.0, &BASE_POINT);
    low::p521_jscalarmul(&mut right, &u2.0, public_point);
    let result = match (point_is_infinity(&left), point_is_infinity(&right)) {
        (true, true) => return Err(Error::BadSignature),
        (true, false) => right,
        (false, true) => left,
        (false, false) if same_affine_point(&left, &right) => {
            let two = Scalar([2, 0, 0, 0, 0, 0, 0, 0, 0]);
            let mut doubled = [0; 27];
            low::p521_jscalarmul(&mut doubled, &two.0, &left);
            doubled
        }
        (false, false) if inverse_affine_points(&left, &right) => return Err(Error::BadSignature),
        (false, false) => {
            let mut sum = [0; 27];
            low::p521_jadd(&mut sum, &left, &right);
            sum
        }
    };
    if point_is_infinity(&result) {
        return Err(Error::BadSignature);
    }
    let Some((x, _)) = affine_coordinates(&result) else {
        return Err(Error::BadSignature);
    };
    let mut encoded_x = util::u64x9_to_big_endian(&x);
    let v = Scalar::from_bytes_reduced(&encoded_x[encoded_x.len() - Scalar::BYTES..])?;
    low::zeroise(&mut encoded_x);
    if v.private_eq(&r) {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

/// Sign a SHA-2 digest with P-521 and an RFC 6979 nonce.
#[cfg(test)]
fn sign_rfc6979<H: crate::high::hash::Hash>(
    private_key: &Scalar,
    digest: &[u8],
) -> Result<[u8; 132], Error> {
    use crate::high::hmac_drbg::HmacDrbg;
    use crate::mid::rng::RandomSource;

    if digest.len() != H::zeroed_output().as_ref().len() {
        return Err(Error::WrongLength);
    }
    let e = Scalar::from_hash(digest)?;
    let mut encoded_private_key = private_key.as_bytes();
    let encoded_e = e.as_bytes();
    let mut rng = HmacDrbg::<H>::new(&encoded_private_key, &encoded_e, &[]);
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

#[cfg(test)]
pub(crate) fn sign_sha512_rfc6979(private_key: &Scalar, digest: &[u8]) -> Result<[u8; 132], Error> {
    sign_rfc6979::<crate::high::hash::Sha512>(private_key, digest)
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

    fn der_signature(r_bytes: &[u8], s_bytes: &[u8]) -> Vec<u8> {
        let mut r_storage = [0u8; Scalar::BYTES + 1];
        let mut s_storage = [0u8; Scalar::BYTES + 1];
        let value = asn1::pkix::EcdsaSigValue {
            r: asn1::Integer::new_positive(&mut r_storage, r_bytes),
            s: asn1::Integer::new_positive(&mut s_storage, s_bytes),
        };
        let mut output = [0u8; 140];
        let len = value.encode(&mut asn1::Encoder::new(&mut output)).unwrap();
        output[..len].to_vec()
    }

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
        assert_eq!(
            Scalar::from_bytes_checked(&order_bytes).err(),
            Some(Error::OutOfRange)
        );

        let mut order_minus_one = order_bytes;
        order_minus_one[65] -= 1;
        let scalar = Scalar::from_array_checked(&order_minus_one).unwrap();
        assert_eq!(scalar.as_bytes(), order_minus_one);
        assert!(!scalar.is_zero());

        let mut extra_zeroes = [0u8; Scalar::BYTES + 3];
        extra_zeroes[3..].copy_from_slice(&order_minus_one);
        let extended = Scalar::from_bytes_checked(&extra_zeroes).unwrap();
        assert_eq!(extended.as_bytes(), order_minus_one);

        assert_eq!(
            Scalar::from_bytes_checked(&[0; Scalar::BYTES]).err(),
            Some(Error::OutOfRange)
        );
        assert_eq!(
            Scalar::from_bytes_checked(&[]).err(),
            Some(Error::OutOfRange)
        );
        assert_eq!(
            Scalar::from_bytes_checked(&[1; Scalar::BYTES + 7]).err(),
            Some(Error::WrongLength)
        );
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
        assert_ne!(
            p384_scalar.as_bytes().as_slice(),
            p384_field_prime.as_slice()
        );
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
        use aws_lc_rs::signature::{ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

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
        use crate::high::hash::{Hash, Sha512};
        use aws_lc_rs::signature::{ECDSA_P521_SHA512_ASN1, UnparsedPublicKey};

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
        let der_signature = der_signature(&signature[..Scalar::BYTES], &signature[Scalar::BYTES..]);
        verify_asn1_digest(&public_key, &Sha512::hash(b"sample"), &der_signature).unwrap();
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
    fn rfc6979_p521_sha256_signature_matches_vector() {
        use crate::high::hash::{Hash, Sha256};

        let private_key = hex::decode(concat!(
            "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C",
            "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83",
            "538"
        ))
        .unwrap();
        let private_key = Scalar::from_bytes_checked(&private_key).unwrap();
        let digest = Sha256::hash(b"sample");
        let signature = sign_rfc6979::<Sha256>(&private_key, digest.as_ref()).unwrap();
        let expected_r = Scalar::from_bytes_checked(
            &hex::decode(concat!(
                "01511BB4D675114FE266FC4372B87682BAECC01D3CC62CF2303C92B3526012659",
                "D16876E25C7C1E57648F23B73564D67F61C6F14D527D54972810421E7D87589E1A7"
            ))
            .unwrap(),
        )
        .unwrap();
        let expected_s = Scalar::from_bytes_checked(
            &hex::decode(concat!(
                "004A171143A83163D6DF460AAF61522695F207A58B95C0644D87E52AA1A347916",
                "E4F7A72930B1BC06DBE22CE3F58264AFD23704CBB63B29B931F7DE6C9D949A7ECFC"
            ))
            .unwrap(),
        )
        .unwrap();
        let mut expected = [0u8; 132];
        expected[..Scalar::BYTES].copy_from_slice(&expected_r.as_bytes());
        expected[Scalar::BYTES..].copy_from_slice(&expected_s.as_bytes());
        assert_eq!(
            signature.as_slice(),
            expected.as_slice()
        );
        let public_key = derive_public_key(&private_key).unwrap();
        let der_signature = der_signature(&signature[..Scalar::BYTES], &signature[Scalar::BYTES..]);
        verify_asn1_digest(&public_key, &digest, &der_signature).unwrap();
    }

    #[test]
    fn stock521_apk_adb_signature_verifies_and_rejects_tampering() {
        use crate::high::hash::{Hash, Sha256, Sha512};

        // Extracted from stock521.apk (SHA-256 0194ed71...fe010fbc), following
        // apk-tools src/adb.c:1304, 1334-1344, 1360-1384: schema LE bytes,
        // fixed sign_v0 header, SHA-512 of the 108-byte ADB block, then SHA-512
        // for ECDSA. The outer digest is pinned to the independently checked
        // apk-tools route to keep this fixture tied to the actual archive.
        let signed_message = include_bytes!("testdata/stock521.adb-message");
        let signature = include_bytes!("testdata/stock521.signature.der");
        let apk = include_bytes!("testdata/stock521.apk");
        assert_eq!(
            hex::encode(Sha256::hash(apk).as_ref()),
            "0194ed713ad50d3b1ec647497083a61c44c807d6a55373772325c884fe010fbc"
        );
        let outer_digest = Sha512::hash(signed_message);
        assert_eq!(
            hex::encode(outer_digest.as_ref()),
            "3cf8c88418d802a0bdc3d50c8afc880ebe3e363864cdc549970ee9bf269552e983a5f173f5d6eec70a779c915e4fed22474a1cadfa7de9ce6dce19053db3a176"
        );
        let spki = asn1::pkix::SubjectPublicKeyInfo::from_bytes(include_bytes!(
            "testdata/apk-p521.spki.der"
        ))
        .unwrap();
        let public_key = spki.subjectPublicKey.as_octets();
        verify_asn1_digest(public_key, &outer_digest, signature).unwrap();

        let mut changed_message = signed_message.to_vec();
        changed_message[4] ^= 1;
        assert_eq!(
            verify_asn1_digest(public_key, &Sha512::hash(&changed_message), signature).err(),
            Some(Error::BadSignature)
        );

        let other_private_key = hex::decode(concat!(
            "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C",
            "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83",
            "538"
        ))
        .unwrap();
        let other_private_key = Scalar::from_bytes_checked(&other_private_key).unwrap();
        let other_public_key = derive_public_key(&other_private_key).unwrap();
        assert_eq!(
            verify_asn1_digest(&other_public_key, &outer_digest, signature).err(),
            Some(Error::BadSignature)
        );

        let order = util::u64x9_to_big_endian(&Scalar::ORDER);
        let order = &order[order.len() - Scalar::BYTES..];
        let parsed_signature = asn1::pkix::EcdsaSigValue::from_bytes(signature).unwrap();
        let valid_r = parsed_signature.r.as_ref();
        let valid_s = parsed_signature.s.as_ref();
        for (r, s) in [
            (&[0u8][..], valid_s),
            (order, valid_s),
            (valid_r, &[0u8][..]),
            (valid_r, order),
        ] {
            let invalid_signature = der_signature(r, s);
            assert_eq!(
                verify_asn1_digest(public_key, &outer_digest, &invalid_signature).err(),
                Some(Error::BadSignature)
            );
        }
    }

    #[test]
    fn p521_sha256_prehashed_signatures_verify() {
        use crate::high::hash::{Hash, Sha256};
        use aws_lc_rs::{
            rand::SystemRandom,
            signature::{ECDSA_P521_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
        };

        let pkcs8 = include_bytes!("testdata/apk-p521.pkcs8.der");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA256_ASN1_SIGNING, pkcs8).unwrap();
        let message = b"P-521 SHA-256 bridge prehash";
        let signature = key.sign(&SystemRandom::new(), message).unwrap();
        let digest = Sha256::hash(message);
        verify_asn1_digest(key.public_key().as_ref(), &digest, signature.as_ref()).unwrap();
    }

    #[test]
    fn p521_public_point_encoding_and_curve_checks_are_strict() {
        let pkcs8 = include_bytes!("testdata/apk-p521.pkcs8.der");
        let key = crate::high::pkcs8::Key::decode(
            pkcs8,
            &asn1::oid::id_ecPublicKey,
            Some(asn1::Any::ObjectId(asn1::oid::secp521r1.clone())),
        )
        .unwrap();
        let sec1 = asn1::pkix::EcPrivateKey::from_bytes(key.private_key()).unwrap();
        let public_key = sec1.publicKey.inner().as_ref().unwrap().as_octets();
        assert!(decode_public_point(public_key).is_ok());

        assert_eq!(
            decode_public_point(&public_key[..132]).err(),
            Some(Error::BadSignature)
        );
        let mut wrong_tag = public_key.to_vec();
        wrong_tag[0] = 2;
        assert_eq!(
            decode_public_point(&wrong_tag).err(),
            Some(Error::BadSignature)
        );
        let mut coordinate_at_prime = public_key.to_vec();
        coordinate_at_prime[1..67].fill(0xff);
        coordinate_at_prime[1] = 0x01;
        assert_eq!(
            decode_public_point(&coordinate_at_prime).err(),
            Some(Error::BadSignature)
        );
        let mut off_curve = public_key.to_vec();
        off_curve[132] ^= 1;
        assert_eq!(
            decode_public_point(&off_curve).err(),
            Some(Error::BadSignature)
        );
    }

    #[test]
    fn p521_compressed_public_points_validate_coordinates_and_parity() {
        for scalar in [1u8, 2, 3, 7, 19, 255] {
            let private = Scalar::from_bytes_checked(&[scalar]).unwrap();
            let uncompressed = public_key_uncompressed(&private);
            let mut compressed = [0u8; 67];
            compressed[0] = 2 | (uncompressed[132] & 1);
            compressed[1..].copy_from_slice(&uncompressed[1..67]);
            let point = decode_public_point_compressed(&compressed).unwrap();
            assert_eq!(encode_public_point(&point), uncompressed);
        }
        let uncompressed = encode_public_point(&BASE_POINT);
        let mut compressed = [0u8; 67];
        compressed[0] = 2 | (uncompressed[132] & 1);
        compressed[1..].copy_from_slice(&uncompressed[1..67]);
        let point = decode_public_point_compressed(&compressed).unwrap();
        assert_eq!(encode_public_point(&point), uncompressed);

        compressed[0] ^= 1;
        let opposite = encode_public_point(&decode_public_point_compressed(&compressed).unwrap());
        assert_eq!(&opposite[1..67], &uncompressed[1..67]);
        assert_ne!(&opposite[67..], &uncompressed[67..]);
        assert_eq!(opposite[132] & 1, compressed[0] & 1);

        assert!(decode_public_point_compressed(&compressed[..66]).is_err());
        compressed[0] = 4;
        assert!(decode_public_point_compressed(&compressed).is_err());
        compressed[0] = 2;
        compressed[1..].fill(0xff);
        compressed[1] = 1;
        assert!(decode_public_point_compressed(&compressed).is_err());
        compressed[1..].fill(0);
        compressed[66] = 3;
        assert!(decode_public_point_compressed(&compressed).is_err());
    }

    #[test]
    fn apk_p521_private_key_signs_and_aws_lc_verifies() {
        use crate::high::hash::{Hash, Sha512};
        use aws_lc_rs::signature::{ECDSA_P521_SHA512_ASN1, UnparsedPublicKey};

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
