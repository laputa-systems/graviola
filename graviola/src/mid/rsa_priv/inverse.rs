// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::{Error, low};

struct SecretWords(Vec<u64>);

impl SecretWords {
    fn zeroed(len: usize) -> Result<Self, Error> {
        let mut words = Vec::new();
        words.try_reserve_exact(len).map_err(|_| Error::OutOfRange)?;
        words.resize(len, 0);
        Ok(Self(words))
    }
}

impl Drop for SecretWords {
    fn drop(&mut self) {
        low::zeroise(&mut self.0);
    }
}

pub(crate) fn invert_public_exponent(
    exponent: u32,
    totient: &[u64],
    output: &mut [u64],
) -> Result<bool, Error> {
    if exponent < 3 || exponent & 1 == 0 || totient.is_empty() || output.len() != totient.len() {
        return Err(Error::OutOfRange);
    }
    let width = totient.len().checked_add(1).ok_or(Error::OutOfRange)?;
    let workspace_len = width.checked_mul(2).and_then(|n| n.checked_add(8)).ok_or(Error::OutOfRange)?;
    let mut workspace = SecretWords::zeroed(workspace_len)?;
    let (scalars, buffers) = workspace.0.split_at_mut(8);
    scalars[0] = low::bignum_cdiv(&mut [], totient, u64::from(exponent));
    scalars[1] = u64::from(exponent);
    let (input, rest) = scalars.split_at_mut(2);
    let (coprime_scratch, rest) = rest.split_at_mut(2);
    if !low::bignum_coprime(&input[..1], &input[1..], coprime_scratch) {
        return Ok(false);
    }
    let (inverse, inverse_scratch) = rest.split_at_mut(1);
    low::bignum_modinv(inverse, &input[..1], &input[1..], inverse_scratch);
    inverse[0] = u64::from(exponent) - inverse[0];
    let (product, sum) = buffers.split_at_mut(width);
    low::bignum_mul(product, totient, inverse);
    low::bignum_add(sum, product, &[1]);
    low::bignum_cdiv(output, sum, u64::from(exponent));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::low::PosInt;

    #[test]
    fn fixed_width_inverse_matches_reference() {
        let mut state = 0x95b8_d65a_7cf1_2031u64;
        for width in [1, 2, 3, 4, 32, 64, 128] {
            for exponent in [3, 5, 17, 65537, u32::MAX] {
                for iteration in 0..if width <= 4 { 24 } else { 2 } {
                    let mut words = vec![0u64; width];
                    for word in &mut words {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        *word = state;
                    }
                    words[0] &= !1;
                    if width > 1 && iteration % 2 == 0 {
                        words[width - 1] = 0;
                        words[width - 2] |= 1 << 63;
                    } else {
                        words[width - 1] |= 1 << 63;
                    }
                    let mut bytes = Vec::with_capacity(width * 8);
                    for word in words.iter().rev() {
                        bytes.extend_from_slice(&word.to_be_bytes());
                    }
                    let totient = PosInt::<130>::from_bytes(&bytes).unwrap();
                    let expected = PosInt::<130>::word(u64::from(exponent)).invert_vartime(&totient);
                    let mut actual = vec![u64::MAX; width];
                    assert_eq!(invert_public_exponent(exponent, &words, &mut actual).unwrap(), expected.is_some());
                    if let Some(expected) = expected {
                        assert_eq!(actual, expected.words_at_width(width));
                    } else {
                        assert!(actual.iter().all(|&word| word == u64::MAX));
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_invalid_widths_and_exponents() {
        assert_eq!(invert_public_exponent(2, &[2], &mut [0]), Err(Error::OutOfRange));
        assert_eq!(invert_public_exponent(3, &[], &mut []), Err(Error::OutOfRange));
        assert_eq!(invert_public_exponent(3, &[2], &mut []), Err(Error::OutOfRange));
    }
}
