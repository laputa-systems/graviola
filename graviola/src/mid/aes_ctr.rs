// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::Error;
use crate::low::{AesKey, Entry, zeroise};

/// Stateful AES-256 in counter mode.
///
/// Counter mode provides no authentication. Callers must ensure that counter
/// blocks never overlap for the same key and must authenticate ciphertext.
pub struct Aes256Ctr {
    key: AesKey,
    next_counter: Option<u128>,
    stream: [u8; 16],
    position: usize,
}

impl Aes256Ctr {
    /// Creates a cipher with a 128-bit big-endian initial counter.
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        let _entry = Entry::new_secret();
        Self {
            key: AesKey::new(key),
            next_counter: Some(u128::from_be_bytes(*iv)),
            stream: [0; 16],
            position: 16,
        }
    }

    /// Encrypts or decrypts in place, preserving unused keystream across calls.
    ///
    /// # Errors
    ///
    /// Returns `Error::OutOfRange` without modifying the cipher or input if
    /// the request would require the 128-bit counter to wrap.
    pub fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), Error> {
        let available = 16 - self.position;
        let needed = data.len().saturating_sub(available);
        let blocks = needed / 16 + usize::from(needed % 16 != 0);
        if blocks != 0 {
            let counter = self.next_counter.ok_or(Error::OutOfRange)?;
            counter.checked_add((blocks - 1) as u128).ok_or(Error::OutOfRange)?;
        }

        let _entry = Entry::new_secret();
        for byte in data {
            if self.position == 16 {
                let counter = self.next_counter.expect("counter availability checked");
                self.stream = counter.to_be_bytes();
                self.key.encrypt_block(&mut self.stream);
                self.next_counter = counter.checked_add(1);
                self.position = 0;
            }
            *byte ^= self.stream[self.position];
            self.position += 1;
        }
        Ok(())
    }
}

impl core::fmt::Debug for Aes256Ctr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aes256Ctr").finish_non_exhaustive()
    }
}

impl Drop for Aes256Ctr {
    fn drop(&mut self) {
        zeroise(&mut self.stream);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    ];
    const IV: [u8; 16] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff];
    const PLAIN: [u8; 64] = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    ];
    const CIPHER: [u8; 64] = [
        0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
        0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
        0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
        0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6,
    ];

    #[test]
    fn nist_vector_and_chunk_boundaries() {
        for chunk in 1..=65 {
            let mut data = PLAIN;
            let mut cipher = Aes256Ctr::new(&KEY, &IV);
            for part in data.chunks_mut(chunk) {
                cipher.apply_keystream(part).unwrap();
            }
            assert_eq!(data, CIPHER);
            Aes256Ctr::new(&KEY, &IV).apply_keystream(&mut data).unwrap();
            assert_eq!(data, PLAIN);
        }
    }

    #[test]
    fn counter_carry_and_exhaustion_are_atomic() {
        let mut iv = [0xff; 16];
        iv[7] = 0xfe;
        let mut combined = [0; 32];
        Aes256Ctr::new(&KEY, &iv).apply_keystream(&mut combined).unwrap();
        let mut second_iv = [0; 16];
        second_iv[..8].fill(0xff);
        let mut second = [0; 16];
        Aes256Ctr::new(&KEY, &second_iv).apply_keystream(&mut second).unwrap();
        assert_eq!(&combined[16..], &second);

        let mut cipher = Aes256Ctr::new(&KEY, &[0xff; 16]);
        let mut too_long = [7; 17];
        assert_eq!(cipher.apply_keystream(&mut too_long), Err(Error::OutOfRange));
        assert_eq!(too_long, [7; 17]);
        let mut first = [0; 1];
        cipher.apply_keystream(&mut first).unwrap();
        let mut over_remainder = [9; 16];
        assert_eq!(cipher.apply_keystream(&mut over_remainder), Err(Error::OutOfRange));
        assert_eq!(over_remainder, [9; 16]);
        let mut remainder = [0; 15];
        cipher.apply_keystream(&mut remainder).unwrap();
        assert_eq!(cipher.apply_keystream(&mut [0; 1]), Err(Error::OutOfRange));
        cipher.apply_keystream(&mut []).unwrap();
    }
}
