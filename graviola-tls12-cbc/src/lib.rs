// Copyright 2012-2016 The OpenSSL Project Authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use core::hint::black_box;
use graviola::hazmat::AesCbc;
use sha1::digest::zeroize::{Zeroize, Zeroizing};

const INITIAL: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
const MAX_PLAINTEXT: usize = 16384;
const MAX_CIPHERTEXT: usize = 16384 + 2048;
const MAC_SIZE: usize = 20;

struct SecretVec(Vec<u8>);

impl core::ops::Deref for SecretVec {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl core::ops::DerefMut for SecretVec {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}
impl Drop for SecretVec {
    fn drop(&mut self) { self.0.as_mut_slice().zeroize(); }
}

/// A TLS 1.2 record could not be processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Record authentication failed or the public ciphertext length is invalid.
    Decrypt,
    /// The public plaintext length is too large.
    PlaintextTooLong,
    /// The AES key has an invalid length.
    KeyLength,
    /// A fresh IV could not be generated.
    Random,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decrypt => f.write_str("record authentication failed"),
            Self::PlaintextTooLong => f.write_str("plaintext exceeds TLS record limit"),
            Self::KeyLength => f.write_str("invalid AES key length"),
            Self::Random => f.write_str("could not generate record IV"),
        }
    }
}
impl std::error::Error for Error {}

/// AES-CBC and HMAC-SHA1 record protection for TLS 1.2.
pub struct RecordKey {
    aes: AesCbc,
    inner: Zeroizing<[u32; 5]>,
    outer: Zeroizing<[u32; 5]>,
}

impl core::fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecordKey { key: [redacted] }")
    }
}

impl RecordKey {
    /// Constructs a key from a 16- or 32-byte AES key and a 20-byte MAC key.
    ///
    /// # Errors
    /// Returns [`Error::KeyLength`] for an unsupported AES key length.
    pub fn new(key: &[u8], mac_key: &[u8; 20]) -> Result<Self, Error> {
        let aes = AesCbc::new(key).map_err(|_| Error::KeyLength)?;
        let mut pad = Zeroizing::new([0x36; 64]);
        for (byte, key_byte) in pad.iter_mut().zip(mac_key) { *byte ^= key_byte; }
        let mut inner = Zeroizing::new(INITIAL);
        sha1::block_api::compress(&mut inner, core::slice::from_ref(&*pad));
        for byte in pad.iter_mut() { *byte ^= 0x36 ^ 0x5c; }
        let mut outer = Zeroizing::new(INITIAL);
        sha1::block_api::compress(&mut outer, core::slice::from_ref(&*pad));
        Ok(Self { aes, inner, outer })
    }

    /// Encrypts and authenticates a TLS 1.2 record with a fresh explicit IV.
    ///
    /// `header` is sequence number, record type, and protocol version, in wire order.
    ///
    /// # Errors
    /// Returns an error if the plaintext is too long or random generation fails.
    pub fn encrypt<'a>(
        &self,
        header: &[u8; 11],
        chunks: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Vec<u8>, Error> {
        let chunks: Vec<&[u8]> = chunks.into_iter().collect();
        let mut size = 0;
        for chunk in &chunks {
            if chunk.len() > MAX_PLAINTEXT - size { return Err(Error::PlaintextTooLong); }
            size += chunk.len();
        }
        let mut plaintext = SecretVec(Vec::with_capacity(size));
        for chunk in chunks {
            plaintext.extend_from_slice(chunk);
        }
        let mut iv = [0; 16];
        graviola::random::fill(&mut iv).map_err(|_| Error::Random)?;
        Ok(self.encrypt_with_iv(header, &plaintext, &iv))
    }

    fn encrypt_with_iv(&self, header: &[u8; 11], plaintext: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        let tag = Zeroizing::new(self.mac(header, plaintext, plaintext.len()));
        let pad_len = 16 - (plaintext.len() + MAC_SIZE) % 16;
        let mut data = SecretVec(Vec::with_capacity(plaintext.len() + MAC_SIZE + pad_len));
        data.extend_from_slice(plaintext);
        data.extend_from_slice(&*tag);
        data.resize(plaintext.len() + MAC_SIZE + pad_len, (pad_len - 1) as u8);
        self.aes.encrypt(iv, &mut data[..]).expect("CBC input is block aligned");
        let mut record = Vec::with_capacity(16 + data.len());
        record.extend_from_slice(iv);
        record.extend_from_slice(&data[..]);
        record
    }

    /// Authenticates and decrypts a TLS 1.2 record with an explicit IV.
    ///
    /// `header` is sequence number, record type, and protocol version, in wire order.
    /// On success, plaintext replaces the beginning of `record` and its length
    /// is returned. On failure, `record` is unchanged.
    ///
    /// # Errors
    /// Returns [`Error::Decrypt`] for invalid ciphertext or authentication failure.
    pub fn decrypt(&self, header: &[u8; 11], record: &mut [u8]) -> Result<usize, Error> {
        if record.len() < 48 || record.len() > MAX_CIPHERTEXT || !record.len().is_multiple_of(16) {
            return Err(Error::Decrypt);
        }
        let (iv, encrypted) = record.split_at(16);
        let iv: &[u8; 16] = iv.try_into().expect("explicit IV has 16 bytes");
        let mut data = SecretVec(encrypted.to_vec());
        self.aes.decrypt(iv, &mut data[..]).expect("CBC input is block aligned");
        let len = data.len();
        let padding = usize::from(data[len - 1]) + 1;
        let data_len = (len - MAC_SIZE).saturating_sub(padding);
        let mut mismatch = 0u8;
        for i in 0..len.min(256) {
            let mask = mask8(i < padding);
            mismatch |= (data[len - 1 - i] ^ (padding - 1) as u8) & mask;
        }
        let mut received = Zeroizing::new([0u8; MAC_SIZE]);
        for candidate in 1..=(len - MAC_SIZE).min(256) {
            let mask = mask8(candidate == padding);
            for i in 0..MAC_SIZE {
                received[i] |= data[len - MAC_SIZE - candidate + i] & mask;
            }
        }
        let expected = Zeroizing::new(self.mac(header, &data[..len - MAC_SIZE - 1], data_len));
        for i in 0..MAC_SIZE { mismatch |= received[i] ^ expected[i]; }
        mismatch |= !mask8(padding <= len - MAC_SIZE);
        mismatch |= !mask8(data_len <= MAX_PLAINTEXT);
        if mismatch != 0 { return Err(Error::Decrypt); }
        record[..data_len].copy_from_slice(&data[..data_len]);
        Ok(data_len)
    }

    fn mac(&self, header: &[u8; 11], suffix: &[u8], secret_len: usize) -> [u8; 20] {
        let message_len = 13 + secret_len;
        let final_block = (message_len + 8) / 64;
        let blocks = (13 + suffix.len() + 9).div_ceil(64);
        let bits = ((64 + message_len) as u64 * 8).to_be_bytes();
        let length = (secret_len as u16).to_be_bytes();
        let mut state = Zeroizing::new(*self.inner);
        let mut result = Zeroizing::new([0u32; 5]);
        let mut block = Zeroizing::new([0u8; 64]);
        for index in 0..blocks {
            for (offset, byte) in block.iter_mut().enumerate() {
                let pos = index * 64 + offset;
                let value = if pos < 11 { header[pos] }
                    else if pos < 13 { length[pos - 11] }
                    else if pos - 13 < suffix.len() { suffix[pos - 13] }
                    else { 0 };
                *byte = (value & mask8(pos < message_len)) | (0x80 & mask8(pos == message_len));
            }
            let last = mask8(index == final_block);
            for (byte, length_byte) in block[56..].iter_mut().zip(bits) { *byte |= length_byte & last; }
            sha1::block_api::compress(&mut state, core::slice::from_ref(&*block));
            let select = 0u32.wrapping_sub(black_box((index == final_block) as u32));
            for (out, word) in result.iter_mut().zip(state.iter()) { *out |= word & select; }
        }
        block.zeroize();
        for (chunk, word) in block[..20].as_chunks_mut::<4>().0.iter_mut().zip(result.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        block[20] = 0x80;
        block[56..].copy_from_slice(&(84u64 * 8).to_be_bytes());
        let mut outer = Zeroizing::new(*self.outer);
        sha1::block_api::compress(&mut outer, core::slice::from_ref(&*block));
        let mut tag = [0u8; 20];
        for (chunk, word) in tag.as_chunks_mut::<4>().0.iter_mut().zip(outer.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        tag
    }
}

fn mask8(value: bool) -> u8 { 0u8.wrapping_sub(black_box(value as u8)) }

#[cfg(test)]
mod tests {
    use super::*;
    use sha1::{Digest, Sha1};

    fn reference_mac(header: &[u8; 11], data: &[u8]) -> [u8; 20] {
        let mut pad = [0x36; 64];
        for (i, byte) in pad[..20].iter_mut().enumerate() { *byte ^= i as u8; }
        let mut hash = Sha1::new();
        hash.update(pad);
        hash.update(header);
        hash.update((data.len() as u16).to_be_bytes());
        hash.update(data);
        let inner = hash.finalize();
        for byte in &mut pad { *byte ^= 0x36 ^ 0x5c; }
        let mut hash = Sha1::new();
        hash.update(pad);
        hash.update(inner);
        hash.finalize().into()
    }

    fn key(bytes: usize) -> RecordKey {
        let aes: Vec<u8> = (0..bytes as u8).collect();
        let mac: [u8; 20] = core::array::from_fn(|i| i as u8);
        RecordKey::new(&aes, &mac).unwrap()
    }

    fn header() -> [u8; 11] { [0, 0, 0, 0, 0, 0, 0, 1, 23, 3, 3] }

    #[test]
    fn openssl_record_vectors() {
        let iv: [u8; 16] = core::array::from_fn(|i| i as u8 + 16);
        let data = b"TLS CBC interoperability";
        for (size, expected) in [
            (16, concat!("101112131415161718191a1b1c1d1e1f", "002bfebd3332c7bd523b8424811b175d", "b1cbb34a9ed3c5bc616a1b181f687ffe", "d4dfd9eae998f4a7356c82fd629a782f")),
            (32, concat!("101112131415161718191a1b1c1d1e1f", "618d605ac7f44b2693b682c868bba9b3", "49d6d12fac85752fdf46e527854a4d15", "e2a3c9a010a3a08f1c1d3a5f12e42c3f")),
        ] {
            let key = key(size);
            let mut record = hex::decode(expected).unwrap();
            assert_eq!(key.encrypt_with_iv(&header(), data, &iv), record);
            let len = key.decrypt(&header(), &mut record).unwrap();
            assert_eq!(&record[..len], data);
        }
    }

    #[test]
    fn fixed_work_mac_matches_reference_at_each_suffix_length() {
        let key = key(16);
        for size in [0, 1, 42, 43, 51, 52, 63, 64, 119, 120, 255, 256, 257] {
            let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
            for len in 0..=size {
                assert_eq!(key.mac(&header(), &data, len), reference_mac(&header(), &data[..len]), "size {size}, len {len}");
            }
        }
    }

    #[test]
    fn accepts_all_tls_padding_lengths_and_rejects_corruption() {
        let key = key(16);
        let iv = [7u8; 16];
        for padding in 1..=256 {
            let data_len = (16 - (MAC_SIZE + padding) % 16) % 16;
            let plaintext = vec![3; data_len];
            let mut raw = plaintext.clone();
            raw.extend_from_slice(&reference_mac(&header(), &plaintext));
            raw.resize(raw.len() + padding, (padding - 1) as u8);
            let mut encrypted = raw.clone();
            key.aes.encrypt(&iv, &mut encrypted).unwrap();
            let mut record = [iv.as_slice(), encrypted.as_slice()].concat();
            let len = key.decrypt(&header(), &mut record).unwrap();
            assert_eq!(&record[..len], plaintext, "padding {padding}");
            let mut bad_mac = raw.clone();
            bad_mac[data_len] ^= 1;
            key.aes.encrypt(&iv, &mut bad_mac).unwrap();
            let mut bad_mac = [iv.as_slice(), bad_mac.as_slice()].concat();
            let original = bad_mac.clone();
            assert_eq!(key.decrypt(&header(), &mut bad_mac), Err(Error::Decrypt));
            assert_eq!(bad_mac, original);
            if padding > 1 {
                let mut bad_padding = raw;
                let last = bad_padding.len() - 2;
                bad_padding[last] ^= 1;
                key.aes.encrypt(&iv, &mut bad_padding).unwrap();
                let mut bad_padding = [iv.as_slice(), bad_padding.as_slice()].concat();
                let original = bad_padding.clone();
                assert_eq!(key.decrypt(&header(), &mut bad_padding), Err(Error::Decrypt));
                assert_eq!(bad_padding, original);
            }
        }
    }

    #[test]
    fn rejects_wrong_header_ciphertext_lengths_and_tag() {
        let key = key(32);
        let plaintext = b"secret";
        let mut record = key.encrypt_with_iv(&header(), plaintext, &[9; 16]);
        let mut wrong_header = header();
        wrong_header[7] ^= 1;
        assert_eq!(key.decrypt(&wrong_header, &mut record), Err(Error::Decrypt));
        let mut altered = record.clone();
        altered[0] ^= 1;
        assert_eq!(key.decrypt(&header(), &mut altered), Err(Error::Decrypt));
        assert_eq!(record, key.encrypt_with_iv(&header(), plaintext, &[9; 16]));
        for len in [0, 16, 32, 47, 49, MAX_CIPHERTEXT + 16] {
            assert_eq!(key.decrypt(&header(), &mut vec![0; len]), Err(Error::Decrypt));
        }
        assert_eq!(key.encrypt(&header(), [&[0; MAX_PLAINTEXT + 1][..]]), Err(Error::PlaintextTooLong));
    }

    #[test]
    fn encrypts_and_decrypts_maximum_plaintext_with_random_iv() {
        let key = key(16);
        let plaintext = vec![0x73; MAX_PLAINTEXT];
        let mut record = key.encrypt(&header(), [plaintext.as_slice()]).unwrap();
        let len = key.decrypt(&header(), &mut record).unwrap();
        assert_eq!(&record[..len], plaintext);
    }

    #[test]
    fn encrypts_fragmented_plaintext_as_one_record() {
        let key = key(16);
        let mut record = key.encrypt(&header(), [&b"first"[..], &b"second"[..]]).unwrap();
        let len = key.decrypt(&header(), &mut record).unwrap();
        assert_eq!(&record[..len], b"firstsecond");
    }
}
