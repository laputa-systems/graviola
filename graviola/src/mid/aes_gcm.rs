// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::Error;
use crate::low::ghash::{Ghash, GhashTable};
use crate::low::{AesKey, Entry, aes_gcm, ct_equal, zeroise};

/// An AES-GCM key.
///
/// Making one of these is relatively expensive due to key
/// expansion and precomputation.
///
/// This implementation is limited to that which is commonly
/// used:
///
/// - AES-192 is not supported, as it is rarely used.
/// - Only nonces that are 12-bytes/96-bits are supported.
pub struct AesGcm {
    key: AesKey,
    gh: GhashTable,
}

impl AesGcm {
    /// Create a new `AesGcm` object.
    ///
    /// `key` must be 16 or 32 bytes, corresponding
    /// to AES-128 or AES-256.  This function panics otherwise.
    ///
    /// (Note: this crate does not support AES-192).
    pub fn new(key: &[u8]) -> Self {
        let _entry = Entry::new_secret();
        let key = AesKey::new(key);
        let mut h = [0u8; 16];
        key.encrypt_block(&mut h);

        let h = u128::from_be_bytes(h);
        let gh = GhashTable::new(h);

        Self { key, gh }
    }

    /// Start incremental encryption. The nonce must be unique for this key.
    pub fn into_encryptor(self, nonce: &[u8; 12], aad: &[u8]) -> Result<AesGcmEncryptor, Error> {
        AesGcmEncryptor::from_cipher(self, nonce, aad)
    }

    /// Encrypts the given message.
    ///
    /// On entry, `cipher_inout` contains the plaintext of the message.
    /// `nonce` contains the nonce, which must be unique for a given key.
    /// `aad` is the additionally-authenticated data.  It may be empty.
    ///
    /// On exit, `cipher_inout` contains the ciphertext of the message,
    /// and `tag_out` contains the authentication tag.
    pub fn encrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        cipher_inout: &mut [u8],
        tag_out: &mut [u8; 16],
    ) {
        let _entry = Entry::new_secret();
        let mut ghash = Ghash::new(&self.gh);

        let counter = self.nonce_to_y0(nonce);

        let mut e_y0 = counter;
        self.key.encrypt_block(&mut e_y0);

        // give low-level code opportunity to stitch gf128 and aes
        // computations. see low::generic::aes_gcm for model version.
        aes_gcm::encrypt(&self.key, &mut ghash, &counter, aad, cipher_inout);

        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&((aad.len() * 8) as u64).to_be_bytes());
        lengths[8..].copy_from_slice(&((cipher_inout.len() * 8) as u64).to_be_bytes());
        ghash.add(&lengths);

        let final_xi = ghash.into_bytes();

        for ((out, x), e) in tag_out.iter_mut().zip(final_xi.iter()).zip(e_y0.iter()) {
            *out = *x ^ *e;
        }
    }

    /// Decrypts and verifies the given message.
    ///
    /// On entry, `cipher_inout` contains the ciphertext of the message.
    /// `nonce` contains the nonce, which must match what was supplied
    /// when encrypting this message.
    /// `aad` is the additionally-authenticated data.  It may be empty.
    /// `tag` is the purported authentication tag.
    ///
    /// On success, `cipher_inout` contains the plaintext of the message,
    /// and `Ok(())` is returned.
    /// Otherwise, `Err(Error::DecryptFailed)` is returned and `cipher_inout`
    /// is cleared.
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        cipher_inout: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        let _entry = Entry::new_secret();
        let mut ghash = Ghash::new(&self.gh);

        let counter = self.nonce_to_y0(nonce);

        let mut e_y0 = counter;
        self.key.encrypt_block(&mut e_y0);

        aes_gcm::decrypt(&self.key, &mut ghash, &counter, aad, cipher_inout);

        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&((aad.len() * 8) as u64).to_be_bytes());
        lengths[8..].copy_from_slice(&((cipher_inout.len() * 8) as u64).to_be_bytes());
        ghash.add(&lengths);

        let mut actual_tag = ghash.into_bytes();
        for (out, e) in actual_tag.iter_mut().zip(e_y0.iter()) {
            *out ^= *e;
        }

        if ct_equal(&actual_tag, tag) {
            Ok(())
        } else {
            // avoid unauthenticated plaintext leak
            cipher_inout.fill(0x00);
            Err(Error::DecryptFailed)
        }
    }

    fn nonce_to_y0(&self, nonce: &[u8; 12]) -> [u8; 16] {
        let mut y0 = [0u8; 16];
        y0[..12].copy_from_slice(nonce);
        y0[15] = 0x01;
        y0
    }
}

/// Incremental AES-GCM encryption of one message.
pub struct AesGcmEncryptor {
    cipher: AesGcm,
    counter: [u8; 16],
    mask: [u8; 16],
    stream: [u8; 16],
    stream_used: usize,
    auth: [u8; 16],
    pending: [u8; 16],
    pending_len: usize,
    aad_len: u64,
    data_len: u64,
}

impl AesGcmEncryptor {
    /// Start one message. The nonce must be unique for the key.
    ///
    /// Returns `WrongLength` for an unsupported key and `OutOfRange` for oversized AAD.
    pub fn new(key: &[u8], nonce: &[u8; 12], aad: &[u8]) -> Result<Self, Error> {
        if key.len() != 16 && key.len() != 32 { return Err(Error::WrongLength); }
        Self::from_cipher(AesGcm::new(key), nonce, aad)
    }

    fn from_cipher(cipher: AesGcm, nonce: &[u8; 12], aad: &[u8]) -> Result<Self, Error> {
        let aad_len = u64::try_from(aad.len()).map_err(|_| Error::OutOfRange)?;
        if aad_len > u64::MAX / 8 { return Err(Error::OutOfRange); }
        let _entry = Entry::new_secret();
        let counter = cipher.nonce_to_y0(nonce);
        let mut mask = counter;
        cipher.key.encrypt_block(&mut mask);
        let mut ghash = Ghash::new(&cipher.gh);
        ghash.add(aad);
        let auth = ghash.into_bytes();
        Ok(Self { cipher, counter, mask, stream: [0; 16], stream_used: 16,
                  auth, pending: [0; 16], pending_len: 0, aad_len, data_len: 0 })
    }

    /// Encrypt bytes in place. Returns `OutOfRange` before exceeding the GCM message limit.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        let len = u64::try_from(data.len()).map_err(|_| Error::OutOfRange)?;
        let total = self.data_len.checked_add(len).ok_or(Error::OutOfRange)?;
        if total > ((1u64 << 32) - 2) * 16 { return Err(Error::OutOfRange); }
        let _entry = Entry::new_secret();
        for byte in data.iter_mut() {
            if self.stream_used == 16 {
                let next = u32::from_be_bytes(self.counter[12..].try_into().unwrap()).wrapping_add(1);
                self.counter[12..].copy_from_slice(&next.to_be_bytes());
                self.stream = self.counter;
                self.cipher.key.encrypt_block(&mut self.stream);
                self.stream_used = 0;
            }
            *byte ^= self.stream[self.stream_used];
            self.stream_used += 1;
        }
        let mut ghash = Ghash::from_bytes(&self.cipher.gh, self.auth);
        let mut remaining: &[u8] = data;
        if self.pending_len != 0 {
            let take = (16 - self.pending_len).min(remaining.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&remaining[..take]);
            self.pending_len += take;
            remaining = &remaining[take..];
            if self.pending_len < 16 {
                self.data_len = total;
                return Ok(());
            }
            ghash.add(&self.pending);
            self.pending_len = 0;
        }
        let whole = remaining.len() / 16 * 16;
        ghash.add(&remaining[..whole]);
        self.pending[..remaining.len() - whole].copy_from_slice(&remaining[whole..]);
        self.pending_len = remaining.len() - whole;
        self.auth = ghash.into_bytes();
        self.data_len = total;
        Ok(())
    }

    /// Finish the message and return its authentication tag.
    pub fn finish(self) -> [u8; 16] {
        let _entry = Entry::new_secret();
        let mut ghash = Ghash::from_bytes(&self.cipher.gh, self.auth);
        ghash.add(&self.pending[..self.pending_len]);
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&(self.aad_len * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&(self.data_len * 8).to_be_bytes());
        ghash.add(&lengths);
        let mut tag = ghash.into_bytes();
        for (value, mask) in tag.iter_mut().zip(self.mask) { *value ^= mask; }
        tag
    }
}

impl Drop for AesGcmEncryptor {
    fn drop(&mut self) {
        zeroise(&mut self.stream);
        zeroise(&mut self.auth);
        zeroise(&mut self.pending);
        zeroise(&mut self.mask);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test::*;

    #[test]
    fn smoketest() {
        let t = AesGcm::new(&[0; 16]);
        let mut tag = [0u8; 16];
        t.encrypt(&[0u8; 12], &[], &mut [], &mut tag);
        assert_eq!(
            &tag,
            b"\x58\xe2\xfc\xce\xfa\x7e\x30\x61\x36\x7f\x1d\x57\xa4\xe7\x45\x5a"
        );
    }

    #[test]
    fn long_encrypt_test() {
        let t = AesGcm::new(&[b'k'; 16]);
        let mut tag = [0u8; 16];
        // not divisible by 128, 64, 16 to cover by-8, by-4, and trailing cases
        let mut cipher = [b'p'; 4164];
        t.encrypt(b"noncenonceno", b"aad", &mut cipher, &mut tag);

        let expected = include_bytes!("../testdata/aes-gcm-ciphertext.bin");
        let (expected_cipher, expected_tag) = expected.split_at(expected.len() - 16);
        assert_eq!(expected_cipher, cipher);
        assert_eq!(expected_tag, tag);
    }

    #[test]
    fn long_decrypt_test() {
        let t = AesGcm::new(&[b'k'; 16]);
        let expected = include_bytes!("../testdata/aes-gcm-ciphertext.bin");
        let (cipher, tag) = expected.split_at(expected.len() - 16);
        let mut plain = cipher.to_vec();

        t.decrypt(b"noncenonceno", b"aad", &mut plain, tag).unwrap();

        assert_eq!(plain, &[b'p'; 4164]);
    }

    #[test]
    fn cavp() {
        #[derive(Default)]
        struct State {
            encrypt: bool,
            key: Option<AesGcm>,
            nonce: Vec<u8>,
            ct: Vec<u8>,
            aad: Vec<u8>,
            pt: Vec<u8>,
            tag: Vec<u8>,
        }

        impl CavpSink for State {
            fn on_meta(&mut self, _meta: &str) {}

            fn on_value(&mut self, name: &str, value: Value<'_>) {
                match name {
                    "Count" => println!("  test {}", value.int()),
                    "Key" => self.key = Some(AesGcm::new(&value.bytes())),
                    "IV" => self.nonce = value.bytes(),
                    "CT" => self.ct = value.bytes(),
                    "AAD" => self.aad = value.bytes(),
                    "Tag" if !self.encrypt => self.tag = value.bytes(),
                    "Tag" if self.encrypt => {
                        if self.nonce.len() != 12 {
                            println!("skip unhandled nonce len");
                            return;
                        }
                        let mut got_tag = [0u8; 16];
                        self.key.as_ref().unwrap().encrypt(
                            &self.nonce[..].try_into().unwrap(),
                            &self.aad,
                            &mut self.pt,
                            &mut got_tag,
                        );
                        assert_eq!(self.pt, self.ct);
                        let tag = value.bytes();
                        assert_eq!(&got_tag[..tag.len()], &tag[..]);
                    }
                    "FAIL" => {
                        assert!(!self.encrypt);
                        if self.nonce.len() != 12 {
                            println!("skip unhandled nonce len");
                            return;
                        }
                        assert_eq!(
                            self.key
                                .as_ref()
                                .unwrap()
                                .decrypt(
                                    &self.nonce[..].try_into().unwrap(),
                                    &self.aad,
                                    &mut self.ct,
                                    &self.tag,
                                )
                                .unwrap_err(),
                            Error::DecryptFailed,
                        );
                    }
                    "PT" if !self.encrypt => {
                        if self.nonce.len() != 12 || self.tag.len() != 16 {
                            println!("skip unhandled nonce/tag len");
                            return;
                        }
                        self.key
                            .as_ref()
                            .unwrap()
                            .decrypt(
                                &self.nonce[..].try_into().expect("only 96-bit nonce"),
                                &self.aad,
                                &mut self.ct,
                                &self.tag,
                            )
                            .unwrap();
                        assert_eq!(self.ct, value.bytes());
                    }
                    "PT" if self.encrypt => self.pt = value.bytes(),
                    _ => {
                        todo!("unhandled value {name} = {value:?}");
                    }
                }
            }
        }

        process_cavp(
            "../thirdparty/cavp/gcm/gcmDecrypt128.rsp",
            &mut State::default(),
        );
        process_cavp(
            "../thirdparty/cavp/gcm/gcmDecrypt256.rsp",
            &mut State::default(),
        );

        let mut state = State {
            encrypt: true,
            ..Default::default()
        };
        process_cavp("../thirdparty/cavp/gcm/gcmEncryptExtIV128.rsp", &mut state);
        process_cavp("../thirdparty/cavp/gcm/gcmEncryptExtIV256.rsp", &mut state);
    }
}
