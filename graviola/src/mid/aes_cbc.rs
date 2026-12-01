use crate::Error;
use crate::low::{AesKey, Entry};

/// AES-CBC without padding or authentication, for legacy protocol implementations.
///
/// CBC alone does not protect integrity. Callers must authenticate records and
/// validate padding without leaking information about either check.
pub struct AesCbc(AesKey);

impl core::fmt::Debug for AesCbc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesCbc { key: [redacted] }")
    }
}

impl AesCbc {
    /// Constructs a key from exactly 16 or 32 bytes.
    ///
    /// # Errors
    /// Returns [`Error::WrongLength`] for other key sizes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if key.len() != 16 && key.len() != 32 {
            return Err(Error::WrongLength);
        }
        let _entry = Entry::new_secret();
        Ok(Self(AesKey::new(key)))
    }

    /// Encrypts whole blocks in place using the supplied IV.
    ///
    /// A fresh unpredictable IV is required for each encryption. Invalid lengths
    /// return an error without modifying the input.
    ///
    /// # Errors
    /// Returns [`Error::WrongLength`] if the input is not a whole number of blocks.
    pub fn encrypt(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
        if !data.len().is_multiple_of(16) {
            return Err(Error::WrongLength);
        }
        let _entry = Entry::new_secret();
        let mut previous = *iv;
        let (blocks, _) = data.as_chunks_mut::<16>();
        for block in blocks {
            for (byte, prior) in block.iter_mut().zip(previous) {
                *byte ^= prior;
            }
            self.0.encrypt_block(block);
            previous = *block;
        }
        Ok(())
    }

    /// Decrypts whole blocks in place using the supplied IV.
    ///
    /// Invalid lengths return an error without modifying the input. The output
    /// is unauthenticated and must not be used until authentication succeeds.
    ///
    /// # Errors
    /// Returns [`Error::WrongLength`] if the input is not a whole number of blocks.
    pub fn decrypt(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
        if !data.len().is_multiple_of(16) {
            return Err(Error::WrongLength);
        }
        let _entry = Entry::new_secret();
        let mut previous = *iv;
        let (blocks, _) = data.as_chunks_mut::<16>();
        for block in blocks {
            let ciphertext = *block;
            self.0.decrypt_block(block);
            for (byte, prior) in block.iter_mut().zip(previous) {
                *byte ^= prior;
            }
            previous = ciphertext;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sp800_38a_cbc() {
        let plaintext = hex::decode(concat!(
            "6bc1bee22e409f96e93d7e117393172a", "ae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52ef", "f69f2445df4f9b17ad2b417be66c3710"
        )).unwrap();
        let iv: [u8; 16] = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap().try_into().unwrap();
        for (key, expected) in [
            ("2b7e151628aed2a6abf7158809cf4f3c", concat!(
                "7649abac8119b246cee98e9b12e9197d", "5086cb9b507219ee95db113a917678b2",
                "73bed6b8e3c1743b7116e69e22229516", "3ff1caa1681fac09120eca307586e1a7")),
            ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", concat!(
                "f58c4c04d6e5f1ba779eabfb5f7bfbd6", "9cfc4e967edb808d679f777bc6702c7d",
                "39f23369a9d9bacfa530e26304231461", "b2eb05e2c39be9fcda6c19078c6a9d1b")),
        ] {
            let key = AesCbc::new(&hex::decode(key).unwrap()).unwrap();
            let expected = hex::decode(expected).unwrap();
            let mut data = plaintext.clone();
            key.encrypt(&iv, &mut data).unwrap();
            assert_eq!(data, expected);
            key.decrypt(&iv, &mut data).unwrap();
            assert_eq!(data, plaintext);
        }
    }

    #[test]
    fn rejects_invalid_lengths_without_modification() {
        assert!(matches!(AesCbc::new(&[0; 15]), Err(Error::WrongLength)));
        assert!(matches!(AesCbc::new(&[0; 24]), Err(Error::WrongLength)));
        let key = AesCbc::new(&[0; 16]).unwrap();
        for len in [1, 15, 17, 31] {
            let mut data = vec![7; len];
            assert_eq!(key.encrypt(&[0; 16], &mut data), Err(Error::WrongLength));
            assert_eq!(data, vec![7; len]);
            assert_eq!(key.decrypt(&[0; 16], &mut data), Err(Error::WrongLength));
            assert_eq!(data, vec![7; len]);
        }
        key.encrypt(&[0; 16], &mut []).unwrap();
        key.decrypt(&[0; 16], &mut []).unwrap();
    }
}
