//! AEAD keys and record helpers for the Graviola provider.

use rustls::crypto::cipher::{EncodableVersion, OutboundPlain, encode_record_header};
use rustls::enums::ContentType;
use rustls::error::Error;

pub(crate) const TAG_LEN: usize = 16;

/// An AEAD key: AES-GCM (128- or 256-bit) or ChaCha20-Poly1305.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Key {
    AesGcm(graviola::aead::AesGcm),
    ChaCha20Poly1305(graviola::aead::ChaCha20Poly1305),
}

/// Which AEAD a cipher suite uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Algorithm {
    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub(crate) fn key(self, key: &[u8]) -> Key {
        assert_eq!(key.len(), self.key_len());
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => Key::AesGcm(graviola::aead::AesGcm::new(key)),
            Self::ChaCha20Poly1305 => Key::ChaCha20Poly1305(
                graviola::aead::ChaCha20Poly1305::new(key.try_into().unwrap()),
            ),
        }
    }
}

impl Key {
    /// Appends the ciphertext of `plain || extra` and its tag to `out`.
    pub(crate) fn seal_append(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &OutboundPlain<'_>,
        extra: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), ()> {
        let start = out.len();
        out.reserve(plain.len() + extra.len() + TAG_LEN);
        for piece in plain.chunks() {
            out.extend_from_slice(piece);
        }
        out.extend_from_slice(extra);
        let tag = self.seal(nonce, aad, &mut out[start..])?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> Result<[u8; TAG_LEN], ()> {
        let mut tag = [0u8; TAG_LEN];
        match self {
            Self::AesGcm(k) => k.encrypt(nonce, aad, data, &mut tag),
            Self::ChaCha20Poly1305(k) => k.encrypt(nonce, aad, data, &mut tag),
        }
        Ok(tag)
    }

    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<usize, ()> {
        let Some(text_len) = data.len().checked_sub(TAG_LEN) else {
            return Err(());
        };
        let (text, tag) = data.split_at_mut(text_len);
        match self {
            Self::AesGcm(k) => k.decrypt(nonce, aad, text, tag).map_err(|_| ())?,
            Self::ChaCha20Poly1305(k) => k.decrypt(nonce, aad, text, tag).map_err(|_| ())?,
        }
        Ok(text_len)
    }
}

pub(crate) fn append_header(
    out: &mut Vec<u8>,
    typ: ContentType,
    version: EncodableVersion,
    len: usize,
) -> Result<(), Error> {
    let len = u16::try_from(len).map_err(|_| Error::EncryptError)?;
    out.extend_from_slice(&encode_record_header(typ, version, len));
    Ok(())
}
