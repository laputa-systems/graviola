use graviola_tls12_cbc::RecordKey;
use rustls::ConnectionTrafficSecrets;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, KeyBlockShape, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter, Tls12AeadAlgorithm, UnsupportedOperationError, encode_record_header,
    make_tls12_aad,
};

pub struct TlsAesCbc(pub usize);

impl Tls12AeadAlgorithm for TlsAesCbc {
    fn mac_key_len(&self) -> usize { 20 }

    fn encrypter(&self, _: AeadKey, _: &[u8], _: &[u8]) -> Box<dyn RecordEncrypter> {
        panic!("AES-CBC requires a MAC key")
    }

    fn decrypter(&self, _: AeadKey, _: &[u8]) -> Box<dyn RecordDecrypter> {
        panic!("AES-CBC requires a MAC key")
    }

    fn encrypter_with_mac(&self, mac: &[u8], key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn RecordEncrypter> {
        assert!(iv.is_empty() && extra.is_empty());
        Box::new(Cipher(RecordKey::new(key.as_ref(), mac.try_into().expect("TLS MAC key has 20 bytes")).expect("TLS AES key length is valid")))
    }

    fn decrypter_with_mac(&self, mac: &[u8], key: AeadKey, iv: &[u8]) -> Box<dyn RecordDecrypter> {
        assert!(iv.is_empty());
        Box::new(Cipher(RecordKey::new(key.as_ref(), mac.try_into().expect("TLS MAC key has 20 bytes")).expect("TLS AES key length is valid")))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape { enc_key_len: self.0, fixed_iv_len: 0, explicit_nonce_len: 0 }
    }

    fn extract_keys(&self, _: AeadKey, _: &[u8], _: &[u8]) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

struct Cipher(RecordKey);

impl RecordEncrypter for Cipher {
    fn encrypt(&mut self, record: Record<OutboundPlain<'_>>, seq: u64, out: &mut Vec<u8>) -> Result<(), rustls::Error> {
        let aad = make_tls12_aad(seq, record.typ, record.version.encode(), 0);
        let aad: &[u8; 11] = aad[..11].try_into().expect("TLS 1.2 header has 11 bytes");
        let encrypted = self.0.encrypt(aad, record.payload.chunks()).map_err(|_| rustls::Error::EncryptError)?;
        let header = encode_record_header(record.typ, record.version, encrypted.len() as u16);
        out.extend_from_slice(&header);
        out.extend_from_slice(&encrypted);
        Ok(())
    }

    fn encrypted_payload_len(&self, len: usize) -> usize {
        16 + (len + 20) / 16 * 16 + 16
    }
}

impl RecordDecrypter for Cipher {
    fn decrypt<'a>(&mut self, mut record: Record<InboundOpaque<'a>>, seq: u64) -> Result<Record<&'a [u8]>, rustls::Error> {
        let aad = make_tls12_aad(seq, record.typ, record.version.encode(), 0);
        let aad: &[u8; 11] = aad[..11].try_into().expect("TLS 1.2 header has 11 bytes");
        let len = self.0.decrypt(aad, &mut record.payload).map_err(|_| rustls::Error::DecryptError)?;
        record.payload.truncate(len);
        Ok(record.into_plain_record())
    }
}
