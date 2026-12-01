use graviola::signing::rsa;
use rustls::crypto::RsaKeyTransport;
use rustls::pki_types::SubjectPublicKeyInfoDer;

#[derive(Debug)]
pub(crate) struct Transport;

impl RsaKeyTransport for Transport {
    fn encrypt_premaster(
        &self,
        spki: SubjectPublicKeyInfoDer<'_>,
        premaster: &[u8; 48],
    ) -> Result<Vec<u8>, rustls::Error> {
        let key = rsa::VerifyingKey::from_spki_der(spki.as_ref()).map_err(|error| {
            rustls::Error::General(format!("the certificate has no usable RSA key: {error}"))
        })?;

        let mut ciphertext = vec![0u8; key.modulus_len_bytes()];
        let length = key
            .encrypt_pkcs1_v1_5(&mut ciphertext, premaster)
            .map_err(|error| {
                rustls::Error::General(format!("RSA premaster encryption failed: {error}"))
            })?
            .len();
        ciphertext.truncate(length);
        Ok(ciphertext)
    }
}

pub(crate) static RSA_KEY_TRANSPORT: Transport = Transport;
