use graviola::aead::{AesGcm, AesGcmEncryptor, ChaCha20Poly1305, ChaCha20Poly1305Encryptor};

#[test]
fn aes_gcm_chunks() {
    for key_len in [16, 32] {
        let key = vec![0x42; key_len];
        let nonce = [0x24; 12];
        for aad_len in [0, 1, 15, 16, 17, 47] {
            let aad = vec![0xa5; aad_len];
            for length in [0, 1, 15, 16, 17, 63, 64, 65, 129, 1025] {
                let plain = vec![0x73; length];
                let mut expected = plain.clone();
                let mut expected_tag = [0; 16];
                AesGcm::new(&key).encrypt(&nonce, &aad, &mut expected, &mut expected_tag);
                for chunk_size in [1, 7, 16, 31, 128] {
                    let mut result = plain.clone();
                    let mut stream = AesGcmEncryptor::new(&key, &nonce, &aad).unwrap();
                    for chunk in result.chunks_mut(chunk_size) { stream.update(chunk).unwrap(); }
                    assert_eq!(result, expected);
                    assert_eq!(stream.finish(), expected_tag);
                }
            }
        }
    }
}


#[test]
fn chacha20_poly1305_chunks() {
    let key = [0x42; 32];
    let nonce = [0x24; 12];
    for aad_len in [0, 1, 15, 16, 17, 47] {
        let aad = vec![0xa5; aad_len];
        for length in [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1025] {
            let plain = vec![0x73; length];
            let mut expected = plain.clone();
            let mut expected_tag = [0; 16];
            ChaCha20Poly1305::new(key).encrypt(&nonce, &aad, &mut expected, &mut expected_tag);
            for chunk_size in [1, 7, 16, 31, 64, 129] {
                let mut result = plain.clone();
                let mut stream = ChaCha20Poly1305Encryptor::new(key, &nonce, &aad).unwrap();
                for chunk in result.chunks_mut(chunk_size) { stream.update(chunk).unwrap(); }
                assert_eq!(result, expected);
                assert_eq!(stream.finish(), expected_tag);
            }
        }
    }
}


