// Written for Graviola, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::Error;
use crate::low::hiae::{self, Cpu};
use crate::low::{Entry, ct_equal, zeroise};

/// A HiAE key: the AEAD from draft-pham-cfrg-hiae, with a 256-bit key,
/// a 128-bit nonce, and a 128-bit tag.
///
/// The nonce must never be reused with the same key: doing so for
/// [`HiAe::encrypt`] discloses the xor of the plaintexts, and forfeits
/// authenticity.
///
/// This implementation needs the `aes` and `neon` CPU features on AArch64,
/// and the `aes` and `avx` CPU features on x86_64.
pub struct HiAe {
    key: [u8; 32],
    cpu: Cpu,
}

impl HiAe {
    /// Create a new `HiAe` object.
    ///
    /// Panics if the CPU lacks the required features.
    pub fn new(key: [u8; 32]) -> Self {
        let _entry = Entry::new_secret();
        let Some(cpu) = Cpu::check() else {
            panic!("HiAE requires AES CPU support");
        };
        Self { key, cpu }
    }

    /// Encrypts the given message.
    ///
    /// On entry, `inout` contains the plaintext of the message.
    /// `nonce` contains the nonce, which must be unique for a given key.
    /// `aad` is the additionally-authenticated data.  It may be empty.
    ///
    /// On exit, `inout` contains the ciphertext of the message,
    /// and `tag_out` contains the authentication tag.
    pub fn encrypt(
        &self,
        nonce: &[u8; 16],
        aad: &[u8],
        inout: &mut [u8],
        tag_out: &mut [u8; 16],
    ) {
        let _entry = Entry::new_secret();
        hiae::encrypt(self.cpu, &self.key, nonce, aad, inout, tag_out);
    }

    /// Decrypts and verifies the given message.
    ///
    /// On entry, `inout` contains the ciphertext of the message.
    /// `nonce` and `aad` must match what was supplied when encrypting.
    /// `tag` is the purported authentication tag.
    ///
    /// On success, `inout` contains the plaintext of the message,
    /// and `Ok(())` is returned.
    /// Otherwise, `Err(Error::DecryptFailed)` is returned and `inout`
    /// is cleared.
    pub fn decrypt(
        &self,
        nonce: &[u8; 16],
        aad: &[u8],
        inout: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        let _entry = Entry::new_secret();
        let mut actual_tag = [0u8; 16];
        hiae::decrypt(self.cpu, &self.key, nonce, aad, inout, &mut actual_tag);

        let ok = ct_equal(&actual_tag, tag);
        zeroise(&mut actual_tag[..]);
        if ok {
            Ok(())
        } else {
            zeroise(inout);
            Err(Error::DecryptFailed)
        }
    }

    /// Computes the authentication tag of `data` without encrypting anything.
    ///
    /// This is the tag [`HiAe::encrypt`] produces for an empty message
    /// with `data` as `aad`.  `nonce` must be unique for a given key.
    pub fn mac(&self, nonce: &[u8; 16], data: &[u8]) -> [u8; 16] {
        let _entry = Entry::new_secret();
        let mut tag = [0u8; 16];
        hiae::mac(self.cpu, &self.key, nonce, data, &mut tag);
        tag
    }

    /// Verifies a tag produced by [`HiAe::mac`].
    ///
    /// Returns `Err(Error::DecryptFailed)` if `tag` does not match.
    pub fn verify_mac(&self, nonce: &[u8; 16], data: &[u8], tag: &[u8; 16]) -> Result<(), Error> {
        let _entry = Entry::new_secret();
        let mut actual_tag = [0u8; 16];
        hiae::mac(self.cpu, &self.key, nonce, data, &mut actual_tag);

        let ok = ct_equal(&actual_tag, tag);
        zeroise(&mut actual_tag[..]);
        if ok {
            Ok(())
        } else {
            Err(Error::DecryptFailed)
        }
    }
}

impl Drop for HiAe {
    fn drop(&mut self) {
        zeroise(&mut self.key[..]);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::hashing::{Hash, Sha256};

    fn pattern(len: usize, mul: usize, add: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * mul + add) & 0xff) as u8).collect()
    }

    fn test_key() -> [u8; 32] {
        pattern(32, 7, 3).try_into().unwrap()
    }

    fn test_nonce() -> [u8; 16] {
        pattern(16, 11, 5).try_into().unwrap()
    }

    // Known answers produced by the pinned C reference implementation
    // (jedisct1/twice oracle, HiAE_amalgamated.c; the AArch64 and AES-NI backends agree).
    // Inputs: key[i]=7i+3, nonce[i]=11i+5, msg[i]=13i+7, aad[i]=3i+1 (mod 256).
    // The second string is the SHA-256 of the ciphertext.
    const ENCRYPT_KATS: &[(usize, usize, &str, &str)] = &[
        (0, 0, "ca29077d4ccef5db23766259a771190d", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (0, 16, "1913a8d7b20ccd80c8dbc5b93ef472d6", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (0, 20, "3f14bb36e90f5275592719ebe19b3713", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (1, 0, "28b7760631509043d45277f14fc774fb", "8d36bbb3d6fbf24f38ba020d9ceeef5d4562f5f26629f66b076ff395c438695e"),
        (15, 3, "9ae55ee880ff457ca8170ce5645d5740", "d0abc95b135ee6fdad6e1174128bcf8a1b553a0485c78b35c15a0ba3373cb93e"),
        (16, 0, "cf42e7a4b7b6ce44c6e7a9aa39cbdb76", "594148b55b93b48f7bf325bdd325cb23bdb8ed5ecf0465c22315c3dc8fa00832"),
        (17, 5, "19ecfefc6f1723bf9e13e6a2fdb9253d", "6ed549ebaa48be6e6615b9169f993ec76bc93b283f860d69c8daee44a439c33d"),
        (31, 16, "aeaa828a410e9082ce27d828ea30faa2", "5a1d90637e5e592016c7c71253f06d29709be1fb39766569e0bb8e8f48f85ac1"),
        (32, 7, "bc9a16be0cc60178a5abbdc6a3d68ab7", "85ef14cff14b39f8bbb2fb1ce49383e37e16d1d5d1a393da2451967954543657"),
        (255, 13, "224652bb8e02af0b172d4c2dd1fcceaa", "5a0f8b0b8feb2eb2bf6560851e74f146d0eb55a18d68df3bab4a9c81061e1b3d"),
        (256, 0, "8722d7a7179d24724e3e4c6c676c0eaf", "5c0c5489401a484e5045f5ebd35c318e3034bbee9533137cffa2836f6f946b13"),
        (257, 1, "f2632ea6b504584a08952f1836b02dd4", "aad769eb569dea9787299a38cc12d83316dd3f9a27d42d8bac0f7ace223b08f5"),
        (272, 17, "856a9a0bbb18b41914118bb1ecaf383c", "5d2fbc1434437a6cc401927e0dbbb1d26d191209f4322e0ac9a431bca181e53b"),
        (300, 300, "539386abe53c199f32c8dab5e150addc", "c07d832571d704936fd63ecc2e2d34f68fcd95b5205576424219b8d408e93c29"),
        (511, 16, "333427ed609e417085517bfc6512f529", "e62012dc921e721d2970451ef473e036e7ddfbf62111f1f406943eafd25a8852"),
        (512, 512, "c2b34ff0b75d2952950ce1043fdc8272", "18acd8fc985088c21124be5ed1924794162004b98202ebec46965a1ab2922348"),
        (1400, 20, "f23b6f01dd46d772871381261be24a87", "ddd9c8505c3e9e5ab61a27a5d6bc8b87d5e17067eb2fee21e352c7f61c9ac089"),
        (4097, 0, "3ab073fe940ef509bf2950cab6d322ba", "56bad5803e47662c0d74bbb289d69a74dcfd28e666e95633c7b46cbe938c2af2"),
        (9000, 32, "8483433d844a7181fb4b1a73d411dd89", "32d127185d74ae28ad561eca0f852e6e001fdbc56aff06e633b9f8ee3a754bd6"),
    ];

    const MAC_KATS: &[(usize, &str)] = &[
        (0, "ca29077d4ccef5db23766259a771190d"),
        (1, "a40426588d648bff9fbe6e0f0526b9a3"),
        (15, "269f72b23a16878be320e923e4340eb2"),
        (16, "1913a8d7b20ccd80c8dbc5b93ef472d6"),
        (17, "4280775ed6e44e5d67c735788005ce94"),
        (255, "d5eb71edc175c6da1bdb133e031ea5fd"),
        (256, "5a2714e8d5ae369e3058b39db395e6d4"),
        (257, "2ce18d382d6d60de3202c024a1cd0ccd"),
        (1400, "3f578d27d9a5f59fbbe5f2957588cbee"),
    ];

    #[test]
    fn encrypt_known_answers() {
        let hiae = HiAe::new(test_key());
        for &(msg_len, aad_len, tag, ct_sha256) in ENCRYPT_KATS {
            let aad = pattern(aad_len, 3, 1);
            let mut buf = pattern(msg_len, 13, 7);
            let mut got_tag = [0u8; 16];
            hiae.encrypt(&test_nonce(), &aad, &mut buf, &mut got_tag);
            assert_eq!(hex::encode(got_tag), tag, "tag, {msg_len}/{aad_len}");
            assert_eq!(
                hex::encode(Sha256::hash(&buf)),
                ct_sha256,
                "ciphertext, {msg_len}/{aad_len}"
            );

            hiae.decrypt(&test_nonce(), &aad, &mut buf, &got_tag)
                .unwrap();
            assert_eq!(buf, pattern(msg_len, 13, 7));
        }
    }

    #[test]
    fn mac_known_answers() {
        let hiae = HiAe::new(test_key());
        for &(len, tag) in MAC_KATS {
            let data = pattern(len, 3, 1);
            let got = hiae.mac(&test_nonce(), &data);
            assert_eq!(hex::encode(got), tag, "mac, {len}");
            hiae.verify_mac(&test_nonce(), &data, &got).unwrap();
        }
    }

    #[test]
    fn mac_is_encrypt_of_empty_message() {
        let hiae = HiAe::new(test_key());
        for len in 0..=600 {
            let data = pattern(len, 5, 9);
            let mut tag = [0u8; 16];
            hiae.encrypt(&test_nonce(), &data, &mut [], &mut tag);
            assert_eq!(tag, hiae.mac(&test_nonce(), &data), "len {len}");
        }
    }

    #[test]
    fn round_trip_every_length() {
        let hiae = HiAe::new(test_key());
        let nonce = test_nonce();
        for aad_len in [0, 1, 16, 17, 255, 256, 257] {
            let aad = pattern(aad_len, 3, 1);
            let mut seen = Vec::new();
            for len in 0..=600 {
                let plain = pattern(len, 13, 7);
                let mut buf = plain.clone();
                let mut tag = [0u8; 16];
                hiae.encrypt(&nonce, &aad, &mut buf, &mut tag);
                if len > 0 {
                    assert_ne!(buf, plain, "len {len}");
                }
                seen.push(tag);

                hiae.decrypt(&nonce, &aad, &mut buf, &tag).unwrap();
                assert_eq!(buf, plain, "len {len}");
            }
            seen.sort();
            seen.dedup();
            assert_eq!(seen.len(), 601);
        }
    }

    #[test]
    fn long_messages() {
        let hiae = HiAe::new(test_key());
        let nonce = test_nonce();
        for len in [1400, 9000, 65_507, 65_536] {
            let plain = pattern(len, 13, 7);
            let mut buf = plain.clone();
            let mut tag = [0u8; 16];
            hiae.encrypt(&nonce, b"header", &mut buf, &mut tag);
            assert_ne!(buf, plain);
            hiae.decrypt(&nonce, b"header", &mut buf, &tag).unwrap();
            assert_eq!(buf, plain);
        }
    }

    #[test]
    fn unaligned_buffers() {
        let hiae = HiAe::new(test_key());
        let nonce = test_nonce();
        for len in [0, 1, 15, 16, 17, 255, 256, 257, 1400] {
            let plain = pattern(len, 13, 7);
            let aad = pattern(33, 3, 1);
            let mut reference = plain.clone();
            let mut ref_tag = [0u8; 16];
            hiae.encrypt(&nonce, &aad, &mut reference, &mut ref_tag);

            for offset in 0..16 {
                let mut backing = vec![0xa5; offset + len + 16];
                backing[offset..offset + len].copy_from_slice(&plain);
                let mut aad_backing = vec![0x5a; offset + aad.len()];
                aad_backing[offset..].copy_from_slice(&aad);

                let mut tag = [0u8; 16];
                hiae.encrypt(
                    &nonce,
                    &aad_backing[offset..],
                    &mut backing[offset..offset + len],
                    &mut tag,
                );
                assert_eq!(&backing[offset..offset + len], &reference[..]);
                assert_eq!(tag, ref_tag);
                assert!(backing[..offset].iter().all(|b| *b == 0xa5));
                assert!(backing[offset + len..].iter().all(|b| *b == 0xa5));

                hiae.decrypt(
                    &nonce,
                    &aad_backing[offset..],
                    &mut backing[offset..offset + len],
                    &tag,
                )
                .unwrap();
                assert_eq!(&backing[offset..offset + len], &plain[..]);
            }
        }
    }

    #[test]
    fn corruption_is_rejected_and_output_cleared() {
        let hiae = HiAe::new(test_key());
        let nonce = test_nonce();
        let aad = pattern(40, 3, 1);
        for len in [0, 1, 16, 17, 255, 256, 300] {
            let mut ct = pattern(len, 13, 7);
            let mut tag = [0u8; 16];
            hiae.encrypt(&nonce, &aad, &mut ct, &mut tag);

            let check = |hiae: &HiAe, nonce: &[u8; 16], aad: &[u8], ct: &[u8], tag: &[u8; 16]| {
                let mut buf = ct.to_vec();
                assert_eq!(
                    hiae.decrypt(nonce, aad, &mut buf, tag),
                    Err(Error::DecryptFailed)
                );
                assert!(buf.iter().all(|b| *b == 0), "output not cleared");
            };

            for i in 0..len {
                let mut bad = ct.clone();
                bad[i] ^= 0x01;
                check(&hiae, &nonce, &aad, &bad, &tag);
            }
            for i in 0..16 {
                let mut bad = nonce;
                bad[i] ^= 0x80;
                check(&hiae, &bad, &aad, &ct, &tag);

                let mut bad = tag;
                bad[i] ^= 0x01;
                check(&hiae, &nonce, &aad, &ct, &bad);
            }
            for i in 0..aad.len() {
                let mut bad = aad.clone();
                bad[i] ^= 0x04;
                check(&hiae, &nonce, &bad, &ct, &tag);
            }
            check(&hiae, &nonce, &aad[..aad.len() - 1], &ct, &tag);
            for i in 0..32 {
                let mut bad = test_key();
                bad[i] ^= 0x10;
                check(&HiAe::new(bad), &nonce, &aad, &ct, &tag);
            }
            if len > 0 {
                check(&hiae, &nonce, &aad, &ct[..len - 1], &tag);
            }
        }
    }

    #[test]
    fn mac_corruption_is_rejected() {
        let hiae = HiAe::new(test_key());
        let nonce = test_nonce();
        let data = pattern(100, 3, 1);
        let tag = hiae.mac(&nonce, &data);
        hiae.verify_mac(&nonce, &data, &tag).unwrap();

        for i in 0..16 {
            let mut bad = tag;
            bad[i] ^= 1;
            assert_eq!(
                hiae.verify_mac(&nonce, &data, &bad),
                Err(Error::DecryptFailed)
            );
            let mut bad = nonce;
            bad[i] ^= 1;
            assert_eq!(
                hiae.verify_mac(&bad, &data, &tag),
                Err(Error::DecryptFailed)
            );
        }
        for i in 0..data.len() {
            let mut bad = data.clone();
            bad[i] ^= 1;
            assert_eq!(
                hiae.verify_mac(&nonce, &bad, &tag),
                Err(Error::DecryptFailed)
            );
        }
        assert_eq!(
            hiae.verify_mac(&nonce, &data[1..], &tag),
            Err(Error::DecryptFailed)
        );
        assert_eq!(
            HiAe::new([0; 32]).verify_mac(&nonce, &data, &tag),
            Err(Error::DecryptFailed)
        );
    }
}
