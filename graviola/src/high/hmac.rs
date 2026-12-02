// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! HMAC (Hash Message Authentication Code).
//!
//! HMAC is standardized in [FIPS 198](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf).

use super::hash::{Hash, HashContext, HashOutput};
use crate::Error;
use crate::mid::sha1::Sha1Context;
use crate::mid::sha2::{
    Sha224Context, Sha256Context, Sha512_224Context, Sha512_256Context, Sha512Context,
};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::mid::sha3::{
    SHA3_224_R_BYTES, SHA3_256_R_BYTES, SHA3_384_R_BYTES, SHA3_512_R_BYTES, Sha3_224Context,
    Sha3_256Context, Sha3_384Context, Sha3_512Context,
};

/// An in-progress HMAC computation, using hash function `H`.
#[derive(Clone)]
pub struct Hmac<H: Hash> {
    inner: H::Context,
    outer: H::Context,
}

impl<H: Hash> Hmac<H> {
    /// Create a new [`Hmac<H>`] using the given key material.
    pub fn new(key: impl AsRef<[u8]>) -> Self {
        let (inner, outer) = keyed_contexts(key.as_ref(), &mut H::zeroed_block(), H::hash, |pad| {
            let mut context = H::new();
            context.update(pad);
            context
        });
        Self { inner, outer }
    }

    /// Add data to be signed.
    pub fn update(&mut self, bytes: impl AsRef<[u8]>) {
        self.inner.update(bytes.as_ref());
    }

    /// Complete the HMAC signing operation, consuming it.
    ///
    /// The HMAC output (sometimes called a "signature", or "tag") is returned.
    pub fn finish(mut self) -> HashOutput {
        let inner_output = self.inner.finish();
        self.outer.update(inner_output.as_ref());
        self.outer.finish()
    }

    /// Complete the HMAC signing operation and compare the result against `expected_tag`.
    ///
    /// This is done in constant-time.  `expected_tag` may not be truncated.
    pub fn verify(self, expected_tag: &[u8]) -> Result<(), Error> {
        let got = self.finish();
        match got.ct_equal(expected_tag) {
            true => Ok(()),
            false => Err(Error::BadSignature),
        }
    }
}

fn keyed_contexts<C, O>(
    key: &[u8],
    block: &mut [u8],
    hash: impl FnOnce(&[u8]) -> O,
    start: impl Fn(&[u8]) -> C,
) -> (C, C)
where
    O: AsRef<[u8]> + AsMut<[u8]>,
{
    if key.len() > block.len() {
        let mut digest = hash(key);
        block[..digest.as_ref().len()].copy_from_slice(digest.as_ref());
        crate::low::zeroise(digest.as_mut());
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    for byte in block.iter_mut() {
        *byte ^= 0x36;
    }
    let inner = start(block);
    for byte in block.iter_mut() {
        *byte ^= 0x36 ^ 0x5c;
    }
    let outer = start(block);
    crate::low::zeroise(block);
    (inner, outer)
}

macro_rules! fixed_hmac {
    ($name:ident, $algorithm:literal, $context:ty, $block_size:expr) => {
        #[doc = concat!("An incremental HMAC using ", $algorithm, ".")]
        #[derive(Clone)]
        pub struct $name {
            inner: $context,
            outer: $context,
        }

        impl $name {
            /// Create a keyed context. Clone it to authenticate multiple messages.
            pub fn new(key: impl AsRef<[u8]>) -> Self {
                let start = |bytes: &[u8]| {
                    let mut context = <$context>::new();
                    context.update(bytes);
                    context
                };
                let (inner, outer) = keyed_contexts(
                    key.as_ref(),
                    &mut [0u8; $block_size],
                    |bytes| start(bytes).finish(),
                    start,
                );
                Self { inner, outer }
            }

            /// Include the next part of the message.
            pub fn update(&mut self, bytes: impl AsRef<[u8]>) {
                self.inner.update(bytes.as_ref());
            }

            /// Return the full authentication tag.
            pub fn finish(mut self) -> [u8; <$context>::OUTPUT_SZ] {
                let mut digest = self.inner.finish();
                self.outer.update(&digest);
                crate::low::zeroise(&mut digest);
                self.outer.finish()
            }

            /// Verify the full tag in constant time.
            pub fn verify(self, expected_tag: &[u8]) -> Result<(), Error> {
                let mut tag = self.finish();
                let equal = crate::low::ct_equal(&tag, expected_tag);
                crate::low::zeroise(&mut tag);
                if equal {
                    Ok(())
                } else {
                    Err(Error::BadSignature)
                }
            }
        }
    };
}

fixed_hmac!(HmacSha1, "legacy SHA-1", Sha1Context, Sha1Context::BLOCK_SZ);
fixed_hmac!(
    HmacSha224,
    "SHA-224",
    Sha224Context,
    Sha256Context::BLOCK_SZ
);
fixed_hmac!(
    HmacSha512_224,
    "SHA-512/224",
    Sha512_224Context,
    Sha512Context::BLOCK_SZ
);
fixed_hmac!(
    HmacSha512_256,
    "SHA-512/256",
    Sha512_256Context,
    Sha512Context::BLOCK_SZ
);
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fixed_hmac!(HmacSha3_224, "SHA3-224", Sha3_224Context, SHA3_224_R_BYTES);
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fixed_hmac!(HmacSha3_256, "SHA3-256", Sha3_256Context, SHA3_256_R_BYTES);
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fixed_hmac!(HmacSha3_384, "SHA3-384", Sha3_384Context, SHA3_384_R_BYTES);
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fixed_hmac!(HmacSha3_512, "SHA3-512", Sha3_512Context, SHA3_512_R_BYTES);

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::high::hash::{Sha256, Sha384, Sha512};
    use crate::test::*;

    #[test]
    fn smoke() {
        let mut h = Hmac::<Sha256>::new(b"hello");
        h.update(b"world");
        assert_eq!(h.finish(),
                   HashOutput::Sha256(*b"\xf1\xac\x97\x02\xeb\x5f\xaf\x23\xca\x29\x1a\x4d\xc4\x6d\xed\xde\xee\x2a\x78\xcc\xda\xf0\xa4\x12\xbe\xd7\x71\x4c\xff\xfb\x1c\xc4"));

        let mut h = Hmac::<Sha384>::new(b"hello");
        h.update(b"world");
        assert_eq!(h.finish(),
                   HashOutput::Sha384(*b"\x80\xd0\x36\xd9\x97\x4e\x6f\x71\xce\xab\xe4\x93\xee\x89\x7d\x00\x23\x5e\xdc\xc4\xc7\x2e\x04\x6d\xdf\xc8\xbf\x68\xe8\x6a\x47\x7d\x63\xb9\xf7\xd2\x6a\xd5\xb9\x90\xaa\xe6\xac\x17\xdb\x57\xdd\xcf"));

        let mut h = Hmac::<Sha512>::new(b"hello");
        h.update(b"world");
        assert_eq!(h.finish(),
                   HashOutput::Sha512(*b"\x66\x68\xed\x2f\x7d\x01\x6c\x5f\x12\xd7\x80\x8f\xc4\xf2\xd1\xdc\x48\x51\x62\x2d\x7f\x15\x61\x6d\xe9\x47\xa8\x23\xb3\xee\x67\xd7\x61\xb9\x53\xf0\x95\x60\xda\x30\x1f\x83\x29\x02\x02\r\xd1\xc6\x4f\x49\x6d\xf3\x7e\xb7\xac\x4f\xd2\xfe\xee\xb6\x7d\x77\xba\x9b"));
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn sha3_hmac_known_answers_and_streaming() {
        macro_rules! check {
            ($ty:ty, $block:expr, $expected:literal) => {{
                let mut h = <$ty>::new([0x0b; 20]);
                h.update(b"Hi ");
                h.update(b"There");
                let tag = h.finish();
                assert_eq!(hex::encode(tag), $expected);

                let mut valid = <$ty>::new([0x0b; 20]);
                valid.update(b"Hi There");
                valid.verify(&tag).unwrap();

                let mut wrong = <$ty>::new([0x0b; 20]);
                wrong.update(b"Hi There");
                assert_eq!(
                    wrong.verify(&tag[..tag.len() - 1]),
                    Err(Error::BadSignature)
                );

                let key: Vec<u8> = (0..$block + 1).map(|i| i as u8).collect();
                let message: Vec<u8> = (0..$block + 3).map(|i| (i * 7) as u8).collect();
                let mut one_shot = <$ty>::new(&key);
                one_shot.update(&message);
                let expected = one_shot.finish();
                let mut chunked = <$ty>::new(&key);
                for part in message.chunks(7) {
                    chunked.update(part);
                }
                assert_eq!(chunked.finish(), expected);
            }};
        }
        check!(
            HmacSha3_224,
            SHA3_224_R_BYTES,
            "3b16546bbc7be2706a031dcafd56373d9884367641d8c59af3c860f7"
        );
        check!(
            HmacSha3_256,
            SHA3_256_R_BYTES,
            "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb"
        );
        check!(
            HmacSha3_384,
            SHA3_384_R_BYTES,
            "68d2dcf7fd4ddd0a2240c8a437305f61fb7334cfb5d0226e1bc27dc10a2e723a20d370b47743130e26ac7e3d532886bd"
        );
        check!(
            HmacSha3_512,
            SHA3_512_R_BYTES,
            "eb3fbd4b2eaab8f5c504bd3a41465aacec15770a7cabac531e482f860b5ec7ba47ccb2c6f2afce8f88d22b6dc61380f23a668fd3888bb80537c0a0b86407689e"
        );
    }

    #[test]
    fn cavp() {
        #[derive(Debug)]
        enum Kind {
            None,
            Sha256,
            Sha384,
            Sha512,
        }

        #[derive(Debug)]
        struct Cavp {
            kind: Kind,
            key: Vec<u8>,
            message: Vec<u8>,
        }

        impl Default for Cavp {
            fn default() -> Self {
                Self {
                    kind: Kind::None,
                    key: Vec::new(),
                    message: Vec::new(),
                }
            }
        }

        impl CavpSink for Cavp {
            fn on_meta(&mut self, meta: &str) {
                self.kind = match meta {
                    "L=20" | "L=28" => Kind::None,
                    "L=32" => Kind::Sha256,
                    "L=48" => Kind::Sha384,
                    "L=64" => Kind::Sha512,
                    _ => panic!("unhandled {meta:?}"),
                };
            }

            fn on_value(&mut self, name: &str, value: Value<'_>) {
                match name {
                    "Klen" | "Tlen" => {}
                    "Count" => println!("  test {}", value.int()),
                    "Key" => self.key = value.bytes(),
                    "Msg" => self.message = value.bytes(),
                    "Mac" => match self.kind {
                        Kind::None => {}
                        Kind::Sha256 => {
                            let mut h = Hmac::<Sha256>::new(&self.key);
                            h.update(&self.message);
                            let tag = h.finish();

                            let wanted = value.bytes();

                            match wanted.len() {
                                32 => assert!(tag.ct_equal(&wanted)),
                                24 => assert!(tag.truncated_ct_equal::<24>(&wanted)),
                                16 => assert!(tag.truncated_ct_equal::<16>(&wanted)),
                                len => todo!("unhandled tag len {len}"),
                            }
                        }
                        Kind::Sha384 => {
                            let mut h = Hmac::<Sha384>::new(&self.key);
                            h.update(&self.message);
                            let tag = h.finish();

                            let wanted = value.bytes();

                            match wanted.len() {
                                48 => assert!(tag.ct_equal(&wanted)),
                                40 => assert!(tag.truncated_ct_equal::<40>(&wanted)),
                                32 => assert!(tag.truncated_ct_equal::<32>(&wanted)),
                                24 => assert!(tag.truncated_ct_equal::<24>(&wanted)),
                                len => todo!("unhandled tag len {len}"),
                            }
                        }
                        Kind::Sha512 => {
                            let mut h = Hmac::<Sha512>::new(&self.key);
                            h.update(&self.message);
                            let tag = h.finish();

                            let wanted = value.bytes();

                            match wanted.len() {
                                64 => assert!(tag.ct_equal(&wanted)),
                                56 => assert!(tag.truncated_ct_equal::<56>(&wanted)),
                                48 => assert!(tag.truncated_ct_equal::<48>(&wanted)),
                                40 => assert!(tag.truncated_ct_equal::<40>(&wanted)),
                                32 => assert!(tag.truncated_ct_equal::<32>(&wanted)),
                                len => todo!("unhandled tag len {len}"),
                            }
                        }
                    },
                    _ => {
                        todo!("{self:?} value {name} = {value:?}");
                    }
                }
            }
        }

        process_cavp("../thirdparty/cavp/hmac/HMAC.rsp", &mut Cavp::default());
    }
}
