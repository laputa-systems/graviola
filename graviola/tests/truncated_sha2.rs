// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use graviola::hashing::sha2::{Sha224Context, Sha384Context, Sha512_224Context, Sha512_256Context};

#[test]
fn truncated_sha2_digests() {
    macro_rules! check {
        ($context:ty, $abc:literal, $all_bytes:literal) => {{
            let mut prefix = <$context>::new();
            prefix.update(b"a");
            let mut abc = prefix.clone();
            abc.update(b"bc");
            assert_eq!(hex::encode(abc.finish()), $abc);

            let data = core::array::from_fn::<_, 256, _>(|i| i as u8);
            for split in 0..=data.len() {
                let mut hash = <$context>::new();
                hash.update(&data[..split]);
                hash.update(&data[split..]);
                assert_eq!(hex::encode(hash.finish()), $all_bytes);
            }
        }};
    }

    check!(
        Sha224Context,
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        "88702e63237824c4eb0d0fcfe41469a462493e8beb2a75bbe5981734"
    );
    check!(
        Sha384Context,
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        "ffdaebff65ed05cf400f0221c4ccfb4b2104fb6a51f87e40be6c4309386bfdec2892e9179b34632331a59592737db5c5"
    );
    check!(
        Sha512_224Context,
        "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
        "f8b6e6398b49c87678a1a3235c078d8db93ff50271d6ea36647f7f00"
    );
    check!(
        Sha512_256Context,
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
        "0837a11d994d5aa860d06917a8a0f63e3111b95633deeb15eed9949376f37d36"
    );
}

#[test]
fn legacy_and_truncated_hmac() {
    use graviola::hashing::hmac::{HmacSha1, HmacSha224, HmacSha512_224, HmacSha512_256};

    macro_rules! check {
        ($context:ty, $short:literal, $long:literal) => {{
            let long_key = core::array::from_fn::<_, 200, _>(|i| i as u8);
            for (key, expected) in [(b"key".as_slice(), $short), (&long_key, $long)] {
                let mut mac = <$context>::new(key);
                mac.update(b"mess");
                let mut other = mac.clone();
                other.update(b"ages");
                mac.update(b"age");
                let expected = hex::decode(expected).unwrap();
                mac.clone().verify(&expected).unwrap();
                assert!(other.verify(&expected).is_err());
                assert!(mac.clone().verify(&expected[..expected.len() - 1]).is_err());
                assert_eq!(mac.finish().as_slice(), expected);
            }
        }};
    }

    check!(
        HmacSha1,
        "2088df74d5f2146b48146caf4965377e9d0be3a4",
        "c9cadaddeb94ba89b56c356fe20edb3eb659ffac"
    );
    check!(
        HmacSha224,
        "a0b5eecae3f74f0561a8da6f389f78f1a3895c8c183c31c1756d7925",
        "64a2a146af851e6ccbbcd365664cfb2b3b15795fb71b95fea9f253a8"
    );
    check!(
        HmacSha512_224,
        "a91f4cc5899885cf394e5e31aa17b3bcc7c9599252d14d2a978a159d",
        "7dd5db0792cbcac69a9d611d4ff071f065dfc6f7f91801026a572ca8"
    );
    check!(
        HmacSha512_256,
        "85dffcd3e78dd21a09e8c7b21e6290eed868cb37d64ab7702e8809b9010f0cee",
        "f33e320a2bf54435f1b9e0792b0ff01afb3785e31a0b44f232c82080a099b556"
    );
}
