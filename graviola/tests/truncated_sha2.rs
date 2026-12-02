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
