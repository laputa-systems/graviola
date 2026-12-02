use super::bignum_mod_n521_9;

#[test]
fn reduce_p521_order_known_answers_and_boundaries() {
    // NIST P-521 group order, in the little-endian limb layout used by s2n-bignum.
    const ORDER: [u64; 9] = [
        0xbb6f_b71e_9138_6409,
        0x3bb5_c9b8_899c_47ae,
        0x7fcc_0148_f709_a5d0,
        0x5186_8783_bf2f_966b,
        0xffff_ffff_ffff_fffa,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_0000_01ff,
    ];

    let cases = [
        ([0; 9], [0; 9]),
        (
            [
                0xbb6f_b71e_9138_6408,
                0x3bb5_c9b8_899c_47ae,
                0x7fcc_0148_f709_a5d0,
                0x5186_8783_bf2f_966b,
                0xffff_ffff_ffff_fffa,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_01ff,
            ],
            [
                0xbb6f_b71e_9138_6408,
                0x3bb5_c9b8_899c_47ae,
                0x7fcc_0148_f709_a5d0,
                0x5186_8783_bf2f_966b,
                0xffff_ffff_ffff_fffa,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_01ff,
            ],
        ),
        (ORDER, [0; 9]),
        (
            [
                0xbb6f_b71e_9138_640a,
                0x3bb5_c9b8_899c_47ae,
                0x7fcc_0148_f709_a5d0,
                0x5186_8783_bf2f_966b,
                0xffff_ffff_ffff_fffa,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_01ff,
            ],
            [1, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            // Largest input representable by the nine-limb interface.
            [u64::MAX; 9],
            [
                0xfb7f_ffff_ffff_ffff,
                0x28a2_4824_70b7_63cd,
                0x17e2_251b_23bb_31dc,
                0xca40_19ff_5b84_7b2d,
                0x02d7_3cbc_3e20_6834,
                0,
                0,
                0,
                0,
            ],
        ),
    ];

    for (input, expected) in cases {
        let mut actual = [0; 9];
        bignum_mod_n521_9(&mut actual, &input);
        assert_eq!(actual, expected);
        assert!(actual[8] <= 0x1ff);
    }
}
