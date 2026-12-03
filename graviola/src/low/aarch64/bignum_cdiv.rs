// generated source. do not edit.
#![allow(non_upper_case_globals, unused_macros, unused_imports)]
use crate::low::macros::*;

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

// ----------------------------------------------------------------------------
// Divide by a single (nonzero) word, z := x / m and return x mod m
// Inputs x[n], m; outputs function return (remainder) and z[k]
//
//    extern uint64_t bignum_cdiv(uint64_t k, uint64_t *z, uint64_t n,
//                                const uint64_t *x, uint64_t m);
//
// Does the "z := x / m" operation where x is n digits, result z is k.
// Truncates the quotient in general, but always (for nonzero m) returns
// the true remainder x mod m.
//
// Standard ARM ABI: X0 = k, X1 = z, X2 = n, X3 = x, X4 = m, returns X0
// ----------------------------------------------------------------------------

macro_rules! k {
    () => {
        "x0"
    };
}
macro_rules! z {
    () => {
        "x1"
    };
}
macro_rules! n {
    () => {
        "x2"
    };
}
macro_rules! x {
    () => {
        "x3"
    };
}
macro_rules! m {
    () => {
        "x4"
    };
}

// Main variables

macro_rules! w {
    () => {
        "x5"
    };
}
macro_rules! i {
    () => {
        "x6"
    };
}
macro_rules! a {
    () => {
        "x7"
    };
}
macro_rules! c {
    () => {
        "x8"
    };
}
macro_rules! d {
    () => {
        "x9"
    };
}
macro_rules! e {
    () => {
        "x10"
    };
}
macro_rules! f {
    () => {
        "x11"
    };
}
macro_rules! l {
    () => {
        "x12"
    };
}

// These two are the same

macro_rules! h {
    () => {
        "x13"
    };
}
macro_rules! q {
    () => {
        "x13"
    };
}

// Variables for the negmodinv

macro_rules! one {
    () => {
        "x6"
    };
}
macro_rules! e1 {
    () => {
        "x6"
    };
}
macro_rules! e2 {
    () => {
        "x7"
    };
}
macro_rules! e4 {
    () => {
        "x6"
    };
}
macro_rules! e8 {
    () => {
        "x7"
    };
}

// Variable to hold the remainder

macro_rules! r {
    () => {
        "x14"
    };
}

/// Divide by a single (nonzero) word, z := x / m and return x mod m
///
/// Inputs x[n], m; outputs function return (remainder) and z[k]
///
/// Does the "z := x / m" operation where x is n digits, result z is k.
/// Truncates the quotient in general, but always (for nonzero m) returns
/// the true remainder x mod m.
pub(crate) fn bignum_cdiv(z: &mut [u64], x: &[u64], m: u64) -> u64 {
    let ret: u64;
    // SAFETY: inline assembly. see [crate::low::inline_assembly_safety] for safety info.
    unsafe {
        core::arch::asm!(

        // Effectively the same dataflow as bignum_cmod, with some basic
        // variable changes (using n for the size not k, returning r, etc.)
        // and using the i counter instead of modifying the size as a loop
        // counter.

        Q!("    mov             " r!() ", xzr"),
        Q!("    cbz             " n!() ", " Label!("Lbignum_cdiv_nomodulus", 2, After)),

        Q!("    clz             " e!() ", " m!()),
        Q!("    lsl             " f!() ", " m!() ", " e!()),

        Q!("    lsr             " a!() ", " f!() ", #16"),
        Q!("    eor             " w!() ", " a!() ", #0x1ffffffffffff"),
        Q!("    add             " a!() ", " a!() ", #0x1"),
        Q!("    lsr             " w!() ", " w!() ", #32"),
        Q!("    mneg            " r!() ", " a!() ", " w!()),
        Q!("    lsr             " d!() ", " r!() ", #49"),
        Q!("    mul             " d!() ", " d!() ", " d!()),
        Q!("    lsr             " r!() ", " r!() ", #34"),
        Q!("    add             " r!() ", " d!() ", " r!()),
        Q!("    orr             " d!() ", " d!() ", #0x40000000"),
        Q!("    mul             " d!() ", " r!() ", " d!()),
        Q!("    lsr             " d!() ", " d!() ", #30"),
        Q!("    lsl             " r!() ", " w!() ", #30"),
        Q!("    madd            " w!() ", " w!() ", " d!() ", " r!()),
        Q!("    lsr             " w!() ", " w!() ", #30"),
        Q!("    mneg            " r!() ", " a!() ", " w!()),
        Q!("    lsr             " r!() ", " r!() ", #24"),
        Q!("    mul             " r!() ", " r!() ", " w!()),
        Q!("    lsl             " w!() ", " w!() ", #16"),
        Q!("    lsr             " r!() ", " r!() ", #24"),
        Q!("    add             " w!() ", " w!() ", " r!()),
        Q!("    mneg            " r!() ", " a!() ", " w!()),
        Q!("    lsr             " r!() ", " r!() ", #32"),
        Q!("    mul             " r!() ", " r!() ", " w!()),
        Q!("    lsl             " w!() ", " w!() ", #31"),
        Q!("    lsr             " r!() ", " r!() ", #17"),
        Q!("    add             " w!() ", " w!() ", " r!()),
        Q!("    mul             " d!() ", " f!() ", " w!()),
        Q!("    umulh           " r!() ", " f!() ", " w!()),
        Q!("    extr            " d!() ", " r!() ", " d!() ", #60"),
        Q!("    lsr             " r!() ", " w!() ", #33"),
        Q!("    mvn             " d!() ", " d!()),
        Q!("    mul             " d!() ", " r!() ", " d!()),
        Q!("    lsl             " w!() ", " w!() ", #1"),
        Q!("    lsr             " d!() ", " d!() ", #33"),
        Q!("    add             " w!() ", " w!() ", " d!()),
        Q!("    adds            " d!() ", " w!() ", #0x1"),
        Q!("    cinv            " d!() ", " d!() ", eq"),
        Q!("    umulh           " r!() ", " f!() ", " d!()),
        Q!("    adds            " "xzr, " r!() ", " f!()),
        Q!("    csel            " w!() ", " w!() ", " d!() ", cs"),

        Q!("    mneg            " r!() ", " w!() ", " f!()),

        Q!("    mov             " h!() ", xzr"),
        Q!("    mov             " l!() ", xzr"),
        Q!("    mov             " i!() ", " n!()),
        Q!(Label!("Lbignum_cdiv_modloop", 3) ":"),
        Q!("    sub             " i!() ", " i!() ", #1"),
        Q!("    ldr             " d!() ", [" x!() ", " i!() ", lsl #3]"),
        Q!("    mul             " a!() ", " r!() ", " h!()),
        Q!("    umulh           " h!() ", " r!() ", " h!()),
        Q!("    adds            " a!() ", " a!() ", " d!()),
        Q!("    adcs            " h!() ", " h!() ", " l!()),
        Q!("    csel            " l!() ", " r!() ", xzr, cs"),
        Q!("    adds            " l!() ", " l!() ", " a!()),
        Q!("    adc             " h!() ", " h!() ", xzr"),
        Q!("    cbnz            " i!() ", " Label!("Lbignum_cdiv_modloop", 3, Before)),

        Q!("    umulh           " c!() ", " w!() ", " h!()),
        Q!("    adds            " c!() ", " c!() ", " h!()),
        Q!("    csel            " r!() ", " f!() ", xzr, cs"),

        Q!("    mul             " a!() ", " c!() ", " f!()),
        Q!("    umulh           " d!() ", " c!() ", " f!()),
        Q!("    add             " d!() ", " d!() ", " r!()),
        Q!("    subs            " l!() ", " l!() ", " a!()),
        Q!("    sbcs            " h!() ", " h!() ", " d!()),

        Q!("    csel            " a!() ", " f!() ", xzr, ne"),
        Q!("    subs            " l!() ", " l!() ", " a!()),
        Q!("    sbcs            " h!() ", " h!() ", xzr"),

        Q!("    csel            " a!() ", " f!() ", xzr, ne"),
        Q!("    sub             " l!() ", " l!() ", " a!()),

        Q!("    umulh           " c!() ", " w!() ", " l!()),
        Q!("    adds            " c!() ", " c!() ", " l!()),
        Q!("    cset            " r!() ", cs"),
        Q!("    extr            " c!() ", " r!() ", " c!() ", #1"),

        Q!("    eor             " e!() ", " e!() ", #63"),
        Q!("    lsr             " c!() ", " c!() ", " e!()),

        Q!("    mul             " a!() ", " c!() ", " m!()),
        Q!("    sub             " l!() ", " l!() ", " a!()),

        Q!("    subs            " r!() ", " l!() ", " m!()),
        Q!("    csel            " r!() ", " r!() ", " l!() ", cs"),

        Q!(Label!("Lbignum_cdiv_nomodulus", 2) ":"),

        // If k = 0 then there's no more to be done

        Q!("    cbz             " k!() ", " Label!("Lbignum_cdiv_end", 4, After)),

        // Let e be the number of trailing zeros in m. This implementation uses
        // 63 - clz(-m & m) which is a bit slicker than the main word_ctz function
        // but fails for m = 0. We don't have to worry about that case here.

        Q!("    neg             " e!() ", " m!()),
        Q!("    and             " e!() ", " e!() ", " m!()),
        Q!("    clz             " e!() ", " e!()),
        Q!("    eor             " e!() ", " e!() ", #63"),

        // Also generate a corresponding bitmask f for selecting bottom 64 - e bits.

        Q!("    mov             " f!() ", #-1"),
        Q!("    lsr             " f!() ", " f!() ", " e!()),

        // Now just shift m right by e bits. So hereafter we can assume m is odd
        // but we first need to shift the input right by e bits then divide by m.

        Q!("    lsr             " m!() ", " m!() ", " e!()),

        // Compute the negated modular inverse w with w * m + 1 == 0 (mod 2^64)
        // This is essentially the same as word_negmodinv.

        Q!("    sub             " w!() ", " m!() ", " m!() ", lsl #2"),
        Q!("    eor             " w!() ", " w!() ", #2"),
        Q!("    mov             " one!() ", #1"),
        Q!("    madd            " e1!() ", " m!() ", " w!() ", " one!()),
        Q!("    mul             " e2!() ", " e1!() ", " e1!()),
        Q!("    madd            " w!() ", " e1!() ", " w!() ", " w!()),
        Q!("    mul             " e4!() ", " e2!() ", " e2!()),
        Q!("    madd            " w!() ", " e2!() ", " w!() ", " w!()),
        Q!("    mul             " e8!() ", " e4!() ", " e4!()),
        Q!("    madd            " w!() ", " e4!() ", " w!() ", " w!()),
        Q!("    madd            " w!() ", " e8!() ", " w!() ", " w!()),

        // We have the remainder r, so now x = m * y + r for some quotient y
        // to be computed. Consider x' = x + (m - r) = m * (y + 1) and do a
        // Montgomery reduction, keeping the cofactor z. This gives us
        // x' + m * z = 2^{64k} * c where c <= m. Thus since x' = m * (y + 1)
        // we have
        //
        //     m * (y + z + 1) = 2^{64k} * c
        //
        // This means m * (y + z + 1) == 0 (mod 2^{64k}), even when we truncate
        // x to k digits (if in fact k < n). Since m is odd, it's coprime to
        // 2^{64k} so we can cancel and get y + z + 1 == 0 (mod 2^{64k}), and
        // hence using logical complement y == ~z (mod 2^{64k}). Thus we can
        // write back the logical complements of the cofactor as the answer.
        // Start with carry word c = m - r/2^e to make the initial tweak
        // x' = x + (m - r); since we've shifted everything initially by e
        // we need to shift the remainder too before subtracting from the
        // shifted m.

        Q!("    lsr             " c!() ", " r!() ", " e!()),
        Q!("    sub             " c!() ", " m!() ", " c!()),
        Q!("    mov             " i!() ", xzr"),

        // Unless n = 0, preload the zeroth digit shifted right e places and bump
        // up the x pointer by 8 and n down by 1, to ease indexing and comparison
        // using the same variable i in the main loop. When n = 0 we leave it alone,
        // as the comparison i < n will always fail and the x pointer is unused.

        Q!("    mov             " d!() ", xzr"),
        Q!("    cbz             " n!() ", " Label!("Lbignum_cdiv_loop", 5, After)),
        Q!("    ldr             " d!() ", [" x!() "], #8"),
        Q!("    lsr             " d!() ", " d!() ", " e!()),
        Q!("    sub             " n!() ", " n!() ", 1"),

        Q!(Label!("Lbignum_cdiv_loop", 5) ":"),

        // Load the next digit up to get [l,d] then shift right e places,
        // eventually setting d back to the other part of the newly loaded digit
        // ready for the next time round the loop.

        Q!("    mov             " l!() ", xzr"),
        Q!("    cmp             " i!() ", " n!()),
        Q!("    bcs             " Label!("Lbignum_cdiv_noload", 6, After)),
        Q!("    ldr             " l!() ", [" x!() ", " i!() ", lsl #3]"),
        Q!(Label!("Lbignum_cdiv_noload", 6) ":"),
        Q!("    rorv            " l!() ", " l!() ", " e!()),
        Q!("    bic             " a!() ", " l!() ", " f!()),
        Q!("    orr             " a!() ", " d!() ", " a!()),
        Q!("    and             " d!() ", " l!() ", " f!()),

        // Now a is the next digit after shifting right by e places, c the carry-in.
        // Do the main Montgomery step with the (odd) m, writing back ~q.

        Q!("    adds            " a!() ", " a!() ", " c!()),
        Q!("    mul             " q!() ", " a!() ", " w!()),
        Q!("    cset            " c!() ", cs"),
        Q!("    mvn             " l!() ", " q!()),
        Q!("    str             " l!() ", [" z!() ", " i!() ", lsl #3]"),

        Q!("    mul             " l!() ", " q!() ", " m!()),
        Q!("    umulh           " h!() ", " q!() ", " m!()),

        Q!("    adds            " l!() ", " l!() ", " a!()),
        Q!("    adc             " c!() ", " h!() ", " c!()),

        Q!("    add             " i!() ", " i!() ", #1"),
        Q!("    cmp             " i!() ", " k!()),
        Q!("    bcc             " Label!("Lbignum_cdiv_loop", 5, Before)),

        // And return the remainder

        Q!(Label!("Lbignum_cdiv_end", 4) ":"),

        Q!("    mov             " "x0, " r!()),
        inout("x0") z.len() => ret,
        inout("x1") z.as_mut_ptr() => _,
        inout("x2") x.len() => _,
        inout("x3") x.as_ptr() => _,
        inout("x4") m => _,
        // clobbers
        out("x10") _,
        out("x11") _,
        out("x12") _,
        out("x13") _,
        out("x14") _,
        out("x5") _,
        out("x6") _,
        out("x7") _,
        out("x8") _,
        out("x9") _,
            )
    };
    ret
}
