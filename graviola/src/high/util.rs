// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

/// Check whether Graviola works on the current CPU.
pub fn is_cpu_supported() -> bool {
    crate::low::is_cpu_supported()
}

/// Whether this build runs the verified-garbage assembly for P-384 and
/// ChaCha20-Poly1305.
///
/// False when the `verified-garbage` feature is off, and when the process
/// sets `VG_CPU_FEATURES`, a test control Graviola does not honour in a
/// production process: it then runs its own code for those primitives.
#[cfg(feature = "verified-garbage")]
#[doc(hidden)]
pub fn verified_garbage_active() -> bool {
    crate::mid::vg::enabled()
}

/// Whether this build runs the verified-garbage assembly for P-384 and
/// ChaCha20-Poly1305: always false, as the `verified-garbage` feature is off.
#[cfg(not(feature = "verified-garbage"))]
#[doc(hidden)]
pub fn verified_garbage_active() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_cpu() {
        // This assumes that Graviola is being built on a host that also supports
        // the minimum required runtime features.
        assert!(is_cpu_supported());
    }
}
