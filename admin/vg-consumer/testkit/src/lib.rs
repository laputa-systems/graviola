// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! Reads back the CPU features verified-garbage's dispatch sees.

/// The bits of the features verified-garbage detected, after any restriction
/// by `VG_CPU_FEATURES`.
pub fn detected_bits() -> u32 {
    verified_garbage_cpu::detected().0
}
