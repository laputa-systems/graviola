# Verified Garbage controlled benchmarks and Linux arm64 qualification

Status: research record, 2026-12-21. Stacked on `research/verified-garbage-qual` (draft PR #26, commit `ea2d2ffff`), whose `vg-qual` harness it reuses and extends; nothing in `graviola/` or `rustls-graviola/` changed. Graviola stays the production baseline. This record answers one question for selective primitive adoption: which of the busy-host leads in [verified-garbage.md](verified-garbage.md) survive controlled conditions, and what does Linux arm64 look like. It does not recommend migration. The source and its raw logs are in `vg-qual/` and `vg-qual/results/`.

## Conclusions

1. **The leads survive.** On Zen 5 (Ryzen 9 9950X, 70 interleaved rounds over three pinned cores) VG is faster than Graviola on 17 of 19 benchmarks, outside the spread and by more than 10%, and ties on SHA-256 and HMAC-SHA256 (ratio 0.996 and 0.997, spread +-0.02). The busy-host figures held: P-384 ECDSA sign 9.5x (busy-host run 9.35x), verify 4.4x (4.73x), P-384 ECDH 2.4x (2.43x), ChaCha20-Poly1305 3.06x (3.13x), RSA-2048 verify 2.0x (2.23x).
2. **P-384 and ChaCha20-Poly1305, the selective-adoption gates, hold on both platforms.** P-384 sign 9.5x on Zen 5 and 8.6x on Apple M1 (as a Linux guest), verify 4.4x and 2.9x, ECDH 2.4x and 1.75x. ChaCha20-Poly1305 seal 3.06x and 2.39x.
3. **Linux arm64 is not uniformly a win.** On M1, VG is slower than Graviola on Ed25519 verify (+14%, 0/40 rounds faster) and X25519 (+6.5%, 0/40; under the 10% threshold, so undecided), and level on Ed25519 sign (0.94). The cause is visible in dispatch: on AArch64 VG has no feature variants for X25519, P-256, P-384, Ed25519 curve arithmetic or RSA; they run the base scalar A64 assembly. VG's big arm64 wins are in AES-GCM (3.5x to 5.6x), SHA-384/512 (3.3x), P-384 sign (8.6x) and P-256 sign (3.7x).
4. **Conformance passes natively on arm64.** All 13 Wycheproof/KAT groups and the 32-row cross-provider TLS matrix pass on aarch64-unknown-linux-musl on Apple M1 (Linux 7.3.7 guest). Static aarch64 binaries completed 32 of 32 loopback handshakes across the four provider pairings, two TLS versions and four certificate types.
5. **Timing assumptions are unchanged, and now itemized per platform** (section "Dispatch and timing assumptions"). Zen 5 selects no VSHA512 path (the CPU has no SHA512 extension), so that gap does not apply to the production host. It does rely on VG's unproven assumption that its x86 instructions take data-independent time on AMD, which VG's model supports with Intel guidance only. On M1, FEAT_DIT is present and writable at EL0 in the guest, and the paths VG selects use only instructions Arm lists as DIT. Apple-core prefetcher leakage (GoFetch) is outside VG's model.
6. **macOS arm64 native is pending** (owner-parked). The Linux guest result is not macOS qualification: VG gates several arm64 variants on `target_vendor = "apple"`.

Gate under `~/.agents/instructions/performance.md`: `perf-gate-ready` reported the host busy (exit 75) before, during and after the runs, so the claims rest on busy-host paired evidence: interleaved VG/Graviola pairs, per-thread CPU time, per-round ratios, effect judged against both the spread and 10%. Absolute throughput and latency numbers below are not gate-quality.

## Method

- **Harness.** `vg-qual/src/bin/bench.rs` from #26, changed here: per-thread CPU time (`CLOCK_THREAD_CPUTIME_ID`) next to wall time; per-round ratios, median, quartiles, min and max; per-round load record; `VG_QUAL_BENCH_ONLY` (benchmark filter), `VG_QUAL_BENCH_PAD` (heap padding), `VG_QUAL_CONTENDED_LOAD1` (default 4), `VG_QUAL_MONITOR_CPUS` and `VG_QUAL_FREQ_CPU`; startup records of the detected VG feature set, CPU flags and, on AArch64, a PSTATE.DIT probe. The benchmark bodies, iteration counts and the 19 benchmarks are unchanged. Scale factor 20, so every timed block is at least 17 ms.
- **Build.** Default features (`vg,graviola`), so VG dispatches as it would in production: no `cpu-features-env`. Release profile, nightly-2026-11-09. Zen 5: native build on the host (x86_64-unknown-linux-musl). M1: aarch64-unknown-linux-musl built natively in the fleet musl toolchain container (`ghcr.io/joshuarli/musl-toolchain@sha256:c0219cb1f54a...`, linux/arm64), never on macOS.
- **Rounds.** Providers alternate order each round, VG first on even rounds. A round times each benchmark once for each provider. Zen 5: 20 + 30 + 20 rounds on three different physical cores (13, 14 and 12), each pinned with `taskset -c` inside `doas smolrunners-launcher --cgroup /sys/fs/cgroup/experimental/bench/vg-bench`. M1: 20 + 20 rounds in one container.
- **Statistic.** The per-round ratio VG CPU ns / Graviola CPU ns, summarized by median with quartiles (IQR) and min-max over all rounds. A lead counts when the median ratio is below 0.90 and the IQR does not touch 1.0.
- **Host load per round.** loadavg at round start and end, host busy cores from `/proc/stat`, pinned-CPU and SMT-sibling busy fraction, and `scaling_cur_freq`. Any round with load1 above 4 is flagged contended, as the brief required. Every Zen 5 round was flagged (host load1 11.7 to 28.2, other lanes running throughout). The pinned core was 96-100% busy in run 1 and 69-100% in the others; the SMT sibling was at most 5% busy in 24 of the 70 rounds. The pooled figures include the rounds where it was busier.
- **Frequency.** `amd-pstate-epp`, governor `powersave`, energy_performance_preference `performance`, boost on, scaling range 2982-5756 MHz. Read only, not changed. The core clock moved between about 2.6 and 4.9 GHz across rounds, which moves both providers together.

## Linux x86-64: AMD Ryzen 9 9950X (Zen 5), Linux 7.3.9

Host record per run:

| Run | Pinned CPU (sibling) | Rounds | load1 range | Rounds flagged contended (load1 > 4) | Host busy cores | Pinned CPU busy | SMT sibling busy | Core MHz (scaling_cur_freq, end of round) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| zen5-run1 | 13 (29) | 20 | 11.7-16.6 | 20/20 | 2.5-12.1 | 0.96-1.00 | 0.00-0.34 (13 rounds <=0.05) | 2633-4761 |
| zen5-run2 | 14 (30) | 30 | 18.5-26.3 | 30/30 | 6.0-18.2 | 0.78-1.00 | 0.01-0.80 (2 rounds <=0.05) | 2982-4483 |
| zen5-run3 | 12 (28) | 20 | 25.6-28.2 | 20/20 | 1.7-7.9 | 0.69-1.00 | 0.00-0.19 (9 rounds <=0.05) | 3816-4935 |

Pooled over all 70 rounds. Ratio is VG/Graviola CPU time, below 1 means VG is faster. Throughput is from the pooled median CPU time:

| Benchmark | VG | Graviola | VG/Grav median [IQR] | min-max | VG faster in | VG speedup | run1 cpu13 | run2 cpu14 | run3 cpu12 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| sha256/64KiB | 2062 MiB/s | 2060 MiB/s | 0.996 [0.982-1.007] | 0.906-1.079 | 40/70 | 1.00x | 0.991 | 0.998 | 0.994 |
| sha384/64KiB | 1118 MiB/s | 719 MiB/s | 0.654 [0.637-0.700] | 0.563-0.857 | 70/70 | 1.53x | 0.637 | 0.674 | 0.658 |
| hmac-sha256/8KiB | 1973 MiB/s | 1972 MiB/s | 0.997 [0.979-1.015] | 0.887-1.070 | 41/70 | 1.00x | 0.997 | 0.994 | 0.999 |
| hmac-sha384/8KiB | 1042 MiB/s | 679 MiB/s | 0.655 [0.641-0.689] | 0.565-0.847 | 70/70 | 1.53x | 0.647 | 0.672 | 0.654 |
| aes128-gcm-seal/8KiB | 19730 MiB/s | 14019 MiB/s | 0.708 [0.689-0.737] | 0.621-1.003 | 69/70 | 1.41x | 0.692 | 0.720 | 0.704 |
| aes256-gcm-seal/8KiB | 17268 MiB/s | 11905 MiB/s | 0.668 [0.641-0.693] | 0.586-1.107 | 69/70 | 1.50x | 0.641 | 0.683 | 0.674 |
| chacha20poly1305-seal/8KiB | 4200 MiB/s | 1351 MiB/s | 0.326 [0.315-0.335] | 0.274-0.364 | 70/70 | 3.06x | 0.321 | 0.328 | 0.329 |
| x25519-ecdh | 85310 ops/s | 63994 ops/s | 0.750 [0.710-0.768] | 0.537-0.886 | 70/70 | 1.33x | 0.750 | 0.737 | 0.753 |
| p256-ecdh | 41270 ops/s | 27140 ops/s | 0.752 [0.512-0.779] | 0.450-0.921 | 70/70 | 1.33x | 0.506 | 0.757 | 0.777 |
| p384-ecdh | 23755 ops/s | 9639 ops/s | 0.413 [0.383-0.442] | 0.350-0.495 | 70/70 | 2.42x | 0.426 | 0.437 | 0.375 |
| p256-ecdsa-verify | 41516 ops/s | 25878 ops/s | 0.634 [0.601-0.650] | 0.520-0.710 | 70/70 | 1.58x | 0.607 | 0.624 | 0.657 |
| p256-ecdsa-sign | 142397 ops/s | 96508 ops/s | 0.687 [0.672-0.704] | 0.487-0.922 | 70/70 | 1.46x | 0.691 | 0.674 | 0.692 |
| p384-ecdsa-verify | 23379 ops/s | 5041 ops/s | 0.229 [0.212-0.236] | 0.183-0.260 | 70/70 | 4.36x | 0.229 | 0.228 | 0.228 |
| p384-ecdsa-sign | 90492 ops/s | 9118 ops/s | 0.105 [0.097-0.109] | 0.074-0.127 | 70/70 | 9.49x | 0.107 | 0.106 | 0.096 |
| ed25519-verify | 68067 ops/s | 47021 ops/s | 0.698 [0.649-0.713] | 0.505-0.761 | 70/70 | 1.43x | 0.695 | 0.683 | 0.712 |
| ed25519-sign | 309309 ops/s | 195193 ops/s | 0.638 [0.617-0.652] | 0.547-0.740 | 70/70 | 1.57x | 0.633 | 0.645 | 0.641 |
| rsa2048-pkcs1-sha256-verify | 141491 ops/s | 84252 ops/s | 0.498 [0.475-0.630] | 0.361-0.714 | 70/70 | 2.01x | 0.635 | 0.483 | 0.483 |
| rsa2048-pss-sha256-verify | 131079 ops/s | 80325 ops/s | 0.527 [0.490-0.637] | 0.365-0.811 | 70/70 | 1.90x | 0.645 | 0.496 | 0.503 |
| rsa2048-pkcs1-sha256-sign | 4923 ops/s | 2516 ops/s | 0.498 [0.469-0.513] | 0.392-0.623 | 70/70 | 2.01x | 0.480 | 0.503 | 0.499 |

Restricting to the 24 rounds where the SMT sibling was at most 5% busy changes no conclusion: sha256/64KiB 0.995, sha384/64KiB 0.642, hmac-sha256/8KiB 0.996, hmac-sha384/8KiB 0.648, aes128-gcm-seal/8KiB 0.692, aes256-gcm-seal/8KiB 0.641, chacha20poly1305-seal/8KiB 0.327, x25519-ecdh 0.753, p256-ecdh 0.746, p384-ecdh 0.412, p256-ecdsa-verify 0.634, p256-ecdsa-sign 0.688, p384-ecdsa-verify 0.232, p384-ecdsa-sign 0.105, ed25519-verify 0.704, ed25519-sign 0.646, rsa2048-pkcs1-sha256-verify 0.625, rsa2048-pss-sha256-verify 0.633, rsa2048-pkcs1-sha256-sign 0.490.

Observations:

- Per-run medians agree within 0.07 for every benchmark except P-256 ECDH (run 1 0.506, runs 2 and 3 0.76 to 0.78) and the RSA verify pair (run 1 0.64, runs 2 and 3 0.48 to 0.50). In both cases the VG time was steady and Graviola's time moved between a fast and a slow regime during the run (P-256 ECDH: about 31 us, then 45 to 52 us). The lead holds either way; the size of it is not stable.
- The only rounds where Graviola was faster than VG were on SHA-256 and HMAC-SHA256 (more than half the rounds each), where the two are at parity, plus one AES-128-GCM round at ratio 1.003 and one AES-256-GCM round at 1.107.
- An earlier build of this harness, before the benchmark filter was added, measured P-256 ECDSA sign at VG 14.8 us against Graviola 9.2 us (ratio 1.57) in three consecutive runs. Its binary was overwritten and the result has not recurred: the rebuilt binary measures 6.4 to 7.2 us in 30 rounds, and 15 heap paddings (`VG_QUAL_BENCH_PAD` 0 to 4000 bytes) all stayed between 0.66 and 0.79. The cause is unknown, so a layout-dependent slow case in VG's P-256 sign path is neither confirmed nor excluded. Re-check it before adopting P-256 sign.

## Linux arm64: Apple M1 Max as a Linux guest on m1-max

Environment: Docker (ctrs) on m1-max, a Linux 7.3.7 aarch64 VM with 9 vCPUs, the fleet musl toolchain image above, CPU implementer 0x61 (Apple), features `fp asimd aes pmull sha1 sha2 crc32 atomics ... sha3 sha512 ... dit ... sb`. No SVE2, no SM4. The guest has no cpufreq interface and no `taskset`, so the bench thread is unpinned within the VM and the clock is unknown. m1-max itself was heavily loaded by other work: macOS load1 25 to 42 during run 1 (median 34, 10-57% idle) and 26 to 67 during run 2 (median 44, 0-32% idle; `vg-qual/results/m1-mac-host-samples.txt`). The guest sees only its own load (about 1.0), so the harness's own contended flag was false for all 40 rounds. Treat every round as host-contended. The per-round ratios are nonetheless tight (IQR width at most 0.04 for all 19 benchmarks), and the two runs agree to within 0.01 on every benchmark.

Conformance (`cargo test --release --features vg,graviola --test wycheproof --test tls_matrix`, `vg-qual/results/m1-linux-conformance.log`): 13 passed, 0 failed (the same pass counts as x86-64: AES-GCM 316, ChaCha20-Poly1305 316, HMAC-SHA256 and -SHA384 174 each, ECDSA P-256 484, ECDSA P-384 504, Ed25519 210 and 29 acceptable, X25519 518, ECDH P-256 612 and P-384 1047, RSA PKCS#1 259, RSA-PSS 108, SHA-2 KAT); `TLS_MATRIX rows=32`, passed. Static aarch64-musl binaries (`vg-client`, `vg-server`, `graviola-client`, `graviola-server`: no ELF interpreter, no NEEDED entries) completed 32 of 32 loopback handshakes (`m1-linux-static-smoke.log`). Unstripped sizes: vg-client 4,558,952 bytes against graviola-client 3,489,320.

Benchmarks, pooled over 40 rounds:

| Benchmark | VG | Graviola | VG/Grav median [IQR] | min-max | VG faster in | VG speedup | run1 | run2 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| sha256/64KiB | 2176 MiB/s | 1965 MiB/s | 0.902 [0.894-0.907] | 0.874-0.926 | 40/40 | 1.11x | 0.903 | 0.899 |
| sha384/64KiB | 1497 MiB/s | 445 MiB/s | 0.298 [0.296-0.300] | 0.288-0.304 | 40/40 | 3.36x | 0.297 | 0.299 |
| hmac-sha256/8KiB | 2008 MiB/s | 1771 MiB/s | 0.883 [0.873-0.891] | 0.860-0.917 | 40/40 | 1.13x | 0.884 | 0.882 |
| hmac-sha384/8KiB | 1355 MiB/s | 413 MiB/s | 0.304 [0.301-0.307] | 0.292-0.314 | 40/40 | 3.29x | 0.302 | 0.306 |
| aes128-gcm-seal/8KiB | 7210 MiB/s | 2060 MiB/s | 0.286 [0.282-0.291] | 0.278-0.301 | 40/40 | 3.50x | 0.285 | 0.287 |
| aes256-gcm-seal/8KiB | 5968 MiB/s | 1061 MiB/s | 0.179 [0.176-0.180] | 0.173-0.191 | 40/40 | 5.60x | 0.178 | 0.179 |
| chacha20poly1305-seal/8KiB | 1680 MiB/s | 705 MiB/s | 0.419 [0.418-0.421] | 0.410-0.445 | 40/40 | 2.39x | 0.420 | 0.418 |
| x25519-ecdh | 47114 ops/s | 50050 ops/s | 1.065 [1.056-1.081] | 1.013-1.124 | 0/40 | 0.94x | 1.060 | 1.071 |
| p256-ecdh | 28073 ops/s | 19218 ops/s | 0.683 [0.677-0.689] | 0.667-0.758 | 40/40 | 1.46x | 0.683 | 0.683 |
| p384-ecdh | 11210 ops/s | 6408 ops/s | 0.572 [0.566-0.578] | 0.533-0.599 | 40/40 | 1.75x | 0.574 | 0.571 |
| p256-ecdsa-verify | 27189 ops/s | 19536 ops/s | 0.720 [0.707-0.731] | 0.690-0.765 | 40/40 | 1.39x | 0.721 | 0.716 |
| p256-ecdsa-sign | 99739 ops/s | 26916 ops/s | 0.269 [0.265-0.275] | 0.254-0.295 | 40/40 | 3.71x | 0.270 | 0.268 |
| p384-ecdsa-verify | 10648 ops/s | 3689 ops/s | 0.348 [0.342-0.351] | 0.334-0.374 | 40/40 | 2.88x | 0.348 | 0.348 |
| p384-ecdsa-sign | 50348 ops/s | 5862 ops/s | 0.117 [0.114-0.119] | 0.111-0.141 | 40/40 | 8.55x | 0.116 | 0.118 |
| ed25519-verify | 32132 ops/s | 36767 ops/s | 1.138 [1.120-1.161] | 1.056-1.201 | 0/40 | 0.88x | 1.143 | 1.138 |
| ed25519-sign | 145735 ops/s | 136410 ops/s | 0.941 [0.918-0.955] | 0.875-1.003 | 38/40 | 1.06x | 0.936 | 0.943 |
| rsa2048-pkcs1-sha256-verify | 84262 ops/s | 40977 ops/s | 0.486 [0.478-0.495] | 0.439-0.525 | 40/40 | 2.06x | 0.487 | 0.485 |
| rsa2048-pss-sha256-verify | 78749 ops/s | 39516 ops/s | 0.504 [0.491-0.512] | 0.469-0.533 | 40/40 | 1.98x | 0.506 | 0.499 |
| rsa2048-pkcs1-sha256-sign | 1989 ops/s | 1094 ops/s | 0.552 [0.543-0.556] | 0.525-0.581 | 40/40 | 1.81x | 0.546 | 0.555 |

Observations:

- The M1 lead set differs from Zen 5. Largest: AES-256-GCM 5.6x, AES-128-GCM 3.5x, SHA-384 3.4x, HMAC-SHA384 3.3x, P-256 sign 3.7x, P-384 sign 8.6x. Graviola's AArch64 AES-GCM, SHA-512 and ECDSA-sign paths are slow here, which raises those ratios.
- VG loses Ed25519 verify (1.138, IQR 1.12-1.16, 0 of 40 rounds faster) and X25519 (1.065, 0 of 40). Ed25519 sign (0.941, 38 of 40) and SHA-256 (0.902) are under the 10% threshold.
- SHA-256 on this guest is about 10% ahead and HMAC-SHA256 12% ahead, against parity on Zen 5.

## Dispatch and timing assumptions

### Which VG implementation runs

VG chooses an implementation per function at its first call from `verified_garbage_cpu::detected()`. The detected sets, from `BENCH_VG_FEATURES` in the logs:

| Platform | Detected VG features | Not detected |
|---|---|---|
| Zen 5 (AMD family 1Ah) | ssse3, sha, aes, pclmulqdq, avx, avx2, bmi1, bmi2, avx512f, adx, avx512ifma, avx512vl, vaes, vpclmulqdq, avx512bw, avx512vbmi2, popcnt, zen5 | sha512 (VSHA512), avx512fp16 |
| Apple M1 Max, Linux guest | aes, sha2, sha3, neon, dit, sb | sve2, sm4 |

The selected entry points (`vg-qual/results/dispatch-resolution.txt`). The Zen 5 column was cross-checked against `perf record` symbols for all 19 benchmarks (`zen5-dispatch-perf.txt`: for example `vg_p256_mul_base_adx` for P-256 sign, `vg_poly1305_blocks_ifma` and `vg_chacha20_xor_avx512` for ChaCha20-Poly1305, `vg_sha256_compress_shani`, `vg_sha512_compress_avx2`, `vg_ed25519_verify_equation_ifma`, `vg_rsa_amm_ifma`). The M1 column is resolved from the generated `select()` functions with that method; perf was not available in the guest.

| Operation | Zen 5 | M1 Linux guest |
|---|---|---|
| SHA-256, HMAC-SHA256 | SHA-NI | FEAT_SHA256 (`sha2`) |
| SHA-384/512, HMAC-SHA384 | AVX2 (HMAC-SHA384 init AVX-512) | FEAT_SHA512 (`sha3` set) |
| AES-GCM | VAES + VPCLMULQDQ + AVX-512 | AES + SHA3 feature set (`..._aes_sha3` variant) |
| ChaCha20-Poly1305 | AVX-512 ChaCha20 + IFMA Poly1305 | NEON |
| X25519, P-256, P-384 ECDH and ECDSA, RSA | AVX-512 IFMA, with ADX for P-256 sign and key generation | base A64 scalar code, no variants |
| Ed25519 | AVX2 + IFMA | FEAT_SHA512 variant (`..._sha512`) |

On AArch64 non-Apple targets VG gates the NEON and SHA3 variants of ML-KEM, ML-DSA, SHA-3/SHAKE, P-521 and Ed448 on `target_vendor = "apple"` or an explicit `VG_CPU_FEATURES` request. They are base code in this guest. Those primitives are not in the 19 benchmarks, and a macOS run will select different code.

### Vendor timing guarantees relied on

| | Zen 5 | M1 Linux guest |
|---|---|---|
| Vendor statement VG's model cites | Intel's DOIT guidance only; AMD is outside it. VG's x86-64 model calls AMD's instruction timing "assumed, not proven" (`TCB/X86_64/Isa.lean`). No AMD statement was found or checked here. | Arm: with PSTATE.DIT = 1, the execution time of a data-independent-time instruction sequence is independent of data. VG's AArch64 model lists the multiplies, shifts, AES*, PMULL, SHA256*, SHA512*, EOR3, BCAX, RAX1 and XAR among them (`TCB/AArch64/Isa.lean`). |
| Mode switch the guarantee needs | None exists on AMD. DOITM (Intel MSR 1B01H) is not enumerated; no `doitm` flag. | FEAT_DIT. Detected (`dit`), and the PSTATE.DIT probe in the guest read 0, wrote 1 and read 1, and restored 0 at EL0 (`BENCH_DIT`). VG's `dit.rs` turns it on for each secret-processing operation and restores it. Graviola does the same (`graviola/src/low/aarch64/cpu.rs`). |
| VSHA512* (Intel, not on the DOIT list) | Not used: no SHA512 extension, SHA-384/512 and Ed25519 select AVX2/IFMA variants. | Not applicable (Arm FEAT_SHA512 is a different instruction set, listed by Arm). |
| MXCSR (MCDT, Intel) | VG's dispatchers call `vg_mcdt_enter` and panic if MXCSR is not the default; an Intel concern, harmless here. | Not applicable. |
| Instructions on the selected path with no vendor statement cited by the model | AVX-512 IFMA (VPMADD52*), VAES, VPCLMULQDQ, SHA-NI, MULX/ADX variants: data-independent time is assumed. The Intel-list status of each was not checked here. | None identified; the model cites Arm's list for each class it uses. |
| Not covered by VG's model | Spectre-class speculation (host runs Enhanced/Automatic IBRS, STIBP always-on, SSBD via prctl). SMT sibling leakage (SMT is enabled). | Spectre-class speculation. Data-memory-dependent prefetchers: published GoFetch research reports them on M1 and M2 and a DIT-controlled disable only from M3; not re-verified here. A hypervisor's handling of DIT beyond the EL0 probe. |

### Availability and enabling summary

| Item | Zen 5 | M1 Linux guest |
|---|---|---|
| VG takes its best-case fast paths | yes (IFMA/VAES/AVX-512; `zen5` tuning bit set) | partly: AES, SHA-2 and SHA-512 extensions yes; elliptic-curve and RSA code is base |
| Vendor constant-time mode available | not applicable (none) | FEAT_DIT yes |
| Enabled by the library | not applicable | per operation, by VG and by Graviola |
| Needs OS or firmware action | no | no for FEAT_DIT at EL0 |
| macOS arm64 native | | pending, not attempted |

## Draft upstream reports (not filed; each post needs owner consent)

These are the three minor defects from [verified-garbage.md](verified-garbage.md) section 10, re-read against 0.1.1 here. None is memory-unsafe.

1. `verified-garbage-cpu/src/detect.rs` `decode` (about lines 416-417): `avx512ifma` and `avx512vl` are computed as `(cpuid bit) & avx & zmm` without ANDing `avx512f`, while `avx512f` itself requires `avx2 & zmm`. Three Ed25519 feature sets in `verified-garbage-asm-x86_64` also omit AVX512F (`ed25519.rs`). A hypervisor that hides AVX512F but exposes IFMA or VL would select a variant that faults with SIGILL. Suggested fix: require `avx512f` for both bits.
2. `src/dit.rs` header: "On other architectures ... there is no such mode". Intel's DOITM is such a mode on x86-64 (Ice Lake and Gracemont onward) and nothing reads it, sets it or warns that it is clear. Suggested fix: reword, or report DOITM status.
3. `src/zeroize.rs` (about lines 19-23) says the verified functions' stack is not wiped and their contracts do not promise it, while the generated dispatchers' documentation promises "without secret residue" for the registers, flags and stack below the caller. One of the two statements is stale.

## Limitations

- Host evidence only; the Zen 5 host was busy throughout, and the numbers are paired-ratio evidence under the performance gate, not quiet-host measurements.
- The M1 guest is unpinned, with unknown clock, on a loaded Mac; two runs agreeing is the only control.
- The M1 dispatch column is resolved from source, not observed; it matched perf for all 19 Zen 5 benchmarks.
- The benchmarks are the 19 of #26: no ML-KEM, ML-DSA, SHA-3, P-521 or RSA-4096, and no whole-handshake benchmark.
- The Lean proof reproduction, unsafe glue review and timing sign-off items of #26 are unchanged by this record.

## Reproduction

All commands run from the repository root of this branch. Zen 5, inside host admission (`exit 75` means the budget is busy: wait and retry):

```sh
doas smolrunners-launcher --cgroup /sys/fs/cgroup/experimental/agent/vg-bench-build --memory-max 2G -- sh -c \
  'HOME=$HOME PATH=$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin CARGO_BUILD_RUSTC_WRAPPER= \
   CARGO_TARGET_DIR=.work/tmp/target-bench cargo build --release -j4 --manifest-path vg-qual/Cargo.toml \
   --no-default-features --features vg,graviola --bin vg-qual-bench'
doas smolrunners-launcher --cgroup /sys/fs/cgroup/experimental/bench/vg-bench --memory-max 1G -- sh -c \
  'VG_QUAL_BENCH_ROUNDS=20 VG_QUAL_BENCH_SCALE=20 VG_QUAL_MONITOR_CPUS=13,29 VG_QUAL_FREQ_CPU=13 \
   taskset -c 13 .work/tmp/target-bench/release/vg-qual-bench > .work/tmp/zen5-run1.log'
```

Dispatch ground truth on Zen 5: `VG_QUAL_BENCH_ONLY=<benchmark> VG_QUAL_BENCH_ROUNDS=1 VG_QUAL_BENCH_SCALE=8 taskset -c 13 perf record -F 10000 -o <file> vg-qual-bench`, then `perf report --stdio --sort symbol`.

M1, inside the container (`DOCKER_HOST=unix://$HOME/.local/share/ctrs/run/docker.sock`, `PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin`, image pinned above, `--platform linux/arm64`; copy the tree, including `thirdparty/wycheproof/testvectors_v1`, to `/work/src`):

```sh
export CARGO_TARGET_DIR=/work/target CARGO_BUILD_RUSTC_WRAPPER=
cargo test --release -j4 --manifest-path vg-qual/Cargo.toml --no-default-features \
  --features vg,graviola --test wycheproof --test tls_matrix -- --nocapture
cargo build --release -j4 --manifest-path vg-qual/Cargo.toml --no-default-features --features vg,graviola --bins
VG_QUAL_BENCH_ROUNDS=20 VG_QUAL_BENCH_SCALE=20 /work/target/release/vg-qual-bench > /work/arm-run1.log
```

Raw logs: `vg-qual/results/` (zen5-run1-cpu13, zen5-run2-cpu14, zen5-run3-cpu12, m1-linux-run1, m1-linux-run2, m1-linux-conformance, m1-linux-static-smoke, zen5-dispatch-perf, dispatch-resolution, m1-mac-host-samples).

## Pending

- macOS arm64 native build, conformance and benchmarks (owner-parked): not attempted. It selects different arm64 variants (`target_vendor = "apple"` gates; baseline `dit` and `sb` target features) and a different DIT enabling sequence.
- A quiet-host Zen 5 repeat (`perf-gate-ready` exit 0) for absolute throughput claims.
