# Verified Garbage qualification record

Status: qualification lane only. This does **not** migrate Graviola, and does not
modify `graviola/` or `rustls-graviola/`. Base commit
`0c7bc32015e6c65d33352bc8b94309890f614168`, branch
`research/verified-garbage-qual`. Neither stop condition was hit.

**Recommendation: experiment further** (not adopt, not reject). The pinned
`verified-garbage` 0.1.1 + `rustls-verified-garbage` 0.1.1 provider built on
rustls 0.24.0-dev.3, passed all Wycheproof/KAT tests run here and all 32
cross-provider TLS 1.2/1.3 handshakes, built static-PIE musl binaries, and was
faster than Graviola on all 19 full-feature benchmarks on this host. However,
the benchmarks ran under heavy host load (`busy_host=true`), the proof check was
only read, not re-run, the TCB/side-channel assumptions need security sign-off,
and the Rust glue around the verified primitives is unverified.

## 1. Pinned inputs, host, and changed paths

### Versions and crate hashes

| Input | Version / revision | SHA-256 (crate `.crate` / Cargo.lock checksum) |
| --- | --- | --- |
| `verified-garbage` | 0.1.1 | `37f79767880be64aa4b218ed4cec01a4724ba1ee0f9a957ecc90dd1b1b92af5b` |
| `rustls-verified-garbage` | 0.1.1 | `bc8e84f0de003b7290a962ec4bd7456ad43b3345a4702255dac39c300f8dbcf3` |
| `verified-garbage-asm-x86_64` | 0.1.1 | `2795216cd8192c7693536815c962b8d9c1df407266333be691064fddc38dd05f` |
| `verified-garbage-cpu` | 0.1.1 | `1c525878f891679d9038e88335468580e580b34638ea9042389993e013b45abe` |
| `rustls` | `=0.24.0-dev.3` | `e7378b5d914866a2f4314e852d1d54293aea3f5781f1191841821c63f7ef6af7` |
| `graviola` | path `graviola/` (0.4.5) | workspace path dependency |
| Wycheproof vectors | C2SP/wycheproof commit `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9` | 12 files read from the `thirdparty/wycheproof` submodule (`testvectors_v1/`), same commit |
| Verified Garbage proofs/TCB (read-only review) | upstream tag `v/0.1.1` | `.work/tmp/vg-repo/verified-garbage-v-0.1.1` (scratch) |

The complete graph is pinned by `vg-qual/Cargo.lock`; the hashes above are its
checksums for the provider crates and rustls.

### Host and toolchain

- Host: `Linux 7.3.9-0-stable x86_64`, 32 logical CPUs, AMD Ryzen 9 9950X
  16-Core Processor. Flags include `aes pclmulqdq avx avx2 avx512f avx512vl
  vaes vpclmulqdq sha_ni adx bmi1 bmi2`.
- `rustc 1.102.0-nightly (5b7b37aef 2026-11-08)`, `cargo 1.102.0-nightly
  (c07ac2c4d 2026-11-06)`. Both VG crates declare `rust-version = "1.95"` and
  edition 2024.
- Host was busy throughout benchmarks: `loadavg_start=18.50/30.02/28.56`
  (full run) and `20.14/30.17/28.61` (reduced-feature run); later load1 rose
  above 80 during final checks. Every benchmark is therefore labelled
  `busy_host=true`, as required by the load1 > 8 rule.

### Changed / added paths

- `Cargo.toml` (root): `exclude = ["vg-qual"]`.
- `vg-qual/` (new workspace-excluded qualification crate, ~3,485 lines before
  the small SHA-2 KAT addition):
  - `Cargo.toml`, `Cargo.lock`
  - `src/lib.rs` (configs, handshake/data-exchange driver, `PING` = 33 bytes)
  - `src/grav_provider/*.rs` (in-repo rustls-0.24 shim for Graviola; X25519/P-256/P-384 only)
  - `src/bin/{vg,graviola}_{client,server}.rs`, `src/bin/bench.rs`
  - `tests/wycheproof.rs`, `tests/tls_matrix.rs`
  - `certs/{ecdsa-p256,ecdsa-p384,ed25519,rsa-2048}/{ca.cert,end.fullchain,end.key}`
- `docs/verified-garbage.md` (this record).

`graviola/`, `rustls-graviola/`, and `graviola-bench/` were not modified.
`rustls-graviola` 0.4.0 on crates.io targets rustls 0.23, so the Graviola
rustls-0.24 provider shim lives inside writable `vg-qual/`; this avoids touching
the repository's provider crate. The shim deliberately offers only X25519,
P-256 and P-384 key exchange (no ML-KEM/hybrid groups) and the overlapping
signature/verification primitives.

## 2. Dependency closure and build

### Normal dependency trees

Commands (exit 0 each):

```sh
CARGO_TARGET_DIR=.work/tmp/target-vg-qual cargo tree --edges normal \
  --manifest-path vg-qual/Cargo.toml --no-default-features --features vg
CARGO_TARGET_DIR=.work/tmp/target-vg-qual cargo tree --edges normal \
  --manifest-path vg-qual/Cargo.toml --no-default-features --features graviola
```

VG closure (saved in `.work/tmp/tree-vg.log`):

```text
vg-qual v0.1.0
├── getrandom v0.4.4
│   ├── cfg-if v1.0.5
│   ├── libc v0.2.192
│   └── rand_core v0.10.1
├── rustls v0.24.0-dev.3
│   ├── rustls-pki-types v1.16.0
│   │   └── zeroize v1.9.2
│   ├── rustls-webpki v0.104.0-alpha.8
│   │   ├── rustls-pki-types v1.16.0 (*)
│   │   └── untrusted v0.9.0
│   ├── subtle v2.6.1
│   └── zeroize v1.9.2
├── rustls-pki-types v1.16.0 (*)
├── rustls-verified-garbage v0.1.1
│   ├── asn1 v0.25.1
│   │   ├── asn1_derive v0.25.1 (proc-macro)
│   │   │   ├── proc-macro2 v1.0.107
│   │   │   │   └── unicode-ident v1.0.27
│   │   │   ├── quote v1.0.47
│   │   │   └── syn v3.0.10
│   │   └── itoa v1.0.19
│   ├── getrandom v0.4.4 (*)
│   ├── rustls v0.24.0-dev.3 (*)
│   ├── rustls-pki-types v1.16.0 (*)
│   ├── verified-garbage v0.1.1
│   │   ├── getrandom v0.4.4 (*)
│   │   ├── verified-garbage-asm-x86_64 v0.1.1
│   │   │   └── verified-garbage-cpu v0.1.1
│   │   └── verified-garbage-cpu v0.1.1
│   └── zeroize v1.9.2
└── verified-garbage v0.1.1 (*)
```

Graviola closure (saved in `.work/tmp/tree-grav.log`):

```text
vg-qual v0.1.0
├── getrandom v0.4.4
│   ├── cfg-if v1.0.5
│   ├── libc v0.2.192
│   └── rand_core v0.10.1
├── graviola v0.4.5 (path)
│   ├── cfg-if v1.0.5
│   └── getrandom v0.4.4 (*)
├── rustls v0.24.0-dev.3
│   ├── rustls-pki-types v1.16.0
│   │   └── zeroize v1.9.2
│   ├── rustls-webpki v0.104.0-alpha.8
│   │   ├── rustls-pki-types v1.16.0 (*)
│   │   └── untrusted v0.9.0
│   ├── subtle v2.6.1
│   └── zeroize v1.9.2
└── rustls-pki-types v1.16.0 (*)
```

Dev-only dependencies for the harness (not in provider release binaries):
`hex 0.4.3`, `serde 1.0.230`, `serde_core 1.0.230`, `serde_derive 1.0.230`,
`serde_json 1.0.157`, `itoa 1.0.19`, `memchr 2.8.4`, `zmij 1.0.23`.

### Build requirements (assembler / C compiler / build scripts / Lean)

Searched the resolved normal closures for `build.rs` and manifest `build =`
entries. Findings:

- `verified-garbage` 0.1.1, `rustls-verified-garbage` 0.1.1,
  `verified-garbage-asm-x86_64` 0.1.1, `verified-garbage-cpu` 0.1.1, `rustls`
  0.24.0-dev.3, `rustls-webpki`, `asn1`, `zeroize`, etc. have **no** build
  script (`verified-garbage` and `rustls-verified-garbage` Cargo manifests say
  `build = false`; `verified-garbage-asm-x86_64` likewise).
- Build scripts that are present are transitive and do not invoke a C compiler
  for this target: `getrandom 0.4.4/build.rs` (11 lines; `CARGO_CFG_SANITIZE`
  detection only), `libc 0.2.192/build.rs` (probes `rustc`/OS cfg),
  `proc-macro2 1.0.107/build.rs` and `quote 1.0.47/build.rs` (probe `rustc`
  version/cfg). No `cc`, `gcc`, `clang`, or `cargo:rustc-link` C build step
  exists in the VG closure.
- No separate assembler step: `verified-garbage-asm-x86_64` contains
  `naked_asm!` generated from Lean-emitted machine code and is assembled by
  rustc/LLVM's integrated assembler while compiling the crate. Its header says
  `// @generated by lean/Emit.lean. DO NOT EDIT.` and describes every function
  as the direct rendering of a proven `Artifact` (`src/lib.rs:1-5`). The crate
  is `#![no_std]`, edition 2024, rust-version 1.95.
- Lean is **not** required to build the published crates: the generated asm
  crates are checked in and published. Lean is only required to re-check the
  upstream proofs/emit step (see section 5).
- The static musl binaries were linked with the host's cargo configuration
  (`linker = "clang"`, mold via `-Clink-arg=-B/usr/local/libexec/mold` in
  `~/.cargo/config.toml`); this is a host linker choice, not a VG requirement.

### Licenses, unsafe code, and assembly footprint

All normal-closure licenses are permissive; no copyleft crate is in the normal
build graph:

- VG / RVG / asm / cpu: `Apache-2.0 OR BSD-3-Clause`
- `graviola` (path): `Apache-2.0 OR ISC OR MIT-0`
- `rustls`: `Apache-2.0 OR ISC OR MIT`; `rustls-webpki`, `untrusted`: `ISC`;
  `subtle`: `BSD-3-Clause`; `asn1`, `asn1_derive`: `BSD-3-Clause`
- `getrandom`, `cfg-if`, `libc`, `rand_core`, `rustls-pki-types`,
  `zeroize`, `proc-macro2`, `quote`, `syn`, `itoa`: MIT or Apache-2.0
  (zeroize: Apache-2.0 OR MIT); `unicode-ident`: (MIT OR Apache-2.0) AND
  Unicode-3.0; dev-only `memchr`: Unlicense OR MIT; `zmij`: MIT.

Footprint measured directly in the registry sources:

| Component | Files | Lines | Unsafe / asm footprint |
| --- | ---: | ---: | --- |
| `verified-garbage` 0.1.1 `src/` | 185 `.rs` | 28,651 | 347 occurrences of `unsafe`: 5 `unsafe fn`, 340 `unsafe { ... }` blocks (Rust wrappers calling verified asm, buffer layout, some glue) |
| `rustls-verified-garbage` 0.1.1 `src/` (includes inline tests) | 13 `.rs` | 3,569 | 1 `unsafe` occurrence: `src/aead.rs:81` `out.set_len(start + len)` with a local `SAFETY` comment after `encrypt_uninit`; rest safe Rust |
| `verified-garbage-asm-x86_64` 0.1.1 `src/` | 1,474 `.rs` | 539,716 | 2,011 `#[unsafe(naked)]` + 2,011 `naked_asm!`; 2,461 `unsafe extern`; 404 `unsafe fn`; 703 `unsafe { ... }` blocks; 420 `_auto` dispatchers; 1,077 files under `internal/`; generated assembly |

The `rustls-verified-garbage` unsafe site was manually inspected: it reserves
capacity, calls `key.encrypt_uninit` into the spare capacity, returns early on
error before `set_len`, and only sets the length after successful
initialization. The 340 `unsafe` blocks in `verified-garbage` itself were
counted, not individually audited.

### Minimal static `x86_64-unknown-linux-musl` TLS client/server

Clean release builds, fresh target directories, `kache` disabled
(`CARGO_BUILD_RUSTC_WRAPPER=`), exit code 0 in both cases:

```sh
CARGO_BUILD_RUSTC_WRAPPER= CARGO_TARGET_DIR=.work/tmp/musl-vg \
  cargo build --release --target x86_64-unknown-linux-musl \
  --manifest-path vg-qual/Cargo.toml --no-default-features --features vg --bins

CARGO_BUILD_RUSTC_WRAPPER= CARGO_TARGET_DIR=.work/tmp/musl-graviola \
  cargo build --release --target x86_64-unknown-linux-musl \
  --manifest-path vg-qual/Cargo.toml --no-default-features --features graviola --bins
```

Clean build time (wall, `/usr/bin/time`; host busy): VG **16.78 s** (cargo
reported 16.72 s, maxrss 523,944 KiB); Graviola **16.62 s** (cargo reported
16.58 s, maxrss 524,728 KiB).

Stripped sizes and static-PIE checks (`strip` copies under `.work/tmp/stripped`):

| Binary | Unstripped bytes | Stripped bytes | `file` | `readelf -l` INTERP | `readelf -d` NEEDED |
| --- | ---: | ---: | --- | ---: | ---: |
| `vg-client` | 6,187,928 | 5,474,992 | `ELF 64-bit LSB pie executable, x86-64, ... static-pie linked, stripped` | 0 | 0 |
| `vg-server` | 6,001,640 | 5,329,072 | same | 0 | 0 |
| `graviola-client` | 3,737,976 | 3,207,568 | same | 0 | 0 |
| `graviola-server` | 3,551,768 | 3,061,360 | same | 0 | 0 |

For all four, `readelf -l` has no `INTERP` segment and `readelf -d` has no
`NEEDED` entry; the small dynamic section contains only static-PIE
self-relocation entries (`FLAGS`, `FLAGS_1`, `RELA`, `RELASZ`, `RELACOUNT`,
`SYMTAB`, `STRTAB`, `INIT_ARRAY`, `FINI_ARRAY`, `INIT`, `FINI`, `NULL`). Thus
the static-PIE output is self-contained with no ELF interpreter and no dynamic
library dependencies.

The stripped static binaries were also smoke-tested cross-provider in both
directions over loopback with ECDSA P-256, TLS 1.3 and TLS 1.2 (background
server prints `PORT=`, client connects to that port; logs
`.work/tmp/static-*.log`); all four client/server pairs exited 0:

```text
vg-client -> graviola-server tls13: CLIENT_OK version=TLSv1_3 cipher=TLS13_AES_128_GCM_SHA256 bytes=33
graviola-client -> vg-server tls13: CLIENT_OK version=TLSv1_3 cipher=TLS13_AES_128_GCM_SHA256 bytes=33
vg-client -> graviola-server tls12: CLIENT_OK version=TLSv1_2 cipher=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 bytes=33
graviola-client -> vg-server tls12: CLIENT_OK version=TLSv1_2 cipher=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 bytes=33
```

The VG binaries are about 1.7× larger (stripped) than the corresponding
Graviola binaries; no attempt was made to minimize binary size beyond default
release + `strip`.

## 3. Benchmark comparison against Graviola

Harness: `vg-qual/src/bin/bench.rs` (same workspace-excluded crate; no change
to `graviola-bench/`). It warms up, alternates provider order each round
(`vg,grav` then `grav,vg`), records `/proc/loadavg` per round, takes medians,
and marks `busy_host=true` when load1 > 8. Before timing it cross-checks
correctness between providers: ECDH shared secrets match; ECDSA/RSA signatures
cross-verify in both directions; Ed25519 signatures are identical. The RSA
key is loaded from `vg-qual/certs/rsa-2048/end.key`.

Build (exit 0, 16.98 s):

```sh
CARGO_TARGET_DIR=.work/tmp/target-vg-qual cargo build --release \
  --manifest-path vg-qual/Cargo.toml \
  --no-default-features --features vg,graviola,vg-cpu-env --bin vg-qual-bench
```

### Full-CPU-feature run (busy host)

```sh
VG_QUAL_BENCH_ROUNDS=5 .work/tmp/target-vg-qual/release/vg-qual-bench \
  > .work/tmp/bench-full.log
```

Exit 0. `BENCH_CONFIG ... loadavg_start=18.50/30.02/28.56`;
`BENCH_HOST load1=18.50 load5=30.02 load15=28.56 max_load1=18.50 busy_host=true`.
Ratio = VG time / Graviola time; `< 1` means VG is faster. Throughput is MiB/s
for byte benches, ops/s for the others.

| Benchmark | VG | Graviola | VG/Grav ratio |
| --- | ---: | ---: | ---: |
| sha256/64KiB | 1691.1 MiB/s | 1648.0 MiB/s | 0.974 |
| sha384/64KiB | 909.7 MiB/s | 575.2 MiB/s | 0.632 |
| hmac-sha256/8KiB | 1554.4 MiB/s | 1560.5 MiB/s | 1.004 |
| hmac-sha384/8KiB | 849.9 MiB/s | 552.3 MiB/s | 0.650 |
| aes128-gcm-seal/8KiB | 19882.9 MiB/s | 13447.7 MiB/s | 0.676 |
| aes256-gcm-seal/8KiB | 16217.0 MiB/s | 10297.3 MiB/s | 0.635 |
| chacha20poly1305-seal/8KiB | 3670.3 MiB/s | 1171.1 MiB/s | 0.319 |
| x25519-ecdh | 74696 ops/s | 53800 ops/s | 0.720 |
| p256-ecdh | 39320 ops/s | 27650 ops/s | 0.703 |
| p384-ecdh | 22664 ops/s | 9327 ops/s | 0.412 |
| p256-ecdsa-verify | 39079 ops/s | 24149 ops/s | 0.618 |
| p256-ecdsa-sign | 127902 ops/s | 86445 ops/s | 0.676 |
| p384-ecdsa-verify | 22324 ops/s | 4718 ops/s | 0.211 |
| p384-ecdsa-sign | 76398 ops/s | 8175 ops/s | 0.107 |
| ed25519-verify | 56834 ops/s | 38399 ops/s | 0.676 |
| ed25519-sign | 247142 ops/s | 151760 ops/s | 0.614 |
| rsa2048-pkcs1-sha256-verify | 144514 ops/s | 64798 ops/s | 0.448 |
| rsa2048-pss-sha256-verify | 133129 ops/s | 61844 ops/s | 0.465 |
| rsa2048-pkcs1-sha256-sign | 4285 ops/s | 1981 ops/s | 0.462 |

Caveat: these absolute numbers are noisy because the host was heavily loaded
(`busy_host=true`); the load also explains some Graviola numbers moving
between runs. Ratios are order-of-magnitude/indicative and must be re-measured
on an idle host before a performance decision.

### Reduced-CPU-feature run

VG has a supported feature lever via the `cpu-features-env` cargo feature:
`VG_CPU_FEATURES` is parsed in `verified-garbage-cpu/src/detect.rs:16-29` and
names from `NAMES` (`detect.rs:59`); it can only remove detected features, not
those enabled by the compilation target, and panics on unknown or unavailable
names (`detect.rs:282-299`). The harness was built with `vg-cpu-env`, which
forwards to `verified-garbage/cpu-features-env`.

Graviola has **no equivalent supported lever**. `graviola/src/low/x86_64/cpu.rs:236-246`
unconditionally requires `aes`, `pclmulqdq`, `bmi1`, `avx` and `avx2`, and
`adx` unless the compile-time `VALGRIND_BUG_494162` env var is set; it does not
allow disabling AVX2/AES/PCLMULQDQ at runtime. Therefore a reduced-CPU-feature
comparison for Graviola is impossible in this workspace; the reduced run below
restricts **VG only**, while Graviola still runs its full-feature path. This
asymmetry is recorded as an impossibility rather than a like-for-like result.

```sh
VG_CPU_FEATURES=ssse3,aes,pclmulqdq VG_QUAL_BENCH_ROUNDS=3 \
  .work/tmp/target-vg-qual/release/vg-qual-bench > .work/tmp/bench-reduced.log
```

Exit 0. `BENCH_CONFIG ... vg_cpu_features_env=Some("ssse3,aes,pclmulqdq")
vg_cpu_env_feature=true ... loadavg_start=20.14/30.17/28.61`;
`BENCH_HOST ... busy_host=true`.

| Benchmark | VG (restricted) | Graviola (unrestricted) | VG/Grav ratio |
| --- | ---: | ---: | ---: |
| sha256/64KiB | 433.9 MiB/s | 2079.7 MiB/s | 4.793 |
| sha384/64KiB | 775.0 MiB/s | 705.7 MiB/s | 0.911 |
| hmac-sha256/8KiB | 437.2 MiB/s | 1922.9 MiB/s | 4.398 |
| hmac-sha384/8KiB | 710.9 MiB/s | 653.5 MiB/s | 0.919 |
| aes128-gcm-seal/8KiB | 3585.5 MiB/s | 14107.9 MiB/s | 3.935 |
| aes256-gcm-seal/8KiB | 3076.7 MiB/s | 11570.8 MiB/s | 3.761 |
| chacha20poly1305-seal/8KiB | 994.2 MiB/s | 1239.1 MiB/s | 1.246 |
| x25519-ecdh | 43546 ops/s | 53244 ops/s | 1.223 |
| p256-ecdh | 21732 ops/s | 28080 ops/s | 1.292 |
| p384-ecdh | 7285 ops/s | 8712 ops/s | 1.196 |
| p256-ecdsa-verify | 22343 ops/s | 23234 ops/s | 1.040 |
| p256-ecdsa-sign | 72334 ops/s | 83114 ops/s | 1.149 |
| p384-ecdsa-verify | 6291 ops/s | 4279 ops/s | 0.680 |
| p384-ecdsa-sign | 27120 ops/s | 6386 ops/s | 0.235 |
| ed25519-verify | 35624 ops/s | 36870 ops/s | 1.035 |
| ed25519-sign | 127129 ops/s | 156158 ops/s | 1.228 |
| rsa2048-pkcs1-sha256-verify | 39395 ops/s | 66373 ops/s | 1.685 |
| rsa2048-pss-sha256-verify | 37509 ops/s | 63531 ops/s | 1.694 |
| rsa2048-pkcs1-sha256-sign | 1051 ops/s | 2067 ops/s | 1.966 |

Observation: VG's advantage on SHA-256, HMAC-SHA-256 and AES-GCM in the full
run depends strongly on the removed fast paths (SHA-NI/AVX-512/SHA-extension
and VAES/AVX-512 paths); with VG restricted to `ssse3,aes,pclmulqdq`, those
operations become several times slower than Graviola. P-384 ECDSA remains
faster in VG even restricted, and P-384 ECDH/ECDSA differences are partly
obscured by host noise and by Graviola's own implementation choices.

## 4. Conformance

### Wycheproof vectors through VG

Vectors are pinned from C2SP/wycheproof commit
`d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9` (12 JSON files in
`thirdparty/wycheproof/testvectors_v1/`). The harness also includes a direct FIPS 180-4
KAT for SHA-256 and SHA-384 (empty and `abc` inputs), because the selected
Wycheproof files do not include standalone SHA-2 digest vectors; SHA-2 is also
exercised inside the HMAC, ECDSA and RSA vectors.

Command (exit 0, log `.work/tmp/wycheproof-final.log`):

```sh
CARGO_TARGET_DIR=.work/tmp/target-vg-qual cargo test \
  --manifest-path vg-qual/Cargo.toml \
  --no-default-features --features vg,graviola --test wycheproof -- --nocapture
```

Result: `test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0
filtered out; finished in 0.18s`.

| Primitive / vector file | Pass | Acceptable accepted | Acceptable rejected | Fail |
| --- | ---: | ---: | ---: | ---: |
| `aes_gcm_test.json` (AES-128/256-GCM) | 316 | — | — | 0 |
| `chacha20_poly1305_test.json` | 316 | — | — | 0 |
| `hmac_sha256_test.json` | 174 | — | — | 0 |
| `hmac_sha384_test.json` | 174 | — | — | 0 |
| `ecdsa_secp256r1_sha256_test.json` | 484 | — | — | 0 |
| `ecdsa_secp384r1_sha384_test.json` | 504 | — | — | 0 |
| `ed25519_test.json` | 210 | 29 | 0 | 0 |
| `x25519_test.json` | 518 | 223 | 31 | 0 |
| `ecdh_secp256r1_test.json` | 612 | 0 | 230 | 0 |
| `ecdh_secp384r1_test.json` | 1047 | 0 | 230 | 0 |
| `rsa_signature_2048_sha256_test.json` (PKCS#1 v1.5) | 259 | — | — | 0 |
| `rsa_pss_2048_sha256_mgf1_32_test.json` (PSS) | 108 | — | — | 0 |
| `sha2_fips_kat` (SHA-256/SHA-384 KAT) | 4 assertions | — | — | 0 |

(For the X25519/ECDH/Ed25519 vectors, "acceptable" results are allowed to go
either way; the counts show how VG behaved. All non-acceptable invalid vectors
were rejected, and all valid vectors passed.)

API-boundary finding from the harness work (important for callers): for ECDH,
Wycheproof private scalars include leading zero bytes (215 P-256 vectors are
33-byte encodings; 720 P-384 vectors are 49-byte encodings), so the harness
strips leading zero bytes before passing the fixed-width scalar. More
importantly, VG's `ec::PublicKey::from_bytes` accepts any on-curve uncompressed
point of the right length and performs **no DER/SPKI/AlgorithmIdentifier
validation**. Invalid Wycheproof vectors with wrong curve OID/parameters
(e.g. tcIds 352, 353, 358, 359, 361, 363) would therefore be accepted at the
raw VG API boundary if passed as a decoded point. The harness's strict SPKI
parser enforces `id-ecPublicKey` and the exact P-256/P-384 OID before calling
VG; a rustls integration must continue to rely on webpki/provider SPKI parsing
for encoding-level validation. The Rust provider does parse/verify its SPKI
inputs via `asn1`/pki-types, but this boundary is unproven Rust and must stay
in review scope.

### Cross-provider TLS 1.3 / TLS 1.2 matrix

Command (exit 0, log `.work/tmp/tlsmatrix-final.log`):

```sh
CARGO_TARGET_DIR=.work/tmp/target-vg-qual cargo test \
  --manifest-path vg-qual/Cargo.toml \
  --no-default-features --features vg,graviola --test tls_matrix -- --nocapture
```

Result: `TLS_MATRIX rows=32`, `test result: ok. 1 passed; 0 failed; ... finished
in 0.21s`. Matrix = 4 provider pairings (`vg->vg`, `vg->graviola`,
`graviola->vg`, `graviola->graviola`) × 2 TLS versions (`tls13`, `tls12`) × 4
certificate/key types (`ecdsa-p256`, `ecdsa-p384`, `ed25519`, `rsa-2048`).
Each pairing completes the handshake and transfers a 33-byte `PING` from client
to server and echoes it back; assertions verify version, matching negotiated
cipher suite, 33 bytes sent and 33 bytes received. Representative output:

```text
TLS_MATRIX vg-client -> graviola-server tls13 ecdsa-p256 version=TLSv1_3 cipher=TLS13_AES_128_GCM_SHA256 bytes=33
TLS_MATRIX graviola-client -> vg-server tls13 ecdsa-p256 version=TLSv1_3 cipher=TLS13_AES_128_GCM_SHA256 bytes=33
TLS_MATRIX vg-client -> graviola-server tls12 rsa-2048 version=TLSv1_2 cipher=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 bytes=33
TLS_MATRIX graviola-client -> vg-server tls12 rsa-2048 version=TLSv1_2 cipher=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 bytes=33
```

Both same-rustls (0.24.0-dev.3) directions and both version pairs pass with
data exchange. This matrix exercises the default suite/group preference, not
every supported cipher suite or key-exchange group; the Graviola shim does not
offer ML-KEM/hybrid groups, so those VG default groups are outside this
cross-provider matrix.

## 5. Proof coverage, TCB, offline reproducibility, side channels

Read-only review of upstream tag `v/0.1.1` (no Lean installation and no
modification of upstream sources).

### What is proven and what the TCB is

- Upstream explicitly scopes verification to the primitives, not the Rust
  around them: `lean/README.md:8` ("this directory verifies the primitives,
  not the Rust around them"). The public APIs are Rust that composes verified
  primitives and is tested, not proven (`README.md:2913-2915`,
  `README.md:2972-2990`); the crate describes itself as experimental and
  "implemented entirely by LLMs" (`README.md:8`, `Cargo.toml:29`).
- The Lean definition of verified is `TCB/Artifact.lean:156-159`: total
  correctness and memory safety (termination, no faults, memory regions,
  postcondition and calling-convention obligations), constant time (equal
  leakage traces for equal public data), and non-vacuity of the precondition.
  `Verified` also carries `abiPreserved` (`Artifact.lean:69`), `NoResidue`
  (`Artifact.lean:75`) and `PublicOut.Of` (`Artifact.lean:189`) checks for the
  generated artifacts.
- The trusted base, per `lean/README.md:170-188`, is: `TCB/` (ISA models,
  calling conventions, printers/encoders, renderer and emitter), each
  artifact's `Spec/` contract/algorithm spec/signature/doc, `Emit.lean`,
  CPU-feature detection (`crates/verified-garbage-cpu/src/detect.rs`), the Lean
  kernel, and rustc/LLVM for text/assembled parts. `Impl/` and `Proof/` are
  checked by Lean and need not be read (`lean/README.md:188`); `TCB` totals
  20,228 Lean lines in `lean/VerifiedGarbage/TCB/`.
- The emitter runs additional machine-checked audits:
  - `#assert_standard_axioms` rejects `sorry`, `native_decide`/`bv_decide`,
    and any non-standard axiom (`TCB/Axioms.lean:9-13, 29-37`);
  - `#assert_no_compiler_overrides` rejects `implemented_by`/`extern`/`export`,
    `init`, `csimp` or unrecorded modules in code the emitter runs
    (`TCB/Audit.lean:12-28, 82`);
  - `#assert_spec_origin` and `#assert_spec_apis` ensure emitted APIs/contracts
    come from `Spec/` (`TCB/Audit.lean:29-50, 102, 157`);
  - `TCB/AuditBase.lean` and root `VerifiedGarbageAuditBase.lean` record the
    non-standard Lean/Mathlib axioms that are explicitly allowed; the README
    lists CI checks including `audit_negative.py`, `check_mcdt.py`,
    `check_secret_residue.py`, and `rust_lint.py` (`ci/README.md:8-35`).
- The per-target x86-64 model (`TCB/X86_64/Isa.lean`) covers the instruction
  subset, memory regions/stack frames, flags, vector register widths, masked
  moves, MXCSR handling and ABI; user review is still required for contracts
  and documentation by design (`lean/README.md:170-188`,
  `TCB/Artifact.lean:44-49`).

### Side-channel assumptions (not proven)

- Constant time in the proofs means the **sequence of instructions and memory
  addresses** does not depend on secrets; that individual instructions take
  data-independent time is an unproven CPU assumption recorded in each ISA
  model (`README.md:2889-2898`; `TCB/X86_64/Isa.lean:33-72`).
- x86-64 assumption caveats (`TCB/X86_64/Isa.lean:54-72`):
  - Intel's only cited vendor guidance covers Intel Core and Atom processors,
    not AMD, VIA or Zhaoxin. The benchmark host is an **AMD Ryzen 9 9950X**,
    which is outside that vendor statement.
  - On Intel Core from Ice Lake and Atom from Gracemont, the DOITM bit
    (`IA32_UARCH_MISC_CTL[0]`, MSR `1B01H`) resets to 0 and only privileged
    software can set it; user code runs with DOITM clear unless the OS sets it.
  - Intel's DOIT list does not list `VSHA512RNDS2`, `VSHA512MSG1` or
    `VSHA512MSG2`, which `vg_sha512_compress_shani` uses for SHA-512; assuming
    those have secret-independent timing has no vendor statement.
  - MXCSR-configuration-dependent timing (MCDT) affects multiplies on some
    Intel CPUs unless MXCSR is set to `0x1FBF`; the model requires generated
    code to establish that via the prologue/epilogue or `vg_mcdt_enter`
    (`TCB/X86_64/Isa.lean:176-190`) and CI has `ci/check_mcdt.py`, but this
    audit was not re-run offline here.
- AArch64 proofs assume `PSTATE.DIT=1` (set by the crate where `FEAT_DIT` is
  available; without `FEAT_DIT` Arm makes no timing statement) (`README.md:2920-2934`);
  PPC64LE multiply assumptions cover only surveyed POWER8/POWER9
  (`README.md:2936-2942`). Both are deferred gates for this lane.
- Speculative execution is explicitly not modelled or mitigated: Spectre-class
  transient execution (v1/v1.1/v2/v4/RSB variants) is outside the proofs
  (`README.md:2960-2970`). No claim of resistance should be made.
- Some non-TLS-path algorithms have declared leaks (e.g. scrypt; ML-KEM/ML-DSA
  key generation/signing leak values derived by SHAKE) (`README.md:2943-2958`).
  Overlap contracts inspected here generally declare only public data or a
  public/key-dependent leak value: ECDH `exchangeContract` declares the peer
  public key bytes and says timing may depend on the peer public key, not the
  private key (`Spec/Ecdh/Generic.lean:45-63`); ECDSA verify declares all
  public inputs (`Spec/Ecdsa/Verify/Generic.lean:58-66`); ECDSA sign declares
  only the candidate-try count and hash table (`Spec/Ecdsa/Rfc6979/Table.lean:88-115`,
  noting scratch contents may hold secrets and must be destroyed); RSA sign
  declares `n`/`e` (public) (`Spec/Rsa/Contract.lean:126-130`,
  `Spec/RsaPss/MdTable.lean:137-141`). `vg-qual` did not exhaustively audit
  every contract's leak clause.

### Unverified code in the integration

- `verified-garbage` public Rust APIs: 28,651 lines with 340 `unsafe` blocks.
  Upstream explicitly calls out Rust responsibilities for AES-GCM SP 800-38D
  length limits/streaming order and HMAC key-longer-than-block prehashing
  (`README.md:2972-2990`). These are tested against vectors and our harness,
  not formally verified.
- `rustls-verified-garbage`: 3,569 lines of unverified Rust/ASN.1 code for key
  parsing, certificate/public-key handling, TLS record glue, ticketer, QUIC and
  provider traits; one `unsafe` block (`src/aead.rs:81`). It is outside the
  Lean proofs.
- CPU feature detection (`verified-garbage-cpu/src/detect.rs`) is trusted and
  not Lean-verified (`lean/README.md:179`); the `VG_CPU_FEATURES` test lever
  changes which verified implementation is selected, not the proof.
- `rustls`, `rustls-webpki`, `untrusted`, `subtle` and the harness shim remain
  part of the normal application TCB; this qualification did not formally
  verify them.

### Can proof checking be reproduced offline?

Not attempted here: `lean`/`lake` are not installed on the host (`command -v
lean`, `command -v lake` both empty), and the instruction was to report method
only. The upstream method is reproducible from pinned sources once the Lean
toolchain and dependencies are materialized:

1. Toolchain/deps are pinned: `lean/lean-toolchain` is
   `leanprover/lean4:v4.36.0`; `lean/lakefile.toml:76-79` requires Mathlib at
   `v4.36.0` (manifest `lean/lake-manifest.json` pins Mathlib rev
   `fc4f59e577feb1a4956671bc04ac18aaaf8cd842` plus every transitive git dep).
   Fetching the toolchain, Mathlib and transitive repos needs network once;
   after that `lake` can work offline. `lake exe cache get` downloads prebuilt
   Mathlib (`lean/README.md:229-232`). CI cache restoration is
   `python3 ci/fetch_lean_cache.py | zstd -dc | python3 ci/lean_cache.py unpack
   lean` (plus `--empty-private`/`--logs` variants), with digest checks and a
   pinned `leantar` (`lean/README.md:388-475`; `ci/README.md:43-46`).
2. Offline proof check: `cd lean && lake build --log-level=warning` — checks
   every proof, runs the axiom audit and golden tests (`lean/README.md:229-232`;
   `lakefile.toml` default targets include `AuditBase`, native TCB/Spec
   libraries, scrub checks and tests). Then `lake env lean --run Emit.lean
   --check` verifies the checked-in `crates/` match what Lean generates; CI
   enforces this equality (`lean/README.md:120, 232`). For one registration
   file, `lake env lean --run EmitOne.lean [--check] <Module>`.
3. Offline caveat: the CI cache is a trust shortcut (its digest is checked, but
   a full independent check should rebuild rather than trust cached `.olean`s);
   the emitter needs `vm.max_map_count` raised on Linux and compiled native
   libraries (C compiler toolchain for Lean's native targets), and
   `lake build` is expected to take substantial time/Mathlib cache space. This
   qualification lane did **not** execute any of these Lean checks, so
   independent proof re-verification remains open.

## 6. Pending gates (deferred fleet-wide)

Not run in this lane; they are deferred fleet-wide gates, not failures:

- Linux `aarch64-unknown-linux-musl` build, static-PIE checks, conformance,
  cross-provider TLS matrix and benchmarks (AArch64 proof also has the
  `PSTATE.DIT` assumption in section 5).
- macOS `aarch64` build/qualification (target toolchain and test environment
  not exercised here).

The host has `aarch64-unknown-linux-musl` and `aarch64-apple-darwin` targets
installed for rustup, but no arm64 execution of these binaries or tests was
performed. Linux x86-64 musl is the only static target qualified here.

## 7. Unverified cases, blockers, and residual risks

No stop-condition blocker was found. Residual risks and explicitly unverified
cases:

- **Benchmarks on a busy host**: full run load1 18.50 and reduced run load1
  20.14 (`busy_host=true`); no quiet-host rerun was possible. Ratios and
  absolute numbers need confirmation on an idle host.
- **Reduced-feature comparison is asymmetric**: Graviola cannot disable
  AVX2/AES/PCLMULQDQ via a supported runtime lever (and refuses to run without
  them), so reduced-CPU comparison is impossible for Graviola; the reduced run
  only restricts VG.
- **No independent Lean proof check** was run (Lean not installed, method
  reported above); TCB review is read-only source inspection.
- **Unverified Rust glue**: provider crate, ASN.1/key parsing, certificate
  verification, ticketer and `vg` public API wrappers; `rustls-verified-garbage`
  upstream `cargo test` suite and rustls API suite were not run by this lane
  (our own Wycheproof/KAT and TLS matrix were run instead).
- **Primitive coverage is not exhaustive**: Wycheproof selection covers 12
  files for the overlapping primitives; no standalone P-521, ML-DSA, ML-KEM,
  RSA-4096/8192, PSS-SHA384/512 or SHA-512 standalone Wycheproof files were
  run. RSA signing was cross-checked against Graviola in the bench harness, not
  by Wycheproof signing vectors.
- **TLS matrix is not exhaustive**: default suite/group preference, 4 cert
  types, both TLS 1.2/1.3 and both directions; no all-cipher-suite matrix, no
  session tickets/resumption, no QUIC, and no ECH (VG provider has no HPKE).
  The Graviola shim omits ML-KEM/hybrid groups, so cross-provider ML-KEM was
  not tested.
- **Static-binary smoke tests** used ECDSA P-256 only (TLS 1.3/1.2, both
  directions); full 32-case matrix ran in-process against the host target.
- **Security sign-off open**: DOITM/AMD timing assumption, VSHA512* timing
  assumption, MCDT prologue check, speculative-execution non-coverage, and
  supply-chain trust in the prebuilt Lean/Mathlib cache all need explicit
  acceptance before any production adoption.
- **Platform gates deferred**: Linux arm64-musl and macOS arm64 not run.
- **Scope of harness change**: the Graviola rustls-0.24 shim is inside
  `vg-qual/` (not the production `rustls-graviola/`) and supports only the
  overlapping subset (X25519, P-256, P-384; no ML-KEM/hybrid groups).

## 10. Glue and timing review, and Node-build fit (2026-12-20)

A read-only review of verified-garbage 0.1.1 from the Cargo registry. It covered the source and the shipped machine code: 4.58 MB of x86-64 and 419,721 AArch64 words. The Lean sources were not re-checked in that review; see "Lean proof reproduction" below.

**Unsafe glue.** The crate has 340 `unsafe {}` blocks and 5 `unsafe fn`:

- About 320 call a generated `_auto` asm dispatcher.
- 3 are `slice::from_raw_parts` (`rsa/scratch.rs:45,52`, `aead/aes_gcm.rs:622`), and about 6 are `Box::from_raw` in atomic pools (`rsa/precomputed.rs`, `rsa/scratch.rs`).
- 2 are `assume_init` (`aes_gcm.rs:650,656`).
- The rest are `_mm_getcsr/_mm_setcsr` and `Dit::assume`. There are no Rust SIMD intrinsics and no transmutes.

The proofs hold only if each caller meets the asm preconditions: exact lengths and length relations, about 20 on one RSA call; non-overlapping writable buffers; valid round counts and streaming counters; a stack-depth bound of up to 5,824 bytes below the return address; and the default MXCSR. CPU feature detection (`verified-garbage-cpu/src/detect.rs`) is trusted, not proved. These sites were spot-checked and found correct: AES-GCM, the ChaCha20 counter and maximum length, the HKDF limit, RSA key loading and the X25519 zero secret. No memory-safety bug was found. The largest x86-64 frame is 3,848 B, inside one guard page.

**Defects to report upstream** (minor, none memory-unsafe):

1. `detect.rs:416-417` reports AVX512IFMA and AVX512VL without checking AVX512F. Three Ed25519-verify feature sets also omit F (`asm-x86_64/src/ed25519.rs:7,430,853`), so a VM that hides F gets SIGILL.
2. `dit.rs:14-15` says only AArch64 has a timing mode. Intel DOITM exists and is never read, set or warned about.
3. `zeroize.rs:19-23` says the verified functions leave stack residue, while the asm docs say they leave none.

**Timing.** The proofs show that the instruction and address trace does not depend on secrets. That each instruction's latency is data-independent is assumed. The code has no `div` and no gathers. Vendor gaps:

- Intel CPUs with SHA512 extensions take `VSHA512*` paths for HMAC-SHA384 and Ed25519 signing. Those instructions are not on Intel's DOIT list.
- AMD Zen, the production host's CPU, has no cited vendor basis.
- Linux AArch64 enables DIT without the barrier used on Apple targets.
- GoFetch-style prefetchers on M1/M2 are not addressed.
- Spectre is out of scope.

Unkeyed hashes run without DIT, which is acceptable for the provider's transcript hashing. The `cpu-features-env` feature that vg-qual enables for benchmarks lets `VG_CPU_FEATURES` steer dispatch, so it must stay off in production.

**Compared with Graviola:** Graviola has 338 `unsafe` blocks and the same AArch64 DIT approach, and its AES-GCM and SHA code are unverified intrinsics. VG proves more, but its unverified glue is about as large and its vendor timing gaps are of the same kind.

**Before production adoption:**

1. ~~Re-check the Lean proofs independently without the prebuilt cache, and reproduce the Lean-to-asm emission check.~~ Done; see "Lean proof reproduction" below.
2. Get owner-accepted written sign-off on each timing gap above, or force the uncovered paths off.
3. Add an executable glue check: Miri or sanitizer runs of the public APIs, and fuzzing of RSA key loading and streaming AEAD across lengths.
4. Keep `cpu-features-env` off, and report defects 1 to 3 upstream (this needs owner consent; it is not yet filed).
5. Run the Linux arm64 and macOS gates.

**Node-build fit.** Node-build main (871e0f84) still builds `deps/openssl` in. The OpenSSL-free work is on `product/x25519-engine-integration`, which still links about 392 OpenSSL symbols. The biggest groups are `EVP_` (120), `X509_` (72) and `OSSL_` (34). VG would cover only the primitive rows: hashes, HMAC/HKDF, AEADs, AES-CBC, PBKDF2, scrypt, Argon2, ECDH/ECDSA/X25519/Ed25519 and RSA sign. Most of these Graviola plus RustCrypto already cover on that branch. VG has nothing for what keeps OpenSSL linked: X.509, PEM/DER/PKCS8 key encodings, TLS context and the RNG. VG therefore does not shorten the path to an OpenSSL-free Node. The path is finishing that branch's R1/U1 steps. VG can follow later as a primitive swap behind the Graviola seam, which also points to adopting individual primitives rather than replacing the provider.

### Lean proof reproduction (2026-12-20)

Result: **reproduced.** The Lean proofs of verified-garbage 0.1.1 check on an independent toolchain with no prebuilt cache, and the emitter regenerates every shipped asm source byte for byte.

**Source.** Tag `v/0.1.1` of `https://github.com/pyca/verified-garbage` peels to commit `5e994175760f86828b6b6b503ad7bd97ba4969dc` (tree `cc26966cfdee7e6ac476149ed43979a825406b9e`, "Version 0.1.1 (#7205)"). It is the same hash as the crate's `.cargo_vcs_info.json`. It was fetched at depth 1 into `.work/tmp/vg-lean/src`, which is untrusted, and only `lake` and `lean` ran in it. The checkout stayed clean.

**Pins.**

- `lean/lean-toolchain` is `leanprover/lean4:v4.36.0`. Lean is 4.36.0 (commit 611c117b), Lake 5.0.0, and elan 4.5.0 (36ddaff58), all from GitHub releases.
- Release sha256: `lean-4.36.0-linux.tar.zst` is `2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb`, and `elan-x86_64-unknown-linux-gnu.tar.gz` is `797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4`. Both matched the GitHub release digests. The toolchain was unpacked into the elan home as the project's CI does, so elan fetched nothing.
- The dependencies are as locked in `lake-manifest.json`: mathlib4 `fc4f59e5` (tag v4.36.0), batteries, aesop, Qq, plausible, importGraph, proofwidgets, LeanSearchClient and Cli. Lake cloned them with git and every revision matched the manifest. No `lake exe cache get` and no Mathlib or Lake cache download. The only downloads were the two releases above, the dependency git clones, the Debian libc6 (below) and the Debian Packages index.
- The host is Alpine (musl) and the Lean toolchain is glibc. The toolchain's bundled glibc 2.26 is a link sysroot only, and it is too old to run its own clang (GLIBC_2.30 required). The host's /lib64 is empty. I ran every lean/lake process under `bwrap` with a read-only /lib64 holding the Debian bookworm `libc6_2.36-9+deb12u14_amd64.deb` (sha256 `ba4f88f7...b4fbedf`, taken from the bookworm Packages index) and `LD_LIBRARY_PATH=/lib64`. This glibc is an environment dependency, not part of the proof check. The first attempt with glibc 2.26 failed at the first clang call and its `.lake/build` was deleted before the real run.

**Commands and results.** Each ran inside `doas smolrunners-launcher --cgroup /sys/fs/cgroup/experimental/bench/vg-lean --memory-max 16G --`, with `taskset -c 0-15` and `nice -n 10`. Lake has no `-j` option, so 16 CPUs bounded it. The host load average was 45 to 52 throughout from other work.

| Check | Command, in `lean/` | Result | Time |
| --- | --- | --- | --- |
| Full proof build | `lake build --log-level=warning` | pass: "Build completed successfully (41110 jobs)", no warnings or errors | 2179 s (36 min 19 s) |
| Emission check | `lake env lean --run Emit.lean --check` | pass, exit 0; axiom, compiler-override, `Spec/` origin and `Api` audits passed in all four parts | 19 s |
| Regeneration | `lake env lean --run Emit.lean <new dir>` | exit 0; 5548 `src/*.rs` and 4305 `assembly/*.s` files | 7 s |
| Negative control | `--check` on a copy with `// tampered` appended to `x86_64/src/x25519.rs` | exit 1, "x25519.rs is out of date" | 6 s |

The build covered 18,138 VerifiedGarbage modules, 200 VerifiedGarbageTest modules and 1,788 Mathlib modules. The `.lake` directory is 23.2 GB. The cgroup memory peak reached the 16 GiB limit, mostly reclaimable page cache: 55,586 `memory.max` events and no OOM kill.

**Comparison with the shipped crates.** The six `.crate` files in the cargo cache match the sha256 checksums in vg-qual's `Cargo.lock`. For each crate I compared `sha256sum` of every file in the regenerated `src/` with the same file from the `.crate`. All 5548 files are identical, and the file sets are equal. The checkout's `crates/` also matches.

| Crate | `src` files | Mismatches | Digest of the sorted per-file sha256 list (first 12 hex) |
| --- | ---: | ---: | --- |
| verified-garbage-asm-aarch64 | 1021 | 0 | 3e1c3a4d0e97 |
| verified-garbage-asm-arm | 881 | 0 | d3b02a00cf82 |
| verified-garbage-asm-powerpc64le | 714 | 0 | eae9dffdb779 |
| verified-garbage-asm-riscv64 | 704 | 0 | 23822105e66d |
| verified-garbage-asm-x86 | 754 | 0 | 087db0892987 |
| verified-garbage-asm-x86_64 | 1474 | 0 | e28fda4468fa |

**Not covered.** The assembly `.s` files are not published in the crates, so they were not compared. The Rust crates outside `verified-garbage-asm-*` (`verified-garbage`, `-cpu`, `rustls-verified-garbage`) are unverified glue and were not part of this check. The check trusts what the README says is trusted: `TCB/` and each `Spec/`, `Emit.lean`, the Lean kernel and the toolchain (the same pinned release run here). Nothing here re-reviewed those. The ISA models and CPU feature detection are unchanged from section 5. This is a re-run of upstream's own check on a machine we control, not a review of the TCB. Scratch (`.work/tmp/vg-lean`, `vg-lean-tools`) is kept for reproduction.

## 8. Decision

**Experiment further.** Do not migrate Graviola's default provider yet. The
provider is technically viable on this pinned rustls: all conformance tests
and 32 cross-provider handshakes pass, static-PIE musl binaries build and work
in both directions, and VG is faster on every full-feature benchmark measured.
Before considering adoption, require: (1) quiet-host benchmark rerun; (2) an
independent offline Lean proof check (`lake build`, `Emit.lean --check`) and
security review of the TCB/side-channel assumptions above; (3) review/testing
of the unverified provider Rust glue and the single unsafe block; (4) full
rustls provider/API and ML-KEM overlap tests; and (5) the deferred Linux
arm64-musl and macOS arm64 gates.

## 9. Proof-record command log

All commands were run from
`/home/josh/repos/laputa-systems/graviola/.work/wt/vg-qual` on branch
`research/verified-garbage-qual`.

| Command / check | Exit | Decisive output / log |
| --- | ---: | --- |
| `cargo tree --edges normal ... --features vg` and `... --features graviola` | 0 | closures in `.work/tmp/tree-vg.log`, `.work/tmp/tree-grav.log` |
| `cargo build --release --target x86_64-unknown-linux-musl ... --features vg --bins` (fresh target, kache off) | 0 | 16.78 s wall; `Finished release ... in 16.72s` |
| `cargo build ... --features graviola --bins` (fresh target, kache off) | 0 | 16.62 s wall; `Finished release ... in 16.58s` |
| `file`, `readelf -l`, `readelf -d` on stripped musl binaries | 0 | all `static-pie linked`; 0 `INTERP`; 0 `NEEDED`; stripped sizes 5,474,992 / 5,329,072 / 3,207,568 / 3,061,360 bytes |
| static musl client/server cross-provider smoke loop (TLS 1.3 and 1.2, ECDSA P-256) | 0 | all four `CLIENT_OK` / `SERVER_OK`, `bytes=33`; logs `.work/tmp/static-*.log` |
| `cargo test ... --features vg,graviola --test wycheproof -- --nocapture` | 0 | `test result: ok. 13 passed; 0 failed`; vector counts above; `.work/tmp/wycheproof-final.log` |
| `cargo test ... --features vg,graviola --test tls_matrix -- --nocapture` | 0 | `TLS_MATRIX rows=32`, `test result: ok. 1 passed; 0 failed`; `.work/tmp/tlsmatrix-final.log` |
| `cargo build --release ... --features vg,graviola,vg-cpu-env --bin vg-qual-bench` | 0 | `Finished release ... in 16.98s`; release binary built |
| `VG_QUAL_BENCH_ROUNDS=5 .../vg-qual-bench > .work/tmp/bench-full.log` | 0 | 19 summaries; `BENCH_HOST ... load1=18.50 ... busy_host=true` |
| `VG_CPU_FEATURES=ssse3,aes,pclmulqdq VG_QUAL_BENCH_ROUNDS=3 .../vg-qual-bench > .work/tmp/bench-reduced.log` | 0 | 19 summaries; `BENCH_HOST ... load1=20.14 ... busy_host=true` |
| `command -v lean` / `command -v lake` | 1 (absent) | no Lean/lake installed; proof check not executed |

