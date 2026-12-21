# Verified Garbage hardening and qualification

Scope: the `verified-garbage` cargo feature of `graviola`, which runs P-384 (key generation, ECDH, ECDSA verification) and ChaCha20-Poly1305 on the verified-garbage (VG) assembly behind Graviola's own APIs. This document is for the person deciding whether that feature may become a default backend. Graviola's own code stays the production baseline; the feature is off by default, and every gate below decides what must hold before that changes.

Run all of it with `admin/vg-qualify`. Each gate below names the script that owns it.

## Gates

| Gate | Owner | What it proves |
| --- | --- | --- |
| A1 landing pads, GNU properties | `admin/vg/hardening.sh`, `admin/vg/landing-pads.sh` | VG's asm entry points are reachable only if they carry `endbr64` or `bti c`; linking VG adds no property loss. |
| A2 CPU controls | `graviola/tests/dispatch_controls.rs`, `admin/vg/dispatch-audit.sh` | One set of knobs means the same on both backends; no unsigned-off instruction is in the binary. |
| A3 feature unification | `admin/vg/features.sh` | Test-only VG forcing cannot reach a production build. |
| A4 provenance | `admin/vg/provenance.sh` | Shipped VG assembly equals the pinned Lean emission, byte for byte. |
| B1 ctgrind | `admin/vg/ctgrind.sh` | ChaCha20-Poly1305 encrypt and decrypt run with the key secret under memcheck on both backends, with only the tag-verified result declassified; a key-dependent branch is caught. |
| B2 boundary | `admin/vg/boundary.sh`, `vg-boundary/` | Every dispatcher call in the VG and Graviola test suites meets VG's safety contract. |
| B3 entry point | `admin/vg-qualify` | One script runs the above plus Wycheproof, differential, zeroization and CPU-state tests. |

`admin/vg-qualify --list` names the gates; `admin/vg-qualify GATE...` runs some. A gate that cannot run on the host exits 77 and is reported SKIP, which fails the run unless named in `VG_QUALIFY_ALLOW_SKIP`. A gate that does not apply exits 78 and is reported N/A, which neither passes nor fails the run. The test gates (Wycheproof, differential, zeroization, CPU state, dispatch controls and ctgrind) also fail when their filter matched no test, so a renamed test cannot turn a gate into a silent pass.

## A1: landing pads and GNU properties

Graviola's own assembly begins every entry point with the pad its architecture needs. VG's does not: its functions are `#[unsafe(naked)]` with `naked_asm!`, which LLVM treats as module-level assembly and so adds no `endbr64` or `bti`. VG's `_auto` dispatchers store the chosen variant in an `AtomicPtr` and call it through the pointer, so under IBT or BTI enforcement the first call through the pointer faults.

`admin/vg/hardening.sh` builds `admin/vg-consumer` as a static musl binary natively (the baseline) and with VG, with `-Zcf-protection=full` (x86-64) or `-Zbranch-protection=bti,pac-ret` (aarch64), and checks:

1. every input object this build compiled keeps its GNU property note, and linking VG adds no loss (lld `-z cet-report`, `-z bti-report`, `-z pauth-report`);
2. every Rust or asm function in Graviola, VG, the consumer or getrandom that is referenced other than by a direct call (a `<sym>` reference in an indirect branch operand, or a RELATIVE relocation addend) starts with a landing pad.

Results on stock VG 0.1.1:

| | x86-64 | aarch64 |
| --- | --- | --- |
| naked functions | 109 | 51 |
| of those with a pad | 0 | 0 |
| naked functions reached indirectly | 23 | 6 |
| audit | FAIL | FAIL |

The aarch64 run was on native linux/arm64 (a container engine on an arm64 machine, Alpine musl image). `admin/vg/landing-pads.sh` is the repair: it inserts `endbr64` or `.inst 0xd503245f` (`bti c`) as the first template line after every `naked_asm!(` in a copy of the crate, checks the count, and checks that removing the inserted lines reproduces the original bytes. The padded build passes (x86-64 109 of 109 and aarch64 51 of 51 pads, none reached indirectly without one). The negative control builds with the protection flag off and the audit must report the dropped property; it does, on both architectures.

What the gate does not show, and why:

- The final static binary carries no GNU property note on either backend. The musl libc, crt and libunwind objects and the prebuilt std lack the note, so the linker drops it. This is the baseline, not a VG effect; the gate compares inputs the build compiled. A binary that enforces CET or BTI needs a toolchain whose libc carries the property.
- Nothing here ran on a CPU that enforces IBT or BTI. The proof is static: the pads are present and every indirect target has one.
- The padded crate needs a consumer `[patch.crates-io]` entry or a fork crate. Until VG emits the pads itself, enabling the feature without it is a hardening regression against Graviola's own assembly. This is the open owner decision; `admin/vg-qualify hardening` records that stock VG fails.

## A2: CPU feature controls

| Knob | Graviola backend | VG backend | Production builds |
| --- | --- | --- | --- |
| Required floor (x86-64: aes, pclmulqdq, bmi1, adx, avx, avx2; aarch64: neon, aes, pmull, sha2) | Checked by `Entry::new_*` | Same check, same call | Enforced |
| `GRAVIOLA_CPU_DISABLE_<feature>` for a required feature | Fails with "graviola requires" | Same: the check precedes the dispatch | Ignored (read only with `debug_assertions`) |
| `GRAVIOLA_CPU_DISABLE_<feature>` for an optional feature (bmi2, avx512*, vaes, vpclmulqdq, sha) | Takes the portable path | Not read: VG detects its own features | Ignored |
| `GRAVIOLA_CPU_DISABLE_dit` (aarch64) | Graviola does not set DIT | Not read: VG sets DIT whatever the variable says | Ignored |
| `VALGRIND_BUG_494162` (compile time) | ADX not required | Same, same check | Not set |
| `VG_CPU_FEATURES` | Not read | Read only when a build enables VG's `cpu-features-env` or `env` feature; Graviola then declines VG (see A3) | Feature absent |
| `__ctgrind` feature | Marks secrets | Marks secrets | Not enabled |

ADX is in the x86-64 floor except in a build with `VALGRIND_BUG_494162` set, which drops it because valgrind does not emulate it. `dispatch_controls.rs` does not force `adx` off for that reason: its `REQUIRED` list covers the features that are required in every build.

Differences that remain, by design or for lack of a VG control:

- `admin/vg/dispatch-audit.sh` reports N/A on aarch64, where the forbidden-mnemonic list is empty, rather than a pass with nothing checked.
- Optional-feature toggles and DIT cannot steer VG in a production build. VG exposes only its test-only variable, which A3 keeps out. The practical effect is that the optional x86-64 variants VG may select (AVX-512, IFMA, VAES, SHA512) are chosen by VG's detection alone.
- `admin/vg/forbidden-instructions` lists mnemonics with no timing sign-off: VSHA512RNDS2, VSHA512MSG1, VSHA512MSG2 (x86-64; Intel's DOIT list omits them; VG uses them for SHA-384 and SHA-512). Because VG cannot be told to avoid them, the gate audits the linked binary: with the feature on and only the adopted primitives in use, none of the three is present, and a control build that also uses VG's SHA-384 contains all three (x16, x16, x40 in the run recorded below). The list is empty for aarch64.

Tests: `graviola/tests/dispatch_controls.rs` runs child processes with the knobs set and checks that the backend is VG exactly when built with the feature, that VG declines `VG_CPU_FEATURES`, that a required feature forced off stops each backend in debug and has no effect in release, and that an optional one forced off leaves P-384 ECDH and ECDSA and ChaCha20-Poly1305 working.

The test found a Graviola defect that is independent of VG: `is_cpu_supported` on x86-64 called the std `is_x86_feature_detected!("avx")` directly, so `GRAVIOLA_CPU_DISABLE_avx` did nothing. It now uses `have_cpu_feature!("avx")` like every other feature.

## A3: feature unification

VG's forcing controls are cargo features: `verified-garbage/cpu-features-env` and `verified-garbage-cpu/env`. Cargo unifies features across a build, so any crate that depends on VG with them (for example a dev-dependency, which resolver 1 unifies into normal builds) turns them on for a consumer that never asked.

Graviola enables neither. `admin/vg-consumer` is a consumer-shaped workspace: an `app` that uses Graviola with the feature, and a `testkit` member that enables both controls. `admin/vg/features.sh` shows:

- `cargo tree -e features -i verified-garbage-cpu` has neither feature for Graviola alone nor for `-p vg-consumer` over normal and build edges;
- the same query does show them with the dev-dependency edge and for a workspace-wide build (controls: the check can see the feature);
- under resolver 1, cargo tree cannot see the unification at all, so the gate reads rustc's own invocation: `cargo check -v -p vg-consumer` has neither feature under resolver 2 and has both under resolver 1;
- in a unified build, `VG_CPU_FEATURES=none` reduces VG's detected features from 0xd0e71ff to 0x0, yet `graviola::util::verified_garbage_active()` is false and the consumer runs Graviola's code, and without the variable it is true.

The last point is the runtime guard: `mid::vg::enabled()` returns false when `VG_CPU_FEATURES` is set, so a build in which unification has already turned forcing on cannot let an environment variable choose a weaker VG variant under Graviola's APIs. Cargo features stay impossible to forbid from inside a dependency, so a build that does unify forcing in still compiles it; it just never uses it.

## A4: assembly provenance

`admin/vg/provenance.sh` regenerates every `verified-garbage-asm-*` source from the pinned Lean emission and compares it to the crates Graviola's `Cargo.lock` ships. Pins are in `admin/vg/provenance.pins`: verified-garbage tag `v/0.1.1`, commit `5e994175760f86828b6b6b503ad7bd97ba4969dc`, Lean 4.36.0 (sha256 checked), and the six crate names.

Steps: fetch the pinned commit and toolchain unless present; `lake build` (every proof; about 36 minutes and 24 GB the first time, a no-op afterwards); `Emit.lean --check`; `Emit.lean` into a fresh directory; check each shipped `.crate` sha256 against `Cargo.lock` and its `.cargo_vcs_info.json` sha1 against the pin; compare every regenerated `src/` file with the shipped one; then tamper with one regenerated file and require the comparison to fail.

Result on an x86-64 Linux host (Lean cache warm, so `lake build` was a no-op; a cold bootstrap was last run by hand, 36 minutes and 24 GB, and not through this script): 5,548 sources regenerated from the pinned commit match what `Cargo.lock` ships (aarch64 1,021, arm 881, powerpc64le 714, riscv64 704, x86 754, x86-64 1,474), and the tampered file is detected.

Inside `admin/vg-qualify` the gate reports SKIP unless a Lean toolchain is already in place (`VG_PROVENANCE_DIR`) or `VG_PROVENANCE_FETCH=1` allows the download; the pinned toolchain is for x86-64 Linux, so other hosts always skip. The hosted workflow therefore runs it only from a manual dispatch.

`--compare-only` skips the Lean steps for a directory already built. Lean's toolchain is glibc only. On a glibc host (the CI runners) run it as is. On a musl host, set `VG_PROVENANCE_WRAPPER` to a command that runs its arguments in a glibc root (bubblewrap with a Debian glibc root and the toolchain bind-mounted worked on an Alpine host).

## B1: ctgrind

`ChaCha20Poly1305` marks its key secret on every `encrypt` and `decrypt` (under the `__ctgrind` feature) and declassifies what the call returns: the ciphertext and tag from `encrypt`, and from `decrypt` the plaintext and the one bit that says whether the tag verified. Everything else that depends on the key stays secret under memcheck. `admin/vg/ctgrind.sh` runs memcheck over Graviola's constant-time tests:

1. P-384 and ChaCha20-Poly1305 on VG (suppressions in `admin/ctgrind-verified-garbage.supp`: the two P-384 result branches, and the tag-verified branch of the VG open path, in its assembly and in its Rust wrapper);
2. ChaCha20-Poly1305 on Graviola's code, built with optimizations because the generic Poly1305's `debug_assert!`s branch on the key in a debug build and do not ship;
3. the negative control `ctgrind_negative_control_key_dependent_branch`, which branches on a key byte after the library marked it and must make valgrind exit 99.

What is covered: `test_vector` seals and opens, and `decrypt_runs_with_the_key_secret` opens a sealed message (the pass path), a forged tag and a short tag (the fail paths) with the key marked secret. The gate requires both tests to have run and ok, and at least one test to pass in each run. Decrypting with the key secret found one real branch: `decrypt_graviola` branched on `ct_equal(&actual_tag, tag)`, a key-derived value. That outcome is the result of decryption, which the caller sees, so it is declassified explicitly with `into_public`; the VG path declassifies the result of its open call the same way. Inside VG the same bit is branched on in the assembly and in its wrapper, where Graviola cannot declassify it, so the suppression file lists those frames. The suppressions match by function, so a key-dependent branch elsewhere in the open assembly would be hidden as well: for decryption on VG the gate covers Graviola's glue, and the assembly's timing rests on its verification.

Not covered: the verified assembly's instructions, as noted under What is not proven, and Graviola's other primitives.

Results: 0 memcheck errors on VG (P-384 and ChaCha20-Poly1305) and on Graviola's ChaCha20-Poly1305, and the negative control exits 99, on x86-64 and on native aarch64. The VG run suppresses 1,425 reports, from 5 contexts on x86-64 and 4 on aarch64 (the two P-384 contexts, and the open path's assembly and wrapper; the wrapper and assembly frames differ by architecture). Before the baseline moved to an optimized build, marking the key secret made memcheck report the generic Poly1305's debug assertions; they are the reason for the build choice, not a finding in shipped code.

valgrind needs glibc; without it on PATH the script reruns itself in a `debian` container (docker or the ctrs socket) with the repository mounted read only. Its logs go to `$VG_QUAL_WORK` (default `.work/tmp/vg-hardening`).

## B2: boundary checker

`vg-boundary/` is a checking stand-in for the VG asm crate. It generates, from the `# Safety` bullets the Lean emitter writes into each dispatcher, a check of every contract bullet it can decide (regions valid for the stated bytes, disjointness, stack and wrap-around clauses, value ranges, function tables) before the call is forwarded to the real assembly. `admin/vg/boundary.sh` runs its tests (precondition table is current, adversarial lengths ending at a guard page agree with Graviola, negative controls are rejected), then runs VG's own test suite behind it.

It now supports both architectures: `vg-boundary/setup.sh` fetches the pinned crate of the host architecture, `shim-aarch64/` is the aarch64 manifest of the same generator, and `preconditions-aarch64.md` is the aarch64 table.

| | x86-64 | aarch64 |
| --- | --- | --- |
| dispatchers | 404 | 388 |
| bullets | 2,787 | 2,704 |
| checked | 2,433 | 2,365 |
| partly checked | 28 | 28 |
| not checked (hygiene, randomness, caller-state, residue; see the table) | 326 | 311 |
| VG's own test suite behind the shim | 702 tests passed, 0 violations | 685 tests passed, 0 violations |
| dispatchers it reached | 398 | 380 |

The not-checked kinds are claims about what the assembly leaves behind, randomness supplied by the caller, and state the caller prepared; no Rust-side shim can decide them.

The dispatchers VG's suite does not reach are checked only where `vg-boundary/tests` calls them; the call logs are in `.work/vg-boundary/upstream-calls`. The suite does reach each dispatcher Graviola's adopted primitives call: `vg_chacha20_poly1305_seal_auto` and `_open_auto`, `vg_ec_p384_public_key_auto`, `vg_ecdh_p384_auto` and `vg_ecdsa_p384_verify_auto`, with 674, 53, 52, 350 and 52 calls on the x86-64 run.

The aarch64 run is native linux/arm64 (Alpine musl container); the x86-64 run is on an x86-64 Linux host. Neither found a violation. The x86-64 numbers equal #29's (2,433 checked of 2,787), so the classifier changes for aarch64 did not move them: the aarch64 run first classified 110 wrap-around bullets as unchecked because its dispatchers state them without a stack clause, and the generator now checks them (`check::no_wrap`).

## B3: one entry point

`admin/vg-qualify` runs, on the host architecture: wycheproof, differential, zeroization, cpu-state, dispatch-controls, hardening (padded, padded negative, stock must fail), features, dispatch-audit, ctgrind, boundary and provenance. It writes one log per gate under `.work/tmp/vg-hardening` (override with `VG_QUAL_WORK`) and prints one status line per gate. It is POSIX sh over the scripts above and `cargo test`; it adds no framework.

## CI

`.github/workflows/vg-qualify.yml` runs `admin/vg-qualify` on ubuntu-26.04 and ubuntu-26.04-arm for pull requests and pushes to main that touch `graviola/`, `admin/`, `vg-boundary/`, the workspace manifests, the toolchain pin or the workflow. Setup is one command per step (apt, `rustup toolchain install`, `rustup target add` for the runner's musl target). Each run uploads `.work/tmp/vg-hardening`, the per-gate logs, as an artifact. The `provenance` job runs only from a manual dispatch with the `provenance` input.

## Aeneas spike

`vg-boundary/aeneas/` holds a research spike that translates `ChaCha20Poly1305::decrypt` of the VG wrapper to Lean with Charon and Aeneas and proves it never violates the open call's scalar precondition. It is kept as a direction to extend, is not a gate, and has not been re-run in this branch: it lacks the Lake project and tool pins needed to build. `vg-boundary/aeneas/README.md` says what it shows and the steps to rerun it.

## What is not proven

- Behaviour on a CPU that enforces IBT or BTI, and a final binary that carries the GNU property notes (A1); both need a libc built with them.
- A cold run of the provenance gate through the script on a clean host, and the gate in CI: the workflow's `provenance` job is dispatch only and has not run.
- The Aeneas spike: it is not built by any gate.
- Any claim about the verified assembly's own timing on a given microarchitecture; ctgrind covers the Rust glue and the data flow of keys, not the instructions' latencies.
- The not-checked boundary bullets (hygiene, randomness, caller state): 326 on x86-64 and 311 on aarch64.

## Upstream drafts (not posted)

Posting needs the owner's consent.

1. verified-garbage: emit a landing pad at each `naked_asm!` entry (`endbr64` on x86-64, `bti c` on aarch64) so that the `_auto` dispatchers' indirect calls are valid under IBT and BTI. Evidence: A1 above; `admin/vg/landing-pads.sh` is a working patch to the emitter's output.
2. graviola: `is_cpu_supported` on x86-64 reads `is_x86_feature_detected!("avx")` directly, bypassing `GRAVIOLA_CPU_DISABLE_avx`. One-line fix in this branch; reproduction is `graviola/tests/dispatch_controls.rs`.
