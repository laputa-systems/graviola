# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

- **State:** idle. No campaign is active; `main` carries only the fork's CI, Makefile, toolchain, benchmark-dependency and rustls 0.23.47 lock changes, and the dropped RSA benchmark comparator.
- **Unmerged fork work** lives on branches, each with its consumer:
  - `twice-hiae`: HiAE and HiAE-MAC on AArch64 NEON/AES and x86-64 AES-NI, on top of `laputa/main`; head `41c81542` after merging `main`. Pinned by `vpn` (`Cargo.toml`, `bench/rust-crypto`, `harness/crypto-diff`).
  - `laputa/main`: the three `fix/*` branches plus the `chacha20-poly1305@openssh.com` AEAD for SSH. Head `51f45d4c` after merging `main` (`bbb6286c` before): pinned by cmake-build, git-build, ssh-build (vendored), laputa `mirror` and the Stuff musl image, and, through ssh-build, by xsh's vendored copy.
  - `manganese/chromium-tls`: head `79dee399` after merging `main` (`d86c811` before); Manganese pins it.
  - `fix/avx512-register-wipe`, `fix/cpu-gate-bmi2-popcnt`, `fix/zeroise-secret-temporaries`: single-commit fixes, candidates for upstream.
  - Pinned by consumers at exact revisions (their draft PRs into `laputa/main` were closed on 2026-12-12; the branches are the deliverable):
    - `fix/apk-streaming-digests` → `fix/p521-package-signatures` (`6fe15f8c`, head `a4791b91` after merging `main`): apk-tools `stuf148/graviola`, which the Stuff musl image builds.
    - `fix/apk-streaming-digests` → `feat/sha2-truncated` → `feat/sha3-hmac` → `feat/shake-incremental`, all contained in `fix/rsa-service-compat` (`af681b3c`, head `ff4a4bb9` after merging `main`): python-build.
    - `feat/openssh-aes256-ctr` (`822589dc`, head `2c22cbad` after merging `main`; `56f9baa6` before): libssh2 `feat/graviola-ed25519-files` at `891fed4`, which the Stuff musl image builds.
  - `feat/vg-hardening` (merged into `main` as #31): the P0 gates for the selective verified-garbage backend (P-384 and ChaCha20-Poly1305 behind Graviola's APIs, from `research/vg-selective-adoption` plus `research/vg-boundary`): landing pads, CPU controls, feature unification, assembly provenance, ChaCha20-Poly1305 ctgrind, the aarch64 boundary run, and `admin/vg-qualify`. Results, limits and the owner decisions are in [vg-hardening.md](vg-hardening.md). No default-backend change is proposed until stock verified-garbage emits landing pads or a consumer-side patch is accepted.
  - Parked, consumer paused:
    - `feat/openssh-gcm-ffi` → `feat/openssh-x25519-ffi` → `feat/openssh-ed25519-ffi` → `feat/openssh-chachapoly-ffi` → `feat/openssh-strict-chacha`: C facade for a Graviola-backed OpenSSH interop peer (ssh-build SSHB-8). Draft PRs #16, #17 and #18 stay open until that peer resumes.
    - `feat/rsa-wide-private`, `feat/rsa-wide-private-v2` and `park/node-prime`: wide-RSA private-key and primality work for node-build's paused OpenSSL-free campaign. Each RSA branch ends with an untested `wip(rsa)` commit holding the uncommitted work found on 2026-12-12.
- **Next slice:** decide whether to resume the full migration campaign. The easy Graviola rustls update and Manganese truth-in-advertising repair are on `main`; the strict policy, consumer rollout, and authentication design remain unstarted.


## Campaign: post-quantum TLS migration

**Trigger and scope.** The 2026 NSA/ONCD/CISA statements accelerate post-quantum migration and also say the discoveries do not currently present an immediate and widespread threat. They do not publish attack details or establish that a named curve is broken. Treat claims that P-256 or Curve25519 are broken or substantially weakened as serious interpretation, not settled fact. Migrate controlled connections while preserving that distinction.

**Current fork position.** `main` implements and prefers standardized hybrid `X25519MLKEM768` before `X25519`, `P256`, and `P384`; the implementation is compiled normally rather than hidden behind an omitted feature. The fork was level with upstream on 2026-12-02. Upstream has since added four commits that `main` lacks, including one that moves P-384 ahead of X25519 in the classical order. Run `git rev-list --count main..upstream/main` before assuming no upstream fix is waiting. TLS 1.2 remains enabled. RSA, ECDSA P-256/P-384, and Ed25519 authentication remain; ML-DSA is absent. Hybrid key exchange protects the session secret but not authentication. Keep X25519 inside the standardized hybrid: the construction remains secure when at least one component remains secure, so a standalone X25519 weakness does not automatically defeat the hybrid.

**Sequence:**

1. **Manganese truth-in-advertising repair.** Stop advertising `ML_DSA_44`, `ML_DSA_65`, and `ML_DSA_87` until they verify end to end; replace unsupported-authentication panics with ordinary failure; require successful verification and invalid-signature rejection for every advertised scheme; restore ML-DSA only after complete implementation. The present handshake path rejects all three before use. A separate certificate-signature panic exists, but no deployment-level crash has been demonstrated.
2. **Strict hybrid key-exchange policy.** For controlled endpoints, add a selectable policy requiring TLS 1.3 with `X25519MLKEM768` as the only key-exchange group, failing classical-only and TLS-1.2-only peers. Expose negotiated protocol and group in deployment evidence. Keep any compatibility policy explicit and measured; P-384 fallback remains classical.
3. **Handshake acceptance evidence.** Prove strict client/server negotiation of exactly TLS 1.3 plus `X25519MLKEM768`; prove classical-only and TLS-1.2-only failure; cover resumption, retries, and inability silently to substitute a compatibility exception.
4. **Consumer rollout inventory.** Record for Manganese, Laputa ntpd-rs, VPN/Twice, and each other consumer: resolved Graviola/rustls revisions, protocol, negotiated key exchange, authentication path, compatibility exceptions, and migration status. Do not assume updating this fork updates consumers: Manganese pins branch revision `d86c811` and defines its own groups; ntpd-rs resolves crates.io `graviola 0.4.1`/`rustls-graviola 0.4.0`; VPN/Twice uses the separate `twice-hiae` HiAE path rather than TLS key exchange.
5. **Conventional rustls security update.** Take rustls 0.23.47 on the 0.23 line with regression testing, including the TLS 1.3 server early-data fix, QUIC fixes, and the API change for checking handshake encryption levels; separately check Manganese's 0.24 development fork for corresponding fixes.
6. **Authentication migration.** Prepare complete ML-DSA signing, verification, protocol integration, standard vectors, interoperability checks, and invalid-input coverage; upstream's ML-DSA support issue remains open, so treat this as substantive implementation work rather than a dependency bump. Until then use RSA-3072 or P-384 only as explicitly interim authentication where appropriate. Constrain actual key algorithms and RSA modulus sizes through certificate verification, handshake verification, signing, intermediates, roots, and leaf keys; merely removing signature-scheme identifiers is insufficient, including the TLS 1.2 P-384/SHA-384 compatibility mapping that can select a P-256 verifier.

**Progress evidence.** `646f0559d` moved this workspace to rustls 0.23.47; with the pinned CAVP and Wycheproof submodules present, `make test` passed the full workspace, including 176 Graviola unit tests, 18 Wycheproof suites, 22 rustls-graviola unit tests, both pair tests with full and resumed `X25519MLKEM768` handshakes, and doctests. `make lint` passed. Manganese `5e1625a` stopped advertising ML-DSA schemes it could not verify and turns the unsupported certificate-key path into an ordinary failure; `cargo test -p cert-verify -p tls-client` passed its package tests. These changes do not yet establish the strict hybrid policy, consumer rollout, authentication migration, or Manganese's separate rustls 0.24 fix state. A trial ntpd-rs lock update to rustls 0.23.47 was reverted because the owned Cargo mirror does not yet serve 0.23.47; publishing to that mirror is already on hold for the unresolved Cargo 403 owner decision, so consumer lock updates remain blocked there. An ancestry check of Manganese's pinned rustls `9ab29597` found the upstream 0.23.47 traffic-key, QUIC, and early-data fix commits absent; equivalent 0.24 behavior or an update path is not established.

**Completion condition.** Controlled connections enforce strict hybrid key exchange, advertised authentication matches implemented verification, the trust path is migrated or explicitly interim, consumer evidence shows actual negotiated behavior, and remaining classical compatibility is deliberate, visible, and measured.

**Primary references.** [NSA post-quantum transition statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [Filippo Valsorda's advisory interpretation](https://words.filippo.io/nsa-advisory/), [RFC 10024 hybrid key exchange](https://www.rfc-editor.org/rfc/rfc10024.html), [RFC 9954 hybrid TLS authentication scope](https://www.rfc-editor.org/rfc/rfc9954.html), [rustls 0.23.47](https://github.com/rustls/rustls/releases/tag/v/0.23.47), and [upstream ML-DSA support issue](https://github.com/ctz/graviola/issues/208). This campaign was drafted from source review; deployed handshakes still require the acceptance evidence above.

## Qualification: Verified Garbage consumers (2026-12-21)

Lane C of the Verified Garbage (VG) evaluation. Experimental and non-release: nothing here changes a release, and VG stays off by default (the `verified-garbage` feature of #28).

### The #30 limit across consumers

Before #30, ChaCha20-Poly1305 and XChaCha20-Poly1305 wrapped the 32-bit block counter on one message longer than 2^38 - 64 bytes (256 GiB) and reused keystream. Every consumer below carries that code; none can reach it. TLS records are at most 16 KiB. SSH packets go through `SshChaCha20Poly1305`, a separate module that #30 does not touch, and oxish caps a packet at 64 KiB. The only caller that hands Graviola a caller-sized buffer is Manganese's `web-crypto` (the Web Crypto ChaCha20-Poly1305 key), which would need one 256 GiB buffer. So the propagation below is hygiene, not a response to an exposure.

`main` was merged (never rebased) into each consumer-pinned branch, and each head passed `cargo test -p graviola --lib` (plus `--test ssh_chacha20poly1305` where it exists) with the CAVP and Wycheproof data present.

| Consumer | How it takes Graviola | Bug | Fix |
| --- | --- | --- | --- |
| Manganese | git `d86c811` (`manganese/chromium-tls`) | yes | branch head `79dee399`; manganese #11 |
| python-build | git `af681b3c` (`fix/rsa-service-compat`) for hashing and rtls | yes | head `ff4a4bb9`; python-build #61 |
| python-build overlay `_ssl_rs` | registry `graviola` 0.4.5, `rustls-graviola` 0.4.0 | yes | none: registry |
| cmake-build, git-build, Stuff musl image | git `bbb6286c` (`laputa/main`) in the rustls-ffi patch | yes | head `51f45d4c`; cmake-build #178, git-build #32, stuff #507 |
| ssh-build | vendored copy of `bbb6286c` | yes | `vendor/graviola` re-exported at `51f45d4c`, only the two chacha files differ; ssh-build #51 |
| XSH | vendored copy of `bbb6286c` through the vendored `oxish-client`; the `graviola = "=0.4.5"` pin is patched to it; `rustls-graviola` 0.4.0 from the registry | yes | after ssh-build #51 merges, run `scripts/vendor-ssh-client.sh update` with its revision. Not prepared: the script needs the merged ssh-build revision |
| Laputa `mirror` | git `bbb6286c` | yes | laputa #87 |
| Laputa ntpd-rs and the nts-clock-server fixture | registry `graviola` 0.4.1 | yes | none: registry |
| apk-tools `stuf148/graviola` | git `6fe15f8c` in `graviola-bridge`; no ChaCha caller | yes | head `a4791b91`; apk-tools #3 into `stuf148/graviola` |
| libssh2 `feat/graviola-ed25519-files` | git `56f9baa6` in `graviola-bridge`; SSH AEAD only | yes | head `2c22cbad`; libssh2 #3 into that branch |
| vpn | branch `twice-hiae`, locked at `ad177b4a`; HiAE only | yes | head `41c81542`; vpn #20 (lock only) |
| smolith | `laputa-graviola` 0.4.5 from the Stuff native registry (byte-identical to `bbb6286c`'s `graviola/src`), plus upstream `graviola` 0.4.6 for `h12tiny` | yes | none: registry |
| Stuff (`mymirror`, `h12tiny` client) | registry `graviola` 0.4.4 | yes | none: registry |
| rustls `rustls-bench` | registry `graviola` 0.4.5 | yes | none: registry |
| oxish | sibling checkout at `../graviola` | follows the checkout | none |

Every consumer PR in the table had merged by 2026-12-22.

The Stuff musl image keeps `apk-tools` `7b0d38a4` and libssh2 `891fed4` (commit and checksum pins in `docker/musl/Dockerfile`); bumping them is a follow-up after apk-tools #3 and libssh2 #3 merge. The vendored `fleet/dependencies` inventory in Stuff was not regenerated.

**Publication needed, not done.** The registry rows take upstream-named `graviola` from the Stuff crates.io mirror, which cannot carry a fork fix. The one fork publication is `laputa-graviola` 0.4.5 in the native registry. Fixing registry consumers needs `laputa-graviola` 0.4.6, published from `laputa/main` (`51f45d4c`) with a version bump, and `laputa-rustls-graviola` 0.4.1, because 0.4.0 requires `laputa-graviola =0.4.5`. smolith then bumps its `=0.4.0` pin. ntpd-rs, Stuff, rustls-bench and the python-build overlay would have to switch to the `laputa-` names or to a git revision. Publishing is the coordinator's call.

### How often the fleet uses P-384 and ChaCha20-Poly1305

**Static.** `rustls_graviola::default_provider()` offers AES-128-GCM, AES-256-GCM, then ChaCha20-Poly1305, and prefers `X25519MLKEM768`, `X25519`, `P256`, `P384` in that order. XSH (`xsh-net` client and server), ntpd-rs (`tls_utils.rs`) and the smolith/Stuff `h12tiny` client build their TLS configurations on that provider; XSH uses the default protocol versions. rustls honours the client's order, so ChaCha is chosen only when the peer lacks both AES-GCM suites, and P-384 key exchange only when it lacks `X25519MLKEM768`, X25519 and P-256. SSH has no P-384: the oxish client offers `mlkem768x25519-sha256` and `curve25519-sha256`, host key `ssh-ed25519`, and ciphers `aes128-gcm@openssh.com` first, `chacha20-poly1305@openssh.com` second. No Stuff server crate depends on Rustls or Graviola; only the `mymirror` client does.

**Dynamic.** On this host, a probe built on `default_provider()` with the system roots (the configuration `xsh-net` builds) made one request to 20 endpoints. Algorithm names only; no keys or payloads were kept. Chain algorithms come from `openssl s_client` on the same hosts.

| Workload (endpoints) | Negotiated | P-384 ECDSA verifies per handshake, from the served chain | Bytes |
| --- | --- | --- | --- |
| GitHub API, web and codeload (3) | TLS 1.3, `X25519`, AES-128-GCM | 1 (P-256 leaf under a P-384 intermediate) | 1.77 MB |
| ghcr.io (1) | TLS 1.3, `X25519`, AES-128-GCM | 0 (RSA chain) | 0.5 KB |
| raw.githubusercontent.com (1) | TLS 1.3, `X25519MLKEM768`, AES-128-GCM | 0 (RSA chain) | 9 KB |
| Stuff registries: crates, npm, pypi, oci, oci-blobs, mirror, crates-blobs, stuff (8 hosts, 9 connections) | TLS 1.3, `X25519MLKEM768`, AES-128-GCM | 3 | 11.7 MB |
| Upstream registries: index and static crates.io, registry.npmjs.org, pypi.org, files.pythonhosted.org (5) | TLS 1.3, `X25519MLKEM768`, AES-128-GCM | 2 (npmjs), 0 (the other four, RSA chains) | 1.3 MB |
| NTS-KE, time.cloudflare.com:4460 (ntpd-rs) (1) | TLS 1.3, `X25519`, AES-128-GCM | not captured | none |
| SSH, OpenSSH client to github.com | `mlkem768x25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com` (OpenSSH's own order) | none | not measured |
| SSH, oxish client (XSH) | offers `aes128-gcm@openssh.com` first, so AES-GCM with any server that has it; from the source, not captured | none | not measured |

Totals over the 20 connections (14.8 MB): 15 negotiated `X25519MLKEM768` (75 percent of handshakes, 88 percent of bytes) and 5 `X25519`; all 20 used AES-128-GCM, so ChaCha20-Poly1305 carried 0 bytes and P-384 key exchange 0 handshakes. 13 of the 19 captured chains need at least one P-384 ECDSA-SHA384 signature check. Gaps: no oxish session was captured (no `sshd` on this host, no reachable fleet host, and the `oxish-client` connect tests need the Docker `ssh-fixture.sh`), no git-over-oxish run, and no server-side capture. Bytes are one request each, not a workload mix.

**What this says about VG.** The primitive VG speeds up that fleet traffic touches is P-384 ECDSA verification, one to three checks per handshake on ECDSA chains, at hosts that are mostly Cloudflare-fronted Stuff endpoints. P-384 key exchange and ChaCha20-Poly1305 are idle on every observed path, and bulk bytes go through AES-GCM. No timing of the verification was taken, so the saving per handshake is unmeasured; it is bounded by those few verifications.

### Experimental consumer pins

Throwaway branches, pushed, no PR to merge: XSH `exp/vg-c772bed` (`c913fea50`) and Laputa `exp/vg-c772bed` (`9855b974`).

- **XSH.** The vendored `graviola` is `laputa/main` (`51f45d4c`) merged with #28 (`c772bedf`) and `verified-garbage` on by default. The merge conflicts (`low/x86_64/cpu.rs`: both sides add code at one spot, kept both; `mid/chacha20poly1305.rs`: took #28's backend split on top of #30's checks) were resolved on a local scratch branch that is not pushed; the resolved source is the vendored copy. Graviola's own `cargo test -p graviola --lib --features verified-garbage` passes (187 tests). `cargo test -p xsh-net --lib` passes (48). `cargo test -p oxish-client` passes for the library (27) and the `authentication`, `descriptors`, `fifo`, `hash_wipe`, `hostile`, `policy`, `private_key_wipe`, `protocol`, `review_probes` and `wipe` suites. Not run: the `oxish-client` fixture suites, `xsh-net` `explicit_dns`, and XSH's own gates.
- **Laputa.** `mirror` points its Graviola patches at plain #28 (`c772bedf`, without `laputa/main`) with the feature on. Its full `cargo test` passes: 34 library, 5 binary, 53 `api` and 7 `tls` tests.
- **Coverage caveat.** Neither suite exercises the VG code: the test certificates are not P-384 and SSH ChaCha does not use the VG-backed AEAD. So the same probe was built twice, on `main` and on the VG tree, and run through an 8 MiB each-way loopback matrix against a P-384 chain: TLS 1.3 and 1.2, ChaCha20-Poly1305 and AES-256-GCM, `secp384r1` and `X25519`. All five cases negotiated the same suite and group and returned the data intact on both builds; the 19 live handshakes above, whose chains need P-384 verification, also matched the baseline.
- **Behaviour differences.** None observed. Build differences: the 8 `verified-garbage` crates (0.1.1; about 150 MB unpacked, 29 MB for x86-64 alone; Rust 1.95) are in neither the Stuff crates.io mirror nor the native registry (both answer 404), so the branches patch them in from a local Cargo cache with absolute paths and cannot build elsewhere; adoption needs them mirrored first. Laputa's `tls_dependency_closure` shells out to `cargo tree`, so the patch had to live in `mirror/.cargo/config.toml`. The feature is off by default: a pin to #28 without it is plain Graviola. The hardening lane's branch (`feat/vg-hardening`) was not tested.

## Later

- Rebase `laputa/main` and `twice-hiae` onto current `main` (both predate its CI and benchmark commits).
- Offer the `fix/*` branches and the SSH AEAD upstream once each has a reproduction; prepare them as upstream drafts in this fork first.
