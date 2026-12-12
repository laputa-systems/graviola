# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

- **State:** idle. No campaign is active; `main` carries only the fork's CI, Makefile, toolchain, benchmark-dependency and rustls 0.23.47 lock changes, and the dropped RSA benchmark comparator.
- **Unmerged fork work** lives on branches, each with its consumer:
  - `twice-hiae`: HiAE and HiAE-MAC on AArch64 NEON/AES and x86-64 AES-NI, on top of `laputa/main`. Pinned by `vpn` (`Cargo.toml`, `bench/rust-crypto`, `harness/crypto-diff`).
  - `laputa/main`: the three `fix/*` branches plus the `chacha20-poly1305@openssh.com` AEAD for SSH.
  - `fix/avx512-register-wipe`, `fix/cpu-gate-bmi2-popcnt`, `fix/zeroise-secret-temporaries`: single-commit fixes, candidates for upstream.
  - Pinned by consumers at exact revisions (their draft PRs into `laputa/main` were closed on 2026-12-12; the branches are the deliverable):
    - `fix/apk-streaming-digests` → `fix/p521-package-signatures` (`6fe15f8c`): apk-tools `stuf148/graviola`, which the Stuff musl image builds.
    - `fix/apk-streaming-digests` → `feat/sha2-truncated` → `feat/sha3-hmac` → `feat/shake-incremental`, all contained in `fix/rsa-service-compat` (`af681b3c`): python-build.
    - `feat/openssh-aes256-ctr` (`822589dc`, head `56f9baa6`): libssh2 `feat/graviola-ed25519-files` at `891fed4`, which the Stuff musl image builds.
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

## Later

- Rebase `laputa/main` and `twice-hiae` onto current `main` (both predate its CI and benchmark commits).
- Offer the `fix/*` branches and the SSH AEAD upstream once each has a reproduction; prepare them as upstream drafts in this fork first.
