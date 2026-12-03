# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

- **State:** idle. No campaign is active; `main` carries only the fork's CI, Makefile and toolchain changes and the dropped RSA benchmark comparator.
- **Unmerged fork work** lives on branches, each with its consumer:
  - `twice-hiae`: HiAE and HiAE-MAC on AArch64 NEON/AES and x86-64 AES-NI, on top of `laputa/main`. Pinned by `vpn` (`Cargo.toml`, `bench/rust-crypto`, `harness/crypto-diff`).
  - `laputa/main`: the three `fix/*` branches plus the `chacha20-poly1305@openssh.com` AEAD for SSH.
  - `fix/avx512-register-wipe`, `fix/cpu-gate-bmi2-popcnt`, `fix/zeroise-secret-temporaries`: single-commit fixes, candidates for upstream.
- **Next slice:** none active. The post-quantum TLS migration below is drafted as the next campaign but is not resumed merely by being recorded.


## Campaign: post-quantum TLS migration

**Trigger and scope.** The 2026 NSA/ONCD/CISA statements accelerate post-quantum migration but do not publish attack details or establish that a named curve is broken. Treat claims that P-256 or Curve25519 are broken or substantially weakened as serious interpretation, not settled fact. Migrate controlled connections while preserving that distinction.

**Current fork position.** `main` implements and prefers standardized hybrid `X25519MLKEM768` before `X25519`, `P256`, and `P384`; no upstream advisory fix is waiting to be pulled. TLS 1.2 remains enabled. RSA, ECDSA P-256/P-384, and Ed25519 authentication remain; ML-DSA is absent. Hybrid key exchange protects the session secret but not authentication. Keep X25519 inside the standardized hybrid.

**Sequence:**

1. **Manganese truth-in-advertising repair.** Stop advertising `ML_DSA_44`, `ML_DSA_65`, and `ML_DSA_87` until they verify end to end; replace unsupported-authentication panics with ordinary failure; require successful verification and invalid-signature rejection for every advertised scheme; restore ML-DSA only after complete implementation. The present handshake path rejects all three before use.
2. **Strict hybrid key-exchange policy.** For controlled endpoints, add a selectable policy requiring TLS 1.3 with `X25519MLKEM768` as the only key-exchange group, failing classical-only and TLS-1.2-only peers. Expose negotiated protocol and group in deployment evidence. Keep any compatibility policy explicit and measured; P-384 fallback remains classical.
3. **Handshake acceptance evidence.** Prove strict client/server negotiation of exactly TLS 1.3 plus `X25519MLKEM768`; prove classical-only and TLS-1.2-only failure; cover resumption, retries, and inability silently to substitute a compatibility exception.
4. **Consumer rollout inventory.** Record for Manganese, Laputa ntpd-rs, VPN/Twice, and each other consumer: resolved Graviola/rustls revisions, protocol, negotiated key exchange, authentication path, compatibility exceptions, and migration status. Do not assume updating this fork updates consumers: Manganese pins branch revision `d86c811` and defines its own groups; ntpd-rs resolves crates.io `graviola 0.4.1`/`rustls-graviola 0.4.0`; VPN/Twice uses the separate `twice-hiae` HiAE path rather than TLS key exchange.
5. **Conventional rustls security update.** Take rustls 0.23.47 on the 0.23 line with regression testing, including the TLS 1.3 server early-data fix and QUIC fixes; separately check Manganese's 0.24 development fork for corresponding fixes.
6. **Authentication migration.** Prepare complete ML-DSA signing, verification, protocol integration, standard vectors, interoperability checks, and invalid-input coverage. Until then use RSA-3072 or P-384 only as explicitly interim authentication where appropriate. Constrain actual key algorithms and RSA modulus sizes through certificate verification, handshake verification, signing, intermediates, roots, and leaf keys; merely removing signature-scheme identifiers is insufficient, including the TLS 1.2 P-384/SHA-384 compatibility mapping that can select a P-256 verifier.

**Completion condition.** Controlled connections enforce strict hybrid key exchange, advertised authentication matches implemented verification, the trust path is migrated or explicitly interim, consumer evidence shows actual negotiated behavior, and remaining classical compatibility is deliberate, visible, and measured.

## Later

- Rebase `laputa/main` and `twice-hiae` onto current `main` (both predate its CI and benchmark commits).
- Offer the `fix/*` branches and the SSH AEAD upstream once each has a reproduction; prepare them as upstream drafts in this fork first.
