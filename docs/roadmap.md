# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

- **State:** idle. No campaign is active; `main` carries only the fork's CI, Makefile and toolchain changes and the dropped RSA benchmark comparator.
- **Unmerged fork work** lives on branches, each with its consumer:
  - `twice-hiae`: HiAE and HiAE-MAC on AArch64 NEON/AES and x86-64 AES-NI, on top of `laputa/main`. Pinned by `vpn` (`Cargo.toml`, `bench/rust-crypto`, `harness/crypto-diff`).
  - `laputa/main`: the three `fix/*` branches plus the `chacha20-poly1305@openssh.com` AEAD for SSH.
  - `fix/avx512-register-wipe`, `fix/cpu-gate-bmi2-popcnt`, `fix/zeroise-secret-temporaries`: single-commit fixes, candidates for upstream.
- **Next slice:** none planned. See Later.

## Later

- Rebase `laputa/main` and `twice-hiae` onto current `main` (both predate its CI and benchmark commits).
- Offer the `fix/*` branches and the SSH AEAD upstream once each has a reproduction; prepare them as upstream drafts in this fork first.
