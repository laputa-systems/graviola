# graviola (laputa-systems fork)

Fork of [ctz/graviola](https://github.com/ctz/graviola), a Rust cryptography library built on formally verified assembly. The upstream [README](README.md) describes the library. `main` differs from upstream only in CI, the `Makefile`, the pinned toolchain, the dropped RSA benchmark comparator, the optional OpenSSL benchmark dependency and the rustls 0.23.47 lock update. Library changes live on topic branches; see the roadmap.

- Hosted CI is off: GitHub has started no workflow here since 2026-12-22, although its settings report Actions as enabled, and the owner cannot get it restored. Do not wait for checks. Run `make lint` and `make test` on arm64 and on x86_64 Linux, record the commands and results in the pull request, and merge with a merge commit. The workflows stay in place for when runs start again.
- Test: `make test` (`cargo test --workspace`).
- Lint: `make lint` (clippy on all targets, warnings denied). It compiles libFuzzer; on Threadripper set `CXX_x86_64_unknown_linux_musl=g++`, because the host's default `clang++` cannot find the C++ headers.
- Toolchain: the nightly pinned in `rust-toolchain.toml`.
- Keep `main` close to upstream: library changes go on a `fix/*` branch meant for upstream or a branch a Laputa consumer pins.

| Topic | Owner |
| --- | --- |
| Library features, algorithms and platform support | [README](README.md) |
| rustls provider | [rustls-graviola](rustls-graviola/README.md) |
| Compatibility | [COMPATIBILITY](COMPATIBILITY.md) |
| Current and future work, fork branches; Status is the resume point | [Roadmap](docs/roadmap.md) |
