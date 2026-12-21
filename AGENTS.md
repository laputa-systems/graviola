# graviola (laputa-systems fork)

Fork of [ctz/graviola](https://github.com/ctz/graviola), a Rust cryptography library built on formally verified assembly. The upstream [README](README.md) describes the library. `main` differs from upstream only in CI, the `Makefile`, the pinned toolchain, the dropped RSA benchmark comparator, the optional OpenSSL benchmark dependency and the rustls 0.23.47 lock update. Library changes live on topic branches; see the roadmap.

- Test: `make test` (`cargo test --workspace`). CI runs it on arm64 and x86_64 Linux.
- Lint: `make lint` (clippy on all targets, warnings denied).
- Toolchain: the nightly pinned in `rust-toolchain.toml`.
- Keep `main` close to upstream: library changes go on a `fix/*` branch meant for upstream or a branch a Laputa consumer pins.

| Topic | Owner |
| --- | --- |
| Library features, algorithms and platform support | [README](README.md) |
| rustls provider | [rustls-graviola](rustls-graviola/README.md) |
| Compatibility | [COMPATIBILITY](COMPATIBILITY.md) |
| Current and future work, fork branches; Status is the resume point | [Roadmap](docs/roadmap.md) |
