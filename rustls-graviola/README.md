<h1 align="center">rustls-graviola</h1>
<img width="40%" align="right" src="https://raw.githubusercontent.com/ctz/graviola/main/admin/picture.png">

[![Latest release](https://img.shields.io/crates/v/rustls-graviola)](https://crates.io/crates/rustls-graviola)
[![Documentation](https://img.shields.io/docsrs/rustls-graviola)](https://docs.rs/rustls-graviola/)

This crate provides an integration between [rustls](https://github.com/rustls/rustls) and [Graviola](https://github.com/ctz/graviola/).

Use it like:

```rust
use std::sync::Arc;

let provider = Arc::new(rustls_graviola::default_provider());
let config_builder = rustls::ClientConfig::builder(provider);
```

And then use rustls as normal.

The optional `tls12-cbc` feature exposes four legacy AES-CBC/SHA-1 suite
constants in `suites`. Add them explicitly to a provider's TLS 1.2 suite list
when interoperability requires them; `default_provider()` does not enable them.
The record implementation is in the Apache-2.0 `graviola-tls12-cbc` package.

License: Apache-2.0 OR ISC OR MIT-0
