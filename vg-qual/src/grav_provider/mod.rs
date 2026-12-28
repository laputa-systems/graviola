//! A rustls 0.24 `CryptoProvider` backed by the workspace's Graviola.
//!
//! This is a qualification-harness adapter only: it mirrors the provider
//! surface of `rustls-graviola` 0.4 (which targets rustls 0.23) against the
//! rustls 0.24.0-dev.3 API so that both providers can be exercised with the
//! same rustls version.  It is not part of Graviola's shipped API.

#![cfg(feature = "graviola")]

use std::borrow::Cow;

use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom, TicketProducer, TicketerFactory};

mod aead;
mod hash;
mod hmac;
mod kx;
mod sign;
mod tls12;
mod tls13;
mod ticketer;
mod verify;

/// The Graviola-backed provider for rustls 0.24.0-dev.3.
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: Cow::Borrowed(tls12::ALL_TLS12_CIPHER_SUITES),
        tls13_cipher_suites: Cow::Borrowed(tls13::ALL_TLS13_CIPHER_SUITES),
        kx_groups: Cow::Borrowed(kx::ALL_KX_GROUPS),
        signature_verification_algorithms: verify::ALGORITHMS,
        secure_random: &Rng,
        key_provider: &sign::Provider,
        ticketer_factory: &TicketerFactoryImpl,
    }
}

#[derive(Debug)]
struct Rng;

impl SecureRandom for Rng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        graviola::random::fill(buf).map_err(|_| GetRandomFailed)
    }
}

#[derive(Debug)]
struct TicketerFactoryImpl;

impl TicketerFactory for TicketerFactoryImpl {
    fn ticketer(&self) -> Result<std::sync::Arc<dyn TicketProducer>, rustls::Error> {
        ticketer::AeadTicketer::new()
    }
}
