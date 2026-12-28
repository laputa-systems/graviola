//! Key exchange groups over Graviola (X25519, P-256, P-384).

use std::fmt;

use graviola::key_agreement::{p256, p384, x25519};
use rustls::crypto::GetRandomFailed;
use rustls::crypto::kx::{
    ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup,
};
use rustls::error::{Error, PeerMisbehaved};

/// All key exchange groups supported by this provider.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[X25519, SECP256R1, SECP384R1];

/// Ephemeral ECDH on curve25519 (RFC 7748).
pub static X25519: &dyn SupportedKxGroup = &X25519Group;

/// Ephemeral ECDH on secp256r1 (NIST P-256).
pub static SECP256R1: &dyn SupportedKxGroup = &Secp256r1;

/// Ephemeral ECDH on secp384r1 (NIST P-384).
pub static SECP384R1: &dyn SupportedKxGroup = &Secp384r1;

struct KeyExchange<K, const PUB: usize, const PEER: usize> {
    group: NamedGroup,
    priv_key: Option<K>,
    pub_key: [u8; PUB],
    agree: fn(K, &[u8; PEER]) -> Option<SharedSecret>,
}

impl<K: Send + Sync, const PUB: usize, const PEER: usize> ActiveKeyExchange
    for KeyExchange<K, PUB, PEER>
{
    fn complete(mut self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let peer = <&[u8; PEER]>::try_from(peer).map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let priv_key = self
            .priv_key
            .take()
            .ok_or(PeerMisbehaved::InvalidKeyShare)?;
        (self.agree)(priv_key, peer).ok_or_else(|| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn group(&self) -> NamedGroup {
        self.group
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }
}

struct X25519Group;

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        let priv_key = x25519::PrivateKey::new_random().map_err(|_| GetRandomFailed)?;
        let pub_key = priv_key.public_key().as_bytes();
        Ok(StartedKeyExchange::Single(Box::new(KeyExchange {
            group: NamedGroup::X25519,
            priv_key: Some(priv_key),
            pub_key,
            agree: |k: x25519::PrivateKey, peer: &[u8; 32]| {
                let peer = x25519::PublicKey::try_from_slice(peer).ok()?;
                let shared = k.diffie_hellman(&peer).ok()?;
                Some(SharedSecret::from(&shared.0[..]))
            },
        })))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl fmt::Debug for X25519Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        NamedGroup::X25519.fmt(f)
    }
}

struct Secp256r1;

impl SupportedKxGroup for Secp256r1 {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        let priv_key = p256::PrivateKey::new_random().map_err(|_| GetRandomFailed)?;
        let pub_key = priv_key.public_key_uncompressed();
        Ok(StartedKeyExchange::Single(Box::new(KeyExchange {
            group: NamedGroup::secp256r1,
            priv_key: Some(priv_key),
            pub_key,
            agree: |k: p256::PrivateKey, peer: &[u8; 65]| {
                let peer = p256::PublicKey::from_x962_uncompressed(peer).ok()?;
                let shared = k.diffie_hellman(&peer).ok()?;
                Some(SharedSecret::from(&shared.0[..]))
            },
        })))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

impl fmt::Debug for Secp256r1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        NamedGroup::secp256r1.fmt(f)
    }
}

struct Secp384r1;

impl SupportedKxGroup for Secp384r1 {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        let priv_key = p384::PrivateKey::new_random().map_err(|_| GetRandomFailed)?;
        let pub_key = priv_key.public_key_uncompressed();
        Ok(StartedKeyExchange::Single(Box::new(KeyExchange {
            group: NamedGroup::secp384r1,
            priv_key: Some(priv_key),
            pub_key,
            agree: |k: p384::PrivateKey, peer: &[u8; 97]| {
                let peer = p384::PublicKey::from_x962_uncompressed(peer).ok()?;
                let shared = k.diffie_hellman(&peer).ok()?;
                Some(SharedSecret::from(&shared.0[..]))
            },
        })))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }
}

impl fmt::Debug for Secp384r1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        NamedGroup::secp384r1.fmt(f)
    }
}
