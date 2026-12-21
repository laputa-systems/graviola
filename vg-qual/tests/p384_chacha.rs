//! Graviola (with or without its verified-garbage feature) against the
//! rustls-verified-garbage provider, forced onto P-384 ECDHE, P-384 ECDSA
//! certificates and ChaCha20-Poly1305: the primitives selective adoption moves.

#![cfg(all(feature = "vg", feature = "graviola"))]

use std::borrow::Cow;
use std::net::TcpListener;

use rustls::crypto::kx::NamedGroup;
use rustls::crypto::{CipherSuite, CryptoProvider};
use rustls::enums::ProtocolVersion;

fn restrict(mut p: CryptoProvider, version: ProtocolVersion) -> CryptoProvider {
    p.kx_groups = Cow::Owned(
        p.kx_groups
            .iter()
            .copied()
            .filter(|g| g.name() == NamedGroup::secp384r1)
            .collect(),
    );
    if version == ProtocolVersion::TLSv1_3 {
        p.tls12_cipher_suites = Cow::Borrowed(&[]);
        p.tls13_cipher_suites = Cow::Owned(
            p.tls13_cipher_suites
                .iter()
                .copied()
                .filter(|s| s.common.suite == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
                .collect(),
        );
    } else {
        p.tls13_cipher_suites = Cow::Borrowed(&[]);
        p.tls12_cipher_suites = Cow::Owned(
            p.tls12_cipher_suites
                .iter()
                .copied()
                .filter(|s| {
                    s.common.suite == CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                })
                .collect(),
        );
    }
    p
}

#[test]
fn p384_chacha20poly1305_interop() {
    let root = env!("CARGO_MANIFEST_DIR");
    let ca = format!("{root}/certs/ecdsa-p384/ca.cert");
    let cert = format!("{root}/certs/ecdsa-p384/end.fullchain");
    let key = format!("{root}/certs/ecdsa-p384/end.key");
    let providers: [(&str, fn() -> CryptoProvider); 2] =
        [("vg", vg_qual::vg_provider), ("graviola", vg_qual::grav_provider)];
    let mut rows = 0;
    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        for (cname, client) in providers {
            for (sname, server) in providers {
                let server_cfg =
                    vg_qual::server_config(restrict(server(), version), &cert, &key).unwrap();
                let client_cfg = vg_qual::client_config(restrict(client(), version), &ca).unwrap();
                let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
                let port = listener.local_addr().unwrap().port();
                let s = std::thread::spawn(move || {
                    vg_qual::serve_one(server_cfg, listener).map_err(|e| e.to_string())
                });
                let (cv, cs, cb) = vg_qual::client_one(client_cfg, port).unwrap();
                let (sv, ss, sb) = s.join().unwrap().unwrap();
                assert_eq!((cv, cs, cb), (sv, ss, sb));
                assert_eq!(cv, version);
                assert_eq!(cb, vg_qual::PING.len());
                println!("P384_CHACHA {cname}-client -> {sname}-server {cv:?} {cs:?} bytes={cb}");
                rows += 1;
            }
        }
    }
    assert_eq!(rows, 8);
}
