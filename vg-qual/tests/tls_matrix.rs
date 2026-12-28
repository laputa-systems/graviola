//! Cross-provider TLS 1.3 / TLS 1.2 handshake matrix on rustls 0.24.0-dev.3,
//! with application data echoed in both directions.

#![cfg(all(feature = "vg", feature = "graviola"))]

use std::net::TcpListener;

use rustls::crypto::CryptoProvider;
use rustls::enums::ProtocolVersion;

fn cert_paths(slug: &str) -> (String, String, String) {
    let root = env!("CARGO_MANIFEST_DIR");
    (
        format!("{root}/certs/{slug}/ca.cert"),
        format!("{root}/certs/{slug}/end.fullchain"),
        format!("{root}/certs/{slug}/end.key"),
    )
}

fn pair(
    label: &str,
    client_provider: CryptoProvider,
    server_provider: CryptoProvider,
    ca: &str,
    cert: &str,
    key: &str,
    expected_version: ProtocolVersion,
) -> String {
    let server_cfg = vg_qual::server_config(server_provider, cert, key)
        .unwrap_or_else(|e| panic!("{label}: server config: {e}"));
    let client_cfg = vg_qual::client_config(client_provider, ca)
        .unwrap_or_else(|e| panic!("{label}: client config: {e}"));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        vg_qual::serve_one(server_cfg, listener).map_err(|e| e.to_string())
    });
    let client = vg_qual::client_one(client_cfg, port).map_err(|e| e.to_string());
    let server = server.join().expect("server thread panicked");
    let (cv, cs, cb) = client.unwrap_or_else(|e| panic!("{label}: client: {e}"));
    let (sv, ss, sb) = server.unwrap_or_else(|e| panic!("{label}: server: {e}"));
    assert_eq!(cv, expected_version, "{label}: client version");
    assert_eq!(sv, expected_version, "{label}: server version");
    assert_eq!(cs, ss, "{label}: negotiated cipher suite mismatch");
    assert_eq!(cb, vg_qual::PING.len(), "{label}: client bytes");
    assert_eq!(sb, vg_qual::PING.len(), "{label}: server bytes");
    format!("{label} version={cv:?} cipher={cs:?} bytes={cb}")
}

#[test]
fn cross_provider_matrix() {
    let certs = ["ecdsa-p256", "ecdsa-p384", "ed25519", "rsa-2048"];
    let mut rows = Vec::new();
    for version in ["tls13", "tls12"] {
        let expected = match version {
            "tls13" => ProtocolVersion::TLSv1_3,
            _ => ProtocolVersion::TLSv1_2,
        };
        for slug in certs {
            let (ca, cert, key) = cert_paths(slug);
            // VG client <-> Graviola server.
            rows.push(pair(
                &format!("vg-client -> graviola-server {version} {slug}"),
                vg_qual::restrict_versions(vg_qual::vg_provider(), version),
                vg_qual::restrict_versions(vg_qual::grav_provider(), version),
                &ca,
                &cert,
                &key,
                expected,
            ));
            // Graviola client <-> VG server.
            rows.push(pair(
                &format!("graviola-client -> vg-server {version} {slug}"),
                vg_qual::restrict_versions(vg_qual::grav_provider(), version),
                vg_qual::restrict_versions(vg_qual::vg_provider(), version),
                &ca,
                &cert,
                &key,
                expected,
            ));
            // Same-provider baselines.
            rows.push(pair(
                &format!("vg-client -> vg-server {version} {slug}"),
                vg_qual::restrict_versions(vg_qual::vg_provider(), version),
                vg_qual::restrict_versions(vg_qual::vg_provider(), version),
                &ca,
                &cert,
                &key,
                expected,
            ));
            rows.push(pair(
                &format!("graviola-client -> graviola-server {version} {slug}"),
                vg_qual::restrict_versions(vg_qual::grav_provider(), version),
                vg_qual::restrict_versions(vg_qual::grav_provider(), version),
                &ca,
                &cert,
                &key,
                expected,
            ));
        }
    }
    println!("TLS_MATRIX rows={}", rows.len());
    for row in &rows {
        println!("TLS_MATRIX {row}");
    }
}
