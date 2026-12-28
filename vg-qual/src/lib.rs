//! Qualification harness for `verified-garbage` / `rustls-verified-garbage`
//! and Graviola on rustls 0.24.0-dev.3.
//!
//! The crate is excluded from the Graviola workspace and is only a test /
//! measurement vehicle; it is not shipped.

#![allow(dead_code)]

use std::borrow::Cow;
use std::error::Error as StdError;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, Identity};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::crypto::cipher::OutboundPlain;
use rustls::crypto::CipherSuite;
use rustls::enums::ProtocolVersion;
use rustls::{ClientConfig, Connection, RootCertStore, ServerConfig, SideData, Tcp, VecInput};

#[cfg(feature = "graviola")]
pub mod grav_provider;

/// Provider backed by `rustls-verified-garbage` 0.1.1.
#[cfg(feature = "vg")]
pub fn vg_provider() -> CryptoProvider {
    rustls_verified_garbage::DEFAULT_PROVIDER
}

/// Provider backed by workspace Graviola via the rustls 0.24 shim.
#[cfg(feature = "graviola")]
pub fn grav_provider() -> CryptoProvider {
    grav_provider::default_provider()
}

/// Restrict a provider to a single TLS version ("" = both).
pub fn restrict_versions(mut provider: CryptoProvider, version: &str) -> CryptoProvider {
    match version {
        "" | "any" => {}
        "tls12" | "1.2" => {
            provider.tls13_cipher_suites = Cow::Borrowed(&[]);
        }
        "tls13" | "1.3" => {
            provider.tls12_cipher_suites = Cow::Borrowed(&[]);
        }
        other => panic!("unknown TLS version restriction: {other}"),
    }
    provider
}

pub fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, Box<dyn StdError>> {
    let pem = std::fs::read(path)?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse certs {path}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("no certificates in {path}").into());
    }
    Ok(certs)
}

pub fn load_key(path: &str) -> Result<PrivateKeyDer<'static>, Box<dyn StdError>> {
    let pem = std::fs::read(path)?;
    PrivateKeyDer::from_pem_slice(&pem).map_err(|e| format!("parse key {path}: {e}").into())
}

pub fn server_config(
    provider: CryptoProvider,
    cert_path: &str,
    key_path: &str,
) -> Result<Arc<ServerConfig>, Box<dyn StdError>> {
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    let identity = Identity::from_cert_chain(certs)?;
    let config = ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_single_cert(Arc::new(identity), key)?;
    Ok(Arc::new(config))
}

pub fn client_config(
    provider: CryptoProvider,
    ca_path: &str,
) -> Result<Arc<ClientConfig>, Box<dyn StdError>> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(ca_path)? {
        roots.add(cert)?;
    }
    let config = ClientConfig::builder(Arc::new(provider))
        .with_root_certificates(roots)
        .with_no_client_auth()?;
    Ok(Arc::new(config))
}

fn pump_handshake<S: SideData>(
    conn: &mut Connection<S, Tcp>,
    stream: &mut TcpStream,
    input: &mut VecInput,
    out: &mut Vec<u8>,
    plain: &mut Vec<u8>,
) -> Result<(), Box<dyn StdError>> {
    for _ in 0..100 {
        if !out.is_empty() {
            stream.write_all(out)?;
            stream.flush()?;
            out.clear();
        }
        if !conn.is_handshaking() {
            return Ok(());
        }
        let n = input.read(stream)?;
        if n == 0 {
            return Err("unexpected EOF during handshake".into());
        }
        let handler = conn.read_tls(input, out);
        handler.handle_all(plain)?;
    }
    Err("handshake did not converge within 100 steps".into())
}

fn read_at_least<S: SideData>(
    conn: &mut Connection<S, Tcp>,
    stream: &mut TcpStream,
    input: &mut VecInput,
    out: &mut Vec<u8>,
    plain: &mut Vec<u8>,
    need: usize,
) -> Result<(), Box<dyn StdError>> {
    while plain.len() < need {
        if !out.is_empty() {
            stream.write_all(out)?;
            stream.flush()?;
            out.clear();
        }
        let n = input.read(stream)?;
        if n == 0 {
            break;
        }
        let handler = conn.read_tls(input, out);
        handler.handle_all(plain)?;
    }
    Ok(())
}

pub const PING: &[u8] = b"verified-garbage qual ping 012345";

/// Run one TLS server exchange on an ephemeral loopback port.
pub fn run_server(
    provider: CryptoProvider,
    cert_path: &str,
    key_path: &str,
) -> Result<(), Box<dyn StdError>> {
    let config = server_config(provider, cert_path, key_path)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    println!("PORT={}", listener.local_addr()?.port());
    std::io::stdout().flush()?;
    let (version, suite, bytes) = serve_one(config, listener)?;
    println!(
        "SERVER_OK version={:?} cipher={:?} bytes={}",
        version, suite, bytes
    );
    Ok(())
}

/// Accept one connection on `listener`, complete the handshake, receive
/// `PING`, and echo it back.
pub fn serve_one(
    config: Arc<ServerConfig>,
    listener: TcpListener,
) -> Result<(ProtocolVersion, CipherSuite, usize), Box<dyn StdError>> {
    let (mut stream, _addr) = listener.accept()?;
    let mut conn = Connection::new(config)?;
    let mut input = VecInput::default();
    let mut out = Vec::new();
    let mut plain = Vec::new();

    pump_handshake(&mut conn, &mut stream, &mut input, &mut out, &mut plain)?;
    let version = conn.protocol_version().ok_or("no protocol version")?;
    let suite = conn.negotiated_cipher_suite().ok_or("no cipher suite")?.suite();

    read_at_least(
        &mut conn,
        &mut stream,
        &mut input,
        &mut out,
        &mut plain,
        PING.len(),
    )?;
    if &plain[..PING.len()] != PING {
        return Err(format!("server got unexpected plaintext: {:?}", &plain).into());
    }

    conn.write(OutboundPlain::from(PING), &mut out)?;
    conn.send_close_notify(&mut out)?;
    if !out.is_empty() {
        stream.write_all(&out)?;
        stream.flush()?;
    }
    Ok((version, suite, plain.len()))
}

/// Run one TLS client exchange against 127.0.0.1:<port>.
pub fn run_client(
    provider: CryptoProvider,
    ca_path: &str,
    port: u16,
) -> Result<(), Box<dyn StdError>> {
    let config = client_config(provider, ca_path)?;
    let (version, suite, bytes) = client_one(config, port)?;
    println!(
        "CLIENT_OK version={:?} cipher={:?} bytes={}",
        version, suite, bytes
    );
    Ok(())
}

/// Connect to 127.0.0.1:<port>, complete the handshake, send `PING`, and
/// verify the echo.
pub fn client_one(
    config: Arc<ClientConfig>,
    port: u16,
) -> Result<(ProtocolVersion, CipherSuite, usize), Box<dyn StdError>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    let mut out = Vec::new();
    let mut conn = config
        .connect(ServerName::try_from("localhost")?)
        .build(&mut out)?;
    let mut input = VecInput::default();
    let mut plain = Vec::new();

    pump_handshake(&mut conn, &mut stream, &mut input, &mut out, &mut plain)?;
    let version = conn.protocol_version().ok_or("no protocol version")?;
    let suite = conn.negotiated_cipher_suite().ok_or("no cipher suite")?.suite();

    conn.write(OutboundPlain::from(PING), &mut out)?;
    if !out.is_empty() {
        stream.write_all(&out)?;
        stream.flush()?;
        out.clear();
    }
    read_at_least(
        &mut conn,
        &mut stream,
        &mut input,
        &mut out,
        &mut plain,
        PING.len(),
    )?;
    if &plain[..PING.len()] != PING {
        return Err(format!("client got unexpected plaintext: {:?}", &plain).into());
    }
    conn.send_close_notify(&mut out)?;
    if !out.is_empty() {
        stream.write_all(&out)?;
        stream.flush()?;
    }
    Ok((version, suite, plain.len()))
}
