#![cfg(all(feature = "tls12-cbc", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore, Tls12CipherSuite};
use rustls_graviola::suites;
use rustls_util::StreamOwned;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(Some(_))) { return; }
        if let Err(error) = self.0.kill() { eprintln!("could not stop OpenSSL: {error}"); }
        if let Err(error) = self.0.wait() { eprintln!("could not reap OpenSSL: {error}"); }
    }
}

fn start_server(cipher: &str) -> (Server, u16) {
    let port = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/keys/rsa-2048");
    let child = Command::new("openssl")
        .args(["s_server", "-accept", &format!("127.0.0.1:{port}"), "-tls1_2", "-cipher", cipher, "-www", "-quiet", "-cert"])
        .arg(keys.join("end.fullchain"))
        .arg("-cert_chain").arg(keys.join("end.chain"))
        .arg("-key").arg(keys.join("end.key"))
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().expect("start OpenSSL server");
    let mut server = Server(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() { return (server, port); }
        assert!(server.0.try_wait().unwrap().is_none(), "OpenSSL exited before listening");
        assert!(Instant::now() < deadline, "OpenSSL did not listen");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn client(suite: &'static Tls12CipherSuite, port: u16, hostname: &'static str) -> StreamOwned<rustls::client::ClientSide, TcpStream> {
    let provider = Arc::new(CryptoProvider {
        tls12_cipher_suites: Cow::Owned(vec![suite]),
        tls13_cipher_suites: Cow::Owned(vec![]),
        ..rustls_graviola::default_provider()
    });
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/keys/rsa-2048/ca.cert");
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(root).unwrap() { roots.add(cert.unwrap()).unwrap(); }
    let config = Arc::new(ClientConfig::builder(provider).with_root_certificates(roots).with_no_client_auth().unwrap());
    let mut output = Vec::new();
    let conn = config.connect(hostname.try_into().unwrap()).build(&mut output).unwrap();
    let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    StreamOwned::new(conn, socket, output)
}

#[test]
fn four_cbc_suites_exchange_verified_https_with_openssl() {
    for (suite, cipher) in [
        (suites::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, "ECDHE-RSA-AES128-SHA"),
        (suites::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, "ECDHE-RSA-AES256-SHA"),
        (suites::TLS_RSA_WITH_AES_128_CBC_SHA, "AES128-SHA"),
        (suites::TLS_RSA_WITH_AES_256_CBC_SHA, "AES256-SHA"),
    ] {
        let (_server, port) = start_server(cipher);
        let mut tls = client(suite, port, "localhost");
        tls.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n").unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).unwrap();
        assert_eq!(tls.conn.negotiated_cipher_suite().unwrap().suite(), suite.common.suite);
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.0 200 ok\r\n"), "{cipher}: {response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(body.contains(cipher), "{cipher}: response body lacks selected cipher");
        println!("{cipher}: certificate verified, suite negotiated, HTTPS body received");
    }
}

#[test]
fn rejects_wrong_server_name() {
    let (_server, port) = start_server("AES128-SHA");
    let mut tls = client(suites::TLS_RSA_WITH_AES_128_CBC_SHA, port, "wrong.example");
    let error = tls.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap_err();
    assert!(matches!(
        error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            rustls::error::CertificateError::NotValidForName
                | rustls::error::CertificateError::NotValidForNameContext { .. }
        ))
    ));
}
