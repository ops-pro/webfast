//! `tls { protocols …; ciphers …; curves … }` (src/tls.rs `Params`) through the server: a site
//! that sets them next to one that does not, on one port and with one certificate — which
//! handshakes each takes, a request for one over a connection opened for the other (421), a
//! reload that takes them off, and HTTP/3, whose one configuration has the curves the sites
//! have in common.

use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::version::{TLS12, TLS13};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use webfast_core::server::{self, Running};

type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
type Versions = &'static [&'static rustls::SupportedProtocolVersion];

const OLD: Versions = &[&TLS12];
const NEW: Versions = &[&TLS13];

/// The certificate of the test's sites, as `server.pem` and `server.key` of `dir`.
fn certificate(dir: &Path) -> CertificateDer<'static> {
    let key = KeyPair::generate().unwrap();
    let names = ["strict.test", "open.test"].map(str::to_string);
    let cert = CertificateParams::new(names.to_vec())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    std::fs::write(dir.join("server.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("server.key"), key.serialize_pem()).unwrap();
    cert.der().clone()
}

/// A client of `versions`, with only the key exchange group `group` when one is given.
fn client_config(
    root: &CertificateDer<'static>,
    versions: Versions,
    group: Option<rustls::NamedGroup>,
    alpn: &[u8],
) -> rustls::ClientConfig {
    let mut store = rustls::RootCertStore::empty();
    store.add(root.clone()).unwrap();
    let mut provider: CryptoProvider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(group) = group {
        provider.kx_groups.retain(|offered| offered.name() == group);
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

/// A TLS connection for `name`; `None`: the handshake failed.
async fn connect(port: u16, config: rustls::ClientConfig, name: &str) -> Option<Stream> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    connector.connect(name.to_string().try_into().unwrap(), tcp).await.ok()
}

/// A GET for `host` on the connection, which stays open: the status and the body.
async fn get(stream: &mut Stream, host: &str) -> (u16, String) {
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1, "the connection ended");
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.unwrap();
    (status, String::from_utf8(body).unwrap())
}

fn caddyfile(dir: &Path, options: &str) -> String {
    let d = dir.display().to_string().replace('\\', "/");
    format!(
        "strict.test:0 {{
\ttls {d}/server.pem {d}/server.key {{
{options}
\t}}
\trespond \"strict\"
}}
open.test:0 {{
\ttls {d}/server.pem {d}/server.key
\trespond \"open\"
}}
"
    )
}

fn load(text: &str) -> webfast_core::config::Config {
    let file = webfast_core::caddyfile::parse_str(text, Path::new("Caddyfile")).unwrap();
    webfast_core::load_parsed(&file, 1 << 20).unwrap()
}

async fn start(text: &str) -> Running {
    server::start(load(text)).await.unwrap()
}

#[tokio::test]
async fn a_site_with_protocols_takes_only_the_handshakes_it_names() {
    let dir = tempfile::tempdir().unwrap();
    let root = certificate(dir.path());
    let mut running = start(&caddyfile(dir.path(), "\t\tprotocols tls1.3")).await;
    let port = running.bound[0].1.port();
    let client = |versions| client_config(&root, versions, None, b"http/1.1");

    // TLS 1.2: not for the site that wants TLS 1.3, as before for the other.
    assert!(connect(port, client(OLD), "strict.test").await.is_none());
    let mut old = connect(port, client(OLD), "open.test").await.unwrap();
    assert_eq!(get(&mut old, "open.test").await, (200, "open".to_string()));
    // A request for the strict site over that connection is sent away, and so is one for the
    // other site over a connection opened for the strict one.
    assert_eq!(get(&mut old, "strict.test").await, (421, String::new()));
    let mut new = connect(port, client(NEW), "strict.test").await.unwrap();
    assert_eq!(get(&mut new, "strict.test").await, (200, "strict".to_string()));
    assert_eq!(get(&mut new, "open.test").await, (421, String::new()));

    // A reload that takes the option off: TLS 1.2 is taken again, and the connection opened
    // under the old parameters is sent away by the site that no longer has them.
    running.reload(load(&caddyfile(dir.path(), ""))).await.unwrap();
    let mut again = connect(port, client(OLD), "strict.test").await.unwrap();
    assert_eq!(get(&mut again, "strict.test").await, (200, "strict".to_string()));
    assert_eq!(get(&mut again, "open.test").await, (200, "open".to_string()));
    assert_eq!(get(&mut new, "strict.test").await, (421, String::new()));
    running.shutdown(Duration::from_secs(1)).await;
}

/// One request over HTTP/3 for `host`; `None`: the handshake failed.
async fn h3_status(port: u16, config: rustls::ClientConfig, host: &str) -> Option<u16> {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(config).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let conn = endpoint
        .connect(SocketAddr::from(([127, 0, 0, 1], port)), host)
        .unwrap()
        .await
        .ok()?;
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let request = http::Request::get(format!("https://{host}:{port}/")).body(()).unwrap();
    let mut stream = send_request.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let status = stream.recv_response().await.unwrap().status().as_u16();
    drop(send_request);
    drive.abort();
    endpoint.close(0u32.into(), b"done");
    Some(status)
}

#[tokio::test]
async fn curves_and_ciphers_narrow_the_site_and_http3_takes_the_common_curves() {
    use rustls::NamedGroup::{X25519, secp384r1};
    let dir = tempfile::tempdir().unwrap();
    let root = certificate(dir.path());
    let options = "\t\tcurves secp384r1\n\t\tciphers TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
    let mut running = start(&caddyfile(dir.path(), options)).await;
    let port = running.bound[0].1.port();
    let client = |versions, group| client_config(&root, versions, Some(group), b"http/1.1");

    // Over TCP, by site: only the curve named for the one, any for the other.
    for versions in [OLD, NEW] {
        assert!(connect(port, client(versions, X25519), "strict.test").await.is_none());
        let mut curved = connect(port, client(versions, secp384r1), "strict.test").await.unwrap();
        assert_eq!(get(&mut curved, "strict.test").await.0, 200);
        assert!(connect(port, client(versions, X25519), "open.test").await.is_some());
    }
    // `ciphers`: the TLS 1.2 handshake of the site went on with the suite named.
    let old = connect(port, client(OLD, secp384r1), "strict.test").await.unwrap();
    assert_eq!(
        old.get_ref().1.negotiated_cipher_suite().map(|suite| suite.suite()),
        Some(rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
    );

    // HTTP/3, one configuration for the port: the curve both sites allow, whichever is asked
    // for, and no 421 there.
    let quic = |group| client_config(&root, NEW, Some(group), b"h3");
    assert_eq!(h3_status(port, quic(secp384r1), "strict.test").await, Some(200));
    assert_eq!(h3_status(port, quic(secp384r1), "open.test").await, Some(200));
    assert_eq!(h3_status(port, quic(X25519), "open.test").await, None);

    // A reload to another curve: HTTP/3 goes on with it.
    running
        .reload(load(&caddyfile(dir.path(), "\t\tcurves x25519")))
        .await
        .unwrap();
    assert_eq!(h3_status(port, quic(X25519), "open.test").await, Some(200));
    assert_eq!(h3_status(port, quic(secp384r1), "open.test").await, None);
    assert!(connect(port, client(NEW, secp384r1), "strict.test").await.is_none());
    running.shutdown(Duration::from_secs(1)).await;
}
