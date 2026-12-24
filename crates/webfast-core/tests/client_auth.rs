//! Client certificates (`tls { client_auth { … } }`, src/client_auth.rs) through the server: a
//! site that asks for them next to one that does not, on one port and with one certificate —
//! who gets in, what the placeholders give, a request for the guarded site over a connection
//! opened for the other (421), HTTP/3 (421, and not offered), a reload that changes the pool,
//! a responder (`ocsp`) that says nothing, and what the Caddyfile may say.
#![cfg(feature = "client-auth")]

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use webfast_core::server::{self, Running};

type Shown = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);
type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// A certificate authority of the test's own; `dir` holds `<name>.pem`.
struct Authority {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
}

impl Authority {
    fn new(dir: &Path, name: &str) -> Authority {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(dir.join(format!("{name}.pem")), cert.pem()).unwrap();
        Authority {
            der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    /// A client's certificate: `CN=<name>`, the DNS name `<name>.clients.test`, serial 77.
    fn client(&self, name: &str) -> Shown {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![format!("{name}.clients.test")]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.serial_number = Some(SerialNumber::from(77u64));
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    /// The server's certificate for the test's sites, as `server.pem` and `server.key` of `dir`.
    fn server(&self, dir: &Path) {
        let key = KeyPair::generate().unwrap();
        let names = ["secure.test", "open.test", "also.test"].map(str::to_string);
        let cert = CertificateParams::new(names.to_vec())
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        std::fs::write(dir.join("server.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("server.key"), key.serialize_pem()).unwrap();
    }
}

fn client_config(roots: &Authority, shown: Option<Shown>, alpn: &[u8]) -> rustls::ClientConfig {
    let mut store = rustls::RootCertStore::empty();
    store.add(roots.der.clone()).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store);
    let mut config = match shown {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

/// A TLS connection for `name`; `None`: the handshake failed.
async fn connect(port: u16, roots: &Authority, shown: Option<Shown>, name: &str) -> Option<Stream> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(roots, shown, b"http/1.1")));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    connector.connect(name.to_string().try_into().unwrap(), tcp).await.ok()
}

/// A GET for `host` on the connection, which stays open: the status, the head and the body.
/// `None`: the connection ended instead (a client certificate that is not taken shows here,
/// after a TLS 1.3 handshake the client already holds for done).
async fn get(stream: &mut Stream, host: &str) -> Option<(u16, String, String)> {
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.ok()? == 0 {
            return None;
        }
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
    stream.read_exact(&mut body).await.ok()?;
    Some((status, head.to_ascii_lowercase(), String::from_utf8(body).unwrap()))
}

/// One request on a connection of its own: the status and the body, or `None` when the client
/// was not let in.
async fn fetch(port: u16, roots: &Authority, shown: Option<Shown>, host: &str) -> Option<(u16, String)> {
    let mut stream = connect(port, roots, shown, host).await?;
    get(&mut stream, host).await.map(|(status, _, body)| (status, body))
}

fn caddyfile(dir: &Path, client_auth: &str) -> String {
    let d = dir.display().to_string().replace('\\', "/");
    format!(
        "secure.test:0, also.test:0 {{
\ttls {d}/server.pem {d}/server.key {{
\t\tclient_auth {{
{client_auth}
\t\t}}
\t}}
\trespond \"{{tls_client_subject}}|{{tls_client_serial}}|{{http.request.tls.client.san.dns_names.0}}|{{tls_client_issuer}}\"
}}
open.test:0 {{
\ttls {d}/server.pem {d}/server.key
\trespond \"open\"
}}
"
    )
}

async fn start(text: &str) -> Running {
    let file = webfast_core::caddyfile::parse_str(text, Path::new("Caddyfile")).unwrap();
    server::start(webfast_core::load_parsed(&file, 1 << 20).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_site_with_client_auth_takes_only_clients_with_a_certificate_of_its_pool() {
    let dir = tempfile::tempdir().unwrap();
    let (ours, other) = (Authority::new(dir.path(), "ours"), Authority::new(dir.path(), "other"));
    ours.server(dir.path());
    let d = dir.path().display().to_string().replace('\\', "/");
    let running = start(&caddyfile(dir.path(), &format!("\t\t\ttrust_pool file {d}/ours.pem"))).await;
    let port = running.bound[0].1.port();

    // With a certificate of the pool: in, and the placeholders tell whose it is.
    let mut alice = connect(port, &ours, Some(ours.client("alice")), "secure.test")
        .await
        .unwrap();
    let (status, head, body) = get(&mut alice, "secure.test").await.unwrap();
    assert_eq!((status, body.as_str()), (200, "CN=alice|77|alice.clients.test|CN=ours"));
    // HTTP/3 asks for no certificate: not offered for this site, offered for the other.
    assert!(!head.contains("alt-svc"), "{head}");
    // The other site of the same policy, and the one without, over this connection.
    assert_eq!(get(&mut alice, "also.test").await.unwrap().0, 200);
    let (status, head, body) = get(&mut alice, "open.test").await.unwrap();
    assert_eq!((status, body.as_str()), (200, "open"));
    assert!(head.contains("alt-svc"), "{head}");

    // Without one, or with one of another authority: not in.
    assert_eq!(fetch(port, &ours, None, "secure.test").await, None);
    assert_eq!(
        fetch(port, &ours, Some(other.client("mallory")), "secure.test").await,
        None
    );

    // The site without `client_auth` asks nobody; a request for the guarded site over a
    // connection opened for it is sent away (421), with or without the Host check.
    let mut open = connect(port, &ours, None, "open.test").await.unwrap();
    assert_eq!(get(&mut open, "open.test").await.unwrap().2, "open");
    let (status, _, body) = get(&mut open, "secure.test").await.unwrap();
    assert_eq!((status, body.as_str()), (421, ""));

    // HTTP/3: no certificate is asked for, so the guarded site answers 421 there.
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let quic =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config(&ours, Some(ours.client("alice")), b"h3"))
            .unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    for (host, expected) in [("secure.test", 421), ("open.test", 200)] {
        let conn = endpoint
            .connect(SocketAddr::from(([127, 0, 0, 1], port)), host)
            .unwrap()
            .await
            .unwrap();
        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        let request = http::Request::get(format!("https://{host}:{port}/")).body(()).unwrap();
        let mut stream = send_request.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), expected, "{host}");
        drop(send_request);
        drive.abort();
    }
    endpoint.close(0u32.into(), b"done");
    running.shutdown(Duration::from_secs(1)).await;
}

/// With `ocsp`, the responder is asked after the handshake and before the first request. What
/// it says when it answers is the unit tests' (src/client_auth/tests.rs); here it does not, and
/// the connection is served — or closed, where the responder is `required`.
#[tokio::test]
async fn a_responder_that_says_nothing_lets_nobody_in_unless_told_to() {
    let dir = tempfile::tempdir().unwrap();
    let ours = Authority::new(dir.path(), "ours");
    ours.server(dir.path());
    let d = dir.path().display().to_string().replace('\\', "/");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let responder = listener.local_addr().unwrap();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    request.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                // An OCSPRequest, posted as one.
                assert!(head.starts_with("post /status "), "{head}");
                assert!(head.contains("content-type: application/ocsp-request"), "{head}");
                assert_eq!(body.first(), Some(&0x30));
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = stream
                    .write_all(b"HTTP/1.1 503 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    let asking = |required: &str| {
        caddyfile(
            dir.path(),
            &format!(
                "\t\t\ttrust_pool file {d}/ours.pem\n\t\t\trevocation {{\n\t\t\t\tocsp http://{responder}/status{required}\n\t\t\t}}"
            ),
        )
    };

    let running = start(&asking(" {\n\t\t\t\t\trequired\n\t\t\t\t}")).await;
    let port = running.bound[0].1.port();
    let alice = ours.client("alice");
    let shown = || Some((alice.0.clone(), alice.1.clone_key()));
    assert_eq!(fetch(port, &ours, shown(), "secure.test").await, None);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The site without `client_auth` asks no responder.
    assert_eq!(fetch(port, &ours, None, "open.test").await.unwrap().0, 200);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    running.shutdown(Duration::from_secs(1)).await;

    let running = start(&asking("")).await;
    let port = running.bound[0].1.port();
    let (status, body) = fetch(port, &ours, shown(), "secure.test").await.unwrap();
    assert_eq!((status, body.as_str()), (200, "CN=alice|77|alice.clients.test|CN=ours"));
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    running.shutdown(Duration::from_secs(1)).await;
}

/// `vars` and `vars_regexp` (Caddy's matchers) on the certificate's placeholders: who gets
/// which route.
#[tokio::test]
async fn routes_are_chosen_by_what_the_certificate_says() {
    let dir = tempfile::tempdir().unwrap();
    let ours = Authority::new(dir.path(), "ours");
    ours.server(dir.path());
    let d = dir.path().display().to_string().replace('\\', "/");
    let text = format!(
        "secure.test:0 {{
	tls {d}/server.pem {d}/server.key {{
		client_auth {{
			trust_pool file {d}/ours.pem
		}}
	}}
	@named vars {{tls_client_subject}} CN=alice CN=carol
	@ops {{
		vars_regexp who {{http.request.tls.client.san.dns_names.0}} ^(ops-\\w+)\\.clients\\.test$
		vars_regexp {{tls_client_serial}} ^nothing$
	}}
	@both {{
		vars {{tls_client_serial}} 1 2
		vars {{tls_client_issuer}} CN=ours
		method POST
	}}
	respond @named \"named\"
	respond @ops \"ops {{re.who.1}}\"
	respond @both \"posted\"
	respond \"nobody\" 403
}}
"
    );
    let running = start(&text).await;
    let port = running.bound[0].1.port();
    for (name, expected) in [
        ("alice", (200, "named")),
        ("carol", (200, "named")),
        ("ops-eve", (200, "ops ops-eve")),
        // Neither a name on the list nor one of the pattern; `@both` wants a POST besides.
        ("bob", (403, "nobody")),
    ] {
        let (status, body) = fetch(port, &ours, Some(ours.client(name)), "secure.test")
            .await
            .unwrap();
        assert_eq!((status, body.as_str()), expected, "{name}");
    }
    running.shutdown(Duration::from_secs(1)).await;

    // A variable by its bare name is the `vars` directive's, which there is none of.
    for (line, why) in [
        ("@a vars subject x", "a placeholder is expected"),
        ("@a vars {tls_client_subject}", "vars <placeholder> <values…>"),
        (
            "@a vars_regexp {tls_client_subject}",
            "vars_regexp [<name>] <placeholder> <regexp>",
        ),
        ("@a vars_regexp {tls_client_subject} (", "invalid regexp"),
    ] {
        let text = format!(
            "a.test:0 {{
	tls {d}/server.pem {d}/server.key
	{line}
	respond @a x
}}
"
        );
        let file = webfast_core::caddyfile::parse_str(&text, Path::new("Caddyfile")).unwrap();
        let error = format!("{:#}", webfast_core::load_parsed(&file, 1 << 20).err().expect(line));
        assert!(error.contains(why), "{line}: {error}");
    }
}

#[tokio::test]
async fn the_modes_that_do_not_need_or_verify_a_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let (ours, other) = (Authority::new(dir.path(), "ours"), Authority::new(dir.path(), "other"));
    ours.server(dir.path());
    let d = dir.path().display().to_string().replace('\\', "/");
    // (client_auth, with a certificate of the pool, with another authority's, with none)
    let pool = format!("\t\t\ttrust_pool file {d}/ours.pem");
    let cases = [
        (
            format!("\t\t\tmode verify_if_given\n{pool}"),
            Some("CN=alice"),
            None,
            Some(""),
        ),
        (
            "\t\t\tmode request".to_string(),
            Some("CN=alice"),
            Some("CN=mallory"),
            Some(""),
        ),
        (
            "\t\t\tmode require".to_string(),
            Some("CN=alice"),
            Some("CN=mallory"),
            None,
        ),
        // As Caddy wrote the pool before `trust_pool`; the mode is then require_and_verify.
        (
            format!("\t\t\ttrusted_ca_cert_file {d}/ours.pem"),
            Some("CN=alice"),
            None,
            None,
        ),
    ];
    for (client_auth, known, unknown, none) in cases {
        let running = start(&caddyfile(dir.path(), &client_auth)).await;
        let port = running.bound[0].1.port();
        let subject = |answer: Option<(u16, String)>| {
            answer.map(|(status, body)| {
                assert_eq!(status, 200);
                body.split('|').next().unwrap().to_string()
            })
        };
        let got = subject(fetch(port, &ours, Some(ours.client("alice")), "secure.test").await);
        assert_eq!(got.as_deref(), known, "{client_auth}");
        let got = subject(fetch(port, &ours, Some(other.client("mallory")), "secure.test").await);
        assert_eq!(got.as_deref(), unknown, "{client_auth}");
        let got = subject(fetch(port, &ours, None, "secure.test").await);
        assert_eq!(got.as_deref(), none, "{client_auth}");
        running.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn a_reload_puts_another_pool_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (
        Authority::new(dir.path(), "first"),
        Authority::new(dir.path(), "second"),
    );
    first.server(dir.path());
    let d = dir.path().display().to_string().replace('\\', "/");
    let with = |pool: &str| caddyfile(dir.path(), &format!("\t\t\ttrust_pool file {d}/{pool}.pem"));
    let mut running = start(&with("first")).await;
    let port = running.bound[0].1.port();
    let mut kept = connect(port, &first, Some(first.client("alice")), "secure.test")
        .await
        .unwrap();
    assert_eq!(get(&mut kept, "secure.test").await.unwrap().0, 200);
    assert_eq!(
        fetch(port, &first, Some(second.client("bob")), "secure.test").await,
        None
    );

    let file = webfast_core::caddyfile::parse_str(&with("second"), Path::new("Caddyfile")).unwrap();
    running
        .reload(webfast_core::load_parsed(&file, 1 << 20).unwrap())
        .await
        .unwrap();
    // New connections meet the new pool; the one let in under the old is sent away to come again.
    assert_eq!(
        fetch(port, &first, Some(second.client("bob")), "secure.test")
            .await
            .map(|(status, body)| (status, body.split('|').next().unwrap().to_string())),
        Some((200, "CN=bob".to_string()))
    );
    assert_eq!(
        fetch(port, &first, Some(first.client("alice")), "secure.test").await,
        None
    );
    assert_eq!(get(&mut kept, "secure.test").await.unwrap().0, 421);

    // A pool that cannot be read stops the reload, and the running policy stays.
    let file = webfast_core::caddyfile::parse_str(&with("missing"), Path::new("Caddyfile")).unwrap();
    let refused = running.reload(webfast_core::load_parsed(&file, 1 << 20).unwrap()).await;
    assert!(format!("{:#}", refused.err().unwrap()).contains("missing.pem"));
    assert!(
        fetch(port, &first, Some(second.client("bob")), "secure.test")
            .await
            .is_some()
    );
    running.shutdown(Duration::from_secs(1)).await;
}

#[test]
fn what_the_caddyfile_may_say() {
    let dir = tempfile::tempdir().unwrap();
    let ours = Authority::new(dir.path(), "ours");
    ours.server(dir.path());
    let load = |client_auth: &str| {
        let file =
            webfast_core::caddyfile::parse_str(&caddyfile(dir.path(), client_auth), Path::new("Caddyfile")).unwrap();
        webfast_core::load_parsed(&file, 1 << 20).map(|_| ())
    };
    let d = dir.path().display().to_string().replace('\\', "/");
    let inline = {
        // The certificate in base64, as `trust_der` takes it.
        let pem = std::fs::read_to_string(dir.path().join("ours.pem")).unwrap();
        pem.lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>()
    };
    for good in [
        format!("trust_pool file {d}/ours.pem"),
        format!("trust_pool file {{\n pem_file {d}/ours.pem\n}}"),
        format!("trust_pool inline {{\n trust_der {inline}\n}}"),
        format!("trusted_ca_cert {inline}"),
        "trust_pool http https://pki.example.test/ca.pem".to_string(),
        "trust_pool http {\n endpoints https://pki.example.test/ca.pem\n refresh 10m\n max_stale 24h\n}".to_string(),
        "mode require".to_string(),
        format!("trust_pool http https://pki.example.test/ca.pem {{\n tls {{\n  ca file {d}/ours.pem\n }}\n}}"),
        format!(
            "trust_pool file {d}/ours.pem\nrevocation {{\n ocsp {{\n  tls {{\n   ca file {d}/ours.pem\n  }}\n }}\n}}"
        ),
        format!(
            "trust_pool file {d}/ours.pem\nrevocation {{\n crl https://pki.example.test/ca.crl {{\n  refresh 30m\n  max_stale 2h\n  required\n }}\n check chain\n}}"
        ),
        format!("trust_pool file {d}/ours.pem\nrevocation {{\n ocsp\n}}"),
        format!(
            "trust_pool file {d}/ours.pem\nrevocation {{\n crl\n ocsp {{\n  endpoints http://a.example.test http://b.example.test\n  required\n }}\n}}"
        ),
        format!("trust_pool file {d}/ours.pem\nrevocation {{\n crl {d}/ours.crl https://pki.example.test/ca.crl\n}}"),
        format!(
            "trust_pool file {d}/ours.pem\nrevocation {{\n crl https://pki.example.test/ca.crl\n ocsp http://ocsp.example.test\n}}"
        ),
    ] {
        load(&good).unwrap_or_else(|e| panic!("{good}: {e:#}"));
    }
    for (bad, why) in [
        ("mode verify_if_given".to_string(), "needs a trust_pool"),
        ("mode sometimes".to_string(), "mode request|require"),
        ("trust_pool pki_root local".to_string(), "pki_root"),
        ("trust_pool file".to_string(), "names no certificate"),
        ("trust_pool inline {\n trust_der AAAA\n}".to_string(), "base64"),
        (
            "trust_pool http ftp://pki.example.test/ca".to_string(),
            "http:// or https://",
        ),
        (
            "trust_pool http https://pki.example.test/ca {\n refresh 1s\n}".to_string(),
            "at least 10s",
        ),
        (
            "trust_pool http https://pki.example.test/ca {\n max_stale 1h\n}".to_string(),
            "max_stale needs refresh",
        ),
        (
            "trust_pool http https://pki.example.test/ca {\n tls {\n }\n}".to_string(),
            "tls: `ca file <PEM files…>`",
        ),
        (
            "trust_pool http https://pki.example.test/ca {\n tls {\n  insecure_skip_verify\n }\n}".to_string(),
            "tls: `ca file <PEM files…>`",
        ),
        (
            format!("trust_pool file {d}/ours.pem\nverifier leaf"),
            "verifier is not supported",
        ),
        (
            format!("trust_pool file {d}/ours.pem\nrevocation {{\n ocsp ldap://directory.test\n}}"),
            "http:// or https://",
        ),
        (
            format!("trust_pool file {d}/ours.pem\nrevocation {{\n ocsp\n ocsp http://ocsp.example.test\n}}"),
            "ocsp is given twice",
        ),
        (
            format!("trust_pool file {d}/ours.pem\nrevocation {{\n crl {{\n  max_stale 1h\n }}\n}}"),
            "max_stale needs required",
        ),
        (
            format!("trust_pool file {d}/ours.pem\nrevocation {{\n crl\n unknown allow\n}}"),
            "`check leaf|chain`",
        ),
        (
            format!("trust_pool file {d}/ours.pem\nrevocation {{\n}}"),
            "names neither",
        ),
        (
            "mode require\nrevocation {\n crl ca.crl\n}".to_string(),
            "a mode that verifies",
        ),
        (
            format!("trust_pool file {d}/ours.pem\ntrusted_ca_cert_file {d}/ours.pem"),
            "cannot be combined",
        ),
    ] {
        let error = format!("{:#}", load(&bad).err().unwrap_or_else(|| panic!("{bad}: accepted")));
        assert!(error.contains(why), "{bad}: {error}");
    }
    // Nothing in a tls block but what is read, and client_auth only for an HTTPS site.
    for (text, why) in [
        (
            format!("a.test:0 {{\n\ttls {d}/server.pem {d}/server.key {{\n\t\talpn h2\n\t}}\n}}\n"),
            "alpn is not supported",
        ),
        (
            "http://a.test:0 {\n\ttls {\n\t\tclient_auth {\n\t\t\tmode require\n\t\t}\n\t}\n}\n".to_string(),
            "needs an HTTPS site",
        ),
    ] {
        let file = webfast_core::caddyfile::parse_str(&text, Path::new("Caddyfile")).unwrap();
        let error = format!("{:#}", webfast_core::load_parsed(&file, 1 << 20).err().unwrap());
        assert!(error.contains(why), "{text}: {error}");
    }
}
