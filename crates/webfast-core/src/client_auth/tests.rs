use super::*;

#[test]
fn base64_pads_as_the_standard_does() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    for text in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
        let encoded = base64(text.as_bytes());
        assert_eq!(decode_base64(&encoded).unwrap(), text.as_bytes());
        assert_eq!(decode_base64(encoded.trim_end_matches('=')).unwrap(), text.as_bytes());
    }
    assert!(decode_base64("Zm9v!").is_none());
    assert!(decode_base64("Z").is_none());
}

#[test]
fn names_are_escaped_as_rfc_2253_has_it() {
    let mut out = String::new();
    escape_into(" Acme, Inc. ", &mut out);
    assert_eq!(out, "\\ Acme\\, Inc.\\ ");
}

#[test]
fn a_certificate_is_read_into_what_the_placeholders_give() {
    use rcgen::{CertificateParams, DnType, KeyPair, SanType};
    let mut params = CertificateParams::new(vec!["client.test".to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Example, Inc.");
    params.distinguished_name.push(DnType::CommonName, "alice");
    params
        .subject_alt_names
        .push(SanType::Rfc822Name("alice@example.test".try_into().unwrap()));
    params
        .subject_alt_names
        .push(SanType::IpAddress("10.1.2.3".parse().unwrap()));
    params
        .subject_alt_names
        .push(SanType::URI("spiffe://example.test/alice".try_into().unwrap()));
    params.serial_number = Some(rcgen::SerialNumber::from(4711u64));
    let cert = params
        .self_signed(&KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap())
        .unwrap();
    let read = ClientCert::parse(cert.der(), true).unwrap();
    assert_eq!(read.subject, "CN=alice,O=Example\\, Inc.");
    assert_eq!(read.issuer, read.subject);
    assert_eq!(read.serial, "4711");
    assert_eq!(read.dns_names, ["client.test"]);
    assert_eq!(read.emails, ["alice@example.test"]);
    assert_eq!(read.ips, ["10.1.2.3".parse::<IpAddr>().unwrap()]);
    assert_eq!(read.uris, ["spiffe://example.test/alice"]);
    assert_eq!(read.fingerprint.len(), 64);
    assert!(read.pem().starts_with("-----BEGIN CERTIFICATE-----\n"));
    assert_eq!(cert.pem().replace('\r', ""), read.pem());
}

#[test]
fn a_url_is_asked_when_its_time_has_come() {
    let now = Instant::now();
    let mut slot: Slot<()> = Slot::empty();
    assert!(slot.due(None, now));
    slot.tried = Some(now);
    assert!(!slot.due(None, now + Duration::from_secs(1)));
    assert!(slot.due(None, now + RETRY));
    slot.good = Some(now);
    assert!(!slot.due(None, now + Duration::from_secs(86_400)));
    assert!(!slot.due(Some(Duration::from_secs(600)), now + Duration::from_secs(599)));
    assert!(slot.due(Some(Duration::from_secs(600)), now + Duration::from_secs(600)));
}

// The policies against handshakes: a certificate authority of the test's own, the server's
// certificate and the clients' from it, and rustls on both ends in memory.

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

/// A certificate authority, and what a client shows: a certificate of it with `serial`.
struct Authority {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
    der: CertificateDer<'static>,
    /// Its key (PKCS#8), for what a test signs itself: a responder's answers.
    key: Vec<u8>,
}

type Shown = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// Authority Information Access naming `responder` as where to ask about a certificate:
/// { id-ad-ocsp, a URI }.
fn access(responder: &str) -> rcgen::CustomExtension {
    let method = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    let described = ocsp::tlv(0x30, &[&method, &ocsp::tlv(0x86, &[responder.as_bytes()])]);
    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], ocsp::tlv(0x30, &[&described]))
}

impl Authority {
    fn new(name: &str) -> Authority {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        Authority {
            pem: cert.pem(),
            der: cert.der().clone(),
            key: key.serialize_der(),
            issuer: Issuer::new(params, key),
        }
    }

    fn client(&self, serial: u64) -> Shown {
        self.client_naming(serial, None)
    }

    /// A client's certificate that names `responder` as where to ask about it.
    fn client_naming(&self, serial: u64, responder: Option<&str>) -> Shown {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["client.test".to_string()]).unwrap();
        params.serial_number = Some(SerialNumber::from(serial));
        if let Some(responder) = responder {
            params.custom_extensions.push(access(responder));
        }
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    /// A revocation list of the authority with `revoked` serials, good until `until` (a year).
    fn revoked(&self, revoked: &[u64], until: i32) -> String {
        rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(until, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: revoked
                .iter()
                .map(|serial| rcgen::RevokedCertParams {
                    serial_number: SerialNumber::from(*serial),
                    revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer)
        .unwrap()
        .pem()
        .unwrap()
    }
}

/// A port's certificates (one, for `localhost`, of `authority`) for the policies to be built over.
struct Port {
    dir: tempfile::TempDir,
    base: Base,
    roots: Arc<rustls::RootCertStore>,
}

impl Port {
    fn new(authority: &Authority) -> Port {
        let dir = tempfile::tempdir().unwrap();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&key, &authority.issuer)
            .unwrap();
        std::fs::write(dir.path().join("server.pem"), cert.pem()).unwrap();
        std::fs::write(dir.path().join("server.key"), key.serialize_pem()).unwrap();
        let spec = crate::config::CertSpec {
            hosts: Vec::new(),
            cert: dir.path().join("server.pem"),
            key: dir.path().join("server.key"),
            managed: false,
        };
        let resolver = CertResolver::new(vec![spec], false, &crate::tls::provider()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(authority.der.clone()).unwrap();
        Port {
            dir,
            base: Base {
                resolver: Arc::new(resolver),
                alpn: vec![b"http/1.1".to_vec()],
                params: None,
            },
            roots: Arc::new(roots),
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn policy(&self, spec: Spec) -> Arc<Policy> {
        Policy::new(Arc::new(spec), self.base.clone()).unwrap()
    }

    /// A handshake with the policy as it is now, the client showing `shown`: whether the server
    /// took it, and the certificate it then holds.
    fn handshake(&self, policy: &Policy, shown: Option<Shown>) -> std::result::Result<bool, rustls::Error> {
        let builder = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots.clone());
        let client = match shown {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        let mut server = rustls::ServerConnection::new(policy.config()).unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            let mut bytes = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut bytes).unwrap();
            }
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                server.read_tls(&mut rest).unwrap();
                server.process_new_packets()?;
            }
            let mut bytes = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut bytes).unwrap();
            }
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                client.read_tls(&mut rest).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
        Ok(server.peer_certificates().is_some_and(|chain| !chain.is_empty()))
    }
}

fn spec(mode: Mode, sources: Vec<Source>) -> Spec {
    Spec {
        mode,
        pool: Pool {
            sources,
            refresh: None,
            max_stale: None,
            ca: Vec::new(),
        },
        revocation: None,
    }
}

/// Lists of the configuration's own, `required`.
fn revocation(lists: Vec<Source>) -> Revocation {
    Revocation {
        crl: Some(checked(lists)),
        ocsp: None,
        chain: false,
    }
}

/// A way of asking with `sources`, `required`.
fn checked(sources: Vec<Source>) -> Checked {
    Checked {
        feed: Pool {
            sources,
            refresh: None,
            max_stale: None,
            ca: Vec::new(),
        },
        required: true,
    }
}

#[test]
fn each_mode_asks_and_verifies_as_caddy_has_it() {
    let (ours, other) = (Authority::new("ours"), Authority::new("other"));
    let port = Port::new(&ours);
    let pool = vec![Source::File(port.write("ca.pem", &ours.pem))];
    // (mode, a certificate of the pool, one of another authority, none)
    let expected = [
        (Mode::RequireAndVerify, Some(true), None, None),
        (Mode::VerifyIfGiven, Some(true), None, Some(false)),
        (Mode::Require, Some(true), Some(true), None),
        (Mode::Request, Some(true), Some(true), Some(false)),
    ];
    for (mode, known, unknown, none) in expected {
        let policy = port.policy(spec(mode, pool.clone()));
        assert_eq!(port.handshake(&policy, Some(ours.client(1))).ok(), known, "{mode:?}");
        assert_eq!(port.handshake(&policy, Some(other.client(1))).ok(), unknown, "{mode:?}");
        assert_eq!(port.handshake(&policy, None).ok(), none, "{mode:?}");
        // No session is resumed: every handshake meets the verifier (`handshake` checks it).
        assert_eq!(port.handshake(&policy, Some(ours.client(1))).ok(), known, "{mode:?}");
    }
}

#[tokio::test]
async fn a_pool_file_written_again_is_read_again() {
    let (first, second) = (Authority::new("first"), Authority::new("second"));
    let port = Port::new(&first);
    let file = port.write("ca.pem", &first.pem);
    let policy = port.policy(spec(Mode::RequireAndVerify, vec![Source::File(file)]));
    assert!(port.handshake(&policy, Some(first.client(1))).is_ok());
    assert!(port.handshake(&policy, Some(second.client(1))).is_err());

    // Both authorities, then the second alone.
    port.write("ca.pem", &format!("{}{}", first.pem, second.pem));
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(first.client(1))).is_ok());
    assert!(port.handshake(&policy, Some(second.client(1))).is_ok());
    port.write("ca.pem", &second.pem);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(first.client(1))).is_err());
    assert!(port.handshake(&policy, Some(second.client(1))).is_ok());

    // A file that is no certificate any more: what it gave stays.
    port.write("ca.pem", "not a certificate, and longer than one line of nothing");
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(second.client(1))).is_ok());
}

#[tokio::test]
async fn a_revoked_certificate_is_refused_and_the_list_read_again() {
    let (ours, other) = (Authority::new("ours"), Authority::new("other"));
    let port = Port::new(&ours);
    let pool = vec![Source::File(port.write("ca.pem", &ours.pem))];
    let list = port.write("ca.crl", &ours.revoked(&[7], 2099));
    let mut with = spec(Mode::RequireAndVerify, pool.clone());
    with.revocation = Some(revocation(vec![Source::File(list.clone())]));
    let policy = port.policy(with.clone());
    assert!(port.handshake(&policy, Some(ours.client(7))).is_err());
    assert!(port.handshake(&policy, Some(ours.client(8))).is_ok());

    // 8 is taken back too.
    port.write("ca.crl", &ours.revoked(&[7, 8, 1000], 2099));
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(8))).is_err());
    assert!(port.handshake(&policy, Some(ours.client(9))).is_ok());

    // A list past its nextUpdate tells nothing, unless `expired allow`.
    port.write("old.crl", &ours.revoked(&[7], 2021));
    let mut old = with.clone();
    old.revocation = Some(revocation(vec![Source::File(port.dir.path().join("old.crl"))]));
    assert!(port.handshake(&port.policy(old.clone()), Some(ours.client(8))).is_err());
    old.revocation.as_mut().unwrap().crl.as_mut().unwrap().required = false;
    let policy = port.policy(old);
    assert!(port.handshake(&policy, Some(ours.client(8))).is_ok());
    assert!(port.handshake(&policy, Some(ours.client(7))).is_err());

    // A list of another authority says nothing of ours: refused, unless `unknown allow`.
    port.write("other.crl", &other.revoked(&[7], 2099));
    let mut unknown = with;
    unknown.revocation = Some(revocation(vec![Source::File(port.dir.path().join("other.crl"))]));
    assert!(
        port.handshake(&port.policy(unknown.clone()), Some(ours.client(8)))
            .is_err()
    );
    unknown.revocation.as_mut().unwrap().crl.as_mut().unwrap().required = false;
    assert!(port.handshake(&port.policy(unknown), Some(ours.client(7))).is_ok());
}

/// An HTTP server that answers every request with what `answer` holds now: a status and a body.
async fn endpoint(answer: Arc<Mutex<(u16, String)>>) -> http::Uri {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let (status, body) = answer.lock().unwrap().clone();
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/ca").parse().unwrap()
}

/// As if the last asking were long ago: the next `refresh` asks again.
fn rested(policy: &Policy) {
    let mut material = policy.material.lock().unwrap();
    for slot in &mut material.roots {
        slot.tried = None;
    }
    for slot in &mut material.lists {
        slot.tried = None;
    }
}

#[tokio::test]
async fn a_pool_from_a_url_is_fetched_refreshed_and_dropped_when_too_old() {
    let (first, second) = (Authority::new("first"), Authority::new("second"));
    let port = Port::new(&first);
    let answer = Arc::new(Mutex::new((503, String::new())));
    let url = endpoint(answer.clone()).await;
    let mut fetched = spec(Mode::RequireAndVerify, vec![Source::Url(url)]);
    fetched.pool.refresh = Some(Duration::from_secs(10));
    fetched.pool.max_stale = Some(Duration::from_secs(3600));
    let policy = port.policy(fetched);

    // Nothing fetched yet: nobody is let in.
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(first.client(1))).is_err());

    // The endpoint answers: asked again once the pause is over, and not before.
    *answer.lock().unwrap() = (200, first.pem.clone());
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(first.client(1))).is_err());
    rested(&policy);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(first.client(1))).is_ok());

    // Not yet due again: the endpoint's new answer is not seen.
    *answer.lock().unwrap() = (200, second.pem.clone());
    rested(&policy);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(second.client(1))).is_err());
    // Due (its last good answer made old), and the pool is the new one.
    let long_ago = |by: u64| Instant::now().checked_sub(Duration::from_secs(by));
    let Some(old) = long_ago(60) else { return };
    policy.material.lock().unwrap().roots[0].good = Some(old);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(second.client(1))).is_ok());
    assert!(port.handshake(&policy, Some(first.client(1))).is_err());

    // The endpoint fails: what it gave stays, until it is older than max_stale.
    *answer.lock().unwrap() = (500, String::new());
    policy.material.lock().unwrap().roots[0].good = Some(old);
    rested(&policy);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(second.client(1))).is_ok());
    let Some(older) = long_ago(7200) else { return };
    policy.material.lock().unwrap().roots[0].good = Some(older);
    rested(&policy);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(second.client(1))).is_err());
}

#[tokio::test]
async fn a_revocation_list_from_a_url_that_does_not_answer_lets_nobody_in() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let answer = Arc::new(Mutex::new((404, String::new())));
    let url = endpoint(answer.clone()).await;
    let mut with = spec(
        Mode::RequireAndVerify,
        vec![Source::File(port.write("ca.pem", &ours.pem))],
    );
    with.revocation = Some(revocation(vec![Source::Url(url.clone())]));
    let policy = port.policy(with.clone());
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(8))).is_err());

    *answer.lock().unwrap() = (200, ours.revoked(&[7], 2099));
    rested(&policy);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(8))).is_ok());
    assert!(port.handshake(&policy, Some(ours.client(7))).is_err());

    // With `unknown allow`, a list that cannot be had stops nobody.
    *answer.lock().unwrap() = (404, String::new());
    with.revocation.as_mut().unwrap().crl.as_mut().unwrap().required = false;
    let policy = port.policy(with);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(7))).is_ok());
}

#[tokio::test]
async fn a_handshake_gets_the_policy_of_the_site_its_name_goes_to() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let strict = Arc::new(spec(
        Mode::RequireAndVerify,
        vec![Source::File(port.write("ca.pem", &ours.pem))],
    ));
    let lax = Arc::new(spec(Mode::Request, Vec::new()));
    let hosts = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();
    // In the routing's order: exact names, wildcards, the site for any host.
    let sites = [
        (hosts(&["api.example.test"]), Some(&strict)),
        (hosts(&["open.example.test"]), None),
        (hosts(&["*.example.test"]), Some(&lax)),
        (hosts(&["other.test"]), Some(&strict)),
    ];
    let listed = || sites.iter().map(|(hosts, spec)| (hosts.as_slice(), *spec, None));
    let policies = Policies::build(listed(), &port.base, None).await.unwrap().unwrap();
    let mode = |name: Option<&str>| policies.for_name(name).map(|policy| policy.spec.mode);
    assert_eq!(mode(Some("api.example.test")), Some(Mode::RequireAndVerify));
    assert_eq!(mode(Some("API.Example.Test")), Some(Mode::RequireAndVerify));
    assert_eq!(mode(Some("open.example.test")), None);
    assert_eq!(mode(Some("www.example.test")), Some(Mode::Request));
    assert_eq!(mode(Some("nobody.test")), None);
    assert_eq!(mode(None), None);
    // Two sites with the same `client_auth` share a policy; a reload keeps it, with what it read.
    let first = policies.for_name(Some("api.example.test")).unwrap();
    assert!(Arc::ptr_eq(first, policies.for_name(Some("other.test")).unwrap()));
    let again = Policies::build(listed(), &port.base, Some(&policies))
        .await
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(first, again.for_name(Some("api.example.test")).unwrap()));
    // No site with one: no policies at all.
    let none = [(hosts(&["a.test"]), None::<&Arc<Spec>>)];
    let built = Policies::build(
        none.iter().map(|(hosts, spec)| (hosts.as_slice(), *spec, None)),
        &port.base,
        None,
    )
    .await;
    assert!(built.unwrap().is_none());
}

// OCSP: a responder of the test's own, which signs what the test tells it to.

use std::sync::atomic::{AtomicUsize, Ordering};

const GOOD: &[u8] = &[0x80, 0x00];
const UNKNOWN: &[u8] = &[0x82, 0x00];
/// RevokedInfo: taken back on 1 January 2021.
const REVOKED: &[u8] = &[
    0xa1, 0x11, 0x18, 0x0f, b'2', b'0', b'2', b'1', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
];
const THEN: &str = "20200101000000Z";
const FAR: &str = "20990101000000Z";

/// ECDSA P-256 with SHA-256 by a key in PKCS#8, as rcgen makes them.
fn sign(key: &[u8], message: &[u8]) -> Vec<u8> {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key).unwrap();
    key.sign(&aws_lc_rs::rand::SystemRandom::new(), message)
        .unwrap()
        .as_ref()
        .to_vec()
}

impl Authority {
    /// The authority's own answer about `cert`.
    fn answers(&self, cert: &[u8], status: &[u8], next_update: Option<&str>) -> Vec<u8> {
        let query = ocsp::query(cert, &self.der).unwrap();
        ocsp::tests::response(&query, status, THEN, next_update, &|data| sign(&self.key, data), &[])
    }

    /// A certificate of the authority's for a responder, with its key; `signing`: whether it
    /// is given for signing answers.
    fn delegate(&self, signing: bool) -> (CertificateDer<'static>, Vec<u8>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "responder");
        if signing {
            params
                .extended_key_usages
                .push(rcgen::ExtendedKeyUsagePurpose::OcspSigning);
        }
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (cert.der().clone(), key.serialize_der())
    }

    /// An authority under this one, with the certificate this one gave it.
    fn under(&self, name: &str) -> Authority {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        Authority {
            pem: cert.pem(),
            der: cert.der().clone(),
            key: key.serialize_der(),
            issuer: Issuer::new(params, key),
        }
    }
}

type Respond = Arc<dyn Fn(&[u8]) -> (u16, Vec<u8>) + Send + Sync>;

/// An HTTP server that answers each POST with what `respond` makes of its body; with it, how
/// many it answered.
async fn responder(respond: Respond) -> (http::Uri, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (respond, count) = (respond.clone(), count.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                assert!(head.starts_with("post "), "{head}");
                assert!(head.contains("content-type: application/ocsp-request"), "{head}");
                let length: usize = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                count.fetch_add(1, Ordering::SeqCst);
                let (status, answer) = respond(&body);
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/ocsp-response\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    answer.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&answer).await;
            });
        }
    });
    (format!("http://{addr}/ocsp").parse().unwrap(), asked)
}

/// A responder that gives `answer` as it is now, whatever it is asked.
async fn answering(answer: Arc<Mutex<(u16, Vec<u8>)>>) -> (http::Uri, Arc<AtomicUsize>) {
    responder(Arc::new(move |_| answer.lock().unwrap().clone())).await
}

fn asking(port: &Port, authority: &Authority, responders: Vec<Source>) -> Spec {
    let mut with = spec(
        Mode::RequireAndVerify,
        vec![Source::File(port.write("ca.pem", &authority.pem))],
    );
    with.revocation = Some(Revocation {
        crl: None,
        ocsp: Some(checked(responders)),
        chain: false,
    });
    with
}

/// As if every answer kept were due to be asked for again.
fn forgotten(policy: &Policy) {
    let Some(past) = Instant::now().checked_sub(Duration::from_secs(1)) else {
        return;
    };
    for seen in policy.answers.lock().unwrap().values_mut() {
        seen.again = past;
    }
}

#[tokio::test]
async fn a_responder_is_asked_and_its_answer_kept() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let (chain, key) = ours.client(7);
    let answer = Arc::new(Mutex::new((200, ours.answers(&chain[0], GOOD, Some(FAR)))));
    let (url, asked) = answering(answer.clone()).await;
    let with = asking(&port, &ours, vec![Source::Url(url)]);
    let policy = port.policy(with.clone());

    // Without a list the handshake is not what refuses: the responder speaks afterwards.
    assert!(port.handshake(&policy, Some((chain.clone(), key))).is_ok());
    assert_eq!(policy.status(&chain).await, Ok(()));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // The answer is kept: nobody is asked for the next connection.
    *answer.lock().unwrap() = (200, ours.answers(&chain[0], REVOKED, Some(FAR)));
    assert_eq!(policy.status(&chain).await, Ok(()));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // Asked again when its time has come, and the certificate is taken back by now.
    forgotten(&policy);
    assert!(policy.status(&chain).await.unwrap_err().contains("revoked"));
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    // A responder that then fails does not give it back.
    *answer.lock().unwrap() = (500, Vec::new());
    forgotten(&policy);
    assert!(policy.status(&chain).await.unwrap_err().contains("revoked"));

    // A certificate the responder does not know, and a responder that fails: nobody is let in,
    // unless `unknown allow`.
    for said in [(200, ours.answers(&chain[0], UNKNOWN, Some(FAR))), (500, Vec::new())] {
        *answer.lock().unwrap() = said;
        let strict = port.policy(with.clone());
        assert!(strict.status(&chain).await.unwrap_err().contains("says nothing of it"));
        // Not asked again within the pause.
        let before = asked.load(Ordering::SeqCst);
        assert!(strict.status(&chain).await.is_err());
        assert_eq!(asked.load(Ordering::SeqCst), before);
        let mut lax = with.clone();
        lax.revocation.as_mut().unwrap().ocsp.as_mut().unwrap().required = false;
        assert_eq!(port.policy(lax).status(&chain).await, Ok(()));
    }

    // No certificate shown (`verify_if_given`): nothing to ask.
    assert_eq!(policy.status(&[]).await, Ok(()));
}

#[tokio::test]
async fn a_good_answer_stands_until_its_next_update_while_the_responder_is_silent() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let (chain, _) = ours.client(7);
    let answer = Arc::new(Mutex::new((200, ours.answers(&chain[0], GOOD, Some(FAR)))));
    let (url, _) = answering(answer.clone()).await;
    let policy = port.policy(asking(&port, &ours, vec![Source::Url(url.clone())]));
    assert_eq!(policy.status(&chain).await, Ok(()));
    *answer.lock().unwrap() = (503, Vec::new());
    forgotten(&policy);
    assert_eq!(policy.status(&chain).await, Ok(()));
    // Past that answer's nextUpdate it tells nothing any more.
    let Some(past) = Instant::now().checked_sub(Duration::from_secs(1)) else {
        return;
    };
    for seen in policy.answers.lock().unwrap().values_mut() {
        seen.until = Some(past);
    }
    forgotten(&policy);
    assert!(policy.status(&chain).await.is_err());

    // An answer that named no nextUpdate is gone by for `refresh`, and not while it fails.
    *answer.lock().unwrap() = (200, ours.answers(&chain[0], GOOD, None));
    let policy = port.policy(asking(&port, &ours, vec![Source::Url(url)]));
    assert_eq!(policy.status(&chain).await, Ok(()));
    *answer.lock().unwrap() = (503, Vec::new());
    assert_eq!(policy.status(&chain).await, Ok(()));
    forgotten(&policy);
    assert!(policy.status(&chain).await.is_err());
}

#[tokio::test]
async fn an_answer_is_taken_only_from_the_issuer_or_whom_it_gave_the_right() {
    let (ours, other) = (Authority::new("ours"), Authority::new("other"));
    let port = Port::new(&ours);
    let (chain, _) = ours.client(7);
    let query = ocsp::query(&chain[0], &ours.der).unwrap();
    let answer = Arc::new(Mutex::new((200, Vec::new())));
    let (url, _) = answering(answer.clone()).await;
    let with = asking(&port, &ours, vec![Source::Url(url)]);
    let said = |bytes: Vec<u8>| {
        *answer.lock().unwrap() = (200, bytes);
        let (policy, chain) = (port.policy(with.clone()), chain.clone());
        async move { policy.status(&chain).await }
    };

    let signed_by = |key: &[u8], certs: &[&[u8]], status: &[u8], next: Option<&str>| {
        ocsp::tests::response(&query, status, THEN, next, &|data| sign(key, data), certs)
    };
    // Another authority's signature.
    let refused = said(signed_by(&other.key, &[], GOOD, Some(FAR))).await.unwrap_err();
    assert!(refused.contains("signed neither"), "{refused}");
    // A certificate the issuer gave for signing answers, sent along.
    let (delegate, key) = ours.delegate(true);
    assert_eq!(said(signed_by(&key, &[&delegate], GOOD, Some(FAR))).await, Ok(()));
    assert!(
        said(signed_by(&key, &[&delegate], REVOKED, Some(FAR)))
            .await
            .unwrap_err()
            .contains("revoked")
    );
    // Not sent along; one the issuer gave for something else; one of another authority.
    assert!(said(signed_by(&key, &[], GOOD, Some(FAR))).await.is_err());
    let (plain, plain_key) = ours.delegate(false);
    assert!(said(signed_by(&plain_key, &[&plain], GOOD, Some(FAR))).await.is_err());
    let (foreign, foreign_key) = other.delegate(true);
    assert!(
        said(signed_by(&foreign_key, &[&foreign], GOOD, Some(FAR)))
            .await
            .is_err()
    );

    // An answer about another certificate.
    let (another, _) = ours.client(8);
    let refused = said(ours.answers(&another[0], GOOD, Some(FAR))).await.unwrap_err();
    assert!(refused.contains("not about the certificate"), "{refused}");
    // Past its nextUpdate, of a time to come, and no OCSP at all.
    let refused = said(ours.answers(&chain[0], GOOD, Some("20210101000000Z")))
        .await
        .unwrap_err();
    assert!(refused.contains("past its nextUpdate"), "{refused}");
    let early = ocsp::tests::response(
        &query,
        GOOD,
        "20980101000000Z",
        Some(FAR),
        &|data| sign(&ours.key, data),
        &[],
    );
    assert!(said(early).await.unwrap_err().contains("yet to come"));
    assert!(
        said(b"<html>".to_vec())
            .await
            .unwrap_err()
            .contains("not an OCSP response")
    );
    // tryLater.
    assert!(
        said(vec![0x30, 0x03, 0x0a, 0x01, 0x03])
            .await
            .unwrap_err()
            .contains("tryLater")
    );

    // `expired allow`: an answer past its nextUpdate still counts.
    let mut lax = with.clone();
    lax.revocation.as_mut().unwrap().ocsp.as_mut().unwrap().required = false;
    *answer.lock().unwrap() = (200, ours.answers(&chain[0], GOOD, Some("20210101000000Z")));
    assert_eq!(port.policy(lax).status(&chain).await, Ok(()));
}

#[tokio::test]
async fn the_responder_a_certificate_names_is_asked() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let answer = Arc::new(Mutex::new((200, Vec::new())));
    let (url, asked) = answering(answer.clone()).await;
    let (chain, _) = ours.client_naming(7, Some(&url.to_string()));
    *answer.lock().unwrap() = (200, ours.answers(&chain[0], GOOD, Some(FAR)));
    let with = asking(&port, &ours, Vec::new());
    assert_eq!(port.policy(with.clone()).status(&chain).await, Ok(()));
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // A certificate that names none, or something that is no HTTP URL.
    let (silent, _) = ours.client(8);
    let refused = port.policy(with.clone()).status(&silent).await.unwrap_err();
    assert!(refused.contains("names no responder"), "{refused}");
    let (odd, _) = ours.client_naming(9, Some("ldap://directory.test/ocsp"));
    let refused = port.policy(with).status(&odd).await.unwrap_err();
    assert!(refused.contains("no HTTP URL"), "{refused}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn check_chain_asks_about_the_certificates_between_too() {
    let root = Authority::new("root");
    let middle = root.under("middle");
    let port = Port::new(&root);
    let (leaf, _) = middle.client(7);
    let chain = vec![leaf[0].clone(), middle.der.clone()];
    let about_leaf = ocsp::query(&chain[0], &middle.der).unwrap().request;
    let about_middle = ocsp::query(&middle.der, &root.der).unwrap().request;
    let middle_status = Arc::new(Mutex::new(GOOD));
    let answers = {
        let leaf_good = middle.answers(&chain[0], GOOD, Some(FAR));
        let middle_good = root.answers(&middle.der, GOOD, Some(FAR));
        let middle_revoked = root.answers(&middle.der, REVOKED, Some(FAR));
        let (about_leaf, about_middle, middle_status) =
            (about_leaf.clone(), about_middle.clone(), middle_status.clone());
        move |body: &[u8]| {
            if body == about_leaf {
                (200, leaf_good.clone())
            } else if body == about_middle && *middle_status.lock().unwrap() == GOOD {
                (200, middle_good.clone())
            } else if body == about_middle {
                (200, middle_revoked.clone())
            } else {
                (400, Vec::new())
            }
        }
    };
    let (url, asked) = responder(Arc::new(answers)).await;
    let mut with = asking(&port, &root, vec![Source::Url(url)]);

    // The client's certificate alone.
    assert_eq!(port.policy(with.clone()).status(&chain).await, Ok(()));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // The one between it and the pool too; the pool's own is asked about by nobody.
    with.revocation.as_mut().unwrap().chain = true;
    let policy = port.policy(with.clone());
    assert_eq!(policy.status(&chain).await, Ok(()));
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    assert_eq!(policy.status(&chain).await, Ok(()));
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    *middle_status.lock().unwrap() = REVOKED;
    assert!(
        port.policy(with.clone())
            .status(&chain)
            .await
            .unwrap_err()
            .contains("revoked")
    );

    // A certificate that does not lead to the pool (the one between is not shown) is asked
    // about nowhere.
    let refused = port.policy(with).status(&leaf).await.unwrap_err();
    assert!(refused.contains("does not lead to the trust pool"), "{refused}");
    assert_eq!(asked.load(Ordering::SeqCst), 5);
}

/// The questions a responder has answers to, each with its answer.
type Answers = Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>;

/// A responder that gives the answer `answers` has to a question, and 400 to any other.
async fn answering_each(answers: Answers) -> (http::Uri, Arc<AtomicUsize>) {
    let respond = move |question: &[u8]| {
        let answers = answers.lock().unwrap();
        match answers.iter().find(|(known, _)| known == question) {
            Some((_, answer)) => (200, answer.clone()),
            None => (400, Vec::new()),
        }
    };
    responder(Arc::new(respond)).await
}

impl Authority {
    /// What the certificate of an authority is made of when it says where to ask about it: the
    /// list it names, and its responder.
    fn asked_at(name: &str, serial: u64, list: &str, responder: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        params.serial_number = Some(SerialNumber::from(serial));
        params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
            uris: vec![list.to_string()],
        }];
        params.custom_extensions.push(access(responder));
        params
    }

    /// An authority under this one, whose certificate says where to ask about it.
    fn under_asked(&self, name: &str, serial: u64, list: &str, responder: &str) -> Authority {
        let params = Authority::asked_at(name, serial, list, responder);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        Authority {
            pem: cert.pem(),
            der: cert.der().clone(),
            key: key.serialize_der(),
            issuer: Issuer::new(params, key),
        }
    }

    /// An authority of nobody's, which signs its own certificate.
    fn alone_asked(name: &str, serial: u64, list: &str, responder: &str) -> Authority {
        let params = Authority::asked_at(name, serial, list, responder);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        Authority {
            pem: cert.pem(),
            der: cert.der().clone(),
            key: key.serialize_der(),
            issuer: Issuer::new(params, key),
        }
    }

    /// A certificate of this authority's with the name and the public key of `other`: what
    /// anybody can write, the key being public.
    fn posing_as(&self, other: &Authority, name: &str, list: &str, responder: &str) -> CertificateDer<'static> {
        let params = Authority::asked_at(name, 2, list, responder);
        let cert = params.signed_by(other.issuer.key(), &self.issuer).unwrap();
        cert.der().clone()
    }

    /// A client's certificate that names both its list and its responder.
    fn client_asked(&self, serial: u64, list: &str, responder: &str) -> Shown {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["client.test".to_string()]).unwrap();
        params.serial_number = Some(SerialNumber::from(serial));
        params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
            uris: vec![list.to_string()],
        }];
        params.custom_extensions.push(access(responder));
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }
}

#[tokio::test]
async fn what_a_client_shows_beside_its_certificate_is_no_part_of_the_chain() {
    let root = Authority::new("root");
    let port = Port::new(&root);
    // The authorities' own: a list of each, and their responder.
    let (of_root, of_middle) = (
        Arc::new(Mutex::new((200, String::new()))),
        Arc::new(Mutex::new((200, String::new()))),
    );
    let root_list = endpoint(of_root.clone()).await.to_string();
    let middle_list = endpoint(of_middle.clone()).await.to_string();
    let theirs = Answers::default();
    let (their_responder, asked) = answering_each(theirs.clone()).await;
    let their_responder = their_responder.to_string();
    let middle = root.under_asked("middle", 40, &root_list, &their_responder);
    let (leaf, key) = middle.client_asked(7, &middle_list, &their_responder);
    *of_middle.lock().unwrap() = (200, middle.revoked(&[], 2099));
    let about_leaf = ocsp::query(&leaf[0], &middle.der).unwrap().request;
    let about_middle = ocsp::query(&middle.der, &root.der).unwrap().request;

    // The client's own: an authority nobody trusts, with its list and its responder, and a
    // certificate of that authority's with the name and the key of the one between. It says
    // of both that they are good, to whoever asks.
    let mine = Answers::default();
    let (my_responder, asked_of_mine) = answering_each(mine.clone()).await;
    let my_responder = my_responder.to_string();
    let of_mine = Arc::new(Mutex::new((200, String::new())));
    let my_list = endpoint(of_mine.clone()).await.to_string();
    let stranger = Authority::alone_asked("stranger", 1, &my_list, &my_responder);
    let posing = stranger.posing_as(&middle, "middle", &my_list, &my_responder);
    *of_mine.lock().unwrap() = (200, stranger.revoked(&[], 2099));
    *mine.lock().unwrap() = vec![
        (
            ocsp::query(&posing, &stranger.der).unwrap().request,
            stranger.answers(&posing, GOOD, Some(FAR)),
        ),
        (
            ocsp::query(&stranger.der, &stranger.der).unwrap().request,
            stranger.answers(&stranger.der, GOOD, Some(FAR)),
        ),
    ];
    // Shown before the authority's own certificate: who goes by what is shown comes upon the
    // client's first.
    let shown = vec![leaf[0].clone(), posing, stranger.der.clone(), middle.der.clone()];

    let mut by_responder = asking(&port, &root, Vec::new());
    by_responder.revocation.as_mut().unwrap().chain = true;
    let mut by_lists = listing(&port, &root, true);
    by_lists.revocation.as_mut().unwrap().chain = true;
    // The authority between: taken back by the pool's, then good.
    for taken_back in [true, false] {
        let gone: &[u64] = if taken_back { &[40] } else { &[] };
        *of_root.lock().unwrap() = (200, root.revoked(gone, 2099));
        let status = if taken_back { REVOKED } else { GOOD };
        *theirs.lock().unwrap() = vec![
            (about_leaf.clone(), middle.answers(&leaf[0], GOOD, Some(FAR))),
            (about_middle.clone(), root.answers(&middle.der, status, Some(FAR))),
        ];
        for with in [&by_responder, &by_lists] {
            let policy = port.policy(with.clone());
            // The handshake takes the certificate with whatever is shown beside it: the path
            // to the pool goes through the authority's own certificate.
            assert_eq!(
                port.handshake(&policy, Some((shown.clone(), key.clone_key()))),
                Ok(true)
            );
            let said = policy.status(&shown).await;
            if taken_back {
                assert!(said.unwrap_err().contains("revoked"));
            } else {
                assert_eq!(said, Ok(()));
            }
            // Nothing of the client's own was asked, and no place is kept for its list.
            assert_eq!(asked_of_mine.load(Ordering::SeqCst), 0);
            assert!(!policy.named.lock().unwrap().contains_key(&my_list));
        }
    }
    // The authorities' responder was: about both certificates, each time.
    assert_eq!(asked.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_list_takes_back_what_the_responder_calls_good() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let answer = Arc::new(Mutex::new((500, Vec::new())));
    let (url, _) = answering(answer).await;
    let mut with = asking(&port, &ours, vec![Source::Url(url)]);
    let mut lists = checked(vec![Source::File(port.write("ca.crl", &ours.revoked(&[7], 2099)))]);
    lists.required = false;
    with.revocation.as_mut().unwrap().crl = Some(lists);
    let policy = port.policy(with);
    // In the list: refused in the handshake. Not in it: the handshake passes, whatever
    // `unknown` says of the list, and the responder is who must speak for it.
    assert!(port.handshake(&policy, Some(ours.client(7))).is_err());
    let (chain, key) = ours.client(8);
    assert!(port.handshake(&policy, Some((chain.clone(), key))).is_ok());
    assert!(policy.status(&chain).await.is_err());
}

#[tokio::test]
async fn responders_are_asked_in_turn_and_none_is_needed_unless_required() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let (chain, _) = ours.client(7);
    let (dead, dead_asked) = answering(Arc::new(Mutex::new((500, Vec::new())))).await;
    let up = Arc::new(Mutex::new((200, ours.answers(&chain[0], GOOD, Some(FAR)))));
    let (live, _) = answering(up.clone()).await;
    let both = vec![Source::Url(dead.clone()), Source::Url(live.clone())];
    assert_eq!(port.policy(asking(&port, &ours, both)).status(&chain).await, Ok(()));
    assert_eq!(dead_asked.load(Ordering::SeqCst), 1);

    // Not `required`, as `ocsp` is when nothing else is said: a responder that says nothing
    // stops nobody; one that says revoked does.
    let lax = |responder: http::Uri| {
        let mut with = asking(&port, &ours, vec![Source::Url(responder)]);
        with.revocation.as_mut().unwrap().ocsp.as_mut().unwrap().required = false;
        port.policy(with)
    };
    assert_eq!(lax(dead).status(&chain).await, Ok(()));
    *up.lock().unwrap() = (200, ours.answers(&chain[0], REVOKED, Some(FAR)));
    assert!(lax(live).status(&chain).await.unwrap_err().contains("revoked"));
}

// `crl` without lists of the configuration's: the list a certificate names.

impl Authority {
    /// A client's certificate that names `list` as where its revocation list is.
    fn client_listed(&self, serial: u64, list: &str) -> Vec<CertificateDer<'static>> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["client.test".to_string()]).unwrap();
        params.serial_number = Some(SerialNumber::from(serial));
        params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
            uris: vec![list.to_string()],
        }];
        vec![params.signed_by(&key, &self.issuer).unwrap().der().clone()]
    }
}

fn listing(port: &Port, authority: &Authority, required: bool) -> Spec {
    let mut with = spec(
        Mode::RequireAndVerify,
        vec![Source::File(port.write("ca.pem", &authority.pem))],
    );
    let mut named = checked(Vec::new());
    named.required = required;
    with.revocation = Some(Revocation {
        crl: Some(named),
        ocsp: None,
        chain: false,
    });
    with
}

#[tokio::test]
async fn the_list_a_certificate_names_is_fetched_and_looked_through() {
    let (ours, other) = (Authority::new("ours"), Authority::new("other"));
    let port = Port::new(&ours);
    let answer = Arc::new(Mutex::new((200, ours.revoked(&[7], 2099))));
    let url = endpoint(answer.clone()).await.to_string();
    let (taken_back, fine) = (ours.client_listed(7, &url), ours.client_listed(8, &url));
    let (silent, _) = ours.client(9);
    let says = |text: String, status: u16| *answer.lock().unwrap() = (status, text);
    for required in [false, true] {
        let policy = port.policy(listing(&port, &ours, required));
        // The handshake knows no list yet: it is looked through afterwards.
        assert!(port.handshake(&policy, Some(ours.client(7))).is_ok());
        assert!(policy.status(&taken_back).await.unwrap_err().contains("revoked"));
        assert_eq!(policy.status(&fine).await, Ok(()));
        // Kept: what the URL gives now is not seen until its time has come.
        says(ours.revoked(&[7, 8], 2099), 200);
        assert_eq!(policy.status(&fine).await, Ok(()));
        for slot in policy.named.lock().unwrap().values_mut() {
            slot.good = Instant::now().checked_sub(Duration::from_secs(7200));
            slot.tried = None;
        }
        if Instant::now().checked_sub(Duration::from_secs(7200)).is_some() {
            assert!(policy.status(&fine).await.unwrap_err().contains("revoked"));
        }
        says(ours.revoked(&[7], 2099), 200);
        // A certificate that names no list: nothing is said of it.
        assert_eq!(policy.status(&silent).await.is_ok(), !required);

        // A list that cannot be had, one of another authority, one past its time: nothing is
        // said, which stops a client only where the lists are `required`.
        for (text, status, why) in [
            (String::new(), 404, "404"),
            (other.revoked(&[], 2099), 200, "another authority"),
            (ours.revoked(&[7], 2021), 200, "past its nextUpdate"),
        ] {
            says(text, status);
            let policy = port.policy(listing(&port, &ours, required));
            match policy.status(&fine).await {
                Ok(()) => assert!(!required, "{why}"),
                Err(refused) => assert!(required && refused.contains(why), "{refused}"),
            }
        }
        // …and the list past its time still takes back.
        let policy = port.policy(listing(&port, &ours, required));
        assert!(policy.status(&taken_back).await.unwrap_err().contains("revoked"));
        says(ours.revoked(&[7], 2099), 200);
    }
}

#[tokio::test]
async fn lists_and_responders_stop_nobody_for_want_of_an_answer_unless_required() {
    let ours = Authority::new("ours");
    let port = Port::new(&ours);
    let answer = Arc::new(Mutex::new((404, String::new())));
    let url = endpoint(answer.clone()).await;
    let mut with = spec(
        Mode::RequireAndVerify,
        vec![Source::File(port.write("ca.pem", &ours.pem))],
    );
    let mut lists = checked(vec![Source::Url(url)]);
    lists.required = false;
    with.revocation = Some(Revocation {
        crl: Some(lists),
        ocsp: None,
        chain: false,
    });
    // A list that is not there: everybody in. Once it is: those on it out.
    let policy = port.policy(with);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(7))).is_ok());
    *answer.lock().unwrap() = (200, ours.revoked(&[7], 2021));
    rested(&policy);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(7))).is_err());
    // Past its nextUpdate, and still gone by.
    assert!(port.handshake(&policy, Some(ours.client(8))).is_ok());
}

/// `endpoint`, over TLS: the server's certificate is of `authority`, for `localhost`.
async fn secure_endpoint(authority: &Authority, answer: Arc<Mutex<(u16, String)>>) -> http::Uri {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &authority.issuer)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, answer) = (acceptor.clone(), answer.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let (status, body) = answer.lock().unwrap().clone();
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("https://localhost:{port}/ca").parse().unwrap()
}

#[tokio::test]
async fn a_url_under_an_authority_of_ones_own_is_verified_with_it() {
    let (ours, pki, other) = (Authority::new("ours"), Authority::new("pki"), Authority::new("other"));
    let port = Port::new(&ours);
    let url = secure_endpoint(&pki, Arc::new(Mutex::new((200, ours.pem.clone())))).await;
    let fetched = |ca: Vec<PathBuf>| {
        let mut with = spec(Mode::RequireAndVerify, vec![Source::Url(url.clone())]);
        with.pool.ca = ca;
        Policy::new(Arc::new(with), port.base.clone())
    };
    // With the Mozilla roots, or with another authority, the server is nobody's: no pool.
    for ca in [Vec::new(), vec![port.write("other.pem", &other.pem)]] {
        let policy = fetched(ca).unwrap();
        policy.refresh().await;
        assert!(port.handshake(&policy, Some(ours.client(1))).is_err());
    }
    let policy = fetched(vec![port.write("pki.pem", &pki.pem)]).unwrap();
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(1))).is_ok());
    // A file that is not there, or holds no certificate, is an error of the configuration.
    assert!(fetched(vec![port.dir.path().join("none.pem")]).is_err());
    assert!(fetched(vec![port.write("empty.pem", "nothing")]).is_err());

    // A reload that keeps the policy reads the file again: another authority written into it,
    // and the server is nobody's any more; one that cannot be read refuses the reload.
    let fetched_spec = policy.spec().clone();
    let sites = [(vec!["a.test".to_string()], Some(&fetched_spec))];
    let listed = || sites.iter().map(|(hosts, spec)| (hosts.as_slice(), *spec, None));
    let first = Policies::build(listed(), &port.base, None).await.unwrap().unwrap();
    port.write("pki.pem", &other.pem);
    let again = Policies::build(listed(), &port.base, Some(&first))
        .await
        .unwrap()
        .unwrap();
    let kept = again.for_name(Some("a.test")).unwrap();
    assert!(Arc::ptr_eq(kept, first.for_name(Some("a.test")).unwrap()));
    assert!(
        fetch(kept.clients.load().pool.as_ref(), &url, POOL_LIMIT, POOL_TIMEOUT)
            .await
            .is_err()
    );
    port.write("pki.pem", &pki.pem);
    Policies::build(listed(), &port.base, Some(&first)).await.unwrap();
    assert!(
        fetch(kept.clients.load().pool.as_ref(), &url, POOL_LIMIT, POOL_TIMEOUT)
            .await
            .is_ok()
    );
    port.write("pki.pem", "nothing");
    assert!(Policies::build(listed(), &port.base, Some(&first)).await.is_err());
    port.write("pki.pem", &pki.pem);

    // The lists and the responders have theirs the same way: a list from that server.
    let lists = secure_endpoint(&pki, Arc::new(Mutex::new((200, ours.revoked(&[7], 2099))))).await;
    let mut with = spec(
        Mode::RequireAndVerify,
        vec![Source::File(port.write("ca.pem", &ours.pem))],
    );
    let mut crl = checked(vec![Source::Url(lists)]);
    crl.feed.ca = vec![port.dir.path().join("pki.pem")];
    with.revocation = Some(Revocation {
        crl: Some(crl),
        ocsp: None,
        chain: false,
    });
    let policy = port.policy(with);
    policy.refresh().await;
    assert!(port.handshake(&policy, Some(ours.client(8))).is_ok());
    assert!(port.handshake(&policy, Some(ours.client(7))).is_err());
}
