//! Client certificates (mutual TLS): `tls { client_auth { … } }` of a site, as Caddy reads it —
//! `mode`, and `trust_pool` with the sources `file`, `inline` and `http` — and what is this
//! server's own: a pool and revocation lists that are read again while the server runs (`refresh`,
//! `revocation`; docs/configuration.md, Client certificates).
//!
//! A site's policy is a TLS configuration of its own, the port's with another verifier, chosen
//! for a handshake by the name it asks for (`Policies::for_name`) once its ClientHello is read
//! (src/server.rs): the sites without `client_auth` ask nobody for a certificate. When a source
//! is read again the configuration is built anew and put in place whole; handshakes under way
//! finish with the one they began with, and connections already open are left alone.
//!
//! What is read again, by one task per policy (`watch`): a file when its size or time changes, a
//! URL every `refresh`. A source that fails keeps what it gave last (a pool at most `max_stale`
//! long when that is set); one that never gave anything is tried again every `RETRY`, and until
//! a pool has a certificate — or, with `unknown deny`, a revocation list — every certificate is
//! refused: nothing is accepted on the strength of a list that could not be read.
//!
//! `ocsp` asks the authority's responder about each certificate (src/client_auth/ocsp.rs). rustls
//! verifies inside the handshake and waits for nobody, so the responder is asked after it, before
//! the connection's first request (`Policy::status`, src/server.rs); an answer is kept until its
//! `nextUpdate`, and asked for again after `refresh` at the latest. What is asked about are the
//! certificates of the path to the pool, built again as the handshake built it (`path`): a
//! client shows what it likes beside its certificate, and none of that is gone by.
//!
//! TCP only. Over QUIC a configuration is chosen before the name is known (rustls 0.23, quinn
//! 0.11), so HTTP/3 asks for no certificate, and a request for a site with `client_auth` that
//! comes over it — or over a connection opened for another site — is answered 421
//! (src/server.rs).

use crate::matcher::HostIndex;
use crate::tls::CertResolver;
use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwap;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime};

/// A source that gave nothing yet is asked again this often.
const RETRY: Duration = Duration::from_secs(15);
/// A pool fetched: at most this much, within this long.
const POOL_LIMIT: usize = 4 << 20;
const POOL_TIMEOUT: Duration = Duration::from_secs(10);
/// A revocation list fetched (those of a large CA run to megabytes).
const CRL_LIMIT: usize = 64 << 20;
const CRL_TIMEOUT: Duration = Duration::from_secs(30);
/// A responder's answer: a few kilobytes with its certificates, and a client waits for it.
const OCSP_LIMIT: usize = 256 << 10;
const OCSP_TIMEOUT: Duration = Duration::from_secs(5);
/// Answers kept, by certificate; past this many those that have run out are dropped.
const OCSP_KEPT: usize = 16_384;
/// A list a certificate names is waited for this long by the connection that needs it first.
const NAMED_TIMEOUT: Duration = Duration::from_secs(10);
/// Lists that certificates name, by URL: at most this many are kept.
const NAMED_KEPT: usize = 64;

/// `mode`, as Caddy names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Asked for, not needed, not verified.
    Request,
    /// Needed, not verified.
    Require,
    /// Asked for, not needed, verified when shown.
    VerifyIfGiven,
    /// Needed and verified.
    RequireAndVerify,
}

impl Mode {
    pub fn parse(text: &str) -> Option<Mode> {
        Some(match text {
            "request" => Mode::Request,
            "require" => Mode::Require,
            "verify_if_given" => Mode::VerifyIfGiven,
            "require_and_verify" => Mode::RequireAndVerify,
            _ => return None,
        })
    }

    pub fn verifies(self) -> bool {
        matches!(self, Mode::VerifyIfGiven | Mode::RequireAndVerify)
    }

    fn requires(self) -> bool {
        matches!(self, Mode::Require | Mode::RequireAndVerify)
    }
}

/// Where certificates or revocation lists come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    /// A certificate written in the Caddyfile (`trust_der`), as DER.
    Inline(Vec<u8>),
    Url(http::Uri),
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::File(path) => write!(f, "{}", path.display()),
            Source::Inline(_) => f.write_str("inline"),
            Source::Url(uri) => write!(f, "{uri}"),
        }
    }
}

/// `trust_pool`: the certificate authorities a client's certificate must lead to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pool {
    pub sources: Vec<Source>,
    /// URLs are fetched again this often; `None`: once, as Caddy does.
    pub refresh: Option<Duration>,
    /// What a URL gave is trusted this long after its last good answer; `None`: until it answers
    /// again.
    pub max_stale: Option<Duration>,
    /// `tls { ca file … }`: the certificate authorities (PEM files) the URLs' servers are
    /// verified with, in place of the Mozilla roots built in. Read when the policy is made.
    pub ca: Vec<PathBuf>,
}

/// `revocation`: certificates the authority took back, as its lists (`crl`) and its responder
/// (`ocsp`) tell. A certificate either calls revoked is refused; one neither says anything of is
/// taken, unless that way of asking is `required`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub crl: Option<Checked>,
    pub ocsp: Option<Checked>,
    /// `check chain`: the intermediate certificates are checked too, not the client's alone.
    pub chain: bool,
}

/// One way of asking, `crl` or `ocsp`, written as a `trust_pool http` is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Checked {
    /// Where the lists are, or the responders; no source: wherever the certificate itself
    /// names (its CRL Distribution Points, its Authority Information Access). `refresh`: how
    /// often a URL is asked again (`Revocation::REFRESH` when unset); `max_stale`: for how long
    /// what a source said last is gone by while it says nothing.
    pub feed: Pool,
    /// `required`: a certificate this way says nothing of — nothing loaded, no answer, an
    /// answer past its time — is refused.
    pub required: bool,
}

impl Checked {
    /// Asked where the certificate names.
    pub fn named(&self) -> bool {
        self.feed.sources.is_empty()
    }

    fn every(&self) -> Duration {
        self.feed.refresh.unwrap_or(Revocation::REFRESH)
    }

    /// Whether what a source said at `good` may still be gone by at `now`.
    fn fresh(&self, good: Option<Instant>, now: Instant) -> bool {
        match (self.feed.max_stale, good) {
            (None, _) => true,
            (Some(limit), Some(good)) => now.duration_since(good) <= limit,
            (Some(_), None) => false,
        }
    }
}

impl Revocation {
    pub const REFRESH: Duration = Duration::from_secs(3600);

    /// The lists the configuration names.
    fn lists(&self) -> &[Source] {
        self.crl.as_ref().map_or(&[], |crl| &crl.feed.sources)
    }

    fn every(&self) -> Duration {
        self.crl.as_ref().map_or(Revocation::REFRESH, Checked::every)
    }
}

/// A site's `client_auth`. Two sites with the same one share a policy, and a connection opened
/// for one may ask the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub mode: Mode,
    pub pool: Pool,
    pub revocation: Option<Revocation>,
}

/// What a port's policies are built over: its certificates and the protocols it offers.
#[derive(Clone)]
pub struct Base {
    pub resolver: Arc<CertResolver>,
    pub alpn: Vec<Vec<u8>>,
    /// The site's `tls { protocols, ciphers, curves }` (src/tls.rs `Params`): of each policy, not
    /// of the port (`Policies::build` puts the site's in).
    pub params: Option<Arc<crate::tls::Params>>,
}

/// A file's size and modification time: changed when it is written again.
type Stamp = Option<(u64, Option<SystemTime>)>;

fn stamp(path: &Path) -> Stamp {
    std::fs::metadata(path).ok().map(|m| (m.len(), m.modified().ok()))
}

/// What one source gave last.
struct Slot<T> {
    items: Option<Vec<T>>,
    stamp: Stamp,
    /// The last good answer of a URL, and the last time it was asked.
    good: Option<Instant>,
    tried: Option<Instant>,
}

impl<T> Slot<T> {
    fn empty() -> Slot<T> {
        Slot {
            items: None,
            stamp: None,
            good: None,
            tried: None,
        }
    }

    /// Whether a URL is to be asked now: every `refresh` after a good answer, every `RETRY`
    /// until the first, and not more often than `RETRY` while it fails.
    fn due(&self, refresh: Option<Duration>, now: Instant) -> bool {
        let rested = self.tried.is_none_or(|at| now.duration_since(at) >= RETRY);
        match (self.good, refresh) {
            (None, _) => rested,
            (Some(_), None) => false,
            (Some(at), Some(every)) => rested && now.duration_since(at) >= every,
        }
    }
}

struct Material {
    roots: Vec<Slot<CertificateDer<'static>>>,
    lists: Vec<Slot<CertificateRevocationListDer<'static>>>,
}

/// A `client_auth` in use: its TLS configuration, replaced whole when a source changes.
pub struct Policy {
    spec: Arc<Spec>,
    base: Base,
    config: ArcSwap<rustls::ServerConfig>,
    material: Mutex<Material>,
    /// What the responders said, by the SHA-256 of the certificate asked about.
    answers: Mutex<HashMap<[u8; 32], Seen>>,
    /// The lists certificates name, by their URL.
    named: Mutex<HashMap<String, Slot<Arc<crl::Listed>>>>,
    /// One such list is fetched at a time: the connections that wait for it find it loaded.
    fetching: tokio::sync::Mutex<()>,
    /// Put in place anew by a reload (`trust_again`).
    clients: ArcSwap<Clients>,
}

/// What a responder said of a certificate, or that it said nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Good,
    Revoked,
    Unknown(Arc<str>),
}

struct Seen {
    verdict: Verdict,
    /// The responder is asked again from here on.
    again: Instant,
    /// A good answer's `nextUpdate`: gone by until then while the responder does not answer.
    until: Option<Instant>,
}

fn certificates(bytes: &[u8], from: &Source) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(bytes)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| anyhow!("{from}: {e}"))?;
    if certs.is_empty() {
        bail!("{from}: no certificate (PEM) in it");
    }
    Ok(certs)
}

/// Revocation lists: PEM (any number) or one in DER.
fn revocation_lists(bytes: &[u8], from: &Source) -> Result<Vec<CertificateRevocationListDer<'static>>> {
    let lists: Vec<CertificateRevocationListDer<'static>> = if bytes.windows(10).any(|w| w == b"-----BEGIN") {
        CertificateRevocationListDer::pem_slice_iter(bytes)
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| anyhow!("{from}: {e}"))?
    } else {
        vec![CertificateRevocationListDer::from(bytes.to_vec())]
    };
    if lists.is_empty() {
        bail!("{from}: no revocation list in it");
    }
    for list in &lists {
        x509_parser::revocation_list::CertificateRevocationList::from_der(list)
            .map_err(|e| anyhow!("{from}: not a revocation list: {e}"))?;
    }
    Ok(lists)
}

use x509_parser::prelude::FromDer as _;

async fn fetch(
    own: Option<&crate::fetch::Client>,
    uri: &http::Uri,
    limit: usize,
    timeout: Duration,
) -> Result<bytes::Bytes> {
    let fetched = crate::fetch::get(client(own)?, uri, &http::HeaderMap::new(), limit, timeout).await?;
    if fetched.status != http::StatusCode::OK {
        bail!("GET {uri}: {}", fetched.status);
    }
    Ok(fetched.body)
}

/// The client a group of sources is asked with: its own (`tls { ca … }`), or the one with the
/// Mozilla roots.
fn client(own: Option<&crate::fetch::Client>) -> Result<&crate::fetch::Client> {
    static CLIENT: std::sync::OnceLock<Option<crate::fetch::Client>> = std::sync::OnceLock::new();
    match own {
        Some(own) => Ok(own),
        None => CLIENT
            .get_or_init(|| crate::fetch::client().ok())
            .as_ref()
            .context("no HTTPS client"),
    }
}

/// The client for a group with `tls { ca file … }`; `None`: the group has none.
fn trusting(ca: &[PathBuf], what: &str) -> Result<Option<crate::fetch::Client>> {
    if ca.is_empty() {
        return Ok(None);
    }
    let mut roots = rustls::RootCertStore::empty();
    for path in ca {
        let bytes = std::fs::read(path).with_context(|| format!("{what}: tls ca: reading {}", path.display()))?;
        for cert in certificates(&bytes, &Source::File(path.clone())).with_context(|| format!("{what}: tls ca"))? {
            roots
                .add(cert)
                .map_err(|e| anyhow!("{what}: tls ca: {}: {e}", path.display()))?;
        }
    }
    Ok(Some(crate::fetch::client_trusting(roots)?))
}

/// The clients of a policy's groups that verify with authorities of their own.
struct Clients {
    pool: Option<crate::fetch::Client>,
    crl: Option<crate::fetch::Client>,
    ocsp: Option<crate::fetch::Client>,
}

impl Clients {
    /// The clients for `spec`, its `ca` files read now.
    fn of(spec: &Spec) -> Result<Clients> {
        let group = |pick: fn(&Revocation) -> Option<&Checked>| {
            let checked = spec.revocation.as_ref().and_then(pick);
            checked.map_or(&[][..], |checked| &checked.feed.ca[..])
        };
        Ok(Clients {
            pool: trusting(&spec.pool.ca, "trust_pool http")?,
            crl: trusting(group(|r| r.crl.as_ref()), "crl")?,
            ocsp: trusting(group(|r| r.ocsp.as_ref()), "ocsp")?,
        })
    }
}

/// The certificates from `first`, a client's, to one of the pool's (`roots`), each issued by the
/// next: the path webpki builds through what the client showed with it (`shown`), the way the
/// handshake's verifier built it — every certificate on it within its time, an authority's where
/// it issues, and signed by the next.
///
/// The path is not to be read off what the client showed: a certificate with an authority's name
/// and key is anybody's to write, with lists and a responder of the writer's own in it. Taken for
/// the issuer, it would have those asked — at addresses of the client's choosing — and the
/// authority's own certificate, which may be taken back, would never be asked about.
fn path(
    first: &CertificateDer<'static>,
    shown: &[CertificateDer<'static>],
    roots: &[CertificateDer<'static>],
    algorithms: WebPkiSupportedAlgorithms,
) -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    // The pool as rustls takes it (`RootCertStore::add`): what is no authority's certificate is
    // in no path.
    let (anchors, certs): (Vec<_>, Vec<_>) = roots
        .iter()
        .filter_map(|root| Some((webpki::anchor_from_trusted_cert(root).ok()?, root)))
        .unzip();
    let end = webpki::EndEntityCert::try_from(first).map_err(|error| error.to_string())?;
    let verified = end
        .verify_for_usage(
            algorithms.all,
            &anchors,
            shown,
            UnixTime::now(),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|error| error.to_string())?;
    let mut path = vec![first.clone()];
    path.extend(
        verified
            .intermediate_certificates()
            .map(|between| between.der().into_owned()),
    );
    // The pool's certificate the path ends in: the one its anchor was made of.
    let anchor = verified.anchor();
    let last = anchors.iter().position(|known| {
        known.subject.as_ref() == anchor.subject.as_ref()
            && known.subject_public_key_info.as_ref() == anchor.subject_public_key_info.as_ref()
    });
    path.push(certs[last.ok_or("the path ends in no certificate of the pool")?].clone());
    Ok(path)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref());
    out
}

/// A file read off the runtime's threads (a revocation list may be large).
async fn read_file(path: &Path) -> Result<Vec<u8>> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::read(&path).with_context(|| format!("reading {}", path.display())))
        .await
        .context("reading a file")?
}

impl Policy {
    /// The policy with its files read (one that cannot be read is an error of the configuration);
    /// its URLs are asked by `refresh`.
    fn new(spec: Arc<Spec>, base: Base) -> Result<Arc<Policy>> {
        let mut material = Material {
            roots: Vec::new(),
            lists: Vec::new(),
        };
        for source in &spec.pool.sources {
            let mut slot = Slot::empty();
            match source {
                Source::File(path) => {
                    let bytes =
                        std::fs::read(path).with_context(|| format!("trust_pool: reading {}", path.display()))?;
                    slot.items = Some(certificates(&bytes, source).context("trust_pool")?);
                    slot.stamp = stamp(path);
                }
                Source::Inline(der) => slot.items = Some(vec![CertificateDer::from(der.clone())]),
                Source::Url(_) => {}
            }
            material.roots.push(slot);
        }
        for source in spec.revocation.iter().flat_map(|r| r.lists()) {
            let mut slot = Slot::empty();
            if let Source::File(path) = source {
                let bytes = std::fs::read(path).with_context(|| format!("revocation: reading {}", path.display()))?;
                slot.items = Some(revocation_lists(&bytes, source).context("revocation")?);
                slot.stamp = stamp(path);
            }
            material.lists.push(slot);
        }
        let config = configuration(&spec, &base, &material)?;
        let clients = ArcSwap::from_pointee(Clients::of(&spec)?);
        Ok(Arc::new(Policy {
            spec,
            base,
            config: ArcSwap::from_pointee(config),
            material: Mutex::new(material),
            answers: Mutex::new(HashMap::new()),
            named: Mutex::new(HashMap::new()),
            fetching: tokio::sync::Mutex::new(()),
            clients,
        }))
    }

    /// A reload that keeps the policy: the `ca` files of its groups are read again, so that one
    /// written anew takes hold without a restart. One that cannot be read is an error of the
    /// reload, and the clients stay as they were.
    fn trust_again(&self) -> Result<()> {
        self.clients.store(Arc::new(Clients::of(&self.spec)?));
        Ok(())
    }

    /// The configuration a handshake for this policy's sites goes on with.
    pub fn config(&self) -> Arc<rustls::ServerConfig> {
        self.config.load_full()
    }

    /// The TLS parameters of the policy's sites (src/tls.rs `Params`).
    pub fn params(&self) -> Option<&Arc<crate::tls::Params>> {
        self.base.params.as_ref()
    }

    pub fn spec(&self) -> &Arc<Spec> {
        &self.spec
    }

    /// Whether `status` has anything to ask: `ocsp`, or `crl` with the lists certificates name.
    pub fn asks_after(&self) -> bool {
        self.spec
            .revocation
            .as_ref()
            .is_some_and(|r| r.ocsp.is_some() || r.crl.as_ref().is_some_and(Checked::named))
    }

    /// What is asked once the certificate is seen: the responders (`ocsp`) and the lists the
    /// certificate names (`crl` without lists of the configuration's) about the certificate a
    /// client showed (`chain`, as the handshake verified it) — and, with `check chain`, about
    /// those between it and the pool. `Err`: the connection is not to be served, and why: a
    /// certificate called revoked, or one nothing is said of where that is `required`.
    pub async fn status(&self, chain: &[CertificateDer<'static>]) -> std::result::Result<(), String> {
        let (Some(revocation), Some(first)) = (&self.spec.revocation, chain.first()) else {
            return Ok(());
        };
        let lists = revocation.crl.as_ref().filter(|crl| crl.named());
        let responder = revocation.ocsp.as_ref();
        if lists.is_none() && responder.is_none() {
            return Ok(());
        }
        fn judged(verdict: Verdict, by: &Checked, who: &str) -> std::result::Result<(), String> {
            match verdict {
                Verdict::Good => Ok(()),
                Verdict::Revoked => Err(format!("revoked, its authority's {who} says")),
                Verdict::Unknown(_) if !by.required => Ok(()),
                Verdict::Unknown(why) => Err(format!("its authority's {who} says nothing of it: {why}")),
            }
        }
        // An answer in hand, and nothing else to look at: no issuer is needed.
        if let (None, Some(by), false) = (lists, responder, revocation.chain)
            && let Some(verdict) = self.kept(&sha256(first))
        {
            return judged(verdict, by, "responder");
        }
        let algorithms = crate::tls::provider().signature_verification_algorithms;
        // The pool as it is now.
        let roots: Vec<CertificateDer<'static>> = {
            let material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
            let loaded = material.roots.iter().filter_map(|slot| slot.items.as_ref());
            loaded.flatten().cloned().collect()
        };
        // From the client's certificate to the pool's, each issued by the next. A certificate
        // that no longer leads there (the pool was read again since the handshake) is refused,
        // as a handshake would refuse it now.
        let path = path(first, &chain[1..], &roots, algorithms)
            .map_err(|why| format!("it does not lead to the trust pool as it is now: {why}"))?;
        // The pool's own certificate, the last, is trusted as it is.
        for pair in path.windows(2) {
            let (cert, issuer) = (pair[0].as_ref(), pair[1].as_ref());
            if let Some(by) = lists {
                judged(self.listed(by, cert, issuer).await, by, "list")?;
            }
            if let Some(by) = responder {
                let key = sha256(cert);
                let verdict = match self.kept(&key) {
                    Some(verdict) => verdict,
                    None => self.asked(by, key, cert, issuer).await,
                };
                judged(verdict, by, "responder")?;
            }
            if !revocation.chain {
                break;
            }
        }
        Ok(())
    }

    /// What the lists `cert` names say of it.
    async fn listed(&self, by: &Checked, cert: &[u8], issuer: &[u8]) -> Verdict {
        let (Some(subject), Some(key)) = (crl::subject(cert), crl::key_of(issuer)) else {
            return Verdict::Unknown("the certificate could not be read".into());
        };
        if subject.points.is_empty() {
            return Verdict::Unknown("the certificate names no list".into());
        }
        let now = unix_now();
        let mut spoke = false;
        let mut why = String::from("the lists it names are not about it");
        for point in subject.points.iter().take(4) {
            match self.lists_at(by, point, issuer).await {
                Ok(lists) => {
                    for list in lists.iter().filter(|list| list.speaks_for(&subject, &key)) {
                        if list.revoked(&subject) {
                            return Verdict::Revoked;
                        }
                        // A list past its time still takes back; where an answer is required
                        // it does not speak for the others.
                        if by.required && list.expired(now) {
                            why = format!("{point}: the list is past its nextUpdate");
                        } else {
                            spoke = true;
                        }
                    }
                }
                Err(error) => why = error,
            }
        }
        if spoke {
            Verdict::Good
        } else {
            Verdict::Unknown(why.into())
        }
    }

    /// The lists at `point`, a URL a certificate names: as kept, or fetched when there are none
    /// yet or their time has come. One that does not answer keeps what it gave.
    async fn lists_at(
        &self,
        by: &Checked,
        point: &str,
        issuer: &[u8],
    ) -> std::result::Result<Vec<Arc<crl::Listed>>, String> {
        let kept = |fetch: bool| -> Option<std::result::Result<Vec<Arc<crl::Listed>>, String>> {
            let now = Instant::now();
            let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
            let have = |slot: &Slot<Arc<crl::Listed>>| match &slot.items {
                Some(lists) if by.fresh(slot.good, now) => Ok(lists.clone()),
                _ => Err(format!("{point}: the list is not loaded")),
            };
            let full = named.len() >= NAMED_KEPT;
            match named.get_mut(point) {
                Some(slot) if !slot.due(Some(by.every()), now) => Some(have(slot)),
                Some(slot) if fetch => {
                    slot.tried = Some(now);
                    None
                }
                Some(_) => None,
                None if full => Some(Err("certificates name more lists than are kept".to_string())),
                None if fetch => {
                    let mut slot = Slot::empty();
                    slot.tried = Some(now);
                    named.insert(point.to_string(), slot);
                    None
                }
                None => None,
            }
        };
        if let Some(known) = kept(false) {
            return known;
        }
        let _one = self.fetching.lock().await;
        if let Some(known) = kept(true) {
            return known;
        }
        let fetched = async {
            let uri: http::Uri = point.parse().map_err(|_| anyhow!("not a URL"))?;
            let source = Source::Url(uri.clone());
            let bytes = fetch(self.clients.load().crl.as_ref(), &uri, CRL_LIMIT, NAMED_TIMEOUT).await?;
            let algorithms = crate::tls::provider().signature_verification_algorithms;
            let mut lists = Vec::new();
            for der in revocation_lists(&bytes, &source)? {
                lists.push(Arc::new(
                    crl::read(&der, issuer, algorithms).map_err(|why| anyhow!("{why}"))?,
                ));
            }
            Ok::<_, anyhow::Error>(lists)
        };
        let fetched = fetched.await;
        let now = Instant::now();
        let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = named.entry(point.to_string()).or_insert_with(Slot::empty);
        match fetched {
            Ok(lists) => {
                tracing::info!(source = %point, lists = lists.len(), "revocation: a list a certificate names loaded");
                slot.items = Some(lists.clone());
                slot.good = Some(now);
                Ok(lists)
            }
            Err(error) => {
                let why = format!("{point}: {error:#}");
                tracing::warn!(error = %why, "revocation: a list a certificate names is not loaded; what it gave before stays");
                match &slot.items {
                    Some(lists) if by.fresh(slot.good, now) => Ok(lists.clone()),
                    _ => Err(why),
                }
            }
        }
    }

    /// The answer about a certificate while it need not be asked for again.
    fn kept(&self, key: &[u8; 32]) -> Option<Verdict> {
        let answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let seen = answers.get(key)?;
        (Instant::now() < seen.again).then(|| seen.verdict.clone())
    }

    /// The responder asked about `cert`, and its answer kept.
    async fn asked(&self, by: &Checked, key: [u8; 32], cert: &[u8], issuer: &[u8]) -> Verdict {
        let answer = self.ask(by, cert, issuer).await;
        let now = Instant::now();
        let every = by.every();
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let seen = match answer {
            Ok(answer) => {
                let left = answer
                    .next_update
                    .map(|next| Duration::from_secs(next.saturating_sub(unix_now())));
                match answer.status {
                    ocsp::Status::Good => Seen {
                        verdict: Verdict::Good,
                        again: now + left.map_or(every, |left| left.min(every)).max(RETRY),
                        // Gone by until its nextUpdate, and no longer than `max_stale`.
                        until: match (left, by.feed.max_stale) {
                            (Some(left), Some(limit)) => Some(now + left.min(limit)),
                            (Some(only), None) | (None, Some(only)) => Some(now + only),
                            (None, None) => None,
                        },
                    },
                    ocsp::Status::Revoked => Seen {
                        verdict: Verdict::Revoked,
                        again: now + every,
                        until: None,
                    },
                }
            }
            Err(why) => {
                tracing::warn!(error = %why, "ocsp: no answer about a client certificate");
                // What the responder said last stands while it says nothing: taken back stays
                // so, good is good until that answer's nextUpdate.
                if let Some(old) = answers.get_mut(&key) {
                    let stands = match old.verdict {
                        Verdict::Revoked => true,
                        Verdict::Good => old.until.is_some_and(|until| now < until),
                        Verdict::Unknown(_) => false,
                    };
                    if stands {
                        old.again = now + RETRY;
                        return old.verdict.clone();
                    }
                }
                Seen {
                    verdict: Verdict::Unknown(why.into()),
                    again: now + RETRY,
                    until: None,
                }
            }
        };
        if answers.len() >= OCSP_KEPT {
            answers.retain(|_, seen| now < seen.again);
            if answers.len() >= OCSP_KEPT {
                answers.clear();
            }
        }
        let verdict = seen.verdict.clone();
        answers.insert(key, seen);
        verdict
    }

    /// The responders asked in turn until one gives an answer that can be gone by.
    async fn ask(&self, by: &Checked, cert: &[u8], issuer: &[u8]) -> std::result::Result<ocsp::Answer, String> {
        let query = ocsp::query(cert, issuer).ok_or("the certificate could not be read")?;
        let mut responders: Vec<http::Uri> = Vec::new();
        if by.named() {
            let named = query.responder.as_deref().ok_or("the certificate names no responder")?;
            let uri: http::Uri = named
                .parse()
                .map_err(|_| format!("the responder the certificate names is no URL: {named}"))?;
            if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none() {
                return Err(format!("the responder the certificate names is no HTTP URL: {named}"));
            }
            responders.push(uri);
        }
        for source in &by.feed.sources {
            if let Source::Url(uri) = source {
                responders.push(uri.clone());
            }
        }
        let clients = self.clients.load_full();
        let mut last = String::from("no responder");
        for uri in &responders {
            let sent = async {
                let fetched = crate::fetch::post(
                    client(clients.ocsp.as_ref())?,
                    uri,
                    "application/ocsp-request",
                    query.request.clone().into(),
                    OCSP_LIMIT,
                    OCSP_TIMEOUT,
                )
                .await?;
                if fetched.status != http::StatusCode::OK {
                    bail!("POST {uri}: {}", fetched.status);
                }
                Ok(fetched.body)
            };
            let read = sent.await.map_err(|error| format!("{error:#}")).and_then(|body| {
                ocsp::answer(
                    &body,
                    &query,
                    issuer,
                    unix_now(),
                    !by.required,
                    crate::tls::provider().signature_verification_algorithms,
                )
                .map_err(|why| format!("{uri}: {why}"))
            });
            match read {
                Ok(answer) => return Ok(answer),
                Err(why) => last = why,
            }
        }
        Err(last)
    }

    /// Whether anything of it is read again while the server runs.
    fn changes(&self) -> bool {
        let dynamic = |source: &Source| !matches!(source, Source::Inline(_));
        self.spec.pool.sources.iter().any(dynamic) || self.spec.revocation.is_some()
    }

    fn fetches(&self) -> bool {
        let url = |source: &Source| matches!(source, Source::Url(_));
        self.spec.pool.sources.iter().any(url) || self.spec.revocation.iter().flat_map(|r| r.lists()).any(url)
    }

    /// Reads what is due — files that changed, URLs whose time has come — and puts a new
    /// configuration in place when anything changed. A source that fails keeps what it gave.
    async fn refresh(&self) {
        let now = Instant::now();
        let clients = self.clients.load_full();
        // What is due, found under the lock; read without it.
        let mut due_roots = Vec::new();
        let mut due_lists = Vec::new();
        let mut changed = false;
        {
            let mut material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
            for (i, source) in self.spec.pool.sources.iter().enumerate() {
                let slot = &mut material.roots[i];
                match source {
                    Source::File(path) if stamp(path) != slot.stamp => due_roots.push(i),
                    Source::Url(_) => {
                        if slot.due(self.spec.pool.refresh, now) {
                            slot.tried = Some(now);
                            due_roots.push(i);
                        }
                        // What it gave has grown too old to trust.
                        if let (Some(limit), Some(good)) = (self.spec.pool.max_stale, slot.good)
                            && slot.items.is_some()
                            && now.duration_since(good) > limit
                        {
                            tracing::error!(source = %source, "trust_pool: no answer for longer than max_stale; its certificates are trusted no more");
                            slot.items = None;
                            changed = true;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(revocation) = &self.spec.revocation {
                // What a URL gave has grown too old to go by (`max_stale`).
                if let Some(crl) = &revocation.crl {
                    for (slot, source) in material.lists.iter_mut().zip(&crl.feed.sources) {
                        if matches!(source, Source::Url(_)) && slot.items.is_some() && !crl.fresh(slot.good, now) {
                            tracing::error!(source = %source, "revocation: no answer for longer than max_stale; its list is gone by no more");
                            slot.items = None;
                            changed = true;
                        }
                    }
                }
                for (i, source) in revocation.lists().iter().enumerate() {
                    let slot = &mut material.lists[i];
                    match source {
                        Source::File(path) if stamp(path) != slot.stamp => due_lists.push(i),
                        Source::Url(_) if slot.due(Some(revocation.every()), now) => {
                            slot.tried = Some(now);
                            due_lists.push(i);
                        }
                        _ => {}
                    }
                }
            }
        }
        for i in due_roots {
            let source = &self.spec.pool.sources[i];
            let read = async {
                match source {
                    Source::File(path) => {
                        let seen = stamp(path);
                        let bytes = read_file(path).await?;
                        Ok::<_, anyhow::Error>((certificates(&bytes, source)?, seen))
                    }
                    Source::Url(uri) => {
                        let bytes = fetch(clients.pool.as_ref(), uri, POOL_LIMIT, POOL_TIMEOUT).await?;
                        Ok((certificates(&bytes, source)?, None))
                    }
                    Source::Inline(_) => bail!("nothing to read"),
                }
            };
            match read.await {
                Ok((certs, seen)) => {
                    tracing::info!(source = %source, certificates = certs.len(), "trust_pool: certificate authorities loaded");
                    let mut material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
                    let slot = &mut material.roots[i];
                    slot.items = Some(certs);
                    slot.stamp = seen;
                    slot.good = Some(Instant::now());
                    changed = true;
                }
                Err(error) => {
                    tracing::error!(source = %source, error = %format!("{error:#}"), "trust_pool: not loaded; what it gave before stays");
                    // A file that changed into something unreadable: not read again until it changes.
                    if let Source::File(path) = source {
                        let mut material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
                        material.roots[i].stamp = stamp(path);
                    }
                }
            }
        }
        if let Some(revocation) = &self.spec.revocation {
            for i in due_lists {
                let source = &revocation.lists()[i];
                let read = async {
                    match source {
                        Source::File(path) => {
                            let seen = stamp(path);
                            let bytes = read_file(path).await?;
                            Ok::<_, anyhow::Error>((revocation_lists(&bytes, source)?, seen))
                        }
                        Source::Url(uri) => {
                            let bytes = fetch(clients.crl.as_ref(), uri, CRL_LIMIT, CRL_TIMEOUT).await?;
                            Ok((revocation_lists(&bytes, source)?, None))
                        }
                        Source::Inline(_) => bail!("nothing to read"),
                    }
                };
                match read.await {
                    Ok((lists, seen)) => {
                        tracing::info!(source = %source, lists = lists.len(), "revocation: lists loaded");
                        let mut material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
                        let slot = &mut material.lists[i];
                        slot.items = Some(lists);
                        slot.stamp = seen;
                        slot.good = Some(Instant::now());
                        changed = true;
                    }
                    Err(error) => {
                        tracing::error!(source = %source, error = %format!("{error:#}"), "revocation: not loaded; what it gave before stays");
                        if let Source::File(path) = source {
                            let mut material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
                            material.lists[i].stamp = stamp(path);
                        }
                    }
                }
            }
        }
        if changed {
            let material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
            match configuration(&self.spec, &self.base, &material) {
                Ok(config) => self.config.store(Arc::new(config)),
                Err(error) => {
                    tracing::error!(error = %format!("{error:#}"), "client_auth: the new configuration could not be made; the old one stays")
                }
            }
        }
    }
}

/// Reads the policy's sources again for as long as a port uses it.
fn watch(policy: &Arc<Policy>) {
    if !policy.changes() {
        return;
    }
    // URLs are looked at often (one that gave nothing is asked every `RETRY`); files once a
    // minute, as the certificates are (src/tls.rs).
    let step = if policy.fetches() {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(60)
    };
    let policy: Weak<Policy> = Arc::downgrade(policy);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(step).await;
            let Some(policy) = policy.upgrade() else { return };
            policy.refresh().await;
        }
    });
}

/// The TLS configuration for `spec` with what its sources gave.
fn configuration(spec: &Spec, base: &Base, material: &Material) -> Result<rustls::ServerConfig> {
    let alpn: Vec<&[u8]> = base.alpn.iter().map(Vec::as_slice).collect();
    crate::tls::server_config(
        base.resolver.clone(),
        &alpn,
        false,
        None,
        Some(verifier(spec, material)),
        base.params.as_deref(),
    )
}

fn verifier(spec: &Spec, material: &Material) -> Arc<dyn ClientCertVerifier> {
    let provider = crate::tls::provider();
    let algorithms = provider.signature_verification_algorithms;
    let mandatory = spec.mode.requires();
    if !spec.mode.verifies() {
        return Arc::new(Unverified { mandatory, algorithms });
    }
    let refusing = |why: &'static str| -> Arc<dyn ClientCertVerifier> {
        Arc::new(Refusing {
            mandatory,
            algorithms,
            why,
        })
    };
    let mut roots = rustls::RootCertStore::empty();
    for cert in material.roots.iter().filter_map(|slot| slot.items.as_ref()).flatten() {
        if let Err(error) = roots.add(cert.clone()) {
            tracing::warn!(error = %error, "trust_pool: a certificate that is no certificate authority's is left out");
        }
    }
    if roots.is_empty() {
        return refusing("no certificate authority is loaded");
    }
    let trusted = Arc::new(roots);
    let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(trusted.clone(), provider.clone());
    if !mandatory {
        builder = builder.allow_unauthenticated();
    }
    // The lists the configuration names are looked through inside the handshake; those a
    // certificate names, and the responders, after it (`Policy::status`).
    if let Some(revocation) = &spec.revocation
        && let Some(crl) = revocation.crl.as_ref().filter(|crl| !crl.named())
    {
        let lists: Vec<CertificateRevocationListDer<'static>> = material
            .lists
            .iter()
            .filter_map(|slot| slot.items.as_ref())
            .flatten()
            .cloned()
            .collect();
        // A list rustls does not read (one of version 1, say) would leave no verifier at all:
        // it is left out, and what is left decides.
        let lists: Vec<CertificateRevocationListDer<'static>> = lists
            .into_iter()
            .filter(|list| {
                let alone = rustls::server::WebPkiClientVerifier::builder_with_provider(trusted.clone(), provider.clone())
                    .with_crls([list.clone()])
                    .build();
                if let Err(error) = &alone {
                    tracing::error!(error = %error, "revocation: a list that cannot be read (it must be of version 2) is left out");
                }
                alone.is_ok()
            })
            .collect();
        // Without a list rustls checks no revocation at all: where the lists are `required`
        // that is refused here, as a certificate no list speaks for is.
        if lists.is_empty() && crl.required {
            return refusing("no revocation list is loaded");
        }
        builder = builder.with_crls(lists);
        if !revocation.chain {
            builder = builder.only_check_end_entity_revocation();
        }
        if crl.required {
            builder = builder.enforce_revocation_expiration();
        } else {
            builder = builder.allow_unknown_revocation_status();
        }
    }
    match builder.build() {
        Ok(verifier) => verifier,
        Err(error) => {
            tracing::error!(error = %error, "client_auth: the verifier could not be made; certificates are refused");
            refusing("the verifier could not be made")
        }
    }
}

/// `mode request` and `require`: any certificate is taken — its key is still proved, by the
/// handshake's signature — and none is verified.
#[derive(Debug)]
struct Unverified {
    mandatory: bool,
    algorithms: WebPkiSupportedAlgorithms,
}

/// While there is nothing to verify with: every certificate is refused.
#[derive(Debug)]
struct Refusing {
    mandatory: bool,
    algorithms: WebPkiSupportedAlgorithms,
    why: &'static str,
}

macro_rules! signatures {
    () => {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn client_auth_mandatory(&self) -> bool {
            self.mandatory
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    };
}

impl ClientCertVerifier for Unverified {
    signatures!();

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }
}

impl ClientCertVerifier for Refusing {
    signatures!();

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        Err(rustls::Error::General(format!(
            "client certificate refused: {}",
            self.why
        )))
    }
}

/// A site as `Policies::build` takes it: its hosts, its `client_auth` and its TLS parameters.
pub type Placed<'a> = (&'a [String], Option<&'a Arc<Spec>>, Option<&'a Arc<crate::tls::Params>>);

/// A port's policies, by the sites they are of.
pub struct Policies {
    /// One entry per site, in the routing's order; `None`: a site without `client_auth`.
    sites: Vec<Option<Arc<Policy>>>,
    index: HostIndex,
}

impl Policies {
    /// The policies of `sites` (each with its hosts, in the routing's order); `None` when no site
    /// has one. A policy of `previous` with the same `client_auth` is kept, with what it has
    /// read; a new one reads its files here (an error of the configuration) and asks its URLs
    /// once before it is used (one that does not answer is asked again by `watch`).
    pub async fn build<'a>(
        sites: impl Iterator<Item = Placed<'a>>,
        base: &Base,
        previous: Option<&Policies>,
    ) -> Result<Option<Policies>> {
        let sites: Vec<Placed<'a>> = sites.collect();
        if sites.iter().all(|(_, spec, _)| spec.is_none()) {
            return Ok(None);
        }
        let mut made: Vec<Arc<Policy>> = Vec::new();
        let mut placed = Vec::with_capacity(sites.len());
        for (_, spec, params) in &sites {
            let Some(spec) = spec else {
                placed.push(None);
                continue;
            };
            // The same `client_auth` under other TLS parameters is another configuration.
            let same = |policy: &&Arc<Policy>| policy.spec == **spec && policy.base.params.as_ref() == *params;
            if let Some(policy) = made.iter().find(same) {
                placed.push(Some(policy.clone()));
                continue;
            }
            let kept = previous
                .into_iter()
                .flat_map(|previous| previous.sites.iter().flatten())
                .find(same);
            let policy = match kept {
                Some(policy) => {
                    policy.trust_again()?;
                    policy.clone()
                }
                None => {
                    let base = Base {
                        params: params.cloned(),
                        ..base.clone()
                    };
                    let policy = Policy::new((*spec).clone(), base)?;
                    policy.refresh().await;
                    watch(&policy);
                    policy
                }
            };
            made.push(policy.clone());
            placed.push(Some(policy));
        }
        Ok(Some(Policies {
            index: HostIndex::new(sites.iter().map(|(hosts, ..)| *hosts)),
            sites: placed,
        }))
    }

    /// The policy for a handshake that asks for `name`: that of the site a request for the name
    /// goes to (src/server.rs `Routing::select`); `None`: the site has none, or no site fits.
    pub fn for_name(&self, name: Option<&str>) -> Option<&Arc<Policy>> {
        self.sites.get(crate::tls::site_of(&self.index, name)?)?.as_ref()
    }
}

/// The certificate a client showed in its handshake, as the placeholders give it
/// (`{http.request.tls.client.*}`). In the extensions of every request of the connection, as an
/// `Arc`, for the request checks and the modules.
#[derive(Debug)]
pub struct ClientCert {
    pub der: Vec<u8>,
    /// Whether it was verified against the site's trust pool (`mode verify_if_given` and
    /// `require_and_verify`); not with `request` and `require`, where it only proved its key.
    pub verified: bool,
    /// SHA-256 of the certificate, in hex.
    pub fingerprint: String,
    /// The names as Go prints them (RFC 2253: `CN=…,OU=…,O=…`).
    pub subject: String,
    pub issuer: String,
    /// In decimal.
    pub serial: String,
    /// The public key (SubjectPublicKeyInfo, DER).
    pub public_key: Vec<u8>,
    pub dns_names: Vec<String>,
    pub emails: Vec<String>,
    pub ips: Vec<IpAddr>,
    pub uris: Vec<String>,
}

impl ClientCert {
    /// `None`: not a certificate x509-parser reads (rustls took it, so hardly ever).
    pub fn parse(der: &[u8], verified: bool) -> Option<ClientCert> {
        use x509_parser::extensions::GeneralName;
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).ok()?;
        let mut out = ClientCert {
            der: der.to_vec(),
            verified,
            fingerprint: hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref()),
            subject: name_text(cert.subject()),
            issuer: name_text(cert.issuer()),
            serial: cert.tbs_certificate.serial.to_string(),
            public_key: cert.public_key().raw.to_vec(),
            dns_names: Vec::new(),
            emails: Vec::new(),
            ips: Vec::new(),
            uris: Vec::new(),
        };
        if let Ok(Some(names)) = cert.subject_alternative_name() {
            for name in &names.value.general_names {
                match name {
                    GeneralName::DNSName(name) => out.dns_names.push(name.to_string()),
                    GeneralName::RFC822Name(name) => out.emails.push(name.to_string()),
                    GeneralName::URI(name) => out.uris.push(name.to_string()),
                    GeneralName::IPAddress(bytes) => {
                        if let Ok(v4) = <[u8; 4]>::try_from(*bytes) {
                            out.ips.push(IpAddr::from(v4));
                        } else if let Ok(v6) = <[u8; 16]>::try_from(*bytes) {
                            out.ips.push(IpAddr::from(v6));
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(out)
    }

    /// SHA-256 of the public key, in hex.
    pub fn public_key_sha256(&self) -> String {
        hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.public_key).as_ref())
    }

    pub fn pem(&self) -> String {
        let encoded = base64(&self.der);
        let mut out = String::with_capacity(encoded.len() + encoded.len() / 64 + 60);
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in encoded.as_bytes().chunks(64) {
            // base64 is ASCII.
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    pub fn der_base64(&self) -> String {
        base64(&self.der)
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 15)] as char);
    }
    out
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = u32::from(chunk[0]) << 16
            | u32::from(chunk.get(1).copied().unwrap_or(0)) << 8
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(bits >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Standard base64, padded or not; `None`: not base64.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0u32, 0u8);
    for byte in text.trim_end_matches('=').bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        count += 1;
        if count == 4 {
            out.extend_from_slice(&bits.to_be_bytes()[1..]);
            (bits, count) = (0, 0);
        }
    }
    match count {
        0 => {}
        2 => out.push((bits >> 4) as u8),
        3 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
        _ => return None,
    }
    Some(out)
}

/// A distinguished name as Go's `pkix.Name.String` gives it (RFC 2253), which is what Caddy's
/// placeholders hold: the last part first, `CN=client,OU=dev,O=Example`.
fn name_text(name: &x509_parser::x509::X509Name<'_>) -> String {
    let parts: Vec<_> = name.iter_rdn().collect();
    let mut out = String::new();
    for (i, part) in parts.iter().rev().enumerate() {
        if i > 0 {
            out.push(',');
        }
        for (j, attribute) in part.iter().enumerate() {
            if j > 0 {
                out.push('+');
            }
            let oid = attribute.attr_type().to_id_string();
            out.push_str(match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.5" => "SERIALNUMBER",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.9" => "STREET",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.17" => "POSTALCODE",
                other => other,
            });
            out.push('=');
            match attribute.as_str() {
                Ok(value) => escape_into(value, &mut out),
                Err(_) => {
                    out.push('#');
                    out.push_str(&hex(attribute.attr_value().data));
                }
            }
        }
    }
    out
}

/// RFC 2253 §2.4: the characters that would read as the name's own are escaped.
fn escape_into(value: &str, out: &mut String) {
    let last = value.chars().count().saturating_sub(1);
    for (i, c) in value.chars().enumerate() {
        let special = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
            || (i == 0 && matches!(c, ' ' | '#'))
            || (i == last && c == ' ');
        if special {
            out.push('\\');
        }
        out.push(c);
    }
}

mod crl;
mod ocsp;

#[cfg(test)]
mod tests;
