//! The upstreams of a `reverse_proxy` and how one is chosen for a request. The unit is an address:
//! a name with several (src/dns.rs) is as many servers, each with its own health and count of
//! requests under way, as HAProxy and nginx have it (Caddy balances over the names). The servers
//! are a snapshot (`ArcSwap`) that the DNS thread replaces; a request loads it once and keeps
//! what it chose for its life.
//!
//! `Upstreams::Fixed` is the common case — one upstream, a literal address, no health settings —
//! and costs a request two reads: no snapshot, no policy, no counters, no clock.
//! `Upstreams::Set` is the rest; it maintains only what its policy and health settings read (the
//! count of requests under way only for `least_conn`, `random_choose` and
//! `unhealthy_request_count`).
//!
//! Passive health as Caddy has it: `fail_duration` remembers a failure (a connection refused or
//! timed out, a status among `unhealthy_status`, a response slower than `unhealthy_latency`) for
//! that long; `max_fails` of them within it mark the server down for `fail_duration`; a server
//! with `unhealthy_request_count` requests under way is not chosen. Down servers are passed by;
//! with every server down the request is refused (503). Two things here are not Caddy's:
//!
//! - A marked server comes back by a trial. Once its `fail_duration` has passed, one request at
//!   a time (one a second at most) is sent to it while the others still pass it by, and the
//!   mark goes when one of them is answered. Caddy sends every request again the moment the
//!   failures are forgotten, and all of them wait on a server that still does not answer; nginx
//!   tries a failed server with one request, as here.
//! - A proxy that writes no `fail_duration` still has a little of this (`Passive::UNSET`): a few
//!   connections in a row that could not be made mark the server for a moment, so a server that
//!   is gone costs its requests a 503 at once, not a connection attempt each. `fail_duration 0`
//!   turns that off.
//!
//! Active health as Caddy has it too (`health_uri`, `health_port` and the rest, `Active`): the
//! checker (src/health.rs) asks every server on its own, and one that fails `health_fails` checks
//! in a row is passed by until `health_passes` in a row succeed. The two kinds of health are kept
//! apart: a server is chosen when neither calls it down.

use crate::handler::Ctx;
use arc_swap::ArcSwap;
use http::header::HeaderName;
use http::uri::Authority;
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Servers per `reverse_proxy` at most: a request's bookkeeping is one `u64` of bits.
pub const MAX_SERVERS: usize = 64;

/// An upstream as the directive names it.
#[derive(Debug, Clone)]
pub struct Name {
    /// As written (`app:8080`): the logs, the bindings of the request checks.
    pub text: Authority,
    pub host: String,
    pub port: u16,
    /// `weighted_round_robin`: this name's weight, each of its addresses' too.
    pub weight: u32,
    /// A literal address: nothing to resolve.
    pub literal: Option<IpAddr>,
}

impl Name {
    pub fn new(text: Authority, weight: u32) -> Name {
        let host = text.host().trim_matches(['[', ']']).to_string();
        let port = text.port_u16().unwrap_or(80);
        let literal = host.parse::<IpAddr>().ok();
        Name {
            text,
            host,
            port,
            weight,
            literal,
        }
    }

    /// The host to resolve; `None` for a literal address.
    pub fn to_resolve(&self) -> Option<&str> {
        match self.literal {
            Some(_) => None,
            None => Some(&self.host),
        }
    }
}

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Milliseconds since the process started: what the health marks are kept in.
pub(crate) fn now_ms() -> u64 {
    START.elapsed().as_millis() as u64
}

/// One address a proxy sends to.
pub struct Server {
    /// The name it came from, as written.
    pub name: Authority,
    pub addr: SocketAddr,
    /// `ip:port`, what the request's URI gets.
    pub authority: Authority,
    /// The upstream as written, `host:port`: the Host of a request over TLS, as Caddy's
    /// `{upstream_hostport}`.
    pub host: http::HeaderValue,
    /// The proxy's own connections to this address: over TLS, HTTP/2, HTTP/3
    /// (src/upstream_link.rs).
    pub link: crate::upstream_link::Link,
    pub weight: u32,
    /// Requests under way, kept only when the set counts (`Set::counting`).
    pub in_flight: AtomicUsize,
    /// Tunnels open to it now (src/tunnel.rs).
    pub tunnels: AtomicUsize,
    fails: AtomicU32,
    last_fail: AtomicU64,
    /// 0: the requests met nothing that marks it. Else the moment (`now_ms`) until which it is
    /// passed by; from then on one request at a time tries it (`claim`), each moving this on for
    /// the others, and the mark goes when one of them is answered (`succeeded`).
    down_until: AtomicU64,
    /// The lines about requests it did not answer.
    pub log: Sparse,
    /// The active checks call it down (src/health.rs).
    unhealthy: AtomicBool,
    /// The checks in a row with the same outcome as the last one.
    checks: AtomicU32,
    /// Whether the last check passed.
    passed: AtomicBool,
    /// `lb_policy cookie`: the value that names this server, made once.
    cookie: std::sync::OnceLock<String>,
    /// Its Set-Cookie, over plain HTTP and over TLS, made once (a set names its cookie once).
    set_cookie: std::sync::OnceLock<Option<[http::HeaderValue; 2]>>,
}

impl Server {
    /// A marked server whose pause is over is tried by one request in this many milliseconds.
    const TRIAL_EVERY: u64 = 1000;

    pub(crate) fn new(name: &Name, ip: IpAddr) -> Server {
        let addr = SocketAddr::new(ip, name.port);
        let authority = match ip {
            IpAddr::V4(_) => format!("{ip}:{}", name.port),
            IpAddr::V6(_) => format!("[{ip}]:{}", name.port),
        };
        let authority: Authority = authority.parse().expect("an address and a port are an authority");
        Server {
            name: name.text.clone(),
            addr,
            host: http::HeaderValue::from_bytes(name.text.as_str().as_bytes())
                .unwrap_or_else(|_| http::HeaderValue::from_static("")),
            link: crate::upstream_link::Link::default(),
            authority,
            weight: name.weight,
            in_flight: AtomicUsize::new(0),
            tunnels: AtomicUsize::new(0),
            fails: AtomicU32::new(0),
            last_fail: AtomicU64::new(0),
            down_until: AtomicU64::new(0),
            log: Sparse::default(),
            unhealthy: AtomicBool::new(false),
            checks: AtomicU32::new(0),
            passed: AtomicBool::new(true),
            cookie: std::sync::OnceLock::new(),
            set_cookie: std::sync::OnceLock::new(),
        }
    }

    /// The cookie value that names this server: an HMAC of its address with `secret`, hex.
    pub fn cookie_value(&self, secret: &[u8]) -> &str {
        self.cookie.get_or_init(|| {
            let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret);
            let tag = aws_lc_rs::hmac::sign(&key, self.addr.to_string().as_bytes());
            tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
        })
    }

    /// Whether the server is passed by: marked by what the requests met, until a trial of it is
    /// answered, or called down by the active checks.
    pub fn is_down(&self) -> bool {
        self.down_until.load(Ordering::Relaxed) != 0 || self.unhealthy.load(Ordering::Relaxed)
    }

    /// What a request finds of the server's mark. One read when there is none, which is nearly
    /// always: the clock is not asked.
    fn gate(&self, pause: u64) -> Gate {
        if self.down_until.load(Ordering::Relaxed) == 0 {
            return Gate::Open;
        }
        self.claim(now_ms(), pause)
    }

    /// A marked server whose pause is over at `now` is tried by one request at a time: whether
    /// this request is the one (`Gate::Trial`). The mark moves on by `TRIAL_EVERY` (by `pause`,
    /// when that is shorter), so the others pass the server by meanwhile, and another trial
    /// follows when this one is not heard of by then: its client left, or the answer is slow in
    /// coming — a server that is up again is not kept out for a whole `fail_duration` by that.
    /// A trial that fails marks it for the whole pause (`failed`).
    fn claim(&self, now: u64, pause: u64) -> Gate {
        let until = self.down_until.load(Ordering::Relaxed);
        if until == 0 {
            // A trial was answered since the mark was seen.
            Gate::Open
        } else if until <= now
            && self
                .down_until
                .compare_exchange(
                    until,
                    now + pause.min(Server::TRIAL_EVERY),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            Gate::Trial
        } else {
            Gate::Shut
        }
    }

    /// Whether the active checks call it down.
    pub fn is_unhealthy(&self) -> bool {
        self.unhealthy.load(Ordering::Relaxed)
    }

    /// The outcome of an active check (the checker's alone to call, one check of a server at a
    /// time): `health_fails` failures in a row take the server out, `health_passes` successes in
    /// a row bring it back. `Some(now unhealthy)` when that changed.
    pub fn checked(&self, passed: bool, active: &Active) -> Option<bool> {
        let run = if self.passed.swap(passed, Ordering::Relaxed) == passed {
            self.checks.fetch_add(1, Ordering::Relaxed).saturating_add(1)
        } else {
            self.checks.store(1, Ordering::Relaxed);
            1
        };
        let unhealthy = self.unhealthy.load(Ordering::Relaxed);
        if passed && unhealthy && run >= active.passes {
            self.unhealthy.store(false, Ordering::Relaxed);
            // What the requests before it found is as old as the outage.
            self.fails.store(0, Ordering::Relaxed);
            self.down_until.store(0, Ordering::Relaxed);
            Some(false)
        } else if !passed && !unhealthy && run >= active.fails {
            self.unhealthy.store(true, Ordering::Relaxed);
            Some(true)
        } else {
            None
        }
    }

    /// This server at another port, for the checks of `health_port`: connections of its own.
    pub(crate) fn at_port(&self, port: u16) -> Server {
        let name = Name {
            text: self.name.clone(),
            host: self.name.host().trim_matches(['[', ']']).to_string(),
            port,
            weight: self.weight,
            literal: Some(self.addr.ip()),
        };
        Server::new(&name, self.addr.ip())
    }

    /// A failure as the passive health settings count it: `max_fails` of them, each within
    /// `fail_duration` of the one before and no answer between, mark the server. One of a server
    /// already marked — its trial, or a request sent before the mark — has it passed by for
    /// `fail_duration` anew.
    pub fn failed(&self, passive: &Passive) {
        self.failed_at(passive, now_ms());
    }

    fn failed_at(&self, passive: &Passive, now: u64) {
        let pause = passive.pause();
        let last = self.last_fail.swap(now, Ordering::Relaxed);
        let fails = if now.saturating_sub(last) > pause {
            self.fails.store(1, Ordering::Relaxed);
            1
        } else {
            self.fails.fetch_add(1, Ordering::Relaxed).saturating_add(1)
        };
        let until = self.down_until.load(Ordering::Relaxed);
        if until != 0 {
            // Marked already. Not when a trial was answered just now: its answer stands.
            let _ = self
                .down_until
                .compare_exchange(until, now + pause, Ordering::Relaxed, Ordering::Relaxed);
        } else if fails >= passive.max_fails
            && self
                .down_until
                .compare_exchange(0, now + pause, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                upstream = %self.name,
                address = %self.addr,
                fails,
                fail_duration = ?passive.fail_duration,
                "upstream marked down: passed by after fail_duration too, until one request sent to try it is answered"
            );
        }
    }

    /// An answer the health settings do not fault: the failures before it are forgotten, and
    /// when the request was the trial of a marked server (`Picked::trial`), so is the mark. An
    /// answer to a request sent before the mark leaves it: such a one says nothing of whether
    /// the server takes a new connection.
    pub fn succeeded(&self, trial: bool) {
        // Read first: a store per answer would take this line from every thread that picks.
        if self.fails.load(Ordering::Relaxed) != 0 {
            self.fails.store(0, Ordering::Relaxed);
        }
        if trial && self.down_until.swap(0, Ordering::Relaxed) != 0 {
            tracing::info!(upstream = %self.name, address = %self.addr, "upstream up again: a request was answered");
        }
    }
}

/// What a request finds of a server's mark (`Server::gate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// No mark.
    Open,
    /// Marked, its pause over, and this request is the one that tries it.
    Trial,
    /// Marked: passed by.
    Shut,
}

/// A line of the server's log said at most once a second however often its cause comes — a
/// failed attempt per request while an upstream is down, written by the thread that met it
/// (src/run.rs: the log is not queued). The others are counted, and the next line says how many
/// they were.
#[derive(Debug, Default)]
pub struct Sparse {
    /// When the last line was said (`now_ms`, and one more: 0 is never).
    said: AtomicU64,
    /// Those not said since.
    held: AtomicU32,
}

impl Sparse {
    const EVERY: u64 = 1000;

    pub const fn new() -> Sparse {
        Sparse {
            said: AtomicU64::new(0),
            held: AtomicU32::new(0),
        }
    }

    /// Whether to say the line now, and for how many before it that were not said.
    pub fn due(&self) -> Option<u32> {
        self.due_at(now_ms())
    }

    fn due_at(&self, now: u64) -> Option<u32> {
        let now = now + 1;
        let said = self.said.load(Ordering::Relaxed);
        // Of the threads that find it due at once, one says it.
        if (said != 0 && now.saturating_sub(said) < Sparse::EVERY)
            || self
                .said
                .compare_exchange(said, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            self.held.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(self.held.swap(0, Ordering::Relaxed))
    }
}

/// `lb_policy`.
#[derive(Debug, Clone)]
pub enum Policy {
    Random,
    /// `random_choose <n>`: `n` at random, the one with the fewest requests under way.
    RandomChoose(u32),
    First,
    RoundRobin,
    WeightedRoundRobin,
    LeastConn,
    /// The peer's address (`ip_hash`).
    IpHash,
    /// The client's address, as the trusted proxies name it (`client_ip_hash`).
    ClientIpHash,
    UriHash,
    Query(String),
    Header(HeaderName),
    /// Sticky: the cookie names the server (an HMAC of its address with `secret`), set on the
    /// response that chose it.
    Cookie {
        name: String,
        secret: Arc<[u8]>,
    },
}

impl Policy {
    /// Whether the policy reads the count of requests under way.
    fn counts(&self) -> bool {
        matches!(self, Policy::RandomChoose(_) | Policy::LeastConn)
    }

    /// Whether the policy chooses by a key the request may not have (`query`, `header`,
    /// `cookie`): those take a `fallback`, and cannot be one.
    pub fn keyed(&self) -> bool {
        matches!(self, Policy::Query(_) | Policy::Header(_) | Policy::Cookie { .. })
    }
}

/// Passive health settings: those written, `UNSET` for a proxy that writes no `fail_duration`,
/// and `None` for `fail_duration 0`.
#[derive(Debug, Clone)]
pub struct Passive {
    /// How long a failure is remembered, a marked server passed by, and its trials apart.
    pub fail_duration: Duration,
    pub max_fails: u32,
    /// Status ranges, inclusive (`5xx` is 500–599).
    pub unhealthy_status: Vec<(u16, u16)>,
    pub unhealthy_latency: Option<Duration>,
    /// Requests under way at which a server is not chosen (0: no limit).
    pub unhealthy_request_count: usize,
    /// Only a connection that could not be made counts as a failure (`UNSET`): nothing a client
    /// can bring about, as it can a response that does not come in time (by sending its own
    /// body slowly).
    pub connections_only: bool,
}

/// `Passive::UNSET` where a reference outlives the proxy's own settings (`Upstreams::Fixed` has
/// none).
static UNSET: Passive = Passive::UNSET;

impl Passive {
    /// What a `reverse_proxy` that writes no `fail_duration` has (webfast's own: Caddy has
    /// nothing then): three connections in a row that could not be made, each within a quarter
    /// of a second of the one before, mark the server, and one request every quarter of a second
    /// tries it until one is answered. Short on purpose — with one upstream the pause is time
    /// the site stays down after its application is back — and enough for what it is for: a
    /// server that is gone is asked four times a second, not once per request.
    pub const UNSET: Passive = Passive {
        fail_duration: Duration::from_millis(250),
        max_fails: 3,
        unhealthy_status: Vec::new(),
        unhealthy_latency: None,
        unhealthy_request_count: 0,
        connections_only: true,
    };

    /// `fail_duration` in milliseconds, as the marks are kept.
    fn pause(&self) -> u64 {
        (self.fail_duration.as_millis() as u64).max(1)
    }

    /// Whether a response faults the server.
    pub fn faults(&self, status: u16, took: Duration) -> bool {
        self.unhealthy_status
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&status))
            || self.unhealthy_latency.is_some_and(|limit| took > limit)
    }

    /// Whether a request that got no answer counts against the server: any does, or — with no
    /// settings written — only one whose connection could not be made (`connect`).
    pub fn counts(&self, connect: bool) -> bool {
        connect || !self.connections_only
    }
}

/// Active health settings (`health_*`), read by the checker (src/health.rs).
#[derive(Debug, Clone)]
pub struct Active {
    /// `health_uri`: the path and query asked for (`/` with `health_port` alone).
    pub uri: http::uri::PathAndQuery,
    /// `health_port`: the port asked at, in place of the upstream's.
    pub port: Option<u16>,
    /// `health_interval` (30s).
    pub interval: Duration,
    /// `health_timeout` (5s): for the whole check, the body read too.
    pub timeout: Duration,
    /// `health_passes` (1): successes in a row that bring a server back.
    pub passes: u32,
    /// `health_fails` (1): failures in a row that take a server out.
    pub fails: u32,
    /// `health_method` (GET).
    pub method: http::Method,
    /// `health_request_body`.
    pub request_body: bytes::Bytes,
    /// `health_headers`; a Host among them is the one sent.
    pub headers: http::HeaderMap,
    /// `health_status`: status ranges, inclusive; empty: any status under 400 passes.
    pub status: Vec<(u16, u16)>,
    /// `health_body`: the body must match.
    pub body: Option<regex::bytes::Regex>,
}

impl Active {
    /// Whether a response's status passes.
    pub fn accepts(&self, status: u16) -> bool {
        if self.status.is_empty() {
            status < 400
        } else {
            self.status.iter().any(|&(lo, hi)| (lo..=hi).contains(&status))
        }
    }
}

/// The servers of a `reverse_proxy` with more than one, or a name, or health settings.
pub struct Set {
    names: Vec<Name>,
    /// The current addresses of each name (the DNS thread's), the servers rebuilt from them.
    addresses: Mutex<Vec<Vec<IpAddr>>>,
    servers: ArcSwap<Vec<Arc<Server>>>,
    policy: Policy,
    /// `fallback` of `query`, `header` and `cookie`: what chooses for a request without the key
    /// (`random` unless set).
    fallback: Policy,
    passive: Option<Passive>,
    counter: AtomicUsize,
    /// `transport http { resolvers … }`, or the system's.
    nameservers: Arc<[SocketAddr]>,
    refresh: Option<Duration>,
    /// Requests under way are counted (the policy or `unhealthy_request_count` reads them).
    counting: bool,
    /// The active checks may call a server down (`Upstreams::set_of`): a pick looks.
    checked: bool,
}

impl Set {
    pub fn names(&self) -> &[Name] {
        &self.names
    }

    pub fn nameservers(&self) -> Arc<[SocketAddr]> {
        self.nameservers.clone()
    }

    pub fn refresh(&self) -> Option<Duration> {
        self.refresh
    }

    /// The servers as they are now.
    pub fn servers(&self) -> Arc<Vec<Arc<Server>>> {
        self.servers.load_full()
    }

    /// A name's addresses as resolved now: the servers are rebuilt, those whose address stays
    /// kept with their counts and health.
    pub fn addresses(&self, index: usize, mut addrs: Vec<IpAddr>) {
        let mut addresses = self.addresses.lock().unwrap_or_else(|e| e.into_inner());
        addrs.sort_unstable();
        addrs.dedup();
        if addresses[index] == addrs {
            return;
        }
        addresses[index] = addrs;
        let current = self.servers.load();
        let mut servers = Vec::with_capacity(current.len());
        for (name, addrs) in self.names.iter().zip(addresses.iter()) {
            for &ip in addrs {
                if servers.len() == MAX_SERVERS {
                    tracing::warn!(upstream = %name.text, "more than {MAX_SERVERS} addresses: the rest are not used");
                    break;
                }
                let addr = SocketAddr::new(ip, name.port);
                let server = match current.iter().find(|s| s.addr == addr) {
                    Some(kept) => kept.clone(),
                    None => Arc::new(Server::new(name, ip)),
                };
                servers.push(server);
            }
        }
        tracing::debug!(upstream = %self.names[index].text, servers = servers.len(), "upstream addresses changed");
        self.servers.store(Arc::new(servers));
    }
}

/// What a `reverse_proxy` sends to.
pub enum Upstreams {
    /// One literal address and no health settings written: nothing to choose. `true`: failed
    /// connections still mark it (`Passive::UNSET`); `false`: `fail_duration 0` turned that off.
    Fixed(Arc<Server>, bool),
    Set(Arc<Set>),
}

impl Upstreams {
    /// `nameservers`: `None` for the system's. `fallback`: for a policy with a key
    /// (`Policy::keyed`), what chooses when a request has none.
    pub fn new(
        names: Vec<Name>,
        policy: Policy,
        fallback: Policy,
        passive: Option<Passive>,
        nameservers: Option<Vec<SocketAddr>>,
        refresh: Option<Duration>,
    ) -> Upstreams {
        if let ([name], Some(ip)) = (names.as_slice(), names.first().and_then(|n| n.literal))
            && passive.as_ref().is_none_or(|passive| passive.connections_only)
        {
            return Upstreams::Fixed(Arc::new(Server::new(name, ip)), passive.is_some());
        }
        Upstreams::build(names, policy, fallback, passive, nameservers, refresh, false)
    }

    /// As `new`, and a set even for one literal address: what the active health checks need, a
    /// server that can be down.
    pub fn set_of(
        names: Vec<Name>,
        policy: Policy,
        fallback: Policy,
        passive: Option<Passive>,
        nameservers: Option<Vec<SocketAddr>>,
        refresh: Option<Duration>,
    ) -> Upstreams {
        Upstreams::build(names, policy, fallback, passive, nameservers, refresh, true)
    }

    fn build(
        names: Vec<Name>,
        policy: Policy,
        fallback: Policy,
        passive: Option<Passive>,
        nameservers: Option<Vec<SocketAddr>>,
        refresh: Option<Duration>,
        checked: bool,
    ) -> Upstreams {
        let counting = policy.counts()
            || (policy.keyed() && fallback.counts())
            || passive.as_ref().is_some_and(|p| p.unhealthy_request_count > 0);
        let nameservers: Arc<[SocketAddr]> = match nameservers {
            Some(list) => list.into(),
            None => crate::dns::system_nameservers().into(),
        };
        let set = Arc::new(Set {
            addresses: Mutex::new(vec![Vec::new(); names.len()]),
            names,
            servers: ArcSwap::from_pointee(Vec::new()),
            policy,
            fallback,
            passive,
            counter: AtomicUsize::new(0),
            nameservers,
            refresh,
            counting,
            checked,
        });
        // The literal addresses are there from the start; the names once resolved (src/dns.rs).
        for (index, ip) in set.names.iter().map(|n| n.literal).enumerate() {
            if let Some(ip) = ip {
                set.addresses(index, vec![ip]);
            }
        }
        Upstreams::Set(set)
    }

    /// The set, for the DNS thread; `None` for a fixed upstream.
    pub fn set(&self) -> Option<&Arc<Set>> {
        match self {
            Upstreams::Fixed(..) => None,
            Upstreams::Set(set) => Some(set),
        }
    }

    /// The servers as they are now, for a request.
    pub fn load(&self) -> Loaded<'_> {
        match self {
            Upstreams::Fixed(server, guarded) => Loaded::Fixed(server, *guarded),
            Upstreams::Set(set) => Loaded::Set(set, set.servers.load()),
        }
    }

    /// Any server that may be sent to, for the server's own requests (src/cache.rs), and whether
    /// the request is then the trial of a marked server (`Picked::trial`: its outcome is to be
    /// told to the server). `None` with every one down.
    pub fn any(&self) -> Option<(Arc<Server>, bool)> {
        match self {
            Upstreams::Fixed(server, guarded) => {
                let gate = if *guarded {
                    server.gate(UNSET.pause())
                } else {
                    Gate::Open
                };
                (gate != Gate::Shut).then(|| (server.clone(), gate == Gate::Trial))
            }
            Upstreams::Set(set) => {
                let servers = set.servers.load();
                let up: Vec<&Arc<Server>> = servers.iter().filter(|s| !s.is_down()).collect();
                if !up.is_empty() {
                    let index = set.counter.fetch_add(1, Ordering::Relaxed) % up.len();
                    return Some((up[index].clone(), false));
                }
                // None without a mark: the first whose trial is this request's to make.
                let pause = set.passive.as_ref()?.pause();
                let now = now_ms();
                servers.iter().filter(|s| !s.is_unhealthy()).find_map(|server| {
                    let gate = server.claim(now, pause);
                    (gate != Gate::Shut).then(|| (server.clone(), gate == Gate::Trial))
                })
            }
        }
    }

    pub fn passive(&self) -> Option<&Passive> {
        match self {
            Upstreams::Fixed(_, guarded) => guarded.then_some(&UNSET),
            Upstreams::Set(set) => set.passive.as_ref(),
        }
    }

    /// `lb_policy cookie`: the Set-Cookie that names `server` (`Secure` over TLS).
    pub fn cookie_for(&self, server: &Server, secure: bool) -> Option<http::HeaderValue> {
        let Upstreams::Set(set) = self else {
            return None;
        };
        let Policy::Cookie { name, secret } = &set.policy else {
            return None;
        };
        let made = server.set_cookie.get_or_init(|| {
            let value = server.cookie_value(secret);
            let field = |flags: &str| {
                let field =
                    http::HeaderValue::from_bytes(format!("{name}={value}; Path=/; HttpOnly{flags}").as_bytes())
                        .ok()?;
                // Shared from the start: each response's copy is a reference count.
                drop(field.clone());
                Some(field)
            };
            Some([field("")?, field("; Secure")?])
        });
        made.as_ref().map(|fields| fields[usize::from(secure)].clone())
    }
}

/// A request's view of the upstreams.
pub enum Loaded<'a> {
    /// The server, and whether failed connections mark it (`Upstreams::Fixed`).
    Fixed(&'a Arc<Server>, bool),
    /// The snapshot held, not cloned: no reference count touched on the way in or out.
    Set(&'a Set, arc_swap::Guard<Arc<Vec<Arc<Server>>>>),
}

/// The server chosen for one attempt.
pub struct Picked<'a> {
    pub server: &'a Arc<Server>,
    /// Its bit in the request's `tried`.
    pub index: usize,
    /// `cookie`: the response is to set the cookie that names this server.
    pub set_cookie: bool,
    /// Counting a request under way until its response ends.
    pub lease: Option<Lease>,
    /// The server is marked and this request is the one that tries it: its answer takes the
    /// mark off (`Server::succeeded`).
    pub trial: bool,
}

/// A request under way at a server, until dropped.
pub struct Lease(Arc<Server>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

impl crate::extensions::Held for Option<Lease> {
    fn nothing() -> Self {
        None
    }

    fn is_empty(&self) -> bool {
        self.is_none()
    }
}

impl std::fmt::Debug for Picked<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Picked({}, #{})", self.server.addr, self.index)
    }
}

/// Why no server was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoServer {
    /// There is none: no name resolved yet (src/dns.rs). 502, as a connection that fails.
    NoAddress,
    /// None is up, and none is this request's to try: 503.
    AllDown,
    /// Every one that is up was tried by this request already.
    AllTried,
}

impl Loaded<'_> {
    /// The server for an attempt; `tried`: the bits of those this request tried before. With
    /// every server up already tried, `AllTried`: the caller may start over (Caddy tries one
    /// again; the retry settings bound that).
    pub fn pick(&self, ctx: &Ctx, tried: u64) -> Result<Picked<'_>, NoServer> {
        match self {
            Loaded::Fixed(server, guarded) => {
                let trial = match if *guarded {
                    server.gate(UNSET.pause())
                } else {
                    Gate::Open
                } {
                    Gate::Open => false,
                    Gate::Trial => true,
                    Gate::Shut => return Err(NoServer::AllDown),
                };
                Ok(Picked {
                    server,
                    index: 0,
                    set_cookie: false,
                    lease: None,
                    trial,
                })
            }
            Loaded::Set(set, servers) => {
                let n = servers.len().min(MAX_SERVERS);
                if n == 0 {
                    return Err(NoServer::NoAddress);
                }
                // `up`: the servers nothing is held against. `due`: those marked whose pause is
                // over, each for one request to try. Without health settings no server is ever
                // out of `up`, and nothing is read.
                let mut up: u64 = if n == MAX_SERVERS { u64::MAX } else { (1u64 << n) - 1 };
                let (mut due, mut now) = (0u64, 0u64);
                if set.passive.is_some() || set.checked {
                    let limit = set.passive.as_ref().map_or(0, |p| p.unhealthy_request_count);
                    for (i, server) in servers[..n].iter().enumerate() {
                        let bit = 1u64 << i;
                        let busy = limit > 0 && server.in_flight.load(Ordering::Relaxed) >= limit;
                        if busy || server.unhealthy.load(Ordering::Relaxed) {
                            up &= !bit;
                            continue;
                        }
                        let until = server.down_until.load(Ordering::Relaxed);
                        if until != 0 {
                            up &= !bit;
                            // The clock is read at the first mark met, once for the pick: with
                            // every server up — nearly always — not at all (it costs more than
                            // the rest of the pick).
                            if now == 0 {
                                now = now_ms().max(1);
                            }
                            if until <= now {
                                due |= bit;
                            }
                        }
                    }
                }
                if up | due == 0 {
                    return Err(NoServer::AllDown);
                }
                let mut pool = (up | due) & !tried;
                if pool == 0 {
                    return Err(NoServer::AllTried);
                }
                let pause = set.passive.as_ref().map_or(1, Passive::pause);
                loop {
                    // A marked server is chosen as any other, so that it is tried by a request
                    // the policy would send it (a key of its own, its turn, the first).
                    let (index, set_cookie) = choose(set, servers, pool, ctx);
                    let bit = 1u64 << index;
                    let server = &servers[index];
                    let trial = if due & bit == 0 {
                        false
                    } else {
                        match server.claim(now, pause) {
                            Gate::Open => false,
                            Gate::Trial => true,
                            Gate::Shut => {
                                // Another request is trying it: this one is chosen for again
                                // without it.
                                pool &= !bit;
                                if pool == 0 {
                                    return Err(if tried == 0 {
                                        NoServer::AllDown
                                    } else {
                                        NoServer::AllTried
                                    });
                                }
                                continue;
                            }
                        }
                    };
                    let lease = set.counting.then(|| {
                        server.in_flight.fetch_add(1, Ordering::Relaxed);
                        Lease(server.clone())
                    });
                    return Ok(Picked {
                        server,
                        index,
                        set_cookie,
                        lease,
                        trial,
                    });
                }
            }
        }
    }
}

thread_local! {
    static RNG: std::cell::Cell<u64> = std::cell::Cell::new({
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15);
        (nanos ^ (&nanos as *const u64 as u64)) | 1
    });
}

/// A number from a per-thread xorshift: a choice at random, nothing more.
fn random() -> u64 {
    RNG.with(|cell| {
        let mut x = cell.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        cell.set(x);
        x
    })
}

/// The `k`-th set bit of `pool`.
fn nth_set(pool: u64, k: u32) -> usize {
    let mut rest = pool;
    for _ in 0..k {
        rest &= rest - 1;
    }
    rest.trailing_zeros() as usize
}

/// The set bit of `pool` at or after `from`, cyclically.
fn next_set(pool: u64, from: usize) -> usize {
    let masked = pool & (u64::MAX << from);
    if masked != 0 {
        masked.trailing_zeros() as usize
    } else {
        pool.trailing_zeros() as usize
    }
}

/// Rendezvous hashing: the server with the highest hash of (key, address), the same for a key as
/// long as that server is up, and only the keys of a server that went change hands.
static HRW: LazyLock<ahash::RandomState> =
    LazyLock::new(|| ahash::RandomState::with_seeds(0x4c62, 0x6c6f, 0x6164, 0x6572));

fn by_hash(servers: &[Arc<Server>], pool: u64, key: &[u8]) -> usize {
    let mut best = (0u64, 0usize);
    let mut rest = pool;
    while rest != 0 {
        let i = rest.trailing_zeros() as usize;
        rest &= rest - 1;
        let mut hasher = HRW.build_hasher();
        hasher.write(key);
        servers[i].addr.hash(&mut hasher);
        let h = hasher.finish();
        if h >= best.0 {
            best = (h, i);
        }
    }
    best.1
}

fn fewest_in_flight(servers: &[Arc<Server>], pool: u64) -> usize {
    let (mut best, mut fewest, mut ties) = (0usize, usize::MAX, 0u64);
    let mut rest = pool;
    while rest != 0 {
        let i = rest.trailing_zeros() as usize;
        rest &= rest - 1;
        let n = servers[i].in_flight.load(Ordering::Relaxed);
        if n < fewest {
            (best, fewest, ties) = (i, n, 1);
        } else if n == fewest {
            // Among equals one at random (reservoir of one), as Caddy does.
            ties += 1;
            if random().is_multiple_of(ties) {
                best = i;
            }
        }
    }
    best
}

fn cookie_of<'h>(ctx: &'h Ctx, name: &str) -> Option<&'h str> {
    ctx.req
        .headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .find_map(|pair| pair.strip_prefix(name).and_then(|rest| rest.strip_prefix('=')))
}

/// The index chosen from `pool` by the policy, and whether the response is to set the cookie. A
/// request without the key of `query`, `header` or `cookie` (or whose cookie names no server that
/// is up) is chosen for by the set's `fallback`.
fn choose(set: &Set, servers: &[Arc<Server>], pool: u64, ctx: &Ctx) -> (usize, bool) {
    if pool.count_ones() == 1 {
        return (
            pool.trailing_zeros() as usize,
            matches!(set.policy, Policy::Cookie { .. }),
        );
    }
    match &set.policy {
        Policy::Query(key) => match query_value(ctx, key) {
            Some(value) => (by_hash(servers, pool, value.as_bytes()), false),
            None => (keyless(&set.fallback, set, servers, pool, ctx), false),
        },
        Policy::Header(name) => match ctx.req.headers.get(name) {
            Some(value) => (by_hash(servers, pool, value.as_bytes()), false),
            None => (keyless(&set.fallback, set, servers, pool, ctx), false),
        },
        Policy::Cookie { name, secret } => {
            if let Some(value) = cookie_of(ctx, name) {
                let mut rest = pool;
                while rest != 0 {
                    let i = rest.trailing_zeros() as usize;
                    rest &= rest - 1;
                    if servers[i].cookie_value(secret) == value {
                        return (i, false);
                    }
                }
            }
            (keyless(&set.fallback, set, servers, pool, ctx), true)
        }
        policy => (keyless(policy, set, servers, pool, ctx), false),
    }
}

/// The index chosen from `pool` (of more than one) by a policy that asks the request for no key
/// of its own: the policy of a set, or the `fallback` of one that does.
fn keyless(policy: &Policy, set: &Set, servers: &[Arc<Server>], pool: u64, ctx: &Ctx) -> usize {
    let count = pool.count_ones();
    let at_random = || nth_set(pool, (random() % u64::from(count)) as u32);
    match policy {
        Policy::Random => at_random(),
        Policy::RandomChoose(k) => {
            let mut chosen = 0u64;
            for _ in 0..(*k).min(count) {
                chosen |= 1 << nth_set(pool, (random() % u64::from(count)) as u32);
            }
            fewest_in_flight(servers, chosen)
        }
        Policy::First => pool.trailing_zeros() as usize,
        Policy::RoundRobin => {
            let turn = set.counter.fetch_add(1, Ordering::Relaxed) % servers.len();
            next_set(pool, turn)
        }
        Policy::WeightedRoundRobin => {
            let mut total: u64 = 0;
            let mut rest = pool;
            while rest != 0 {
                let i = rest.trailing_zeros() as usize;
                rest &= rest - 1;
                total += u64::from(servers[i].weight);
            }
            if total == 0 {
                at_random()
            } else {
                let mut turn = (set.counter.fetch_add(1, Ordering::Relaxed) as u64) % total;
                let mut rest = pool;
                loop {
                    let i = rest.trailing_zeros() as usize;
                    let weight = u64::from(servers[i].weight);
                    if turn < weight || rest & (rest - 1) == 0 {
                        break i;
                    }
                    turn -= weight;
                    rest &= rest - 1;
                }
            }
        }
        Policy::LeastConn => fewest_in_flight(servers, pool),
        Policy::IpHash => by_hash(servers, pool, &ip_bytes(ctx.conn.remote.ip())),
        Policy::ClientIpHash => by_hash(servers, pool, &ip_bytes(ctx.client_ip)),
        Policy::UriHash => by_hash(
            servers,
            pool,
            ctx.req.uri.path_and_query().map_or("/", |pq| pq.as_str()).as_bytes(),
        ),
        // No fallback is one of these (src/config.rs): at random, as theirs is unless set.
        Policy::Query(_) | Policy::Header(_) | Policy::Cookie { .. } => at_random(),
    }
}

fn ip_bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn query_value<'q>(ctx: &'q Ctx, key: &str) -> Option<&'q str> {
    ctx.req.uri.query()?.split('&').find_map(|pair| {
        let rest = pair.strip_prefix(key)?;
        match rest.strip_prefix('=') {
            Some(value) => Some(value),
            None if rest.is_empty() => Some(""),
            None => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::empty;
    use crate::handler::ConnInfo;
    use http::Request;

    fn name(text: &str, weight: u32) -> Name {
        Name::new(text.parse().unwrap(), weight)
    }

    fn ctx(remote: &str, uri: &str, cookie: Option<&str>) -> Ctx {
        let remote: SocketAddr = remote.parse().unwrap();
        let mut request = Request::builder().uri(uri).header("host", "example.test");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let (parts, _) = request.body(()).unwrap().into_parts();
        let conn = Arc::new(ConnInfo {
            remote,
            tls: false,
            trusted: false,
            sni: None,
            ja4: None,
        });
        Ctx::new(conn, parts, empty(), remote.ip())
    }

    fn set(names: &[&str], policy: Policy, passive: Option<Passive>) -> Upstreams {
        Upstreams::new(
            names.iter().map(|n| name(n, 1)).collect(),
            policy,
            Policy::Random,
            passive,
            None,
            None,
        )
    }

    fn picks(upstreams: &Upstreams, ctx: &Ctx, n: usize) -> Vec<u16> {
        let loaded = upstreams.load();
        (0..n)
            .map(|_| loaded.pick(ctx, 0).unwrap().server.addr.port())
            .collect()
    }

    /// Passive settings as a configuration writes them.
    fn written(fail_duration: Duration, max_fails: u32) -> Passive {
        Passive {
            fail_duration,
            max_fails,
            unhealthy_status: vec![(500, 599)],
            unhealthy_latency: Some(Duration::from_secs(1)),
            unhealthy_request_count: 0,
            connections_only: false,
        }
    }

    /// A marked server's pause is over: the next request to look may try it. (The clock starts
    /// with its first reading, so it is read until it says a moment later than the one stored.)
    fn pause_over(server: &Server) {
        assert!(server.is_down(), "marked");
        while now_ms() < 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
        server.down_until.store(1, Ordering::Relaxed);
    }

    #[test]
    fn one_literal_upstream_is_fixed() {
        // As a configuration without passive settings has it, and with `fail_duration 0`.
        assert!(matches!(
            set(&["127.0.0.1:8080"], Policy::Random, Some(Passive::UNSET)),
            Upstreams::Fixed(_, true)
        ));
        assert!(matches!(
            set(&["127.0.0.1:8080"], Policy::Random, None),
            Upstreams::Fixed(_, false)
        ));
        assert!(
            matches!(
                set(
                    &["127.0.0.1:8080"],
                    Policy::Random,
                    Some(written(Duration::from_secs(30), 1))
                ),
                Upstreams::Set(_)
            ),
            "settings of its own"
        );
        assert!(
            matches!(set(&["app:8080"], Policy::Random, None), Upstreams::Set(_)),
            "a name"
        );
        assert!(matches!(
            set(&["127.0.0.1:8080", "127.0.0.1:8081"], Policy::Random, None),
            Upstreams::Set(_)
        ));
        let fixed = set(&["127.0.0.1:8080"], Policy::Random, None);
        assert!(fixed.passive().is_none());
        let c = ctx("10.0.0.2:4000", "/", None);
        let loaded = fixed.load();
        let picked = loaded.pick(&c, 0).unwrap();
        assert_eq!(picked.server.authority.as_str(), "127.0.0.1:8080");
        assert!(picked.lease.is_none() && !picked.set_cookie && !picked.trial);
    }

    /// What a proxy has when it writes no `fail_duration`: connections that could not be made,
    /// three in a row, mark the server; an answer, or `fail_duration` without a failure, starts
    /// the count again.
    #[test]
    fn without_settings_failed_connections_in_a_row_mark_a_server() {
        let unset = Passive::UNSET;
        assert!(unset.counts(true), "a connection that could not be made");
        assert!(
            !unset.counts(false),
            "not a response that did not come: a client can bring that about"
        );
        assert!(
            !unset.faults(503, Duration::from_secs(600)),
            "no answer counts against the server"
        );
        let (pause, c) = (unset.pause(), ctx("10.0.0.2:4000", "/", None));
        let fixed = set(&["127.0.0.1:1"], Policy::Random, Some(unset.clone()));
        assert!(fixed.passive().is_some_and(|passive| passive.connections_only));
        let loaded = fixed.load();
        let server = loaded.pick(&c, 0).unwrap().server.clone();
        // The failures at moments of the test's own, an hour from now: a mark made of them is
        // not over while the test runs.
        let at = now_ms() + 3_600_000;
        // Two, an answer, two more: never three in a row.
        server.failed_at(&unset, at);
        server.failed_at(&unset, at + 1);
        server.succeeded(false);
        server.failed_at(&unset, at + 2);
        server.failed_at(&unset, at + 3);
        assert!(!server.is_down());
        // The third later than `fail_duration` after the second: the first of a new count.
        server.failed_at(&unset, at + 4 + pause);
        server.failed_at(&unset, at + 5 + pause);
        assert!(!server.is_down());
        server.failed_at(&unset, at + 6 + pause);
        assert!(server.is_down(), "three in a row");
        // Marked: refused at once, and so is the cache's own request.
        assert_eq!(loaded.pick(&c, 0).unwrap_err(), NoServer::AllDown);
        assert!(fixed.any().is_none());
        // Its pause over, one request is the trial: until it is heard of the rest are refused,
        // and a trial never heard of (its client left) is followed by another a pause later.
        pause_over(&server);
        let trial = loaded.pick(&c, 0).unwrap();
        assert!(trial.trial);
        let until = server.down_until.load(Ordering::Relaxed);
        assert_eq!(server.claim(until - 1, pause), Gate::Shut, "one at a time");
        assert_eq!(server.claim(until, pause), Gate::Trial, "the next, a pause later");
        // The trial fails: marked from that moment for a pause anew, whatever the count was.
        server.failed_at(&unset, until + 10);
        assert_eq!(server.down_until.load(Ordering::Relaxed), until + 10 + pause);
        // An answer to a request sent before the mark leaves it; the trial's takes it off.
        server.succeeded(false);
        assert!(server.is_down());
        pause_over(&server);
        let (twin, trial) = fixed.any().expect("the cache's own request may be the trial");
        assert!(trial);
        twin.succeeded(trial);
        assert!(!server.is_down());
        let picked = loaded.pick(&c, 0).unwrap();
        assert!(!picked.trial, "up: every request goes, none of them a trial");
        // `fail_duration 0`: nothing marks it, whatever fails.
        let bare = set(&["127.0.0.1:1"], Policy::Random, None);
        assert!(bare.passive().is_none());
    }

    #[test]
    fn a_log_line_is_said_once_a_second_and_the_rest_counted() {
        let log = Sparse::default();
        assert_eq!(log.due_at(0), Some(0), "the first at once");
        assert_eq!(log.due_at(1), None);
        assert_eq!(log.due_at(999), None);
        assert_eq!(log.due_at(1000), Some(2), "a second later, with those not said");
        assert_eq!(log.due_at(1500), None);
        assert_eq!(log.due_at(60_000), Some(1));
        assert_eq!(log.due_at(120_000), Some(0), "nothing held back since");
    }

    #[test]
    fn round_robin_and_first() {
        let c = ctx("10.0.0.2:4000", "/", None);
        let rr = set(&["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"], Policy::RoundRobin, None);
        assert_eq!(picks(&rr, &c, 6), vec![1, 2, 3, 1, 2, 3]);
        let first = set(&["127.0.0.1:1", "127.0.0.1:2"], Policy::First, None);
        assert_eq!(picks(&first, &c, 3), vec![1, 1, 1]);
        // A tried server is passed by; with every one tried, one again.
        let loaded = first.load();
        assert_eq!(loaded.pick(&c, 0b01).unwrap().server.addr.port(), 2);
        assert_eq!(loaded.pick(&c, 0b11).unwrap_err(), NoServer::AllTried);
    }

    #[test]
    fn checks_in_a_row_take_a_server_out_and_bring_it_back() {
        let active = Active {
            uri: http::uri::PathAndQuery::from_static("/"),
            port: None,
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            passes: 2,
            fails: 3,
            method: http::Method::GET,
            request_body: bytes::Bytes::new(),
            headers: http::HeaderMap::new(),
            status: Vec::new(),
            body: None,
        };
        assert!(active.accepts(204) && active.accepts(302) && !active.accepts(404));
        let named = Active {
            status: vec![(200, 200), (300, 399)],
            ..active.clone()
        };
        assert!(named.accepts(200) && named.accepts(301) && !named.accepts(204));

        let server = Server::new(&name("127.0.0.1:1", 1), "127.0.0.1".parse().unwrap());
        assert_eq!(server.checked(false, &active), None);
        assert_eq!(server.checked(false, &active), None);
        // A pass between starts the count again.
        assert_eq!(server.checked(true, &active), None);
        assert_eq!(server.checked(false, &active), None);
        assert_eq!(server.checked(false, &active), None);
        assert!(!server.is_down());
        assert_eq!(server.checked(false, &active), Some(true), "the third in a row");
        assert!(server.is_down() && server.is_unhealthy());
        assert_eq!(server.checked(false, &active), None, "down already");
        assert_eq!(server.checked(true, &active), None);
        assert!(server.is_down(), "one pass of two");
        assert_eq!(server.checked(true, &active), Some(false));
        assert!(!server.is_down());
        // The checks and the passive marks are apart: down by either.
        let passive = written(Duration::from_secs(30), 1);
        server.failed(&passive);
        assert!(server.is_down() && !server.is_unhealthy());
        // A server the checks bring back comes back whole: what the requests met before is as
        // old as the outage.
        assert_eq!(server.checked(false, &active), None);
        assert_eq!(server.checked(false, &active), None);
        assert_eq!(server.checked(false, &active), Some(true));
        assert_eq!(server.checked(true, &active), None);
        assert_eq!(server.checked(true, &active), Some(false));
        assert!(!server.is_down(), "the mark went with the checks' verdict");
        let twin = server.at_port(9000);
        assert_eq!((twin.addr.port(), twin.host.to_str().unwrap()), (9000, "127.0.0.1:1"));
    }

    #[test]
    fn weights_give_each_its_share() {
        let c = ctx("10.0.0.2:4000", "/", None);
        let weighted = Upstreams::new(
            vec![name("127.0.0.1:1", 3), name("127.0.0.1:2", 1)],
            Policy::WeightedRoundRobin,
            Policy::Random,
            None,
            None,
            None,
        );
        assert_eq!(picks(&weighted, &c, 8), vec![1, 1, 1, 2, 1, 1, 1, 2]);
    }

    #[test]
    fn hashes_keep_a_key_on_its_server() {
        let names = ["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3", "127.0.0.1:4"];
        let by_ip = set(&names, Policy::IpHash, None);
        let a = picks(&by_ip, &ctx("10.0.0.2:4000", "/", None), 5);
        assert!(a.iter().all(|&p| p == a[0]), "the same server every time: {a:?}");
        let spread: std::collections::BTreeSet<u16> = (0..64)
            .map(|i| picks(&by_ip, &ctx(&format!("10.0.{i}.2:4000"), "/", None), 1)[0])
            .collect();
        assert_eq!(spread.len(), 4, "every server gets keys");
        let by_uri = set(&names, Policy::UriHash, None);
        let u = picks(&by_uri, &ctx("10.0.0.2:4000", "/a/b?c=1", None), 1)[0];
        assert_eq!(picks(&by_uri, &ctx("10.0.0.9:1", "/a/b?c=1", None), 1)[0], u);
        // Only the keys of a server that is gone move: the rest stay put.
        let loaded = by_uri.load();
        let without = loaded
            .pick(&ctx("10.0.0.2:4000", "/a/b?c=1", None), 1 << (u - 1))
            .unwrap();
        assert_ne!(without.server.addr.port(), u);
        let by_query = set(&names, Policy::Query("user".into()), None);
        let q = picks(&by_query, &ctx("10.0.0.2:4000", "/x?user=ann&y=1", None), 1)[0];
        assert_eq!(picks(&by_query, &ctx("10.0.0.2:4000", "/z?user=ann", None), 1)[0], q);
    }

    #[test]
    fn least_conn_counts_requests_under_way() {
        let c = ctx("10.0.0.2:4000", "/", None);
        let lc = set(&["127.0.0.1:1", "127.0.0.1:2"], Policy::LeastConn, None);
        let loaded = lc.load();
        let first = loaded.pick(&c, 0).unwrap();
        let held = first.server.addr.port();
        assert!(first.lease.is_some(), "counted while the lease lives");
        let second = loaded.pick(&c, 0).unwrap();
        assert_ne!(second.server.addr.port(), held, "the other has fewer under way");
        drop(first);
        let third = loaded.pick(&c, 0).unwrap();
        assert_eq!(third.server.addr.port(), held, "released: the fewest again");
    }

    #[test]
    fn passive_health_marks_a_server_down_and_a_trial_lets_it_back() {
        let passive = written(Duration::from_secs(30), 2);
        assert!(passive.faults(502, Duration::ZERO));
        assert!(passive.faults(200, Duration::from_secs(2)));
        assert!(!passive.faults(404, Duration::ZERO));
        assert!(
            passive.counts(true) && passive.counts(false),
            "settings written: every failure counts"
        );
        let c = ctx("10.0.0.2:4000", "/", None);
        let two = set(&["127.0.0.1:1", "127.0.0.1:2"], Policy::First, Some(passive.clone()));
        let loaded = two.load();
        let server = loaded.pick(&c, 0).unwrap().server.clone();
        assert_eq!(server.addr.port(), 1);
        server.failed(&passive);
        assert!(!server.is_down(), "one failure of two");
        server.failed(&passive);
        assert!(server.is_down());
        let other = loaded.pick(&c, 0).unwrap();
        assert_eq!(
            (other.server.addr.port(), other.trial),
            (2, false),
            "the down one passed by"
        );
        // After `fail_duration` it is still marked: one request tries it — the one the policy
        // sends there — and the rest go on passing it by.
        pause_over(&server);
        assert!(server.is_down(), "not back by time alone");
        let trial = loaded.pick(&c, 0).unwrap();
        assert_eq!((trial.server.addr.port(), trial.trial), (1, true));
        for _ in 0..3 {
            let rest = loaded.pick(&c, 0).unwrap();
            assert_eq!((rest.server.addr.port(), rest.trial), (2, false), "one at a time");
        }
        // The trial fails: passed by for `fail_duration` again.
        server.failed(&passive);
        assert_eq!(loaded.pick(&c, 0).unwrap().server.addr.port(), 2);
        // The next one is answered: up, for every request.
        pause_over(&server);
        let trial = loaded.pick(&c, 0).unwrap();
        assert!(trial.trial);
        server.succeeded(trial.trial);
        assert!(!server.is_down());
        let back = loaded.pick(&c, 0).unwrap();
        assert_eq!((back.server.addr.port(), back.trial), (1, false));

        // The only server marked: no request goes, until one may try it.
        let one = set(&["127.0.0.1:1"], Policy::First, Some(passive.clone()));
        let loaded = one.load();
        let only = loaded.pick(&c, 0).unwrap().server.clone();
        only.failed(&passive);
        only.failed(&passive);
        assert_eq!(loaded.pick(&c, 0).unwrap_err(), NoServer::AllDown);
        assert!(one.any().is_none());
        pause_over(&only);
        assert!(loaded.pick(&c, 0).unwrap().trial);
        assert_eq!(
            loaded.pick(&c, 0).unwrap_err(),
            NoServer::AllDown,
            "the others are still refused"
        );
        assert!(one.any().is_none());
        // A request that tried the others finds the marked one in another's hands.
        let both = set(&["127.0.0.1:1", "127.0.0.1:2"], Policy::First, Some(passive.clone()));
        let loaded = both.load();
        let first = loaded.pick(&c, 0).unwrap().server.clone();
        first.failed(&passive);
        first.failed(&passive);
        pause_over(&first);
        assert!(loaded.pick(&c, 0).unwrap().trial);
        assert_eq!(loaded.pick(&c, 0b10).unwrap_err(), NoServer::AllTried);

        // While a trial has no answer the next goes a second later, not `fail_duration` later:
        // a server that is up again is not kept out by a trial whose client left. A trial that
        // fails marks the server for `fail_duration` anew.
        let pause = passive.pause();
        let lone = Server::new(&name("127.0.0.1:1", 1), "127.0.0.1".parse().unwrap());
        lone.failed_at(&passive, 1_000);
        lone.failed_at(&passive, 1_001);
        assert_eq!(lone.claim(1_000 + pause, pause), Gate::Shut, "its pause is not over");
        assert_eq!(lone.claim(1_001 + pause, pause), Gate::Trial);
        assert_eq!(lone.claim(2_000 + pause, pause), Gate::Shut, "one at a time");
        assert_eq!(lone.claim(2_001 + pause, pause), Gate::Trial, "the next a second later");
        lone.failed_at(&passive, 2_500 + pause);
        assert_eq!(
            lone.claim(2_499 + 2 * pause, pause),
            Gate::Shut,
            "it failed: the whole pause"
        );
        assert_eq!(lone.claim(2_500 + 2 * pause, pause), Gate::Trial);
    }

    #[test]
    fn a_cookie_names_the_server() {
        let secret: Arc<[u8]> = b"s3cret".as_slice().into();
        let sticky = set(
            &["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"],
            Policy::Cookie {
                name: "lb".into(),
                secret: secret.clone(),
            },
            None,
        );
        let loaded = sticky.load();
        let first = loaded.pick(&ctx("10.0.0.2:4000", "/", None), 0).unwrap();
        assert!(first.set_cookie, "no cookie yet: the response sets one");
        let value = first.server.cookie_value(&secret).to_string();
        let again = loaded
            .pick(&ctx("10.0.0.9:1", "/", Some(&format!("a=b; lb={value}"))), 0)
            .unwrap();
        assert_eq!(again.server.addr, first.server.addr);
        assert!(!again.set_cookie);
        let unknown = loaded.pick(&ctx("10.0.0.9:1", "/", Some("lb=nonsense")), 0).unwrap();
        assert!(unknown.set_cookie, "a cookie naming no server: chosen anew, set anew");
    }

    /// A request without the key is chosen for by the fallback, and counted when that counts.
    #[test]
    fn a_request_without_the_key_takes_the_fallback() {
        let names: Vec<Name> = ["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"]
            .iter()
            .map(|n| name(n, 1))
            .collect();
        let none = ctx("10.0.0.2:4000", "/", None);
        // `first`: always the first, where `random` would spread.
        let secret: Arc<[u8]> = b"s3cret".as_slice().into();
        let cookie = Policy::Cookie {
            name: "lb".into(),
            secret: secret.clone(),
        };
        let sticky = Upstreams::new(names.clone(), cookie, Policy::First, None, None, None);
        let loaded = sticky.load();
        for _ in 0..20 {
            let picked = loaded.pick(&none, 0).unwrap();
            assert_eq!(picked.server.addr.port(), 1);
            assert!(picked.set_cookie && picked.lease.is_none());
        }
        // The cookie still wins over it.
        let third = loaded.pick(&none, 0b011).unwrap();
        assert_eq!(third.server.addr.port(), 3, "the others tried");
        let value = third.server.cookie_value(&secret).to_string();
        let again = loaded
            .pick(&ctx("10.0.0.2:4000", "/", Some(&format!("lb={value}"))), 0)
            .unwrap();
        assert_eq!(again.server.addr.port(), 3);
        // `least_conn`: requests are counted, and the next goes where fewer are under way.
        let by_header = Upstreams::new(
            names,
            Policy::Header(HeaderName::from_static("x-user")),
            Policy::LeastConn,
            None,
            None,
            None,
        );
        let loaded = by_header.load();
        let held: Vec<_> = (0..3).map(|_| loaded.pick(&none, 0).unwrap()).collect();
        let mut ports: Vec<u16> = held.iter().map(|p| p.server.addr.port()).collect();
        ports.sort_unstable();
        assert_eq!(ports, [1, 2, 3], "each to the one with the fewest under way");
        assert!(held.iter().all(|p| p.lease.is_some()));
    }

    #[test]
    fn addresses_of_a_name_become_servers_and_keep_their_state() {
        let names = vec![name("app:8080", 2), name("127.0.0.1:9", 1)];
        let Upstreams::Set(set) = Upstreams::new(names, Policy::RoundRobin, Policy::Random, None, Some(vec![]), None)
        else {
            panic!("a name is a set");
        };
        assert_eq!(set.servers().len(), 1, "the literal from the start");
        set.addresses(0, vec![IpAddr::from([10, 0, 0, 2]), IpAddr::from([10, 0, 0, 1])]);
        let servers = set.servers();
        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0].authority.as_str(), "10.0.0.1:8080", "sorted");
        assert_eq!(servers[0].weight, 2);
        servers[0].in_flight.fetch_add(5, Ordering::Relaxed);
        set.addresses(0, vec![IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 3])]);
        let servers = set.servers();
        assert_eq!(servers.len(), 3);
        assert_eq!(
            servers[0].in_flight.load(Ordering::Relaxed),
            5,
            "the kept server with its count"
        );
        assert_eq!(servers[1].authority.as_str(), "10.0.0.3:8080");
        set.addresses(0, Vec::new());
        assert_eq!(set.servers().len(), 1, "a name with no address leaves the literal");
        let v6 = name("[2001:db8::1]:8080", 1);
        assert_eq!(v6.host, "2001:db8::1");
        assert!(v6.literal.is_some());
    }

    #[test]
    fn bit_helpers() {
        assert_eq!(nth_set(0b1011, 0), 0);
        assert_eq!(nth_set(0b1011, 2), 3);
        assert_eq!(next_set(0b1011, 2), 3);
        assert_eq!(next_set(0b1011, 4), 0);
    }
}

#[cfg(test)]
mod cost {
    //! `cargo test --release --lib -- --ignored cost:: --nocapture`: what a pick costs.
    use super::*;
    use crate::handler::ConnInfo;
    use http::Request;
    use std::hint::black_box;

    fn ctx() -> Ctx {
        let remote: SocketAddr = "10.0.0.2:4000".parse().unwrap();
        let (parts, _) = Request::builder()
            .uri("/a/b?c=1")
            .header("host", "example.test")
            .body(())
            .unwrap()
            .into_parts();
        let conn = Arc::new(ConnInfo {
            remote,
            tls: false,
            trusted: false,
            sni: None,
            ja4: None,
        });
        Ctx::new(conn, parts, crate::body::empty(), remote.ip())
    }

    fn time(label: &str, upstreams: &Upstreams) {
        let c = ctx();
        let n = 2_000_000u32;
        let started = Instant::now();
        for _ in 0..n {
            let loaded = upstreams.load();
            let picked = loaded.pick(&c, 0).unwrap();
            black_box(picked.server.addr);
        }
        let took = started.elapsed();
        println!("{label:<28} {:>6.1} ns per pick", took.as_nanos() as f64 / f64::from(n));
    }

    #[test]
    #[ignore]
    fn of_a_pick() {
        let names = |n: usize| -> Vec<Name> {
            (1..=n)
                .map(|i| Name::new(format!("127.0.0.1:{i}").parse().unwrap(), 1))
                .collect()
        };
        let passive = Passive {
            fail_duration: Duration::from_secs(30),
            max_fails: 1,
            unhealthy_status: vec![(500, 599)],
            unhealthy_latency: None,
            unhealthy_request_count: 0,
            connections_only: false,
        };
        // As a configuration gives them: without passive settings a proxy has `Passive::UNSET`.
        let unset = || Some(Passive::UNSET);
        time(
            "fixed",
            &Upstreams::new(names(1), Policy::Random, Policy::Random, unset(), None, None),
        );
        time(
            "fixed, fail_duration 0",
            &Upstreams::new(names(1), Policy::Random, Policy::Random, None, None, None),
        );
        time(
            "one, fail_duration",
            &Upstreams::new(
                names(1),
                Policy::First,
                Policy::Random,
                Some(passive.clone()),
                None,
                None,
            ),
        );
        time(
            "4 round_robin",
            &Upstreams::new(names(4), Policy::RoundRobin, Policy::Random, unset(), None, None),
        );
        time(
            "4 random",
            &Upstreams::new(names(4), Policy::Random, Policy::Random, unset(), None, None),
        );
        time(
            "4 random, fail_duration 0",
            &Upstreams::new(names(4), Policy::Random, Policy::Random, None, None, None),
        );
        time(
            "4 least_conn",
            &Upstreams::new(names(4), Policy::LeastConn, Policy::Random, unset(), None, None),
        );
        time(
            "4 uri_hash",
            &Upstreams::new(names(4), Policy::UriHash, Policy::Random, unset(), None, None),
        );
        time(
            "4 client_ip_hash, health",
            &Upstreams::new(
                names(4),
                Policy::ClientIpHash,
                Policy::Random,
                Some(passive),
                None,
                None,
            ),
        );
    }
}
