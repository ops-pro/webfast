//! What keeps one client from holding the server's connections (src/config.rs, `Limits`):
//!
//! - **Admission**: open connections are limited overall and per client address (an IPv6 /64
//!   counts as one address); trusted proxies are not limited per address, as many clients come
//!   through them. A connection over a limit is closed at once. Past half of the port's places an
//!   address may hold less, its limit scaled by what is left of the other half (`share`): the
//!   addresses that hold the most are refused first, and one that holds little finds a place for
//!   as long as there is one. WEB_MAX_NEW_CONNECTIONS_PER_IP, when set, is how many connections
//!   an address may make in one second.
//! - **Activity**: a connection that has no request in progress — none yet within `read_header`,
//!   or none for `idle` since the last one (HTTP/1.1: the next request's head within `read_header`
//!   of the last response, as hyper's own header timeout did, but with one timer per connection
//!   rather than one per request) — is closed gracefully (HTTP/2: GOAWAY, then the open streams
//!   finish); a graceful close that does not end within `grace` is cut.
//! - **Stall**: a response the client stops taking (the socket accepts nothing, a slow reader)
//!   for `stall` cuts the connection. A slow but moving download resets the clock with every write.
//! - **Stall on an HTTP/2 stream** (`StreamTasks`): a client that gives a stream no window takes
//!   nothing of its response while the socket stays free, so the socket's clock never starts. The
//!   stream's own task is dropped when it has waited `stall` with a frame of the response in
//!   hand and no byte of the response gone out: the stream is reset and what its response held
//!   (a request to an upstream) is let go. The connection and its other streams go on.
//! - **Requests taken back** (`Asked`): an HTTP/2 client may reset a stream as soon as it has
//!   asked, for the price of a frame, with the request already on its way to an upstream and the
//!   stream free for the next. A connection that took back half of its requests, 250 at the
//!   least, each within a second of the asking and with no response made yet, is closed: Envoy's
//!   measure of a premature reset, and its numbers. One that goes on all the same is cut.
//! - **Stalled request body** (`StalledBody`): a request body the client stops sending for `stall`
//!   (a slow POST to a proxied path would otherwise hold this connection and an upstream one for
//!   as long as the client likes) fails, and the proxy answers 408.
//! - **The least rate, and the whole** (Caddy's `timeouts`): with a least rate (the second value
//!   of `read_body_idle` and `write_idle`) a request body, or a response, is no longer saved by
//!   each byte that moves: it has the idle time and the time that what has gone takes at that
//!   rate, counted from its start. `read_body` and `write` are the time a request body, and a
//!   response, has whole, from the request's head. A response is cut as one that stalls is: its
//!   connection on HTTP/1.1, its stream on HTTP/2 and HTTP/3. Tunnels are neither.
//!
//! The connection's own future checks this after each time it runs, so the timer always follows
//! the latest state; the end of its last request in progress wakes it (`Activity::quiet`), as its
//! streams' tasks (HTTP/2) end their bodies on their own.

use crate::accesslog::Logged;
use crate::body::{Body, BoxError};
use crate::config::{Limits, Pace};
use bytes::Bytes;
use http::Version;
use http_body::{Frame, SizeHint};
use rustc_hash::FxHashMap;
use std::cell::Cell;
use std::future::Future;
use std::hash::{BuildHasher, BuildHasherDefault};
use std::io::IoSlice;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, watch};

/// Open connections of a server (TCP and QUIC), overall and per client address.
pub struct Admission {
    max: usize,
    max_per_ip: usize,
    /// New connections an address may make in one second; 0: no limit.
    max_new_per_ip: usize,
    open: AtomicUsize,
    /// The counts per address, in shards by the address's hash: every accept and close on every
    /// core takes one of these locks, so they are many, each on its own cache line.
    per_ip: Box<[Shard]>,
    /// Signalled when the last connection closes (for shutdown).
    closed: Notify,
    /// The seconds of the rate of new connections count from here.
    since: Instant,
}

const SHARDS: usize = 64;

/// The least an address may hold while the port has a place left, however full it is: a browser's
/// few connections.
const LEAST_SHARE: usize = 4;

#[repr(align(64))]
struct Shard(Mutex<PerIp>);

/// A shard's addresses.
#[derive(Default)]
struct PerIp {
    counts: FxHashMap<IpAddr, Counted>,
    /// With a rate of new connections, an address stays for the second it was last counted in,
    /// though nothing of it is open; those left behind are dropped once the shard holds this
    /// many (twice what the last such pass left).
    sweep_at: usize,
}

/// What an address has: its open connections, and the new ones of the second it last made one in.
#[derive(Default)]
struct Counted {
    open: usize,
    second: u64,
    new: usize,
}

impl Admission {
    pub fn new(limits: &Limits) -> Arc<Admission> {
        Arc::new(Admission {
            max: limits.max_connections,
            max_per_ip: limits.max_per_ip,
            max_new_per_ip: limits.max_new_per_ip,
            open: AtomicUsize::new(0),
            per_ip: (0..SHARDS).map(|_| Shard(Mutex::new(PerIp::default()))).collect(),
            closed: Notify::new(),
            since: Instant::now(),
        })
    }

    fn shard(&self, address: IpAddr) -> &Mutex<PerIp> {
        let hash = BuildHasherDefault::<rustc_hash::FxHasher>::default().hash_one(address);
        &self.per_ip[(hash as usize) % SHARDS].0
    }

    /// A place for a connection from `ip`, or `None` when a limit is reached.
    pub fn admit(self: &Arc<Self>, ip: IpAddr, trusted: bool) -> Option<Permit> {
        let counted = (self.max_per_ip > 0 || self.max_new_per_ip > 0) && !trusted;
        self.take(counted.then(|| address_key(ip)), true).ok()
    }

    /// How many connections one address may hold with `open` open on the port: its limit, and
    /// past half of the port's places that limit scaled by what is left of the other half (at
    /// least `LEAST_SHARE`). A port's places are all the addresses' together, and with every
    /// address free to take its whole limit a few of them take the port: at the defaults, 64
    /// addresses with 256 connections each. Scaled, the more an address holds the sooner it is
    /// refused, while one that holds little is let in for as long as a place is left: those 64
    /// stop at two thirds of the port, nine places of ten take 288 addresses where 58 did, and
    /// the last place 4096 of them. A limit that is half of the port's or more is left as it
    /// is: the configuration gave one address that much.
    fn share(&self, open: usize) -> usize {
        let half = self.max / 2;
        let free = self.max.saturating_sub(open);
        if self.max_per_ip == 0 || self.max_per_ip >= half || free >= half {
            return self.max_per_ip;
        }
        let scaled = (self.max_per_ip as u128 * free as u128 / half as u128) as usize;
        scaled.max(LEAST_SHARE).min(self.max_per_ip)
    }

    /// A place counted for `address` (its key; `None`: not counted per address), or which limit
    /// is reached. `new`: a connection, counted in its address's rate of them; not a tunnel on a
    /// stream of one.
    fn take(self: &Arc<Self>, address: Option<IpAddr>, new: bool) -> Result<Permit, Full> {
        // Relaxed: the count orders nothing else; `all_closed` reads it with Acquire after the
        // Release of the close that may have made it zero.
        let open = self.open.fetch_add(1, Ordering::Relaxed) + 1;
        let mut permit = Permit {
            admission: self.clone(),
            address: None,
        };
        if self.max > 0 && open > self.max {
            return Err(Full::Server);
        }
        if let Some(address) = address {
            // The place asked for is still free to the reckoning.
            let share = self.share(open - 1);
            let second = self.since.elapsed().as_secs();
            let mut per_ip = self.shard(address).lock().unwrap_or_else(PoisonError::into_inner);
            if self.max_new_per_ip > 0 && !per_ip.counts.contains_key(&address) {
                per_ip.sweep(second);
            }
            let counted = per_ip.counts.entry(address).or_default();
            if share > 0 && counted.open >= share {
                return Err(Full::Address);
            }
            if new && self.max_new_per_ip > 0 {
                if counted.second != second {
                    counted.second = second;
                    counted.new = 0;
                }
                if counted.new >= self.max_new_per_ip {
                    return Err(Full::Rate);
                }
                counted.new += 1;
            }
            counted.open += 1;
            permit.address = Some(address);
        }
        Ok(permit)
    }

    pub fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    /// Waits until no connection is open.
    pub async fn all_closed(&self) {
        loop {
            let notified = self.closed.notified();
            if self.open() == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// IPv6 addresses count per /64 (one subscriber's network); IPv4 per address: the key the
/// connection limits, the rate limits and the modules' bans count a client by.
pub fn address_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                0,
                0,
                0,
                0,
            ))
        }
        v4 => v4,
    }
}

impl PerIp {
    /// Drops the addresses with nothing open that were last counted before `second`, once there
    /// are enough of them to be worth the pass.
    fn sweep(&mut self, second: u64) {
        if self.counts.len() < self.sweep_at.max(64) {
            return;
        }
        self.counts
            .retain(|_, counted| counted.open > 0 || counted.second == second);
        self.sweep_at = self.counts.len() * 2;
    }
}

/// Which limit left no place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// The server's open connections (WEB_MAX_CONNECTIONS).
    Server,
    /// The client address's (WEB_MAX_CONNECTIONS_PER_IP, or its share of what is left).
    Address,
    /// The client address's new connections of this second (WEB_MAX_NEW_CONNECTIONS_PER_IP).
    Rate,
}

/// A connection's place; given back when dropped.
pub struct Permit {
    admission: Arc<Admission>,
    address: Option<IpAddr>,
}

/// A connection's place, carried by its requests: a WebSocket tunnel (src/proxy.rs) keeps it until
/// it closes, so tunnels count against the limits as the connections they came from; the
/// server's stop, on which a tunnel closes (as Caddy closes them when it stops); and the
/// connection's activity, for a tunnel that takes one stream of it (`tunnel`). One reference
/// count per connection: cloning it for a request touches nothing that other connections share.
/// The stop is the listener's own copy of the server's (src/server.rs `accept_loop`), so that a
/// connection's start and end touch nothing every core shares either.
#[derive(Clone)]
pub struct Place(Arc<Held>);

struct Held {
    _permit: Permit,
    stop: watch::Receiver<bool>,
    activity: Arc<Activity>,
}

impl Place {
    pub fn new(permit: Permit, stop: watch::Receiver<bool>, activity: Arc<Activity>) -> Place {
        Place(Arc::new(Held {
            _permit: permit,
            stop,
            activity,
        }))
    }

    /// A tunnel on one of the connection's streams (HTTP/2, RFC 8441; HTTP/3, RFC 9220). It takes a place of its
    /// own, counted as its connection's is (for the same address, or for none behind a trusted
    /// proxy): a tunnel is one connection of the limits whichever way it was opened, as a
    /// WebSocket over HTTP/1.1 takes its whole connection. `Err`: the limit that leaves it none.
    /// While what is returned lives, the connection has a request in progress (it is not idle,
    /// however quiet the tunnel) and a close of the server's own (after a reload with
    /// WEB_RELOAD=drain) waits for it.
    pub fn tunnel(&self, version: Version) -> Result<Tunneling, Full> {
        let held = &self.0._permit;
        let permit = held.admission.take(held.address, false)?;
        let activity = &self.0.activity;
        activity.tunnels.fetch_add(1, Ordering::AcqRel);
        Ok(Tunneling(activity.begin(version), permit))
    }

    /// Resolves when the server stops.
    pub async fn stopped(self) {
        let mut stop = self.0.stop.clone();
        while !*stop.borrow_and_update() {
            if stop.changed().await.is_err() {
                // The server is gone without a stop: nothing will ask the tunnel to close.
                std::future::pending::<()>().await;
            }
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(address) = self.address {
            let admission = &self.admission;
            let mut per_ip = admission.shard(address).lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(counted) = per_ip.counts.get_mut(&address) {
                counted.open -= 1;
                // With a rate of new connections the address stays for the second it was counted
                // in, or closing would be a way to start that second again (`PerIp::sweep`).
                let counting = admission.max_new_per_ip > 0 && counted.second == admission.since.elapsed().as_secs();
                if counted.open == 0 && !counting {
                    per_ip.counts.remove(&address);
                }
            }
        }
        if self.admission.open.fetch_sub(1, Ordering::Release) == 1 {
            self.admission.closed.notify_waiters();
        }
    }
}

/// A tunnel open on one of a connection's streams (`Place::tunnel`), with its own place; its end
/// when dropped.
pub struct Tunneling(InFlight, #[allow(dead_code)] Permit);

impl Drop for Tunneling {
    fn drop(&mut self) {
        let activity = &self.0.0;
        activity.tunnels.fetch_sub(1, Ordering::AcqRel);
        // The driver looks again: a close that waited for this tunnel has its deadline back.
        activity.quiet.notify_waiters();
    }
}

/// The port's reloads as a request that may become a tunnel saw them (src/server.rs): the
/// configuration it was routed with, the channel that tells of a newer one, and the upstreams
/// the port's proxies name, as each reload leaves them.
#[derive(Clone)]
pub struct Reloads {
    pub reloads: watch::Receiver<u64>,
    pub generation: u64,
    pub upstreams: watch::Receiver<Arc<[http::uri::Authority]>>,
}

impl Reloads {
    /// When a tunnel made under that configuration closes after a reload: at a moment within
    /// `window` (`stream_close_delay`).
    pub fn retire(self, window: Duration) -> Retire {
        Retire {
            reloads: self.reloads,
            generation: self.generation,
            window,
        }
    }

    /// Resolves when a reload puts a configuration in place whose proxies no longer name
    /// `upstream` (as written in the Caddyfile): the instance was taken out, and what is still
    /// open to it is to go. Never, while every reload keeps the name.
    pub async fn removed(mut self, upstream: http::uri::Authority) {
        loop {
            if self.upstreams.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
            if !self.upstreams.borrow_and_update().contains(&upstream) {
                return;
            }
        }
    }
}

/// What a connection is doing, shared by its requests, its I/O and its driver.
pub struct Activity {
    started: Instant,
    /// Requests whose response has not ended.
    active: AtomicUsize,
    /// Tunnels open on its streams (HTTP/2, HTTP/3), each counted in `active` too.
    tunnels: AtomicUsize,
    seen_request: AtomicBool,
    /// The connection speaks HTTP/1.x (known with its first request): between requests the next
    /// head is due within `read_header`, as on a new connection; HTTP/2 and HTTP/3 frame their
    /// heads, and only `idle` applies.
    h1: AtomicBool,
    /// Milliseconds after `started` when the last request began or ended.
    last: AtomicU64,
    /// Milliseconds after `started`, plus one, since when a write has been waiting for the socket;
    /// 0 when none is.
    blocked: AtomicU64,
    /// The bytes the socket took, and the milliseconds its writes waited for it, since the last
    /// request began: on HTTP/1.x, where a connection has one response at a time, that
    /// response's own (`next`: the least rate).
    written: AtomicU64,
    waited: AtomicU64,
    /// Signalled when the last request in progress ends (for drivers that wait in `select!`).
    quiet: Notify,
    /// The connection is to end with nothing more written (a 444 of the request filter): every
    /// write fails from here on.
    cut: AtomicBool,
    /// Requests that have ended, and how many of its requests the client took back early
    /// (`Asked`); those counted anew once the connection closes for them.
    ended: AtomicU32,
    taken_back: AtomicU32,
    /// `OPEN`, `CLOSING` or `CUT`: what the requests taken back have come to.
    spent: AtomicU8,
}

/// A request is taken back early when its stream is reset within this of the asking, with no
/// response made for it yet (Envoy: `premature_reset_min_stream_lifetime_seconds`).
const EARLY: Duration = Duration::from_secs(1);

/// The least a connection has asked before the requests it took back are weighed against the
/// rest: half of this many taken back close it whatever else it asked (Envoy:
/// `premature_reset_total_stream_count`).
const WEIGHED_FROM: u32 = 500;

/// How many more a connection may take back while it closes, before it is cut. A graceful close
/// refuses a stream only once the client has answered its PING, and what a client had sent
/// before the GOAWAY reached it is not held against it.
const WHILE_CLOSING: u32 = 250;

const OPEN: u8 = 0;
const CLOSING: u8 = 1;
const CUT: u8 = 2;

/// Whether `taken_back` requests are too many of the `ended` ones: half of them, and of
/// `WEIGHED_FROM` at the least. Envoy's rule: 250 among the first 500 requests of a connection,
/// half of all of them later.
fn mostly_taken_back(taken_back: u32, ended: u32) -> bool {
    taken_back.saturating_mul(2) >= ended.max(WEIGHED_FROM)
}

impl Activity {
    pub fn new() -> Arc<Activity> {
        Arc::new(Activity {
            started: Instant::now(),
            active: AtomicUsize::new(0),
            tunnels: AtomicUsize::new(0),
            seen_request: AtomicBool::new(false),
            h1: AtomicBool::new(false),
            last: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            written: AtomicU64::new(0),
            waited: AtomicU64::new(0),
            quiet: Notify::new(),
            cut: AtomicBool::new(false),
            ended: AtomicU32::new(0),
            taken_back: AtomicU32::new(0),
            spent: AtomicU8::new(OPEN),
        })
    }

    /// Ends the connection without another byte written: the socket's writes fail from now on, so
    /// hyper gives up on the response and the connection closes.
    pub fn cut(&self) {
        self.cut.store(true, Ordering::Release);
    }

    pub fn is_cut(&self) -> bool {
        self.cut.load(Ordering::Acquire)
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// A request (on `version`) begins; it ends when the returned value is dropped (with its
    /// response body).
    pub fn begin(self: &Arc<Self>, version: Version) -> InFlight {
        self.begin_at(version).0
    }

    /// The same, with the moment: milliseconds after the connection's start.
    fn begin_at(self: &Arc<Self>, version: Version) -> (InFlight, u64) {
        self.active.fetch_add(1, Ordering::AcqRel);
        if !self.seen_request.load(Ordering::Relaxed) {
            self.h1.store(version <= Version::HTTP_11, Ordering::Relaxed);
            self.seen_request.store(true, Ordering::Release);
        }
        let now = self.now_ms();
        self.last.store(now, Ordering::Release);
        self.written.store(0, Ordering::Relaxed);
        self.waited.store(0, Ordering::Relaxed);
        (InFlight(self.clone()), now)
    }

    /// A request was dropped `after` its asking with no response made for it: on an HTTP/2
    /// stream, its client reset it. It has not ended yet (`ended` counts it next).
    fn taken_back(&self, after: Duration) {
        if after >= EARLY {
            return;
        }
        let taken_back = self.taken_back.fetch_add(1, Ordering::Relaxed) + 1;
        let ended = self.ended.load(Ordering::Relaxed).saturating_add(1);
        let (from, to) = match self.spent.load(Ordering::Acquire) {
            OPEN if mostly_taken_back(taken_back, ended) => (OPEN, CLOSING),
            CLOSING if taken_back >= WHILE_CLOSING => (CLOSING, CUT),
            _ => return,
        };
        if self
            .spent
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // Counted anew from the close.
            self.taken_back.store(0, Ordering::Relaxed);
            // The driver waits on this for the end of the last request, and looks at `spent` when
            // it wakes.
            self.quiet.notify_waiters();
        }
    }

    fn write_waits(&self) {
        let now = self.now_ms() + 1;
        let _ = self
            .blocked
            .compare_exchange(0, now, Ordering::AcqRel, Ordering::Acquire);
    }

    /// The socket took `bytes` (none: a flush that went through). Written by the connection's
    /// own task alone, as `write_waits` is.
    fn write_moved(&self, bytes: usize) {
        if bytes > 0 {
            let written = self.written.load(Ordering::Relaxed);
            self.written.store(written + bytes as u64, Ordering::Relaxed);
        }
        let since = self.blocked.load(Ordering::Acquire);
        if since != 0 {
            self.blocked.store(0, Ordering::Release);
            let waited = self.waited.load(Ordering::Relaxed) + self.now_ms().saturating_sub(since - 1);
            self.waited.store(waited, Ordering::Relaxed);
        }
    }

    /// Resolves after the last request in progress ends.
    pub async fn quiet(&self) {
        self.quiet.notified().await
    }

    /// The same, to poll in place: made before the active count is looked at, it resolves even
    /// when the last request ends between that look and its first poll.
    pub fn quiet_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.quiet.notified()
    }

    /// No request is in progress.
    pub fn is_quiet(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
    }

    /// A tunnel is open on one of the connection's streams (`Place::tunnel`).
    pub fn has_tunnels(&self) -> bool {
        self.tunnels.load(Ordering::Acquire) > 0
    }

    /// When the connection is next due for something, and what; `None` with requests in progress
    /// and writes moving (the end of the last request wakes the driver: `quiet_notified`).
    pub fn next(&self, limits: &Limits) -> Option<(Instant, Due)> {
        let active = self.active.load(Ordering::Acquire);
        // HTTP/1.x: the response in progress is the connection's only one, so the socket's bytes
        // and waits are its own, and its end is the connection's to bring. The responses of
        // HTTP/2 and HTTP/3 are measured each on its stream (`StreamTasks`, src/h3.rs).
        let own = active > 0 && self.h1.load(Ordering::Relaxed);
        let mut cut = None;
        let blocked = self.blocked.load(Ordering::Acquire);
        if blocked != 0 {
            let mut wait = limits.write_stall();
            if own && let Some(allowed) = limits.write_pace().allowed(self.written.load(Ordering::Relaxed)) {
                let waited = Duration::from_millis(self.waited.load(Ordering::Relaxed));
                wait = wait.min(allowed.saturating_sub(waited));
            }
            cut = Some(self.started + Duration::from_millis(blocked - 1) + wait);
        }
        // `write`: the response whole within that of its request's head.
        if own && let Some(whole) = limits.write {
            let due = self.started + Duration::from_millis(self.last.load(Ordering::Acquire)) + whole;
            cut = Some(cut.map_or(due, |cut: Instant| cut.min(due)));
        }
        if let Some(cut) = cut {
            return Some((cut, Due::Cut));
        }
        if active == 0 {
            if !self.seen_request.load(Ordering::Acquire) {
                return Some((self.started + limits.read_header, Due::Close));
            }
            let last = Duration::from_millis(self.last.load(Ordering::Acquire));
            let gap = if self.h1.load(Ordering::Relaxed) {
                limits.idle.min(limits.read_header)
            } else {
                limits.idle
            };
            return Some((self.started + last + gap, Due::Close));
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Due {
    /// Close gracefully.
    Close,
    /// Cut now.
    Cut,
}

/// A request in progress; its end when dropped.
pub struct InFlight(Arc<Activity>);

impl InFlight {
    /// The connection the request came on.
    pub fn connection(&self) -> &Activity {
        &self.0
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let activity = &self.0;
        activity.ended.fetch_add(1, Ordering::Relaxed);
        activity.last.store(activity.now_ms(), Ordering::Release);
        if activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            activity.quiet.notify_waiters();
        }
    }
}

/// A request from the asking to its response's head, in progress meanwhile. Dropped before the
/// head on an HTTP/2 stream, the request was taken back: its client reset the stream and hyper
/// dropped the stream's task. That costs the client a frame and frees the stream for its next
/// request, while what this one had started (a request to an upstream) is the server's to undo;
/// so it is counted against the connection when it comes within a second of the asking
/// (`Activity::taken_back`). HTTP/1.1 has no such thing: there a request dropped is its
/// connection closing.
pub struct Asked {
    /// `None` once answered.
    flight: Option<InFlight>,
    /// Milliseconds after the connection's start.
    at: u64,
    on_stream: bool,
}

impl Asked {
    /// A request (on `version`) begins.
    pub fn new(activity: &Arc<Activity>, version: Version) -> Asked {
        let (flight, at) = activity.begin_at(version);
        Asked {
            flight: Some(flight),
            at,
            on_stream: version == Version::HTTP_2,
        }
    }

    /// The response's head is made: the request was not taken back. It stays in progress until
    /// what is returned is dropped, with the response's body.
    pub fn answered(mut self) -> InFlight {
        self.flight.take().expect("taken here only")
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(flight) = &self.flight
            && self.on_stream
        {
            let activity = &flight.0;
            activity.taken_back(Duration::from_millis(activity.now_ms().saturating_sub(self.at)));
        }
    }
}

/// A response body that keeps its request counted as in progress until it ends, and writes its
/// access log line then (`Logged`, when the site logs). One wrapper, not boxed: hyper takes it as
/// it is.
pub struct Tracked {
    inner: Body,
    _flight: Option<InFlight>,
    log: Option<Logged>,
}

impl Tracked {
    pub fn new(inner: Body, flight: Option<InFlight>, log: Option<Logged>) -> Tracked {
        Tracked {
            inner,
            _flight: flight,
            log,
        }
    }
}

impl http_body::Body for Tracked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Some(log) = &mut self.log {
            match &polled {
                Some(Ok(frame)) => log.count(frame),
                Some(Err(_)) | None => log.finish(),
            }
        }
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

thread_local! {
    /// What the response body of the stream whose task is running came to when it was last polled,
    /// for `Unsent` to read when the task has run.
    static LAST_POLL: Cell<BodyPoll> = const { Cell::new(BodyPoll::Nothing) };
    /// From the same body to the same reader, once a response: where it notes its bytes going out.
    static NOTED: Cell<Option<Arc<Taken>>> = const { Cell::new(None) };
    /// A request's handler ran in the task that is running (`handled_on_stream`).
    static HANDLED: Cell<bool> = const { Cell::new(false) };
}

/// Says that a request's handler runs in the task that is running: called as the handler of a
/// request on an HTTP/2 stream begins (src/server.rs). `StreamTasks` runs other tasks of hyper's
/// too — a tunnel's writes are one, for as long as the tunnel lives — and the time a response
/// has whole (`write`) is for a request's alone.
pub fn handled_on_stream() {
    HANDLED.set(true);
}

/// When bytes of a response last went out to its client. Written where the connection writes
/// (hyper takes the bytes of a frame as it writes them), read by the stream's task.
struct Taken {
    since: tokio::time::Instant,
    /// Milliseconds after `since`, plus one; 0: none yet.
    last: AtomicU64,
    /// How many have gone out.
    bytes: AtomicU64,
}

impl Taken {
    fn new() -> Taken {
        Taken {
            since: tokio::time::Instant::now(),
            last: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }

    /// `count` bytes go out now. The connection's task alone writes here.
    fn now(&self, count: usize) {
        self.last
            .store(self.since.elapsed().as_millis() as u64 + 1, Ordering::Relaxed);
        let bytes = self.bytes.load(Ordering::Relaxed);
        self.bytes.store(bytes + count as u64, Ordering::Relaxed);
    }

    fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    fn last(&self) -> Option<tokio::time::Instant> {
        match self.last.load(Ordering::Relaxed) {
            0 => None,
            after => Some(self.since + Duration::from_millis(after - 1)),
        }
    }
}

/// The bytes of a response's frame as hyper takes them for the socket: on an HTTP/2 stream whose
/// response is more than this frame, each take is noted for the stream's task.
pub struct Sent {
    bytes: Bytes,
    taken: Option<Arc<Taken>>,
}

impl Sent {
    pub fn into_bytes(self) -> Bytes {
        self.bytes
    }
}

impl bytes::Buf for Sent {
    fn remaining(&self) -> usize {
        self.bytes.len()
    }

    fn chunk(&self) -> &[u8] {
        &self.bytes
    }

    fn advance(&mut self, count: usize) {
        bytes::Buf::advance(&mut self.bytes, count);
        if let Some(taken) = &self.taken {
            taken.now(count);
        }
    }

    // `Bytes`' own: a part of the same buffer, nothing copied.
    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        if let Some(taken) = &self.taken {
            taken.now(len);
        }
        self.bytes.copy_to_bytes(len)
    }
}

/// A response body as hyper gets it: the request's `Tracked`, its frames given as `Sent`. On an
/// HTTP/2 stream (`on_stream`) it is polled in the stream's task and nowhere else, and tells that
/// task (`StreamTasks`) what each poll came to. From the first frame that is not the last it also
/// notes when bytes of the response go out: a response of one frame has ended for its task as
/// soon as the stream takes a byte of it, and needs no such note.
pub struct Outgoing {
    inner: Tracked,
    on_stream: bool,
    taken: Option<Arc<Taken>>,
}

impl Outgoing {
    pub fn new(inner: Tracked, on_stream: bool) -> Outgoing {
        Outgoing {
            inner,
            on_stream,
            taken: None,
        }
    }
}

impl http_body::Body for Outgoing {
    type Data = Sent;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Sent>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if self.on_stream {
            let gave = matches!(&polled, Poll::Ready(Some(Ok(frame))) if frame.data_ref().is_some_and(|data| !data.is_empty()));
            LAST_POLL.set(match &polled {
                _ if gave => BodyPoll::Gave,
                Poll::Pending => BodyPoll::Waits,
                Poll::Ready(_) => BodyPoll::Nothing,
            });
            if gave && self.taken.is_none() && !self.inner.is_end_stream() {
                let taken = Arc::new(Taken::new());
                NOTED.set(Some(taken.clone()));
                self.taken = Some(taken);
            }
        }
        let taken = &self.taken;
        polled.map(|frame| {
            frame.map(|frame| {
                frame.map(|frame| {
                    frame.map_data(|bytes| Sent {
                        bytes,
                        taken: taken.clone(),
                    })
                })
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone, Copy)]
enum BodyPoll {
    /// Not polled, or nothing that hyper waits for the client with (the end, trailers).
    Nothing,
    /// A frame of data: hyper keeps it until the stream may send, which is the client's to allow.
    Gave,
    /// No frame yet: the task waits for the response, not for the client.
    Waits,
}

/// Runs the tasks of a listener's HTTP/2 streams (hyper starts one per request, here), each under
/// the `stall` limit: a task that has waited that long with a frame of its response in hand,
/// and with no byte of the response gone out meanwhile, is dropped. hyper polls a response for its
/// next frame only when the stream has room for the last one, so no error of the body's could end
/// such a stream, and nothing else of ours runs in its task. Dropped, the task resets its stream
/// (h2: the handles of a stream that is not closed are gone) and lets go of the response: the
/// request to the upstream, its place among the connection's requests in progress, its log line.
///
/// The measure is the stream's own bytes, as the socket's is for HTTP/1.1. On a connection that
/// sends for many streams at once each gets a frame in its turn (h2 goes round them), so a stream
/// is slower than the connection by their number.
///
/// What the limit does not see: the last frame of a response, once hyper has handed it to h2 with
/// the stream open for a byte of it. The task has ended then, and what is not sent waits in h2
/// for as long as the connection lives (`idle` and `grace`, with nothing else in progress); a
/// response in one frame, as a file from memory is, holds nothing of its own there.
///
/// With a least rate (`write_idle <duration> <min_rate>`) the waits with a frame in hand are
/// added up, and the task is dropped when they come to more than the idle time and the time the
/// response's bytes gone out take at that rate. With `write` it is dropped that long after it
/// began, which is its request's head: whatever the response is waiting for. A tunnel is under
/// neither: its request's task ends with the response's head, and the task hyper then runs here
/// for the tunnel's writes is no request's (`handled_on_stream`) and gives no frame of a
/// response.
#[derive(Clone)]
pub struct StreamTasks {
    pace: Pace,
}

impl StreamTasks {
    pub fn new(limits: &Limits) -> StreamTasks {
        StreamTasks {
            pace: limits.write_pace(),
        }
    }
}

impl<T> hyper::rt::Executor<T> for StreamTasks
where
    T: Future + Send + 'static,
{
    fn execute(&self, task: T) {
        let pace = self.pace;
        tokio::spawn(async move {
            let mut task = std::pin::pin!(task);
            let mut unsent = Unsent::new(&pace);
            std::future::poll_fn(|cx| unsent.poll(task.as_mut(), &pace, cx)).await;
        });
    }
}

/// What a stream's task holds that its client does not take, and for how long.
#[derive(Default)]
struct Unsent {
    /// Since when the task has waited with a frame of its response in hand.
    since: Option<tokio::time::Instant>,
    /// Where the response notes its bytes going out, once it has said so.
    taken: Option<Arc<Taken>>,
    /// Made at the first such wait and left as it is while the response moves: set again only
    /// when it fires before the wait under way is `stall` long. A download that moves costs a
    /// look at the clock each time its task runs, and no timer.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// With a least rate: how long the waits before the one under way were, together.
    waited: Duration,
    /// With `write`: when a response is to have gone whole, and the timer that runs out then,
    /// made once the task is known to be a request's.
    due: Option<tokio::time::Instant>,
    whole: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Unsent {
    /// For a task that begins now.
    fn new(pace: &Pace) -> Unsent {
        Unsent {
            due: pace.whole.map(|whole| tokio::time::Instant::now() + whole),
            ..Unsent::default()
        }
    }

    /// Runs `task` once. Ready when it has ended, and when it is to be dropped: it has waited
    /// for its client longer than `pace` gives it, or the response has had its whole time.
    fn poll<T: Future>(&mut self, task: Pin<&mut T>, pace: &Pace, cx: &mut Context<'_>) -> Poll<()> {
        LAST_POLL.set(BodyPoll::Nothing);
        HANDLED.set(false);
        let ended = task.poll(cx).is_ready();
        // Taken whatever came of the run: nothing of one stream's is left on the thread for the
        // task of another.
        if let Some(taken) = NOTED.take() {
            self.taken = Some(taken);
        }
        let handled = HANDLED.take();
        if ended {
            return Poll::Ready(());
        }
        if handled
            && self.whole.is_none()
            && let Some(due) = self.due
        {
            self.whole = Some(Box::pin(tokio::time::sleep_until(due)));
        }
        if let Some(whole) = &mut self.whole
            && whole.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(());
        }
        // The body was polled again: the wait with the last frame in hand, if there was one, is
        // over, and counts with those before it.
        let polled = LAST_POLL.get();
        if !matches!(polled, BodyPoll::Nothing) {
            let gave = matches!(polled, BodyPoll::Gave);
            let now = (gave || (pace.rate > 0 && self.since.is_some())).then(tokio::time::Instant::now);
            if pace.rate > 0
                && let (Some(since), Some(now)) = (self.since, now)
            {
                self.waited += now.saturating_duration_since(since);
            }
            self.since = now.filter(|_| gave);
        }
        // Otherwise woken for something else (the stream has no room yet, the timer): as it was.
        let Some(since) = self.since else {
            return Poll::Pending;
        };
        // The wait ends `idle` after the frame was given or the last byte went out, whichever
        // came later; with a least rate, no later than when the waits together come to what the
        // bytes gone out allow. Neither moment ever moves back, so a timer set for one of them
        // fires no later than the next.
        let (taken, waited) = (&self.taken, self.waited);
        let due = || {
            let moved = taken
                .as_ref()
                .and_then(|taken| taken.last())
                .map_or(since, |last| last.max(since));
            let stalled = moved + pace.idle;
            match pace.allowed(taken.as_ref().map_or(0, |taken| taken.bytes())) {
                Some(allowed) => stalled.min(since + allowed.saturating_sub(waited)),
                None => stalled,
            }
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due())));
        while timer.as_mut().poll(cx).is_ready() {
            let due = due();
            if tokio::time::Instant::now() >= due {
                return Poll::Ready(());
            }
            timer.as_mut().reset(due);
        }
        Poll::Pending
    }
}

/// The error a stalled request body ends with. The handler that was sending the body on (the proxy)
/// finds it in the failure's chain of causes (`body_fault`): a stalled client, not a failed upstream.
#[derive(Debug)]
pub struct StalledError;

impl std::fmt::Display for StalledError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client did not send the request body in its time")
    }
}

impl std::error::Error for StalledError {}

/// A request body that must keep moving: with no frame for the idle time of its `Pace` it ends
/// with `StalledError`. A body that is already complete (no body, or one hyper has buffered)
/// never arms the timer. The timer lives in the body (pinned once boxed) and is set again at each
/// wait, not made anew.
///
/// With a least rate the waits for the client are added up, and the body ends the same way when
/// they come to more than the idle time and the time its bytes so far take at that rate. What is
/// counted is the time a frame was asked for and none was there: a handler that reads slowly (an
/// upstream that takes the body slowly) is not held against the client. With a time for the whole
/// (`read_body`), a body that has more to come when that has passed since it was made, at its
/// request's head, ends the same way, whoever was slow.
pub struct StalledBody {
    inner: Body,
    pace: Pace,
    timer: tokio::time::Sleep,
    /// Since when the wait under way has lasted (the timer is set for it).
    waiting: Option<tokio::time::Instant>,
    /// With a least rate: the waits before the one under way, together, and the bytes come.
    waited: Duration,
    received: u64,
    /// With a time for the whole: when it has passed.
    due: Option<tokio::time::Instant>,
}

impl StalledBody {
    /// For a request whose head came now.
    pub fn new(inner: Body, pace: Pace) -> StalledBody {
        StalledBody {
            inner,
            pace,
            // Not registered with the runtime until it is set and polled.
            timer: tokio::time::sleep_until(far_future()),
            waiting: None,
            waited: Duration::ZERO,
            received: 0,
            due: pace.whole.map(|whole| tokio::time::Instant::now() + whole),
        }
    }
}

/// What a failed request says about the client's body, from the failure's chain of causes (hyper
/// keeps the body's error as the cause of the request's): 408 for a body that stalled, 413 for one
/// over its limit; `None` when the body was not at fault.
pub fn body_fault(error: &(dyn std::error::Error + 'static)) -> Option<http::StatusCode> {
    let mut cause = Some(error);
    while let Some(e) = cause {
        if e.is::<StalledError>() {
            return Some(http::StatusCode::REQUEST_TIMEOUT);
        }
        if e.is::<TooLargeError>() {
            return Some(http::StatusCode::PAYLOAD_TOO_LARGE);
        }
        cause = e.source();
    }
    None
}

/// A deadline that never comes (as tokio's own `far_future`: 30 years, within every clock's range).
fn far_future() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(86400 * 365 * 30)
}

impl http_body::Body for StalledBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        // SAFETY: `timer` is never moved out of or replaced while pinned (only `reset` and `poll`,
        // both through the pin below); the other fields are `Unpin` and used by plain reference.
        let this = unsafe { self.get_unchecked_mut() };
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                let waiting = this.waiting.take();
                // The clock is read for the limits that need it alone: with neither, as by
                // default, a frame costs nothing here.
                if this.pace.rate > 0 || this.due.is_some() {
                    let now = tokio::time::Instant::now();
                    if let Some(since) = waiting {
                        this.waited += now.saturating_duration_since(since);
                    }
                    if let Some(Ok(frame)) = &frame {
                        this.received += frame.data_ref().map_or(0, |data| data.len() as u64);
                        if this.due.is_some_and(|due| now >= due) && !this.inner.is_end_stream() {
                            return Poll::Ready(Some(Err(Box::new(StalledError))));
                        }
                    }
                }
                Poll::Ready(frame)
            }
            Poll::Pending => {
                // SAFETY: a projection of the pinned `self` to its `timer` field (see above).
                let mut timer = unsafe { Pin::new_unchecked(&mut this.timer) };
                if this.waiting.is_none() {
                    let now = tokio::time::Instant::now();
                    let mut wait = this.pace.idle;
                    if let Some(allowed) = this.pace.allowed(this.received) {
                        wait = wait.min(allowed.saturating_sub(this.waited));
                    }
                    let until = now + wait;
                    timer.as_mut().reset(this.due.map_or(until, |due| due.min(until)));
                    this.waiting = Some(now);
                }
                if timer.poll(cx).is_ready() {
                    return Poll::Ready(Some(Err(Box::new(StalledError))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The error a request body over its limit ends with (found by `body_fault`).
#[derive(Debug)]
pub struct TooLargeError;

impl std::fmt::Display for TooLargeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the request body is larger than the request_body limit")
    }
}

impl std::error::Error for TooLargeError {}

/// A request body of at most `max` bytes (`request_body { max_size }`, as Caddy's): one whose
/// length announces more fails when read (`announced`: the caller answers 413 at once, without
/// sending anything on); one that sends more fails at the frame that goes over.
pub struct LimitedBody {
    inner: Body,
    remaining: u64,
    announced: bool,
}

impl LimitedBody {
    pub fn new(inner: Body, max: u64) -> LimitedBody {
        LimitedBody {
            announced: http_body::Body::size_hint(&inner).lower() > max,
            inner,
            remaining: max,
        }
    }

    /// The body's announced length is over the limit.
    pub fn announced(&self) -> bool {
        self.announced
    }
}

impl http_body::Body for LimitedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.announced {
            return Poll::Ready(Some(Err(Box::new(TooLargeError))));
        }
        let polled = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Some(Ok(frame)) = &polled
            && let Some(data) = frame.data_ref()
        {
            let len = data.len() as u64;
            if len > self.remaining {
                return Poll::Ready(Some(Err(Box::new(TooLargeError))));
            }
            self.remaining -= len;
        }
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        !self.announced && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A socket that tells its connection's `Activity` when writes wait and when they move.
pub struct Io<T> {
    inner: T,
    activity: Arc<Activity>,
}

/// What a write on a cut connection fails with.
fn cut_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the connection was cut")
}

impl<T> Io<T> {
    pub fn new(inner: T, activity: Arc<Activity>) -> Io<T> {
        Io { inner, activity }
    }

    fn watch(&self, polled: Poll<std::io::Result<()>>) -> Poll<std::io::Result<()>> {
        match &polled {
            Poll::Pending => self.activity.write_waits(),
            Poll::Ready(_) => self.activity.write_moved(0),
        }
        polled
    }

    /// The same for a write, whose bytes are counted.
    fn wrote(&self, polled: Poll<std::io::Result<usize>>) -> Poll<std::io::Result<usize>> {
        match &polled {
            Poll::Pending => self.activity.write_waits(),
            Poll::Ready(written) => self.activity.write_moved(*written.as_ref().unwrap_or(&0)),
        }
        polled
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Io<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Io<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.activity.is_cut() {
            return Poll::Ready(Err(cut_error()));
        }
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.wrote(polled)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if self.activity.is_cut() {
            return Poll::Ready(Err(cut_error()));
        }
        let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.activity.is_cut() {
            return Poll::Ready(Err(cut_error()));
        }
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.watch(polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.watch(polled)
    }
}

/// When a connection that a reload left on the old configuration closes (WEB_RELOAD=drain): once
/// the port's configuration is newer than the connection's, at a moment drawn at random within
/// `window` — so that the connections a reload leaves behind close spread over it, and their
/// clients come back spread over it too, instead of all at once.
pub struct Retire {
    /// The port's configuration generation, sent by each reload.
    pub reloads: watch::Receiver<u64>,
    /// The connection's.
    pub generation: u64,
    pub window: Duration,
}

impl Retire {
    /// Resolves at the connection's moment to close; never when no reload comes.
    pub async fn due(mut self) {
        while *self.reloads.borrow_and_update() <= self.generation {
            if self.reloads.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        tokio::time::sleep(self.window.mul_f64(random_fraction())).await;
    }
}

/// A number in [0, 1), different on every call (the standard library's randomly keyed hasher).
fn random_fraction() -> f64 {
    use std::hash::BuildHasher;
    let bits = std::hash::RandomState::new().hash_one(Instant::now());
    (bits >> 11) as f64 / (1u64 << 53) as f64
}

/// What may end a connection besides itself: the server's stop, and with WEB_RELOAD=drain a
/// reload (`retire`).
pub struct Ends {
    pub stop: watch::Receiver<bool>,
    pub retire: Option<Retire>,
}

/// Runs a connection to its end under `limits`. `graceful` asks it to finish gracefully (hyper's
/// `graceful_shutdown`); when `stop` turns true (server shutdown) that is asked too and the
/// connection is then waited for — the server bounds that wait itself. With `retire`, a reload
/// asks it to finish too, at its moment (WEB_RELOAD=drain); a close of our own is cut after `grace`.
///
/// The timer is set only when a deadline is due and only when it changes: with requests in
/// progress it is left alone, and the end of the last one wakes this future to set it.
pub async fn drive<C: Future>(
    connection: C,
    graceful: impl Fn(Pin<&mut C>),
    activity: &Activity,
    limits: &Limits,
    ends: Ends,
) {
    let Ends { stop, retire } = ends;
    let mut connection = std::pin::pin!(connection);
    let mut stopped = std::pin::pin!(async move {
        let mut stop = stop;
        while !*stop.borrow_and_update() {
            if stop.changed().await.is_err() {
                break;
            }
        }
    });
    let mut retiring = std::pin::pin!(async move {
        match retire {
            Some(retire) => retire.due().await,
            None => std::future::pending().await,
        }
    });
    let mut retired = false;
    let mut timer = std::pin::pin!(tokio::time::sleep_until(far_future()));
    let mut armed: Option<Instant> = None;
    // The end of the last request in progress (its body ends in a stream's own task on HTTP/2).
    let mut quiet = std::pin::pin!(activity.quiet_notified());
    // Since when a graceful close of our own (idle) is under way.
    let mut closing: Option<Instant> = None;
    let mut stopping = false;
    std::future::poll_fn(|cx| {
        loop {
            if !stopping && stopped.as_mut().poll(cx).is_ready() {
                stopping = true;
                graceful(connection.as_mut());
            }
            if !stopping && !retired && closing.is_none() && retiring.as_mut().poll(cx).is_ready() {
                retired = true;
                closing = Some(Instant::now());
                graceful(connection.as_mut());
            }
            if connection.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            if stopping {
                return Poll::Pending;
            }
            // Made anew before the active count is read: an end after that read still wakes us.
            // Polled until it waits, so that the next end (a request's, a tunnel's) wakes us too.
            while quiet.as_mut().poll(cx).is_ready() {
                quiet.set(activity.quiet_notified());
            }
            // Most of what it asked it took back at once: no more is taken from it (GOAWAY) and
            // what is in progress has `grace`. One that goes on all the same is cut.
            match activity.spent.load(Ordering::Acquire) {
                CUT => return Poll::Ready(()),
                CLOSING if closing.is_none() => {
                    closing = Some(Instant::now());
                    graceful(connection.as_mut());
                    continue;
                }
                _ => {}
            }
            let due = match closing {
                // A tunnel on one of its streams outlives the close, as one that took its whole
                // connection does: nothing is cut while it is open but a write that stalls.
                Some(_) if activity.tunnels.load(Ordering::Acquire) > 0 => {
                    activity.next(limits).filter(|(_, due)| *due == Due::Cut)
                }
                Some(since) => Some((since + limits.grace, Due::Cut)),
                None => activity.next(limits),
            };
            let Some((when, due)) = due else {
                // Requests in progress and writes moving: whatever is set may fire, and is then
                // looked at again here.
                return Poll::Pending;
            };
            if armed != Some(when) {
                timer.as_mut().reset(when.into());
                armed = Some(when);
            }
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            armed = None;
            match due {
                Due::Cut => return Poll::Ready(()),
                Due::Close => {
                    closing = Some(Instant::now());
                    graceful(connection.as_mut());
                }
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_taken_back_are_weighed_as_envoy_weighs_premature_resets() {
        // Among the first 500 requests: 250 taken back, whatever the rest.
        assert!(!mostly_taken_back(249, 249));
        assert!(!mostly_taken_back(249, 499));
        assert!(mostly_taken_back(250, 250));
        assert!(mostly_taken_back(250, 500));
        // Later: half of all of them.
        assert!(!mostly_taken_back(250, 501));
        assert!(!mostly_taken_back(4999, 10_000));
        assert!(mostly_taken_back(5000, 10_000));
        assert!(mostly_taken_back(u32::MAX, u32::MAX));
    }

    #[test]
    fn a_request_is_taken_back_when_dropped_early_and_unanswered_on_a_stream() {
        let activity = Activity::new();
        let taken_back = || activity.taken_back.load(Ordering::Relaxed);
        // Answered: not taken back, and in progress until its response ends.
        let flight = Asked::new(&activity, Version::HTTP_2).answered();
        assert!(!activity.is_quiet());
        drop(flight);
        assert!(activity.is_quiet());
        assert_eq!(taken_back(), 0);
        // On HTTP/1.1 a request dropped is its connection closing.
        drop(Asked::new(&activity, Version::HTTP_11));
        assert_eq!(taken_back(), 0);
        // Dropped at once on a stream: taken back, and no longer in progress.
        drop(Asked::new(&activity, Version::HTTP_2));
        assert_eq!(taken_back(), 1);
        assert!(activity.is_quiet());
        assert_eq!(activity.ended.load(Ordering::Relaxed), 3);
        // Dropped a second after the asking: a client that waited and gave up.
        activity.taken_back(EARLY);
        assert_eq!(taken_back(), 1);
        activity.taken_back(EARLY - Duration::from_millis(1));
        assert_eq!(taken_back(), 2);
    }

    #[test]
    fn a_connection_closes_for_the_requests_it_takes_back_and_is_cut_when_it_goes_on() {
        let activity = Activity::new();
        let spent = || activity.spent.load(Ordering::Acquire);
        for _ in 0..249 {
            drop(Asked::new(&activity, Version::HTTP_2));
        }
        assert_eq!(spent(), OPEN);
        drop(Asked::new(&activity, Version::HTTP_2));
        assert_eq!(spent(), CLOSING);
        // 250 more while it closes: what was on its way is let be, one that goes on is cut.
        for _ in 0..249 {
            drop(Asked::new(&activity, Version::HTTP_2));
        }
        assert_eq!(spent(), CLOSING);
        drop(Asked::new(&activity, Version::HTTP_2));
        assert_eq!(spent(), CUT);

        // Requests that are answered weigh against those taken back: a third of 900 is not half.
        let activity = Activity::new();
        for _ in 0..300 {
            drop(Asked::new(&activity, Version::HTTP_2).answered());
            drop(Asked::new(&activity, Version::HTTP_2).answered());
            drop(Asked::new(&activity, Version::HTTP_2));
        }
        assert_eq!(activity.spent.load(Ordering::Acquire), OPEN);
        // Half is: 300 more taken back, of 1200.
        for _ in 0..299 {
            drop(Asked::new(&activity, Version::HTTP_2));
        }
        assert_eq!(activity.spent.load(Ordering::Acquire), OPEN);
        drop(Asked::new(&activity, Version::HTTP_2));
        assert_eq!(activity.spent.load(Ordering::Acquire), CLOSING);
    }

    #[test]
    fn admission_counts_per_address_and_overall() {
        let limits = Limits {
            max_connections: 3,
            max_per_ip: 2,
            ..Limits::default()
        };
        let admission = Admission::new(&limits);
        let a: IpAddr = "203.0.113.1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        let b_same_net: IpAddr = "2001:db8:1:2:ffff::1".parse().unwrap();
        let first = admission.admit(a, false).unwrap();
        let _second = admission.admit(a, false).unwrap();
        assert!(admission.admit(a, false).is_none(), "per address");
        let _v6 = admission.admit(b, false).unwrap();
        assert!(
            admission.admit(b_same_net, false).is_none(),
            "overall (3), and the /64 counts too"
        );
        drop(first);
        assert_eq!(admission.open(), 3 - 1);
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let _through_proxy = admission.admit(proxy, true).unwrap();
        assert!(
            admission.admit(proxy, true).is_none(),
            "the overall limit binds trusted proxies too"
        );
    }

    /// Past half of the port's places an address may hold less, by what is left of the rest: the
    /// addresses that hold the most are refused first, and a few of them do not take the port.
    #[test]
    fn past_half_of_the_port_an_address_holds_its_share_of_what_is_left() {
        let limits = Limits::default();
        let admission = Admission::new(&limits);
        let (max, per_ip) = (limits.max_connections, limits.max_per_ip);
        assert_eq!((max, per_ip), (16_384, 256));
        // Up to half: the whole limit. Past it: scaled by what is left, and never under four
        // while a place is left.
        assert_eq!(admission.share(0), 256);
        assert_eq!(admission.share(max / 2), 256);
        assert_eq!(admission.share(max * 3 / 4), 128);
        assert_eq!(admission.share(max - 1024), 32);
        assert_eq!(admission.share(max - 64), LEAST_SHARE);
        assert_eq!(admission.share(max - 1), LEAST_SHARE);
        // 64 addresses, each taking all it is given: 16 384 places before, two thirds of them now.
        let address = |n: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));
        let mut held = Vec::new();
        let mut progress = true;
        while progress {
            progress = false;
            for n in 0..64 {
                if let Some(permit) = admission.admit(address(n), false) {
                    held.push(permit);
                    progress = true;
                }
            }
        }
        let open = admission.open();
        assert!((max * 64 / 100..=max * 68 / 100).contains(&open), "{open} of {max}");
        // Another address still finds places, more than a browser asks for; and one behind a
        // trusted proxy is not counted against any address.
        let other = address(1000);
        let others: Vec<_> = (0..50).map_while(|_| admission.admit(other, false)).collect();
        assert_eq!(others.len(), 50);
        assert!(admission.admit(address(0), false).is_none(), "one that holds its share");
        assert!(admission.admit(address(0), true).is_some());
        // What they give back is theirs to take again.
        held.truncate(held.len() / 2);
        assert!(admission.admit(address(0), false).is_some());

        // No limit for an address, or one that is half of the port and more: nothing is scaled.
        for per_ip in [0, 8, 16] {
            let admission = Admission::new(&Limits {
                max_connections: 16,
                max_per_ip: per_ip,
                ..Limits::default()
            });
            assert_eq!(admission.share(15), per_ip);
        }
        // A small port: the least share is not more than the limit itself.
        let small = Admission::new(&Limits {
            max_connections: 16,
            max_per_ip: 2,
            ..Limits::default()
        });
        assert_eq!((small.share(8), small.share(15)), (2, 2));
    }

    /// WEB_MAX_NEW_CONNECTIONS_PER_IP: so many new connections of an address in one second.
    #[test]
    fn new_connections_of_an_address_are_counted_by_the_second() {
        let limits = Limits {
            max_new_per_ip: 3,
            ..Limits::default()
        };
        let mut admission = Admission::new(&limits);
        let a: IpAddr = "203.0.113.1".parse().unwrap();
        let b: IpAddr = "203.0.113.2".parse().unwrap();
        let stop = watch::channel(false).1;
        // Three in the second, open or closed again; the fourth is refused, and holds no place.
        drop(admission.admit(a, false).unwrap());
        let kept = admission.admit(a, false).unwrap();
        drop(admission.admit(a, false).unwrap());
        assert_eq!(admission.take(Some(address_key(a)), true).err(), Some(Full::Rate));
        assert_eq!(admission.open(), 1);
        // Another address has its own count; a trusted proxy none; a tunnel on a stream of a
        // connection is not a new connection.
        assert!(admission.admit(b, false).is_some());
        for _ in 0..5 {
            assert!(admission.admit(a, true).is_some());
        }
        let place = Place::new(kept, stop, Activity::new());
        let _tunnel = place.tunnel(Version::HTTP_2).unwrap();
        // The next second: counted anew.
        let later = Arc::get_mut(&mut admission).is_none();
        assert!(later, "the place holds it");
        drop(admission);
        let mut admission = Admission::new(&limits);
        for _ in 0..3 {
            drop(admission.admit(a, false).unwrap());
        }
        assert!(admission.admit(a, false).is_none());
        Arc::get_mut(&mut admission).unwrap().since -= Duration::from_secs(1);
        assert!(admission.admit(a, false).is_some());

        // With no limit of open connections for an address, the rate still counts.
        let admission = Admission::new(&Limits {
            max_per_ip: 0,
            max_new_per_ip: 1,
            ..Limits::default()
        });
        let _first = admission.admit(a, false).unwrap();
        assert!(admission.admit(a, false).is_none());
    }

    /// An address that came and went is forgotten: at once without the rate, and once its
    /// second has passed with it.
    #[test]
    fn addresses_with_nothing_open_are_not_kept() {
        let address = |n: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));
        let kept = |admission: &Admission| -> usize {
            admission
                .per_ip
                .iter()
                .map(|shard| shard.0.lock().unwrap().counts.len())
                .sum()
        };
        let admission = Admission::new(&Limits::default());
        for n in 0..1000 {
            drop(admission.admit(address(n), false).unwrap());
        }
        assert_eq!(kept(&admission), 0);
        let mut admission = Admission::new(&Limits {
            max_new_per_ip: 10,
            ..Limits::default()
        });
        for n in 0..20_000 {
            drop(admission.admit(address(n), false).unwrap());
        }
        assert_eq!(kept(&admission), 20_000, "for the second they were counted in");
        // A second on, the passes that the next arrivals bring drop them: a shard is swept when
        // it has grown to twice what the last pass left it.
        Arc::get_mut(&mut admission).unwrap().since -= Duration::from_secs(1);
        for n in 20_000..40_000 {
            drop(admission.admit(address(n), false).unwrap());
        }
        let left = kept(&admission);
        assert!(left <= 20_000 + SHARDS, "{left}");
    }

    /// A tunnel on a stream of a connection takes a place as its connection does: for the same
    /// address, or overall only behind a trusted proxy; and gives it back when it ends.
    #[test]
    fn a_tunnel_on_a_stream_takes_a_place_of_its_own() {
        let limits = Limits {
            max_connections: 3,
            max_per_ip: 2,
            ..Limits::default()
        };
        let admission = Admission::new(&limits);
        let stop = watch::channel(false).1;
        let a: IpAddr = "203.0.113.1".parse().unwrap();
        let place = Place::new(admission.admit(a, false).unwrap(), stop.clone(), Activity::new());
        let tunnel = place.tunnel(Version::HTTP_2).unwrap();
        assert!(
            admission.admit(a, false).is_none(),
            "the tunnel holds the address's second place"
        );
        assert_eq!(place.tunnel(Version::HTTP_2).err(), Some(Full::Address));
        assert_eq!(admission.open(), 2, "a place refused is not kept");
        drop(tunnel);
        let again = place.tunnel(Version::HTTP_2).unwrap();
        // Behind a trusted proxy: not counted for the address, as its connection is not.
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let through = Place::new(admission.admit(proxy, true).unwrap(), stop, Activity::new());
        assert_eq!(through.tunnel(Version::HTTP_2).err(), Some(Full::Server));
        drop(again);
        let _tunnel = through.tunnel(Version::HTTP_2).unwrap();
        assert_eq!(admission.open(), 3);
    }

    #[tokio::test]
    async fn request_bodies_over_the_limit_fail() {
        use http_body_util::BodyExt;
        // Content-Length over the limit: known at once, before anything is read.
        let body = LimitedBody::new(crate::body::full(vec![0u8; 101]), 100);
        assert!(body.announced());
        let error = body.collect().await.expect_err("fails when read");
        assert_eq!(body_fault(&*error), Some(http::StatusCode::PAYLOAD_TOO_LARGE));
        // Within it: passes whole.
        let body = LimitedBody::new(crate::body::full(vec![0u8; 100]), 100);
        assert!(!body.announced());
        assert_eq!(body.collect().await.unwrap().to_bytes().len(), 100);
        // No length announced: the frame that goes over fails.
        let frames = vec![
            Ok::<_, BoxError>(Frame::data(Bytes::from(vec![0u8; 60]))),
            Ok(Frame::data(Bytes::from(vec![0u8; 60]))),
        ];
        let stream = http_body_util::StreamBody::new(tokio_stream::iter(frames));
        let mut body = LimitedBody::new(crate::body::boxed(stream), 100);
        assert!(!body.announced(), "nothing announced");
        assert!(body.frame().await.unwrap().is_ok(), "60 bytes: within");
        let error = body.frame().await.unwrap().expect_err("120 bytes: over");
        assert_eq!(body_fault(&*error), Some(http::StatusCode::PAYLOAD_TOO_LARGE));
        // Wrapped the way hyper wraps a body's error (as the cause): still found; an unrelated error
        // is not.
        #[derive(Debug)]
        struct Wrapped(BoxError);
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("request failed")
            }
        }
        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&*self.0)
            }
        }
        assert_eq!(body_fault(&Wrapped(error)), Some(http::StatusCode::PAYLOAD_TOO_LARGE));
        assert_eq!(body_fault(&Wrapped("connection reset".into())), None);
    }

    #[test]
    fn idle_and_stalled_connections_fall_due() {
        let limits = Limits::default();
        let activity = Activity::new();
        let (when, due) = activity.next(&limits).unwrap();
        assert_eq!(due, Due::Close, "no first request yet");
        assert!(when <= activity.started + limits.read_header);
        let flight = activity.begin(Version::HTTP_2);
        assert_eq!(activity.next(&limits), None, "a request in progress");
        activity.write_waits();
        let (when, due) = activity.next(&limits).unwrap();
        assert_eq!(due, Due::Cut);
        assert!(when <= Instant::now() + limits.stall);
        activity.write_moved(0);
        drop(flight);
        let (when, due) = activity.next(&limits).unwrap();
        assert_eq!(due, Due::Close);
        assert!(when > Instant::now() + limits.idle - Duration::from_secs(1));
    }

    /// `write` and the least rate of `write_idle`, on HTTP/1.x: the socket's bytes are the one
    /// response's.
    #[test]
    fn an_http1_response_is_due_whole_and_at_its_least_rate() {
        let whole = Limits {
            write: Some(Duration::from_secs(5)),
            ..Limits::default()
        };
        let activity = Activity::new();
        let flight = activity.begin(Version::HTTP_11);
        let (when, due) = activity.next(&whole).unwrap();
        assert_eq!(due, Due::Cut);
        assert!(when <= Instant::now() + Duration::from_secs(5));
        assert!(when > Instant::now() + Duration::from_secs(4));
        // A write that waits is due at the idle time, or with the whole, whichever is sooner.
        activity.write_waits();
        let (when, _) = activity.next(&whole).unwrap();
        assert!(when <= Instant::now() + Duration::from_secs(5));
        let (when, _) = activity.next(&Limits::default()).unwrap();
        assert!(
            when > Instant::now() + Duration::from_secs(29),
            "without `write`: the idle time"
        );
        activity.write_moved(100);
        // Ended: the connection is idle, and nothing is cut.
        drop(flight);
        assert_eq!(activity.next(&whole).unwrap().1, Due::Close);
        // The streams of HTTP/2 are measured each in its task: not here.
        let activity = Activity::new();
        let _flight = activity.begin(Version::HTTP_2);
        assert_eq!(activity.next(&whole), None);

        // The least rate: 1000 bytes a second, and 10 s of standing still.
        let paced = Limits {
            write_idle: Some(Duration::from_secs(10)),
            write_rate: 1000,
            ..Limits::default()
        };
        let activity = Activity::new();
        let _flight = activity.begin(Version::HTTP_11);
        assert_eq!(activity.next(&paced), None, "nothing waits");
        // 2000 bytes gone, and the writes have waited 11 s for them: 12 s are allowed, so the
        // wait that begins now has one second, not ten.
        activity.write_moved(2000);
        activity.waited.store(11_000, Ordering::Relaxed);
        activity.write_waits();
        let (when, due) = activity.next(&paced).unwrap();
        assert_eq!(due, Due::Cut);
        assert!(when <= Instant::now() + Duration::from_secs(1));
        assert!(when > Instant::now() + Duration::from_millis(900));
        // Without the rate the same wait has the whole idle time.
        let unpaced = Limits { write_rate: 0, ..paced };
        assert!(activity.next(&unpaced).unwrap().0 > Instant::now() + Duration::from_secs(9));
        // The bytes that went and the waits are counted: the time a write stood is added when it
        // moves, and the next request starts from nothing.
        activity.waited.store(0, Ordering::Relaxed);
        activity.blocked.store(1, Ordering::Release);
        std::thread::sleep(Duration::from_millis(30));
        activity.write_moved(500);
        assert_eq!(activity.written.load(Ordering::Relaxed), 2500);
        assert!(activity.waited.load(Ordering::Relaxed) >= 30);
        assert_eq!(activity.blocked.load(Ordering::Acquire), 0);
        drop(activity.begin(Version::HTTP_11));
        assert_eq!(activity.written.load(Ordering::Relaxed), 0);
        assert_eq!(activity.waited.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn what_a_least_rate_allows_is_the_idle_time_and_the_bytes_at_that_rate() {
        let pace = Pace {
            idle: Duration::from_secs(10),
            rate: 500,
            whole: None,
        };
        assert_eq!(pace.allowed(0), Some(Duration::from_secs(10)));
        assert_eq!(pace.allowed(500), Some(Duration::from_secs(11)));
        assert_eq!(pace.allowed(1_000_000), Some(Duration::from_secs(2010)));
        assert!(pace.allowed(u64::MAX).unwrap() > Duration::from_secs(1 << 40));
        assert_eq!(Pace { rate: 0, ..pace }.allowed(1000), None);
        // The limits' own: `stall` unless the Caddyfile says otherwise for one of them.
        let limits = Limits::default();
        assert_eq!(
            limits.write_pace(),
            Pace {
                idle: limits.stall,
                rate: 0,
                whole: None
            }
        );
        assert_eq!(limits.body_pace(), limits.write_pace());
        let set = Limits {
            read_body_idle: Some(Duration::from_secs(5)),
            read_body_rate: 500,
            read_body: Some(Duration::from_secs(60)),
            ..limits
        };
        assert_eq!(
            set.body_pace(),
            Pace {
                idle: Duration::from_secs(5),
                rate: 500,
                whole: Some(Duration::from_secs(60))
            }
        );
        assert_eq!(set.write_pace(), limits.write_pace());
    }

    #[test]
    fn between_requests_http1_heads_are_due_within_read_header() {
        let limits = Limits {
            read_header: Duration::from_secs(30),
            idle: Duration::from_secs(300),
            ..Limits::default()
        };
        // HTTP/1.1: the next head within `read_header` of the last response (hyper's semantics).
        let activity = Activity::new();
        drop(activity.begin(Version::HTTP_11));
        let (when, due) = activity.next(&limits).unwrap();
        assert_eq!(due, Due::Close);
        assert!(when <= Instant::now() + limits.read_header);
        // HTTP/2 frames its heads: `idle`.
        let activity = Activity::new();
        drop(activity.begin(Version::HTTP_2));
        let (when, _) = activity.next(&limits).unwrap();
        assert!(when > Instant::now() + limits.idle - Duration::from_secs(1));
        // The shorter of the two when `idle` is the shorter.
        let short = Limits {
            idle: Duration::from_secs(5),
            ..limits
        };
        let activity = Activity::new();
        drop(activity.begin(Version::HTTP_11));
        let (when, _) = activity.next(&short).unwrap();
        assert!(when <= Instant::now() + short.idle);
    }

    #[tokio::test]
    async fn a_stalled_request_body_fails_with_one_timer() {
        use http_body_util::BodyExt;
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
        tx.send(Ok(Frame::data(Bytes::from_static(b"first")))).await.unwrap();
        let stream = http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
        let pace = Pace {
            idle: Duration::from_millis(200),
            rate: 0,
            whole: None,
        };
        let mut body = crate::body::boxed(StalledBody::new(crate::body::boxed(stream), pace));
        assert!(body.frame().await.unwrap().is_ok());
        // Moving within the limit: the timer is set again, not run out.
        tokio::time::sleep(Duration::from_millis(120)).await;
        tx.send(Ok(Frame::data(Bytes::from_static(b"second")))).await.unwrap();
        assert!(body.frame().await.unwrap().is_ok());
        // Then nothing: the body ends with the stall error.
        let started = Instant::now();
        let error = body.frame().await.unwrap().expect_err("stalled");
        assert_eq!(body_fault(&*error), Some(http::StatusCode::REQUEST_TIMEOUT));
        assert!(started.elapsed() >= Duration::from_millis(150));
        drop(tx);
    }

    /// A request body that trickles: each frame comes within the idle time, and with a least
    /// rate the waits for them are counted together.
    #[tokio::test(start_paused = true)]
    async fn a_request_body_slower_than_its_least_rate_fails() {
        use http_body_util::BodyExt;
        let trickle = |pace: Pace| {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
            let stream = http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
            let body = crate::body::boxed(StalledBody::new(crate::body::boxed(stream), pace));
            // Ten bytes every two seconds: five bytes a second.
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if tx
                        .send(Ok(Frame::data(Bytes::from_static(b"0123456789"))))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            body
        };
        let idle = Duration::from_secs(5);
        // No least rate: it goes on for as long as it likes.
        let mut body = trickle(Pace {
            idle,
            rate: 0,
            whole: None,
        });
        for _ in 0..100 {
            assert!(body.frame().await.unwrap().is_ok());
        }
        // Four bytes a second: it keeps up.
        let mut body = trickle(Pace {
            idle,
            rate: 4,
            whole: None,
        });
        for _ in 0..100 {
            assert!(body.frame().await.unwrap().is_ok());
        }
        // Seven: each two seconds bring ten bytes, 1.43 s' worth, and the five seconds of the idle
        // time are spent in the wait for the seventh frame.
        let mut body = trickle(Pace {
            idle,
            rate: 7,
            whole: None,
        });
        let started = tokio::time::Instant::now();
        let mut frames = 0;
        let error = loop {
            match body.frame().await.unwrap() {
                Ok(_) => frames += 1,
                Err(error) => break error,
            }
        };
        assert_eq!(body_fault(&*error), Some(http::StatusCode::REQUEST_TIMEOUT));
        assert_eq!(frames, 6);
        let after = started.elapsed();
        assert!(
            after > Duration::from_secs(13) && after < Duration::from_secs(14),
            "{after:?}"
        );
    }

    /// `read_body`: the body whole within that of its request's head, however it moves.
    #[tokio::test(start_paused = true)]
    async fn a_request_body_not_whole_in_its_time_fails() {
        use http_body_util::BodyExt;
        let pace = Pace {
            idle: Duration::from_secs(5),
            rate: 0,
            whole: Some(Duration::from_secs(7)),
        };
        let send = |tx: tokio::sync::mpsc::Sender<Result<Frame<Bytes>, BoxError>>, count: usize| async move {
            for _ in 0..count {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if tx
                    .send(Ok(Frame::data(Bytes::from_static(b"0123456789"))))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        };
        // Moving all the time, and too long: ended at seven seconds, in the wait for the frame of
        // the eighth.
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let stream = http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
        let mut body = crate::body::boxed(StalledBody::new(crate::body::boxed(stream), pace));
        tokio::spawn(send(tx, 100));
        let started = tokio::time::Instant::now();
        let mut frames = 0;
        let error = loop {
            match body.frame().await.unwrap() {
                Ok(_) => frames += 1,
                Err(error) => break error,
            }
        };
        assert_eq!(body_fault(&*error), Some(http::StatusCode::REQUEST_TIMEOUT));
        assert_eq!(frames, 3);
        assert_eq!(started.elapsed(), Duration::from_secs(7));
        // Whole within it: passes.
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let stream = http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
        let body = crate::body::boxed(StalledBody::new(crate::body::boxed(stream), pace));
        tokio::spawn(send(tx, 3));
        assert_eq!(body.collect().await.unwrap().to_bytes().len(), 30);
        // A handler that comes to read it late finds what is there, and the end with it: only a
        // body with more to come is past its time.
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
        let stream = http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
        let mut body = crate::body::boxed(StalledBody::new(crate::body::boxed(stream), pace));
        tx.send(Ok(Frame::data(Bytes::from_static(b"all")))).await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(
            body.frame().await.unwrap().is_err(),
            "more may come: the channel is open"
        );
    }

    /// The task of an HTTP/2 stream under `write` and under the least rate.
    #[tokio::test(start_paused = true)]
    async fn a_stream_s_task_is_dropped_when_its_response_is_late_or_too_slow() {
        // `write`: a task that waits for its response (an upstream that does not answer) is
        // dropped when the whole time has passed.
        let pace = Pace {
            idle: Duration::from_secs(30),
            rate: 0,
            whole: Some(Duration::from_secs(3)),
        };
        let started = tokio::time::Instant::now();
        let mut unsent = Unsent::new(&pace);
        let mut first = true;
        let handler = std::future::poll_fn(|_| {
            if std::mem::take(&mut first) {
                handled_on_stream();
            }
            Poll::<()>::Pending
        });
        let mut task = std::pin::pin!(handler);
        std::future::poll_fn(|cx| unsent.poll(task.as_mut(), &pace, cx)).await;
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        // A task in which no request's handler ran (hyper's, for a tunnel's writes) has no such
        // time, whatever ran on the thread before it.
        handled_on_stream();
        let mut unsent = Unsent::new(&pace);
        let mut task = std::pin::pin!(tokio::time::sleep(Duration::from_secs(600)));
        let started = tokio::time::Instant::now();
        std::future::poll_fn(|cx| unsent.poll(task.as_mut(), &pace, cx)).await;
        assert_eq!(started.elapsed(), Duration::from_secs(600));

        // The least rate. A task that gives a frame of 100 bytes whenever it runs, and whose
        // client takes one every four seconds: 25 bytes a second.
        let slow = |rate: u64| async move {
            let pace = Pace {
                idle: Duration::from_secs(10),
                rate,
                whole: None,
            };
            let taken = Arc::new(Taken::new());
            let noted = taken.clone();
            let mut first = true;
            let mut sleep = Box::pin(tokio::time::sleep(Duration::from_secs(4)));
            let mut frames = 0u32;
            let task = std::future::poll_fn(|cx| {
                if first {
                    first = false;
                    NOTED.set(Some(noted.clone()));
                    LAST_POLL.set(BodyPoll::Gave);
                    let _ = sleep.as_mut().poll(cx);
                    return Poll::<()>::Pending;
                }
                // The frame in hand goes out when the client takes it; the next is given at once.
                if sleep.as_mut().poll(cx).is_ready() {
                    noted.now(100);
                    frames += 1;
                    if frames == 50 {
                        return Poll::Ready(());
                    }
                    sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_secs(4));
                    let _ = sleep.as_mut().poll(cx);
                    LAST_POLL.set(BodyPoll::Gave);
                }
                Poll::Pending
            });
            let mut task = std::pin::pin!(task);
            let mut unsent = Unsent::new(&pace);
            let started = tokio::time::Instant::now();
            std::future::poll_fn(|cx| unsent.poll(task.as_mut(), &pace, cx)).await;
            (taken.bytes(), started.elapsed())
        };
        // No least rate, and one it keeps up with: the response goes out whole.
        assert_eq!(slow(0).await, (5000, Duration::from_secs(200)));
        assert_eq!(slow(20).await, (5000, Duration::from_secs(200)));
        // 45 bytes a second: every four seconds bring 2.2 s' worth, and the ten seconds of the
        // idle time are spent in the wait for the fifth frame to go.
        let (bytes, after) = slow(45).await;
        assert_eq!(bytes, 400);
        assert!(
            after > Duration::from_secs(18) && after < Duration::from_secs(19),
            "{after:?}"
        );
    }
}
