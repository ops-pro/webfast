//! `reverse_proxy` to upstreams: in plain HTTP/1.1 by a pooled client, and over TLS, HTTP/2 and
//! HTTP/3 by connections of the proxy's own (src/upstream_link.rs, src/upstream_tls.rs); bodies
//! streamed both ways (SSE reaches the client event by event). As in Caddy: the client's Host is passed through, X-Forwarded-For /
//! -Proto / -Host are set (kept and extended only for trusted proxies), hop-by-hop headers are
//! dropped, a failed connection answers 502 and a response-header timeout 504. Upstream response
//! headers are added to those an earlier (not deferred) `header` set, as Caddy does.
//!
//! Unlike Caddy: the other headers that name a client — `X-Real-IP`, `CF-Connecting-IP`,
//! `CF-IPCountry`, `Forwarded`, … (`CLIENT_IDENTITY_HEADERS`) — are dropped unless the peer is a
//! trusted proxy, so an upstream that reads them cannot be fed a made-up address or country; a
//! request body the client stops sending (src/guard.rs `StalledBody`) answers 408, one over its
//! `request_body` limit 413 (at once when its length says so: the upstream is not called); and
//! `response_header_timeout` has a default (src/config.rs).
//!
//! WebSocket (any `Connection: upgrade` over HTTP/1.1, and WebSocket over HTTP/2, which
//! src/server.rs turns into that handshake): the handshake goes to the upstream on a connection of
//! its own — tried on another upstream when the connection fails, as any request without a body —
//! and when it answers 101 the client's and the upstream's connections are joined into a tunnel
//! (src/tunnel.rs) that copies bytes both ways until either side closes, the server stops,
//! `stream_timeout` runs out, or the configuration is reloaded with `stream_close_delay` set. The
//! tunnel keeps the client connection's place (src/guard.rs `Place`), so it counts against the
//! connection limits.
//!
//! Request checks bound to an upstream (`upstreams` in src/jwt and src/apifw) run here, on the
//! request as it goes to that upstream, before anything is sent.

use crate::accesslog::TunnelLog;
use crate::body::{Body, boxed};
use crate::extensions::{Held, PROXY, ProxyObserver, Sent, UpstreamCheck, UpstreamHeld};
use crate::guard::{Full, Place, Reloads, body_fault};
use crate::handler::{Ctx, HeaderOp, RenderedOp, apply_ops};
use crate::placeholder::Template;
use crate::tunnel::{Counted, End};
use crate::upstream_link::{Failed, Incoming, Links, Outgoing, Via, chain};
use crate::upstream_tls::UpstreamTls;
use crate::upstreams::{Loaded, NoServer, Picked, Server, Sparse, Upstreams};
use http::header::{CONNECTION, HOST, SET_COOKIE, UPGRADE};
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri};
use hyper::upgrade::OnUpgrade;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type HttpClient = Client<HttpConnector, Body>;

/// The pooled client of a `reverse_proxy`, for its upstreams in plain HTTP/1.1.
pub fn client(dial_timeout: Duration, keepalive: Option<Duration>) -> HttpClient {
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(dial_timeout));
    connector.set_nodelay(true);
    // As the proxy's own connections (src/upstream_link.rs): an upstream that vanished is found
    // by the probes, during a response and between two.
    crate::sockets::keep_alive_of(&mut connector);
    let mut builder = Client::builder(TokioExecutor::new());
    // With a timer the pool closes a connection when it has waited `keepalive`; without one, only
    // when the next request to its upstream finds it.
    builder.pool_timer(hyper_util::rt::TokioTimer::new());
    // Host is always in the headers sent (`ReverseProxy::upstream_headers`, and the cache's
    // requests reuse those): the client need not look for it and make one.
    builder.set_host(false);
    builder.pool_idle_timeout(keepalive.unwrap_or(Duration::from_secs(120)));
    if keepalive.is_none() {
        builder.pool_max_idle_per_host(0);
    }
    builder.build(connector)
}

pub struct ReverseProxy {
    /// The upstreams as named (the request checks are bound to them); `servers` is what is sent
    /// to (src/upstreams.rs).
    pub upstreams: Vec<Authority>,
    pub servers: Upstreams,
    /// `lb_retries`, `lb_try_duration`, `lb_try_interval`: a request that reached no upstream
    /// (the connection failed) and has no body to send again is tried again while both allow
    /// (one that is 0 does not bound; both 0: no retry), `lb_try_interval` apart.
    pub retries: u32,
    pub try_duration: Duration,
    pub try_interval: Duration,
    pub header_up: Vec<HeaderOp>,
    pub header_down: Vec<HeaderOp>,
    pub response_header_timeout: Option<Duration>,
    /// `read_timeout`: a response's body ends when the upstream sends nothing of it for this
    /// long; `None`: it is waited for as long as the client waits.
    pub read_timeout: Option<Duration>,
    /// For the connections of WebSocket handshakes (the pooled client has its own).
    pub dial_timeout: Duration,
    /// `stream_timeout`: a tunnel is closed this long after it opened; `None`: never.
    pub stream_timeout: Option<Duration>,
    /// `stream_close_delay`: after a reload, the tunnels opened under the configuration it
    /// replaced are closed, each at a moment of its own within this long (zero: at once); `None`:
    /// a reload leaves them open.
    pub stream_close_delay: Option<Duration>,
    /// TLS to the upstreams (`https://` upstreams, `transport http { tls… }`); `None`: plain
    /// HTTP.
    pub tls: Option<Arc<UpstreamTls>>,
    /// `tls_server_name` with a placeholder: the name each request's handshake asks for and
    /// verifies, filled in from the request (a fixed name is in `tls`).
    pub tls_server_name: Option<Template>,
    /// The proxy's own connections, for everything but plain HTTP/1.1 (TLS, `versions`); `None`:
    /// `client` is all it needs.
    pub links: Option<Arc<Links>>,
    pub client: HttpClient,
    /// The active health checks (`health_*`, src/health.rs); `None`: no server is asked on the
    /// proxy's own.
    pub health: Option<crate::upstreams::Active>,
    /// The lines about requests that found no server to go to: one a second at most, however
    /// many such requests come while the upstreams are down.
    pub unsent: Sparse,
}

/// Whether a (lowercase) field name is hop-by-hop (Caddy's list): never forwarded in either
/// direction. A match on the text: a length check and a compare, no name parsed or hashed.
fn is_hop(name: &str) -> bool {
    matches!(
        name,
        "alt-svc"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            // HTTP/2's own for its upgrade from HTTP/1.1 (RFC 7540, 3.2.1), which no client may
            // carry through a proxy (`upgrade_of`): never forwarded, listed in Connection or not.
            | "http2-settings"
    )
}

/// The names a Connection field lists, as written: such a field is this hop's too (RFC 9110
/// §7.6.1), and goes with the hop-by-hop ones.
fn listed(connection: &HeaderValue) -> impl Iterator<Item = &str> {
    connection
        .to_str()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

/// Takes the fields that `connection` lists off `headers`: one look into the map for each name
/// listed (the map finds a name whatever its case, and has none for a token that is no name).
/// Not a look through the list for every field: the client writes the list, and one of
/// thousands of names cost a request with many fields a millisecond and more of the thread.
fn remove_listed<'c>(headers: &mut HeaderMap, connection: impl IntoIterator<Item = &'c HeaderValue>) {
    for value in connection {
        for name in listed(value) {
            headers.remove(name);
        }
    }
}

/// Headers that name the client or where it comes from, which proxies and CDNs set and upstreams
/// trust; from a peer that is not a trusted proxy they are the client's own invention.
/// (X-Forwarded-For / -Proto / -Host are handled in `forwarded_headers`.)
pub const CLIENT_IDENTITY_HEADERS: &[&str] = &[
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "cf-ipcountry",
    "cf-ray",
    "cf-visitor",
    "fastly-client-ip",
    "forwarded",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-forwarded-port",
    "x-original-forwarded-for",
    "x-real-ip",
];

/// The headers the proxy writes itself (`forwarded_headers`).
const FORWARDED_HEADERS: &[&str] = &["x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"];

/// Whether a (lowercase) request field is not copied to the upstream: hop-by-hop, one the proxy
/// writes itself (`FORWARDED_HEADERS`), a client-identity header from a peer that is no trusted
/// proxy, or a look-alike of one of those from anyone (no proxy writes `X_Real_IP`). What the
/// Connection field lists goes after the copy (`remove_listed`).
fn is_withheld(name: &str, trusted: bool) -> bool {
    if is_hop(name) || FORWARDED_HEADERS.contains(&name) {
        return true;
    }
    if !trusted && CLIENT_IDENTITY_HEADERS.contains(&name) {
        return true;
    }
    name.bytes().any(|c| c == b'_' || c == b'.')
        && CLIENT_IDENTITY_HEADERS
            .iter()
            .chain(FORWARDED_HEADERS)
            .any(|real| same_cgi_name(name, real))
}

/// The request's fields as they go to the upstream, without those `is_withheld` names and those
/// its Connection field lists: one pass over the fields, with no probe for each name that could
/// be there, and one look for each name listed (a request rarely lists one that is not
/// hop-by-hop anyway). The map has room for `spare` more fields (X-Forwarded-*, Host,
/// `header_up`) without growing; hyper reuses the sent map for the response's headers, so spare
/// room serves there too.
fn forwardable_headers(ctx: &Ctx, spare: usize) -> HeaderMap {
    let from = &ctx.req.headers;
    let trusted = ctx.conn.trusted;
    let mut headers = HeaderMap::with_capacity(from.len() + spare);
    // `iter` gives a multi-valued field one value at a time: `append` keeps them all.
    for (name, value) in from.iter() {
        if !is_withheld(name.as_str(), trusted) {
            headers.append(name.clone(), value.clone());
        }
    }
    remove_listed(&mut headers, from.get_all(CONNECTION));
    headers
}

// Inserted by a name of its own: one given as text is copied into a new name on every insert.
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Whether CGI, PHP, WSGI and Rack read the two (lowercase) field names as one variable: they turn
/// `-` into `_`, so `X_User`, `X.User` and `X-User` are all `HTTP_X_USER` there.
fn same_cgi_name(a: &str, b: &str) -> bool {
    let fold = |c: u8| if c == b'_' || c == b'.' { b'-' } else { c };
    a.len() == b.len() && a.bytes().zip(b.bytes()).all(|(x, y)| fold(x) == fold(y))
}

/// Takes off the fields spelled as one of `names` with `_` or `.` for a `-` (the names themselves
/// stay): an upstream that reads headers as CGI variables would take such a field for the real one,
/// one the server sets or only a trusted proxy may (Caddy drops every field with `_` or `.`).
/// The proxy's own look-alikes go in `is_withheld`; this is for the JWT claim headers and for the
/// headers a module sets (the request filter's `header` actions).
pub fn remove_lookalikes<S: AsRef<str>>(headers: &mut HeaderMap, names: &[S]) {
    let lookalikes: Vec<HeaderName> = headers
        .keys()
        .filter(|field| {
            let field = field.as_str();
            field.bytes().any(|c| c == b'_' || c == b'.')
                && names
                    .iter()
                    .any(|name| name.as_ref() != field && same_cgi_name(field, name.as_ref()))
        })
        .cloned()
        .collect();
    for field in lookalikes {
        headers.remove(field);
    }
}

/// Whether a token of a Connection field is one the server reads itself or drops as hop-by-hop
/// anyway (`is_hop`, in any case of letters), or `close`.
fn is_hop_token(token: &str) -> bool {
    const TOKENS: [&str; 12] = [
        "close",
        "keep-alive",
        "upgrade",
        "te",
        "http2-settings",
        "connection",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "trailer",
        "transfer-encoding",
        "alt-svc",
    ];
    TOKENS.iter().any(|known| token.eq_ignore_ascii_case(known))
}

/// A request's Connection field as it comes in. The other fields it names are the client's
/// connection's own (RFC 9110, 7.6.1) and go here, before any route, check or module reads the
/// request; the field is left with the hop-by-hop names alone. Done at the proxy instead, as a
/// field's name was all there was to go by, a client that named a field a check sets after it
/// (a token's claim, `request_header`, the filter's) had that one dropped on its way to the
/// upstream ("hop-by-hop header abuse"). Host and Content-Length are never taken: the server
/// has routed and framed the request by them, and a client does not undo that by a name.
pub(crate) fn settle_connection(headers: &mut HeaderMap) {
    // Nearly every request: no such field, or `keep-alive`, `close`, `upgrade`.
    if headers.get_all(CONNECTION).iter().flat_map(listed).all(is_hop_token) {
        return;
    }
    let values: Vec<HeaderValue> = headers.get_all(CONNECTION).iter().cloned().collect();
    let mut kept = String::new();
    for token in values.iter().flat_map(listed) {
        if is_hop_token(token) {
            if !kept.is_empty() {
                kept.push_str(", ");
            }
            kept.push_str(token);
        } else if !token.eq_ignore_ascii_case("host") && !token.eq_ignore_ascii_case("content-length") {
            headers.remove(token);
        }
    }
    match HeaderValue::from_str(&kept) {
        Ok(value) if !kept.is_empty() => {
            headers.insert(CONNECTION, value);
        }
        _ => {
            headers.remove(CONNECTION);
        }
    }
}

/// Takes the hop-by-hop fields and those the Connection field lists off a response. One pass over
/// the names present (a response has 5–10, with none or two of them: `Connection: keep-alive` and
/// its `Keep-Alive`) instead of a probe for each name that could be there, the names found kept
/// on the stack; then one look for each name the Connection field lists.
pub(crate) fn remove_hop_headers(headers: &mut HeaderMap) {
    // There are ten hop-by-hop names (`is_hop`), and a map has each name once.
    const HOPS: usize = 10;
    let mut found: [Option<HeaderName>; HOPS] = [const { None }; HOPS];
    let mut n = 0;
    for name in headers.keys() {
        if n < HOPS && is_hop(name.as_str()) {
            found[n] = Some(name.clone());
            n += 1;
        }
    }
    // The Connection field is read once it is out of the map: the first is taken out of it, and
    // others, when there are any (there is nearly always one), are handles to the same bytes.
    let mut connection = headers.get_all(CONNECTION).iter();
    let more: Vec<HeaderValue> = match connection.next() {
        Some(_) => connection.cloned().collect(),
        None => Vec::new(),
    };
    let first = headers.remove(CONNECTION);
    for name in found.iter_mut().take(n) {
        if let Some(name) = name.take() {
            headers.remove(name);
        }
    }
    remove_listed(headers, first.iter().chain(&more));
}

/// The protocol a request asks to switch to (`Connection: upgrade` and an `Upgrade` field), e.g.
/// `websocket`. Never `h2c`: an upstream that took that upgrade would leave the client speaking
/// HTTP/2 to it through the tunnel, every request after the first past the routes, the checks
/// and the log ("h2c smuggling"). HTTP/2 to an upstream is the proxy's own to speak
/// (`transport http { versions }`); such a request goes on as an ordinary one, its Upgrade
/// dropped as hop-by-hop.
fn upgrade_of(headers: &HeaderMap) -> Option<HeaderValue> {
    let upgrades = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(listed)
        .any(|name| name.eq_ignore_ascii_case("upgrade"));
    if !upgrades {
        return None;
    }
    let h2c = headers
        .get_all(UPGRADE)
        .iter()
        .flat_map(listed)
        .any(|protocol| protocol.eq_ignore_ascii_case("h2c"));
    if h2c { None } else { headers.get(UPGRADE).cloned() }
}

fn is_websocket(protocol: &HeaderValue) -> bool {
    protocol.as_bytes().eq_ignore_ascii_case(b"websocket")
}

/// Why a handshake got no answer from an upstream.
enum Unanswered {
    /// No connection: nothing was sent, another upstream may be tried.
    Connect(String),
    /// The connection failed after the handshake went out.
    Exchange(String),
    /// `response_header_timeout` ran out.
    Late,
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unanswered::Connect(error) | Unanswered::Exchange(error) => f.write_str(error),
            Unanswered::Late => f.write_str("no answer in time"),
        }
    }
}

/// Sends a handshake to `address` on a connection of its own (not the pool's: it is handed over
/// to the tunnel when the upstream switches protocols) and waits for the answer's head. `tls`:
/// the proxy's TLS and the host the upstream is written with, when it is spoken to over TLS —
/// the tunnel then runs inside it (`wss` to the upstream).
async fn shake(
    dial_timeout: Duration,
    address: std::net::SocketAddr,
    tls: Option<(&UpstreamTls, &str)>,
    request: Request<Body>,
) -> Result<Response<hyper::body::Incoming>, Unanswered> {
    let tcp = match tokio::time::timeout(dial_timeout, tokio::net::TcpStream::connect(address)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(error)) => return Err(Unanswered::Connect(error.to_string())),
        Err(_) => return Err(Unanswered::Connect("connection timed out".to_string())),
    };
    let _ = tcp.set_nodelay(true);
    // A tunnel may be quiet for hours: an upstream that vanished is found by the probes.
    crate::sockets::keep_alive(&tcp);
    // Either way the connection is driven by a task of its own, which hands it over when the
    // upstream switches protocols.
    let mut sender = match tls {
        None => {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|error| Unanswered::Exchange(error.to_string()))?;
            tokio::spawn(connection.with_upgrades());
            sender
        }
        // A handshake that fails sent nothing of the request: another upstream may take it.
        Some((tls, host)) => {
            let name = tls
                .name_for(host)
                .map_err(|error| Unanswered::Connect(error.to_string()))?;
            // HTTP/1.1 alone is offered, whatever the proxy's `versions`: the switch is its.
            let stream = tls
                .handshake(name, tcp, false)
                .await
                .map_err(|error| Unanswered::Connect(format!("TLS: {error}")))?;
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|error| Unanswered::Exchange(error.to_string()))?;
            tokio::spawn(connection.with_upgrades());
            sender
        }
    };
    sender
        .send_request(request)
        .await
        .map_err(|error| Unanswered::Exchange(error.to_string()))
}

impl ReverseProxy {
    pub async fn serve(self: &Arc<Self>, mut ctx: Ctx) -> Response<Body> {
        // Preparing ready answers (src/memo.rs): never kept from a proxy, so no upstream is called.
        if ctx.req.extensions.get::<crate::memo::Preparing>().is_some() {
            return ctx.status(StatusCode::BAD_GATEWAY);
        }
        // `request_body`: a body whose length is over the limit is not sent anywhere.
        if ctx.body_too_large {
            return ctx.status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        // The checks bound to these upstreams (src/extensions.rs), on the request as it goes there,
        // and what they keep for the response's life (the client's slot at the upstreams).
        let held = match ctx.upstream_hooks.take() {
            Some(hooks) => {
                let body = ctx.body.take().unwrap_or_else(crate::body::empty);
                let client = crate::extensions::Client {
                    ip: ctx.client_ip,
                    conn: &ctx.conn,
                    at: crate::extensions::At::Upstream,
                };
                match hooks.check(&mut ctx.req, body, client, &self.upstreams).await {
                    Ok((body, held)) => {
                        ctx.body = Some(body);
                        held
                    }
                    Err(response) => return refusal(&mut ctx, response),
                }
            }
            None => UpstreamHeld::nothing(),
        };
        // What the observers take from the request before the upstream is called (a cache miss).
        let mut pending = PROXY.begin(&mut ctx);
        // A WebSocket handshake on a connection or a stream that can be handed over; anything else
        // goes on as an ordinary request, its Upgrade dropped as hop-by-hop.
        if let Some(protocol) = upgrade_of(&ctx.req.headers)
            && let Some(client) = ClientSide::of(&mut ctx.req.extensions)
        {
            return self.tunnel(ctx, protocol, client, held).await;
        }
        // The headers go with the request, not copied; a retry (after a failed connection) makes
        // them again. Kept only for an observer that looks at them (a cache miss).
        // (Over TLS they name the upstream as their Host, and are made once it is chosen.)
        let mut headers = self.tls.is_none().then(|| self.upstream_headers(&ctx, None));
        let keep = PROXY.wants_sent(&pending);
        let mut kept: Option<HeaderMap> = None;
        // `header_down` with placeholders is filled in now, from the request; one without is
        // applied as it is after the response. An observer that keeps what was sent (a cache
        // miss) gets it filled in either way, to apply to the upstream's later answers.
        let rendered_down: Vec<RenderedOp> = if keep {
            self.header_down.iter().map(|op| op.render(&ctx)).collect()
        } else {
            self.render_down(&ctx)
        };
        let path_and_query = ctx.req.uri.path_and_query().cloned();
        let server_name = self.server_name(&ctx);
        let method = ctx.req.method.clone();
        let mut body = ctx.body.take();
        // Without a body the request can be retried on another upstream (lb_try_duration).
        let replayable = body.as_ref().is_none_or(http_body::Body::is_end_stream);
        // The clock is read only for what reads it: `lb_try_duration` bounds the retries from
        // here, `unhealthy_latency` times each attempt.
        let started = (!self.try_duration.is_zero()).then(Instant::now);
        // The servers as they are now, kept for the request; `tried`: those it tried, by bit.
        let loaded = self.servers.load();
        let passive = self.servers.passive();
        let timed = passive.is_some_and(|p| p.unhealthy_latency.is_some());
        let mut tried: u64 = 0;
        let mut attempt: u32 = 0;
        // What the attempt before failed with: the answer when no server is left for another.
        let mut failed_with: Option<StatusCode> = None;
        let outcome = loop {
            let picked = match self.pick(&loaded, &ctx, &mut tried) {
                Ok(picked) => picked,
                Err(none) => {
                    attempt = attempt.saturating_add(1);
                    match self.wait(none, attempt, started).await {
                        Ok(()) => continue,
                        Err(status) => break Err(failed_with.unwrap_or(status)),
                    }
                }
            };
            let (server, lease, set_cookie) = (picked.server, picked.lease, picked.set_cookie);
            let request_body = if replayable {
                crate::body::empty()
            } else {
                body.take().unwrap_or_else(crate::body::empty)
            };
            let sending = headers
                .take()
                .unwrap_or_else(|| self.upstream_headers(&ctx, self.host_of(server)));
            if keep && kept.is_none() {
                kept = Some(sending.clone());
            }
            let out = Outgoing {
                method: method.clone(),
                path_and_query: path_and_query.clone(),
                headers: sending,
                body: request_body,
            };
            let sent_at = timed.then(Instant::now);
            let sent = self.send(server, out, server_name.as_deref());
            // A failure: did the connection fail, did the response head run out of time, and was
            // the client's body at fault (stalled, or over its limit while it was being sent).
            let failed = |f: Failed| (f.connect, false, f.fault, f.error);
            let result = match self.response_header_timeout {
                Some(limit) => match tokio::time::timeout(limit, sent).await {
                    Ok(r) => r.map_err(failed),
                    Err(_) => Err((false, true, None, String::new())),
                },
                None => sent.await.map_err(failed),
            };
            match result {
                Ok(response) => {
                    if let Some(passive) = passive {
                        let took = sent_at.map_or(Duration::ZERO, |at| at.elapsed());
                        if passive.faults(response.status().as_u16(), took) {
                            server.failed(passive);
                        } else {
                            server.succeeded(picked.trial);
                        }
                    }
                    break Ok((response, lease, set_cookie.then_some(server)));
                }
                Err((connect, timed_out, fault, error)) => {
                    // The client's body was at fault (it stopped, or went over its `request_body`
                    // limit while it was being sent): the client's failure, not the upstream's.
                    if let Some(status) = fault {
                        tracing::debug!(upstream = %server.name, %status, "the request body failed");
                        break Err(status);
                    }
                    if let Some(not_logged) = server.log.due() {
                        tracing::warn!(upstream = %server.name, address = %server.addr, connect, timed_out, %error, not_logged, "upstream request failed");
                    }
                    if let Some(passive) = passive
                        && passive.counts(connect && server_name.is_none())
                    {
                        server.failed(passive);
                    }
                    if timed_out {
                        break Err(StatusCode::GATEWAY_TIMEOUT);
                    }
                    attempt = attempt.saturating_add(1);
                    if !(connect && replayable && self.may_retry(attempt, started)) {
                        break Err(StatusCode::BAD_GATEWAY);
                    }
                    failed_with = Some(StatusCode::BAD_GATEWAY);
                    tokio::time::sleep(self.try_interval).await;
                }
            }
        };
        match outcome {
            Ok((response, lease, chosen)) => {
                let (mut parts, incoming) = response.into_parts();
                remove_hop_headers(&mut parts.headers);
                self.apply_down(&rendered_down, &mut parts.headers);
                // `lb_policy cookie`: the response that chose a server names it to the client.
                if let Some(server) = chosen
                    && let Some(cookie) = self.servers.cookie_for(server, ctx.conn.tls)
                {
                    parts.headers.append(SET_COOKIE, cookie);
                }
                if parts.status.is_server_error()
                    && let Some(stale) = PROXY.fallback(&mut pending, &mut ctx, parts.status)
                {
                    return stale;
                }
                // What is held wraps the upstream's body before it is boxed: one box, one
                // indirection per frame, whether or not anything is held. An observer may look at
                // the response first and answer in its place (the request filter's response phase).
                let body = match PROXY
                    .inspect(&mut pending, &mut ctx, &mut parts, holding(incoming, (held, lease)))
                    .await
                {
                    Ok(body) => body,
                    Err(response) => return refusal(&mut ctx, response),
                };
                let none = HeaderMap::new();
                let sent = Sent {
                    proxy: self,
                    path_and_query: path_and_query.as_ref().map_or("/", |pq| pq.as_str()),
                    headers: kept.as_ref().unwrap_or(&none),
                    header_down: &rendered_down,
                    server_name: server_name.as_deref(),
                };
                let body = PROXY.observe(pending, sent, &mut parts, body);
                ctx.respond_appending(Response::from_parts(parts, body))
            }
            Err(status) => {
                if let Some(stale) = PROXY.fallback(&mut pending, &mut ctx, status) {
                    return stale;
                }
                ctx.fail(status, None)
            }
        }
    }

    /// The server for a request's next attempt: one it has not tried (`tried`: those it has, by
    /// bit), or, with every server that is up tried, from the start again, as Caddy retries.
    /// `Err`: there is none to send to now (`wait`).
    fn pick<'l>(&self, loaded: &'l Loaded<'_>, ctx: &Ctx, tried: &mut u64) -> Result<Picked<'l>, NoServer> {
        let picked = match loaded.pick(ctx, *tried) {
            Err(NoServer::AllTried) => {
                *tried = 0;
                loaded.pick(ctx, 0)?
            }
            picked => picked?,
        };
        *tried |= 1 << picked.index;
        Ok(picked)
    }

    /// No server to send a request to, at its attempt `attempt` since `started`. `Ok`: it has
    /// waited `lb_try_interval` and may look again — while `lb_retries` and `lb_try_duration`
    /// allow, as Caddy does it, so that a request which comes while the upstream restarts waits
    /// for it as long as the configuration says, its body not yet read. `Err`: what to answer:
    /// at once, when neither is set.
    async fn wait(&self, none: NoServer, attempt: u32, started: Option<Instant>) -> Result<(), StatusCode> {
        match none {
            // The name has not resolved (yet): what a failed connection answers. Not waited for:
            // a request keeps the servers it began with.
            NoServer::NoAddress => {
                if let Some(not_logged) = self.unsent.due() {
                    tracing::warn!(upstreams = ?self.upstreams, not_logged, "no upstream address: the name does not resolve");
                }
                Err(StatusCode::BAD_GATEWAY)
            }
            NoServer::AllDown | NoServer::AllTried => {
                if self.may_retry(attempt, started) {
                    // The marks are kept in milliseconds: nothing changes sooner than one.
                    tokio::time::sleep(self.try_interval.max(Duration::from_millis(1))).await;
                    return Ok(());
                }
                if let Some(not_logged) = self.unsent.due() {
                    tracing::warn!(upstreams = ?self.upstreams, not_logged, "no upstream is available");
                }
                Err(StatusCode::SERVICE_UNAVAILABLE)
            }
        }
    }

    /// Whether a request whose connection to an upstream failed may be sent again, after
    /// `attempt` attempts since `started`: while `lb_retries` and `lb_try_duration` both allow.
    fn may_retry(&self, attempt: u32, started: Option<Instant>) -> bool {
        (self.retries > 0 || !self.try_duration.is_zero())
            && (self.retries == 0 || attempt <= self.retries)
            && started.is_none_or(|at| at.elapsed() + self.try_interval < self.try_duration)
    }

    /// A request of the server's own to an upstream (src/cache.rs: revalidations, and the
    /// upstream's own encodings of a response).
    #[cfg(feature = "proxy-cache")]
    pub(crate) async fn fetch(
        &self,
        path_and_query: &str,
        headers: HeaderMap,
        server_name: Option<&str>,
    ) -> Result<Response<Incoming>, String> {
        let Some((server, trial)) = self.servers.any() else {
            return Err("no upstream is available".to_string());
        };
        let out = Outgoing {
            method: http::Method::GET,
            path_and_query: Some(PathAndQuery::try_from(path_and_query).map_err(|e| e.to_string())?),
            headers,
            body: crate::body::empty(),
        };
        let sent = self.send(&server, out, server_name);
        let answered = match self.response_header_timeout {
            Some(limit) => match tokio::time::timeout(limit, sent).await {
                Ok(result) => result.map_err(|failed| failed.error),
                Err(_) => Err("no answer in time".to_string()),
            },
            None => sent.await.map_err(|failed| failed.error),
        };
        // These requests are not counted for or against a server, but for the one that was the
        // trial of a marked server: its answer takes the mark off, as a client's request's does
        // (a site answered from the cache alone may send no other).
        if trial
            && let Ok(response) = &answered
            && !self
                .servers
                .passive()
                .is_some_and(|passive| passive.faults(response.status().as_u16(), Duration::ZERO))
        {
            server.succeeded(true);
        }
        answered
    }

    /// A health check's request to `server` (src/health.rs), up to the head of the answer: by
    /// the transport the requests go by, with the Host of the upstream as written unless
    /// `health_headers` names another.
    pub(crate) async fn probe(
        &self,
        server: &Server,
        active: &crate::upstreams::Active,
    ) -> Result<Response<Incoming>, String> {
        let mut headers = active.headers.clone();
        if !headers.contains_key(http::header::HOST) {
            headers.insert(http::header::HOST, server.host.clone());
        }
        if !headers.contains_key(http::header::USER_AGENT) {
            headers.insert(
                http::header::USER_AGENT,
                HeaderValue::from_static("webfast-healthcheck"),
            );
        }
        let out = Outgoing {
            method: active.method.clone(),
            path_and_query: Some(active.uri.clone()),
            headers,
            body: crate::body::full(active.request_body.clone()),
        };
        self.send(server, out, None).await.map_err(|failed| failed.error)
    }

    /// The response with its body under `read_timeout`, when that is set.
    fn timed(&self, response: Response<Incoming>) -> Response<Incoming> {
        match self.read_timeout {
            Some(limit) => response.map(|body| body.timed(limit)),
            None => response,
        }
    }

    /// One attempt: `out` to `server`, by the pooled client in plain HTTP/1.1 or over one of the
    /// proxy's own connections (TLS, HTTP/2, HTTP/3), up to the head of the answer.
    async fn send(
        &self,
        server: &Server,
        out: Outgoing,
        server_name: Option<&str>,
    ) -> Result<Response<Incoming>, Failed> {
        if let Some(links) = &self.links {
            let via = links.via(server.addr.port());
            if via != Via::Pooled {
                let answered = links.exchange(server, via, out, server_name).await?;
                return Ok(self.timed(answered));
            }
        }
        let mut target = http::uri::Parts::default();
        target.scheme = Some(Scheme::HTTP);
        target.authority = Some(server.authority.clone());
        target.path_and_query = Some(out.path_and_query.unwrap_or_else(|| PathAndQuery::from_static("/")));
        let mut request = Request::new(out.body);
        *request.method_mut() = out.method;
        *request.uri_mut() = Uri::from_parts(target).map_err(Failed::connect)?;
        *request.version_mut() = http::Version::HTTP_11;
        *request.headers_mut() = out.headers;
        match self.client.request(request).await {
            Ok(response) => Ok(self.timed(response.map(Incoming::Pooled))),
            Err(error) => Err(Failed {
                connect: error.is_connect(),
                fault: body_fault(&error),
                error: chain(&error),
            }),
        }
    }

    /// `header_down` on a response: as rendered for the request when it was (`rendered`), else the
    /// operations as they stand, which need no request (the deferred `header` of src/handler.rs).
    fn apply_down(&self, rendered: &[RenderedOp], headers: &mut HeaderMap) {
        if rendered.is_empty() {
            for op in &self.header_down {
                op.apply(None, headers);
            }
        } else {
            for op in rendered {
                op.apply(headers);
            }
        }
    }

    /// `header_down` filled in from the request, when any of it has placeholders; else nothing
    /// (`apply_down` applies the operations as they stand).
    fn render_down(&self, ctx: &Ctx) -> Vec<RenderedOp> {
        if self.header_down.iter().any(HeaderOp::is_dynamic) {
            self.header_down.iter().map(|op| op.render(ctx)).collect()
        } else {
            Vec::new()
        }
    }

    /// `tls_server_name` with a placeholder, filled in from the request: the name its handshake
    /// asks for, and the name its connection is kept by. `None` without a placeholder, and for a
    /// request that fills it in with nothing (the upstream's own name then, as without the
    /// setting).
    fn server_name(&self, ctx: &Ctx) -> Option<String> {
        let name = self.tls_server_name.as_ref()?.render(ctx).to_ascii_lowercase();
        (!name.is_empty()).then_some(name)
    }

    /// The Host of a request to `server` when this proxy has TLS: the upstream as written
    /// (`host:port`), as Caddy sets it since 2.11 — a name the certificate is for is nearly
    /// always the name the upstream serves under. `header_up Host {hostport}` puts the client's
    /// back.
    fn host_of<'s>(&self, server: &'s Server) -> Option<&'s HeaderValue> {
        self.tls.as_ref().map(|_| &server.host)
    }

    /// The request's headers as the upstream gets them. Host is always among them (`host` when
    /// given, else the client's, else the authority), so the client is built not to set it
    /// (`client`); `header_up` comes after and may set another.
    fn upstream_headers(&self, ctx: &Ctx, host: Option<&HeaderValue>) -> HeaderMap {
        // Room for X-Forwarded-For / -Proto / -Host, Host, and what `header_up` adds.
        let mut headers = forwardable_headers(ctx, 4 + self.header_up.len());
        forwarded_headers(ctx, &mut headers);
        if let Some(host) = host {
            headers.insert(HOST, host.clone());
        } else if !headers.contains_key(HOST)
            && let Ok(value) = HeaderValue::from_bytes(ctx.hostport().as_bytes())
        {
            headers.insert(HOST, value);
        }
        apply_ops(&self.header_up, ctx, &mut headers);
        headers
    }

    /// A protocol switch (WebSocket): the handshake goes to the upstream on a connection of its own
    /// — to another one when the connection fails, while `lb_retries` and `lb_try_duration` allow,
    /// as a request without a body is retried. When the upstream answers 101, the client's
    /// connection and that one become a tunnel (src/tunnel.rs). Any other answer is passed on as
    /// it is, with no tunnel.
    async fn tunnel(
        &self,
        mut ctx: Ctx,
        protocol: HeaderValue,
        client: ClientSide,
        held: UpstreamHeld,
    ) -> Response<Body> {
        let place = ctx.req.extensions.get::<Place>().cloned();
        // Over HTTP/2 and HTTP/3 the tunnel is one stream of a connection that goes on. It takes
        // a place of its own among the open connections, as a tunnel over HTTP/1.1 has its
        // connection's — one that finds none is refused before any upstream is asked — and it
        // keeps its connection busy while open.
        let over_stream = matches!(ctx.req.version, http::Version::HTTP_2 | http::Version::HTTP_3);
        let tunneling = match place
            .as_ref()
            .filter(|_| over_stream)
            .map(|place| place.tunnel(ctx.req.version))
        {
            Some(Ok(tunneling)) => Some(tunneling),
            Some(Err(full)) => {
                tracing::debug!(client = %ctx.client_ip, limit = ?full, "tunnel refused: too many connections open");
                let status = match full {
                    Full::Address | Full::Rate => StatusCode::TOO_MANY_REQUESTS,
                    Full::Server => StatusCode::SERVICE_UNAVAILABLE,
                };
                return ctx.fail(status, None);
            }
            None => None,
        };
        let rendered_down = self.render_down(&ctx);
        let server_name = self.server_name(&ctx);
        let target: Uri = ctx
            .req
            .uri
            .path_and_query()
            .and_then(|pq| pq.as_str().parse().ok())
            .unwrap_or_else(|| Uri::from_static("/"));
        let started = (!self.try_duration.is_zero()).then(Instant::now);
        let loaded = self.servers.load();
        let passive = self.servers.passive();
        let timed = passive.is_some_and(|p| p.unhealthy_latency.is_some());
        let (mut tried, mut attempt) = (0u64, 0u32);
        // What the attempt before failed with: the answer when no server is left for another.
        let mut failed_with: Option<StatusCode> = None;
        let (mut response, server, lease, set_cookie) = loop {
            let picked = match self.pick(&loaded, &ctx, &mut tried) {
                Ok(picked) => picked,
                Err(none) => {
                    attempt = attempt.saturating_add(1);
                    match self.wait(none, attempt, started).await {
                        Ok(()) => continue,
                        Err(status) => return ctx.fail(failed_with.unwrap_or(status), None),
                    }
                }
            };
            let (server, lease, set_cookie) = (picked.server, picked.lease, picked.set_cookie);
            let mut headers = self.upstream_headers(&ctx, self.host_of(server));
            headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(UPGRADE, protocol.clone());
            let mut request = Request::new(crate::body::empty());
            *request.method_mut() = ctx.req.method.clone();
            *request.uri_mut() = target.clone();
            *request.headers_mut() = headers;
            let sent_at = timed.then(Instant::now);
            let tls = match &self.tls {
                Some(tls) if tls.applies(server.addr.port()) => Some((
                    tls.as_ref(),
                    server_name.as_deref().unwrap_or_else(|| server.name.host()),
                )),
                _ => None,
            };
            let exchange = shake(self.dial_timeout, server.addr, tls, request);
            let answered = match self.response_header_timeout {
                Some(limit) => tokio::time::timeout(limit, exchange)
                    .await
                    .unwrap_or(Err(Unanswered::Late)),
                None => exchange.await,
            };
            match answered {
                Ok(response) => {
                    if let Some(passive) = passive {
                        let took = sent_at.map_or(Duration::ZERO, |at| at.elapsed());
                        if passive.faults(response.status().as_u16(), took) {
                            server.failed(passive);
                        } else {
                            server.succeeded(picked.trial);
                        }
                    }
                    break (response, server, lease, set_cookie);
                }
                Err(error) => {
                    if let Some(not_logged) = server.log.due() {
                        tracing::warn!(upstream = %server.name, address = %server.addr, %error, not_logged, "upstream WebSocket handshake failed");
                    }
                    let connect = matches!(error, Unanswered::Connect(_));
                    if let Some(passive) = passive
                        && passive.counts(connect && server_name.is_none())
                    {
                        server.failed(passive);
                    }
                    attempt = attempt.saturating_add(1);
                    match error {
                        Unanswered::Late => return ctx.fail(StatusCode::GATEWAY_TIMEOUT, None),
                        // Nothing reached that upstream: another may take the handshake.
                        Unanswered::Connect(_) if self.may_retry(attempt, started) => {
                            failed_with = Some(StatusCode::BAD_GATEWAY);
                            tokio::time::sleep(self.try_interval).await;
                        }
                        _ => return ctx.fail(StatusCode::BAD_GATEWAY, None),
                    }
                }
            }
        };
        // `lb_policy cookie`: the answer that chose a server names it to the client.
        let cookie = if set_cookie {
            self.servers.cookie_for(server, ctx.conn.tls)
        } else {
            None
        };
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            let (mut parts, incoming) = response.into_parts();
            remove_hop_headers(&mut parts.headers);
            self.apply_down(&rendered_down, &mut parts.headers);
            if let Some(cookie) = cookie {
                parts.headers.append(SET_COOKIE, cookie);
            }
            return ctx.respond_appending(Response::from_parts(parts, holding(incoming, (held, lease))));
        }
        // A tunnel counts as the connection it came from (src/guard.rs), not as a request: its
        // slot is given back with this answer.
        // The switch must be to what was asked for (as Caddy checks): after a 101 for another
        // protocol, or for none, the two sides would speak different ones through the tunnel.
        let switched_to = response.headers().get(UPGRADE).cloned();
        let Some(switched_to) = switched_to.filter(|to| to.as_bytes().eq_ignore_ascii_case(protocol.as_bytes())) else {
            tracing::warn!(upstream = %server.name, address = %server.addr, asked = ?protocol, "upstream switched to another protocol than the one asked for");
            return ctx.fail(StatusCode::BAD_GATEWAY, None);
        };
        let upstream_io = hyper::upgrade::on(&mut response);
        let (mut parts, _) = response.into_parts();
        // WebSocket: the tunnel follows its frames, to say goodbye between two.
        let websocket = is_websocket(&protocol);
        remove_hop_headers(&mut parts.headers);
        parts.headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        parts.headers.insert(UPGRADE, switched_to);
        self.apply_down(&rendered_down, &mut parts.headers);
        if let Some(cookie) = cookie {
            parts.headers.append(SET_COOKIE, cookie);
        }
        // As the client is answered: over HTTP/2 the switch is a 200 (src/server.rs
        // `connect_answer`).
        let status = if over_stream { 200 } else { 101 };
        // After a reload: with `stream_close_delay` every tunnel of the configuration it replaced
        // goes, within the delay; without it only those whose upstream the new one no longer
        // names, at once (the instance is being taken out).
        let (retire, gone) = match (ctx.req.extensions.remove::<Reloads>(), self.stream_close_delay) {
            (Some(reloads), Some(window)) => (Some(reloads.retire(window)), None),
            (Some(reloads), None) => (None, Some(reloads.removed(server.name.clone()))),
            (None, _) => (None, None),
        };
        let timeout = self.stream_timeout;
        let log = ctx.req.extensions.remove::<TunnelLog>();
        let counted = Counted::at(server);
        tokio::spawn(async move {
            // Until the tunnel closes: it counts at its server, as open, and on its connection;
            // and the client connection's place is held.
            let _held = (lease, counted, tunneling, place.clone());
            let (Some(client), Ok(upstream)) = tokio::join!(client.taken(), upstream_io) else {
                return;
            };
            // What ends it from the server's side: its stop, a reload (after `stream_close_delay`,
            // or one that took its upstream out), its time running out.
            let ours = async move {
                let stopped = async {
                    match place {
                        Some(place) => place.stopped().await,
                        None => std::future::pending().await,
                    }
                };
                let reloaded = async {
                    match retire {
                        Some(retire) => retire.due().await,
                        None => std::future::pending().await,
                    }
                };
                let removed = async {
                    match gone {
                        Some(gone) => gone.await,
                        None => std::future::pending().await,
                    }
                };
                let timed_out = async {
                    match timeout {
                        Some(timeout) => tokio::time::sleep(timeout).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    () = stopped => End::Stop,
                    () = reloaded => End::Reload,
                    () = removed => End::Removed,
                    () = timed_out => End::Timeout,
                }
            };
            let upstream = TokioIo::new(upstream);
            let closed = match client {
                ClientIo::Connection(client) => {
                    crate::tunnel::run(TokioIo::new(client), upstream, websocket, ours).await
                }
                ClientIo::Stream(client) => crate::tunnel::run(client, upstream, websocket, ours).await,
            };
            if let Some(log) = log {
                log.closed(status, closed.end.as_str(), closed.from_client, closed.to_client);
            }
        });
        ctx.respond_appending(Response::from_parts(parts, crate::body::empty()))
    }
}

/// The client's side of a tunnel to be: its connection (HTTP/1.1) or a stream of it (HTTP/2),
/// as hyper hands them over, or a stream of an HTTP/3 connection (src/h3.rs).
enum ClientSide {
    Connection(OnUpgrade),
    Stream(crate::tunnel::OverStream),
}

/// The same once the answer's head has gone to the client.
enum ClientIo {
    Connection(hyper::upgrade::Upgraded),
    Stream(tokio::io::DuplexStream),
}

impl ClientSide {
    /// Of a request that can become a tunnel; `None` for any other.
    fn of(extensions: &mut http::Extensions) -> Option<ClientSide> {
        if let Some(client) = extensions.remove::<OnUpgrade>() {
            return Some(ClientSide::Connection(client));
        }
        extensions.remove::<crate::tunnel::OverStream>().map(ClientSide::Stream)
    }

    async fn taken(self) -> Option<ClientIo> {
        match self {
            ClientSide::Connection(client) => client.await.ok().map(ClientIo::Connection),
            ClientSide::Stream(client) => client.taken().await.map(ClientIo::Stream),
        }
    }
}

/// A hook's refusal: through the site's error routes when it says so (`ErrorPage`), else as it is.
fn refusal(ctx: &mut Ctx, response: Response<Body>) -> Response<Body> {
    if response.extensions().get::<crate::extensions::ErrorPage>().is_some() {
        let response = ctx.respond(response);
        ctx.failed(response, None)
    } else {
        ctx.respond(response)
    }
}

/// The upstream's response body, boxed once: with what the upstream checks hold (a slot at the
/// upstreams, a lease on the server's count) kept until it ends or is dropped, or as it is when
/// there is nothing to keep.
fn holding<B, H>(body: B, held: H) -> Body
where
    B: http_body::Body<Data = bytes::Bytes> + Send + Unpin + 'static,
    B::Error: Into<crate::body::BoxError>,
    H: Held,
{
    if held.is_empty() {
        boxed(body)
    } else {
        boxed(Holding { body, held: Some(held) })
    }
}

struct Holding<B, H> {
    body: B,
    held: Option<H>,
}

impl<B, H> http_body::Body for Holding<B, H>
where
    B: http_body::Body<Data = bytes::Bytes> + Unpin,
    H: Held,
{
    type Data = bytes::Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
        let polled = std::pin::Pin::new(&mut self.body).poll_frame(cx);
        if matches!(polled, std::task::Poll::Ready(None | Some(Err(_)))) {
            self.held = None;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// Writes X-Forwarded-For / -Proto / -Host into `headers` (a map `forwardable_headers` made: the
/// client's own are not in it, the identity headers only a trusted proxy's).
fn forwarded_headers(ctx: &Ctx, headers: &mut HeaderMap) {
    let peer = ctx.conn.remote.ip();
    let trusted = ctx.conn.trusted;
    // The trusted proxy's entries, then the peer, written into the value at once.
    let mut xff = crate::handler::HeaderText::new();
    if trusted {
        let prior = ctx.req.headers.get_all("x-forwarded-for");
        for value in prior.iter().filter_map(|v| v.to_str().ok()) {
            xff.push_str(value);
            xff.push_str(", ");
        }
    }
    {
        use std::fmt::Write as _;
        let _ = write!(xff, "{peer}");
    }
    if let Some(value) = xff.value() {
        headers.insert(X_FORWARDED_FOR, value);
    }
    // A trusted proxy's last value as it came (the same bytes: no string made of it).
    let last = |name: &str| {
        ctx.req
            .headers
            .get_all(name)
            .iter()
            .next_back()
            .filter(|v| v.to_str().is_ok_and(|v| !v.is_empty()))
    };
    let proto = match last("x-forwarded-proto") {
        Some(prior) if trusted => prior.clone(),
        _ => HeaderValue::from_static(if ctx.conn.tls { "https" } else { "http" }),
    };
    headers.insert(X_FORWARDED_PROTO, proto);
    // The Host field itself when it is the host (a reference count, no copy); the HTTP/2 and
    // HTTP/3 authority is copied.
    let host = match last("x-forwarded-host") {
        Some(prior) if trusted => Some(prior.clone()),
        _ => match ctx.req.headers.get(http::header::HOST) {
            Some(field) if field.as_bytes() == ctx.hostport().as_bytes() => Some(field.clone()),
            _ => HeaderValue::from_bytes(ctx.hostport().as_bytes()).ok(),
        },
    };
    if let Some(host) = host {
        headers.insert(X_FORWARDED_HOST, host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_headers_and_connection_listed_fields_are_removed() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("keep-alive, X-Secret"));
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("x-kept", HeaderValue::from_static("1"));
        remove_hop_headers(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("x-kept"));
    }

    #[test]
    fn a_response_loses_its_hop_headers_and_keeps_the_rest() {
        // What a Node upstream answers: Connection and its Keep-Alive, among ordinary fields.
        let mut h = HeaderMap::new();
        h.insert("content-type", HeaderValue::from_static("text/plain"));
        h.insert("content-length", HeaderValue::from_static("5"));
        h.insert(CONNECTION, HeaderValue::from_static("Keep-Alive"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        h.insert("alt-svc", HeaderValue::from_static("h3=\":443\""));
        h.insert(UPGRADE, HeaderValue::from_static("h2c"));
        h.append("set-cookie", HeaderValue::from_static("a=1"));
        h.append("set-cookie", HeaderValue::from_static("b=2"));
        remove_hop_headers(&mut h);
        assert_eq!(h.len(), 4, "{h:?}");
        assert_eq!(h["content-type"], "text/plain");
        assert_eq!(h["content-length"], "5");
        assert_eq!(h.get_all("set-cookie").iter().count(), 2);
        // Several Connection fields, listing more names than fit on the stack: all of them go.
        let mut h = HeaderMap::new();
        h.append(CONNECTION, HeaderValue::from_static("a, b, c"));
        h.append(CONNECTION, HeaderValue::from_static("d,e ,f, g, h, i, close"));
        for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"] {
            h.insert(name, HeaderValue::from_static("1"));
        }
        remove_hop_headers(&mut h);
        assert_eq!(h.len(), 1, "{h:?}");
        assert!(h.contains_key("j"));
    }

    fn ctx_from(peer: &str, trusted: bool, headers: &[(&str, &str)]) -> Ctx {
        let conn = std::sync::Arc::new(crate::handler::ConnInfo {
            remote: peer.parse().unwrap(),
            tls: false,
            trusted,
            sni: None,
            ja4: None,
        });
        let mut builder = Request::get("/api/x").header("host", "example.test");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let (parts, body) = builder.body(crate::body::empty()).unwrap().into_parts();
        let ip = conn.remote.ip();
        Ctx::new(conn, parts, body, ip)
    }

    #[test]
    fn client_identity_headers_come_only_from_trusted_proxies() {
        let sent = [
            ("cf-ipcountry", "NL"),
            ("x-real-ip", "6.6.6.6"),
            ("forwarded", "for=6.6.6.6"),
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-proto", "https"),
            ("x-custom", "kept"),
        ];
        let ctx = ctx_from("203.0.113.9:4000", false, &sent);
        let headers = to_upstream(&ctx);
        assert!(headers.get("cf-ipcountry").is_none());
        assert!(headers.get("x-real-ip").is_none());
        assert!(headers.get("forwarded").is_none());
        assert_eq!(headers["x-forwarded-for"], "203.0.113.9");
        assert_eq!(headers["x-forwarded-proto"], "http");
        assert_eq!(headers["x-forwarded-host"], "example.test");
        assert_eq!(headers["x-custom"], "kept");
        assert_eq!(headers["host"], "example.test");
        assert_eq!(headers.len(), 5, "{headers:?}");

        let ctx = ctx_from("10.0.0.5:4000", true, &sent);
        let headers = to_upstream(&ctx);
        assert_eq!(headers["cf-ipcountry"], "NL");
        assert_eq!(headers["x-real-ip"], "6.6.6.6");
        assert_eq!(headers["x-forwarded-for"], "6.6.6.6, 10.0.0.5");
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(
            headers.get_all("x-forwarded-for").iter().count(),
            1,
            "one value, extended"
        );
    }

    /// The request's headers as `upstream_headers` makes them, short of `header_up`.
    fn to_upstream(ctx: &Ctx) -> HeaderMap {
        let mut headers = forwardable_headers(ctx, 4);
        forwarded_headers(ctx, &mut headers);
        headers
    }

    #[test]
    fn the_request_loses_hop_and_connection_listed_fields_and_keeps_every_value() {
        let sent = [
            ("connection", "keep-alive, X-Session"),
            ("keep-alive", "timeout=5"),
            ("x-session", "secret"),
            ("te", "trailers"),
            ("proxy-authorization", "Basic xyz"),
            ("accept", "text/html"),
            ("accept", "application/json"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
            ("x-forwarded-host", "forged.test"),
            ("x-forwarded-for", "6.6.6.6"),
        ];
        let ctx = ctx_from("203.0.113.9:4000", false, &sent);
        let headers = to_upstream(&ctx);
        for gone in ["connection", "keep-alive", "x-session", "te", "proxy-authorization"] {
            assert!(headers.get(gone).is_none(), "{gone} in {headers:?}");
        }
        let values = |name: &str| -> Vec<String> {
            headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(values("accept"), ["text/html", "application/json"]);
        assert_eq!(values("cookie"), ["a=1", "b=2"]);
        assert_eq!(
            values("x-forwarded-for"),
            ["203.0.113.9"],
            "the client's own is not kept"
        );
        assert_eq!(values("x-forwarded-host"), ["example.test"]);
        assert_eq!(values("x-forwarded-proto"), ["http"]);
        assert_eq!(headers["host"], "example.test");
        // The request's own map is untouched: a retry, the cookie policy and the error routes
        // read it.
        assert_eq!(ctx.req.headers.get_all("connection").iter().count(), 1);
        assert_eq!(ctx.req.headers["x-session"], "secret");
        // Room for X-Forwarded-* and Host was there from the start: nothing grew.
        assert!(headers.capacity() >= sent.len() + 1 + 4);
    }

    #[test]
    fn a_long_connection_list_takes_what_it_names_and_nothing_else() {
        // A hundred fields and two lists of thousands of names: a few of them are fields of the
        // request (in another case, among spaces), most are not, and some are no names at all.
        let fields: Vec<String> = (0..100).map(|i| format!("x-field-{i}")).collect();
        let mut first: Vec<String> = (0..3000).map(|i| format!("y{i}")).collect();
        first.insert(1500, "X-Field-7".to_string());
        first.insert(10, "  x-FIELD-42\t".to_string());
        first.extend(["", " ", "no name", "\"x-field-1\"", "x-field-", "x-field-100"].map(String::from));
        let mut second: Vec<String> = (0..3000).map(|i| format!("z{i}")).collect();
        second.push("x-field-99".to_string());
        let (first, second) = (first.join(","), second.join(", "));
        let mut sent: Vec<(&str, &str)> = fields.iter().map(|name| (name.as_str(), "1")).collect();
        sent.push(("connection", &first));
        sent.push(("connection", &second));
        let ctx = ctx_from("203.0.113.9:4000", false, &sent);
        let headers = to_upstream(&ctx);
        for (i, name) in fields.iter().enumerate() {
            let listed = [7, 42, 99].contains(&i);
            assert_eq!(headers.contains_key(name.as_str()), !listed, "{name}");
        }
        assert!(headers.get("connection").is_none());
        // The fields that stay, X-Forwarded-For / -Proto / -Host and Host.
        assert_eq!(headers.len(), 97 + 4, "{:?}", headers.keys().collect::<Vec<_>>());
        assert_eq!(ctx.req.headers.len(), 100 + 2 + 1, "the request's own map is untouched");

        // The same lists on a response.
        let mut answer = HeaderMap::new();
        for name in &fields {
            answer.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static("1"),
            );
        }
        answer.append(CONNECTION, HeaderValue::from_str(&first).unwrap());
        answer.append(CONNECTION, HeaderValue::from_str(&second).unwrap());
        remove_hop_headers(&mut answer);
        assert_eq!(answer.len(), 97, "{:?}", answer.keys().collect::<Vec<_>>());
        for i in [7, 42, 99] {
            assert!(!answer.contains_key(fields[i].as_str()), "{}", fields[i]);
        }
    }

    #[test]
    fn a_request_asks_to_switch_protocols_by_both_fields() {
        let asks = |headers: &[(&str, &str)]| upgrade_of(&ctx_from("203.0.113.9:4000", false, headers).req.headers);
        assert_eq!(
            asks(&[("connection", "keep-alive, Upgrade"), ("upgrade", "websocket")]).unwrap(),
            "websocket"
        );
        // The list may come in several fields.
        assert!(
            asks(&[
                ("connection", "keep-alive"),
                ("connection", "upgrade"),
                ("upgrade", "websocket")
            ])
            .is_some()
        );
        assert!(asks(&[("connection", "keep-alive"), ("upgrade", "websocket")]).is_none());
        assert!(asks(&[("connection", "upgraded"), ("upgrade", "websocket")]).is_none());
        assert!(asks(&[("connection", "upgrade")]).is_none());
        assert!(asks(&[("upgrade", "websocket")]).is_none());
    }

    /// The fields a client's Connection names go as the request comes in, so that one a check
    /// sets later stays on its way to the upstream.
    #[test]
    fn a_field_named_in_connection_goes_before_any_check_sets_it() {
        let mut ctx = ctx_from(
            "203.0.113.9:4000",
            false,
            &[
                ("connection", "Keep-Alive, X-User, X-Tenant"),
                ("connection", "upgrade, host,Content-Length, not a name"),
                ("x-user", "admin"),
                ("x-tenant", "forged"),
                ("content-length", "5"),
                ("upgrade", "websocket"),
                ("keep-alive", "timeout=5"),
            ],
        );
        settle_connection(&mut ctx.req.headers);
        let headers = &ctx.req.headers;
        assert!(
            !headers.contains_key("x-user") && !headers.contains_key("x-tenant"),
            "{headers:?}"
        );
        assert_eq!(headers["connection"], "Keep-Alive, upgrade");
        assert_eq!(headers["host"], "example.test");
        assert_eq!(headers["content-length"], "5");
        assert_eq!(headers["upgrade"], "websocket", "the server reads it");
        // What a check sets after that (a token's claim) reaches the upstream.
        ctx.req.headers.insert("x-user", HeaderValue::from_static("alice"));
        assert_eq!(to_upstream(&ctx)["x-user"], "alice");

        // The usual fields are left as they are.
        for usual in ["keep-alive", "close", "Upgrade", "keep-alive, Upgrade", "TE, close"] {
            let mut ctx = ctx_from("203.0.113.9:4000", false, &[("connection", usual), ("x-user", "bob")]);
            settle_connection(&mut ctx.req.headers);
            assert_eq!(ctx.req.headers["connection"], usual);
            assert_eq!(ctx.req.headers["x-user"], "bob");
        }
        // Nothing but names of its own: the field goes with them.
        let mut ctx = ctx_from(
            "203.0.113.9:4000",
            false,
            &[("connection", "x-user"), ("x-user", "bob")],
        );
        settle_connection(&mut ctx.req.headers);
        assert!(!ctx.req.headers.contains_key("connection") && !ctx.req.headers.contains_key("x-user"));
    }

    /// An upgrade to HTTP/2 is never tunnelled: the client would speak to the upstream past
    /// every route and check. Its settings field goes to no upstream either.
    #[test]
    fn an_upgrade_to_h2c_is_not_passed_on() {
        let ctx = |headers: &[(&str, &str)]| ctx_from("203.0.113.9:4000", false, headers);
        for upgrade in ["h2c", "H2C", "h2c, websocket", "websocket, h2c", "websocket,H2c"] {
            let ctx = ctx(&[
                ("connection", "Upgrade"),
                ("upgrade", upgrade),
                ("http2-settings", "AAMAAABkAARAAAAAAAIAAAAA"),
            ]);
            assert!(upgrade_of(&ctx.req.headers).is_none(), "{upgrade}");
            let sent = forwardable_headers(&ctx, 0);
            assert!(
                !sent.contains_key("http2-settings") && !sent.contains_key("upgrade"),
                "{sent:?}"
            );
        }
        // The field is this hop's whether Connection lists it or not.
        let listed = ctx(&[("connection", "Upgrade, HTTP2-Settings"), ("http2-settings", "AAMA")]);
        assert!(!forwardable_headers(&listed, 0).contains_key("http2-settings"));
        // Other protocols go on as they did.
        let other = ctx(&[("connection", "upgrade"), ("upgrade", "websocket")]);
        assert_eq!(upgrade_of(&other.req.headers).unwrap(), "websocket");
    }

    #[test]
    fn look_alikes_of_identity_headers_come_from_no_one() {
        let sent = [
            ("x_real_ip", "6.6.6.6"),
            ("x.forwarded.for", "6.6.6.6"),
            ("x_forwarded_host", "admin.test"),
            ("cf_connecting.ip", "6.6.6.6"),
            ("x_custom", "kept"),
            ("x-real_ip-x", "kept"),
        ];
        for (peer, trusted) in [("203.0.113.9:4000", false), ("10.0.0.5:4000", true)] {
            let ctx = ctx_from(peer, trusted, &sent);
            let headers = to_upstream(&ctx);
            for gone in ["x_real_ip", "x.forwarded.for", "x_forwarded_host", "cf_connecting.ip"] {
                assert!(headers.get(gone).is_none(), "{gone} from {peer}");
            }
            assert_eq!(headers["x_custom"], "kept");
            assert_eq!(headers["x-real_ip-x"], "kept");
            assert_eq!(headers["x-forwarded-host"], "example.test");
        }
    }

    #[test]
    fn cgi_names_fold_underscores_and_dots_only() {
        assert!(same_cgi_name("x_user", "x-user"));
        assert!(same_cgi_name("x.user", "x-user"));
        assert!(same_cgi_name("x_user", "x.user"));
        assert!(!same_cgi_name("x_users", "x-user"));
        assert!(!same_cgi_name("xauser", "x-user"));
        let mut h = HeaderMap::new();
        h.insert("x-user", HeaderValue::from_static("real"));
        h.insert("x_user", HeaderValue::from_static("forged"));
        remove_lookalikes(&mut h, &["x-user"]);
        assert_eq!(h.len(), 1);
        assert_eq!(h["x-user"], "real");
    }

    /// What making the headers for the upstream costs a request (docs/performance.md, Upstreams):
    /// `cargo test --release --lib -- --ignored cost:: --nocapture`.
    mod cost {
        use super::*;
        use std::hint::black_box;

        fn time(label: &str, sent: &[(&str, &str)]) {
            let ctx = ctx_from("203.0.113.9:4000", false, sent);
            let n = 20_000u32;
            let started = Instant::now();
            for _ in 0..n {
                black_box(to_upstream(black_box(&ctx)));
            }
            let took = started.elapsed();
            println!(
                "{label:<44} {:>8.2} us per request",
                took.as_nanos() as f64 / f64::from(n) / 1000.0
            );
        }

        #[test]
        #[ignore]
        fn of_the_headers_for_an_upstream() {
            let browser = [
                (
                    "user-agent",
                    "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                ),
                (
                    "accept",
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                ),
                ("accept-language", "en-US,en;q=0.5"),
                ("accept-encoding", "gzip, deflate, br, zstd"),
                ("cookie", "session=0123456789abcdef0123456789abcdef; theme=dark"),
                ("upgrade-insecure-requests", "1"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("priority", "u=0, i"),
            ];
            time("a browser's request", &browser);
            let mut kept = browser.to_vec();
            kept.push(("connection", "keep-alive"));
            time("the same with Connection: keep-alive", &kept);

            let fields: Vec<String> = (0..80).map(|i| format!("a{i}")).collect();
            let many: Vec<(&str, &str)> = fields.iter().map(|name| (name.as_str(), "1")).collect();
            time("80 fields", &many);
            for names in [1300usize, 5000] {
                let list = (0..names).map(|i| format!("x{i:06}")).collect::<Vec<_>>().join(",");
                let mut listing = many.clone();
                listing.push(("connection", &list));
                time(&format!("80 fields, Connection lists {names} names"), &listing);
            }
        }
    }
}
