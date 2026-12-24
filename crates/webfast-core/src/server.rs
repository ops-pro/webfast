//! Listeners and connections: one TCP listener per port (HTTP/1.1, HTTP/2 over TLS, h2c when
//! enabled) and, for TLS ports with h3, a QUIC endpoint on the same port number. A request is
//! routed to the site whose host matches (exact, wildcard, catch-all), runs its handler chain and
//! is logged when its body ends. HTTPS responses over TCP advertise HTTP/3 (`Alt-Svc`).
//!
//! Client IP as in Caddy: for a peer in `trusted_proxies`, the left-most valid address of the
//! `client_ip_headers` (right-most untrusted with `trusted_proxies_strict`); otherwise the peer.

use crate::accesslog::{Logged, RequestInfo};
use crate::body::{Body, boxed};
use crate::config::{Config, Limits, Protocols, ReloadMode, ServerConfig, Site};
use crate::extensions::{At, Client, ErrorPage, Hooks, RequestCheck};
use crate::guard::{Activity, Admission, Asked, Outgoing, Place, StreamTasks, Tracked};
use crate::handler::{ConnInfo, Ctx, Failed, Handler, Next, Route, SentRequest, hostport_of, strip_port};
use crate::tls::{self, CertResolver};
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use ipnet::IpNet;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// What a request needs from its server (port). The routing is replaced whole when the
/// configuration is reloaded (`Running::reload`); the rest is the port's own.
pub struct ServerState {
    routing: ArcSwap<Routing>,
    /// WEB_RELOAD: with `lazy` and `drain` a connection keeps the routing it was accepted with
    /// (`ConnState`); with `drain` it is also asked to close after a reload (src/guard.rs `Retire`).
    mode: ReloadMode,
    /// The routing's generation, sent by each reload (to the connections `drain` retires).
    reloads: watch::Sender<u64>,
    /// The upstreams the routing's proxies name, sent by each reload: a tunnel to one that is no
    /// longer named closes (src/guard.rs `Reloads::removed`).
    upstreams: watch::Sender<Arc<[http::uri::Authority]>>,
    /// With `lazy` and `drain`, the routings a reload replaced, while connections still use them:
    /// when files change their ready answers are forgotten too (src/watch.rs), so that those
    /// connections serve the files as they are now.
    retired: Mutex<Vec<Weak<Routing>>>,
    tls: bool,
    /// The `Alt-Svc` value with HTTP/3 on; a static string, so that a response's copy of it counts
    /// no reference every core shares.
    alt_svc: Option<&'static str>,
    /// TLS with the Host check on (`strict_sni_host`, on unless `insecure_off`): the certificates,
    /// to tell whether a request's Host is served with the connection's one.
    host_check: Option<Arc<CertResolver>>,
    /// `max_header_size`: HTTP/2 and HTTP/3 refuse more themselves (431), HTTP/1.1 in `handle`.
    max_header: usize,
    /// The extensions' hooks (src/extensions.rs): the checks before the routes, and those bound to
    /// upstreams for the proxies.
    hooks: &'static Hooks,
    /// The sites' `client_auth` policies (src/client_auth.rs), replaced by a reload; `None`: no
    /// site has one, and a handshake goes on with the port's configuration without a look at them.
    #[cfg(feature = "client-auth")]
    policies: arc_swap::ArcSwapOption<crate::client_auth::Policies>,
    /// The configurations of the sites whose `tls` block sets protocols, ciphers or curves
    /// (src/tls.rs `Variants`), replaced by a reload; `None`: no site sets any.
    variants: arc_swap::ArcSwapOption<tls::Variants>,
    /// The port's TLS configuration, for the handshakes of the sites with neither a policy nor
    /// parameters of their own when others have them.
    tls_config: Option<Arc<rustls::ServerConfig>>,
}

/// A port's sites, and whose word on the client's address is taken.
pub struct Routing {
    sites: Vec<Site>,
    /// The sites' host patterns, by name (`select`).
    index: crate::matcher::HostIndex,
    trusted: Vec<IpNet>,
    strict: bool,
    client_ip_headers: Vec<HeaderName>,
    /// Counts the reloads: a connection that outlives the routing it was accepted with works out
    /// again whether its peer is trusted.
    generation: u64,
    /// A site's routes may send Early Hints (`respond 103`): HTTP/3 then gives each request the
    /// channel they go through (src/h3.rs), and not otherwise.
    early_hints: bool,
}

/// What the requests of one connection share: the port, the connection's facts, and — with
/// WEB_RELOAD=lazy or drain — the routing it was accepted with, which it keeps while it is open.
/// One per connection, so that its requests count references on it, not on the port that every
/// connection shares.
pub struct ConnState {
    state: Arc<ServerState>,
    info: Arc<ConnInfo>,
    pinned: Option<Arc<Routing>>,
    /// The routing's generation `info.trusted` was worked out with.
    generation: u64,
    /// The `client_auth` the connection's handshake was under, and the certificate the client
    /// showed in it (src/client_auth.rs).
    #[cfg(feature = "client-auth")]
    auth: Option<Arc<crate::client_auth::Spec>>,
    #[cfg(feature = "client-auth")]
    client: Option<Arc<crate::client_auth::ClientCert>>,
    /// Over TCP with TLS, the parameters the handshake was under (`Some(None)`: the port's own):
    /// a site answers only a connection whose handshake was under its own (src/tls.rs `Params`).
    /// `None`: plain HTTP, or HTTP/3, whose configuration is one for the port.
    under: Option<Option<Arc<tls::Params>>>,
}

impl ConnState {
    /// Whether the connection's handshake was under other TLS parameters than `site` sets: one
    /// opened for another name and reused for this host.
    fn under_other(&self, site: &Site) -> bool {
        self.under
            .as_ref()
            .is_some_and(|under| under.as_deref() != site.tls_params.as_deref())
    }

    pub fn info(&self) -> &Arc<ConnInfo> {
        &self.info
    }

    /// The connection's facts under `routing`: the same unless a reload changed whether its peer
    /// is trusted.
    fn info_under(&self, routing: &Routing) -> Arc<ConnInfo> {
        let trusted = routing.trusts(self.info.remote.ip());
        if trusted == self.info.trusted {
            return self.info.clone();
        }
        Arc::new(ConnInfo {
            remote: self.info.remote,
            tls: self.info.tls,
            trusted,
            sni: self.info.sni.clone(),
            ja4: self.info.ja4,
        })
    }

    /// Whether the connection's handshake was under `spec`: a site with `client_auth` answers
    /// only such a connection. One opened for another name (a site with no policy, or another
    /// one), or HTTP/3, which asks for no certificate, was not.
    #[cfg(feature = "client-auth")]
    fn authenticated_under(&self, spec: &Arc<crate::client_auth::Spec>) -> bool {
        self.auth
            .as_ref()
            .is_some_and(|auth| Arc::ptr_eq(auth, spec) || **auth == **spec)
    }

    /// Whether a route of the routing this connection's requests take may send Early Hints.
    pub(crate) fn may_hint(&self) -> bool {
        match &self.pinned {
            Some(pinned) => pinned.early_hints,
            None => self.state.routing.load().early_hints,
        }
    }
}

impl ServerState {
    /// The routing in use, counted: for work that outlives a request (src/watch.rs).
    pub(crate) fn routing(&self) -> Arc<Routing> {
        self.routing.load_full()
    }

    /// The routings that connections use: the current one, and with WEB_RELOAD=lazy or drain
    /// those that connections accepted before a reload still keep.
    pub(crate) fn routings(&self) -> Vec<Arc<Routing>> {
        let mut all = vec![self.routing.load_full()];
        let mut retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
        retired.retain(|routing| routing.strong_count() > 0);
        all.extend(retired.iter().filter_map(Weak::upgrade));
        all
    }

    /// A request on this TLS connection for a host served with another certificate than the one
    /// the connection was opened for (RFC 9110 §15.5.20: answered 421, the client asks again on a
    /// connection of its own).
    fn misdirected(&self, conn: &ConnInfo, parts: &http::request::Parts) -> bool {
        match &self.host_check {
            Some(certificates) if conn.tls => {
                !certificates.same_certificate(conn.sni.as_deref(), strip_port(hostport_of(parts)))
            }
            _ => false,
        }
    }

    pub(crate) fn tls(&self) -> bool {
        self.tls
    }

    /// Whether `peer` is a trusted proxy under the routing in use now (what admission needs of a
    /// connection before anything else is known of it).
    pub(crate) fn trusts(&self, peer: IpAddr) -> bool {
        self.routing.load().trusts(peer)
    }

    /// A new connection with no TLS name: `connection_named` without one.
    pub fn connection(self: &Arc<Self>, remote: SocketAddr) -> Arc<ConnState> {
        self.connection_named(remote, None)
    }

    /// A new connection, once its TLS handshake named `sni` (for the Host check; `None`: none, or
    /// plain HTTP): its facts, worked out with the routing in use now — which it keeps with
    /// WEB_RELOAD=lazy or drain. Made once per connection, after the handshake.
    pub fn connection_named(self: &Arc<Self>, remote: SocketAddr, sni: Option<&str>) -> Arc<ConnState> {
        self.connection_tls(remote, sni, None)
    }

    /// A new TLS connection, with what its handshake told: the name it asked for (`sni`) and the
    /// client's fingerprint (`ja4`).
    pub fn connection_tls(
        self: &Arc<Self>,
        remote: SocketAddr,
        sni: Option<&str>,
        ja4: Option<crate::ja4::Ja4>,
    ) -> Arc<ConnState> {
        let current = self.routing.load();
        let info = Arc::new(
            ConnInfo {
                remote,
                tls: self.tls,
                trusted: current.trusts(remote.ip()),
                sni: None,
                ja4,
            }
            .with_sni(sni),
        );
        let generation = current.generation;
        let pinned = self.mode.pins().then(|| arc_swap::Guard::into_inner(current));
        Arc::new(ConnState {
            state: self.clone(),
            info,
            pinned,
            generation,
            #[cfg(feature = "client-auth")]
            auth: None,
            #[cfg(feature = "client-auth")]
            client: None,
            under: None,
        })
    }

    /// A new TLS connection over TCP, whose handshake was under `params` (`None`: the port's
    /// configuration).
    fn connection_under(
        self: &Arc<Self>,
        remote: SocketAddr,
        sni: Option<&str>,
        ja4: Option<crate::ja4::Ja4>,
        params: Option<Arc<tls::Params>>,
    ) -> Arc<ConnState> {
        let mut conn = self.connection_tls(remote, sni, ja4);
        if let Some(conn) = Arc::get_mut(&mut conn) {
            conn.under = Some(params);
        }
        conn
    }

    /// A new TLS connection whose handshake was under a site's `client_auth`, with the
    /// certificate the client showed.
    #[cfg(feature = "client-auth")]
    fn connection_authenticated(
        self: &Arc<Self>,
        remote: SocketAddr,
        sni: Option<&str>,
        ja4: Option<crate::ja4::Ja4>,
        auth: Arc<crate::client_auth::Spec>,
        client: Option<Arc<crate::client_auth::ClientCert>>,
        params: Option<Arc<tls::Params>>,
    ) -> Arc<ConnState> {
        let mut conn = self.connection_under(remote, sni, ja4, params);
        if let Some(conn) = Arc::get_mut(&mut conn) {
            conn.auth = Some(auth);
            conn.client = client;
        }
        conn
    }

    /// With WEB_RELOAD=drain, when `conn` is to close after a reload (src/guard.rs `Retire`).
    pub(crate) fn retire(&self, conn: &ConnState) -> Option<crate::guard::Retire> {
        match self.mode {
            ReloadMode::Drain(window) => Some(crate::guard::Retire {
                reloads: self.reloads.subscribe(),
                generation: conn.generation,
                window,
            }),
            _ => None,
        }
    }
}

impl Routing {
    fn new(
        sites: Vec<Site>,
        trusted: Vec<IpNet>,
        strict: bool,
        client_ip_headers: Vec<HeaderName>,
        generation: u64,
    ) -> Routing {
        let index = crate::matcher::HostIndex::new(sites.iter().map(|site| site.hosts.as_slice()));
        let early_hints = sites
            .iter()
            .any(|site| emits_hints(&site.routes) || site.errors.as_deref().is_some_and(emits_hints));
        Routing {
            sites,
            index,
            trusted,
            strict,
            client_ip_headers,
            generation,
            early_hints,
        }
    }

    pub(crate) fn sites(&self) -> &[Site] {
        &self.sites
    }

    fn trusts(&self, peer: IpAddr) -> bool {
        self.trusted.iter().any(|n| n.contains(&peer))
    }

    /// The site for the request's host: the first, in order, that takes any host or names this
    /// one (exactly or by a wildcard). The host is looked at only when the first site names hosts.
    fn select(&self, parts: &http::request::Parts) -> Option<&Site> {
        let any = self.index.any().first().copied();
        if any == Some(0) {
            return self.sites.first();
        }
        let host = strip_port(hostport_of(parts));
        let named = self.index.lookup(host, |exact, wildcard| {
            exact.first().into_iter().chain(wildcard.first()).min().copied()
        });
        let first = any.into_iter().chain(named).min()?;
        self.sites.get(first as usize)
    }

    fn client_ip(&self, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
        for field in &self.client_ip_headers {
            let mut values = headers.get_all(field).iter().filter_map(|v| v.to_str().ok()).peekable();
            if values.peek().is_none() {
                continue;
            }
            if self.strict {
                // From the last value back (the nearest proxy's), with no list of them made.
                for value in headers.get_all(field).iter().rev().filter_map(|v| v.to_str().ok()) {
                    for part in value.rsplit(',') {
                        if let Some(ip) = parse_ip(part)
                            && !self.trusted.iter().any(|n| n.contains(&ip))
                        {
                            return ip;
                        }
                    }
                }
            } else if let Some(ip) = values.flat_map(|v| v.split(',')).find_map(parse_ip) {
                return ip;
            }
        }
        peer
    }
}

/// Every upstream a `reverse_proxy` of `sites` names (as written), their error routes included.
fn proxied(sites: &[Site]) -> Arc<[http::uri::Authority]> {
    fn walk(routes: &[Route], out: &mut Vec<http::uri::Authority>) {
        for route in routes {
            match &route.handler {
                Handler::Proxy(proxy) => {
                    for upstream in &proxy.upstreams {
                        if !out.contains(upstream) {
                            out.push(upstream.clone());
                        }
                    }
                }
                Handler::Subroute(routes) => walk(routes, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    for site in sites {
        walk(&site.routes, &mut out);
        if let Some(errors) = &site.errors {
            walk(errors, &mut out);
        }
    }
    out.into()
}

/// A `respond 103` among `routes`, subroutes included.
fn emits_hints(routes: &[Route]) -> bool {
    routes.iter().any(|route| match &route.handler {
        Handler::Respond {
            status: Some(StatusCode::EARLY_HINTS),
            ..
        } => true,
        Handler::Subroute(routes) => emits_hints(routes),
        _ => false,
    })
}

/// An address from a client IP header: bare, with a port, bracketed IPv6, with a zone.
fn parse_ip(part: &str) -> Option<IpAddr> {
    let part = part.trim();
    if let Ok(ip) = part.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Ok(addr) = part.parse::<SocketAddr>() {
        return Some(addr.ip().to_canonical());
    }
    let host = part.trim_start_matches('[');
    let host = host.split(']').next().unwrap_or(host);
    host.split('%')
        .next()?
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

/// How a request is answered.
enum Way {
    /// A file's ready answer (src/memo.rs).
    Ready(Response<Body>),
    /// The handler chain, and the site's `handle_errors` routes.
    Chain(Arc<[Route]>, Option<Arc<[Route]>>),
}

/// A request check's refusal, with the site's `handle_errors` routes when it is to go through them.
type Refusal = (Response<Body>, Option<Arc<[Route]>>);

/// The `handle_errors` routes of the site a request is for, looked up again: for a request a
/// check refused when a ready answer had been found, which carries no routes.
fn errors_of(connection: &ConnState, parts: &http::request::Parts) -> Option<Arc<[Route]>> {
    let current;
    let routing: &Routing = match &connection.pinned {
        Some(pinned) => pinned,
        None => {
            current = connection.state.routing.load();
            &current
        }
    };
    routing.select(parts).and_then(|site| site.errors.clone())
}

/// Marks a request the server makes of its own routes (an API spec given as a path, src/apifw):
/// the request checks and the Host check pass it by. Only set in the process; a client cannot.
#[derive(Debug, Clone, Copy)]
pub struct InternalRequest;

/// Handles one request on any protocol, with its log line bound to the response body (for a
/// request the server makes of itself, src/extensions.rs; the protocols take `handle_with_log`).
pub async fn handle(connection: Arc<ConnState>, request: Request<Body>) -> Response<Body> {
    let (response, log) = handle_with_log(connection, request).await;
    match log {
        Some(log) => response.map(|body| boxed(Tracked::new(body, None, Some(log)))),
        None => response,
    }
}

/// Handles one request on any protocol. With it, when the site logs, what writes the access log
/// line once the response body has been sent: the caller puts it in the body's wrapper it makes
/// anyway (src/guard.rs `Tracked`), so no body is boxed for logging.
pub async fn handle_with_log(connection: Arc<ConnState>, request: Request<Body>) -> (Response<Body>, Option<Logged>) {
    let started = Instant::now();
    let (mut parts, body) = request.into_parts();
    let remote = connection.info.remote;
    let version = parts.version;
    // A request the server makes of itself (src/apifw: a spec given as a path) passes the Host
    // checks by.
    let internal = parts.extensions.get::<InternalRequest>().is_some();
    // HTTP/1.1 heads are only bounded by hyper's buffer (~400 KiB); HTTP/2 and HTTP/3 refused
    // more than this before (431), by the same count.
    if field_section_size(&parts.headers) > connection.state.max_header {
        return (
            refused(&connection.state, version, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
            None,
        );
    }
    // WebSocket over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) goes on as the HTTP/1.1 handshake
    // it stands for; another protocol asked for the same way is not spoken here (501, as RFC
    // 9220 has it).
    let over_connect = match websocket_connect(&mut parts) {
        Ok(over_connect) => over_connect,
        Err(()) => return (refused(&connection.state, version, StatusCode::NOT_IMPLEMENTED), None),
    };
    // A host that is no name or address, or a Host and an authority that differ: 400 before
    // anything reads it (Caddy 2.11.8 and 2.11.9).
    if !internal && crate::handler::bad_host(&parts) {
        return (refused(&connection.state, version, StatusCode::BAD_REQUEST), None);
    }
    // The fields the client's Connection names are its connection's own: gone before anything
    // reads the request or sets a field of the same name (HTTP/2 and HTTP/3 have no such field).
    if !internal {
        crate::proxy::settle_connection(&mut parts.headers);
    }
    // A Host served with another certificate than the connection's gets 421 (RFC 9110 §15.5.20).
    let misdirected = !internal && connection.state.misdirected(&connection.info, &parts);
    // The site, in the connection's routing (WEB_RELOAD=lazy, drain) or in the port's as it is now; what
    // the request needs of it is taken out, so that nothing holds the routing across an await.
    let picked = {
        let current;
        let routing: &Routing = match &connection.pinned {
            Some(pinned) => pinned,
            None => {
                current = connection.state.routing.load();
                &current
            }
        };
        let conn = if routing.generation == connection.generation {
            connection.info.clone()
        } else {
            connection.info_under(routing)
        };
        let client_ip = if conn.trusted {
            routing.client_ip(&parts.headers, remote.ip())
        } else {
            remote.ip()
        };
        routing.select(&parts).map(|site| {
            let way = match site.answers.load().as_ref().and_then(|answers| answers.answer(&parts)) {
                Some(response) => Way::Ready(response),
                None => Way::Chain(site.routes.clone(), site.errors.clone()),
            };
            // `client_auth`: `Some` for a site that has one, and whether this connection's
            // handshake was under it.
            #[cfg(feature = "client-auth")]
            let guarded = site
                .client_auth
                .as_ref()
                .map(|spec| connection.authenticated_under(spec));
            #[cfg(not(feature = "client-auth"))]
            let guarded: Option<bool> = None;
            // `tls { protocols, ciphers, curves }`: a handshake under another site's is as one
            // under another policy.
            let guarded = if connection.under_other(site) {
                Some(false)
            } else {
                guarded
            };
            // The log's two enums by value: no count on the site touched.
            (
                conn,
                client_ip,
                site.log.as_deref().copied(),
                way,
                routing.generation,
                guarded,
            )
        })
    };
    let state = &connection.state;
    let Some((conn, client_ip, log, way, generation, guarded)) = picked else {
        // Like Caddy: a host no site serves gets an empty 200.
        let mut response = Response::new(crate::body::empty());
        if misdirected {
            *response.status_mut() = StatusCode::MISDIRECTED_REQUEST;
        }
        if over_connect {
            response = connect_answer(state, version, response);
        }
        common_headers(state, version, &mut response);
        return (response, None);
    };
    // A site with `client_auth` answers only a connection whose handshake was under its policy:
    // one opened for another name and reused for this host, or HTTP/3, gets 421, and the client
    // asks again on a connection of its own. So does a site with TLS parameters of its own
    // (`protocols`, `ciphers`, `curves`) over TCP. The certificate goes with the request, for
    // the placeholders, the checks and the modules.
    let misdirected = misdirected || (!internal && guarded == Some(false));
    #[cfg(feature = "client-auth")]
    if guarded == Some(true)
        && let Some(client) = &connection.client
    {
        parts.extensions.insert(client.clone());
    }
    // The request's id (src/reqid.rs), when a line may name it: the site logs, or a check may.
    // In the request's extensions for the checks, the modules and `{http.request.id}`.
    let id = (log.is_some() || state.hooks.ids).then(|| crate::reqid::RequestId::next(&parts.headers, conn.trusted));
    if let Some(id) = &id {
        parts.extensions.insert(id.clone());
    }
    // What the access log needs, as cheap copies, and only when the site logs.
    let info = log.as_ref().map(|_| RequestInfo {
        id,
        remote,
        client_ip,
        proto: proto_name(version),
        // As sent: a WebSocket opened over HTTP/2 is a CONNECT.
        method: if over_connect {
            http::Method::CONNECT
        } else {
            parts.method.clone()
        },
        host: parts.headers.get(http::header::HOST).cloned(),
        uri: parts.uri.clone(),
        started,
    });
    // A request that may become a tunnel (src/proxy.rs) takes with it what the tunnel needs once
    // the request is over: the reloads of this port, to close after one (`stream_close_delay`),
    // and the site's log, for the line of its close.
    if parts.extensions.get::<hyper::upgrade::OnUpgrade>().is_some()
        || parts.extensions.get::<crate::tunnel::OverStream>().is_some()
    {
        parts.extensions.insert(crate::guard::Reloads {
            reloads: state.reloads.subscribe(),
            generation,
            upstreams: state.upstreams.subscribe(),
        });
        if let (Some(log), Some(info)) = (&log, &info) {
            parts
                .extensions
                .insert(crate::accesslog::TunnelLog::new(*log, info.clone()));
        }
    }
    // Refused before the routes and ready answers: a Host of another certificate (421), then by
    // the request checks. A refusal that asks for the site's error page (`ErrorPage`) goes
    // through its `handle_errors` routes, as a handler's own failure does; the others go out as
    // they are.
    let mut refused: Option<Refusal> = None;
    let (way, body) = if misdirected {
        let mut response = Response::new(crate::body::empty());
        *response.status_mut() = StatusCode::MISDIRECTED_REQUEST;
        (Way::Ready(response), crate::body::empty())
    } else if !internal {
        let client = Client {
            ip: client_ip,
            conn: &conn,
            at: At::Routes,
        };
        match state.hooks.request.check(&mut parts, body, client).await {
            Ok(body) => (way, body),
            Err(response) => {
                let errors = match &way {
                    _ if response.extensions().get::<ErrorPage>().is_none() => None,
                    Way::Chain(_, errors) => errors.clone(),
                    // A ready answer carries no error routes: the site is looked up again, on a
                    // refusal only.
                    Way::Ready(_) => errors_of(&connection, &parts),
                };
                refused = Some((response, errors));
                (way, crate::body::empty())
            }
        }
    } else {
        (way, body)
    };
    let mut response = match refused {
        Some((response, Some(errors))) => {
            // Through the site's error routes, as a handler's failure: the request as sent goes
            // with it.
            let mut ctx = Ctx::new(conn.clone(), parts, crate::body::empty(), client_ip);
            ctx.for_errors = true;
            let response = ctx.respond(response);
            let mut response = ctx.failed(response, None);
            let sent = response.extensions_mut().remove::<SentRequest>();
            match (response.extensions().get::<Failed>(), sent) {
                (Some(Failed(error)), Some(SentRequest(original))) => {
                    let error = error.clone();
                    crate::handler::handle_error(&errors, conn, *original, client_ip, error, response).await
                }
                _ => response,
            }
        }
        Some((response, None)) => response,
        None => match way {
            Way::Ready(response) => response,
            Way::Chain(routes, errors) => {
                // With `handle_errors`, a failure brings the request as sent back with it.
                let kept = errors.map(|errors| (errors, conn.clone()));
                let mut ctx = Ctx::new(conn, parts, body, client_ip);
                ctx.for_errors = kept.is_some();
                if !internal {
                    ctx.upstream_hooks = state.hooks.upstream.as_ref();
                    ctx.server_hooks = Some(state.hooks);
                }
                let mut response = Next::start(routes).walk(ctx).await;
                let sent = response.extensions_mut().remove::<SentRequest>();
                match (kept, response.extensions().get::<Failed>(), sent) {
                    (Some((errors, conn)), Some(Failed(error)), Some(SentRequest(original))) => {
                        let error = error.clone();
                        crate::handler::handle_error(&errors, conn, *original, client_ip, error, response).await
                    }
                    _ => response,
                }
            }
        },
    };
    if over_connect {
        response = connect_answer(state, version, response);
    }
    common_headers(state, version, &mut response);
    // HTTP/3 asks for no client certificate (src/client_auth.rs): not offered for such a site.
    if guarded.is_some() {
        response.headers_mut().remove(http::header::ALT_SVC);
    }
    let status = response.status().as_u16();
    let log = match (log, info) {
        (Some(log), Some(info)) => Some(Logged::new(log, info, status)),
        _ => None,
    };
    (response, log)
}

/// WebSocket over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220): a CONNECT with `:protocol` = `websocket` is the HTTP/1.1
/// handshake said another way, and is turned into it here — a GET with `Connection: Upgrade`,
/// `Upgrade: websocket` and a key of the server's own — so that the routes, the request checks,
/// the modules and the upstream all see the handshake they know. `Ok(true)`: it was one, and its
/// answer goes back through `connect_answer`; `Err`: a CONNECT for another protocol.
fn websocket_connect(parts: &mut http::request::Parts) -> Result<bool, ()> {
    if parts.method != http::Method::CONNECT {
        return Ok(false);
    }
    let websocket = match parts.version {
        Version::HTTP_2 => match parts.extensions.remove::<hyper::ext::Protocol>() {
            Some(protocol) => protocol.as_ref().eq_ignore_ascii_case(b"websocket"),
            None => return Ok(false),
        },
        // Over HTTP/3 (RFC 9220) the same request, read by the h3 crate.
        Version::HTTP_3 => match parts.extensions.remove::<h3::ext::Protocol>() {
            Some(protocol) => protocol == h3::ext::Protocol::WEBSOCKET,
            None => return Ok(false),
        },
        _ => return Ok(false),
    };
    if !websocket {
        return Err(());
    }
    parts.method = http::Method::GET;
    let headers = &mut parts.headers;
    headers.insert(http::header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(http::header::SEC_WEBSOCKET_KEY, websocket_key());
    headers
        .entry(http::header::SEC_WEBSOCKET_VERSION)
        .or_insert(HeaderValue::from_static("13"));
    Ok(true)
}

/// A `Sec-WebSocket-Key`: 16 random bytes in base64 (RFC 6455 §4.1). HTTP/2 has no such field; the
/// upstream's handshake asks for one, and its answer to it stays between the upstream and here.
fn websocket_key() -> HeaderValue {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut key = [0u8; 16];
    // Not a secret (it guards against caches that replay, not against anyone): bytes that differ
    // will do when the system gives no random ones.
    if aws_lc_rs::rand::fill(&mut key).is_err() {
        use std::hash::BuildHasher;
        let bits = std::hash::RandomState::new().hash_one(Instant::now());
        key[..8].copy_from_slice(&bits.to_be_bytes());
    }
    let mut text = [b'='; 24];
    for (chunk, out) in key.chunks(3).zip(text.chunks_mut(4)) {
        let bits = u32::from(chunk[0]) << 16
            | u32::from(chunk.get(1).copied().unwrap_or(0)) << 8
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for (i, slot) in out.iter_mut().enumerate().take(chunk.len() + 1) {
            *slot = ALPHABET[(bits >> (18 - 6 * i)) as usize & 63];
        }
    }
    HeaderValue::from_bytes(&text).expect("base64 is visible ASCII")
}

/// The answer to a WebSocket handshake that came as an HTTP/2 CONNECT (`websocket_connect`). The
/// switch (101) is said as HTTP/2 says it: 200, without the fields of the HTTP/1.1 handshake.
/// Any other 2xx would tell the client its tunnel is open when nothing switched (a path that is
/// no WebSocket: a file, a `respond`, an upstream that took the handshake for a plain GET): 501
/// in its place. The rest (a 403, a 502) goes out as it is.
fn connect_answer(state: &ServerState, version: Version, mut response: Response<Body>) -> Response<Body> {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        *response.status_mut() = StatusCode::OK;
        let headers = response.headers_mut();
        headers.remove(http::header::CONNECTION);
        headers.remove(http::header::UPGRADE);
        headers.remove(http::header::SEC_WEBSOCKET_ACCEPT);
        return response;
    }
    if response.status().is_success() {
        return refused(state, version, StatusCode::NOT_IMPLEMENTED);
    }
    response
}

/// The request, whose head came now, with its body under the limits of `pace`: a client that
/// stops sending it for the idle time, or sends it slower than the least rate, or not whole in
/// the time it has, ends the body with an error, and the handler reading it (the proxy) answers
/// 408 (src/guard.rs `StalledBody`).
pub fn stall_limited(request: Request<Body>, pace: crate::config::Pace) -> Request<Body> {
    // A body already complete (none: most requests) never stalls: left as it is, nothing marked.
    if http_body::Body::is_end_stream(request.body()) {
        return request;
    }
    request.map(|body| boxed(crate::guard::StalledBody::new(body, pace)))
}

/// What every response gets: `Date` from the shared clock (a proxied response keeps the upstream's,
/// as in Caddy; hyper's own date is left for the error responses it writes itself) and, with
/// HTTP/3 on, `Alt-Svc` over TCP.
/// A request refused before the routes, for what its head is: empty, and on HTTP/1.x the last
/// on its connection (what else the client sent cannot be trusted to frame the next one).
fn refused(state: &ServerState, version: Version, status: StatusCode) -> Response<Body> {
    let mut response = Response::new(crate::body::empty());
    *response.status_mut() = status;
    if version <= Version::HTTP_11 {
        response
            .headers_mut()
            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    }
    common_headers(state, version, &mut response);
    response
}

/// The size of a request's header fields as HTTP/2 and HTTP/3 count it: name, value and 32 bytes
/// of each (RFC 9113 §6.5.2).
fn field_section_size(headers: &http::HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 32)
        .sum()
}

fn common_headers(state: &ServerState, version: Version, response: &mut Response<Body>) {
    let headers = response.headers_mut();
    headers.entry(http::header::DATE).or_insert_with(crate::date::now);
    if version != Version::HTTP_3
        && let Some(alt_svc) = state.alt_svc
    {
        headers.insert(http::header::ALT_SVC, HeaderValue::from_static(alt_svc));
    }
}

fn proto_name(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// A started server: its bound addresses, how to reload and how to stop it.
pub struct Running {
    /// Configured port → bound TCP address (and the QUIC one when HTTP/3 is on).
    pub bound: Vec<(u16, SocketAddr, Option<SocketAddr>)>,
    /// Ready answers prepared, over every site (src/memo.rs).
    pub ready: Ready,
    stop: watch::Sender<bool>,
    /// Open connections per port: shutdown waits for them.
    admissions: Vec<Arc<Admission>>,
    tasks: Vec<JoinHandle<()>>,
    quic: Vec<quinn::Endpoint>,
    /// Each port as started: what a reload may change (its routing, its certificates) and what it
    /// may not (`Shape`).
    ports: Vec<Port>,
    /// The site roots in memory, which a reload takes over (src/files.rs `Loader::reusing`).
    stores: Vec<Arc<crate::files::FileStore>>,
    watcher: Option<crate::watch::Watcher>,
    /// The `reverse_proxy`s of the configuration in place: what a reload replaces, for what the
    /// cache keeps of them (src/cache.rs `reloaded`).
    #[cfg(feature = "proxy-cache")]
    proxies: Vec<Arc<crate::proxy::ReverseProxy>>,
}

struct Port {
    shape: Shape,
    state: Arc<ServerState>,
    resolver: Option<Arc<CertResolver>>,
    /// What the `client_auth` policies of a reload are built over.
    #[cfg(feature = "client-auth")]
    base: Option<crate::client_auth::Base>,
    /// What the sites' own TLS configurations of a reload are built over (src/tls.rs
    /// `Variants`): the protocols offered and the ticket keys.
    alpn: Vec<Vec<u8>>,
    ticket_keys: Option<Arc<crate::tickets::TicketKeys>>,
    /// The HTTP/3 endpoint and the curves its configuration was made with: a reload that
    /// changes those the sites have in common gives it a new one.
    quic: Option<(quinn::Endpoint, Option<Vec<rustls::NamedGroup>>)>,
}

/// What a port was started with that only a restart can change: its listening sockets, TLS or
/// not, its protocols (and so its QUIC endpoint), limits, threads and reload mode.
#[derive(Debug, Clone, PartialEq)]
struct Shape {
    port: u16,
    tls: bool,
    /// `strict_sni_host`: the Host check is set up with the port's certificates.
    strict_host: bool,
    protocols: Protocols,
    limits: Limits,
    per_core: bool,
    workers: Option<usize>,
    reload: ReloadMode,
}

impl Shape {
    fn of(server: &ServerConfig) -> Shape {
        Shape {
            port: server.port,
            tls: server.tls.is_some(),
            strict_host: server.strict_host,
            protocols: server.protocols,
            limits: server.limits,
            per_core: server.per_core,
            workers: server.workers,
            reload: server.reload,
        }
    }

    /// What differs from `new`, for the refusal.
    fn differences(&self, new: &Shape) -> Vec<&'static str> {
        let mut what = Vec::new();
        if self.tls != new.tls {
            what.push("TLS on or off");
        }
        if self.strict_host != new.strict_host {
            what.push("strict_sni_host");
        }
        if self.protocols != new.protocols {
            what.push("protocols");
        }
        if self.limits != new.limits {
            what.push("timeouts or limits");
        }
        if self.per_core != new.per_core || self.workers != new.workers {
            what.push("threads");
        }
        if self.reload != new.reload {
            what.push("WEB_RELOAD");
        }
        what
    }
}

/// What preparing the ready answers gave and cost.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ready {
    /// Paths answered without the handler chain.
    pub paths: usize,
    /// Distinct answers held.
    pub answers: usize,
    /// Memory they hold (src/memo.rs `Answers::bytes`; the bodies are the files').
    pub bytes: u64,
    pub millis: u64,
}

impl Running {
    /// The hooks every port shares (one set per process): a reload stages and commits the checks
    /// read from their own files through them (src/checkfile.rs).
    pub fn hooks(&self) -> Option<&'static Hooks> {
        self.ports.first().map(|p| p.state.hooks)
    }

    /// The certificate resolvers of the TLS ports (the ACME thread tells them of new files).
    #[cfg(feature = "acme")]
    pub(crate) fn resolvers(&self) -> Vec<Arc<CertResolver>> {
        self.ports.iter().filter_map(|p| p.resolver.clone()).collect()
    }

    /// The site roots in memory (for loading a new configuration that takes them over).
    pub fn stores(&self) -> Vec<Arc<crate::files::FileStore>> {
        self.stores.clone()
    }

    /// Puts a new configuration in place without dropping a connection: each port's sites, trusted
    /// proxies and client IP headers are replaced whole, its certificates read again, and the files
    /// watched are the new configuration's. Requests under way finish with the configuration they
    /// started with. The ports must stay as they are (`Shape`): what only a restart can change is
    /// refused, and the running configuration stays — as it does when anything else fails.
    pub async fn reload(&mut self, config: Config) -> Result<Ready> {
        // The request checks stay as they started: the new routes must still send to the upstreams
        // they are bound to.
        if let Some(port) = self.ports.first() {
            port.state.hooks.bound_within(&config.upstreams())?;
        }
        // The new configuration's upstream names, resolved before it is taken (src/dns.rs).
        crate::dns::begin(&config)?;
        crate::health::begin(&config);
        #[cfg(feature = "proxy-cache")]
        let proxies = config.proxies();
        #[cfg(feature = "acme")]
        let acme = config.acme.clone();
        let Config {
            servers,
            stores,
            watch,
            max_memory,
            log_policy,
            ..
        } = config;
        let ports: Vec<u16> = self.ports.iter().map(|p| p.shape.port).collect();
        let mut new_ports: Vec<u16> = servers.iter().map(|s| s.port).collect();
        new_ports.sort_unstable();
        let mut old_ports = ports.clone();
        old_ports.sort_unstable();
        if new_ports != old_ports {
            anyhow::bail!("the ports changed ({old_ports:?} to {new_ports:?}); restart to listen on others");
        }
        let mut placed = Vec::new();
        // The `client_auth` policies of each port's new sites, in the order of `placed`: read (and
        // their URLs asked) now, so that a file that cannot be read stops the reload.
        #[cfg(feature = "client-auth")]
        let mut policies = Vec::new();
        let mut variants = Vec::new();
        let mut quic = Vec::new();
        for server in servers {
            let i = ports.iter().position(|p| *p == server.port).expect("the same ports");
            let what = self.ports[i].shape.differences(&Shape::of(&server));
            if !what.is_empty() {
                anyhow::bail!("port {}: {} changed; restart to apply", server.port, what.join(", "));
            }
            // Read now, installed with the rest: a certificate that cannot be read stops the reload.
            let certificates = match (&server.tls, &self.ports[i].resolver) {
                (Some(specs), Some(_)) => Some(CertResolver::read(specs, &tls::provider())?),
                _ => None,
            };
            #[cfg(feature = "client-auth")]
            policies.push(match &self.ports[i].base {
                Some(base) => {
                    let previous = self.ports[i].state.policies.load_full();
                    crate::client_auth::Policies::build(
                        server.sites.iter().map(|site| {
                            (
                                site.hosts.as_slice(),
                                site.client_auth.as_ref(),
                                site.tls_params.as_ref(),
                            )
                        }),
                        base,
                        previous.as_deref(),
                    )
                    .await?
                }
                None => None,
            });
            // The sites' own TLS configurations, and HTTP/3's when the curves the sites have in
            // common changed: made now, so that one that cannot be made stops the reload.
            let port = &self.ports[i];
            variants.push(match &port.resolver {
                Some(resolver) => tls::Variants::build(
                    server
                        .sites
                        .iter()
                        .map(|site| (site.hosts.as_slice(), site.tls_params.as_ref())),
                    resolver,
                    &port.alpn,
                    port.ticket_keys.as_ref(),
                    port.state.variants.load_full().as_deref(),
                )?,
                None => None,
            });
            quic.push(match (&port.quic, &port.resolver) {
                (Some((_, curves)), Some(resolver)) => {
                    let common = tls::common_curves(server.sites.iter().map(|site| site.tls_params.as_ref()))
                        .with_context(|| format!("port {}", server.port))?;
                    if common == *curves {
                        None
                    } else {
                        Some((quic_config(resolver.clone(), common.as_deref())?, common))
                    }
                }
                _ => None,
            });
            placed.push((i, server, certificates));
        }
        #[cfg(feature = "client-auth")]
        let mut policies = policies.into_iter();
        let mut variants = variants.into_iter();
        let mut quic = quic.into_iter();
        // The ready answers of the new sites, worked out on every CPU before anything changes.
        let tls_of: Vec<bool> = placed.iter().map(|(i, ..)| self.ports[*i].shape.tls).collect();
        let (placed, ready) = tokio::task::spawn_blocking(move || {
            let mut ready = Ready::default();
            for ((_, server, _), tls) in placed.iter_mut().zip(tls_of) {
                for site in &mut server.sites {
                    prepare_answers(server.port, site, tls, &mut ready);
                }
            }
            (placed, ready)
        })
        .await
        .context("preparing the ready answers")?;
        for (i, server, certificates) in placed {
            if let (Some((config, curves)), Some((endpoint, with))) = (quic.next().flatten(), &mut self.ports[i].quic) {
                endpoint.set_server_config(Some(config));
                *with = curves;
            }
            let port = &self.ports[i];
            let state = &port.state;
            let generation = state.routing.load().generation + 1;
            let named = proxied(&server.sites);
            // Before the routing: a handshake that finds the new policy and a request that finds
            // the old site is answered 421 and comes again, never let in under the wrong one.
            #[cfg(feature = "client-auth")]
            state.policies.store(policies.next().flatten().map(Arc::new));
            state.variants.store(variants.next().flatten().map(Arc::new));
            let old = state.routing.swap(Arc::new(Routing::new(
                server.sites,
                server.trusted_proxies,
                server.trusted_strict,
                server.client_ip_headers,
                generation,
            )));
            // WEB_RELOAD=lazy or drain: connections keep the old routing while they are open (also
            // one being accepted right now, which may not hold it yet: kept whatever its count).
            if state.mode.pins() {
                let mut retired = state.retired.lock().unwrap_or_else(PoisonError::into_inner);
                retired.retain(|routing| routing.strong_count() > 0);
                retired.push(Arc::downgrade(&old));
            }
            if let (Some(resolver), Some(certificates)) = (&port.resolver, certificates) {
                resolver.install(certificates);
            }
            // The tunnels to an upstream the new routing no longer names close now.
            state.upstreams.send_replace(named);
            // With drain, the connections on older routings now draw their moment to close.
            state.reloads.send_replace(generation);
        }
        // What the cache keeps goes on with the new configuration's proxies (src/cache.rs).
        #[cfg(feature = "proxy-cache")]
        {
            let old = std::mem::replace(&mut self.proxies, proxies);
            crate::cache::reloaded(&old, &self.proxies);
        }
        // The files watched are the new configuration's (the roots it kept are looked at again at
        // once, as at startup).
        if let Some(watcher) = self.watcher.take() {
            watcher.stop();
        }
        let states: Vec<Arc<ServerState>> = self.ports.iter().map(|p| p.state.clone()).collect();
        self.watcher = crate::watch::start(watch, &stores, &states, max_memory);
        self.stores = stores;
        self.ready = ready;
        crate::privacy::install(log_policy);
        #[cfg(feature = "acme")]
        if let Some(settings) = acme {
            crate::acme::start(settings, self.resolvers());
        }
        Ok(ready)
    }

    /// Stops accepting, lets open requests finish (up to `grace`), then closes everything.
    pub async fn shutdown(self, grace: Duration) {
        if let Some(watcher) = &self.watcher {
            watcher.stop();
        }
        let _ = self.stop.send(true);
        // The accept loops stop at once; open connections are asked to finish (GOAWAY).
        for task in self.tasks {
            let _ = task.await;
        }
        let admissions = self.admissions;
        let quic = self.quic;
        let wait = async move {
            for admission in &admissions {
                admission.all_closed().await;
            }
            for endpoint in &quic {
                endpoint.wait_idle().await;
            }
        };
        if tokio::time::timeout(grace, wait).await.is_err() {
            tracing::warn!(
                grace_secs = grace.as_secs(),
                "connections still open after the grace period; closing them"
            );
        }
    }
}

pub async fn start(config: Config) -> Result<Running> {
    crate::date::start();
    crate::privacy::install(config.log_policy.clone());
    let (stop, _) = watch::channel(false);
    let mut running = Running {
        bound: Vec::new(),
        ready: Ready::default(),
        stop,
        admissions: Vec::new(),
        tasks: Vec::new(),
        quic: Vec::new(),
        ports: Vec::new(),
        stores: Vec::new(),
        watcher: None,
        #[cfg(feature = "proxy-cache")]
        proxies: config.proxies(),
    };
    crate::extensions::check_bindings(&config)?;
    let hooks = Hooks::new(&config);
    // What the extensions do once the server runs (src/extensions.rs): begun before the servers
    // take the configuration, finished with their states.
    let started = crate::extensions::Started::begin(&config)?;
    for server in config.servers {
        start_server(server, &mut running, hooks).await?;
    }
    let states: Vec<Arc<ServerState>> = running.ports.iter().map(|p| p.state.clone()).collect();
    started.finish(&states)?;
    #[cfg(feature = "acme")]
    if let Some(settings) = config.acme.clone() {
        crate::acme::start(settings, running.resolvers());
    }
    running.watcher = crate::watch::start(config.watch, &config.stores, &states, config.max_memory);
    running.stores = config.stores;
    Ok(running)
}

/// Works out a site's ready answers (src/memo.rs; it blocks until done), counted in `ready`.
fn prepare_answers(port: u16, site: &mut Site, tls: bool, ready: &mut Ready) {
    let started = Instant::now();
    if let Some(answers) = crate::memo::Answers::prepare(&site.routes, tls) {
        let millis = started.elapsed().as_millis() as u64;
        let bytes = answers.bytes();
        tracing::info!(
            port,
            hosts = ?site.hosts,
            paths = answers.paths(),
            answers = answers.answers(),
            memory_kib = bytes / 1024,
            ms = millis,
            "ready answers for the site's files"
        );
        ready.paths += answers.paths();
        ready.answers += answers.answers();
        ready.bytes += bytes;
        ready.millis += millis;
        site.answers.store(Some(Arc::new(answers)));
    } else {
        tracing::info!(
            port,
            hosts = ?site.hosts,
            "no ready answers: the site's routes look at more than the path"
        );
    }
}

/// Listening sockets for a port: on Unix `workers` of them (`None`: one per CPU, at most 64) with
/// SO_REUSEPORT, each with its own accept loop — the kernel spreads new connections over them, and
/// another process can bind the port while this one finishes (restarts without a gap). Dual-stack
/// `[::]` when available, else `0.0.0.0`. Also returns the socket options the system refused
/// (src/sockets.rs).
fn bind_tcp(port: u16, limits: &Limits, workers: Option<usize>) -> Result<(Vec<TcpListener>, Vec<String>)> {
    let count = if cfg!(unix) {
        workers.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()).min(64))
    } else {
        1
    };
    let listen = |address: SocketAddr| crate::sockets::tcp_listener(address, limits);
    let ((first, refused), family) = match listen(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)) {
        Ok(listener) => (listener, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        Err(_) => (
            listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
                .with_context(|| format!("cannot listen on port {port}"))?,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ),
    };
    // Port 0 (tests): the others join the port the first one got.
    let port = first.local_addr()?.port();
    let mut listeners = vec![first];
    for _ in 1..count {
        let (listener, _) =
            listen(SocketAddr::new(family, port)).with_context(|| format!("cannot listen on port {port}"))?;
        listeners.push(listener);
    }
    Ok((listeners, refused))
}

fn bind_quic(port: u16, config: quinn::ServerConfig) -> Result<quinn::Endpoint> {
    let bound = crate::sockets::udp_socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
        .or_else(|_| crate::sockets::udp_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)));
    let (socket, receive, send) = bound.with_context(|| format!("cannot listen on UDP port {port} (HTTP/3)"))?;
    tracing::info!(port, receive_buffer = receive, send_buffer = send, "HTTP/3 socket");
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .with_context(|| format!("cannot serve HTTP/3 on UDP port {port}"))
}

/// The QUIC configuration of a port: TLS 1.3 with the port's certificates, the `curves` its
/// sites have in common when they name any, and the limits of a connection.
fn quic_config(resolver: Arc<CertResolver>, curves: Option<&[rustls::NamedGroup]>) -> Result<quinn::ServerConfig> {
    let params = curves.map(|curves| tls::Params {
        curves: Some(curves.to_vec()),
        ..tls::Params::default()
    });
    let tls_config = tls::server_config(resolver, &[b"h3"], true, None, None, params.as_ref())?;
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config).context("QUIC TLS configuration")?;
    let mut quic_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    // Handshakes waiting to be accepted, and the packets they may buffer (quinn: 65536, 100 MB).
    quic_config.max_incoming(4096).incoming_buffer_size_total(32 << 20);
    if let Some(transport) = Arc::get_mut(&mut quic_config.transport) {
        transport.max_concurrent_bidi_streams(250u32.into());
        // Request bodies the server has not read yet, on all the streams of a connection:
        // quinn bounds a stream (1.25 MB) and not the connection, which with 250 streams is
        // 300 MB a client may have held for it.
        transport.receive_window(QUIC_RECEIVE_WINDOW.into());
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().expect("small duration")));
    }
    Ok(quic_config)
}

async fn start_server(server: ServerConfig, running: &mut Running, hooks: &'static Hooks) -> Result<()> {
    let shape = Shape::of(&server);
    let ServerConfig {
        port,
        tls,
        strict_sni,
        ticket_keys,
        strict_host,
        protocols,
        trusted_proxies,
        trusted_strict,
        client_ip_headers,
        limits,
        per_core,
        workers,
        reload,
        mut sites,
    } = server;
    let admission = Admission::new(&limits);
    for site in &mut sites {
        prepare_answers(port, site, tls.is_some(), &mut running.ready);
    }
    running.admissions.push(admission.clone());
    let (listeners, refused) = bind_tcp(port, &limits, workers)?;
    for option in &refused {
        tracing::warn!(port, option = %option, "socket option not available; the system's default stays");
    }
    let tcp_addr = listeners[0].local_addr()?;
    let bound_port = tcp_addr.port();

    let mut acceptor = None;
    #[cfg(feature = "client-auth")]
    let mut base = None;
    let mut tls_config = None;
    let mut variants = None;
    let mut port_alpn = Vec::new();
    let mut quic_resolver = None;
    let mut port_resolver = None;
    let mut host_check = None;
    if let Some(specs) = tls {
        let resolver = Arc::new(CertResolver::new(specs, strict_sni, &tls::provider())?);
        tls::watch(resolver.clone());
        port_resolver = Some(resolver.clone());
        if strict_host {
            host_check = Some(resolver.clone());
        }
        let mut alpn: Vec<&[u8]> = Vec::new();
        if protocols.h2 {
            alpn.push(b"h2");
        }
        if protocols.h1 {
            alpn.push(b"http/1.1");
        }
        // TLS-ALPN-01 (src/acme): offered so that a validation handshake can ask for it; the
        // resolver answers it only for a host with a challenge up.
        #[cfg(feature = "acme")]
        alpn.push(crate::acme::challenge::ALPN);
        let config = Arc::new(tls::server_config(
            resolver.clone(),
            &alpn,
            false,
            ticket_keys.clone(),
            None,
            None,
        )?);
        tls_config = Some(config.clone());
        port_alpn = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        variants = tls::Variants::build(
            sites
                .iter()
                .map(|site| (site.hosts.as_slice(), site.tls_params.as_ref())),
            &resolver,
            &port_alpn,
            ticket_keys.as_ref(),
            None,
        )?;
        #[cfg(feature = "client-auth")]
        {
            base = Some(crate::client_auth::Base {
                resolver: resolver.clone(),
                alpn: port_alpn.clone(),
                params: None,
            });
        }
        // For the life of the process (a reload changes the certificates through the resolver, not
        // this): borrowed by every connection, cloned by none.
        let leaked: &'static TlsAcceptor = Box::leak(Box::new(TlsAcceptor::from(config)));
        acceptor = Some(leaked);
        if protocols.h3 {
            quic_resolver = Some(resolver);
        }
    }
    let state_tls = acceptor.is_some();
    #[cfg(feature = "client-auth")]
    let policies = match &base {
        Some(base) => {
            crate::client_auth::Policies::build(
                sites.iter().map(|site| {
                    (
                        site.hosts.as_slice(),
                        site.client_auth.as_ref(),
                        site.tls_params.as_ref(),
                    )
                }),
                base,
                None,
            )
            .await?
        }
        None => None,
    };
    // HTTP/3 has one configuration for the port's sites: the curves they have in common.
    let quic_curves = match &quic_resolver {
        Some(_) => tls::common_curves(sites.iter().map(|site| site.tls_params.as_ref()))
            .with_context(|| format!("port {port}"))?,
        None => None,
    };
    let named = proxied(&sites);
    let mut state = ServerState {
        routing: ArcSwap::from_pointee(Routing::new(
            sites,
            trusted_proxies,
            trusted_strict,
            client_ip_headers,
            0,
        )),
        mode: reload,
        reloads: watch::channel(0).0,
        upstreams: watch::channel(named).0,
        retired: Mutex::new(Vec::new()),
        tls: state_tls,
        alt_svc: None,
        host_check,
        max_header: limits.max_header,
        hooks,
        #[cfg(feature = "client-auth")]
        policies: arc_swap::ArcSwapOption::new(policies.map(Arc::new)),
        variants: arc_swap::ArcSwapOption::new(variants.map(Arc::new)),
        tls_config,
    };
    let mut quic_endpoint = None;
    if let Some(resolver) = quic_resolver {
        let endpoint = bind_quic(bound_port, quic_config(resolver, quic_curves.as_deref())?)?;
        state.alt_svc = Some(String::leak(format!("h3=\":{bound_port}\"; ma=2592000")));
        quic_endpoint = Some(endpoint);
    }
    let state = Arc::new(state);
    let mut quic_addr = None;
    let mut port_quic = None;
    if let Some(endpoint) = quic_endpoint {
        port_quic = Some((endpoint.clone(), quic_curves));
        quic_addr = Some(endpoint.local_addr()?);
        let task = tokio::spawn(crate::h3::serve(
            endpoint.clone(),
            state.clone(),
            running.stop.subscribe(),
            limits,
            admission.clone(),
        ));
        running.tasks.push(task);
        running.quic.push(endpoint);
    }

    tracing::info!(
        port,
        address = %tcp_addr,
        sockets = listeners.len(),
        congestion = crate::sockets::congestion_of(&listeners[0]).unwrap_or_default(),
        tls = state_tls,
        strict_sni = state_tls && strict_sni,
        h1 = protocols.h1,
        h2 = protocols.h2 && state_tls,
        h2c = protocols.h2c && !state_tls,
        h3 = quic_addr.is_some(),
        runtime = if per_core { "per-core" } else { "shared" },
        "listening"
    );
    for listener in listeners {
        let (state, admission, stop) = (state.clone(), admission.clone(), running.stop.subscribe());
        if !per_core {
            let task = tokio::spawn(accept_loop(
                listener, state, acceptor, protocols, limits, admission, stop,
            ));
            running.tasks.push(task);
            continue;
        }
        // A thread with a single-threaded runtime for this listener: the connections it accepts are
        // polled by that thread alone, on its own epoll — no handing work between threads, as with
        // nginx's worker processes. The kernel spreads new connections over the listeners.
        let listener = listener.into_std()?;
        std::thread::Builder::new()
            .name(format!("web-{bound_port}"))
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        tracing::error!(error = %e, "cannot start a connection thread's runtime");
                        return;
                    }
                };
                runtime.block_on(async move {
                    let listener = match TcpListener::from_std(listener) {
                        Ok(listener) => listener,
                        Err(e) => {
                            tracing::error!(error = %e, "cannot take over a listening socket");
                            return;
                        }
                    };
                    accept_loop(listener, state, acceptor, protocols, limits, admission.clone(), stop).await;
                    // After the stop, this thread's connections run on until all are closed (the
                    // shutdown bounds that wait; when the process ends, so does the thread).
                    admission.all_closed().await;
                });
            })
            .context("cannot start a connection thread")?;
    }
    running.bound.push((port, tcp_addr, quic_addr));
    running.ports.push(Port {
        shape,
        state,
        resolver: port_resolver,
        #[cfg(feature = "client-auth")]
        base,
        alpn: port_alpn,
        ticket_keys,
        quic: port_quic,
    });
    Ok(())
}

/// Whether WebSocket is offered as a stream of a connection, over HTTP/2 and over HTTP/3: on
/// unless WEB_H2_WEBSOCKET is `off`.
pub(crate) fn stream_websocket() -> bool {
    !std::env::var("WEB_H2_WEBSOCKET").is_ok_and(|value| value.trim().eq_ignore_ascii_case("off"))
}

#[derive(Clone, Copy)]
enum Mode {
    Http1,
    Http2,
    Auto,
}

/// hyper's connection builders, one set per listener for the life of the process: each connection
/// borrows the one for its protocol, none is cloned per connection.
struct Builders {
    auto: auto::Builder<StreamTasks>,
    h1: auto::Builder<StreamTasks>,
    h2: auto::Builder<StreamTasks>,
}

/// Request bodies not read yet, for all the streams of an HTTP/3 connection.
const QUIC_RECEIVE_WINDOW: u32 = 8 << 20;

/// What a request line may take of the HTTP/1.1 read buffer beyond the header fields: a target
/// is 65 534 bytes at the most (the `http` crate's bound).
const REQUEST_LINE: usize = 66 * 1024;

impl Builders {
    fn new(limits: &Limits) -> Builders {
        // The tasks of the HTTP/2 streams run under the stall limit (src/guard.rs).
        let mut builder = auto::Builder::new(StreamTasks::new(limits));
        // No header read timeout of hyper's own (it would make a timer per request; with none set
        // hyper needs no timer for HTTP/1 at all): the connection's `Activity` bounds the heads
        // instead, with one timer per connection (src/guard.rs).
        builder.http1().header_read_timeout(None);
        // A head is read into a buffer that grows to hyper's 400 KiB before anything looks at
        // it; no more than a head within `max_header_size` needs, here (hyper answers 431 past
        // it, and 8 KiB is the least it takes).
        builder
            .http1()
            .max_buf_size((limits.max_header + REQUEST_LINE).clamp(8192, 400 * 1024));
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_header_list_size(u32::try_from(limits.max_header).unwrap_or(u32::MAX))
            .max_concurrent_streams(250)
            .keep_alive_interval(Some(Duration::from_secs(60)));
        // WebSocket over HTTP/2 (RFC 8441): the setting that lets a client open one as a stream
        // of a connection it already has (`websocket_connect`). WEB_H2_WEBSOCKET=off: not offered,
        // and clients open WebSocket over HTTP/1.1 as before.
        if stream_websocket() {
            builder.http2().enable_connect_protocol();
        }
        Builders {
            h1: builder.clone().http1_only(),
            h2: builder.clone().http2_only(),
            auto: builder,
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ServerState>,
    acceptor: Option<&'static TlsAcceptor>,
    protocols: Protocols,
    limits: Limits,
    admission: Arc<Admission>,
    stop: watch::Receiver<bool>,
) {
    let builders: &'static Builders = Box::leak(Box::new(Builders::new(&limits)));
    // The server's stop is watched once here, and passed on to this listener's connections through
    // a channel of their own: what every core shares is touched once per stop, not per connection.
    let (local_stop, _) = watch::channel(false);
    let mut stopped = std::pin::pin!(async move {
        let mut stop = stop;
        while !*stop.borrow_and_update() {
            if stop.changed().await.is_err() {
                break;
            }
        }
    });
    loop {
        let (stream, remote) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = &mut stopped => {
                local_stop.send_replace(true);
                break;
            }
        };
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let Some(permit) = admission.admit(remote.ip(), state.trusts(remote.ip())) else {
            tracing::debug!(%remote, "connection refused: too many open");
            continue;
        };
        // Linux: inherited from the listening socket (src/sockets.rs); elsewhere set here.
        #[cfg(not(target_os = "linux"))]
        let _ = stream.set_nodelay(true);
        let activity = Activity::new();
        let stream = crate::guard::Io::new(stream, activity.clone());
        let stop = local_stop.subscribe();
        let state = state.clone();
        tokio::spawn(async move {
            // The connection's place: its requests carry it, and a WebSocket tunnel keeps it.
            let place = Place::new(permit, stop.clone(), activity.clone());
            // The connection's requests, once what the connection is (its SNI) is known.
            let service = |conn: Arc<ConnState>| {
                let activity = activity.clone();
                let place = place.clone();
                // Per request only this connection's own reference counts change.
                service_fn(move |mut request: Request<Incoming>| {
                    // The request counts as in progress until its response body ends. Dropped
                    // before its response's head on HTTP/2, its client took it back (src/guard.rs).
                    let on_stream = request.version() == Version::HTTP_2;
                    let asked = Asked::new(&activity, request.version());
                    let conn = conn.clone();
                    // Only a request that can switch protocols (hyper's `OnUpgrade`) can become a
                    // tunnel, the one that keeps the place: no extension map made for the others.
                    if request.extensions().get::<hyper::upgrade::OnUpgrade>().is_some() {
                        request.extensions_mut().insert(place.clone());
                    }
                    async move {
                        // The stream's task is a request's from here (src/guard.rs `StreamTasks`).
                        if on_stream {
                            crate::guard::handled_on_stream();
                        }
                        // A body already complete (none: most requests) is replaced by the empty one,
                        // which takes no allocation — on HTTP/2 too: the stream's state stays with
                        // hyper's sender, not with the `Incoming` it hands over.
                        let request = if http_body::Body::is_end_stream(request.body()) {
                            request.map(|_| crate::body::empty())
                        } else {
                            request.map(boxed)
                        };
                        let request = stall_limited(request, limits.body_pace());
                        let (response, log) = handle_with_log(conn, request).await;
                        let flight = asked.answered();
                        // 444 (the request filter): nothing goes out, the connection is cut.
                        if response.status().as_u16() == 444 {
                            flight.connection().cut();
                        }
                        // Not boxed again: hyper takes the tracking body as it is.
                        Ok::<_, Infallible>(
                            response.map(|body| Outgoing::new(Tracked::new(body, Some(flight), log), on_stream)),
                        )
                    }
                })
            };
            // What may end the connection besides itself, once its facts are known (made once, after
            // the handshake: admission needed only its address).
            let ends = |conn: &ConnState| crate::guard::Ends {
                stop,
                retire: state.retire(conn),
            };
            match acceptor {
                Some(acceptor) => {
                    // The handshake reads the ClientHello through `Recorded`, which keeps a copy of
                    // those first bytes for the client's fingerprint (src/ja4.rs).
                    let recorded = crate::ja4::Recorded::new(stream);
                    // With `client_auth` or TLS parameters on a site of the port, the
                    // configuration is chosen once the ClientHello has named the site
                    // (src/client_auth.rs, src/tls.rs `Variants`).
                    let choices = Choices {
                        #[cfg(feature = "client-auth")]
                        policies: state.policies.load_full(),
                        variants: state.variants.load_full(),
                    };
                    let (mut stream, under) = if choices.any() {
                        let accepting = accept_under(&choices, state.tls_config.as_ref(), recorded);
                        let Ok(Some(accepted)) = tokio::time::timeout(Duration::from_secs(10), accepting).await else {
                            return;
                        };
                        accepted
                    } else {
                        let accepting = acceptor.accept(recorded);
                        let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(10), accepting).await else {
                            return;
                        };
                        (stream, Under::default())
                    };
                    #[cfg(feature = "client-auth")]
                    let policy = under.policy;
                    // `ocsp`: the authority's responder is asked about the certificate before
                    // anything is served; one it took back gets the connection closed.
                    #[cfg(feature = "client-auth")]
                    if let Some(policy) = policy.as_ref().filter(|policy| policy.asks_after()) {
                        let chain = stream.get_ref().1.peer_certificates().unwrap_or_default().to_vec();
                        if let Err(why) = policy.status(&chain).await {
                            tracing::debug!(client = %remote, why = %why, "client certificate refused after the handshake");
                            let closing = tokio::io::AsyncWriteExt::shutdown(&mut stream);
                            let _ = tokio::time::timeout(Duration::from_secs(1), closing).await;
                            return;
                        }
                    }
                    let ja4 = stream.get_mut().0.fingerprint();
                    let mode = match stream.get_ref().1.alpn_protocol() {
                        Some(b"h2") => Mode::Http2,
                        _ if protocols.h1 => Mode::Http1,
                        _ => return,
                    };
                    #[cfg(feature = "client-auth")]
                    let conn = match policy {
                        Some(policy) => {
                            let session = &stream.get_ref().1;
                            let verified = policy.spec().mode.verifies();
                            let client = session
                                .peer_certificates()
                                .and_then(|chain| chain.first())
                                .and_then(|cert| crate::client_auth::ClientCert::parse(cert, verified))
                                .map(Arc::new);
                            state.connection_authenticated(
                                remote,
                                session.server_name(),
                                ja4,
                                policy.spec().clone(),
                                client,
                                under.params,
                            )
                        }
                        None => state.connection_under(remote, stream.get_ref().1.server_name(), ja4, under.params),
                    };
                    #[cfg(not(feature = "client-auth"))]
                    let conn = state.connection_under(remote, stream.get_ref().1.server_name(), ja4, under.params);
                    let ends = ends(&conn);
                    serve_connection(
                        builders,
                        TokioIo::new(stream),
                        service(conn),
                        mode,
                        &activity,
                        &limits,
                        ends,
                    )
                    .await;
                }
                None => {
                    let mode = match (protocols.h1, protocols.h2c) {
                        (true, true) => Mode::Auto,
                        (false, true) => Mode::Http2,
                        _ => Mode::Http1,
                    };
                    let conn = state.connection(remote);
                    let ends = ends(&conn);
                    serve_connection(
                        builders,
                        TokioIo::new(stream),
                        service(conn),
                        mode,
                        &activity,
                        &limits,
                        ends,
                    )
                    .await;
                }
            }
        });
    }
}

/// What a port's sites set for their own handshakes, as a connection being accepted finds it.
struct Choices {
    #[cfg(feature = "client-auth")]
    policies: Option<Arc<crate::client_auth::Policies>>,
    variants: Option<Arc<tls::Variants>>,
}

impl Choices {
    fn any(&self) -> bool {
        #[cfg(feature = "client-auth")]
        if self.policies.is_some() {
            return true;
        }
        self.variants.is_some()
    }
}

/// What a handshake was under: the `client_auth` policy and the TLS parameters of the site it
/// named, when that site has them.
#[derive(Default)]
struct Under {
    #[cfg(feature = "client-auth")]
    policy: Option<Arc<crate::client_auth::Policy>>,
    params: Option<Arc<tls::Params>>,
}

/// A TLS handshake on a port where a site has `client_auth` or TLS parameters of its own: once
/// the ClientHello is read, it goes on with the configuration of the site it names — its
/// policy's, else that of its parameters — or with the port's own (`plain`) when that site has
/// neither. With the stream, what it was under. `None`: the handshake failed.
async fn accept_under<IO>(
    choices: &Choices,
    plain: Option<&Arc<rustls::ServerConfig>>,
    io: IO,
) -> Option<(tokio_rustls::server::TlsStream<IO>, Under)>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let start = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io)
        .await
        .ok()?;
    let mut under = Under::default();
    let mut config = None;
    {
        let hello = start.client_hello();
        // TLS-ALPN-01 (src/acme): the CA's validation handshake shows no certificate, and goes
        // on with the port's configuration.
        #[cfg(feature = "acme")]
        let challenge = hello.alpn().is_some_and(crate::acme::challenge::offers_challenge);
        #[cfg(not(feature = "acme"))]
        let challenge = false;
        if !challenge {
            #[cfg(feature = "client-auth")]
            if let Some(policy) = choices
                .policies
                .as_ref()
                .and_then(|policies| policies.for_name(hello.server_name()))
            {
                config = Some(policy.config());
                under.params = policy.params().cloned();
                under.policy = Some(policy.clone());
            }
            if config.is_none()
                && let Some((params, of)) = choices
                    .variants
                    .as_ref()
                    .and_then(|variants| variants.for_name(hello.server_name()))
            {
                config = Some(of.clone());
                under.params = Some(params.clone());
            }
        }
    }
    let config = match config {
        Some(config) => config,
        None => plain?.clone(),
    };
    match start.into_stream(config).await {
        Ok(stream) => Some((stream, under)),
        Err(error) => {
            // A client without a certificate, or with one that is not taken: as common as a
            // scanner where a certificate is asked for, so not above debug.
            #[cfg(feature = "client-auth")]
            if under.policy.is_some() {
                tracing::debug!(error = %error, "TLS handshake with client_auth failed");
            }
            let _ = error;
            None
        }
    }
}

async fn serve_connection<I, S>(
    builders: &'static Builders,
    io: I,
    service: S,
    mode: Mode,
    activity: &Activity,
    limits: &Limits,
    ends: crate::guard::Ends,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    S: hyper::service::Service<Request<Incoming>, Response = Response<Outgoing>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let builder = match mode {
        Mode::Http1 => &builders.h1,
        Mode::Http2 => &builders.h2,
        Mode::Auto => &builders.auto,
    };
    // With upgrades: a request that switches protocols (WebSocket) hands the connection over. The
    // builder is borrowed: the connection is driven here, in place.
    let connection = builder.serve_connection_with_upgrades(io, service);
    crate::guard::drive(connection, |c| c.graceful_shutdown(), activity, limits, ends).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A WebSocket opened as an HTTP/2 CONNECT becomes the HTTP/1.1 handshake; a plain CONNECT and
    /// one over HTTP/1.1 are left alone, another protocol is refused.
    #[test]
    fn an_extended_connect_becomes_the_handshake() {
        let connect = |version, protocol: Option<&'static str>| {
            let mut request = Request::connect("https://example.test/ws").version(version);
            if let Some(protocol) = protocol {
                request = request.extension(hyper::ext::Protocol::from_static(protocol));
            }
            request.body(()).unwrap().into_parts().0
        };
        let mut parts = connect(Version::HTTP_2, Some("WebSocket"));
        assert_eq!(websocket_connect(&mut parts), Ok(true));
        assert_eq!(parts.method, http::Method::GET);
        assert_eq!(parts.headers["connection"], "Upgrade");
        assert_eq!(parts.headers["upgrade"], "websocket");
        assert_eq!(parts.headers["sec-websocket-version"], "13");
        // The key: 16 bytes in base64, different each time.
        let key = parts.headers["sec-websocket-key"].to_str().unwrap().to_string();
        assert_eq!(key.len(), 24, "{key}");
        assert!(key.ends_with("==") && !key[..22].contains('='), "{key}");
        assert!(
            key[..22]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        );
        assert_ne!(websocket_key().to_str().unwrap(), key);

        let mut plain = connect(Version::HTTP_2, None);
        assert_eq!(websocket_connect(&mut plain), Ok(false));
        assert_eq!(plain.method, http::Method::CONNECT);
        let mut h1 = connect(Version::HTTP_11, Some("websocket"));
        assert_eq!(websocket_connect(&mut h1), Ok(false));
        assert_eq!(
            websocket_connect(&mut connect(Version::HTTP_2, Some("connect-udp"))),
            Err(())
        );
    }

    fn routing(strict: bool) -> Routing {
        Routing::new(
            Vec::new(),
            vec!["10.0.0.0/8".parse().unwrap(), "172.16.0.0/12".parse().unwrap()],
            strict,
            vec![HeaderName::from_static("x-forwarded-for")],
            0,
        )
    }

    #[test]
    fn strict_mode_takes_the_right_most_untrusted_forwarded_address() {
        let mut headers = HeaderMap::new();
        // The client sent "6.6.6.6"; its proxy (10.0.0.5) appended the real address and itself.
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 203.0.113.7, 10.0.0.5"),
        );
        let peer: IpAddr = "172.18.0.3".parse().unwrap();
        assert_eq!(
            routing(true).client_ip(&headers, peer),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        // Caddy's default: the left-most, whatever the client wrote there.
        assert_eq!(
            routing(false).client_ip(&headers, peer),
            "6.6.6.6".parse::<IpAddr>().unwrap()
        );
        // Every entry a proxy: the peer.
        headers.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.9"));
        assert_eq!(routing(true).client_ip(&headers, peer), peer);
        // Several field lines: the last line's entries first, then the line before.
        headers.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6, 198.51.100.4"));
        headers.append("x-forwarded-for", HeaderValue::from_static("10.0.0.7"));
        headers.append("x-forwarded-for", HeaderValue::from_static("172.16.1.1, 10.0.0.5"));
        assert_eq!(
            routing(true).client_ip(&headers, peer),
            "198.51.100.4".parse::<IpAddr>().unwrap()
        );
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.8"));
        assert_eq!(
            routing(true).client_ip(&headers, peer),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn workers_set_the_listening_sockets() {
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()).min(64);
        let (listeners, _) = bind_tcp(0, &Limits::default(), None).unwrap();
        assert_eq!(listeners.len(), cpus);
        let (listeners, _) = bind_tcp(0, &Limits::default(), Some(3)).unwrap();
        assert_eq!(listeners.len(), 3);
        let port = listeners[0].local_addr().unwrap().port();
        assert!(listeners.iter().all(|l| l.local_addr().unwrap().port() == port));
    }
}
