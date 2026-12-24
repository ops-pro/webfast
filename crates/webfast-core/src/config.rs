//! From the Caddyfile tree to servers, sites and handler chains.
//!
//! Supported (anything else is a startup error naming the file and line):
//!   global options  auto_https off|disable_redirects|disable_certs, admin off, http_port, https_port,
//!                   grace_period, debug, order, servers { trusted_proxies static …,
//!                   trusted_proxies_strict, client_ip_headers, protocols, strict_sni_host,
//!                   timeouts { read_header, read_body, read_body_idle, write, write_idle, idle },
//!                   max_header_size }
//!   site            addresses (`:port`, `host`, `host:port`, `http://…`, `https://…`), tls <cert> <key>
//!                   (repeatable: e.g. an ECDSA and an RSA certificate, chosen per client), log,
//!                   handle_errors [<status codes>]
//!   directives      root, header, request_header, request_body { max_size }, redir, rewrite,
//!                   try_files, encode, route, handle, handle_path, error, respond, reverse_proxy,
//!                   file_server
//!   matchers        path, path_regexp, file, not, host, method, header, client_ip, remote_ip, protocol
//!
//! Directives outside `route` blocks are sorted like Caddy does: by its directive order, then — for
//! the same directive — routes with a single path pattern by specificity (longest first).

use crate::accesslog::{AccessLog, Format, Output};
use crate::caddyfile::{Caddyfile, Line, Location, Token};
use crate::encode::{DEFAULT_TYPES, Encode, Encoding};
use crate::files::Loader;
use crate::handler::{Handler, HeaderOp, Route, Value};
use crate::matcher::{FileMatcher, Matcher, MatcherSet, PathPattern, TryFile};
use crate::placeholder::Template;
use crate::proxy::{HttpClient, ReverseProxy};
use crate::static_files::FileServer;
use crate::upstream_link::Versions;
use crate::upstreams::{Name, Passive, Policy, Upstreams};
use anyhow::{Result, anyhow, bail};
use http::uri::Authority;
use http::{HeaderName, Method, StatusCode};
use ipnet::IpNet;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub struct Config {
    pub servers: Vec<ServerConfig>,
    /// Site files in memory (precompressed siblings included): count, size, what they take.
    pub files: crate::files::Totals,
    /// Every site root, loaded once.
    pub stores: Vec<Arc<crate::files::FileStore>>,
    /// What the site files may take together (WEB_MAX_MEMORY), also when they are read again.
    pub max_memory: u64,
    /// Whether and how changed files are picked up while the server runs (src/watch.rs).
    pub watch: crate::watch::Watch,
    pub grace_period: Duration,
    pub debug: bool,
    /// The modules' state (src/module.rs): what each `Module::load` put there, one value per type,
    /// which the binary's composition takes for the hooks.
    pub modules: crate::module::TypeMap,
    /// Query parameters the core's checks hide from the logs (the JWT's token parameters): a
    /// module that logs requests before them hides them too.
    pub hidden_params: Vec<String>,
    /// The global `log_policy` (src/privacy.rs): what every log shows of a request. Put in place
    /// at startup and by a reload that went through.
    pub log_policy: crate::privacy::Policy,
    /// JWT validation (WEB_JWT_CONFIG, src/jwt): every request is checked by it first. Read
    /// again by a reload (src/checkfile.rs).
    #[cfg(feature = "jwt")]
    pub jwt: Option<Arc<crate::checkfile::Reloadable<crate::jwt::JwtAuth>>>,
    /// Signed bots told from the rest (WEB_BOT_AUTH_CONFIG, src/botauth.rs), before every other
    /// check. Read again by a reload.
    #[cfg(feature = "bot-auth")]
    pub bot_auth: Option<Arc<crate::checkfile::Reloadable<crate::botauth::BotAuth>>>,
    /// OpenAPI request validation (WEB_API_FIREWALL_CONFIG, src/apifw), after the JWT check. Read
    /// again by a reload.
    #[cfg(feature = "api-firewall")]
    pub api_firewall: Option<Arc<crate::checkfile::Reloadable<crate::apifw::ApiFirewall>>>,
    /// Certificates to obtain (src/acme): `None` when no site needs one.
    #[cfg(feature = "acme")]
    pub acme: Option<Arc<crate::acme::Settings>>,
}

pub struct ServerConfig {
    pub port: u16,
    /// Certificates (TLS sites); `None`: plain HTTP.
    pub tls: Option<Vec<CertSpec>>,
    /// TLS: a certificate only for a name a site names, exactly or by a wildcard; a handshake
    /// without SNI or for another name ends before any certificate is sent (WEB_TLS_STRICT_SNI,
    /// src/main.rs; src/tls.rs).
    pub strict_sni: bool,
    /// TLS: session tickets sealed with keys from a shared seed (WEB_TLS_TICKET_SEED, src/main.rs;
    /// src/tickets.rs), the same on every replica given it; `None`: keys of this process alone.
    pub ticket_keys: Option<std::sync::Arc<crate::tickets::TicketKeys>>,
    /// TLS: a request whose Host is served with another certificate than the one the connection
    /// was opened for gets 421 Misdirected Request (RFC 9110 §15.5.20). On unless
    /// `strict_sni_host insecure_off`; unlike Caddy, whose `on` wants Host to equal SNI and
    /// answers 403, which coalesced HTTP/2 connections would not survive.
    pub strict_host: bool,
    pub protocols: Protocols,
    pub trusted_proxies: Vec<IpNet>,
    pub trusted_strict: bool,
    pub client_ip_headers: Vec<HeaderName>,
    pub limits: Limits,
    /// TCP connections on one thread per listening socket (one per CPU), each with a runtime of its
    /// own, as nginx's workers (the default on Unix, where there is a socket per CPU); otherwise on
    /// the process's shared runtime (src/server.rs).
    pub per_core: bool,
    /// Listening sockets for the port on Unix — with `per_core`, the threads that serve its
    /// connections (WEB_WORKERS); `None`: one per CPU, at most 64.
    pub workers: Option<usize>,
    /// What a reload does to the connections already open (WEB_RELOAD).
    pub reload: ReloadMode,
    pub sites: Vec<Site>,
}

/// What a reload (SIGHUP, src/server.rs `Running::reload`) does to the connections already open
/// (WEB_RELOAD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReloadMode {
    /// Their next request is answered with the new configuration: each request looks the port's
    /// current one up (one atomic read).
    #[default]
    Immediate,
    /// They keep the configuration they were accepted with for as long as they stay open, and new
    /// connections get the new one; requests look nothing up.
    Lazy,
    /// As `Lazy`, and each of them is asked to close (gracefully) at a moment drawn at random
    /// within this window after the reload (WEB_RELOAD_DRAIN), so that their clients reconnect
    /// spread over it (src/guard.rs `Retire`).
    Drain(Duration),
}

impl ReloadMode {
    /// The default window of `Drain`.
    pub const DRAIN: Duration = Duration::from_secs(60);

    /// Connections keep the configuration they were accepted with.
    pub fn pins(&self) -> bool {
        !matches!(self, ReloadMode::Immediate)
    }
}

/// What a connection may take of the server (src/guard.rs); `timeouts` in the Caddyfile, the
/// rest from the environment (src/main.rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Open connections, TCP and QUIC together; 0: no limit.
    pub max_connections: usize,
    /// Open connections per client address (an IPv6 /64 is one); trusted proxies are exempt, many
    /// clients come through them. 0: no limit. Past half of `max_connections` an address may
    /// hold less: this, scaled by what is left of the other half (src/guard.rs `Admission`).
    pub max_per_ip: usize,
    /// New connections an address may make in one second (WEB_MAX_NEW_CONNECTIONS_PER_IP);
    /// trusted proxies are exempt. 0: no limit.
    pub max_new_per_ip: usize,
    /// The request headers must arrive within this — on a new connection, the first request's.
    pub read_header: Duration,
    /// With no request in progress for this long, a connection is closed gracefully.
    pub idle: Duration,
    /// A response the client does not take (the socket accepts nothing) for this long: the
    /// connection is cut; and a request body with nothing of it for this long ends its request.
    /// WEB_STALL_TIMEOUT; the Caddyfile's `write_idle` and `read_body_idle` each say otherwise
    /// for theirs.
    pub stall: Duration,
    /// `timeouts { write_idle }`; `None`: `stall`.
    pub write_idle: Option<Duration>,
    /// `timeouts { read_body_idle }`; `None`: `stall`.
    pub read_body_idle: Option<Duration>,
    /// The second value of `write_idle` and of `read_body_idle`: the bytes a second a client
    /// must take of a response, or send of a request body, on average from its start — it is
    /// allowed the idle time and the time what has gone takes at this rate. 0: no such rate.
    pub write_rate: u64,
    pub read_body_rate: u64,
    /// `timeouts { read_body }`: a request body whole within this of its head; `None`: no limit.
    pub read_body: Option<Duration>,
    /// `timeouts { write }`: a response written within this of its request's head; `None`: no
    /// limit.
    pub write: Option<Duration>,
    /// A graceful close (GOAWAY) that has not finished after this: the connection is cut.
    pub grace: Duration,
    /// HTTP/3: the largest frame other than DATA, i.e. a request's encoded headers.
    pub h3_frame: u64,
    /// A request's header fields at most, each counted as its name, its value and 32 bytes
    /// (RFC 9113 §6.5.2, RFC 9114 §4.2.2): more is 431 on every protocol (`max_header_size`).
    pub max_header: usize,
    /// TCP congestion control for the clients' connections (`None`: the system's; src/sockets.rs).
    pub tcp_congestion: Option<&'static str>,
}

/// How a request body, or a response, must move (`Limits`; kept by src/guard.rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// The longest wait for its client with nothing moving.
    pub idle: Duration,
    /// The bytes a second its client must keep up, on average from its start; 0: no such rate.
    pub rate: u64,
    /// The time it has whole, from its request's head.
    pub whole: Option<Duration>,
}

impl Pace {
    /// How long its client may have been waited for in all once `moved` bytes have moved: the
    /// idle time, and the time those bytes take at the least rate (Caddy's rule). `None` with no
    /// least rate.
    pub fn allowed(&self, moved: u64) -> Option<Duration> {
        (self.rate > 0).then(|| {
            let at_rate = u128::from(moved) * 1000 / u128::from(self.rate);
            self.idle
                .saturating_add(Duration::from_millis(u64::try_from(at_rate).unwrap_or(u64::MAX)))
        })
    }
}

impl Limits {
    /// How long a response may wait for its client to take more of it.
    pub fn write_stall(&self) -> Duration {
        self.write_idle.unwrap_or(self.stall)
    }

    /// How a response must move.
    pub fn write_pace(&self) -> Pace {
        Pace {
            idle: self.write_stall(),
            rate: self.write_rate,
            whole: self.write,
        }
    }

    /// How a request body must move.
    pub fn body_pace(&self) -> Pace {
        Pace {
            idle: self.read_body_idle.unwrap_or(self.stall),
            rate: self.read_body_rate,
            whole: self.read_body,
        }
    }

    /// The limits of a port, by what `servers { timeouts, max_header_size }` says of it.
    fn of(opts: &ServerOpts) -> Limits {
        let default = Limits::default();
        Limits {
            read_header: opts.read_header.unwrap_or(default.read_header),
            idle: opts.idle.unwrap_or(default.idle),
            max_header: opts.max_header.unwrap_or(default.max_header),
            read_body: opts.read_body,
            write: opts.write,
            read_body_idle: opts.read_body_idle.map(|(idle, _)| idle),
            read_body_rate: opts.read_body_idle.map_or(0, |(_, rate)| rate),
            write_idle: opts.write_idle.map(|(idle, _)| idle),
            write_rate: opts.write_idle.map_or(0, |(_, rate)| rate),
            ..default
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 16_384,
            max_per_ip: 256,
            max_new_per_ip: 0,
            read_header: Duration::from_secs(30),
            // Caddy's default.
            idle: Duration::from_secs(300),
            stall: Duration::from_secs(30),
            write_idle: None,
            read_body_idle: None,
            write_rate: 0,
            read_body_rate: 0,
            read_body: None,
            write: None,
            grace: Duration::from_secs(10),
            h3_frame: 64 * 1024,
            // Caddy's default since 2.11.6, and HTTP/2's in hyper.
            max_header: 16 * 1024,
            tcp_congestion: Some("bbr"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSpec {
    /// Host names the certificate is for (empty: any).
    pub hosts: Vec<String>,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Written by the ACME thread (src/acme): the files may not exist yet, and the host has no
    /// certificate until they do.
    pub managed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocols {
    pub h1: bool,
    pub h2: bool,
    pub h2c: bool,
    pub h3: bool,
}

impl Default for Protocols {
    fn default() -> Self {
        Protocols {
            h1: true,
            h2: true,
            h2c: false,
            h3: true,
        }
    }
}

pub struct Site {
    /// Lowercase host patterns; empty: any host.
    pub hosts: Vec<String>,
    pub routes: Arc<[Route]>,
    /// `handle_errors`: one route per block, those with status codes first (src/handler.rs
    /// `handle_error`); `None` without any.
    pub errors: Option<Arc<[Route]>>,
    pub log: Option<Arc<AccessLog>>,
    /// Ready answers for its files, worked out when the server starts and again when its files
    /// change (src/memo.rs, src/watch.rs); empty meanwhile: requests take the chain.
    pub answers: arc_swap::ArcSwapOption<crate::memo::Answers>,
    /// `tls { client_auth { … } }`: the client certificates its connections are asked for
    /// (src/client_auth.rs); a request reaches the site only over a connection whose handshake
    /// was under this very policy (src/server.rs: 421 otherwise).
    #[cfg(feature = "client-auth")]
    pub client_auth: Option<Arc<crate::client_auth::Spec>>,
    /// `tls { protocols …; ciphers …; curves … }`: what its handshakes are narrowed to
    /// (src/tls.rs `Params`); `None`: none is set, the defaults.
    pub tls_params: Option<Arc<crate::tls::Params>>,
}

/// Caddy's default directive order (httpcaddyfile); the modules' directives are put in it where
/// they say (`module::Order`, `module::registry().directive_order()`).
pub(crate) const DIRECTIVE_ORDER: &[&str] = &[
    "tracing",
    "map",
    "vars",
    "fs",
    "root",
    "log_append",
    "skip_log",
    "log_skip",
    "log_name",
    "header",
    "copy_response_headers",
    "request_body",
    "redir",
    "method",
    "cache",
    "rewrite",
    "uri",
    "try_files",
    "rate_limit",
    "basicauth",
    "basic_auth",
    "forward_auth",
    "request_header",
    "encode",
    "push",
    "intercept",
    "templates",
    "invoke",
    "handle",
    "handle_path",
    "route",
    "abort",
    "error",
    "copy_response",
    "respond",
    "metrics",
    "reverse_proxy",
    "php_fastcgi",
    "file_server",
    "acme_server",
];

/// `reverse_proxy`: how long an upstream may take to send its response headers before the client
/// gets 504 (Caddy: no limit; `transport http { response_header_timeout 0 }` restores that). A
/// request in progress has no other clock, so without this a hung upstream would hold the client's
/// connection and its own for as long as the client waits.
pub const DEFAULT_RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(60);

const PRIVATE_RANGES: &[&str] = &[
    "192.168.0.0/16",
    "172.16.0.0/12",
    "10.0.0.0/8",
    "127.0.0.1/8",
    "fd00::/8",
    "::1/128",
];

/// A configuration error at a line: `Caddyfile:12: message`.
pub fn at_err(at: &Location, message: impl std::fmt::Display) -> anyhow::Error {
    anyhow!("{at}: {message}")
}

/// A configuration error at a token (its line).
pub fn token_err(token: &Token, message: impl std::fmt::Display) -> anyhow::Error {
    at_err(&token.at(), message)
}

#[derive(Clone, Default)]
struct ServerOpts {
    trusted: Option<Vec<IpNet>>,
    strict: Option<bool>,
    client_ip_headers: Option<Vec<HeaderName>>,
    protocols: Option<Protocols>,
    strict_host: Option<bool>,
    read_header: Option<Duration>,
    idle: Option<Duration>,
    max_header: Option<usize>,
    read_body: Option<Duration>,
    write: Option<Duration>,
    /// With the least rate, in bytes a second (0: none).
    read_body_idle: Option<(Duration, u64)>,
    write_idle: Option<(Duration, u64)>,
}

struct Globals {
    http_port: u16,
    https_port: u16,
    grace: Duration,
    debug: bool,
    servers: Vec<(Option<u16>, ServerOpts)>,
    order: Vec<String>,
    /// The global `cache` option: where each `cache` directive starts from.
    #[cfg(feature = "proxy-cache")]
    cache: crate::cache::Settings,
    /// `auto_https`: certificates obtained for the sites with a host name and no `tls` files
    /// (`off` and `disable_certs` turn it off), and HTTP to HTTPS redirects for them (`off` and
    /// `disable_redirects`).
    auto_certs: bool,
    auto_redirects: bool,
    /// `email`, `acme_ca`, `acme_ca_root`.
    email: Option<String>,
    acme_ca: Option<String>,
    acme_ca_root: Option<PathBuf>,
    /// `log_policy { … }`.
    log_policy: crate::privacy::Policy,
}

impl Default for Globals {
    fn default() -> Self {
        Globals {
            http_port: 80,
            https_port: 443,
            grace: Duration::from_secs(30),
            debug: false,
            servers: Vec::new(),
            order: crate::module::registry()
                .directive_order()
                .iter()
                .map(|s| s.to_string())
                .collect(),
            #[cfg(feature = "proxy-cache")]
            cache: crate::cache::Settings::default(),
            auto_certs: true,
            auto_redirects: true,
            email: None,
            acme_ca: None,
            acme_ca_root: None,
            log_policy: Default::default(),
        }
    }
}

/// Whether a site host can have its certificate obtained: a DNS name, not an address, not
/// `localhost`, not a wildcard (DNS-01 is not done).
fn manageable(host: &str) -> bool {
    !host.is_empty()
        && host != "*"
        && !host.starts_with("*.")
        && !host.eq_ignore_ascii_case("localhost")
        && !host.ends_with(".localhost")
        && host.parse::<std::net::IpAddr>().is_err()
        && host.contains('.')
}

/// Whether the global options ask for debug logs (read before logging is set up).
pub fn wants_debug(file: &Caddyfile) -> bool {
    file.global
        .as_ref()
        .is_some_and(|g| g.iter().any(|l| l.name() == "debug"))
}

pub fn compile(file: &Caddyfile, loader: &mut Loader, client: HttpClient) -> Result<Config> {
    let globals = parse_globals(file.global.as_deref().unwrap_or(&[]))?;
    let mut cx = Cx {
        globals: &globals,
        loader,
        client,
        next_group: 0,
    };
    struct Placed {
        port: u16,
        /// The site's certificates on this address, in Caddyfile order; empty: plain HTTP.
        tls: Vec<CertSpec>,
        hosts: Vec<String>,
        site: Site,
        at: Location,
    }
    let mut placed: Vec<Placed> = Vec::new();
    #[cfg(feature = "acme")]
    let acme_dir = crate::acme::dir_from_env();
    #[cfg(feature = "acme")]
    let mut managed: Vec<crate::acme::Managed> = Vec::new();
    for block in &file.sites {
        let mut addresses = Vec::new();
        for key in &block.keys {
            for part in key.text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                addresses.push(parse_address(part).map_err(|e| token_err(key, e))?);
            }
        }
        if addresses.is_empty() {
            bail!(at_err(&block.at, "a site block needs an address"));
        }
        // Several `tls` lines: several certificates for the site's hosts (an ECDSA and an RSA one,
        // say); a handshake gets the first the client can verify, as in Caddy (src/tls.rs).
        let mut tls: Vec<(PathBuf, PathBuf)> = Vec::new();
        // `tls <email>`: the site's contact for the certificates obtained for it.
        let mut tls_email: Option<String> = None;
        // `tls { client_auth { … } }`: client certificates (src/client_auth.rs).
        #[cfg(feature = "client-auth")]
        let mut client_auth: Option<Arc<crate::client_auth::Spec>> = None;
        // `tls { protocols …; ciphers …; curves … }` (src/tls.rs `Params`).
        let mut tls_params = TlsOptions::default();
        let mut log: Option<Arc<AccessLog>> = None;
        let mut body = Vec::new();
        let mut error_blocks = Vec::new();
        for line in &block.body {
            match line.name() {
                "handle_errors" => error_blocks.push(line),
                "tls" => {
                    let inner = line.block.as_deref().unwrap_or(&[]);
                    for sub in inner {
                        match sub.name() {
                            "protocols" | "ciphers" | "curves" => tls_params.read(sub)?,
                            #[cfg(not(feature = "client-auth"))]
                            "client_auth" => {
                                bail!(at_err(&sub.at, "client_auth: built without the client-auth feature"))
                            }
                            #[cfg(feature = "client-auth")]
                            "client_auth" => {
                                if client_auth.is_some() {
                                    bail!(at_err(&sub.at, "client_auth is given twice"));
                                }
                                client_auth = Some(Arc::new(parse_client_auth(sub)?));
                            }
                            other => bail!(at_err(
                                &sub.at,
                                format!(
                                    "tls: {other} is not supported (a tls block takes protocols, ciphers, curves and client_auth)"
                                )
                            )),
                        }
                    }
                    // `tls { … }` alone: the certificate is obtained, or given by another line.
                    if line.block.is_some() && line.tokens.len() == 1 {
                        continue;
                    }
                    if line.tokens.len() == 2 {
                        let arg = static_text(&line.tokens[1])?;
                        if arg == "internal" {
                            bail!(at_err(&line.at, "tls internal is not supported (no local CA)"));
                        }
                        if !arg.contains('@') {
                            bail!(at_err(&line.at, "tls: `tls <cert_file> <key_file>`, or `tls <email>`"));
                        }
                        tls_email = Some(arg);
                        continue;
                    }
                    if line.tokens.len() != 3 {
                        bail!(at_err(
                            &line.at,
                            "tls: `tls <cert_file> <key_file>`, or `tls <email>`, each with or without a block"
                        ));
                    }
                    let cert = PathBuf::from(static_text(&line.tokens[1])?);
                    let key = PathBuf::from(static_text(&line.tokens[2])?);
                    if tls.iter().any(|(c, k)| *c == cert && *k == key) {
                        bail!(at_err(&line.at, "tls: the same certificate is given twice"));
                    }
                    tls.push((cert, key));
                }
                "log" => log = Some(Arc::new(parse_log(line)?)),
                "bind" => bail!(at_err(&line.at, "bind is not supported")),
                _ => body.push(line.clone()),
            }
        }
        let mut site_cx = SiteCx {
            has_root: false,
            needs_root: None,
        };
        let scope = scope_of(&body, None, &mut cx, &mut site_cx)?;
        let routes = compile_lines(&body, &scope, true, &mut cx, &mut site_cx)?;
        let errors = compile_error_blocks(&error_blocks, &scope, &mut cx, &mut site_cx)?;
        if let Some(at) = site_cx.needs_root
            && !site_cx.has_root
        {
            bail!(at_err(
                &at,
                "files are served from memory and need a site root: add `root * <dir>`"
            ));
        }
        if declares_dictionaries(&routes) {
            each_file_server(&routes, &mut |files| {
                files.dictionaries.store(true, std::sync::atomic::Ordering::Relaxed)
            });
        }
        let routes: Arc<[Route]> = routes.into();
        let tls_set = tls_params.at.clone();
        let tls_params = tls_params.finish()?.map(Arc::new);
        for address in addresses {
            let port = match (address.port, address.scheme.as_deref()) {
                (Some(port), _) => port,
                (None, Some("http")) => globals.http_port,
                (None, Some("https")) => globals.https_port,
                (None, _) if !address.host.is_empty() => globals.https_port,
                (None, _) => bail!(at_err(&block.at, "an address needs a host or a port")),
            };
            let secure = match address.scheme.as_deref() {
                Some("http") => {
                    if !tls.is_empty() {
                        bail!(at_err(&block.at, "an http:// address cannot use tls"));
                    }
                    false
                }
                Some("https") => true,
                _ => !tls.is_empty() || port == globals.https_port,
            };
            #[cfg(feature = "client-auth")]
            if !secure && client_auth.is_some() {
                bail!(at_err(
                    &block.at,
                    format!("{}: client_auth needs an HTTPS site", address.text)
                ));
            }
            if let (false, Some(at)) = (secure, &tls_set) {
                bail!(at_err(
                    at,
                    format!("{}: protocols, ciphers and curves need an HTTPS site", address.text)
                ));
            }
            let hosts = if address.host.is_empty() || address.host == "*" {
                Vec::new()
            } else {
                vec![address.host.clone()]
            };
            #[cfg_attr(not(feature = "acme"), allow(unused_mut))]
            let mut specs: Vec<CertSpec> = if secure {
                tls.iter()
                    .map(|(cert, key)| CertSpec {
                        hosts: hosts.clone(),
                        cert: cert.clone(),
                        key: key.clone(),
                        managed: false,
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if secure && tls.is_empty() {
                // No files: the certificate is obtained (src/acme) when the host allows it.
                #[cfg(not(feature = "acme"))]
                let _ = &tls_email;
                let obtained = cfg!(feature = "acme") && globals.auto_certs && manageable(&address.host);
                if !obtained {
                    let why = if !cfg!(feature = "acme") {
                        "built without the acme feature"
                    } else if !globals.auto_certs {
                        "auto_https is off"
                    } else if address.host.starts_with("*.") {
                        "a wildcard needs DNS-01, which is not supported"
                    } else {
                        "certificates are obtained only for DNS names"
                    };
                    bail!(at_err(
                        &block.at,
                        format!("{}: HTTPS needs `tls <cert_file> <key_file>` ({why})", address.text)
                    ));
                }
                #[cfg(feature = "acme")]
                {
                    let directory = globals.acme_ca.as_deref().unwrap_or(crate::acme::LETS_ENCRYPT);
                    let (cert, key) = crate::acme::cert_paths(&acme_dir, directory, &address.host);
                    specs.push(CertSpec {
                        hosts: hosts.clone(),
                        cert,
                        key,
                        managed: true,
                    });
                    managed.push(crate::acme::Managed {
                        host: address.host.clone(),
                        email: tls_email.clone(),
                        http01: false,
                    });
                }
            }
            placed.push(Placed {
                port,
                tls: specs,
                hosts: hosts.clone(),
                site: Site {
                    hosts,
                    routes: routes.clone(),
                    errors: errors.clone(),
                    log: log.clone(),
                    answers: arc_swap::ArcSwapOption::empty(),
                    #[cfg(feature = "client-auth")]
                    client_auth: client_auth.clone(),
                    tls_params: tls_params.clone(),
                },
                at: block.at.clone(),
            });
        }
    }

    let mut servers: Vec<ServerConfig> = Vec::new();
    for p in placed {
        let opts = server_opts(&globals, p.port);
        let server = match servers.iter_mut().position(|s| s.port == p.port) {
            Some(i) => &mut servers[i],
            None => {
                servers.push(ServerConfig {
                    port: p.port,
                    tls: (!p.tls.is_empty()).then(Vec::new),
                    strict_sni: false,
                    ticket_keys: None,
                    strict_host: opts.strict_host.unwrap_or(true),
                    protocols: opts.protocols.unwrap_or_default(),
                    trusted_proxies: opts.trusted.clone().unwrap_or_default(),
                    trusted_strict: opts.strict.unwrap_or(false),
                    client_ip_headers: opts
                        .client_ip_headers
                        .clone()
                        .unwrap_or_else(|| vec![HeaderName::from_static("x-forwarded-for")]),
                    limits: Limits::of(&opts),
                    per_core: cfg!(unix),
                    workers: None,
                    reload: ReloadMode::default(),
                    sites: Vec::new(),
                });
                servers.last_mut().expect("just pushed")
            }
        };
        if server.tls.is_some() == p.tls.is_empty() {
            bail!(at_err(&p.at, format!("port {} mixes HTTP and HTTPS sites", p.port)));
        }
        let duplicate = server.sites.iter().any(|s| s.hosts == p.hosts);
        if duplicate {
            let host = if p.hosts.is_empty() {
                "*".to_string()
            } else {
                p.hosts.join(",")
            };
            bail!(at_err(
                &p.at,
                format!("site {host} on port {} is defined more than once", p.port)
            ));
        }
        if let Some(list) = server.tls.as_mut() {
            list.extend(p.tls);
        }
        server.sites.push(p.site);
    }
    for server in &mut servers {
        // Exact hosts first, then wildcards, then the catch-all (stable within each kind).
        server.sites.sort_by_key(|s| match s.hosts.first() {
            None => 2,
            Some(h) if h.starts_with("*.") => 1,
            Some(_) => 0,
        });
        if server.tls.is_none() {
            server.protocols.h3 = false;
            server.protocols.h2 = false;
        }
        if !server.protocols.h1 && !server.protocols.h2 && !server.protocols.h2c && !server.protocols.h3 {
            bail!("port {}: no protocol enabled", server.port);
        }
    }
    if servers.is_empty() {
        bail!("the Caddyfile defines no sites");
    }
    #[cfg(feature = "acme")]
    let acme = if managed.is_empty() {
        None
    } else {
        // HTTP to HTTPS for the managed hosts, on http_port, unless a site of the Caddyfile
        // already listens there for the host (Caddy's rule); where the server listens on
        // http_port for a host, HTTP-01 answers its challenge, else TLS-ALPN-01.
        let http_port = globals.http_port;
        let serves_on_http = |servers: &[ServerConfig], host: &str| {
            servers
                .iter()
                .filter(|s| s.port == http_port && s.tls.is_none())
                .flat_map(|s| s.sites.iter())
                .any(|site| site.hosts.iter().any(|h| crate::matcher::host_matches(h, host)))
        };
        if globals.auto_redirects {
            if servers.iter().any(|s| s.port == http_port && s.tls.is_some()) {
                bail!(
                    "port {http_port} serves HTTPS, so the HTTP to HTTPS redirects for the sites with obtained certificates cannot listen there (auto_https disable_redirects, or http_port)"
                );
            }
            let to = if globals.https_port == 443 {
                "https://{host}{uri}".to_string()
            } else {
                format!("https://{{host}}:{}{{uri}}", globals.https_port)
            };
            let redirect = Template::parse(&to).map_err(|e| anyhow::anyhow!("{e}"))?;
            let mut sites = Vec::new();
            for host in &managed {
                if serves_on_http(&servers, &host.host) {
                    continue;
                }
                let route = Route {
                    matcher: None,
                    group: None,
                    handler: Handler::Redir {
                        to: redirect.clone(),
                        status: StatusCode::PERMANENT_REDIRECT,
                        html: false,
                    },
                };
                sites.push(Site {
                    hosts: vec![host.host.clone()],
                    routes: vec![route].into(),
                    errors: None,
                    log: None,
                    answers: arc_swap::ArcSwapOption::empty(),
                    #[cfg(feature = "client-auth")]
                    client_auth: None,
                    tls_params: None,
                });
            }
            if !sites.is_empty() {
                let opts = server_opts(&globals, http_port);
                match servers.iter_mut().find(|s| s.port == http_port) {
                    Some(server) => {
                        // Before the catch-all, after the sites that name their host.
                        let at = server
                            .sites
                            .iter()
                            .position(|s| s.hosts.is_empty())
                            .unwrap_or(server.sites.len());
                        server.sites.splice(at..at, sites);
                    }
                    None => servers.push(ServerConfig {
                        port: http_port,
                        tls: None,
                        strict_sni: false,
                        ticket_keys: None,
                        strict_host: opts.strict_host.unwrap_or(true),
                        protocols: Protocols {
                            h2: false,
                            h3: false,
                            ..opts.protocols.unwrap_or_default()
                        },
                        trusted_proxies: opts.trusted.clone().unwrap_or_default(),
                        trusted_strict: opts.strict.unwrap_or(false),
                        client_ip_headers: opts
                            .client_ip_headers
                            .clone()
                            .unwrap_or_else(|| vec![HeaderName::from_static("x-forwarded-for")]),
                        limits: Limits::of(&opts),
                        per_core: cfg!(unix),
                        workers: None,
                        reload: ReloadMode::default(),
                        sites,
                    }),
                }
            }
        }
        for host in &mut managed {
            host.http01 = serves_on_http(&servers, &host.host);
        }
        Some(Arc::new(crate::acme::Settings {
            directory: globals
                .acme_ca
                .clone()
                .unwrap_or_else(|| crate::acme::LETS_ENCRYPT.to_string()),
            root: globals.acme_ca_root.clone(),
            email: globals.email.clone(),
            dir: acme_dir,
            hosts: managed,
        }))
    };
    Ok(Config {
        servers,
        #[cfg(feature = "acme")]
        acme,
        files: crate::files::Totals::default(),
        stores: Vec::new(),
        max_memory: 0,
        watch: crate::watch::Watch::default(),
        grace_period: globals.grace,
        debug: globals.debug,
        modules: Default::default(),
        hidden_params: Vec::new(),
        log_policy: globals.log_policy.clone(),
        #[cfg(feature = "jwt")]
        jwt: None,
        #[cfg(feature = "bot-auth")]
        bot_auth: None,
        #[cfg(feature = "api-firewall")]
        api_firewall: None,
    })
}

fn server_opts(globals: &Globals, port: u16) -> ServerOpts {
    let mut out = ServerOpts::default();
    for (listener, opts) in &globals.servers {
        if listener.is_some_and(|p| p != port) {
            continue;
        }
        if opts.trusted.is_some() {
            out.trusted = opts.trusted.clone();
        }
        if opts.strict.is_some() {
            out.strict = opts.strict;
        }
        if opts.client_ip_headers.is_some() {
            out.client_ip_headers = opts.client_ip_headers.clone();
        }
        if opts.protocols.is_some() {
            out.protocols = opts.protocols;
        }
        if opts.strict_host.is_some() {
            out.strict_host = opts.strict_host;
        }
        if opts.read_header.is_some() {
            out.read_header = opts.read_header;
        }
        if opts.idle.is_some() {
            out.idle = opts.idle;
        }
        if opts.max_header.is_some() {
            out.max_header = opts.max_header;
        }
        if opts.read_body.is_some() {
            out.read_body = opts.read_body;
        }
        if opts.write.is_some() {
            out.write = opts.write;
        }
        if opts.read_body_idle.is_some() {
            out.read_body_idle = opts.read_body_idle;
        }
        if opts.write_idle.is_some() {
            out.write_idle = opts.write_idle;
        }
    }
    out
}

struct Address {
    text: String,
    scheme: Option<String>,
    host: String,
    port: Option<u16>,
}

fn parse_address(text: &str) -> Result<Address> {
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, text),
    };
    if let Some(s) = &scheme
        && s != "http"
        && s != "https"
    {
        bail!("unsupported scheme {s}://");
    }
    if rest.contains('/') {
        bail!("{text}: paths in site addresses are not supported (use a path matcher)");
    }
    let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (host, after) = inner
            .split_once(']')
            .ok_or_else(|| anyhow!("{text}: unclosed [ in address"))?;
        (host.to_string(), after.strip_prefix(':'))
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (rest.to_string(), None),
        }
    };
    let port = match port {
        Some(p) => Some(p.parse::<u16>().map_err(|_| anyhow!("{text}: invalid port {p:?}"))?),
        None => None,
    };
    Ok(Address {
        text: text.to_string(),
        scheme,
        host: host.to_ascii_lowercase(),
        port,
    })
}

fn parse_globals(lines: &[Line]) -> Result<Globals> {
    let mut g = Globals::default();
    for line in lines {
        let args = &line.tokens[1..];
        match line.name() {
            "auto_https" => {
                for arg in args {
                    match arg.text.as_str() {
                        "off" => {
                            g.auto_certs = false;
                            g.auto_redirects = false;
                        }
                        "disable_redirects" => g.auto_redirects = false,
                        "disable_certs" => g.auto_certs = false,
                        "ignore_loaded_certs" => {}
                        _ => bail!(at_err(
                            &line.at,
                            "auto_https: off / disable_redirects / disable_certs / ignore_loaded_certs"
                        )),
                    }
                }
                if args.is_empty() {
                    bail!(at_err(
                        &line.at,
                        "auto_https takes off, disable_redirects or disable_certs"
                    ));
                }
            }
            "email" => {
                let email = one_arg(line)?;
                if !email.contains('@') {
                    bail!(at_err(&line.at, "email: not an address"));
                }
                g.email = Some(email);
            }
            "acme_ca" => {
                let url = one_arg(line)?;
                if !url.starts_with("https://") {
                    bail!(at_err(&line.at, "acme_ca: an https:// directory URL"));
                }
                g.acme_ca = Some(url);
            }
            "acme_ca_root" => g.acme_ca_root = Some(PathBuf::from(one_arg(line)?)),
            "admin" => {
                if args.len() != 1 || args[0].text != "off" {
                    bail!(at_err(&line.at, "admin: only `admin off` (there is no admin endpoint)"));
                }
            }
            "http_port" | "https_port" => {
                let port = one_arg(line)?
                    .parse::<u16>()
                    .map_err(|_| at_err(&line.at, "invalid port"))?;
                if line.name() == "http_port" {
                    g.http_port = port;
                } else {
                    g.https_port = port;
                }
            }
            "grace_period" => g.grace = parse_duration(&one_arg(line)?).map_err(|e| at_err(&line.at, e))?,
            "debug" => g.debug = true,
            "order" => apply_order(&mut g.order, line)?,
            "cache" => parse_cache_global(line, &mut g)?,
            "servers" => {
                let listener = match args.first() {
                    Some(t) => {
                        let address = parse_address(&t.text).map_err(|e| token_err(t, e))?;
                        Some(
                            address
                                .port
                                .ok_or_else(|| token_err(t, "servers: the listener address needs a port"))?,
                        )
                    }
                    None => None,
                };
                g.servers.push((listener, parse_server_opts(line)?));
            }
            "log_policy" => g.log_policy = crate::privacy::Policy::parse(line)?,
            other => bail!(at_err(&line.at, format!("unsupported global option {other:?}"))),
        }
    }
    Ok(g)
}

fn apply_order(order: &mut Vec<String>, line: &Line) -> Result<()> {
    let args: Vec<&str> = line.tokens[1..].iter().map(|t| t.text.as_str()).collect();
    let (name, position) = match args.as_slice() {
        [name, "first"] => (*name, None),
        [name, "last"] => (*name, Some(usize::MAX)),
        [name, how @ ("before" | "after"), other] => {
            let current: Vec<String> = order.iter().filter(|d| d != name).cloned().collect();
            let i = current
                .iter()
                .position(|d| d == other)
                .ok_or_else(|| at_err(&line.at, format!("order: unknown directive {other:?}")))?;
            (*name, Some(if *how == "before" { i } else { i + 1 }))
        }
        _ => bail!(at_err(
            &line.at,
            "order: `order <directive> first|last|before <d>|after <d>`"
        )),
    };
    order.retain(|d| d != name);
    match position {
        None => order.insert(0, name.to_string()),
        Some(i) => order.insert(i.min(order.len()), name.to_string()),
    }
    Ok(())
}

fn parse_server_opts(line: &Line) -> Result<ServerOpts> {
    let mut opts = ServerOpts::default();
    for sub in line.block.as_deref().unwrap_or(&[]) {
        let args = &sub.tokens[1..];
        match sub.name() {
            "trusted_proxies" => {
                if args.first().map(|t| t.text.as_str()) != Some("static") {
                    bail!(at_err(
                        &sub.at,
                        "trusted_proxies: only the `static` source is supported"
                    ));
                }
                opts.trusted = Some(parse_ranges(&args[1..])?);
            }
            "trusted_proxies_strict" => opts.strict = Some(true),
            "strict_sni_host" => {
                opts.strict_host = Some(match args.first().map(|t| t.text.as_str()) {
                    None | Some("on") if args.len() <= 1 => true,
                    Some("insecure_off") if args.len() == 1 => false,
                    _ => bail!(at_err(&sub.at, "strict_sni_host: `strict_sni_host [on|insecure_off]`")),
                });
            }
            "client_ip_headers" => {
                let mut headers = Vec::new();
                for t in args {
                    headers.push(
                        HeaderName::from_bytes(t.text.as_bytes()).map_err(|_| token_err(t, "invalid header name"))?,
                    );
                }
                opts.client_ip_headers = Some(headers);
            }
            "protocols" => {
                let mut p = Protocols {
                    h1: false,
                    h2: false,
                    h2c: false,
                    h3: false,
                };
                for t in args {
                    match t.text.as_str() {
                        "h1" => p.h1 = true,
                        "h2" => p.h2 = true,
                        "h2c" => p.h2c = true,
                        "h3" => p.h3 = true,
                        other => bail!(token_err(t, format!("unknown protocol {other:?}"))),
                    }
                }
                opts.protocols = Some(p);
            }
            "timeouts" => {
                for t in sub.block.as_deref().unwrap_or(&[]) {
                    let name = t.name();
                    match name {
                        "read_header" | "idle" | "read_body" | "write" => {
                            let value = parse_duration(&one_arg(t)?).map_err(|e| at_err(&t.at, e))?;
                            if value.is_zero() {
                                bail!(at_err(&t.at, format!("timeouts: {name} must be more than 0")));
                            }
                            match name {
                                "idle" => opts.idle = Some(value),
                                "read_header" => opts.read_header = Some(value),
                                "read_body" => opts.read_body = Some(value),
                                _ => opts.write = Some(value),
                            }
                        }
                        // `<duration> [<min_rate>]`, as Caddy's: how long a request body, or a
                        // response, may stand still, and the bytes a second it must keep up.
                        "read_body_idle" | "write_idle" => {
                            let (idle, rate) = match &t.tokens[1..] {
                                [idle] if t.block.is_none() => (idle, None),
                                [idle, rate] if t.block.is_none() => (idle, Some(rate)),
                                _ => bail!(at_err(&t.at, format!("timeouts: `{name} <duration> [<min_rate>]`"))),
                            };
                            let value = parse_duration(&idle.text).map_err(|e| token_err(idle, e))?;
                            if value.is_zero() {
                                // Caddy turns it off with a negative value.
                                bail!(token_err(
                                    idle,
                                    format!("timeouts: {name} must be more than 0 (it is not turned off here)")
                                ));
                            }
                            let rate = match rate {
                                Some(rate) => {
                                    crate::parse_size(&rate.text)
                                        .filter(|bytes| *bytes > 0)
                                        .ok_or_else(|| {
                                            token_err(
                                                rate,
                                                format!("timeouts: {name}: the least rate is bytes a second, like 500"),
                                            )
                                        })?
                                }
                                None => 0,
                            };
                            if name == "write_idle" {
                                opts.write_idle = Some((value, rate));
                            } else {
                                opts.read_body_idle = Some((value, rate));
                            }
                        }
                        // Go's writes are cut into chunks for `write_idle` to count between them;
                        // here it counts the bytes the socket takes, whatever the write.
                        "write_max_chunk" => {
                            crate::parse_size(&one_arg(t)?)
                                .filter(|bytes| *bytes > 0)
                                .ok_or_else(|| at_err(&t.at, "timeouts: write_max_chunk is a size, like 64KiB"))?;
                        }
                        other => bail!(at_err(
                            &t.at,
                            format!(
                                "timeouts: unsupported option {other:?} (read_header, read_body, read_body_idle, write, write_idle, write_max_chunk and idle)"
                            )
                        )),
                    }
                }
            }
            "max_header_size" => {
                let arg = one_arg(sub)?;
                // 1 KiB to 1 MiB: HTTP/2 announces it in 32 bits, and hyper buffers HTTP/1.1
                // heads up to ~400 KiB anyway.
                match crate::parse_size(&arg) {
                    Some(size) if (1024..=1 << 20).contains(&size) => opts.max_header = Some(size as usize),
                    _ => bail!(at_err(&sub.at, "max_header_size: a size from 1KiB to 1MiB, like 32KiB")),
                }
            }
            other => bail!(at_err(&sub.at, format!("servers: unsupported option {other:?}"))),
        }
    }
    Ok(opts)
}

fn parse_ranges(tokens: &[Token]) -> Result<Vec<IpNet>> {
    let mut nets = Vec::new();
    for t in tokens {
        if t.text == "private_ranges" {
            nets.extend(PRIVATE_RANGES.iter().map(|r| r.parse::<IpNet>().expect("valid range")));
            continue;
        }
        let net = match t.text.parse::<IpNet>() {
            Ok(net) => net,
            Err(_) => IpNet::from(
                t.text
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| token_err(t, "invalid IP range"))?,
            ),
        };
        nets.push(net);
    }
    if nets.is_empty() {
        bail!("an IP range list needs at least one range");
    }
    Ok(nets)
}

fn parse_log(line: &Line) -> Result<AccessLog> {
    if line.tokens.len() > 2 {
        bail!(at_err(&line.at, "log: `log [name] { … }`"));
    }
    let mut log = AccessLog {
        output: Output::Stderr,
        format: Format::Json,
        privacy: Default::default(),
    };
    for sub in line.block.as_deref().unwrap_or(&[]) {
        if sub.name() == "privacy" {
            log.privacy = crate::privacy::Overrides::parse_block(sub)?;
            continue;
        }
        let value = one_arg(sub)?;
        match (sub.name(), value.as_str()) {
            ("output", "stdout") => log.output = Output::Stdout,
            ("output", "stderr") => log.output = Output::Stderr,
            ("output", "discard") => log.output = Output::Discard,
            ("format", "json") => log.format = Format::Json,
            ("format", "console") => log.format = Format::Console,
            ("level", "INFO" | "info" | "DEBUG" | "debug") => {}
            (name, value) => bail!(at_err(&sub.at, format!("log: unsupported {name} {value:?}"))),
        }
    }
    Ok(log)
}

fn one_arg(line: &Line) -> Result<String> {
    if line.tokens.len() != 2 || line.block.is_some() {
        bail!(at_err(&line.at, format!("{} takes exactly one argument", line.name())));
    }
    Ok(line.tokens[1].text.clone())
}

/// `protocols`, `ciphers` and `curves` of a site's `tls` blocks, as Caddy reads them: `protocols`
/// given again replaces, `ciphers` and `curves` given again add. A name Caddy has and rustls does
/// not (the CBC suites, 3DES, secp521r1) is left out with a warning, so that a Caddyfile that
/// lists it still loads; a list with nothing left is an error.
#[derive(Default)]
struct TlsOptions {
    /// Where the first of them is, for the errors.
    at: Option<Location>,
    protocols: Option<(u8, u8)>,
    ciphers: Option<Vec<rustls::CipherSuite>>,
    curves: Option<Vec<rustls::NamedGroup>>,
}

impl TlsOptions {
    fn read(&mut self, line: &Line) -> Result<()> {
        use crate::tls::{Named, Params};
        if line.block.is_some() {
            bail!(at_err(&line.at, format!("{} takes no block", line.name())));
        }
        self.at.get_or_insert_with(|| line.at.clone());
        let mut names = Vec::new();
        for token in &line.tokens[1..] {
            names.push(static_text(token)?);
        }
        match line.name() {
            "protocols" => {
                if names.is_empty() || names.len() > 2 {
                    bail!(at_err(
                        &line.at,
                        "protocols: `protocols <min> [<max>]`, of tls1.2 and tls1.3"
                    ));
                }
                let mut versions = Vec::new();
                for name in &names {
                    versions.push(Params::protocol(name).ok_or_else(|| {
                        at_err(
                            &line.at,
                            format!("protocols: {name} is not known or not supported (tls1.2, tls1.3)"),
                        )
                    })?);
                }
                let (min, max) = (versions[0], versions.get(1).copied().unwrap_or(3));
                if min > max {
                    bail!(at_err(&line.at, "protocols: the minimum is above the maximum"));
                }
                self.protocols = Some((min, max));
            }
            "ciphers" => {
                let ciphers = self.ciphers.get_or_insert_default();
                for name in &names {
                    match Params::cipher(name) {
                        Named::Has(suite) if !ciphers.contains(&suite) => ciphers.push(suite),
                        Named::Has(_) | Named::Fixed => {}
                        Named::Lacks => {
                            tracing::warn!(at = %line.at, cipher = %name, "tls: a cipher suite this server does not have is left out")
                        }
                        Named::Unknown => bail!(at_err(&line.at, format!("ciphers: {name} is not known"))),
                    }
                }
            }
            _ => {
                let curves = self.curves.get_or_insert_default();
                for name in &names {
                    match Params::curve(name) {
                        Named::Has(curve) if !curves.contains(&curve) => curves.push(curve),
                        Named::Has(_) | Named::Fixed => {}
                        Named::Lacks => {
                            tracing::warn!(at = %line.at, curve = %name, "tls: a curve this server does not have is left out")
                        }
                        Named::Unknown => bail!(at_err(&line.at, format!("curves: {name} is not known"))),
                    }
                }
            }
        }
        Ok(())
    }

    /// `None`: nothing is set, or only what the defaults are.
    fn finish(self) -> Result<Option<crate::tls::Params>> {
        let Some(at) = self.at else { return Ok(None) };
        let (min, max) = self.protocols.unwrap_or((2, 3));
        // No TLS 1.2 suite left (only TLS 1.3 ones named, or ones this server lacks): no TLS 1.2
        // handshake can be made, as in Caddy.
        let no_suite = self.ciphers.as_ref().is_some_and(Vec::is_empty);
        if no_suite && max == 2 {
            bail!(at_err(&at, "ciphers: none of them is a TLS 1.2 suite this server has"));
        }
        let ciphers = self.ciphers.filter(|_| !no_suite && min == 2);
        if self.curves.as_ref().is_some_and(Vec::is_empty) {
            bail!(at_err(&at, "curves: none of them is one this server has"));
        }
        let params = crate::tls::Params {
            no_tls12: min == 3 || no_suite,
            no_tls13: max == 2,
            ciphers,
            curves: self.curves,
        };
        Ok((params != crate::tls::Params::default()).then_some(params))
    }
}

/// `client_auth { … }` of a site's `tls` block: Caddy's `mode` and `trust_pool` (`file`, `inline`,
/// `http`; the older `trusted_ca_cert_file` and `trusted_ca_cert` too), and this server's own
/// `refresh` and `max_stale` of an `http` pool and `revocation` (src/client_auth.rs).
#[cfg(feature = "client-auth")]
fn parse_client_auth(line: &Line) -> Result<crate::client_auth::Spec> {
    use crate::client_auth::{Checked, Mode, Pool, Revocation, Source, Spec};
    if line.tokens.len() != 1 || line.block.is_none() {
        bail!(at_err(&line.at, "client_auth takes a block"));
    }
    let file = |token: &Token| -> Result<Source> { Ok(Source::File(PathBuf::from(static_text(token)?))) };
    let url = |token: &Token| -> Result<Source> {
        let text = static_text(token)?;
        let uri: http::Uri = text.parse().map_err(|_| token_err(token, "not a URL"))?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none() {
            bail!(token_err(token, "an http:// or https:// URL is expected"));
        }
        Ok(Source::Url(uri))
    };
    let inline = |token: &Token| -> Result<Source> {
        let der = crate::client_auth::decode_base64(&static_text(token)?)
            .filter(|der| crate::client_auth::ClientCert::parse(der, false).is_some())
            .ok_or_else(|| token_err(token, "a certificate in base64 (DER) is expected"))?;
        Ok(Source::Inline(der))
    };
    // A time between two readings: not so short that a source is asked without pause.
    let interval = |sub: &Line, what: &str| -> Result<Duration> {
        if sub.tokens.len() != 2 || sub.block.is_some() {
            bail!(at_err(&sub.at, format!("{what} takes a duration")));
        }
        let duration = parse_duration(&sub.tokens[1].text).map_err(|e| token_err(&sub.tokens[1], e))?;
        if duration < Duration::from_secs(10) {
            bail!(token_err(&sub.tokens[1], format!("{what}: at least 10s")));
        }
        Ok(duration)
    };
    // A group of sources, as `trust_pool http`, `crl` and `ocsp` are written: the sources after
    // the word (from the token `from` on) or as `endpoints` of the block, `refresh`, `max_stale`,
    // and where it means something (`strict`) `required`.
    let feed = |line: &Line,
                from: usize,
                what: &str,
                source: &dyn Fn(&Token) -> Result<Source>,
                strict: bool|
     -> Result<(Pool, bool)> {
        let mut read = Pool::default();
        let mut required = false;
        for token in &line.tokens[from..] {
            read.sources.push(source(token)?);
        }
        for inner in line.block.as_deref().unwrap_or(&[]) {
            match inner.name() {
                "endpoints" if inner.tokens.len() > 1 && inner.block.is_none() => {
                    for token in &inner.tokens[1..] {
                        read.sources.push(source(token)?);
                    }
                }
                "refresh" => read.refresh = Some(interval(inner, "refresh")?),
                "max_stale" => read.max_stale = Some(interval(inner, "max_stale")?),
                "required" if strict && inner.tokens.len() == 1 && inner.block.is_none() => required = true,
                // Caddy's `tls { ca <pool> }` of an HTTP pool, with the pool that is files.
                "tls" if inner.tokens.len() == 1 => {
                    for line in inner.block.as_deref().unwrap_or(&[]) {
                        if line.name() != "ca"
                            || line.tokens.get(1).map(|t| t.text.as_str()) != Some("file")
                            || line.tokens.len() < 3
                            || line.block.is_some()
                        {
                            bail!(at_err(
                                &line.at,
                                format!(
                                    "{what}: tls: `ca file <PEM files…>` (the authorities its URLs are verified with)"
                                )
                            ));
                        }
                        for token in &line.tokens[2..] {
                            read.ca.push(PathBuf::from(static_text(token)?));
                        }
                    }
                    if read.ca.is_empty() {
                        bail!(at_err(&inner.at, format!("{what}: tls: `ca file <PEM files…>`")));
                    }
                }
                _ => bail!(at_err(
                    &inner.at,
                    format!(
                        "{what}: `endpoints <…>`, `refresh <duration>`, `max_stale <duration>`, `tls {{ ca file <PEM files…> }}`{}",
                        if strict { ", `required`" } else { "" }
                    )
                )),
            }
        }
        Ok((read, required))
    };
    let choice = |sub: &Line, yes: &str, no: &str| -> Result<bool> {
        match sub.tokens.get(1).map(|t| t.text.as_str()) {
            Some(text) if text == yes && sub.tokens.len() == 2 => Ok(true),
            Some(text) if text == no && sub.tokens.len() == 2 => Ok(false),
            _ => bail!(at_err(&sub.at, format!("{}: `{} {yes}|{no}`", sub.name(), sub.name()))),
        }
    };
    let mut mode: Option<Mode> = None;
    let mut pool: Option<Pool> = None;
    let mut older = Pool::default();
    let mut revocation: Option<Revocation> = None;
    for sub in line.block.as_deref().unwrap_or(&[]) {
        match sub.name() {
            "mode" => {
                let parsed = match &sub.tokens[1..] {
                    [one] if sub.block.is_none() => Mode::parse(&one.text),
                    _ => None,
                };
                mode = Some(parsed.ok_or_else(|| {
                    at_err(
                        &sub.at,
                        "mode: `mode request|require|verify_if_given|require_and_verify`",
                    )
                })?);
            }
            "trust_pool" => {
                if pool.is_some() {
                    bail!(at_err(&sub.at, "trust_pool is given twice"));
                }
                let mut read = Pool::default();
                let inner = sub.block.as_deref().unwrap_or(&[]);
                match sub.tokens.get(1).map(|t| t.text.as_str()) {
                    Some("file") => {
                        for token in &sub.tokens[2..] {
                            read.sources.push(file(token)?);
                        }
                        for line in inner {
                            if line.name() != "pem_file" || line.tokens.len() < 2 {
                                bail!(at_err(&line.at, "trust_pool file: `pem_file <files…>`"));
                            }
                            for token in &line.tokens[1..] {
                                read.sources.push(file(token)?);
                            }
                        }
                    }
                    Some("inline") if sub.tokens.len() == 2 => {
                        for line in inner {
                            if line.name() != "trust_der" || line.tokens.len() < 2 {
                                bail!(at_err(&line.at, "trust_pool inline: `trust_der <base64 DER>`"));
                            }
                            for token in &line.tokens[1..] {
                                read.sources.push(inline(token)?);
                            }
                        }
                    }
                    Some("http") => {
                        read = feed(sub, 2, "trust_pool http", &url, false)?.0;
                        if read.max_stale.is_some() && read.refresh.is_none() {
                            bail!(at_err(&sub.at, "trust_pool http: max_stale needs refresh"));
                        }
                    }
                    _ => bail!(at_err(
                        &sub.at,
                        "trust_pool: `file <PEM files…>`, `inline { trust_der … }` or `http <URLs…>` (Caddy's pki_root, pki_intermediate and storage are not supported)"
                    )),
                }
                if read.sources.is_empty() {
                    bail!(at_err(&sub.at, "trust_pool names no certificate"));
                }
                pool = Some(read);
            }
            // As Caddy wrote it before `trust_pool`.
            "trusted_ca_cert_file" if sub.tokens.len() > 1 && sub.block.is_none() => {
                for token in &sub.tokens[1..] {
                    older.sources.push(file(token)?);
                }
            }
            "trusted_ca_cert" if sub.tokens.len() > 1 && sub.block.is_none() => {
                for token in &sub.tokens[1..] {
                    older.sources.push(inline(token)?);
                }
            }
            "revocation" => {
                if revocation.is_some() || sub.tokens.len() != 1 {
                    bail!(at_err(&sub.at, "revocation takes a block, once"));
                }
                let mut read = Revocation {
                    crl: None,
                    ocsp: None,
                    chain: false,
                };
                let either = |token: &Token| -> Result<Source> {
                    if token.text.contains("://") {
                        url(token)
                    } else {
                        file(token)
                    }
                };
                for line in sub.block.as_deref().unwrap_or(&[]) {
                    let name = line.name();
                    match name {
                        "crl" | "ocsp" => {
                            let lists = name == "crl";
                            let slot = if lists { &mut read.crl } else { &mut read.ocsp };
                            if slot.is_some() {
                                bail!(at_err(&line.at, format!("revocation: {name} is given twice")));
                            }
                            let (feed, required) = feed(line, 1, name, if lists { &either } else { &url }, true)?;
                            if feed.max_stale.is_some() && !required {
                                bail!(at_err(
                                    &line.at,
                                    format!(
                                        "{name}: max_stale needs required (without it nothing is refused for want of an answer)"
                                    )
                                ));
                            }
                            *slot = Some(Checked { feed, required });
                        }
                        "check" => read.chain = choice(line, "chain", "leaf")?,
                        _ => bail!(at_err(
                            &line.at,
                            "revocation: `crl [<files or URLs…>] [{ … }]`, `ocsp [<responder URLs…>] [{ … }]`, `check leaf|chain`"
                        )),
                    }
                }
                if read.crl.is_none() && read.ocsp.is_none() {
                    bail!(at_err(&sub.at, "revocation names neither: `crl`, `ocsp`"));
                }
                revocation = Some(read);
            }
            "verifier" | "trusted_leaf_cert" | "trusted_leaf_cert_file" => {
                bail!(at_err(&sub.at, format!("client_auth: {} is not supported", sub.name())))
            }
            other => bail!(at_err(
                &sub.at,
                format!("client_auth: {other} is not known (mode, trust_pool, revocation)")
            )),
        }
    }
    let pool = match pool {
        Some(pool) if older.sources.is_empty() => pool,
        Some(_) => bail!(at_err(
            &line.at,
            "client_auth: trust_pool and trusted_ca_cert… cannot be combined"
        )),
        None => older,
    };
    // Caddy's default.
    let mode = mode.unwrap_or(if pool.sources.is_empty() {
        Mode::Require
    } else {
        Mode::RequireAndVerify
    });
    if mode.verifies() && pool.sources.is_empty() {
        bail!(at_err(
            &line.at,
            "client_auth: this mode verifies, and needs a trust_pool"
        ));
    }
    if revocation.is_some() && !mode.verifies() {
        bail!(at_err(&line.at, "client_auth: revocation needs a mode that verifies"));
    }
    Ok(Spec { mode, pool, revocation })
}

fn static_text(token: &Token) -> Result<String> {
    Template::parse(&token.text)
        .map_err(|e| token_err(token, e))?
        .as_static()
        .ok_or_else(|| token_err(token, "placeholders are not allowed here"))
}

fn template(token: &Token) -> Result<Template> {
    Template::parse(&token.text).map_err(|e| token_err(token, e))
}

/// A size as Caddy reads it (go-humanize): `1MB` is 10^6 bytes, `1MiB` 2^20, `1.5 kB` 1500; a bare
/// number is bytes.
pub fn parse_bytes(text: &str) -> Option<u64> {
    let text = text.trim().replace(',', "");
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: f64 = number.parse().ok()?;
    let factor: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "ki" | "kib" => 1024.0,
        "m" | "mb" => 1e6,
        "mi" | "mib" => 1_048_576.0,
        "g" | "gb" => 1e9,
        "gi" | "gib" => 1_073_741_824.0,
        "t" | "tb" => 1e12,
        "ti" | "tib" => 1_099_511_627_776.0,
        _ => return None,
    };
    let bytes = (number * factor).round();
    (bytes.is_finite() && bytes < u64::MAX as f64).then_some(bytes as u64)
}

/// Go-style durations (`300ms`, `30s`, `5m`, `1h30m`, `2d`); a bare number is seconds, `-1` is "never".
pub fn parse_duration(text: &str) -> std::result::Result<Duration, String> {
    let text = text.trim();
    if text == "0" || text.starts_with('-') {
        return Ok(Duration::ZERO);
    }
    if let Ok(seconds) = text.parse::<u64>() {
        return Ok(Duration::from_secs(seconds));
    }
    let mut total = 0f64;
    let mut number = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            number.push(c);
            continue;
        }
        let mut unit = c.to_string();
        while let Some(&n) = chars.peek() {
            if n.is_ascii_alphabetic() || n == 'µ' {
                unit.push(n);
                chars.next();
            } else {
                break;
            }
        }
        let value: f64 = number.parse().map_err(|_| format!("invalid duration {text:?}"))?;
        number.clear();
        let factor = match unit.as_str() {
            "ns" => 1e-9,
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            "d" => 86400.0,
            _ => return Err(format!("invalid duration unit in {text:?}")),
        };
        total += value * factor;
    }
    if !number.is_empty() {
        return Err(format!("duration {text:?} needs a unit"));
    }
    Ok(Duration::from_secs_f64(total))
}

/// What compiling a Caddyfile carries along: the global options, the file loader, the proxies'
/// HTTP client. Opaque to a directive parser (`module::DirectiveParser`), which passes it on to
/// `add_matcher`.
pub struct Cx<'a> {
    globals: &'a Globals,
    loader: &'a mut Loader,
    client: HttpClient,
    next_group: u32,
}

/// What compiling one site carries along; opaque to a directive parser.
pub struct SiteCx {
    has_root: bool,
    /// Where a file server or file matcher first needs the site root.
    needs_root: Option<Location>,
}

/// Named matchers (`@name`) visible in a block: its own, then the enclosing blocks'.
pub struct Scope<'p> {
    defs: HashMap<String, MatcherSet>,
    parent: Option<&'p Scope<'p>>,
}

impl Scope<'_> {
    fn lookup(&self, name: &str) -> Option<&MatcherSet> {
        self.defs.get(name).or_else(|| self.parent.and_then(|p| p.lookup(name)))
    }
}

/// A route a directive line compiled to, with the directive's name for the sort by directive
/// order; made with `entry`.
pub struct Entry {
    directive: String,
    route: Route,
}

fn compile_block(
    lines: &[Line],
    parent: Option<&Scope>,
    sort: bool,
    cx: &mut Cx,
    site: &mut SiteCx,
) -> Result<Vec<Route>> {
    let scope = scope_of(lines, parent, cx, site)?;
    compile_lines(lines, &scope, sort, cx, site)
}

/// A site's `handle_errors [<status codes>] { … }` blocks: each one a route, matched by the failure's
/// status (`404`, or a class such as `5xx`; none: any), its block sorted like the site's. As Caddy
/// does, the blocks with status codes come first and the others last, and a block that does not
/// answer lets the next one that matches run.
fn compile_error_blocks(
    lines: &[&Line],
    scope: &Scope,
    cx: &mut Cx,
    site: &mut SiteCx,
) -> Result<Option<Arc<[Route]>>> {
    let mut routes = Vec::new();
    for line in lines {
        let mut ranges = Vec::new();
        for t in &line.tokens[1..] {
            let text = t.text.as_str();
            let class = text.strip_suffix("xx").filter(|d| d.len() == 1);
            let range = match class {
                Some(digit) => digit.parse::<u16>().ok().map(|d| (d * 100, d * 100 + 99)),
                None if text.len() == 3 => text.parse::<u16>().ok().map(|code| (code, code)),
                None => None,
            };
            match range {
                Some(range) if (100..=599).contains(&range.0) => ranges.push(range),
                _ => bail!(token_err(
                    t,
                    "handle_errors: a status code (404) or class (4xx) is expected"
                )),
            }
        }
        let block = line.block.as_deref().unwrap_or(&[]);
        let inner = compile_block(block, Some(scope), true, cx, site)?;
        let matcher = (!ranges.is_empty()).then(|| MatcherSet {
            matchers: vec![Matcher::ErrorStatus(ranges)],
        });
        routes.push(Route {
            matcher,
            group: None,
            handler: Handler::Subroute(inner.into()),
        });
    }
    if routes.is_empty() {
        return Ok(None);
    }
    routes.sort_by_key(|route| route.matcher.is_none());
    Ok(Some(routes.into()))
}

/// The named matchers a block defines, over its parent's.
fn scope_of<'p>(lines: &[Line], parent: Option<&'p Scope<'p>>, cx: &mut Cx, site: &mut SiteCx) -> Result<Scope<'p>> {
    let mut scope = Scope {
        defs: HashMap::new(),
        parent,
    };
    for line in lines.iter().filter(|l| l.name().starts_with('@')) {
        let name = line.name()[1..].to_string();
        if name.is_empty() {
            bail!(at_err(&line.at, "a named matcher needs a name"));
        }
        if scope.defs.contains_key(&name) {
            bail!(at_err(&line.at, format!("matcher @{name} is defined more than once")));
        }
        let set = parse_matcher_def(line, &name, cx, site)?;
        scope.defs.insert(name, set);
    }
    Ok(scope)
}

/// A block's directives as routes (sorted like Caddy unless it is a `route` block).
fn compile_lines(lines: &[Line], scope: &Scope, sort: bool, cx: &mut Cx, site: &mut SiteCx) -> Result<Vec<Route>> {
    let mut entries = Vec::new();
    for line in lines.iter().filter(|l| !l.name().starts_with('@')) {
        entries.extend(compile_directive(line, scope, cx, site)?);
    }
    if sort {
        let positions: HashMap<&str, usize> = cx
            .globals
            .order
            .iter()
            .enumerate()
            .map(|(i, d)| (d.as_str(), i))
            .collect();
        go_stable_sort(&mut entries, |a, b| less(a, b, &positions));
    }
    cx.next_group += 1;
    let group = cx.next_group;
    Ok(entries
        .into_iter()
        .map(|mut e| {
            if e.directive == "handle" || e.directive == "handle_path" {
                e.route.group = Some(group);
            }
            e.route
        })
        .collect())
}

/// Caddy's `sortRoutes` comparator.
fn less(a: &Entry, b: &Entry, positions: &HashMap<&str, usize>) -> bool {
    if a.directive != b.directive {
        let pa = positions.get(a.directive.as_str()).copied().unwrap_or(usize::MAX);
        let pb = positions.get(b.directive.as_str()).copied().unwrap_or(usize::MAX);
        return pa < pb;
    }
    let pa = a.route.matcher.as_ref().and_then(|m| m.single_path());
    let pb = b.route.matcher.as_ref().and_then(|m| m.single_path());
    let (la, lb) = (pa.map_or(0, str::len), pb.map_or(0, str::len));
    let by_path = if la > 0 && lb > 0 {
        let (pa, pb) = (pa.unwrap_or(""), pb.unwrap_or(""));
        if pa.trim_end_matches('*') == pb.trim_end_matches('*') {
            la < lb
        } else {
            la > lb
        }
    } else {
        a.route.matcher.is_some() && b.route.matcher.is_none()
    };
    if a.directive == "vars" { !by_path } else { by_path }
}

/// Go's `sort.Stable`: insertion sort on blocks of 20, then SymMerge — the same order as Caddy even
/// when the comparator is not a strict weak order.
fn go_stable_sort<T>(data: &mut [T], less: impl Fn(&T, &T) -> bool) {
    let n = data.len();
    let mut block = 20;
    let (mut a, mut b) = (0, block);
    while b <= n {
        insertion_sort(data, a, b, &less);
        a = b;
        b += block;
    }
    insertion_sort(data, a, n, &less);
    while block < n {
        let (mut a, mut b) = (0, 2 * block);
        while b <= n {
            sym_merge(data, a, a + block, b, &less);
            a = b;
            b += 2 * block;
        }
        let m = a + block;
        if m < n {
            sym_merge(data, a, m, n, &less);
        }
        block *= 2;
    }
}

fn insertion_sort<T>(data: &mut [T], a: usize, b: usize, less: &impl Fn(&T, &T) -> bool) {
    for i in a + 1..b {
        let mut j = i;
        while j > a && less(&data[j], &data[j - 1]) {
            data.swap(j, j - 1);
            j -= 1;
        }
    }
}

fn sym_merge<T>(data: &mut [T], a: usize, m: usize, b: usize, less: &impl Fn(&T, &T) -> bool) {
    if m - a == 1 {
        let (mut i, mut j) = (m, b);
        while i < j {
            let h = (i + j) / 2;
            if less(&data[h], &data[a]) {
                i = h + 1;
            } else {
                j = h;
            }
        }
        for k in a..i - 1 {
            data.swap(k, k + 1);
        }
        return;
    }
    if b - m == 1 {
        let (mut i, mut j) = (a, m);
        while i < j {
            let h = (i + j) / 2;
            if !less(&data[m], &data[h]) {
                i = h + 1;
            } else {
                j = h;
            }
        }
        let mut k = m;
        while k > i {
            data.swap(k, k - 1);
            k -= 1;
        }
        return;
    }
    let mid = (a + b) / 2;
    let n = mid + m;
    let (mut start, mut r) = if m > mid { (n - b, mid) } else { (a, m) };
    let p = n - 1;
    while start < r {
        let c = (start + r) / 2;
        if !less(&data[p - c], &data[c]) {
            start = c + 1;
        } else {
            r = c;
        }
    }
    let end = n - start;
    if start < m && m < end {
        rotate(data, start, m, end);
    }
    if a < start && start < mid {
        sym_merge(data, a, start, mid, less);
    }
    if mid < end && end < b {
        sym_merge(data, mid, end, b, less);
    }
}

fn rotate<T>(data: &mut [T], a: usize, m: usize, b: usize) {
    data[a..b].rotate_left(m - a);
}

/// The matcher token after the directive name: `*`, `/path`, `@name` (unquoted), and where the
/// arguments start.
pub fn matcher_token(line: &Line, scope: &Scope) -> Result<(Option<MatcherSet>, usize)> {
    let Some(t) = line.tokens.get(1) else {
        return Ok((None, 1));
    };
    if t.quoted {
        return Ok((None, 1));
    }
    if t.text == "*" {
        return Ok((None, 2));
    }
    if t.text.starts_with('/') {
        return Ok((
            Some(MatcherSet {
                matchers: vec![Matcher::Path(vec![PathPattern::new(&t.text)])],
            }),
            2,
        ));
    }
    if let Some(name) = t.text.strip_prefix('@') {
        let set = scope
            .lookup(name)
            .ok_or_else(|| token_err(t, format!("matcher @{name} is not defined")))?;
        return Ok((Some(set.clone()), 2));
    }
    Ok((None, 1))
}

/// A route of `directive` (its name, for the sort by directive order): the matcher the line had,
/// if any, and the handler.
pub fn entry(directive: &str, matcher: Option<MatcherSet>, handler: Handler) -> Entry {
    Entry {
        directive: directive.to_string(),
        route: Route {
            matcher,
            group: None,
            handler,
        },
    }
}

fn no_block(line: &Line) -> Result<()> {
    if line.block.is_some() {
        bail!(at_err(&line.at, format!("{} takes no block", line.name())));
    }
    Ok(())
}

fn compile_directive(line: &Line, scope: &Scope, cx: &mut Cx, site: &mut SiteCx) -> Result<Vec<Entry>> {
    let name = line.name();
    match name {
        "root" => {
            no_block(line)?;
            let args = &line.tokens[1..];
            let (matcher, path) = match args.len() {
                1 => (None, &args[0]),
                2 => {
                    let (matcher, start) = matcher_token(line, scope)?;
                    if start != 2 {
                        bail!(at_err(&line.at, "root: `root [<matcher>] <path>`"));
                    }
                    (matcher, &args[1])
                }
                _ => bail!(at_err(&line.at, "root: `root [<matcher>] <path>`")),
            };
            let store = cx.loader.store(&static_text(path)?).map_err(|e| token_err(path, e))?;
            site.has_root = true;
            Ok(vec![entry(name, matcher, Handler::Root(store))])
        }
        "header" | "request_header" => {
            let (matcher, start) = matcher_token(line, scope)?;
            let mut ops = Vec::new();
            let mut deferred = false;
            if line.tokens.len() > start {
                ops.push(parse_header_op(&line.tokens[start..], &line.at)?);
            }
            for sub in line.block.as_deref().unwrap_or(&[]) {
                if name == "request_header" {
                    bail!(at_err(&sub.at, "request_header takes no block"));
                }
                if sub.name() == "defer" && sub.tokens.len() == 1 && sub.block.is_none() {
                    deferred = true;
                    continue;
                }
                if sub.name() == "match" {
                    bail!(at_err(&sub.at, "header: response matchers are not supported"));
                }
                no_block(sub)?;
                ops.push(parse_header_op(&sub.tokens, &sub.at)?);
            }
            if ops.is_empty() {
                bail!(at_err(&line.at, format!("{name} needs a header field")));
            }
            if name == "request_header" {
                return Ok(vec![entry(name, matcher, Handler::RequestHeader(ops))]);
            }
            deferred |= ops.iter().any(HeaderOp::needs_defer);
            let dynamic = ops.iter().any(HeaderOp::is_dynamic);
            Ok(vec![entry(name, matcher, Handler::Header { ops, deferred, dynamic })])
        }
        "request_body" => {
            let (matcher, start) = matcher_token(line, scope)?;
            if line.tokens.len() != start {
                bail!(at_err(
                    &line.at,
                    "request_body: `request_body [<matcher>] { max_size <size> }`"
                ));
            }
            let mut max = None;
            for sub in line.block.as_deref().unwrap_or(&[]) {
                match sub.name() {
                    "max_size" => {
                        let text = one_arg(sub)?;
                        let size = parse_bytes(&text).ok_or_else(|| {
                            at_err(
                                &sub.at,
                                format!("request_body: invalid size {text:?} (e.g. 1MB, 512KiB)"),
                            )
                        })?;
                        max = Some(size);
                    }
                    other => bail!(at_err(
                        &sub.at,
                        format!("request_body: unsupported option {other:?} (only max_size)")
                    )),
                }
            }
            let max = max.ok_or_else(|| at_err(&line.at, "request_body needs max_size"))?;
            Ok(vec![entry(name, matcher, Handler::RequestBody(max))])
        }
        "redir" => {
            no_block(line)?;
            let (matcher, start) = matcher_token(line, scope)?;
            let args = &line.tokens[start..];
            if args.is_empty() || args.len() > 2 {
                bail!(at_err(&line.at, "redir: `redir [<matcher>] <to> [<code>]`"));
            }
            let to = template(&args[0])?;
            let (status, html) = match args.get(1).map(|t| t.text.as_str()) {
                None | Some("temporary") => (StatusCode::FOUND, false),
                Some("permanent") => (StatusCode::MOVED_PERMANENTLY, false),
                Some("html") => (StatusCode::OK, true),
                Some(code) => {
                    let code: u16 = code
                        .parse()
                        .map_err(|_| token_err(&args[1], "redir: invalid status code"))?;
                    if !(300..=399).contains(&code) {
                        bail!(token_err(&args[1], "redir: the status code must be 3xx"));
                    }
                    (StatusCode::from_u16(code).expect("3xx"), false)
                }
            };
            Ok(vec![entry(name, matcher, Handler::Redir { to, status, html })])
        }
        "rewrite" => {
            no_block(line)?;
            let (matcher, start) = matcher_token(line, scope)?;
            if line.tokens.len() != start + 1 {
                bail!(at_err(&line.at, "rewrite: `rewrite [<matcher>] <to>`"));
            }
            Ok(vec![entry(
                name,
                matcher,
                Handler::Rewrite(template(&line.tokens[start])?),
            )])
        }
        "try_files" => {
            no_block(line)?;
            if line.tokens.len() < 2 {
                bail!(at_err(&line.at, "try_files needs at least one file"));
            }
            let mut candidates = Vec::new();
            for t in &line.tokens[1..] {
                if t.text.contains('?') || t.text.starts_with('=') {
                    bail!(token_err(
                        t,
                        "try_files: query strings and =status entries are not supported"
                    ));
                }
                candidates.push(TryFile::new(template(t)?));
            }
            site.needs_root.get_or_insert(line.at.clone());
            let matcher = MatcherSet {
                matchers: vec![Matcher::File(FileMatcher {
                    root: None,
                    try_files: candidates,
                })],
            };
            let to = Template::parse("{file_match.relative}").expect("valid");
            Ok(vec![entry(name, Some(matcher), Handler::Rewrite(to))])
        }
        "encode" => {
            let (matcher, start) = matcher_token(line, scope)?;
            Ok(vec![entry(
                name,
                matcher,
                Handler::Encode(Arc::new(parse_encode(line, start)?)),
            )])
        }
        "route" | "handle" => {
            let (matcher, start) = matcher_token(line, scope)?;
            if line.tokens.len() != start {
                bail!(at_err(&line.at, format!("{name}: `{name} [<matcher>] {{ … }}`")));
            }
            let block = line.block.as_deref().unwrap_or(&[]);
            let routes = compile_block(block, Some(scope), name == "handle", cx, site)?;
            Ok(vec![entry(name, matcher, Handler::Subroute(routes.into()))])
        }
        "handle_path" => {
            let pattern = match line.tokens.get(1) {
                Some(t) if !t.quoted && t.text.starts_with('/') && line.tokens.len() == 2 => t.text.to_lowercase(),
                _ => bail!(at_err(&line.at, "handle_path: `handle_path <path_prefix>* { … }`")),
            };
            let prefix = pattern.trim_end_matches('*').trim_end_matches('/').to_string();
            let block = line.block.as_deref().unwrap_or(&[]);
            let mut routes = vec![Route {
                matcher: None,
                group: None,
                handler: Handler::StripPrefix(prefix),
            }];
            routes.extend(compile_block(block, Some(scope), true, cx, site)?);
            let matcher = MatcherSet {
                matchers: vec![Matcher::Path(vec![PathPattern::new(&pattern)])],
            };
            Ok(vec![entry(name, Some(matcher), Handler::Subroute(routes.into()))])
        }
        "respond" => {
            let (matcher, start) = matcher_token(line, scope)?;
            let args = &line.tokens[start..];
            let status_of = |t: &Token| -> Option<StatusCode> {
                (t.text.len() == 3)
                    .then(|| t.text.parse::<u16>().ok())
                    .flatten()
                    .and_then(|c| StatusCode::from_u16(c).ok())
            };
            let (mut body, mut status) = (Template::default(), None);
            match args {
                [] => {}
                [one] => match status_of(one) {
                    Some(code) => status = Some(code),
                    None => body = template(one)?,
                },
                [text, code] => {
                    body = template(text)?;
                    status = Some(status_of(code).ok_or_else(|| token_err(code, "respond: invalid status code"))?);
                }
                _ => bail!(at_err(&line.at, "respond: `respond [<matcher>] [<body>] [<status>]`")),
            }
            let mut close = false;
            for sub in line.block.as_deref().unwrap_or(&[]) {
                match sub.name() {
                    "body" => body = template(sub.tokens.get(1).ok_or_else(|| at_err(&sub.at, "body needs a value"))?)?,
                    "close" => close = true,
                    other => bail!(at_err(&sub.at, format!("respond: unsupported option {other:?}"))),
                }
            }
            // 1xx: only 103 Early Hints, which sends the headers set so far and goes on (Caddy).
            if let Some(code) = status.filter(StatusCode::is_informational) {
                if code != StatusCode::EARLY_HINTS {
                    bail!(at_err(&line.at, "respond: of the 1xx statuses only 103 (Early Hints)"));
                }
                if !body.is_empty() || close {
                    bail!(at_err(&line.at, "respond 103 sends headers only: no body, no close"));
                }
            }
            Ok(vec![entry(
                name,
                matcher,
                Handler::Respond {
                    status,
                    body: crate::handler::RespondBody::new(body),
                    close,
                },
            )])
        }
        "rate_limit" => parse_rate_limit(line, cx, site),
        "cache" => parse_cache(line, scope, cx),
        "error" => {
            let (matcher, start) = matcher_token(line, scope)?;
            let args = &line.tokens[start..];
            let usage = "error: `error [<matcher>] <status>|<message> [<status>]`";
            let status_of = |t: &Token| -> Result<StatusCode> {
                (t.text.len() == 3)
                    .then(|| t.text.parse::<u16>().ok())
                    .flatten()
                    .filter(|c| (400..=599).contains(c))
                    .and_then(|c| StatusCode::from_u16(c).ok())
                    .ok_or_else(|| token_err(t, "error: the status must be 4xx or 5xx"))
            };
            let (mut message, mut status) = (None, StatusCode::INTERNAL_SERVER_ERROR);
            match args {
                // One argument: a status when it is three digits, else the message (Caddy).
                [one] if one.text.len() == 3 && one.text.parse::<u16>().is_ok_and(|c| c > 0) => {
                    status = status_of(one)?
                }
                [one] => message = Some(template(one)?),
                [text, code] => {
                    message = Some(template(text)?);
                    status = status_of(code)?;
                }
                _ => bail!(at_err(&line.at, usage)),
            }
            for sub in line.block.as_deref().unwrap_or(&[]) {
                match (sub.name(), &sub.tokens[1..]) {
                    ("message", [text]) if message.is_none() && sub.block.is_none() => message = Some(template(text)?),
                    ("message", _) => bail!(at_err(&sub.at, "error: one message (`message <text>`)")),
                    (other, _) => bail!(at_err(&sub.at, format!("error: unsupported option {other:?}"))),
                }
            }
            let message = message.unwrap_or_default();
            Ok(vec![entry(name, matcher, Handler::Error { status, message })])
        }
        "reverse_proxy" => {
            let (matcher, start) = matcher_token(line, scope)?;
            let proxy = parse_reverse_proxy(line, start, cx)?;
            Ok(vec![entry(name, matcher, Handler::Proxy(Arc::new(proxy)))])
        }
        "file_server" => {
            let (matcher, start) = matcher_token(line, scope)?;
            if line.tokens.len() > start {
                bail!(at_err(&line.at, "file_server: browse is not supported"));
            }
            let mut fs = FileServer::default();
            for sub in line.block.as_deref().unwrap_or(&[]) {
                let args = &sub.tokens[1..];
                match sub.name() {
                    "root" => {
                        fs.root = Some(
                            cx.loader
                                .store(&static_text(&args[0])?)
                                .map_err(|e| at_err(&sub.at, e))?,
                        )
                    }
                    "hide" => fs.hide.extend(args.iter().map(|t| t.text.clone())),
                    "index" => fs.index = args.iter().map(|t| t.text.clone()).collect(),
                    "precompressed" => {
                        fs.precompressed = if args.is_empty() {
                            vec![Encoding::Br, Encoding::Zstd, Encoding::Gzip]
                        } else {
                            args.iter()
                                .map(|t| {
                                    Encoding::parse(&t.text)
                                        .ok_or_else(|| token_err(t, "precompressed: br, zstd or gzip"))
                                })
                                .collect::<Result<_>>()?
                        }
                    }
                    "pass_thru" => fs.pass_thru = true,
                    "disable_canonical_uris" => fs.canonical_uris = false,
                    other => bail!(at_err(&sub.at, format!("file_server: unsupported option {other:?}"))),
                }
            }
            if fs.root.is_none() {
                site.needs_root.get_or_insert(line.at.clone());
            }
            Ok(vec![entry(name, matcher, Handler::Files(Arc::new(fs)))])
        }
        "tls" | "log" | "bind" | "handle_errors" => bail!(at_err(
            &line.at,
            format!("{name} is only allowed at the top of a site block")
        )),
        "import" => bail!(at_err(&line.at, "unresolved import")),
        // A module's directive (src/module.rs), or none.
        other => match crate::module::registry().directive(other) {
            Some(directive) => (directive.parse)(line, scope, cx, site),
            None => bail!(at_err(&line.at, format!("unsupported directive {other:?}"))),
        },
    }
}

/// Whether a `header` of these routes, at any depth, sets `Use-As-Dictionary` (RFC 9842): the
/// site declares compression dictionaries, so its file servers may answer with deltas to them
/// (src/deltas.rs). Whatever the directive's matcher: this is whether the site uses them at all.
fn declares_dictionaries(routes: &[Route]) -> bool {
    routes.iter().any(|route| match &route.handler {
        Handler::Header { ops, .. } => ops.iter().any(|op| match op {
            HeaderOp::Set(name, _) | HeaderOp::Add(name, _) | HeaderOp::Default(name, _) => {
                name.as_str() == "use-as-dictionary"
            }
            HeaderOp::Delete(_) | HeaderOp::DeletePrefix(_) => false,
        }),
        Handler::Subroute(list) => declares_dictionaries(list),
        _ => false,
    })
}

fn each_file_server(routes: &[Route], f: &mut dyn FnMut(&FileServer)) {
    for route in routes {
        match &route.handler {
            Handler::Files(files) => f(files),
            Handler::Subroute(list) => each_file_server(list, f),
            _ => {}
        }
    }
}

fn parse_header_op(tokens: &[Token], at: &Location) -> Result<HeaderOp> {
    let field = &tokens[0];
    let (kind, name) = match field.text.chars().next() {
        Some(c @ ('+' | '-' | '?' | '>')) => (Some(c), &field.text[1..]),
        _ => (None, field.text.as_str()),
    };
    if kind == Some('>') {
        bail!(token_err(field, "header: the > prefix is not supported (use defer)"));
    }
    if tokens.len() > 2 {
        bail!(at_err(at, "header: find/replace is not supported"));
    }
    if kind == Some('-') {
        if tokens.len() != 1 {
            bail!(at_err(at, "header: a deleted field takes no value"));
        }
        if let Some(prefix) = name.strip_suffix('*') {
            return Ok(HeaderOp::DeletePrefix(prefix.to_ascii_lowercase()));
        }
        return Ok(HeaderOp::Delete(header_name(field, name)?));
    }
    let value = tokens
        .get(1)
        .ok_or_else(|| at_err(at, format!("header {name}: a value is required")))?;
    let header = header_name(field, name)?;
    let value = Value::new(template(value)?).map_err(|e| token_err(value, e))?;
    Ok(match kind {
        Some('+') => HeaderOp::Add(header, value),
        Some('?') => HeaderOp::Default(header, value),
        _ => HeaderOp::Set(header, value),
    })
}

/// Checked, then kept as an interned `'static` name (cloned without a reference count; once however
/// often the configuration is reloaded).
fn header_name(token: &Token, name: &str) -> Result<HeaderName> {
    let checked = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| token_err(token, format!("invalid header name {name:?}")))?;
    Ok(HeaderName::from_static(crate::files::intern(checked.as_str())))
}

fn parse_encode(line: &Line, start: usize) -> Result<Encode> {
    let mut encode = Encode {
        formats: Vec::new(),
        ..Encode::default()
    };
    let add = |formats: &mut Vec<Encoding>, t: &Token| -> Result<()> {
        let e = Encoding::parse(&t.text).ok_or_else(|| token_err(t, "encode: formats are zstd, br and gzip"))?;
        if !formats.contains(&e) {
            formats.push(e);
        }
        Ok(())
    };
    for t in &line.tokens[start..] {
        add(&mut encode.formats, t)?;
    }
    let mut prefer: Option<Vec<Encoding>> = None;
    for sub in line.block.as_deref().unwrap_or(&[]) {
        let args = &sub.tokens[1..];
        match sub.name() {
            "gzip" => {
                add(&mut encode.formats, &sub.tokens[0])?;
                if let Some(level) = args.first() {
                    encode.gzip_level = level
                        .text
                        .parse()
                        .ok()
                        .filter(|l| *l <= 9)
                        .ok_or_else(|| token_err(level, "gzip level 0–9"))?;
                }
            }
            "br" => {
                add(&mut encode.formats, &sub.tokens[0])?;
                if let Some(level) = args.first() {
                    encode.br_level = level
                        .text
                        .parse()
                        .ok()
                        .filter(|l| *l <= 11)
                        .ok_or_else(|| token_err(level, "br level 0–11"))?;
                }
            }
            "zstd" => {
                add(&mut encode.formats, &sub.tokens[0])?;
                if let Some(level) = args.first() {
                    encode.zstd_level = match level.text.as_str() {
                        "fastest" => 1,
                        "default" => 3,
                        "better" => 7,
                        "best" => 11,
                        other => other
                            .parse()
                            .ok()
                            .filter(|l| (1..=22).contains(l))
                            .ok_or_else(|| token_err(level, "zstd level"))?,
                    };
                }
            }
            "minimum_length" => {
                encode.minimum_length = one_arg(sub)?
                    .parse()
                    .map_err(|_| at_err(&sub.at, "minimum_length: a number of bytes"))?
            }
            "prefer" => {
                let mut list = Vec::new();
                for t in args {
                    add(&mut list, t)?;
                }
                prefer = Some(list);
            }
            "match" => {
                let mut types: Option<Vec<String>> = None;
                for m in sub.block.as_deref().unwrap_or(&[]) {
                    let margs = &m.tokens[1..];
                    match (m.name(), margs.first().map(|t| t.text.to_ascii_lowercase())) {
                        ("header", Some(field)) if field == "content-type" => {
                            types
                                .get_or_insert_with(Vec::new)
                                .extend(margs[1..].iter().map(|t| t.text.to_ascii_lowercase()));
                        }
                        ("status", _) => {
                            for t in margs {
                                encode.statuses.push(parse_status_range(t)?);
                            }
                        }
                        _ => bail!(at_err(
                            &m.at,
                            "encode match: only `header Content-Type …` and `status …`"
                        )),
                    }
                }
                if let Some(types) = types {
                    encode.types = types;
                }
            }
            other => bail!(at_err(&sub.at, format!("encode: unsupported option {other:?}"))),
        }
    }
    if encode.formats.is_empty() {
        encode.formats = vec![Encoding::Zstd, Encoding::Gzip];
    }
    if let Some(prefer) = prefer {
        let mut ordered = prefer.clone();
        ordered.extend(encode.formats.iter().filter(|e| !prefer.contains(e)));
        encode.formats = ordered;
    }
    if encode.types.is_empty() {
        encode.types = DEFAULT_TYPES.iter().map(|s| s.to_string()).collect();
    }
    Ok(encode)
}

fn parse_status_range(t: &Token) -> Result<(u16, u16)> {
    let text = t.text.to_ascii_lowercase();
    if text.len() == 3 && text.ends_with("xx") {
        let class: u16 = text[..1].parse().map_err(|_| token_err(t, "status: 2xx or 200"))?;
        return Ok((class * 100, class * 100 + 99));
    }
    let code: u16 = text.parse().map_err(|_| token_err(t, "status: 2xx or 200"))?;
    Ok((code, code))
}

fn parse_upstream(t: &Token) -> Result<(Authority, Option<UpstreamScheme>)> {
    let text = static_text(t)?;
    upstream_address(&text).map_err(|e| token_err(t, format!("reverse_proxy: {e}")))
}

/// An upstream as `reverse_proxy` takes it (`host:port`, `http://host:port`,
/// `https://host[:port]`, `h2c://host:port`, `:port` for localhost, `host` for port 80), as the
/// authority it is dialled at. The request checks name upstreams the same way (`upstreams` in src/jwt and
/// src/apifw).
pub fn upstream_authority(text: &str) -> std::result::Result<Authority, String> {
    upstream_address(text).map(|(authority, _)| authority)
}

/// The scheme an upstream is written with: what it says of the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamScheme {
    /// `http://`: no TLS.
    Http,
    /// `https://`: TLS, and port 443 unless one is given.
    Https,
    /// `h2c://`: HTTP/2 without TLS.
    H2c,
}

/// `upstream_authority`, with the scheme the upstream is written with; `None` without one (as
/// Caddy: a port, 443 too, says nothing of the transport).
pub fn upstream_address(text: &str) -> std::result::Result<(Authority, Option<UpstreamScheme>), String> {
    let (rest, scheme) = match text.split_once("://") {
        Some(("http", rest)) => (rest, Some(UpstreamScheme::Http)),
        Some(("https", rest)) => (rest, Some(UpstreamScheme::Https)),
        Some(("h2c", rest)) => (rest, Some(UpstreamScheme::H2c)),
        // As Caddy says it.
        Some(("ws", _)) => return Err("the scheme ws:// is only for browsers: use http://".into()),
        Some(("wss", _)) => return Err("the scheme wss:// is only for browsers: use https://".into()),
        Some((scheme, _)) => {
            return Err(format!(
                "{scheme}:// upstreams are not supported (http://, https:// and h2c:// are)"
            ));
        }
        None => (text, None),
    };
    let default_port = if scheme == Some(UpstreamScheme::Https) { 443 } else { 80 };
    if rest.starts_with("unix/") || rest.contains('/') {
        return Err("an upstream is host:port (no unix sockets or paths)".into());
    }
    let with_port = if rest.starts_with(':') {
        format!("localhost{rest}")
    } else if rest
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty())
        && !rest.ends_with(']')
    {
        rest.to_string()
    } else {
        format!("{rest}:{default_port}")
    };
    with_port
        .parse::<Authority>()
        .map(|authority| (authority, scheme))
        .map_err(|_| "invalid upstream address".to_string())
}

impl Config {
    /// Every route of every site, `route` and `handle` blocks entered, with the site's hosts
    /// (`example.com, www.example.com`, or `:8080` for a site without a host): how a module finds
    /// the routes its directives installed (`Module::validate`).
    pub fn each_route(&self, f: &mut dyn FnMut(&str, &Route)) {
        fn walk(routes: &[Route], hosts: &str, f: &mut dyn FnMut(&str, &Route)) {
            for route in routes {
                f(hosts, route);
                if let Handler::Subroute(list) = &route.handler {
                    walk(list, hosts, f);
                }
            }
        }
        for server in &self.servers {
            for site in &server.sites {
                let hosts = if site.hosts.is_empty() {
                    format!(":{}", server.port)
                } else {
                    site.hosts.join(", ")
                };
                walk(&site.routes, &hosts, f);
            }
        }
    }

    /// The sets of servers of every `reverse_proxy` that has one (a name, several upstreams, or
    /// health settings), for the DNS thread (src/dns.rs).
    pub fn upstream_sets(&self) -> Vec<Arc<crate::upstreams::Set>> {
        self.proxies()
            .iter()
            .filter_map(|proxy| proxy.servers.set().cloned())
            .collect()
    }

    /// Every `reverse_proxy` of the configuration, for the health checker (src/health.rs).
    pub fn proxies(&self) -> Vec<Arc<ReverseProxy>> {
        fn walk(routes: &[Route], out: &mut Vec<Arc<ReverseProxy>>) {
            for route in routes {
                match &route.handler {
                    Handler::Proxy(proxy) => out.push(proxy.clone()),
                    Handler::Subroute(list) => walk(list, out),
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        for server in &self.servers {
            for site in &server.sites {
                walk(&site.routes, &mut out);
                if let Some(errors) = &site.errors {
                    walk(errors, &mut out);
                }
            }
        }
        out
    }

    /// Every upstream a `reverse_proxy` of the configuration sends to, once each.
    pub fn upstreams(&self) -> Vec<Authority> {
        fn walk(routes: &[Route], out: &mut Vec<Authority>) {
            for route in routes {
                match &route.handler {
                    Handler::Proxy(proxy) => {
                        for upstream in &proxy.upstreams {
                            if !out.contains(upstream) {
                                out.push(upstream.clone());
                            }
                        }
                    }
                    Handler::Subroute(list) => walk(list, out),
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        for server in &self.servers {
            for site in &server.sites {
                walk(&site.routes, &mut out);
            }
        }
        out
    }
}

/// An `lb_policy` (or the `fallback` of one) from its words; `weights`: those of
/// `weighted_round_robin`, one per upstream.
fn lb_policy(texts: &[&str], at: &Location, weights: &mut Option<Vec<u32>>) -> Result<Policy> {
    Ok(match texts {
        ["random"] => Policy::Random,
        ["random_choose", n] => match n.parse::<u32>() {
            Ok(n) if n >= 2 => Policy::RandomChoose(n),
            _ => bail!(at_err(at, "lb_policy random_choose takes a number of 2 or more")),
        },
        ["first"] => Policy::First,
        ["round_robin"] => Policy::RoundRobin,
        ["weighted_round_robin", list @ ..] if !list.is_empty() => {
            let parsed: std::result::Result<Vec<u32>, _> = list.iter().map(|w| w.parse::<u32>()).collect();
            match parsed {
                Ok(list) if list.iter().all(|&w| w > 0) => *weights = Some(list),
                _ => bail!(at_err(
                    at,
                    "lb_policy weighted_round_robin takes a weight (1 or more) per upstream"
                )),
            }
            Policy::WeightedRoundRobin
        }
        ["least_conn"] => Policy::LeastConn,
        ["ip_hash"] => Policy::IpHash,
        ["client_ip_hash"] => Policy::ClientIpHash,
        ["uri_hash"] => Policy::UriHash,
        ["query", key] => Policy::Query((*key).to_string()),
        ["header", name] => Policy::Header(
            HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| at_err(at, format!("lb_policy header: {name:?} is not a header name")))?,
        ),
        ["cookie", rest @ ..] if rest.len() <= 2 => {
            let name = rest.first().map_or("lb", |n| *n).to_string();
            let secret: Arc<[u8]> = match rest.get(1) {
                Some(secret) => secret.as_bytes().into(),
                None => {
                    // No secret given: one for this process (the cookies stop
                    // matching at a restart, and a new server is chosen).
                    let mut secret = [0u8; 32];
                    aws_lc_rs::rand::fill(&mut secret)
                        .map_err(|_| at_err(at, "no random bytes for the cookie secret"))?;
                    secret.as_slice().into()
                }
            };
            Policy::Cookie { name, secret }
        }
        _ => bail!(at_err(
            at,
            "lb_policy: random, random_choose <n>, first, round_robin, weighted_round_robin <w…>, least_conn, ip_hash, client_ip_hash, uri_hash, query <key>, header <name>, cookie [<name> [<secret>]]"
        )),
    })
}

fn parse_reverse_proxy(line: &Line, start: usize, cx: &mut Cx) -> Result<ReverseProxy> {
    let mut upstreams = Vec::new();
    // What each upstream's scheme said of the transport (`upstream_address`).
    let mut schemes: Vec<Option<UpstreamScheme>> = Vec::new();
    for t in &line.tokens[start..] {
        let (upstream, scheme) = parse_upstream(t)?;
        upstreams.push(upstream);
        schemes.push(scheme);
    }
    // `transport http { tls… }`: any of its options turns TLS to the upstreams on, as in Caddy.
    let mut tls: Option<crate::upstream_tls::Settings> = None;
    // `tls_server_name` with a placeholder: a name per request (a fixed one is in `tls`).
    let mut tls_server_name: Option<Template> = None;
    // `transport http { versions … }`; unset: `1.1 2`, or `h2c 2` for `h2c://` upstreams.
    let mut versions: Option<Versions> = None;
    let mut policy = Policy::Random;
    let mut fallback = Policy::Random;
    let mut weights: Option<Vec<u32>> = None;
    let mut retries = 0u32;
    let mut try_duration = Duration::ZERO;
    let mut try_interval = Duration::from_millis(250);
    let mut fail_duration: Option<Duration> = None;
    let mut max_fails = 1u32;
    let mut unhealthy_status = Vec::new();
    let mut unhealthy_latency = None;
    let mut unhealthy_request_count = 0usize;
    // Active health checks: on with `health_uri` or `health_port`, as in Caddy.
    let mut health_uri: Option<http::uri::PathAndQuery> = None;
    let mut health_port: Option<u16> = None;
    let mut health_interval = Duration::from_secs(30);
    let mut health_timeout = Duration::from_secs(5);
    let mut health_passes = 1u32;
    let mut health_fails = 1u32;
    let mut health_method = http::Method::GET;
    let mut health_request_body = bytes::Bytes::new();
    let mut health_headers = http::HeaderMap::new();
    let mut health_status: Vec<(u16, u16)> = Vec::new();
    let mut health_body: Option<regex::bytes::Regex> = None;
    // The first `health_*` option written, to name when none of them turns the checks on.
    let mut health_written: Option<&Line> = None;
    let mut resolvers: Option<Vec<std::net::SocketAddr>> = None;
    let mut header_up = Vec::new();
    let mut header_down = Vec::new();
    let mut dial_timeout = Duration::from_secs(3);
    let mut keepalive = Some(Duration::from_secs(120));
    let mut response_header_timeout = Some(DEFAULT_RESPONSE_HEADER_TIMEOUT);
    let mut stream_timeout: Option<Duration> = None;
    let mut stream_close_delay: Option<Duration> = None;
    let mut read_timeout: Option<Duration> = None;
    let mut own_client = false;
    let duration = |sub: &Line| parse_duration(&one_arg(sub)?).map_err(|e| at_err(&sub.at, e));
    let number = |sub: &Line| -> Result<u32> {
        one_arg(sub)?
            .parse::<u32>()
            .map_err(|_| at_err(&sub.at, format!("{} takes a number", sub.name())))
    };
    for sub in line.block.as_deref().unwrap_or(&[]) {
        let args = &sub.tokens[1..];
        match sub.name() {
            "to" => {
                for t in args {
                    let (upstream, scheme) = parse_upstream(t)?;
                    upstreams.push(upstream);
                    schemes.push(scheme);
                }
            }
            "lb_policy" => {
                let texts: Vec<&str> = args.iter().map(|t| t.text.as_str()).collect();
                policy = lb_policy(&texts, &sub.at, &mut weights)?;
                // `query`, `header` and `cookie` take `{ fallback <policy> }`: what chooses for a
                // request without the key (Caddy: any policy, nested; here one that needs none).
                fallback = Policy::Random;
                for inner in sub.block.as_deref().unwrap_or(&[]) {
                    if !policy.keyed() || inner.name() != "fallback" {
                        bail!(at_err(
                            &inner.at,
                            "lb_policy: only query, header and cookie take a block, with `fallback <policy>`"
                        ));
                    }
                    let texts: Vec<&str> = inner.tokens[1..].iter().map(|t| t.text.as_str()).collect();
                    fallback = lb_policy(&texts, &inner.at, &mut weights)?;
                    if fallback.keyed() {
                        bail!(at_err(
                            &inner.at,
                            "fallback takes a policy that needs no key of the request: not query, header or cookie"
                        ));
                    }
                }
            }
            "lb_retries" => retries = number(sub)?,
            "lb_try_duration" => try_duration = duration(sub)?,
            "lb_try_interval" => try_interval = duration(sub)?,
            "lb_retry_match" => bail!(at_err(
                &sub.at,
                "reverse_proxy: lb_retry_match is not supported (requests without a body are retried)"
            )),
            "fail_duration" => fail_duration = Some(duration(sub)?),
            "max_fails" => {
                max_fails = number(sub)?;
                if max_fails == 0 {
                    bail!(at_err(&sub.at, "max_fails takes a number of 1 or more"));
                }
            }
            "unhealthy_status" => {
                if args.is_empty() {
                    bail!(at_err(
                        &sub.at,
                        "unhealthy_status takes status codes (`502`) or classes (`5xx`)"
                    ));
                }
                for t in args {
                    unhealthy_status.push(parse_status_range(t)?);
                }
            }
            "unhealthy_latency" => unhealthy_latency = Some(duration(sub)?).filter(|d| !d.is_zero()),
            "unhealthy_request_count" => unhealthy_request_count = number(sub)? as usize,
            "health_follow_redirects" | "health_upstream" => bail!(at_err(
                &sub.at,
                format!(
                    "reverse_proxy: {} is not supported (a check asks the upstream itself, at health_port if set, and takes a redirect for what health_status says of its code)",
                    sub.name()
                )
            )),
            name if name.starts_with("health_") => {
                health_written.get_or_insert(sub);
                match name {
                    "health_uri" => {
                        let text = one_arg(sub)?;
                        if !text.starts_with('/') {
                            bail!(at_err(
                                &sub.at,
                                "health_uri takes a path, with a query if any: /healthz"
                            ));
                        }
                        health_uri = Some(
                            http::uri::PathAndQuery::try_from(text.as_str())
                                .map_err(|e| at_err(&sub.at, format!("health_uri: {e}")))?,
                        );
                    }
                    "health_port" => {
                        health_port = Some(
                            one_arg(sub)?
                                .parse::<u16>()
                                .ok()
                                .filter(|port| *port != 0)
                                .ok_or_else(|| at_err(&sub.at, "health_port takes a port"))?,
                        );
                    }
                    "health_interval" | "health_timeout" => {
                        let term = duration(sub)?;
                        if term.is_zero() {
                            bail!(at_err(&sub.at, format!("{name} takes a duration over 0")));
                        }
                        if name == "health_interval" {
                            health_interval = term;
                        } else {
                            health_timeout = term;
                        }
                    }
                    "health_passes" | "health_fails" => {
                        let count = number(sub)?;
                        if count == 0 {
                            bail!(at_err(&sub.at, format!("{name} takes a number of 1 or more")));
                        }
                        if name == "health_passes" {
                            health_passes = count;
                        } else {
                            health_fails = count;
                        }
                    }
                    "health_method" => {
                        health_method = http::Method::from_bytes(one_arg(sub)?.to_ascii_uppercase().as_bytes())
                            .map_err(|_| at_err(&sub.at, "health_method takes a method: GET, HEAD"))?;
                    }
                    "health_request_body" => health_request_body = bytes::Bytes::from(one_arg(sub)?),
                    "health_status" => {
                        if args.is_empty() {
                            bail!(at_err(
                                &sub.at,
                                "health_status takes status codes (`200`) or classes (`2xx`)"
                            ));
                        }
                        for t in args {
                            health_status.push(parse_status_range(t)?);
                        }
                    }
                    "health_body" => {
                        health_body = Some(
                            regex::bytes::Regex::new(&one_arg(sub)?)
                                .map_err(|e| at_err(&sub.at, format!("health_body: {e}")))?,
                        );
                    }
                    "health_headers" => {
                        for inner in sub.block.as_deref().unwrap_or(&[]) {
                            let name = http::HeaderName::from_bytes(inner.name().as_bytes()).map_err(|_| {
                                at_err(
                                    &inner.at,
                                    format!("health_headers: {:?} is not a header name", inner.name()),
                                )
                            })?;
                            let values = &inner.tokens[1..];
                            if values.is_empty() {
                                bail!(at_err(&inner.at, "health_headers: a header takes a value"));
                            }
                            for t in values {
                                let value = http::HeaderValue::from_bytes(static_text(t)?.as_bytes())
                                    .map_err(|_| token_err(t, "health_headers: not a header value"))?;
                                health_headers.append(name.clone(), value);
                            }
                        }
                    }
                    _ => bail!(at_err(&sub.at, format!("reverse_proxy: unsupported option {name:?}"))),
                }
            }
            // Responses are always streamed as they arrive (the same as `flush_interval -1`).
            "flush_interval" => {
                parse_duration(&one_arg(sub)?).map_err(|e| at_err(&sub.at, e))?;
            }
            // A tunnel (WebSocket) is closed this long after it opened; 0, as in Caddy: never.
            "stream_timeout" => stream_timeout = Some(duration(sub)?).filter(|d| !d.is_zero()),
            // After a reload the tunnels of the configuration it replaced are closed within this
            // long, each at its own moment (0: at once). Without it they stay open (Caddy closes
            // them at once, and with it all together when it ends).
            "stream_close_delay" => stream_close_delay = Some(duration(sub)?),
            "header_up" => header_up.push(parse_header_op(args, &sub.at)?),
            "header_down" => header_down.push(parse_header_op(args, &sub.at)?),
            "transport" => {
                if args.first().map(|t| t.text.as_str()) != Some("http") || args.len() != 1 {
                    bail!(at_err(&sub.at, "reverse_proxy: only `transport http` is supported"));
                }
                for t in sub.block.as_deref().unwrap_or(&[]) {
                    match t.name() {
                        "dial_timeout" => {
                            dial_timeout = parse_duration(&one_arg(t)?).map_err(|e| at_err(&t.at, e))?;
                            own_client = true;
                        }
                        "response_header_timeout" => {
                            let value = parse_duration(&one_arg(t)?).map_err(|e| at_err(&t.at, e))?;
                            // `0` (Caddy's default) or `-1`: no limit.
                            response_header_timeout = Some(value).filter(|d| !d.is_zero());
                        }
                        // The longest wait for the next bytes of a response's body; `0` (Caddy's
                        // default, and ours): no limit.
                        "read_timeout" => {
                            let value = parse_duration(&one_arg(t)?).map_err(|e| at_err(&t.at, e))?;
                            read_timeout = Some(value).filter(|d| !d.is_zero());
                        }
                        "keepalive" => {
                            let value = one_arg(t)?;
                            keepalive = if value == "off" {
                                None
                            } else {
                                Some(parse_duration(&value).map_err(|e| at_err(&t.at, e))?)
                            };
                            own_client = true;
                        }
                        "versions" => {
                            let words = t.tokens[1..].iter().map(|v| v.text.as_str());
                            versions = Some(Versions::parse(words).map_err(|e| at_err(&t.at, e))?);
                        }
                        "resolvers" => {
                            let mut list = Vec::new();
                            for v in &t.tokens[1..] {
                                let address = match v.text.parse::<std::net::IpAddr>() {
                                    Ok(ip) => std::net::SocketAddr::new(ip, 53),
                                    Err(_) => v.text.parse::<std::net::SocketAddr>().map_err(|_| {
                                        token_err(v, "resolvers takes IP addresses (a port after a colon: 53 without)")
                                    })?,
                                };
                                list.push(address);
                            }
                            if list.is_empty() {
                                bail!(at_err(&t.at, "resolvers takes at least one address"));
                            }
                            resolvers = Some(list);
                        }
                        "tls" => {
                            if t.tokens.len() != 1 || t.block.is_some() {
                                bail!(at_err(&t.at, "tls takes no arguments"));
                            }
                            tls.get_or_insert_default();
                        }
                        "tls_server_name" => {
                            if t.tokens.len() != 2 || t.block.is_some() {
                                bail!(at_err(&t.at, "tls_server_name takes one name"));
                            }
                            // A fixed name, or — as in Caddy — one filled in from each request
                            // (`{host}`).
                            let name = template(&t.tokens[1])?;
                            let settings = tls.get_or_insert_default();
                            settings.server_name = name.as_static();
                            tls_server_name = settings.server_name.is_none().then_some(name);
                        }
                        "tls_trusted_ca_certs" => {
                            if t.tokens.len() < 2 || t.block.is_some() {
                                bail!(at_err(&t.at, "tls_trusted_ca_certs takes PEM files"));
                            }
                            for file in &t.tokens[1..] {
                                tls.get_or_insert_default()
                                    .trusted_ca
                                    .push(PathBuf::from(static_text(file)?));
                            }
                        }
                        // `tls_trust_pool file <pem files…>`, or the files as `pem_file` in its
                        // block; Caddy's other trust pools (inline, pki_root, storage, http, …)
                        // are not read.
                        "tls_trust_pool" => {
                            if t.tokens.get(1).map(|m| m.text.as_str()) != Some("file") {
                                bail!(at_err(&t.at, "tls_trust_pool: only `file <pem files…>` is supported"));
                            }
                            let settings = tls.get_or_insert_default();
                            let before = settings.trusted_ca.len();
                            for file in &t.tokens[2..] {
                                settings.trusted_ca.push(PathBuf::from(static_text(file)?));
                            }
                            for inner in t.block.as_deref().unwrap_or(&[]) {
                                if inner.name() != "pem_file" || inner.tokens.len() < 2 {
                                    bail!(at_err(&inner.at, "tls_trust_pool file: `pem_file <files…>`"));
                                }
                                for file in &inner.tokens[1..] {
                                    settings.trusted_ca.push(PathBuf::from(static_text(file)?));
                                }
                            }
                            if settings.trusted_ca.len() == before {
                                bail!(at_err(&t.at, "tls_trust_pool file takes PEM files"));
                            }
                        }
                        "tls_client_auth" => {
                            if t.tokens.len() != 3 || t.block.is_some() {
                                bail!(at_err(
                                    &t.at,
                                    "tls_client_auth takes a certificate file and its key file (a certificate that Caddy would obtain by a name is not supported)"
                                ));
                            }
                            tls.get_or_insert_default().client_auth = Some((
                                PathBuf::from(static_text(&t.tokens[1])?),
                                PathBuf::from(static_text(&t.tokens[2])?),
                            ));
                        }
                        "tls_insecure_skip_verify" => {
                            if t.tokens.len() != 1 || t.block.is_some() {
                                bail!(at_err(&t.at, "tls_insecure_skip_verify takes no arguments"));
                            }
                            tls.get_or_insert_default().insecure = true;
                        }
                        "tls_except_ports" => {
                            if t.tokens.len() < 2 || t.block.is_some() {
                                bail!(at_err(&t.at, "tls_except_ports takes ports"));
                            }
                            for port in &t.tokens[1..] {
                                let port = port
                                    .text
                                    .parse::<u16>()
                                    .map_err(|_| token_err(port, "tls_except_ports takes port numbers"))?;
                                tls.get_or_insert_default().except_ports.push(port);
                            }
                        }
                        "tls_timeout" => {
                            let value = parse_duration(&one_arg(t)?).map_err(|e| at_err(&t.at, e))?;
                            // `0`: no limit of its own (unset: 10 s, src/upstream_tls.rs).
                            tls.get_or_insert_default().timeout = Some(value);
                        }
                        other => bail!(at_err(&t.at, format!("transport http: unsupported option {other:?}"))),
                    }
                }
            }
            other => bail!(at_err(&sub.at, format!("reverse_proxy: unsupported option {other:?}"))),
        }
    }
    if upstreams.is_empty() {
        bail!(at_err(&line.at, "reverse_proxy needs an upstream"));
    }
    if let Some(weights) = &weights
        && weights.len() != upstreams.len()
    {
        bail!(at_err(
            &line.at,
            format!(
                "lb_policy weighted_round_robin: {} weights for {} upstreams",
                weights.len(),
                upstreams.len()
            )
        ));
    }
    let names: Vec<Name> = upstreams
        .iter()
        .enumerate()
        .map(|(i, a)| Name::new(a.clone(), weights.as_ref().map_or(1, |w| w[i])))
        .collect();
    // Not written: the little a proxy has without being told (`Passive::UNSET`), the other
    // passive options then without effect, as they were. `fail_duration 0`: none of it.
    let passive = match fail_duration {
        None => Some(Passive::UNSET),
        Some(fail_duration) if fail_duration.is_zero() => None,
        Some(fail_duration) => Some(Passive {
            fail_duration,
            max_fails,
            unhealthy_status,
            unhealthy_latency,
            unhealthy_request_count,
            connections_only: false,
        }),
    };
    let health = match (health_uri, health_port) {
        (None, None) => {
            if let Some(written) = health_written {
                bail!(at_err(
                    &written.at,
                    format!(
                        "reverse_proxy: {} without health_uri or health_port, which turn the health checks on",
                        written.name()
                    )
                ));
            }
            None
        }
        (uri, port) => Some(crate::upstreams::Active {
            uri: uri.unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")),
            port,
            interval: health_interval,
            timeout: health_timeout,
            passes: health_passes,
            fails: health_fails,
            method: health_method,
            request_body: health_request_body,
            headers: health_headers,
            status: health_status,
            body: health_body,
        }),
    };
    // With checks even one literal address is a server that can be down.
    let servers = if health.is_some() {
        Upstreams::set_of(names, policy, fallback, passive, resolvers, None)
    } else {
        Upstreams::new(names, policy, fallback, passive, resolvers, None)
    };
    // The scheme of an upstream sets the transport all of them share, so the schemes cannot be
    // mixed (as Caddy): `https://` turns TLS on, `h2c://` makes the versions `h2c 2`.
    let written = |scheme| schemes.contains(&Some(scheme));
    let (http, https, h2c) = (
        written(UpstreamScheme::Http),
        written(UpstreamScheme::Https),
        written(UpstreamScheme::H2c),
    );
    if u8::from(http) + u8::from(https) + u8::from(h2c) > 1 {
        bail!(at_err(
            &line.at,
            "reverse_proxy: http://, https:// and h2c:// upstreams cannot be mixed (the scheme sets the transport for all of them; `tls_except_ports` leaves some on plain HTTP)"
        ));
    }
    if https {
        tls.get_or_insert_default();
    } else if tls.is_some() && (http || h2c) {
        bail!(at_err(
            &line.at,
            "reverse_proxy: the upstreams are written without TLS (http://, h2c://), and the transport has TLS"
        ));
    }
    let versions = match versions {
        Some(versions) if h2c && !versions.h2c => bail!(at_err(
            &line.at,
            "reverse_proxy: h2c:// upstreams, and `versions` without h2c"
        )),
        Some(versions) => versions,
        None if h2c => Versions::H2C,
        None => Versions::default(),
    };
    if versions.http3 {
        // As Caddy: HTTP/3 needs TLS to the upstream, said by `https://` or `tls`.
        match &tls {
            None => bail!(at_err(
                &line.at,
                "reverse_proxy: versions 3 needs TLS to the upstream (https:// upstreams, or `tls` in the transport)"
            )),
            Some(settings) if !settings.except_ports.is_empty() => bail!(at_err(
                &line.at,
                "reverse_proxy: versions 3 and tls_except_ports cannot be combined (HTTP/3 is always over TLS)"
            )),
            Some(_) => {}
        }
    }
    let tls = match &tls {
        Some(settings) => Some(Arc::new(
            crate::upstream_tls::UpstreamTls::new(settings)
                .map_err(|e| at_err(&line.at, format!("reverse_proxy: {e:#}")))?,
        )),
        None => None,
    };
    // Everything but plain HTTP/1.1 goes by the proxy's own connections.
    let links = crate::upstream_link::Links::new(tls.clone(), versions, dial_timeout, keepalive)
        .map_err(|e| at_err(&line.at, format!("reverse_proxy: {e:#}")))?
        .map(Arc::new);
    let client = if own_client {
        crate::proxy::client(dial_timeout, keepalive)
    } else {
        cx.client.clone()
    };
    Ok(ReverseProxy {
        upstreams,
        servers,
        retries,
        try_duration,
        try_interval,
        header_up,
        header_down,
        response_header_timeout,
        dial_timeout,
        stream_timeout,
        stream_close_delay,
        read_timeout,
        tls,
        tls_server_name,
        links,
        client,
        health,
        unsent: crate::upstreams::Sparse::default(),
    })
}

/// `rate_limit { zone <name> { match { … } key … events … window … ipv4_prefix … ipv6_prefix … }
/// jitter … sweep_interval … log_key }`, as the caddy-ratelimit plugin reads it (no matcher before
/// the block; zones need `events` and `window`). Not supported: `distributed`, `storage`,
/// `disable_metrics`.
#[cfg(feature = "rate-limit")]
fn parse_rate_limit(line: &Line, cx: &mut Cx, site: &mut SiteCx) -> Result<Vec<Entry>> {
    use crate::ratelimit::{Options, RateLimit, ZoneSpec};
    if line.tokens.len() > 1 {
        bail!(at_err(
            &line.at,
            "rate_limit takes no arguments: each zone has its own `match`"
        ));
    }
    let mut zones = Vec::new();
    let mut options = Options {
        jitter: 0.0,
        sweep_interval: Duration::from_secs(60),
        log_key: false,
    };
    for sub in line.block.as_deref().unwrap_or(&[]) {
        let args = &sub.tokens[1..];
        match sub.name() {
            "zone" => {
                let [name] = args else {
                    bail!(at_err(&sub.at, "rate_limit: `zone <name> { … }`"));
                };
                if zones.iter().any(|z: &ZoneSpec| z.name == name.text) {
                    bail!(token_err(
                        name,
                        format!("rate_limit: zone {} is defined twice", name.text)
                    ));
                }
                let mut zone = ZoneSpec {
                    name: name.text.clone(),
                    matcher: None,
                    key: Template::default(),
                    events: 0,
                    window: Duration::ZERO,
                    ipv4_prefix: 0,
                    ipv6_prefix: 0,
                };
                for field in sub.block.as_deref().unwrap_or(&[]) {
                    let value = field.tokens.get(1);
                    let one = || {
                        value
                            .filter(|_| field.tokens.len() == 2)
                            .ok_or_else(|| at_err(&field.at, format!("rate_limit: `{} <value>`", field.name())))
                    };
                    match field.name() {
                        "match" => {
                            let mut set = zone.matcher.take().unwrap_or_default();
                            for m in field.block.as_deref().unwrap_or(&[]) {
                                add_matcher(
                                    &mut set,
                                    m.name(),
                                    &m.tokens[1..],
                                    m.block.as_deref(),
                                    &m.at,
                                    &zone.name,
                                    cx,
                                    site,
                                )?;
                            }
                            zone.matcher = Some(set);
                        }
                        "key" => zone.key = template(one()?)?,
                        "events" => {
                            zone.events = one()?
                                .text
                                .parse()
                                .ok()
                                .filter(|n| *n > 0)
                                .ok_or_else(|| at_err(&field.at, "rate_limit: events is a positive number"))?
                        }
                        "window" => {
                            zone.window = parse_duration(&one()?.text).map_err(|e| at_err(&field.at, e))?;
                        }
                        "ipv4_prefix" | "ipv6_prefix" => {
                            let max = if field.name() == "ipv4_prefix" { 32 } else { 128 };
                            let bits: u8 =
                                one()?.text.parse().ok().filter(|b| *b <= max).ok_or_else(|| {
                                    at_err(&field.at, format!("rate_limit: a prefix of 0–{max} bits"))
                                })?;
                            if field.name() == "ipv4_prefix" {
                                zone.ipv4_prefix = bits;
                            } else {
                                zone.ipv6_prefix = bits;
                            }
                        }
                        other => bail!(at_err(
                            &field.at,
                            format!("rate_limit: unsupported zone option {other:?}")
                        )),
                    }
                }
                if zone.events == 0 || zone.window.is_zero() {
                    bail!(at_err(
                        &sub.at,
                        "a rate limit zone requires both a window and maximum events"
                    ));
                }
                zones.push(zone);
            }
            "jitter" => {
                options.jitter = args
                    .first()
                    .filter(|_| args.len() == 1)
                    .and_then(|t| t.text.parse::<f64>().ok())
                    .filter(|j| *j >= 0.0 && j.is_finite())
                    .ok_or_else(|| at_err(&sub.at, "rate_limit: `jitter <fraction>`, 0 or more"))?;
            }
            "sweep_interval" => {
                let [value] = args else {
                    bail!(at_err(&sub.at, "rate_limit: `sweep_interval <duration>`"));
                };
                options.sweep_interval = parse_duration(&value.text)
                    .map_err(|e| token_err(value, e))?
                    .max(Duration::from_secs(1));
            }
            "log_key" => {
                no_block(sub)?;
                if !args.is_empty() {
                    bail!(at_err(&sub.at, "rate_limit: log_key takes no value"));
                }
                options.log_key = true;
            }
            "distributed" | "storage" | "disable_metrics" => bail!(at_err(
                &sub.at,
                format!("rate_limit: {} is not supported (limits are per instance)", sub.name())
            )),
            other => bail!(at_err(&sub.at, format!("rate_limit: unsupported option {other:?}"))),
        }
    }
    if zones.is_empty() {
        bail!(at_err(&line.at, "rate_limit needs a zone"));
    }
    let limit = RateLimit::new(zones, options);
    Ok(vec![entry("rate_limit", None, Handler::RateLimit(Arc::new(limit)))])
}

/// The global `cache` option (the cache-handler plugin's): defaults for every `cache` directive.
#[cfg(feature = "proxy-cache")]
fn parse_cache_global(line: &Line, g: &mut Globals) -> Result<()> {
    if line.tokens.len() > 1 {
        bail!(at_err(&line.at, "cache: the global option takes a block, no arguments"));
    }
    parse_cache_options(line.block.as_deref().unwrap_or(&[]), &mut g.cache)
}

#[cfg(not(feature = "proxy-cache"))]
fn parse_cache_global(line: &Line, _: &mut Globals) -> Result<()> {
    bail!(at_err(
        &line.at,
        "cache: this webfast was built without it (cargo feature proxy-cache)"
    ))
}

/// `cache [<matcher>] [{ … }]`: the proxied responses of the requests it takes are kept.
#[cfg(feature = "proxy-cache")]
fn parse_cache(line: &Line, scope: &Scope, cx: &mut Cx) -> Result<Vec<Entry>> {
    let (matcher, start) = matcher_token(line, scope)?;
    if line.tokens.len() != start {
        bail!(at_err(&line.at, "cache: `cache [<matcher>] [{ … }]`"));
    }
    let mut settings = cx.globals.cache.clone();
    parse_cache_options(line.block.as_deref().unwrap_or(&[]), &mut settings)?;
    Ok(vec![entry(
        "cache",
        matcher,
        Handler::Cache(Arc::new(crate::cache::Cache::new(settings))),
    )])
}

#[cfg(not(feature = "proxy-cache"))]
fn parse_cache(line: &Line, _: &Scope, _: &mut Cx) -> Result<Vec<Entry>> {
    bail!(at_err(
        &line.at,
        "cache: this webfast was built without it (cargo feature proxy-cache)"
    ))
}

/// The options of the global `cache` and of the directive: the plugin's, those that a cache in
/// memory of one instance has.
#[cfg(feature = "proxy-cache")]
fn parse_cache_options(block: &[Line], settings: &mut crate::cache::Settings) -> Result<()> {
    for sub in block {
        let args = &sub.tokens[1..];
        let one = || -> Result<&Token> {
            match args {
                [value] if sub.block.is_none() => Ok(value),
                _ => Err(at_err(&sub.at, format!("cache: `{} <value>`", sub.name()))),
            }
        };
        match sub.name() {
            "ttl" => settings.ttl = parse_duration(&one()?.text).map_err(|e| at_err(&sub.at, e))?,
            "stale" => settings.stale = parse_duration(&one()?.text).map_err(|e| at_err(&sub.at, e))?,
            "default_cache_control" => {
                let text = args.iter().map(|t| t.text.as_str()).collect::<Vec<_>>().join(" ");
                if text.is_empty() {
                    bail!(at_err(&sub.at, "cache: `default_cache_control <value>`"));
                }
                settings.default_cache_control = Some(
                    http::HeaderValue::from_bytes(text.as_bytes())
                        .map_err(|_| at_err(&sub.at, "cache: default_cache_control is not a header value"))?,
                );
            }
            "max_cacheable_body_bytes" => {
                settings.max_body = Some(
                    one()?
                        .text
                        .parse::<usize>()
                        .map_err(|_| at_err(&sub.at, "cache: max_cacheable_body_bytes is a number of bytes"))?,
                );
            }
            "cache_name" => settings.name = Arc::from(one()?.text.as_str()),
            "regex" => {
                if !args.is_empty() {
                    bail!(at_err(&sub.at, "cache: `regex { exclude <regexp> }`"));
                }
                for item in sub.block.as_deref().unwrap_or(&[]) {
                    match (item.name(), &item.tokens[1..]) {
                        ("exclude", [re]) => {
                            settings.exclude = Some(
                                regex::Regex::new(&re.text)
                                    .map_err(|e| token_err(re, format!("cache: regex exclude: {e}")))?,
                            );
                        }
                        _ => bail!(at_err(&item.at, "cache: `regex { exclude <regexp> }`")),
                    }
                }
            }
            "mode" => {
                settings.bypass_request = match one()?.text.as_str() {
                    "strict" => false,
                    "bypass_request" => true,
                    _ => bail!(at_err(
                        &sub.at,
                        "cache: `mode strict` (RFC 9111 for requests and responses) or `mode bypass_request` (the requests' Cache-Control is not read); what a response says is gone by unless `ignore_headers` names it"
                    )),
                };
            }
            // nginx's `proxy_ignore_headers`: what the cache does not go by.
            "ignore_headers" => {
                if args.is_empty() || sub.block.is_some() {
                    bail!(at_err(&sub.at, "cache: `ignore_headers <field>...`"));
                }
                for name in args {
                    if !settings.ignore.set(&name.text) {
                        bail!(token_err(
                            name,
                            "cache: ignore_headers takes Set-Cookie, Cache-Control, Expires and Vary (of a response) and Cookie (of a request)"
                        ));
                    }
                }
            }
            // The plugin's `key`: of what makes its key, the request fields added to it.
            "key" => {
                if !args.is_empty() {
                    bail!(at_err(&sub.at, "cache: `key { headers <field>... }`"));
                }
                for item in sub.block.as_deref().unwrap_or(&[]) {
                    match (item.name(), &item.tokens[1..]) {
                        ("headers", names) if !names.is_empty() && item.block.is_none() => {
                            for name in names {
                                let field = HeaderName::from_bytes(name.text.as_bytes())
                                    .map_err(|_| token_err(name, "cache: key: not a header name"))?;
                                if !settings.key_headers.contains(&field) {
                                    settings.key_headers.push(field);
                                }
                            }
                        }
                        // The key is in no `Cache-Status` here.
                        ("hide", []) => {}
                        _ => bail!(at_err(
                            &item.at,
                            "cache: key: only `headers <field>...` (the values of those request fields are part of the key) and `hide`"
                        )),
                    }
                }
            }
            "badger" | "etcd" | "nuts" | "olric" | "otter" | "redis" | "simplefs" | "storers" => bail!(at_err(
                &sub.at,
                format!(
                    "cache: {} is not supported: the cache is kept in memory (WEB_PROXY_CACHE_MEMORY)",
                    sub.name()
                )
            )),
            "api" | "cdn" => bail!(at_err(&sub.at, format!("cache: {} is not supported", sub.name()))),
            other => bail!(at_err(&sub.at, format!("cache: unsupported option {other:?}"))),
        }
    }
    Ok(())
}

#[cfg(not(feature = "rate-limit"))]
fn parse_rate_limit(line: &Line, _: &mut Cx, _: &mut SiteCx) -> Result<Vec<Entry>> {
    bail!(at_err(
        &line.at,
        "rate_limit: this webfast was built without it (cargo feature rate-limit)"
    ))
}

fn parse_matcher_def(line: &Line, name: &str, cx: &mut Cx, site: &mut SiteCx) -> Result<MatcherSet> {
    let mut set = MatcherSet::default();
    if line.tokens.len() >= 2 {
        let first = &line.tokens[1];
        if first.quoted || first.text.starts_with('{') {
            bail!(token_err(first, "expression matchers are not supported"));
        }
        add_matcher(
            &mut set,
            &first.text,
            &line.tokens[2..],
            line.block.as_deref(),
            &line.at,
            name,
            cx,
            site,
        )?;
    } else {
        let Some(block) = line.block.as_deref() else {
            bail!(at_err(&line.at, format!("matcher @{name} is empty")));
        };
        for sub in block {
            add_matcher(
                &mut set,
                sub.name(),
                &sub.tokens[1..],
                sub.block.as_deref(),
                &sub.at,
                name,
                cx,
                site,
            )?;
        }
    }
    if set.matchers.is_empty() {
        bail!(at_err(&line.at, format!("matcher @{name} is empty")));
    }
    Ok(set)
}

/// Adds one matcher (`kind`: `path`, `host`, `method`, `header`, `not`, …, with its `args` and
/// block) to `set`, as a line of a named matcher's block does; `def_name` names the matcher or the
/// directive for the errors.
#[allow(clippy::too_many_arguments)]
pub fn add_matcher(
    set: &mut MatcherSet,
    kind: &str,
    args: &[Token],
    block: Option<&[Line]>,
    at: &Location,
    def_name: &str,
    cx: &mut Cx,
    site: &mut SiteCx,
) -> Result<()> {
    let texts = || args.iter().map(|t| t.text.clone()).collect::<Vec<_>>();
    let need_args = || -> Result<()> {
        if args.is_empty() {
            bail!(at_err(at, format!("{kind} needs arguments")));
        }
        Ok(())
    };
    if kind != "file" && kind != "not" && block.is_some() {
        bail!(at_err(at, format!("{kind} takes no block")));
    }
    let existing = set.matchers.iter_mut();
    match kind {
        "path" => {
            need_args()?;
            let patterns: Vec<PathPattern> = args.iter().map(|t| PathPattern::new(&t.text)).collect();
            for m in existing {
                if let Matcher::Path(list) = m {
                    list.extend(patterns);
                    return Ok(());
                }
            }
            set.matchers.push(Matcher::Path(patterns));
        }
        "host" => {
            need_args()?;
            let hosts: Vec<String> = texts().into_iter().map(|h| h.to_ascii_lowercase()).collect();
            for m in existing {
                if let Matcher::Host(list) = m {
                    list.extend(hosts);
                    return Ok(());
                }
            }
            set.matchers.push(Matcher::Host(hosts));
        }
        "method" => {
            need_args()?;
            let mut methods = Vec::new();
            for t in args {
                methods.push(
                    Method::from_bytes(t.text.to_ascii_uppercase().as_bytes())
                        .map_err(|_| token_err(t, "invalid method"))?,
                );
            }
            for m in existing {
                if let Matcher::Method(list) = m {
                    list.extend(methods);
                    return Ok(());
                }
            }
            set.matchers.push(Matcher::Method(methods));
        }
        "header" => {
            need_args()?;
            let (field, negate) = match args[0].text.strip_prefix('!') {
                Some(f) => (f, true),
                None => (args[0].text.as_str(), false),
            };
            let name = header_name(&args[0], field)?;
            let entry = (name, negate, args[1..].iter().map(|t| t.text.clone()).collect());
            for m in existing {
                if let Matcher::Header(list) = m {
                    list.push(entry);
                    return Ok(());
                }
            }
            set.matchers.push(Matcher::Header(vec![entry]));
        }
        "client_ip" | "remote_ip" => {
            need_args()?;
            let nets = parse_ranges(args)?;
            set.matchers.push(if kind == "client_ip" {
                Matcher::ClientIp(nets)
            } else {
                Matcher::RemoteIp(nets)
            });
        }
        "protocol" => {
            if args.len() != 1 {
                bail!(at_err(at, "protocol takes one argument"));
            }
            set.matchers.push(Matcher::Protocol(args[0].text.to_ascii_lowercase()));
        }
        // Caddy's `vars` and `vars_regexp`, for a placeholder: this server has no `vars`
        // directive, so there are no variables of a request to name.
        "vars" | "vars_regexp" => {
            let key = |token: &Token| -> Result<Template> {
                let text = &token.text;
                if !(text.starts_with('{') && text.ends_with('}') && text.matches('{').count() == 1) {
                    bail!(token_err(
                        token,
                        format!(
                            "{kind}: a placeholder is expected, as `{{tls_client_subject}}` (there is no `vars` directive to set variables)"
                        )
                    ));
                }
                template(token)
            };
            if kind == "vars" {
                let [variable, values @ ..] = args else {
                    bail!(at_err(at, "vars: `vars <placeholder> <values…>`"));
                };
                if values.is_empty() {
                    bail!(at_err(at, "vars: `vars <placeholder> <values…>`"));
                }
                let pair = (key(variable)?, values.iter().map(template).collect::<Result<Vec<_>>>()?);
                match set.matchers.iter_mut().find_map(|m| match m {
                    Matcher::Vars(pairs) => Some(pairs),
                    _ => None,
                }) {
                    Some(pairs) => pairs.push(pair),
                    None => set.matchers.push(Matcher::Vars(vec![pair])),
                }
            } else {
                let (name, variable, pattern) = match args {
                    [variable, pattern] => (def_name.to_string(), variable, pattern),
                    [name, variable, pattern] => (name.text.clone(), variable, pattern),
                    _ => bail!(at_err(at, "vars_regexp: `vars_regexp [<name>] <placeholder> <regexp>`")),
                };
                let re =
                    regex::Regex::new(&pattern.text).map_err(|e| token_err(pattern, format!("invalid regexp: {e}")))?;
                let one = crate::matcher::VarRegexp::new(&name, key(variable)?, re);
                match set.matchers.iter_mut().find_map(|m| match m {
                    Matcher::VarsRegexp(list) => Some(list),
                    _ => None,
                }) {
                    Some(list) => list.push(one),
                    None => set.matchers.push(Matcher::VarsRegexp(vec![one])),
                }
            }
        }
        "path_regexp" => {
            if set.matchers.iter().any(|m| matches!(m, Matcher::PathRegexp { .. })) {
                bail!(at_err(at, "path_regexp may appear once per matcher"));
            }
            let (name, pattern) = match args {
                [pattern] => (def_name.to_string(), pattern),
                [name, pattern] => (name.text.clone(), pattern),
                _ => bail!(at_err(at, "path_regexp: `path_regexp [<name>] <regexp>`")),
            };
            let re =
                regex::Regex::new(&pattern.text).map_err(|e| token_err(pattern, format!("invalid regexp: {e}")))?;
            set.matchers.push(Matcher::regexp(&name, re));
        }
        "file" => {
            if set.matchers.iter().any(|m| matches!(m, Matcher::File(_))) {
                bail!(at_err(at, "file may appear once per matcher"));
            }
            let mut fm = FileMatcher {
                root: None,
                try_files: Vec::new(),
            };
            for t in args {
                fm.try_files.push(TryFile::new(template(t)?));
            }
            for sub in block.unwrap_or(&[]) {
                let sargs = &sub.tokens[1..];
                match sub.name() {
                    "root" => {
                        fm.root = Some(
                            cx.loader
                                .store(&static_text(&sargs[0])?)
                                .map_err(|e| at_err(&sub.at, e))?,
                        )
                    }
                    "try_files" => {
                        for t in sargs {
                            if t.text.contains('?') || t.text.starts_with('=') {
                                bail!(token_err(
                                    t,
                                    "try_files: query strings and =status entries are not supported"
                                ));
                            }
                            fm.try_files.push(TryFile::new(template(t)?));
                        }
                    }
                    "try_policy" => {
                        if one_arg(sub)? != "first_exist" {
                            bail!(at_err(&sub.at, "try_policy: only first_exist is supported"));
                        }
                    }
                    other => bail!(at_err(&sub.at, format!("file: unsupported option {other:?}"))),
                }
            }
            if fm.try_files.is_empty() {
                fm.try_files
                    .push(TryFile::new(Template::parse("{path}").expect("valid")));
            }
            if fm.root.is_none() {
                site.needs_root.get_or_insert(at.clone());
            }
            set.matchers.push(Matcher::File(fm));
        }
        "not" => {
            let mut inner = MatcherSet::default();
            if let Some((first, rest)) = args.split_first() {
                add_matcher(&mut inner, &first.text, rest, block, at, def_name, cx, site)?;
            } else {
                for sub in block.unwrap_or(&[]) {
                    add_matcher(
                        &mut inner,
                        sub.name(),
                        &sub.tokens[1..],
                        sub.block.as_deref(),
                        &sub.at,
                        def_name,
                        cx,
                        site,
                    )?;
                }
            }
            if inner.matchers.is_empty() {
                bail!(at_err(at, "not needs a matcher"));
            }
            for m in existing {
                if let Matcher::Not(list) = m {
                    list.push(inner);
                    return Ok(());
                }
            }
            set.matchers.push(Matcher::Not(vec![inner]));
        }
        other => bail!(at_err(at, format!("unsupported matcher {other:?}"))),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caddyfile::parse_str;
    use std::path::Path;

    fn compile_text(text: &str) -> Result<Config> {
        let file = parse_str(text, Path::new("Caddyfile"))?;
        let mut loader = Loader::new(1 << 20);
        compile(&file, &mut loader, crate::proxy::client(Duration::from_secs(3), None))
    }

    fn names(routes: &[Route]) -> Vec<String> {
        routes
            .iter()
            .map(|r| match &r.handler {
                Handler::Root(_) => "root".to_string(),
                Handler::Header { .. } => format!(
                    "header{}",
                    r.matcher.as_ref().and_then(|m| m.single_path()).unwrap_or("")
                ),
                Handler::Respond { .. } => format!(
                    "respond{}",
                    r.matcher.as_ref().and_then(|m| m.single_path()).unwrap_or("")
                ),
                Handler::Subroute(_) => "subroute".to_string(),
                Handler::Proxy(_) => "proxy".to_string(),
                Handler::Files(_) => "files".to_string(),
                Handler::Redir { .. } => "redir".to_string(),
                Handler::Encode(_) => "encode".to_string(),
                _ => "other".to_string(),
            })
            .collect()
    }

    /// The global `log_policy` and a site log's `privacy`, with their bounds.
    #[test]
    fn log_policy_and_privacy() {
        use crate::privacy::{Action, Privacy};
        let config = compile_text(
            "{
	log_policy {
		secret_params sid
		personal truncate
		payload show 64
	}
}
:8080 {
	log {
		output discard
		privacy {
			personal hash
		}
	}
	respond \"x\"
}
",
        )
        .unwrap();
        assert_eq!(config.log_policy.secret_params, ["sid"]);
        assert_eq!(config.log_policy.privacy.personal, Action::Truncate);
        assert_eq!(config.log_policy.privacy.payload_len, 64);
        let log = config.servers[0].sites[0].log.as_ref().unwrap();
        assert_eq!(log.privacy.personal, Some(Action::Hash));
        assert_eq!(
            log.privacy.over(config.log_policy.privacy),
            Privacy {
                personal: Action::Hash,
                payload: Action::Show,
                secret: Action::Redact,
                payload_len: 64
            }
        );
        let refused = compile_text(
            ":8080 {
	log {
		privacy {
			secret show
		}
	}
}
",
        );
        let Err(error) = refused else {
            panic!("secret show taken")
        };
        assert!(error.to_string().contains("secret cannot be show"), "{error}");
        assert!(
            compile_text(
                "{
	log_policy {
		payload hash
	}
}
:8080 {
}
"
            )
            .is_err()
        );
    }

    #[test]
    fn sorts_like_caddy() {
        let config = compile_text(
            ":8080 {\n\trespond \"x\"\n\treverse_proxy app:1\n\trespond /a* \"a\"\n\tredir /r /t\n\theader X 1\n\trespond /abc* \"abc\"\n\theader /p Y 2\n\tencode\n}\n",
        )
        .unwrap();
        let routes = &config.servers[0].sites[0].routes;
        assert_eq!(
            names(routes),
            [
                "header/p",
                "header",
                "redir",
                "encode",
                "respond/abc*",
                "respond/a*",
                "respond",
                "proxy"
            ]
        );
    }

    #[test]
    fn route_blocks_keep_their_order_and_handles_are_grouped() {
        let config = compile_text(":8080 {\n\troute {\n\t\trespond /b 200\n\t\theader X 1\n\t}\n\thandle /x {\n\t\trespond 1\n\t}\n\thandle {\n\t\trespond 2\n\t}\n}\n").unwrap();
        let routes = &config.servers[0].sites[0].routes;
        let Handler::Subroute(inner) = &routes[2].handler else {
            panic!("route block last")
        };
        assert_eq!(names(inner), ["respond/b", "header"]);
        assert_eq!(routes[0].group, routes[1].group);
        assert!(routes[0].group.is_some());
        assert!(routes[0].matcher.is_some(), "handle /x sorts before the bare handle");
    }

    #[test]
    fn error_blocks_with_status_codes_come_first_and_see_the_site_matchers() {
        let config = compile_text(
            ":8080 {\n\t@api path /api/*\n\thandle_errors {\n\t\trespond @api \"api\"\n\t}\n\thandle_errors 404 5xx {\n\t\trespond \"x\"\n\t}\n\trespond 1\n}\n",
        )
        .unwrap();
        let site = &config.servers[0].sites[0];
        let errors = site.errors.as_ref().expect("error routes");
        assert_eq!(errors.len(), 2);
        let Some(MatcherSet { matchers }) = &errors[0].matcher else {
            panic!("the block with status codes first")
        };
        assert!(matches!(&matchers[..], [Matcher::ErrorStatus(r)] if r == &[(404, 404), (500, 599)]));
        assert!(errors[1].matcher.is_none(), "the catch-all last");
        assert_eq!(names(&site.routes), ["respond"], "error blocks are not in the chain");
    }

    #[test]
    fn the_proxies_of_a_configuration_are_those_of_handle_errors_too() {
        // What is done for every `reverse_proxy` (its names resolved, its servers checked, what
        // the cache keeps of it handed on at a reload) is done for one that answers an error.
        let config = compile_text(
            ":8080 {\n\treverse_proxy /api/* 127.0.0.1:9000\n\thandle_errors {\n\t\treverse_proxy 127.0.0.1:9001\n\t}\n}\n",
        )
        .unwrap();
        let upstreams: Vec<String> = config
            .proxies()
            .iter()
            .map(|proxy| proxy.upstreams[0].to_string())
            .collect();
        assert_eq!(upstreams, ["127.0.0.1:9000", "127.0.0.1:9001"]);
    }

    #[test]
    fn health_checks_are_on_with_a_uri_or_a_port() {
        let proxy = |options: &str| -> Result<Arc<ReverseProxy>> {
            let config = compile_text(&format!(
                ":8080 {{\n\treverse_proxy 127.0.0.1:9000 {{\n{options}\t}}\n}}\n"
            ))?;
            Ok(config.proxies().remove(0))
        };
        let plain = proxy("").unwrap();
        assert!(plain.health.is_none() && plain.servers.set().is_none());
        let checked = proxy("\t\thealth_port 9001\n").unwrap();
        let active = checked.health.as_ref().unwrap();
        assert_eq!(
            (
                active.uri.as_str(),
                active.port,
                active.interval,
                active.timeout,
                active.passes,
                active.fails
            ),
            ("/", Some(9001), Duration::from_secs(30), Duration::from_secs(5), 1, 1)
        );
        assert!(
            checked.servers.set().is_some(),
            "one address, and a server that can be down"
        );
        let full = proxy("\t\thealth_uri /up?x=1\n\t\thealth_interval 2s\n\t\thealth_timeout 1s\n\t\thealth_passes 3\n\t\thealth_fails 2\n\t\thealth_method head\n\t\thealth_status 2xx 301\n\t\thealth_body ok\n").unwrap();
        let active = full.health.as_ref().unwrap();
        assert_eq!(
            (active.uri.as_str(), active.method.as_str(), &active.status[..]),
            ("/up?x=1", "HEAD", &[(200, 299), (301, 301)][..])
        );
        for (options, says) in [
            ("\t\thealth_interval 5s\n", "without health_uri or health_port"),
            ("\t\thealth_uri healthz\n", "takes a path"),
            ("\t\thealth_uri /up\n\t\thealth_fails 0\n", "1 or more"),
            ("\t\thealth_uri /up\n\t\thealth_body (\n", "health_body"),
            ("\t\thealth_uri /up\n\t\thealth_follow_redirects\n", "not supported"),
            ("\t\thealth_uri /up\n\t\thealth_upstream 10.0.0.1:80\n", "not supported"),
            ("\t\thealth_uri /up\n\t\thealth_nothing 1\n", "unsupported option"),
        ] {
            let error = proxy(options).err().unwrap_or_else(|| panic!("{options}")).to_string();
            assert!(error.contains(says), "{options}: {error}");
        }
    }

    #[test]
    fn header_values_beyond_ascii_are_kept() {
        let config = compile_text(":8080 {\n\theader X-Title \"Café ✓\"\n\trespond 1\n}\n").unwrap();
        let routes = &config.servers[0].sites[0].routes;
        let Handler::Header { ops, .. } = &routes[0].handler else {
            panic!("the header route first")
        };
        let mut headers = http::HeaderMap::new();
        ops[0].apply(None, &mut headers);
        assert_eq!(headers["x-title"].as_bytes(), "Café ✓".as_bytes());
    }

    #[test]
    fn addresses_and_servers() {
        let config = compile_text("{\n\tservers {\n\t\tprotocols h1 h2c\n\t}\n}\na.example:8080, b.example:8080 {\n\trespond a\n}\n:8080 {\n\trespond any\n}\n:9090 {\n\trespond z\n}\n").unwrap();
        assert_eq!(config.servers.len(), 2);
        let s = &config.servers[0];
        assert_eq!(s.port, 8080);
        assert_eq!(s.sites.len(), 3);
        assert!(s.sites[2].hosts.is_empty(), "catch-all last");
        assert!(s.protocols.h2c && !s.protocols.h3);
    }

    #[cfg(feature = "acme")]
    #[test]
    fn a_host_without_tls_files_gets_its_certificate_obtained() {
        let config = compile_text("{\n\temail ops@example.com\n}\nexample.com {\n\trespond x\n}\n").unwrap();
        let acme = config.acme.as_ref().expect("a managed host");
        assert_eq!(acme.directory, crate::acme::LETS_ENCRYPT);
        assert_eq!(acme.email.as_deref(), Some("ops@example.com"));
        assert_eq!(acme.hosts.len(), 1);
        assert_eq!(acme.hosts[0].host, "example.com");
        assert!(acme.hosts[0].http01, "the redirect server on :80 answers HTTP-01");
        let https = config.servers.iter().find(|s| s.port == 443).unwrap();
        let spec = &https.tls.as_ref().unwrap()[0];
        assert!(spec.managed);
        assert!(
            spec.cert.ends_with("certs/example.com/cert.pem"),
            "{}",
            spec.cert.display()
        );
        let http = config
            .servers
            .iter()
            .find(|s| s.port == 80)
            .expect("the redirect server");
        assert!(http.tls.is_none() && !http.protocols.h2 && http.protocols.h1);
        assert_eq!(http.sites.len(), 1);
        assert_eq!(http.sites[0].hosts, vec!["example.com".to_string()]);
        assert!(matches!(
            &http.sites[0].routes[0].handler,
            Handler::Redir { status, .. } if *status == StatusCode::PERMANENT_REDIRECT
        ));
    }

    #[cfg(feature = "acme")]
    #[test]
    fn redirects_and_challenges_follow_what_listens_on_the_http_port() {
        // The site's own http:// block keeps the redirect out; HTTP-01 is still possible.
        let own = compile_text(
            "http://example.com {\n\trespond plain\n}\nexample.com {\n\ttls ops@example.com\n\trespond x\n}\n",
        )
        .unwrap();
        let http = own.servers.iter().find(|s| s.port == 80).unwrap();
        assert_eq!(http.sites.len(), 1, "no redirect site added");
        assert!(matches!(&http.sites[0].routes[0].handler, Handler::Respond { .. }));
        let acme = own.acme.as_ref().unwrap();
        assert!(acme.hosts[0].http01);
        assert_eq!(acme.hosts[0].email.as_deref(), Some("ops@example.com"), "tls <email>");
        // Without redirects nothing listens on :80: TLS-ALPN-01.
        let alpn = compile_text("{\n\tauto_https disable_redirects\n}\nexample.com {\n\trespond x\n}\n").unwrap();
        assert!(alpn.servers.iter().all(|s| s.port != 80));
        assert!(!alpn.acme.as_ref().unwrap().hosts[0].http01);
        // Another HTTPS port: the redirect names it.
        let port = compile_text("{\n\thttps_port 8443\n}\nexample.com {\n\trespond x\n}\n").unwrap();
        let http = port.servers.iter().find(|s| s.port == 80).unwrap();
        assert!(matches!(&http.sites[0].routes[0].handler, Handler::Redir { to, .. } if to.as_static().is_none()));
        // A test CA.
        let ca = compile_text(
            "{\n\tacme_ca https://localhost:14000/dir\n\tacme_ca_root /tmp/pebble.pem\n}\nexample.com {\n\trespond x\n}\n",
        )
        .unwrap();
        let acme = ca.acme.as_ref().unwrap();
        assert_eq!(acme.directory, "https://localhost:14000/dir");
        assert_eq!(acme.root.as_deref(), Some(Path::new("/tmp/pebble.pem")));
        assert!(acme.hosts[0].http01);
        let https = ca.servers.iter().find(|s| s.port == 443).unwrap();
        assert!(
            https.tls.as_ref().unwrap()[0]
                .cert
                .to_string_lossy()
                .contains("localhost_14000")
        );
    }

    #[test]
    fn what_cannot_have_a_certificate_obtained_says_why() {
        let cases: &[(&str, &str)] = &[
            (
                "{\n\tauto_https off\n}\nexample.com {\n\trespond x\n}\n",
                if cfg!(feature = "acme") {
                    "auto_https is off"
                } else {
                    "acme feature"
                },
            ),
            (
                "{\n\tauto_https disable_certs\n}\nexample.com {\n\trespond x\n}\n",
                if cfg!(feature = "acme") {
                    "auto_https is off"
                } else {
                    "acme feature"
                },
            ),
            (
                "*.example.com {\n\trespond x\n}\n",
                if cfg!(feature = "acme") {
                    "wildcard needs DNS-01"
                } else {
                    "acme feature"
                },
            ),
            (
                "localhost {\n\trespond x\n}\n",
                if cfg!(feature = "acme") {
                    "only for DNS names"
                } else {
                    "acme feature"
                },
            ),
            (
                "https://10.0.0.1 {\n\trespond x\n}\n",
                if cfg!(feature = "acme") {
                    "only for DNS names"
                } else {
                    "acme feature"
                },
            ),
            (
                "example.com {\n\ttls internal\n\trespond x\n}\n",
                "tls internal is not supported",
            ),
            (
                "example.com {\n\ttls {\n\t\tca x\n\t}\n\trespond x\n}\n",
                "tls: ca is not supported (a tls block takes protocols, ciphers, curves and client_auth)",
            ),
            ("{\n\temail nope\n}\n:80 {\n}\n", "not an address"),
            (
                "{\n\tacme_ca http://ca.test\n}\n:80 {\n}\n",
                "an https:// directory URL",
            ),
        ];
        for (text, message) in cases {
            let err = compile_text(text).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains(message), "{text:?}: {err}");
        }
        #[cfg(feature = "acme")]
        {
            let err = compile_text("a.test:80 {\n\ttls /c.pem /k.pem\n\trespond x\n}\nexample.com {\n\trespond y\n}\n")
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains("port 80 serves HTTPS"), "{err}");
        }
    }

    #[test]
    fn rejects_what_is_not_supported() {
        for (text, message) in [
            (":80 {\n\tphp_fastcgi x:9000\n}\n", "unsupported directive"),
            (":80 {\n\tfile_server\n}\n", "need a site root"),
            (":80 {\n\trespond @nope 404\n}\n", "@nope is not defined"),
            (
                ":80 {\n\t@m expression {path} == '/'\n\trespond @m 1\n}\n",
                "unsupported matcher",
            ),
            (":80 {\n\treverse_proxy ftp://x\n}\n", "not supported"),
            (":80 {\n\theader X\n}\n", "a value is required"),
            (":80 {\n\trespond {nope}\n}\n", "unknown placeholder"),
            (":80 {\n}\n:80 {\n}\n", "more than once"),
            (
                ":80 {\n\troute {\n\t\thandle_errors {\n\t\t}\n\t}\n}\n",
                "only allowed at the top",
            ),
            (
                ":80 {\n\thandle_errors 4x5 {\n\t}\n}\n",
                "a status code (404) or class (4xx)",
            ),
            (":80 {\n\terror 200\n}\n", "4xx or 5xx"),
            (":80 {\n\terror\n}\n", "error [<matcher>]"),
        ] {
            let err = compile_text(text).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains(message), "{text:?}: {err}");
        }
    }

    #[test]
    fn sizes_as_caddy_reads_them() {
        assert_eq!(parse_bytes("1MB"), Some(1_000_000));
        assert_eq!(parse_bytes("2MiB"), Some(2_097_152));
        assert_eq!(parse_bytes("1.5 kB"), Some(1500));
        assert_eq!(parse_bytes("512KiB"), Some(524_288));
        assert_eq!(parse_bytes("100"), Some(100));
        assert_eq!(parse_bytes("1,000b"), Some(1000));
        assert_eq!(parse_bytes("1G"), Some(1_000_000_000));
        assert_eq!(parse_bytes("ten"), None);
        assert_eq!(parse_bytes("5 parsecs"), None);
    }

    #[test]
    fn request_body_and_strict_sni_host() {
        let config = compile_text(":80 {\n\trequest_body /api/* {\n\t\tmax_size 1MB\n\t}\n\trespond 1\n}\n").unwrap();
        let routes = &config.servers[0].sites[0].routes;
        assert!(matches!(routes[0].handler, Handler::RequestBody(1_000_000)));
        assert!(config.servers[0].strict_host, "on by default");
        for (text, message) in [
            (":80 {\n\trequest_body {\n\t}\n}\n", "needs max_size"),
            (":80 {\n\trequest_body {\n\t\tmax_size lots\n\t}\n}\n", "invalid size"),
            (
                ":80 {\n\trequest_body {\n\t\tread_timeout 1s\n\t}\n}\n",
                "only max_size",
            ),
            (
                "{\n\tservers {\n\t\tstrict_sni_host maybe\n\t}\n}\n:80 {\n}\n",
                "strict_sni_host",
            ),
        ] {
            let err = compile_text(text).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains(message), "{text:?}: {err}");
        }
        for (option, on) in [("", true), (" on", true), (" insecure_off", false)] {
            let text = format!("{{\n\tservers {{\n\t\tstrict_sni_host{option}\n\t}}\n}}\n:80 {{\n}}\n");
            assert_eq!(compile_text(&text).unwrap().servers[0].strict_host, on, "{option:?}");
        }
    }

    #[test]
    fn tls_protocols_ciphers_and_curves() {
        use rustls::{CipherSuite, NamedGroup};
        let site = |block: &str| format!("a.test:8443 {{\n\ttls c.pem k.pem {{\n{block}\n\t}}\n\trespond x\n}}\n");
        let params = |block: &str| {
            compile_text(&site(block)).unwrap().servers[0].sites[0]
                .tls_params
                .clone()
        };
        // What the defaults are sets nothing.
        assert_eq!(params("\t\tprotocols tls1.2 tls1.3"), None);
        assert_eq!(params("\t\tprotocols tls1.2"), None);
        let only13 = params("\t\tprotocols tls1.3").unwrap();
        assert!(only13.no_tls12 && !only13.no_tls13 && only13.ciphers.is_none() && only13.curves.is_none());
        // Given again, `protocols` replaces.
        let only12 = params("\t\tprotocols tls1.3\n\t\tprotocols tls1.2 tls1.2").unwrap();
        assert!(only12.no_tls13 && !only12.no_tls12);
        // `ciphers` given again adds; a suite rustls lacks is left out, a TLS 1.3 one changes nothing.
        let ciphers = params(
            "\t\tciphers TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA TLS_AES_128_GCM_SHA256\n\t\tciphers TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        )
        .unwrap();
        assert_eq!(
            ciphers.ciphers,
            Some(vec![
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            ])
        );
        assert!(!ciphers.no_tls12);
        // No TLS 1.2 suite left: no TLS 1.2; with TLS 1.3 alone, `ciphers` says nothing.
        let none = params("\t\tciphers TLS_AES_128_GCM_SHA256").unwrap();
        assert!(none.no_tls12 && none.ciphers.is_none());
        let unused = params("\t\tprotocols tls1.3\n\t\tciphers TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").unwrap();
        assert_eq!(unused, only13);
        let curves = params("\t\tcurves x25519 secp521r1\n\t\tcurves secp384r1 x25519").unwrap();
        assert_eq!(curves.curves, Some(vec![NamedGroup::X25519, NamedGroup::secp384r1]));
        // A block of them alone, beside the certificate's line.
        let text = "a.test:8443 {\n\ttls c.pem k.pem\n\ttls {\n\t\tprotocols tls1.3\n\t}\n}\n";
        assert!(compile_text(text).unwrap().servers[0].sites[0].tls_params.is_some());
        for (block, message) in [
            ("\t\tprotocols", "protocols <min> [<max>]"),
            ("\t\tprotocols tls1.2 tls1.3 tls1.3", "protocols <min> [<max>]"),
            ("\t\tprotocols tls1.1", "tls1.1 is not known or not supported"),
            ("\t\tprotocols tls1.3 tls1.2", "minimum is above the maximum"),
            ("\t\tciphers TLS_NOPE", "ciphers: TLS_NOPE is not known"),
            (
                "\t\tprotocols tls1.2 tls1.2\n\t\tciphers TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
                "none of them is a TLS 1.2 suite",
            ),
            ("\t\tcurves p256", "curves: p256 is not known"),
            ("\t\tcurves secp521r1", "curves: none of them"),
        ] {
            let err = compile_text(&site(block))
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains(message), "{block:?}: {err}");
        }
        let err = compile_text("http://a.test {\n\ttls {\n\t\tprotocols tls1.3\n\t}\n}\n")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("need an HTTPS site"), "{err}");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("300ms").unwrap(), Duration::from_millis(300));
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_duration("-1").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("10").unwrap(), Duration::from_secs(10));
        assert!(parse_duration("5x").is_err());
    }

    #[test]
    fn go_stable_sort_matches_simple_cases() {
        let mut v: Vec<u32> = (0..50).rev().collect();
        go_stable_sort(&mut v, |a, b| a < b);
        assert_eq!(v, (0..50).collect::<Vec<_>>());
        let mut pairs: Vec<(u32, u32)> = (0..45).map(|i| (i % 3, i)).collect();
        go_stable_sort(&mut pairs, |a, b| a.0 < b.0);
        assert!(
            pairs
                .windows(2)
                .all(|w| w[0].0 < w[1].0 || (w[0].0 == w[1].0 && w[0].1 < w[1].1))
        );
    }
}
