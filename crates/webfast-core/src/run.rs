//! What the binary runs (`main`): `webfast run [--config Caddyfile] [--envfile file]` serves;
//! `webfast validate [--config …]` checks the configuration and loads the site files without
//! listening; `webfast reload [--config …] [--pid n]` checks it and sends the server SIGHUP;
//! `webfast healthcheck <http-url>` probes a running instance (the container HEALTHCHECK, so the
//! image needs no curl). The commands take `caddy`'s names and flags (`--adapter caddyfile`,
//! `--envfile`, `--watch`), so the Caddy-compatible image (Dockerfile, target caddy) runs the
//! official image's command line. The modules the binary composed (src/module.rs) are registered
//! first: their directives, their environment, their files, their lines in `validate` and at a
//! reload.
//!
//! Environment: LOG_LEVEL (info), WEB_MAX_MEMORY (512MiB) for the site files held in memory,
//! WEB_LOG_FLUSH_MS (10): how often access log lines are written out, in batches;
//! WEB_LZ4_MIN_SAVING (25): files are kept in memory as LZ4 when that saves at least this many
//! percent (`off`: never; src/files.rs);
//! WEB_MAX_FILE_IN_MEMORY (16MiB): larger files are served from disk (`off`: all in memory);
//! WEB_MAX_CONNECTIONS (16384) and WEB_MAX_CONNECTIONS_PER_IP (256) open connections (0: no
//! limit), WEB_MAX_NEW_CONNECTIONS_PER_IP (0: no limit): the connections an address may make in
//! one second, WEB_STALL_TIMEOUT (30s): a response the client stops taking for that long ends its
//! connection (src/guard.rs); the limit of open files (RLIMIT_NOFILE) is raised to its hard value
//! at startup, and a warning says when the connection limits ask for more; WEB_TCP_CONGESTION (bbr; `system`: the kernel's default) for the
//! clients' TCP connections (src/sockets.rs); WEB_RUNTIME (`per-core`: a thread and runtime per
//! listening socket, the default on Unix; `shared`: one runtime for all, src/server.rs);
//! WEB_WORKERS (one per CPU; `auto`): the listening sockets per port, so the threads that serve
//! the connections, and the shared runtime's threads; WEB_FILES_WATCH (`auto`: inotify on local
//! filesystems, polling elsewhere; `inotify`, `poll`, `off`: as loaded at startup) and
//! WEB_FILES_POLL (30s): how changed site files are picked up (src/watch.rs); WEB_JWT_CONFIG,
//! WEB_API_FIREWALL_CONFIG and WEB_BOT_AUTH_CONFIG: YAML files of the request checks (src/jwt,
//! src/apifw, src/botauth.rs), and the
//! modules' own (`Module::configure_from_env`, `Module::load`; the request filter's
//! WEB_NGFW_CONFIG of webfast-modules, say); WEB_TLS_STRICT_SNI
//! (`off`; `on`: a TLS handshake without SNI or for a name no site names gets no certificate and
//! ends, src/tls.rs); WEB_TLS_TICKET_SEED, or WEB_TLS_TICKET_SEED_FILE naming a file that holds it:
//! a secret of at least 32 bytes from which the TLS session ticket keys are made, the same on every
//! replica given it and across restarts (src/tickets.rs; unset: keys of the process alone), and
//! which the modules are given (`Module::seed`), and from which the key of the hashes in the logs
//! is derived unless WEB_LOG_HASH_KEY gives one (src/privacy.rs).
//! With the cargo feature rate-limit: WEB_RATE_LIMIT_KEYS (1000000), the keys a `rate_limit` zone
//! holds, WEB_RATE_LIMIT_DRY_RUN (off): count and log only, and WEB_MAX_UPSTREAM_REQUESTS_PER_IP
//! (256; 0: no limit): a client's requests at the upstreams at once (src/ratelimit.rs).
//! With the cargo feature proxy-cache: WEB_PROXY_CACHE_MEMORY (64MiB; `off`), what the proxied
//! responses kept by `cache` may take (src/cache.rs).
//! With the cargo feature compress-files: WEB_COMPRESSED_FILES_MEMORY (64MiB; `off`), what the
//! compressed variants of the site files may take (src/variants.rs).
//! SIGHUP reads the Caddyfile again and puts it in place without dropping a connection —
//! WEB_RELOAD (`immediate`: open connections take it for their next request; `lazy`: they keep
//! the configuration they were accepted with until they close; `drain`: as lazy, and each is
//! closed gracefully at a random moment within WEB_RELOAD_DRAIN, 60s); SIGTERM
//! and SIGINT stop gracefully.

use crate::module::{Checks, Composition, Inspectors};
use crate::{DEFAULT_MAX_MEMORY, caddyfile, config, load_parsed_reusing, parse_size, server};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: webfast [run|validate] [--config <Caddyfile>] [--envfile <file>] | reload [--config <Caddyfile>] [--pid <pid>] | healthcheck <http://host:port/path> | --version";

/// The binary's `main`: registers the composition and runs the command line.
pub fn main<C: Checks, I: Inspectors>(composition: Composition<C, I>) -> ExitCode {
    if let Err(e) = crate::module::install(composition) {
        eprintln!("{e}");
        return ExitCode::from(2);
    }
    run_command()
}

fn run_command() -> ExitCode {
    let started = std::time::Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = match args.first().map(String::as_str) {
        Some("--version" | "-V" | "version") => {
            println!("webfast {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("healthcheck") => return healthcheck(args.get(1).map(String::as_str)),
        Some("reload") => return reload(&args[1..]),
        Some(c @ ("run" | "validate")) => (c, &args[1..]),
        None => ("run", &args[..]),
        Some(other) if other.starts_with("--") => ("run", &args[..]),
        Some(other) => {
            eprintln!("unknown command {other:?}; {USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut config_path = PathBuf::from("Caddyfile");
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--config" | "-c" => {
                let Some(path) = rest.get(i + 1) else {
                    eprintln!("--config needs a path; {USAGE}");
                    return ExitCode::from(2);
                };
                config_path = PathBuf::from(path);
                i += 2;
            }
            // Accepted for familiarity with `caddy run --adapter caddyfile`.
            "--adapter" if rest.get(i + 1).map(String::as_str) == Some("caddyfile") => i += 2,
            // `caddy run --envfile`: KEY=VALUE lines into the environment, for the Caddyfile's
            // `{$KEY}` placeholders.
            "--envfile" => {
                let Some(path) = rest.get(i + 1) else {
                    eprintln!("--envfile needs a path; {USAGE}");
                    return ExitCode::from(2);
                };
                if let Err(e) = load_envfile(std::path::Path::new(path)) {
                    eprintln!("--envfile {path}: {e}");
                    return ExitCode::from(2);
                }
                i += 2;
            }
            // `caddy run --watch` reloads the configuration when its file changes; here the site
            // files are watched anyway and the Caddyfile is reloaded on SIGHUP (`webfast reload`).
            "--watch" => {
                eprintln!(
                    "--watch: site files are watched anyway; a changed Caddyfile is reloaded by SIGHUP or `webfast reload`"
                );
                i += 1;
            }
            other => {
                eprintln!("unknown argument {other:?}; {USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let max_memory = match std::env::var("WEB_MAX_MEMORY") {
        Ok(value) => match parse_size(&value) {
            Some(bytes) => bytes,
            None => {
                eprintln!("WEB_MAX_MEMORY: invalid size {value:?} (e.g. 512MiB)");
                return ExitCode::from(2);
            }
        },
        Err(_) => DEFAULT_MAX_MEMORY,
    };

    let file = match caddyfile::parse_file(&config_path) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    init_tracing(config::wants_debug(&file));
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let workers = match workers_from_env() {
        Ok(workers) => workers,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let lz4_min_saving = match crate::files::lz4_min_saving_from_env() {
        Ok(setting) => setting,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = crate::extensions::configure_from_env() {
        eprintln!("{e}");
        return ExitCode::from(2);
    }
    let max_in_memory = match crate::files::max_file_in_memory_from_env() {
        Ok(setting) => setting,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let watch = match crate::watch::Watch::from_env() {
        Ok(watch) => watch,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    // Nothing to watch when only validating.
    let watch = if command == "validate" {
        crate::watch::Watch::default()
    } else {
        watch
    };
    // Loading needs no runtime (`reload` and `validate` load the same way): the files are read on
    // threads of their own, and nothing is spawned until the server starts.
    let loaded = load_parsed_reusing(&file, max_memory, lz4_min_saving, max_in_memory, watch, &[]);
    let mut config = match loaded {
        Ok(config) => config,
        Err(e) => {
            tracing::error!(error = %e, config = %config_path.display(), "configuration error");
            eprintln!("configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = limits_from_env(&mut config, workers) {
        eprintln!("{e}");
        return ExitCode::from(2);
    }
    let checks = match checks_from_env(&mut config) {
        Ok(checks) => checks,
        Err(e) => {
            tracing::error!(error = %e, "request checks configuration error");
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if command != "validate" {
        open_files(&config);
    }
    if command == "validate" {
        for line in &checks {
            println!("{line}");
        }
        for module in crate::module::registry().modules() {
            for line in module.validate(&config) {
                println!("{line}");
            }
        }
        let sites: usize = config.servers.iter().map(|s| s.sites.len()).sum();
        let files = config.files;
        println!(
            "valid configuration: {} port(s), {sites} site(s), {} files ({:.1} MiB; {:.1} MiB in memory, {} in LZ4, {} from disk), loaded in {} ms",
            config.servers.len(),
            files.files,
            files.bytes as f64 / 1048576.0,
            files.stored as f64 / 1048576.0,
            files.lz4,
            files.disk,
            started.elapsed().as_millis()
        );
        return ExitCode::SUCCESS;
    }
    // The shared runtime, sized once the configuration says what runs on it.
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Some(n) = shared_runtime_workers(workers, &config) {
        builder.worker_threads(n);
    }
    let runtime = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    let reload = Reload {
        path: config_path,
        max_memory,
        lz4_min_saving,
        max_in_memory,
        watch,
        workers,
        debug: config.debug,
    };
    match runtime.block_on(run(config, started, reload)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "webfast stopped with an error");
            ExitCode::FAILURE
        }
    }
}

/// The request checks the environment names: WEB_JWT_CONFIG (src/jwt) and
/// WEB_API_FIREWALL_CONFIG (src/apifw), each a YAML file, then the modules' own; what was loaded,
/// one line each.
fn checks_from_env(config: &mut config::Config) -> Result<Vec<String>, String> {
    let loaded = crate::extensions::load_checks(config)?;
    for line in &loaded {
        tracing::info!("request checks: {line}");
    }
    Ok(loaded)
}

/// WEB_WORKERS: how many threads serve connections (`auto` or unset: one per CPU).
fn workers_from_env() -> Result<Option<usize>, String> {
    match std::env::var("WEB_WORKERS") {
        Ok(value) if value.trim().eq_ignore_ascii_case("auto") => Ok(None),
        Ok(value) => match value.trim().parse::<usize>() {
            Ok(n) if (1..=1024).contains(&n) => Ok(Some(n)),
            _ => Err(format!("WEB_WORKERS: auto or 1 to 1024 threads, not {value:?}")),
        },
        Err(_) => Ok(None),
    }
}

/// The worker threads of the shared runtime; `None`: tokio's default, one per CPU. With a runtime
/// per core (docs/operations.md, Workers) the connections run on threads of their own, and the
/// shared runtime is left the signals, the reloads (on the blocking pool), the certificate and
/// key refreshes — and HTTP/3, whose connections quinn drives there. Without HTTP/3 on any port,
/// a full set of workers would only sleep next to the connection threads: at most four then.
fn shared_runtime_workers(workers: Option<usize>, config: &config::Config) -> Option<usize> {
    let per_core_only = config.servers.iter().all(|s| s.per_core && !s.protocols.h3);
    if !per_core_only {
        return workers;
    }
    let cpus = workers.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    Some(cpus.min(4))
}

/// Connection limits and threads from the environment, for every port.
fn limits_from_env(config: &mut config::Config, workers: Option<usize>) -> Result<(), String> {
    let count = |name: &str| -> Result<Option<usize>, String> {
        match std::env::var(name) {
            Ok(value) => value
                .trim()
                .parse()
                .map(Some)
                .map_err(|_| format!("{name}: not a number: {value:?}")),
            Err(_) => Ok(None),
        }
    };
    let max_connections = count("WEB_MAX_CONNECTIONS")?;
    let max_per_ip = count("WEB_MAX_CONNECTIONS_PER_IP")?;
    let max_new_per_ip = count("WEB_MAX_NEW_CONNECTIONS_PER_IP")?;
    let stall = match std::env::var("WEB_STALL_TIMEOUT") {
        Ok(value) => match config::parse_duration(&value) {
            Ok(d) if !d.is_zero() => Some(d),
            _ => return Err(format!("WEB_STALL_TIMEOUT: invalid duration {value:?} (e.g. 30s)")),
        },
        Err(_) => None,
    };
    let congestion: Option<Option<&'static str>> = match std::env::var("WEB_TCP_CONGESTION") {
        Ok(value) if value.trim().eq_ignore_ascii_case("system") => Some(None),
        Ok(value)
            if !value.trim().is_empty() && value.trim().bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            Some(Some(crate::files::intern(&value.trim().to_ascii_lowercase())))
        }
        Ok(value) => {
            return Err(format!(
                "WEB_TCP_CONGESTION: an algorithm name or system, not {value:?}"
            ));
        }
        Err(_) => None,
    };
    let strict_sni = match std::env::var("WEB_TLS_STRICT_SNI") {
        Ok(value) if value.trim().eq_ignore_ascii_case("on") => true,
        Ok(value) if value.trim().eq_ignore_ascii_case("off") => false,
        Ok(value) => return Err(format!("WEB_TLS_STRICT_SNI: on or off, not {value:?}")),
        Err(_) => false,
    };
    // One seed for every replica: the same session tickets everywhere (src/tickets.rs).
    let ticket_keys = match (
        std::env::var("WEB_TLS_TICKET_SEED"),
        std::env::var("WEB_TLS_TICKET_SEED_FILE"),
    ) {
        (Ok(_), Ok(_)) => {
            return Err("WEB_TLS_TICKET_SEED and WEB_TLS_TICKET_SEED_FILE: one or the other".to_string());
        }
        (Ok(seed), Err(_)) => Some(seed.trim().as_bytes().to_vec()),
        (Err(_), Ok(path)) => match std::fs::read(path.trim()) {
            Ok(seed) => Some(seed.trim_ascii().to_vec()),
            Err(e) => return Err(format!("WEB_TLS_TICKET_SEED_FILE {path:?}: {e}")),
        },
        (Err(_), Err(_)) => None,
    };
    // The modules that sign things derive their keys from the same seed (the browser challenge's
    // cookies).
    for module in crate::module::registry().modules() {
        module.seed(ticket_keys.as_deref());
    }
    // The key of the hashes in the logs (src/privacy.rs): WEB_LOG_HASH_KEY, else derived from the
    // seed (the replicas hash alike), else drawn at the first hash.
    let log_hash_key = std::env::var("WEB_LOG_HASH_KEY").ok().map(|k| k.trim().to_string());
    if log_hash_key.as_deref().is_some_and(|k| k.len() < 16) {
        return Err("WEB_LOG_HASH_KEY: at least 16 bytes".to_string());
    }
    crate::privacy::set_hash_key(log_hash_key.as_deref().map(str::as_bytes), ticket_keys.as_deref());
    let ticket_keys = match ticket_keys {
        Some(seed) => match crate::tickets::TicketKeys::new(&seed) {
            Ok(keys) => Some(std::sync::Arc::new(keys)),
            Err(e) => return Err(format!("WEB_TLS_TICKET_SEED: {e}")),
        },
        None => None,
    };
    let per_core = match std::env::var("WEB_RUNTIME") {
        Ok(value) if value.trim().eq_ignore_ascii_case("per-core") => Some(true),
        Ok(value) if value.trim().eq_ignore_ascii_case("shared") => Some(false),
        Ok(value) => return Err(format!("WEB_RUNTIME: shared or per-core, not {value:?}")),
        Err(_) => None,
    };
    let drain = match std::env::var("WEB_RELOAD_DRAIN") {
        Ok(value) => match config::parse_duration(&value) {
            Ok(window) => Some(window),
            Err(_) => return Err(format!("WEB_RELOAD_DRAIN: a duration (e.g. 60s), not {value:?}")),
        },
        Err(_) => None,
    };
    let reload = match std::env::var("WEB_RELOAD") {
        Ok(value) if value.trim().eq_ignore_ascii_case("immediate") => config::ReloadMode::Immediate,
        Ok(value) if value.trim().eq_ignore_ascii_case("lazy") => config::ReloadMode::Lazy,
        Ok(value) if value.trim().eq_ignore_ascii_case("drain") => {
            config::ReloadMode::Drain(drain.unwrap_or(config::ReloadMode::DRAIN))
        }
        Ok(value) => return Err(format!("WEB_RELOAD: immediate, lazy or drain, not {value:?}")),
        Err(_) => config::ReloadMode::default(),
    };
    if drain.is_some() && !matches!(reload, config::ReloadMode::Drain(_)) {
        return Err("WEB_RELOAD_DRAIN is the window of WEB_RELOAD=drain".to_string());
    }
    for server in &mut config.servers {
        server.strict_sni = strict_sni;
        server.ticket_keys = ticket_keys.clone();
        if let Some(per_core) = per_core {
            server.per_core = per_core;
        }
        server.workers = workers;
        server.reload = reload;
        if let Some(congestion) = congestion {
            server.limits.tcp_congestion = congestion;
        }
        if let Some(n) = max_connections {
            server.limits.max_connections = n;
        }
        if let Some(n) = max_per_ip {
            server.limits.max_per_ip = n;
        }
        if let Some(n) = max_new_per_ip {
            server.limits.max_new_per_ip = n;
        }
        if let Some(d) = stall {
            server.limits.stall = d;
        }
    }
    Ok(())
}

/// The files a server with these limits of open connections, one for each port, may have open at
/// once: a socket for each connection and one more for its request at an upstream (or the file
/// it is sent from disk), and what the server holds besides (the listening sockets, the logs, the
/// resolver). HAProxy reckons its own limit the same way. `None`: a port has no limit of
/// connections, and nothing to reckon from.
fn open_files_needed(max_connections: impl Iterator<Item = usize>) -> Option<u64> {
    let mut connections = 0u64;
    for max in max_connections {
        if max == 0 {
            return None;
        }
        connections = connections.saturating_add(max as u64);
    }
    Some(connections.saturating_mul(2).saturating_add(OPEN_FILES_BESIDES))
}

const OPEN_FILES_BESIDES: u64 = 256;

/// The process's limit of open files (RLIMIT_NOFILE), its soft value raised to the hard one: the
/// soft one is 1024 wherever nothing set it (systemd's default, a login shell's), and a server
/// is what the hard one is there for; Go's runtime does the same for Caddy. What it was, and what
/// it is now. `None` on other systems than Linux (the server's own; nothing is looked at
/// elsewhere) and when the limit cannot be read.
#[cfg(target_os = "linux")]
fn raise_open_files() -> Option<(u64, u64)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a pointer to a struct of the call's own type, which outlives the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return None;
    }
    let was = limit.rlim_cur;
    if limit.rlim_cur < limit.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: limit.rlim_max,
            rlim_max: limit.rlim_max,
        };
        // SAFETY: a pointer to a struct of the call's own type, which outlives the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            limit = raised;
        }
    }
    Some((was, limit.rlim_cur))
}

#[cfg(not(target_os = "linux"))]
fn raise_open_files() -> Option<(u64, u64)> {
    None
}

/// Raises the limit of open files and says when the configuration's connection limits ask for
/// more than it: past it `accept` fails for everybody, where the connection limits would have
/// refused the one too many.
fn open_files(config: &config::Config) {
    let Some((was, limit)) = raise_open_files() else {
        return;
    };
    if limit != was {
        tracing::info!(
            from = was,
            to = limit,
            "open files limit (RLIMIT_NOFILE) raised to its hard value"
        );
    }
    let needed = open_files_needed(config.servers.iter().map(|server| server.limits.max_connections));
    if let Some(needed) = needed.filter(|needed| *needed > limit) {
        tracing::warn!(
            limit,
            needed,
            "the open files limit (RLIMIT_NOFILE) is under what the connection limits allow (two files for each              connection of WEB_MAX_CONNECTIONS on each port): raise it (LimitNOFILE=, ulimit -n, docker --ulimit              nofile=) or lower WEB_MAX_CONNECTIONS, or accepting fails for every client once it is reached"
        );
    }
}

fn init_tracing(debug: bool) {
    let level = std::env::var("LOG_LEVEL").unwrap_or_else(|_| if debug { "debug".into() } else { "info".into() });
    let filter = EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .flatten_event(true)
        .with_target(true)
        .with_writer(std::io::stderr)
        .init();
}

/// What loading the configuration again (SIGHUP) needs, as at startup.
struct Reload {
    path: PathBuf,
    max_memory: u64,
    lz4_min_saving: Option<u8>,
    max_in_memory: Option<u64>,
    watch: crate::watch::Watch,
    workers: Option<usize>,
    /// The `debug` option as started (logging is set up once).
    debug: bool,
}

async fn run(config: config::Config, started: std::time::Instant, reload: Reload) -> anyhow::Result<()> {
    let mut grace = config.grace_period;
    let (ports, files) = (config.servers.len(), config.files);
    // Before anything else: from here on, SIGHUP reloads instead of ending the process.
    let mut hangup = hangups();
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "starting");
    let mut running = server::start(config).await?;
    crate::release_free_memory();
    let mib = |bytes: u64| (bytes as f64 / 1048576.0 * 10.0).round() / 10.0;
    tracing::info!(
        ports,
        files = files.files,
        files_mib = mib(files.bytes),
        files_in_memory_mib = mib(files.stored),
        lz4_files = files.lz4,
        disk_files = files.disk,
        ready_paths = running.ready.paths,
        ready_answers = running.ready.answers,
        ready_mib = mib(running.ready.bytes),
        ready_ms = running.ready.millis,
        resident_mib = crate::resident_bytes().map_or(0.0, mib),
        startup_ms = started.elapsed().as_millis() as u64,
        "started"
    );
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = next_hangup(&mut hangup) => match reload_config(&mut running, &reload).await {
                Ok(new_grace) => grace = new_grace,
                Err(e) => tracing::error!(error = format!("{e:#}"), "configuration not reloaded; the running one stays"),
            },
        }
    }
    tracing::info!(
        grace_secs = grace.as_secs(),
        tunnels = crate::tunnel::open(),
        "shutting down"
    );
    running.shutdown(grace).await;
    crate::accesslog::flush_all(Duration::from_secs(2));
    tracing::info!("stopped");
    Ok(())
}

/// SIGHUP: reads the Caddyfile again and puts it in place (`server::Running::reload`); the
/// configuration's grace period is returned.
async fn reload_config(running: &mut server::Running, reload: &Reload) -> anyhow::Result<Duration> {
    let started = std::time::Instant::now();
    tracing::info!(config = %reload.path.display(), "reloading the configuration");
    let file = caddyfile::parse_file(&reload.path)?;
    if config::wants_debug(&file) != reload.debug {
        tracing::warn!("the debug option takes effect on a restart");
    }
    let stores = running.stores();
    let (max_memory, lz4_min_saving, max_in_memory, watch) = (
        reload.max_memory,
        reload.lz4_min_saving,
        reload.max_in_memory,
        reload.watch,
    );
    let mut config = tokio::task::spawn_blocking(move || {
        load_parsed_reusing(&file, max_memory, lz4_min_saving, max_in_memory, watch, &stores)
    })
    .await??;
    limits_from_env(&mut config, reload.workers).map_err(anyhow::Error::msg)?;
    // The modules' own files (the request filter's, say) read again too; one that does not load keeps its
    // running state and says so.
    for line in crate::extensions::reload_checks() {
        tracing::info!("request checks: {line}");
    }
    let grace = config.grace_period;
    let ports = config.servers.len();
    let sites: usize = config.servers.iter().map(|s| s.sites.len()).sum();
    let files = config.files;
    // The JWT's and the API firewall's files read again and staged: the new Caddyfile is checked
    // against their bindings, and they take effect with it, or not at all (src/checkfile.rs).
    let hooks = running.hooks();
    if let Some(hooks) = hooks {
        for line in hooks.stage_checks()? {
            tracing::info!("request checks: {line}");
        }
    }
    let ready = match running.reload(config).await {
        Ok(ready) => ready,
        Err(e) => {
            if let Some(hooks) = hooks {
                hooks.discard_checks();
            }
            return Err(e);
        }
    };
    if let Some(hooks) = hooks {
        for line in hooks.commit_checks() {
            tracing::warn!("request checks: {line}");
        }
    }
    crate::release_free_memory();
    tracing::info!(
        ports,
        sites,
        files = files.files,
        files_in_memory_mib = (files.stored as f64 / 1048576.0 * 10.0).round() / 10.0,
        ready_paths = ready.paths,
        ready_answers = ready.answers,
        // Open now, on the configurations they were opened under (`stream_close_delay`).
        tunnels = crate::tunnel::open(),
        ms = started.elapsed().as_millis() as u64,
        "configuration reloaded"
    );
    Ok(grace)
}

#[cfg(unix)]
type Hangups = Option<tokio::signal::unix::Signal>;
#[cfg(not(unix))]
type Hangups = ();

/// SIGHUP, caught (where there is one).
fn hangups() -> Hangups {
    #[cfg(unix)]
    {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok()
    }
}

/// The next SIGHUP; never where there is none.
async fn next_hangup(hangups: &mut Hangups) {
    #[cfg(unix)]
    if let Some(signal) = hangups
        && signal.recv().await.is_some()
    {
        return;
    }
    let _ = hangups;
    std::future::pending::<()>().await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// `--envfile`: `KEY=VALUE` lines (blank lines and `#` comments passed by, an `export ` prefix and
/// quotes around the value dropped), as `caddy run --envfile` reads them. The variables are set
/// before the Caddyfile is read, at startup, before any thread.
fn load_envfile(path: &std::path::Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {}: not KEY=VALUE", number + 1));
        };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("line {}: {key:?} is not a variable name", number + 1));
        }
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(value);
        // SAFETY: at startup, on the main thread, before the runtime and its threads exist.
        unsafe { std::env::set_var(key, value) };
    }
    Ok(())
}

/// `webfast reload [--config <Caddyfile>] [--pid <pid>]`: checks the configuration as `validate`
/// would, then sends SIGHUP to the running server — the process given, or PID 1 when that is this
/// binary (the container case; `caddy reload` has an admin API for this, there is none here).
/// The server reads the file itself and refuses a broken one, keeping what runs.
fn reload(args: &[String]) -> ExitCode {
    let mut config_path = PathBuf::from("Caddyfile");
    let mut pid: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" if args.get(i + 1).is_some() => {
                config_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--adapter" if args.get(i + 1).map(String::as_str) == Some("caddyfile") => i += 2,
            "--pid" if args.get(i + 1).is_some() => {
                match args[i + 1].parse::<u32>() {
                    Ok(n) => pid = Some(n),
                    Err(_) => {
                        eprintln!("--pid takes a number; {USAGE}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("unknown argument {other:?}; {USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    // The configuration is checked here too, so that a mistake is seen by whoever reloads (the
    // server checks again, and keeps what runs when the file is broken).
    let file = match caddyfile::parse_file(&config_path) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = load_parsed_reusing(
        &file,
        DEFAULT_MAX_MEMORY,
        None,
        Some(0),
        crate::watch::Watch::default(),
        &[],
    ) {
        eprintln!("configuration error: {e}");
        return ExitCode::from(2);
    }
    signal_reload(pid)
}

#[cfg(target_os = "linux")]
fn signal_reload(pid: Option<u32>) -> ExitCode {
    let pid = match pid {
        Some(pid) => pid,
        None => {
            // PID 1 in a container is the server itself; anywhere else it is init, not a target.
            let own = std::env::current_exe().ok().and_then(|p| std::fs::canonicalize(p).ok());
            let init = std::fs::read_link("/proc/1/exe").ok();
            if own.is_none() || own != init {
                eprintln!("reload: PID 1 is not this server; give the server's PID with --pid, or send it SIGHUP");
                return ExitCode::from(2);
            }
            1
        }
    };
    // SAFETY: kill(2) with a signal the server handles; a wrong PID is an error, not a fault.
    let sent = unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) };
    if sent != 0 {
        eprintln!(
            "reload: cannot signal process {pid}: {}",
            std::io::Error::last_os_error()
        );
        return ExitCode::FAILURE;
    }
    eprintln!("reload: SIGHUP sent to process {pid}; the server logs the outcome");
    ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn signal_reload(pid: Option<u32>) -> ExitCode {
    let _ = pid;
    eprintln!("reload: send the server SIGHUP (this build cannot signal it)");
    ExitCode::from(2)
}

/// GET over plain HTTP; success on any 2xx status.
fn healthcheck(url: Option<&str>) -> ExitCode {
    let Some(url) = url.and_then(|u| u.strip_prefix("http://")) else {
        eprintln!("healthcheck needs an http:// URL; {USAGE}");
        return ExitCode::from(2);
    };
    let (authority, path) = match url.find('/') {
        Some(i) => (&url[..i], &url[i..]),
        None => (url, "/"),
    };
    let address = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let Some(addr) = address.to_socket_addrs().ok().and_then(|mut a| a.next()) else {
        eprintln!("healthcheck: cannot resolve {authority}");
        return ExitCode::FAILURE;
    };
    let result = (|| -> std::io::Result<String> {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: webfast-healthcheck\r\n\r\n"
        )?;
        let mut response = String::new();
        stream.take(4096).read_to_string(&mut response)?;
        Ok(response)
    })();
    match result {
        Ok(response) if response.split_whitespace().nth(1).is_some_and(|s| s.starts_with('2')) => ExitCode::SUCCESS,
        Ok(response) => {
            eprintln!("unhealthy: {}", response.lines().next().unwrap_or(""));
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("unhealthy: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_open_files_a_server_needs_follow_its_connection_limits() {
        // The defaults on two ports: a connection and its upstream's for each place, and the rest.
        assert_eq!(open_files_needed([16_384, 16_384].into_iter()), Some(65_536 + 256));
        assert_eq!(open_files_needed([100].into_iter()), Some(456));
        assert_eq!(open_files_needed(std::iter::empty()), Some(256));
        // A port with no limit: nothing to reckon from.
        assert_eq!(open_files_needed([16_384, 0].into_iter()), None);
        assert_eq!(open_files_needed([usize::MAX, usize::MAX].into_iter()), Some(u64::MAX));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_open_files_limit_is_raised_to_its_hard_value() {
        let (was, now) = raise_open_files().expect("a limit");
        assert!(now >= was);
        // Raised already: nothing more to raise, and it says so.
        assert_eq!(raise_open_files(), Some((now, now)));
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a pointer to a struct of the call's own type, which outlives the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (now, now));
    }
}
