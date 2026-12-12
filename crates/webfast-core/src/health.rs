//! Active health checks of a `reverse_proxy`'s upstreams (`health_uri`, `health_port` and the
//! rest, `upstreams::Active`), as Caddy has them: every `health_interval` each server is asked
//! on its own, by the proxy's own transport (TLS, HTTP/2 and HTTP/3 as the requests go), and a
//! server that fails `health_fails` checks in a row is passed by until `health_passes` in a row
//! succeed (src/upstreams.rs keeps the state, on the server).
//!
//! One task per `reverse_proxy` with checks, started with its configuration (`begin`) and gone
//! with it: the task holds the proxy weakly and ends at the first round that finds it dropped.
//! The first round is at once, so a server that is down at the start is passed by within
//! `health_timeout`; until that round ends every server is taken for up, as in Caddy.

use crate::proxy::ReverseProxy;
use crate::upstreams::{Active, Server};
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

/// What a check reads of a body at most (`health_body`); a longer one fails the check.
const BODY_LIMIT: usize = 1 << 20;

/// Starts the checks of every `reverse_proxy` of `config` that has them. Called where the
/// upstream names are resolved (src/dns.rs), inside the runtime; without one (a configuration
/// only compiled, `validate`) nothing is started.
pub fn begin(config: &crate::config::Config) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    for proxy in config.proxies() {
        if proxy.health.is_some() {
            runtime.spawn(watch(Arc::downgrade(&proxy)));
        }
    }
}

async fn watch(proxy: Weak<ReverseProxy>) {
    // `health_port`: the servers asked in place of the upstreams', with connections of their own.
    let mut twins: HashMap<SocketAddr, Arc<Server>> = HashMap::new();
    loop {
        let Some(proxy) = proxy.upgrade() else {
            return;
        };
        let (Some(active), Some(set)) = (proxy.health.as_ref(), proxy.servers.set()) else {
            return;
        };
        let servers = set.servers();
        twins.retain(|addr, _| servers.iter().any(|s| s.addr == *addr));
        let mut round = tokio::task::JoinSet::new();
        for server in servers.iter() {
            let asked = match active.port {
                Some(port) => twins
                    .entry(server.addr)
                    .or_insert_with(|| Arc::new(server.at_port(port)))
                    .clone(),
                None => server.clone(),
            };
            let (proxy, server) = (proxy.clone(), server.clone());
            round.spawn(async move {
                let active = proxy.health.as_ref().expect("checked above");
                let outcome = match tokio::time::timeout(active.timeout, check(&proxy, active, &asked)).await {
                    Ok(outcome) => outcome,
                    Err(_) => Err(format!("no answer within {:?}", active.timeout)),
                };
                match (server.checked(outcome.is_ok(), active), outcome) {
                    (Some(true), Err(error)) => {
                        tracing::warn!(upstream = %server.name, address = %asked.addr, %error, "upstream unhealthy: its health check failed");
                    }
                    (Some(false), _) => {
                        tracing::info!(upstream = %server.name, address = %asked.addr, "upstream healthy again");
                    }
                    (_, Err(error)) => {
                        tracing::debug!(upstream = %server.name, address = %asked.addr, %error, "health check failed");
                    }
                    _ => {}
                }
            });
        }
        while round.join_next().await.is_some() {}
        let interval = active.interval;
        drop(servers);
        drop(proxy);
        tokio::time::sleep(interval).await;
    }
}

/// One check of one server: the request, the status, the body when `health_body` reads it.
async fn check(proxy: &ReverseProxy, active: &Active, server: &Server) -> Result<(), String> {
    let response = proxy.probe(server, active).await?;
    let status = response.status().as_u16();
    if !active.accepts(status) {
        return Err(format!("status {status}"));
    }
    // The body is read to its end either way: an HTTP/1.1 connection is kept for the next check
    // only then.
    let mut body = response.into_body();
    let mut read = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| format!("the body: {e}"))?;
        if let Some(data) = frame.data_ref() {
            if read.len() + data.len() > BODY_LIMIT {
                return match active.body {
                    Some(_) => Err(format!("a body over {BODY_LIMIT} bytes")),
                    None => Ok(()),
                };
            }
            if active.body.is_some() {
                read.extend_from_slice(data);
            }
        }
    }
    match &active.body {
        Some(expected) if !expected.is_match(&read) => Err("the body does not match health_body".to_string()),
        _ => Ok(()),
    }
}
