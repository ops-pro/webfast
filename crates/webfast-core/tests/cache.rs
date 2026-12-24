//! `cache` (feature `proxy-cache`): proxied responses kept in memory and answered from there, in
//! every encoding the site's `encode` lists; what may not be stored goes to the upstream each
//! time; stale answers while one conditional request revalidates, and when the upstream fails; an
//! upstream that encodes is asked for its own other encodings. What a client cannot do to it: take
//! a stored response out with a request that changed nothing, have the answer to its body given to
//! the others, fill the memory with what it sent, or have the same content compressed again. And a
//! reload: what is stored goes on with the new configuration.
#![cfg(feature = "proxy-cache")]

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use webfast_core::server::{self, Running};

/// What the upstream was asked: per path, the requests' headers.
#[derive(Default)]
struct Seen {
    requests: Mutex<HashMap<String, Vec<HeaderMap>>>,
    failing: AtomicBool,
    /// The requests for `/api/slow` that have come, answered or not yet.
    arriving: AtomicUsize,
}

impl Seen {
    fn count(&self, path: &str) -> usize {
        self.requests.lock().unwrap().get(path).map_or(0, Vec::len)
    }

    fn headers(&self, path: &str, i: usize) -> HeaderMap {
        self.requests.lock().unwrap()[path][i].clone()
    }
}

/// A page of text long enough to be compressed.
fn page(name: &str) -> String {
    format!(
        "<!doctype html><title>{name}</title>{}",
        "<p>Some words of the page.</p>\n".repeat(80)
    )
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn brotli(data: &[u8], quality: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 4096, quality, 22);
        writer.write_all(data).unwrap();
    }
    out
}

/// The upstream: each path answers in its own way (see the match).
async fn upstream(seen: Arc<Seen>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    let seen = seen.clone();
                    async move {
                        // One path takes its time: its response is on its way while a test goes on.
                        if request.uri().path() == "/api/slow" {
                            seen.arriving.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(600)).await;
                        }
                        Ok::<_, std::convert::Infallible>(answer(&seen, request))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

fn answer(seen: &Seen, request: Request<hyper::body::Incoming>) -> Response<Full<Bytes>> {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let headers = request.headers().clone();
    seen.requests
        .lock()
        .unwrap()
        .entry(path.clone())
        .or_default()
        .push(headers.clone());
    let mut response = Response::builder();
    let accept = headers
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body: Vec<u8> = match path.as_str() {
        // Takes nothing that would change it.
        "/api/guarded" if method != Method::GET => {
            response = response.status(403);
            b"refused".to_vec()
        }
        // Takes what it is sent, and names what it made of it.
        "/api/made" if method == Method::POST => {
            response = response.status(303).header("location", "/api/made/1");
            Vec::new()
        }
        "/api/private" => {
            response = response.header("cache-control", "private, max-age=60");
            page(&path).into()
        }
        "/api/cookie" => {
            response = response
                .header("cache-control", "max-age=60")
                .header("set-cookie", "a=1");
            page(&path).into()
        }
        "/api/vary" => {
            response = response.header("cache-control", "max-age=60").header("vary", "Cookie");
            page(&path).into()
        }
        "/api/missing" => {
            response = response.status(404).header("cache-control", "max-age=60");
            page(&path).into()
        }
        "/api/events" => {
            response = response
                .header("content-type", "text/event-stream")
                .header("cache-control", "max-age=60");
            b"data: one\n\n".to_vec()
        }
        "/api/big" => {
            response = response.header("cache-control", "max-age=60");
            "x".repeat(300_000).into()
        }
        "/api/ttl" => page(&path).into(),
        "/api/default" => page(&path).into(),
        // Says nothing of caching.
        p if p.starts_with("/api/plain") => page(&path).into(),
        // Says nothing of caching, and sets a cookie.
        p if p.starts_with("/api/session") => {
            response = response.header("set-cookie", "sid=1; Path=/");
            page(&path).into()
        }
        // Each client's own, by its cookie.
        p if p.starts_with("/api/mine") => {
            let who = headers.get("cookie").and_then(|v| v.to_str().ok()).unwrap_or("nobody");
            page(who).into()
        }
        "/api/stale" | "/api/flaky" => {
            if seen.failing.load(Ordering::SeqCst) {
                response = response.status(503);
                b"down".to_vec()
            } else if headers.get("if-none-match").is_some_and(|v| v == "\"s1\"") {
                return Response::builder()
                    .status(304)
                    .header("etag", "\"s1\"")
                    .header("cache-control", "max-age=60")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            } else {
                response = response.header("cache-control", "max-age=1").header("etag", "\"s1\"");
                page(&path).into()
            }
        }
        // Encodes what it is asked for, but has no zstd of its own.
        "/api/encoded" => {
            response = response
                .header("cache-control", "max-age=60")
                .header("vary", "Accept-Encoding");
            let text = page(&path);
            if accept == "br" {
                response = response.header("content-encoding", "br");
                brotli(text.as_bytes(), 5)
            } else if accept.contains("gzip") {
                response = response.header("content-encoding", "gzip");
                gzip(text.as_bytes())
            } else {
                text.into()
            }
        }
        _ => {
            response = response.header("cache-control", "max-age=60").header("etag", "\"p1\"");
            page(&path).into()
        }
    };
    if !response.headers_ref().is_some_and(|h| h.contains_key("content-type")) {
        response = response.header("content-type", "text/html; charset=utf-8");
    }
    response.body(Full::new(Bytes::from(body))).unwrap()
}

fn load(text: &str) -> anyhow::Result<webfast_core::config::Config> {
    let file = webfast_core::caddyfile::parse_str(text, Path::new("Caddyfile"))?;
    webfast_core::load_parsed_reusing(&file, 1 << 24, None, None, webfast_core::watch::Watch::default(), &[])
}

/// The site: `cache` as a test writes it, before a `reverse_proxy` with the options `proxy`.
fn caddyfile(addr: SocketAddr, cache: &str, proxy: &str) -> String {
    let options = match proxy {
        "" => String::new(),
        options => format!(" {{\n\t\t{options}\n\t}}"),
    };
    format!(
        "{{
	cache {{
		stale 30s
		max_cacheable_body_bytes 100000
	}}
}}
:0 {{
	encode zstd br gzip
	{cache}
	reverse_proxy /api/* {addr}{options}
	respond /page \"not proxied\"
}}
"
    )
}

async fn start(seen: &Arc<Seen>, cache: &str) -> (Running, u16) {
    let addr = upstream(seen.clone()).await;
    let running = server::start(load(&caddyfile(addr, cache, "")).unwrap()).await.unwrap();
    let port = running.bound[0].1.port();
    (running, port)
}

struct Got {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Got {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
    }

    /// The body decoded from its Content-Encoding.
    fn text(&self) -> String {
        let mut out = Vec::new();
        match self.header("content-encoding") {
            "" => out = self.body.to_vec(),
            "gzip" => {
                flate2::read::GzDecoder::new(&self.body[..])
                    .read_to_end(&mut out)
                    .unwrap();
            }
            "br" => {
                brotli::Decompressor::new(&self.body[..], 4096)
                    .read_to_end(&mut out)
                    .unwrap();
            }
            "zstd" => out = zstd::decode_all(&self.body[..]).unwrap(),
            other => panic!("unexpected encoding {other}"),
        }
        String::from_utf8(out).unwrap()
    }
}

async fn send(port: u16, method: Method, path: &str, headers: &[(&str, &str)]) -> Got {
    send_with(port, method, path, headers, b"").await
}

/// A request as written, on a connection of its own; what came back, as text.
async fn raw(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

async fn send_with(port: u16, method: Method, path: &str, headers: &[(&str, &str)], body: &'static [u8]) -> Got {
    let client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let mut request = Request::builder()
        .method(method)
        .uri(format!("http://127.0.0.1:{port}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = client
        .request(request.body(Full::new(Bytes::from_static(body))).unwrap())
        .await
        .unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Got { status, headers, body }
}

async fn get(port: u16, path: &str, headers: &[(&str, &str)]) -> Got {
    send(port, Method::GET, path, headers).await
}

/// Waits until the worker has stored the path (or the condition holds).
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(10), "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn until_stored(port: u16, path: &str) {
    let hostport = format!("127.0.0.1:{port}");
    until(&format!("{path} stored"), || {
        webfast_core::cache::is_stored(&hostport, path)
    })
    .await;
}

/// Waits until `count` responses are stored for the server at `port`, whatever their keys hold.
async fn until_stored_count(port: u16, count: usize) {
    let hostport = format!("127.0.0.1:{port}");
    until(&format!("{count} stored"), || {
        webfast_core::cache::stored_for(&hostport) == count
    })
    .await;
}

#[tokio::test]
async fn each_directive_under_a_prefix_of_its_own_keeps_its_own_answers() {
    let (one, two) = (Arc::new(Seen::default()), Arc::new(Seen::default()));
    let (first, second) = (upstream(one.clone()).await, upstream(two.clone()).await);
    let text = format!(
        ":0 {{\n\thandle_path /a/* {{\n\t\tcache\n\t\treverse_proxy {first}\n\t}}\n\thandle_path /b/* {{\n\t\tcache\n\t\treverse_proxy {second}\n\t}}\n}}\n"
    );
    let running = server::start(load(&text).unwrap()).await.unwrap();
    let port = running.bound[0].1.port();
    let hit = |got: Got| got.header("cache-status").contains("hit");
    // Both ask their upstream for `/api/x`: one URI at the directive, two resources.
    assert!(!hit(get(port, "/a/api/x", &[]).await));
    until_stored_count(port, 1).await;
    assert!(!hit(get(port, "/b/api/x", &[]).await), "the other application's answer");
    assert_eq!((one.count("/api/x"), two.count("/api/x")), (1, 1));
    until_stored_count(port, 2).await;
    for path in ["/a/api/x", "/b/api/x"] {
        assert!(hit(get(port, path, &[]).await), "{path}");
    }
    assert_eq!((one.count("/api/x"), two.count("/api/x")), (1, 1));
    // A request that changes one leaves the other's in place.
    send(port, Method::POST, "/a/api/x", &[]).await;
    until_stored_count(port, 1).await;
    assert!(hit(get(port, "/b/api/x", &[]).await));
    assert!(!hit(get(port, "/a/api/x", &[]).await));
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_cookie_keeps_out_what_names_no_lifetime_unless_the_configuration_says() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(
        &seen,
        "cache /api/plain/a\n\tcache /api/page\n\tcache /api/plain/kept {\n\t\tignore_headers Cookie\n\t}\n\tcache /api/session/* {\n\t\tignore_headers Set-Cookie\n\t}\n\tcache /api/private {\n\t\tignore_headers Cache-Control\n\t}",
    )
    .await;
    let hostport = format!("127.0.0.1:{port}");
    let session = [("cookie", "session=1")];
    let status = |got: &Got| got.header("cache-status").to_string();
    // Nothing said of caching, and a cookie: one client's page is not kept for the next.
    for _ in 0..2 {
        assert_eq!(
            status(&get(port, "/api/plain/a", &session).await),
            "webfast; fwd=uri-miss"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(seen.count("/api/plain/a"), 2);
    assert_eq!(webfast_core::cache::stored_for(&hostport), 0);
    // Asked for without one it is kept, and then answers everybody.
    get(port, "/api/plain/a", &[]).await;
    until_stored_count(port, 1).await;
    assert!(status(&get(port, "/api/plain/a", &session).await).contains("hit"));
    assert_eq!(seen.count("/api/plain/a"), 3);
    // An answer that names its lifetime is the application's word that it may be shared.
    assert!(status(&get(port, "/api/page", &session).await).ends_with("stored"));
    until_stored_count(port, 2).await;
    // `ignore_headers Cookie`: the configuration's word that the cookie changes nothing.
    assert!(status(&get(port, "/api/plain/kept", &session).await).ends_with("stored"));
    until_stored_count(port, 3).await;
    assert!(status(&get(port, "/api/plain/kept", &[("cookie", "session=2")]).await).contains("hit"));
    // `ignore_headers Set-Cookie`: kept, and the cookie stays with the client it was set for.
    let first = get(port, "/api/session/s", &[]).await;
    assert_eq!(first.header("set-cookie"), "sid=1; Path=/");
    assert!(status(&first).ends_with("stored"));
    until_stored_count(port, 4).await;
    let next = get(port, "/api/session/s", &[]).await;
    assert!(status(&next).contains("hit"));
    assert!(!next.headers.contains_key("set-cookie"), "another client's cookie");
    assert_eq!(next.text(), first.text());
    // `ignore_headers Cache-Control`: `private` keeps nothing out, and the lifetime is the ttl.
    get(port, "/api/private", &[]).await;
    until_stored_count(port, 5).await;
    assert!(status(&get(port, "/api/private", &[]).await).starts_with("webfast; hit; ttl=1"));
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_field_in_the_key_keeps_an_answer_for_each_of_its_values() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache /api/mine {\n\t\tkey {\n\t\t\theaders Cookie\n\t\t}\n\t}").await;
    let (ann, ben) = ([("cookie", "user=ann")], [("cookie", "user=ben")]);
    // Nothing said of caching and a cookie: kept all the same, for that cookie.
    let first = get(port, "/api/mine", &ann).await;
    assert!(first.header("cache-status").ends_with("stored"));
    assert!(first.text().contains("user=ann"));
    until_stored_count(port, 1).await;
    // Another cookie: another answer, its own.
    let other = get(port, "/api/mine", &ben).await;
    assert!(!other.header("cache-status").contains("hit"));
    assert!(other.text().contains("user=ben"));
    until_stored_count(port, 2).await;
    for (who, cookie) in [("user=ann", &ann), ("user=ben", &ben)] {
        let hit = get(port, "/api/mine", cookie).await;
        assert!(hit.header("cache-status").contains("hit"), "{who}");
        assert!(hit.text().contains(who), "{who}");
    }
    // None at all is a third.
    let nobody = get(port, "/api/mine", &[]).await;
    assert!(!nobody.header("cache-status").contains("hit"));
    assert!(nobody.text().contains("nobody"));
    assert_eq!(seen.count("/api/mine"), 3);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_stored_response_answers_from_memory_in_every_encoding() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache").await;
    let text = page("/api/page");

    let first = get(port, "/api/page", &[("accept-encoding", "br")]).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.header("cache-status"), "webfast; fwd=uri-miss; stored");
    assert_eq!(first.text(), text);
    until_stored(port, "/api/page").await;

    for (accept, encoding) in [
        ("br", "br"),
        ("zstd", "zstd"),
        ("gzip, deflate", "gzip"),
        ("gzip, deflate, br, zstd", "zstd"),
        ("identity", ""),
    ] {
        let hit = get(port, "/api/page", &[("accept-encoding", accept)]).await;
        assert_eq!(hit.status, StatusCode::OK, "{accept}");
        assert!(hit.header("cache-status").starts_with("webfast; hit; ttl="), "{accept}");
        assert_eq!(hit.header("content-encoding"), encoding, "{accept}");
        assert_eq!(hit.header("content-length"), hit.body.len().to_string());
        assert!(hit.headers.contains_key("age"));
        assert_eq!(hit.header("vary"), "Accept-Encoding");
        assert_eq!(hit.text(), text, "{accept}");
        let etag = if encoding.is_empty() {
            "\"p1\"".to_string()
        } else {
            format!("\"p1.{}\"", &encoding[..1])
        };
        assert_eq!(hit.header("etag"), etag);
        // Its validator gives a 304.
        let again = get(
            port,
            "/api/page",
            &[("accept-encoding", accept), ("if-none-match", &etag)],
        )
        .await;
        assert_eq!(again.status, StatusCode::NOT_MODIFIED, "{accept}");
        assert!(again.body.is_empty());
    }
    let head = send(port, Method::HEAD, "/api/page", &[]).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("content-length"), text.len().to_string());
    assert!(head.body.is_empty());
    assert_eq!(seen.count("/api/page"), 1, "every answer but the first from memory");

    // A request that may change it: what was stored is dropped.
    assert_eq!(send(port, Method::POST, "/api/page", &[]).await.status, StatusCode::OK);
    let after = get(port, "/api/page", &[]).await;
    assert_eq!(after.header("cache-status"), "webfast; fwd=uri-miss; stored");
    assert_eq!(seen.count("/api/page"), 3);

    // The client's no-cache goes to the upstream, and stores what it brings.
    until_stored(port, "/api/page").await;
    let forced = get(port, "/api/page", &[("cache-control", "no-cache")]).await;
    assert_eq!(forced.header("cache-status"), "webfast; fwd=request; stored");
    assert_eq!(seen.count("/api/page"), 4);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn what_may_not_be_stored_goes_to_the_upstream_each_time() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache {\n\t\tregex {\n\t\t\texclude ^/api/excluded\n\t\t}\n\t}").await;
    let hostport = format!("127.0.0.1:{port}");
    for (path, headers) in [
        ("/api/private", &[][..]),
        ("/api/cookie", &[]),
        ("/api/vary", &[]),
        ("/api/missing", &[]),
        ("/api/events", &[]),
        ("/api/big", &[]),
        ("/api/excluded", &[]),
        ("/api/ranged", &[("range", "bytes=0-10")]),
        ("/api/unstored", &[("cache-control", "no-store")]),
    ] {
        for _ in 0..2 {
            let got = get(port, path, headers).await;
            assert!(!got.header("cache-status").contains("hit"), "{path}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(seen.count(path), 2, "{path}");
        assert!(!webfast_core::cache::is_stored(&hostport, path), "{path}");
    }
    // What is not proxied is not stored either.
    assert_eq!(&get(port, "/page", &[]).await.body[..], b"not proxied");
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn ttl_and_default_cache_control_for_responses_without_a_lifetime() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(
        &seen,
        "cache /api/ttl {\n\t\tttl 1s\n\t\tstale 0\n\t}\n\tcache /api/default {\n\t\tdefault_cache_control \"public, max-age=30\"\n\t}",
    )
    .await;
    get(port, "/api/ttl", &[]).await;
    until_stored(port, "/api/ttl").await;
    assert!(get(port, "/api/ttl", &[]).await.header("cache-status").contains("hit"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(
        !get(port, "/api/ttl", &[]).await.header("cache-status").contains("hit"),
        "past its ttl"
    );
    assert_eq!(seen.count("/api/ttl"), 2);

    let first = get(port, "/api/default", &[]).await;
    assert_eq!(
        first.header("cache-control"),
        "public, max-age=30",
        "the client gets it too"
    );
    until_stored(port, "/api/default").await;
    let hit = get(port, "/api/default", &[]).await;
    assert!(hit.header("cache-status").starts_with("webfast; hit; ttl=3"));
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn stale_answers_while_one_request_revalidates_and_when_the_upstream_fails() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache").await;
    let text = page("/api/stale");
    get(port, "/api/stale", &[]).await;
    until_stored(port, "/api/stale").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // Past max-age=1: answered as stored, and revalidated once with its ETag.
    let stale = get(port, "/api/stale", &[]).await;
    assert!(
        stale.header("cache-status").ends_with("; fwd=stale"),
        "{}",
        stale.header("cache-status")
    );
    assert_eq!(stale.text(), text);
    until("revalidated", || seen.count("/api/stale") == 2).await;
    assert_eq!(seen.headers("/api/stale", 1)["if-none-match"], "\"s1\"");
    // The 304 made it fresh for a minute.
    let mut fresh = get(port, "/api/stale", &[]).await;
    for _ in 0..100 {
        if !fresh.header("cache-status").contains("stale") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        fresh = get(port, "/api/stale", &[]).await;
    }
    let ttl: i64 = fresh
        .header("cache-status")
        .strip_prefix("webfast; hit; ttl=")
        .unwrap()
        .parse()
        .unwrap();
    assert!(ttl > 50, "{}", fresh.header("cache-status"));
    assert_eq!(fresh.text(), text);
    assert_eq!(seen.count("/api/stale"), 2);

    // The upstream fails: within the stale window the stored response answers in its place.
    get(port, "/api/flaky", &[]).await;
    until_stored(port, "/api/flaky").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    seen.failing.store(true, Ordering::SeqCst);
    let fallback = get(port, "/api/flaky", &[("cache-control", "no-cache")]).await;
    assert_eq!(fallback.status, StatusCode::OK);
    assert!(
        fallback.header("cache-status").ends_with("fwd=stale; fwd-status=503"),
        "{}",
        fallback.header("cache-status")
    );
    assert_eq!(fallback.text(), page("/api/flaky"));
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn an_upstream_that_encodes_is_asked_for_its_own_other_encodings() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache").await;
    let text = page("/api/encoded");
    let first = get(port, "/api/encoded", &[("accept-encoding", "gzip")]).await;
    assert_eq!(first.header("content-encoding"), "gzip");
    until_stored(port, "/api/encoded").await;
    // Asked for br and zstd: br is the upstream's own, zstd it does not have.
    assert_eq!(seen.count("/api/encoded"), 3);
    let br = get(port, "/api/encoded", &[("accept-encoding", "br")]).await;
    assert!(br.header("cache-status").contains("hit"));
    assert_eq!(&br.body[..], &brotli(text.as_bytes(), 5)[..], "the upstream's own br");
    let zstd = get(port, "/api/encoded", &[("accept-encoding", "zstd")]).await;
    assert_eq!(zstd.header("content-encoding"), "zstd");
    assert_eq!(zstd.text(), text);
    let gzip_hit = get(port, "/api/encoded", &[("accept-encoding", "gzip")]).await;
    assert_eq!(&gzip_hit.body[..], &first.body[..], "the upstream's gzip as it came");
    let plain = get(port, "/api/encoded", &[]).await;
    assert_eq!(plain.header("content-encoding"), "");
    assert_eq!(plain.text(), text);
    assert_eq!(seen.count("/api/encoded"), 3);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_request_that_changed_nothing_leaves_what_is_stored() {
    let seen = Arc::new(Seen::default());
    // A DELETE is answered here, and never reaches the upstream.
    let (running, port) = start(&seen, "cache\n\t@never method DELETE\n\trespond @never 405").await;
    let hostport = format!("127.0.0.1:{port}");
    get(port, "/api/guarded", &[]).await;
    until_stored(port, "/api/guarded").await;

    // The upstream refuses them: nothing changed there, and what is stored stays.
    for method in [Method::POST, Method::PUT, Method::PATCH] {
        let refused = send(port, method.clone(), "/api/guarded", &[]).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{method}");
        assert_eq!(refused.header("cache-status"), "", "{method}");
        assert!(webfast_core::cache::is_stored(&hostport, "/api/guarded"), "{method}");
    }
    assert_eq!(seen.count("/api/guarded"), 4);
    // One that never reaches the upstream.
    let here = send(port, Method::DELETE, "/api/guarded", &[]).await;
    assert_eq!(here.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(webfast_core::cache::is_stored(&hostport, "/api/guarded"));
    let hit = get(port, "/api/guarded", &[]).await;
    assert!(
        hit.header("cache-status").starts_with("webfast; hit; ttl="),
        "{}",
        hit.header("cache-status")
    );
    assert_eq!(seen.count("/api/guarded"), 4);

    // One the upstream takes, with a redirect to what it made: what is stored goes.
    get(port, "/api/made", &[]).await;
    until_stored(port, "/api/made").await;
    let taken = send(port, Method::POST, "/api/made", &[]).await;
    assert_eq!(taken.status, StatusCode::SEE_OTHER);
    assert!(!webfast_core::cache::is_stored(&hostport, "/api/made"));
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_get_with_a_body_is_the_upstream_s_to_answer_each_time() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache").await;
    let hostport = format!("127.0.0.1:{port}");
    // Its answer is not kept: the body is no part of the key.
    for _ in 0..2 {
        let got = send_with(port, Method::GET, "/api/bodied", &[], b"q=1").await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.header("cache-status"), "");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(seen.count("/api/bodied"), 2);
    assert!(!webfast_core::cache::is_stored(&hostport, "/api/bodied"));

    // Nor is it answered with what a request without one left.
    get(port, "/api/bodied", &[]).await;
    until_stored(port, "/api/bodied").await;
    let bodied = send_with(port, Method::GET, "/api/bodied", &[], b"q=2").await;
    assert_eq!(bodied.header("cache-status"), "");
    assert_eq!(seen.count("/api/bodied"), 4);
    // The same of a body whose length is not told.
    let chunked = raw(
        port,
        &format!(
            "GET /api/bodied HTTP/1.1\r\nHost: {hostport}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nq=3\r\n0\r\n\r\n"
        ),
    )
    .await;
    assert!(chunked.starts_with("HTTP/1.1 200"), "{chunked}");
    assert!(!chunked.to_ascii_lowercase().contains("cache-status"), "{chunked}");
    assert_eq!(seen.count("/api/bodied"), 5);

    // What is stored is still there for the others.
    let hit = get(port, "/api/bodied", &[]).await;
    assert!(
        hit.header("cache-status").starts_with("webfast; hit; ttl="),
        "{}",
        hit.header("cache-status")
    );
    assert_eq!(seen.count("/api/bodied"), 5);
    running.shutdown(Duration::from_secs(1)).await;
}

/// A request body that comes when the test sends it: its length is not told, and its end is not
/// there with the head.
struct Later(tokio::sync::mpsc::Receiver<Bytes>);

impl http_body::Body for Later {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.0.poll_recv(cx).map(|data| data.map(|data| Ok(Frame::data(data))))
    }
}

/// A GET over the HTTP/2 connection whose body comes 50 ms after its head; the `Cache-Status` of
/// its response.
async fn late(sender: &mut hyper::client::conn::http2::SendRequest<Later>, uri: String) -> String {
    let (data, body) = tokio::sync::mpsc::channel(1);
    let response = sender.send_request(Request::get(uri).body(Later(body)).unwrap());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = data.send(Bytes::from_static(b"q=1")).await;
    });
    let response = response.await.unwrap();
    let status = response
        .headers()
        .get("cache-status")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let _ = response.into_body().collect().await;
    status
}

#[tokio::test]
async fn a_body_the_head_tells_nothing_of_keeps_its_answer_out_of_the_store() {
    let seen = Arc::new(Seen::default());
    let addr = upstream(seen.clone()).await;
    // HTTP/2 (without TLS here): a request may go on after its head with no word of it there.
    let text = caddyfile(addr, "cache", "").replacen("{\n", "{\n\tservers {\n\t\tprotocols h1 h2c\n\t}\n", 1);
    let running = server::start(load(&text).unwrap()).await.unwrap();
    let port = running.bound[0].1.port();
    let hostport = format!("127.0.0.1:{port}");
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let uri = format!("http://{hostport}/api/late");

    // Nothing is stored: the upstream answers, and its answer is not kept — the body, when it
    // comes, may be what the answer was made from.
    assert_eq!(late(&mut sender, uri.clone()).await, "webfast; fwd=uri-miss");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!webfast_core::cache::is_stored(&hostport, "/api/late"));
    assert_eq!(seen.count("/api/late"), 1);

    // What a request without a body left answers it as it does any other: most often nothing
    // but the end of such a request has yet to come.
    get(port, "/api/late", &[]).await;
    until_stored(port, "/api/late").await;
    let status = late(&mut sender, uri).await;
    assert!(status.starts_with("webfast; hit; ttl="), "{status}");
    assert_eq!(seen.count("/api/late"), 2);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn what_a_request_was_sent_with_counts_in_the_memory_of_its_entry() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache").await;
    let hostport = format!("127.0.0.1:{port}");
    // Two pages of one length; the second asked for with a long header, which is kept with the
    // entry to ask the upstream again by.
    let filler = "f".repeat(6000);
    get(port, "/api/sized-a", &[]).await;
    get(port, "/api/sized-b", &[("x-filler", &filler)]).await;
    until_stored(port, "/api/sized-a").await;
    until_stored(port, "/api/sized-b").await;
    assert_eq!(seen.headers("/api/sized-b", 0)["x-filler"].len(), filler.len());
    let plain = webfast_core::cache::stored_size(&hostport, "/api/sized-a").unwrap();
    let filled = webfast_core::cache::stored_size(&hostport, "/api/sized-b").unwrap();
    assert!(filled >= plain + filler.len(), "{plain} and {filled}");
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn what_comes_again_unchanged_keeps_the_bodies_stored() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache").await;
    let text = page("/api/encoded");
    get(port, "/api/encoded", &[("accept-encoding", "gzip")]).await;
    until_stored(port, "/api/encoded").await;
    assert_eq!(seen.count("/api/encoded"), 3, "its br and zstd asked for, once");

    // A client's no-cache: the upstream answers it, with what is stored already.
    let forced = get(
        port,
        "/api/encoded",
        &[("accept-encoding", "gzip"), ("cache-control", "no-cache")],
    )
    .await;
    assert_eq!(forced.header("cache-status"), "webfast; fwd=request; stored");
    // The worker stores one answer after another: with the next one stored, this one is.
    get(port, "/api/after", &[]).await;
    until_stored(port, "/api/after").await;
    assert_eq!(
        seen.count("/api/encoded"),
        4,
        "the other encodings are the ones it had: not asked for again"
    );
    let hit = get(port, "/api/encoded", &[("accept-encoding", "br")]).await;
    assert!(hit.header("cache-status").contains("hit"));
    assert_eq!(&hit.body[..], &brotli(text.as_bytes(), 5)[..], "the upstream's own br");
    let zstd = get(port, "/api/encoded", &[("accept-encoding", "zstd")]).await;
    assert_eq!(zstd.header("content-encoding"), "zstd");
    assert_eq!(zstd.text(), text);
    assert_eq!(seen.count("/api/encoded"), 4);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn mode_bypass_request_reads_no_cache_control_of_the_requests() {
    let seen = Arc::new(Seen::default());
    let (running, port) = start(&seen, "cache {\n\t\tmode bypass_request\n\t}").await;
    get(port, "/api/page", &[]).await;
    until_stored(port, "/api/page").await;
    for directive in ["no-cache", "max-age=0", "no-store", "only-if-cached"] {
        let hit = get(port, "/api/page", &[("cache-control", directive)]).await;
        assert!(
            hit.header("cache-status").starts_with("webfast; hit; ttl="),
            "{directive}: {}",
            hit.header("cache-status")
        );
    }
    assert_eq!(seen.count("/api/page"), 1);
    // Nor do they keep an answer out of the store, or ask for one from it alone.
    let kept = get(port, "/api/other", &[("cache-control", "no-store")]).await;
    assert_eq!(kept.header("cache-status"), "webfast; fwd=uri-miss; stored");
    let asked = get(port, "/api/third", &[("cache-control", "only-if-cached")]).await;
    assert_eq!(asked.status, StatusCode::OK);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn after_a_reload_what_is_stored_asks_by_the_new_configuration() {
    let seen = Arc::new(Seen::default());
    let addr = upstream(seen.clone()).await;
    // Health checks tell that a `reverse_proxy` is still there: they end with it.
    let checked = caddyfile(addr, "cache", "health_uri /health\n\t\thealth_interval 50ms");
    let mut running = server::start(load(&checked).unwrap()).await.unwrap();
    let port = running.bound[0].1.port();
    let hostport = format!("127.0.0.1:{port}");
    get(port, "/api/stale", &[]).await;
    until_stored(port, "/api/stale").await;
    let stored = Instant::now();
    until("health checks", || seen.count("/health") > 2).await;

    // A response on its way while the configuration is replaced is kept after it.
    let slow = tokio::spawn(async move { get(port, "/api/slow", &[]).await });
    until("the slow request at the upstream", || {
        seen.arriving.load(Ordering::SeqCst) == 1
    })
    .await;
    running
        .reload(load(&caddyfile(addr, "cache", "")).unwrap())
        .await
        .unwrap();
    assert_eq!(seen.count("/api/slow"), 0, "still on its way");
    let slow = slow.await.unwrap();
    assert_eq!(slow.header("cache-status"), "webfast; fwd=uri-miss; stored");
    until_stored(port, "/api/slow").await;

    // The `reverse_proxy` that was replaced is gone, its health checks with it: nothing that is
    // stored holds it. (Six checks' time without one: it has gone.)
    let waiting = Instant::now();
    loop {
        let checks = seen.count("/health");
        tokio::time::sleep(Duration::from_millis(300)).await;
        if seen.count("/health") == checks {
            break;
        }
        assert!(
            waiting.elapsed() < Duration::from_secs(10),
            "the reverse_proxy of the old configuration still checks"
        );
    }
    // What it stored answers, and is asked about again by the new one.
    tokio::time::sleep(Duration::from_millis(1100).saturating_sub(stored.elapsed())).await;
    let stale = get(port, "/api/stale", &[]).await;
    assert!(
        stale.header("cache-status").ends_with("; fwd=stale"),
        "{}",
        stale.header("cache-status")
    );
    until("revalidated", || seen.count("/api/stale") == 2).await;
    assert_eq!(seen.headers("/api/stale", 1)["if-none-match"], "\"s1\"");

    // A configuration that sends there no more: what came from there goes with it.
    let other = Arc::new(Seen::default());
    let elsewhere = upstream(other.clone()).await;
    running
        .reload(load(&caddyfile(elsewhere, "cache", "")).unwrap())
        .await
        .unwrap();
    assert!(!webfast_core::cache::is_stored(&hostport, "/api/stale"));
    assert!(!webfast_core::cache::is_stored(&hostport, "/api/slow"));
    let fresh = get(port, "/api/stale", &[]).await;
    assert_eq!(fresh.header("cache-status"), "webfast; fwd=uri-miss; stored");
    assert_eq!(other.count("/api/stale"), 1);
    assert_eq!(seen.count("/api/stale"), 2);
    running.shutdown(Duration::from_secs(1)).await;
}

#[test]
fn what_the_plugin_has_and_webfast_does_not_is_refused() {
    for (options, message) in [
        ("redis {\n\t\t\turl 127.0.0.1:6379\n\t\t}", "kept in memory"),
        ("cdn {\n\t\t\tprovider fastly\n\t\t}", "cdn is not supported"),
        ("mode bypass", "or `mode bypass_request`"),
        ("mode bypass_response", "or `mode bypass_request`"),
        ("key {\n\t\t\tdisable_body\n\t\t}", "only `headers <field>...`"),
        ("key {\n\t\t\theaders\n\t\t}", "only `headers <field>...`"),
        ("key {\n\t\t\theaders Coo/kie\n\t\t}", "not a header name"),
        ("ignore_headers", "`ignore_headers <field>...`"),
        (
            "ignore_headers Set-Cookie Authorization",
            "ignore_headers takes Set-Cookie",
        ),
    ] {
        let text = format!("{{\n\tcache {{\n\t\t{options}\n\t}}\n}}\n:0 {{\n\tcache\n\trespond ok\n}}\n");
        let error = load(&text).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(error.contains(message), "{options}: {error}");
        let in_site = format!(":0 {{\n\tcache {{\n\t\t{options}\n\t}}\n\trespond ok\n}}\n");
        let error = load(&in_site).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(error.contains(message), "{options} in a site: {error}");
    }
    // What is not to be kept, and where the cache is not asked, is the directive's matcher (the
    // example of docs/configuration.md).
    let matched = ":0 {\n\t@shared {\n\t\tpath /catalog/* /static/*\n\t\tnot path /catalog/preview/*\n\t\tnot header Cookie *session=*\n\t}\n\tcache @shared\n\trespond ok\n}\n";
    load(matched).unwrap();
    // What it has of them: the fields a cache does not go by, and those added to its key.
    for options in [
        "ignore_headers Set-Cookie cache-control Expires Vary Cookie",
        "key {\n\t\t\theaders Cookie Accept-Language\n\t\t\thide\n\t\t}",
    ] {
        let text = format!("{{\n\tcache {{\n\t\t{options}\n\t}}\n}}\n:0 {{\n\tcache\n\trespond ok\n}}\n");
        load(&text).unwrap_or_else(|e| panic!("{options}: {e}"));
    }
}

#[cfg(feature = "jwt")]
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn checks_bound_to_the_upstream_hold_for_what_the_cache_keeps() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let point = key.public_key().as_ref().to_vec();
    let jwks = serde_json::json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k",
        "x": base64url(&point[1..33]), "y": base64url(&point[33..65])}]});
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let input = format!(
        "{}.{}",
        base64url(br#"{"alg":"ES256","kid":"k"}"#),
        base64url(
            serde_json::json!({"iss": "https://id.test", "sub": "u1", "exp": exp})
                .to_string()
                .as_bytes()
        )
    );
    let signature = key
        .sign(&aws_lc_rs::rand::SystemRandom::new(), input.as_bytes())
        .unwrap();
    let bearer = format!("Bearer {input}.{}", base64url(signature.as_ref()));

    let seen = Arc::new(Seen::default());
    let addr = upstream(seen.clone()).await;
    let text = format!("{{\n\tcache {{\n\t\tstale 30s\n\t}}\n}}\n:0 {{\n\tcache\n\treverse_proxy /api/* {addr}\n}}\n");
    let mut config = load(&text).unwrap();
    // A token is not needed, but one that comes must hold (as Istio's allow_missing).
    let yaml = format!(
        "providers:\n  id:\n    issuer: https://id.test\n    jwks: '{jwks}'\nrules:\n  - match: {{upstreams: ['{addr}']}}\n    providers: [id]\n    allow_missing: true\n"
    );
    config.jwt = Some(Arc::new(webfast_core::checkfile::Reloadable::new(
        webfast_core::jwt::JwtAuth::from_yaml(&yaml, Path::new(".")).unwrap(),
    )));
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();

    // Stored from a request without a token: a bad token still gets 401, not the stored answer.
    assert_eq!(get(port, "/api/doc", &[]).await.status, StatusCode::OK);
    until_stored(port, "/api/doc").await;
    let bad = get(port, "/api/doc", &[("authorization", "Bearer a.b.c")]).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.header("cache-status"), "", "not from the cache");
    assert_eq!(
        get(port, "/api/doc", &[("authorization", &bearer)]).await.status,
        StatusCode::OK
    );

    // A verified token, and an answer that does not say it may be shared (max-age only): not
    // kept, so a request without the token does not get it.
    assert_eq!(
        get(port, "/api/mine", &[("authorization", &bearer)]).await.status,
        StatusCode::OK
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!webfast_core::cache::is_stored(
        &format!("127.0.0.1:{port}"),
        "/api/mine"
    ));
    let anonymous = get(port, "/api/mine", &[]).await;
    assert!(
        !anonymous.header("cache-status").contains("hit"),
        "{:?}",
        anonymous.headers
    );
    assert_eq!(seen.count("/api/mine"), 2);
    running.shutdown(Duration::from_secs(1)).await;
}
