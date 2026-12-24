//! What a connection pays and when it closes: the head timeout between keep-alive requests, idle
//! HTTP/2 connections, bodiless HTTP/2 requests, the access log line a response leaves, an HTTP/2
//! stream its client does not read, requests taken back as soon as they are asked, and the
//! Caddyfile's `timeouts`: a request body and a response whole in their time and at their least
//! rate; an address's new connections a second, and its share of a port that is filling.

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use webfast_core::server;

fn load(text: &str) -> webfast_core::config::Config {
    let file = webfast_core::caddyfile::parse_str(text, Path::new("Caddyfile")).unwrap();
    webfast_core::load_parsed(&file, 1 << 24).unwrap()
}

/// Sends `head` and reads one HTTP/1.1 response (`Content-Length` and no body beyond it).
async fn ask(stream: &mut TcpStream, head: &str) -> String {
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let mut text = String::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("a response")
            .unwrap();
        assert!(n > 0, "closed before the response was complete: {text:?}");
        text.push_str(&String::from_utf8_lossy(&buf[..n]));
        if let Some(end) = text.find("\r\n\r\n") {
            let length: usize = text[..end]
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |v| v.trim().parse().unwrap());
            if text.len() >= end + 4 + length {
                return text;
            }
        }
    }
}

/// Reads until the server closes the connection; how long that took, or `None` after `limit`.
async fn closed_within(stream: &mut TcpStream, limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut buf = [0u8; 256];
    loop {
        match tokio::time::timeout(limit, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return Some(started.elapsed()),
            Ok(Ok(_)) => continue,
            Err(_) => return None,
        }
    }
}

#[tokio::test]
async fn a_keep_alive_request_whose_head_stalls_closes_the_connection() {
    let mut config = load(":0 {\n\trespond \"ok\"\n}\n");
    config.servers[0].limits.read_header = Duration::from_millis(600);
    config.servers[0].limits.idle = Duration::from_secs(30);
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();

    // A complete request, then the start of a second whose head never ends: closed within
    // `read_header` of the first response, long before `idle`.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let first = ask(&mut stream, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(first.ends_with("ok"), "{first}");
    stream.write_all(b"GET /second HTTP/1.1\r\nHost: loc").await.unwrap();
    let after = closed_within(&mut stream, Duration::from_secs(5))
        .await
        .expect("the connection was closed");
    assert!(
        after >= Duration::from_millis(400) && after < Duration::from_secs(3),
        "closed after {after:?}"
    );

    // A second request within the limit is served on the same connection.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ask(&mut stream, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = ask(&mut stream, "GET /again HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn between_requests_http1_waits_the_shorter_of_idle_and_read_header() {
    // `idle` the shorter: a keep-alive connection closes after it.
    let mut config = load(":0 {\n\trespond \"ok\"\n}\n");
    config.servers[0].limits.read_header = Duration::from_secs(30);
    config.servers[0].limits.idle = Duration::from_millis(600);
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ask(&mut stream, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    let after = closed_within(&mut stream, Duration::from_secs(5))
        .await
        .expect("closed when idle");
    assert!(
        after >= Duration::from_millis(400) && after < Duration::from_secs(3),
        "closed after {after:?}"
    );
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn http2_connections_keep_the_idle_timeout_between_requests() {
    // `read_header` short, `idle` long: HTTP/2 frames its heads, so only `idle` applies after the
    // first request — the connection outlives `read_header`, then closes at `idle`.
    let mut config = load("{\n\tservers {\n\t\tprotocols h1 h2c\n\t}\n}\n:0 {\n\trespond \"ok\"\n}\n");
    config.servers[0].limits.read_header = Duration::from_millis(400);
    config.servers[0].limits.idle = Duration::from_millis(1500);
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
        .await
        .unwrap();
    let conn = tokio::spawn(conn);
    let get = |sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>| {
        sender.send_request(Request::get("http://localhost/").body(Full::new(Bytes::new())).unwrap())
    };
    assert_eq!(get(&mut sender).await.unwrap().status(), 200);
    let started = Instant::now();
    tokio::time::sleep(Duration::from_millis(800)).await;
    // Past `read_header`, within `idle`: still open and serving.
    assert_eq!(get(&mut sender).await.unwrap().status(), 200);
    let closed = tokio::time::timeout(Duration::from_secs(5), conn)
        .await
        .expect("the server closed the idle connection")
        .unwrap();
    assert!(closed.is_ok(), "{closed:?}");
    let after = started.elapsed();
    assert!(after >= Duration::from_millis(1800), "closed after {after:?}");
    drop(sender);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn http2_requests_without_a_body_are_served_without_stream_errors() {
    let mut config = load("{\n\tservers {\n\t\tprotocols h1 h2c\n\t}\n}\n:0 {\n\trespond \"ok {method} {path}\"\n}\n");
    config.servers[0].limits.idle = Duration::from_secs(5);
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
        .await
        .unwrap();
    let conn = tokio::spawn(conn);
    // Several GETs, one after the other and at once: each is answered; a stream reset or a
    // connection error would fail the request or end `conn` with an error.
    for i in 0..5 {
        let response = sender
            .send_request(
                Request::get(format!("http://localhost/one/{i}"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, format!("ok GET /one/{i}").as_bytes());
    }
    let at_once: Vec<_> = (0..8)
        .map(|i| {
            sender.send_request(
                Request::get(format!("http://localhost/many/{i}"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        })
        .collect();
    for (i, pending) in at_once.into_iter().enumerate() {
        let response = pending.await.unwrap();
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, format!("ok GET /many/{i}").as_bytes());
    }
    // A POST with a body still arrives whole.
    let response = sender
        .send_request(
            Request::post("http://localhost/post")
                .body(Full::new(Bytes::from_static(b"payload")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    drop(sender);
    let closed = tokio::time::timeout(Duration::from_secs(5), conn)
        .await
        .expect("the connection ended once the client was done")
        .unwrap();
    assert!(closed.is_ok(), "{closed:?}");
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_response_leaves_its_access_log_line_when_its_body_ends() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let mut config = load(":0 {\n\tlog {\n\t\tformat console\n\t}\n\trespond \"hello there\"\n}\n");
    // The Caddyfile takes `output stdout|stderr|discard`; a file is set here.
    config.servers[0].sites[0].log = Some(std::sync::Arc::new(webfast_core::accesslog::AccessLog {
        output: webfast_core::accesslog::Output::parse("access.log", dir.path()),
        format: webfast_core::accesslog::Format::Console,
        privacy: Default::default(),
    }));
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let response = ask(&mut stream, "GET /logged?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // The line is queued when the body has been sent; the writer thread takes it within its tick.
    let mut lines = String::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        webfast_core::accesslog::flush_all(Duration::from_secs(1));
        lines = std::fs::read_to_string(&log).unwrap_or_default();
        if !lines.is_empty() {
            break;
        }
    }
    let line = lines
        .lines()
        .next()
        .unwrap_or_else(|| panic!("no log line in {lines:?}"));
    assert!(
        line.contains(" HTTP/1.1 GET example.test /logged?x=1 200 11 "),
        "{line}"
    );
    running.shutdown(Duration::from_secs(1)).await;
}

/// `{http.request.id}` sent to the upstream is the id of the request's access log line; a client
/// that is no trusted proxy cannot give its own.
#[tokio::test]
async fn the_upstream_and_the_access_log_share_the_request_id() {
    // An upstream that answers with the `X-Request-Id` it was sent.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let id = head
                    .lines()
                    .find_map(|l| l.strip_prefix("x-request-id: "))
                    .unwrap_or("")
                    .to_string();
                let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{id}", id.len());
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let mut config = load(&format!(
        ":0 {{\n\tlog\n\treverse_proxy {echo} {{\n\t\theader_up X-Request-Id {{http.request.id}}\n\t}}\n}}\n"
    ));
    config.servers[0].sites[0].log = Some(std::sync::Arc::new(webfast_core::accesslog::AccessLog {
        output: webfast_core::accesslog::Output::parse("access.log", dir.path()),
        format: webfast_core::accesslog::Format::Json,
        privacy: Default::default(),
    }));
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let response = ask(
        &mut stream,
        "GET /up HTTP/1.1\r\nHost: example.test\r\nX-Request-Id: chosen-by-the-client\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let sent = response.split("\r\n\r\n").nth(1).unwrap().to_string();
    assert_eq!(sent.len(), 32, "{sent:?}: the server's own id, not the client's");
    let mut lines = String::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        webfast_core::accesslog::flush_all(Duration::from_secs(1));
        lines = std::fs::read_to_string(&log).unwrap_or_default();
        if !lines.is_empty() {
            break;
        }
    }
    let line: serde_json::Value = serde_json::from_str(lines.lines().next().expect("a log line")).unwrap();
    assert_eq!(line["request"]["id"], sent.as_str(), "{line}");
    running.shutdown(Duration::from_secs(1)).await;
}

/// An upstream for the stream tests. `/flood` is answered with bytes for as long as they are
/// taken, and `gone` hears when its connection ends; anything else with twenty lines of 1 KiB,
/// 100 ms apart, and nothing for 800 ms in the middle: longer than the tests' stall limit.
async fn flood_and_events() -> (u16, tokio::sync::mpsc::UnboundedReceiver<Instant>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (gone, heard) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let gone = gone.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                // No length: the body ends with the connection.
                let answer = b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nconnection: close\r\n\r\n";
                if stream.write_all(answer).await.is_err() {
                    return;
                }
                if head.starts_with(b"GET /flood") {
                    let block = vec![b'f'; 64 << 10];
                    while stream.write_all(&block).await.is_ok() {}
                    let _ = gone.send(Instant::now());
                } else {
                    let line = vec![b'e'; 1024];
                    for sent in 0..20 {
                        if stream.write_all(&line).await.is_err() {
                            return;
                        }
                        let pause = if sent == 9 { 800 } else { 100 };
                        tokio::time::sleep(Duration::from_millis(pause)).await;
                    }
                }
            });
        }
    });
    (port, heard)
}

type Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;

/// An HTTP/2 connection to `port` on which a stream may hold `window` bytes its client has not
/// read; the connection has room for many such.
async fn h2_with_window(port: u16, window: u32) -> (Sender, tokio::task::JoinHandle<hyper::Result<()>>) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // As browsers do: a frame that follows another (a request after a reset) does not wait for
    // the server's delayed acknowledgement of the first.
    tcp.set_nodelay(true).unwrap();
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(window)
        .initial_connection_window_size(4 << 20)
        .handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    (sender, tokio::spawn(conn))
}

async fn get(sender: &mut Sender, path: &str) -> http::Response<hyper::body::Incoming> {
    let request = Request::get(format!("http://localhost{path}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
        .await
        .expect("a response's head")
        .unwrap()
}

/// Reads `body` to its end: how many bytes came, and the error it ended with, if it did.
async fn drained(mut body: hyper::body::Incoming) -> (usize, Option<hyper::Error>) {
    let mut received = 0;
    loop {
        match body.frame().await {
            Some(Ok(frame)) => received += frame.data_ref().map_or(0, |data| data.len()),
            Some(Err(error)) => return (received, Some(error)),
            None => return (received, None),
        }
    }
}

/// The reason of the RST_STREAM a body ended with.
fn reset_with(error: &hyper::Error) -> Option<h2::Reason> {
    std::error::Error::source(error)?.downcast_ref::<h2::Error>()?.reason()
}

fn proxy_over_h2c(upstream: u16) -> webfast_core::config::Config {
    let mut config = load(&format!(
        "{{\n\tservers {{\n\t\tprotocols h1 h2c\n\t}}\n}}\n:0 {{\n\treverse_proxy 127.0.0.1:{upstream}\n}}\n"
    ));
    config.servers[0].limits.stall = Duration::from_millis(500);
    config
}

/// HTTP/2 flow control lets a client take nothing of a response while its socket takes all it is
/// given: the socket's stall limit never sees it. Such a stream is reset by itself after the
/// limit, what it held (the request to the upstream) let go, and the connection's other streams
/// go on.
#[tokio::test]
async fn an_http2_stream_its_client_does_not_read_is_reset_and_the_others_go_on() {
    let (upstream, mut gone) = flood_and_events().await;
    let running = server::start(proxy_over_h2c(upstream)).await.unwrap();
    let port = running.bound[0].1.port();
    let (mut sender, conn) = h2_with_window(port, 16 << 10).await;

    // The flood is asked for and not read: 16 KiB of it go out, then nothing can.
    let flood = get(&mut sender, "/flood").await;
    assert_eq!(flood.status(), 200);
    let asked = Instant::now();
    // Another stream of the connection is read meanwhile, to its end nearly three seconds on. Its
    // upstream says nothing for longer than the limit: waiting for a response is not waiting for
    // its client.
    let events = get(&mut sender, "/events").await;
    let events = tokio::spawn(drained(events.into_body()));

    // The upstream's flood ends: the server let go of its request, after the limit and not before.
    let at = tokio::time::timeout(Duration::from_secs(5), gone.recv())
        .await
        .expect("the request to the upstream was let go")
        .unwrap();
    let after = at.duration_since(asked);
    assert!(
        after >= Duration::from_millis(400),
        "let go after {after:?}, before the limit"
    );
    assert!(after < Duration::from_secs(3), "let go after {after:?}");

    // The other stream came whole, having outlived the flood's by two seconds.
    let (received, error) = events.await.unwrap();
    assert!(error.is_none(), "{error:?}");
    assert_eq!(received, 20 << 10);
    // The flood's own was reset, with no more of it sent than its window took.
    let (received, error) = tokio::time::timeout(Duration::from_secs(5), drained(flood.into_body()))
        .await
        .expect("the stream has ended");
    let error = error.expect("a flood has no end of its own");
    assert_eq!(reset_with(&error), Some(h2::Reason::CANCEL), "{error:?}");
    assert!(received <= 16 << 10, "{received} bytes");
    // And the connection serves on.
    assert_eq!(get(&mut sender, "/events").await.status(), 200);
    assert!(!conn.is_finished());
    running.shutdown(Duration::from_secs(1)).await;
}

/// What the limit measures is the stream's own bytes going out, not how often hyper comes for the
/// next frame: with a window of 1 KiB, opened ten times a second, what the proxy read from the
/// upstream at once (8 KiB and more) takes this client longer than the limit to take, and hyper
/// asks for no more meanwhile. The stream goes on for as long as bytes of it go out in time.
#[tokio::test]
async fn an_http2_stream_read_slowly_is_not_reset() {
    let (upstream, mut gone) = flood_and_events().await;
    let running = server::start(proxy_over_h2c(upstream)).await.unwrap();
    let port = running.bound[0].1.port();
    let (mut sender, _conn) = h2_with_window(port, 1 << 10).await;

    let mut body = get(&mut sender, "/flood").await.into_body();
    let started = Instant::now();
    let mut received = 0;
    // A frame taken every 100 ms, for five times the limit.
    while started.elapsed() < Duration::from_millis(2500) {
        let frame = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("the next frame")
            .expect("a flood has no end")
            .unwrap_or_else(|error| panic!("reset after {:?} and {received} bytes: {error:?}", started.elapsed()));
        received += frame.data_ref().map_or(0, |data| data.len());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(received >= 16 << 10, "{received} bytes");
    assert!(gone.try_recv().is_err(), "the request to the upstream was let go");
    running.shutdown(Duration::from_secs(1)).await;
}

/// The same for a response that is one frame, whose stream has no window at all: hyper holds the
/// frame, nothing of it can go out, and the stream is reset after the limit.
#[tokio::test]
async fn an_http2_stream_with_no_window_at_all_is_reset() {
    let mut config = load("{\n\tservers {\n\t\tprotocols h1 h2c\n\t}\n}\n:0 {\n\trespond \"one frame\"\n}\n");
    config.servers[0].limits.stall = Duration::from_millis(500);
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let (mut sender, conn) = h2_with_window(port, 0).await;

    let response = get(&mut sender, "/").await;
    assert_eq!(response.status(), 200);
    let started = Instant::now();
    let (received, error) = tokio::time::timeout(Duration::from_secs(5), drained(response.into_body()))
        .await
        .expect("the stream has ended");
    let after = started.elapsed();
    assert_eq!(received, 0);
    let error = error.expect("nothing of the body could come");
    assert_eq!(reset_with(&error), Some(h2::Reason::CANCEL), "{error:?}");
    assert!(
        after >= Duration::from_millis(400),
        "reset after {after:?}, before the limit"
    );
    assert!(after < Duration::from_secs(3), "reset after {after:?}");
    // The connection is none the worse: a response without a body needs no window.
    let head = Request::head("http://localhost/")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(sender.send_request(head).await.unwrap().status(), 200);
    assert!(!conn.is_finished());
    running.shutdown(Duration::from_secs(1)).await;
}

/// An upstream for the tests of requests taken back: `/hold` is taken and never answered, and
/// `seen` hears of each as its head arrives; anything else is answered at once, on a connection
/// that is kept.
async fn holding_upstream() -> (u16, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (seen, heard) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let mut head = Vec::new();
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    if head.starts_with(b"GET /hold") {
                        let _ = seen.send(());
                        // Held for as long as the proxy holds its request.
                        while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
                        return;
                    }
                    let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                    if stream.write_all(answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, heard)
}

/// Asks for `/hold` and takes the request back once the upstream has it: the future dropped, its
/// stream is reset (CANCEL). `Err` when the connection takes no more requests.
async fn asked_and_taken_back(
    sender: &mut Sender,
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
) -> Result<(), hyper::Error> {
    let request = Request::get("http://localhost/hold")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let asked = std::pin::pin!(sender.send_request(request));
    tokio::select! {
        at_the_upstream = seen.recv() => {
            at_the_upstream.expect("the upstream is there");
            Ok(())
        }
        answer = asked => Err(answer.expect_err("nothing answers /hold")),
    }
}

/// An HTTP/2 client takes a request back for the price of a frame, as soon as it has asked: the
/// request is at the upstream by then, and the stream is free for the next, so the 250 streams a
/// connection may have open bound nothing. A connection that takes back half of what it asks, 250
/// requests at the least, is closed (GOAWAY): 1500 such requests reached the upstream before.
#[tokio::test]
async fn an_http2_connection_that_takes_back_what_it_asks_is_closed() {
    let (upstream, mut seen) = holding_upstream().await;
    let running = server::start(proxy_over_h2c(upstream)).await.unwrap();
    let port = running.bound[0].1.port();
    let (mut sender, conn) = h2_with_window(port, 64 << 10).await;

    let started = Instant::now();
    let mut reached = 0;
    while reached < 1500 && asked_and_taken_back(&mut sender, &mut seen).await.is_ok() {
        reached += 1;
    }
    // What was on its way when the GOAWAY left is taken too: a request or two.
    assert!(
        (250..=255).contains(&reached),
        "{reached} requests reached the upstream in {:?}",
        started.elapsed()
    );
    // Closed as an idle connection is, not cut: the client's side ends without an error.
    let ended = tokio::time::timeout(Duration::from_secs(5), conn)
        .await
        .expect("the connection is closed")
        .unwrap();
    assert!(ended.is_ok(), "{ended:?}");
    // The server is none the worse, and takes the next connection.
    let (mut sender, _conn) = h2_with_window(port, 64 << 10).await;
    assert_eq!(get(&mut sender, "/").await.status(), 200);
    running.shutdown(Duration::from_secs(1)).await;
}

/// What is weighed is the share. A client that gives up on a third of its requests (a search box
/// that asks at each key, a page left while it loads) keeps its connection however many they are.
#[tokio::test]
async fn an_http2_connection_that_takes_back_a_third_of_its_requests_serves_on() {
    let (upstream, mut seen) = holding_upstream().await;
    let running = server::start(proxy_over_h2c(upstream)).await.unwrap();
    let port = running.bound[0].1.port();
    let (mut sender, conn) = h2_with_window(port, 64 << 10).await;

    // 300 of 900 taken back: more than the 250 that close a connection asking for nothing else.
    for round in 0..300 {
        for _ in 0..2 {
            let response = get(&mut sender, "/").await;
            assert_eq!(response.status(), 200, "round {round}");
            assert_eq!(drained(response.into_body()).await.0, 2);
        }
        if let Err(error) = asked_and_taken_back(&mut sender, &mut seen).await {
            panic!("closed in round {round}: {error:?}");
        }
    }
    assert_eq!(get(&mut sender, "/").await.status(), 200);
    assert!(!conn.is_finished());
    running.shutdown(Duration::from_secs(1)).await;
}

/// A client that heeds no GOAWAY and answers no PING goes on asking while the connection closes
/// (the close waits for the answer to its PING before it refuses a stream). After 250 more
/// requests taken back the connection is cut.
#[tokio::test]
async fn an_http2_connection_that_goes_on_taking_back_after_the_close_is_cut() {
    let (upstream, mut seen) = holding_upstream().await;
    let running = server::start(proxy_over_h2c(upstream)).await.unwrap();
    let port = running.bound[0].1.port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // The preface and empty SETTINGS. Nothing the server sends is read before the end.
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    // GET http://localhost/hold: `:method` and `:scheme` from the static table, `:path` and
    // `:authority` as literals.
    let fields = [&[0x82, 0x86, 0x04, 5][..], b"/hold", &[0x01, 9], b"localhost"].concat();

    let started = Instant::now();
    let mut reached = 0;
    for id in (1u32..).step_by(2).take(1500) {
        // HEADERS, the end of the fields and of the stream.
        let mut asked = vec![0, 0, fields.len() as u8, 0x01, 0x05];
        asked.extend_from_slice(&id.to_be_bytes());
        asked.extend_from_slice(&fields);
        if stream.write_all(&asked).await.is_err() {
            break;
        }
        match tokio::time::timeout(Duration::from_secs(2), seen.recv()).await {
            Ok(Some(())) => reached += 1,
            _ => break,
        }
        // RST_STREAM, CANCEL.
        let mut taken_back = vec![0, 0, 4, 0x03, 0];
        taken_back.extend_from_slice(&id.to_be_bytes());
        taken_back.extend_from_slice(&8u32.to_be_bytes());
        if stream.write_all(&taken_back).await.is_err() {
            break;
        }
    }
    assert!(
        (500..=505).contains(&reached),
        "{reached} requests reached the upstream in {:?}",
        started.elapsed()
    );
    assert!(closed_within(&mut stream, Duration::from_secs(2)).await.is_some());
    running.shutdown(Duration::from_secs(1)).await;
}

/// An upstream that takes whatever it is sent and answers nothing.
async fn silent_upstream() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
            });
        }
    });
    port
}

#[test]
fn the_caddyfile_s_timeouts_are_the_port_s_limits() {
    use webfast_core::config::Pace;
    let seconds = Duration::from_secs;
    let config = load(
        "{\n\tservers {\n\t\ttimeouts {\n\t\t\tread_header 10s\n\t\t\tread_body 2m\n\t\t\tread_body_idle 20s 500\n\t\t\twrite 5m\n\t\t\twrite_idle 15s 1KiB\n\t\t\twrite_max_chunk 64KiB\n\t\t\tidle 1m\n\t\t}\n\t}\n}\n:0 {\n\trespond \"ok\"\n}\n",
    );
    let limits = config.servers[0].limits;
    assert_eq!((limits.read_header, limits.idle), (seconds(10), seconds(60)));
    assert_eq!(
        limits.body_pace(),
        Pace {
            idle: seconds(20),
            rate: 500,
            whole: Some(seconds(120))
        }
    );
    assert_eq!(
        limits.write_pace(),
        Pace {
            idle: seconds(15),
            rate: 1024,
            whole: Some(seconds(300))
        }
    );
    // Nothing said: the stall limit for both, no least rate, no time for the whole.
    let limits = load(":0 {\n\trespond \"ok\"\n}\n").servers[0].limits;
    let default = Pace {
        idle: seconds(30),
        rate: 0,
        whole: None,
    };
    assert_eq!((limits.body_pace(), limits.write_pace()), (default, default));
    // One of the idle times alone leaves the other at the stall limit.
    let config =
        load("{\n\tservers {\n\t\ttimeouts {\n\t\t\twrite_idle 1m\n\t\t}\n\t}\n}\n:0 {\n\trespond \"ok\"\n}\n");
    let limits = config.servers[0].limits;
    assert_eq!(
        (limits.write_pace().idle, limits.body_pace().idle),
        (seconds(60), seconds(30))
    );

    for (option, message) in [
        ("read_body 0", "read_body must be more than 0"),
        ("write -5s", "write must be more than 0"),
        ("write_idle -1", "it is not turned off here"),
        ("read_body_idle 10s fast", "the least rate is bytes a second"),
        ("write_idle 10s 0", "the least rate is bytes a second"),
        ("write_idle", "`write_idle <duration> [<min_rate>]`"),
        ("read_body_idle 10s 500 2", "`read_body_idle <duration> [<min_rate>]`"),
        ("write_max_chunk big", "write_max_chunk is a size"),
        ("write_timeout 5s", "unsupported option"),
    ] {
        let text = format!(
            "{{\n\tservers {{\n\t\ttimeouts {{\n\t\t\t{option}\n\t\t}}\n\t}}\n}}\n:0 {{\n\trespond \"ok\"\n}}\n"
        );
        let file = webfast_core::caddyfile::parse_str(&text, Path::new("Caddyfile")).unwrap();
        let error = webfast_core::load_parsed(&file, 1 << 24)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains(message), "{option}: {error}");
    }
}

/// `write`: a response has that long from its request's head, whatever it waits for. On HTTP/1.1
/// the connection is cut, as Go's server cuts it for Caddy; between requests nothing counts.
#[tokio::test]
async fn an_http1_response_not_written_in_its_time_is_cut() {
    let (upstream, _heard) = holding_upstream().await;
    let mut config = load(&format!(":0 {{\n\treverse_proxy 127.0.0.1:{upstream}\n}}\n"));
    config.servers[0].limits.write = Some(Duration::from_millis(600));
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let after = closed_within(&mut stream, Duration::from_secs(5))
        .await
        .expect("the connection was cut");
    assert!(
        after >= Duration::from_millis(400) && after < Duration::from_secs(3),
        "cut after {after:?}"
    );

    // Answered in time, twice, with more than `write` between the two.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let first = ask(&mut stream, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    tokio::time::sleep(Duration::from_millis(900)).await;
    let second = ask(&mut stream, "GET /again HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    running.shutdown(Duration::from_secs(1)).await;
}

/// A flood read 4 KiB at a time, twenty times a second, through a small receive buffer: when the
/// proxy lets go of the flood's upstream, within three seconds, or `None`.
async fn flood_read_slowly(rate: u64) -> Option<Duration> {
    let (upstream, mut gone) = flood_and_events().await;
    let mut config = load(&format!(":0 {{\n\treverse_proxy 127.0.0.1:{upstream}\n}}\n"));
    config.servers[0].limits.write_idle = Some(Duration::from_secs(1));
    config.servers[0].limits.write_rate = rate;
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut stream = socket
        .connect(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    stream
        .write_all(b"GET /flood HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let asked = Instant::now();
    let reading = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let let_go = tokio::time::timeout(Duration::from_secs(3), gone.recv())
        .await
        .ok()
        .flatten()
        .map(|at| at.duration_since(asked));
    reading.abort();
    running.shutdown(Duration::from_secs(1)).await;
    let_go
}

/// `write_idle <duration> <min_rate>`: a client that takes a little all the time is never still
/// for the idle time, and without a least rate holds its response, and the upstream's, for as
/// long as it likes. With one, the time its response's writes waited for it is counted together.
#[tokio::test]
async fn an_http1_response_read_slower_than_its_least_rate_is_cut() {
    assert_eq!(flood_read_slowly(0).await, None, "bytes that move keep it going");
    // 16 MiB a second asked, some 80 KiB a second taken: what went buys no time to speak of, and
    // the one second of the idle time is all there is.
    let after = flood_read_slowly(16 << 20).await.expect("cut");
    assert!(
        after >= Duration::from_millis(800) && after < Duration::from_millis(2900),
        "cut after {after:?}"
    );
}

/// A POST whose body trickles, ten bytes every 100 ms: the status it is answered with and when,
/// or `None` when it is still going after `limit`.
async fn trickled(port: u16, limit: Duration) -> Option<(u16, Duration)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"POST /in HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    let started = Instant::now();
    let (mut read, mut write) = stream.into_split();
    let sending = tokio::spawn(async move {
        while write.write_all(b"a\r\n0123456789\r\n").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let mut buf = [0u8; 1024];
    let answered = tokio::time::timeout(limit, read.read(&mut buf)).await;
    sending.abort();
    match answered {
        Ok(Ok(n)) if n >= 12 => {
            let status = String::from_utf8_lossy(&buf[9..12]).parse().expect("a status");
            Some((status, started.elapsed()))
        }
        Ok(other) => panic!("closed with no answer: {other:?}"),
        Err(_) => None,
    }
}

/// `read_body` and the least rate of `read_body_idle`: a body that never stands still for the
/// idle time is ended all the same, and its request answered 408.
#[tokio::test]
async fn a_request_body_that_trickles_is_ended_by_read_body_and_by_its_least_rate() {
    let upstream = silent_upstream().await;
    let start = |limits: fn(&mut webfast_core::config::Limits)| async move {
        let mut config = load(&format!(":0 {{\n\treverse_proxy 127.0.0.1:{upstream}\n}}\n"));
        config.servers[0].limits.read_body_idle = Some(Duration::from_millis(400));
        limits(&mut config.servers[0].limits);
        let running = server::start(config).await.unwrap();
        let port = running.bound[0].1.port();
        (running, port)
    };
    // The idle time alone: every 100 ms something comes, and it goes on.
    let (running, port) = start(|_| {}).await;
    assert_eq!(trickled(port, Duration::from_millis(1500)).await, None);
    running.shutdown(Duration::from_secs(1)).await;
    // `read_body`: whole within 700 ms of the head, or not at all.
    let (running, port) = start(|limits| limits.read_body = Some(Duration::from_millis(700))).await;
    let (status, after) = trickled(port, Duration::from_secs(5)).await.expect("answered");
    assert_eq!(status, 408);
    assert!(
        after >= Duration::from_millis(500) && after < Duration::from_secs(3),
        "after {after:?}"
    );
    running.shutdown(Duration::from_secs(1)).await;
    // A least rate of 10 KiB a second against its hundred bytes: the 400 ms of the idle time
    // are all it has.
    let (running, port) = start(|limits| limits.read_body_rate = 10 << 10).await;
    let (status, after) = trickled(port, Duration::from_secs(5)).await.expect("answered");
    assert_eq!(status, 408);
    assert!(
        after >= Duration::from_millis(300) && after < Duration::from_secs(3),
        "after {after:?}"
    );
    running.shutdown(Duration::from_secs(1)).await;
}

/// `write` on HTTP/2: the stream is reset, what it held is let go, and the connection's other
/// streams go on.
#[tokio::test]
async fn an_http2_response_not_written_in_its_time_is_reset() {
    let (upstream, mut heard) = holding_upstream().await;
    let mut config = proxy_over_h2c(upstream);
    config.servers[0].limits.write = Some(Duration::from_millis(1500));
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let (mut sender, conn) = h2_with_window(port, 64 << 10).await;

    let request = Request::get("http://localhost/hold")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let started = Instant::now();
    let answer = tokio::time::timeout(Duration::from_secs(6), sender.send_request(request))
        .await
        .expect("the stream has ended");
    let after = started.elapsed();
    let error = answer.expect_err("an upstream that holds its request answers nothing");
    assert_eq!(reset_with(&error), Some(h2::Reason::CANCEL), "{error:?}");
    assert!(
        after >= Duration::from_millis(1300) && after < Duration::from_secs(4),
        "reset after {after:?}"
    );
    assert!(heard.try_recv().is_ok(), "the upstream had the request");
    // Asked after the first, answered at once: the connection is none the worse.
    assert_eq!(get(&mut sender, "/").await.status(), 200);
    assert!(!conn.is_finished());
    running.shutdown(Duration::from_secs(1)).await;
}

/// The least rate on an HTTP/2 stream: the client of `an_http2_stream_read_slowly_is_not_reset`,
/// which takes 1 KiB ten times a second and so never stalls, against a least rate it does not
/// keep.
#[tokio::test]
async fn an_http2_stream_read_slower_than_its_least_rate_is_reset() {
    let (upstream, mut gone) = flood_and_events().await;
    let mut config = proxy_over_h2c(upstream);
    config.servers[0].limits.write_rate = 1 << 20;
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();
    let (mut sender, conn) = h2_with_window(port, 1 << 10).await;

    let mut body = get(&mut sender, "/flood").await.into_body();
    let started = Instant::now();
    let error = loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("the next frame, or the stream's end")
            .expect("a flood has no end");
        match frame {
            Ok(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(error) => break error,
        }
        assert!(started.elapsed() < Duration::from_secs(4), "not reset");
    };
    let after = started.elapsed();
    assert_eq!(reset_with(&error), Some(h2::Reason::CANCEL), "{error:?}");
    assert!(
        after >= Duration::from_millis(400) && after < Duration::from_secs(3),
        "reset after {after:?}"
    );
    tokio::time::timeout(Duration::from_secs(5), gone.recv())
        .await
        .expect("the request to the upstream was let go")
        .unwrap();
    assert_eq!(get(&mut sender, "/events").await.status(), 200);
    assert!(!conn.is_finished());
    running.shutdown(Duration::from_secs(1)).await;
}

/// A connection to `port` that was taken: a request on it is answered, where one refused is
/// closed with nothing said. `from`: the client's address (any of 127.0.0.0/8 on Linux).
async fn taken(port: u16, from: Option<&str>) -> Option<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    if let Some(from) = from {
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
    }
    let mut stream = socket.connect(([127, 0, 0, 1], port).into()).await.ok()?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .ok()?;
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            assert!(buf.starts_with(b"HTTP/1.1 200"), "{:?}", &buf[..n.min(16)]);
            Some(stream)
        }
        _ => None,
    }
}

#[tokio::test]
async fn an_address_makes_no_more_connections_a_second_than_the_port_lets_it() {
    let mut config = load(":0 {\n\trespond \"ok\"\n}\n");
    config.servers[0].limits.max_new_per_ip = 3;
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();

    // Forty, one after another, each closed as soon as it is answered: no two are open
    // together, so only the count of the second refuses any. Three are taken in each second
    // the forty fall in, which is one or two unless the machine stands still.
    let started = Instant::now();
    let mut answered = 0;
    for _ in 0..40 {
        answered += usize::from(taken(port, None).await.is_some());
    }
    let seconds = started.elapsed().as_secs() as usize + 2;
    assert!((3..=3 * seconds).contains(&answered), "{answered} in {seconds} s");
    // The next second is counted anew.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(taken(port, None).await.is_some());
    running.shutdown(Duration::from_secs(1)).await;
}

/// Other addresses of the loopback network as the client's are Linux's.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn past_half_of_a_port_an_address_holds_less_of_it() {
    let mut config = load(":0 {\n\trespond \"ok\"\n}\n");
    config.servers[0].limits.max_connections = 32;
    config.servers[0].limits.max_per_ip = 12;
    let running = server::start(config).await.unwrap();
    let port = running.bound[0].1.port();

    // As many as each address is let, all kept open.
    let mut held = Vec::new();
    let mut of = [0usize; 3];
    for (count, from) in of.iter_mut().zip(["127.0.0.2", "127.0.0.3", "127.0.0.4"]) {
        for _ in 0..16 {
            match taken(port, Some(from)).await {
                Some(stream) => {
                    *count += 1;
                    held.push(stream);
                }
                None => break,
            }
        }
    }
    // The first finds the port empty and takes its whole limit; the second passes the port's
    // half on the way and stops short of it; the third is still let in, for less again, and
    // for no less than four. Places are left for the addresses that come after.
    assert_eq!(of[0], 12, "{of:?}");
    assert!((4..12).contains(&of[1]), "{of:?}");
    assert!((4..=of[1]).contains(&of[2]), "{of:?}");
    assert!(held.len() < 32, "{of:?}");
    assert!(taken(port, Some("127.0.0.5")).await.is_some(), "{of:?}");
    // What an address holds is not taken from it when its share has become less.
    let first = &mut held[0];
    let again = ask(first, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n").await;
    assert!(again.starts_with("HTTP/1.1 200"), "{again}");
    drop(held);
    running.shutdown(Duration::from_secs(1)).await;
}
