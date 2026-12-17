//! `reverse_proxy` with several upstreams: the policies, the passive health settings, the
//! retries, and names resolved through `resolvers` (src/upstreams.rs, src/dns.rs).

use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use webfast_core::server;

/// Reads up to the end of a message head, or `None` when the connection closes first.
async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            data.truncate(end);
            return Some(String::from_utf8(data).unwrap());
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
    }
}

/// An upstream that answers with its own port; `/hold` waits until released, `/fail` answers 500.
struct Upstream {
    addr: SocketAddr,
    release: watch::Sender<bool>,
    /// The `/hold` requests that have reached it.
    holding: Arc<AtomicUsize>,
}

async fn upstream() -> Upstream {
    upstream_on(TcpListener::bind("127.0.0.1:0").await.unwrap())
}

fn upstream_on(listener: TcpListener) -> Upstream {
    let addr = listener.local_addr().unwrap();
    let (release, released) = watch::channel(false);
    let holding = Arc::new(AtomicUsize::new(0));
    let held = holding.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut released = released.clone();
            let held = held.clone();
            tokio::spawn(async move {
                loop {
                    let Some(head) = read_head(&mut stream).await else {
                        return;
                    };
                    let (status, body) = if head.starts_with("GET /hold") {
                        held.fetch_add(1, Ordering::SeqCst);
                        let _ = released.wait_for(|go| *go).await;
                        ("200 OK", format!("port:{}", addr.port()))
                    } else if head.starts_with("GET /fail") {
                        ("500 Internal Server Error", format!("port:{}", addr.port()))
                    } else {
                        ("200 OK", format!("port:{}", addr.port()))
                    };
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if stream.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Upstream { addr, release, holding }
}

struct Answer {
    status: u16,
    headers: String,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.lines().find_map(|l| {
            l.split_once(':')
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim())
        })
    }

    fn port(&self) -> u16 {
        self.body
            .strip_prefix("port:")
            .unwrap_or_else(|| panic!("{} {}", self.status, self.body))
            .parse()
            .unwrap()
    }
}

/// One request on a connection of its own.
async fn get(port: u16, path: &str, headers: &[(&str, &str)]) -> Answer {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let extra: String = headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{extra}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let text = String::from_utf8_lossy(&answer).into_owned();
    let status = text[9..12].parse().unwrap();
    let (headers, body) = text.split_once("\r\n\r\n").unwrap();
    Answer {
        status,
        headers: headers.to_string(),
        body: body.to_string(),
    }
}

/// An address nothing listens on, for as long as the socket is kept: bound, so that no other
/// test's listener is given its port (a port bound and let go may be taken at once, and the
/// "dead" upstream would then answer), and not listening, so a connection to it is refused.
fn nobody_listens() -> (tokio::net::TcpSocket, SocketAddr) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

fn load(text: &str) -> webfast_core::config::Config {
    let file = webfast_core::caddyfile::parse_str(text, Path::new("Caddyfile")).unwrap();
    webfast_core::load_parsed(&file, 1 << 27).unwrap()
}

async fn start(text: &str) -> (server::Running, u16) {
    let running = server::start(load(text)).await.unwrap();
    let port = running.bound[0].1.port();
    (running, port)
}

#[tokio::test]
async fn round_robin_takes_turns_and_weights_give_shares() {
    let (a, b) = (upstream().await, upstream().await);
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {} {{\n\t\tlb_policy round_robin\n\t}}\n}}\n",
        a.addr, b.addr
    ))
    .await;
    let mut ports = Vec::new();
    for _ in 0..4 {
        ports.push(get(port, "/", &[]).await.port());
    }
    assert_eq!(ports, vec![a.addr.port(), b.addr.port(), a.addr.port(), b.addr.port()]);
    running.shutdown(Duration::from_secs(1)).await;

    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {} {{\n\t\tlb_policy weighted_round_robin 3 1\n\t}}\n}}\n",
        a.addr, b.addr
    ))
    .await;
    let mut ports = Vec::new();
    for _ in 0..4 {
        ports.push(get(port, "/", &[]).await.port());
    }
    assert_eq!(ports, vec![a.addr.port(), a.addr.port(), a.addr.port(), b.addr.port()]);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_dead_upstream_is_retried_past_and_then_marked_down() {
    let live = upstream().await;
    // A port nothing listens on: the connection is refused at once.
    let (_dead, dead) = nobody_listens();
    // No retries: `first` sends to the dead one and answers 502.
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {} {{\n\t\tlb_policy first\n\t}}\n}}\n",
        live.addr
    ))
    .await;
    assert_eq!(get(port, "/", &[]).await.status, 502);
    running.shutdown(Duration::from_secs(1)).await;

    // `lb_retries 1`: the next server is tried; the dead one is marked down after `max_fails`
    // failures, so later requests go to the live one without a retry.
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {} {{\n\t\tlb_policy first\n\t\tlb_retries 1\n\t\tlb_try_interval 1ms\n\t\tfail_duration 30s\n\t\tmax_fails 1\n\t}}\n}}\n",
        live.addr
    ))
    .await;
    for _ in 0..3 {
        let answer = get(port, "/", &[]).await;
        assert_eq!(answer.status, 200);
        assert_eq!(answer.port(), live.addr.port());
    }
    running.shutdown(Duration::from_secs(1)).await;

    // Without retries, the first request fails and marks the server down; the rest go on.
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {} {{\n\t\tlb_policy first\n\t\tfail_duration 30s\n\t}}\n}}\n",
        live.addr
    ))
    .await;
    assert_eq!(get(port, "/", &[]).await.status, 502);
    assert_eq!(get(port, "/", &[]).await.port(), live.addr.port());
    running.shutdown(Duration::from_secs(1)).await;

    // Every server down: 503.
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {{\n\t\tfail_duration 30s\n\t}}\n}}\n"
    ))
    .await;
    assert_eq!(get(port, "/", &[]).await.status, 502);
    assert_eq!(get(port, "/", &[]).await.status, 503);
    running.shutdown(Duration::from_secs(1)).await;
}

/// What a proxy has when it writes no `fail_duration`: three connections in a row that cannot be
/// made mark its server, the requests after them are refused at once (503, where a connection
/// that fails answers 502), and the server is back with the answer to the one request in a
/// quarter of a second that is sent to try it.
#[tokio::test]
async fn a_server_that_is_gone_is_refused_for_at_once_and_found_again_by_a_trial() {
    let (socket, dead) = nobody_listens();
    let (running, port) = start(&format!(":0 {{\n\treverse_proxy {dead}\n}}\n")).await;
    assert_eq!(get(port, "/", &[]).await.status, 502, "a connection refused");
    until(port, 503, "three connections refused in a row").await;
    // The application is back at its address.
    let back = upstream_on(socket.listen(16).unwrap());
    until(port, back.addr.port(), "a request sent to try the server is answered").await;
    for _ in 0..5 {
        assert_eq!(get(port, "/", &[]).await.port(), back.addr.port());
    }
    running.shutdown(Duration::from_secs(1)).await;

    // `fail_duration 0`: none of it. Every request is a connection attempt, as in Caddy.
    let (_socket, dead) = nobody_listens();
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {{\n\t\tfail_duration 0\n\t}}\n}}\n"
    ))
    .await;
    for _ in 0..8 {
        assert_eq!(get(port, "/", &[]).await.status, 502);
    }
    running.shutdown(Duration::from_secs(1)).await;
}

/// A marked server is tried by one request at a time: the others are refused while that one
/// waits for its answer, and are sent again once it has it.
#[tokio::test]
async fn a_marked_server_is_tried_by_one_request_at_a_time() {
    let (socket, dead) = nobody_listens();
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {{\n\t\tfail_duration 1s\n\t}}\n}}\n"
    ))
    .await;
    assert_eq!(get(port, "/", &[]).await.status, 502);
    assert_eq!(get(port, "/", &[]).await.status, 503, "marked by the one failure");
    // Up again, and passed by for what is left of `fail_duration`. The first request after it
    // is the trial: it reaches the upstream, which holds its answer.
    let back = upstream_on(socket.listen(16).unwrap());
    let started = Instant::now();
    let trial = loop {
        let asked = tokio::spawn(get(port, "/hold", &[]));
        while back.holding.load(Ordering::SeqCst) == 0 && !asked.is_finished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if back.holding.load(Ordering::SeqCst) > 0 {
            break asked;
        }
        assert_eq!(asked.await.unwrap().status, 503, "refused until fail_duration is over");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "no request was sent to try it"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    for _ in 0..3 {
        assert_eq!(get(port, "/", &[]).await.status, 503, "one at a time");
    }
    assert_eq!(back.holding.load(Ordering::SeqCst), 1);
    back.release.send_replace(true);
    let answered = trial.await.unwrap();
    assert_eq!((answered.status, answered.port()), (200, back.addr.port()));
    assert_eq!(
        get(port, "/", &[]).await.port(),
        back.addr.port(),
        "the trial's answer took the mark off"
    );
    running.shutdown(Duration::from_secs(1)).await;
}

/// With `lb_try_duration` a request waits for a server it may be sent to as long as that says,
/// a marked one too: an application that restarts is waited for, as it is in Caddy.
#[tokio::test]
async fn a_request_waits_for_a_marked_server_while_lb_try_duration_allows() {
    let (socket, dead) = nobody_listens();
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {{\n\t\tlb_try_duration 20s\n\t\tlb_try_interval 20ms\n\t}}\n}}\n"
    ))
    .await;
    // Sent while nothing listens. Their first attempts mark the server; from then on each looks
    // every 20 ms, and one of them at a time is sent to try it.
    let waiting: Vec<_> = (0..4).map(|_| tokio::spawn(get(port, "/", &[]))).collect();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        waiting.iter().all(|asked| !asked.is_finished()),
        "waiting for the upstream"
    );
    let back = upstream_on(socket.listen(16).unwrap());
    for asked in waiting {
        let answer = tokio::time::timeout(Duration::from_secs(10), asked)
            .await
            .expect("answered once the upstream is back")
            .unwrap();
        assert_eq!((answer.status, answer.port()), (200, back.addr.port()));
    }
    running.shutdown(Duration::from_secs(1)).await;

    // Without it nothing waits: marked is refused at once.
    let (_socket, dead) = nobody_listens();
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {{\n\t\tfail_duration 30s\n\t}}\n}}\n"
    ))
    .await;
    assert_eq!(get(port, "/", &[]).await.status, 502);
    let asked = Instant::now();
    assert_eq!(get(port, "/", &[]).await.status, 503);
    assert!(asked.elapsed() < Duration::from_secs(5), "not waited for");
    running.shutdown(Duration::from_secs(1)).await;
}

/// Without passive settings only a connection that cannot be made counts against a server. An
/// answer that does not come in time does not: a client can bring that about (its own request
/// sent slowly), and would take the server from everybody. `fail_duration` counts it, as before.
#[tokio::test]
async fn a_late_answer_marks_a_server_only_when_fail_duration_is_written() {
    let slow = upstream().await;
    let late = "\t\ttransport http {\n\t\t\tresponse_header_timeout 100ms\n\t\t}\n";
    let (running, port) = start(&format!(":0 {{\n\treverse_proxy {} {{\n{late}\t}}\n}}\n", slow.addr)).await;
    for _ in 0..4 {
        assert_eq!(get(port, "/hold", &[]).await.status, 504);
    }
    assert_eq!(
        get(port, "/", &[]).await.port(),
        slow.addr.port(),
        "nothing held against it"
    );
    running.shutdown(Duration::from_secs(1)).await;

    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {{\n\t\tfail_duration 30s\n{late}\t}}\n}}\n",
        slow.addr
    ))
    .await;
    assert_eq!(get(port, "/hold", &[]).await.status, 504);
    assert_eq!(get(port, "/", &[]).await.status, 503, "marked by the one late answer");
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn an_unhealthy_status_marks_a_server_down() {
    let (a, b) = (upstream().await, upstream().await);
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {} {{\n\t\tlb_policy first\n\t\tfail_duration 30s\n\t\tunhealthy_status 5xx\n\t}}\n}}\n",
        a.addr, b.addr
    ))
    .await;
    let failed = get(port, "/fail", &[]).await;
    assert_eq!(
        (failed.status, failed.port()),
        (500, a.addr.port()),
        "passed on as it is"
    );
    assert_eq!(get(port, "/", &[]).await.port(), b.addr.port(), "the first is down");
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn least_conn_goes_where_fewer_requests_are_under_way() {
    let (a, b) = (upstream().await, upstream().await);
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {} {{\n\t\tlb_policy least_conn\n\t}}\n}}\n",
        a.addr, b.addr
    ))
    .await;
    let holding = tokio::spawn(get(port, "/hold", &[]));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let busy = if a.release.is_closed() {
        unreachable!()
    } else {
        a.addr.port()
    };
    // Which one holds is random; the next four all go to the other.
    let first = get(port, "/", &[]).await.port();
    for _ in 0..3 {
        assert_eq!(get(port, "/", &[]).await.port(), first);
    }
    let _ = busy;
    a.release.send_replace(true);
    b.release.send_replace(true);
    let held = holding.await.unwrap();
    assert_eq!(held.status, 200);
    assert_ne!(held.port(), first, "the held request was at the other server");
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_cookie_keeps_a_client_on_its_server() {
    let (a, b) = (upstream().await, upstream().await);
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {} {{\n\t\tlb_policy cookie sticky s3cret\n\t}}\n}}\n",
        a.addr, b.addr
    ))
    .await;
    let first = get(port, "/", &[]).await;
    let cookie = first
        .header("set-cookie")
        .expect("Set-Cookie on the response that chose");
    assert!(
        cookie.starts_with("sticky=") && cookie.ends_with("; Path=/; HttpOnly"),
        "{cookie}"
    );
    let pair = cookie.split(';').next().unwrap();
    for _ in 0..5 {
        let again = get(port, "/", &[("Cookie", pair)]).await;
        assert_eq!(again.port(), first.port());
        assert!(again.header("set-cookie").is_none(), "known: not set again");
    }
    running.shutdown(Duration::from_secs(1)).await;
}

/// `fallback`: what chooses for a request without the key of `cookie`, `header` or `query`.
#[tokio::test]
async fn a_request_without_the_key_is_chosen_for_by_the_fallback() {
    let (a, b) = (upstream().await, upstream().await);
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {} {{\n\t\tlb_policy cookie sticky s3cret {{\n\t\t\tfallback first\n\t\t}}\n\t}}\n}}\n",
        a.addr, b.addr
    ))
    .await;
    // No cookie: `first` every time (at random it would not be), and the cookie is set.
    let mut cookie = String::new();
    for _ in 0..12 {
        let answer = get(port, "/", &[]).await;
        assert_eq!(answer.port(), a.addr.port());
        cookie = answer.header("set-cookie").expect("Set-Cookie").to_string();
    }
    let pair = cookie.split(';').next().unwrap();
    assert_eq!(get(port, "/", &[("Cookie", pair)]).await.port(), a.addr.port());
    running.shutdown(Duration::from_secs(1)).await;

    // Read only where it means something: with a keyed policy, and not a keyed one itself.
    let loads = |options: &str| {
        let text = format!(":0 {{\n\treverse_proxy 127.0.0.1:1 127.0.0.1:2 {{\n{options}\n\t}}\n}}\n");
        let file = webfast_core::caddyfile::parse_str(&text, Path::new("Caddyfile")).unwrap();
        webfast_core::load_parsed(&file, 1 << 27)
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    assert!(loads("\t\tlb_policy header X-User {\n\t\t\tfallback least_conn\n\t\t}").is_ok());
    assert!(loads("\t\tlb_policy query user {\n\t\t\tfallback weighted_round_robin 3 1\n\t\t}").is_ok());
    let not_keyed = loads("\t\tlb_policy first {\n\t\t\tfallback random\n\t\t}").unwrap_err();
    assert!(
        not_keyed.contains("only query, header and cookie take a block"),
        "{not_keyed}"
    );
    let nested = loads("\t\tlb_policy header X-User {\n\t\t\tfallback cookie\n\t\t}").unwrap_err();
    assert!(nested.contains("needs no key"), "{nested}");
    let unknown = loads("\t\tlb_policy cookie {\n\t\t\tmax_age 1h\n\t\t}").unwrap_err();
    assert!(unknown.contains("fallback <policy>"), "{unknown}");
}

/// A nameserver of the test's own, answering every A query with `ip` while `known` is set, and
/// SERVFAIL otherwise (a container that is not up yet).
fn nameserver(ip: [u8; 4], known: Arc<AtomicBool>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let question = &buf[12..n];
            let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
            let answers = qtype == 1 && known.load(Ordering::SeqCst);
            let flags: u16 = if known.load(Ordering::SeqCst) { 0x8180 } else { 0x8182 };
            let mut msg = Vec::new();
            msg.extend_from_slice(&buf[..2]);
            msg.extend_from_slice(&flags.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&u16::from(answers).to_be_bytes());
            msg.extend_from_slice(&[0; 4]);
            msg.extend_from_slice(question);
            if answers {
                msg.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                msg.extend_from_slice(&ip);
            }
            let _ = socket.send_to(&msg, from);
        }
    });
    addr
}

#[tokio::test]
async fn a_name_is_resolved_through_the_resolvers_before_the_start() {
    let live = upstream().await;
    let ns = nameserver([127, 0, 0, 1], Arc::new(AtomicBool::new(true)));
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy app.test:{} {{\n\t\ttransport http {{\n\t\t\tresolvers {ns}\n\t\t}}\n\t}}\n}}\n",
        live.addr.port()
    ))
    .await;
    assert_eq!(get(port, "/", &[]).await.port(), live.addr.port());
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_reverse_proxy_in_handle_errors_has_its_name_resolved() {
    // It is one of the configuration's, as those of the routes are.
    let live = upstream().await;
    let ns = nameserver([127, 0, 0, 1], Arc::new(AtomicBool::new(true)));
    let (running, port) = start(&format!(
        ":0 {{\n\terror /gone 410\n\thandle_errors {{\n\t\treverse_proxy app.test:{} {{\n\t\t\ttransport http {{\n\t\t\t\tresolvers {ns}\n\t\t\t}}\n\t\t}}\n\t}}\n}}\n",
        live.addr.port()
    ))
    .await;
    let answer = get(port, "/gone", &[]).await;
    assert_eq!(answer.port(), live.addr.port(), "{}", answer.status);
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_name_that_does_not_resolve_yet_gets_502_until_it_does() {
    let live = upstream().await;
    let known = Arc::new(AtomicBool::new(false));
    let ns = nameserver([127, 0, 0, 1], known.clone());
    // The start goes on without the name (a Compose stack where the container is not up yet).
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy /api/* app.test:{} {{\n\t\ttransport http {{\n\t\t\tresolvers {ns}\n\t\t}}\n\t}}\n\trespond /site \"site\"\n}}\n",
        live.addr.port()
    ))
    .await;
    let first = get(port, "/api/x", &[]).await;
    assert_eq!(first.status, 502, "body: {}", first.body);
    assert_eq!(
        get(port, "/site", &[]).await.body,
        "site",
        "the rest of the site serves"
    );
    // The name appears: the DNS thread finds it on one of its tries (1 s, then 2, then 4…).
    known.store(true, Ordering::SeqCst);
    let started = Instant::now();
    loop {
        let answer = get(port, "/api/x", &[]).await;
        if answer.status == 200 {
            assert_eq!(answer.port(), live.addr.port());
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "still 502 after the name resolves"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_retried_request_goes_with_all_its_headers() {
    // An upstream that answers with the head it was sent.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                while let Some(head) = read_head(&mut stream).await {
                    let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{head}", head.len());
                    if stream.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let (_dead, dead) = nobody_listens();
    // The headers are handed to the first attempt; the retry makes them again.
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {dead} {echo} {{\n\t\tlb_policy first\n\t\tlb_retries 1\n\t\tlb_try_interval 1ms\n\t\theader_up X-Up \"{{method}} {{uri}}\"\n\t}}\n}}\n"
    ))
    .await;
    let answer = get(port, "/a?b=c", &[("X-Client", "kept")]).await;
    assert_eq!(answer.status, 200);
    let sent = answer.body.to_ascii_lowercase();
    for field in [
        "x-client: kept",
        "x-up: get /a?b=c",
        "x-forwarded-for: 127.0.0.1",
        "x-forwarded-proto: http",
        "x-forwarded-host: test",
        "host: test",
    ] {
        assert!(
            sent.lines().any(|line| line == field),
            "{field} missing in:\n{}",
            answer.body
        );
    }
    running.shutdown(Duration::from_secs(1)).await;
}

// Active health checks (src/health.rs).

/// An upstream whose answer to `/healthz…` the test sets, and which keeps the heads of those
/// requests; anything else gets its port, as `upstream`.
struct Checked {
    addr: SocketAddr,
    health: Arc<std::sync::Mutex<(u16, &'static str)>>,
    asked: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Checked {
    fn answers(&self, status: u16, body: &'static str) {
        *self.health.lock().unwrap() = (status, body);
    }
}

async fn checked() -> Checked {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let health = Arc::new(std::sync::Mutex::new((200u16, "ok")));
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (answer, heads) = (health.clone(), asked.clone());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (answer, heads) = (answer.clone(), heads.clone());
            tokio::spawn(async move {
                loop {
                    let Some(head) = read_head(&mut stream).await else {
                        return;
                    };
                    let (status, body) = if head.split(' ').nth(1).is_some_and(|p| p.starts_with("/healthz")) {
                        heads.lock().unwrap().push(head.clone());
                        let (status, body) = *answer.lock().unwrap();
                        (status, body.to_string())
                    } else {
                        (200, format!("port:{}", addr.port()))
                    };
                    let body = if head.starts_with("HEAD ") { String::new() } else { body };
                    let answer = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if stream.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Checked { addr, health, asked }
}

/// Asks until the answer is `wanted` (a status over 400, or a port), for three seconds.
async fn until(port: u16, wanted: u16, why: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let answer = get(port, "/", &[]).await;
        let got = if answer.status == 200 {
            answer.port()
        } else {
            answer.status
        };
        if got == wanted {
            return;
        }
        assert!(Instant::now() < deadline, "{why}: still {got}, not {wanted}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_server_that_fails_its_checks_is_passed_by_until_it_passes_them() {
    let (a, b) = (checked().await, checked().await);
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {} {{\n\t\tlb_policy first\n\t\thealth_uri /healthz\n\t\thealth_interval 50ms\n\t\thealth_fails 2\n\t\thealth_passes 2\n\t}}\n}}\n",
        a.addr, b.addr
    ))
    .await;
    assert_eq!(
        get(port, "/", &[]).await.port(),
        a.addr.port(),
        "up until a check says otherwise"
    );
    a.answers(503, "down");
    until(port, b.addr.port(), "two failed checks take the first out").await;
    // Its own requests would be answered: the checks alone keep it out, and bring it back.
    a.answers(200, "ok");
    until(port, a.addr.port(), "two checks passed bring it back").await;
    b.answers(500, "down");
    a.answers(500, "down");
    until(port, 503, "every server out").await;
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_check_is_the_request_the_configuration_describes() {
    let a = checked().await;
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {{\n\t\thealth_uri /healthz?deep=1\n\t\thealth_interval 50ms\n\t\thealth_method post\n\t\thealth_request_body ping\n\t\thealth_headers {{\n\t\t\tX-Probe yes\n\t\t\tHost app.internal\n\t\t}}\n\t\thealth_status 204 2xx\n\t\thealth_body ^ok$\n\t}}\n}}\n",
        a.addr
    ))
    .await;
    // One literal address, and still a server that can be down.
    a.answers(200, "not ok");
    until(port, 503, "a body that does not match").await;
    a.answers(200, "ok");
    until(port, a.addr.port(), "a body that matches").await;
    a.answers(301, "ok");
    until(port, 503, "a status health_status does not name").await;
    let head = a.asked.lock().unwrap().last().unwrap().to_ascii_lowercase();
    assert!(head.starts_with("post /healthz?deep=1 http/1.1"), "{head}");
    for line in [
        "x-probe: yes",
        "host: app.internal",
        "user-agent: webfast-healthcheck",
        "content-length: 4",
    ] {
        assert!(head.lines().any(|l| l == line), "{line} in {head}");
    }
    running.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn health_port_asks_another_port_of_the_same_address() {
    let (a, health) = (checked().await, checked().await);
    let (running, port) = start(&format!(
        ":0 {{\n\treverse_proxy {} {{\n\t\thealth_port {}\n\t\thealth_uri /healthz\n\t\thealth_interval 50ms\n\t\thealth_timeout 1s\n\t}}\n}}\n",
        a.addr,
        health.addr.port()
    ))
    .await;
    until(port, a.addr.port(), "the port of the checks answers").await;
    health.answers(503, "down");
    until(port, 503, "the port of the checks says down").await;
    assert!(
        a.asked.lock().unwrap().is_empty(),
        "the upstream's own port is not asked"
    );
    let head = health.asked.lock().unwrap()[0].to_ascii_lowercase();
    assert!(
        head.lines().any(|l| l == format!("host: {}", a.addr)),
        "the Host is the upstream as written: {head}"
    );
    // Without a status named, anything under 400 passes; a server that does not answer fails.
    health.answers(302, "");
    until(port, a.addr.port(), "a redirect passes").await;
    running.shutdown(Duration::from_secs(1)).await;
}
