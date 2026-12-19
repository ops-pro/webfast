//! Access logs (`log` in a site block): one line per request when its response body is finished,
//! JSON in Caddy's shape (`logger: http.log.access`, `msg: handled request`) or a console line.
//! Request headers are not logged (they carry cookies and other personal data).
//!
//! Lines are written in batches: the request formats its line (no JSON library, one string) and
//! hands it to the output's writer thread, which wakes every `WEB_LOG_FLUSH_MS` (10 ms), takes
//! what has queued up and writes it with one call. A request never waits for the terminal or the log collector; if the
//! queue is full (the output is stuck), lines are dropped and counted rather than slowing requests.

use bytes::Bytes;
use http::{HeaderValue, Method, Uri};
use http_body::Frame;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    Stdout,
    Stderr,
    Discard,
    /// Appended to; opened again when the path no longer names the file that is open (logrotate
    /// moved or removed it), so rotation needs no signal.
    File(&'static Path),
}

impl Output {
    /// `stdout`, `stderr`, `discard`, or a file path (relative ones under `base`).
    pub fn parse(text: &str, base: &Path) -> Output {
        match text {
            "stdout" => Output::Stdout,
            "stderr" => Output::Stderr,
            "discard" => Output::Discard,
            path => Output::File(Box::leak(base.join(path).into_boxed_path())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Console,
}

/// Two small enums: copied into each request that logs, so that no count on the site is touched.
#[derive(Debug, Clone, Copy)]
pub struct AccessLog {
    pub output: Output,
    pub format: Format,
    /// The site log's `privacy { … }` over the global `log_policy` (src/privacy.rs).
    pub privacy: crate::privacy::Overrides,
}

/// What is known about a request when it arrives (cheap copies: no strings are built until the
/// line is written).
#[derive(Clone)]
pub struct RequestInfo {
    /// The request's id (src/reqid.rs).
    pub id: Option<crate::reqid::RequestId>,
    pub remote: SocketAddr,
    pub client_ip: IpAddr,
    pub proto: &'static str,
    pub method: Method,
    pub host: Option<HeaderValue>,
    pub uri: Uri,
    pub started: Instant,
}

/// How many lines may wait for a writer thread.
const QUEUE_LINES: usize = 65_536;

/// How many bytes of lines may: a line is some 400 bytes, and one with a URI of 16 KiB is 16 KiB
/// — as many lines of those behind an output that is stuck were a gigabyte.
const QUEUE_BYTES: usize = 64 << 20;

/// How often the writer threads wake up: `WEB_LOG_FLUSH_MS` (1–10 000), 10 ms by default (larger
/// batches showed in the p99 latency).
fn batch_interval() -> Duration {
    let ms = std::env::var("WEB_LOG_FLUSH_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|ms| (1..=10_000).contains(ms))
        .unwrap_or(10);
    Duration::from_millis(ms)
}

enum Message {
    Line(String),
    Flush(SyncSender<()>),
}

/// The queue of one output's writer thread.
pub(crate) struct Writer {
    queue: SyncSender<Message>,
    /// The bytes of the lines in the queue.
    waiting: std::sync::Arc<AtomicUsize>,
    dropped: AtomicU64,
}

impl Writer {
    /// Queues `line` (newline included); dropped and counted when the queue is full, in lines
    /// or in bytes (the output is stuck), so that no request waits on it.
    pub(crate) fn write(&self, line: String) {
        let size = line.len();
        if self.waiting.fetch_add(size, Ordering::Relaxed) + size > QUEUE_BYTES {
            self.waiting.fetch_sub(size, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match self.queue.try_send(Message::Line(line)) {
            Ok(()) => {}
            Err(refused) => {
                self.waiting.fetch_sub(size, Ordering::Relaxed);
                if matches!(refused, TrySendError::Full(_)) {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

static STDOUT: OnceLock<Writer> = OnceLock::new();
static STDERR: OnceLock<Writer> = OnceLock::new();
/// One writer per log file.
static FILES: Mutex<Vec<(&'static Path, &'static Writer)>> = Mutex::new(Vec::new());
/// Writer threads started so far (flushed on shutdown).
static STARTED: Mutex<Vec<Output>> = Mutex::new(Vec::new());

/// The writer of an output, started on first use; `None` for `discard`. A file's is found in a
/// list under a lock: resolved once, where the output is configured (src/eventlog.rs), not per
/// line.
pub(crate) fn writer(output: Output) -> Option<&'static Writer> {
    let cell = match output {
        Output::Stdout => &STDOUT,
        Output::Stderr => &STDERR,
        Output::Discard => return None,
        Output::File(path) => {
            let mut files = FILES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, writer)) = files.iter().find(|(p, _)| *p == path) {
                return Some(writer);
            }
            let writer: &'static Writer = Box::leak(Box::new(start_writer(output)));
            files.push((path, writer));
            return Some(writer);
        }
    };
    Some(cell.get_or_init(|| start_writer(output)))
}

fn start_writer(output: Output) -> Writer {
    let (queue, receiver) = sync_channel(QUEUE_LINES);
    let waiting = std::sync::Arc::new(AtomicUsize::new(0));
    let taken = waiting.clone();
    std::thread::Builder::new()
        .name("log-writer".into())
        .spawn(move || write_batches(output, receiver, &taken))
        .expect("a log writer thread");
    if let Ok(mut started) = STARTED.lock() {
        started.push(output);
    }
    Writer {
        queue,
        waiting,
        dropped: AtomicU64::new(0),
    }
}

/// Queues `line` (newline included) for `output`; dropped and counted when its queue is full.
pub fn write_line(output: Output, line: String) {
    if let Some(writer) = writer(output) {
        writer.write(line);
    }
}

/// A log file, open for appending, and which file it is (device and inode).
type OpenFile = Option<(std::fs::File, Option<(u64, u64)>)>;

#[cfg(unix)]
fn file_id(metadata: Option<std::fs::Metadata>) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    metadata.map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn file_id(_: Option<std::fs::Metadata>) -> Option<(u64, u64)> {
    None
}

/// Appends `bytes` to the file at `path`, opening it again first when it is no longer the one
/// open (rotated away or removed), or when there is nothing to compare with.
fn append(path: &Path, open: &mut OpenFile, bytes: &[u8]) -> std::io::Result<()> {
    let current = file_id(std::fs::metadata(path).ok());
    let stale = match open {
        Some((_, Some(id))) => current != Some(*id),
        _ => true,
    };
    if stale {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        let id = file_id(file.metadata().ok());
        *open = Some((file, id));
    }
    let (file, _) = open.as_mut().expect("opened above");
    file.write_all(bytes)
}

fn write_batches(output: Output, receiver: Receiver<Message>, waiting: &AtomicUsize) {
    let mut batch: Vec<u8> = Vec::with_capacity(64 * 1024);
    let interval = batch_interval();
    let mut file: OpenFile = None;
    let mut failing = false;
    loop {
        // Sleeping rather than blocking in recv: senders then never have to wake this thread.
        std::thread::sleep(interval);
        let mut acks = Vec::new();
        let mut closed = false;
        loop {
            match receiver.try_recv() {
                Ok(Message::Line(line)) => {
                    waiting.fetch_sub(line.len(), Ordering::Relaxed);
                    batch.extend_from_slice(line.as_bytes());
                }
                Ok(Message::Flush(ack)) => acks.push(ack),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    closed = true;
                    break;
                }
            }
        }
        if !batch.is_empty() {
            let written = match output {
                Output::Stdout => std::io::stdout().lock().write_all(&batch),
                Output::Stderr => std::io::stderr().lock().write_all(&batch),
                Output::Discard => Ok(()),
                Output::File(path) => append(path, &mut file, &batch),
            };
            // Said once when writing starts failing, and once when it works again.
            match (written, failing) {
                (Err(e), false) => {
                    tracing::warn!(?output, error = %e, "cannot write the log; its lines are lost until it can");
                    failing = true;
                    file = None;
                }
                (Ok(()), true) => {
                    tracing::info!(?output, "the log is written again");
                    failing = false;
                }
                _ => {}
            }
            batch.clear();
            if batch.capacity() > 1 << 20 {
                batch.shrink_to(64 * 1024);
            }
        }
        for ack in acks {
            let _ = ack.send(());
        }
        if closed {
            return;
        }
    }
}

/// Writes out every queued line (at shutdown); waits at most `timeout`.
pub fn flush_all(timeout: Duration) {
    let outputs = STARTED.lock().map(|s| s.clone()).unwrap_or_default();
    for output in outputs {
        let Some(writer) = writer(output) else { continue };
        let (ack, done) = sync_channel(1);
        if writer.queue.send(Message::Flush(ack)).is_ok() {
            let _ = done.recv_timeout(timeout);
        }
        let dropped = writer.dropped.load(Ordering::Relaxed);
        if dropped > 0 {
            tracing::warn!(
                ?output,
                dropped,
                "access log lines dropped: the output could not keep up"
            );
        }
    }
}

impl AccessLog {
    fn write(&self, info: &RequestInfo, status: u16, size: u64) {
        if self.output == Output::Discard {
            return;
        }
        write_line(self.output, self.line(info, status, size, None));
    }

    /// The log line, newline included. With `tunnel` it is the line of a tunnel's close
    /// (`TunnelLog`): who closed it and the bytes read from the client, `size` being those sent
    /// to it and the duration the tunnel's whole life.
    fn line(&self, info: &RequestInfo, status: u16, size: u64, tunnel: Option<(&str, u64)>) -> String {
        let duration = info.started.elapsed();
        let host = info.host.as_ref().and_then(|h| h.to_str().ok()).unwrap_or("");
        // The policy in place (src/privacy.rs): the secret parameters' values hidden (the JWT
        // check's, as loaded now, among them), the path's classed segments, the addresses.
        let policy = crate::privacy::policy();
        let privacy = self.privacy.over(policy.privacy);
        let uri = policy.uri(info.uri.path_and_query().map_or("/", |pq| pq.as_str()), &privacy);
        let uri = uri.as_ref();
        // The fixed part of a JSON line is about 300 bytes, the id 40 more; host and URI on top (escaping may
        // still grow it, which is rare).
        let mut line = String::with_capacity(360 + host.len() + uri.len());
        match self.format {
            Format::Json => {
                line.push_str(r#"{"level":"info","ts":"#);
                write_timestamp(&mut line);
                line.push_str(r#","logger":"http.log.access","msg":""#);
                line.push_str(if tunnel.is_some() {
                    "closed tunnel"
                } else {
                    "handled request"
                });
                line.push_str(r#"","request":{"#);
                if let Some(id) = &info.id {
                    write_id(&mut line, id);
                }
                // An address dropped by the privacy leaves its key out.
                let mark = line.len();
                line.push_str(r#""remote_ip":""#);
                if crate::privacy::write_ip(&mut line, info.remote.ip(), &privacy) {
                    line.push_str(r#"","#);
                } else {
                    line.truncate(mark);
                }
                line.push_str(r#""remote_port":""#);
                let _ = write!(line, "{}", info.remote.port());
                let mark = line.len();
                line.push_str(r#"","client_ip":""#);
                if !crate::privacy::write_ip(&mut line, info.client_ip, &privacy) {
                    line.truncate(mark);
                }
                line.push_str(r#"","proto":""#);
                line.push_str(info.proto);
                line.push_str(r#"","method":""#);
                json_escape(&mut line, info.method.as_str());
                line.push_str(r#"","host":""#);
                json_escape(&mut line, host);
                line.push_str(r#"","uri":""#);
                json_escape(&mut line, uri);
                line.push_str(r#""},"duration":"#);
                write_seconds(&mut line, duration.as_secs(), duration.subsec_nanos(), 9);
                if let Some((closed_by, bytes_read)) = tunnel {
                    let _ = write!(line, r#","bytes_read":{bytes_read},"closed_by":"{closed_by}""#);
                }
                let _ = writeln!(line, r#","size":{size},"status":{status}}}"#);
            }
            Format::Console => {
                if !crate::privacy::write_ip(&mut line, info.client_ip, &privacy) {
                    line.push('-');
                }
                let _ = write!(line, " {} {} {host} {uri} {status} {size} ", info.proto, info.method);
                // Milliseconds to three places, rounded, from the microseconds.
                let micros = (duration.as_nanos() + 500) / 1000;
                let _ = write!(line, "{}.{:03}ms", micros / 1000, micros % 1000);
                if let Some((closed_by, bytes_read)) = tunnel {
                    let _ = write!(line, " tunnel closed_by={closed_by} bytes_read={bytes_read}");
                }
                line.push('\n');
            }
        }
        line
    }
}

/// The access log of a request that may become a tunnel (src/server.rs puts it in the request's
/// extensions when the site logs): the line of the handshake is written as any request's, when
/// its answer is sent, and the tunnel writes a second one when it closes (src/proxy.rs) — the
/// same request, with the tunnel's whole life as its duration, the bytes it carried each way and
/// who closed it.
#[derive(Clone)]
pub struct TunnelLog {
    log: AccessLog,
    info: RequestInfo,
}

impl TunnelLog {
    pub fn new(log: AccessLog, info: RequestInfo) -> TunnelLog {
        TunnelLog { log, info }
    }

    /// The tunnel closed. `status`: what the handshake was answered with; `closed_by`: who ended
    /// it (src/tunnel.rs `End`); `from_client` and `to_client`: the bytes it carried.
    pub fn closed(&self, status: u16, closed_by: &str, from_client: u64, to_client: u64) {
        if self.log.output == Output::Discard {
            return;
        }
        let line = self
            .log
            .line(&self.info, status, to_client, Some((closed_by, from_client)));
        write_line(self.log.output, line);
    }
}

/// `"id":"…",` and, from a trusted `traceparent`, `"trace_id":"…",` (src/reqid.rs).
pub(crate) fn write_id(line: &mut String, id: &crate::reqid::RequestId) {
    line.push_str(r#""id":""#);
    let start = line.len();
    id.write(line);
    // A given id is visible ASCII: only `"` and `\` need escaping, and rarely.
    if id.is_given() && line[start..].contains(['"', '\\']) {
        let given = line.split_off(start);
        json_escape(line, &given);
    }
    line.push_str(r#"","#);
    let mark = line.len();
    line.push_str(r#""trace_id":""#);
    if id.write_trace(line) {
        line.push_str(r#"","#);
    } else {
        line.truncate(mark);
    }
}

/// The time now as Caddy's `ts`: Unix seconds with the fraction to the microsecond.
pub(crate) fn write_timestamp(out: &mut String) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    write_seconds(out, now.as_secs(), now.subsec_nanos(), 6);
}

/// `secs.fraction`, the fraction to `digits` places (at most 9) with the trailing zeros dropped
/// but one: the JSON number a float would give, written from the integers (formatting an `f64`
/// in its shortest form costs more than the rest of the line).
pub(crate) fn write_seconds(out: &mut String, secs: u64, nanos: u32, digits: usize) {
    let digits = digits.clamp(1, 9);
    let mut frac = nanos / 10u32.pow(9 - digits as u32);
    let mut text = [b'0'; 9];
    for slot in text[..digits].iter_mut().rev() {
        *slot = b'0' + (frac % 10) as u8;
        frac /= 10;
    }
    let mut kept = digits;
    while kept > 1 && text[kept - 1] == b'0' {
        kept -= 1;
    }
    let _ = write!(out, "{secs}.");
    out.push_str(std::str::from_utf8(&text[..kept]).expect("digits"));
}

/// JSON string contents: quotes, backslashes and control characters escaped (the access log's and
/// the modules' own JSON lines).
pub fn json_escape(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// A request's log line in waiting: counts the bytes of the response body's frames as they are
/// shown to it, and writes the line when told the body ended, or when dropped. Carried by the
/// response body's own wrapper (src/guard.rs `Tracked`), not a body of its own.
pub struct Logged {
    log: AccessLog,
    info: Option<RequestInfo>,
    status: u16,
    size: u64,
}

impl Logged {
    pub fn new(log: AccessLog, info: RequestInfo, status: u16) -> Logged {
        Logged {
            log,
            info: Some(info),
            status,
            size: 0,
        }
    }

    /// A frame of the response body went out.
    pub fn count(&mut self, frame: &Frame<Bytes>) {
        if let Some(data) = frame.data_ref() {
            self.size += data.len() as u64;
        }
    }

    /// The body ended: the line is written (once).
    pub fn finish(&mut self) {
        if let Some(info) = self.info.take() {
            self.log.write(&info, self.status, self.size);
        }
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_queue_is_bounded_in_bytes_as_in_lines() {
        // No thread takes from it: the output is stuck.
        let (queue, _receiver) = sync_channel(QUEUE_LINES);
        let writer = Writer {
            queue,
            waiting: std::sync::Arc::new(AtomicUsize::new(0)),
            dropped: AtomicU64::new(0),
        };
        let line = "x".repeat(1 << 20);
        for _ in 0..100 {
            writer.write(line.clone());
        }
        assert_eq!(writer.waiting.load(Ordering::Relaxed), QUEUE_BYTES);
        assert_eq!(writer.dropped.load(Ordering::Relaxed), 100 - 64);
        // A short line has no room either, and is counted.
        writer.write("y\n".to_string());
        assert_eq!(writer.dropped.load(Ordering::Relaxed), 100 - 64 + 1);
    }

    /// The values of the parameters a token may come in (the JWT check's) are hidden in both
    /// formats, by the name as the server reads it, every time the parameter is given; the rest of
    /// the URI is as sent.
    #[test]
    fn token_parameters_are_hidden() {
        crate::privacy::set_token_params(&["wf_test_token".to_string()]);
        let info = RequestInfo {
            id: None,
            remote: "10.0.0.2:4000".parse().unwrap(),
            client_ip: "203.0.113.9".parse().unwrap(),
            proto: "HTTP/1.1",
            method: Method::GET,
            host: Some(HeaderValue::from_static("example.com")),
            uri: Uri::from_static("/api/x?a=1&wf_test_token=eyJ.secret.one&wf%5Ftest%5Ftoken=eyJ.secret.two&b=2"),
            started: Instant::now(),
        };
        for format in [Format::Json, Format::Console] {
            let line = AccessLog {
                output: Output::Discard,
                format,
                privacy: Default::default(),
            }
            .line(&info, 200, 0, None);
            assert!(!line.contains("secret"), "{line}");
            assert!(
                line.contains("/api/x?a=1&wf_test_token=REDACTED&wf%5Ftest%5Ftoken=REDACTED&b=2"),
                "{line}"
            );
        }
        crate::privacy::set_token_params(&[]);
        let line = AccessLog {
            output: Output::Discard,
            format: Format::Console,
            privacy: Default::default(),
        }
        .line(&info, 200, 0, None);
        assert!(line.contains("eyJ.secret.one"), "no JWT check: the URI as sent");
    }

    /// An output's privacy: the addresses hashed, truncated or left out, in both formats.
    #[test]
    fn the_privacy_of_an_output() {
        use crate::privacy::{Action, Overrides};
        let info = RequestInfo {
            id: None,
            remote: "10.0.0.2:4000".parse().unwrap(),
            client_ip: "203.0.113.9".parse().unwrap(),
            proto: "HTTP/1.1",
            method: Method::GET,
            host: Some(HeaderValue::from_static("example.com")),
            uri: Uri::from_static("/x?q=1"),
            started: Instant::now(),
        };
        let line = |personal, format| {
            AccessLog {
                output: Output::Discard,
                format,
                privacy: Overrides {
                    personal: Some(personal),
                    ..Overrides::default()
                },
            }
            .line(&info, 200, 0, None)
        };
        let json =
            |personal| -> serde_json::Value { serde_json::from_str(line(personal, Format::Json).trim_end()).unwrap() };
        let truncated = json(Action::Truncate);
        assert_eq!(truncated["request"]["client_ip"], "203.0.113.0");
        assert_eq!(truncated["request"]["remote_ip"], "10.0.0.0");
        let hashed = json(Action::Hash);
        assert!(
            hashed["request"]["client_ip"].as_str().unwrap().starts_with("h:"),
            "{hashed}"
        );
        let dropped = json(Action::Drop);
        assert!(dropped["request"].get("client_ip").is_none(), "{dropped}");
        assert!(dropped["request"].get("remote_ip").is_none(), "{dropped}");
        assert_eq!(dropped["request"]["remote_port"], "4000");
        assert_eq!(dropped["request"]["uri"], "/x?q=1");
        assert!(line(Action::Drop, Format::Console).starts_with("- HTTP/1.1 GET example.com /x?q=1 200 0 "));
        assert!(line(Action::Redact, Format::Console).starts_with("REDACTED HTTP/1.1 GET "));
    }

    /// The request's id first in `request`, a trusted one escaped; the console line as it was.
    #[test]
    fn the_request_id_is_in_the_json_line() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-request-id", HeaderValue::from_static(r#"lb-"7"\x"#));
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let info = |id| RequestInfo {
            id: Some(id),
            remote: "10.0.0.2:4000".parse().unwrap(),
            client_ip: "203.0.113.9".parse().unwrap(),
            proto: "HTTP/1.1",
            method: Method::GET,
            host: Some(HeaderValue::from_static("example.com")),
            uri: Uri::from_static("/"),
            started: Instant::now(),
        };
        let log = |format| AccessLog {
            output: Output::Discard,
            format,
            privacy: Default::default(),
        };
        let own = crate::reqid::RequestId::next(&headers, false);
        let line = log(Format::Json).line(&info(own.clone()), 200, 0, None);
        assert!(line.contains(r#""request":{"id":""#), "{line}");
        let parsed: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["request"]["id"], own.text());
        assert!(parsed["request"].get("trace_id").is_none());
        let given = crate::reqid::RequestId::next(&headers, true);
        let parsed: serde_json::Value =
            serde_json::from_str(log(Format::Json).line(&info(given), 200, 0, None).trim_end()).unwrap();
        assert_eq!(parsed["request"]["id"], r#"lb-"7"\x"#);
        assert_eq!(parsed["request"]["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert!(
            log(Format::Console)
                .line(&info(own), 200, 0, None)
                .starts_with("203.0.113.9 HTTP/1.1 GET example.com / 200 0 ")
        );
    }

    #[test]
    fn json_lines_are_valid_and_escaped() {
        let mut out = String::new();
        json_escape(&mut out, "a\"b\\c\nd\u{1}");
        assert_eq!(out, "a\\\"b\\\\c\\nd\\u0001");
        let info = RequestInfo {
            id: None,
            remote: "10.0.0.2:4000".parse().unwrap(),
            client_ip: "203.0.113.9".parse().unwrap(),
            proto: "HTTP/1.1",
            method: Method::GET,
            host: Some(HeaderValue::from_static("example.com")),
            uri: Uri::from_static("/en/?q=%22x%22"),
            started: Instant::now(),
        };
        let log = AccessLog {
            output: Output::Discard,
            format: Format::Json,
            privacy: Default::default(),
        };
        let line = log.line(&info, 200, 1234, None);
        assert!(line.ends_with('\n'));
        let parsed: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["logger"], "http.log.access");
        assert_eq!(parsed["request"]["host"], "example.com");
        assert_eq!(parsed["request"]["uri"], "/en/?q=%22x%22");
        assert_eq!(parsed["request"]["client_ip"], "203.0.113.9");
        assert_eq!(parsed["request"]["remote_port"], "4000");
        assert_eq!(parsed["status"], 200);
        assert_eq!(parsed["size"], 1234);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        let ts = parsed["ts"].as_f64().unwrap();
        assert!(ts <= now && ts > now - 5.0, "{ts} against {now}");
        let duration = parsed["duration"].as_f64().unwrap();
        assert!((0.0..1.0).contains(&duration), "{duration}");
        let console = AccessLog {
            output: Output::Discard,
            format: Format::Console,
            privacy: Default::default(),
        };
        let line = console.line(&info, 200, 1234, None);
        let rest = line
            .strip_prefix("203.0.113.9 HTTP/1.1 GET example.com /en/?q=%22x%22 200 1234 ")
            .unwrap();
        let ms = rest.strip_suffix("ms\n").unwrap();
        assert_eq!(
            ms.split('.').nth(1).map(str::len),
            Some(3),
            "{ms:?}: milliseconds to three places"
        );
        assert!(ms.parse::<f64>().unwrap() < 1000.0, "{ms}");
    }

    /// A tunnel's close: the request's line again, with who closed it and the bytes each way.
    #[test]
    fn a_tunnel_s_close_is_the_request_s_line_with_its_end() {
        let info = RequestInfo {
            id: None,
            remote: "10.0.0.2:4000".parse().unwrap(),
            client_ip: "203.0.113.9".parse().unwrap(),
            proto: "HTTP/2.0",
            method: Method::CONNECT,
            host: Some(HeaderValue::from_static("example.com")),
            uri: Uri::from_static("/ws?room=1"),
            started: Instant::now(),
        };
        let log = |format| AccessLog {
            output: Output::Discard,
            format,
            privacy: Default::default(),
        };
        let line = log(Format::Json).line(&info, 200, 1234, Some(("stream_timeout", 56)));
        let parsed: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["msg"], "closed tunnel");
        assert_eq!(parsed["logger"], "http.log.access");
        assert_eq!(parsed["request"]["method"], "CONNECT");
        assert_eq!(parsed["request"]["uri"], "/ws?room=1");
        assert_eq!(parsed["closed_by"], "stream_timeout");
        assert_eq!(parsed["bytes_read"], 56);
        assert_eq!(parsed["size"], 1234);
        assert_eq!(parsed["status"], 200);
        let line = log(Format::Console).line(&info, 200, 1234, Some(("client", 56)));
        assert!(
            line.starts_with("203.0.113.9 HTTP/2.0 CONNECT example.com /ws?room=1 200 1234 "),
            "{line}"
        );
        assert!(line.ends_with("ms tunnel closed_by=client bytes_read=56\n"), "{line}");
    }

    #[test]
    fn seconds_are_written_as_a_float_would_be() {
        let written = |secs, nanos, digits| {
            let mut out = String::new();
            write_seconds(&mut out, secs, nanos, digits);
            out
        };
        assert_eq!(written(1760788800, 123_000_000, 6), "1760788800.123");
        assert_eq!(written(1760788800, 123_456_789, 6), "1760788800.123456");
        assert_eq!(written(0, 0, 6), "0.0");
        assert_eq!(written(0, 123_456_789, 9), "0.123456789");
        assert_eq!(written(0, 123_000, 9), "0.000123");
        assert_eq!(written(7, 999_999_999, 3), "7.999");
        assert_eq!(written(3, 500_000_000, 1), "3.5");
        // The same number a float gives.
        let d = Duration::new(12, 345_678_000);
        assert_eq!(written(12, 345_678_000, 9).parse::<f64>().unwrap(), d.as_secs_f64());
    }
}
