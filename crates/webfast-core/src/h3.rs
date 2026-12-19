//! HTTP/3 over QUIC (quinn + h3): each request stream goes through the same handler as HTTP/1.1
//! and HTTP/2; request bodies are read and response bodies sent as they are produced.
//!
//! 0-RTT: a client resuming a session may send requests before the handshake completes, and the
//! answers go out at once (0.5-RTT). Tickets are single-use (src/tls.rs), so a captured ClientHello
//! cannot be replayed against this process; still, a request accepted before the handshake is
//! confirmed is answered only if it is safe (GET, HEAD, OPTIONS) and is passed on with
//! `Early-Data: 1`; anything else gets 425 Too Early and the browser repeats it after the handshake
//! (RFC 8470).
//!
//! WebSocket (RFC 9220): a CONNECT with `:protocol: websocket` is the handshake said another way
//! (src/server.rs `websocket_connect`), and when the upstream switches its request stream is the
//! tunnel (`tunnel`), kept alive while it is quiet (`keep_alive`).

use crate::body::{Body, BoxError, boxed};
use crate::config::Limits;
use crate::guard::{Activity, Admission, Due, Permit, Place, Tracked};
use crate::server::{ConnState, ServerState, handle_with_log};
use bytes::{Buf, Bytes};
use h3::server::{RequestResolver, RequestStream};
use http::header::{CONNECTION, DATE, HOST, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderName, StatusCode};
use http::{HeaderValue, Method, Request, Response, Version};
use http_body::Frame;
use http_body_util::BodyExt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// With this many handshakes under way, clients whose address is not yet proven get a Retry first
/// (one more round trip for them; spoofed addresses never complete it, so they cost no handshake).
const RETRY_ABOVE: usize = 64;

pub async fn serve(
    endpoint: quinn::Endpoint,
    state: Arc<ServerState>,
    stop: watch::Receiver<bool>,
    limits: Limits,
    admission: Arc<Admission>,
) {
    let handshakes = Arc::new(AtomicUsize::new(0));
    // The server's stop, watched once here and passed on to the connections through a channel of
    // their own (as src/server.rs `accept_loop` does).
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
        let incoming = tokio::select! {
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
            () = &mut stopped => {
                // No new connections; open ones are told to finish (GOAWAY) below.
                endpoint.set_server_config(None);
                local_stop.send_replace(true);
                break;
            }
        };
        if !incoming.remote_address_validated()
            && incoming.may_retry()
            && handshakes.load(Ordering::Acquire) >= RETRY_ABOVE
        {
            let _ = incoming.retry();
            continue;
        }
        let remote = incoming.remote_address();
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let Some(permit) = admission.admit(remote.ip(), state.trusts(remote.ip())) else {
            tracing::debug!(%remote, "QUIC connection refused: too many open");
            incoming.refuse();
            continue;
        };
        let stop = local_stop.subscribe();
        let handshakes = handshakes.clone();
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = connection(incoming, remote, state, stop, limits, handshakes, permit).await {
                tracing::debug!(error = %e, "HTTP/3 connection ended with an error");
            }
        });
    }
}

/// Counts a handshake under way until dropped.
struct Handshake(Arc<AtomicUsize>);

impl Drop for Handshake {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn connection(
    incoming: quinn::Incoming,
    remote: SocketAddr,
    state: Arc<ServerState>,
    mut stop: watch::Receiver<bool>,
    limits: Limits,
    handshakes: Arc<AtomicUsize>,
    permit: Permit,
) -> Result<(), BoxError> {
    // The connection's place, kept to its end; a tunnel on one of its streams takes one of its
    // own from it (src/guard.rs `Place::tunnel`).
    let activity = Activity::new();
    let place = Place::new(permit, stop.clone(), activity.clone());
    handshakes.fetch_add(1, Ordering::AcqRel);
    let handshake = Handshake(handshakes);
    // `confirmed`: the handshake has completed; until then requests are early data. With 0-RTT the
    // completion is awaited in the connection's own loop below, no task of its own.
    let (conn, accepted) = match incoming.accept()?.into_0rtt() {
        Ok((conn, accepted)) => (conn, Some(accepted)),
        Err(connecting) => (tokio::time::timeout(limits.read_header, connecting).await??, None),
    };
    let mut confirmed = accepted.is_none();
    let mut accepted = std::pin::pin!(async move {
        match accepted {
            Some(accepted) => {
                accepted.await;
            }
            None => std::future::pending().await,
        }
    });
    drop(handshake);
    // The name the handshake asked for, for the Host check (src/server.rs `misdirected`).
    let sni = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.server_name);
    let served = state.connection_named(remote, sni.as_deref());
    let retire = state.retire(&served);
    let hints = served.may_hint();
    let quic = conn.clone();
    // WebSocket over HTTP/3 (RFC 9220): offered by the setting that lets a client send a CONNECT
    // with `:protocol` (WEB_H2_WEBSOCKET=off: not offered, as over HTTP/2). Such a request goes
    // on as the handshake it stands for (src/server.rs `websocket_connect`), and its stream is
    // the tunnel's (`tunnel`). What a tunnel needs of its connection, for the requests to take.
    let tunnels = crate::server::stream_websocket().then(|| Arc::new((place.clone(), quic.clone())));
    // Headers past `max_header_size` get 431 from h3; a frame may still hold them encoded.
    let mut h3 = h3::server::builder()
        .max_field_section_size(limits.max_header as u64)
        .enable_extended_connect(tunnels.is_some())
        .build::<_, Bytes>(crate::h3limit::Connection::new(
            conn,
            limits.h3_frame.max(limits.max_header as u64),
        ))
        .await?;
    let mut stopping = *stop.borrow();
    if stopping {
        h3.shutdown(0).await?;
    }
    // Since when a graceful close of our own (idle, or WEB_RELOAD=drain) is under way.
    let mut closing: Option<Instant> = None;
    let mut retiring = std::pin::pin!(async move {
        match retire {
            Some(retire) => retire.due().await,
            None => std::future::pending().await,
        }
    });
    let mut retired = false;
    // One timer, set when a deadline is due and only when it changes (as src/guard.rs `drive`).
    let mut timer = std::pin::pin!(tokio::time::sleep_until(Instant::now().into()));
    let mut armed: Option<Instant> = None;
    loop {
        let due = match closing {
            // A tunnel on one of its streams outlives the close (src/guard.rs `drive`).
            Some(_) if activity.has_tunnels() => activity.next(&limits).filter(|(_, due)| *due == Due::Cut),
            Some(since) => Some((since + limits.grace, Due::Cut)),
            None if stopping => None,
            None => activity.next(&limits),
        };
        if let Some((when, _)) = due
            && armed != Some(when)
        {
            timer.as_mut().reset(when.into());
            armed = Some(when);
        }
        tokio::select! {
            accepted = h3.accept() => match accepted {
                Ok(Some(resolver)) => {
                    let served = served.clone();
                    let early = !confirmed;
                    let flight = activity.begin(Version::HTTP_3);
                    let tunnels = tunnels.clone();
                    tokio::spawn(async move {
                        let _flight = flight;
                        if let Err(e) = request(resolver, served, early, hints, limits, tunnels).await {
                            tracing::debug!(error = %e, "HTTP/3 request failed");
                        }
                    });
                }
                Ok(None) => break,
                Err(e) => {
                    if !e.is_h3_no_error() {
                        return Err(Box::new(e));
                    }
                    break;
                }
            },
            // 0-RTT: the handshake completed; requests from here on are not early data.
            () = &mut accepted, if !confirmed => confirmed = true,
            changed = stop.changed(), if !stopping => {
                stopping = true;
                if changed.is_ok() {
                    h3.shutdown(0).await?;
                }
            }
            // A reload left this connection on the old configuration: its moment to close.
            () = &mut retiring, if !retired && !stopping && closing.is_none() => {
                retired = true;
                closing = Some(Instant::now());
                h3.shutdown(0).await?;
            }
            // The last request ended: the idle clock starts; look again.
            () = activity.quiet() => {}
            () = &mut timer, if due.is_some() => {
                armed = None;
                match due {
                    Some((_, Due::Close)) if closing.is_none() => {
                        closing = Some(Instant::now());
                        h3.shutdown(0).await?;
                    }
                    Some((_, Due::Cut)) => {
                        quic.close(0u32.into(), b"idle");
                        break;
                    }
                    _ => {}
                }
            },
        }
        // Asked to finish (idle, or a reload with WEB_RELOAD=drain) and no request left: closed now
        // rather than after `grace`; what the client had not sent yet it sends again on a new
        // connection, as after any GOAWAY.
        if closing.is_some() && activity.is_quiet() {
            quic.close(H3_NO_ERROR, b"");
            break;
        }
    }
    Ok(())
}

/// The HTTP/3 code for a connection closed without error.
const H3_NO_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0x100);

/// How much of a response's body is given to the stream at once, each such piece under the stall
/// limit of its own: a client must take this much in `WEB_STALL_TIMEOUT` (30 s: 70 kbit/s), where
/// it had to take a whole frame of the body, 16 MiB of a file from memory (4.5 Mbit/s).
const PIECE: usize = 256 * 1024;

/// A send under the stall limit: a client that takes nothing for that long loses the stream.
async fn within<T, E: Into<BoxError>>(
    limits: &Limits,
    sending: impl Future<Output = Result<T, E>>,
) -> Result<T, BoxError> {
    match tokio::time::timeout(limits.stall, sending).await {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Err("the client stopped reading the response".into()),
    }
}

/// One request: `hints` when a route of the connection's routing may send Early Hints (the channel
/// they take is made only then).
async fn request(
    resolver: RequestResolver<crate::h3limit::Connection, Bytes>,
    conn: Arc<ConnState>,
    early: bool,
    hints: bool,
    limits: Limits,
    tunnels: Option<Arc<(Place, quinn::Connection)>>,
) -> Result<(), BoxError> {
    let (request, stream) = tokio::time::timeout(limits.read_header, resolver.resolve_request()).await??;
    let (mut send, recv) = stream.split();
    if early && !safe_early(request.method()) {
        let mut response = Response::new(());
        *response.status_mut() = StatusCode::from_u16(425).expect("valid status");
        response.headers_mut().insert(DATE, crate::date::now());
        within(&limits, send.send_response(response)).await?;
        within(&limits, send.finish()).await?;
        return Ok(());
    }
    let head = request.method() == Method::HEAD;
    let (mut parts, ()) = request.into_parts();
    if early {
        parts
            .headers
            .insert(HeaderName::from_static("early-data"), HeaderValue::from_static("1"));
    }
    parts.version = Version::HTTP_3;
    if !parts.headers.contains_key(HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(value) = HeaderValue::from_bytes(authority.as_str().as_bytes())
    {
        parts.headers.insert(HOST, value);
    }
    // A CONNECT with `:protocol` (RFC 9220) may become a tunnel: what its stream carries is the
    // tunnel's, not a request body, and the request takes what the proxy keeps when the upstream
    // switches (`OverStream`) and its connection's place.
    let mut upgrade = None;
    let body = match tunnels
        .filter(|_| parts.method == Method::CONNECT && parts.extensions.get::<h3::ext::Protocol>().is_some())
    {
        Some(tunnels) => {
            let (taken, client) = crate::tunnel::OverStream::new();
            parts.extensions.insert(client);
            parts.extensions.insert(tunnels.0.clone());
            upgrade = Some((taken, recv, tunnels));
            crate::body::empty()
        }
        None => RecvBody::body(recv),
    };
    let request = crate::server::stall_limited(Request::from_parts(parts, body), limits.stall);
    let (response, log) = if hints {
        // Early Hints (`respond 103`) go out as they come, while the final response is worked out.
        let (hints, mut hinted) = tokio::sync::mpsc::channel(4);
        let mut request = request;
        request.extensions_mut().insert(crate::handler::EarlyHints(hints));
        let handling = handle_with_log(conn, request);
        let mut handling = std::pin::pin!(handling);
        let early = |headers: http::HeaderMap| {
            let mut early = Response::new(());
            *early.status_mut() = StatusCode::EARLY_HINTS;
            *early.headers_mut() = headers;
            early
        };
        let response = loop {
            tokio::select! {
                biased;
                Some(headers) = hinted.recv() => within(&limits, send.send_response(early(headers))).await?,
                response = &mut handling => break response,
            }
        };
        // Hints given in the same step as the answer still go first.
        while let Ok(headers) = hinted.try_recv() {
            within(&limits, send.send_response(early(headers))).await?;
        }
        response
    } else {
        handle_with_log(conn, request).await
    };
    // The log line is written when the body has been sent (or given up): with the body here, as
    // the TCP protocols carry it in theirs.
    let (mut head_parts, body) = response.into_parts();
    let mut body = Tracked::new(body, None, log);
    for name in [CONNECTION, TRANSFER_ENCODING, UPGRADE] {
        head_parts.headers.remove(name);
    }
    head_parts.headers.remove("keep-alive");
    head_parts.headers.remove("proxy-connection");
    // The upstream switched (the answer is the 200 of src/server.rs `connect_answer`, and the
    // proxy kept its end): the stream is a tunnel once the head has gone. Any other answer goes
    // out as it is, and what the client sends on is not read.
    let switched = upgrade.filter(|(taken, ..)| head_parts.status == StatusCode::OK && !taken.is_closed());
    let result = async {
        within(&limits, send.send_response(Response::from_parts(head_parts, ()))).await?;
        if let Some((taken, recv, tunnels)) = switched {
            // The handshake's line is written now, as when its (empty) body has gone.
            drop(body);
            let (ours, theirs) = tokio::io::duplex(TUNNEL_BUFFER);
            return match taken.send(theirs) {
                Ok(()) => tunnel(&mut send, recv, ours, &tunnels.1).await,
                Err(_) => within(&limits, send.finish()).await,
            };
        }
        if !head {
            send_body(&mut send, &mut body, &limits).await?;
        }
        within(&limits, send.finish()).await
    }
    .await;
    if result.is_err() {
        send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    }
    result
}

/// How much of a tunnel's bytes may wait between its stream and the tunnel, each way.
const TUNNEL_BUFFER: usize = 64 * 1024;

/// A tunnel quiet for this long has its connection kept from idling out (`keep_alive`): the
/// connection is closed after 30 s with nothing received (src/server.rs), and a WebSocket may
/// say nothing for longer.
const TUNNEL_KEEP: Duration = Duration::from_secs(10);

/// How long the client has to end its side once the tunnel has ended the other.
const TUNNEL_GOODBYE: Duration = Duration::from_secs(5);

/// How a tunnel's stream ended.
enum Ended {
    /// Both sides ended theirs.
    Both,
    /// The tunnel ended, and the client did not end its side: it is told to stop sending.
    Ours,
    /// The stream failed: it is reset.
    Failed(BoxError),
}

/// A WebSocket tunnel on a request's stream (RFC 9220): the stream's data is the tunnel's bytes
/// both ways, and its end the connection's close — `io` is the client's side of src/tunnel.rs
/// `run`, which the proxy holds the other end of. A side that ends is ended on the other; the
/// connection is kept from idling out while the tunnel is quiet.
async fn tunnel(
    send: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut recv: RequestStream<crate::h3limit::RecvStream, Bytes>,
    io: tokio::io::DuplexStream,
    quic: &quinn::Connection,
) -> Result<(), BoxError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut from_tunnel, mut to_tunnel) = tokio::io::split(io);
    // Bytes went one way or the other since the last look.
    let moved = std::sync::atomic::AtomicBool::new(true);
    let ended = {
        let up = async {
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut data)) => {
                        moved.store(true, Ordering::Relaxed);
                        let bytes = data.copy_to_bytes(data.remaining());
                        to_tunnel.write_all(&bytes).await?;
                    }
                    // The client ended its side: so it is said to the tunnel.
                    Ok(None) => {
                        let _ = to_tunnel.shutdown().await;
                        return Ok::<(), BoxError>(());
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        let down = async {
            let mut buffer = bytes::BytesMut::with_capacity(TUNNEL_BUFFER);
            loop {
                buffer.reserve(8 * 1024);
                if from_tunnel.read_buf(&mut buffer).await? == 0 {
                    // The tunnel ended (the upstream closed, or the server ends it): the
                    // stream's end, after what was written.
                    send.finish().await?;
                    return Ok::<(), BoxError>(());
                }
                moved.store(true, Ordering::Relaxed);
                send.send_data(buffer.split().freeze()).await?;
            }
        };
        let (mut up, mut down) = (std::pin::pin!(up), std::pin::pin!(down));
        let (mut up_done, mut down_done) = (false, false);
        let mut look = tokio::time::interval_at(tokio::time::Instant::now() + TUNNEL_KEEP, TUNNEL_KEEP);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut goodbye = std::pin::pin!(tokio::time::sleep(TUNNEL_GOODBYE));
        loop {
            tokio::select! {
                result = &mut up, if !up_done => {
                    up_done = true;
                    match result {
                        Ok(()) => {}
                        // The tunnel is gone and takes no more: not the stream's failure.
                        Err(_) if down_done => break Ended::Ours,
                        Err(error) => break Ended::Failed(error),
                    }
                }
                result = &mut down, if !down_done => {
                    down_done = true;
                    if let Err(error) = result {
                        break Ended::Failed(error);
                    }
                    goodbye.as_mut().reset(tokio::time::Instant::now() + TUNNEL_GOODBYE);
                }
                _ = look.tick(), if !down_done => {
                    if !moved.swap(false, Ordering::Relaxed) {
                        keep_alive(quic);
                    }
                }
                () = &mut goodbye, if down_done => break Ended::Ours,
            }
            if up_done && down_done {
                break Ended::Both;
            }
        }
    };
    match ended {
        Ended::Both => Ok(()),
        Ended::Ours => {
            recv.stop_sending(h3::error::Code::H3_NO_ERROR);
            Ok(())
        }
        Ended::Failed(error) => {
            recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            Err(error)
        }
    }
}

/// A stream type reserved to be ignored (RFC 9114 §6.2.3: 0x1f · N + 0x21, here N = 1), as a
/// variable-length integer.
const RESERVED_STREAM: [u8; 2] = [0x40, 0x40];

/// Keeps the connection from idling out: a stream of a type every HTTP/3 peer ignores, opened
/// and ended at once — a packet the client acknowledges, which is what counts for both sides'
/// idle clocks. QUIC has a frame for this (PING) and quinn sends it only for every connection of
/// an endpoint or for none; nothing is put in the tunnel's own bytes. Without a stream to open
/// (the client allows no more), nothing is sent, and the client's own keeping alive is relied on.
fn keep_alive(quic: &quinn::Connection) {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let opening = std::pin::pin!(quic.open_uni());
    if let Poll::Ready(Ok(mut stream)) = opening.poll(&mut cx) {
        {
            let writing = std::pin::pin!(stream.write_all(&RESERVED_STREAM));
            let _ = writing.poll(&mut cx);
        }
        let _ = stream.finish();
    }
}

async fn send_body(
    send: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    body: &mut Tracked,
    limits: &Limits,
) -> Result<(), BoxError> {
    while let Some(frame) = body.frame().await {
        match frame?.into_data() {
            Ok(mut data) => {
                // A piece at a time, each under the stall limit: a file served from memory is
                // one frame of megabytes here, and the limit is for a client that takes nothing,
                // not for one that takes the megabytes slowly.
                while !data.is_empty() {
                    let piece = data.split_to(data.len().min(PIECE));
                    within(limits, send.send_data(piece)).await?;
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    within(limits, send.send_trailers(trailers)).await?;
                }
            }
        }
    }
    Ok(())
}

/// Requests that may be answered from early data (they change nothing if replayed).
fn safe_early(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The request body as it arrives on the QUIC stream (trailers are not passed on).
struct RecvBody {
    stream: RequestStream<crate::h3limit::RecvStream, Bytes>,
    /// Data the look at the stream's end (`new`) found already there.
    first: Option<Bytes>,
    done: bool,
}

impl RecvBody {
    /// The body of a request stream: the empty body, with no allocation, when the stream has
    /// already ended (a GET's does, with its headers); otherwise the stream as it arrives.
    fn body(mut stream: RequestStream<crate::h3limit::RecvStream, Bytes>) -> Body {
        // One look without waiting (nothing is woken): what is there is kept for the first poll.
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (first, done) = match stream.poll_recv_data(&mut cx) {
            Poll::Ready(Ok(None)) => return crate::body::empty(),
            Poll::Ready(Ok(Some(mut buf))) => (Some(buf.copy_to_bytes(buf.remaining())), false),
            Poll::Ready(Err(_)) | Poll::Pending => (None, false),
        };
        boxed(RecvBody { stream, first, done })
    }
}

impl http_body::Body for RecvBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }
        match ready!(self.stream.poll_recv_data(cx)) {
            Ok(Some(mut buf)) => {
                let bytes = buf.copy_to_bytes(buf.remaining());
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Ok(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Err(e) => {
                self.done = true;
                Poll::Ready(Some(Err(Box::new(e))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_safe_methods_are_answered_early() {
        assert!(safe_early(&Method::GET));
        assert!(safe_early(&Method::HEAD));
        assert!(safe_early(&Method::OPTIONS));
        assert!(!safe_early(&Method::POST));
        assert!(!safe_early(&Method::PUT));
        assert!(!safe_early(&Method::DELETE));
        assert!(!safe_early(&Method::PATCH));
    }
}
