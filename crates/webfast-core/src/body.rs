//! Request and response bodies: one type for files from memory, proxied streams and compressed
//! streams, whatever the protocol (HTTP/1.1, HTTP/2, HTTP/3). Bytes known at once (a file from
//! memory, a ready answer, `respond`) and no body at all are held as they are; only a stream is
//! boxed, so a ready answer's body costs no allocation.

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use std::pin::Pin;
use std::task::{Context, Poll};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub struct Body(Kind);

enum Kind {
    Empty,
    /// Sent whole as one frame; `None` once it was.
    Full(Option<Bytes>),
    Stream(UnsyncBoxBody<Bytes, BoxError>),
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Kind::Empty => f.write_str("Body::Empty"),
            Kind::Full(bytes) => write!(f, "Body::Full({} bytes)", bytes.as_ref().map_or(0, Bytes::len)),
            Kind::Stream(_) => f.write_str("Body::Stream"),
        }
    }
}

pub fn full(bytes: impl Into<Bytes>) -> Body {
    let bytes = bytes.into();
    // As http-body-util's `Full`: an empty buffer is no frame at all.
    Body(if bytes.is_empty() {
        Kind::Empty
    } else {
        Kind::Full(Some(bytes))
    })
}

pub fn empty() -> Body {
    Body(Kind::Empty)
}

impl Body {
    /// The bytes of a body known at once (`full`, `empty`), with nothing collected or allocated;
    /// a stream comes back as it is, to be collected.
    pub fn into_bytes_if_ready(self) -> Result<Bytes, Body> {
        match self.0 {
            Kind::Empty => Ok(Bytes::new()),
            Kind::Full(bytes) => Ok(bytes.unwrap_or_default()),
            Kind::Stream(_) => Err(self),
        }
    }
}

/// Bytes known at once that are several pieces, sent one frame each with nothing joined: the
/// ranges of a file, which every answer shares, between the lines of a multipart answer.
pub fn pieces(pieces: Vec<Bytes>) -> Body {
    let left = pieces.iter().map(|piece| piece.len() as u64).sum();
    boxed(Pieces {
        pieces: pieces.into_iter(),
        left,
    })
}

struct Pieces {
    pieces: std::vec::IntoIter<Bytes>,
    /// The bytes not sent yet.
    left: u64,
}

impl http_body::Body for Pieces {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::convert::Infallible>>> {
        let this = self.get_mut();
        // An empty piece is no frame, as an empty body is none.
        let piece = this.pieces.find(|piece| !piece.is_empty());
        if let Some(piece) = &piece {
            this.left -= piece.len() as u64;
        }
        Poll::Ready(piece.map(|piece| Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

/// Any body whose errors convert into `BoxError` (hyper's `Incoming`, encoders…).
pub fn boxed<B>(body: B) -> Body
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    Body(Kind::Stream(body.map_err(Into::into).boxed_unsync()))
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match &mut self.get_mut().0 {
            Kind::Empty => Poll::Ready(None),
            Kind::Full(bytes) => Poll::Ready(bytes.take().map(|bytes| Ok(Frame::data(bytes)))),
            Kind::Stream(stream) => Pin::new(stream).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.0 {
            Kind::Empty => true,
            Kind::Full(bytes) => bytes.is_none(),
            Kind::Stream(stream) => stream.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            Kind::Empty => SizeHint::with_exact(0),
            Kind::Full(bytes) => SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Kind::Stream(stream) => stream.size_hint(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body::Body as _;

    #[tokio::test]
    async fn bodies_give_their_bytes_and_sizes() {
        let body = full("hello");
        assert_eq!(body.size_hint().exact(), Some(5));
        assert!(!body.is_end_stream());
        assert_eq!(&body.collect().await.unwrap().to_bytes()[..], b"hello");
        let body = full(Bytes::new());
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(empty().is_end_stream());
        let stream = boxed(http_body_util::Full::new(Bytes::from_static(b"abc")));
        assert_eq!(stream.size_hint().exact(), Some(3));
        assert_eq!(&stream.collect().await.unwrap().to_bytes()[..], b"abc");
    }

    #[tokio::test]
    async fn pieces_are_sent_one_frame_each_and_none_is_copied() {
        let file = Bytes::from(vec![7u8; 4096]);
        let mut body = pieces(vec![
            Bytes::from_static(b"head"),
            file.slice(10..20),
            Bytes::new(),
            file.slice(4000..),
        ]);
        assert_eq!(body.size_hint().exact(), Some(4 + 10 + 96));
        assert!(!body.is_end_stream());
        let mut frames = Vec::new();
        while let Some(frame) = body.frame().await {
            frames.push(frame.unwrap().into_data().unwrap());
        }
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert_eq!(frames.len(), 3, "an empty piece is no frame");
        assert_eq!(&frames[0][..], b"head");
        // The file's own bytes, not copies of them.
        assert_eq!(frames[1].as_ptr(), file[10..].as_ptr());
        assert_eq!(frames[2].as_ptr(), file[4000..].as_ptr());
        assert_eq!((frames[1].len(), frames[2].len()), (10, 96));
        assert!(pieces(Vec::new()).is_end_stream());
        assert!(pieces(vec![Bytes::new()]).is_end_stream());
    }

    #[tokio::test]
    async fn ready_bytes_are_taken_as_they_are_and_a_stream_is_given_back() {
        assert_eq!(full("hello").into_bytes_if_ready().ok().as_deref(), Some(&b"hello"[..]));
        assert_eq!(empty().into_bytes_if_ready().ok().as_deref(), Some(&b""[..]));
        let stream = boxed(http_body_util::Full::new(Bytes::from_static(b"abc")));
        let Err(stream) = stream.into_bytes_if_ready() else {
            panic!("a stream is not ready");
        };
        assert_eq!(&stream.collect().await.unwrap().to_bytes()[..], b"abc");
    }
}
