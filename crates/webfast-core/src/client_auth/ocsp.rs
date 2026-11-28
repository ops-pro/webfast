//! OCSP (RFC 6960) for a client's certificate: the request for one certificate, and the reading of
//! a responder's answer — its signature, whose certificate it speaks of, and for how long.
//!
//! rustls verifies a client's certificate inside the handshake and without waiting, so it asks no
//! responder; the server asks after the handshake, before the connection's first request
//! (src/server.rs, `Policy::status`).
//!
//! An answer is taken when it is signed by the certificate's issuer, or by a certificate the
//! issuer gave for it (`id-kp-OCSPSigning`, sent along in the answer): RFC 6960 §4.2.2.2. A
//! responder trusted by configuration alone is not known here. The request carries no nonce — most
//! responders answer from what they signed beforehand — so an answer's age is judged by its
//! `thisUpdate` and `nextUpdate`.

use rustls::crypto::WebPkiSupportedAlgorithms;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer as _, X509Certificate};

/// SHA-1's AlgorithmIdentifier, without its SEQUENCE: what every responder reads in a CertID.
const SHA1: &[u8] = &[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
/// `id-pkix-ocsp-basic`.
const BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
/// `id-ad-ocsp`, the access method of a responder in a certificate.
const RESPONDER: &str = "1.3.6.1.5.5.7.48.1";
/// Clocks differ: an answer may be this far ahead of ours, or past its end.
pub(super) const SKEW: u64 = 300;

const SEQUENCE: u8 = 0x30;
const OCTETS: u8 = 0x04;
const INTEGER: u8 = 0x02;
const TIME: u8 = 0x18;

/// One element of DER: its tag, its contents, and the whole of it.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    raw: &'a [u8],
}

/// DER read element by element.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn read(&mut self) -> Option<Tlv<'a>> {
        let input = self.0;
        let (&tag, rest) = input.split_first()?;
        // No tag of the structures read here is of the long form.
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let len = rest[..count]
                .iter()
                .fold(0usize, |len, byte| len << 8 | usize::from(*byte));
            (len, &rest[count..])
        };
        if rest.len() < len {
            return None;
        }
        let used = input.len() - rest.len() + len;
        self.0 = &input[used..];
        Some(Tlv {
            tag,
            body: &rest[..len],
            raw: &input[..used],
        })
    }

    /// The next element, which must have `tag`.
    fn take(&mut self, tag: u8) -> Option<Tlv<'a>> {
        self.read().filter(|tlv| tlv.tag == tag)
    }

    /// The next element when it has `tag`; otherwise nothing is read.
    fn maybe(&mut self, tag: u8) -> Option<Tlv<'a>> {
        if self.0.first() == Some(&tag) {
            self.read()
        } else {
            None
        }
    }
}

/// An element written: `tag`, the length, `parts` one after another.
pub(super) fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|byte| **byte == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// What a certificate and a basic OCSP response have alike: what is signed, with what, the
/// signature, and whatever follows.
pub(super) struct Signed<'a> {
    tbs: &'a [u8],
    algorithm: &'a [u8],
    signature: &'a [u8],
    rest: Der<'a>,
}

pub(super) fn signed(der: &[u8]) -> Option<Signed<'_>> {
    let mut outer = Der(Der(der).take(SEQUENCE)?.body);
    Some(Signed {
        tbs: outer.take(SEQUENCE)?.raw,
        algorithm: outer.take(SEQUENCE)?.body,
        signature: bits(outer.take(0x03)?.body)?,
        rest: outer,
    })
}

/// A BIT STRING's bytes, when it is whole bytes.
fn bits(body: &[u8]) -> Option<&[u8]> {
    match body.split_first() {
        Some((0, bytes)) => Some(bytes),
        _ => None,
    }
}

/// Whether `signed` is signed by the key of `spki` (a SubjectPublicKeyInfo), with one of the
/// algorithms TLS itself takes.
pub(super) fn verified(spki: &[u8], signed: &Signed<'_>, algorithms: WebPkiSupportedAlgorithms) -> bool {
    let key = || {
        let mut spki = Der(Der(spki).take(SEQUENCE)?.body);
        Some((spki.take(SEQUENCE)?.body, bits(spki.take(0x03)?.body)?))
    };
    let Some((key_algorithm, key)) = key() else {
        return false;
    };
    algorithms.all.iter().any(|algorithm| {
        let (key_id, signature_id) = (algorithm.public_key_alg_id(), algorithm.signature_alg_id());
        AsRef::<[u8]>::as_ref(&key_id) == key_algorithm
            && AsRef::<[u8]>::as_ref(&signature_id) == signed.algorithm
            && algorithm.verify_signature(key, signed.tbs, signed.signature).is_ok()
    })
}

/// Whether `candidate` is the certificate that issued `cert`: its name, and its signature.
pub(super) fn issued_by(cert: &[u8], candidate: &[u8], algorithms: WebPkiSupportedAlgorithms) -> bool {
    let (Ok((_, parsed)), Ok((_, issuer))) = (X509Certificate::from_der(cert), X509Certificate::from_der(candidate))
    else {
        return false;
    };
    parsed.issuer().as_raw() == issuer.subject().as_raw()
        && signed(cert).is_some_and(|signed| verified(issuer.public_key().raw, &signed, algorithms))
}

/// What a responder is asked about one certificate.
pub(super) struct Query {
    /// The OCSPRequest, DER.
    pub request: Vec<u8>,
    /// The responder the certificate itself names (its Authority Information Access).
    pub responder: Option<String>,
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
}

fn sha1(bytes: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, bytes)
        .as_ref()
        .to_vec()
}

/// The request about `cert`, issued by `issuer`; `None`: one of them cannot be read.
pub(super) fn query(cert: &[u8], issuer: &[u8]) -> Option<Query> {
    let (_, parsed) = X509Certificate::from_der(cert).ok()?;
    let (_, issuer) = X509Certificate::from_der(issuer).ok()?;
    let name_hash = sha1(issuer.subject().as_raw());
    let key_hash = sha1(issuer.public_key().subject_public_key.data.as_ref());
    let serial = parsed.raw_serial().to_vec();
    let id = tlv(
        SEQUENCE,
        &[
            &tlv(SEQUENCE, &[SHA1]),
            &tlv(OCTETS, &[&name_hash]),
            &tlv(OCTETS, &[&key_hash]),
            &tlv(INTEGER, &[&serial]),
        ],
    );
    // OCSPRequest { tbsRequest { requestList { Request { reqCert } } } }
    let request = tlv(
        SEQUENCE,
        &[&tlv(SEQUENCE, &[&tlv(SEQUENCE, &[&tlv(SEQUENCE, &[&id])])])],
    );
    let responder = parsed.extensions().iter().find_map(|extension| {
        let ParsedExtension::AuthorityInfoAccess(access) = extension.parsed_extension() else {
            return None;
        };
        access.accessdescs.iter().find_map(|described| {
            match (&described.access_location, described.access_method.to_id_string()) {
                (GeneralName::URI(uri), method) if method == RESPONDER => Some(uri.to_string()),
                _ => None,
            }
        })
    });
    Some(Query {
        request,
        responder,
        name_hash,
        key_hash,
        serial,
    })
}

/// What a responder said of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    Good,
    Revoked,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Answer {
    pub status: Status,
    /// When the responder will know more (seconds since 1970); `None`: it did not say.
    pub next_update: Option<u64>,
}

/// A GeneralizedTime (`20261121093000Z`, fractions of a second left out) in seconds since 1970.
fn time(body: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(body).ok()?;
    let (digits, rest) = (text.get(..14)?, text.get(14..)?);
    let fraction = rest.strip_suffix('Z')?;
    let fractional = fraction.is_empty()
        || fraction
            .strip_prefix('.')
            .is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    if !fractional || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number = |range: std::ops::Range<usize>| digits[range].parse::<u64>().ok();
    let (year, month, day) = (number(0..4)?, number(4..6)?, number(6..8)?);
    let (hour, minute, second) = (number(8..10)?, number(10..12)?, number(12..14)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60
    {
        return None;
    }
    // Days since 1970 of a date of the Gregorian calendar (the year begun in March, so the leap
    // day is its last).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let of_era = year - era * 400;
    let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    Some((days.checked_sub(719_468)?) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Whether `raw`, a certificate sent with an answer, may sign answers for `issuer`: issued by it,
/// for OCSP signing, and within its time.
fn delegate<'a>(
    raw: &'a [u8],
    issuer: &[u8],
    now: u64,
    algorithms: WebPkiSupportedAlgorithms,
) -> Option<X509Certificate<'a>> {
    let (_, cert) = X509Certificate::from_der(raw).ok()?;
    let signs = cert
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|usage| usage.value.ocsp_signing);
    let now = i64::try_from(now).ok()?;
    let in_time = cert.validity().not_before.timestamp() <= now && now <= cert.validity().not_after.timestamp();
    (signs && in_time && issued_by(raw, issuer, algorithms)).then_some(cert)
}

/// A responder's `response` to `query` read: what it says of the certificate, or why it says
/// nothing that can be gone by. `expired_allowed`: an answer past its `nextUpdate` still counts.
pub(super) fn answer(
    response: &[u8],
    query: &Query,
    issuer: &[u8],
    now: u64,
    expired_allowed: bool,
    algorithms: WebPkiSupportedAlgorithms,
) -> Result<Answer, String> {
    let unread = || "what the responder sent is not an OCSP response".to_string();
    let mut outer = Der(Der(response).take(SEQUENCE).ok_or_else(unread)?.body);
    match outer.take(0x0a).ok_or_else(unread)?.body {
        [0] => {}
        [code] => {
            let said = match code {
                1 => "malformedRequest",
                2 => "internalError",
                3 => "tryLater",
                5 => "sigRequired",
                6 => "unauthorized",
                _ => "an unknown status",
            };
            return Err(format!("the responder answered {said}"));
        }
        _ => return Err(unread()),
    }
    let basic = (|| {
        let mut bytes = Der(Der(outer.take(0xa0)?.body).take(SEQUENCE)?.body);
        (bytes.take(0x06)?.body == BASIC).then_some(())?;
        Some(bytes.take(OCTETS)?.body)
    })()
    .ok_or_else(unread)?;
    let mut basic = signed(basic).ok_or_else(unread)?;

    // Signed by the issuer itself, or by a certificate it gave for this.
    let (_, issuer_cert) = X509Certificate::from_der(issuer).map_err(|_| "the issuer could not be read".to_string())?;
    let mut by = verified(issuer_cert.public_key().raw, &basic, algorithms);
    if !by && let Some(certs) = basic.rest.maybe(0xa0) {
        let mut certs = Der(Der(certs.body).take(SEQUENCE).ok_or_else(unread)?.body);
        while let Some(cert) = certs.read() {
            if let Some(cert) = delegate(cert.raw, issuer, now, algorithms)
                && verified(cert.public_key().raw, &basic, algorithms)
            {
                by = true;
                break;
            }
        }
    }
    if !by {
        return Err(
            "the answer is signed neither by the certificate's issuer nor by a certificate the issuer gave for it"
                .to_string(),
        );
    }

    let mut data = Der(Der(basic.tbs).take(SEQUENCE).ok_or_else(unread)?.body);
    data.maybe(0xa0);
    // responderID, producedAt.
    data.read().ok_or_else(unread)?;
    data.take(TIME).ok_or_else(unread)?;
    let mut responses = Der(data.take(SEQUENCE).ok_or_else(unread)?.body);
    while let Some(single) = responses.read() {
        let read = (|| {
            let mut single = Der(single.body);
            let mut id = Der(single.take(SEQUENCE)?.body);
            let algorithm = id.take(SEQUENCE)?.body;
            let (name, key, serial) = (id.take(OCTETS)?.body, id.take(OCTETS)?.body, id.take(INTEGER)?.body);
            // The hash named with or without its NULL.
            let ours = algorithm.starts_with(&SHA1[..7])
                && name == query.name_hash
                && key == query.key_hash
                && serial == query.serial;
            let status = single.read()?.tag;
            let this_update = time(single.take(TIME)?.body)?;
            let next_update = match single.maybe(0xa0) {
                Some(next) => Some(time(Der(next.body).take(TIME)?.body)?),
                None => None,
            };
            Some((ours, status, this_update, next_update))
        })();
        let (ours, status, this_update, next_update) = read.ok_or_else(unread)?;
        if !ours {
            continue;
        }
        return match status {
            // Taken back stays taken back, however old the answer.
            0xa1 => Ok(Answer {
                status: Status::Revoked,
                next_update,
            }),
            0x80 if this_update > now + SKEW => Err("the answer is of a time yet to come".to_string()),
            0x80 if !expired_allowed && next_update.is_some_and(|next| next + SKEW < now) => {
                Err("the answer is past its nextUpdate".to_string())
            }
            0x80 => Ok(Answer {
                status: Status::Good,
                next_update,
            }),
            0x82 => Err("the responder does not know the certificate".to_string()),
            _ => Err(unread()),
        };
    }
    Err("the answer is not about the certificate asked for".to_string())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[test]
    fn der_is_read_and_written() {
        let long = vec![7u8; 300];
        let written = tlv(SEQUENCE, &[&tlv(INTEGER, &[&[1]]), &tlv(OCTETS, &[&long])]);
        assert_eq!(&written[..4], [0x30, 0x82, 0x01, 0x33]);
        let mut outer = Der(&written);
        let mut inner = Der(outer.take(SEQUENCE).unwrap().body);
        assert!(outer.read().is_none());
        assert!(inner.maybe(OCTETS).is_none());
        assert_eq!(inner.take(INTEGER).unwrap().body, [1]);
        assert_eq!(inner.take(OCTETS).unwrap().body, long);
        // Cut short, or a length that is none.
        assert!(Der(&written[..written.len() - 1]).read().is_none());
        assert!(Der(&[0x30, 0x80]).read().is_none());
        assert!(Der(&[0x30, 0x85, 1, 1, 1, 1, 1]).read().is_none());
        assert!(Der(&[0x1f, 0x01, 0x00]).read().is_none());
    }

    #[test]
    fn a_time_is_read_in_seconds() {
        assert_eq!(time(b"19700101000000Z"), Some(0));
        assert_eq!(time(b"20000229120000Z"), Some(951_825_600));
        assert_eq!(time(b"20261121093000Z"), Some(1_795_253_400));
        assert_eq!(time(b"20261121093000.25Z"), Some(1_795_253_400));
        for bad in [
            "20261121093000",
            "2026112109300Z",
            "20261321093000Z",
            "20261121093000.Z",
            "20261121093000+0100",
            "19691231235959Z",
        ] {
            assert_eq!(time(bad.as_bytes()), None, "{bad}");
        }
    }

    /// A responder's answer about the certificate of `query`, as a test's responder gives it:
    /// `status` is the element of the certificate's status (`[0x80, 0]` good, `[0xa1, …]`
    /// revoked, `[0x82, 0]` unknown), signed by `sign`, with `certs` sent along.
    pub fn response(
        query: &Query,
        status: &[u8],
        this_update: &str,
        next_update: Option<&str>,
        sign: &dyn Fn(&[u8]) -> Vec<u8>,
        certs: &[&[u8]],
    ) -> Vec<u8> {
        let id = tlv(
            SEQUENCE,
            &[
                &tlv(SEQUENCE, &[SHA1]),
                &tlv(OCTETS, &[&query.name_hash]),
                &tlv(OCTETS, &[&query.key_hash]),
                &tlv(INTEGER, &[&query.serial]),
            ],
        );
        let next = next_update.map(|next| tlv(0xa0, &[&tlv(TIME, &[next.as_bytes()])]));
        let single = tlv(
            SEQUENCE,
            &[
                &id,
                status,
                &tlv(TIME, &[this_update.as_bytes()]),
                next.as_deref().unwrap_or_default(),
            ],
        );
        let data = tlv(
            SEQUENCE,
            &[
                // responderID byKey (a hash nobody reads here), producedAt.
                &tlv(0xa2, &[&tlv(OCTETS, &[&[0u8; 20]])]),
                &tlv(TIME, &[this_update.as_bytes()]),
                &tlv(SEQUENCE, &[&single]),
            ],
        );
        // ecdsa-with-SHA256, as rcgen's keys sign.
        let algorithm = tlv(
            SEQUENCE,
            &[&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]],
        );
        let signature = tlv(0x03, &[&[0], &sign(&data)]);
        let sent = if certs.is_empty() {
            Vec::new()
        } else {
            tlv(0xa0, &[&tlv(SEQUENCE, certs)])
        };
        let basic = tlv(SEQUENCE, &[&data, &algorithm, &signature, &sent]);
        tlv(
            SEQUENCE,
            &[
                &[0x0a, 0x01, 0x00],
                &tlv(
                    0xa0,
                    &[&tlv(SEQUENCE, &[&tlv(0x06, &[BASIC]), &tlv(OCTETS, &[&basic])])],
                ),
            ],
        )
    }
}
