//! Revocation lists a certificate names itself (its CRL Distribution Points): `crl` without a
//! list of the configuration's own. The lists the configuration names are rustls's to look
//! through, inside the handshake; one a certificate names is known only once the certificate is
//! seen, so it is fetched and looked through here, after the handshake (`Policy::status`).
//!
//! A list is taken when it is of the certificate's issuer and signed by it. Not read: indirect
//! lists, delta lists, and lists of some reasons only — such a list says nothing here.

use super::ocsp::{SKEW, signed, verified};
use rustls::crypto::WebPkiSupportedAlgorithms;
use std::collections::HashSet;
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer as _, X509Certificate};
use x509_parser::revocation_list::CertificateRevocationList;

/// `deltaCRLIndicator`.
const DELTA: &str = "2.5.29.27";

/// What of a certificate its lists are asked with.
pub(super) struct Subject {
    pub serial: Vec<u8>,
    /// Its issuer's name, DER.
    pub issuer: Vec<u8>,
    pub ca: bool,
    /// The HTTP URLs of the lists it names.
    pub points: Vec<String>,
}

pub(super) fn subject(cert: &[u8]) -> Option<Subject> {
    let (_, parsed) = X509Certificate::from_der(cert).ok()?;
    let mut points = Vec::new();
    for extension in parsed.extensions() {
        let ParsedExtension::CRLDistributionPoints(named) = extension.parsed_extension() else {
            continue;
        };
        for point in &named.points {
            // A point for some reasons only, or of another issuer's list, is not read.
            if point.reasons.is_some() || point.crl_issuer.is_some() {
                continue;
            }
            let Some(DistributionPointName::FullName(names)) = &point.distribution_point else {
                continue;
            };
            for name in names {
                if let GeneralName::URI(uri) = name
                    && (uri.starts_with("http://") || uri.starts_with("https://"))
                {
                    points.push((*uri).to_string());
                }
            }
        }
    }
    Some(Subject {
        serial: parsed.raw_serial().to_vec(),
        issuer: parsed.issuer().as_raw().to_vec(),
        ca: parsed.is_ca(),
        points,
    })
}

/// A certificate's public key (SubjectPublicKeyInfo, DER).
pub(super) fn key_of(cert: &[u8]) -> Option<Vec<u8>> {
    let (_, parsed) = X509Certificate::from_der(cert).ok()?;
    Some(parsed.public_key().raw.to_vec())
}

/// A revocation list read and verified.
pub(super) struct Listed {
    issuer: Vec<u8>,
    /// The key its signature was verified with.
    key: Vec<u8>,
    revoked: HashSet<Vec<u8>>,
    next_update: Option<u64>,
    cas_only: bool,
    users_only: bool,
}

/// The list `der`, which must be of `issuer` (a certificate) and signed by it.
pub(super) fn read(der: &[u8], issuer: &[u8], algorithms: WebPkiSupportedAlgorithms) -> Result<Listed, String> {
    let (_, list) = CertificateRevocationList::from_der(der).map_err(|e| format!("not a revocation list: {e}"))?;
    let (_, by) = X509Certificate::from_der(issuer).map_err(|_| "the issuer could not be read".to_string())?;
    if list.issuer().as_raw() != by.subject().as_raw() {
        return Err("the list is of another authority".to_string());
    }
    if !signed(der).is_some_and(|signed| verified(by.public_key().raw, &signed, algorithms)) {
        return Err("the list is not signed by the certificate's issuer".to_string());
    }
    let (mut cas_only, mut users_only) = (false, false);
    for extension in list.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::IssuingDistributionPoint(point) => {
                if point.indirect_crl || point.only_some_reasons.is_some() || point.only_contains_attribute_certs {
                    return Err("a list of a kind that is not read (indirect, or of some reasons only)".to_string());
                }
                cas_only = point.only_contains_ca_certs;
                users_only = point.only_contains_user_certs;
            }
            _ if extension.oid.to_id_string() == DELTA => return Err("a delta list, which is not read".to_string()),
            _ => {}
        }
    }
    Ok(Listed {
        issuer: by.subject().as_raw().to_vec(),
        key: by.public_key().raw.to_vec(),
        revoked: list
            .iter_revoked_certificates()
            .map(|revoked| revoked.raw_serial().to_vec())
            .collect(),
        next_update: list.next_update().and_then(|at| u64::try_from(at.timestamp()).ok()),
        cas_only,
        users_only,
    })
}

impl Listed {
    /// Whether the list is the one to look `subject` up in: of its issuer (`key`: that issuer's
    /// public key), and of its kind of certificate.
    pub fn speaks_for(&self, subject: &Subject, key: &[u8]) -> bool {
        self.issuer == subject.issuer
            && self.key == key
            && !(self.cas_only && !subject.ca)
            && !(self.users_only && subject.ca)
    }

    pub fn revoked(&self, subject: &Subject) -> bool {
        self.revoked.contains(&subject.serial)
    }

    /// Past its `nextUpdate` at `now` (seconds since 1970).
    pub fn expired(&self, now: u64) -> bool {
        self.next_update.is_some_and(|next| next + SKEW < now)
    }
}
