//! Certificate helpers shared by the TLS sources and the client CA: PEM parsing, reading the
//! fields vault-gate shows and checks, key generation, and building rustls' `CertifiedKey`.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use gate_core::{Error, Result, fsio};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use time::OffsetDateTime;

use crate::invalid;

/// Largest PEM file, read or written: a chain and key are a few kilobytes.
pub(crate) const MAX_PEM_BYTES: u64 = 1 << 20;

/// Read a PEM file vault-gate keeps or is given: `None` when it does not exist.
pub(crate) fn read_pem(path: &Path) -> Result<Option<Vec<u8>>> {
    fsio::read_capped(path, MAX_PEM_BYTES)
}

/// Write a PEM file atomically, refusing one `read_pem` would refuse.
pub(crate) fn write_pem(path: &Path, text: &str, mode: u32) -> Result<()> {
    fsio::write_capped(path, text.as_bytes(), mode, MAX_PEM_BYTES)
}

/// What vault-gate reads from a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Info {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    /// Subject alternative names: DNS names lowercased, IP addresses in text form.
    pub names: Vec<String>,
    pub common_name: Option<String>,
    pub is_ca: bool,
    /// `fingerprint` of the subject public key info: which key the certificate is for.
    pub key_fingerprint: String,
}

pub(crate) fn info(der: &[u8]) -> Result<Info> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| invalid(format!("not an X.509 certificate: {e}")))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                x509_parser::extensions::GeneralName::DNSName(d) => {
                    names.push(d.to_ascii_lowercase())
                }
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    if let Some(ip) = ip_from_bytes(b) {
                        names.push(ip.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string);
    let is_ca = matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca);
    Ok(Info {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        names,
        common_name,
        is_ca,
        key_fingerprint: fingerprint(cert.public_key().raw),
    })
}

fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => <[u8; 4]>::try_from(b).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(b).ok().map(IpAddr::from),
        _ => None,
    }
}

/// The DNS names and IP subtrees a CA certificate's name constraints permit, or `None` when it
/// has no name constraints.
pub(crate) fn permitted_subtrees(der: &[u8]) -> Result<Option<Vec<String>>> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| invalid(format!("not an X.509 certificate: {e}")))?;
    let Ok(Some(nc)) = cert.name_constraints() else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for st in nc.value.permitted_subtrees.iter().flatten() {
        match &st.base {
            x509_parser::extensions::GeneralName::DNSName(d) => out.push(d.to_ascii_lowercase()),
            x509_parser::extensions::GeneralName::IPAddress(b) if b.len() == 8 || b.len() == 32 => {
                let half = b.len() / 2;
                if let Some(ip) = ip_from_bytes(&b[..half]) {
                    let prefix: u32 = b[half..].iter().map(|m| m.count_ones()).sum();
                    out.push(format!("{ip}/{prefix}"));
                }
            }
            _ => {}
        }
    }
    Ok(Some(out))
}

/// Whether `name` (a DNS name or an IP address) falls inside one of `subtrees` as
/// `permitted_subtrees` renders them.
pub(crate) fn name_permitted(name: &str, subtrees: &[String]) -> bool {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return subtrees.iter().any(|s| {
            let Some((net, prefix)) = s.split_once('/') else {
                return false;
            };
            let (Ok(net), Ok(prefix)) = (net.parse::<IpAddr>(), prefix.parse::<u32>()) else {
                return false;
            };
            ip_in(ip, net, prefix)
        });
    }
    let name = name.to_ascii_lowercase();
    subtrees.iter().filter(|s| !s.contains('/')).any(|s| {
        let s = s.trim_start_matches('.');
        name == s || name.ends_with(&format!(".{s}"))
    })
}

fn ip_in(ip: IpAddr, net: IpAddr, prefix: u32) -> bool {
    let (a, b, bits) = match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (
            u128::from(u32::from(a)) << 96,
            u128::from(u32::from(b)) << 96,
            32,
        ),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
        _ => return false,
    };
    if prefix > bits {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix);
    a & mask == b & mask
}

/// Every certificate in a PEM text, in order.
pub(crate) fn parse_chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| invalid(format!("certificate PEM: {e:?}")))?;
    if chain.is_empty() {
        return Err(invalid("no certificate in the PEM text"));
    }
    Ok(chain)
}

/// The first private key in a PEM text (PKCS#8, SEC1 or PKCS#1).
pub(crate) fn parse_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem).map_err(|e| invalid(format!("private key PEM: {e:?}")))
}

/// A chain and its key as rustls serves them, refusing a key that does not match the leaf.
pub(crate) fn certified_key(
    chain: Vec<CertificateDer<'static>>,
    key: &PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>> {
    let signer = crate::crypto()
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| invalid(format!("private key: {e}")))?;
    let ck = CertifiedKey::new(chain, signer);
    ck.keys_match()
        .map_err(|e| invalid(format!("the key does not match the certificate: {e}")))?;
    Ok(Arc::new(ck))
}

/// A chain and key generated together in this process, served without the key check (which
/// would refuse the tls-alpn-01 certificate's critical acmeIdentifier extension).
pub(crate) fn certified_key_generated(
    chain: Vec<CertificateDer<'static>>,
    key: &PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>> {
    let signer = crate::crypto()
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| invalid(format!("private key: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(chain, signer)))
}

/// Read a chain-and-key PEM file (as vault-gate writes them): the certificates and the key.
pub(crate) fn read_bundle(path: &Path) -> Result<Option<(Vec<CertificateDer<'static>>, String)>> {
    let Some(bytes) = read_pem(path)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| invalid(format!("{} is not PEM text", path.display())))?;
    let chain = parse_chain(text.as_bytes())?;
    Ok(Some((chain, text)))
}

/// SHA-256 of DER bytes as colon-separated upper-case hex, the form browsers and `openssl x509
/// -fingerprint -sha256` show.
pub(crate) fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(crate) fn p256() -> Result<KeyPair> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| Error::Backend(format!("key generation: {e}")))
}

/// A positive random 128-bit serial number.
pub(crate) fn random_serial() -> SerialNumber {
    let mut b: [u8; 16] = rand::random();
    b[0] &= 0x7f;
    b[0] |= 0x01;
    SerialNumber::from_slice(&b)
}

pub(crate) fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// A subject alternative name for a DNS name or IP address.
pub(crate) fn san(name: &str) -> Result<SanType> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(SanType::IpAddress(ip));
    }
    let ia5 = name
        .to_string()
        .try_into()
        .map_err(|_| invalid(format!("not a DNS name: {name:?}")))?;
    Ok(SanType::DnsName(ia5))
}

/// Whether `name` is a plausible DNS name for a certificate (letters, digits, hyphens, dots,
/// and a leading `*.` for a wildcard), or an IP address.
pub(crate) fn valid_name(name: &str) -> bool {
    if name.parse::<IpAddr>().is_ok() {
        return true;
    }
    let body = name.strip_prefix("*.").unwrap_or(name);
    !body.is_empty()
        && body.len() <= 253
        && body.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub(crate) fn rcgen_err(what: &str) -> impl Fn(rcgen::Error) -> Error + '_ {
    move |e| Error::Backend(format!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_constraint_matching() {
        let subtrees = vec!["example.com".to_string(), "192.0.2.10/32".to_string()];
        assert!(name_permitted("example.com", &subtrees));
        assert!(name_permitted("gate.example.com", &subtrees));
        assert!(!name_permitted("badexample.com", &subtrees));
        assert!(!name_permitted("example.org", &subtrees));
        assert!(name_permitted("192.0.2.10", &subtrees));
        assert!(!name_permitted("192.0.2.11", &subtrees));
        assert!(!name_permitted("2001:db8::1", &subtrees));
    }

    #[test]
    fn names() {
        assert!(valid_name("gate.example.com"));
        assert!(valid_name("*.example.com"));
        assert!(valid_name("localhost"));
        assert!(valid_name("192.0.2.1"));
        assert!(valid_name("2001:db8::1"));
        assert!(!valid_name("a..b"));
        assert!(!valid_name("-a.example.com"));
        assert!(!valid_name("a b"));
        assert!(!valid_name(""));
    }

    #[test]
    fn fingerprint_form() {
        let f = fingerprint(b"abc");
        assert_eq!(f.len(), 32 * 3 - 1);
        assert!(f.starts_with("BA:78:16:BF"));
    }
}
