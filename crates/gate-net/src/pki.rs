//! Client certificates for mTLS. vault-gate keeps a client CA of its own, separate from the CA
//! that signs its server certificate, in `<state_dir>/tls/client-ca.{crt,key}`. A client's name
//! is its certificate's common name; the server maps a verified certificate to a registered
//! client with `client_name_from_cert` and decides per route whether one is required.

use std::path::PathBuf;
use std::sync::Arc;

use gate_core::config::Config;
use gate_core::{Error, Result, fsio};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use time::Duration;

use crate::certs::{self, rcgen_err};
use crate::invalid;

const CA_YEARS: i64 = 10;
/// Longest client certificate: ten years. Shorter is better; reissue with `vault-gate clients`.
pub const MAX_CLIENT_DAYS: u32 = 3650;

/// What `vault-gate clients add --transport mtls` hands the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientBundle {
    pub cert_pem: String,
    pub key_pem: String,
    /// The client CA, for clients that want to check the chain themselves.
    pub ca_pem: String,
    /// SHA-256 of the client certificate, colon hex.
    pub fingerprint: String,
}

fn ca_paths(cfg: &Config) -> (PathBuf, PathBuf) {
    let dir = cfg.paths.tls_dir();
    (dir.join("client-ca.crt"), dir.join("client-ca.key"))
}

/// The client CA's certificate PEM and key, created on first use.
fn client_ca(cfg: &Config) -> Result<(String, KeyPair)> {
    let (crt, key_path) = ca_paths(cfg);
    let have_crt = certs::read_pem(&crt)?;
    let have_key = certs::read_pem(&key_path)?;
    if let (Some(c), Some(k)) = (have_crt, have_key) {
        let cert_pem = String::from_utf8(c).map_err(|_| invalid("client-ca.crt is not PEM"))?;
        let key_pem = String::from_utf8(k).map_err(|_| invalid("client-ca.key is not PEM"))?;
        let key = KeyPair::from_pem(&key_pem).map_err(rcgen_err("client-ca.key"))?;
        return Ok((cert_pem, key));
    }
    fsio::ensure_dir(&cfg.paths.tls_dir(), 0o700)?;
    let key = certs::p256()?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "vault-gate");
    dn.push(DnType::CommonName, "vault-gate client CA");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = certs::now();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(365 * CA_YEARS);
    p.serial_number = Some(certs::random_serial());
    let cert = p.self_signed(&key).map_err(rcgen_err("client CA"))?;
    certs::write_pem(&key_path, &key.serialize_pem(), 0o600)?;
    certs::write_pem(&crt, &cert.pem(), 0o644)?;
    Ok((cert.pem(), key))
}

/// The client CA certificate (PEM), created on first use.
pub fn client_ca_pem(cfg: &Config) -> Result<String> {
    Ok(client_ca(cfg)?.0)
}

/// Issue a client certificate for `client` (a registered client's id) valid for `days`.
pub fn issue_client(cfg: &Config, client: &str, days: u32) -> Result<ClientBundle> {
    if !gate_core::ids::is_name(client) {
        return Err(invalid(format!("bad client name {client:?}")));
    }
    if days == 0 || days > MAX_CLIENT_DAYS {
        return Err(invalid(format!(
            "client certificate lifetime must be 1 to {MAX_CLIENT_DAYS} days, not {days}"
        )));
    }
    let (ca_pem, ca_key) = client_ca(cfg)?;
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).map_err(rcgen_err("client CA"))?;
    let key = certs::p256()?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, client);
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p.use_authority_key_identifier_extension = true;
    let now = certs::now();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(i64::from(days));
    p.serial_number = Some(certs::random_serial());
    let cert = p
        .signed_by(&key, &issuer)
        .map_err(rcgen_err("client certificate"))?;
    Ok(ClientBundle {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        ca_pem,
        fingerprint: certs::fingerprint(cert.der()),
    })
}

/// A verifier for the server that accepts certificates from the client CA and also lets clients
/// with no certificate through; the server decides per route whether a certificate is required.
pub fn client_verifier(cfg: &Config) -> Result<Arc<dyn ClientCertVerifier>> {
    let pem = client_ca_pem(cfg)?;
    let mut roots = RootCertStore::empty();
    for c in certs::parse_chain(pem.as_bytes())? {
        roots
            .add(c)
            .map_err(|e| invalid(format!("client CA: {e}")))?;
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crate::crypto())
        .allow_unauthenticated()
        .build()
        .map_err(|e| Error::Backend(format!("client verifier: {e}")))
}

/// The client name a (verified) client certificate carries: its common name, when that is a valid
/// client name.
pub fn client_name_from_cert(der: &[u8]) -> Option<String> {
    certs::info(der)
        .ok()?
        .common_name
        .filter(|cn| gate_core::ids::is_name(cn))
}

/// SHA-256 fingerprint of a DER certificate, colon hex: what `ClientBundle::fingerprint` holds.
pub fn cert_fingerprint(der: &[u8]) -> String {
    certs::fingerprint(der)
}

/// The DER form of the first certificate in a PEM text.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let chain: Vec<CertificateDer<'static>> = certs::parse_chain(pem.as_bytes())?;
    chain
        .into_iter()
        .next()
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| invalid("no certificate"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::handshake;
    use std::os::unix::fs::PermissionsExt;

    fn cfg(dir: &std::path::Path) -> Config {
        let mut c = Config::default();
        c.paths.state_dir = dir.to_path_buf();
        c.clients.mtls = true;
        c
    }

    fn client_config(server_ca: &str, bundle: Option<&ClientBundle>) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        for c in certs::parse_chain(server_ca.as_bytes()).unwrap() {
            roots.add(c).unwrap();
        }
        let b = rustls::ClientConfig::builder_with_provider(crate::crypto())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        Arc::new(match bundle {
            Some(bundle) => b
                .with_client_auth_cert(
                    certs::parse_chain(bundle.cert_pem.as_bytes()).unwrap(),
                    certs::parse_key(bundle.key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => b.with_no_client_auth(),
        })
    }

    #[test]
    fn issue_and_verify_client_certificates() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        let bundle = issue_client(&c, "alice", 30).unwrap();
        let der = pem_to_der(&bundle.cert_pem).unwrap();
        assert_eq!(client_name_from_cert(&der).as_deref(), Some("alice"));
        assert_eq!(bundle.fingerprint, cert_fingerprint(&der));
        assert_eq!(bundle.ca_pem, client_ca_pem(&c).unwrap());
        let info = certs::info(&der).unwrap();
        let days = (info.not_after - gate_core::now() as i64) / 86_400;
        assert!((29..=30).contains(&days), "{days}");
        let key_mode = std::fs::metadata(d.path().join("tls/client-ca.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);

        // The server's config asks for client certificates from this CA.
        let tls = crate::tls::Tls::start(&c, None, None).unwrap();
        let server = tls.server_config().unwrap();
        let server_ca = tls.ca_pem().unwrap();

        let (sc, _) = handshake(
            server.clone(),
            client_config(&server_ca, Some(&bundle)),
            "localhost",
        )
        .unwrap();
        let peer = sc.peer_certificates().unwrap();
        assert_eq!(
            client_name_from_cert(peer[0].as_ref()).as_deref(),
            Some("alice")
        );

        // No certificate is let through; the route decides.
        let (sc, _) =
            handshake(server.clone(), client_config(&server_ca, None), "localhost").unwrap();
        assert!(sc.peer_certificates().is_none());

        // A certificate from another vault-gate's client CA is refused.
        let other = tempfile::tempdir().unwrap();
        let stranger = issue_client(&cfg(other.path()), "mallory", 30).unwrap();
        assert!(
            handshake(
                server.clone(),
                client_config(&server_ca, Some(&stranger)),
                "localhost"
            )
            .is_err()
        );
    }

    #[test]
    fn refuses_bad_names_and_lifetimes() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        assert!(issue_client(&c, "../alice", 30).is_err());
        assert!(issue_client(&c, "alice", 0).is_err());
        assert!(issue_client(&c, "alice", MAX_CLIENT_DAYS + 1).is_err());
        // The CA is created once and reused.
        let a = client_ca_pem(&c).unwrap();
        assert_eq!(a, client_ca_pem(&c).unwrap());
    }
}
