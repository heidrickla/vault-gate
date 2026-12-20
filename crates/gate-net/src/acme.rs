//! ACME (RFC 8555) with instant-acme: the account, one order per renewal with the configured
//! challenge, and the CAA pin (RFC 8657) that ties issuance to the account. instant-acme's HTTP
//! goes through the same blocking ureq client as the DNS providers, so a private ACME server's
//! root (`tls.acme.ca_bundle`) is trusted the same way everywhere.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use gate_core::config::{AcmeChallenge, Config};
use gate_core::plugin::{DnsProvider, Secrets};
use gate_core::{Error, Result, fsio};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    ExternalAccountKey, HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, CustomExtension, DistinguishedName};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};

use crate::certs::{self, rcgen_err};
use crate::{http, invalid};

pub(crate) const ACCOUNT_FILE: &str = "acme-account.json";
/// The chain, its key and its issuance record, in one file written in one step.
pub(crate) const CERT_FILE: &str = "acme.pem";
/// The largest account file, read or written.
const ACCOUNT_MAX_BYTES: u64 = 64 * 1024;
/// The most CA identities a directory may name for the CAA pin.
const MAX_CAA_IDENTITIES: usize = 16;
/// The PEM label of the issuance record that follows the chain and key in `CERT_FILE`.
const ISSUANCE_LABEL: &str = "VAULT-GATE ACME ISSUANCE";

/// Challenge answers the server hands out while an order is open: http-01 key authorizations by
/// token, and tls-alpn-01 certificates by name.
#[derive(Debug, Default)]
pub(crate) struct Challenges {
    pub http01: Mutex<HashMap<String, String>>,
    pub alpn: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

/// The certificate a tls-alpn-01 validation connection is shown for `domain` (RFC 8737): a
/// self-signed certificate for that one name with the critical acmeIdentifier extension holding
/// the SHA-256 of the key authorization.
pub(crate) fn add_alpn_challenge(ch: &Challenges, domain: &str, key_auth: &str) -> Result<()> {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(key_auth.as_bytes());
    let key = certs::p256()?;
    let mut p = CertificateParams::new(vec![domain.to_string()])
        .map_err(rcgen_err("tls-alpn-01 certificate"))?;
    p.custom_extensions = vec![CustomExtension::new_acme_identifier(&digest)];
    let cert = p
        .self_signed(&key)
        .map_err(rcgen_err("tls-alpn-01 certificate"))?;
    let pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let ck = certs::certified_key_generated(vec![cert.der().clone()], &pkcs8)?;
    if let Ok(mut m) = ch.alpn.write() {
        m.insert(domain.to_ascii_lowercase(), ck);
    }
    Ok(())
}

pub(crate) fn remove_alpn_challenge(ch: &Challenges, domain: &str) {
    if let Ok(mut m) = ch.alpn.write() {
        m.remove(&domain.to_ascii_lowercase());
    }
}

/// The directory URL for `tls.acme.directory`: a known CA's name or a URL. Plain `http://` is
/// accepted only on the loopback address, for a test server such as Pebble.
pub(crate) fn directory_url(name: &str) -> Result<String> {
    if let Some(u) = gate_core::config::acme_directory_url(name) {
        return Ok(u.to_string());
    }
    if name.starts_with("https://") {
        return Ok(name.to_string());
    }
    if let Some(rest) = name.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or("");
        let host = if rest.starts_with('[') {
            rest.split(']').next().unwrap_or("").trim_start_matches('[')
        } else {
            host
        };
        if matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Ok(name.to_string());
        }
    }
    Err(invalid(format!(
        "tls.acme.directory {name:?} is neither a known CA (letsencrypt, letsencrypt-staging, zerossl, buypass, buypass-staging, google, google-staging) nor an https:// URL"
    )))
}

/// The names on the ACME certificate: `tls.acme.domains`, or the public URL's host.
pub(crate) fn domains(cfg: &Config) -> Result<Vec<String>> {
    let raw = if cfg.tls.acme.domains.is_empty() {
        vec![cfg.public_host()]
    } else {
        cfg.tls.acme.domains.clone()
    };
    let mut out = Vec::new();
    for d in raw {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.parse::<std::net::IpAddr>().is_ok() || d == "localhost" || !d.contains('.') {
            return Err(invalid(format!(
                "ACME needs public DNS names; {d:?} is not one (set server.public_url or tls.acme.domains)"
            )));
        }
        if !certs::valid_name(&d) {
            return Err(invalid(format!("not a DNS name: {d:?}")));
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    Ok(out)
}

/// The account as stored in `<state_dir>/tls/acme-account.json`.
#[derive(Debug, Serialize, Deserialize)]
struct Stored {
    directory: String,
    account_url: String,
    caa_identities: Vec<String>,
    /// instant-acme's credentials (the account key, PKCS#8, and the directory).
    credentials: serde_json::Value,
}

fn account_path(cfg: &Config) -> PathBuf {
    cfg.paths.tls_dir().join(ACCOUNT_FILE)
}

fn load_stored(cfg: &Config) -> Result<Option<Stored>> {
    let path = account_path(cfg);
    match fsio::read_capped(&path, ACCOUNT_MAX_BYTES)? {
        None => Ok(None),
        Some(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| invalid(format!("{}: {e}", path.display()))),
    }
}

fn save_stored(cfg: &Config, stored: &Stored) -> Result<()> {
    fsio::ensure_dir(&cfg.paths.tls_dir(), 0o700)?;
    let text = serde_json::to_vec_pretty(stored).map_err(|e| Error::Backend(e.to_string()))?;
    fsio::write_capped(&account_path(cfg), &text, 0o600, ACCOUNT_MAX_BYTES)
}

/// A certificate fresh from the CA, with the directory and account that ordered it.
pub(crate) struct Issued {
    pub chain_pem: String,
    pub key_pem: String,
    pub directory: String,
    pub account_url: String,
}

/// What binds a stored certificate to where it came from: the leaf's and its public key's
/// SHA-256 (`certs::fingerprint`), the directory (as `directory_url` gives it) and the account
/// that ordered it. It is kept in `acme.pem` after the chain and key, so the one atomic write
/// that publishes a certificate publishes its record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Issuance {
    pub leaf: String,
    pub key: String,
    pub directory: String,
    pub account_url: String,
}

impl Issuance {
    fn block(&self) -> Result<String> {
        let json = serde_json::to_vec(self).map_err(|e| Error::Backend(e.to_string()))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json);
        let mut out = format!("-----BEGIN {ISSUANCE_LABEL}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str(&format!("-----END {ISSUANCE_LABEL}-----\n"));
        Ok(out)
    }

    /// The one record in a `CERT_FILE` text.
    fn parse(text: &str) -> Result<Self> {
        let begin = format!("-----BEGIN {ISSUANCE_LABEL}-----");
        let end = format!("-----END {ISSUANCE_LABEL}-----");
        let mut parts = text.split(begin.as_str());
        parts.next();
        let (Some(rest), None) = (parts.next(), parts.next()) else {
            return Err(invalid("not exactly one issuance record"));
        };
        let body = rest
            .split_once(end.as_str())
            .map(|(b, _)| b)
            .ok_or_else(|| invalid("the issuance record has no end"))?;
        let b64: String = body.split_whitespace().collect();
        let json = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| invalid(format!("the issuance record: {e}")))?;
        serde_json::from_slice(&json).map_err(|e| invalid(format!("the issuance record: {e}")))
    }
}

/// Publish a certificate fresh from the CA: its chain, key and issuance record in one atomic
/// write, after checking that the key matches the leaf. Nothing serves it until `select`
/// accepts it.
pub(crate) fn store(cfg: &Config, issued: &Issued) -> Result<()> {
    let chain = certs::parse_chain(issued.chain_pem.as_bytes())?;
    let key = certs::parse_key(issued.key_pem.as_bytes())?;
    certs::certified_key(chain.clone(), &key)?;
    let leaf = certs::info(chain[0].as_ref())?;
    let record = Issuance {
        leaf: certs::fingerprint(chain[0].as_ref()),
        key: leaf.key_fingerprint,
        directory: issued.directory.clone(),
        account_url: issued.account_url.clone(),
    };
    let text = format!("{}{}{}", issued.chain_pem, issued.key_pem, record.block()?);
    fsio::ensure_dir(&cfg.paths.tls_dir(), 0o700)?;
    certs::write_pem(&cfg.paths.tls_dir().join(CERT_FILE), &text, 0o600)
}

/// A stored certificate that passed `select`'s check.
pub(crate) struct Selected {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Arc<CertifiedKey>,
    pub info: certs::Info,
    pub record: Issuance,
}

impl Selected {
    /// Whether the certificate is due for renewal now: see `due_at`.
    pub fn due(&self, renew_days: u32) -> bool {
        due_at(
            self.info.not_before,
            self.info.not_after,
            renew_days,
            gate_core::now() as i64,
        )
    }
}

/// Whether a certificate valid from `not_before` to `not_after` is due at `now`: less time
/// left than `renew_days`, or than a third of its lifetime when that is shorter
/// (`tls::due_window_secs`), so a CA's short-lived certificate is not due when it arrives.
pub(crate) fn due_at(not_before: i64, not_after: i64, renew_days: u32, now: i64) -> bool {
    let window = crate::tls::due_window_secs(
        u64::try_from(not_before).unwrap_or(0),
        u64::try_from(not_after).unwrap_or(0),
        u64::from(renew_days),
    );
    not_after - now < window as i64
}

/// What the ACME source may serve.
pub(crate) enum Selection {
    /// The stored certificate passed the check.
    Serve(Box<Selected>),
    /// There is no stored certificate yet.
    Missing,
    /// The stored certificate may not be served, for this reason; a new one is ordered.
    Refused(String),
}

/// The one check every path to serving a stored ACME certificate goes through: its issuance
/// record must name this leaf and its key, the key must match the leaf, the record's directory
/// must be the configured one and its account the one stored here for that directory, and the
/// certificate must be unexpired and cover the configured names. An account that is absent,
/// unreadable or another directory's is unknown, which refuses the certificate: it is ordered
/// again, not trusted.
pub(crate) fn select(cfg: &Config) -> Result<Selection> {
    let dir = directory_url(&cfg.tls.acme.directory)?;
    let names = domains(cfg)?;
    let path = cfg.paths.tls_dir().join(CERT_FILE);
    let refused = |why: String| Ok(Selection::Refused(format!("{}: {why}", path.display())));
    let text = match certs::read_pem(&path) {
        Ok(None) => return Ok(Selection::Missing),
        Ok(Some(b)) => match String::from_utf8(b) {
            Ok(t) => t,
            Err(_) => return refused("not PEM text".into()),
        },
        Err(e) => return refused(e.to_string()),
    };
    let parsed = (|| {
        let chain = certs::parse_chain(text.as_bytes())?;
        let key = certs::parse_key(text.as_bytes())?;
        let record = Issuance::parse(&text)?;
        let info = certs::info(chain[0].as_ref())?;
        Ok::<_, Error>((chain, key, record, info))
    })();
    let (chain, key, record, info) = match parsed {
        Ok(x) => x,
        Err(e) => return refused(e.to_string()),
    };
    if record.leaf != certs::fingerprint(chain[0].as_ref()) || record.key != info.key_fingerprint {
        return refused("its issuance record is for another certificate".into());
    }
    let key = match certs::certified_key(chain.clone(), &key) {
        Ok(k) => k,
        Err(e) => return refused(e.to_string()),
    };
    if record.directory != dir {
        return refused(format!("issued from {}, not {dir}", record.directory));
    }
    match load_stored(cfg) {
        Ok(Some(a)) if a.directory == dir && a.account_url == record.account_url => {}
        Ok(Some(a)) if a.directory == dir => {
            return refused(format!(
                "ordered by account {}, not this directory's account {}",
                record.account_url, a.account_url
            ));
        }
        Ok(_) => return refused(format!("{dir} has no account here to have ordered it")),
        Err(e) => return refused(format!("its account is unknown: {e}")),
    }
    if info.not_after <= gate_core::now() as i64 {
        return refused("expired".into());
    }
    if !names
        .iter()
        .all(|n| info.names.iter().any(|h| h.eq_ignore_ascii_case(n)))
    {
        return refused(format!("does not cover {}", names.join(", ")));
    }
    Ok(Selection::Serve(Box::new(Selected {
        chain,
        key,
        info,
        record,
    })))
}

fn acme_err(what: &'static str) -> impl Fn(instant_acme::Error) -> Error {
    move |e| Error::Backend(format!("{what}: {e}"))
}

/// instant-acme's HTTP over the shared blocking client, which decides direct or proxied for
/// each endpoint the directory names, not once for the directory. The calls block the private
/// runtime's only thread, which has nothing else to do.
struct UreqHttp(http::Client);

impl HttpClient for UreqHttp {
    fn request(
        &self,
        req: ::http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<BytesResponse, instant_acme::Error>> + Send>>
    {
        let agent = self.0.clone();
        Box::pin(async move {
            let other = |e: String| instant_acme::Error::Other(Box::new(std::io::Error::other(e)));
            let (parts, mut body) = req.into_parts();
            let mut data = Vec::new();
            while let Some(frame) =
                std::future::poll_fn(|cx| http_body::Body::poll_frame(Pin::new(&mut body), cx))
                    .await
            {
                if let Ok(Ok(d)) = frame.map(|f| f.into_data()) {
                    data.extend_from_slice(&d);
                }
            }
            let headers: Vec<(String, String)> = parts
                .headers
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_string(),
                        String::from_utf8_lossy(v.as_bytes()).into_owned(),
                    )
                })
                .collect();
            let refs: Vec<(&str, &str)> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let rsp = http::send(
                &agent,
                "ACME",
                parts.method.as_str(),
                &parts.uri.to_string(),
                &refs,
                &data,
                &[],
            )
            .map_err(|e| other(e.to_string()))?;
            let mut b = ::http::Response::builder().status(rsp.status);
            for (k, v) in &rsp.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            let (parts, ()) = b.body(()).map_err(|e| other(e.to_string()))?.into_parts();
            Ok(BytesResponse {
                parts,
                body: Box::new(Bytes::from(rsp.body)),
            })
        })
    }
}

fn extra_roots(cfg: &Config) -> Result<Vec<CertificateDer<'static>>> {
    let p = &cfg.tls.acme.ca_bundle;
    if p.as_os_str().is_empty() {
        return Ok(Vec::new());
    }
    let b = fsio::read_capped(p, certs::MAX_PEM_BYTES)?
        .ok_or_else(|| Error::NotFound(format!("tls.acme.ca_bundle {}", p.display())))?;
    certs::parse_chain(&b).map_err(|e| invalid(format!("{}: {e}", p.display())))
}

fn decode_b64(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let s = s.trim();
    for engine in [URL_SAFE_NO_PAD, URL_SAFE, STANDARD, STANDARD_NO_PAD] {
        if let Ok(b) = engine.decode(s) {
            return Ok(b);
        }
    }
    Err(invalid("the EAB HMAC key is not base64"))
}

/// The CA identities (CAA issuer domains) for a directory: the known CA's, or the directory's
/// own `meta.caaIdentities`.
fn caa_identities(cfg: &Config, agent: &http::Client, dir_url: &str) -> Result<Vec<String>> {
    if let Some(k) = crate::tls::known_caa_identity(&cfg.tls.acme.directory)
        .or_else(|| crate::tls::known_caa_identity(dir_url))
    {
        return Ok(vec![k.to_string()]);
    }
    let r = http::send(agent, "ACME directory", "GET", dir_url, &[], &[], &[])?;
    if !r.ok() {
        return Err(Error::Backend(format!(
            "ACME directory {dir_url}: HTTP {}",
            r.status
        )));
    }
    let ids: Vec<String> = r.json()?["meta"]["caaIdentities"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_ascii_lowercase))
                .collect()
        })
        .unwrap_or_default();
    // They become CAA issuer domains, and are kept in the account file.
    if ids.len() > MAX_CAA_IDENTITIES
        || ids
            .iter()
            .any(|d| d.starts_with("*.") || !certs::valid_name(d))
    {
        return Err(Error::Backend(format!(
            "ACME directory {dir_url}: meta.caaIdentities is not a list of at most {MAX_CAA_IDENTITIES} domain names"
        )));
    }
    Ok(ids)
}

async fn account(
    cfg: &Config,
    secrets: Option<&dyn Secrets>,
    agent: &http::Client,
    dir_url: &str,
) -> Result<(Account, Stored)> {
    let path = account_path(cfg);
    let set_aside = |why: &str| -> Result<()> {
        let old = path.with_extension(format!("json.{why}-{}", gate_core::now()));
        std::fs::rename(&path, &old).map_err(|e| Error::io(path.display(), e))?;
        eprintln!(
            "vault-gate: tls: the ACME account file is set aside as {}",
            old.display()
        );
        Ok(())
    };
    let existing = match load_stored(cfg) {
        Ok(s) => s,
        // Unknown: a new account orders the certificate.
        Err(e) => {
            eprintln!("vault-gate: tls: the ACME account cannot be read: {e}");
            set_aside("unreadable")?;
            None
        }
    };
    if let Some(stored) = existing {
        if stored.directory == dir_url {
            let creds: AccountCredentials = serde_json::from_value(stored.credentials.clone())
                .map_err(|e| invalid(format!("{}: {e}", path.display())))?;
            let acct = Account::builder_with_http(Box::new(UreqHttp(agent.clone())))
                .from_credentials(creds)
                .await
                .map_err(acme_err("ACME account"))?;
            return Ok((acct, stored));
        }
        eprintln!("vault-gate: tls: the ACME directory changed; keeping the old account");
        set_aside("old")?;
    }
    let a = &cfg.tls.acme;
    let eab = if a.eab_kid.is_empty() {
        if matches!(
            a.directory.as_str(),
            "zerossl" | "google" | "google-staging"
        ) {
            return Err(invalid(format!(
                "{} needs external account binding: set tls.acme.eab_kid and tls.acme.eab_hmac (see docs/TLS-AND-DNS.md)",
                a.directory
            )));
        }
        None
    } else {
        let r = a.eab_hmac.as_ref().ok_or_else(|| {
            invalid("tls.acme.eab_kid is set but tls.acme.eab_hmac (the HMAC key's secret) is not")
        })?;
        let s = secrets
            .ok_or_else(|| invalid("the EAB HMAC key needs the secret store"))?
            .resolve(r)?;
        Some(ExternalAccountKey::new(a.eab_kid.clone(), &decode_b64(&s)?))
    };
    let caa = caa_identities(cfg, agent, dir_url)?;
    let contact = format!("mailto:{}", a.email);
    let contacts: Vec<&str> = if a.email.is_empty() {
        Vec::new()
    } else {
        vec![contact.as_str()]
    };
    let (acct, creds) = Account::builder_with_http(Box::new(UreqHttp(agent.clone())))
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            dir_url.to_string(),
            eab.as_ref(),
        )
        .await
        .map_err(acme_err("ACME account creation"))?;
    let stored = Stored {
        directory: dir_url.to_string(),
        account_url: acct.id().to_string(),
        caa_identities: caa,
        credentials: serde_json::to_value(&creds).map_err(|e| Error::Backend(e.to_string()))?,
    };
    save_stored(cfg, &stored)?;
    eprintln!(
        "vault-gate: tls: ACME account {} created at {dir_url}",
        stored.account_url
    );
    Ok((acct, stored))
}

/// Each certificate name's base (`*.example.com` -> `example.com`) and whether it has a
/// wildcard.
fn caa_names(domains: &[String]) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for d in domains {
        match d.strip_prefix("*.") {
            Some(base) => {
                out.insert(base.to_string(), true);
            }
            None => {
                out.entry(d.clone()).or_insert(false);
            }
        }
    }
    out
}

fn caa_set(values: &[String]) -> BTreeSet<String> {
    values
        .iter()
        .map(|v| match crate::dns::parse_caa(v) {
            Ok(c) => c.normalized(),
            Err(_) => v.trim().to_string(),
        })
        .collect()
}

/// Make each name's CAA records exactly the pinned set; returns the names that had to change.
fn ensure_caa(cfg: &Config, dns: &dyn DnsProvider, stored: &Stored) -> Result<Vec<String>> {
    if stored.caa_identities.is_empty() {
        return Err(invalid(format!(
            "the ACME directory {} lists no caaIdentities, so there is nothing to pin CAA to; turn tls.acme.caa_pin off",
            stored.directory
        )));
    }
    let mut changed = Vec::new();
    for (name, wildcard) in caa_names(&domains(cfg)?) {
        let want = crate::tls::caa_values(
            &stored.caa_identities,
            &stored.account_url,
            cfg.tls.acme.challenge,
            wildcard,
        );
        let same = match dns.records(&name, "CAA") {
            Ok(have) => caa_set(&have) == caa_set(&want),
            Err(_) => false,
        };
        if !same {
            dns.set_caa(&name, &want)?;
            changed.push(name);
        }
    }
    Ok(changed)
}

/// Check the CAA pin against the stored account, restoring it where it changed. `None` when
/// the configured directory has no account here yet: an account kept from another directory is
/// never pinned (the next order makes the account and sets the pin).
pub(crate) fn caa_upkeep(cfg: &Config, dns: &dyn DnsProvider) -> Result<Option<Vec<String>>> {
    let dir = directory_url(&cfg.tls.acme.directory)?;
    match load_stored(cfg)? {
        Some(stored) if stored.directory == dir => ensure_caa(cfg, dns, &stored).map(Some),
        _ => Ok(None),
    }
}

/// Order a certificate for the configured names. Blocking: runs on a private runtime.
pub(crate) fn issue(
    cfg: &Config,
    secrets: Option<&dyn Secrets>,
    dns: Option<&dyn DnsProvider>,
    ch: &Challenges,
    propagation: &(dyn Fn(&str, &str) -> Result<()> + Send + Sync),
) -> Result<Issued> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| Error::Backend(format!("ACME runtime: {e}")))?;
    rt.block_on(issue_async(cfg, secrets, dns, ch, propagation))
}

/// What has to be undone when an order ends.
#[derive(Default)]
struct Cleanup {
    tokens: Vec<String>,
    alpn: Vec<String>,
    txt: Vec<(String, String)>,
}

async fn issue_async(
    cfg: &Config,
    secrets: Option<&dyn Secrets>,
    dns: Option<&dyn DnsProvider>,
    ch: &Challenges,
    propagation: &(dyn Fn(&str, &str) -> Result<()> + Send + Sync),
) -> Result<Issued> {
    let dir_url = directory_url(&cfg.tls.acme.directory)?;
    let names = domains(cfg)?;
    let challenge = cfg.tls.acme.challenge;
    if challenge != AcmeChallenge::Dns01 && names.iter().any(|n| n.starts_with("*.")) {
        return Err(invalid("wildcard names need the dns-01 challenge"));
    }
    if challenge == AcmeChallenge::Dns01 && dns.is_none() {
        return Err(invalid("the dns-01 challenge needs a [dns] provider"));
    }
    let agent = http::Client::new(&extra_roots(cfg)?, &http::Egress::from_config(cfg)?);
    let (acct, stored) = account(cfg, secrets, &agent, &dir_url).await?;
    if cfg.tls.acme.caa_pin {
        let dns = dns.ok_or_else(|| invalid("tls.acme.caa_pin needs a DNS provider"))?;
        for name in ensure_caa(cfg, dns, &stored)? {
            eprintln!("vault-gate: tls: CAA pin set on {name}");
        }
    }
    let ids: Vec<Identifier> = names.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = acct
        .new_order(&NewOrder::new(&ids))
        .await
        .map_err(acme_err("ACME order"))?;
    let mut cleanup = Cleanup::default();
    let result = async {
        let mut authzs = order.authorizations();
        while let Some(a) = authzs.next().await {
            let mut authz = a.map_err(acme_err("ACME authorization"))?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                s => return Err(Error::Backend(format!("ACME authorization is {s:?}"))),
            }
            let base = match &authz.identifier().identifier {
                Identifier::Dns(d) => d.to_ascii_lowercase(),
                other => {
                    return Err(Error::Backend(format!(
                        "ACME authorization for an unexpected identifier {other:?}"
                    )));
                }
            };
            let kind = match challenge {
                AcmeChallenge::Http01 => ChallengeType::Http01,
                AcmeChallenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
                AcmeChallenge::Dns01 => ChallengeType::Dns01,
            };
            let mut c = authz.challenge(kind.clone()).ok_or_else(|| {
                Error::Backend(format!("the CA offers no {kind:?} challenge for {base}"))
            })?;
            let ka = c.key_authorization();
            match challenge {
                AcmeChallenge::Http01 => {
                    if let Ok(mut m) = ch.http01.lock() {
                        m.insert(c.token.clone(), ka.as_str().to_string());
                    }
                    cleanup.tokens.push(c.token.clone());
                }
                AcmeChallenge::TlsAlpn01 => {
                    add_alpn_challenge(ch, &base, ka.as_str())?;
                    cleanup.alpn.push(base.clone());
                }
                AcmeChallenge::Dns01 => {
                    let dns = dns.ok_or_else(|| invalid("dns-01 needs a DNS provider"))?;
                    let name = format!("_acme-challenge.{base}");
                    let value = ka.dns_value();
                    let id = dns.set_txt(&name, &value)?;
                    cleanup.txt.push((name.clone(), id));
                    propagation(&name, &value)?;
                }
            }
            c.set_ready().await.map_err(acme_err("ACME challenge"))?;
        }
        let poll = RetryPolicy::new()
            .initial_delay(Duration::from_millis(250))
            .backoff(2.0)
            .timeout(Duration::from_secs(300));
        let status = order
            .poll_ready(&poll)
            .await
            .map_err(acme_err("ACME validation"))?;
        if status != OrderStatus::Ready {
            return Err(Error::Backend(format!(
                "ACME order is {status:?} after validation"
            )));
        }
        let key = certs::p256()?;
        let mut params = CertificateParams::new(names.clone()).map_err(rcgen_err("CSR"))?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&key).map_err(rcgen_err("CSR"))?;
        order
            .finalize_csr(csr.der())
            .await
            .map_err(acme_err("ACME finalize"))?;
        let mut chain = order
            .poll_certificate(&poll)
            .await
            .map_err(acme_err("ACME certificate"))?;
        if !chain.ends_with('\n') {
            chain.push('\n');
        }
        Ok(Issued {
            chain_pem: chain,
            key_pem: key.serialize_pem(),
            directory: dir_url.clone(),
            account_url: stored.account_url.clone(),
        })
    }
    .await;
    if let Ok(mut m) = ch.http01.lock() {
        for t in &cleanup.tokens {
            m.remove(t);
        }
    }
    for d in &cleanup.alpn {
        remove_alpn_challenge(ch, d);
    }
    if let Some(dns) = dns {
        for (name, id) in &cleanup.txt {
            if let Err(e) = dns.clear_txt(name, id) {
                eprintln!("vault-gate: tls: could not remove the TXT record at {name}: {e}");
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply, Req};
    use crate::tls::Tls;
    use gate_core::config::{SecretRef, TlsSource};
    use rcgen::{BasicConstraints, IsCa, Issuer, KeyPair};
    use serde_json::{Value, json};
    use std::sync::OnceLock;

    #[test]
    fn directories() {
        assert!(
            directory_url("letsencrypt")
                .unwrap()
                .starts_with("https://")
        );
        assert_eq!(
            directory_url("https://ca.example/acme/acme/directory").unwrap(),
            "https://ca.example/acme/acme/directory"
        );
        assert!(directory_url("http://127.0.0.1:14000/dir").is_ok());
        assert!(directory_url("http://[::1]:14000/dir").is_ok());
        assert!(directory_url("http://ca.example/dir").is_err());
        assert!(directory_url("letsencrypt-prod").is_err());
    }

    #[test]
    fn names_for_acme() {
        let mut c = Config::default();
        assert!(domains(&c).is_err(), "localhost is not a public name");
        c.server.public_url = "https://gate.example.com".into();
        assert_eq!(domains(&c).unwrap(), vec!["gate.example.com"]);
        c.tls.acme.domains = vec!["*.Example.com".into(), "example.com.".into()];
        assert_eq!(domains(&c).unwrap(), vec!["*.example.com", "example.com"]);
        let n = caa_names(&domains(&c).unwrap());
        assert_eq!(n.get("example.com"), Some(&true));
        c.tls.acme.domains = vec!["192.0.2.1".into()];
        assert!(domains(&c).is_err());
    }

    #[test]
    fn eab_keys_decode() {
        assert_eq!(decode_b64("aGVsbG8").unwrap(), b"hello");
        assert_eq!(decode_b64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_b64("_-8").unwrap(), [0xff, 0xef]);
        assert!(decode_b64("not base64!").is_err());
    }

    /// A DNS provider that keeps records in memory.
    #[derive(Default)]
    pub(crate) struct MemDns {
        pub txt: Mutex<Vec<(String, String)>>,
        pub cleared: Mutex<Vec<String>>,
        pub caa: Mutex<HashMap<String, Vec<String>>>,
        pub caa_writes: Mutex<usize>,
    }

    impl DnsProvider for MemDns {
        fn name(&self) -> &'static str {
            "memory"
        }
        fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
            self.txt
                .lock()
                .unwrap()
                .push((fqdn.to_string(), value.to_string()));
            Ok(format!("id-{value}"))
        }
        fn clear_txt(&self, _fqdn: &str, id: &str) -> Result<()> {
            self.cleared.lock().unwrap().push(id.to_string());
            Ok(())
        }
        fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
            *self.caa_writes.lock().unwrap() += 1;
            self.caa
                .lock()
                .unwrap()
                .insert(fqdn.to_string(), values.to_vec());
            Ok(())
        }
        fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
            assert_eq!(rtype, "CAA");
            Ok(self
                .caa
                .lock()
                .unwrap()
                .get(fqdn)
                .cloned()
                .unwrap_or_default())
        }
        fn check(&self, _: &str) -> Result<String> {
            Ok("memory".into())
        }
    }

    struct OneSecret;
    impl Secrets for OneSecret {
        fn resolve(&self, r: &SecretRef) -> Result<String> {
            assert_eq!(r.item, "zerossl-eab");
            Ok("c2VjcmV0LWhtYWMta2V5".into())
        }
    }

    /// A minimal ACME server: one account, one order for one name, one challenge of the type
    /// asked for, and a CA that signs whatever CSR it is given.
    struct MockCa {
        challenge: &'static str,
        base: OnceLock<String>,
        tls: OnceLock<Arc<Tls>>,
        dns: Arc<MemDns>,
        issuer: Issuer<'static, KeyPair>,
        ca_pem: String,
        state: Mutex<MockState>,
    }

    #[derive(Default)]
    struct MockState {
        nonce: u64,
        ready: bool,
        cert: Option<String>,
        eab_kid: Option<String>,
        accounts: usize,
        challenge_ok: Option<bool>,
        caa_identities: Option<Vec<String>>,
        /// The CA answers nothing but errors.
        down: bool,
    }

    fn b64(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .unwrap()
    }

    fn jws_payload(req: &Req) -> Value {
        let p = req.json()["payload"].as_str().unwrap_or("").to_string();
        if p.is_empty() {
            return Value::Null;
        }
        serde_json::from_slice(&b64(&p)).unwrap()
    }

    impl MockCa {
        fn new(challenge: &'static str, dns: Arc<MemDns>) -> Arc<Self> {
            let key = certs::p256().unwrap();
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name = DistinguishedName::new();
            p.distinguished_name
                .push(rcgen::DnType::CommonName, "Mock ACME CA");
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = p.self_signed(&key).unwrap();
            Arc::new(Self {
                challenge,
                base: OnceLock::new(),
                tls: OnceLock::new(),
                dns,
                ca_pem: cert.pem(),
                issuer: Issuer::new(p, key),
                state: Mutex::new(MockState::default()),
            })
        }

        fn order(&self, base: &str) -> Value {
            let st = self.state.lock().unwrap();
            let status = if st.cert.is_some() {
                "valid"
            } else if st.ready {
                "ready"
            } else {
                "pending"
            };
            let mut v = json!({
                "status": status,
                "expires": "2099-01-01T00:00:00Z",
                "identifiers": [{"type": "dns", "value": "gate.example.com"}],
                "authorizations": [format!("{base}/authz/1")],
                "finalize": format!("{base}/finalize/1"),
            });
            if st.cert.is_some() {
                v["certificate"] = json!(format!("{base}/cert/1"));
            }
            v
        }

        fn handle(&self, req: &Req) -> Reply {
            let base = self.base.get().unwrap().clone();
            if self.state.lock().unwrap().down {
                return Reply::json(
                    503,
                    json!({"type": "urn:ietf:params:acme:error:serverInternal"}),
                );
            }
            let nonce = {
                let mut st = self.state.lock().unwrap();
                st.nonce += 1;
                format!("nonce-{}", st.nonce)
            };
            let challenge = json!({
                "type": self.challenge,
                "url": format!("{base}/chall/1"),
                "token": "tok-1",
                "status": if self.state.lock().unwrap().ready { "valid" } else { "pending" },
            });
            let reply = match (req.method.as_str(), req.route()) {
                ("GET", "/dir") => Reply::json(
                    200,
                    json!({
                        "newNonce": format!("{base}/nonce"),
                        "newAccount": format!("{base}/acct"),
                        "newOrder": format!("{base}/order"),
                        "meta": {"caaIdentities": self.state.lock().unwrap().caa_identities.clone()
                            .unwrap_or_else(|| vec!["ca.example".into()])},
                    }),
                ),
                (_, "/nonce") => Reply::text(200, ""),
                ("POST", "/acct") => {
                    let payload = jws_payload(req);
                    let mut st = self.state.lock().unwrap();
                    st.accounts += 1;
                    if let Some(eab) = payload.get("externalAccountBinding") {
                        let header: Value =
                            serde_json::from_slice(&b64(eab["protected"].as_str().unwrap()))
                                .unwrap();
                        st.eab_kid = header["kid"].as_str().map(str::to_string);
                    }
                    Reply::json(201, json!({"status": "valid"}))
                        .with("Location", &format!("{base}/acct/1"))
                }
                ("POST", "/order") => {
                    // Each new order starts over: validate, then finalize.
                    {
                        let mut st = self.state.lock().unwrap();
                        st.ready = false;
                        st.cert = None;
                        st.challenge_ok = None;
                    }
                    Reply::json(201, self.order(&base)).with("Location", &format!("{base}/order/1"))
                }
                ("POST", "/order/1") => Reply::json(200, self.order(&base)),
                ("POST", "/authz/1") => Reply::json(
                    200,
                    json!({
                        "identifier": {"type": "dns", "value": "gate.example.com"},
                        "status": if self.state.lock().unwrap().ready { "valid" } else { "pending" },
                        "challenges": [challenge],
                    }),
                ),
                ("POST", "/chall/1") => {
                    // Validate as a CA would, against what vault-gate is serving now.
                    let tls = self.tls.get().unwrap();
                    let ok =
                        match self.challenge {
                            "http-01" => tls
                                .http01("tok-1")
                                .is_some_and(|ka| ka.starts_with("tok-1.")),
                            "dns-01" => self.dns.txt.lock().unwrap().iter().any(|(n, v)| {
                                n == "_acme-challenge.gate.example.com" && v.len() == 43
                            }),
                            "tls-alpn-01" => tls
                                .challenges()
                                .alpn
                                .read()
                                .unwrap()
                                .contains_key("gate.example.com"),
                            _ => false,
                        };
                    let mut st = self.state.lock().unwrap();
                    st.challenge_ok = Some(ok);
                    st.ready = ok;
                    let mut c = challenge.clone();
                    c["status"] = json!(if ok { "valid" } else { "invalid" });
                    Reply::json(200, c)
                }
                ("POST", "/finalize/1") => {
                    let csr = b64(jws_payload(req)["csr"].as_str().unwrap());
                    let params = rcgen::CertificateSigningRequestParams::from_der(
                        &rustls::pki_types::CertificateSigningRequestDer::from(csr),
                    )
                    .unwrap();
                    let cert = params.signed_by(&self.issuer).unwrap();
                    self.state.lock().unwrap().cert =
                        Some(format!("{}{}", cert.pem(), self.ca_pem));
                    Reply::json(200, self.order(&base))
                }
                ("POST", "/cert/1") => {
                    let pem = self.state.lock().unwrap().cert.clone().unwrap();
                    Reply::text(200, &pem).with("Content-Type", "application/pem-certificate-chain")
                }
                _ => Reply::json(404, json!({"type": "urn:ietf:params:acme:error:malformed"})),
            };
            reply.with("Replay-Nonce", &nonce)
        }
    }

    fn run_order(challenge: AcmeChallenge, name: &'static str, eab: bool) {
        let dns = Arc::new(MemDns::default());
        let ca = MockCa::new(name, dns.clone());
        let server = {
            let ca = ca.clone();
            MockServer::start(move |req| ca.handle(req))
        };
        ca.base.set(server.url.clone()).ok().unwrap();

        let d = tempfile::tempdir().unwrap();
        let mut c = Config::default();
        c.paths.state_dir = d.path().to_path_buf();
        c.server.public_url = "https://gate.example.com".into();
        c.tls.source = TlsSource::Acme;
        c.tls.acme.directory = format!("{}/dir", server.url);
        c.tls.acme.challenge = challenge;
        c.tls.acme.caa_pin = true;
        c.tls.acme.email = "alice@example.com".into();
        c.dns.provider = "memory".into();
        if eab {
            c.tls.acme.eab_kid = "kid-1".into();
            c.tls.acme.eab_hmac = Some(SecretRef {
                item: "zerossl-eab".into(),
                field: "password".into(),
            });
        }
        let secrets: Arc<dyn Secrets> = Arc::new(OneSecret);
        let mut tls = Tls::start(&c, Some(secrets), Some(dns.clone())).unwrap();
        let propagated = Arc::new(Mutex::new(Vec::new()));
        {
            let p = propagated.clone();
            Arc::get_mut(&mut tls)
                .unwrap()
                .set_propagation(move |n, v| {
                    p.lock().unwrap().push((n.to_string(), v.to_string()));
                    Ok(())
                });
        }
        ca.tls.set(tls.clone()).ok().unwrap();
        assert!(tls.status().subject.contains("placeholder"));

        tls.maintain_once().unwrap();

        let st = tls.status();
        assert_eq!(st.issuer, "CN=Mock ACME CA");
        assert_eq!(st.names, vec!["gate.example.com"]);
        assert_eq!(ca.state.lock().unwrap().challenge_ok, Some(true));
        // Challenge answers are gone once the order ends.
        assert!(tls.http01("tok-1").is_none());
        assert!(tls.challenges().alpn.read().unwrap().is_empty());
        if challenge == AcmeChallenge::Dns01 {
            assert_eq!(propagated.lock().unwrap().len(), 1);
            assert_eq!(dns.cleared.lock().unwrap().len(), 1);
        }

        // The account and certificate are stored privately.
        use std::os::unix::fs::PermissionsExt;
        for f in [ACCOUNT_FILE, CERT_FILE] {
            let m = std::fs::metadata(d.path().join("tls").join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600, "{f}");
        }
        let stored = load_stored(&c).unwrap().unwrap();
        assert_eq!(stored.account_url, format!("{}/acct/1", server.url));
        assert_eq!(stored.caa_identities, vec!["ca.example"]);

        // The CAA pin names the CA from the directory's meta, the account and the method.
        let caa = dns
            .caa
            .lock()
            .unwrap()
            .get("gate.example.com")
            .cloned()
            .unwrap();
        assert_eq!(
            caa,
            crate::tls::caa_values(
                &["ca.example".to_string()],
                &stored.account_url,
                challenge,
                false
            )
        );
        assert_eq!(*dns.caa_writes.lock().unwrap(), 1);
        if eab {
            assert_eq!(ca.state.lock().unwrap().eab_kid.as_deref(), Some("kid-1"));
        }

        // Not due again: nothing ordered. A changed CAA set is restored by upkeep.
        tls.maintain_once().unwrap();
        assert_eq!(ca.state.lock().unwrap().accounts, 1);
        dns.caa.lock().unwrap().insert(
            "gate.example.com".into(),
            vec!["0 issue \"other.example\"".into()],
        );
        assert_eq!(
            caa_upkeep(&c, &*dns).unwrap().unwrap(),
            vec!["gate.example.com"]
        );
        assert_eq!(*dns.caa_writes.lock().unwrap(), 2);
        assert_eq!(
            caa_upkeep(&c, &*dns).unwrap().unwrap(),
            Vec::<String>::new()
        );

        // A restart serves the stored certificate, not a placeholder.
        let again = Tls::start(&c, None, Some(dns.clone())).unwrap();
        assert_eq!(again.status().issuer, "CN=Mock ACME CA");
    }

    #[test]
    fn order_with_http_01() {
        run_order(AcmeChallenge::Http01, "http-01", false);
    }

    #[test]
    fn order_with_dns_01_and_eab() {
        run_order(AcmeChallenge::Dns01, "dns-01", true);
    }

    #[test]
    fn order_with_tls_alpn_01() {
        run_order(AcmeChallenge::TlsAlpn01, "tls-alpn-01", false);
    }

    /// A mock CA serving on its own address, as one ACME directory.
    fn mock_directory(dns: &Arc<MemDns>) -> (Arc<MockCa>, MockServer) {
        let ca = MockCa::new("http-01", dns.clone());
        let server = {
            let ca = ca.clone();
            MockServer::start(move |req| ca.handle(req))
        };
        ca.base.set(server.url.clone()).ok().unwrap();
        (ca, server)
    }

    fn start_with(c: &Config, ca: &MockCa, dns: &Arc<MemDns>) -> Arc<Tls> {
        let tls = Tls::start(c, None, Some(dns.clone())).unwrap();
        ca.tls.set(tls.clone()).ok().unwrap();
        tls
    }

    /// Two ACME directories (staging and production, say) and a certificate issued from the
    /// first with a CAA pin, the configuration then moved to the second.
    struct Moved {
        c: Config,
        dns: Arc<MemDns>,
        production: Arc<MockCa>,
        production_srv: MockServer,
        staging_acct: String,
        production_acct: String,
        _staging_srv: MockServer,
        _state: tempfile::TempDir,
    }

    impl Moved {
        fn new() -> Self {
            let dns = Arc::new(MemDns::default());
            let (staging, staging_srv) = mock_directory(&dns);
            let (production, production_srv) = mock_directory(&dns);
            let d = tempfile::tempdir().unwrap();
            let mut c = Config::default();
            c.paths.state_dir = d.path().to_path_buf();
            c.server.public_url = "https://gate.example.com".into();
            c.tls.source = TlsSource::Acme;
            c.tls.acme.directory = format!("{}/dir", staging_srv.url);
            c.tls.acme.challenge = AcmeChallenge::Http01;
            c.tls.acme.caa_pin = true;
            c.dns.provider = "memory".into();
            let tls = start_with(&c, &staging, &dns);
            tls.maintain_once().unwrap();
            assert!(staging.state.lock().unwrap().cert.is_some());
            c.tls.acme.directory = format!("{}/dir", production_srv.url);
            let m = Self {
                staging_acct: format!("{}/acct/1", staging_srv.url),
                production_acct: format!("{}/acct/1", production_srv.url),
                c,
                dns,
                production,
                production_srv,
                _staging_srv: staging_srv,
                _state: d,
            };
            assert!(m.pinned_to(&m.staging_acct));
            m
        }

        fn pinned_to(&self, acct: &str) -> bool {
            self.dns
                .caa
                .lock()
                .unwrap()
                .get("gate.example.com")
                .is_some_and(|v| v.iter().any(|r| r.contains(acct)))
        }

        fn orders(&self) -> usize {
            self.production_srv
                .requests()
                .iter()
                .filter(|r| r.method == "POST" && r.route() == "/order")
                .count()
        }
    }

    /// Until the new directory has an account, CAA upkeep has nothing to pin to; it must not
    /// put the old directory's account back.
    #[test]
    fn caa_upkeep_never_pins_another_directorys_account() {
        let m = Moved::new();
        m.dns.caa.lock().unwrap().clear();
        assert!(caa_upkeep(&m.c, &*m.dns).unwrap().is_none());
        assert!(!m.pinned_to(&m.staging_acct));
    }

    /// Moving to another ACME directory (staging to production, say) never serves the old
    /// directory's certificate: the placeholder is served from the start until the new
    /// directory's certificate arrives, and the CAA pin moves to the new account.
    #[test]
    fn a_new_directory_replaces_the_old_certificate() {
        let m = Moved::new();
        let tls = start_with(&m.c, &m.production, &m.dns);
        assert!(tls.status().subject.contains("placeholder"));
        assert!(matches!(Tls::inspect(&m.c), Err(Error::NotFound(_))));
        tls.maintain_once().unwrap();
        assert_eq!(m.orders(), 1);
        assert!(m.production.state.lock().unwrap().cert.is_some());
        assert_eq!(tls.status().issuer, "CN=Mock ACME CA");
        assert!(m.pinned_to(&m.production_acct));
        assert_eq!(
            load_stored(&m.c).unwrap().unwrap().account_url,
            m.production_acct
        );

        // Issued from the configured directory now: a restart serves it and orders nothing.
        let again = Tls::start(&m.c, None, Some(m.dns.clone())).unwrap();
        assert!(!again.status().subject.contains("placeholder"));
        again.maintain_once().unwrap();
        assert_eq!(m.orders(), 1);
    }

    /// One directory, one certificate issued and served.
    struct Served {
        c: Config,
        dns: Arc<MemDns>,
        ca: Arc<MockCa>,
        tls: Arc<Tls>,
        _srv: MockServer,
        _state: tempfile::TempDir,
    }

    impl Served {
        fn new() -> Self {
            let dns = Arc::new(MemDns::default());
            let (ca, srv) = mock_directory(&dns);
            let d = tempfile::tempdir().unwrap();
            let mut c = Config::default();
            c.paths.state_dir = d.path().to_path_buf();
            c.server.public_url = "https://gate.example.com".into();
            c.tls.source = TlsSource::Acme;
            c.tls.acme.directory = format!("{}/dir", srv.url);
            c.tls.acme.challenge = AcmeChallenge::Http01;
            c.dns.provider = "memory".into();
            let tls = start_with(&c, &ca, &dns);
            tls.maintain_once().unwrap();
            assert_eq!(tls.status().issuer, "CN=Mock ACME CA");
            Self {
                c,
                dns,
                ca,
                tls,
                _srv: srv,
                _state: d,
            }
        }

        fn pem(&self) -> std::path::PathBuf {
            self.c.paths.tls_dir().join(CERT_FILE)
        }

        fn restart(&self) -> Arc<Tls> {
            Tls::start(&self.c, None, Some(self.dns.clone())).unwrap()
        }

        fn accounts(&self) -> usize {
            self.ca.state.lock().unwrap().accounts
        }
    }

    /// The account that ordered the certificate is gone: its state is unknown, so the
    /// certificate is not served, at a restart or in the running server, and one is ordered
    /// again with a new account.
    #[test]
    fn a_lost_account_means_ordering_again() {
        let s = Served::new();
        std::fs::remove_file(s.c.paths.tls_dir().join(ACCOUNT_FILE)).unwrap();
        let again = s.restart();
        assert!(again.status().subject.contains("placeholder"));
        assert!(matches!(Tls::inspect(&s.c), Err(Error::NotFound(_))));

        // The running server finds it at its next pass: it withdraws the certificate at once,
        // even while the new order fails...
        s.ca.state.lock().unwrap().down = true;
        assert!(s.tls.maintain_once().is_err());
        assert!(s.tls.status().subject.contains("placeholder"));
        // ...and serves the new one when the order succeeds.
        s.ca.state.lock().unwrap().down = false;
        s.tls.maintain_once().unwrap();
        assert_eq!(s.accounts(), 2);
        assert_eq!(s.tls.status().issuer, "CN=Mock ACME CA");
        assert!(!s.restart().status().subject.contains("placeholder"));
    }

    /// An account file that cannot be read is unknown too: set aside, and a new account orders.
    #[test]
    fn an_unreadable_account_means_ordering_again() {
        let s = Served::new();
        let acct = s.c.paths.tls_dir().join(ACCOUNT_FILE);
        std::fs::write(&acct, "{").unwrap();
        assert!(s.restart().status().subject.contains("placeholder"));
        s.tls.maintain_once().unwrap();
        assert_eq!(s.accounts(), 2);
        assert!(!s.restart().status().subject.contains("placeholder"));
        let aside = std::fs::read_dir(s.c.paths.tls_dir())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".unreadable-")
            })
            .count();
        assert_eq!(aside, 1);
    }

    /// A certificate file without its issuance record, or with a record for another leaf (a
    /// publication that stopped part way, or files put together by hand), is never served.
    #[test]
    fn a_certificate_without_its_own_record_is_not_served() {
        let s = Served::new();
        let text = std::fs::read_to_string(s.pem()).unwrap();
        let record = Issuance::parse(&text).unwrap();
        let cut = text
            .find(&format!("-----BEGIN {ISSUANCE_LABEL}-----"))
            .unwrap();

        std::fs::write(s.pem(), &text[..cut]).unwrap();
        assert!(s.restart().status().subject.contains("placeholder"));
        assert!(matches!(Tls::inspect(&s.c), Err(Error::NotFound(_))));

        let other = Issuance {
            leaf: certs::fingerprint(b"another leaf"),
            ..record.clone()
        };
        std::fs::write(
            s.pem(),
            format!("{}{}", &text[..cut], other.block().unwrap()),
        )
        .unwrap();
        assert!(s.restart().status().subject.contains("placeholder"));

        let other = Issuance {
            account_url: "https://ca.example/acct/other".into(),
            ..record.clone()
        };
        std::fs::write(
            s.pem(),
            format!("{}{}", &text[..cut], other.block().unwrap()),
        )
        .unwrap();
        assert!(s.restart().status().subject.contains("placeholder"));

        // The file as published is served.
        std::fs::write(s.pem(), &text).unwrap();
        assert!(!s.restart().status().subject.contains("placeholder"));
        assert_eq!(Tls::inspect(&s.c).unwrap().issuer, "CN=Mock ACME CA");
    }

    /// Every persisted ACME format is written through the limit its reader applies, so a write
    /// either fits what the next start reads or is refused and leaves the old file.
    #[test]
    fn writes_fit_their_readers() {
        let s = Served::new();
        let text = std::fs::read_to_string(s.pem()).unwrap();
        let k = text.find("-----BEGIN PRIVATE KEY-----").unwrap();
        let r = text
            .find(&format!("-----BEGIN {ISSUANCE_LABEL}-----"))
            .unwrap();
        let record = Issuance::parse(&text).unwrap();
        // A valid chain and key with text around them that takes the file past the limit.
        let big = Issued {
            chain_pem: format!(
                "{}{}",
                "x\n".repeat(certs::MAX_PEM_BYTES as usize / 2),
                &text[..k]
            ),
            key_pem: text[k..r].to_string(),
            directory: record.directory,
            account_url: record.account_url,
        };
        assert!(store(&s.c, &big).is_err());
        assert_eq!(std::fs::read_to_string(s.pem()).unwrap(), text);

        let acct = s.c.paths.tls_dir().join(ACCOUNT_FILE);
        let before = std::fs::read(&acct).unwrap();
        let mut stored = load_stored(&s.c).unwrap().unwrap();
        stored.caa_identities = vec!["c".repeat(ACCOUNT_MAX_BYTES as usize)];
        assert!(save_stored(&s.c, &stored).is_err());
        assert_eq!(std::fs::read(&acct).unwrap(), before);
        assert!(load_stored(&s.c).unwrap().is_some());
    }

    /// A directory whose caaIdentities would not fit the account file (or are not domain names)
    /// is refused before an account is made at the CA.
    #[test]
    fn oversized_caa_identities_are_refused_before_the_account_is_made() {
        let dns = Arc::new(MemDns::default());
        let (ca, srv) = mock_directory(&dns);
        ca.state.lock().unwrap().caa_identities =
            Some((0..5000).map(|i| format!("ca{i}.example")).collect());
        let d = tempfile::tempdir().unwrap();
        let mut c = Config::default();
        c.paths.state_dir = d.path().to_path_buf();
        c.server.public_url = "https://gate.example.com".into();
        c.tls.source = TlsSource::Acme;
        c.tls.acme.directory = format!("{}/dir", srv.url);
        c.tls.acme.challenge = AcmeChallenge::Http01;
        let tls = start_with(&c, &ca, &dns);
        let e = tls.maintain_once().unwrap_err().to_string();
        assert!(e.contains("caaIdentities"), "{e}");
        assert_eq!(ca.state.lock().unwrap().accounts, 0);
    }

    /// The ACME calls go where each endpoint requires, not where the directory did: a
    /// directory on this host's loopback is read directly, and the endpoints it names on
    /// another host go through `server.outbound_proxy`.
    #[test]
    fn acme_endpoints_get_their_own_proxy_decision() {
        let (proxy, seen) = crate::mock::recording_proxy();
        let dns = Arc::new(MemDns::default());
        let ca = MockCa::new("http-01", dns.clone());
        let srv = {
            let ca = ca.clone();
            MockServer::start(move |req| ca.handle(req))
        };
        ca.base.set("https://ca.example.net".into()).ok().unwrap();
        let d = tempfile::tempdir().unwrap();
        let mut c = Config::default();
        c.paths.state_dir = d.path().to_path_buf();
        c.server.public_url = "https://gate.example.com".into();
        c.server.outbound_proxy = format!("http://{proxy}");
        c.tls.source = TlsSource::Acme;
        c.tls.acme.directory = format!("{}/dir", srv.url);
        c.tls.acme.challenge = AcmeChallenge::Http01;
        let tls = start_with(&c, &ca, &dns);
        assert!(tls.maintain_once().is_err(), "the proxy answers nothing");
        let line = seen
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        assert_eq!(line.trim_end(), "CONNECT ca.example.net:443 HTTP/1.1");
        let paths: Vec<String> = srv.requests().into_iter().map(|r| r.path).collect();
        assert!(
            !paths.is_empty() && paths.iter().all(|p| p == "/dir"),
            "{paths:?}"
        );
    }

    #[test]
    fn known_cas_that_need_eab_say_so() {
        let d = tempfile::tempdir().unwrap();
        let mut c = Config::default();
        c.paths.state_dir = d.path().to_path_buf();
        c.server.public_url = "https://gate.example.com".into();
        c.tls.source = TlsSource::Acme;
        c.tls.acme.directory = "zerossl".into();
        let tls = Tls::start(&c, None, None).unwrap();
        let e = tls.maintain_once().unwrap_err().to_string();
        assert!(e.contains("external account binding"), "{e}");
    }
}
