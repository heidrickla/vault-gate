//! The server's certificate. One `Tls` per server: it builds the rustls `ServerConfig` once, with
//! a certificate resolver whose certificate is swapped in place when it is renewed or its files
//! change, so the listener never restarts. The sources (`tls.source`):
//!
//! - `self-signed`: vault-gate's own CA in `<state_dir>/tls/ca.{crt,key}` (ECDSA P-256, ten
//!   years, name-constrained to the server's names) signs a server certificate for the public
//!   host and `tls.names`, valid 397 days and re-issued 30 days before it expires.
//! - `files`: a PEM chain and key the user already has, reloaded when either file changes.
//! - `acme`: any ACME directory, with http-01, tls-alpn-01 or dns-01; the account lives in
//!   `<state_dir>/tls/acme-account.json` and the chain, key and issuance record (the leaf, its
//!   key, and the directory and account that ordered it) in `<state_dir>/tls/acme.pem`. A
//!   stored certificate is served only once `acme::select` accepts it; until then a
//!   placeholder is.
//! - `proxy`: no TLS here; a reverse proxy terminates it.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use gate_core::config::{AcmeChallenge, Config};
use gate_core::plugin::{DnsProvider, Secrets};
use gate_core::{Error, Result, fsio};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Serialize;

pub use gate_core::config::TlsSource;

use crate::acme::{self, Challenges, Issuance, Selection};
use crate::certs::{self, rcgen_err};
use crate::invalid;

/// The ALPN protocol of the tls-alpn-01 challenge (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";
/// Lifetime of the self-signed server certificate: the longest browsers accept.
pub const SELF_SIGNED_DAYS: i64 = 397;
/// The self-signed server certificate is re-issued when fewer days than this remain.
pub const SELF_SIGNED_RENEW_DAYS: i64 = 30;
const CA_YEARS: i64 = 10;
const DAY: i64 = 86_400;

/// What `doctor` and the setup page show about the certificate in use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsStatus {
    pub source: TlsSource,
    pub subject: String,
    pub issuer: String,
    /// Seconds since the Unix epoch; 0 when no certificate is served here (`proxy`).
    pub not_before: u64,
    pub not_after: u64,
    pub names: Vec<String>,
}

/// How long before expiry a certificate counts as due, for a window the person set in days: the
/// window, but never more than a third of the certificate's own lifetime. A fixed number of
/// days says nothing about a certificate that lives for less (a CA that issues one-day
/// certificates), which would be due the moment it arrived.
pub fn due_window_secs(not_before: u64, not_after: u64, window_days: u64) -> u64 {
    (window_days * DAY as u64).min(not_after.saturating_sub(not_before) / 3)
}

impl TlsStatus {
    fn of(source: TlsSource, info: certs::Info) -> Self {
        Self {
            source,
            subject: info.subject,
            issuer: info.issuer,
            not_before: u64::try_from(info.not_before).unwrap_or(0),
            not_after: u64::try_from(info.not_after).unwrap_or(0),
            names: info.names,
        }
    }

    fn none(source: TlsSource) -> Self {
        Self {
            source,
            subject: String::new(),
            issuer: String::new(),
            not_before: 0,
            not_after: 0,
            names: Vec::new(),
        }
    }
}

/// Serves the current certificate, or for a tls-alpn-01 validation connection (ALPN
/// `acme-tls/1`) the challenge certificate for the name asked for.
#[derive(Debug)]
struct CertResolver {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    challenges: Arc<Challenges>,
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let acme = hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == ACME_TLS_ALPN));
        if acme {
            let name = hello.server_name()?.to_ascii_lowercase();
            return self.challenges.alpn.read().ok()?.get(&name).cloned();
        }
        self.current.read().ok()?.clone()
    }
}

/// Waits until a dns-01 TXT record (name, value) is served everywhere.
type Propagation = dyn Fn(&str, &str) -> Result<()> + Send + Sync;

/// The server's TLS state. See the module documentation.
pub struct Tls {
    cfg: Config,
    secrets: Option<Arc<dyn Secrets>>,
    dns: Option<Arc<dyn DnsProvider>>,
    resolver: Arc<CertResolver>,
    server_config: Option<Arc<ServerConfig>>,
    status: RwLock<TlsStatus>,
    /// The self-signed source's CA certificate, PEM.
    ca: RwLock<Option<String>>,
    /// The files source's (mtime, length, inode) for the certificate and key last loaded.
    files_seen: Mutex<Option<[(SystemTime, u64, u64); 2]>>,
    /// What the ACME source serves: the stored certificate with this issuance record, or (for
    /// `None`) the placeholder.
    acme_serving: Mutex<Option<Issuance>>,
    /// When the CAA pin was last checked, seconds since the epoch.
    last_caa: AtomicU64,
    propagation: Box<Propagation>,
}

impl fmt::Debug for Tls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls")
            .field("source", &self.cfg.tls.source)
            .field("status", &self.status())
            .finish()
    }
}

impl Tls {
    /// Load or create the certificate for `cfg.tls.source` and build the server config.
    /// `secrets` resolves the ACME EAB key; `dns` serves dns-01 and the CAA pin. For ACME with
    /// no usable certificate yet, a short-lived placeholder is served until
    /// `spawn_maintenance` (or `maintain_once`) obtains one, since http-01 and tls-alpn-01 need
    /// the server listening first.
    pub fn start(
        cfg: &Config,
        secrets: Option<Arc<dyn Secrets>>,
        dns: Option<Arc<dyn DnsProvider>>,
    ) -> Result<Arc<Tls>> {
        let source = cfg.tls.source;
        let challenges = Arc::new(Challenges::default());
        let resolver = Arc::new(CertResolver {
            current: RwLock::new(None),
            challenges,
        });
        let server_config = if source == TlsSource::Proxy {
            None
        } else {
            Some(build_server_config(cfg, resolver.clone())?)
        };
        let tls = Tls {
            cfg: cfg.clone(),
            secrets,
            dns,
            resolver,
            server_config,
            status: RwLock::new(TlsStatus::none(source)),
            ca: RwLock::new(None),
            files_seen: Mutex::new(None),
            acme_serving: Mutex::new(None),
            last_caa: AtomicU64::new(0),
            propagation: Box::new(|name, value| {
                crate::dns::resolve::wait_for_txt(name, value, Duration::from_secs(600))
            }),
        };
        match source {
            TlsSource::Proxy => {}
            TlsSource::SelfSigned => {
                tls.self_signed_upkeep()?;
            }
            TlsSource::Files => {
                tls.reload_files(true)?;
            }
            TlsSource::Acme => match acme::select(cfg)? {
                Selection::Serve(s) => tls.serve_acme(*s)?,
                Selection::Missing => tls.install_placeholder()?,
                Selection::Refused(why) => {
                    eprintln!(
                        "vault-gate: tls: not serving the stored ACME certificate ({why}); serving a placeholder until a new one is ordered"
                    );
                    tls.install_placeholder()?;
                }
            },
        }
        Ok(Arc::new(tls))
    }

    /// The server config, or `None` for `tls.source = "proxy"`. Its ALPN list is `h2`,
    /// `http/1.1` and, for ACME, `acme-tls/1`; when `clients.mtls` is on it asks for (but does
    /// not require) a client certificate from vault-gate's client CA.
    pub fn server_config(&self) -> Option<Arc<ServerConfig>> {
        self.server_config.clone()
    }

    /// The key authorization for an http-01 token, for `/.well-known/acme-challenge/<token>`.
    pub fn http01(&self, token: &str) -> Option<String> {
        if token.is_empty()
            || token.len() > 256
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return None;
        }
        self.resolver
            .challenges
            .http01
            .lock()
            .ok()?
            .get(token)
            .cloned()
    }

    /// vault-gate's own CA certificate (PEM), for the self-signed source.
    pub fn ca_pem(&self) -> Option<String> {
        self.ca.read().ok()?.clone()
    }

    /// SHA-256 of vault-gate's own CA certificate, colon hex, for the self-signed source.
    pub fn ca_fingerprint(&self) -> Option<String> {
        let pem = self.ca_pem()?;
        let der = certs::parse_chain(pem.as_bytes())
            .ok()?
            .into_iter()
            .next()?;
        Some(certs::fingerprint(der.as_ref()))
    }

    /// What `doctor` shows about the certificate in use, read from its file only. Nothing is
    /// created, issued or renewed, so it is safe to run as root, also before the service has
    /// ever started: `start` would make the CA and server key as root, which the service
    /// account then cannot read.
    pub fn inspect(cfg: &Config) -> Result<TlsStatus> {
        let source = cfg.tls.source;
        let path = match source {
            TlsSource::Proxy => return Ok(TlsStatus::none(source)),
            TlsSource::SelfSigned => cfg.paths.tls_dir().join("server.pem"),
            TlsSource::Files => cfg.tls.cert_file.clone(),
            // What the service would serve: a stored certificate only if it passes the check.
            TlsSource::Acme => {
                return match acme::select(cfg)? {
                    Selection::Serve(s) => Ok(TlsStatus::of(source, s.info)),
                    Selection::Missing => Err(Error::NotFound(format!(
                        "{}: the service orders it at its first start",
                        cfg.paths.tls_dir().join(acme::CERT_FILE).display()
                    ))),
                    Selection::Refused(why) => Err(Error::NotFound(format!(
                        "no ACME certificate that may be served ({why})"
                    ))),
                };
            }
        };
        let (chain, _) = certs::read_bundle(&path)?.ok_or_else(|| {
            Error::NotFound(format!(
                "{}: the service creates it at its first start",
                path.display()
            ))
        })?;
        let leaf = chain
            .first()
            .ok_or_else(|| invalid("empty certificate chain"))?;
        Ok(TlsStatus::of(source, certs::info(leaf.as_ref())?))
    }

    pub fn status(&self) -> TlsStatus {
        self.status
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|_| TlsStatus::none(self.cfg.tls.source))
    }

    /// Start the maintenance thread: ACME renewal when fewer than `renew_days` remain (and the
    /// first certificate), reloading `files` when they change, re-issuing the self-signed
    /// certificate, and keeping the CAA pin. Failures are logged and retried with backoff.
    pub fn spawn_maintenance(self: &Arc<Self>) {
        if self.cfg.tls.source == TlsSource::Proxy {
            return;
        }
        let me = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("vault-gate-tls".into())
            .spawn(move || {
                if me.serving_placeholder() {
                    // Give the listener a moment to bind before the CA calls back.
                    std::thread::sleep(Duration::from_secs(5));
                }
                let mut failures = 0u32;
                loop {
                    match me.maintain_once() {
                        Ok(()) => failures = 0,
                        Err(e) => {
                            failures = failures.saturating_add(1);
                            eprintln!("vault-gate: tls: {e}");
                        }
                    }
                    std::thread::sleep(me.next_check(failures));
                }
            });
        if let Err(e) = spawned {
            eprintln!("vault-gate: tls: could not start the maintenance thread: {e}");
        }
    }

    /// One maintenance pass, as the maintenance thread runs it.
    pub fn maintain_once(&self) -> Result<()> {
        match self.cfg.tls.source {
            TlsSource::Proxy => Ok(()),
            TlsSource::SelfSigned => self.self_signed_upkeep().map(|_| ()),
            TlsSource::Files => self.reload_files(false).map(|_| ()),
            TlsSource::Acme => self.acme_pass(),
        }
    }

    fn next_check(&self, failures: u32) -> Duration {
        if self.cfg.tls.source == TlsSource::Files {
            return Duration::from_secs(30);
        }
        if failures > 0 {
            let secs = 300u64.saturating_mul(1 << (failures - 1).min(10));
            return Duration::from_secs(secs.min(6 * 3600));
        }
        match self.cfg.tls.source {
            TlsSource::Acme => Duration::from_secs(3600),
            _ => Duration::from_secs(6 * 3600),
        }
    }

    fn dir(&self) -> PathBuf {
        self.cfg.paths.tls_dir()
    }

    fn install(&self, chain: Vec<CertificateDer<'static>>, key: Arc<CertifiedKey>) -> Result<()> {
        let leaf = chain
            .first()
            .ok_or_else(|| invalid("empty certificate chain"))?;
        let info = certs::info(leaf.as_ref())?;
        if let Ok(mut cur) = self.resolver.current.write() {
            *cur = Some(key);
        }
        if let Ok(mut s) = self.status.write() {
            *s = TlsStatus::of(self.cfg.tls.source, info);
        }
        Ok(())
    }

    fn install_pem(&self, text: &str) -> Result<()> {
        let chain = certs::parse_chain(text.as_bytes())?;
        let key = certs::parse_key(text.as_bytes())?;
        let ck = certs::certified_key(chain.clone(), &key)?;
        self.install(chain, ck)
    }

    // --- self-signed ---

    /// Make sure the CA and a current server certificate exist; returns whether the server
    /// certificate was (re)issued or (re)loaded.
    fn self_signed_upkeep(&self) -> Result<bool> {
        let dir = self.dir();
        fsio::ensure_dir(&dir, 0o700)?;
        let names = server_names(&self.cfg)?;
        let (ca_pem, ca_key) = ensure_ca(&dir, &names)?;
        let names = with_loopback(&names, &ca_pem)?;
        let (text, issued) = ensure_server_cert(&dir, &names, &ca_pem, &ca_key)?;
        let changed_ca = self.ca_pem().as_deref() != Some(ca_pem.as_str());
        let empty = self
            .resolver
            .current
            .read()
            .map(|c| c.is_none())
            .unwrap_or(true);
        if issued || changed_ca || empty {
            self.install_pem(&text)?;
        }
        if let Ok(mut ca) = self.ca.write() {
            *ca = Some(ca_pem);
        }
        Ok(issued || changed_ca || empty)
    }

    // --- files ---

    fn reload_files(&self, force: bool) -> Result<bool> {
        let t = &self.cfg.tls;
        let stamp = [file_stamp(&t.cert_file)?, file_stamp(&t.key_file)?];
        if !force && self.files_seen.lock().ok().and_then(|s| *s) == Some(stamp) {
            return Ok(false);
        }
        let read = |p: &Path| -> Result<Vec<u8>> {
            certs::read_pem(p)?.ok_or_else(|| Error::NotFound(p.display().to_string()))
        };
        let chain = certs::parse_chain(&read(&t.cert_file)?)
            .map_err(|e| invalid(format!("{}: {e}", t.cert_file.display())))?;
        let key = certs::parse_key(&read(&t.key_file)?)
            .map_err(|e| invalid(format!("{}: {e}", t.key_file.display())))?;
        let ck = certs::certified_key(chain.clone(), &key)?;
        self.install(chain, ck)?;
        if let Ok(mut s) = self.files_seen.lock() {
            *s = Some(stamp);
        }
        if !force {
            eprintln!(
                "vault-gate: tls: reloaded {}",
                self.cfg.tls.cert_file.display()
            );
        }
        Ok(true)
    }

    // --- acme ---

    fn serving_placeholder(&self) -> bool {
        self.cfg.tls.source == TlsSource::Acme
            && self
                .acme_serving
                .lock()
                .map(|s| s.is_none())
                .unwrap_or(true)
    }

    /// Serve a certificate `acme::select` accepted, unless it is already served.
    fn serve_acme(&self, s: acme::Selected) -> Result<()> {
        let mut serving = self
            .acme_serving
            .lock()
            .map_err(|_| Error::Backend("TLS state lock poisoned".into()))?;
        if serving.as_ref() != Some(&s.record) {
            self.install(s.chain, s.key)?;
            *serving = Some(s.record);
        }
        Ok(())
    }

    /// Serve the placeholder in place of a stored certificate that no longer passes the check.
    fn withdraw_acme(&self, why: &str) -> Result<()> {
        if !self.serving_placeholder() {
            eprintln!("vault-gate: tls: withdrawing the ACME certificate: {why}");
            self.install_placeholder()?;
        }
        Ok(())
    }

    fn install_placeholder(&self) -> Result<()> {
        let names = acme::domains(&self.cfg)?;
        let key = certs::p256()?;
        let mut p = CertificateParams::new(names).map_err(rcgen_err("placeholder"))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "vault-gate placeholder");
        p.distinguished_name = dn;
        let now = certs::now();
        p.not_before = now - time::Duration::hours(1);
        p.not_after = now + time::Duration::days(7);
        p.serial_number = Some(certs::random_serial());
        let cert = p.self_signed(&key).map_err(rcgen_err("placeholder"))?;
        let text = format!("{}{}", cert.pem(), key.serialize_pem());
        self.install_pem(&text)?;
        if let Ok(mut s) = self.acme_serving.lock() {
            *s = None;
        }
        Ok(())
    }

    /// One ACME pass: check the stored certificate again (its account may have gone, say),
    /// serve it if it passes, and order a new one when it is due, refused or missing.
    fn acme_pass(&self) -> Result<()> {
        match acme::select(&self.cfg)? {
            Selection::Serve(s) => {
                let due = s.due(self.cfg.tls.acme.renew_days);
                self.serve_acme(*s)?;
                if due {
                    self.acme_renew()
                } else if self.cfg.tls.acme.caa_pin
                    && gate_core::now().saturating_sub(self.last_caa.load(Ordering::SeqCst))
                        > DAY as u64
                {
                    self.caa_upkeep()
                } else {
                    Ok(())
                }
            }
            Selection::Missing => {
                self.withdraw_acme("it is gone")?;
                self.acme_renew()
            }
            Selection::Refused(why) => {
                self.withdraw_acme(&why)?;
                self.acme_renew()
            }
        }
    }

    /// Order a certificate, publish it with its issuance record, and serve it once the same
    /// check that selects a stored certificate accepts it.
    fn acme_renew(&self) -> Result<()> {
        let issued = acme::issue(
            &self.cfg,
            self.secrets.as_deref(),
            self.dns.as_deref(),
            &self.resolver.challenges,
            &*self.propagation,
        )?;
        if self.cfg.tls.acme.caa_pin {
            self.last_caa.store(gate_core::now(), Ordering::SeqCst);
        }
        acme::store(&self.cfg, &issued)?;
        match acme::select(&self.cfg)? {
            Selection::Serve(s) => self.serve_acme(*s)?,
            Selection::Missing => {
                return Err(Error::Backend(
                    "the new ACME certificate is not where it was written".into(),
                ));
            }
            Selection::Refused(why) => {
                return Err(Error::Backend(format!(
                    "the new ACME certificate fails its check: {why}"
                )));
            }
        }
        eprintln!(
            "vault-gate: tls: new certificate from {} for {}",
            self.cfg.tls.acme.directory,
            self.status().names.join(", ")
        );
        Ok(())
    }

    fn caa_upkeep(&self) -> Result<()> {
        let dns = self
            .dns
            .as_deref()
            .ok_or_else(|| invalid("tls.acme.caa_pin needs a DNS provider"))?;
        if let Some(changed) = acme::caa_upkeep(&self.cfg, dns)? {
            for c in changed {
                eprintln!("vault-gate: tls: CAA pin restored on {c}");
            }
        }
        self.last_caa.store(gate_core::now(), Ordering::SeqCst);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_propagation(
        &mut self,
        f: impl Fn(&str, &str) -> Result<()> + Send + Sync + 'static,
    ) {
        self.propagation = Box::new(f);
    }

    #[cfg(test)]
    pub(crate) fn challenges(&self) -> &Challenges {
        &self.resolver.challenges
    }
}

fn build_server_config(cfg: &Config, resolver: Arc<CertResolver>) -> Result<Arc<ServerConfig>> {
    let builder = ServerConfig::builder_with_provider(crate::crypto())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Backend(format!("TLS: {e}")))?;
    let builder = if cfg.clients.mtls {
        builder.with_client_cert_verifier(crate::pki::client_verifier(cfg)?)
    } else {
        builder.with_no_client_auth()
    };
    let mut sc = builder.with_cert_resolver(resolver);
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if cfg.tls.source == TlsSource::Acme {
        sc.alpn_protocols.push(ACME_TLS_ALPN.to_vec());
    }
    Ok(Arc::new(sc))
}

fn file_stamp(p: &Path) -> Result<(SystemTime, u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).map_err(|e| Error::io(p.display(), e))?;
    let mtime = m.modified().map_err(|e| Error::io(p.display(), e))?;
    Ok((mtime, m.len(), m.ino()))
}

/// The self-signed certificate's names: the public URL's host, then `tls.names`.
pub fn server_names(cfg: &Config) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for n in std::iter::once(cfg.public_host()).chain(cfg.tls.names.iter().cloned()) {
        let n = n.trim().trim_end_matches('.').to_ascii_lowercase();
        if n.is_empty() {
            continue;
        }
        if !certs::valid_name(&n) {
            return Err(invalid(format!("not a DNS name or IP address: {n:?}")));
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.is_empty() {
        return Err(invalid(
            "the certificate has no names; set server.public_url",
        ));
    }
    Ok(out)
}

/// The names a program on this host reaches the server by: `vault-gate client` defaults to
/// `https://localhost:8443`. vault-gate's own CA adds them to its server certificate so that
/// client works on the host with nothing configured.
pub const LOOPBACK_NAMES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// `names`, then each loopback name the CA may sign. A CA made before the loopback names were
/// added is kept as it is (approvers already trust it), and its certificate names only `names`.
fn with_loopback(names: &[String], ca_pem: &str) -> Result<Vec<String>> {
    let ca_der = certs::parse_chain(ca_pem.as_bytes())?
        .into_iter()
        .next()
        .ok_or_else(|| invalid("ca.crt is empty"))?;
    let subtrees = certs::permitted_subtrees(ca_der.as_ref())?;
    let mut out = names.to_vec();
    for n in LOOPBACK_NAMES {
        let permitted = subtrees
            .as_ref()
            .is_none_or(|s| certs::name_permitted(n, s));
        if permitted && !out.iter().any(|o| o == n) {
            out.push(n.to_string());
        }
    }
    Ok(out)
}

/// The name a constraint has to permit for a certificate name (`*.example.com` needs
/// `example.com`).
fn constraint_base(name: &str) -> &str {
    name.strip_prefix("*.").unwrap_or(name)
}

/// Load vault-gate's CA, or create it. An existing CA whose name constraints do not cover
/// `names`, or that would expire within a server certificate's lifetime, is set aside (renamed
/// with a `.old-<time>` suffix) and a new one created: approvers then have to trust the new
/// fingerprint, which the log says.
fn ensure_ca(dir: &Path, names: &[String]) -> Result<(String, KeyPair)> {
    let crt = dir.join("ca.crt");
    let key = dir.join("ca.key");
    let have = (certs::read_pem(&crt)?, certs::read_pem(&key)?);
    if let (Some(c), Some(k)) = have {
        let pem = String::from_utf8(c).map_err(|_| invalid("ca.crt is not PEM"))?;
        let key_pem = String::from_utf8(k).map_err(|_| invalid("ca.key is not PEM"))?;
        let der = certs::parse_chain(pem.as_bytes())?
            .into_iter()
            .next()
            .ok_or_else(|| invalid("ca.crt is empty"))?;
        let info = certs::info(der.as_ref())?;
        let permits = match certs::permitted_subtrees(der.as_ref())? {
            None => true,
            Some(subtrees) => names
                .iter()
                .all(|n| certs::name_permitted(constraint_base(n), &subtrees)),
        };
        let lasts = info.not_after - gate_core::now() as i64 > (SELF_SIGNED_DAYS + 1) * DAY;
        if permits && lasts {
            let kp = KeyPair::from_pem(&key_pem).map_err(rcgen_err("ca.key"))?;
            return Ok((pem, kp));
        }
        let stamp = gate_core::now();
        for p in [&crt, &key] {
            let old = p.with_extension(format!(
                "{}.old-{stamp}",
                p.extension().and_then(|e| e.to_str()).unwrap_or("")
            ));
            std::fs::rename(p, &old).map_err(|e| Error::io(p.display(), e))?;
        }
        eprintln!(
            "vault-gate: tls: {}; created a new CA. Approvers must trust its new fingerprint.",
            if permits {
                "vault-gate's CA is close to expiring"
            } else {
                "the server's names are outside what vault-gate's CA may sign"
            }
        );
    }
    create_ca(dir, names)
}

/// A new CA constrained to `names` and the loopback names.
fn create_ca(dir: &Path, names: &[String]) -> Result<(String, KeyPair)> {
    let loopback = LOOPBACK_NAMES
        .iter()
        .filter(|l| !names.iter().any(|n| n == *l))
        .map(|l| l.to_string());
    let all: Vec<String> = names.iter().cloned().chain(loopback).collect();
    create_ca_for(dir, &all)
}

/// A new CA constrained to exactly `names`.
fn create_ca_for(dir: &Path, names: &[String]) -> Result<(String, KeyPair)> {
    let key = certs::p256()?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "vault-gate");
    dn.push(
        DnType::CommonName,
        format!("vault-gate local CA {}", gate_core::ids::random_hex(4)),
    );
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut permitted = Vec::new();
    for n in names {
        let base = constraint_base(n);
        match base.parse::<std::net::IpAddr>() {
            Ok(ip) => {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                    ip, prefix,
                )));
            }
            Err(_) => permitted.push(GeneralSubtree::DnsName(base.to_string())),
        }
    }
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: Vec::new(),
    });
    let now = certs::now();
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + time::Duration::days(365 * CA_YEARS);
    p.serial_number = Some(certs::random_serial());
    let cert = p.self_signed(&key).map_err(rcgen_err("vault-gate CA"))?;
    certs::write_pem(&dir.join("ca.key"), &key.serialize_pem(), 0o600)?;
    certs::write_pem(&dir.join("ca.crt"), &cert.pem(), 0o644)?;
    Ok((cert.pem(), key))
}

/// The server certificate in `<dir>/server.pem` (chain then key), re-issued when missing,
/// unreadable, for other names, from another CA, or within `SELF_SIGNED_RENEW_DAYS` of expiry.
/// Returns the PEM text and whether it was issued now.
fn ensure_server_cert(
    dir: &Path,
    names: &[String],
    ca_pem: &str,
    ca_key: &KeyPair,
) -> Result<(String, bool)> {
    let path = dir.join("server.pem");
    let ca_der = certs::parse_chain(ca_pem.as_bytes())?
        .into_iter()
        .next()
        .ok_or_else(|| invalid("ca.crt is empty"))?;
    match certs::read_bundle(&path) {
        Ok(Some((chain, text))) => {
            let fresh = certs::info(chain[0].as_ref()).is_ok_and(|info| {
                let want: BTreeSet<&str> = names.iter().map(String::as_str).collect();
                let have: BTreeSet<&str> = info.names.iter().map(String::as_str).collect();
                want == have
                    && chain.get(1) == Some(&ca_der)
                    && info.not_after - (gate_core::now() as i64) > SELF_SIGNED_RENEW_DAYS * DAY
            });
            if fresh && certs::parse_key(text.as_bytes()).is_ok() {
                return Ok((text, false));
            }
        }
        Ok(None) => {}
        Err(e) => eprintln!("vault-gate: tls: re-issuing {}: {e}", path.display()),
    }
    let text = issue_server_cert(names, ca_pem, ca_key, SELF_SIGNED_DAYS)?;
    certs::write_pem(&path, &text, 0o600)?;
    Ok((text, true))
}

/// A server certificate for `names` signed by the CA, as `leaf, CA, key` PEM.
fn issue_server_cert(
    names: &[String],
    ca_pem: &str,
    ca_key: &KeyPair,
    days: i64,
) -> Result<String> {
    let issuer = Issuer::from_ca_cert_pem(ca_pem, ca_key).map_err(rcgen_err("vault-gate CA"))?;
    let key = certs::p256()?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, names[0].as_str());
    p.distinguished_name = dn;
    p.subject_alt_names = names.iter().map(|n| certs::san(n)).collect::<Result<_>>()?;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.use_authority_key_identifier_extension = true;
    let now = certs::now();
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + time::Duration::days(days);
    p.serial_number = Some(certs::random_serial());
    let cert = p
        .signed_by(&key, &issuer)
        .map_err(rcgen_err("server certificate"))?;
    Ok(format!("{}{}{}", cert.pem(), ca_pem, key.serialize_pem()))
}

/// The CAA records that pin issuance to one ACME account (RFC 8659, RFC 8657): one `issue`
/// record per CA identity with `accounturi` and `validationmethods`, and `issuewild ";"`
/// (no wildcard certificates) unless the certificate has a wildcard name, in which case the same
/// values go in `issuewild` too.
pub fn caa_values(
    ca_identities: &[String],
    account_url: &str,
    method: AcmeChallenge,
    wildcard: bool,
) -> Vec<String> {
    let method = match method {
        AcmeChallenge::Http01 => "http-01",
        AcmeChallenge::TlsAlpn01 => "tls-alpn-01",
        AcmeChallenge::Dns01 => "dns-01",
    };
    let mut out = Vec::new();
    let value = |ca: &str| format!("{ca}; accounturi={account_url}; validationmethods={method}");
    for ca in ca_identities {
        out.push(format!("0 issue \"{}\"", value(ca)));
    }
    if wildcard {
        for ca in ca_identities {
            out.push(format!("0 issuewild \"{}\"", value(ca)));
        }
    } else {
        out.push("0 issuewild \";\"".to_string());
    }
    out
}

/// The CAA issuer domain of a known ACME directory (by name or URL): `letsencrypt.org` for Let's
/// Encrypt, `sectigo.com` for ZeroSSL, `buypass.com` for Buypass, `pki.goog` for Google Trust
/// Services. `None` for any other directory, whose `caaIdentities` meta is used instead.
pub fn known_caa_identity(directory: &str) -> Option<&'static str> {
    let name = match directory {
        "letsencrypt" | "letsencrypt-staging" => return Some("letsencrypt.org"),
        "zerossl" => return Some("sectigo.com"),
        "buypass" | "buypass-staging" => return Some("buypass.com"),
        "google" | "google-staging" => return Some("pki.goog"),
        url => url,
    };
    for known in [
        "letsencrypt",
        "letsencrypt-staging",
        "zerossl",
        "buypass",
        "buypass-staging",
        "google",
        "google-staging",
    ] {
        if gate_core::config::acme_directory_url(known) == Some(name) {
            return known_caa_identity(known);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{handshake, trusting_client};
    use std::os::unix::fs::PermissionsExt;

    pub(crate) fn cfg(dir: &Path) -> Config {
        let mut c = Config::default();
        c.paths.state_dir = dir.to_path_buf();
        c.server.public_url = "https://gate.example.com:8443".into();
        c.tls.names = vec!["192.0.2.10".into(), "gate.internal.example.com".into()];
        c
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn leaf_info(tls: &Tls) -> certs::Info {
        let ck = tls.resolver.current.read().unwrap().clone().unwrap();
        certs::info(ck.cert[0].as_ref()).unwrap()
    }

    #[test]
    fn a_ca_from_before_the_loopback_names_is_kept() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        let tdir = d.path().join("tls");
        fsio::ensure_dir(&tdir, 0o700).unwrap();
        let names = server_names(&c).unwrap();
        let (old_ca, _) = create_ca_for(&tdir, &names).unwrap();
        let tls = Tls::start(&c, None, None).unwrap();
        assert_eq!(
            tls.ca_pem().as_deref(),
            Some(old_ca.as_str()),
            "not rotated"
        );
        assert_eq!(leaf_info(&tls).names, names);
    }

    #[test]
    fn self_signed_ca_and_server_certificate() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        let tls = Tls::start(&c, None, None).unwrap();
        let tdir = d.path().join("tls");
        assert_eq!(mode(&tdir.join("ca.key")), 0o600);
        assert_eq!(mode(&tdir.join("server.pem")), 0o600);
        assert_eq!(mode(&tdir), 0o700);

        // The CA: ten years, a CA, constrained to the server's names.
        let ca_pem = tls.ca_pem().unwrap();
        let ca_der = certs::parse_chain(ca_pem.as_bytes()).unwrap().remove(0);
        let ca = certs::info(ca_der.as_ref()).unwrap();
        assert!(ca.is_ca);
        let years = (ca.not_after - gate_core::now() as i64) / (365 * DAY);
        assert!((9..=10).contains(&years), "{years}");
        let subtrees = certs::permitted_subtrees(ca_der.as_ref()).unwrap().unwrap();
        assert!(subtrees.contains(&"gate.example.com".to_string()));
        assert!(subtrees.contains(&"192.0.2.10/32".to_string()));
        assert_eq!(
            tls.ca_fingerprint().unwrap(),
            certs::fingerprint(ca_der.as_ref())
        );

        // The server certificate: the public host, tls.names and the loopback names a client
        // on this host uses, 397 days, issued by the CA.
        let leaf = leaf_info(&tls);
        assert_eq!(
            leaf.names,
            vec![
                "gate.example.com",
                "192.0.2.10",
                "gate.internal.example.com",
                "localhost",
                "127.0.0.1",
                "::1"
            ]
        );
        assert_eq!(leaf.issuer, ca.subject);
        let days = (leaf.not_after - gate_core::now() as i64) / DAY;
        assert!((396..=397).contains(&days), "{days}");
        let st = tls.status();
        assert_eq!(st.source, TlsSource::SelfSigned);
        assert_eq!(st.names, leaf.names);

        // A browser that trusts the CA accepts the server, by name and by address.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der.clone()).unwrap();
        let client = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::crypto())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server = tls.server_config().unwrap();
        handshake(server.clone(), client.clone(), "gate.example.com").unwrap();
        handshake(server.clone(), client.clone(), "192.0.2.10").unwrap();
        handshake(server.clone(), client.clone(), "localhost").unwrap();
        handshake(server.clone(), client.clone(), "127.0.0.1").unwrap();
        assert!(handshake(server, client, "other.example.com").is_err());

        // A second start reuses both.
        let before = std::fs::read(tdir.join("server.pem")).unwrap();
        let again = Tls::start(&c, None, None).unwrap();
        assert_eq!(again.ca_fingerprint(), tls.ca_fingerprint());
        assert_eq!(std::fs::read(tdir.join("server.pem")).unwrap(), before);
    }

    /// `crate::crypto()` is also what the outgoing connections use, so the order holds for them.
    #[test]
    fn hybrid_key_exchange_comes_first_and_classical_peers_still_connect() {
        use rustls::NamedGroup;
        use rustls::crypto::{SupportedKxGroup, aws_lc_rs::kx_group};
        let d = tempfile::tempdir().unwrap();
        let tls = Tls::start(&cfg(d.path()), None, None).unwrap();
        let server = tls.server_config().unwrap();
        let groups = &server.crypto_provider().kx_groups;
        assert_eq!(groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(groups.iter().any(|g| g.name() == NamedGroup::X25519));

        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(
            certs::parse_chain(tls.ca_pem().unwrap().as_bytes()).unwrap(),
        );
        let negotiated = |kx: Vec<&'static dyn SupportedKxGroup>, versions| {
            let mut provider = crate::crypto().as_ref().clone();
            provider.kx_groups = kx;
            let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            let (s, _) = handshake(server.clone(), Arc::new(client), "gate.example.com").unwrap();
            s.negotiated_key_exchange_group().unwrap().name()
        };
        let tls13: &[_] = &[&rustls::version::TLS13];
        let tls12: &[_] = &[&rustls::version::TLS12];
        let ours = crate::crypto().kx_groups.clone();
        assert_eq!(negotiated(ours, tls13), NamedGroup::X25519MLKEM768);
        assert_eq!(
            negotiated(vec![kx_group::X25519], tls13),
            NamedGroup::X25519
        );
        assert_eq!(
            negotiated(vec![kx_group::X25519], tls12),
            NamedGroup::X25519
        );
    }

    #[test]
    fn self_signed_reissues_before_expiry_and_on_new_names() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        let tls = Tls::start(&c, None, None).unwrap();
        let tdir = d.path().join("tls");
        let fp = tls.ca_fingerprint().unwrap();

        // A certificate with 10 days left is re-issued by the next maintenance pass.
        let ca_pem = tls.ca_pem().unwrap();
        let key =
            KeyPair::from_pem(&std::fs::read_to_string(tdir.join("ca.key")).unwrap()).unwrap();
        let names = with_loopback(&server_names(&c).unwrap(), &ca_pem).unwrap();
        let short = issue_server_cert(&names, &ca_pem, &key, 10).unwrap();
        fsio::write_atomic(&tdir.join("server.pem"), short.as_bytes(), 0o600).unwrap();
        let tls = Tls::start(&c, None, None).unwrap();
        let days = (leaf_info(&tls).not_after - gate_core::now() as i64) / DAY;
        assert!(days >= 396, "{days}");

        // 40 days left is kept.
        let keep = issue_server_cert(&names, &ca_pem, &key, 40).unwrap();
        fsio::write_atomic(&tdir.join("server.pem"), keep.as_bytes(), 0o600).unwrap();
        tls.maintain_once().unwrap();
        assert_eq!(
            std::fs::read_to_string(tdir.join("server.pem")).unwrap(),
            keep
        );

        // A name inside the CA's constraints: new server certificate, same CA.
        c.tls.names.push("approve.gate.example.com".into());
        let tls = Tls::start(&c, None, None).unwrap();
        assert_eq!(tls.ca_fingerprint().unwrap(), fp);
        assert!(
            leaf_info(&tls)
                .names
                .contains(&"approve.gate.example.com".to_string())
        );

        // A name outside them: a new CA, the old one set aside.
        c.tls.names.push("gate.example.org".into());
        let tls = Tls::start(&c, None, None).unwrap();
        assert_ne!(tls.ca_fingerprint().unwrap(), fp);
        let old = std::fs::read_dir(&tdir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".old-")
            })
            .count();
        assert_eq!(old, 2);
    }

    #[test]
    fn files_are_swapped_in_place_when_they_change() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        let cert = d.path().join("cert.pem");
        let key = d.path().join("key.pem");
        let make = |cn: &str| {
            let k = certs::p256().unwrap();
            let mut p = CertificateParams::new(vec!["gate.example.com".to_string()]).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            let crt = p.self_signed(&k).unwrap();
            (crt.pem(), k.serialize_pem())
        };
        let (c1, k1) = make("first");
        std::fs::write(&cert, &c1).unwrap();
        std::fs::write(&key, &k1).unwrap();
        c.tls.source = TlsSource::Files;
        c.tls.cert_file = cert.clone();
        c.tls.key_file = key.clone();
        let tls = Tls::start(&c, None, None).unwrap();
        assert!(tls.status().subject.contains("first"));
        assert!(tls.ca_pem().is_none());
        let server = tls.server_config().unwrap();
        let (_, cc) = handshake(server.clone(), trusting_client(&[]), "gate.example.com").unwrap();
        let seen = certs::info(cc.peer_certificates().unwrap()[0].as_ref()).unwrap();
        assert!(seen.subject.contains("first"));

        // Nothing changed: nothing reloaded.
        assert!(!tls.reload_files(false).unwrap());

        // New files: the same ServerConfig now serves the new certificate.
        let (c2, k2) = make("second");
        std::fs::write(&cert, &c2).unwrap();
        std::fs::write(&key, &k2).unwrap();
        let later = SystemTime::now() + Duration::from_secs(5);
        for p in [&cert, &key] {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(later)
                .unwrap();
        }
        tls.maintain_once().unwrap();
        assert!(tls.status().subject.contains("second"));
        let (_, cc) = handshake(server, trusting_client(&[]), "gate.example.com").unwrap();
        let seen = certs::info(cc.peer_certificates().unwrap()[0].as_ref()).unwrap();
        assert!(seen.subject.contains("second"));

        // A key that does not match is refused and the old pair stays.
        std::fs::write(&key, &k1).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&key)
            .unwrap()
            .set_modified(later + Duration::from_secs(5))
            .unwrap();
        assert!(tls.maintain_once().is_err());
        assert!(tls.status().subject.contains("second"));
    }

    #[test]
    fn proxy_serves_no_tls() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        c.tls.source = TlsSource::Proxy;
        let tls = Tls::start(&c, None, None).unwrap();
        assert!(tls.server_config().is_none());
        assert!(tls.ca_pem().is_none());
        assert_eq!(tls.status().not_after, 0);
        tls.maintain_once().unwrap();
    }

    #[test]
    fn inspect_reads_the_certificate_and_creates_nothing() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        // No service has run: nothing to read, and nothing is made (no CA, no directory).
        assert!(matches!(Tls::inspect(&c), Err(Error::NotFound(_))));
        assert!(!d.path().join("tls").exists());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);

        // After the service made it, inspect agrees with the live status and changes no file.
        let tls = Tls::start(&c, None, None).unwrap();
        let before = std::fs::read(d.path().join("tls/server.pem")).unwrap();
        let st = Tls::inspect(&c).unwrap();
        assert_eq!(st, tls.status());
        assert_eq!(
            std::fs::read(d.path().join("tls/server.pem")).unwrap(),
            before
        );

        let mut p = c.clone();
        p.tls.source = TlsSource::Proxy;
        assert_eq!(Tls::inspect(&p).unwrap().not_after, 0);
    }

    #[test]
    fn tls_alpn_01_answers_with_the_challenge_certificate() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        c.tls.source = TlsSource::Acme;
        let tls = Tls::start(&c, None, None).unwrap();
        let server = tls.server_config().unwrap();
        assert!(server.alpn_protocols.iter().any(|p| p == ACME_TLS_ALPN));
        let key_auth = "token.thumbprint";
        acme::add_alpn_challenge(tls.challenges(), "gate.example.com", key_auth).unwrap();

        // A validation connection gets the challenge certificate with the acmeIdentifier.
        let (_, cc) = handshake(
            server.clone(),
            trusting_client(&[ACME_TLS_ALPN]),
            "gate.example.com",
        )
        .unwrap();
        assert_eq!(cc.alpn_protocol(), Some(ACME_TLS_ALPN));
        let der = cc.peer_certificates().unwrap()[0].as_ref().to_vec();
        let (_, x) = x509_parser::parse_x509_certificate(&der).unwrap();
        let ext = x
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier extension");
        assert!(ext.critical);
        use sha2::Digest;
        let digest = sha2::Sha256::digest(key_auth.as_bytes());
        // OCTET STRING (0x04, 32) wrapping the digest.
        assert_eq!(&ext.value[..2], &[0x04, 0x20]);
        assert_eq!(&ext.value[2..], digest.as_slice());
        assert_eq!(certs::info(&der).unwrap().names, vec!["gate.example.com"]);

        // An ordinary connection gets the ordinary certificate.
        let (_, cc) = handshake(
            server.clone(),
            trusting_client(&[b"http/1.1"]),
            "gate.example.com",
        )
        .unwrap();
        let der = cc.peer_certificates().unwrap()[0].as_ref().to_vec();
        assert!(certs::info(&der).unwrap().subject.contains("placeholder"));

        // A validation connection for a name with no challenge gets nothing.
        assert!(
            handshake(
                server.clone(),
                trusting_client(&[ACME_TLS_ALPN]),
                "other.example.com"
            )
            .is_err()
        );

        // Removed after the order: no challenge certificate any more.
        acme::remove_alpn_challenge(tls.challenges(), "gate.example.com");
        assert!(
            handshake(
                server,
                trusting_client(&[ACME_TLS_ALPN]),
                "gate.example.com"
            )
            .is_err()
        );
    }

    #[test]
    fn the_due_window_is_at_most_a_third_of_the_certificates_lifetime() {
        let day = 86_400;
        assert_eq!(due_window_secs(0, 90 * day, 30), 30 * day);
        assert_eq!(due_window_secs(0, 45 * day, 30), 15 * day);
        assert_eq!(due_window_secs(0, day, 30), day / 3);
        assert_eq!(due_window_secs(0, 6 * day, 14), 2 * day);
        assert_eq!(due_window_secs(10, 10, 30), 0);
    }

    #[test]
    fn a_certificate_that_lives_less_than_renew_days_is_not_due_when_it_arrives() {
        let hour = 3_600i64;
        let now = 1_000_000_000i64;
        // (lifetime in hours, age in hours) -> due with renew_days = 30
        let due = |hours: i64, age: i64| {
            let not_before = now - age * hour;
            acme::due_at(not_before, not_before + hours * hour, 30, now)
        };
        // A day-long certificate, 1 hour old: 23 hours left, well over a third of its life.
        assert!(!due(24, 1), "a fresh one-day certificate is not due");
        // The same certificate with 7 of its 24 hours left is due.
        assert!(
            due(24, 17),
            "a certificate in the last third of its life is due"
        );
        // A 90 day certificate still follows renew_days.
        assert!(!due(24 * 90, 1));
        assert!(due(24 * 90, 24 * 60 + 1));
    }

    #[test]
    fn http01_tokens() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        c.tls.source = TlsSource::Acme;
        let tls = Tls::start(&c, None, None).unwrap();
        tls.challenges()
            .http01
            .lock()
            .unwrap()
            .insert("abc_DEF-123".into(), "abc_DEF-123.thumb".into());
        assert_eq!(
            tls.http01("abc_DEF-123").as_deref(),
            Some("abc_DEF-123.thumb")
        );
        assert_eq!(tls.http01("missing"), None);
        assert_eq!(tls.http01("../etc/passwd"), None);
        assert_eq!(tls.http01(""), None);
    }

    #[test]
    fn caa_value_building() {
        let ids = vec!["letsencrypt.org".to_string()];
        assert_eq!(
            caa_values(
                &ids,
                "https://acme-v02.api.letsencrypt.org/acme/acct/123",
                AcmeChallenge::Dns01,
                false
            ),
            vec![
                "0 issue \"letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123; validationmethods=dns-01\"".to_string(),
                "0 issuewild \";\"".to_string(),
            ]
        );
        let two = vec!["ca.example".to_string(), "ca2.example".to_string()];
        let v = caa_values(
            &two,
            "https://ca.example/acct/1",
            AcmeChallenge::Dns01,
            true,
        );
        assert_eq!(v.len(), 4);
        assert!(v[2].starts_with("0 issuewild \"ca.example; accounturi="));
        let v = caa_values(&ids, "u", AcmeChallenge::TlsAlpn01, false);
        assert!(v[0].ends_with("validationmethods=tls-alpn-01\""));
        let v = caa_values(&ids, "u", AcmeChallenge::Http01, false);
        assert!(v[0].ends_with("validationmethods=http-01\""));

        assert_eq!(known_caa_identity("letsencrypt"), Some("letsencrypt.org"));
        assert_eq!(
            known_caa_identity("letsencrypt-staging"),
            Some("letsencrypt.org")
        );
        assert_eq!(known_caa_identity("zerossl"), Some("sectigo.com"));
        assert_eq!(known_caa_identity("buypass"), Some("buypass.com"));
        assert_eq!(known_caa_identity("google-staging"), Some("pki.goog"));
        assert_eq!(
            known_caa_identity("https://acme-v02.api.letsencrypt.org/directory"),
            Some("letsencrypt.org")
        );
        assert_eq!(
            known_caa_identity("https://ca.example/acme/directory"),
            None
        );
    }

    #[test]
    fn names_are_checked() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        c.tls.names.push("bad name".into());
        assert!(Tls::start(&c, None, None).is_err());
    }
}
