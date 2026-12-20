//! Every place the binary calls another vault-gate crate, so the commands depend on one small
//! surface. The types below are the binary's own views of the other crates' types.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use gate_core::config::Config;
use gate_core::plugin::Method;
use gate_core::policy::MethodKind;
use gate_core::posture::Facts;
use gate_core::{Error, Result};
use serde::{Deserialize, Serialize};

// ---- gate-auth --------------------------------------------------------------------------

/// Mirrors gate-auth's `CredentialInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialInfo {
    pub method: MethodKind,
    pub label: String,
    pub created: u64,
    pub last_used: Option<u64>,
}

/// Mirrors gate-auth's `ApproverInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverInfo {
    pub name: String,
    pub credentials: Vec<CredentialInfo>,
}

fn approvers(cfg: &Config) -> Result<Arc<gate_auth::Approvers>> {
    gate_auth::Approvers::open(&cfg.paths.approvers())
}

pub fn approvers_list(cfg: &Config) -> Result<Vec<ApproverInfo>> {
    Ok(approvers(cfg)?
        .list()?
        .into_iter()
        .map(|a| ApproverInfo {
            name: a.name,
            credentials: a
                .credentials
                .into_iter()
                .map(|c| CredentialInfo {
                    method: c.method,
                    label: c.label,
                    created: c.created,
                    last_used: c.last_used,
                })
                .collect(),
        })
        .collect())
}

pub fn approvers_add(cfg: &Config, name: &str) -> Result<()> {
    approvers(cfg)?.add(name)
}

pub fn approvers_remove(cfg: &Config, name: &str) -> Result<()> {
    approvers(cfg)?.remove(name)
}

/// The method that handles `kind`, for enrollment and revocation in the terminal.
pub fn method(cfg: &Config, kind: MethodKind) -> Result<Arc<dyn Method>> {
    methods(cfg)?
        .into_iter()
        .find(|m| m.kind() == kind)
        .ok_or_else(|| Error::NotFound(format!("method {}", kind.name())))
}

/// Every method, for the server and the root helper.
pub fn methods(cfg: &Config) -> Result<Vec<Arc<dyn Method>>> {
    gate_auth::methods(cfg, approvers(cfg)?)
}

/// What posture needs from the credential stores. Missing stores give empty facts.
pub fn facts(cfg: &Config) -> Result<Facts> {
    let enrolled = if cfg.paths.approvers().exists() {
        gate_auth::facts(&*approvers(cfg)?)?
    } else {
        Vec::new()
    };
    let clients = if cfg.paths.clients().exists() {
        gate_server::clients::Registry::open(&cfg.paths.clients())?.facts()?
    } else {
        Vec::new()
    };
    Ok(Facts {
        enrolled,
        clients,
        notify_failures: gate_notify::failures(cfg),
    })
}

// ---- gate-server ------------------------------------------------------------------------

/// Mirrors gate-server's `clients::Transport` for the clients registered here; an SSH client
/// also carries the forced command its `authorized_keys` line runs. A certificate client is
/// registered with its bundle by `admin::clients_add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Token,
    Ssh {
        public_key: String,
        forced: gate_server::clients::ForcedCommand,
    },
}

/// Mirrors gate-server's `clients::Issued`: shown once, never stored in plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // gate-server constructs these once it is wired
pub enum Issued {
    Token(String),
    AuthorizedKeys(String),
    Nothing,
}

/// Mirrors gate-server's client record as `Registry::list` returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub name: String,
    pub tier: String,
    pub transport: String,
}

fn registry(cfg: &Config) -> Result<gate_server::clients::Registry> {
    gate_server::clients::Registry::open(&cfg.paths.clients())
}

pub fn clients_add(cfg: &Config, name: &str, tier: &str, transport: Transport) -> Result<Issued> {
    let (t, forced) = match transport {
        Transport::Token => (gate_server::clients::Transport::Token, None),
        Transport::Ssh { public_key, forced } => (
            gate_server::clients::Transport::Ssh { public_key },
            Some(forced),
        ),
    };
    let issued = registry(cfg)?.add(name, tier, t)?;
    Ok(match (issued.token, forced, issued.client.public_key) {
        (Some(t), _, _) => Issued::Token(t),
        (None, Some(f), Some(key)) => Issued::AuthorizedKeys(f.line(name, &issued.client.id, &key)),
        _ => Issued::Nothing,
    })
}

pub fn clients_list(cfg: &Config) -> Result<Vec<ClientInfo>> {
    if !cfg.paths.clients().exists() {
        return Ok(Vec::new());
    }
    Ok(registry(cfg)?
        .list()?
        .into_iter()
        .map(|c| ClientInfo {
            name: c.name,
            tier: c.tier,
            transport: c.transport.name().to_string(),
        })
        .collect())
}

pub fn clients_remove(cfg: &Config, name: &str) -> Result<()> {
    registry(cfg)?.remove(name)
}

/// One-time enrollment link for `approver` to enroll `kind` from a phone or browser, bound to
/// the approver's identity: removing the approver ends it.
pub fn enroll_link(cfg: &Config, approver: &str, kind: MethodKind) -> Result<String> {
    let id = approvers(cfg)?.invite(approver, false)?;
    let token = gate_server::Links::open(&gate_server::enroll_path(cfg)).create(
        approver,
        &id,
        kind,
        ENROLL_LINK_TTL,
    )?;
    Ok(format!("{}/enroll/{token}", cfg.public_url()))
}

/// How long an enrollment link the CLI prints stays valid.
const ENROLL_LINK_TTL: u64 = 24 * 3600;

/// The header the unix socket trusts for the client's name.
pub const SOCKET_CLIENT_HEADER: &str = gate_server::CLIENT_HEADER;
/// The header the unix socket trusts for the client's registration.
pub const SOCKET_CLIENT_ID_HEADER: &str = gate_server::CLIENT_ID_HEADER;

/// The unix socket `vault-gate ssh-entry` forwards to.
pub fn api_socket(cfg: &Config) -> std::path::PathBuf {
    gate_server::socket_path(cfg)
}

/// Run the server until it stops.
pub fn serve(cfg: &Config) -> Result<()> {
    use std::sync::RwLock;

    use gate_core::audit::Audit;
    use gate_core::catalogue::Catalogue;
    use gate_core::challenge::Ledger;
    use gate_core::store::Store;

    install_crypto_provider();
    gate_core::fsio::ensure_dir(&cfg.paths.state_dir, 0o750)?;
    // First, before TLS upkeep, the setup notice or anything else starts: a second service on
    // the same state directory stops here and changes nothing.
    let owner = gate_server::own_state_dir(&cfg.paths.state_dir)?;
    let catalogue = Catalogue::load(&cfg.paths.catalogue())?;
    let backend = gate_vault::backend(cfg)?;
    let secrets = secrets_over(backend.clone());
    let dns = gate_net::dns::provider(cfg, secrets.clone())?;
    let dns_pin = cfg.dns.pin.then(|| dns_pin_check(cfg, dns.clone()));
    let tls = gate_net::tls::Tls::start(cfg, Some(secrets.clone()), dns)?;
    tls.spawn_maintenance();
    announce_start(cfg, tls.ca_fingerprint());
    let notifiers = gate_notify::notifiers(cfg, secrets)?;
    let methods = methods(cfg)?;
    // The runner stays when root runs are turned off: runs already approved still end, and
    // their outputs are still delivered or dropped through it. The plan of each request refuses
    // new approvals and starts while root runs are off.
    let root: Option<Arc<dyn gate_core::plugin::RootRunner>> =
        Some(Arc::new(gate_vault::SudoRootRunner::new(cfg)));
    let posture_cfg = cfg.clone();
    let tls_http01 = tls.clone();
    let deps = gate_server::Deps {
        cfg: cfg.clone(),
        catalogue: Arc::new(RwLock::new(catalogue)),
        // Root runs follow the root helper's lifecycle; the service never expires one itself.
        store: Arc::new(
            Store::open(cfg.paths.requests())?
                .with_lifecycle_elsewhere(gate_core::catalogue::Kind::RootRun),
        ),
        audit: Arc::new(Audit::for_config(cfg)),
        ledger: Arc::new(Ledger::new(cfg.paths.nonces())),
        methods,
        executor: Arc::new(gate_vault::LocalExecutor::new(cfg, backend)),
        root,
        notify: Arc::new(move |n| gate_notify::dispatch(&notifiers, n)),
        tls: tls.server_config(),
        http01: Arc::new(move |t: &str| tls_http01.http01(t)),
        client_cert_name: Arc::new(gate_net::pki::client_name_from_cert),
        posture: Arc::new(move || {
            let cat = Catalogue::load(&posture_cfg.paths.catalogue()).unwrap_or_default();
            let facts = facts(&posture_cfg).unwrap_or_default();
            gate_core::posture::evaluate(&posture_cfg, &cat, &facts)
        }),
        enroll: Arc::new(gate_server::Links::open(&gate_server::enroll_path(cfg))),
        dns_pin,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Io(format!("cannot start the runtime: {e}")))?;
    rt.block_on(gate_server::serve(deps, owner))
}

/// The setup page's token: the one in `<state_dir>/setup-token`, made (random, 0600) when the
/// file is missing or empty. The flag says it was made now, which is the first start.
pub fn ensure_setup_token(cfg: &Config) -> Result<(String, bool)> {
    let path = cfg.paths.setup_token();
    if let Some(bytes) = gate_core::fsio::read_capped(&path, 4096)? {
        let token = String::from_utf8_lossy(&bytes).trim().to_string();
        if !token.is_empty() {
            return Ok((token, false));
        }
    }
    let token = gate_core::ids::random_hex(16);
    gate_core::fsio::write_atomic(&path, format!("{token}\n").as_bytes(), 0o600)?;
    Ok((token, true))
}

/// What a person needs from the log of a service nobody ran `setup` for (the container): the
/// CA's fingerprint, to compare before trusting it, and where the setup page is. The token never
/// goes to the log, which under systemd the journal keeps: `vault-gate setup-link` prints the
/// whole link to whoever can read the token file.
fn announce_start(cfg: &Config, ca_fingerprint: Option<String>) {
    if let Some(fp) = ca_fingerprint {
        eprintln!("vault-gate: CA certificate SHA-256 fingerprint: {fp}");
    }
    match ensure_setup_token(cfg) {
        Ok(_) => eprintln!("{}", setup_page_notice(cfg)),
        Err(e) => eprintln!("vault-gate: cannot make the setup token: {e}"),
    }
}

/// The start-up line about the setup page: its address, never its token.
fn setup_page_notice(cfg: &Config) -> String {
    format!(
        "vault-gate: setup page (shows where each piece stands): {}/setup; \
         print its link with the token: vault-gate setup-link",
        cfg.public_url()
    )
}

/// The setup page's whole link, token included, read from the token file the service made.
pub fn setup_link(cfg: &Config) -> Result<String> {
    let path = cfg.paths.setup_token();
    let bytes = match gate_core::fsio::read_capped(&path, 4096) {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(Error::NotFound(format!(
                "{}: the service makes it at its first start",
                path.display()
            )));
        }
        Err(e) => {
            return Err(Error::Refused(format!(
                "cannot read {}: {e}; run it as root (sudo vault-gate setup-link) or as the service's account",
                path.display()
            )));
        }
    };
    let token = String::from_utf8_lossy(&bytes).trim().to_string();
    if token.is_empty() {
        return Err(Error::NotFound(format!(
            "{} is empty: restart the service to make a new token",
            path.display()
        )));
    }
    Ok(format!("{}/setup?token={token}", cfg.public_url()))
}

/// One process-wide rustls provider, so every TLS user in the binary agrees.
fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

// ---- gate-vault -------------------------------------------------------------------------

/// What doctor learns from the secret store: its one-line check, the DNS provider's own check
/// of its credential and zone (with a provider configured), and, with the DNS pin on, the
/// records that changed since the pin. All use one opening of the store, so a doctor run logs
/// in to the vault once (as root each opening is a fresh, throwaway login), not once per check:
/// a few runs a minute would otherwise hit the vault's login rate limit.
pub struct VaultChecks {
    pub backend: Result<String>,
    pub provider: Option<Result<String>>,
    pub pins: Option<Result<Vec<String>>>,
}

pub fn doctor_vault_checks(cfg: &Config) -> VaultChecks {
    let pins = cfg.dns.pin;
    let provider = has_dns_provider(cfg);
    if let UnlockForCheck::NotCheckable(why) = unlock_for_check(&cfg.secrets.unlock) {
        install_crypto_provider();
        let opened = with_cli_backend(cfg, |b| {
            Ok((
                provider.then(|| check_provider_with(cfg, b.clone())),
                pins.then(|| check_pins_with(cfg, b)),
            ))
        });
        let (provider, pins) = match opened {
            Ok(both) => both,
            Err(e) => (
                provider.then(|| Err(Error::Backend(e.to_string()))),
                pins.then(|| Err(Error::Backend(e.to_string()))),
            ),
        };
        return VaultChecks {
            backend: Ok(why),
            provider,
            pins,
        };
    }
    install_crypto_provider();
    let opened = with_cli_backend(cfg, |b| {
        let check = b.check();
        // A failed check means the store did not answer; asking it again for the DNS
        // credential would only be a second failed login.
        let unanswered =
            |e: &Error| Error::Backend(format!("the secret store does not answer: {e}"));
        let provider_check = provider.then(|| match &check {
            Err(e) if cfg.dns.credentials.is_some() => Err(unanswered(e)),
            _ => check_provider_with(cfg, b.clone()),
        });
        let pin_check = pins.then(|| match &check {
            Err(e) if cfg.dns.credentials.is_some() => Err(unanswered(e)),
            _ => check_pins_with(cfg, b.clone()),
        });
        Ok((check, provider_check, pin_check))
    });
    match opened {
        Ok((backend, provider, pins)) => VaultChecks {
            backend,
            provider,
            pins,
        },
        Err(e) => VaultChecks {
            provider: provider.then(|| Err(Error::Backend(e.to_string()))),
            pins: pins.then(|| Err(Error::Backend(e.to_string()))),
            backend: Err(e),
        },
    }
}

/// A DNS provider is configured (the manual provider has nothing to check).
fn has_dns_provider(cfg: &Config) -> bool {
    !matches!(cfg.dns.provider.as_str(), "" | "none" | "manual")
}

/// The DNS provider's own check of its credential and access to the approval host's zone, so a
/// wrong credential shows in doctor instead of at the first certificate order.
fn check_provider_with(
    cfg: &Config,
    b: Arc<dyn gate_core::plugin::SecretBackend>,
) -> Result<String> {
    let p = gate_net::dns::provider(cfg, secrets_over(b))?
        .ok_or_else(|| Error::Invalid("no [dns] provider is configured".into()))?;
    p.check(&cfg.public_host())
}

fn check_pins_with(
    cfg: &Config,
    b: Arc<dyn gate_core::plugin::SecretBackend>,
) -> Result<Vec<String>> {
    let p = gate_net::dns::provider(cfg, secrets_over(b))?
        .ok_or_else(|| Error::Invalid("no [dns] provider is configured".into()))?;
    gate_net::dns::check_pins(cfg, &*p, &gate_net::dns::pin_path(cfg))
}

/// Run `f` with the secret store, from a command (doctor, tighten, notify test) rather than the
/// service. As root, bw would write its data into the service's directory as root and lock the
/// service out of it, and a systemd credential exists only inside the service; so the store is
/// opened from a private, throwaway directory, with the credential decrypted into memory.
fn with_cli_backend<T>(
    cfg: &Config,
    f: impl FnOnce(Arc<dyn gate_core::plugin::SecretBackend>) -> Result<T>,
) -> Result<T> {
    if !crate::sys::euid().is_some_and(|u| u == 0) {
        return f(gate_vault::backend(cfg)?);
    }
    with_private_store(cfg, &std::env::temp_dir(), &decrypt_credential, f)
}

/// [`with_cli_backend`] as root: the store opened from a throwaway directory under `base`
/// ([`gate_vault::Scratch`]: held while the store or a CLI it started is open, removed after,
/// and swept by the next command when this one is stopped first), a systemd credential's secret
/// taken from `decrypt` and held only in memory (see [`Held`]), so no stop of the command at
/// any point leaves the secret in a file.
fn with_private_store<T>(
    cfg: &Config,
    base: &Path,
    decrypt: &dyn Fn(&str) -> Result<zeroize::Zeroizing<Vec<u8>>>,
    f: impl FnOnce(Arc<dyn gate_core::plugin::SecretBackend>) -> Result<T>,
) -> Result<T> {
    let scratch = Arc::new(gate_vault::Scratch::new(base)?);
    let open = |c: &Config| gate_vault::backend_in(c, scratch.clone());
    match unlock_for_check(&cfg.secrets.unlock) {
        UnlockForCheck::AsConfigured => open(cfg).and_then(f),
        UnlockForCheck::Decrypt { name } => decrypt(&name)
            .and_then(|secret| Held::new(&secret))
            .and_then(|held| {
                let mut copy = cfg.clone();
                copy.secrets.unlock = held.unlock();
                // `held` lives until `f` returns: the backend reads the secret when it logs in.
                let r = open(&copy).and_then(f);
                drop(held);
                r
            }),
        UnlockForCheck::NotCheckable(why) => Err(Error::Invalid(format!(
            "{why}; only the running service can open the secret store"
        ))),
    }
}

/// An unlock secret held in an anonymous memory file (`memfd_create`): it has no name in any
/// filesystem, is closed on exec, and goes with this process however it ends. The backend reads
/// it as `file:/proc/self/fd/<n>`, the way it reads any unlock file, mode 0600 included.
struct Held(std::fs::File);

impl Held {
    fn new(secret: &[u8]) -> Result<Self> {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: the name is a NUL-terminated literal and the flags are plain bits; the result
        // is checked before use.
        let fd = unsafe { libc::memfd_create(c"vault-gate-unlock".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(Error::Io(format!(
                "cannot hold the unlock secret in memory: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `fd` was just returned by memfd_create and nothing else owns it.
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        let io = |e: std::io::Error| Error::Io(format!("the in-memory unlock secret: {e}"));
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(io)?;
        f.write_all(secret).map_err(io)?;
        Ok(Held(f))
    }

    /// The `secrets.unlock` value that reads it.
    fn unlock(&self) -> String {
        use std::os::fd::AsRawFd;
        format!("file:/proc/self/fd/{}", self.0.as_raw_fd())
    }
}

/// How doctor, run as root outside the service, reaches the unlock secret for its login check.
#[derive(Debug, PartialEq, Eq)]
enum UnlockForCheck {
    /// Read it the way the configuration says (a file, the environment).
    AsConfigured,
    /// A systemd credential exists only inside the service; decrypt the host-encrypted file
    /// into memory instead.
    Decrypt { name: String },
    /// Typed at each start: only the running service holds it.
    NotCheckable(String),
}

fn unlock_for_check(unlock: &str) -> UnlockForCheck {
    if let Some(name) = unlock.strip_prefix("systemd-creds:") {
        return UnlockForCheck::Decrypt {
            name: name.to_string(),
        };
    }
    if unlock == "prompt" {
        return UnlockForCheck::NotCheckable(
            "not checked: the unlock secret is typed at each start".into(),
        );
    }
    UnlockForCheck::AsConfigured
}

/// The encrypted file the unit loads credential `name` from: the last
/// `LoadCredentialEncrypted=name:/path` in `systemctl cat` output (the unit and its drop-ins).
fn credential_file(unit: &str, name: &str) -> Option<std::path::PathBuf> {
    unit.lines()
        .filter_map(|l| l.trim().strip_prefix("LoadCredentialEncrypted="))
        .filter_map(|v| v.split_once(':'))
        .filter(|(n, p)| *n == name && p.starts_with('/'))
        .map(|(_, p)| std::path::PathBuf::from(p))
        .next_back()
}

/// `systemd-creds decrypt` the unit's encrypted credential `name` to its standard output, read
/// through a pipe into memory. The file is the one the unit loads, else setup's own.
fn decrypt_credential(name: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let unit = std::process::Command::new("systemctl")
        .args(["cat", crate::templates::UNIT_NAME])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let file =
        credential_file(&unit, name).unwrap_or_else(|| crate::setup::answers::UNLOCK_CRED.into());
    let out = std::process::Command::new("systemd-creds")
        .arg("decrypt")
        .arg(format!("--name={name}"))
        .arg(&file)
        .arg("-")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map_err(|e| Error::Backend(format!("systemd-creds: {e}")))?;
    let secret = zeroize::Zeroizing::new(out.stdout);
    if !out.status.success() {
        return Err(Error::Backend(format!(
            "systemd-creds could not decrypt {}",
            file.display()
        )));
    }
    Ok(secret)
}

/// Hand a secret typed at start to the backend (`secrets.unlock = "prompt"`).
pub fn set_prompted_secret(secret: String) {
    gate_vault::set_prompted_secret(secret)
}

/// The root helper entry: the binary runs this when argv[0] ends in `vault-gate-root`.
pub fn root_helper_main(args: &[String], cfg: &Config) -> ExitCode {
    let cat = match gate_core::catalogue::Catalogue::load(&cfg.paths.catalogue()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vault-gate-root: {e}");
            return ExitCode::from(2);
        }
    };
    // Everything the helper trusts lives in its own directory, checked once here.
    let root = match gate_vault::RootDir::open(&cfg.root_runs.state_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vault-gate-root: {e}");
            return ExitCode::from(2);
        }
    };
    // The helper verifies against root's own copy of the approvers, never the service's store.
    let methods = match gate_auth::Approvers::open(&root.join(ROOT_APPROVERS))
        .and_then(|a| gate_auth::methods(cfg, a))
    {
        Ok(m) => m,
        Err(e) => {
            eprintln!("vault-gate-root: {e}");
            return ExitCode::from(2);
        }
    };
    // The DNS pin's records and the provider's credentials are the service's: a run asks the
    // service, over its socket, right before it starts.
    let socket = gate_server::socket_path(cfg);
    let pin: gate_vault::root::PinCheck = if cfg.dns.pin {
        Box::new(move || gate_vault::root::ask_service_pin(&socket))
    } else {
        Box::new(|| Ok(()))
    };
    gate_vault::helper_main(args, cfg, &cat, &methods, root, pin)
}

const ROOT_APPROVERS: &str = "approvers.json";

/// Root's copy of the approver store, the only one the root helper trusts.
pub fn root_approvers_path(cfg: &Config) -> std::path::PathBuf {
    root_state_dir(cfg).join(ROOT_APPROVERS)
}

/// Copy the service's approvers and credentials into root's copy (root only, root runs on).
/// Returns the approver names root's copy now holds, or None when there is nothing to do.
pub fn trust_approvers(cfg: &Config) -> Result<Option<Vec<String>>> {
    if !cfg.root_runs.enabled || crate::sys::euid() != Some(0) {
        return Ok(None);
    }
    let dir = gate_vault::RootDir::open(&root_state_dir(cfg))?;
    let root = gate_auth::Approvers::open(&dir.join(ROOT_APPROVERS))?;
    root.import_credentials(&*approvers(cfg)?)?;
    Ok(Some(root.list()?.into_iter().map(|a| a.name).collect()))
}

/// Where the root helper keeps its own copies, which the root-runs drop-in makes writable:
/// outside the service's state directory, so the service cannot rename or replace it.
pub fn root_state_dir(cfg: &Config) -> std::path::PathBuf {
    cfg.root_runs.state_dir.clone()
}

// ---- gate-net ---------------------------------------------------------------------------

/// Mirrors gate-net's `TlsStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsStatus {
    pub source: String,
    pub subject: String,
    pub issuer: String,
    /// Seconds since the epoch.
    pub not_before: u64,
    pub not_after: u64,
    pub names: Vec<String>,
    /// The ACME source has no certificate from its CA yet and serves a short-lived placeholder.
    pub placeholder: bool,
}

pub fn tls_status(cfg: &Config) -> Result<TlsStatus> {
    let st = match gate_net::tls::Tls::inspect(cfg) {
        Ok(st) => st,
        // An ACME source with no certificate file yet serves a placeholder in memory until the
        // CA's certificate arrives.
        Err(gate_core::Error::NotFound(_))
            if cfg.tls.source == gate_core::config::TlsSource::Acme =>
        {
            return Ok(TlsStatus {
                placeholder: true,
                source: "acme".into(),
                subject: String::new(),
                issuer: String::new(),
                not_before: 0,
                not_after: 0,
                names: if cfg.tls.acme.domains.is_empty() {
                    vec![cfg.public_host()]
                } else {
                    cfg.tls.acme.domains.clone()
                },
            });
        }
        Err(e) => return Err(e),
    };
    Ok(TlsStatus {
        placeholder: false,
        source: serde_json::to_value(st.source)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default(),
        subject: st.subject,
        issuer: st.issuer,
        not_before: st.not_before,
        not_after: st.not_after,
        names: st.names,
    })
}

/// The SHA-256 fingerprint (colon hex) of vault-gate's own CA, once the service created it.
/// Computed here from `<state_dir>/tls/ca.crt` so the installer can print it.
pub fn ca_fingerprint(cfg: &Config) -> Option<String> {
    let pem = std::fs::read(cfg.paths.tls_dir().join("ca.crt")).ok()?;
    fingerprint_pem(&pem)
}

/// SHA-256 of the first certificate in a PEM file, as colon-separated upper-case hex.
pub fn fingerprint_pem(pem: &[u8]) -> Option<String> {
    use sha2::{Digest, Sha256};
    let der = ureq::tls::parse_pem(pem).find_map(|item| match item {
        Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.der().to_vec()),
        _ => None,
    })?;
    let digest = Sha256::digest(&der);
    Some(
        digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Mirrors gate-net's `pki::ClientBundle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientBundle {
    pub cert_pem: String,
    pub key_pem: zeroize::Zeroizing<String>,
    pub ca_pem: String,
    pub fingerprint: String,
}

/// The SHA-256 a certificate client's registration holds, for the certificate in `cert_pem`.
pub fn cert_sha256(cert_pem: &str) -> Result<String> {
    Ok(gate_server::clients::cert_sha256(
        &gate_net::pki::pem_to_der(cert_pem)?,
    ))
}

pub fn issue_client_cert(cfg: &Config, client: &str, days: u32) -> Result<ClientBundle> {
    install_crypto_provider();
    let b = gate_net::pki::issue_client(cfg, client, days)?;
    Ok(ClientBundle {
        cert_pem: b.cert_pem,
        key_pem: zeroize::Zeroizing::new(b.key_pem),
        ca_pem: b.ca_pem,
        fingerprint: b.fingerprint,
    })
}

/// The server's check before each approval with `dns.pin` on: the records must match the pin.
fn dns_pin_check(
    cfg: &Config,
    provider: Option<Arc<dyn gate_core::plugin::DnsProvider>>,
) -> gate_server::DnsPinFn {
    let (cfg, path) = (cfg.clone(), gate_net::dns::pin_path(cfg));
    Arc::new(move || {
        let p = provider.as_ref().ok_or_else(|| {
            Error::Invalid("dns.pin is on but no [dns] provider is configured".into())
        })?;
        pin_holds(gate_net::dns::check_pins(&cfg, &**p, &path)?)
    })
}

/// A pin holds when no record changed.
fn pin_holds(changed: Vec<String>) -> Result<()> {
    if changed.is_empty() {
        Ok(())
    } else {
        Err(Error::Refused(format!(
            "changed since the pin: {}; check the zone, then take the pin again with vault-gate tighten dns",
            changed.join("; ")
        )))
    }
}

/// Where the DNS pin is kept: `<state_dir>/dns-pin.json`.
pub fn dns_pin_path(cfg: &Config) -> std::path::PathBuf {
    gate_net::dns::pin_path(cfg)
}

/// Take the DNS pin now, with `cfg`'s provider and names, into `<state_dir>/dns-pin.json`.
/// Returns how many names it covers.
pub fn dns_pin_now(cfg: &Config) -> Result<usize> {
    install_crypto_provider();
    let path = gate_net::dns::pin_path(cfg);
    let pin = with_cli_backend(cfg, |b| {
        let p = gate_net::dns::provider(cfg, secrets_over(b))?
            .ok_or_else(|| Error::Invalid("no [dns] provider is configured".into()))?;
        gate_net::dns::pin_now(cfg, &*p, &path)
    })?;
    // The service reads the pin; doctor and tighten run as root.
    crate::sys::fix_store_owner(&path, false)?;
    Ok(pin.records.len())
}

// ---- gate-notify ------------------------------------------------------------------------

/// Send a test message on every configured channel; one result per channel.
pub fn notify_test(cfg: &Config) -> Result<Vec<(String, Result<()>)>> {
    let url = cfg.public_url();
    with_cli_backend(cfg, |b| {
        Ok(gate_notify::notifiers(cfg, secrets_over(b))?
            .into_iter()
            .map(|n| (n.kind().to_string(), gate_notify::test_message(&n, &url)))
            .collect())
    })
}

/// Drop the delivery status of every channel `cfg` does not configure. Only a configuration a
/// setup or tighten run committed decides this: a service started with a candidate that is then
/// undone must not take the status of the channels that stay.
pub fn retire_notify_status(cfg: &Config) {
    gate_notify::retire(cfg)
}

fn secrets_over(
    backend: Arc<dyn gate_core::plugin::SecretBackend>,
) -> Arc<dyn gate_core::plugin::Secrets> {
    struct Via(Arc<dyn gate_core::plugin::SecretBackend>);
    impl gate_core::plugin::Secrets for Via {
        fn resolve(&self, r: &gate_core::config::SecretRef) -> Result<String> {
            self.0.get(r)
        }
    }
    Arc::new(Via(backend))
}

// ---- setup's login check and small helpers ----------------------------------------------

/// Setup's check that the vault account logs in. `cfg` is the configuration the answers make
/// (the server, account and CA file asked for, the outbound proxy configured), `password` the
/// master password typed. `bw` runs as the service will run it ([`gate_vault::VaultCli`]: the
/// same environment, proxy and seeded server) in a throwaway directory under `base`
/// ([`gate_vault::Scratch`]), removed after the check and swept by the next one when setup is
/// stopped first. Returns `Ok(false)` when `bw` is not installed.
pub fn bw_login_check(cfg: &Config, password: &str, base: &Path) -> Result<bool> {
    let program = if cfg.secrets.cli.is_empty() {
        "bw"
    } else {
        &cfg.secrets.cli
    };
    let Some(bw) = which(program) else {
        return Ok(false);
    };
    let mut c = cfg.clone();
    c.secrets.cli = bw.display().to_string();
    let scratch = Arc::new(gate_vault::Scratch::new(base)?);
    let cli = gate_vault::VaultCli::in_scratch(&c, gate_vault::cli::Kind::Bw, scratch)?;
    gate_vault::bw::login_check(&cli, &cfg.secrets.account, password)?;
    Ok(true)
}

/// Find a program on PATH.
pub fn which(program: &str) -> Option<std::path::PathBuf> {
    if program.contains('/') {
        let p = std::path::PathBuf::from(program);
        return p.is_file().then_some(p);
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(program))
            .find(|p| p.is_file())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A second service on a state directory another one serves stops before it starts TLS
    /// upkeep, writes the setup token or opens the stores.
    #[test]
    fn a_second_service_stops_before_it_starts_anything() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().to_path_buf();
        let _live = gate_server::own_state_dir(d.path()).unwrap();
        let e = serve(&cfg).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn setup_token_is_made_once_and_private() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().to_path_buf();
        assert!(!cfg.paths.setup_token().exists());
        let (t, made) = ensure_setup_token(&cfg).unwrap();
        assert!(made);
        assert_eq!(t.len(), 32);
        assert!(t.bytes().all(|c| c.is_ascii_hexdigit()));
        let mode = std::fs::metadata(cfg.paths.setup_token())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A later start keeps it, and an empty file is replaced.
        assert_eq!(ensure_setup_token(&cfg).unwrap(), (t, false));
        std::fs::write(cfg.paths.setup_token(), "\n").unwrap();
        let (t2, made2) = ensure_setup_token(&cfg).unwrap();
        assert!(made2 && t2.len() == 32);
    }

    /// A stand-in `bw` that logs each command and keeps its login in its own directory.
    const FAKE_BW: &str = r#"#!/bin/bash
dir="$(dirname "$0")"
printf '%s\n' "$1" >> "$dir/calls.log"
case "$1" in
  status)
    if [ -f "$dir/logged-in" ]; then
      echo '{"serverUrl":"https://vault.example.com","userEmail":"gate@example.com","status":"locked"}'
    else
      echo '{"serverUrl":null,"userEmail":null,"status":"unauthenticated"}'
    fi ;;
  config) echo "Saved setting config." ;;
  login) touch "$dir/logged-in"; echo "You are logged in!" ;;
  unlock) printf 'session-key' ;;
  sync) echo "Syncing complete." ;;
  list) echo '[{"id":"i1","name":"cf-dns","login":{"password":"dns-token"}}]' ;;
  *) echo "unknown command" >&2; exit 1 ;;
esac
"#;

    #[test]
    fn doctor_opens_the_secret_store_once_for_both_checks() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bw");
        std::fs::write(&bin, FAKE_BW).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let unlock = d.path().join("unlock");
        std::fs::write(&unlock, "a long master password\n").unwrap();
        std::fs::set_permissions(&unlock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().join("state");
        cfg.secrets.backend = gate_core::config::SecretBackendKind::Bw;
        cfg.secrets.cli = bin.display().to_string();
        cfg.secrets.server_url = "https://vault.example.com".into();
        cfg.secrets.account = "gate@example.com".into();
        cfg.secrets.unlock = format!("file:{}", unlock.display());
        cfg.dns.provider = "cloudflare".into();
        cfg.dns.credentials = Some(gate_core::config::SecretRef {
            item: "cf-dns".into(),
            field: "password".into(),
        });
        cfg.dns.options.insert("zone_id".into(), "z1".into());
        // Nothing listens there: the pin check fails after it has the credential.
        cfg.dns
            .options
            .insert("api_url".into(), "http://127.0.0.1:9".into());
        cfg.dns.pin = true;
        let checks = doctor_vault_checks(&cfg);
        assert!(checks.backend.is_ok(), "{:?}", checks.backend.err());
        assert!(checks.pins.is_some());
        // The provider's own check ran too, with the same session, and reports the dead API.
        assert!(
            matches!(checks.provider, Some(Err(_))),
            "{:?}",
            checks.provider
        );
        let calls = std::fs::read_to_string(d.path().join("calls.log")).unwrap();
        // One session for the store check and the DNS credential: one unlock (an unlock per
        // opening, and as root a login per opening, is what hit the vault's rate limit).
        assert_eq!(
            calls.lines().filter(|l| *l == "unlock").count(),
            1,
            "{calls}"
        );
        assert_eq!(
            calls.lines().filter(|l| *l == "login").count(),
            1,
            "{calls}"
        );
    }

    /// A stand-in `bw` that logs in and unlocks only with the master password `SENTINEL-unlock`,
    /// as `bw` reads it from `--passwordenv`.
    const STRICT_BW: &str = r#"#!/bin/bash
dir="$(dirname "$0")"
case "$1" in
  status)
    if [ -f "$dir/logged-in" ]; then
      echo '{"serverUrl":"https://vault.example.com","userEmail":"gate@example.com","status":"locked"}'
    else
      echo '{"serverUrl":null,"userEmail":null,"status":"unauthenticated"}'
    fi ;;
  config) echo "Saved setting config." ;;
  login|unlock)
    [ "${VAULT_GATE_BW_PASSWORD:-}" = "SENTINEL-unlock" ] || { echo "Invalid master password." >&2; exit 1; }
    if [ "$1" = login ]; then touch "$dir/logged-in"; echo "You are logged in!"; else printf 'session-key'; fi ;;
  sync) echo "Syncing complete." ;;
  list) echo '[]' ;;
  *) echo "unknown command" >&2; exit 1 ;;
esac
"#;

    /// Whether any file under `dir` holds `needle`.
    fn tree_holds(dir: &Path, needle: &[u8]) -> bool {
        std::fs::read_dir(dir).is_ok_and(|entries| {
            entries.flatten().any(|e| {
                let p = e.path();
                if p.is_dir() {
                    tree_holds(&p, needle)
                } else {
                    std::fs::read(&p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle))
                }
            })
        })
    }

    /// A command that opens the secret store as root with an encrypted unlock credential (doctor,
    /// the DNS pin, notify test) holds the decrypted secret in memory only: while the store is
    /// open, and after the command is stopped part way, no file holds it.
    #[test]
    fn a_decrypted_unlock_secret_is_never_a_file() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bw");
        std::fs::write(&bin, STRICT_BW).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = Config::default();
        cfg.secrets.backend = gate_core::config::SecretBackendKind::Bw;
        cfg.secrets.cli = bin.display().to_string();
        cfg.secrets.server_url = "https://vault.example.com".into();
        cfg.secrets.account = "gate@example.com".into();
        cfg.secrets.unlock = "systemd-creds:unlock".into();
        let base = d.path().join("tmp");
        std::fs::create_dir(&base).unwrap();
        let decrypt = |name: &str| -> Result<zeroize::Zeroizing<Vec<u8>>> {
            assert_eq!(name, "unlock");
            Ok(zeroize::Zeroizing::new(b"SENTINEL-unlock\n".to_vec()))
        };
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_private_store::<()>(&cfg, &base, &decrypt, |b| {
                // The store logs in and unlocks with the secret: the backend reads it.
                b.check()?;
                assert!(
                    !tree_holds(&base, b"SENTINEL-unlock"),
                    "a file holds the unlock secret while the store is open"
                );
                panic!("stopped part way");
            })
        }));
        assert!(
            stopped.is_err(),
            "{:?}",
            stopped.map(|r| r.map_err(|e| e.to_string()))
        );
        assert!(
            !tree_holds(&base, b"SENTINEL-unlock"),
            "a file holds the unlock secret after the stop"
        );
    }

    fn check_dirs(base: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(base)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// The private store directory of a command stopped part way (its bw login state, tokens
    /// for the vault account, inside) is removed by the next command; a directory another
    /// running command holds, or one not yet marked held, stays; a command that fails part way
    /// removes its own.
    #[test]
    fn a_stopped_commands_store_directory_goes_with_the_next_command() {
        use gate_vault::scratch::PREFIX;
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bw");
        std::fs::write(&bin, STRICT_BW).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = Config::default();
        cfg.secrets.backend = gate_core::config::SecretBackendKind::Bw;
        cfg.secrets.cli = bin.display().to_string();
        cfg.secrets.server_url = "https://vault.example.com".into();
        cfg.secrets.account = "gate@example.com".into();
        cfg.secrets.unlock = "systemd-creds:unlock".into();
        let base = d.path().join("tmp");
        std::fs::create_dir(&base).unwrap();
        let decrypt = |_: &str| -> Result<zeroize::Zeroizing<Vec<u8>>> {
            Ok(b"SENTINEL-unlock\n".to_vec().into())
        };
        // A command that panics part way still removes its directory.
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_private_store::<()>(&cfg, &base, &decrypt, |b| {
                b.check()?;
                panic!("stopped part way");
            })
        }));
        assert!(stopped.is_err());
        assert_eq!(check_dirs(&base), Vec::<String>::new());
        // A command killed while the store was open: marked held, and nobody holds its lock.
        let killed = base.join(format!("{PREFIX}killed"));
        std::fs::create_dir(&killed).unwrap();
        std::fs::write(killed.join(".held"), "").unwrap();
        std::fs::write(
            killed.join("data.json"),
            "{\"user_u1_token_accessToken\":\"t\"}",
        )
        .unwrap();
        // Another command still running holds its directory; one between making its directory
        // and taking the lock has not marked it yet.
        let running = gate_vault::Scratch::new(&base).unwrap();
        let unmarked = base.join(format!("{PREFIX}unmarked"));
        std::fs::create_dir(&unmarked).unwrap();
        with_private_store(&cfg, &base, &decrypt, |b| b.check()).unwrap();
        let mut want = vec![
            running
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            format!("{PREFIX}unmarked"),
        ];
        want.sort();
        assert_eq!(check_dirs(&base), want);
        drop(running);
    }

    #[test]
    fn the_setup_token_stays_out_of_the_log_and_setup_link_prints_it() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().to_path_buf();
        assert!(matches!(setup_link(&cfg), Err(Error::NotFound(_))));
        let (token, _) = ensure_setup_token(&cfg).unwrap();
        let notice = setup_page_notice(&cfg);
        assert!(!notice.contains(&token), "{notice}");
        assert!(notice.contains("vault-gate setup-link"), "{notice}");
        assert_eq!(
            setup_link(&cfg).unwrap(),
            format!("{}/setup?token={token}", cfg.public_url())
        );
    }

    #[test]
    fn a_pin_holds_only_with_no_changed_record() {
        assert!(pin_holds(Vec::new()).is_ok());
        let e = pin_holds(vec!["gate.example.com A: 192.0.2.1 -> 192.0.2.66".into()])
            .unwrap_err()
            .to_string();
        assert!(e.contains("192.0.2.66") && e.contains("tighten dns"), "{e}");
    }

    #[test]
    fn doctor_reaches_each_kind_of_unlock_secret() {
        assert_eq!(
            unlock_for_check("systemd-creds:unlock"),
            UnlockForCheck::Decrypt {
                name: "unlock".into()
            }
        );
        assert!(matches!(
            unlock_for_check("prompt"),
            UnlockForCheck::NotCheckable(_)
        ));
        assert_eq!(
            unlock_for_check("file:/etc/vault-gate/unlock"),
            UnlockForCheck::AsConfigured
        );
        assert_eq!(unlock_for_check("env:X"), UnlockForCheck::AsConfigured);
        let unit = "# /etc/systemd/system/vault-gate.service\n[Service]\n\
            LoadCredentialEncrypted=unlock:/etc/vault-gate/unlock.cred\n\
            # /etc/systemd/system/vault-gate.service.d/50-cred.conf\n[Service]\n\
            LoadCredentialEncrypted=other:/etc/credstore.encrypted/other\n\
            LoadCredentialEncrypted=unlock:/etc/credstore.encrypted/vault-gate-unlock\n";
        assert_eq!(
            credential_file(unit, "unlock"),
            Some("/etc/credstore.encrypted/vault-gate-unlock".into()),
            "the drop-in's line wins"
        );
        assert_eq!(credential_file(unit, "missing"), None);
        assert_eq!(
            credential_file("LoadCredentialEncrypted=unlock:rel", "unlock"),
            None
        );
    }

    #[test]
    fn the_root_helpers_directory_is_outside_the_services() {
        let cfg = Config::default();
        let root = root_state_dir(&cfg);
        assert!(root.is_absolute());
        assert!(
            !root.starts_with(&cfg.paths.state_dir),
            "{}",
            root.display()
        );
        assert!(!cfg.paths.state_dir.starts_with(&root));
    }

    #[test]
    fn fingerprint_of_a_pem() {
        // A tiny DER payload wrapped as PEM; the fingerprint is SHA-256 of the DER bytes.
        let pem = b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let fp = fingerprint_pem(pem).unwrap();
        assert_eq!(fp.len(), 32 * 3 - 1);
        assert!(fp.starts_with("03:90:58:C6"));
        assert!(fingerprint_pem(b"not a pem").is_none());
    }

    /// The configuration setup's answers make for the login check, with `bw` at `bin`.
    fn answers(bin: &Path, outbound_proxy: &str) -> Config {
        let mut cfg = Config::default();
        cfg.secrets.cli = bin.display().to_string();
        cfg.secrets.server_url = "https://vault.example.com".into();
        cfg.secrets.account = "gate@example.com".into();
        cfg.server.outbound_proxy = outbound_proxy.into();
        cfg
    }

    #[test]
    fn bw_check_keeps_the_password_off_argv() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("argv.log");
        let bw = d.path().join("bw");
        std::fs::write(
            &bw,
            format!(
                "#!/bin/sh\necho \"$@\" >> {log}\necho \"pw=${{VAULT_GATE_BW_PASSWORD:-}}\" >> {log}\n[ \"$1\" = login ] && [ \"$VAULT_GATE_BW_PASSWORD\" != right ] && {{ echo 'Username or password is incorrect.' >&2; exit 1; }}\nexit 0\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bw, std::fs::Permissions::from_mode(0o755)).unwrap();
        let base = d.path().join("tmp");
        std::fs::create_dir(&base).unwrap();
        assert!(bw_login_check(&answers(&bw, ""), "right", &base).unwrap());
        let e = bw_login_check(&answers(&bw, ""), "wrong", &base).unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e}");
        assert!(e.to_string().contains("incorrect"), "{e}");
        assert!(!e.to_string().contains("wrong"), "{e}");
        let text = std::fs::read_to_string(&log).unwrap();
        for line in text.lines().filter(|l| !l.starts_with("pw=")) {
            assert!(!line.contains("right") && !line.contains("wrong"), "{line}");
        }
        assert!(text.contains("login gate@example.com --passwordenv VAULT_GATE_BW_PASSWORD"));
        assert!(!bw_login_check(&answers(&d.path().join("missing"), ""), "x", &base).unwrap());
    }

    /// Setup's login check gives bw its server in its state file before bw first starts, so
    /// bw's first request (made before it reads its command) goes there.
    #[test]
    fn the_login_check_tells_bw_its_server_before_bw_starts() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("data.log");
        let bw = d.path().join("bw");
        std::fs::write(
            &bw,
            format!(
                "#!/bin/sh\nprintf '%s|' \"$1\" >> {log}\ntr -d '\\n' < \"$BITWARDENCLI_APPDATA_DIR/data.json\" >> {log}\necho >> {log}\nexit 0\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bw, std::fs::Permissions::from_mode(0o755)).unwrap();
        let base = d.path().join("tmp");
        std::fs::create_dir(&base).unwrap();
        assert!(bw_login_check(&answers(&bw, ""), "right", &base).unwrap());
        let text = std::fs::read_to_string(&log).unwrap();
        let first = text.lines().next().unwrap();
        let (cmd, data) = first.split_once('|').unwrap();
        assert_eq!(cmd, "login");
        let doc: serde_json::Value = serde_json::from_str(data).unwrap();
        let env = &doc["global_environment_environment"];
        assert_eq!(env["region"], "Self-hosted", "{data}");
        assert_eq!(env["urls"]["base"], "https://vault.example.com", "{data}");
    }

    /// Setup's login check starts bw as the service does: with only what vault-gate gives it,
    /// never the operator's environment (a proxy there would route or break the check), the
    /// configured outbound proxy, and its data in a throwaway directory that is gone after the
    /// check. One a stopped setup left, with bw's login tokens in it, goes with the next check.
    #[test]
    fn the_login_check_runs_bw_as_the_service_does() {
        use gate_vault::scratch::PREFIX;
        let d = tempfile::tempdir().unwrap();
        let bw = d.path().join("bw");
        std::fs::write(
            &bw,
            format!(
                "#!/bin/sh\nenv > {dir}/env-$1.log\nexit 0\n",
                dir = d.path().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bw, std::fs::Permissions::from_mode(0o755)).unwrap();
        let base = d.path().join("tmp");
        std::fs::create_dir(&base).unwrap();
        // A check that setup stopped with Ctrl-C: marked held, its lock gone with the process.
        let stopped = base.join(format!("{PREFIX}stopped"));
        std::fs::create_dir(&stopped).unwrap();
        std::fs::write(stopped.join(".held"), "").unwrap();
        assert!(bw_login_check(&answers(&bw, "http://192.0.2.7:3128"), "right", &base).unwrap());
        assert_eq!(check_dirs(&base), Vec::<String>::new());
        let env: std::collections::BTreeMap<String, String> =
            std::fs::read_to_string(d.path().join("env-login.log"))
                .unwrap()
                .lines()
                .filter_map(|l| l.split_once('='))
                .filter(|(k, _)| !matches!(*k, "PWD" | "SHLVL" | "_" | "OLDPWD"))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        let mut want = vec![
            "BITWARDENCLI_APPDATA_DIR",
            "BW_NOINTERACTION",
            "HOME",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "LANG",
            "PATH",
            "VAULT_GATE_BW_PASSWORD",
            "http_proxy",
            "https_proxy",
        ];
        for pass in ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"] {
            if std::env::var_os(pass).is_some() {
                want.push(pass);
            }
        }
        want.sort();
        assert_eq!(env.keys().map(String::as_str).collect::<Vec<_>>(), want);
        assert_eq!(env["HTTPS_PROXY"], "http://192.0.2.7:3128");
        let appdata = Path::new(&env["BITWARDENCLI_APPDATA_DIR"]);
        assert_eq!(appdata.parent().unwrap().parent().unwrap(), base);
        assert!(
            appdata
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(PREFIX),
            "{}",
            appdata.display()
        );
    }
}
