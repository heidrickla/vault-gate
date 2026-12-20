//! What the wizard asked, as data. The interactive questions (collect.rs) and the command-line
//! flags (`--non-interactive`) both produce `Answers`; the plan is built from `Answers` alone.

use std::collections::BTreeMap;
use std::path::PathBuf;

use gate_core::catalogue::Catalogue;
use gate_core::config::{AcmeChallenge, Config, Notify, SecretBackendKind, SecretRef, TlsSource};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use zeroize::Zeroizing;

use crate::choices;

/// Where the credential the service reads at start lives.
pub const UNLOCK_FILE: &str = "/etc/vault-gate/unlock";
pub const UNLOCK_CRED: &str = "/etc/vault-gate/unlock.cred";
/// Where systemd hands the credential to the service.
pub const UNLOCK_RUNTIME: &str = "/run/credentials/vault-gate.service/unlock";

#[derive(Debug, Clone, PartialEq)]
pub struct Answers {
    /// 1. The name or IP approvers open, and the port.
    pub host: String,
    pub port: u16,
    /// 2. Certificate.
    pub tls: TlsChoice,
    /// 3. Vault.
    pub vault: VaultChoice,
    /// 4. First approver; `None` keeps the approvers there are.
    pub approver: Option<ApproverChoice>,
    /// 5. Clients.
    pub clients: ClientsChoice,
    /// 6. Notifications.
    pub notify: Option<Notify>,
    /// 7. Root runs.
    pub root: RootChoice,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TlsChoice {
    /// vault-gate's own CA.
    OwnCa,
    Files {
        cert: PathBuf,
        key: PathBuf,
    },
    Acme(AcmeChoice),
    /// Behind a reverse proxy: which one, and the address its requests come from.
    Proxy {
        proxy: String,
        trusted: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct AcmeChoice {
    /// A CA name from `choices::ACME_CAS` (or its `-staging` variant) or a directory URL.
    pub directory: String,
    pub email: String,
    pub challenge: AcmeChallenge,
    pub eab_kid: String,
    pub eab_hmac: Option<SecretRef>,
    pub ca_bundle: PathBuf,
    /// The DNS provider, for dns-01.
    pub dns: Option<DnsAnswer>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DnsAnswer {
    pub provider: String,
    pub credentials: Option<SecretRef>,
    pub options: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlock {
    /// A root-only file handed to the service as a systemd credential.
    RootFile,
    /// A systemd credential encrypted to this host with `systemd-creds encrypt`.
    SystemdCreds,
    /// Typed at each start, kept only in memory.
    Prompt,
}

impl Unlock {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "file" | "root-file" => Unlock::RootFile,
            "systemd-creds" => Unlock::SystemdCreds,
            "prompt" => Unlock::Prompt,
            _ => {
                return Err(Error::Invalid(format!(
                    "--unlock is file, systemd-creds or prompt, not {s:?}"
                )));
            }
        })
    }

    /// The `secrets.unlock` value the service reads.
    pub fn config_value(self) -> String {
        match self {
            Unlock::RootFile => format!("file:{UNLOCK_RUNTIME}"),
            Unlock::SystemdCreds => "systemd-creds:unlock".into(),
            Unlock::Prompt => "prompt".into(),
        }
    }

    fn from_config(value: &str) -> Self {
        if value == "prompt" {
            Unlock::Prompt
        } else if value.starts_with("systemd-creds:") {
            Unlock::SystemdCreds
        } else {
            Unlock::RootFile
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum VaultChoice {
    /// The Bitwarden CLI against a Vaultwarden or Bitwarden server. `password` is `None` when
    /// the stored unlock secret is kept as it is.
    Bw {
        server_url: String,
        account: String,
        /// Extra CA certificates `bw` trusts (`secrets.ca_file`); empty for a public CA.
        ca_file: PathBuf,
        unlock: Unlock,
        password: Option<Zeroizing<String>>,
    },
    /// Bitwarden Secrets Manager with a machine-account access token.
    Bws {
        unlock: Unlock,
        token: Option<Zeroizing<String>>,
    },
    /// A local TOML file, for testing and first steps.
    File { path: PathBuf },
}

impl VaultChoice {
    pub fn unlock(&self) -> Option<Unlock> {
        match self {
            VaultChoice::Bw { unlock, .. } | VaultChoice::Bws { unlock, .. } => Some(*unlock),
            VaultChoice::File { .. } => None,
        }
    }

    /// The new unlock secret, when one was typed.
    pub fn secret(&self) -> Option<&Zeroizing<String>> {
        match self {
            VaultChoice::Bw { password, .. } => password.as_ref(),
            VaultChoice::Bws { token, .. } => token.as_ref(),
            VaultChoice::File { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApproverChoice {
    pub name: String,
    pub method: MethodKind,
    /// For `password`.
    pub password: Option<Zeroizing<String>>,
    /// For `ssh-sign`: the OpenSSH public key line.
    pub ssh_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientsChoice {
    pub localhost_open: bool,
    /// A first client with a token: (name, tier).
    pub first: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootChoice {
    pub enabled: bool,
    pub methods: Vec<MethodKind>,
    pub approvals: u32,
}

impl Default for RootChoice {
    fn default() -> Self {
        Self {
            enabled: false,
            methods: vec![MethodKind::Passkey, MethodKind::SshSign],
            approvals: 1,
        }
    }
}

/// The address approvers open: `https://host[:port]`, or `https://host` behind a proxy.
pub fn public_url(host: &str, port: u16, tls: &TlsChoice) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match tls {
        TlsChoice::Proxy { .. } => format!("https://{host}"),
        _ if port == 443 => format!("https://{host}"),
        _ => format!("https://{host}:{port}"),
    }
}

/// Check a host name or IP address as typed: no scheme, no path, no spaces.
pub fn check_host(host: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::Invalid(format!("{host:?} {why}")));
    if host.is_empty() || host.len() > 253 {
        return bad("is not a host name or IP address");
    }
    if host.contains("://") || host.contains('/') {
        return bad("should be only the name or IP address, without https:// or a path");
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let ok = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    });
    if ok {
        Ok(())
    } else {
        bad("is not a host name or IP address")
    }
}

/// The address the main listener binds: the one address `base` already binds (a tightened
/// network piece), else every address. A reverse proxy's loopback-only listener is not kept
/// once the proxy goes.
fn bind_host(base: &Config) -> String {
    if base.tls.source == TlsSource::Proxy {
        return "0.0.0.0".into();
    }
    base.server
        .listen
        .iter()
        .filter(|l| !l.ends_with(":80"))
        .find_map(|l| {
            let (host, _) = l.rsplit_once(':')?;
            let ip: std::net::IpAddr = host.trim_matches(['[', ']']).parse().ok()?;
            (!ip.is_unspecified()).then(|| host.to_string())
        })
        .unwrap_or_else(|| "0.0.0.0".into())
}

/// The main listener's addresses: `host:port`, and loopback on the same port when `host` is one
/// address other than loopback (a tightened network piece). Programs on this host reach the
/// service at `https://localhost:<port>`, and `clients.localhost_open` counts only loopback
/// sources as this host, so a narrowed address never cuts them off.
pub fn main_listen(host: &str, port: impl std::fmt::Display) -> Vec<String> {
    let mut listen = vec![format!("{host}:{port}")];
    match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_unspecified() || ip.is_loopback() => {}
        Ok(std::net::IpAddr::V4(_)) => listen.push(format!("127.0.0.1:{port}")),
        Ok(std::net::IpAddr::V6(_)) => listen.push(format!("[::1]:{port}")),
        Err(_) => {}
    }
    listen
}

/// Whether any root-run operation is on.
fn root_ops_on(cat: &Catalogue) -> bool {
    cat.operations
        .iter()
        .any(|o| o.kind == gate_core::catalogue::Kind::RootRun && o.enabled)
}

impl Answers {
    /// The permissive first install: own CA, the test file backend, click, localhost open.
    pub fn starter(host: &str) -> Self {
        Self {
            host: host.into(),
            port: 8443,
            tls: TlsChoice::OwnCa,
            vault: VaultChoice::File {
                path: "/etc/vault-gate/secrets.toml".into(),
            },
            approver: None,
            clients: ClientsChoice {
                localhost_open: true,
                first: None,
            },
            notify: None,
            root: RootChoice::default(),
        }
    }

    /// The answers that reproduce an existing configuration, so setup can change one piece.
    /// Secrets are not read back: the stored unlock secret is kept unless a new one is typed.
    pub fn from_config(cfg: &Config, cat: &Catalogue) -> Self {
        let host = cfg.public_host();
        let port = cfg
            .server
            .listen
            .iter()
            .find(|l| !l.ends_with(":80"))
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.parse().ok())
            .unwrap_or(8443);
        let tls = match cfg.tls.source {
            TlsSource::SelfSigned => TlsChoice::OwnCa,
            TlsSource::Files => TlsChoice::Files {
                cert: cfg.tls.cert_file.clone(),
                key: cfg.tls.key_file.clone(),
            },
            TlsSource::Proxy => TlsChoice::Proxy {
                proxy: "caddy".into(),
                trusted: cfg.server.trusted_proxy.clone(),
            },
            TlsSource::Acme => TlsChoice::Acme(AcmeChoice {
                directory: cfg.tls.acme.directory.clone(),
                email: cfg.tls.acme.email.clone(),
                challenge: cfg.tls.acme.challenge,
                eab_kid: cfg.tls.acme.eab_kid.clone(),
                eab_hmac: cfg.tls.acme.eab_hmac.clone(),
                ca_bundle: cfg.tls.acme.ca_bundle.clone(),
                dns: (!matches!(cfg.dns.provider.as_str(), "none" | "")).then(|| DnsAnswer {
                    provider: cfg.dns.provider.clone(),
                    credentials: cfg.dns.credentials.clone(),
                    options: cfg.dns.options.clone(),
                }),
            }),
        };
        let unlock = Unlock::from_config(&cfg.secrets.unlock);
        let vault = match cfg.secrets.backend {
            SecretBackendKind::Bw => VaultChoice::Bw {
                server_url: cfg.secrets.server_url.clone(),
                account: cfg.secrets.account.clone(),
                ca_file: cfg.secrets.ca_file.clone(),
                unlock,
                password: None,
            },
            SecretBackendKind::Bws => VaultChoice::Bws {
                unlock,
                token: None,
            },
            SecretBackendKind::File => VaultChoice::File {
                path: cfg.secrets.file.clone(),
            },
        };
        let root_policy = cat.policy.get("root");
        let root = RootChoice {
            enabled: cfg.root_runs.enabled && root_ops_on(cat),
            methods: root_policy
                .map(|p| p.methods.clone())
                .unwrap_or_else(|| RootChoice::default().methods),
            approvals: root_policy.map(|p| p.approvals).unwrap_or(1),
        };
        Self {
            host,
            port,
            tls,
            vault,
            approver: None,
            clients: ClientsChoice {
                localhost_open: cfg.clients.localhost_open,
                first: None,
            },
            notify: cfg.notify.first().cloned(),
            root,
        }
    }

    pub fn public_url(&self) -> String {
        public_url(&self.host, self.port, &self.tls)
    }

    /// Choices that cannot work together, found before anything is shown or changed.
    pub fn validate(&self) -> Result<()> {
        check_host(&self.host)?;
        if self.port == 0 {
            return Err(Error::Invalid("the port must be 1 to 65535".into()));
        }
        match &self.tls {
            TlsChoice::Files { cert, key } => {
                if !cert.is_absolute() || !key.is_absolute() {
                    return Err(Error::Invalid(
                        "give the certificate and key as absolute paths".into(),
                    ));
                }
            }
            TlsChoice::Acme(a) => {
                if a.directory.is_empty() {
                    return Err(Error::Invalid("choose an ACME CA or directory URL".into()));
                }
                if gate_core::config::acme_directory_url(&a.directory).is_none()
                    && !a.directory.starts_with("https://")
                {
                    return Err(Error::Invalid(format!(
                        "{:?} is neither a known CA name nor an https:// directory URL",
                        a.directory
                    )));
                }
                if choices::acme_needs_eab(&a.directory)
                    && (a.eab_kid.is_empty() || a.eab_hmac.is_none())
                {
                    return Err(Error::Invalid(format!(
                        "{} needs an EAB key id and the vault item holding its HMAC key",
                        a.directory
                    )));
                }
                if a.challenge == AcmeChallenge::TlsAlpn01 && self.port != 443 {
                    return Err(Error::Invalid(
                        "tls-alpn-01 is answered on port 443; use port 443 or another challenge"
                            .into(),
                    ));
                }
                if a.challenge == AcmeChallenge::Dns01 {
                    let Some(dns) = &a.dns else {
                        return Err(Error::Invalid(
                            "dns-01 needs a DNS provider (manual adds records by hand)".into(),
                        ));
                    };
                    let p = choices::dns_provider(&dns.provider).ok_or_else(|| {
                        Error::Invalid(format!("unknown DNS provider {:?}", dns.provider))
                    })?;
                    if !p.credential.is_empty() && dns.credentials.is_none() {
                        return Err(Error::Invalid(format!(
                            "{} needs the vault item holding {}",
                            p.name, p.credential
                        )));
                    }
                    for (key, _, required) in p.options {
                        if *required && dns.options.get(*key).is_none_or(|v| v.is_empty()) {
                            return Err(Error::Invalid(format!("{} needs option {key}", p.name)));
                        }
                    }
                }
            }
            TlsChoice::Proxy { proxy, trusted } => {
                if choices::proxy(proxy).is_none() {
                    return Err(Error::Invalid(format!(
                        "unknown reverse proxy {proxy:?}; caddy, nginx or traefik"
                    )));
                }
                trusted.parse::<std::net::IpAddr>().map_err(|_| {
                    Error::Invalid(format!(
                        "the trusted proxy must be an IP address, not {trusted:?}"
                    ))
                })?;
            }
            TlsChoice::OwnCa => {}
        }
        if let VaultChoice::Bw {
            server_url,
            account,
            ..
        } = &self.vault
        {
            if !(server_url.starts_with("https://") || server_url.starts_with("http://")) {
                return Err(Error::Invalid(
                    "the vault server URL starts with https://".into(),
                ));
            }
            if !account.contains('@') {
                return Err(Error::Invalid(
                    "the vault account is the dedicated account's email address".into(),
                ));
            }
        }
        if let Some(a) = &self.approver {
            if !gate_core::ids::is_name(&a.name) {
                return Err(Error::Invalid(format!(
                    "approver name {:?}: use 1 to 64 letters, digits, . _ -",
                    a.name
                )));
            }
            if a.method == MethodKind::Password && a.password.is_none() {
                return Err(Error::Invalid(
                    "the password method needs a password".into(),
                ));
            }
            if a.method == MethodKind::SshSign && a.ssh_key.is_none() {
                return Err(Error::Invalid(
                    "ssh-sign needs the approver's public key".into(),
                ));
            }
        }
        if let Some((name, tier)) = &self.clients.first
            && (!gate_core::ids::is_name(name) || !gate_core::ids::is_name(tier))
        {
            return Err(Error::Invalid(format!(
                "client {name:?} tier {tier:?}: use 1 to 64 letters, digits, . _ -"
            )));
        }
        if let Some(n) = &self.notify {
            let c = choices::notify_kind(&n.kind)
                .ok_or_else(|| Error::Invalid(format!("unknown channel {:?}", n.kind)))?;
            for (key, _, required) in c.options {
                if *required && n.options.get(*key).is_none_or(|v| v.is_empty()) {
                    return Err(Error::Invalid(format!("{} needs option {key}", c.kind)));
                }
            }
            if c.credential_required && n.credentials.is_none() {
                return Err(Error::Invalid(format!(
                    "{} needs the vault item holding {}",
                    c.kind, c.credential
                )));
            }
        }
        if self.root.enabled && (self.root.methods.is_empty() || self.root.approvals == 0) {
            return Err(Error::Invalid(
                "root runs need at least one method and one approval".into(),
            ));
        }
        Ok(())
    }

    /// The configuration these answers make, starting from `base` (the existing file or the
    /// defaults) so settings the wizard does not ask about survive.
    pub fn config(&self, base: &Config) -> Result<Config> {
        self.validate()?;
        let mut c = base.clone();
        let port = self.port;
        let bind = bind_host(base);
        c.server.public_url = self.public_url();
        match &self.tls {
            TlsChoice::OwnCa => {
                c.tls.source = TlsSource::SelfSigned;
                c.server.listen = main_listen(&bind, port);
                c.server.trusted_proxy.clear();
            }
            TlsChoice::Files { cert, key } => {
                c.tls.source = TlsSource::Files;
                c.tls.cert_file = cert.clone();
                c.tls.key_file = key.clone();
                c.server.listen = main_listen(&bind, port);
                c.server.trusted_proxy.clear();
            }
            TlsChoice::Acme(a) => {
                c.tls.source = TlsSource::Acme;
                c.tls.acme.directory = a.directory.clone();
                c.tls.acme.email = a.email.clone();
                c.tls.acme.challenge = a.challenge;
                c.tls.acme.eab_kid = a.eab_kid.clone();
                c.tls.acme.eab_hmac = a.eab_hmac.clone();
                c.tls.acme.ca_bundle = a.ca_bundle.clone();
                c.server.listen = main_listen(&bind, port);
                if a.challenge == AcmeChallenge::Http01 && port != 80 {
                    // http-01 is answered on plain HTTP port 80.
                    c.server.listen.push(format!("{bind}:80"));
                }
                if let Some(d) = &a.dns {
                    c.dns.provider = d.provider.clone();
                    c.dns.credentials = d.credentials.clone();
                    c.dns.options = d.options.clone();
                }
                c.server.trusted_proxy.clear();
            }
            TlsChoice::Proxy { trusted, .. } => {
                c.tls.source = TlsSource::Proxy;
                c.server.listen = vec![format!("127.0.0.1:{port}")];
                c.server.trusted_proxy = trusted.clone();
            }
        }
        match &self.vault {
            VaultChoice::Bw {
                server_url,
                account,
                ca_file,
                unlock,
                ..
            } => {
                c.secrets.ca_file = ca_file.clone();
                c.secrets.backend = SecretBackendKind::Bw;
                c.secrets.server_url = server_url.trim_end_matches('/').to_string();
                c.secrets.account = account.clone();
                c.secrets.unlock = unlock.config_value();
            }
            VaultChoice::Bws { unlock, .. } => {
                c.secrets.backend = SecretBackendKind::Bws;
                c.secrets.unlock = unlock.config_value();
            }
            VaultChoice::File { path } => {
                c.secrets.backend = SecretBackendKind::File;
                c.secrets.file = path.clone();
            }
        }
        c.clients.localhost_open = self.clients.localhost_open;
        // Setup asks about one channel, the first; the others in the file stay. No channel
        // means none at all.
        c.notify = match &self.notify {
            Some(n) => std::iter::once(n.clone())
                .chain(base.notify.iter().skip(1).cloned())
                .collect(),
            None => Vec::new(),
        };
        c.root_runs.enabled = self.root.enabled;
        c.service.user = crate::templates::SERVICE_USER.into();
        c.validate()?;
        Ok(c)
    }

    /// The catalogue these answers make, starting from `base`. Root runs change it only when
    /// the answer differs from `base`: turning them on or off sets every root-run operation, and
    /// new methods or approvals set the root policy; otherwise the operations and the policy stay
    /// exactly as they are.
    pub fn catalogue(&self, base: &Catalogue) -> Result<Catalogue> {
        let mut cat = base.clone();
        if let Some(a) = &self.approver
            && a.method != MethodKind::Click
            && let Some(p) = cat.policy.get_mut("default")
        {
            p.methods = vec![a.method];
        }
        let was_on = root_ops_on(base);
        if self.root.enabled {
            let p = cat.policy.entry("root".into()).or_default();
            if !was_on || p.methods != self.root.methods || p.approvals != self.root.approvals {
                p.methods = self.root.methods.clone();
                p.approvals = self.root.approvals;
                p.auto = false;
            }
        }
        if self.root.enabled != was_on {
            for op in cat.operations.iter_mut() {
                if op.kind == gate_core::catalogue::Kind::RootRun {
                    op.enabled = self.root.enabled;
                }
            }
        }
        cat.validate()?;
        Ok(cat)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acme(challenge: AcmeChallenge) -> AcmeChoice {
        AcmeChoice {
            directory: "letsencrypt".into(),
            email: "admin@example.com".into(),
            challenge,
            eab_kid: String::new(),
            eab_hmac: None,
            ca_bundle: PathBuf::new(),
            dns: None,
        }
    }

    #[test]
    fn starter_is_the_permissive_default() {
        let a = Answers::starter("gate.example.com");
        let c = a.config(&Config::default()).unwrap();
        assert_eq!(c.public_url(), "https://gate.example.com:8443");
        assert_eq!(c.tls.source, TlsSource::SelfSigned);
        assert_eq!(c.secrets.backend, SecretBackendKind::File);
        assert!(c.clients.localhost_open);
        assert!(!c.root_runs.enabled);
        let cat = a.catalogue(&Catalogue::default_catalogue()).unwrap();
        assert_eq!(cat, Catalogue::default_catalogue());
    }

    #[test]
    fn hosts_and_urls() {
        check_host("gate.example.com").unwrap();
        check_host("192.0.2.10").unwrap();
        check_host("2001:db8::1").unwrap();
        for bad in [
            "",
            "https://gate.example.com",
            "gate example",
            "a/b",
            "-x.example.com",
        ] {
            assert!(check_host(bad).is_err(), "{bad}");
        }
        assert_eq!(
            public_url("2001:db8::1", 8443, &TlsChoice::OwnCa),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(
            public_url("gate.example.com", 443, &TlsChoice::OwnCa),
            "https://gate.example.com"
        );
        let proxy = TlsChoice::Proxy {
            proxy: "nginx".into(),
            trusted: "127.0.0.1".into(),
        };
        assert_eq!(
            public_url("gate.example.com", 8443, &proxy),
            "https://gate.example.com"
        );
    }

    #[test]
    fn acme_choices_shape_the_listeners() {
        let mut a = Answers::starter("gate.example.com");
        a.tls = TlsChoice::Acme(acme(AcmeChallenge::Http01));
        let c = a.config(&Config::default()).unwrap();
        assert_eq!(c.server.listen, ["0.0.0.0:8443", "0.0.0.0:80"]);
        a.tls = TlsChoice::Acme(acme(AcmeChallenge::TlsAlpn01));
        assert!(a.config(&Config::default()).is_err());
        a.port = 443;
        assert_eq!(
            a.config(&Config::default()).unwrap().server.listen,
            ["0.0.0.0:443"]
        );
        a.tls = TlsChoice::Acme(acme(AcmeChallenge::Dns01));
        assert!(
            a.validate()
                .unwrap_err()
                .to_string()
                .contains("DNS provider")
        );
        let mut with_dns = acme(AcmeChallenge::Dns01);
        with_dns.dns = Some(DnsAnswer {
            provider: "cloudflare".into(),
            credentials: None,
            options: BTreeMap::new(),
        });
        a.tls = TlsChoice::Acme(with_dns.clone());
        assert!(a.validate().unwrap_err().to_string().contains("Zone.DNS"));
        with_dns.dns.as_mut().unwrap().credentials = Some(SecretRef {
            item: "cloudflare-dns".into(),
            field: "password".into(),
        });
        a.tls = TlsChoice::Acme(with_dns);
        let c = a.config(&Config::default()).unwrap();
        assert_eq!(c.dns.provider, "cloudflare");
        assert_eq!(c.tls.acme.challenge, AcmeChallenge::Dns01);
        let mut zerossl = acme(AcmeChallenge::Http01);
        zerossl.directory = "zerossl".into();
        a.tls = TlsChoice::Acme(zerossl);
        assert!(a.validate().unwrap_err().to_string().contains("EAB"));
    }

    #[test]
    fn proxy_listens_on_loopback_only() {
        let mut a = Answers::starter("gate.example.com");
        a.tls = TlsChoice::Proxy {
            proxy: "caddy".into(),
            trusted: "127.0.0.1".into(),
        };
        let c = a.config(&Config::default()).unwrap();
        assert_eq!(c.server.listen, ["127.0.0.1:8443"]);
        assert_eq!(c.server.trusted_proxy, "127.0.0.1");
        assert_eq!(c.public_url(), "https://gate.example.com");
        a.tls = TlsChoice::Proxy {
            proxy: "apache".into(),
            trusted: "127.0.0.1".into(),
        };
        assert!(a.validate().is_err());
    }

    #[test]
    fn vault_and_unlock() {
        let mut a = Answers::starter("gate.example.com");
        a.vault = VaultChoice::Bw {
            server_url: "https://vault.example.com/".into(),
            account: "gate@example.com".into(),
            ca_file: std::path::PathBuf::new(),
            unlock: Unlock::SystemdCreds,
            password: Some(Zeroizing::new("correct horse battery".into())),
        };
        let c = a.config(&Config::default()).unwrap();
        assert_eq!(c.secrets.server_url, "https://vault.example.com");
        assert_eq!(c.secrets.unlock, "systemd-creds:unlock");
        assert_eq!(
            Unlock::RootFile.config_value(),
            "file:/run/credentials/vault-gate.service/unlock"
        );
        assert!(Unlock::parse("plain").is_err());
        a.vault = VaultChoice::Bw {
            server_url: "vault.example.com".into(),
            account: "gate@example.com".into(),
            ca_file: std::path::PathBuf::new(),
            unlock: Unlock::Prompt,
            password: None,
        };
        assert!(a.validate().is_err());
    }

    #[test]
    fn approver_method_becomes_the_default_policy_and_root_runs_get_theirs() {
        let mut a = Answers::starter("gate.example.com");
        a.approver = Some(ApproverChoice {
            name: "alice".into(),
            method: MethodKind::Passkey,
            password: None,
            ssh_key: None,
        });
        a.root = RootChoice {
            enabled: true,
            methods: vec![MethodKind::Passkey],
            approvals: 2,
        };
        let cat = a.catalogue(&Catalogue::default_catalogue()).unwrap();
        assert_eq!(cat.policy["default"].methods, [MethodKind::Passkey]);
        assert_eq!(cat.policy["root"].approvals, 2);
        assert!(cat.operation("root.run").unwrap().enabled);
        let c = a.config(&Config::default()).unwrap();
        assert!(c.root_runs.enabled);
        a.approver.as_mut().unwrap().method = MethodKind::Password;
        assert!(a.validate().is_err());
    }

    #[test]
    fn from_config_roundtrips_the_pieces() {
        let mut a = Answers::starter("gate.example.com");
        a.port = 9443;
        a.notify = Some(Notify {
            kind: "ntfy".into(),
            options: [("topic".to_string(), "approvals".to_string())].into(),
            credentials: None,
            include_operation: true,
        });
        a.root.enabled = true;
        let c = a.config(&Config::default()).unwrap();
        let cat = a.catalogue(&Catalogue::default_catalogue()).unwrap();
        let back = Answers::from_config(&c, &cat);
        assert_eq!(back.host, "gate.example.com");
        assert_eq!(back.port, 9443);
        assert_eq!(back.config(&c).unwrap(), c);
        assert!(back.root.enabled);
    }

    #[test]
    fn changing_one_piece_keeps_what_setup_does_not_ask_about() {
        // A host tightened by hand and by `tighten`: one bind address, extra names, a DNS
        // provider, tokens off, three channels with names hidden.
        let mut a = Answers::starter("gate.example.com");
        a.notify = Some(Notify {
            kind: "ntfy".into(),
            options: [("topic".to_string(), "approvals".to_string())].into(),
            credentials: None,
            include_operation: false,
        });
        let mut c = a.config(&Config::default()).unwrap();
        // As `tighten network` narrows it: one address, and loopback for this host.
        c.server.listen = vec!["192.0.2.10:8443".into(), "127.0.0.1:8443".into()];
        c.tls.names = vec!["gate.internal.example.com".into()];
        c.dns.provider = "manual".into();
        c.dns.pin = true;
        c.clients.localhost_open = false;
        c.clients.token = false;
        c.clients.mtls = true;
        let mut second = c.notify[0].clone();
        second.kind = "webhook".into();
        second.options = [("url".to_string(), "https://hooks.example.com/x".to_string())].into();
        c.notify.push(second.clone());
        c.notify.push(second);
        let cat = a.catalogue(&Catalogue::default_catalogue()).unwrap();

        // Setup's certificate step, run by `tighten tls`, changes only the certificate.
        let mut back = Answers::from_config(&c, &cat);
        let same = back.config(&c).unwrap();
        assert_eq!(same, c, "nothing changed, nothing lost");
        back.tls = TlsChoice::Files {
            cert: "/etc/ssl/vault-gate/fullchain.pem".into(),
            key: "/etc/ssl/vault-gate/privkey.pem".into(),
        };
        let files = back.config(&c).unwrap();
        assert_eq!(files.tls.source, TlsSource::Files);
        assert_eq!(files.server.listen, ["192.0.2.10:8443", "127.0.0.1:8443"]);
        assert_eq!(files.tls.names, c.tls.names);
        assert_eq!(files.dns, c.dns);
        assert_eq!(files.clients, c.clients);
        assert_eq!(files.notify, c.notify);

        // Choosing no channel means none; leaving a reverse proxy listens everywhere again.
        back.notify = None;
        assert!(back.config(&c).unwrap().notify.is_empty());
        let mut proxied = c.clone();
        proxied.tls.source = TlsSource::Proxy;
        proxied.server.listen = vec!["127.0.0.1:8443".into()];
        assert_eq!(bind_host(&proxied), "0.0.0.0");
        assert_eq!(bind_host(&Config::default()), "0.0.0.0");
    }

    /// Changing an unrelated piece through setup leaves every root-run operation's flag and the
    /// root policy as they were, also when the operations disagree with each other.
    #[test]
    fn another_piece_leaves_the_root_run_operations_alone() {
        let mut cat = Catalogue::default_catalogue();
        let mut second = cat.operation("root.run").unwrap().clone();
        second.name = "root.other".into();
        cat.operations.push(second);
        let a = Answers::starter("gate.example.com");
        let mut cfg = a.config(&Config::default()).unwrap();
        cfg.root_runs.enabled = true;
        for (run, other) in [(true, false), (false, true)] {
            let mut c = cat.clone();
            c.operations
                .iter_mut()
                .find(|o| o.name == "root.run")
                .unwrap()
                .enabled = run;
            c.operations
                .iter_mut()
                .find(|o| o.name == "root.other")
                .unwrap()
                .enabled = other;
            c.policy.get_mut("root").unwrap().auto = true;
            let mut back = Answers::from_config(&cfg, &c);
            back.tls = TlsChoice::Files {
                cert: "/etc/ssl/a.pem".into(),
                key: "/etc/ssl/a.key".into(),
            };
            assert_eq!(
                back.catalogue(&c).unwrap(),
                c,
                "root.run {run}, root.other {other}"
            );
            assert!(back.config(&cfg).unwrap().root_runs.enabled);
        }
        // Turning them off still turns every one off.
        let mut back = Answers::from_config(&cfg, &cat);
        back.root.enabled = false;
        let off = back.catalogue(&cat).unwrap();
        assert!(
            off.operations
                .iter()
                .all(|o| o.kind != gate_core::catalogue::Kind::RootRun || !o.enabled)
        );
    }
}
