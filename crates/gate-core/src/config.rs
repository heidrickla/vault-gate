//! `/etc/vault-gate/config.toml`. Every field has a default, and the defaults are the permissive
//! `open` posture: an empty file is a working configuration. `doctor` reports what to tighten.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, Result, fsio};

pub const DEFAULT_CONFIG: &str = "/etc/vault-gate/config.toml";
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// A value kept in the secret store rather than in this file: an item name and a field
/// (`password`, `username`, `notes`, `totp`, or a custom field's name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub item: String,
    #[serde(default = "default_field")]
    pub field: String,
}

fn default_field() -> String {
    "password".into()
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub paths: Paths,
    pub server: Server,
    pub tls: Tls,
    pub dns: Dns,
    pub secrets: Secrets,
    pub clients: Clients,
    pub root_runs: RootRuns,
    #[serde(rename = "notify")]
    pub notify: Vec<Notify>,
    pub audit: Audit,
    pub service: Service,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Paths {
    /// Requests, credential stores, certificates, the audit log by default.
    pub state_dir: PathBuf,
    /// config.toml and catalogue.toml.
    pub config_dir: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            state_dir: "/var/lib/vault-gate".into(),
            config_dir: "/etc/vault-gate".into(),
        }
    }
}

impl Paths {
    pub fn catalogue(&self) -> PathBuf {
        self.config_dir.join("catalogue.toml")
    }
    pub fn requests(&self) -> PathBuf {
        self.state_dir.join("requests")
    }
    pub fn approvers(&self) -> PathBuf {
        self.state_dir.join("approvers.json")
    }
    pub fn clients(&self) -> PathBuf {
        self.state_dir.join("clients.json")
    }
    pub fn tls_dir(&self) -> PathBuf {
        self.state_dir.join("tls")
    }
    pub fn nonces(&self) -> PathBuf {
        self.state_dir.join("used-nonces")
    }
    pub fn setup_token(&self) -> PathBuf {
        self.state_dir.join("setup-token")
    }
    /// How each notification channel's last delivery went, for `doctor`: a directory with one
    /// file per channel, named by the channel's identity.
    pub fn notify_status(&self) -> PathBuf {
        self.state_dir.join("notify-status")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    /// Addresses to listen on, `host:port`.
    pub listen: Vec<String>,
    /// The URL approvers open, used in notifications and as the WebAuthn origin. Empty means
    /// `https://<first listen address>`.
    pub public_url: String,
    /// CIDR networks allowed to reach the approval pages and the client API. Empty allows any.
    pub allowed_sources: Vec<String>,
    /// The one reverse proxy whose `X-Forwarded-For` is trusted, when `tls.source = "proxy"`.
    pub trusted_proxy: String,
    /// An `http://host:port` proxy the service's own outbound calls (ACME, the DNS provider
    /// APIs, notifications) go through. Empty means direct. This host's loopback is always
    /// reached directly, and no proxy is ever taken from the environment.
    pub outbound_proxy: String,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:8443".into()],
            public_url: String::new(),
            allowed_sources: Vec::new(),
            trusted_proxy: String::new(),
            outbound_proxy: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsSource {
    #[default]
    SelfSigned,
    Files,
    Acme,
    /// Plain HTTP on localhost behind a TLS-terminating reverse proxy.
    Proxy,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tls {
    pub source: TlsSource,
    /// For `files`.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Extra names for the self-signed certificate besides the public URL's host.
    pub names: Vec<String>,
    pub acme: Acme,
}

/// The ACME challenge type, written as the RFC 8555 names (`http-01`, `tls-alpn-01`,
/// `dns-01`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcmeChallenge {
    #[default]
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[serde(rename = "dns-01")]
    Dns01,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Acme {
    /// A known CA name (`letsencrypt`, `letsencrypt-staging`, `zerossl`, `buypass`,
    /// `buypass-staging`, `google`, `google-staging`) or any ACME directory URL (step-ca, Pebble,
    /// a corporate ACME server).
    pub directory: String,
    pub email: String,
    pub challenge: AcmeChallenge,
    /// Names on the certificate. Empty means the public URL's host.
    pub domains: Vec<String>,
    /// External account binding, required by ZeroSSL and Google.
    pub eab_kid: String,
    pub eab_hmac: Option<SecretRef>,
    /// Extra root certificate (PEM file) to trust for a private ACME server.
    pub ca_bundle: PathBuf,
    /// Keep a CAA record pinned to this ACME account (needs a DNS provider).
    pub caa_pin: bool,
    /// Renew when fewer than this many days remain.
    pub renew_days: u32,
}

impl Default for Acme {
    fn default() -> Self {
        Self {
            directory: "letsencrypt".into(),
            email: String::new(),
            challenge: AcmeChallenge::Http01,
            domains: Vec::new(),
            eab_kid: String::new(),
            eab_hmac: None,
            ca_bundle: PathBuf::new(),
            caa_pin: false,
            renew_days: 30,
        }
    }
}

/// Known ACME directories by name.
pub fn acme_directory_url(name: &str) -> Option<&'static str> {
    Some(match name {
        "letsencrypt" => "https://acme-v02.api.letsencrypt.org/directory",
        "letsencrypt-staging" => "https://acme-staging-v02.api.letsencrypt.org/directory",
        "zerossl" => "https://acme.zerossl.com/v2/DV90",
        "buypass" => "https://api.buypass.com/acme/directory",
        "buypass-staging" => "https://api.test4.buypass.no/acme/directory",
        "google" => "https://dv.acme-v02.api.pki.goog/directory",
        "google-staging" => "https://dv.acme-v02.test-api.pki.goog/directory",
        _ => return None,
    })
}

/// The DNS providers that can replace a name's CAA set while keeping the old restrictions in
/// force until the new ones are in place (in one record-set call, or by adding before deleting):
/// the providers `tls.acme.caa_pin` can use. `manual`, `duckdns` and `acme-dns` cannot write CAA
/// records at all.
pub const CAA_PROVIDERS: &[&str] = &[
    "cloudflare",
    "route53",
    "digitalocean",
    "hetzner",
    "desec",
    "gandi",
    "porkbun",
    "rfc2136",
];

/// Whether `provider` (a `[dns] provider` name) can keep a CAA pin.
pub fn dns_sets_caa(provider: &str) -> bool {
    CAA_PROVIDERS.contains(&provider)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    /// `none`, `manual`, `cloudflare`, `route53`, `digitalocean`, `hetzner`, `desec`, `gandi`,
    /// `porkbun`, `duckdns`, `rfc2136`, `acme-dns`.
    pub provider: String,
    /// The provider's API credential, kept in the secret store.
    pub credentials: Option<SecretRef>,
    /// Provider-specific settings (zone, server address, TSIG key name, region...).
    pub options: BTreeMap<String, String>,
    /// Pin the approval hostname's records, and the aliases, addresses and CAA set its
    /// nameservers serve, and refuse approvals when they change.
    pub pin: bool,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            provider: "none".into(),
            credentials: None,
            options: BTreeMap::new(),
            pin: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretBackendKind {
    /// The Bitwarden CLI against a Vaultwarden or Bitwarden server.
    #[default]
    Bw,
    /// Bitwarden Secrets Manager CLI.
    Bws,
    /// A local TOML file; for testing and first steps.
    File,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Secrets {
    pub backend: SecretBackendKind,
    /// The Vaultwarden or Bitwarden server URL, for `bw`.
    pub server_url: String,
    /// The vault-gate account's email, for `bw`.
    pub account: String,
    /// Where the unlock secret (master password for `bw`, access token for `bws`) comes from:
    /// `file:<path>`, `systemd-creds:<name>`, `env:<VAR>` or `prompt`.
    pub unlock: String,
    pub session_ttl: String,
    pub sync_age: String,
    /// For `file`.
    pub file: PathBuf,
    /// Path or name of the CLI binary.
    pub cli: String,
    /// A PEM file of extra CA certificates `bw` trusts, for a Vaultwarden behind a private CA.
    pub ca_file: PathBuf,
}

impl Default for Secrets {
    fn default() -> Self {
        Self {
            backend: SecretBackendKind::Bw,
            server_url: String::new(),
            account: String::new(),
            unlock: "file:/etc/vault-gate/unlock".into(),
            session_ttl: "2h".into(),
            sync_age: "5m".into(),
            file: "/etc/vault-gate/secrets.toml".into(),
            cli: String::new(),
            ca_file: PathBuf::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Clients {
    /// Accept clients on 127.0.0.1/::1 with no token, as the `local` client with tier `agent`.
    pub localhost_open: bool,
    pub token: bool,
    pub ssh: bool,
    pub mtls: bool,
}

impl Default for Clients {
    fn default() -> Self {
        Self {
            localhost_open: true,
            token: true,
            ssh: false,
            mtls: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RootRuns {
    pub enabled: bool,
    /// Hosts other than `local`, by name: an SSH destination (`user@host`, a `~/.ssh/config`
    /// alias) the root helper reaches with its own key.
    pub hosts: BTreeMap<String, String>,
    pub default_timeout: String,
    pub max_timeout: String,
    /// The root helper's path, run through one sudo rule.
    pub helper: PathBuf,
    /// The root helper's own directory: its copies of requests, root's copy of the approvers,
    /// its nonce ledger and audit log. Outside `paths.state_dir`, which the service owns, and
    /// below directories only root can change.
    pub state_dir: PathBuf,
}

impl Default for RootRuns {
    fn default() -> Self {
        Self {
            enabled: false,
            hosts: BTreeMap::new(),
            default_timeout: "30m".into(),
            max_timeout: "2h".into(),
            helper: "/usr/local/sbin/vault-gate-root".into(),
            state_dir: "/var/lib/vault-gate-root".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notify {
    /// `ntfy`, `gotify`, `pushover`, `email`, `matrix`, `discord`, `slack`, `webhook`.
    pub kind: String,
    /// Kind-specific settings: `url`, `topic`, `to`, `smtp_host`, `room`...
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    /// The channel's token or password, kept in the secret store.
    #[serde(default)]
    pub credentials: Option<SecretRef>,
    /// Include the operation name and client in the message (never arguments or secrets).
    #[serde(default = "yes")]
    pub include_operation: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Audit {
    /// Empty means `<state_dir>/audit.log`.
    pub path: PathBuf,
    /// Expect the log to carry `chattr +a`; doctor checks it.
    pub append_only: bool,
    /// Also send each record to this syslog server (`udp://host:514`, `tcp://host:514`).
    pub syslog: String,
}

impl Default for Audit {
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            append_only: false,
            syslog: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Service {
    /// The account the server runs as. Empty means whoever starts it.
    pub user: String,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            user: "vault-gate".into(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match fsio::read_capped(path, MAX_CONFIG_BYTES)? {
            Some(b) => Self::parse(&String::from_utf8_lossy(&b))
                .map_err(|e| Error::Invalid(format!("{}: {e}", path.display()))),
            None => Ok(Self::default()),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let c: Config = toml::from_str(text).map_err(|e| Error::Invalid(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Invalid(e.to_string()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        fsio::write_capped(path, self.to_toml()?.as_bytes(), 0o640, MAX_CONFIG_BYTES)
    }

    pub fn audit_path(&self) -> PathBuf {
        if self.audit.path.as_os_str().is_empty() {
            self.paths.state_dir.join("audit.log")
        } else {
            self.audit.path.clone()
        }
    }

    /// The URL approvers open.
    pub fn public_url(&self) -> String {
        if !self.server.public_url.is_empty() {
            return self.server.public_url.trim_end_matches('/').to_string();
        }
        let first = self
            .server
            .listen
            .first()
            .map(String::as_str)
            .unwrap_or("localhost:8443");
        let host_port = first
            .replace("0.0.0.0", "localhost")
            .replace("[::]", "localhost");
        let scheme = if self.tls.source == TlsSource::Proxy {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{host_port}")
    }

    /// The public URL's host, without port.
    pub fn public_host(&self) -> String {
        let url = self.public_url();
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(&url);
        let authority = rest.split('/').next().unwrap_or(rest);
        if let Some(stripped) = authority.strip_prefix('[') {
            return stripped.split(']').next().unwrap_or(stripped).to_string();
        }
        authority.split(':').next().unwrap_or(authority).to_string()
    }

    /// `server.outbound_proxy` as `host:port`, or None for direct.
    pub fn outbound_proxy(&self) -> Result<Option<String>> {
        crate::catalogue::proxy_authority("server.outbound_proxy", &self.server.outbound_proxy)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.listen.is_empty() {
            return Err(Error::Invalid("server.listen is empty".into()));
        }
        self.outbound_proxy()?;
        crate::audit::parse_syslog(&self.audit.syslog)?;
        for cidr in &self.server.allowed_sources {
            crate::policy::Cidr::parse(cidr)?;
        }
        if self.tls.source == TlsSource::Files
            && (self.tls.cert_file.as_os_str().is_empty()
                || self.tls.key_file.as_os_str().is_empty())
        {
            return Err(Error::Invalid(
                "tls.source = \"files\" needs tls.cert_file and tls.key_file".into(),
            ));
        }
        if self.tls.source == TlsSource::Acme
            && self.tls.acme.challenge == AcmeChallenge::Dns01
            && matches!(self.dns.provider.as_str(), "none" | "")
        {
            return Err(Error::Invalid(
                "the dns-01 challenge needs a [dns] provider (use \"manual\" to add records by hand)"
                    .into(),
            ));
        }
        if self.tls.acme.caa_pin && !dns_sets_caa(&self.dns.provider) {
            return Err(Error::Invalid(format!(
                "tls.acme.caa_pin needs a [dns] provider that can write CAA records ({}), not {:?}",
                CAA_PROVIDERS.join(", "),
                self.dns.provider
            )));
        }
        for d in [
            &self.secrets.session_ttl,
            &self.secrets.sync_age,
            &self.root_runs.default_timeout,
            &self.root_runs.max_timeout,
        ] {
            crate::parse_duration(d)?;
        }
        let unlock = self.secrets.unlock.as_str();
        if !(unlock == "prompt"
            || unlock.starts_with("file:")
            || unlock.starts_with("systemd-creds:")
            || unlock.starts_with("env:"))
        {
            return Err(Error::Invalid(format!(
                "secrets.unlock must be file:<path>, systemd-creds:<name>, env:<VAR> or prompt, not {unlock:?}"
            )));
        }
        for name in self.root_runs.hosts.keys() {
            if !crate::ids::is_name(name) || name == "local" {
                return Err(Error::Invalid(format!(
                    "root_runs.hosts: bad host name {name:?}"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_is_the_permissive_default() {
        let c = Config::parse("").unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(c.tls.source, TlsSource::SelfSigned);
        assert!(c.clients.localhost_open);
        assert!(!c.root_runs.enabled);
        assert_eq!(c.public_url(), "https://localhost:8443");
        assert_eq!(c.public_host(), "localhost");
    }

    #[test]
    fn roundtrip() {
        let mut c = Config::default();
        c.tls.source = TlsSource::Acme;
        c.tls.acme.directory = "zerossl".into();
        c.dns.provider = "cloudflare".into();
        c.dns.credentials = Some(SecretRef {
            item: "cloudflare-dns".into(),
            field: "password".into(),
        });
        c.notify.push(Notify {
            kind: "ntfy".into(),
            options: [("topic".to_string(), "approvals".to_string())].into(),
            credentials: None,
            include_operation: true,
        });
        let text = c.to_toml().unwrap();
        assert_eq!(Config::parse(&text).unwrap(), c);
    }

    #[test]
    fn acme_challenges_read_as_the_docs_write_them() {
        for (text, want) in [
            ("http-01", AcmeChallenge::Http01),
            ("tls-alpn-01", AcmeChallenge::TlsAlpn01),
            ("dns-01", AcmeChallenge::Dns01),
        ] {
            let c = Config::parse(&format!("[tls.acme]\nchallenge = \"{text}\"\n")).unwrap();
            assert_eq!(c.tls.acme.challenge, want, "{text}");
        }
        assert!(Config::parse("[tls.acme]\nchallenge = \"dns01\"\n").is_err());
        let mut c = Config::default();
        c.tls.acme.challenge = AcmeChallenge::Dns01;
        assert!(c.to_toml().unwrap().contains("challenge = \"dns-01\""));
    }

    #[test]
    fn refuses_inconsistent_choices() {
        assert!(Config::parse("[tls]\nsource = \"files\"\n").is_err());
        assert!(
            Config::parse("[tls]\nsource = \"acme\"\n[tls.acme]\nchallenge = \"dns-01\"\n")
                .is_err()
        );
        assert!(Config::parse("[server]\nallowed_sources = [\"10.0.0.0/33\"]\n").is_err());
        assert!(Config::parse("[secrets]\nunlock = \"plaintext\"\n").is_err());
        assert!(Config::parse("[bogus]\n").is_err());
    }

    #[test]
    fn the_outbound_proxy_is_http_host_port_or_nothing() {
        let with = |v: &str| Config::parse(&format!("[server]\noutbound_proxy = \"{v}\"\n"));
        assert_eq!(Config::default().outbound_proxy().unwrap(), None);
        for (v, want) in [
            ("http://proxy.internal:3128", "proxy.internal:3128"),
            ("http://10.0.0.5:8080/", "10.0.0.5:8080"),
            ("http://[2001:db8::1]:3128", "[2001:db8::1]:3128"),
        ] {
            assert_eq!(
                with(v).unwrap().outbound_proxy().unwrap().as_deref(),
                Some(want)
            );
        }
        for v in [
            "proxy.internal:3128",
            "https://proxy.internal:3128",
            "socks5://127.0.0.1:1080",
            "http://user@proxy.internal:3128",
            "http://proxy.internal",
            "http://proxy.internal:3128/path",
        ] {
            assert!(with(v).is_err(), "{v}");
        }
    }

    /// A CAA pin only with a provider that can replace CAA records; one that cannot write them
    /// would leave the pin unkept and every renewal failing.
    #[test]
    fn caa_pin_needs_a_provider_that_writes_caa() {
        let with = |provider: &str| {
            Config::parse(&format!(
                "[tls]\nsource = \"acme\"\n[tls.acme]\ncaa_pin = true\n[dns]\nprovider = \"{provider}\"\n"
            ))
        };
        for p in ["none", "manual", "duckdns", "acme-dns"] {
            assert!(with(p).is_err(), "{p}");
        }
        for p in CAA_PROVIDERS {
            with(p).unwrap();
        }
    }

    #[test]
    fn known_acme_directories() {
        assert!(
            acme_directory_url("letsencrypt")
                .unwrap()
                .starts_with("https://")
        );
        assert!(acme_directory_url("https://ca.internal/acme/acme/directory").is_none());
    }

    #[test]
    fn public_host_forms() {
        let mut c = Config::default();
        c.server.public_url = "https://gate.example.com:8443/".into();
        assert_eq!(c.public_url(), "https://gate.example.com:8443");
        assert_eq!(c.public_host(), "gate.example.com");
        c.server.public_url = "https://[2001:db8::1]:8443".into();
        assert_eq!(c.public_host(), "2001:db8::1");
    }
}
