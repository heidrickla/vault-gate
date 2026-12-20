//! DNS providers for ACME dns-01, the CAA pin and the DNS pin. `provider` builds the one named
//! by `[dns] provider`; each implements every `DnsProvider` method its API allows and returns a
//! clear "not supported by <provider>" error for the rest.
//!
//! Records cross the trait in presentation form: TXT as the bare text, CAA as `0 issue
//! "letsencrypt.org; accounturi=..."`, A and AAAA as addresses.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use gate_core::config::{Config, TlsSource};
use gate_core::plugin::{DnsProvider, OptionsExt, Secrets};
use gate_core::{Error, Result, fsio};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::{self, Egress, Response};
use crate::invalid;
use resolve::Resolver;

mod acmedns;
mod cloudflare;
mod desec;
mod digitalocean;
mod duckdns;
mod gandi;
mod hetzner;
mod manual;
mod porkbun;
pub(crate) mod resolve;
mod rfc2136;
mod route53;
mod sigv4;
pub(crate) mod wire;

pub use acmedns::register as acme_dns_register;

/// The providers `provider` knows, as `[dns] provider` names them.
pub const PROVIDERS: &[&str] = &[
    "none",
    "manual",
    "cloudflare",
    "route53",
    "digitalocean",
    "hetzner",
    "desec",
    "gandi",
    "porkbun",
    "duckdns",
    "rfc2136",
    "acme-dns",
];

/// The record types the DNS pin reads from the provider: the zone's own records at each name.
pub const PIN_TYPES: [&str; 3] = ["A", "AAAA", "CAA"];

/// What the DNS pin also records as the zone's authoritative servers serve it, which is what
/// approvers' browsers and CAs act on, every nameserver of each zone asked and agreeing:
/// `served NS`, the delegation of every zone asked on the way (`<zone> <nameserver>`);
/// `served CNAME (A)` and `served CNAME (AAAA)`, the aliases the name leads to for each address
/// family, in order; `served A` and `served AAAA`, the addresses at the end of them (a proxy's,
/// when the provider proxies the name); `served CAA`, the CAA set a CA applies (RFC 8659: the
/// first one found at the name and then at each parent up to the top-level domain, following
/// aliases at each; for `*.X`, from X).
pub const SERVED_TYPES: [&str; 6] = [
    "served NS",
    "served CNAME (A)",
    "served A",
    "served CNAME (AAAA)",
    "served AAAA",
    "served CAA",
];

/// Build the configured provider, resolving its credential from the secret store. `None` for
/// `provider = "none"`. `options.api_url` replaces a provider's API base URL (for a test server
/// or a compatible endpoint); it must be https, or http on the loopback address.
pub fn provider(cfg: &Config, secrets: Arc<dyn Secrets>) -> Result<Option<Arc<dyn DnsProvider>>> {
    let d = &cfg.dns;
    let name = d.provider.as_str();
    let base = |default: &str| -> Result<String> {
        match d.options.get("api_url").filter(|u| !u.is_empty()) {
            Some(u) if http_url_allowed(u) => Ok(u.trim_end_matches('/').to_string()),
            Some(u) => Err(invalid(format!(
                "dns.options.api_url must be https:// (or http:// on 127.0.0.1): {u:?}"
            ))),
            None => Ok(default.to_string()),
        }
    };
    let credential = || -> Result<String> {
        let r = d.credentials.as_ref().ok_or_else(|| {
            invalid(format!(
                "dns provider {name} needs [dns] credentials (a vault item holding its API credential)"
            ))
        })?;
        let v = secrets.resolve(r)?;
        let v = v.trim().to_string();
        if v.is_empty() {
            return Err(invalid(format!("the {name} credential is empty")));
        }
        Ok(v)
    };
    let opt = |k: &str| d.options.get(k).filter(|v| !v.is_empty()).cloned();
    let egress = Egress::from_config(cfg)?;
    let p: Arc<dyn DnsProvider> = match name {
        "none" | "" => return Ok(None),
        "manual" => Arc::new(manual::Manual::new()),
        "cloudflare" => Arc::new(cloudflare::Cloudflare::new(
            base(cloudflare::BASE)?,
            credential()?,
            opt("zone_id"),
            &egress,
        )),
        "route53" => Arc::new(route53::Route53::new(
            base(route53::BASE)?,
            &credential()?,
            opt("hosted_zone_id"),
            &egress,
        )?),
        "digitalocean" => Arc::new(digitalocean::DigitalOcean::new(
            base(digitalocean::BASE)?,
            credential()?,
            opt("zone"),
            &egress,
        )),
        "hetzner" => Arc::new(hetzner::Hetzner::new(
            base(hetzner::BASE)?,
            credential()?,
            opt("zone_id"),
            &egress,
        )),
        "desec" => Arc::new(desec::Desec::new(
            base(desec::BASE)?,
            credential()?,
            opt("zone"),
            &egress,
        )),
        "gandi" => Arc::new(gandi::Gandi::new(
            base(gandi::BASE)?,
            credential()?,
            opt("zone"),
            &egress,
        )),
        "porkbun" => Arc::new(porkbun::Porkbun::new(
            base(porkbun::BASE)?,
            &credential()?,
            opt("zone"),
            &egress,
        )?),
        "duckdns" => Arc::new(duckdns::DuckDns::new(
            base(duckdns::BASE)?,
            credential()?,
            &egress,
        )),
        "rfc2136" => Arc::new(rfc2136::Rfc2136::new(
            d.options.required("server", "rfc2136")?,
            d.options.required("key_name", "rfc2136")?,
            &credential()?,
            opt("zone"),
        )?),
        "acme-dns" => Arc::new(acmedns::AcmeDns::new(
            cfg,
            d.options.required("server", "acme-dns")?,
        )?),
        other => {
            return Err(invalid(format!(
                "unknown dns provider {other:?}; known: {}",
                PROVIDERS.join(", ")
            )));
        }
    };
    Ok(Some(p))
}

pub(crate) fn http_url_allowed(u: &str) -> bool {
    if u.starts_with("https://") {
        return true;
    }
    let Some(rest) = u.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or("");
    host == "127.0.0.1" || host == "localhost" || rest.starts_with("[::1]")
}

/// The "not supported" error every provider returns for what its API cannot do.
pub(crate) fn unsupported(provider: &str, what: &str) -> Error {
    Error::Invalid(format!("{what} is not supported by {provider}"))
}

/// A name in canonical form: lower case, no trailing dot.
pub(crate) fn norm(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The zones that could hold `name`, longest first, down to two labels.
pub(crate) fn candidates(name: &str) -> Vec<String> {
    let n = norm(name);
    let labels: Vec<&str> = n.split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

/// `name` relative to `zone`: empty for the apex.
pub(crate) fn relative(name: &str, zone: &str) -> Result<String> {
    let (n, z) = (norm(name), norm(zone));
    if n == z {
        return Ok(String::new());
    }
    n.strip_suffix(&format!(".{z}"))
        .map(str::to_string)
        .ok_or_else(|| invalid(format!("{n} is not in zone {z}")))
}

/// Join and unquote TXT presentation text: `"a" "b"` -> `ab`; unquoted text is kept.
pub(crate) fn unquote_txt(s: &str) -> String {
    let s = s.trim();
    if !s.starts_with('"') {
        return s.to_string();
    }
    let mut out = String::new();
    let mut in_q = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => in_q = !in_q,
            '\\' if in_q => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            c if in_q => out.push(c),
            _ => {}
        }
    }
    out
}

pub(crate) fn quote_txt(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// One CAA record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caa {
    pub flags: u8,
    pub tag: String,
    pub value: String,
}

impl Caa {
    /// The form used to compare records from different APIs: lower-case tag, value trimmed,
    /// and a bare issuer domain's trailing dot dropped (some APIs add one).
    pub fn normalized(&self) -> String {
        let mut v = self.value.trim().to_string();
        if !v.contains(';') {
            v = v.trim_end_matches('.').to_string();
        }
        format!("{} {} \"{v}\"", self.flags, self.tag.to_ascii_lowercase())
    }
}

impl fmt::Display for Caa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} \"{}\"", self.flags, self.tag, self.value)
    }
}

/// Parse `0 issue "value"` (the value may also be unquoted).
pub fn parse_caa(s: &str) -> Result<Caa> {
    let s = s.trim();
    let mut it = s.splitn(3, char::is_whitespace);
    let (Some(flags), Some(tag), Some(value)) = (it.next(), it.next(), it.next()) else {
        return Err(invalid(format!("not a CAA record: {s:?}")));
    };
    let flags: u8 = flags
        .parse()
        .map_err(|_| invalid(format!("bad CAA flags in {s:?}")))?;
    if tag.is_empty() || !tag.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Err(invalid(format!("bad CAA tag in {s:?}")));
    }
    let value = value.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    Ok(Caa {
        flags,
        tag: tag.to_string(),
        value: value.to_string(),
    })
}

/// Replace the CAA set at a name, for a provider whose API changes one record at a time
/// (`present` is the set now, each record with the handle `delete` takes). Every wanted record
/// that is missing is added first, and only then is every present record that is no longer
/// wanted deleted. So at each step the name holds the old restrictions, the new ones or both,
/// never an empty set (which would hand issuance to a parent's policy, or to any CA); a failure
/// part way leaves the old restrictions in force, and the next CAA upkeep finishes the change.
/// Providers that replace a whole record set in one call (route53, desec, gandi, rfc2136) do
/// not need this.
pub(crate) fn replace_caa<Id>(
    present: &[(Id, String)],
    wanted: &[String],
    mut add: impl FnMut(&Caa) -> Result<()>,
    mut delete: impl FnMut(&Id) -> Result<()>,
) -> Result<()> {
    let key = |v: &str| {
        parse_caa(v)
            .map(|c| c.normalized())
            .unwrap_or_else(|_| v.trim().to_string())
    };
    let wanted = wanted
        .iter()
        .map(|v| parse_caa(v))
        .collect::<Result<Vec<_>>>()?;
    let mut have: BTreeSet<String> = present.iter().map(|(_, v)| key(v)).collect();
    for c in &wanted {
        if have.insert(c.normalized()) {
            add(c)?;
        }
    }
    let keep: BTreeSet<String> = wanted.iter().map(Caa::normalized).collect();
    for (id, v) in present {
        if !keep.contains(&key(v)) {
            delete(id)?;
        }
    }
    Ok(())
}

/// A JSON API client shared by the HTTP providers.
pub(crate) struct Api {
    pub provider: &'static str,
    pub base: String,
    agent: http::Client,
    /// Credentials that must never appear in an error message, whatever the server echoes.
    secrets: Vec<String>,
}

/// What replaces a credential in a message.
const REDACTED: &str = "<redacted>";

/// `text` without any of `secrets` (and without their percent-encoded forms).
pub(crate) fn scrub(text: &str, secrets: &[String]) -> String {
    secrets
        .iter()
        .filter(|s| !s.is_empty())
        .fold(text.to_string(), |t, s| {
            t.replace(s.as_str(), REDACTED)
                .replace(&http::enc(s), REDACTED)
        })
}

impl Api {
    pub fn new(provider: &'static str, base: String, egress: &Egress) -> Self {
        Self {
            provider,
            agent: http::Client::new(&[], egress),
            base,
            secrets: Vec::new(),
        }
    }

    /// Keep these credentials out of every error message this client produces.
    pub fn keeping_out(mut self, secrets: &[&str]) -> Self {
        self.secrets = secrets.iter().map(|s| s.to_string()).collect();
        self
    }

    /// `text` with this client's credentials removed.
    pub fn clean(&self, text: &str) -> String {
        scrub(text, &self.secrets)
    }

    /// Send a request to `base + path` with JSON body `body`.
    pub fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Response> {
        let url = format!("{}{path}", self.base);
        let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
        let mut h: Vec<(&str, &str)> = headers.to_vec();
        h.push(("Accept", "application/json"));
        if body.is_some() {
            h.push(("Content-Type", "application/json"));
        }
        let secrets: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
        http::send(
            &self.agent,
            self.provider,
            method,
            &url,
            &h,
            &bytes,
            &secrets,
        )
    }

    /// `send`, then require a 2xx status and return the JSON body.
    pub fn json(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Value> {
        let r = self.send(method, path, headers, body)?;
        self.ok(method, path, &r)?;
        r.json()
    }

    pub fn ok(&self, method: &str, path: &str, r: &Response) -> Result<()> {
        if r.ok() {
            return Ok(());
        }
        let p = path.split('?').next().unwrap_or(path);
        Err(Error::Backend(self.clean(&format!(
            "{}: {method} {p}: HTTP {}: {}",
            self.provider,
            r.status,
            r.snippet()
        ))))
    }
}

/// The DNS pin: what the approval hostname's records were when it was taken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub provider: String,
    /// Seconds since the epoch.
    pub taken: u64,
    /// name -> type -> sorted records.
    pub records: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

/// Where the DNS pin is kept: `<state_dir>/dns-pin.json`.
pub fn pin_path(cfg: &Config) -> std::path::PathBuf {
    cfg.paths.state_dir.join("dns-pin.json")
}

/// The names the DNS pin covers: the public host, and the ACME names when ACME is the source
/// (IP addresses have no records to pin). A wildcard name is pinned as itself: its records are
/// what every name it covers is served, and its CAA set is its base name's.
pub fn pin_names(cfg: &Config) -> Vec<String> {
    let mut out = vec![norm(&cfg.public_host())];
    if cfg.tls.source == TlsSource::Acme {
        out.extend(cfg.tls.acme.domains.iter().map(|d| norm(d)));
    }
    let mut seen = Vec::new();
    for n in out {
        if n.parse::<std::net::IpAddr>().is_ok()
            || n == "localhost"
            || n.is_empty()
            || seen.contains(&n)
        {
            continue;
        }
        seen.push(n);
    }
    seen
}

/// The CAA set a CA applies to `name` (RFC 8659 section 3), normalized and sorted: for `*.X`
/// the search starts at X; the first non-empty set at the name or a parent, the top-level
/// domain included, each lookup following aliases. Empty only when every level proves it has
/// none; a parent the DNS says does not exist (a top-level domain used only inside a network)
/// has none. Also the zones asked.
fn relevant_caa(r: &Resolver, name: &str) -> Result<(Vec<String>, Vec<resolve::Delegation>)> {
    let n = norm(name);
    let base = n.strip_prefix("*.").unwrap_or(&n);
    let labels: Vec<&str> = base.split('.').collect();
    let mut zones = Vec::new();
    for i in 0..labels.len() {
        let o = match r.observe(&labels[i..].join("."), wire::CAA) {
            Err(Error::NotFound(_)) if i > 0 => continue,
            o => o?,
        };
        zones.extend(o.zones);
        if !o.records.is_empty() {
            let mut v: Vec<String> = o
                .records
                .into_iter()
                .map(|c| parse_caa(&c).map(|c| c.normalized()).unwrap_or(c))
                .collect();
            v.sort();
            v.dedup();
            return Ok((v, zones));
        }
    }
    Ok((Vec::new(), zones))
}

/// `name`'s `SERVED_TYPES`. Anything the nameservers do not all answer alike, with records or
/// proof that there are none, is an error, never an empty set: an unknown state is not a pin
/// that holds.
fn served(r: &Resolver, name: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let addresses = |v: Vec<String>| {
        let mut v: Vec<String> = v.iter().map(|a| a.trim().to_ascii_lowercase()).collect();
        v.sort();
        v.dedup();
        v
    };
    let a = r.observe(name, wire::A)?;
    let aaaa = r.observe(name, wire::AAAA)?;
    let (caa, caa_zones) = relevant_caa(r, name)?;
    let mut ns = BTreeSet::new();
    for d in a.zones.iter().chain(&aaaa.zones).chain(&caa_zones) {
        for s in &d.servers {
            ns.insert(format!("{} {}", d.zone, norm(&s.name)));
        }
    }
    let [t_ns, t_cname_a, t_a, t_cname_aaaa, t_aaaa, t_caa] = SERVED_TYPES;
    Ok(BTreeMap::from([
        (t_ns.to_string(), ns.into_iter().collect()),
        (
            t_cname_a.to_string(),
            a.aliases.iter().map(|n| norm(n)).collect(),
        ),
        (t_a.to_string(), addresses(a.records)),
        (
            t_cname_aaaa.to_string(),
            aaaa.aliases.iter().map(|n| norm(n)).collect(),
        ),
        (t_aaaa.to_string(), addresses(aaaa.records)),
        (t_caa.to_string(), caa),
    ]))
}

fn snapshot(
    cfg: &Config,
    provider: &dyn DnsProvider,
    r: &Resolver,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<String>>>> {
    let names = pin_names(cfg);
    if names.is_empty() {
        return Err(invalid("nothing to pin: server.public_url has no DNS name"));
    }
    let mut out = BTreeMap::new();
    for n in names {
        let mut types = BTreeMap::new();
        for t in PIN_TYPES {
            let mut v: Vec<String> = provider
                .records(&n, t)?
                .into_iter()
                .map(|r| {
                    if t == "CAA" {
                        parse_caa(&r).map(|c| c.normalized()).unwrap_or(r)
                    } else {
                        r.trim().to_ascii_lowercase()
                    }
                })
                .collect();
            v.sort();
            v.dedup();
            types.insert(t.to_string(), v);
        }
        types.extend(served(r, &n)?);
        out.insert(n, types);
    }
    Ok(out)
}

/// The largest DNS pin file, for reading and writing alike.
const MAX_PIN_BYTES: u64 = 1 << 20;

/// Take the DNS pin now and write it to `pins` (mode 0600).
pub fn pin_now(cfg: &Config, provider: &dyn DnsProvider, pins: &Path) -> Result<Pin> {
    pin_now_with(cfg, provider, &Resolver::system(), pins)
}

fn pin_now_with(
    cfg: &Config,
    provider: &dyn DnsProvider,
    r: &Resolver,
    pins: &Path,
) -> Result<Pin> {
    let pin = Pin {
        provider: provider.name().to_string(),
        taken: gate_core::now(),
        records: snapshot(cfg, provider, r)?,
    };
    let text = serde_json::to_vec_pretty(&pin).map_err(|e| Error::Backend(e.to_string()))?;
    if let Some(dir) = pins.parent() {
        fsio::ensure_dir(dir, 0o700)?;
    }
    fsio::write_capped(pins, &text, 0o600, MAX_PIN_BYTES)?;
    Ok(pin)
}

/// The records that changed since the pin in `pins` was taken, one line each; empty when
/// nothing changed. An error (no pin, the provider unreachable) means the state is unknown, and
/// the caller should treat it as a change.
pub fn check_pins(cfg: &Config, provider: &dyn DnsProvider, pins: &Path) -> Result<Vec<String>> {
    check_pins_with(cfg, provider, &Resolver::system(), pins)
}

fn check_pins_with(
    cfg: &Config,
    provider: &dyn DnsProvider,
    r: &Resolver,
    pins: &Path,
) -> Result<Vec<String>> {
    let bytes = fsio::read_capped(pins, MAX_PIN_BYTES)?.ok_or_else(|| {
        Error::NotFound(format!(
            "no DNS pin at {}; take one with `vault-gate tighten dns`",
            pins.display()
        ))
    })?;
    let pin: Pin =
        serde_json::from_slice(&bytes).map_err(|e| invalid(format!("{}: {e}", pins.display())))?;
    let now = snapshot(cfg, provider, r)?;
    let mut changes = Vec::new();
    for (name, types) in &now {
        let Some(pinned) = pin.records.get(name) else {
            changes.push(format!("{name}: not pinned"));
            continue;
        };
        for (t, have) in types {
            match pinned.get(t) {
                None => changes.push(format!("{name} {t}: not pinned")),
                Some(was) if was != have => changes.push(format!(
                    "{name} {t}: pinned [{}], now [{}]",
                    was.join(", "),
                    have.join(", ")
                )),
                Some(_) => {}
            }
        }
        for t in pinned.keys().filter(|t| !types.contains_key(*t)) {
            changes.push(format!("{name} {t}: pinned but no longer read"));
        }
    }
    for name in pin.records.keys() {
        if !now.contains_key(name) {
            changes.push(format!("{name}: pinned but no longer configured"));
        }
    }
    Ok(changes)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[test]
    fn names_and_zones() {
        assert_eq!(
            candidates("_acme-challenge.gate.example.com."),
            vec![
                "_acme-challenge.gate.example.com",
                "gate.example.com",
                "example.com"
            ]
        );
        assert_eq!(
            relative("_acme-challenge.Gate.example.com", "example.com").unwrap(),
            "_acme-challenge.gate"
        );
        assert_eq!(relative("example.com.", "example.com").unwrap(), "");
        assert!(relative("example.org", "example.com").is_err());
        assert!(relative("badexample.com", "example.com").is_err());
    }

    #[test]
    fn txt_quoting() {
        assert_eq!(unquote_txt("\"abc\""), "abc");
        assert_eq!(unquote_txt("\"ab\" \"cd\""), "abcd");
        assert_eq!(unquote_txt("plain"), "plain");
        assert_eq!(unquote_txt("\"a\\\"b\""), "a\"b");
        assert_eq!(quote_txt("a\"b"), "\"a\\\"b\"");
        assert_eq!(unquote_txt(&quote_txt("x\\y\"z")), "x\\y\"z");
    }

    #[test]
    fn caa_parsing() {
        let c = parse_caa("0 issue \"letsencrypt.org; accounturi=https://a/1\"").unwrap();
        assert_eq!(c.flags, 0);
        assert_eq!(c.tag, "issue");
        assert_eq!(c.value, "letsencrypt.org; accounturi=https://a/1");
        assert_eq!(
            c.to_string(),
            "0 issue \"letsencrypt.org; accounturi=https://a/1\""
        );
        assert_eq!(
            parse_caa("128 issuewild ;").unwrap().normalized(),
            "128 issuewild \";\""
        );
        assert_eq!(
            parse_caa("0 ISSUE \"letsencrypt.org.\"")
                .unwrap()
                .normalized(),
            "0 issue \"letsencrypt.org\""
        );
        assert!(parse_caa("issue letsencrypt.org").is_err());
        assert!(parse_caa("300 issue \"x\"").is_err());
        assert!(parse_caa("0 is-sue \"x\"").is_err());
    }

    #[test]
    fn api_urls() {
        assert!(http_url_allowed("https://api.example.com"));
        assert!(http_url_allowed("http://127.0.0.1:8080"));
        assert!(http_url_allowed("http://[::1]:8080"));
        assert!(!http_url_allowed("http://api.example.com"));
        assert!(!http_url_allowed("http://127.0.0.1.example.com"));
        assert!(!http_url_allowed("ftp://x"));
    }

    struct NoSecrets;
    impl Secrets for NoSecrets {
        fn resolve(&self, _: &gate_core::config::SecretRef) -> Result<String> {
            Ok("token".into())
        }
    }

    /// The providers that may keep a CAA pin are the ones that can write CAA; every other one
    /// refuses to.
    #[test]
    fn caa_capability_matches_the_providers() {
        for p in gate_core::config::CAA_PROVIDERS {
            assert!(PROVIDERS.contains(p), "{p}");
        }
        let d = tempfile::tempdir().unwrap();
        for name in PROVIDERS {
            if gate_core::config::dns_sets_caa(name) || *name == "none" {
                continue;
            }
            let mut c = Config::default();
            c.paths.state_dir = d.path().to_path_buf();
            c.dns.provider = name.to_string();
            c.dns.credentials = Some(gate_core::config::SecretRef {
                item: "dns".into(),
                field: "password".into(),
            });
            c.dns
                .options
                .insert("server".into(), "https://acme-dns.example.com".into());
            let p = provider(&c, Arc::new(NoSecrets)).unwrap().unwrap();
            let e = p
                .set_caa("gate.example.com", &["0 issue \"ca.example\"".into()])
                .unwrap_err()
                .to_string();
            assert!(e.contains("not supported"), "{name}: {e}");
        }
    }

    #[test]
    fn provider_factory() {
        let mut c = Config::default();
        assert!(provider(&c, Arc::new(NoSecrets)).unwrap().is_none());
        c.dns.provider = "bogus".into();
        assert!(provider(&c, Arc::new(NoSecrets)).is_err());
        c.dns.provider = "cloudflare".into();
        let e = provider(&c, Arc::new(NoSecrets)).err().unwrap().to_string();
        assert!(e.contains("credentials"), "{e}");
        c.dns.credentials = Some(gate_core::config::SecretRef {
            item: "cf".into(),
            field: "password".into(),
        });
        assert_eq!(
            provider(&c, Arc::new(NoSecrets)).unwrap().unwrap().name(),
            "cloudflare"
        );
        c.dns
            .options
            .insert("api_url".into(), "http://api.example.com".into());
        assert!(provider(&c, Arc::new(NoSecrets)).is_err());
        c.dns.provider = "rfc2136".into();
        c.dns.options.clear();
        assert!(
            provider(&c, Arc::new(NoSecrets)).is_err(),
            "server and key_name are required"
        );
        c.dns.provider = "manual".into();
        assert_eq!(
            provider(&c, Arc::new(NoSecrets)).unwrap().unwrap().name(),
            "manual"
        );
    }

    /// A provider whose records the test sets.
    #[derive(Default)]
    pub(crate) struct Fixed(pub Mutex<HashMap<(String, String), Vec<String>>>);
    impl DnsProvider for Fixed {
        fn name(&self) -> &'static str {
            "fixed"
        }
        fn set_txt(&self, _: &str, _: &str) -> Result<String> {
            Err(unsupported("fixed", "TXT"))
        }
        fn clear_txt(&self, _: &str, _: &str) -> Result<()> {
            Err(unsupported("fixed", "TXT"))
        }
        fn set_caa(&self, _: &str, _: &[String]) -> Result<()> {
            Err(unsupported("fixed", "CAA"))
        }
        fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(fqdn.to_string(), rtype.to_string()))
                .cloned()
                .unwrap_or_default())
        }
        fn check(&self, _: &str) -> Result<String> {
            Ok("fixed".into())
        }
    }

    use resolve::tests::{Handler, MockNet, Via, Zones, name_rdata};

    /// The public side of the zones: gate.example.com is an alias of edge.example.net, and only
    /// the parent example.com carries a CAA set. The provider's own records for the name are
    /// the same in every case below, so only the served state changes.
    fn public(edge: [u8; 4], parent_caa: &str) -> Zones {
        Zones::default()
            .zone("com", &["127.0.0.1"])
            .zone("net", &["127.0.0.1"])
            .zone("example.com", &["127.0.0.1"])
            .zone("example.net", &["127.0.0.1"])
            .rr(
                "gate.example.com",
                wire::CNAME,
                name_rdata("edge.example.net"),
            )
            .rr("edge.example.net", wire::A, edge.to_vec())
            .rr(
                "example.com",
                wire::CAA,
                wire::caa_rdata(0, "issue", parent_caa),
            )
    }

    fn gate() -> Config {
        gate_at("https://gate.example.com")
    }

    fn gate_at(url: &str) -> Config {
        let mut c = Config::default();
        c.server.public_url = url.into();
        c
    }

    fn changed(c: &Config, r: &Resolver, pins: &Path, what: &str) -> bool {
        let changes = check_pins_with(c, &Fixed::default(), r, pins).unwrap();
        changes.iter().any(|c| c.starts_with(what))
    }

    #[test]
    fn dns_pin_detects_changes() {
        let d = tempfile::tempdir().unwrap();
        let mut c = gate();
        let p = Fixed::default();
        let set = |t: &str, v: &[&str]| {
            p.0.lock().unwrap().insert(
                ("gate.example.com".into(), t.into()),
                v.iter().map(|s| s.to_string()).collect(),
            );
        };
        set("A", &["192.0.2.10"]);
        set("AAAA", &["2001:db8::10"]);
        set("CAA", &["0 issue \"letsencrypt.org\""]);
        let pins = d.path().join("dns-pin.json");
        let net = MockNet::serving(1, public([192, 0, 2, 10], "ca.example"));
        let r = net.resolver();
        assert!(check_pins_with(&c, &p, &r, &pins).is_err(), "no pin yet");
        let pin = pin_now_with(&c, &p, &r, &pins).unwrap();
        assert_eq!(pin.records["gate.example.com"]["A"], vec!["192.0.2.10"]);
        assert!(check_pins_with(&c, &p, &r, &pins).unwrap().is_empty());

        // The same CAA record written differently is not a change.
        set("CAA", &["0 ISSUE letsencrypt.org."]);
        assert!(check_pins_with(&c, &p, &r, &pins).unwrap().is_empty());

        set("A", &["198.51.100.7"]);
        set("CAA", &[]);
        let changes = check_pins_with(&c, &p, &r, &pins).unwrap();
        assert_eq!(changes.len(), 2, "{changes:?}");
        assert!(
            changes[0].starts_with("gate.example.com A: pinned [192.0.2.10], now [198.51.100.7]")
        );
        assert!(changes[1].starts_with("gate.example.com CAA"));

        // A new name to cover is reported until the pin is taken again.
        c.server.public_url = "https://approve.example.com".into();
        let changes = check_pins_with(&c, &p, &r, &pins).unwrap();
        assert!(
            changes
                .iter()
                .any(|c| c == "approve.example.com: not pinned")
        );
        assert!(
            changes
                .iter()
                .any(|c| c.contains("gate.example.com: pinned but no longer"))
        );

        assert_eq!(pin_names(&Config::default()), Vec::<String>::new());
    }

    #[test]
    fn dns_pin_follows_what_is_served() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("dns-pin.json");
        let c = gate();
        // The provider sees only the alias record itself.
        let p = Fixed::default();
        let net = MockNet::serving(1, public([192, 0, 2, 10], "ca.example"));
        let pin = pin_now_with(&c, &p, &net.resolver(), &pins).unwrap();
        let at = &pin.records["gate.example.com"];
        assert_eq!(at["served CNAME (A)"], vec!["edge.example.net"]);
        assert_eq!(at["served CNAME (AAAA)"], vec!["edge.example.net"]);
        assert_eq!(at["served A"], vec!["192.0.2.10"]);
        assert_eq!(at["served AAAA"], Vec::<String>::new());
        assert_eq!(at["served CAA"], vec!["0 issue \"ca.example\""]);
        assert_eq!(
            at["served NS"],
            vec!["example.com 127.0.0.1", "example.net 127.0.0.1"]
        );
        assert!(
            check_pins_with(&c, &p, &net.resolver(), &pins)
                .unwrap()
                .is_empty()
        );
        drop(net);

        // The alias target moves: what clients reach changed though the zone did not.
        let net = MockNet::serving(1, public([198, 51, 100, 7], "ca.example"));
        assert!(changed(
            &c,
            &net.resolver(),
            &pins,
            "gate.example.com served A"
        ));
        drop(net);

        // The CAA set inherited from the parent changes: what a CA applies changed.
        let net = MockNet::serving(1, public([192, 0, 2, 10], "other-ca.example"));
        assert!(changed(
            &c,
            &net.resolver(),
            &pins,
            "gate.example.com served CAA"
        ));
    }

    #[test]
    fn dns_pin_fails_closed_when_the_served_state_is_unknown() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("dns-pin.json");
        let c = gate();
        let p = Fixed::default();
        // Nothing answers on this port.
        let dead = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let r = Resolver {
            recursive: dead,
            auth_port: dead.port(),
            timeout: std::time::Duration::from_millis(200),
        };
        assert!(pin_now_with(&c, &p, &r, &pins).is_err());
        let net = MockNet::serving(1, public([192, 0, 2, 10], "ca.example"));
        pin_now_with(&c, &p, &net.resolver(), &pins).unwrap();
        assert!(check_pins_with(&c, &p, &r, &pins).is_err());
    }

    /// `public`, with example.com and example.net served by two nameservers.
    fn replicated(edge: [u8; 4]) -> Zones {
        public(edge, "ca.example")
            .zone("example.com", &["127.0.0.1", "127.0.0.2"])
            .zone("example.net", &["127.0.0.1", "127.0.0.2"])
    }

    /// During a rollout one replica may still serve the pinned data while another serves the
    /// new: every nameserver is asked, and one that differs, or that cannot be asked, makes
    /// the check fail closed.
    #[test]
    fn dns_pin_asks_every_nameserver_and_needs_them_to_agree() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("dns-pin.json");
        let c = gate();
        let p = Fixed::default();
        let net = MockNet::serving(2, replicated([192, 0, 2, 10]));
        pin_now_with(&c, &p, &net.resolver(), &pins).unwrap();
        assert!(
            check_pins_with(&c, &p, &net.resolver(), &pins)
                .unwrap()
                .is_empty()
        );
        drop(net);

        // The first replica still matches the pin; the second moved.
        let old = std::sync::Arc::new(replicated([192, 0, 2, 10]));
        let new = std::sync::Arc::new(replicated([198, 51, 100, 7]));
        let net = MockNet::start(vec![
            std::sync::Arc::new(move |m: &wire::Message, _: Via| Some(old.answer(m))) as Handler,
            std::sync::Arc::new(move |m: &wire::Message, _: Via| Some(new.answer(m))) as Handler,
        ]);
        let e = check_pins_with(&c, &p, &net.resolver(), &pins)
            .unwrap_err()
            .to_string();
        assert!(e.contains("disagree"), "{e}");
        drop(net);

        // The second nameserver cannot be reached at all.
        let net = MockNet::serving(1, replicated([192, 0, 2, 10]));
        assert!(check_pins_with(&c, &p, &net.resolver(), &pins).is_err());
    }

    /// The zone delegated to another set of nameservers that serve the same records is a
    /// change: whoever runs them can change the answers at any time.
    #[test]
    fn dns_pin_sees_a_delegation_change() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("dns-pin.json");
        let c = gate();
        let net = MockNet::serving(2, public([192, 0, 2, 10], "ca.example"));
        pin_now_with(&c, &Fixed::default(), &net.resolver(), &pins).unwrap();
        drop(net);
        let net = MockNet::serving(2, replicated([192, 0, 2, 10]));
        assert!(changed(
            &c,
            &net.resolver(),
            &pins,
            "gate.example.com served NS"
        ));
    }

    /// The A and AAAA answers can alias differently (a provider's flattening or proxy does):
    /// both chains are pinned.
    #[test]
    fn dns_pin_records_both_alias_chains() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("dns-pin.json");
        let c = gate();
        let six = |target: &str| {
            Zones::default()
                .zone("com", &["127.0.0.1"])
                .zone("example.com", &["127.0.0.1"])
                .alias_for("gate.example.com", wire::A, "edge.example.com")
                .alias_for("gate.example.com", wire::AAAA, target)
                .rr("edge.example.com", wire::A, vec![192, 0, 2, 10])
                .rr("edge6.example.com", wire::A, vec![192, 0, 2, 11])
                .rr("edge7.example.com", wire::A, vec![192, 0, 2, 12])
        };
        let net = MockNet::serving(1, six("edge6.example.com"));
        let pin = pin_now_with(&c, &Fixed::default(), &net.resolver(), &pins).unwrap();
        assert_eq!(
            pin.records["gate.example.com"]["served CNAME (AAAA)"],
            vec!["edge6.example.com"]
        );
        drop(net);
        // Neither target has an IPv6 address, so only the chain shows the move.
        let net = MockNet::serving(1, six("edge7.example.com"));
        assert!(changed(
            &c,
            &net.resolver(),
            &pins,
            "gate.example.com served CNAME (AAAA)"
        ));
    }

    /// A wildcard name is pinned with its base name's CAA set, and the search for that set
    /// goes up to the top-level domain.
    #[test]
    fn dns_pin_covers_wildcards_and_the_top_level_domain() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("dns-pin.json");
        let mut c = gate();
        c.tls.source = TlsSource::Acme;
        c.tls.acme.domains = vec!["gate.example.com".into(), "*.example.com".into()];
        assert_eq!(pin_names(&c), vec!["gate.example.com", "*.example.com"]);
        let zones = |wild: &str| {
            Zones::default()
                .zone("com", &["127.0.0.1"])
                .zone("example.com", &["127.0.0.1"])
                .rr(
                    "gate.example.com",
                    wire::CAA,
                    wire::caa_rdata(0, "issue", "ca.example"),
                )
                .rr(
                    "example.com",
                    wire::CAA,
                    wire::caa_rdata(0, "issuewild", wild),
                )
        };
        let net = MockNet::serving(1, zones("ca.example"));
        let pin = pin_now_with(&c, &Fixed::default(), &net.resolver(), &pins).unwrap();
        assert_eq!(
            pin.records["*.example.com"]["served CAA"],
            vec!["0 issuewild \"ca.example\""]
        );
        drop(net);
        let net = MockNet::serving(1, zones("other-ca.example"));
        assert!(changed(
            &c,
            &net.resolver(),
            &pins,
            "*.example.com served CAA"
        ));
        drop(net);

        // A top-level domain the DNS says does not exist (one used only inside a network) has
        // no CAA set: the pin is taken, with none. A parent that cannot be asked is still an
        // error, not an empty set.
        let internal = gate_at("https://gate.example.lan");
        let zones = Zones::default().zone("example.lan", &["127.0.0.1"]).rr(
            "gate.example.lan",
            wire::A,
            vec![192, 0, 2, 10],
        );
        let net = MockNet::serving(1, zones.clone().absent_outside());
        let pin = pin_now_with(&internal, &Fixed::default(), &net.resolver(), &pins).unwrap();
        assert_eq!(
            pin.records["gate.example.lan"]["served CAA"],
            Vec::<String>::new()
        );
        assert!(
            check_pins_with(&internal, &Fixed::default(), &net.resolver(), &pins)
                .unwrap()
                .is_empty()
        );
        drop(net);
        let net = MockNet::serving(1, zones);
        assert!(pin_now_with(&internal, &Fixed::default(), &net.resolver(), &pins).is_err());
        drop(net);

        // No CAA below the top-level domain: the TLD's set is the one a CA applies.
        let c = gate();
        let tld = |ca: &str| {
            Zones::default()
                .zone("com", &["127.0.0.1"])
                .zone("example.com", &["127.0.0.1"])
                .rr("gate.example.com", wire::A, vec![192, 0, 2, 10])
                .rr("com", wire::CAA, wire::caa_rdata(0, "issue", ca))
        };
        let net = MockNet::serving(1, tld("ca.example"));
        let pin = pin_now_with(&c, &Fixed::default(), &net.resolver(), &pins).unwrap();
        assert_eq!(
            pin.records["gate.example.com"]["served CAA"],
            vec!["0 issue \"ca.example\""]
        );
        drop(net);
        let net = MockNet::serving(1, tld("other-ca.example"));
        assert!(changed(
            &c,
            &net.resolver(),
            &pins,
            "gate.example.com served CAA"
        ));
    }

    /// A pin that lacks a type the check reads does not hold for that type, even when the type
    /// is now empty.
    #[test]
    fn a_type_missing_from_the_pin_is_a_change() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("dns-pin.json");
        let c = gate();
        let net = MockNet::serving(1, public([192, 0, 2, 10], "ca.example"));
        let r = net.resolver();
        let mut pin = pin_now_with(&c, &Fixed::default(), &r, &pins).unwrap();
        pin.records
            .get_mut("gate.example.com")
            .unwrap()
            .remove("served AAAA");
        std::fs::write(&pins, serde_json::to_vec(&pin).unwrap()).unwrap();
        assert!(changed(
            &c,
            &r,
            &pins,
            "gate.example.com served AAAA: not pinned"
        ));
    }
}
