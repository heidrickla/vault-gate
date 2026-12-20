//! acme-dns (github.com/joohoi/acme-dns): a small DNS server that holds only ACME challenge
//! records. vault-gate registers once per name, keeps the credentials it gets back in
//! `<state_dir>/acme-dns.json` (mode 0600), and prints the CNAME the user adds once:
//! `_acme-challenge.<name>` -> the registration's `fulldomain`. Option: `server`, the acme-dns
//! API URL.

use std::collections::BTreeMap;
use std::path::PathBuf;

use gate_core::config::Config;
use gate_core::plugin::{DnsProvider, OptionsExt};
use gate_core::{Error, Result, fsio};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Api, Egress, http_url_allowed, norm, unsupported};
use crate::invalid;

/// The largest acme-dns state file, for reading and writing alike.
const MAX_STATE_BYTES: u64 = 1 << 20;

#[derive(Clone, Serialize, Deserialize)]
struct Registration {
    username: String,
    password: String,
    fulldomain: String,
    subdomain: String,
}

pub(crate) struct AcmeDns {
    api: Api,
    state: PathBuf,
}

/// The name a challenge record is for: `_acme-challenge.gate.example.com` -> `gate.example.com`.
fn domain_of(fqdn: &str) -> String {
    let n = norm(fqdn);
    n.strip_prefix("_acme-challenge.").unwrap_or(&n).to_string()
}

impl AcmeDns {
    pub fn new(cfg: &Config, server: &str) -> Result<Self> {
        if !http_url_allowed(server) {
            return Err(invalid(format!(
                "dns.options.server for acme-dns must be an https:// URL: {server:?}"
            )));
        }
        Ok(Self {
            api: Api::new(
                "acme-dns",
                server.trim_end_matches('/').to_string(),
                &Egress::from_config(cfg)?,
            ),
            state: cfg.paths.state_dir.join("acme-dns.json"),
        })
    }

    fn load(&self) -> Result<BTreeMap<String, Registration>> {
        match fsio::read_capped(&self.state, MAX_STATE_BYTES)? {
            None => Ok(BTreeMap::new()),
            Some(b) => serde_json::from_slice(&b)
                .map_err(|e| invalid(format!("{}: {e}", self.state.display()))),
        }
    }

    fn cname_line(domain: &str, r: &Registration) -> String {
        format!("_acme-challenge.{domain}. CNAME {}.", r.fulldomain)
    }

    /// The registration for `domain`, registering it (and printing the CNAME to add) if new.
    fn registration(&self, domain: &str) -> Result<(Registration, bool)> {
        let mut all = self.load()?;
        if let Some(r) = all.get(domain) {
            return Ok((r.clone(), false));
        }
        let v = self.api.json("POST", "/register", &[], Some(&json!({})))?;
        let r: Registration = serde_json::from_value(v)
            .map_err(|e| Error::Backend(format!("acme-dns: unexpected /register reply: {e}")))?;
        all.insert(domain.to_string(), r.clone());
        if let Some(dir) = self.state.parent() {
            fsio::ensure_dir(dir, 0o700)?;
        }
        let text = serde_json::to_vec_pretty(&all).map_err(|e| Error::Backend(e.to_string()))?;
        fsio::write_capped(&self.state, &text, 0o600, MAX_STATE_BYTES)?;
        eprintln!(
            "vault-gate: acme-dns: registered {domain}. Add this record to the {domain} zone once:\n  {}",
            Self::cname_line(domain, &r)
        );
        Ok((r, true))
    }
}

/// Register `domain` with the configured acme-dns server (or reuse its registration) and return
/// the CNAME record the user has to add, for `vault-gate setup`.
pub fn register(cfg: &Config, domain: &str) -> Result<String> {
    let p = AcmeDns::new(cfg, cfg.dns.options.required("server", "acme-dns")?)?;
    let domain = domain_of(domain);
    let (r, _) = p.registration(&domain)?;
    Ok(AcmeDns::cname_line(&domain, &r))
}

impl DnsProvider for AcmeDns {
    fn name(&self) -> &'static str {
        "acme-dns"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let (r, _) = self.registration(&domain_of(fqdn))?;
        self.api
            .json(
                "POST",
                "/update",
                &[("X-Api-User", &r.username), ("X-Api-Key", &r.password)],
                Some(&json!({"subdomain": r.subdomain, "txt": value})),
            )
            .map_err(|e| {
                Error::Backend(super::scrub(
                    &e.to_string(),
                    &[r.username.clone(), r.password.clone()],
                ))
            })?;
        Ok(value.to_string())
    }

    fn clear_txt(&self, _fqdn: &str, _id: &str) -> Result<()> {
        // acme-dns keeps the two newest values and drops older ones itself.
        Ok(())
    }

    fn set_caa(&self, _fqdn: &str, _values: &[String]) -> Result<()> {
        Err(unsupported("acme-dns", "setting CAA records"))
    }

    fn records(&self, _fqdn: &str, _rtype: &str) -> Result<Vec<String>> {
        Err(unsupported("acme-dns", "reading records"))
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let d = domain_of(zone_hint);
        Ok(match self.load()?.get(&d) {
            Some(r) => format!(
                "acme-dns: {d} is registered; its zone needs {}",
                Self::cname_line(&d, r)
            ),
            None => format!(
                "acme-dns: {d} is not registered yet; run `vault-gate setup` or wait for the first certificate"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn registers_once_and_updates() {
        let srv = MockServer::start(|req| match req.route() {
            "/register" => Reply::json(
                201,
                json!({
                    "allowfrom": [], "fulldomain": "d420c923.auth.example.org", "password": "pw-1",
                    "subdomain": "d420c923", "username": "user-1"
                }),
            ),
            "/update" => Reply::json(200, json!({"txt": req.json()["txt"]})),
            _ => Reply::json(404, json!({})),
        });
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().to_path_buf();
        cfg.dns.provider = "acme-dns".into();
        cfg.dns.options.insert("server".into(), srv.url.clone());
        assert_eq!(
            register(&cfg, "gate.example.com").unwrap(),
            "_acme-challenge.gate.example.com. CNAME d420c923.auth.example.org."
        );
        let p = AcmeDns::new(&cfg, &srv.url).unwrap();
        let v = "x".repeat(43);
        p.set_txt("_acme-challenge.gate.example.com", &v).unwrap();
        p.clear_txt("_acme-challenge.gate.example.com", &v).unwrap();
        assert!(
            p.check("gate.example.com")
                .unwrap()
                .contains("CNAME d420c923.auth.example.org.")
        );

        let reqs = srv.requests();
        assert_eq!(reqs.iter().filter(|r| r.route() == "/register").count(), 1);
        let up = reqs.iter().find(|r| r.route() == "/update").unwrap();
        assert_eq!(up.header("x-api-user"), Some("user-1"));
        assert_eq!(up.header("x-api-key"), Some("pw-1"));
        assert_eq!(up.json(), json!({"subdomain": "d420c923", "txt": v}));
        let mode = std::fs::metadata(d.path().join("acme-dns.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(p.records("gate.example.com", "A").is_err());
        assert!(AcmeDns::new(&cfg, "http://acme-dns.example.org").is_err());
    }
}
