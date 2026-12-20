//! A request's release plan: everything that decides what a request does and how it is
//! approved, resolved once from the configuration and the catalogue when it is filed.
//!
//! The plan's hash goes into the request (`Request::plan`) and so into its digest: every
//! approval names the plan it approves. [`Plan::release`] resolves the plan again from the
//! configuration and catalogue in force and refuses the request when the result differs. It is
//! the one check before any start of a request (the service's runs and the root helper's start
//! and detached worker alike), so nothing runs under a plan nobody approved.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::catalogue::{Catalogue, Kind, Operation};
use crate::config::{Config, SecretBackendKind};
use crate::policy::Policy;
use crate::request::Request;
use crate::{Error, Result};

/// Where a request's operation acts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// secret-read, secret-list, command and http: the vault their secrets come from.
    Vault {
        backend: &'static str,
        server_url: String,
        account: String,
        /// The file of the `file` backend, or the access token's source for `bws`, which picks
        /// the machine account and so what it can read; empty for `bw`.
        source: String,
    },
    /// root-run: the host, the destination its name stands for, and the run's timeout.
    Root {
        host: String,
        destination: String,
        timeout_s: u64,
    },
}

/// A request resolved against one configuration and catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub operation: Operation,
    pub policy: Policy,
    /// The client's name, registration and tier.
    pub client: String,
    pub registration: String,
    pub tier: String,
    pub args: BTreeMap<String, String>,
    pub target: Target,
}

/// A root run's timeout: its `timeout` argument or `root_runs.default_timeout`, capped by
/// `root_runs.max_timeout`, at least one second.
pub fn run_timeout(cfg: &Config, args: &BTreeMap<String, String>) -> Result<u64> {
    let max = crate::parse_duration(&cfg.root_runs.max_timeout)?;
    let t = match args.get("timeout") {
        Some(v) => crate::parse_duration(v)?,
        None => crate::parse_duration(&cfg.root_runs.default_timeout)?,
    };
    Ok(t.clamp(1, max.max(1)))
}

fn vault(cfg: &Config) -> Target {
    let s = &cfg.secrets;
    let (backend, source) = match s.backend {
        SecretBackendKind::Bw => ("bw", String::new()),
        SecretBackendKind::Bws => ("bws", s.unlock.clone()),
        SecretBackendKind::File => ("file", s.file.display().to_string()),
    };
    Target::Vault {
        backend,
        server_url: s.server_url.clone(),
        account: s.account.clone(),
        source,
    }
}

impl Plan {
    /// Resolve `r`'s plan against `cfg` and `cat`: its operation exists, is enabled, is the
    /// request's kind and takes the request's tier; a root run's host is one the operation names
    /// and the configuration knows, and root runs are on. A refusal says why in one phrase.
    pub fn resolve(cfg: &Config, cat: &Catalogue, r: &Request) -> Result<Plan> {
        let refuse = |why: String| Err(Error::Refused(why));
        let Some(op) = cat.operation(&r.operation) else {
            return refuse(format!("the catalogue has no operation {}", r.operation));
        };
        if !op.enabled {
            return refuse(format!("{} is disabled", op.name));
        }
        if op.kind != r.kind {
            return refuse(format!("{} is not a {}", op.name, r.kind.name()));
        }
        if !op.allows_tier(&r.tier) {
            return refuse(format!("tier {} may not file {}", r.tier, op.name));
        }
        let policy = cat.policy_for(op)?;
        let target = if op.kind == Kind::RootRun {
            if !cfg.root_runs.enabled {
                return refuse("root runs are turned off (root_runs.enabled = false)".into());
            }
            let host = r.host.clone().unwrap_or_else(|| "local".into());
            let destination = match host.as_str() {
                "local" => Some("local".to_string()),
                h => cfg.root_runs.hosts.get(h).cloned(),
            };
            let Some(destination) = destination.filter(|_| op.hosts.contains(&host)) else {
                return refuse(format!("{} may not run on host {host:?}", op.name));
            };
            Target::Root {
                timeout_s: run_timeout(cfg, &r.args)?,
                host,
                destination,
            }
        } else {
            if r.host.is_some() {
                return refuse(format!("{} names no host", op.name));
            }
            vault(cfg)
        };
        Ok(Plan {
            operation: op.clone(),
            policy: policy.clone(),
            client: r.client.clone(),
            registration: r.registration.clone(),
            tier: r.tier.clone(),
            args: r.args.clone(),
            target,
        })
    }

    /// `r`'s plan as the configuration and catalogue in force resolve it, only while it is the
    /// plan `r` was filed under. A Conflict means the request must be filed and approved again.
    pub fn release(cfg: &Config, cat: &Catalogue, r: &Request) -> Result<Plan> {
        let stale = |why: String| {
            Error::Conflict(format!(
                "request {} can no longer be approved or run: {why}; file it again",
                r.id
            ))
        };
        let plan = Self::resolve(cfg, cat, r).map_err(|e| match e {
            Error::Refused(why) | Error::Invalid(why) => stale(why),
            other => other,
        })?;
        if plan.hash() != r.plan || plan.policy != r.policy {
            return Err(stale(format!(
                "what {} runs, where, or how it is approved changed after the request was filed",
                r.operation
            )));
        }
        Ok(plan)
    }

    /// The root run's timeout; None for the other kinds.
    pub fn timeout_s(&self) -> Option<u64> {
        match self.target {
            Target::Root { timeout_s, .. } => Some(timeout_s),
            Target::Vault { .. } => None,
        }
    }

    /// SHA-256 over every part, each tagged and length-prefixed, the arguments as a count and
    /// then each name and value: two different plans never encode alike.
    pub fn hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"vault-gate/plan/v1");
        let mut part = |tag: &[u8], b: &[u8]| {
            h.update([0]);
            h.update((tag.len() as u64).to_be_bytes());
            h.update(tag);
            h.update((b.len() as u64).to_be_bytes());
            h.update(b);
        };
        part(
            b"operation",
            &serde_json::to_vec(&self.operation).unwrap_or_default(),
        );
        part(
            b"policy",
            &serde_json::to_vec(&self.policy).unwrap_or_default(),
        );
        part(b"client", self.client.as_bytes());
        part(b"registration", self.registration.as_bytes());
        part(b"tier", self.tier.as_bytes());
        part(b"args", &(self.args.len() as u64).to_be_bytes());
        for (k, v) in &self.args {
            part(b"arg", k.as_bytes());
            part(b"value", v.as_bytes());
        }
        match &self.target {
            Target::Vault {
                backend,
                server_url,
                account,
                source,
            } => {
                part(b"vault", backend.as_bytes());
                part(b"server_url", server_url.as_bytes());
                part(b"account", account.as_bytes());
                part(b"source", source.as_bytes());
            }
            Target::Root {
                host,
                destination,
                timeout_s,
            } => {
                part(b"root", host.as_bytes());
                part(b"destination", destination.as_bytes());
                part(b"timeout", &timeout_s.to_be_bytes());
            }
        }
        hex::encode(h.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::sample;

    fn sealed(cfg: &Config, cat: &Catalogue, mut r: Request) -> Request {
        let plan = Plan::resolve(cfg, cat, &r).unwrap();
        r.plan = plan.hash();
        r.policy = plan.policy;
        r
    }

    #[test]
    fn argument_maps_never_encode_alike() {
        // Every split of the same bytes between names, values and entries is another plan.
        let cfg = Config::default();
        let cat = Catalogue::default_catalogue();
        let base = sample();
        let maps: Vec<Vec<(&str, &str)>> = vec![
            vec![("item", "ab")],
            vec![("item", "a"), ("b", "")],
            vec![("item", "a\0b")],
            vec![("item", "a\0"), ("b", "")],
            vec![("item", ""), ("ab", "")],
            vec![("item", "a"), ("field", "b")],
            vec![("item", "a\0field\0b")],
            // Names sort after `item`, so a value that spells the next entry lines up with it.
            vec![("item", "a"), ("item2", "b")],
            vec![("item", "a\0item2\0b")],
            vec![],
        ];
        let mut seen = std::collections::BTreeMap::new();
        for m in maps {
            let mut r = base.clone();
            r.args = m
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let p = Plan::resolve(&cfg, &cat, &r).unwrap();
            if let Some(other) = seen.insert(p.hash(), r.args.clone()) {
                panic!("{other:?} and {:?} share a plan", r.args);
            }
        }
    }

    #[test]
    fn the_plan_binds_vault_root_switch_timeout_and_destination() {
        let mut cfg = Config::default();
        let mut cat = Catalogue::default_catalogue();
        let r = sealed(&cfg, &cat, sample());
        Plan::release(&cfg, &cat, &r).unwrap();
        // Another vault behind the same operation.
        let mut other = cfg.clone();
        other.secrets.server_url = "https://vault.example.net".into();
        assert!(matches!(
            Plan::release(&other, &cat, &r),
            Err(Error::Conflict(_))
        ));
        let mut other = cfg.clone();
        other.secrets.account = "someone-else@example.com".into();
        assert!(Plan::release(&other, &cat, &r).is_err());
        // Another client registration is another plan.
        let mut moved = r.clone();
        moved.registration = "fedcba9876543210".into();
        assert!(Plan::release(&cfg, &cat, &moved).is_err());
        // A root run: the switch, the effective timeout and the destination are all bound.
        cfg.root_runs.enabled = true;
        cfg.root_runs
            .hosts
            .insert("web".into(), "admin@web.example.com".into());
        cat.operations
            .iter_mut()
            .find(|o| o.name == "root.run")
            .unwrap()
            .enabled = true;
        cat.operations
            .iter_mut()
            .find(|o| o.name == "root.run")
            .unwrap()
            .hosts = vec!["local".into(), "web".into()];
        let mut root = sample();
        root.operation = "root.run".into();
        root.kind = Kind::RootRun;
        root.tier = "admin".into();
        root.args.clear();
        root.host = Some("web".into());
        let root = sealed(&cfg, &cat, root);
        let plan = Plan::release(&cfg, &cat, &root).unwrap();
        assert_eq!(plan.timeout_s(), Some(1800));
        let mut off = cfg.clone();
        off.root_runs.enabled = false;
        assert!(Plan::release(&off, &cat, &root).is_err());
        let mut shorter = cfg.clone();
        shorter.root_runs.default_timeout = "5m".into();
        assert!(Plan::release(&shorter, &cat, &root).is_err());
        let mut moved = cfg.clone();
        moved
            .root_runs
            .hosts
            .insert("web".into(), "admin@other.example.com".into());
        assert!(Plan::release(&moved, &cat, &root).is_err());
        // The policy a request records is the one its plan names.
        let mut swapped = root.clone();
        swapped.policy.approvals = 2;
        assert!(Plan::release(&cfg, &cat, &swapped).is_err());
    }

    #[test]
    fn timeouts_are_capped() {
        let mut cfg = Config::default();
        cfg.root_runs.max_timeout = "1h".into();
        cfg.root_runs.default_timeout = "30m".into();
        let mut args = BTreeMap::new();
        assert_eq!(run_timeout(&cfg, &args).unwrap(), 1800);
        args.insert("timeout".to_string(), "5h".to_string());
        assert_eq!(run_timeout(&cfg, &args).unwrap(), 3600);
        args.insert("timeout".to_string(), "0".to_string());
        assert_eq!(run_timeout(&cfg, &args).unwrap(), 1);
    }
}
