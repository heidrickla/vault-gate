//! The `bws` backend: Bitwarden Secrets Manager through its CLI with a machine account's access
//! token. Items are secrets by key; field `password` is the value and `notes` the note.

use std::sync::Mutex;

use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{ItemInfo, SecretBackend};
use gate_core::{Error, Result};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::cli::{Kind, VaultCli};
use crate::unlock::Unlock;

pub const TOKEN_ENV: &str = "BWS_ACCESS_TOKEN";

/// The CLI is started as [`VaultCli`] starts every vault CLI: in an environment vault-gate
/// builds, with its state in `<state_dir>/bws` and the proxy vault-gate decided for the server.
pub struct BwsBackend {
    cli: VaultCli,
    unlock: Unlock,
    lock: Mutex<()>,
}

impl BwsBackend {
    pub fn new(cfg: &Config) -> Result<Self> {
        Self::with_cli(cfg, VaultCli::configured(cfg, Kind::Bws)?)
    }

    /// The backend of `cfg`, run as `cli` says (its data in a scratch directory, for one).
    pub fn with_cli(cfg: &Config, cli: VaultCli) -> Result<Self> {
        Ok(Self {
            cli,
            unlock: Unlock::parse(&cfg.secrets.unlock)?,
            lock: Mutex::new(()),
        })
    }

    /// The exact argv for one call: the subcommand, JSON output, and the server when one is set.
    pub fn args<'a>(&'a self, sub: &[&'a str]) -> Vec<&'a str> {
        let mut a: Vec<&str> = sub.to_vec();
        a.extend(["--output", "json", "--color", "no"]);
        if let Some(url) = self.cli.server().url() {
            a.extend(["--server-url", url]);
        }
        a
    }

    fn call(&self, sub: &[&str]) -> Result<Value> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| Error::Backend("the bws lock is poisoned".into()))?;
        let token: Zeroizing<String> = self.unlock.read()?;
        let what = sub.iter().take(2).copied().collect::<Vec<_>>().join(" ");
        let out = self
            .cli
            .run(&self.args(sub), &[(TOKEN_ENV, &token)], &[&token])?;
        serde_json::from_slice(&out)
            .map_err(|e| Error::Backend(format!("bws {what} printed something not JSON: {e}")))
    }

    fn secrets(&self) -> Result<Vec<Value>> {
        match self.call(&["secret", "list"])? {
            Value::Array(a) => Ok(a),
            _ => Err(Error::Backend(
                "bws secret list did not print a list".into(),
            )),
        }
    }
}

impl SecretBackend for BwsBackend {
    fn name(&self) -> &'static str {
        "bws"
    }

    fn get(&self, r: &SecretRef) -> Result<String> {
        let key = match r.field.as_str() {
            "password" => "value",
            "notes" => "note",
            other => {
                return Err(Error::NotFound(format!(
                    "bws secrets have a value (field password) and a note (field notes), not {other:?}"
                )));
            }
        };
        let matches: Vec<String> = self
            .secrets()?
            .iter()
            .filter(|s| s.get("key").and_then(Value::as_str) == Some(r.item.as_str()))
            .filter_map(|s| s.get("id").and_then(Value::as_str).map(str::to_string))
            .collect();
        let id = match matches.len() {
            0 => {
                return Err(Error::NotFound(format!(
                    "no secret with key {:?} is visible to the machine account",
                    r.item
                )));
            }
            1 => &matches[0],
            n => {
                return Err(Error::Conflict(format!(
                    "{n} secrets have the key {:?}; rename all but one or give the machine account only one",
                    r.item
                )));
            }
        };
        let s = self.call(&["secret", "get", id])?;
        s.get(key)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .ok_or_else(|| Error::NotFound(format!("secret {:?} has no {:?}", r.item, r.field)))
    }

    fn list(&self) -> Result<Vec<ItemInfo>> {
        let mut out: Vec<ItemInfo> = self
            .secrets()?
            .iter()
            .filter_map(|s| {
                let mut fields = vec!["password".to_string()];
                if s.get("note")
                    .and_then(Value::as_str)
                    .is_some_and(|n| !n.is_empty())
                {
                    fields.push("notes".into());
                }
                Some(ItemInfo {
                    name: s.get("key")?.as_str()?.to_string(),
                    fields,
                })
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn check(&self) -> Result<String> {
        let n = self.list()?.len();
        Ok(format!(
            "bws: {}: token accepted, {n} secrets",
            self.cli.server().describe()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TOKEN: &str = "0.machine-token.Zz9";

    const FAKE: &str = r#"#!/bin/bash
dir="$(dirname "$0")"
printf '%s\n' "$*" >> "$dir/argv.log"
[ "${BWS_ACCESS_TOKEN:-}" = "$(cat "$dir/expected")" ] || { echo "Error: access token is invalid" >&2; exit 1; }
case "$1 $2" in
  "secret list") cat "$dir/list.json" ;;
  "secret get")
    case "$3" in
      s1) echo '{"id":"s1","key":"db-password","value":"pg-secret-1","note":"primary"}' ;;
      *) echo "Error: not found" >&2; exit 1 ;;
    esac ;;
  *) exit 2 ;;
esac
"#;

    const LIST: &str = r#"[
 {"id":"s1","key":"db-password","value":"pg-secret-1","note":"primary"},
 {"id":"s2","key":"twin","value":"a","note":""},
 {"id":"s3","key":"twin","value":"b","note":""}
]"#;

    fn fake(server: &str) -> (tempfile::TempDir, BwsBackend) {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bws");
        std::fs::write(&bin, FAKE).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("list.json"), LIST).unwrap();
        std::fs::write(dir.path().join("expected"), TOKEN).unwrap();
        let tok = dir.path().join("token");
        std::fs::write(&tok, TOKEN).unwrap();
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut cfg = Config::default();
        cfg.secrets.backend = gate_core::config::SecretBackendKind::Bws;
        cfg.paths.state_dir = dir.path().join("state");
        cfg.secrets.cli = bin.display().to_string();
        cfg.secrets.server_url = server.into();
        cfg.secrets.unlock = format!("file:{}", tok.display());
        let b = BwsBackend::new(&cfg).unwrap();
        (dir, b)
    }

    fn r(item: &str, field: &str) -> SecretRef {
        SecretRef {
            item: item.into(),
            field: field.into(),
        }
    }

    #[test]
    fn builds_the_exact_arguments() {
        let (_d, b) = fake("");
        assert_eq!(
            b.args(&["secret", "list"]),
            vec!["secret", "list", "--output", "json", "--color", "no"]
        );
        let (_d, b) = fake("https://vault.example.com");
        assert_eq!(
            b.args(&["secret", "get", "s1"]),
            vec![
                "secret",
                "get",
                "s1",
                "--output",
                "json",
                "--color",
                "no",
                "--server-url",
                "https://vault.example.com"
            ]
        );
    }

    #[test]
    fn reads_values_and_notes_by_key_with_the_token_in_the_environment() {
        let (d, b) = fake("");
        assert_eq!(b.get(&r("db-password", "password")).unwrap(), "pg-secret-1");
        assert_eq!(b.get(&r("db-password", "notes")).unwrap(), "primary");
        assert!(matches!(
            b.get(&r("db-password", "username")),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            b.get(&r("missing", "password")),
            Err(Error::NotFound(_))
        ));
        let e = b.get(&r("twin", "password")).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)));
        assert!(e.to_string().starts_with("conflict: 2 secrets"), "{e}");
        let argv = std::fs::read_to_string(d.path().join("argv.log")).unwrap();
        assert!(!argv.contains(TOKEN));
        assert!(argv.contains("secret get s1 --output json"));
        let list = b.list().unwrap();
        assert_eq!(list[0].name, "db-password");
        assert_eq!(list[0].fields, vec!["password", "notes"]);
        assert!(b.check().unwrap().ends_with("3 secrets"));
    }

    #[test]
    fn a_rejected_token_is_reported_without_it() {
        let (d, b) = fake("");
        std::fs::write(d.path().join("expected"), "other").unwrap();
        let e = b.check().unwrap_err().to_string();
        assert!(e.contains("access token is invalid"), "{e}");
        assert!(!e.contains(TOKEN));
    }
}
