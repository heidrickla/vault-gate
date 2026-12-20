//! The `bw` backend: the Bitwarden CLI against a Vaultwarden or Bitwarden server, logged in as
//! a dedicated account.
//!
//! The CLI is started as [`VaultCli`] starts every vault CLI: in an environment vault-gate
//! builds, with its state in `<state_dir>/bw` (`BITWARDENCLI_APPDATA_DIR`), apart from any
//! user's own, and the proxy vault-gate decided for the server. The master password reaches it
//! only in the child's environment (`--passwordenv`), never on a command line. The session key
//! `bw unlock --raw` prints is kept in memory (zeroized when dropped) for `session_ttl`, and the
//! vault is re-synced when the last sync is older than `sync_age`. One mutex serialises every
//! CLI call.
//!
//! Before the first call of each session the CLI's own state file is made to name the
//! configured server ([`seed_appdata`]): a CLI that starts without one asks Bitwarden's cloud
//! for its settings first, even for `bw config server`, so a self-hosted vault would otherwise
//! reach bitwarden.com from every fresh directory; and a state file left from another server,
//! with that server's login, would otherwise be used again.

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{ItemInfo, SecretBackend};
use gate_core::{Error, Result, fsio};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::cli::{Kind, Server, VaultCli};
use crate::unlock::Unlock;

/// The environment variable the master password is passed in, named by `--passwordenv`.
pub const PASSWORD_ENV: &str = "VAULT_GATE_BW_PASSWORD";

#[derive(Default)]
struct Session {
    key: Option<Zeroizing<String>>,
    unlocked_at: Option<Instant>,
    synced_at: Option<Instant>,
}

pub struct BwBackend {
    cli: VaultCli,
    account: String,
    unlock: Unlock,
    session_ttl: Duration,
    sync_age: Duration,
    session: Mutex<Session>,
}

/// What `bw status` reports.
#[derive(Debug)]
struct Status {
    server_url: String,
    user_email: String,
    status: String,
}

/// The CLI's state file in its data directory (`BITWARDENCLI_APPDATA_DIR`).
const DATA_FILE: &str = "data.json";
/// The CLI's key for the server it uses before any login: what `bw config server` writes.
/// A logged-in account's own is `user_<id>_environment_environment`.
const GLOBAL_ENVIRONMENT: &str = "global_environment_environment";
const ENVIRONMENT_SUFFIX: &str = "_environment_environment";
/// The CLI's region for a server named by its URL.
const SELF_HOSTED: &str = "Self-hosted";
/// The CLI's region for the vendor's cloud at bitwarden.com, its default.
const CLOUD_REGION: &str = "US";
/// The largest state file read; the CLI keeps its copy of the vault in it.
const DATA_MAX: u64 = 256 << 20;

/// Make the CLI in data directory `dir` start with `server` as its server, so its first
/// request goes there and no login for another server is used. A state file is kept when every
/// environment in it, the global one and each account's, names `server`; any other is
/// replaced, along with the other server's login in it: vault-gate would log that login out
/// and point the CLI at `server` anyway, and the CLI could reach the other server first.
///
/// For a server by its URL, the replacement holds only what `bw config server <url>` writes
/// (region `Self-hosted` with that base URL): started without one, the CLI asks Bitwarden's
/// cloud (`https://api.bitwarden.com/config`) before it does anything, `bw config server`
/// included. For the vendor's cloud (an empty `server_url`) a state file is kept when it names
/// no environment or only the cloud's region, and otherwise removed: a CLI with no state file
/// works against the cloud.
pub fn seed_appdata(dir: &Path, server: &Server) -> Result<()> {
    let path = dir.join(DATA_FILE);
    let names_it = |v: &Value| {
        let region = v.get("region").and_then(Value::as_str);
        match server {
            Server::Cloud => region == Some(CLOUD_REGION),
            Server::Url(_) => {
                region == Some(SELF_HOSTED)
                    && str_at(v, &["urls", "base"]).is_some_and(|b| server.is(b))
            }
        }
    };
    let doc = fsio::read_capped(&path, DATA_MAX)?;
    let present = doc.is_some();
    let kept = doc
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|doc| {
            let global_named = match server {
                // Without a global environment the CLI uses its default, the cloud.
                Server::Cloud => true,
                Server::Url(_) => doc.get(GLOBAL_ENVIRONMENT).is_some_and(names_it),
            };
            global_named
                && doc.as_object().is_some_and(|o| {
                    o.iter()
                        .filter(|(k, _)| k.ends_with(ENVIRONMENT_SUFFIX))
                        .all(|(_, v)| names_it(v))
                })
        });
    if kept {
        return Ok(());
    }
    match server.url() {
        None if !present => Ok(()),
        None => std::fs::remove_file(&path).map_err(|e| Error::io(path.display(), e)),
        Some(url) => {
            fsio::ensure_dir(dir, 0o700)?;
            let seed = serde_json::json!({
                GLOBAL_ENVIRONMENT: {"region": SELF_HOSTED, "urls": {"base": url}}
            });
            fsio::write_atomic(&path, seed.to_string().as_bytes(), 0o600)
        }
    }
}

/// Check that `account` logs in with `password` at the server of `cli`, in its own data
/// directory (setup's login check, in a throwaway [`crate::Scratch`]), then log out. The
/// password reaches `bw` in its environment only.
pub fn login_check(cli: &VaultCli, account: &str, password: &str) -> Result<()> {
    cli.prepare()?;
    let r = cli.run(
        &["login", account, "--passwordenv", PASSWORD_ENV, "--raw"],
        &[(PASSWORD_ENV, password)],
        &[password],
    );
    let _ = cli.run(&["logout"], &[], &[]);
    r.map(drop).map_err(|e| {
        Error::Refused(format!(
            "bw could not log in as {account} at {}: {}",
            cli.server().describe(),
            e.to_string()
                .split_once(" failed: ")
                .map_or(e.to_string(), |(_, why)| why.to_string())
        ))
    })
}

impl BwBackend {
    pub fn new(cfg: &Config) -> Result<Self> {
        Self::with_cli(cfg, VaultCli::configured(cfg, Kind::Bw)?)
    }

    /// The backend of `cfg`, run as `cli` says (its data in a scratch directory, for one).
    pub fn with_cli(cfg: &Config, cli: VaultCli) -> Result<Self> {
        let s = &cfg.secrets;
        Ok(Self {
            cli,
            account: s.account.clone(),
            unlock: Unlock::parse(&s.unlock)?,
            session_ttl: Duration::from_secs(gate_core::parse_duration(&s.session_ttl)?),
            sync_age: Duration::from_secs(gate_core::parse_duration(&s.sync_age)?),
            session: Mutex::new(Session::default()),
        })
    }

    /// Run one CLI call and return its stdout. `session` goes in `BW_SESSION`, `password` in
    /// `PASSWORD_ENV`; neither is ever an argument. Errors carry the CLI's stderr with both masked.
    fn call(
        &self,
        args: &[&str],
        session: Option<&str>,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut env = Vec::new();
        if let Some(s) = session {
            env.push(("BW_SESSION", s));
        }
        if let Some(p) = password {
            env.push((PASSWORD_ENV, p));
        }
        let hide: Vec<&str> = env.iter().map(|(_, v)| *v).collect();
        self.cli.run(args, &env, &hide)
    }

    fn json(&self, args: &[&str], session: Option<&str>) -> Result<Value> {
        let out = self.call(args, session, None)?;
        serde_json::from_slice(&out).map_err(|e| {
            Error::Backend(format!(
                "bw {} printed something that is not JSON: {e}",
                args.first().copied().unwrap_or("")
            ))
        })
    }

    fn status(&self) -> Result<Status> {
        let v = self.json(&["status"], None)?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Ok(Status {
            server_url: s("serverUrl"),
            user_email: s("userEmail"),
            status: s("status"),
        })
    }

    /// A live session key: the kept one while it is younger than `session_ttl`, otherwise a new
    /// one from logging in (as needed) and unlocking. Syncs when the last sync is older than
    /// `sync_age`.
    fn ensure(&self, s: &mut Session) -> Result<Zeroizing<String>> {
        let fresh = matches!(s.unlocked_at, Some(t) if t.elapsed() < self.session_ttl);
        if !fresh || s.key.is_none() {
            *s = Session::default();
            let key = self.open_session()?;
            s.key = Some(key);
            s.unlocked_at = Some(Instant::now());
        }
        let key = s
            .key
            .clone()
            .ok_or_else(|| Error::Backend("no bw session".into()))?;
        let stale = !matches!(s.synced_at, Some(t) if t.elapsed() < self.sync_age);
        if stale {
            self.call(&["sync"], Some(&key), None)?;
            s.synced_at = Some(Instant::now());
        }
        Ok(key)
    }

    fn open_session(&self) -> Result<Zeroizing<String>> {
        if self.account.is_empty() {
            return Err(Error::Invalid(
                "secrets.account is empty: set it to the email of vault-gate's own vault account"
                    .into(),
            ));
        }
        // The first call of every session: the CLI's first request goes to the configured
        // server, and a login for another server is gone.
        self.cli.prepare()?;
        let st = self.status()?;
        let server = self.cli.server();
        let mut logged_in = st.status != "unauthenticated" && !st.status.is_empty();
        let other_account = !st.user_email.eq_ignore_ascii_case(&self.account);
        // The cloud is named by its region, which the seed checked; a URL is compared here.
        let other_server = server.url().is_some() && !server.is(&st.server_url);
        if logged_in && (other_account || other_server) {
            self.call(&["logout"], None, None)?;
            logged_in = false;
        }
        if !logged_in {
            if let Some(url) = server.url()
                && !server.is(&st.server_url)
            {
                self.call(&["config", "server", url], None, None)?;
            }
            let pw = self.unlock.read()?;
            self.call(
                &["login", &self.account, "--passwordenv", PASSWORD_ENV],
                None,
                Some(&pw),
            )
            .map_err(|e| {
                Error::Backend(format!(
                    "{e} (the vault-gate account must log in with its master password alone: \
                     no two-step login, and new-device verification done once by hand)"
                ))
            })?;
        }
        let pw = self.unlock.read()?;
        let out = self.call(
            &["unlock", "--passwordenv", PASSWORD_ENV, "--raw"],
            None,
            Some(&pw),
        )?;
        let key = Zeroizing::new(String::from_utf8_lossy(&out).trim().to_string());
        if key.is_empty() {
            return Err(Error::Backend("bw unlock printed no session key".into()));
        }
        Ok(key)
    }

    /// Run `f` with a live session, holding the CLI lock. A call that fails because the session
    /// was locked or logged out underneath is retried once with a new session.
    fn with_session<T>(&self, f: impl Fn(&str) -> Result<T>) -> Result<T> {
        let mut s = self
            .session
            .lock()
            .map_err(|_| Error::Backend("the bw session lock is poisoned".into()))?;
        let key = self.ensure(&mut s)?;
        match f(&key) {
            Err(Error::Backend(m))
                if m.contains("locked")
                    || m.contains("not logged in")
                    || m.contains("Not logged in") =>
            {
                *s = Session::default();
                let key = self.ensure(&mut s)?;
                f(&key)
            }
            other => other,
        }
    }

    fn items(&self, key: &str, search: Option<&str>) -> Result<Vec<Value>> {
        let v = match search {
            Some(name) => self.json(&["list", "items", "--search", name], Some(key))?,
            None => self.json(&["list", "items"], Some(key))?,
        };
        match v {
            Value::Array(a) => Ok(a),
            _ => Err(Error::Backend("bw list items did not print a list".into())),
        }
    }

    /// The one item named exactly `name`.
    fn item(&self, key: &str, name: &str) -> Result<Value> {
        let mut matches: Vec<Value> = self
            .items(key, Some(name))?
            .into_iter()
            .filter(|i| i.get("name").and_then(Value::as_str) == Some(name))
            .collect();
        match matches.len() {
            0 => Err(Error::NotFound(format!(
                "no item named {name:?} is visible to the vault-gate account"
            ))),
            1 => Ok(matches.remove(0)),
            n => Err(Error::Conflict(format!(
                "{n} items are named {name:?}; rename all but one or share only one with the vault-gate account"
            ))),
        }
    }

    /// Rewind the kept session's clocks, for tests of the TTL and the sync age.
    #[cfg(test)]
    fn backdate(&self, unlocked: Duration, synced: Duration) {
        let mut s = self.session.lock().unwrap();
        s.unlocked_at = s.unlocked_at.and_then(|t| t.checked_sub(unlocked));
        s.synced_at = s.synced_at.and_then(|t| t.checked_sub(synced));
    }
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

/// The fields an item has, by the names `SecretRef.field` uses.
fn field_names(item: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for (name, path) in [
        ("password", &["login", "password"][..]),
        ("username", &["login", "username"][..]),
        ("notes", &["notes"][..]),
        ("totp", &["login", "totp"][..]),
    ] {
        if str_at(item, path).is_some_and(|v| !v.is_empty()) {
            out.push(name.to_string());
        }
    }
    if first_uri(item).is_some() {
        out.push("uri".into());
    }
    if let Some(fields) = item.get("fields").and_then(Value::as_array) {
        for f in fields {
            if let Some(n) = f.get("name").and_then(Value::as_str) {
                out.push(n.to_string());
            }
        }
    }
    out
}

fn first_uri(item: &Value) -> Option<&str> {
    item.get("login")?
        .get("uris")?
        .as_array()?
        .first()?
        .get("uri")?
        .as_str()
}

impl SecretBackend for BwBackend {
    fn name(&self) -> &'static str {
        "bw"
    }

    fn get(&self, r: &SecretRef) -> Result<String> {
        self.with_session(|key| {
            let item = self.item(key, &r.item)?;
            let missing =
                || Error::NotFound(format!("item {:?} has no field {:?}", r.item, r.field));
            let v = match r.field.as_str() {
                "password" => str_at(&item, &["login", "password"]).map(str::to_string),
                "username" => str_at(&item, &["login", "username"]).map(str::to_string),
                "notes" => str_at(&item, &["notes"]).map(str::to_string),
                "uri" => first_uri(&item).map(str::to_string),
                "totp" => {
                    if str_at(&item, &["login", "totp"]).is_none() {
                        return Err(missing());
                    }
                    let id = str_at(&item, &["id"])
                        .ok_or_else(|| Error::Backend("bw item without an id".into()))?;
                    let out = self.call(&["get", "totp", id], Some(key), None)?;
                    Some(String::from_utf8_lossy(&out).trim().to_string())
                }
                other => item
                    .get("fields")
                    .and_then(Value::as_array)
                    .and_then(|fs| {
                        fs.iter()
                            .find(|f| f.get("name").and_then(Value::as_str) == Some(other))
                    })
                    .and_then(|f| f.get("value"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            v.filter(|v| !v.is_empty()).ok_or_else(missing)
        })
    }

    fn list(&self) -> Result<Vec<ItemInfo>> {
        self.with_session(|key| {
            let mut out: Vec<ItemInfo> = self
                .items(key, None)?
                .iter()
                .filter_map(|i| {
                    Some(ItemInfo {
                        name: i.get("name")?.as_str()?.to_string(),
                        fields: field_names(i),
                    })
                })
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        })
    }

    fn check(&self) -> Result<String> {
        let n = self.list()?.len();
        Ok(format!(
            "bw: {} as {}: logged in, unlocked, synced, {n} items",
            self.cli.server().describe(),
            self.account
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const PASSWORD: &str = "master-pw-Xq81";

    const FAKE: &str = r#"#!/bin/bash
dir="$(dirname "$0")"
printf '%s\n' "$*" >> "$dir/argv.log"
printf '%s|%s|%s|%s\n' "$1" "${BW_SESSION:-}" "${VAULT_GATE_BW_PASSWORD:-}" "${BITWARDENCLI_APPDATA_DIR:-}" >> "$dir/env.log"
printf '%s|%s\n' "$1" "$(tr -d '\n' < "$BITWARDENCLI_APPDATA_DIR/data.json" 2>/dev/null)" >> "$dir/data.log"
# As bw does, the server and the login live in the state file: the server its environments
# name, the login an access token beside them.
data="$BITWARDENCLI_APPDATA_DIR/data.json"
base=$(sed -n 's/.*"base":"\([^"]*\)".*/\1/p' "$data" 2>/dev/null)
env_of() { printf '{"region":"Self-hosted","urls":{"base":"%s"}}' "$1"; }
case "$1" in
  status)
    url=null; [ -n "$base" ] && url="\"$base\""
    if grep -q accessToken "$data" 2>/dev/null; then
      echo "{\"serverUrl\":$url,\"userEmail\":\"gate@example.com\",\"status\":\"locked\"}"
    else
      echo "{\"serverUrl\":$url,\"userEmail\":null,\"status\":\"unauthenticated\"}"
    fi ;;
  config) printf '{"global_environment_environment":%s}' "$(env_of "$3")" > "$data"; echo "Saved setting config." ;;
  login)
    [ "$VAULT_GATE_BW_PASSWORD" = "$(cat "$dir/expected")" ] || { echo "Invalid master password." >&2; exit 1; }
    if [ -n "$base" ]; then
      printf '{"global_environment_environment":%s,"user_u1_environment_environment":%s,"user_u1_token_accessToken":"t"}' "$(env_of "$base")" "$(env_of "$base")" > "$data"
    else
      printf '{"user_u1_token_accessToken":"t"}' > "$data"
    fi
    echo "You are logged in!" ;;
  unlock)
    [ "$VAULT_GATE_BW_PASSWORD" = "$(cat "$dir/expected")" ] || { echo "Invalid master password." >&2; exit 1; }
    n=$(( $(cat "$dir/unlocks" 2>/dev/null || echo 0) + 1 )); echo $n > "$dir/unlocks"
    printf 'session-key-%s' "$n" ;;
  sync) [ -n "${BW_SESSION:-}" ] || { echo "Vault is locked." >&2; exit 1; }; echo "Syncing complete." ;;
  list) [ -n "${BW_SESSION:-}" ] || { echo "Vault is locked." >&2; exit 1; }; cat "$dir/items.json" ;;
  get) [ "$2" = totp ] && echo "492039" ;;
  logout)
    if [ -n "$base" ]; then printf '{"global_environment_environment":%s}' "$(env_of "$base")" > "$data"; else rm -f "$data"; fi ;;
  *) echo "unknown command" >&2; exit 1 ;;
esac
"#;

    const ITEMS: &str = r#"[
 {"id":"i1","name":"github","notes":"two lines",
  "login":{"username":"alice","password":"gh-pass-123","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://github.com"},{"uri":"https://example.com"}]},
  "fields":[{"name":"api_key","value":"k-998877","type":1}]},
 {"id":"i2","name":"github-old","login":{"username":"bob","password":"old"}},
 {"id":"i3","name":"dup","login":{"password":"one"}},
 {"id":"i4","name":"dup","login":{"password":"two"}}
]"#;

    struct Fake {
        dir: tempfile::TempDir,
        backend: BwBackend,
    }

    impl Fake {
        fn log(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
        }
        fn count(&self, cmd: &str) -> usize {
            self.log("argv.log")
                .lines()
                .filter(|l| l.split(' ').next() == Some(cmd))
                .count()
        }
    }

    fn fake(sync_age: &str) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bw");
        std::fs::write(&bin, FAKE).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("items.json"), ITEMS).unwrap();
        std::fs::write(dir.path().join("expected"), PASSWORD).unwrap();
        let unlock = dir.path().join("unlock");
        std::fs::write(&unlock, format!("{PASSWORD}\n")).unwrap();
        std::fs::set_permissions(&unlock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = dir.path().join("state");
        cfg.secrets.cli = bin.display().to_string();
        cfg.secrets.server_url = "https://vault.example.com".into();
        cfg.secrets.account = "gate@example.com".into();
        cfg.secrets.unlock = format!("file:{}", unlock.display());
        cfg.secrets.sync_age = sync_age.into();
        let backend = BwBackend::new(&cfg).unwrap();
        Fake { dir, backend }
    }

    fn r(item: &str, field: &str) -> SecretRef {
        SecretRef {
            item: item.into(),
            field: field.into(),
        }
    }

    /// The server a state file's environment names, `None` for none.
    fn seeded(doc: &Value) -> Option<(&str, &str)> {
        let e = doc.get(GLOBAL_ENVIRONMENT)?;
        Some((e.get("region")?.as_str()?, str_at(e, &["urls", "base"])?))
    }

    /// The CLI's first call in a new data directory already finds the configured server in
    /// its state file, so it never asks Bitwarden's cloud; so does every later call.
    #[test]
    fn the_cli_starts_with_the_configured_server_in_its_state() {
        let f = fake("1h");
        f.backend.get(&r("github", "password")).unwrap();
        let log = f.log("data.log");
        assert!(log.lines().count() >= 3, "{log}");
        for line in log.lines() {
            let (cmd, data) = line.split_once('|').unwrap();
            let doc: Value = serde_json::from_str(data).unwrap_or(Value::Null);
            assert_eq!(
                seeded(&doc),
                Some((SELF_HOSTED, "https://vault.example.com")),
                "{cmd}: {data}"
            );
        }
        // Already told: no `bw config server`, which itself starts by asking for settings.
        assert_eq!(f.count("config"), 0);
    }

    #[test]
    fn a_state_file_is_seeded_unless_it_already_names_the_server() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("bw");
        let file = dir.join(DATA_FILE);
        let url = "https://vault.example.com";
        let server = Server::parse(url);
        let read = || serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap();
        // A new directory.
        seed_appdata(&dir, &server).unwrap();
        assert_eq!(seeded(&read()), Some((SELF_HOSTED, url)));
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // A logged-in state for this server (a trailing slash is the same server) is kept.
        let ours = serde_json::json!({
            "stateVersion": 87,
            GLOBAL_ENVIRONMENT: {"region": SELF_HOSTED, "urls": {"base": "https://vault.example.com/"}},
            "user_u1_environment_environment": {"region": SELF_HOSTED, "urls": {"base": url}},
            "user_u1_token_accessToken": "kept",
        })
        .to_string();
        std::fs::write(&file, &ours).unwrap();
        seed_appdata(&dir, &server).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), ours);
        // Any environment naming another server, or none, or no file the CLI could read:
        // only the seed is left, and the other login with it is gone.
        for other in [
            serde_json::json!({GLOBAL_ENVIRONMENT: {"region": "US", "urls": {"base": null}},
                               "user_u1_token_accessToken": "other"}),
            serde_json::json!({GLOBAL_ENVIRONMENT: {"region": SELF_HOSTED, "urls": {"base": url}},
                               "user_u1_environment_environment": {"region": "EU", "urls": {}},
                               "user_u1_token_accessToken": "other"}),
            serde_json::json!({GLOBAL_ENVIRONMENT: {"region": SELF_HOSTED,
                                                     "urls": {"base": "https://old.example.com"}}}),
            serde_json::json!({"stateVersion": 87, "global_applicationId_appId": "x"}),
            serde_json::json!("not a state"),
        ] {
            std::fs::write(&file, other.to_string()).unwrap();
            seed_appdata(&dir, &server).unwrap();
            let doc = read();
            assert_eq!(seeded(&doc), Some((SELF_HOSTED, url)), "{other}");
            assert_eq!(doc.as_object().unwrap().len(), 1, "{other}");
        }
    }

    /// For the vendor's cloud (an empty `server_url`) a state file naming only the cloud, or no
    /// server at all, is kept with its login; one naming any other server (a self-hosted one
    /// the installation used before, the EU cloud) goes, with that server's login.
    #[test]
    fn for_the_cloud_a_state_file_naming_another_server_goes() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("bw");
        let file = dir.join(DATA_FILE);
        // A new directory: nothing to tell the CLI.
        seed_appdata(&dir, &Server::Cloud).unwrap();
        assert!(!file.exists());
        std::fs::create_dir_all(&dir).unwrap();
        for kept in [
            serde_json::json!({"stateVersion": 87, "user_u1_token_accessToken": "cloud"}),
            serde_json::json!({GLOBAL_ENVIRONMENT: {"region": "US", "urls": {}},
                               "user_u1_environment_environment": {"region": "US", "urls": {}},
                               "user_u1_token_accessToken": "cloud"}),
        ] {
            std::fs::write(&file, kept.to_string()).unwrap();
            seed_appdata(&dir, &Server::Cloud).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), kept.to_string());
        }
        for other in [
            serde_json::json!({GLOBAL_ENVIRONMENT: {"region": SELF_HOSTED,
                                                     "urls": {"base": "https://vault.example.com"}},
                               "user_u1_environment_environment": {"region": SELF_HOSTED,
                                                     "urls": {"base": "https://vault.example.com"}},
                               "user_u1_token_accessToken": "self-hosted"}),
            serde_json::json!({"user_u1_environment_environment": {"region": SELF_HOSTED,
                                                     "urls": {"base": "https://vault.example.com"}}}),
            serde_json::json!({GLOBAL_ENVIRONMENT: {"region": "EU", "urls": {}}}),
            serde_json::json!("not a state"),
        ] {
            std::fs::write(&file, other.to_string()).unwrap();
            seed_appdata(&dir, &Server::Cloud).unwrap();
            assert!(!file.exists(), "{other}");
        }
    }

    /// An installation that moves from a self-hosted server to the vendor's cloud: no call of
    /// the next session finds the old server, or its login, in the CLI's state, and the
    /// account logs in again.
    #[test]
    fn moving_to_the_cloud_leaves_nothing_of_the_old_server() {
        let f = fake("1h");
        f.backend.get(&r("github", "password")).unwrap();
        assert_eq!(f.count("login"), 1);
        // The same data directory, now for the vendor's cloud.
        let mut cfg = Config::default();
        cfg.paths.state_dir = f.dir.path().join("state");
        cfg.secrets.cli = f.dir.path().join("bw").display().to_string();
        cfg.secrets.account = "gate@example.com".into();
        cfg.secrets.unlock = format!("file:{}", f.dir.path().join("unlock").display());
        cfg.secrets.server_url = String::new();
        std::fs::write(f.dir.path().join("data.log"), "").unwrap();
        let cloud = BwBackend::new(&cfg).unwrap();
        cloud.get(&r("github", "password")).unwrap();
        let log = f.log("data.log");
        assert!(log.lines().count() >= 3, "{log}");
        for line in log.lines() {
            assert!(!line.contains("vault.example.com"), "{line}");
        }
        assert_eq!(f.count("login"), 2);
    }

    #[test]
    fn logs_in_unlocks_and_reads_every_field() {
        let f = fake("1h");
        let b = &f.backend;
        assert_eq!(b.get(&r("github", "password")).unwrap(), "gh-pass-123");
        assert_eq!(b.get(&r("github", "username")).unwrap(), "alice");
        assert_eq!(b.get(&r("github", "notes")).unwrap(), "two lines");
        assert_eq!(b.get(&r("github", "uri")).unwrap(), "https://github.com");
        assert_eq!(b.get(&r("github", "totp")).unwrap(), "492039");
        assert_eq!(b.get(&r("github", "api_key")).unwrap(), "k-998877");
        assert!(matches!(
            b.get(&r("github", "nope")),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            b.get(&r("github-old", "totp")),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            b.get(&r("gitlab", "password")),
            Err(Error::NotFound(_))
        ));
        let argv = f.log("argv.log");
        assert!(argv.contains("login gate@example.com --passwordenv VAULT_GATE_BW_PASSWORD"));
        assert!(argv.contains("unlock --passwordenv VAULT_GATE_BW_PASSWORD --raw"));
        assert!(argv.contains("list items --search github"));
        assert!(argv.contains("get totp i1"));
        // The isolated app-data directory, for every call.
        let appdata = f.dir.path().join("state/bw").display().to_string();
        assert!(f.log("env.log").lines().all(|l| l.ends_with(&appdata)));
    }

    #[test]
    fn the_password_never_appears_in_argv_and_only_reaches_login_and_unlock() {
        let f = fake("1h");
        f.backend.get(&r("github", "password")).unwrap();
        f.backend.list().unwrap();
        assert!(!f.log("argv.log").contains(PASSWORD));
        for line in f.log("env.log").lines() {
            let cmd = line.split('|').next().unwrap();
            let has = line.contains(PASSWORD);
            assert_eq!(has, cmd == "login" || cmd == "unlock", "{cmd}");
        }
        // The session key goes in the environment, never argv.
        assert!(!f.log("argv.log").contains("session-key"));
        assert!(f.log("env.log").contains("list|session-key-1|"));
    }

    #[test]
    fn the_session_is_reused_until_its_ttl() {
        let f = fake("1h");
        f.backend.get(&r("github", "password")).unwrap();
        f.backend.get(&r("github", "username")).unwrap();
        f.backend.list().unwrap();
        assert_eq!(f.count("unlock"), 1);
        assert_eq!(f.count("login"), 1);
        f.backend
            .backdate(Duration::from_secs(3 * 3600), Duration::ZERO);
        f.backend.get(&r("github", "password")).unwrap();
        assert_eq!(f.count("unlock"), 2);
        // Still logged in: no second login.
        assert_eq!(f.count("login"), 1);
    }

    #[test]
    fn syncs_when_older_than_sync_age() {
        let f = fake("1h");
        f.backend.get(&r("github", "password")).unwrap();
        f.backend.get(&r("github", "password")).unwrap();
        assert_eq!(f.count("sync"), 1);
        f.backend
            .backdate(Duration::ZERO, Duration::from_secs(2 * 3600));
        f.backend.get(&r("github", "password")).unwrap();
        assert_eq!(f.count("sync"), 2);
        assert_eq!(f.count("unlock"), 1);
    }

    #[test]
    fn an_ambiguous_name_is_refused_with_the_count() {
        let f = fake("1h");
        let e = f.backend.get(&r("dup", "password")).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)));
        assert!(e.to_string().contains("2 items are named \"dup\""), "{e}");
    }

    #[test]
    fn a_wrong_password_fails_without_echoing_it() {
        let f = fake("1h");
        std::fs::write(f.dir.path().join("expected"), "something-else").unwrap();
        let e = f
            .backend
            .get(&r("github", "password"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("Invalid master password"), "{e}");
        assert!(!e.contains(PASSWORD));
    }

    #[test]
    fn list_and_check_show_names_and_fields_only() {
        let f = fake("1h");
        let list = f.backend.list().unwrap();
        assert_eq!(list.len(), 4);
        let gh = list.iter().find(|i| i.name == "github").unwrap();
        assert_eq!(
            gh.fields,
            vec!["password", "username", "notes", "totp", "uri", "api_key"]
        );
        let c = f.backend.check().unwrap();
        assert!(c.ends_with("4 items"), "{c}");
        assert!(!c.contains("gh-pass"));
    }

    #[test]
    fn a_session_locked_underneath_is_reopened() {
        let f = fake("1h");
        f.backend.get(&r("github", "password")).unwrap();
        // Something else locked the vault: the kept key no longer works.
        f.backend.session.lock().unwrap().key = Some(Zeroizing::new(String::new()));
        assert_eq!(
            f.backend.get(&r("github", "password")).unwrap(),
            "gh-pass-123"
        );
        assert_eq!(f.count("unlock"), 2);
    }
}
