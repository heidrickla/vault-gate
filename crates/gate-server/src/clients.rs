//! The client registry, `<state_dir>/clients.json`: each automated caller's name, tier and
//! transport. A token client's token is shown once when it is added; only its SHA-256 is kept.
//!
//! A name can be used again once its client is removed, so the name is not the client: each
//! registration has an id of its own, fixed when it is added, and its credential is bound to
//! that registration (a token by its hash, an SSH key's forced command by the id, a client
//! certificate by its SHA-256). Requests belong to the registration that filed them. Removing a
//! client ends its registration; adding the name again makes a new one that inherits nothing.
//!
//! Tiers are free names that the catalogue's `tiers` lists refer to. `read`, `agent` and `admin`
//! are the ones the default catalogue and the docs use.

use std::path::Path;

use gate_core::fsio::Failed;
use gate_core::{Error, Result, ids};
use serde::{Deserialize, Serialize};

use crate::jsonfile::{JsonFile, ct_eq, token_hash};

/// The name of the client that localhost callers become when `clients.localhost_open` is on.
pub const LOCAL: &str = "local";
/// The tier the `local` client has.
pub const LOCAL_TIER: &str = "agent";
/// The tiers the docs describe; any other name works too.
pub const DEFAULT_TIERS: [&str; 3] = ["read", "agent", "admin"];
/// Prefix of issued tokens, so a leaked one is recognisable in logs and scanners.
pub const TOKEN_PREFIX: &str = "vgt_";

/// How a client authenticates, as `add` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// A bearer token for the HTTP API.
    Token,
    /// An SSH key that may only run `vault-gate ssh-entry --client <name> --id <id>` (the line
    /// comes from `ForcedCommand`).
    Ssh { public_key: String },
    /// A client certificate from vault-gate's client CA (the CLI issues it first): the SHA-256
    /// of its DER, hex. Only that certificate authenticates the registration.
    Mtls { cert_sha256: String },
}

/// How a client authenticates, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Token,
    Ssh,
    Mtls,
    /// The built-in localhost client; never stored.
    Local,
}

impl TransportKind {
    pub fn name(self) -> &'static str {
        match self {
            TransportKind::Token => "token",
            TransportKind::Ssh => "ssh",
            TransportKind::Mtls => "mtls",
            TransportKind::Local => "local",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub name: String,
    /// The registration: random, fixed when the client is added, never reused. Requests carry
    /// it, so a client removed and added again under the same name is another client.
    pub id: String,
    pub tier: String,
    pub transport: TransportKind,
    pub created: u64,
    /// For token clients: SHA-256 of the token, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_sha256: Option<String>,
    /// For SSH clients: the public key as it appears in authorized_keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// For certificate clients: SHA-256 of the one certificate issued to this registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
}

impl Client {
    /// The built-in client that localhost callers become.
    pub fn local() -> Self {
        Self {
            name: LOCAL.into(),
            id: LOCAL.into(),
            tier: LOCAL_TIER.into(),
            transport: TransportKind::Local,
            created: 0,
            token_sha256: None,
            public_key: None,
            cert_sha256: None,
        }
    }
}

/// The SHA-256 of a client certificate's DER, hex: what a certificate client's registration
/// holds.
pub fn cert_sha256(der: &[u8]) -> String {
    gate_core::fsio::sha256_hex(der)
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Takes back what [`Registry::add_with`]'s `publish` published, when the registration it
/// belongs to was not written.
pub type Unpublish = Box<dyn FnOnce()>;

/// What `add` hands back, once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub client: Client,
    /// For token clients: the token. It is not stored and cannot be shown again.
    pub token: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Doc {
    #[serde(default)]
    clients: Vec<Client>,
}

pub struct Registry {
    file: JsonFile,
}

/// SSH public key types an SSH client may use.
const SSH_KEY_TYPES: [&str; 7] = [
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
];

/// Check an OpenSSH public key line and return it normalised to `type base64 [comment]`.
pub fn parse_public_key(line: &str) -> Result<String> {
    let bad = |why: &str| Error::Invalid(format!("not an SSH public key: {why}"));
    if line.contains(['\n', '\r', '"', '\\', '\0']) {
        return Err(bad("it has a newline, quote, backslash or NUL"));
    }
    let mut parts = line.split_whitespace();
    let kind = parts.next().ok_or_else(|| bad("it is empty"))?;
    if !SSH_KEY_TYPES.contains(&kind) {
        return Err(bad(&format!(
            "type {kind:?} is not one of {}",
            SSH_KEY_TYPES.join(", ")
        )));
    }
    let blob = parts.next().ok_or_else(|| bad("the key data is missing"))?;
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(blob)
        .map_err(|_| bad("the key data is not base64"))?;
    // The blob starts with the length-prefixed key type.
    let named = raw
        .get(4..)
        .zip(raw.get(..4))
        .and_then(|(rest, len)| {
            let n = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
            rest.get(..n)
        })
        .ok_or_else(|| bad("the key data is truncated"))?;
    if named != kind.as_bytes() {
        return Err(bad("the key data names a different type"));
    }
    let comment: Vec<&str> = parts.collect();
    let comment = comment.join(" ");
    if !comment
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b" @._-+:".contains(&c))
    {
        return Err(bad(
            "the comment has characters other than letters, digits and @._-+:",
        ));
    }
    Ok(if comment.is_empty() {
        format!("{kind} {blob}")
    } else {
        format!("{kind} {blob} {comment}")
    })
}

/// The forced command an SSH client's `authorized_keys` line runs: this instance's binary and
/// configuration file, each by absolute path. sshd hands the command to the account's shell, and
/// the option itself is a double-quoted string, so each path is single-quoted for the shell and
/// every double quote is escaped for sshd. A path that cannot be carried that way (relative, not
/// UTF-8, or with a control character) is refused, never replaced by a bare program name that
/// sshd's PATH may resolve to another binary or that loads another instance's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForcedCommand {
    program: String,
    config: String,
}

impl ForcedCommand {
    pub fn new(program: &Path, config: &Path) -> Result<Self> {
        Ok(Self {
            program: shell_word(program, "the vault-gate binary")?,
            config: shell_word(config, "the configuration file")?,
        })
    }

    /// The `authorized_keys` line for the registration `id` of client `name` with `public_key`
    /// (as `parse_public_key` returns it).
    pub fn line(&self, name: &str, id: &str, public_key: &str) -> String {
        let command = format!(
            "{} --config {} ssh-entry --client {name} --id {id}",
            self.program, self.config
        );
        format!(
            "restrict,command=\"{}\" {public_key}",
            command.replace('"', "\\\"")
        )
    }
}

/// `path` as one single-quoted shell word.
fn shell_word(path: &Path, what: &str) -> Result<String> {
    let s = path
        .to_str()
        .filter(|s| s.starts_with('/') && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            Error::Invalid(format!(
                "{what} {} cannot go in a forced command: it must be an absolute UTF-8 path without control characters",
                path.display()
            ))
        })?;
    Ok(format!("'{}'", s.replace('\'', "'\\''")))
}

impl Registry {
    pub fn open(path: &Path) -> Result<Self> {
        let r = Self {
            file: JsonFile::new(path, 0o640),
        };
        // Refuse an unreadable file now rather than at the first request.
        r.file.read::<Doc>()?;
        Ok(r)
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// Register a client. Its name must be new, a valid name and not `local`.
    pub fn add(&self, name: &str, tier: &str, transport: Transport) -> Result<Issued> {
        self.add_with(name, tier, transport, || Ok(Box::new(|| ())))
    }

    /// Register a client together with what it is handed outside the registry (a certificate
    /// client's bundle), as one transaction under the registry's lock. `publish` runs once the
    /// name is known to be free, so a refused name publishes nothing, and before the
    /// registration is written, so the registry never names a client whose bundle is missing.
    /// It returns how to take back what it published, which runs only when the registration
    /// certainly was not written; when the write may have been kept, what was published stays.
    pub fn add_with(
        &self,
        name: &str,
        tier: &str,
        transport: Transport,
        publish: impl FnOnce() -> Result<Unpublish>,
    ) -> Result<Issued> {
        if !ids::is_name(name) {
            return Err(Error::Invalid(format!(
                "bad client name {name:?}: use 1 to 64 of A-Z a-z 0-9 . _ -"
            )));
        }
        if name == LOCAL {
            return Err(Error::Invalid(format!(
                "{LOCAL} is the built-in localhost client; choose another name"
            )));
        }
        if !ids::is_name(tier) {
            return Err(Error::Invalid(format!("bad tier name {tier:?}")));
        }
        let mut client = Client {
            name: name.into(),
            id: ids::random_hex(8),
            tier: tier.into(),
            transport: TransportKind::Token,
            created: gate_core::now(),
            token_sha256: None,
            public_key: None,
            cert_sha256: None,
        };
        let mut issued_token = None;
        match transport {
            Transport::Token => {
                let token = format!("{TOKEN_PREFIX}{}", ids::random_hex(32));
                client.token_sha256 = Some(token_hash(&token));
                issued_token = Some(token);
            }
            Transport::Ssh { public_key } => {
                let key = parse_public_key(&public_key)?;
                client.transport = TransportKind::Ssh;
                client.public_key = Some(key);
            }
            Transport::Mtls { cert_sha256 } => {
                let fp = cert_sha256.to_ascii_lowercase();
                if !is_sha256_hex(&fp) {
                    return Err(Error::Invalid(
                        "a certificate client needs its certificate's SHA-256 (64 hex digits)"
                            .into(),
                    ));
                }
                client.transport = TransportKind::Mtls;
                client.cert_sha256 = Some(fp);
            }
        }
        let held = self.file.hold()?;
        let mut doc: Doc = held.read()?;
        if doc.clients.iter().any(|c| c.name == client.name) {
            return Err(Error::Conflict(format!("client {} exists", client.name)));
        }
        let unpublish = publish()?;
        doc.clients.push(client.clone());
        match held.commit(&doc) {
            Ok(()) => {}
            Err(Failed::Uncommitted(e)) => {
                unpublish();
                return Err(e);
            }
            Err(Failed::Indeterminate(e)) => {
                return Err(Error::Io(format!(
                    "{e}; client {name} may be registered, and what it was given is kept"
                )));
            }
        }
        Ok(Issued {
            client,
            token: issued_token,
        })
    }

    /// Remove a client; its registration ends, and its token, key line and certificate stop
    /// working at once, also for a client added later under the same name.
    pub fn remove(&self, name: &str) -> Result<()> {
        self.file.modify(|d: &mut Doc| {
            let before = d.clients.len();
            d.clients.retain(|c| c.name != name);
            if d.clients.len() == before {
                return Err(Error::NotFound(format!("client {name}")));
            }
            Ok(())
        })
    }

    pub fn list(&self) -> Result<Vec<Client>> {
        let mut v = self.file.read::<Doc>()?.clients;
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(v)
    }

    pub fn get(&self, name: &str) -> Result<Option<Client>> {
        Ok(self
            .file
            .read::<Doc>()?
            .clients
            .into_iter()
            .find(|c| c.name == name))
    }

    /// The token client this bearer token belongs to. Every stored hash is compared in constant
    /// time, so the time taken does not say which one matched.
    pub fn authenticate_token(&self, token: &str) -> Option<Client> {
        if !token.starts_with(TOKEN_PREFIX) || token.len() > 256 {
            return None;
        }
        let h = token_hash(token);
        let doc = self.file.read::<Doc>().ok()?;
        let mut found = None;
        for c in doc.clients {
            let hit = c.transport == TransportKind::Token
                && c.token_sha256.as_deref().is_some_and(|s| ct_eq(s, &h));
            if hit && found.is_none() {
                found = Some(c);
            }
        }
        found
    }

    /// The registry as `posture::Facts::clients` wants it: (name, transport).
    pub fn facts(&self) -> Result<Vec<(String, String)>> {
        Ok(self
            .list()?
            .into_iter()
            .map(|c| (c.name, c.transport.name().to_string()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // An ed25519 public key generated for these tests only.
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITQawYjXGpnbZAquc1W0FLMbNSKlavMuNoXGSA1ht6v alice@example.com";

    #[test]
    fn token_clients() {
        let d = tempfile::tempdir().unwrap();
        let r = Registry::open(&d.path().join("clients.json")).unwrap();
        let issued = r.add("ci", "agent", Transport::Token).unwrap();
        let token = issued.token.clone().unwrap();
        assert!(token.starts_with(TOKEN_PREFIX));
        // Only the hash is stored.
        let text = std::fs::read_to_string(r.path()).unwrap();
        assert!(!text.contains(&token));
        assert_eq!(r.authenticate_token(&token).unwrap().name, "ci");
        assert!(r.authenticate_token("vgt_00").is_none());
        assert!(r.authenticate_token(&token[..token.len() - 1]).is_none());
        assert!(r.add("ci", "agent", Transport::Token).is_err());
        assert!(r.add("local", "agent", Transport::Token).is_err());
        assert!(r.add("../x", "agent", Transport::Token).is_err());
        assert!(r.add("x", "a b", Transport::Token).is_err());
        r.remove("ci").unwrap();
        assert!(r.authenticate_token(&token).is_none());
        assert!(r.remove("ci").is_err());
        // The name again is a new registration.
        let again = r.add("ci", "agent", Transport::Token).unwrap();
        assert_ne!(again.client.id, issued.client.id);
        assert!(r.authenticate_token(&token).is_none());
    }

    #[test]
    fn ssh_and_mtls_clients() {
        let d = tempfile::tempdir().unwrap();
        let r = Registry::open(&d.path().join("clients.json")).unwrap();
        let issued = r
            .add(
                "builder",
                "admin",
                Transport::Ssh {
                    public_key: KEY.into(),
                },
            )
            .unwrap();
        assert_eq!(issued.client.id.len(), 16);
        assert!(issued.token.is_none());
        let fp = cert_sha256(b"a certificate");
        let m = r
            .add(
                "laptop",
                "read",
                Transport::Mtls {
                    cert_sha256: fp.to_ascii_uppercase(),
                },
            )
            .unwrap();
        assert!(m.token.is_none());
        let laptop = r.get("laptop").unwrap().unwrap();
        assert_eq!(laptop.transport, TransportKind::Mtls);
        assert_eq!(laptop.cert_sha256.as_deref(), Some(fp.as_str()));
        assert!(
            r.add(
                "desk",
                "read",
                Transport::Mtls {
                    cert_sha256: "nope".into()
                }
            )
            .is_err()
        );
        assert_eq!(
            r.facts().unwrap(),
            vec![
                ("builder".to_string(), "ssh".to_string()),
                ("laptop".to_string(), "mtls".to_string())
            ]
        );
    }

    /// What a registration publishes goes with it: a name taken publishes nothing, and a
    /// registration that is not written takes back what it published.
    #[test]
    fn a_registration_and_what_it_publishes_are_one_transaction() {
        use std::cell::Cell;
        let d = tempfile::tempdir().unwrap();
        let r = Registry::open(&d.path().join("clients.json")).unwrap();
        let fp = cert_sha256(b"a certificate");
        let mtls = || Transport::Mtls {
            cert_sha256: fp.clone(),
        };
        let (published, unpublished) = (Cell::new(0), std::rc::Rc::new(Cell::new(0)));
        let publish = || {
            published.set(published.get() + 1);
            let u = unpublished.clone();
            Ok(Box::new(move || u.set(u.get() + 1)) as Unpublish)
        };
        r.add_with("laptop", "read", mtls(), publish).unwrap();
        assert_eq!((published.get(), unpublished.get()), (1, 0));
        assert!(matches!(
            r.add_with("laptop", "read", mtls(), publish),
            Err(Error::Conflict(_))
        ));
        assert_eq!(published.get(), 1, "published for a name that is taken");
        // A registry the new client no longer fits in refuses the write before replacing it.
        let doc = |n: usize| {
            serde_json::to_vec(&serde_json::json!({"clients": [{
                "name": "pad", "id": "0", "tier": "p".repeat(n), "transport": "token", "created": 0
            }]}))
            .unwrap()
        };
        let room = crate::jsonfile::MAX_BYTES as usize - doc(0).len();
        std::fs::write(r.path(), doc(room - 10)).unwrap();
        assert!(r.add_with("desk", "read", mtls(), publish).is_err());
        assert_eq!((published.get(), unpublished.get()), (2, 1));
        assert!(r.get("desk").unwrap().is_none());
        // A refused publication registers nothing.
        let e = r.add_with("desk", "read", mtls(), || {
            Err(Error::Conflict("desk.key exists".into()))
        });
        assert!(matches!(e, Err(Error::Conflict(_))));
        assert!(r.get("desk").unwrap().is_none());
    }

    #[test]
    fn public_keys_are_checked() {
        assert!(parse_public_key(KEY).is_ok());
        let no_comment = KEY.rsplit_once(' ').unwrap().0;
        assert_eq!(parse_public_key(no_comment).unwrap(), no_comment);
        // A key whose data names another type, an option smuggled in, a newline, junk.
        let lie = KEY.replacen("ssh-ed25519", "ssh-rsa", 1);
        assert!(parse_public_key(&lie).is_err());
        assert!(parse_public_key(&format!("{KEY}\ncommand=\"sh\" {KEY}")).is_err());
        assert!(parse_public_key(&format!("{no_comment} x\"y")).is_err());
        assert!(parse_public_key("from=\"*\" ssh-ed25519 AAAA").is_err());
        assert!(parse_public_key("ssh-ed25519 !!!").is_err());
        assert!(parse_public_key("ssh-ed25519 AAAA").is_err());
        assert!(parse_public_key("").is_err());
    }

    #[test]
    fn the_forced_command_names_this_instance_by_quoted_absolute_paths() {
        let f = |exe: &str, config: &str| ForcedCommand::new(Path::new(exe), Path::new(config));
        let line = f("/usr/local/bin/vault-gate", "/etc/vault-gate/config.toml")
            .unwrap()
            .line("ci", "0123", KEY);
        assert_eq!(
            line,
            format!(
                "restrict,command=\"'/usr/local/bin/vault-gate' --config '/etc/vault-gate/config.toml' ssh-entry --client ci --id 0123\" {KEY}"
            )
        );
        // A space, a single and a double quote are carried, not dropped for a bare name.
        let odd = f("/opt/my gate/it's \"vg\"", "/srv/gate two/config.toml")
            .unwrap()
            .line("ci", "0123", KEY);
        assert_eq!(
            odd,
            format!(
                "restrict,command=\"'/opt/my gate/it'\\''s \\\"vg\\\"' --config '/srv/gate two/config.toml' ssh-entry --client ci --id 0123\" {KEY}"
            )
        );
        // Relative paths and control characters are refused.
        for (exe, config) in [
            ("vault-gate", "/etc/vault-gate/config.toml"),
            ("/usr/bin/vault-gate", "config.toml"),
            ("/usr/bin/vault\ngate", "/etc/vault-gate/config.toml"),
        ] {
            assert!(f(exe, config).is_err(), "{exe:?} {config:?}");
        }
    }

    /// What sshd and then `sh -c` make of the line's command, word by word.
    #[test]
    fn the_shell_reads_back_the_exact_paths() {
        let exe = "/opt/my gate/it's \"vg\" $HOME `x` \\";
        let config = "/srv/gate two/config.toml";
        let line = ForcedCommand::new(Path::new(exe), Path::new(config))
            .unwrap()
            .line("ci", "0123", KEY);
        // sshd: the option runs to the next unescaped double quote, and \" stands for ".
        let body = line.strip_prefix("restrict,command=\"").unwrap();
        let mut command = String::new();
        let mut chars = body.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&'"') => command.push(chars.next().unwrap()),
                '"' => break,
                c => command.push(c),
            }
        }
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '%s\\n' {command}"))
            .output()
            .unwrap();
        let words: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            words,
            [
                exe,
                "--config",
                config,
                "ssh-entry",
                "--client",
                "ci",
                "--id",
                "0123"
            ]
        );
    }
}
