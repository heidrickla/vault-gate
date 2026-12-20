//! Where the unlock secret (the master password for `bw`, the access token for `bws`) comes
//! from: `file:<path>`, `systemd-creds:<name>`, `env:<VAR>` or `prompt`.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use gate_core::posture::Level;
use gate_core::{Error, Result, fsio};
use zeroize::Zeroizing;

/// Largest unlock secret file read.
const MAX_UNLOCK_BYTES: u64 = 64 * 1024;

static PROMPTED: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Hand over the unlock secret typed at start (`secrets.unlock = "prompt"`). The CLI reads it
/// from the terminal before the server starts; it is kept only in memory.
pub fn set_prompted_secret(secret: String) {
    let secret = Zeroizing::new(secret);
    match PROMPTED.lock() {
        Ok(mut g) => *g = Some(secret),
        Err(poisoned) => *poisoned.into_inner() = Some(secret),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unlock {
    File(PathBuf),
    SystemdCreds(String),
    Env(String),
    Prompt,
}

impl Unlock {
    pub fn parse(s: &str) -> Result<Self> {
        let bad = || {
            Error::Invalid(format!(
                "secrets.unlock must be file:<path>, systemd-creds:<name>, env:<VAR> or prompt, not {s:?}"
            ))
        };
        if s == "prompt" {
            return Ok(Unlock::Prompt);
        }
        if let Some(p) = s.strip_prefix("file:") {
            if p.is_empty() || !p.starts_with('/') {
                return Err(Error::Invalid(format!(
                    "secrets.unlock file:<path> needs an absolute path, not {p:?}"
                )));
            }
            return Ok(Unlock::File(p.into()));
        }
        if let Some(n) = s.strip_prefix("systemd-creds:") {
            if n.is_empty() || n.contains('/') || n == "." || n == ".." {
                return Err(Error::Invalid(format!("bad systemd credential name {n:?}")));
            }
            return Ok(Unlock::SystemdCreds(n.into()));
        }
        if let Some(v) = s.strip_prefix("env:") {
            if v.is_empty()
                || v.starts_with(|c: char| c.is_ascii_digit())
                || !v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            {
                return Err(Error::Invalid(format!(
                    "bad environment variable name {v:?}"
                )));
            }
            return Ok(Unlock::Env(v.into()));
        }
        Err(bad())
    }

    /// The posture level this source gives the `secrets` piece on its own: a file or an
    /// environment variable keeps the secret on the host in plain text (basic); a systemd
    /// credential is encrypted to the host and a prompted secret lives only in memory (strict).
    pub fn level(&self) -> Level {
        match self {
            Unlock::File(_) | Unlock::Env(_) => Level::Basic,
            Unlock::SystemdCreds(_) | Unlock::Prompt => Level::Strict,
        }
    }

    /// Read the secret. One trailing newline is dropped.
    pub fn read(&self) -> Result<Zeroizing<String>> {
        let raw = match self {
            Unlock::File(p) => read_private_file(p, MAX_UNLOCK_BYTES)?,
            Unlock::SystemdCreds(name) => {
                let dir = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or_else(|| {
                    Error::Invalid(format!(
                        "secrets.unlock is systemd-creds:{name} but CREDENTIALS_DIRECTORY is not set; \
                         run vault-gate as a systemd service with LoadCredentialEncrypted={name}:<file>"
                    ))
                })?;
                let p = Path::new(&dir).join(name);
                let b = fsio::read_capped(&p, MAX_UNLOCK_BYTES)?.ok_or_else(|| {
                    Error::NotFound(format!(
                        "systemd credential {name} ({}); check LoadCredentialEncrypted= in the unit",
                        p.display()
                    ))
                })?;
                Zeroizing::new(b)
            }
            Unlock::Env(var) => {
                let v = std::env::var(var).map_err(|_| {
                    Error::NotFound(format!(
                        "secrets.unlock is env:{var} but {var} is not set in vault-gate's environment"
                    ))
                })?;
                Zeroizing::new(v.into_bytes())
            }
            Unlock::Prompt => {
                let g = PROMPTED
                    .lock()
                    .map_err(|_| Error::Backend("prompt lock".into()))?;
                let v = g.as_ref().ok_or_else(|| {
                    Error::NotFound(
                        "secrets.unlock is prompt and no unlock secret was typed at start".into(),
                    )
                })?;
                Zeroizing::new(v.as_bytes().to_vec())
            }
        };
        let mut text = Zeroizing::new(
            String::from_utf8(raw.to_vec())
                .map_err(|_| Error::Invalid("the unlock secret is not UTF-8".into()))?,
        );
        if text.ends_with('\n') {
            text.pop();
            if text.ends_with('\r') {
                text.pop();
            }
        }
        if text.is_empty() {
            return Err(Error::Invalid("the unlock secret is empty".into()));
        }
        Ok(text)
    }
}

/// Read a file that holds secrets, refusing one that its group or others may read or write.
pub fn read_private_file(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>> {
    check_private(path)?;
    let b =
        fsio::read_capped(path, max)?.ok_or_else(|| Error::NotFound(path.display().to_string()))?;
    Ok(Zeroizing::new(b))
}

/// Refuse a secrets file whose mode gives its group or others any access.
pub fn check_private(path: &Path) -> Result<()> {
    let m = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::NotFound(path.display().to_string()));
        }
        Err(e) => return Err(Error::io(path.display(), e)),
    };
    let mode = m.mode() & 0o7777;
    if mode & 0o077 != 0 && !in_credentials_dir(path, mode) {
        return Err(Error::Refused(format!(
            "{} has mode {mode:04o} and holds secrets; set mode 0600 (chmod 600 {}) so only its owner can read it",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// systemd hands a unit its credentials in `/run/credentials/<unit>/`, a root-owned directory
/// (mode 0500 or 0550) that only the unit can enter, as files of mode 0400 or 0440 (measured on
/// systemd 258: directory 0550 root:root, file 0440 root:root, the unit's user let in by an
/// ACL). Group read there reaches nobody else, so a credential file is private when it and its
/// root-owned directory give others nothing and nobody but the owner may write.
fn in_credentials_dir(path: &Path, mode: u32) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    if dir.parent() != Some(Path::new("/run/credentials")) || mode & 0o037 != 0 {
        return false;
    }
    std::fs::metadata(dir).is_ok_and(|d| d.uid() == 0 && d.mode() & 0o027 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn parses_every_source() {
        assert_eq!(
            Unlock::parse("file:/etc/vault-gate/unlock").unwrap(),
            Unlock::File("/etc/vault-gate/unlock".into())
        );
        assert_eq!(
            Unlock::parse("systemd-creds:bw-unlock").unwrap(),
            Unlock::SystemdCreds("bw-unlock".into())
        );
        assert_eq!(
            Unlock::parse("env:BW_PASSWORD").unwrap(),
            Unlock::Env("BW_PASSWORD".into())
        );
        assert_eq!(Unlock::parse("prompt").unwrap(), Unlock::Prompt);
        for bad in [
            "file:relative",
            "file:",
            "systemd-creds:a/b",
            "env:1X",
            "env:A-B",
            "plain",
        ] {
            assert!(Unlock::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Unlock::parse("prompt").unwrap().level(), Level::Strict);
        assert_eq!(Unlock::parse("file:/x").unwrap().level(), Level::Basic);
    }

    #[test]
    fn file_source_refuses_loose_modes_and_drops_the_newline() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("unlock");
        std::fs::write(&p, "s3cret-pass\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let u = Unlock::File(p.clone());
        let e = u.read().unwrap_err().to_string();
        assert!(e.contains("0640") && e.contains("chmod 600"), "{e}");
        assert!(!e.contains("s3cret"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(u.read().unwrap().as_str(), "s3cret-pass");
        assert!(Unlock::File(d.path().join("missing")).read().is_err());
    }

    #[test]
    fn systemd_credentials_need_the_directory() {
        // The test process is not a systemd service, so the directory is unset.
        if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() {
            let e = Unlock::SystemdCreds("x".into()).read().unwrap_err();
            assert!(e.to_string().contains("LoadCredentialEncrypted"));
        }
    }

    #[test]
    fn prompt_uses_the_secret_given_at_start() {
        set_prompted_secret("typed-at-start".into());
        assert_eq!(Unlock::Prompt.read().unwrap().as_str(), "typed-at-start");
    }
}
