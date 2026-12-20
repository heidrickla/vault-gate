//! What an approval proves, and the ledger of spent nonces.
//!
//! challenge = SHA-256(domain 0 request_id 0 digest 0 nonce 0 expiry). The domain differs for
//! approve and reject, so neither proof can stand in for the other; the digest names the
//! request's exact content; the nonce is spent once; the expiry bounds the proof's life.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result, fsio};

/// How long a challenge may be answered.
pub const TTL_SECS: u64 = 300;
/// Clock tolerance.
pub const SKEW_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Approve,
    Reject,
}

impl Action {
    pub fn domain(self) -> &'static [u8] {
        match self {
            Action::Approve => b"vault-gate/approve/v1",
            Action::Reject => b"vault-gate/reject/v1",
        }
    }
}

/// Everything an approval or rejection covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub action: Action,
    pub request_id: String,
    /// The request's digest, hex.
    pub digest: String,
    pub nonce: String,
    pub expiry: u64,
}

impl Claim {
    pub fn new(action: Action, request_id: &str, digest: &str, now: u64) -> Self {
        Self {
            action,
            request_id: request_id.into(),
            digest: digest.into(),
            nonce: crate::ids::nonce(),
            expiry: now + TTL_SECS,
        }
    }

    /// The 32 bytes a passkey or SSH signature signs, and that TOTP and password proofs are
    /// bound to on the server.
    pub fn challenge(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.action.domain());
        for part in [
            self.request_id.as_bytes(),
            self.digest.as_bytes(),
            self.nonce.as_bytes(),
            self.expiry.to_string().as_bytes(),
        ] {
            h.update([0]);
            h.update(part);
        }
        h.finalize().into()
    }

    /// The text an approver signs with `ssh-keygen -Y sign -n vault-gate`: one line naming the
    /// action, the request and the challenge.
    pub fn signing_text(&self) -> String {
        format!(
            "vault-gate {} {} {}\n",
            match self.action {
                Action::Approve => "approve",
                Action::Reject => "reject",
            },
            self.request_id,
            hex::encode(self.challenge())
        )
    }

    pub fn check_time(&self, now: u64) -> Result<()> {
        if now > self.expiry + SKEW_SECS {
            return Err(Error::Refused(
                "the approval challenge has expired; reload the page".into(),
            ));
        }
        if self.expiry > now + TTL_SECS + SKEW_SECS {
            return Err(Error::Refused(
                "the approval challenge is from the future".into(),
            ));
        }
        Ok(())
    }
}

/// Spent nonces, one per line. A nonce is spent before the approval takes effect, so a crash
/// between the two loses an approval rather than allowing a replay.
pub struct Ledger {
    path: PathBuf,
}

/// Lines kept; older nonces belong to challenges long expired.
const LEDGER_KEEP: usize = 4096;

impl Ledger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record `nonce` as spent; refuse one already spent.
    pub fn spend(&self, nonce: &str) -> Result<()> {
        if nonce.len() != 32 || !nonce.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::Invalid("malformed nonce".into()));
        }
        let existing = fsio::read_capped(&self.path, 1 << 20)?.unwrap_or_default();
        let text = String::from_utf8_lossy(&existing);
        if text.lines().any(|l| l == nonce) {
            return Err(Error::Refused("this approval was already used".into()));
        }
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() >= LEDGER_KEEP {
            let mut kept = lines[lines.len() - LEDGER_KEEP / 2..].join("\n");
            kept.push('\n');
            kept.push_str(nonce);
            kept.push('\n');
            return fsio::write_atomic(&self.path, kept.as_bytes(), 0o600);
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| Error::io(self.path.display(), e))?;
        f.write_all(format!("{nonce}\n").as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| Error::io(self.path.display(), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_and_reject_differ() {
        let a = Claim::new(Action::Approve, "0123456789abcdef", "ab", 100);
        let mut r = a.clone();
        r.action = Action::Reject;
        assert_ne!(a.challenge(), r.challenge());
        let mut other = a.clone();
        other.digest = "cd".into();
        assert_ne!(a.challenge(), other.challenge());
        assert!(
            a.signing_text()
                .starts_with("vault-gate approve 0123456789abcdef ")
        );
    }

    #[test]
    fn time_window() {
        let c = Claim::new(Action::Approve, "0123456789abcdef", "ab", 1000);
        assert!(c.check_time(1000).is_ok());
        assert!(c.check_time(1000 + TTL_SECS + SKEW_SECS).is_ok());
        assert!(c.check_time(1000 + TTL_SECS + SKEW_SECS + 1).is_err());
        assert!(c.check_time(1000 - SKEW_SECS - 1).is_err());
    }

    #[test]
    fn nonces_spend_once() {
        let d = tempfile::tempdir().unwrap();
        let l = Ledger::new(d.path().join("used"));
        let n = crate::ids::nonce();
        l.spend(&n).unwrap();
        assert!(l.spend(&n).is_err());
        assert!(l.spend("short").is_err());
        l.spend(&crate::ids::nonce()).unwrap();
    }
}
