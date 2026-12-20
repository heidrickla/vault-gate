//! One-time enrollment links, `<state_dir>/enroll.json`. The CLI (or the setup page, for the
//! first approver) creates a link for one approver and one method; whoever opens it before it
//! expires enrolls that method for that approver, once. Only the SHA-256 of each link's token
//! is stored.
//!
//! A link is spent and its credential installed in one transaction under the file's lock
//! ([`EnrollHooks::redeem`]), so a live link installs at most one credential, and a link that
//! expires, is revoked or is used by another tab first installs nothing. The link is live again
//! only when the install is known not to have happened.
//!
//! A link carries the identity of the approver it was made for ([`Method::invite`]), and the
//! approver store installs only for that identity: removing the approver ends the link, also
//! once someone else is added under the name. A first-approver link installs only while no
//! credential was ever installed; the store decides both under its own lock.
//!
//! [`Method::invite`]: gate_core::plugin::Method::invite

use std::path::Path;
use std::sync::Arc;

use gate_core::fsio::{Commit, Failed};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result, ids};
use serde::{Deserialize, Serialize};

use crate::jsonfile::{JsonFile, ct_eq, token_hash};

/// How long a link lasts unless the caller says otherwise.
pub const DEFAULT_TTL_SECS: u64 = 3600;
/// The longest a link may last.
pub const MAX_TTL_SECS: u64 = 7 * 86_400;

/// What a live link grants: one credential of one method for one approver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub approver: String,
    /// The approver's identity when the link was made: the credential goes only to it.
    pub approver_id: String,
    pub method: MethodKind,
    /// A first-approver link from the setup page: it may install a credential only while no
    /// approver holds one.
    pub bootstrap: bool,
}

impl From<Link> for Grant {
    fn from(l: Link) -> Self {
        Self {
            approver: l.approver,
            approver_id: l.approver_id,
            method: l.method,
            bootstrap: l.bootstrap,
        }
    }
}

/// What the server asks about an enrollment link. `Links` is the implementation over
/// `enroll.json`; the binary may wrap it.
pub trait EnrollHooks: Send + Sync {
    /// What a live link grants, without spending it.
    fn start(&self, token: &str) -> Option<Grant>;
    /// Spend a live link and install its credential as one step: `install` runs while the link
    /// is held, so no other redemption, revocation or expiry can come between. The link is spent
    /// when `install` commits or may have committed, and live again only when it certainly did
    /// not. A link not live once its lock is taken installs nothing.
    fn redeem(&self, token: &str, install: &mut dyn FnMut(&Grant) -> Commit) -> Result<Grant>;
    /// Create a first-approver link for the approver whose identity is `approver_id` (the setup
    /// page offers it while no credential was ever enrolled). Returns the token.
    fn create(
        &self,
        approver: &str,
        approver_id: &str,
        method: MethodKind,
        ttl_secs: u64,
    ) -> Result<String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub token_sha256: String,
    pub approver: String,
    /// The approver's identity when the link was made ([`Grant::approver_id`]).
    pub approver_id: String,
    pub method: MethodKind,
    pub created: u64,
    pub expires: u64,
    /// Made by the setup page for the first approver (see [`Grant::bootstrap`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bootstrap: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Doc {
    #[serde(default)]
    links: Vec<Link>,
}

pub struct Links {
    file: JsonFile,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// Tokens are 256 random bits, hex.
fn is_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

impl Links {
    pub fn open(path: &Path) -> Self {
        Self {
            file: JsonFile::new(path, 0o600),
            clock: Arc::new(gate_core::now),
        }
    }

    /// Create a link for `approver`, whose identity is `approver_id` (from
    /// [`Method::invite`]), to enroll `method`, valid for `ttl_secs` (capped at seven days).
    /// Returns the token; the URL is `<public_url>/enroll/<token>`.
    ///
    /// [`Method::invite`]: gate_core::plugin::Method::invite
    pub fn create(
        &self,
        approver: &str,
        approver_id: &str,
        method: MethodKind,
        ttl_secs: u64,
    ) -> Result<String> {
        self.make(approver, approver_id, method, ttl_secs, false)
    }

    fn make(
        &self,
        approver: &str,
        approver_id: &str,
        method: MethodKind,
        ttl_secs: u64,
        bootstrap: bool,
    ) -> Result<String> {
        if !ids::is_name(approver) {
            return Err(Error::Invalid(format!("bad approver name {approver:?}")));
        }
        if approver_id.is_empty() {
            return Err(Error::Invalid(format!(
                "a link for {approver} needs the approver's identity"
            )));
        }
        if method == MethodKind::Click {
            return Err(Error::Invalid(
                "click needs no enrollment; add the approver instead".into(),
            ));
        }
        let token = ids::random_hex(32);
        let now = (self.clock)();
        let link = Link {
            token_sha256: token_hash(&token),
            approver: approver.into(),
            approver_id: approver_id.into(),
            method,
            created: now,
            expires: now + ttl_secs.clamp(60, MAX_TTL_SECS),
            bootstrap,
        };
        self.file.modify(|d: &mut Doc| {
            d.links.retain(|l| l.expires > now);
            d.links.push(link);
            Ok(())
        })?;
        Ok(token)
    }

    /// Live links, without their tokens.
    pub fn list(&self) -> Result<Vec<Link>> {
        let now = (self.clock)();
        Ok(self
            .file
            .read::<Doc>()?
            .links
            .into_iter()
            .filter(|l| l.expires > now)
            .collect())
    }

    /// Remove every live link for an approver; returns how many.
    pub fn revoke(&self, approver: &str) -> Result<usize> {
        self.file.modify(|d: &mut Doc| {
            let before = d.links.len();
            d.links.retain(|l| l.approver != approver);
            Ok(before - d.links.len())
        })
    }

    fn find(&self, token: &str, now: u64) -> Option<Link> {
        if !is_token(token) {
            return None;
        }
        // The page can only say the link does not work; the log says why when it is the store.
        let doc = match self.file.read::<Doc>() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("vault-gate: enrollment links: {e}");
                return None;
            }
        };
        live(&doc, &token_hash(token), now)
    }
}

/// The live link with this token hash. Every stored hash is compared in constant time.
fn live(doc: &Doc, hash: &str, now: u64) -> Option<Link> {
    let mut found = None;
    for l in &doc.links {
        if ct_eq(&l.token_sha256, hash) && l.expires > now && found.is_none() {
            found = Some(l.clone());
        }
    }
    found
}

impl EnrollHooks for Links {
    fn start(&self, token: &str) -> Option<Grant> {
        self.find(token, (self.clock)()).map(Grant::from)
    }

    fn redeem(&self, token: &str, install: &mut dyn FnMut(&Grant) -> Commit) -> Result<Grant> {
        let gone = || Error::NotFound("the enrollment link has expired or was used".into());
        if !is_token(token) {
            return Err(gone());
        }
        let h = token_hash(token);
        let held = self.file.hold()?;
        // The time is read once the lock is held: a wait for it can outlast the link.
        let now = (self.clock)();
        let doc: Doc = held.read()?;
        let link = live(&doc, &h, now).ok_or_else(gone)?;
        // Spent on disk before anything is installed, so a crash or a failed write after this
        // can lose the link but never leave it live beside an installed credential.
        let spent = Doc {
            links: doc
                .links
                .iter()
                .filter(|l| !ct_eq(&l.token_sha256, &h) && l.expires > now)
                .cloned()
                .collect(),
        };
        held.write(&spent)?;
        let grant = Grant::from(link);
        match install(&grant) {
            Ok(()) => Ok(grant),
            Err(Failed::Uncommitted(e)) => {
                // Nothing was installed: the link is live again, so a wrong answer can be retried.
                if let Err(w) = held.write(&doc) {
                    eprintln!("vault-gate: enrollment links: the link stays spent: {w}");
                }
                Err(e)
            }
            // The credential may be in: a live link beside it could install a second one.
            Err(Failed::Indeterminate(e)) => Err(e),
        }
    }

    fn create(
        &self,
        approver: &str,
        approver_id: &str,
        method: MethodKind,
        ttl_secs: u64,
    ) -> Result<String> {
        self.make(approver, approver_id, method, ttl_secs, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_are_one_time_and_hashed() {
        let d = tempfile::tempdir().unwrap();
        let l = Links::open(&d.path().join("enroll.json"));
        let t = l.create("alice", "id-a", MethodKind::Passkey, 600).unwrap();
        assert!(is_token(&t));
        let text = std::fs::read_to_string(d.path().join("enroll.json")).unwrap();
        assert!(!text.contains(&t));
        assert_eq!(
            l.start(&t),
            Some(Grant {
                approver: "alice".into(),
                approver_id: "id-a".into(),
                method: MethodKind::Passkey,
                bootstrap: false,
            })
        );
        // Looking does not spend it; nor does a redemption whose install fails.
        assert!(l.start(&t).is_some());
        let refused = l.redeem(&t, &mut |_| Err(Error::Refused("wrong code".into()).into()));
        assert!(refused.is_err());
        assert!(l.start(&t).is_some());
        let mut installed = Vec::new();
        let g = l
            .redeem(&t, &mut |g| {
                installed.push(g.approver.clone());
                Ok(())
            })
            .unwrap();
        assert_eq!((g.method, g.bootstrap), (MethodKind::Passkey, false));
        assert_eq!(installed, vec!["alice"]);
        assert!(l.start(&t).is_none());
        // A spent link installs nothing.
        assert!(l.redeem(&t, &mut |_| panic!("installed twice")).is_err());
        // The setup page's links are first-approver links.
        let b = EnrollHooks::create(&l, "bob", "id-b", MethodKind::Totp, 600).unwrap();
        assert!(l.redeem(&b, &mut |_| Ok(())).unwrap().bootstrap);
        assert!(l.start("nope").is_none());
        assert!(l.create("../x", "id-x", MethodKind::Totp, 600).is_err());
        assert!(l.create("alice", "id-a", MethodKind::Click, 600).is_err());
    }

    #[test]
    fn expired_links_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let l = Links::open(&d.path().join("enroll.json"));
        let t = l.create("bob", "id-b", MethodKind::Totp, 600).unwrap();
        // Age the link past its expiry.
        l.file
            .modify(|doc: &mut Doc| {
                for link in &mut doc.links {
                    link.expires = gate_core::now() - 1;
                }
                Ok(())
            })
            .unwrap();
        assert!(l.start(&t).is_none());
        assert!(l.redeem(&t, &mut |_| panic!("expired")).is_err());
        assert!(l.list().unwrap().is_empty());
        let t2 = l.create("bob", "id-b", MethodKind::Totp, 600).unwrap();
        assert_eq!(l.revoke("bob").unwrap(), 1);
        assert!(l.start(&t2).is_none());
    }

    /// An install that may have committed (the store was replaced, its directory not synced)
    /// leaves the link spent; only one that certainly did not commit makes it live again.
    #[test]
    fn only_an_install_that_certainly_failed_reopens_the_link() {
        let d = tempfile::tempdir().unwrap();
        let l = Links::open(&d.path().join("enroll.json"));
        let t = l.create("alice", "id-a", MethodKind::Totp, 600).unwrap();
        let unsure = l.redeem(&t, &mut |_| {
            Err(Failed::Indeterminate(Error::Io(
                "approvers.json: the directory sync failed".into(),
            )))
        });
        assert!(unsure.is_err());
        assert!(
            l.start(&t).is_none(),
            "live beside a credential that may be in"
        );
        assert!(l.redeem(&t, &mut |_| panic!("installed twice")).is_err());
    }

    /// A redemption that waits for the link's lock until the link has expired installs nothing:
    /// the time it judges the link by is read once it holds the lock.
    #[test]
    fn a_link_that_expires_while_its_redemption_waits_installs_nothing() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let d = tempfile::tempdir().unwrap();
        let mut l = Links::open(&d.path().join("enroll.json"));
        let time = Arc::new(AtomicU64::new(1_800_000_000));
        let (tx, read) = std::sync::mpsc::channel();
        let now = time.clone();
        // Each reading is taken, then reported, so the test sees every time a redemption read.
        l.clock = Arc::new(move || {
            let t = now.load(Ordering::SeqCst);
            let _ = tx.send(());
            t
        });
        let t = l.create("alice", "id-a", MethodKind::Totp, 600).unwrap();
        read.recv().unwrap();
        let l = Arc::new(l);
        let held = l.file.hold().unwrap();
        let waiting = {
            let (l, t) = (l.clone(), t.clone());
            std::thread::spawn(move || l.redeem(&t, &mut |_| Ok(())).is_ok())
        };
        // A redemption that reads the time before it waits does so now; one that reads it under
        // the lock does not, and this gives it as long to try.
        let _ = read.recv_timeout(std::time::Duration::from_millis(500));
        time.fetch_add(601, Ordering::SeqCst);
        drop(held);
        assert!(!waiting.join().unwrap(), "the link expired while it waited");
    }
}
