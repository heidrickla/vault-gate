//! The approver store: `<state_dir>/approvers.json`, every approver with the credentials of each
//! method they enrolled, the TOTP steps they spent and their failure counts.
//!
//! Every change goes through [`Approvers::modify`]: an exclusive `flock` on `approvers.lock`, the
//! file read after the lock is taken, and an atomic write at mode 0640. The service and the root
//! helper both write through it, so neither writes back a stale copy and both see one failure
//! count and one record of spent TOTP steps.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gate_core::fsio::Commit;
use gate_core::plugin::Admit;
use gate_core::policy::MethodKind;
use gate_core::{Error, Result, fsio, ids};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::Passkey;

/// Largest store read back.
pub const STORE_MAX_BYTES: u64 = 4 << 20;
/// File mode of the store: owner read-write, group read.
pub const STORE_MODE: u32 = 0o640;
const STORE_VERSION: u32 = 1;

/// Failures of one shared-secret method (password, TOTP) that lock it.
pub const LOCKOUT_FAILURES: usize = 5;
/// The window the failures are counted in, and how long the lock lasts.
pub const LOCKOUT_SECS: u64 = 15 * 60;

/// One enrolled credential as `list` shows it: never the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialInfo {
    pub method: MethodKind,
    pub label: String,
    pub created: u64,
    pub last_used: Option<u64>,
}

/// One approver as `list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverInfo {
    pub name: String,
    pub credentials: Vec<CredentialInfo>,
}

/// The method-specific secret of one credential.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "kebab-case")]
pub(crate) enum Secret {
    /// An Argon2id PHC string.
    Password { phc: String },
    /// The shared secret, base32 without padding.
    Totp { secret: String },
    /// The WebAuthn credential, with the last signature counter it presented.
    Passkey {
        credential_id: String,
        passkey: Box<Passkey>,
        counter: u32,
    },
    /// An OpenSSH public key line.
    SshSign { public_key: String },
}

impl Secret {
    pub(crate) fn kind(&self) -> MethodKind {
        match self {
            Secret::Password { .. } => MethodKind::Password,
            Secret::Totp { .. } => MethodKind::Totp,
            Secret::Passkey { .. } => MethodKind::Passkey,
            Secret::SshSign { .. } => MethodKind::SshSign,
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the value: a Debug print can reach a log.
        write!(f, "Secret({})", self.kind().name())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Credential {
    pub label: String,
    pub created: u64,
    #[serde(default)]
    pub last_used: Option<u64>,
    #[serde(flatten)]
    pub secret: Secret,
}

/// Recent failures of one method for one approver.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Lockout {
    /// Times of failures inside the window.
    pub failures: Vec<u64>,
    /// Refuse every attempt until this time.
    pub until: u64,
}

impl Lockout {
    /// Refuse while locked.
    pub(crate) fn check(&self, method: MethodKind, now: u64) -> Result<()> {
        if now < self.until {
            return Err(Error::Refused(format!(
                "too many failed {} attempts; try again in {} minute(s)",
                method.name(),
                (self.until - now).div_ceil(60)
            )));
        }
        Ok(())
    }

    /// Count a failure; lock once `LOCKOUT_FAILURES` fall inside the window.
    pub(crate) fn fail(&mut self, now: u64) {
        self.failures
            .retain(|t| now.saturating_sub(*t) < LOCKOUT_SECS && *t <= now);
        self.failures.push(now);
        if self.failures.len() >= LOCKOUT_FAILURES {
            self.until = now + LOCKOUT_SECS;
            self.failures.clear();
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApproverRecord {
    pub created: u64,
    /// The WebAuthn user handle, a UUID.
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub credentials: Vec<Credential>,
    /// Failure counts of password and TOTP.
    #[serde(default)]
    pub lockouts: BTreeMap<MethodKind, Lockout>,
    /// The last TOTP step accepted; a code for this step or an earlier one is refused.
    #[serde(default)]
    pub totp_last_step: u64,
}

impl ApproverRecord {
    pub(crate) fn new(now: u64) -> Self {
        Self {
            created: now,
            user_id: webauthn_rs::prelude::Uuid::new_v4().to_string(),
            ..Self::default()
        }
    }

    pub(crate) fn of_kind(&self, kind: MethodKind) -> impl Iterator<Item = &Credential> {
        self.credentials
            .iter()
            .filter(move |c| c.secret.kind() == kind)
    }

    pub(crate) fn lockout(&mut self, kind: MethodKind) -> &mut Lockout {
        self.lockouts.entry(kind).or_default()
    }

    /// Add a credential, refusing a label already used for this method. An empty label becomes
    /// `<method>-<n>`.
    pub(crate) fn push(&mut self, label: &str, now: u64, secret: Secret) -> Result<String> {
        let kind = secret.kind();
        let label = if label.is_empty() {
            let mut n = self.of_kind(kind).count() + 1;
            loop {
                let candidate = format!("{}-{n}", kind.name());
                if !self.of_kind(kind).any(|c| c.label == candidate) {
                    break candidate;
                }
                n += 1;
            }
        } else {
            check_label(label)?;
            if self.of_kind(kind).any(|c| c.label == label) {
                return Err(Error::Conflict(format!(
                    "a {} credential labelled {label:?} is already enrolled",
                    kind.name()
                )));
            }
            label.to_string()
        };
        self.credentials.push(Credential {
            label: label.clone(),
            created: now,
            last_used: None,
            secret,
        });
        Ok(label)
    }
}

/// Labels are shown on pages and in the CLI: 1 to 64 characters, no control characters.
pub(crate) fn check_label(label: &str) -> Result<()> {
    if label.is_empty() || label.chars().count() > 64 || label.chars().any(char::is_control) {
        return Err(Error::Invalid(
            "a label is 1 to 64 characters without control characters".into(),
        ));
    }
    Ok(())
}

pub(crate) fn check_name(name: &str) -> Result<()> {
    if !ids::is_name(name) {
        return Err(Error::Invalid(format!(
            "approver name {name:?}: use 1 to 64 of letters, digits, '.', '_' and '-', not starting with '.' or '-'"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoreFile {
    pub version: u32,
    #[serde(default)]
    pub approvers: BTreeMap<String, ApproverRecord>,
    /// The identity kept for each name an enrollment link was made for while no approver had
    /// it: the approver added under the name gets it, so the links are theirs. Removing the
    /// name drops it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub invited: BTreeMap<String, String>,
    /// Set when the first credential is installed and never cleared: first-approver links stay
    /// closed even once every credential is removed again.
    #[serde(default)]
    pub first_enrolled: bool,
}

impl Default for StoreFile {
    fn default() -> Self {
        Self {
            version: STORE_VERSION,
            approvers: BTreeMap::new(),
            invited: BTreeMap::new(),
            first_enrolled: false,
        }
    }
}

impl StoreFile {
    pub(crate) fn get(&self, name: &str) -> Result<&ApproverRecord> {
        self.approvers
            .get(name)
            .ok_or_else(|| Error::NotFound(format!("approver {name:?}")))
    }

    pub(crate) fn get_mut(&mut self, name: &str) -> Result<&mut ApproverRecord> {
        self.approvers
            .get_mut(name)
            .ok_or_else(|| Error::NotFound(format!("approver {name:?}")))
    }

    /// The approver, created if absent (enrolling a method for a new name adds the approver).
    fn get_or_add(&mut self, name: &str, now: u64) -> Result<&mut ApproverRecord> {
        check_name(name)?;
        if !self.approvers.contains_key(name) {
            let mut r = ApproverRecord::new(now);
            if let Some(id) = self.invited.remove(name) {
                r.user_id = id;
            }
            self.approvers.insert(name.to_string(), r);
        }
        self.get_mut(name)
    }

    /// The identity of `name`: the approver's, or the one kept for a link made for the name.
    pub(crate) fn identity(&self, name: &str) -> Option<&str> {
        match self.approvers.get(name) {
            Some(r) => Some(r.user_id.as_str()),
            None => self.invited.get(name).map(String::as_str),
        }
    }

    /// Whether first-approver links may still install: no credential was ever installed.
    fn first_open(&self) -> bool {
        !self.first_enrolled && self.approvers.values().all(|r| r.credentials.is_empty())
    }

    /// Make sure the approver `name` an enrollment admitted by `admit` installs for exists: the
    /// operator's own enrollment adds it; a link's only while [`Self::admits`] lets it in.
    fn admit(&mut self, name: &str, admit: &Admit, now: u64) -> Result<()> {
        self.admits(name, admit)?;
        self.get_or_add(name, now).map(drop)
    }

    /// Whether an enrollment `admit` lets in may install for `name` in the store as it is: the
    /// operator's own always; a link only while the name still has the identity the link was
    /// made for, and a first-approver link only while no credential was ever installed.
    fn admits(&self, name: &str, admit: &Admit) -> Result<()> {
        let Admit::Link {
            approver_id,
            first_only,
        } = admit
        else {
            return Ok(());
        };
        if *first_only && !self.first_open() {
            return Err(Error::Refused(
                "a credential was already enrolled, so this first-approver link is closed; make further links with vault-gate auth add on the server".into(),
            ));
        }
        if approver_id.is_empty() || self.identity(name) != Some(approver_id.as_str()) {
            return Err(Error::Refused(format!(
                "this enrollment link was made for an approver {name:?} who has since been removed; make a new link with vault-gate auth add on the server"
            )));
        }
        Ok(())
    }
}

/// The approver credential store.
#[derive(Debug)]
pub struct Approvers {
    path: PathBuf,
}

impl Approvers {
    /// Open the store at `path` (`Config::paths.approvers()`). A missing file is an empty store;
    /// it is created by the first change. An unreadable or malformed file is an error now rather
    /// than at the first approval.
    pub fn open(path: &Path) -> Result<Arc<Approvers>> {
        let a = Approvers {
            path: path.to_path_buf(),
        };
        a.load()?;
        Ok(Arc::new(a))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether an enrollment `admit` lets in would install for `name` now: the check
    /// [`Self::install`] makes under the lock, made on the store as it is (see
    /// [`gate_core::plugin::Method::admits`]).
    pub fn admits(&self, name: &str, admit: &Admit) -> Result<()> {
        self.load()?.admits(name, admit)
    }

    /// Whether a first-approver link may still install: no credential was ever installed.
    pub fn first_open(&self) -> Result<bool> {
        Ok(self.load()?.first_open())
    }

    /// Every approver and what each has enrolled, without secrets.
    pub fn list(&self) -> Result<Vec<ApproverInfo>> {
        let s = self.load()?;
        Ok(s.approvers
            .iter()
            .map(|(name, r)| ApproverInfo {
                name: name.clone(),
                credentials: r
                    .credentials
                    .iter()
                    .map(|c| CredentialInfo {
                        method: c.secret.kind(),
                        label: c.label.clone(),
                        created: c.created,
                        last_used: c.last_used,
                    })
                    .collect(),
            })
            .collect())
    }

    /// Each approver who can answer with `kind` (click: every approver), with their holder of
    /// it: a hash over the approver's user handle, made new when the approver is added, and
    /// each of their credentials of `kind` (label, time enrolled, and its public identity). It
    /// changes when the approver is removed and added again under the same name, and when a
    /// credential of the method is added or removed.
    pub fn holders(&self, kind: MethodKind) -> Result<BTreeMap<String, String>> {
        let s = self.load()?;
        let mut out = BTreeMap::new();
        for (name, r) in &s.approvers {
            let creds: Vec<&Credential> = r.of_kind(kind).collect();
            if creds.is_empty() && kind != MethodKind::Click {
                continue;
            }
            let mut h = Vec::new();
            let mut part = |b: &[u8]| {
                h.extend_from_slice(&(b.len() as u64).to_be_bytes());
                h.extend_from_slice(b);
            };
            part(b"vault-gate/holder/v1");
            part(r.user_id.as_bytes());
            part(kind.name().as_bytes());
            for c in creds {
                part(c.label.as_bytes());
                part(&c.created.to_be_bytes());
                part(match &c.secret {
                    Secret::Passkey { credential_id, .. } => credential_id.as_bytes(),
                    Secret::SshSign { public_key } => public_key.as_bytes(),
                    Secret::Password { .. } | Secret::Totp { .. } => b"",
                });
            }
            out.insert(name.clone(), fsio::sha256_hex(&h));
        }
        Ok(out)
    }

    /// Add an approver with no credentials (enough for click).
    pub fn add(&self, name: &str) -> Result<()> {
        check_name(name)?;
        let now = gate_core::now();
        self.modify(|s| {
            if s.approvers.contains_key(name) {
                return (
                    Err(Error::Conflict(format!("approver {name:?} already exists"))),
                    false,
                );
            }
            (s.get_or_add(name, now).map(drop), true)
        })
    }

    /// Remove an approver and every credential they hold, or the identity kept for a name links
    /// were made for: either way the name's enrollment links stop working.
    pub fn remove(&self, name: &str) -> Result<()> {
        self.modify(|s| {
            let invited = s.invited.remove(name).is_some();
            match s.approvers.remove(name) {
                Some(_) => (Ok(()), true),
                None if invited => (Ok(()), true),
                None => (Err(Error::NotFound(format!("approver {name:?}"))), false),
            }
        })
    }

    /// The identity an enrollment link for `name` is bound to (see [`Method::invite`]): the
    /// approver's, or for a name no approver has, one kept for it in the store.
    ///
    /// [`Method::invite`]: gate_core::plugin::Method::invite
    pub fn invite(&self, name: &str, first_only: bool) -> Result<String> {
        check_name(name)?;
        self.modify(|s| {
            if first_only && !s.first_open() {
                return (
                    Err(Error::Refused(
                        "a credential was already enrolled, so the setup page makes no more first-approver links; make further links with vault-gate auth add on the server".into(),
                    )),
                    false,
                );
            }
            if let Some(id) = s.identity(name).filter(|id| !id.is_empty()) {
                return (Ok(id.to_string()), false);
            }
            let id = webauthn_rs::prelude::Uuid::new_v4().to_string();
            match s.approvers.get_mut(name) {
                Some(r) => r.user_id = id.clone(),
                None => {
                    s.invited.insert(name.to_string(), id.clone());
                }
            }
            (Ok(id), true)
        })
    }

    /// Make this store's approvers and credentials those of `from`, keeping this store's own
    /// failure counts and spent TOTP steps. The root helper keeps such a copy under its root-only
    /// directory: the service's store sits in a directory the service may write, so the helper
    /// trusts only what root copied. A passkey's signature counter and a credential's last use
    /// never go backwards, and a TOTP step spent in either store stays spent.
    pub fn import_credentials(&self, from: &Approvers) -> Result<()> {
        let src = from.load()?;
        self.modify(|s| {
            let mut next = BTreeMap::new();
            for (name, theirs) in &src.approvers {
                let mut rec = theirs.clone();
                if let Some(ours) = s.approvers.get(name) {
                    rec.lockouts = ours.lockouts.clone();
                    rec.totp_last_step = rec.totp_last_step.max(ours.totp_last_step);
                    for c in &mut rec.credentials {
                        let Some(old) = ours
                            .credentials
                            .iter()
                            .find(|o| o.label == c.label && o.secret.kind() == c.secret.kind())
                        else {
                            continue;
                        };
                        c.last_used = c.last_used.max(old.last_used);
                        if let (
                            Secret::Passkey {
                                credential_id: id,
                                counter,
                                ..
                            },
                            Secret::Passkey {
                                credential_id: old_id,
                                counter: old_counter,
                                ..
                            },
                        ) = (&mut c.secret, &old.secret)
                            && id == old_id
                        {
                            *counter = (*counter).max(*old_counter);
                        }
                    }
                } else {
                    rec.lockouts.clear();
                }
                next.insert(name.clone(), rec);
            }
            s.approvers = next;
            (Ok(()), true)
        })
    }

    /// A consistent read of the whole store.
    pub(crate) fn load(&self) -> Result<StoreFile> {
        let Some(bytes) = fsio::read_capped(&self.path, STORE_MAX_BYTES)? else {
            return Ok(StoreFile::default());
        };
        let s: StoreFile = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Invalid(format!("{}: {e}", self.path.display())))?;
        if s.version != STORE_VERSION {
            return Err(Error::Invalid(format!(
                "{}: store version {} is not {STORE_VERSION}; this vault-gate is too old for it",
                self.path.display(),
                s.version
            )));
        }
        Ok(s)
    }

    /// The one way to change the store: under an exclusive lock, on a copy read after the lock
    /// is taken. `f` returns its result and whether it changed the store; a change is saved even
    /// when the result is an error, so a refused proof still counts as a failure.
    pub(crate) fn modify<T>(
        &self,
        f: impl FnOnce(&mut StoreFile) -> (Result<T>, bool),
    ) -> Result<T> {
        let _lock = self.lock()?;
        let mut s = self.load()?;
        let (out, changed) = f(&mut s);
        if changed {
            self.save(&s)?;
        }
        out
    }

    /// The one way a credential is enrolled for `approver`: under the store's lock, decide by
    /// `admit` against the store as it is then (a link installs only for the approver identity
    /// it was made for, a first-approver link only before the first credential), make sure the
    /// approver exists, apply `f`, and save. Whatever ran before the lock (a link check, a CLI's
    /// earlier look) cannot decide for the store, and the result says whether the credential is
    /// in. The first credential installed closes first-approver links for good.
    pub(crate) fn install(
        &self,
        approver: &str,
        admit: Admit,
        now: u64,
        f: impl FnOnce(&mut StoreFile) -> Result<()>,
    ) -> Commit {
        let _lock = self.lock()?;
        let mut s = self.load()?;
        s.admit(approver, &admit, now)?;
        f(&mut s)?;
        if !s.first_open() {
            s.first_enrolled = true;
        }
        self.save(&s)
    }

    fn save(&self, s: &StoreFile) -> Commit {
        let bytes = serde_json::to_vec_pretty(s)
            .map_err(|e| Error::Invalid(format!("approver store: {e}")))?;
        fsio::replace_capped(&self.path, &bytes, STORE_MODE, STORE_MAX_BYTES)
    }

    /// The lock is a sibling file, so the store itself can be replaced atomically. A process
    /// that may not write the lock file (a service reading a store that root writes) still locks
    /// it through a read-only descriptor; `flock` allows that.
    fn lock(&self) -> Result<File> {
        let path = self.path.with_extension("lock");
        let f = match OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(STORE_MODE)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                File::open(&path).map_err(|e| Error::io(path.display(), e))?
            }
            Err(e) => return Err(Error::io(path.display(), e)),
        };
        f.lock().map_err(|e| Error::io(path.display(), e))?;
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gate_core::fsio::Failed;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn add_list_remove() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("approvers.json");
        let a = Approvers::open(&p).unwrap();
        assert!(a.list().unwrap().is_empty());
        a.add("alice").unwrap();
        a.add("bob").unwrap();
        assert!(matches!(a.add("alice"), Err(Error::Conflict(_))));
        assert!(matches!(a.add("../x"), Err(Error::Invalid(_))));
        let names: Vec<_> = a.list().unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["alice", "bob"]);
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, STORE_MODE);
        a.remove("alice").unwrap();
        assert!(matches!(a.remove("alice"), Err(Error::NotFound(_))));
        assert_eq!(a.list().unwrap().len(), 1);
    }

    #[test]
    fn a_holder_is_the_approver_and_credentials_of_that_moment() {
        let d = tempfile::tempdir().unwrap();
        let a = Approvers::open(&d.path().join("approvers.json")).unwrap();
        a.add("alice").unwrap();
        let click = a.holders(MethodKind::Click).unwrap();
        assert!(a.holders(MethodKind::SshSign).unwrap().is_empty());
        let key = |label: &str| Secret::SshSign {
            public_key: format!("ssh-ed25519 AAAA{label}"),
        };
        a.modify(|s| {
            let r = s.get_mut("alice").unwrap();
            (r.push("laptop", 1, key("laptop")).map(drop), true)
        })
        .unwrap();
        let one = a.holders(MethodKind::SshSign).unwrap();
        assert_eq!(a.holders(MethodKind::Click).unwrap(), click);
        // Another credential of the method is another holder.
        a.modify(|s| {
            let r = s.get_mut("alice").unwrap();
            (r.push("phone", 2, key("phone")).map(drop), true)
        })
        .unwrap();
        assert_ne!(a.holders(MethodKind::SshSign).unwrap(), one);
        // Someone added later under the same name, with the same credential, is another holder.
        a.remove("alice").unwrap();
        a.add("alice").unwrap();
        a.modify(|s| {
            let r = s.get_mut("alice").unwrap();
            (r.push("laptop", 1, key("laptop")).map(drop), true)
        })
        .unwrap();
        assert_ne!(a.holders(MethodKind::SshSign).unwrap(), one);
        assert_ne!(a.holders(MethodKind::Click).unwrap(), click);
    }

    #[test]
    fn import_keeps_the_copys_counts_and_follows_the_source() {
        let d = tempfile::tempdir().unwrap();
        let svc = Approvers::open(&d.path().join("approvers.json")).unwrap();
        let root = Approvers::open(&d.path().join("root.json")).unwrap();
        svc.add("alice").unwrap();
        svc.add("bob").unwrap();
        svc.modify(|s| {
            let r = s.get_mut("alice").unwrap();
            r.totp_last_step = 10;
            r.lockout(MethodKind::Password).fail(100);
            (Ok(()), true)
        })
        .unwrap();
        root.import_credentials(&svc).unwrap();
        let r = root.load().unwrap();
        assert_eq!(r.approvers.len(), 2);
        // The source's failure counts are not taken over by a new copy.
        assert!(r.get("alice").unwrap().lockouts.is_empty());
        assert_eq!(r.get("alice").unwrap().totp_last_step, 10);
        root.modify(|s| {
            let r = s.get_mut("alice").unwrap();
            r.totp_last_step = 20;
            r.lockout(MethodKind::Password).fail(200);
            (Ok(()), true)
        })
        .unwrap();
        svc.remove("bob").unwrap();
        root.import_credentials(&svc).unwrap();
        let r = root.load().unwrap();
        assert_eq!(r.approvers.keys().collect::<Vec<_>>(), ["alice"]);
        let a = r.get("alice").unwrap();
        assert_eq!(a.totp_last_step, 20, "a step spent in the copy stays spent");
        assert_eq!(a.lockouts[&MethodKind::Password].failures, [200]);
    }

    #[test]
    fn a_malformed_or_oversized_store_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("approvers.json");
        std::fs::write(&p, b"{not json").unwrap();
        assert!(Approvers::open(&p).is_err());
        std::fs::write(&p, br#"{"version":2,"approvers":{}}"#).unwrap();
        assert!(Approvers::open(&p).is_err());
        let mut big = br#"{"version":1,"approvers":{}}"#.to_vec();
        big.resize(STORE_MAX_BYTES as usize + 1, b' ');
        std::fs::write(&p, &big).unwrap();
        assert!(Approvers::open(&p).is_err());
    }

    fn pw(name: &'static str) -> impl FnOnce(&mut StoreFile) -> Result<()> {
        move |s: &mut StoreFile| {
            s.get_mut(name)?
                .push("", 1, Secret::Password { phc: "x".into() })
                .map(drop)
        }
    }

    fn link(a: &Approvers, name: &str, first_only: bool) -> Admit {
        Admit::Link {
            approver_id: a.invite(name, first_only).unwrap(),
            first_only,
        }
    }

    /// A first-approver install goes in only while nobody holds a credential, judged on the
    /// store as it is under the lock: a credential saved while it waits for the lock counts.
    #[test]
    fn a_first_only_install_is_judged_under_the_lock() {
        let d = tempfile::tempdir().unwrap();
        let a = Approvers::open(&d.path().join("approvers.json")).unwrap();
        // An approver who can only click holds no credential.
        a.add("carol").unwrap();
        a.add("bob").unwrap();
        let first = link(&a, "bob", true);
        let held = a.lock().unwrap();
        let waiting = {
            let a = Approvers::open(a.path()).unwrap();
            std::thread::spawn(move || a.install("bob", first, 1, pw("bob")))
        };
        let mut s = a.load().unwrap();
        s.get_or_add("alice", 1).unwrap();
        pw("alice")(&mut s).unwrap();
        a.save(&s).unwrap();
        drop(held);
        let e = waiting.join().unwrap().unwrap_err();
        assert!(matches!(e, Failed::Uncommitted(Error::Refused(_))), "{e}");
        a.install("bob", Admit::Anyone, 1, pw("bob")).unwrap();
        let names: Vec<_> = a.list().unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["alice", "bob", "carol"]);
    }

    /// The first credential closes first-approver links for good: removing every credential
    /// again does not reopen them, neither one made before nor a new one.
    #[test]
    fn first_approver_links_stay_closed_once_a_credential_was_enrolled() {
        let d = tempfile::tempdir().unwrap();
        let a = Approvers::open(&d.path().join("approvers.json")).unwrap();
        a.add("alice").unwrap();
        a.add("bob").unwrap();
        let early = link(&a, "bob", true);
        a.install("alice", link(&a, "alice", true), 1, pw("alice"))
            .unwrap();
        a.modify(|s| {
            s.get_mut("alice").unwrap().credentials.clear();
            (Ok(()), true)
        })
        .unwrap();
        assert!(a.list().unwrap().iter().all(|i| i.credentials.is_empty()));
        let e = a.install("bob", early, 1, pw("bob")).unwrap_err();
        assert!(matches!(e, Failed::Uncommitted(Error::Refused(_))), "{e}");
        assert!(matches!(a.invite("bob", true), Err(Error::Refused(_))));
        // The operator's own enrollment and an ordinary link still work.
        a.install("bob", link(&a, "bob", false), 1, pw("bob"))
            .unwrap();
    }

    /// A link is bound to the approver it was made for: removing the approver ends it, also
    /// once someone is added under the same name; a link made before the approver was added is
    /// theirs, whichever way they are added.
    #[test]
    fn a_link_installs_only_for_the_approver_it_was_made_for() {
        let d = tempfile::tempdir().unwrap();
        let a = Approvers::open(&d.path().join("approvers.json")).unwrap();
        let refused = |r: Commit| {
            let e = r.unwrap_err();
            assert!(matches!(e, Failed::Uncommitted(Error::Refused(_))), "{e}");
        };
        // Made for alice, who is then removed: it neither installs nor adds alice again.
        a.add("alice").unwrap();
        let old = link(&a, "alice", false);
        a.remove("alice").unwrap();
        refused(a.install("alice", old.clone(), 1, pw("alice")));
        assert!(a.list().unwrap().is_empty());
        // Nor for a new alice.
        a.add("alice").unwrap();
        refused(a.install("alice", old, 1, pw("alice")));
        // Two links for bob before bob exists: both are bob's, also once bob is added by hand.
        let (p, t) = (link(&a, "bob", false), link(&a, "bob", false));
        assert_eq!(p, t);
        a.add("bob").unwrap();
        a.install("bob", p, 1, pw("bob")).unwrap();
        a.install("bob", t, 1, |s| {
            s.get_mut("bob")?
                .push("other", 1, Secret::Password { phc: "y".into() })
                .map(drop)
        })
        .unwrap();
        // Removing a name links were made for, before anyone was added, ends them too.
        let carol = link(&a, "carol", false);
        a.remove("carol").unwrap();
        refused(a.install("carol", carol, 1, pw("carol")));
        assert!(matches!(a.remove("carol"), Err(Error::NotFound(_))));
        // A link for an unknown identity installs nothing.
        let forged = Admit::Link {
            approver_id: String::new(),
            first_only: false,
        };
        refused(a.install("dave", forged, 1, pw("dave")));
    }

    /// What the enrollment pages ask is the install's own check: a link the store would refuse
    /// is refused by `admits` with the same reason, and one it would take is let in, while the
    /// store is left as it was.
    #[test]
    fn admits_answers_as_the_install_would() {
        let d = tempfile::tempdir().unwrap();
        let a = Approvers::open(&d.path().join("approvers.json")).unwrap();
        let agree = |name: &str, admit: &Admit| {
            let before = std::fs::read(a.path()).ok();
            let asked = a.admits(name, admit);
            assert_eq!(std::fs::read(a.path()).ok(), before);
            assert_eq!(a.first_open().unwrap(), a.load().unwrap().first_open());
            let installed = a.install(name, admit.clone(), 1, pw_for(name));
            match (asked, installed) {
                (Ok(()), Ok(())) => {}
                (Err(x), Err(Failed::Uncommitted(y))) => assert_eq!(x.to_string(), y.to_string()),
                (x, y) => panic!("{name}: admits {x:?}, install {y:?}"),
            }
        };
        a.add("alice").unwrap();
        a.add("bob").unwrap();
        let (first, early) = (link(&a, "alice", true), link(&a, "bob", true));
        let old = link(&a, "bob", false);
        assert!(a.first_open().unwrap());
        agree("alice", &first);
        assert!(!a.first_open().unwrap());
        // Closed for good, also once the only credential is removed again.
        a.modify(|s| {
            s.get_mut("alice").unwrap().credentials.clear();
            (Ok(()), true)
        })
        .unwrap();
        assert!(!a.first_open().unwrap());
        agree("bob", &early);
        // Bob removed, then added again: the old link is not the new bob's.
        a.remove("bob").unwrap();
        agree("bob", &old);
        a.add("bob").unwrap();
        agree("bob", &old);
        agree("bob", &link(&a, "bob", false));
        agree("carol", &Admit::Anyone);
    }

    fn pw_for(name: &str) -> impl FnOnce(&mut StoreFile) -> Result<()> {
        let name = name.to_string();
        move |s: &mut StoreFile| {
            s.get_mut(&name)?
                .push("", 1, Secret::Password { phc: "x".into() })
                .map(drop)
        }
    }

    #[test]
    fn a_failed_modify_that_changed_the_store_is_saved() {
        let d = tempfile::tempdir().unwrap();
        let a = Approvers::open(&d.path().join("approvers.json")).unwrap();
        a.add("alice").unwrap();
        let r: Result<()> = a.modify(|s| {
            s.get_mut("alice")
                .unwrap()
                .lockout(MethodKind::Password)
                .fail(100);
            (Err(Error::Refused("wrong".into())), true)
        });
        assert!(r.is_err());
        let s = a.load().unwrap();
        assert_eq!(
            s.get("alice").unwrap().lockouts[&MethodKind::Password].failures,
            [100]
        );
    }

    #[test]
    fn lockout_after_five_failures_in_the_window() {
        let mut l = Lockout::default();
        for t in 0..4 {
            l.fail(1000 + t);
            assert!(l.check(MethodKind::Password, 1000 + t).is_ok());
        }
        l.fail(1004);
        assert!(l.check(MethodKind::Password, 1004).is_err());
        assert!(
            l.check(MethodKind::Password, 1004 + LOCKOUT_SECS - 1)
                .is_err()
        );
        assert!(l.check(MethodKind::Password, 1004 + LOCKOUT_SECS).is_ok());
        // Failures spread wider than the window never lock.
        let mut l = Lockout::default();
        for i in 0..10 {
            l.fail(i * LOCKOUT_SECS / 4 + i * 10);
        }
        assert!(l.check(MethodKind::Password, 10 * LOCKOUT_SECS).is_ok());
    }

    #[test]
    fn labels() {
        let mut r = ApproverRecord::new(1);
        let s = || Secret::SshSign {
            public_key: "x".into(),
        };
        assert_eq!(r.push("", 1, s()).unwrap(), "ssh-sign-1");
        assert_eq!(r.push("", 1, s()).unwrap(), "ssh-sign-2");
        assert_eq!(r.push("laptop", 1, s()).unwrap(), "laptop");
        assert!(matches!(r.push("laptop", 1, s()), Err(Error::Conflict(_))));
        assert!(r.push("a\nb", 1, s()).is_err());
        assert!(r.push(&"x".repeat(65), 1, s()).is_err());
        assert_eq!(format!("{:?}", s()), "Secret(ssh-sign)");
    }
}
