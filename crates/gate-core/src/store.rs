//! The request store: one directory per request under `<state_dir>/requests/<id>/`, holding the
//! record (`request.json`) and, in `payloads/`, the payload files by name. Payloads have their own
//! directory so no payload name can take the record's place or a file the record's owner keeps
//! beside it ([`Store::beside`]: the root helper's launch record, result and output). The store
//! is the one owner of this layout, for the service and the root helper alike. Changes go through
//! `update`, under an exclusive lock on the store, on a copy read after the lock is taken.
//!
//! A record is published once its new file is in place: readers see it from then on. A write
//! whose rename took effect but whose directory sync failed ([`fsio::Failed::Indeterminate`]) is
//! published too, since every reader already sees it; only a crash could still undo it, and that
//! takes this process's memory with it. So what changes beside a record (an output kept in
//! memory) follows every published record, and never one that was not written.
//!
//! A record is two parts budgeted apart: what was filed (`Filed`, fixed at filing and never
//! written again) and the lifecycle metadata (`Progress`, rewritten with each change). Filing
//! refuses a request whose filed part leaves less than `MAX_PROGRESS_BYTES` of the record's
//! limit, and every field of the metadata is bounded to fit that, so a request admitted can
//! always take its approvals, its outcome and its delivery.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::catalogue::Kind;
use crate::fsio::{Commit, Failed};
use crate::request::{Filed, Progress, Request, State};
use crate::{Error, Result, fsio, ids};

/// The record format's limit, for reading and writing alike.
pub const MAX_REQUEST_BYTES: u64 = 256 * 1024;
/// The lifecycle metadata's share of it.
pub const MAX_PROGRESS_BYTES: u64 = 32 * 1024;
/// The filed part's share: the rest, less the bytes that join the two.
pub const MAX_FILED_BYTES: u64 = MAX_REQUEST_BYTES - MAX_PROGRESS_BYTES - FRAME_BYTES;
const FRAME_BYTES: u64 = r#"{"filed":,"progress":}"#.len() as u64;
pub const MAX_PAYLOAD_BYTES: u64 = 64 << 20;
/// Requests kept. Terminal ones whose output nobody may still collect are removed oldest first;
/// pending, approved and running ones never are, nor one whose output still waits, so a full
/// store refuses a new request.
pub const MAX_REQUESTS: usize = 256;
/// The record's name in its request's directory.
const RECORD: &str = "request.json";
/// The payloads' directory in its request's directory.
const PAYLOADS: &str = "payloads";

/// The time in seconds since the epoch, replaceable in tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub struct Store {
    dir: PathBuf,
    /// Requests of this kind have their lifecycle kept elsewhere (the service's root runs, kept
    /// by the root helper): this store records what that owner reports and never expires them.
    kept_elsewhere: Option<Kind>,
    clock: Clock,
    /// Set by tests (feature `test-faults`) to make every record write fail the way a full or
    /// broken disk would, whoever the process runs as: [`Fault`] as a number.
    fault: Arc<std::sync::atomic::AtomicU8>,
}

/// How a test makes record writes fail.
#[cfg(any(test, feature = "test-faults"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Fault {
    /// Writes succeed.
    None = 0,
    /// Nothing is written.
    Refuse = FAULT_REFUSE,
    /// The new record is put in place, then its directory's sync fails.
    Unsynced = FAULT_UNSYNCED,
}

const FAULT_REFUSE: u8 = 1;
const FAULT_UNSYNCED: u8 = 2;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    filed: Filed,
    progress: Progress,
}

struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned by self.0 and valid until it drops after this.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn encoded<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| Error::Invalid(e.to_string()))
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fsio::ensure_dir(&dir, 0o750)?;
        Ok(Self {
            dir,
            kept_elsewhere: None,
            clock: Arc::new(crate::now),
            fault: Arc::default(),
        })
    }

    /// A store whose requests of `kind` follow another owner's lifecycle: it never moves them
    /// to expired itself.
    pub fn with_lifecycle_elsewhere(mut self, kind: Kind) -> Self {
        self.kept_elsewhere = Some(kind);
        self
    }

    /// A store that reads the time from `clock`.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Whether this store moves `r` to expired at `now`.
    pub fn expires(&self, r: &Request, now: u64) -> bool {
        self.kept_elsewhere != Some(r.kind) && r.is_expired(now)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Make every record write fail from now on (`true`) or write again (`false`): a test's
    /// stand-in for a disk that refuses the write, which file modes cannot be when tests run
    /// as root.
    #[cfg(any(test, feature = "test-faults"))]
    pub fn fail_writes(&self, on: bool) {
        self.fault_writes(if on { Fault::Refuse } else { Fault::None });
    }

    /// Make every record write from now on fail as `fault` says.
    #[cfg(any(test, feature = "test-faults"))]
    pub fn fault_writes(&self, fault: Fault) {
        self.fault
            .store(fault as u8, std::sync::atomic::Ordering::SeqCst);
    }

    fn lock(&self) -> Result<Lock> {
        let p = self.dir.join(".lock");
        let f = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)
            .map_err(|e| Error::io(p.display(), e))?;
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(Error::io(p.display(), std::io::Error::last_os_error()));
        }
        Ok(Lock(f))
    }

    fn request_dir(&self, id: &str) -> Result<PathBuf> {
        if !ids::is_request_id(id) {
            return Err(Error::Invalid(format!("not a request id: {id:?}")));
        }
        Ok(self.dir.join(id))
    }

    /// A file the owner of request `id`'s record keeps beside it (the root helper's launch
    /// record, result and output). The record's own name and the payloads' directory are not
    /// for this, so nothing kept beside a record meets the record or a payload.
    pub fn beside(&self, id: &str, name: &str) -> Result<PathBuf> {
        if !ids::is_name(name) || name == RECORD || name == PAYLOADS {
            return Err(Error::Invalid(format!(
                "{name:?} is not a name a record's owner may keep beside it"
            )));
        }
        Ok(self.request_dir(id)?.join(name))
    }

    fn payload_path(&self, id: &str, name: &str) -> Result<PathBuf> {
        if !ids::is_name(name) {
            return Err(Error::Invalid(format!("bad payload name {name:?}")));
        }
        Ok(self.request_dir(id)?.join(PAYLOADS).join(name))
    }

    fn read(&self, id: &str) -> Result<Request> {
        let p = self.request_dir(id)?.join(RECORD);
        let b = fsio::read_capped(&p, MAX_REQUEST_BYTES)?
            .ok_or_else(|| Error::NotFound(format!("request {id}")))?;
        let s: Stored = serde_json::from_slice(&b)
            .map_err(|e| Error::Invalid(format!("{}: {e}", p.display())))?;
        Ok(Request::join(s.filed, s.progress))
    }

    /// Write a record whose filed part is `filed`, each part inside its own budget.
    fn write(&self, filed: &Filed, r: &Request) -> Commit {
        let bytes = self.record_bytes(filed, r)?;
        let path = self.request_dir(&r.id)?.join(RECORD);
        let fault = self.fault.load(std::sync::atomic::Ordering::SeqCst);
        if fault == FAULT_REFUSE {
            return Err(Failed::Uncommitted(Error::io(
                path.display(),
                std::io::Error::other("the store refuses writes (test fault)"),
            )));
        }
        fsio::replace_capped(&path, &bytes, 0o640, MAX_REQUEST_BYTES)?;
        if fault == FAULT_UNSYNCED {
            return Err(Failed::Indeterminate(Error::io(
                path.display(),
                std::io::Error::other("the directory's sync failed (test fault)"),
            )));
        }
        Ok(())
    }

    /// A record's bytes, each part inside its own budget.
    fn record_bytes(&self, filed: &Filed, r: &Request) -> Result<Vec<u8>> {
        let (now_filed, progress) = r.split();
        if &now_filed != filed {
            return Err(Error::Invalid(format!(
                "request {}: what was filed never changes",
                r.id
            )));
        }
        let f = encoded(filed)?;
        if f.len() as u64 > MAX_FILED_BYTES {
            return Err(Error::Refused(format!(
                "request {} is {} bytes as filed, more than the {MAX_FILED_BYTES} a request may be; send shorter arguments or reason",
                r.id,
                f.len()
            )));
        }
        let p = encoded(&progress)?;
        if p.len() as u64 > MAX_PROGRESS_BYTES {
            return Err(Error::Invalid(format!(
                "request {}: its lifecycle record would be {} bytes, more than its {MAX_PROGRESS_BYTES}",
                r.id,
                p.len()
            )));
        }
        let mut bytes = Vec::with_capacity(f.len() + p.len() + FRAME_BYTES as usize);
        bytes.extend_from_slice(br#"{"filed":"#);
        bytes.extend_from_slice(&f);
        bytes.extend_from_slice(br#","progress":"#);
        bytes.extend_from_slice(&p);
        bytes.push(b'}');
        Ok(bytes)
    }

    /// A record write as its readers see it: published (in place, also when only its
    /// directory's sync failed) or not written.
    fn publish(&self, filed: &Filed, r: &Request) -> Result<()> {
        match self.write(filed, r) {
            Ok(()) => Ok(()),
            Err(Failed::Uncommitted(e)) => Err(e),
            Err(Failed::Indeterminate(e)) => {
                eprintln!(
                    "vault-gate: request store: {e}; the record is in place, but a crash could still undo it"
                );
                Ok(())
            }
        }
    }

    /// File a new request with its payloads (name, bytes). The caller has filled every field;
    /// the digest is recomputed here.
    pub fn create(&self, mut r: Request, payloads: &[(String, Vec<u8>)]) -> Result<Request> {
        let _l = self.lock()?;
        self.prune_locked()?;
        if self.list_locked()?.len() >= MAX_REQUESTS {
            return Err(Error::Refused(
                "the request store is full of open requests and results waiting for collection; approve, reject or withdraw some"
                    .into(),
            ));
        }
        let d = self.request_dir(&r.id)?;
        if d.exists() {
            return Err(Error::Conflict(format!("request {} exists", r.id)));
        }
        fsio::ensure_dir(&d, 0o750)?;
        // The payloads and the record are published together: a request that cannot be
        // written whole leaves nothing behind.
        let filed = (|| {
            r.payloads.clear();
            fsio::ensure_dir(&d.join(PAYLOADS), 0o750)?;
            for (name, bytes) in payloads {
                let path = self.payload_path(&r.id, name)?;
                if bytes.len() as u64 > MAX_PAYLOAD_BYTES {
                    return Err(Error::Refused(format!("payload {name} is too large")));
                }
                if r.payloads.iter().any(|p| p.name == *name) {
                    return Err(Error::Invalid(format!("payload {name} is named twice")));
                }
                fsio::write_capped(&path, bytes, 0o640, MAX_PAYLOAD_BYTES)?;
                r.payloads.push(crate::request::Payload {
                    name: name.clone(),
                    sha256: fsio::sha256_hex(bytes),
                    size: bytes.len() as u64,
                });
            }
            r.digest = r.compute_digest();
            self.publish(&r.split().0, &r)
        })();
        if let Err(e) = filed {
            let _ = fs::remove_dir_all(&d);
            return Err(e);
        }
        Ok(r)
    }

    pub fn get(&self, id: &str) -> Result<Request> {
        let _l = self.lock()?;
        self.read(id)
    }

    /// A payload's bytes, checked against the hash and size the request records.
    pub fn payload(&self, id: &str, name: &str) -> Result<Vec<u8>> {
        let r = self.get(id)?;
        let p = r
            .payloads
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::NotFound(format!("payload {name} of {id}")))?;
        self.read_payload(id, p)
    }

    /// The bytes of payload `p` of request `id`, checked against its record. Payloads never
    /// change once filed, so this takes no lock: a step that holds the store's lock (inside
    /// `update`) may call it.
    pub fn read_payload(&self, id: &str, p: &crate::request::Payload) -> Result<Vec<u8>> {
        let path = self.payload_path(id, &p.name)?;
        let b = fsio::read_capped(&path, MAX_PAYLOAD_BYTES)?
            .ok_or_else(|| Error::Refused(format!("payload {} of {id} is gone", p.name)))?;
        if fsio::sha256_hex(&b) != p.sha256 || b.len() as u64 != p.size {
            return Err(Error::Refused(format!(
                "payload {} of {id} has changed since it was filed",
                p.name
            )));
        }
        Ok(b)
    }

    /// Change one request under the lock. `f` sees the stored copy; the result is written back
    /// only if `f` succeeds. Expiry is applied first.
    pub fn update<T>(&self, id: &str, f: impl FnOnce(&mut Request) -> Result<T>) -> Result<T> {
        self.update_with(id, f, |_, _| {})
    }

    /// `update`, then `committed` with the record as written and `f`'s result, still under the
    /// lock and only once the record is published: what lives beside the record (an output kept
    /// in memory) changes with it, and never when the write failed.
    pub fn update_with<T>(
        &self,
        id: &str,
        f: impl FnOnce(&mut Request) -> Result<T>,
        committed: impl FnOnce(&Request, &T),
    ) -> Result<T> {
        let _l = self.lock()?;
        let mut r = self.read(id)?;
        let (filed, _) = r.split();
        if self.expires(&r, self.now()) {
            r.state = State::Expired;
            self.publish(&filed, &r)?;
        }
        let out = f(&mut r)?;
        self.publish(&filed, &r)?;
        committed(&r, &out);
        Ok(out)
    }

    fn list_locked(&self) -> Result<Vec<Request>> {
        let mut out = Vec::new();
        let rd = fs::read_dir(&self.dir).map_err(|e| Error::io(self.dir.display(), e))?;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !ids::is_request_id(&name) {
                continue;
            }
            // A record this store cannot read is left for a person to look at, and said so.
            match self.read(&name) {
                Ok(r) => out.push(r),
                Err(e) => eprintln!("vault-gate: request store: skipping {name}: {e}"),
            }
        }
        out.sort_by(|a, b| b.created.cmp(&a.created).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Every record as it is on disk, newest first, with nothing applied or written: for a
    /// reader that must not change the store (setup, deciding what the root helper still holds).
    pub fn snapshot(&self) -> Result<Vec<Request>> {
        let _l = self.lock()?;
        self.list_locked()
    }

    /// All requests, newest first, with expiry applied.
    pub fn list(&self) -> Result<Vec<Request>> {
        let _l = self.lock()?;
        let now = self.now();
        let mut all = self.list_locked()?;
        for r in &mut all {
            if self.expires(r, now) {
                let (filed, _) = r.split();
                r.state = State::Expired;
                self.publish(&filed, r)?;
            }
        }
        Ok(all)
    }

    /// Make room for one more request: remove the oldest records that are finished and whose
    /// output no client may still collect.
    fn prune_locked(&self) -> Result<()> {
        let all = self.list_locked()?;
        if all.len() < MAX_REQUESTS {
            return Ok(());
        }
        let now = self.now();
        let mut done: Vec<&Request> = all
            .iter()
            .filter(|r| r.state.is_terminal() && !r.output_kept(now))
            .collect();
        done.sort_by_key(|r| r.created);
        let excess = all.len() + 1 - MAX_REQUESTS;
        for r in done.into_iter().take(excess) {
            let d = self.request_dir(&r.id)?;
            fs::remove_dir_all(&d).map_err(|e| Error::io(d.display(), e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::sample;

    #[test]
    fn create_get_update_and_payloads() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path().join("requests")).unwrap();
        let r = s
            .create(sample(), &[("script".into(), b"echo hi\n".to_vec())])
            .unwrap();
        assert_eq!(r.payloads.len(), 1);
        assert!(r.digest_ok());
        assert_eq!(s.payload(&r.id, "script").unwrap(), b"echo hi\n");
        assert!(s.create(sample(), &[]).is_err());
        s.update(&r.id, |r| r.transition(State::Approved)).unwrap();
        assert_eq!(s.get(&r.id).unwrap().state, State::Approved);
        // A failed update writes nothing.
        assert!(s.update(&r.id, |r| r.transition(State::Pending)).is_err());
        assert_eq!(s.get(&r.id).unwrap().state, State::Approved);
        // A changed payload is refused.
        fs::write(
            s.dir().join(&r.id).join(PAYLOADS).join("script"),
            b"rm -rf /\n",
        )
        .unwrap();
        assert!(s.payload(&r.id, "script").is_err());
        assert!(s.get("../etc").is_err());
    }

    /// A payload may carry any name a payload may have, the record's own included: payloads
    /// have their own directory, so every admitted request and payload reads back as filed, and
    /// nothing kept beside the record can meet either.
    #[test]
    fn a_payload_never_takes_the_records_place() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let payloads: Vec<(String, Vec<u8>)> = [RECORD, PAYLOADS, "output", "launch.json"]
            .iter()
            .map(|n| (n.to_string(), format!("the file {n}\n").into_bytes()))
            .chain([("script".to_string(), b"echo hi\n".to_vec())])
            .collect();
        let r = s.create(sample(), &payloads).unwrap();
        assert_eq!(s.get(&r.id).unwrap(), r);
        assert!(r.digest_ok());
        for (name, bytes) in &payloads {
            assert_eq!(&s.payload(&r.id, name).unwrap(), bytes, "{name}");
        }
        // What a record's owner keeps beside it has its own names, never the record's.
        let output = s.beside(&r.id, "output").unwrap();
        fs::write(&output, b"kept").unwrap();
        assert_eq!(s.payload(&r.id, "output").unwrap(), b"the file output\n");
        for name in [RECORD, PAYLOADS, "../x", ""] {
            assert!(s.beside(&r.id, name).is_err(), "{name}");
        }
        // One name twice is refused, and leaves nothing behind.
        let mut again = sample();
        again.id = ids::request_id();
        let twice = [
            ("a".to_string(), b"1".to_vec()),
            ("a".to_string(), b"2".to_vec()),
        ];
        assert!(s.create(again.clone(), &twice).is_err());
        assert!(matches!(s.get(&again.id), Err(Error::NotFound(_))));
    }

    /// A record whose rename took effect but whose directory's sync failed is what every
    /// reader sees: it is published, and what lives beside it changes with it.
    #[test]
    fn an_unsynced_record_is_published_with_what_lives_beside_it() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let r = s.create(sample(), &[]).unwrap();
        s.fault_writes(Fault::Unsynced);
        let mut beside = None;
        let state = s
            .update_with(
                &r.id,
                |r| {
                    r.transition(State::Approved)?;
                    Ok(r.state)
                },
                |r, _| beside = Some(r.state),
            )
            .unwrap();
        assert_eq!(state, State::Approved);
        assert_eq!(beside, Some(State::Approved));
        assert_eq!(s.get(&r.id).unwrap().state, State::Approved);
        // A write that never took effect publishes nothing, and nothing beside it changes.
        s.fault_writes(Fault::Refuse);
        let mut touched = false;
        assert!(
            s.update_with(
                &r.id,
                |r| r.transition(State::Running),
                |_, _| touched = true
            )
            .is_err()
        );
        assert!(!touched);
        assert_eq!(s.get(&r.id).unwrap().state, State::Approved);
    }

    /// A root run's record leads the service to the root helper's copy of its output, so a full
    /// store does not prune it while it says the helper keeps it, even past its delivery time;
    /// once the helper's word moves it on, or long after that time, it makes room.
    #[test]
    fn a_full_store_keeps_the_record_of_an_output_the_root_helper_keeps() {
        use crate::request::{Delivery, HELD_BY_ROOT_HELPER, ROOT_SETTLE_SECS};
        let d = tempfile::tempdir().unwrap();
        let now = Arc::new(std::sync::atomic::AtomicU64::new(2_000));
        let n = now.clone();
        let s = Store::open(d.path()).unwrap().with_clock(Arc::new(move || {
            n.load(std::sync::atomic::Ordering::SeqCst)
        }));
        let mut made = Vec::new();
        for i in 0..MAX_REQUESTS {
            let mut r = sample();
            r.id = ids::request_id();
            r.kind = Kind::RootRun;
            r.created = i as u64;
            r.expires = u64::MAX;
            let r = s.create(r, &[]).unwrap();
            s.update(&r.id, |r| {
                r.transition(State::Approved)?;
                r.transition(State::Running)?;
                r.finish(
                    State::Done,
                    crate::request::Outcome {
                        exit: Some(0),
                        summary: String::new(),
                        finished: 0,
                    },
                )?;
                r.delivery = Some(Delivery::Ready {
                    until: 1_000,
                    holder: HELD_BY_ROOT_HELPER.into(),
                });
                Ok(())
            })
            .unwrap();
            made.push(r.id);
        }
        let next = || {
            let mut r = sample();
            r.id = ids::request_id();
            r
        };
        assert!(matches!(s.create(next(), &[]), Err(Error::Refused(_))));
        s.update(&made[0], |r| {
            r.delivery = Some(Delivery::Expired);
            Ok(())
        })
        .unwrap();
        s.create(next(), &[]).unwrap();
        assert!(matches!(s.get(&made[0]), Err(Error::NotFound(_))));
        assert!(matches!(s.create(next(), &[]), Err(Error::Refused(_))));
        now.store(
            1_000 + ROOT_SETTLE_SECS,
            std::sync::atomic::Ordering::SeqCst,
        );
        s.create(next(), &[]).unwrap();
        assert!(matches!(s.get(&made[1]), Err(Error::NotFound(_))));
    }

    #[test]
    fn expiry_applies_on_read() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let mut r = sample();
        r.created = 1;
        r.expires = 2;
        let r = s.create(r, &[]).unwrap();
        assert_eq!(s.list().unwrap()[0].state, State::Expired);
        assert!(s.update(&r.id, |r| r.transition(State::Approved)).is_err());
    }

    #[test]
    fn a_lifecycle_kept_elsewhere_is_never_expired_here() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path())
            .unwrap()
            .with_lifecycle_elsewhere(Kind::RootRun);
        let mut r = sample();
        r.kind = Kind::RootRun;
        r.created = 1;
        r.expires = 2;
        let r = s.create(r, &[]).unwrap();
        assert_eq!(s.list().unwrap()[0].state, State::Pending);
        s.update(&r.id, |r| r.transition(State::Approved)).unwrap();
        let mut other = sample();
        other.id = crate::ids::request_id();
        other.kind = Kind::SecretRead;
        other.created = 1;
        other.expires = 2;
        let other = s.create(other, &[]).unwrap();
        assert_eq!(s.get(&other.id).unwrap().state, State::Pending);
        assert!(s.expires(&s.get(&other.id).unwrap(), 3));
        assert_eq!(
            s.update(&other.id, |r| Ok(r.state)).unwrap(),
            State::Expired
        );
    }

    #[test]
    fn every_stored_request_reads_back() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let mut r = sample();
        // A custom operation may allow a long argument; the record then outgrows its budget.
        r.args.insert("report".into(), "x".repeat(300 * 1024));
        assert!(matches!(
            s.create(r, &[("script".into(), b"echo hi\n".to_vec())]),
            Err(Error::Refused(_))
        ));
        // A refused request leaves nothing behind.
        let left: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n != ".lock")
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    fn approval(n: usize) -> crate::request::Approval {
        crate::request::Approval {
            // The longest approver name and holder there can be.
            approver: format!("{n:x}").repeat(64)[..64].to_string(),
            method: crate::policy::MethodKind::SshSign,
            at: u64::MAX,
            holder: "f".repeat(64),
        }
    }

    #[test]
    fn an_admitted_request_takes_its_whole_lifecycle() {
        use crate::request::{Delivery, Grant, Outcome};
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        // The largest filed part the store admits: an argument that fills it to the byte.
        let mut r = sample();
        r.args.insert("report".into(), String::new());
        r.digest = r.compute_digest();
        let room = MAX_FILED_BYTES as usize - encoded(&r.split().0).unwrap().len();
        let mut big = r.clone();
        big.args.insert("report".into(), "x".repeat(room));
        let mut over = r.clone();
        over.id = ids::request_id();
        over.args.insert("report".into(), "x".repeat(room + 1));
        assert!(matches!(s.create(over, &[]), Err(Error::Refused(_))));
        let big = s.create(big, &[]).unwrap();
        // Then every piece of metadata at its largest: a full quorum, a grant over it, a
        // rejection name, an outcome whose summary escapes to six bytes a character, a delivery.
        let most = crate::policy::MAX_APPROVALS as usize;
        s.update(&big.id, |r| {
            r.approvals = (0..most).map(approval).collect();
            r.rejected_by = Some("r".repeat(64));
            r.grant = Some(Grant {
                plan: "0".repeat(64),
                evidence: (0..most).map(approval).collect(),
                at: u64::MAX,
                until: u64::MAX,
            });
            r.transition(State::Approved)?;
            r.transition(State::Running)?;
            r.finish(
                State::Failed,
                Outcome {
                    exit: Some(i32::MIN),
                    summary: "\u{1}".repeat(10 * crate::request::MAX_SUMMARY_BYTES),
                    finished: u64::MAX,
                },
            )?;
            r.delivery = Some(Delivery::Ready {
                until: u64::MAX,
                holder: format!("service:{}", "f".repeat(64)),
            });
            Ok(())
        })
        .unwrap();
        let back = s.get(&big.id).unwrap();
        assert_eq!(back.state, State::Failed);
        assert_eq!(back.approvals.len(), most);
        assert!(back.digest_ok());
    }

    #[test]
    fn what_was_filed_never_changes() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let r = s.create(sample(), &[]).unwrap();
        for change in [
            (|r: &mut Request| r.reason.push('!')) as fn(&mut Request),
            |r| r.expires += 1,
            |r| r.plan = "1".repeat(64),
        ] {
            let e = s.update(&r.id, |r| {
                change(r);
                Ok(())
            });
            assert!(matches!(e, Err(Error::Invalid(_))), "{e:?}");
        }
        assert_eq!(s.get(&r.id).unwrap(), r);
    }

    #[test]
    fn a_failed_write_commits_nothing_beside_the_record() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let r = s.create(sample(), &[]).unwrap();
        let mut committed = false;
        let e = s.update_with(
            &r.id,
            |r| {
                r.rejected_by = Some("x".repeat(MAX_PROGRESS_BYTES as usize));
                Ok(())
            },
            |_, _| committed = true,
        );
        assert!(e.is_err());
        assert!(!committed);
        s.update_with(&r.id, |_| Ok(()), |_, _| committed = true)
            .unwrap();
        assert!(committed);
    }

    #[test]
    fn a_full_store_keeps_results_waiting_for_collection() {
        use crate::request::Delivery;
        let d = tempfile::tempdir().unwrap();
        let now = Arc::new(std::sync::atomic::AtomicU64::new(1_000));
        let n = now.clone();
        let s = Store::open(d.path()).unwrap().with_clock(Arc::new(move || {
            n.load(std::sync::atomic::Ordering::SeqCst)
        }));
        let mut oldest = None;
        for i in 0..MAX_REQUESTS {
            let mut r = sample();
            r.id = ids::request_id();
            r.created = i as u64;
            r.expires = u64::MAX;
            let r = s.create(r, &[]).unwrap();
            s.update(&r.id, |r| {
                r.transition(State::Approved)?;
                r.transition(State::Running)?;
                r.finish(
                    State::Done,
                    crate::request::Outcome {
                        exit: None,
                        summary: String::new(),
                        finished: 0,
                    },
                )?;
                r.delivery = Some(Delivery::Ready {
                    until: 2_000,
                    holder: "service:x".into(),
                });
                Ok(())
            })
            .unwrap();
            oldest.get_or_insert(r.id);
        }
        // Every finished request still has an output waiting: none may go.
        let mut next = sample();
        next.id = ids::request_id();
        assert!(matches!(
            s.create(next.clone(), &[]),
            Err(Error::Refused(_))
        ));
        assert!(s.get(oldest.as_ref().unwrap()).is_ok());
        // Once the outputs' time has passed, the oldest makes room.
        now.store(2_000, std::sync::atomic::Ordering::SeqCst);
        s.create(next, &[]).unwrap();
        assert!(matches!(
            s.get(oldest.as_ref().unwrap()),
            Err(Error::NotFound(_))
        ));
    }
}
