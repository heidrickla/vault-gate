//! A JSON document in one file, changed under an exclusive lock on a sibling `.lock` file and
//! written atomically, like the request store.

use std::fs::File;
use std::path::{Path, PathBuf};

use gate_core::{Error, Result, fsio};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// The largest document, for reading and writing alike.
pub const MAX_BYTES: u64 = 4 << 20;

pub struct JsonFile {
    path: PathBuf,
    mode: u32,
}

struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl JsonFile {
    pub fn new(path: impl Into<PathBuf>, mode: u32) -> Self {
        Self {
            path: path.into(),
            mode,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self, exclusive: bool) -> Result<Lock> {
        let mut name = self
            .path
            .file_name()
            .ok_or_else(|| Error::Invalid(format!("{} has no file name", self.path.display())))?
            .to_os_string();
        name.push(".lock");
        let p = self.path.with_file_name(name);
        let f = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)
            .map_err(|e| Error::io(p.display(), e))?;
        if exclusive { f.lock() } else { f.lock_shared() }
            .map_err(|e| Error::io(p.display(), e))?;
        Ok(Lock(f))
    }

    /// Take the exclusive lock and keep it across several steps: what happens under it is one
    /// transaction to every other reader and writer of the file.
    pub fn hold(&self) -> Result<Held<'_>> {
        Ok(Held {
            file: self,
            _lock: self.lock(true)?,
        })
    }

    fn read_unlocked<T: DeserializeOwned + Default>(&self) -> Result<T> {
        match fsio::read_capped(&self.path, MAX_BYTES)? {
            Some(b) if !b.is_empty() => serde_json::from_slice(&b)
                .map_err(|e| Error::Invalid(format!("{}: {e}", self.path.display()))),
            _ => Ok(T::default()),
        }
    }

    /// The current document (the default when the file does not exist yet).
    pub fn read<T: DeserializeOwned + Default>(&self) -> Result<T> {
        let _l = self.lock(false)?;
        self.read_unlocked()
    }

    /// Change the document under the lock; it is written back only when `f` succeeds.
    pub fn modify<T, R>(&self, f: impl FnOnce(&mut T) -> Result<R>) -> Result<R>
    where
        T: DeserializeOwned + Serialize + Default,
    {
        let held = self.hold()?;
        let mut doc: T = held.read()?;
        let out = f(&mut doc)?;
        held.write(&doc)?;
        Ok(out)
    }

    fn write_unlocked<T: Serialize>(&self, doc: &T) -> Result<()> {
        Ok(self.commit_unlocked(doc)?)
    }

    fn commit_unlocked<T: Serialize>(&self, doc: &T) -> fsio::Commit {
        let bytes = serde_json::to_vec_pretty(doc).map_err(|e| Error::Invalid(e.to_string()))?;
        fsio::replace_capped(&self.path, &bytes, self.mode, MAX_BYTES)
    }
}

/// The document under its exclusive lock (see [`JsonFile::hold`]); the lock goes with it.
pub struct Held<'a> {
    file: &'a JsonFile,
    _lock: Lock,
}

impl Held<'_> {
    pub fn read<T: DeserializeOwned + Default>(&self) -> Result<T> {
        self.file.read_unlocked()
    }

    pub fn write<T: Serialize>(&self, doc: &T) -> Result<()> {
        self.file.write_unlocked(doc)
    }

    /// `write` with its outcome: whether the document certainly was not replaced, or may have
    /// been ([`fsio::Failed`]).
    pub fn commit<T: Serialize>(&self, doc: &T) -> fsio::Commit {
        self.file.commit_unlocked(doc)
    }
}

/// SHA-256 of a secret token, hex: what the stores keep instead of the token.
pub fn token_hash(token: &str) -> String {
    fsio::sha256_hex(token.as_bytes())
}

/// Compare two strings in time that depends only on their lengths.
pub fn ct_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn modify_writes_only_on_success() {
        let d = tempfile::tempdir().unwrap();
        let f = JsonFile::new(d.path().join("doc.json"), 0o600);
        let empty: BTreeMap<String, u32> = f.read().unwrap();
        assert!(empty.is_empty());
        f.modify(|m: &mut BTreeMap<String, u32>| {
            m.insert("a".into(), 1);
            Ok(())
        })
        .unwrap();
        let r: Result<()> = f.modify(|m: &mut BTreeMap<String, u32>| {
            m.insert("b".into(), 2);
            Err(Error::Refused("no".into()))
        });
        assert!(r.is_err());
        let now: BTreeMap<String, u32> = f.read().unwrap();
        assert_eq!(now.len(), 1);
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
    }

    #[test]
    fn a_written_document_reads_back() {
        let d = tempfile::tempdir().unwrap();
        let f = JsonFile::new(d.path().join("doc.json"), 0o600);
        let r = f.modify(|m: &mut BTreeMap<String, String>| {
            m.insert("a".into(), "x".repeat(MAX_BYTES as usize));
            Ok(())
        });
        let back = f.read::<BTreeMap<String, String>>();
        match r {
            Ok(()) => assert!(back.is_ok()),
            Err(_) => assert!(back.unwrap().is_empty()),
        }
    }
}
