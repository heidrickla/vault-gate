//! File helpers: capped reads and atomic, durable writes.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::{Error, Result};

/// Read a whole file, refusing one larger than `max` bytes. `Ok(None)` when it does not exist.
pub fn read_capped(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(path.display(), e)),
    };
    let mut buf = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::io(path.display(), e))?;
    if buf.len() as u64 > max {
        return Err(Error::Invalid(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(Some(buf))
}

/// A change to a persisted file that failed, with what it left behind. A caller that must not
/// act twice on one change (an enrollment that would otherwise reopen its link) tells the two
/// apart; others take the [`Error`] through `From`.
#[derive(Debug, thiserror::Error)]
pub enum Failed {
    /// Nothing was written: the file is as it was before.
    #[error("{0}")]
    Uncommitted(Error),
    /// The new file is in place (or may be): readers see it now, but a crash could still undo it.
    #[error("{0}; the change may have been kept")]
    Indeterminate(Error),
}

/// How a change to a persisted file ended: `Ok` when it is in place and durable.
pub type Commit = std::result::Result<(), Failed>;

/// An error raised before anything was written.
impl From<Error> for Failed {
    fn from(e: Error) -> Self {
        Failed::Uncommitted(e)
    }
}

impl From<Failed> for Error {
    fn from(f: Failed) -> Self {
        match f {
            Failed::Uncommitted(e) => e,
            Failed::Indeterminate(e) => Error::Io(format!("{e}; the change may have been kept")),
        }
    }
}

/// Write `bytes` to `path` through a temporary file in the same directory, fsync it, rename it
/// into place and fsync the directory, so a reader sees the old file or the new one, never part.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    Ok(replace(path, bytes, mode)?)
}

/// `write_atomic` with its outcome: a failure before the rename leaves the old file
/// ([`Failed::Uncommitted`]); one after it (the directory's sync) leaves the new file in place
/// but perhaps not durable ([`Failed::Indeterminate`]).
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> Commit {
    replace_with(path, bytes, mode, |dir| File::open(dir)?.sync_all())
}

fn replace_with(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    sync_dir: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Commit {
    let dir = path
        .parent()
        .ok_or_else(|| Error::Invalid(format!("{} has no parent", path.display())))?;
    let name = path
        .file_name()
        .ok_or_else(|| Error::Invalid(format!("{} has no file name", path.display())))?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        crate::ids::random_hex(6)
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| Error::io(tmp.display(), e))?;
    let written = (|| {
        f.write_all(bytes)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(Failed::Uncommitted(Error::io(path.display(), e)));
    }
    sync_dir(dir).map_err(|e| Failed::Indeterminate(Error::io(path.display(), e)))
}

/// `write_atomic` for a file its reader opens with `read_capped(path, max)`: bytes over `max`
/// are refused before anything is written, so every write this makes is one the reader accepts
/// and a refused write leaves the old file as it was. A format's limit is the one constant both
/// sides use.
pub fn write_capped(path: &Path, bytes: &[u8], mode: u32, max: u64) -> Result<()> {
    Ok(replace_capped(path, bytes, mode, max)?)
}

/// `write_capped` with its outcome, as [`replace`].
pub fn replace_capped(path: &Path, bytes: &[u8], mode: u32, max: u64) -> Commit {
    if bytes.len() as u64 > max {
        return Err(Failed::Uncommitted(Error::Invalid(format!(
            "{} would be {} bytes, more than the {max} it may hold",
            path.display(),
            bytes.len()
        ))));
    }
    replace(path, bytes, mode)
}

/// Rename `from` to `to` only when nothing is at `to` (`renameat2` with `RENAME_NOREPLACE`):
/// an `AlreadyExists` error otherwise, with both left as they were. A plain rename of a directory
/// replaces an empty directory already at `to`, which would orphan whatever another writer is
/// about to put in it.
pub fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated strings that live across the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Create `dir` and its parents with `mode` for any it creates.
pub fn ensure_dir(dir: &Path, mode: u32) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
        .map_err(|e| Error::io(dir.display(), e))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_roundtrip_and_cap() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.json");
        assert!(read_capped(&p, 10).unwrap().is_none());
        write_atomic(&p, b"hello", 0o600).unwrap();
        assert_eq!(read_capped(&p, 10).unwrap().unwrap(), b"hello");
        assert!(read_capped(&p, 4).is_err());
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // No temporary file is left behind.
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
        // A capped write refuses what its reader would refuse and keeps the old file.
        write_capped(&p, b"12345", 0o600, 5).unwrap();
        assert!(write_capped(&p, b"123456", 0o600, 5).is_err());
        assert_eq!(read_capped(&p, 5).unwrap().unwrap(), b"12345");
    }

    /// A directory moved into place never replaces one another writer made there first, even
    /// an empty one: that writer's files would land in an orphan.
    #[test]
    fn a_directory_put_in_place_never_replaces_one_already_there() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let theirs = d.path().join("status");
        let mine = d.path().join("status.tmp");
        fs::create_dir(&theirs).unwrap();
        fs::create_dir(&mine).unwrap();
        let before = fs::metadata(&theirs).unwrap().ino();
        let e = rename_noreplace(&mine, &theirs).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::metadata(&theirs).unwrap().ino(), before);
        assert!(mine.is_dir());
        fs::remove_dir(&theirs).unwrap();
        rename_noreplace(&mine, &theirs).unwrap();
        assert!(theirs.is_dir() && !mine.exists());
    }

    /// A failure before the rename leaves the old file and says so; one after it (the
    /// directory's sync) says the new file may be in place, and it is.
    #[test]
    fn a_failed_replace_says_whether_it_took_effect() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.json");
        write_atomic(&p, b"old", 0o600).unwrap();
        let e = replace_capped(&p, b"too long", 0o600, 3).unwrap_err();
        assert!(matches!(e, Failed::Uncommitted(_)), "{e}");
        let gone = d.path().join("missing").join("x.json");
        assert!(matches!(
            replace(&gone, b"new", 0o600),
            Err(Failed::Uncommitted(_))
        ));
        let e =
            replace_with(&p, b"new", 0o600, |_| Err(std::io::Error::other("no sync"))).unwrap_err();
        assert!(matches!(e, Failed::Indeterminate(_)), "{e}");
        assert_eq!(fs::read(&p).unwrap(), b"new");
        assert!(Error::from(e).to_string().contains("may have been kept"));
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }
}
