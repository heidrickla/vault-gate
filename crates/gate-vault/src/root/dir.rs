//! The root helper's own directory, `root_runs.state_dir`, and the one boundary that makes and
//! opens it.
//!
//! Setup provisions it ([`RootDir::provision`], as root); the helper and `approvers trust` open
//! it ([`RootDir::open`]). Both reach it the same way: from `/`, one name at a time, as written
//! in the configuration. Every directory on the way must be owned by root (or the helper's own
//! account) and writable by no other account or group, by its mode or by a POSIX ACL entry,
//! unless sticky. A symbolic link on the way is followed only when root (or that account) owns
//! it; its directory has already been checked, so no other account can replace it, and its
//! target is reached the same way. The directory itself is no link, is owned by the helper's
//! account with mode 0700, has no default ACL granting another account anything, and holds the
//! mark provisioning left in it. So no account but root can rename or replace any name on the
//! way to it or inside it, and every later lookup by its path reaches what was checked.
//!
//! Provisioning makes the directory, or takes one that exists only when it is empty or already
//! marked: it never changes the access of a directory someone else made, and never adopts
//! files it did not put there.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::Metadata;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use gate_core::{Error, Result};

/// The file provisioning leaves in the directory.
const MARK: &str = ".vault-gate-root";
/// Links followed on the way, as the kernel allows.
const MAX_LINKS: usize = 40;

#[derive(Debug, Clone)]
pub struct RootDir(PathBuf);

impl RootDir {
    /// Make the helper's directory (and any missing directory above it, mode 0755), or take an
    /// existing one that is empty or already provisioned, and mark it. Run as root by setup.
    pub fn provision(path: &Path) -> Result<RootDir> {
        reach(path, true)
    }

    /// Open the directory [`RootDir::provision`] made, refusing anything else.
    pub fn open(path: &Path) -> Result<RootDir> {
        reach(path, false)
    }

    /// The directory's path with every link resolved.
    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn join(&self, p: impl AsRef<Path>) -> PathBuf {
        self.0.join(p)
    }
}

fn reach(path: &Path, provision: bool) -> Result<RootDir> {
    let absolute = || {
        Error::Invalid(format!(
            "{}: the root helper's directory must be an absolute path",
            path.display()
        ))
    };
    let (Some(parent), Some(Component::Normal(name))) =
        (path.parent(), path.components().next_back())
    else {
        return Err(absolute());
    };
    if !path.is_absolute() {
        return Err(absolute());
    }
    let me = (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    );
    let dir = walk(parent, me, provision)?.join(name);
    if provision {
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(Error::io(dir.display(), e)),
        }
    }
    let m = match std::fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing(&dir)),
        Err(e) => return Err(Error::io(dir.display(), e)),
    };
    let refuse = |why: &str| Err(Error::Refused(format!("{} {why}", dir.display())));
    if !m.file_type().is_dir() {
        return refuse("is not a directory");
    }
    if m.uid() != me.0 {
        return refuse(
            "is not owned by root; the root helper keeps its copies only in a root-owned directory",
        );
    }
    if m.mode() & 0o7777 != 0o700 {
        return refuse(&format!(
            "has mode {:04o}, not 0700; vault-gate does not change the access of a directory it did not make",
            m.mode() & 0o7777
        ));
    }
    if acl_grants_others(&dir, DEFAULT_ACL, me, false)? {
        return refuse("has a default ACL that gives another account access to what is made in it");
    }
    let mark = dir.join(MARK);
    match std::fs::symlink_metadata(&mark) {
        Ok(m) if m.file_type().is_file() && m.uid() == me.0 => {}
        Ok(_) => return refuse(&format!("holds a {MARK} that root did not make")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !provision {
                return refuse(
                    "was not made by setup; sudo vault-gate setup --piece root-runs makes it",
                );
            }
            let mut entries = std::fs::read_dir(&dir).map_err(|e| Error::io(dir.display(), e))?;
            if entries.next().is_some() {
                return refuse(
                    "already holds files vault-gate did not put there; choose an empty or new directory for root_runs.state_dir",
                );
            }
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&mark)
                .and_then(|f| f.sync_all())
                .and_then(|()| std::fs::File::open(&dir)?.sync_all())
                .map_err(|e| Error::io(mark.display(), e))?;
        }
        Err(e) => return Err(Error::io(mark.display(), e)),
    }
    Ok(RootDir(dir))
}

/// Reach `path` from `/` a name at a time, checking each directory and each link on the way;
/// returns the path with its links resolved. Provisioning makes a missing directory (0755).
fn walk(path: &Path, me: (u32, u32), provision: bool) -> Result<PathBuf> {
    let mut todo: VecDeque<OsString> = names(path);
    let mut at = PathBuf::from("/");
    check_dir(&at, &meta(&at)?, me)?;
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        if name == ".." {
            // `at` has no links in it, so its parent is the directory checked before it.
            at.pop();
            continue;
        }
        let next = at.join(&name);
        let m = match std::fs::symlink_metadata(&next) {
            Err(e) if provision && e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .mode(0o755)
                    .create(&next)
                    .map_err(|e| Error::io(next.display(), e))?;
                meta(&next)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing(&next)),
            other => other.map_err(|e| Error::io(next.display(), e))?,
        };
        if m.file_type().is_symlink() {
            // Its directory is checked, so only its owner (in a sticky directory) could replace it.
            if m.uid() != 0 && m.uid() != me.0 {
                return Err(Error::Refused(format!(
                    "{} is a link another account owns and can replace; the root helper's directory is reached only through links root owns",
                    next.display()
                )));
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(Error::Invalid(format!(
                    "{}: too many links on the way",
                    path.display()
                )));
            }
            let target = std::fs::read_link(&next).map_err(|e| Error::io(next.display(), e))?;
            if target.is_absolute() {
                at = PathBuf::from("/");
            }
            for n in names(&target).into_iter().rev() {
                todo.push_front(n);
            }
            continue;
        }
        check_dir(&next, &m, me)?;
        at = next;
    }
    Ok(at)
}

fn missing(p: &Path) -> Error {
    Error::NotFound(format!(
        "{} does not exist; sudo vault-gate setup --piece root-runs makes the root helper's directory",
        p.display()
    ))
}

/// The names of a path, `..` kept, `.` and the root dropped.
fn names(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some("..".into()),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

fn meta(p: &Path) -> Result<Metadata> {
    std::fs::symlink_metadata(p).map_err(|e| Error::io(p.display(), e))
}

/// A directory on the way: one only root (or `me`, the helper's own account and group) can
/// change entries of: owned by one of them, writable by its group only when that group is
/// root's or `me`'s, by others only when sticky (others then cannot rename what they do not
/// own), and by no named account or group of its ACL but those.
fn check_dir(p: &Path, m: &Metadata, me: (u32, u32)) -> Result<()> {
    let sticky = m.mode() & 0o1000 != 0;
    let ok = m.file_type().is_dir()
        && (m.uid() == 0 || m.uid() == me.0)
        && (m.mode() & 0o020 == 0 || m.gid() == 0 || m.gid() == me.1 || sticky)
        && (m.mode() & 0o002 == 0 || sticky)
        && (sticky || !acl_grants_others(p, ACCESS_ACL, me, true)?);
    if !ok {
        return Err(Error::Refused(format!(
            "{} can be changed by an account other than root; the root helper keeps its copies only below directories root alone can change",
            p.display()
        )));
    }
    Ok(())
}

const ACCESS_ACL: &str = "system.posix_acl_access";
const DEFAULT_ACL: &str = "system.posix_acl_default";

/// Whether the POSIX ACL `name` of `p` has a named user or group entry for an account other
/// than root or `me`: with write permission (through the mask) when `write`, else at all.
fn acl_grants_others(p: &Path, name: &str, me: (u32, u32), write: bool) -> Result<bool> {
    let mut buf = vec![0u8; 64 * 1024];
    let n = match rustix::fs::lgetxattr(p, name, &mut buf[..]) {
        Ok(n) => n,
        Err(e) if e == rustix::io::Errno::NODATA || e == rustix::io::Errno::OPNOTSUPP => {
            return Ok(false);
        }
        Err(e) => return Err(Error::io(p.display(), e)),
    };
    let entries = acl_entries(&buf[..n])
        .ok_or_else(|| Error::Invalid(format!("{}: an ACL vault-gate cannot read", p.display())))?;
    // The mask caps every named entry; with none, there are no named entries.
    let mask = entries
        .iter()
        .find(|e| e.0 == ACL_MASK)
        .map_or(0o7, |e| e.1);
    Ok(entries.iter().any(|&(tag, perm, id)| {
        let other = match tag {
            ACL_USER => id != 0 && id != me.0,
            ACL_GROUP => id != 0 && id != me.1,
            _ => false,
        };
        other && (!write || perm & mask & 0o2 != 0)
    }))
}

const ACL_USER: u16 = 0x02;
const ACL_GROUP: u16 = 0x08;
const ACL_MASK: u16 = 0x10;

/// The (tag, permissions, id) entries of an ACL in the kernel's xattr form: a version 2 header,
/// then eight bytes an entry.
fn acl_entries(b: &[u8]) -> Option<Vec<(u16, u16, u32)>> {
    let (head, rest) = b.split_at_checked(4)?;
    if u32::from_le_bytes(head.try_into().ok()?) != 2 {
        return None;
    }
    let (entries, []) = rest.as_chunks::<8>() else {
        return None;
    };
    Some(
        entries
            .iter()
            .map(|&[t0, t1, p0, p1, i0, i1, i2, i3]| {
                (
                    u16::from_le_bytes([t0, t1]),
                    u16::from_le_bytes([p0, p1]),
                    u32::from_le_bytes([i0, i1, i2, i3]),
                )
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path, m: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }

    /// An ACL in the kernel's form, entries in tag order: the owner, named (tag, id, perm)
    /// entries, the owning group, the mask and others.
    fn acl(named: &[(u16, u32, u16)], mask: u16) -> Vec<u8> {
        let mut entries = vec![
            (0x01, u32::MAX, 0o7),
            (0x04, u32::MAX, 0o5),
            (ACL_MASK, u32::MAX, mask),
            (0x20, u32::MAX, 0o5),
        ];
        entries.extend_from_slice(named);
        entries.sort();
        let mut b = 2u32.to_le_bytes().to_vec();
        for (tag, id, perm) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&perm.to_le_bytes());
            b.extend_from_slice(&id.to_le_bytes());
        }
        b
    }

    #[test]
    fn provision_makes_marks_and_open_needs_it() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lib").join("root");
        // Not made yet: the helper does not make it.
        assert!(matches!(RootDir::open(&p), Err(Error::NotFound(_))));
        assert!(!p.exists());
        let r = RootDir::provision(&p).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o7777, 0o700);
        assert!(r.join(MARK).is_file());
        RootDir::open(&p).unwrap();
        // Again is harmless, and keeps what the helper put there.
        std::fs::write(r.join("approvers.json"), "{}").unwrap();
        RootDir::provision(&p).unwrap();
        assert!(r.join("approvers.json").exists());
        assert!(RootDir::open(Path::new("relative/root")).is_err());
        assert!(RootDir::provision(&d.path().join("x").join("..")).is_err());
    }

    /// An existing directory someone else made is neither changed nor adopted: one with other
    /// files in it, or a wider mode, is refused as it is.
    #[test]
    fn an_existing_directory_is_not_adopted_or_changed() {
        let d = tempfile::tempdir().unwrap();
        let shared = d.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        mode(&shared, 0o700);
        std::fs::write(shared.join("theirs"), "x").unwrap();
        assert!(matches!(
            RootDir::provision(&shared),
            Err(Error::Refused(_))
        ));
        assert!(!shared.join(MARK).exists());
        assert!(RootDir::open(&shared).is_err());
        let wide = d.path().join("wide");
        std::fs::create_dir(&wide).unwrap();
        mode(&wide, 0o755);
        assert!(RootDir::provision(&wide).is_err());
        assert_eq!(std::fs::metadata(&wide).unwrap().mode() & 0o7777, 0o755);
        // An empty one is taken.
        let empty = d.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        mode(&empty, 0o700);
        RootDir::provision(&empty).unwrap();
        RootDir::open(&empty).unwrap();
    }

    /// A directory another account can write, on the way or through a link, is refused; a
    /// sticky one is not; the directory itself is no link.
    #[test]
    fn the_way_is_one_only_root_can_change() {
        let d = tempfile::tempdir().unwrap();
        let open = d.path().join("shared");
        std::fs::create_dir(&open).unwrap();
        mode(&open, 0o777);
        let e = RootDir::provision(&open.join("root")).unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e}");
        assert!(!open.join("root").exists());
        // Sticky, as /tmp: others cannot rename what they do not own.
        mode(&open, 0o1777);
        RootDir::provision(&open.join("root")).unwrap();
        // The directory itself must be a directory, not a link to one.
        let good = d.path().join("good");
        RootDir::provision(&good).unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(RootDir::open(&link).is_err());
        // A link on the way, in a directory another account can write: they could point it
        // anywhere after the check. Resolving it first would check only where it points now.
        let alias_dir = d.path().join("writable");
        std::fs::create_dir(&alias_dir).unwrap();
        let parent = d.path().join("parent");
        RootDir::provision(&parent.join("root")).unwrap();
        std::os::unix::fs::symlink(&parent, alias_dir.join("p")).unwrap();
        mode(&alias_dir, 0o777);
        let e = RootDir::open(&alias_dir.join("p").join("root")).unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e}");
        // The same link in a directory only its owner can change is followed.
        mode(&alias_dir, 0o755);
        let r = RootDir::open(&alias_dir.join("p").join("root")).unwrap();
        assert_eq!(r.path(), parent.join("root"));
    }

    /// A named ACL entry can let another account write a directory whose mode looks safe.
    #[test]
    fn an_acl_that_lets_another_account_write_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let up = d.path().join("up");
        std::fs::create_dir(&up).unwrap();
        mode(&up, 0o755);
        let stranger = 54_321;
        let set = rustix::fs::setxattr(
            &up,
            ACCESS_ACL,
            &acl(&[(ACL_USER, stranger, 0o7)], 0o7),
            rustix::fs::XattrFlags::empty(),
        );
        if set.is_err() {
            eprintln!("this filesystem takes no ACL ({set:?}); the check is not exercised here");
            return;
        }
        let e = RootDir::provision(&up.join("root")).unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e}");
        // Read only, or capped by the mask: nobody else can write.
        for (perm, mask) in [(0o5, 0o7), (0o7, 0o5)] {
            rustix::fs::setxattr(
                &up,
                ACCESS_ACL,
                &acl(&[(ACL_USER, stranger, perm)], mask),
                rustix::fs::XattrFlags::empty(),
            )
            .unwrap();
            RootDir::provision(&up.join("root")).unwrap();
        }
        // A default ACL on the directory itself would hand what the helper makes to another.
        let own = d.path().join("own");
        std::fs::create_dir(&own).unwrap();
        mode(&own, 0o700);
        rustix::fs::setxattr(
            &own,
            DEFAULT_ACL,
            &acl(&[(ACL_GROUP, stranger, 0o4)], 0o4),
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        assert!(RootDir::provision(&own).is_err());
    }
}
