//! Applying a confirmed plan, setup's or tighten's, as one transaction: a lock against a second
//! run, a journal saved before the first change, the plan's actions in order, a check before
//! the change is kept, and recovery from the journal after a failed or interrupted run.
//!
//! The journal records every path the plan replaces or removes before anything is copied or
//! moved, and every host command's undo before the command runs. A file other accounts may
//! read is copied into the journal; a credential (a file only its owner may read) is never
//! copied: it is moved aside, next to itself, and stays the one plaintext it always was. It
//! goes back in place if the run is undone, and is deleted only once the run is committed,
//! after the new configuration was started and checked. Committing marks the journal first and
//! then deletes the credentials moved aside, so a stop in between is finished by the next run.
//! The service account, when the run creates it, is part of the run: its removal is journaled
//! before it is made. So are the owner and mode of each directory and file the plan sets them
//! on, the DNS pin the plan takes, and a readiness check's throwaway client and key line. Only a
//! pending run's journal is ever read again, so a settled run's folder is removed (with any
//! other no pending mark names). An undo stays pending until it is verified: every host change
//! reversed, every file back, and a service that was running answering again; until then the
//! next run tries again.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use gate_core::config::Config;
use gate_core::{Error, Result};
use serde::{Deserialize, Serialize};

use super::answers::{UNLOCK_CRED, UNLOCK_FILE};
use super::plan::{Action, Contents, Owners, Plan, Ready, Who, health_url, under, write_action};
use crate::sys::{self, Probe, System};
use crate::templates;

pub const LOCK: &str = "/run/lock/vault-gate-setup.lock";
const PENDING: &str = ".setup-pending";

/// Hold this for the whole run; a second setup or tighten is refused while it is held.
pub fn lock(root: &Path) -> Result<File> {
    let p = under(root, Path::new(LOCK));
    if let Some(dir) = p.parent() {
        gate_core::fsio::ensure_dir(dir, 0o755)?;
    }
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&p)
        .map_err(|e| Error::io(p.display(), e))?;
    f.try_lock().map_err(|_| {
        Error::Conflict(
            "another vault-gate setup or tighten is running; let it finish first".into(),
        )
    })?;
    Ok(f)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    path: PathBuf,
    existed: bool,
    /// For a symlink: where it pointed.
    link: Option<PathBuf>,
    /// A copy's name in the journal directory, for a file that is not a credential.
    copy: Option<String>,
    /// Where a credential was moved aside, in its own directory.
    aside: Option<PathBuf>,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// The owner and mode of a path the plan sets them on (a directory it makes or a file it hands
/// to an account), as they were before the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Meta {
    path: PathBuf,
    existed: bool,
    dir: bool,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// How to reverse a host-side change the run made besides its files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Undo {
    Run(Vec<String>),
    /// A client registered for a readiness check.
    RemoveClient {
        registry: PathBuf,
        name: String,
    },
    /// A line a readiness check put in an `authorized_keys` file.
    RemoveLine {
        path: PathBuf,
        line: String,
    },
    /// The service account (and its group) the run created. What the account came to own under
    /// `trees` goes to root first, so no file is left with an owner nobody has, or with one a
    /// later account reusing its id would get; the next setup gives it back to the new account.
    RemoveAccount {
        name: String,
        trees: Vec<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Journal {
    was_active: bool,
    was_enabled: bool,
    /// Where the earlier configuration answered, to check it after an undo.
    health: String,
    saved: Vec<Saved>,
    meta: Vec<Meta>,
    undo: Vec<Undo>,
    committed: bool,
    /// An undo put every file and host change back, and only the service's check failed.
    restored: bool,
}

/// An open journal: where it is and what it holds.
struct Run {
    dir: PathBuf,
    journal: Journal,
}

impl Run {
    fn write(&self) -> Result<()> {
        write_journal(&self.dir, &self.journal)
    }

    /// Record an undo before the change it reverses is made.
    fn will(&mut self, u: Undo) -> Result<()> {
        self.journal.undo.push(u);
        self.write()
    }
}

fn write_journal(dir: &Path, j: &Journal) -> Result<()> {
    let text = serde_json::to_vec_pretty(j).map_err(|e| Error::Invalid(e.to_string()))?;
    gate_core::fsio::write_atomic(&dir.join("journal.json"), &text, 0o600)
}

fn read_journal(dir: &Path) -> Result<Journal> {
    let text = fs::read(dir.join("journal.json")).map_err(|e| Error::io(dir.display(), e))?;
    serde_json::from_slice(&text)
        .map_err(|e| Error::Invalid(format!("the setup journal is unreadable: {e}")))
}

fn pending_path(root: &Path, config_dir: &Path) -> PathBuf {
    under(root, config_dir).join(PENDING)
}

/// Whether an earlier run stopped before it finished.
pub fn pending(root: &Path, config_dir: &Path) -> bool {
    pending_path(root, config_dir).is_file()
}

/// Whether the pending run was committed and only its clean-up is left.
pub fn pending_committed(root: &Path, config_dir: &Path) -> Result<bool> {
    Ok(read_journal(&journal_dir(root, config_dir)?)?.committed)
}

/// Whether the pending run's undo put every file and host change back and only the service's
/// check is left: the earlier files are in place, and keeping them is the person's choice.
pub fn pending_restored(root: &Path, config_dir: &Path) -> Result<bool> {
    Ok(read_journal(&journal_dir(root, config_dir)?)?.restored)
}

/// Keep what an undo put back without the service answering (see [`pending_restored`]): the
/// person's choice, after the undo's own check failed. Refused for any other pending run.
pub fn keep_restored(root: &Path, config_dir: &Path) -> Result<()> {
    if !pending_restored(root, config_dir)? {
        return Err(Error::Refused(
            "the earlier run's undo has not put everything back yet".into(),
        ));
    }
    settle(root, config_dir)
}

fn journal_dir(root: &Path, config_dir: &Path) -> Result<PathBuf> {
    let p = pending_path(root, config_dir);
    let name = fs::read_to_string(&p).map_err(|e| Error::io(p.display(), e))?;
    let name = name.trim();
    if !name.starts_with("before-setup-")
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err(Error::Invalid(format!(
            "{} does not name a setup journal",
            p.display()
        )));
    }
    Ok(under(root, config_dir).join(name))
}

/// Whether a file is a credential: the unlock file or credential, or anything no group or other
/// can read. A credential is moved aside, never copied.
fn holds_credential(path: &Path, mode: u32) -> bool {
    path == Path::new(UNLOCK_FILE) || path == Path::new(UNLOCK_CRED) || mode & 0o077 == 0
}

/// Record every path the plan replaces or removes, mark the run pending, then copy or move
/// each one aside: the journal names every copy and every credential moved aside before it
/// exists.
fn save(
    root: &Path,
    plan: &Plan,
    was_active: bool,
    was_enabled: bool,
    health: String,
) -> Result<Run> {
    let config_dir = &plan.config.paths.config_dir;
    let base = under(root, config_dir);
    gate_core::fsio::ensure_dir(&base, 0o755)?;
    if pending(root, config_dir) {
        // The callers finish an earlier run first; a second mark would lose its journal.
        return Err(Error::Conflict(
            "an earlier setup or tighten is still pending; finish or undo it first".into(),
        ));
    }
    let name = format!("before-setup-{}", gate_core::ids::random_hex(6));
    let dir = base.join(&name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| Error::io(dir.display(), e))?;
    let mut saved = Vec::new();
    for (i, path) in plan.touched().into_iter().enumerate() {
        let p = under(root, &path);
        let mut entry = Saved {
            path: path.clone(),
            existed: false,
            link: None,
            copy: None,
            aside: None,
            mode: 0,
            uid: 0,
            gid: 0,
        };
        if let Ok(m) = fs::symlink_metadata(&p) {
            entry.existed = true;
            entry.uid = m.uid();
            entry.gid = m.gid();
            if m.file_type().is_symlink() {
                entry.link = Some(fs::read_link(&p).map_err(|e| Error::io(p.display(), e))?);
            } else {
                entry.mode = m.mode() & 0o7777;
                if holds_credential(&path, m.mode()) {
                    let file = path.file_name().map(|n| n.to_string_lossy().into_owned());
                    let aside = format!(".{}.{name}", file.unwrap_or_default());
                    entry.aside = Some(path.with_file_name(aside));
                } else {
                    entry.copy = Some(format!("{i}"));
                }
            }
        }
        saved.push(entry);
    }
    let meta = plan
        .owned()
        .into_iter()
        .map(|path| {
            let m = fs::symlink_metadata(under(root, &path)).ok();
            Meta {
                existed: m.is_some(),
                dir: m.as_ref().is_some_and(|m| m.is_dir()),
                mode: m.as_ref().map_or(0, |m| m.mode() & 0o7777),
                uid: m.as_ref().map_or(0, MetadataExt::uid),
                gid: m.as_ref().map_or(0, MetadataExt::gid),
                path,
            }
        })
        .collect();
    let run = Run {
        dir: dir.clone(),
        journal: Journal {
            was_active,
            was_enabled,
            health,
            saved,
            meta,
            undo: Vec::new(),
            committed: false,
            restored: false,
        },
    };
    run.write()?;
    gate_core::fsio::write_atomic(&pending_path(root, config_dir), name.as_bytes(), 0o600)?;
    for s in &run.journal.saved {
        let p = under(root, &s.path);
        if let Some(copy) = &s.copy {
            let bytes = fs::read(&p).map_err(|e| Error::io(p.display(), e))?;
            gate_core::fsio::write_atomic(&dir.join(copy), &bytes, 0o600)?;
        }
        if let Some(aside) = &s.aside {
            fs::rename(&p, under(root, aside)).map_err(|e| Error::io(p.display(), e))?;
        }
    }
    Ok(run)
}

fn remove_if_present(p: &Path) -> Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io(p.display(), e)),
    }
}

/// The metadata of `p` without following a link: `None` only when nothing is there. Any other
/// error (a path that cannot be read) is an error, never taken for absence.
fn metadata_if_present(p: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(p.display(), e)),
    }
}

/// Stop the service before the undo. A stop that fails counts unless systemd is seen to have the
/// unit not running (it refuses to stop a unit it has not loaded, as before a first run installed
/// one); a state that cannot be read counts as well.
fn stop_service(sys: &mut dyn System) -> Result<()> {
    let Err(e) = sys.run(
        &sys::argv(&["systemctl", "stop", templates::UNIT_NAME]),
        None,
    ) else {
        return Ok(());
    };
    let state = sys
        .run(
            &sys::argv(&[
                "systemctl",
                "show",
                "--property=ActiveState",
                "--value",
                templates::UNIT_NAME,
            ]),
            None,
        )
        .map_err(|o| Error::Backend(format!("{e}, and the unit's state cannot be read: {o}")))?;
    match state.trim() {
        "inactive" | "failed" => Ok(()),
        other => Err(Error::Backend(format!("{e}, and the unit is {other:?}"))),
    }
}

/// Undo the pending run: stop the service, reverse its host commands (a unit the run enabled is
/// disabled again here, while the run's unit file is still in place) and readiness clients, then
/// put back every saved path and the owner and mode of every path the plan set them on, reload
/// systemd, and return the service to its earlier state. A service that was running must answer
/// again where the earlier configuration answered. The run is settled only when all of that
/// holds: a step that fails, or a saved copy or path that cannot be read, keeps it pending, the
/// error says what is left, and the next run tries the undo again. `chown` restores owners too.
pub fn restore(root: &Path, config_dir: &Path, sys: &mut dyn System, chown: bool) -> Result<()> {
    let dir = journal_dir(root, config_dir)?;
    let mut j = read_journal(&dir)?;
    if j.restored {
        // Each attempt finds out again whether only the service is missing.
        j.restored = false;
        write_journal(&dir, &j)?;
    }
    let mut failed = Vec::new();
    if let Err(e) = stop_service(sys) {
        failed.push(e.to_string());
    }
    for u in j.undo.iter().rev() {
        let r = match u {
            Undo::Run(argv) => sys.run(argv, None).map(|_| ()),
            Undo::RemoveAccount { name, trees } => remove_account(root, name, trees, sys, chown),
            Undo::RemoveClient { registry, name } => {
                match gate_server::clients::Registry::open(&under(root, registry))
                    .and_then(|r| r.remove(name))
                {
                    Err(Error::NotFound(_)) => Ok(()),
                    r => r,
                }
            }
            Undo::RemoveLine { path, line } => remove_key_line(&under(root, path), line),
        };
        if let Err(e) = r {
            failed.push(e.to_string());
        }
    }
    for s in &j.saved {
        let p = under(root, &s.path);
        if let Some(aside) = &s.aside {
            let aside = under(root, aside);
            // Not there: an earlier undo put it back, or the save stopped before moving it.
            if metadata_if_present(&aside)?.is_some() {
                remove_if_present(&p)?;
                fs::rename(&aside, &p).map_err(|e| Error::io(p.display(), e))?;
            }
            continue;
        }
        if let Some(copy) = &s.copy {
            let copy = dir.join(copy);
            let bytes = match fs::read(&copy) {
                Ok(b) => b,
                // A copy the save never wrote: the run stopped in its save, before any change.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::io(copy.display(), e)),
            };
            gate_core::fsio::write_atomic(&p, &bytes, s.mode)?;
            if chown {
                std::os::unix::fs::chown(&p, Some(s.uid), Some(s.gid))
                    .map_err(|e| Error::io(p.display(), e))?;
            }
            fs::set_permissions(&p, fs::Permissions::from_mode(s.mode))
                .map_err(|e| Error::io(p.display(), e))?;
            continue;
        }
        remove_if_present(&p)?;
        if let Some(target) = &s.link {
            std::os::unix::fs::symlink(target, &p).map_err(|e| Error::io(p.display(), e))?;
        }
    }
    for m in j.meta.iter().rev() {
        put_back(&under(root, &m.path), m, chown)?;
    }
    if let Err(e) = sys.run(&sys::argv(&["systemctl", "daemon-reload"]), None) {
        failed.push(e.to_string());
    }
    let back = if j.was_active {
        // The run's own restart and the stop above count against the unit's start limit;
        // a few failed runs in a row would otherwise leave systemd refusing this start.
        let _ = sys.run(
            &sys::argv(&["systemctl", "reset-failed", templates::UNIT_NAME]),
            None,
        );
        sys.run(
            &sys::argv(&["systemctl", "start", templates::UNIT_NAME]),
            None,
        )
        .and_then(|_| {
            sys.probe(&Probe::Healthy {
                url: j.health.clone(),
                timeout: Duration::from_secs(30),
            })
        })
    } else {
        Ok(())
    };
    if !failed.is_empty() {
        let service = match &back {
            Ok(()) if j.was_active => " The service answers again.",
            Ok(()) => "",
            Err(_) => " The service did not come back either.",
        };
        return Err(Error::Backend(format!(
            "the earlier files are back, but a host step of the undo failed: {}.{service} The undo stays pending: fix that, then run the command again to finish it",
            failed.join("; ")
        )));
    }
    if let Err(e) = back {
        j.restored = true;
        write_journal(&dir, &j)?;
        return Err(Error::Backend(format!(
            "the earlier files are back, but the service did not come back with them: {e}. The undo stays pending: once the service runs (journalctl -u vault-gate), run the command again and it checks it again; in a terminal, setup and tighten can also keep the earlier files as they are"
        )));
    }
    settle(root, config_dir)
}

/// Give a path the owner (`chown`) and mode it had before the run; a directory the run made
/// goes again when nothing is in it. Done through a descriptor that does not follow a link, as
/// the run set them.
fn put_back(p: &Path, m: &Meta, chown: bool) -> Result<()> {
    let Some(now) = metadata_if_present(p)? else {
        return Ok(());
    };
    if !m.existed {
        if now.is_dir() {
            match fs::remove_dir(p) {
                // Not empty: something else is in it now, and stays.
                Err(e) if e.kind() != std::io::ErrorKind::DirectoryNotEmpty => {
                    return Err(Error::io(p.display(), e));
                }
                _ => {}
            }
        }
        return Ok(());
    }
    if now.file_type().is_symlink() || now.is_dir() != m.dir {
        return Ok(());
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
        .map_err(|e| Error::io(p.display(), e))?;
    if chown {
        std::os::unix::fs::fchown(&f, Some(m.uid), Some(m.gid))
            .map_err(|e| Error::io(p.display(), e))?;
    }
    f.set_permissions(fs::Permissions::from_mode(m.mode))
        .map_err(|e| Error::io(p.display(), e))
}

/// Finish a run that stopped: one that was committed has only its clean-up left; any other is
/// undone. Returns whether it was undone.
pub fn recover(root: &Path, config_dir: &Path, sys: &mut dyn System) -> Result<bool> {
    if pending_committed(root, config_dir)? {
        settle(root, config_dir)?;
        return Ok(false);
    }
    restore(root, config_dir, sys, root == Path::new("/"))?;
    Ok(true)
}

/// Keep the run: mark the journal committed, then settle it. The configuration now committed
/// decides which notification channels keep a delivery status.
fn commit(root: &Path, plan: &Plan, run: &mut Run) -> Result<()> {
    run.journal.committed = true;
    run.write()?;
    settle(root, &plan.config.paths.config_dir)?;
    crate::wire::retire_notify_status(&rooted(&plan.config, root));
    Ok(())
}

/// Delete every credential the pending run moved aside that is still aside, drop the pending
/// mark, then remove the run's journal folder with any other finished one. Idempotent: a stop
/// before the folders go leaves them for the next run's settle.
fn settle(root: &Path, config_dir: &Path) -> Result<()> {
    let dir = journal_dir(root, config_dir)?;
    for s in read_journal(&dir)?.saved {
        if let Some(aside) = &s.aside {
            remove_if_present(&under(root, aside))?;
        }
    }
    remove_if_present(&pending_path(root, config_dir))?;
    remove_finished(root, config_dir)
}

/// Remove every `before-setup-*` folder the pending mark does not name. Only the pending run's
/// journal is ever read again (to undo or finish the run, and by doctor); any other is a settled
/// run's, or one whose save stopped before it marked the run pending, when nothing had changed
/// yet. Runs with the lock held, so no other run is between its save and its mark. With a mark
/// that names no journal, nothing is removed.
fn remove_finished(root: &Path, config_dir: &Path) -> Result<()> {
    let keep = if pending(root, config_dir) {
        match journal_dir(root, config_dir) {
            Ok(dir) => Some(dir),
            Err(_) => return Ok(()),
        }
    } else {
        None
    };
    let base = under(root, config_dir);
    let entries = match fs::read_dir(&base) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io(base.display(), e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| Error::io(base.display(), e))?;
        let path = entry.path();
        // The entry's own type: a link named like a journal is not followed, and not removed.
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        if !is_dir
            || !entry
                .file_name()
                .to_string_lossy()
                .starts_with("before-setup-")
            || keep.as_deref() == Some(path.as_path())
        {
            continue;
        }
        fs::remove_dir_all(&path).map_err(|e| Error::io(path.display(), e))?;
    }
    Ok(())
}

/// Create the service account a plan asks for, as part of the run: its removal is journaled
/// before `useradd` runs, so an undo, after a failure or a stop, removes it again. An account
/// that exists already (made after the plan was) is not the run's, and stays.
fn create_account(
    plan: &Plan,
    name: &str,
    home: &Path,
    root: &Path,
    sys: &mut dyn System,
    run: &mut Run,
) -> Result<()> {
    if sys::account(root, name).is_some() {
        return Ok(());
    }
    run.will(Undo::RemoveAccount {
        name: name.to_string(),
        trees: vec![
            plan.config.paths.config_dir.clone(),
            plan.config.paths.state_dir.clone(),
        ],
    })?;
    sys.run(
        &[
            "useradd".into(),
            "--system".into(),
            "--user-group".into(),
            "--home-dir".into(),
            home.display().to_string(),
            "--no-create-home".into(),
            "--shell".into(),
            "/usr/sbin/nologin".into(),
            name.to_string(),
        ],
        None,
    )
    .map(|_| ())
}

/// Undo [`create_account`]: give root what the account owns under `trees` (`chown`: on the
/// host), then remove the account and the group `useradd --user-group` made with it. An
/// account that is not there (its `useradd` failed) needs nothing.
fn remove_account(
    root: &Path,
    name: &str,
    trees: &[PathBuf],
    sys: &mut dyn System,
    chown: bool,
) -> Result<()> {
    let Some((uid, gid)) = sys::account(root, name) else {
        return Ok(());
    };
    if chown {
        for t in trees {
            give_root(&under(root, t), uid, gid)?;
        }
    }
    sys.run(&sys::argv(&["userdel", name]), None)?;
    // userdel removes the user's own group only where USERGROUPS_ENAB says so.
    if sys::group(root, name).is_some() {
        sys.run(&sys::argv(&["groupdel", name]), None)?;
    }
    Ok(())
}

/// Hand `path` and everything under it that `uid` or `gid` owns to root, links included and
/// never followed.
fn give_root(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let Some(m) = metadata_if_present(path)? else {
        return Ok(());
    };
    let owner = (m.uid() == uid).then_some(0);
    let group = (m.gid() == gid).then_some(0);
    if owner.is_some() || group.is_some() {
        std::os::unix::fs::lchown(path, owner, group).map_err(|e| Error::io(path.display(), e))?;
    }
    if m.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| Error::io(path.display(), e))? {
            let entry = entry.map_err(|e| Error::io(path.display(), e))?;
            give_root(&entry.path(), uid, gid)?;
        }
    }
    Ok(())
}

/// Apply the plan on this host (`root` is `/` except in tests). The service's state is taken
/// before anything changes; `check` runs after every action and before the run is kept. On any
/// failure after the journal is saved, everything is put back before the error is returned.
pub fn apply(
    plan: &Plan,
    root: &Path,
    sys: &mut dyn System,
    owners: Option<Owners>,
    health_timeout: Duration,
    check: &mut dyn FnMut(&mut dyn System) -> Result<()>,
) -> Result<()> {
    let (was_active, was_enabled) = sys::unit_state(sys, templates::UNIT_NAME);
    let config_dir = plan.config.paths.config_dir.clone();
    let before = Config::load(&under(root, &plan.config_path))?;
    let mut run = save(root, plan, was_active, was_enabled, health_url(&before))?;
    let mut owners = owners;
    let result = (|| -> Result<()> {
        // The account first: the files after it go to it.
        for a in &plan.actions {
            if let Action::User { name, home } = a {
                create_account(plan, name, home, root, sys, &mut run)?;
            }
        }
        if owners.is_none() && root == Path::new("/") {
            owners = lookup_owners(root);
        }
        for a in &plan.actions {
            act(plan, a, root, sys, owners, health_timeout, &mut run)?;
        }
        check(sys)
    })();
    match result {
        Ok(()) => commit(root, plan, &mut run),
        // On the host owners are always put back, also when the run stopped before it knew
        // the service account's.
        Err(e) => match restore(
            root,
            &config_dir,
            sys,
            owners.is_some() || root == Path::new("/"),
        ) {
            Ok(()) => Err(Error::Backend(format!(
                "{e}\nThe earlier files and service state were restored."
            ))),
            Err(r) => Err(Error::Backend(format!("{e}\n{r}"))),
        },
    }
}

/// [`apply`] with the change's audit record as the last step before it is kept: a change that
/// cannot be recorded is undone like any other failure, so every change in force has its record.
/// The record goes to the log the new configuration names (under `root`, and to its syslog
/// server); on the host, a log the record creates goes to the service account, which appends to
/// it from then on.
pub fn apply_recorded(
    plan: &Plan,
    root: &Path,
    sys: &mut dyn System,
    owners: Option<Owners>,
    health_timeout: Duration,
    (event, detail): (&str, serde_json::Value),
    check: &mut dyn FnMut(&mut dyn System) -> Result<()>,
) -> Result<()> {
    let log =
        gate_core::audit::Audit::forwarded(under(root, &plan.config.audit_path()), &plan.config);
    apply(plan, root, sys, owners, health_timeout, &mut |s| {
        check(s)?;
        log.log(event, "cli", None, detail.clone()).map_err(|e| {
            Error::Backend(format!(
                "the change's audit record could not be written, so the change is not kept: {e}"
            ))
        })?;
        if root == Path::new("/") {
            sys::fix_state_owners(&plan.config)?;
        }
        Ok(())
    })
}

/// Carry out one action of the plan.
fn act(
    plan: &Plan,
    a: &Action,
    root: &Path,
    sys: &mut dyn System,
    owners: Option<Owners>,
    health_timeout: Duration,
    run: &mut Run,
) -> Result<()> {
    match a {
        Action::User { .. } => Ok(()),
        Action::EncryptCredential { path, secret } => {
            let p = under(root, path);
            let file = p.display().to_string();
            sys.run(
                &sys::argv(&["systemd-creds", "encrypt", "--name=unlock", "-", &file]),
                Some(secret.as_bytes()),
            )?;
            if p.exists() {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600))
                    .map_err(|e| Error::io(p.display(), e))?;
            }
            // The credential must give back the secret before anything relies on it.
            let back = zeroize::Zeroizing::new(sys.run(
                &sys::argv(&["systemd-creds", "decrypt", "--name=unlock", &file, "-"]),
                None,
            )?);
            if back.as_bytes() != secret.as_bytes() {
                return Err(Error::Backend(format!(
                    "{file} does not decrypt to the secret it was made from"
                )));
            }
            Ok(())
        }
        Action::File {
            path,
            contents: Contents::Secret(secret),
            ..
        } => {
            write_action(a, root, owners)?;
            let p = under(root, path);
            let back =
                zeroize::Zeroizing::new(fs::read(&p).map_err(|e| Error::io(p.display(), e))?);
            if back.as_slice() != secret.as_bytes() {
                return Err(Error::Backend(format!(
                    "{} does not hold the secret just written",
                    path.display()
                )));
            }
            Ok(())
        }
        Action::Command { argv, undo } => {
            if let Some(u) = undo {
                run.will(Undo::Run(u.clone()))?;
            }
            sys.run(argv, None).map(|_| ())
        }
        Action::Enable => {
            // A unit that was not enabled before the run is disabled by its undo, journaled
            // before the enable runs. The undo reverses commands before it puts files back, so
            // the unit file the enable read is still there when it is disabled.
            if !run.journal.was_enabled {
                run.will(Undo::Run(sys::argv(&[
                    "systemctl",
                    "disable",
                    templates::UNIT_NAME,
                ])))?;
            }
            sys.run(
                &sys::argv(&["systemctl", "enable", templates::UNIT_NAME]),
                None,
            )
            .map(|_| ())
        }
        Action::WaitHealthy { url } => sys.probe(&Probe::Healthy {
            url: url.clone(),
            timeout: health_timeout,
        }),
        Action::Ready(Ready::Ssh { host, port }) => {
            ready_ssh(plan, (host, *port), root, sys, owners, run)
        }
        Action::Ready(r) => ready(plan, r, root, sys, owners, run),
        // The pin file is journaled with the plan's files, so an undo puts the earlier one back.
        Action::DnsPin { .. } => sys.dns_pin(&rooted(&plan.config, root)).map(|_| ()),
        Action::AuditLog { path } => audit_log(plan, path, root),
        _ => write_action(a, root, owners),
    }
}

/// `cfg` with its directories under `root`, for the stores a readiness check opens.
fn rooted(cfg: &Config, root: &Path) -> Config {
    let mut c = cfg.clone();
    c.paths.config_dir = under(root, &cfg.paths.config_dir);
    c.paths.state_dir = under(root, &cfg.paths.state_dir);
    c
}

/// Make the audit log and its head exist before `chattr +a` fixes their owner: a record that
/// the run makes the log append-only creates whichever is missing (the log's own protocol makes a
/// new log whole), and on the host they go to the service account, which appends to them from
/// then on. A log that cannot be written fails the run here, and it is undone.
fn audit_log(plan: &Plan, path: &Path, root: &Path) -> Result<()> {
    let log = under(root, path);
    if log.is_file() && gate_core::audit::head_path(&log).is_file() {
        return Ok(());
    }
    gate_core::audit::Audit::forwarded(log, &plan.config).log(
        "config",
        "cli",
        None,
        serde_json::json!({"append_only": "the log is being made append-only"}),
    )?;
    if root == Path::new("/") {
        sys::fix_state_owners(&plan.config)?;
    }
    Ok(())
}

/// A registry the run wrote as root goes back to the service, which must still read and lock it.
fn hand_over(registry_path: &Path, root: &Path, owners: Option<Owners>) -> Result<()> {
    for p in [
        registry_path.to_path_buf(),
        registry_path.with_file_name("clients.json.lock"),
    ] {
        let p = under(root, &p);
        if p.is_file() {
            write_action(
                &Action::Own {
                    path: p,
                    mode: 0o640,
                    owner: Who::Service,
                    group: Who::Service,
                },
                Path::new("/"),
                owners,
            )?;
        }
    }
    Ok(())
}

/// Check a client transport through the running service: register a throwaway client of it
/// (its removal journaled first), make the request a client makes, and remove it again.
fn ready(
    plan: &Plan,
    r: &Ready,
    root: &Path,
    sys: &mut dyn System,
    owners: Option<Owners>,
    run: &mut Run,
) -> Result<()> {
    let cfg = &plan.config;
    let url = format!("{}{}", super::plan::endpoint(cfg), sys::PROBE_PATH);
    let registry_path = cfg.paths.clients();
    let name = format!("vault-gate-check-{}", gate_core::ids::random_hex(4));
    run.will(Undo::RemoveClient {
        registry: registry_path.clone(),
        name: name.clone(),
    })?;
    let registry = gate_server::clients::Registry::open(&under(root, &registry_path))?;
    let probe = match r {
        Ready::Token => {
            let issued = registry.add(&name, "check", gate_server::clients::Transport::Token)?;
            Probe::Token {
                url,
                token: zeroize::Zeroizing::new(issued.token.unwrap_or_default()),
            }
        }
        _ => {
            let bundle = crate::wire::issue_client_cert(&rooted(cfg, root), &name, 1)?;
            registry.add(
                &name,
                "check",
                gate_server::clients::Transport::Mtls {
                    cert_sha256: crate::wire::cert_sha256(&bundle.cert_pem)?,
                },
            )?;
            Probe::Certificate {
                url,
                cert_pem: bundle.cert_pem,
                key_pem: bundle.key_pem,
            }
        }
    };
    hand_over(&registry_path, root, owners)?;
    let answered = sys.probe(&probe);
    let removed = registry.remove(&name);
    hand_over(&registry_path, root, owners)?;
    answered?;
    removed
}

/// Check that SSH clients get through before tokens go: log in to the service account through
/// this host's sshd at `endpoint`, as a client does. A throwaway key pair (in the run's journal
/// folder) and a client registered with it make the login; the client's forced-command line, as
/// `clients add` prints it for this binary and configuration, goes in the account's
/// `authorized_keys` beside the installed clients' lines, so sshd judges the same file, account
/// and shell they rely on. The client and the line are journaled before they exist and removed
/// after the login, whatever it answered.
fn ready_ssh(
    plan: &Plan,
    (host, port): (&str, u16),
    root: &Path,
    sys: &mut dyn System,
    owners: Option<Owners>,
    run: &mut Run,
) -> Result<()> {
    let user = templates::SERVICE_USER;
    let keys = sys::authorized_keys_path(root, user).ok_or_else(|| {
        Error::Refused(format!(
            "the {user} account does not exist, so no SSH client can log in to it"
        ))
    })?;
    let key = run.dir.join("ssh-check");
    let public_file = run.dir.join("ssh-check.pub");
    let key_arg = key.display().to_string();
    sys.run(
        &sys::argv(&[
            "ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "vault-gate-check",
            "-f",
            &key_arg,
        ]),
        None,
    )?;
    let public = fs::read_to_string(&public_file)
        .map_err(|e| Error::io(public_file.display(), e))?
        .trim()
        .to_string();
    let registry_path = plan.config.paths.clients();
    let name = format!("vault-gate-check-{}", gate_core::ids::random_hex(4));
    run.will(Undo::RemoveClient {
        registry: registry_path.clone(),
        name: name.clone(),
    })?;
    let registry = gate_server::clients::Registry::open(&under(root, &registry_path))?;
    let issued = registry.add(
        &name,
        "check",
        gate_server::clients::Transport::Ssh { public_key: public },
    )?;
    hand_over(&registry_path, root, owners)?;
    let line = crate::admin::forced_command(&plan.config_path)?.line(
        &name,
        &issued.client.id,
        issued.client.public_key.as_deref().unwrap_or_default(),
    );
    run.will(Undo::RemoveLine {
        path: keys.clone(),
        line: line.clone(),
    })?;
    let file = under(root, &keys);
    let answered = add_key_line(&file, &line).and_then(|()| {
        sys.probe(&Probe::Ssh {
            user: user.into(),
            host: host.into(),
            port,
            key: key.clone(),
            // No request has this id: the service answers that only to a client it let in.
            request: gate_core::ids::random_hex(8),
        })
    });
    let unlined = remove_key_line(&file, &line);
    let removed = registry.remove(&name);
    hand_over(&registry_path, root, owners)?;
    let _ = fs::remove_file(&key);
    let _ = fs::remove_file(&public_file);
    answered?;
    unlined?;
    removed
}

/// Put `line` at the end of the `authorized_keys` file `p` (which must exist: the installed
/// clients' lines are in it).
fn add_key_line(p: &Path, line: &str) -> Result<()> {
    let (mut lines, meta) = read_keys(p)?.ok_or_else(|| {
        Error::NotFound(format!(
            "{}: the installed SSH clients' lines are not there",
            p.display()
        ))
    })?;
    lines.push(line.to_string());
    rewrite_keys(p, &lines, &meta)
}

/// Take every copy of `line` out of the `authorized_keys` file `p`; a missing file has none.
fn remove_key_line(p: &Path, line: &str) -> Result<()> {
    let Some((mut lines, meta)) = read_keys(p)? else {
        return Ok(());
    };
    let before = lines.len();
    lines.retain(|l| l != line);
    if lines.len() == before {
        return Ok(());
    }
    rewrite_keys(p, &lines, &meta)
}

/// The lines of the regular file `p`, read without following a link (the account owns the
/// directory it is in), and its metadata; `None` when it does not exist.
fn read_keys(p: &Path) -> Result<Option<(Vec<String>, fs::Metadata)>> {
    let mut f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(p.display(), e)),
    };
    let meta = f.metadata().map_err(|e| Error::io(p.display(), e))?;
    if !meta.is_file() {
        return Err(Error::Refused(format!("{} is not a file", p.display())));
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut f, &mut text).map_err(|e| Error::io(p.display(), e))?;
    Ok(Some((text.lines().map(str::to_string).collect(), meta)))
}

/// Replace `p` with `lines` whole, keeping its owner and mode: a new file beside it is given
/// both, synced, then renamed over it, so sshd reads the old file or the new one.
fn rewrite_keys(p: &Path, lines: &[String], meta: &fs::Metadata) -> Result<()> {
    let tmp = p.with_file_name(format!(
        ".authorized_keys.{}.tmp",
        gate_core::ids::random_hex(6)
    ));
    let mode = meta.mode() & 0o7777;
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        let m = f.metadata()?;
        if (m.uid(), m.gid()) != (meta.uid(), meta.gid()) {
            std::os::unix::fs::fchown(&f, Some(meta.uid()), Some(meta.gid()))?;
        }
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::io::Write::write_all(&mut f, text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, p)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(Error::io(p.display(), e));
    }
    Ok(())
}

fn lookup_owners(root: &Path) -> Option<Owners> {
    // Without the account (a host setup has not prepared), files keep the writer's owner.
    sys::account(root, templates::SERVICE_USER).map(|service| Owners {
        root: (0, 0),
        service,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::answers::{Answers, Unlock, VaultChoice};
    use crate::setup::plan::Host;
    use crate::sys::Recorder;
    use gate_core::catalogue::Catalogue;

    fn host(user_exists: bool, running: bool, unlock_file: bool, unlock_cred: bool) -> Host {
        Host {
            binary: "/usr/local/bin/vault-gate".into(),
            packaged_unit: user_exists,
            user_exists,
            running,
            unlock_file,
            unlock_cred,
        }
    }

    fn plan(root_runs: bool) -> Plan {
        let mut a = Answers::starter("gate.example.com");
        a.root.enabled = root_runs;
        Plan::build(
            &a,
            &Config::default(),
            &Catalogue::default_catalogue(),
            &host(false, false, false, false),
        )
        .unwrap()
    }

    fn ok(_: &mut dyn System) -> Result<()> {
        Ok(())
    }

    fn run_plan(p: &Plan, root: &Path, r: &mut Recorder) -> Result<()> {
        apply(p, root, r, None, Duration::ZERO, &mut ok)
    }

    fn active() -> Recorder {
        Recorder {
            answers: vec![
                ("systemctl is-active".into(), "active\n".into()),
                ("systemctl is-enabled".into(), "enabled\n".into()),
            ],
            ..Recorder::default()
        }
    }

    fn ran(r: &Recorder) -> Vec<&str> {
        r.ran.iter().map(|(l, _)| l.as_str()).collect()
    }

    #[test]
    fn a_second_run_is_locked_out() {
        let d = tempfile::tempdir().unwrap();
        let first = lock(d.path()).unwrap();
        assert!(matches!(lock(d.path()), Err(Error::Conflict(_))));
        drop(first);
        lock(d.path()).unwrap();
    }

    #[test]
    fn apply_runs_the_commands_in_order() {
        let d = tempfile::tempdir().unwrap();
        let mut r = Recorder::default();
        run_plan(&plan(false), d.path(), &mut r).unwrap();
        assert_eq!(
            ran(&r),
            [
                "systemctl is-active vault-gate.service",
                "systemctl is-enabled vault-gate.service",
                "useradd --system --user-group --home-dir /var/lib/vault-gate --no-create-home --shell /usr/sbin/nologin vault-gate",
                "systemctl daemon-reload",
                "systemctl enable vault-gate.service",
                "systemctl reset-failed vault-gate.service",
                "systemctl start vault-gate.service",
                "probe health https://127.0.0.1:8443/healthz",
            ]
        );
        assert!(!pending(d.path(), Path::new("/etc/vault-gate")));
        assert!(under(d.path(), Path::new("/etc/vault-gate/config.toml")).is_file());
    }

    #[test]
    fn a_failure_restores_the_earlier_files_and_checks_the_service_is_back() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let cfg = under(root, Path::new("/etc/vault-gate/config.toml"));
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, "# the old one\n").unwrap();
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o640)).unwrap();
        let mut r = Recorder {
            fail_on: Some("systemctl enable".into()),
            ..active()
        };
        let e = run_plan(&plan(true), root, &mut r).unwrap_err();
        assert!(e.to_string().contains("restored"), "{e}");
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# the old one\n");
        // Files that did not exist before are gone again.
        assert!(!under(root, Path::new(super::super::plan::SUDOERS_PATH)).exists());
        assert!(!under(root, Path::new("/usr/local/sbin/vault-gate-root")).exists());
        assert!(!pending(root, Path::new("/etc/vault-gate")));
        let ran = ran(&r);
        assert!(ran.contains(&"systemctl stop vault-gate.service"));
        // The start limit the failed run's own starts used up does not keep it down.
        assert_eq!(
            ran[ran.len() - 3..],
            [
                "systemctl reset-failed vault-gate.service",
                "systemctl start vault-gate.service",
                "probe health https://127.0.0.1:8443/healthz"
            ]
        );
    }

    /// The candidate binds one address and never answers; the earlier configuration answers on
    /// loopback again, or the error says it does not.
    #[test]
    fn a_failed_candidate_is_reported_truthfully() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let before = Config::default();
        let cat = Catalogue::default_catalogue();
        let mut after = before.clone();
        after.server.allowed_sources = vec!["192.0.2.0/24".into()];
        after.server.listen = vec!["192.0.2.10:8443".into()];
        let p = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            after,
            cat.clone(),
            &host(true, true, false, false),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let mut r = Recorder {
            fail_on: Some("probe health https://192.0.2.10:8443".into()),
            ..active()
        };
        let e = run_plan(&p, root, &mut r).unwrap_err().to_string();
        assert!(e.contains("restored"), "{e}");
        assert!(ran(&r).contains(&"probe health https://127.0.0.1:8443/healthz"));
        // Neither comes up: the error does not claim the service was restarted.
        let mut r = Recorder {
            fail_on: Some("probe health".into()),
            ..active()
        };
        let e = run_plan(&p, root, &mut r).unwrap_err().to_string();
        assert!(e.contains("did not come back"), "{e}");
        assert!(!e.contains("were restored"), "{e}");
        // A stopped service stays stopped and is not probed.
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let mut idle = Recorder {
            fail_on: Some("systemctl stop".into()),
            ..Recorder::default()
        };
        let stopped = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            p.config.clone(),
            cat.clone(),
            &host(true, false, false, false),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        run_plan(&stopped, root, &mut idle).unwrap();
        assert!(!ran(&idle).iter().any(|l| l.starts_with("probe")));
    }

    /// A change is kept only with its audit record: written to the new configuration's log as
    /// the last step, and when it cannot be written the change is undone like any other failure.
    #[test]
    fn a_change_is_kept_only_with_its_audit_record() {
        let record = || ("setup", serde_json::json!({"step": "test"}));
        let d = tempfile::tempdir().unwrap();
        apply_recorded(
            &plan(false),
            d.path(),
            &mut Recorder::default(),
            None,
            Duration::ZERO,
            record(),
            &mut ok,
        )
        .unwrap();
        let log = gate_core::audit::Audit::new(under(d.path(), &plan(false).config.audit_path()));
        assert_eq!(log.tail(5).unwrap()[0].event, "setup");

        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let cfg = under(root, Path::new("/etc/vault-gate/config.toml"));
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, "# the old one\n").unwrap();
        // The log's directory is a file, so no account, root included, can write the record.
        fs::write(cfg.with_file_name("not-a-dir"), "").unwrap();
        let mut p = plan(false);
        let mut c = p.config.clone();
        c.audit.path = "/etc/vault-gate/not-a-dir/audit.log".into();
        p.set_config(c).unwrap();
        let e = apply_recorded(
            &p,
            root,
            &mut active(),
            None,
            Duration::ZERO,
            record(),
            &mut ok,
        )
        .unwrap_err();
        assert!(e.to_string().contains("restored"), "{e}");
        // The error names the record as the reason, not only the log's path.
        assert!(
            e.to_string().contains("audit record could not be written"),
            "{e}"
        );
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# the old one\n");
        assert!(!pending(root, Path::new("/etc/vault-gate")));
    }

    #[test]
    fn a_host_command_is_undone_even_when_it_fails_half_way() {
        let d = tempfile::tempdir().unwrap();
        let before = Config::default();
        let cat = Catalogue::default_catalogue();
        let mut after = before.clone();
        after.audit.append_only = true;
        let p = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            after,
            cat.clone(),
            &host(true, true, false, false),
            vec![Action::Command {
                argv: sys::argv(&["chattr", "+a", "/var/lib/vault-gate/audit.log"]),
                undo: Some(sys::argv(&[
                    "chattr",
                    "-a",
                    "/var/lib/vault-gate/audit.log",
                ])),
            }],
            Vec::new(),
        )
        .unwrap();
        let mut r = Recorder {
            fail_on: Some("chattr +a".into()),
            ..active()
        };
        run_plan(&p, d.path(), &mut r).unwrap_err();
        assert!(ran(&r).contains(&"chattr -a /var/lib/vault-gate/audit.log"));
    }

    #[test]
    fn an_interrupted_run_is_found_and_recovered() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let p = plan(false);
        let cfg = under(root, Path::new("/etc/vault-gate/config.toml"));
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, "# before\n").unwrap();
        save(root, &p, false, false, String::new()).unwrap();
        p.write_files(root, None).unwrap();
        // The process died here.
        assert!(pending(root, Path::new("/etc/vault-gate")));
        let mut r = Recorder::default();
        assert!(recover(root, Path::new("/etc/vault-gate"), &mut r).unwrap());
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# before\n");
        assert!(!pending(root, Path::new("/etc/vault-gate")));
    }

    /// A run stopped dead after it wrote its files, with `config.toml` there before it.
    fn stopped_run(root: &Path) -> (Plan, PathBuf) {
        let p = plan(false);
        let cfg = under(root, Path::new("/etc/vault-gate/config.toml"));
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, "# before\n").unwrap();
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o640)).unwrap();
        save(root, &p, false, false, String::new()).unwrap();
        p.write_files(root, None).unwrap();
        (p, cfg)
    }

    /// The service's stop and systemd's reload are steps of the undo like any other: one that
    /// fails keeps the undo pending, and the next attempt finishes it. A stop systemd refuses
    /// counts only while the unit is seen running (or its state cannot be read): a unit systemd
    /// never loaded cannot be stopped, and is not running.
    #[test]
    fn a_failed_stop_or_reload_keeps_the_undo_pending() {
        let etc = Path::new("/etc/vault-gate");
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let (_, cfg) = stopped_run(root);
        let show = |state: &str| ("systemctl show".to_string(), state.to_string());
        for mut r in [
            Recorder {
                fail_on: Some("systemctl stop".into()),
                answers: vec![show("active\n")],
                ..Recorder::default()
            },
            // The stop and the state both fail.
            Recorder {
                fail_on: Some("systemctl s".into()),
                ..Recorder::default()
            },
            Recorder {
                fail_on: Some("systemctl daemon-reload".into()),
                ..Recorder::default()
            },
        ] {
            let e = recover(root, etc, &mut r).unwrap_err().to_string();
            assert!(e.contains("stays pending"), "{e}");
            assert!(pending(root, etc));
        }
        let mut r = Recorder {
            fail_on: Some("systemctl stop".into()),
            answers: vec![show("inactive\n")],
            ..Recorder::default()
        };
        assert!(recover(root, etc, &mut r).unwrap());
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# before\n");
        assert!(!pending(root, etc));
    }

    /// Enabling the unit is a host change of the run: when it was not enabled before, its
    /// disable is journaled before the enable runs, is undone with the run's other commands, and
    /// keeps the undo pending when it fails. A unit enabled before, or a run that failed before
    /// its enable, is not disabled.
    #[test]
    fn an_enable_the_run_made_is_undone_and_its_failure_counts() {
        let etc = Path::new("/etc/vault-gate");
        let disabled = |r: &Recorder| ran(r).contains(&"systemctl disable vault-gate.service");
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let mut host = accounts(root, None, Some("systemctl reset-failed"));
        let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_plan_on(&plan(false), root, &mut host)
        }));
        assert!(killed.is_err());
        assert!(ran(&host.r).contains(&"systemctl enable vault-gate.service"));
        let mut after = accounts(root, Some("systemctl disable"), None);
        let e = recover(root, etc, &mut after).unwrap_err().to_string();
        assert!(e.contains("systemctl disable"), "{e}");
        assert!(pending(root, etc));
        let mut after = accounts(root, None, None);
        assert!(recover(root, etc, &mut after).unwrap());
        assert!(disabled(&after.r));
        assert!(!pending(root, etc));

        let d = tempfile::tempdir().unwrap();
        let mut r = Recorder {
            fail_on: Some("probe health".into()),
            ..active()
        };
        run_plan(&plan(false), d.path(), &mut r).unwrap_err();
        assert!(!disabled(&r));
        let d = tempfile::tempdir().unwrap();
        let mut r = Recorder {
            fail_on: Some("useradd".into()),
            ..Recorder::default()
        };
        run_plan(&plan(false), d.path(), &mut r).unwrap_err();
        assert!(!disabled(&r));
    }

    /// A saved copy or a path the undo cannot read is a failure, never taken for one that is not
    /// there: the undo stays pending and puts nothing in the earlier file's place.
    #[test]
    fn an_unreadable_copy_or_path_keeps_the_undo_pending() {
        let etc = Path::new("/etc/vault-gate");
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let (_, cfg) = stopped_run(root);
        let written = fs::read_to_string(&cfg).unwrap();
        let saved = read_journal(&journal_of(root)).unwrap().saved;
        let copy = saved
            .iter()
            .find(|s| s.path == Path::new("/etc/vault-gate/config.toml"))
            .and_then(|s| s.copy.clone())
            .unwrap();
        // A directory in the copy's place cannot be read, by root either.
        let copy = journal_of(root).join(copy);
        let bytes = fs::read(&copy).unwrap();
        fs::remove_file(&copy).unwrap();
        fs::create_dir(&copy).unwrap();
        recover(root, etc, &mut Recorder::default()).unwrap_err();
        assert!(pending(root, etc));
        assert_eq!(fs::read_to_string(&cfg).unwrap(), written);
        fs::remove_dir(&copy).unwrap();
        fs::write(&copy, bytes).unwrap();

        // The state directory the run made, behind a path that is not a directory.
        let lib = under(root, Path::new("/var/lib"));
        fs::rename(&lib, root.join("lib-aside")).unwrap();
        fs::write(&lib, "").unwrap();
        recover(root, etc, &mut Recorder::default()).unwrap_err();
        assert!(pending(root, etc));
        fs::remove_file(&lib).unwrap();
        fs::rename(root.join("lib-aside"), &lib).unwrap();
        assert!(recover(root, etc, &mut Recorder::default()).unwrap());
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# before\n");
    }

    fn bw(unlock: Unlock, secret: Option<&str>) -> Answers {
        let mut a = Answers::starter("gate.example.com");
        a.vault = VaultChoice::Bw {
            server_url: "https://vault.example.com".into(),
            account: "gate@example.com".into(),
            ca_file: PathBuf::new(),
            unlock,
            password: secret.map(|s| zeroize::Zeroizing::new(s.into())),
        };
        a
    }

    fn creds_plan(secret: Option<&str>, h: Host) -> Plan {
        Plan::build(
            &bw(Unlock::SystemdCreds, secret),
            &Config::default(),
            &Catalogue::default_catalogue(),
            &h,
        )
        .unwrap()
    }

    fn decrypting(secret: &str) -> Recorder {
        let mut r = active();
        r.answers
            .push(("systemd-creds decrypt".into(), secret.to_string()));
        r
    }

    #[test]
    fn credentials_are_encrypted_with_the_secret_on_stdin_and_checked() {
        let d = tempfile::tempdir().unwrap();
        let p = creds_plan(
            Some("a long master password"),
            host(true, true, false, false),
        );
        let mut r = decrypting("a long master password");
        run_plan(&p, d.path(), &mut r).unwrap();
        let (line, stdin) = r
            .ran
            .iter()
            .find(|(l, _)| l.starts_with("systemd-creds encrypt"))
            .unwrap();
        assert!(line.ends_with("/etc/vault-gate/unlock.cred"));
        assert!(!line.contains("master"));
        assert_eq!(stdin.as_deref(), Some(&b"a long master password"[..]));
        assert!(
            ran(&r)
                .iter()
                .any(|l| l.starts_with("systemd-creds decrypt"))
        );
        assert!(ran(&r).contains(&"systemctl restart vault-gate.service"));
    }

    fn tree_holds(dir: &Path, needle: &[u8]) -> bool {
        fs::read_dir(dir).unwrap().flatten().any(|e| {
            let p = e.path();
            if p.is_dir() {
                tree_holds(&p, needle)
            } else {
                fs::read(&p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle))
            }
        })
    }

    fn with_plain_unlock(root: &Path) -> PathBuf {
        let unlock = under(root, Path::new(UNLOCK_FILE));
        fs::create_dir_all(unlock.parent().unwrap()).unwrap();
        fs::write(&unlock, "SENTINEL-unlock-secret").unwrap();
        fs::set_permissions(&unlock, fs::Permissions::from_mode(0o600)).unwrap();
        unlock
    }

    fn journal_of(root: &Path) -> PathBuf {
        journal_dir(root, Path::new("/etc/vault-gate")).unwrap()
    }

    /// The file-to-credential switch with a new secret.
    fn switch() -> Plan {
        creds_plan(Some("the new secret"), host(true, true, true, false))
    }

    #[test]
    fn a_credential_is_moved_aside_never_copied() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        with_plain_unlock(root);
        save(root, &switch(), true, true, String::new()).unwrap();
        let journal = journal_of(root);
        assert!(
            !tree_holds(&journal, b"SENTINEL-unlock-secret"),
            "the journal holds a plaintext copy of the unlock secret"
        );
        // The one plaintext is the original, moved aside where the journal says.
        let j = read_journal(&journal).unwrap();
        let aside = j
            .saved
            .iter()
            .find_map(|s| (s.path == Path::new(UNLOCK_FILE)).then(|| s.aside.clone()))
            .flatten()
            .unwrap();
        assert_eq!(
            fs::read_to_string(under(root, &aside)).unwrap(),
            "SENTINEL-unlock-secret"
        );
        assert_eq!(
            fs::metadata(under(root, &aside)).unwrap().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn a_committed_switch_leaves_no_plaintext_secret() {
        let d = tempfile::tempdir().unwrap();
        with_plain_unlock(d.path());
        let mut r = decrypting("the new secret");
        run_plan(&switch(), d.path(), &mut r).unwrap();
        assert!(!under(d.path(), Path::new(UNLOCK_FILE)).exists());
        assert!(!tree_holds(
            &d.path().join("etc"),
            b"SENTINEL-unlock-secret"
        ));
    }

    #[test]
    fn a_replacement_that_does_not_decrypt_keeps_its_predecessor() {
        let d = tempfile::tempdir().unwrap();
        let unlock = with_plain_unlock(d.path());
        let mut r = decrypting("something else");
        let e = run_plan(&switch(), d.path(), &mut r)
            .unwrap_err()
            .to_string();
        assert!(e.contains("does not decrypt"), "{e}");
        assert_eq!(
            fs::read_to_string(&unlock).unwrap(),
            "SENTINEL-unlock-secret"
        );
        assert!(!under(d.path(), Path::new(UNLOCK_CRED)).exists());
        assert!(!pending(d.path(), Path::new("/etc/vault-gate")));
        // Nothing else holds the secret: the restore moved the original back.
        fs::remove_file(&unlock).unwrap();
        assert!(!tree_holds(
            &d.path().join("etc"),
            b"SENTINEL-unlock-secret"
        ));
    }

    #[test]
    fn a_run_stopped_after_its_commit_mark_is_finished_not_undone() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        with_plain_unlock(root);
        let p = switch();
        let mut run = save(root, &p, true, true, String::new()).unwrap();
        p.write_files(root, None).unwrap();
        run.journal.committed = true;
        run.write().unwrap();
        // The process died before the credential moved aside was deleted.
        assert!(tree_holds(&root.join("etc"), b"SENTINEL-unlock-secret"));
        let mut r = Recorder::default();
        assert!(!recover(root, Path::new("/etc/vault-gate"), &mut r).unwrap());
        assert!(!tree_holds(&root.join("etc"), b"SENTINEL-unlock-secret"));
        assert!(!under(root, Path::new(UNLOCK_FILE)).exists());
        assert!(!pending(root, Path::new("/etc/vault-gate")));
        assert!(r.ran.is_empty(), "a committed run is not undone");
    }

    #[test]
    fn a_run_stopped_inside_its_save_is_undone() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let unlock = with_plain_unlock(root);
        save(root, &switch(), true, true, String::new()).unwrap();
        // As if the stop came after the journal and before the credential was moved aside.
        let aside = fs::read_dir(unlock.parent().unwrap())
            .unwrap()
            .flatten()
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".unlock.before-setup-")
            })
            .unwrap()
            .path();
        fs::rename(&aside, &unlock).unwrap();
        let mut r = Recorder::default();
        assert!(recover(root, Path::new("/etc/vault-gate"), &mut r).unwrap());
        assert_eq!(
            fs::read_to_string(&unlock).unwrap(),
            "SENTINEL-unlock-secret"
        );
        assert!(!pending(root, Path::new("/etc/vault-gate")));
    }

    /// A host whose accounts are `<root>/etc/passwd` and `<root>/etc/group`: useradd, userdel and
    /// groupdel change them as they do on a host (userdel leaves the group, as where
    /// USERGROUPS_ENAB is off). A command starting with `stop_at` stops the run dead there, as
    /// a kill does: nothing after it runs, the undo included.
    struct Accounts<'a> {
        root: &'a Path,
        r: Recorder,
        stop_at: Option<&'static str>,
    }

    impl Accounts<'_> {
        fn edit(&self, file: &str, name: &str, add: Option<String>) {
            let p = self.root.join("etc").join(file);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let mut lines: Vec<String> = fs::read_to_string(&p)
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.starts_with(&format!("{name}:")))
                .map(str::to_string)
                .collect();
            lines.extend(add);
            fs::write(
                &p,
                lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
            )
            .unwrap();
        }
    }

    impl System for Accounts<'_> {
        fn run(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<String> {
            let line = argv.join(" ");
            assert!(
                !self.stop_at.is_some_and(|s| line.starts_with(s)),
                "the run stopped at {line}"
            );
            let out = self.r.run(argv, stdin)?;
            let name = argv.last().unwrap().as_str();
            match argv[0].as_str() {
                "useradd" => {
                    self.edit(
                        "passwd",
                        name,
                        Some(format!(
                            "{name}:x:990:990::/var/lib/vault-gate:/usr/sbin/nologin"
                        )),
                    );
                    self.edit("group", name, Some(format!("{name}:x:990:")));
                }
                "userdel" => self.edit("passwd", name, None),
                "groupdel" => self.edit("group", name, None),
                _ => {}
            }
            Ok(out)
        }

        fn probe(&mut self, p: &Probe) -> Result<()> {
            self.run(&[p.describe()], None).map(|_| ())
        }

        fn dns_pin(&mut self, cfg: &Config) -> Result<usize> {
            self.r.dns_pin(cfg)
        }
    }

    fn accounts<'a>(
        root: &'a Path,
        fail_on: Option<&str>,
        stop_at: Option<&'static str>,
    ) -> Accounts<'a> {
        Accounts {
            root,
            r: Recorder {
                fail_on: fail_on.map(str::to_string),
                ..Recorder::default()
            },
            stop_at,
        }
    }

    /// The service account is part of the transaction: a run that created it removes it, with
    /// its group, when the run fails and when a run stopped dead is undone later. An account
    /// that existed before the run is not the run's to remove.
    #[test]
    fn an_account_the_run_created_goes_with_its_undo() {
        let etc = Path::new("/etc/vault-gate");
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let mut host = accounts(root, Some("systemctl enable"), None);
        run_plan_on(&plan(false), root, &mut host).unwrap_err();
        assert_eq!(sys::account(root, templates::SERVICE_USER), None);
        assert_eq!(sys::group(root, templates::SERVICE_USER), None);
        assert!(ran(&host.r).contains(&"userdel vault-gate"));

        // Killed after the account was made: the next run's recovery removes it.
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let mut host = accounts(root, None, Some("systemctl enable"));
        let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_plan_on(&plan(false), root, &mut host)
        }));
        assert!(killed.is_err());
        assert!(pending(root, etc));
        assert!(sys::account(root, templates::SERVICE_USER).is_some());
        let mut after = accounts(root, None, None);
        assert!(recover(root, etc, &mut after).unwrap());
        assert_eq!(sys::account(root, templates::SERVICE_USER), None);
        assert_eq!(sys::group(root, templates::SERVICE_USER), None);

        // The account appeared between the plan and the run: it stays, and is not touched.
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let mut host = accounts(root, Some("systemctl enable"), None);
        host.edit(
            "passwd",
            "vault-gate",
            Some("vault-gate:x:500:500::/var/lib/vault-gate:/usr/sbin/nologin".into()),
        );
        run_plan_on(&plan(false), root, &mut host).unwrap_err();
        assert_eq!(
            sys::account(root, templates::SERVICE_USER),
            Some((500, 500))
        );
        assert!(
            !ran(&host.r)
                .iter()
                .any(|l| l.starts_with("useradd") || l.starts_with("userdel")),
            "{:?}",
            ran(&host.r)
        );
    }

    fn run_plan_on(p: &Plan, root: &Path, sys: &mut dyn System) -> Result<()> {
        apply(p, root, sys, None, Duration::ZERO, &mut ok)
    }

    /// What an account the undo removes owned goes to root, so nothing keeps an owner id a
    /// later account could be given. Needs root to change owners; as anyone else it stops.
    #[test]
    fn what_a_removed_account_owned_goes_to_root() {
        if sys::euid() != Some(0) {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().join("state");
        fs::create_dir_all(tree.join("tls")).unwrap();
        fs::write(tree.join("tls/ca.key"), "k").unwrap();
        let outside = d.path().join("outside");
        fs::write(&outside, "o").unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("link")).unwrap();
        for p in [&tree, &tree.join("tls"), &tree.join("tls/ca.key"), &outside] {
            std::os::unix::fs::chown(p, Some(4242), Some(4243)).unwrap();
        }
        std::os::unix::fs::lchown(tree.join("link"), Some(4242), Some(4243)).unwrap();
        give_root(&tree, 4242, 4243).unwrap();
        for p in [
            &tree,
            &tree.join("tls"),
            &tree.join("tls/ca.key"),
            &tree.join("link"),
        ] {
            let m = fs::symlink_metadata(p).unwrap();
            assert_eq!((m.uid(), m.gid()), (0, 0), "{}", p.display());
        }
        // A link is changed itself, never what it points at.
        let m = fs::metadata(&outside).unwrap();
        assert_eq!((m.uid(), m.gid()), (4242, 4243));
    }

    fn journals(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(root.join("etc/vault-gate"))
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with("before-setup-"))
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    /// Only the pending run's journal is kept: a committed or undone run's folder goes, and so
    /// does any earlier one nothing names, while an interrupted run's stays for its undo and for
    /// doctor until it is finished.
    #[test]
    fn only_the_pending_runs_journal_is_kept() {
        let etc = Path::new("/etc/vault-gate");
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        run_plan(&plan(false), root, &mut Recorder::default()).unwrap();
        assert_eq!(journals(root), Vec::<String>::new());
        // Folders earlier runs left behind go with the next settled run.
        let stale = root.join("etc/vault-gate/before-setup-0123456789ab");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("journal.json"), "{}").unwrap();
        run_plan(&plan(false), root, &mut Recorder::default()).unwrap();
        assert_eq!(journals(root), Vec::<String>::new());
        // An undone run's goes too.
        let mut r = Recorder {
            fail_on: Some("systemctl enable".into()),
            ..active()
        };
        run_plan(&plan(false), root, &mut r).unwrap_err();
        assert_eq!(journals(root), Vec::<String>::new());
        // An interrupted run's stays, beside a stale one, until it is recovered.
        fs::create_dir_all(&stale).unwrap();
        save(root, &plan(false), false, false, String::new()).unwrap();
        let mine = journal_of(root);
        assert_eq!(journals(root).len(), 2);
        remove_finished(root, etc).unwrap();
        assert_eq!(
            journals(root),
            [mine.file_name().unwrap().to_string_lossy().into_owned()]
        );
        assert!(recover(root, etc, &mut Recorder::default()).unwrap());
        assert_eq!(journals(root), Vec::<String>::new());
        assert!(!pending(root, etc));
    }

    #[test]
    fn a_readiness_check_uses_a_throwaway_client_and_removes_it() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let before = Config::default();
        let cat = Catalogue::default_catalogue();
        let mut after = before.clone();
        after.clients.localhost_open = false;
        let p = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            after,
            cat.clone(),
            &host(true, true, false, false),
            Vec::new(),
            vec![Ready::Token],
        )
        .unwrap();
        fs::create_dir_all(under(root, &before.paths.state_dir)).unwrap();
        let clients = || {
            gate_server::clients::Registry::open(&under(root, &before.paths.clients()))
                .unwrap()
                .list()
                .unwrap()
        };
        let mut r = active();
        run_plan(&p, root, &mut r).unwrap();
        assert!(ran(&r).contains(&"probe token https://127.0.0.1:8443/api/v1/operations"));
        assert!(clients().is_empty());
        // The token does not get through: the change is undone and the client is gone too.
        let cfg_file = under(root, Path::new("/etc/vault-gate/config.toml"));
        fs::remove_file(&cfg_file).unwrap();
        let mut r = Recorder {
            fail_on: Some("probe token".into()),
            ..active()
        };
        run_plan(&p, root, &mut r).unwrap_err();
        assert!(clients().is_empty());
        assert!(!cfg_file.exists());
    }

    /// The service account `vault-gate` under `root`, its `authorized_keys` holding an installed
    /// client's line (mode 0600), and the state directory.
    fn ssh_account(root: &Path) -> PathBuf {
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "vault-gate:x:998:997::/var/lib/vault-gate:/bin/sh\n",
        )
        .unwrap();
        let keys = under(root, Path::new("/var/lib/vault-gate/.ssh/authorized_keys"));
        fs::create_dir_all(keys.parent().unwrap()).unwrap();
        fs::write(
            &keys,
            "restrict,command=\"installed\" ssh-ed25519 AAAA ci\n",
        )
        .unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o600)).unwrap();
        keys
    }

    fn ssh_only_plan() -> Plan {
        let before = Config::default();
        let cat = Catalogue::default_catalogue();
        let mut after = before.clone();
        after.clients.ssh = true;
        after.clients.token = false;
        after.clients.localhost_open = false;
        Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            after,
            cat.clone(),
            &host(true, true, false, false),
            Vec::new(),
            vec![Ready::Ssh {
                host: "127.0.0.1".into(),
                port: 22,
            }],
        )
        .unwrap()
    }

    /// A host whose sshd login, when the probe comes, sees what the check put in place: the
    /// installed client's line and the check client's forced-command line in the account's
    /// `authorized_keys`, the check client registered for SSH with the key the login uses.
    /// `answer` is what the login gets back; `stop` stops the run dead at the login.
    struct Sshd<'a> {
        root: &'a Path,
        r: Recorder,
        answer: Result<()>,
        stop: bool,
        seen: Option<String>,
    }

    impl System for Sshd<'_> {
        fn run(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<String> {
            self.r.run(argv, stdin)
        }

        fn probe(&mut self, p: &Probe) -> Result<()> {
            self.r.probe(p)?;
            if let Probe::Ssh { key, user, .. } = p {
                assert_eq!(user, "vault-gate");
                assert!(key.is_file(), "the login's key is not there");
                let keys = fs::read_to_string(under(
                    self.root,
                    Path::new("/var/lib/vault-gate/.ssh/authorized_keys"),
                ))
                .unwrap();
                let lines: Vec<&str> = keys.lines().collect();
                assert_eq!(lines.len(), 2, "{keys}");
                assert!(lines[0].contains("installed"));
                let clients = gate_server::clients::Registry::open(&under(
                    self.root,
                    &Config::default().paths.clients(),
                ))
                .unwrap()
                .list()
                .unwrap();
                let [c] = &clients[..] else {
                    panic!("{clients:?}")
                };
                assert_eq!(c.transport, gate_server::clients::TransportKind::Ssh);
                assert!(lines[1].starts_with("restrict,command=\""), "{}", lines[1]);
                assert!(
                    lines[1].contains(&format!("ssh-entry --client {} --id {}", c.name, c.id)),
                    "{}",
                    lines[1]
                );
                assert!(
                    lines[1].contains(sys::TEST_KEY.rsplit_once(' ').unwrap().0),
                    "{}",
                    lines[1]
                );
                self.seen = Some(lines[1].to_string());
                assert!(!self.stop, "the run stopped at the login");
            }
            match &self.answer {
                Ok(()) => Ok(()),
                Err(e) => Err(Error::Backend(e.to_string())),
            }
        }

        fn dns_pin(&mut self, cfg: &Config) -> Result<usize> {
            self.r.dns_pin(cfg)
        }
    }

    fn sshd(root: &Path, answer: Result<()>, stop: bool) -> Sshd<'_> {
        Sshd {
            root,
            r: active(),
            answer,
            stop,
            seen: None,
        }
    }

    /// Tokens go only after an SSH login through this host's sshd, with a throwaway client's key
    /// and its forced-command line beside the installed clients' lines, got through to the
    /// service. The client, its line and its key are gone afterwards, whether the login got
    /// through, was refused (the change is undone) or the run was stopped at it (the next run's
    /// recovery takes them away).
    #[test]
    fn an_ssh_readiness_check_logs_in_through_sshd() {
        let etc = Path::new("/etc/vault-gate");
        let clients = |root: &Path| {
            gate_server::clients::Registry::open(&under(root, &Config::default().paths.clients()))
                .unwrap()
                .list()
                .unwrap()
        };
        let untouched = |root: &Path, keys: &Path| {
            assert_eq!(
                fs::read_to_string(keys).unwrap(),
                "restrict,command=\"installed\" ssh-ed25519 AAAA ci\n"
            );
            assert_eq!(fs::metadata(keys).unwrap().mode() & 0o777, 0o600);
            assert!(clients(root).is_empty());
        };
        let d = tempfile::tempdir().unwrap();
        let keys = ssh_account(d.path());
        let mut host = sshd(d.path(), Ok(()), false);
        run_plan_on(&ssh_only_plan(), d.path(), &mut host).unwrap();
        assert!(host.seen.is_some());
        assert!(ran(&host.r).contains(&"probe ssh vault-gate@127.0.0.1 port 22"));
        assert!(ran(&host.r).iter().any(|l| l.starts_with("ssh-keygen ")));
        untouched(d.path(), &keys);
        assert!(!tree_holds(&d.path().join("etc"), b"test private key"));

        // sshd refuses the login: the change is undone, and tokens stay on.
        let d = tempfile::tempdir().unwrap();
        let keys = ssh_account(d.path());
        let mut host = sshd(
            d.path(),
            Err(Error::Backend("Permission denied (publickey)".into())),
            false,
        );
        let e = run_plan_on(&ssh_only_plan(), d.path(), &mut host)
            .unwrap_err()
            .to_string();
        assert!(e.contains("Permission denied"), "{e}");
        untouched(d.path(), &keys);
        assert!(!under(d.path(), Path::new("/etc/vault-gate/config.toml")).exists());

        // Stopped dead at the login: the next run's recovery takes the client and line away.
        let d = tempfile::tempdir().unwrap();
        let keys = ssh_account(d.path());
        let mut host = sshd(d.path(), Ok(()), true);
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_plan_on(&ssh_only_plan(), d.path(), &mut host)
        }));
        assert!(stopped.is_err());
        assert!(pending(d.path(), etc));
        assert_eq!(clients(d.path()).len(), 1);
        assert!(recover(d.path(), etc, &mut active()).unwrap());
        untouched(d.path(), &keys);
    }

    /// An undo is kept pending until it is verified: a host change it could not reverse, or a
    /// service that does not answer again, leaves the run pending for the next run to finish,
    /// which settles it once all of it holds.
    #[test]
    fn an_undo_stays_pending_until_it_is_verified() {
        let etc = Path::new("/etc/vault-gate");
        let change = || {
            let before = Config::default();
            let cat = Catalogue::default_catalogue();
            let mut after = before.clone();
            after.audit.append_only = true;
            Plan::change(
                Path::new("/etc/vault-gate/config.toml"),
                (&before, &cat),
                after,
                cat.clone(),
                &host(true, true, false, false),
                vec![Action::Command {
                    argv: sys::argv(&["chattr", "+a", "/var/lib/vault-gate/audit.log"]),
                    undo: Some(sys::argv(&[
                        "chattr",
                        "-a",
                        "/var/lib/vault-gate/audit.log",
                    ])),
                }],
                Vec::new(),
            )
            .unwrap()
        };
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let cfg = under(root, Path::new("/etc/vault-gate/config.toml"));
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, "# before\n").unwrap();
        // The change fails, and so does undoing its host command.
        let mut r = Recorder {
            fail_on: Some("chattr".into()),
            ..active()
        };
        let e = run_plan(&change(), root, &mut r).unwrap_err().to_string();
        assert!(e.contains("stays pending"), "{e}");
        assert!(pending(root, etc));
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# before\n");
        // The next try reverses it, but the service does not answer: still pending, files back.
        let mut down = Recorder {
            fail_on: Some("probe health".into()),
            ..active()
        };
        let e = recover(root, etc, &mut down).unwrap_err().to_string();
        assert!(
            e.contains("did not come back") && e.contains("stays pending"),
            "{e}"
        );
        assert!(ran(&down).contains(&"chattr -a /var/lib/vault-gate/audit.log"));
        assert!(pending(root, etc));
        assert!(pending_restored(root, etc).unwrap());
        // Once all of it holds, the undo is settled.
        assert!(recover(root, etc, &mut active()).unwrap());
        assert!(!pending(root, etc));
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# before\n");
        // A person may keep restored files the service does not answer with; nothing else.
        let mut r = Recorder {
            fail_on: Some("chattr".into()),
            ..active()
        };
        run_plan(&change(), root, &mut r).unwrap_err();
        assert!(keep_restored(root, etc).is_err());
        recover(root, etc, &mut down).unwrap_err();
        keep_restored(root, etc).unwrap();
        assert!(!pending(root, etc));
    }

    /// The owner and mode a plan sets on a directory come back with the undo, and a directory the
    /// run made goes again when nothing is in it.
    #[test]
    fn an_undo_gives_directories_back_their_mode() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let state = under(root, Path::new("/var/lib/vault-gate"));
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let mut r = Recorder {
            fail_on: Some("systemctl enable".into()),
            ..Recorder::default()
        };
        run_plan(&plan(false), root, &mut r).unwrap_err();
        assert_eq!(fs::metadata(&state).unwrap().mode() & 0o777, 0o700);
        // Made by the run, and empty again after the undo: gone.
        let d = tempfile::tempdir().unwrap();
        let mut r = Recorder {
            fail_on: Some("systemctl enable".into()),
            ..Recorder::default()
        };
        run_plan(&plan(false), d.path(), &mut r).unwrap_err();
        assert!(!under(d.path(), Path::new("/var/lib/vault-gate")).exists());
    }

    /// A change that turns the DNS pin check on takes the pin inside the run, before the restart:
    /// an undone change leaves the pin that was there before.
    #[test]
    fn the_dns_pin_is_taken_inside_the_run() {
        let before = Config::default();
        let cat = Catalogue::default_catalogue();
        let mut after = before.clone();
        after.dns.pin = true;
        let p = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            after,
            cat.clone(),
            &host(true, true, false, false),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let pin = PathBuf::from("/var/lib/vault-gate/dns-pin.json");
        let at = |what: &Action| p.actions.iter().position(|a| a == what).unwrap();
        assert!(
            at(&Action::DnsPin { path: pin.clone() })
                < at(&Action::Command {
                    argv: sys::argv(&["systemctl", "restart", "vault-gate.service"]),
                    undo: None,
                })
        );
        let d = tempfile::tempdir().unwrap();
        let file = under(d.path(), &pin);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "the earlier pin").unwrap();
        let mut r = Recorder {
            fail_on: Some("systemctl restart".into()),
            ..active()
        };
        run_plan(&p, d.path(), &mut r).unwrap_err();
        assert!(ran(&r).iter().any(|l| l.starts_with("take dns pin")));
        assert_eq!(fs::read_to_string(&file).unwrap(), "the earlier pin");
        let mut r = active();
        run_plan(&p, d.path(), &mut r).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "{}");
    }

    /// Making the audit log append-only makes it and its head first, inside the run: `chattr +a`
    /// finds both.
    #[test]
    fn the_audit_log_is_made_inside_the_run_before_chattr() {
        struct Chattr<'a> {
            root: &'a Path,
            r: Recorder,
        }
        impl System for Chattr<'_> {
            fn run(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<String> {
                if argv[0] == "chattr" && argv[1] == "+a" {
                    let f = under(self.root, Path::new(&argv[2]));
                    assert!(f.is_file(), "chattr +a before {} exists", f.display());
                }
                self.r.run(argv, stdin)
            }
            fn probe(&mut self, p: &Probe) -> Result<()> {
                self.r.probe(p)
            }
            fn dns_pin(&mut self, cfg: &Config) -> Result<usize> {
                self.r.dns_pin(cfg)
            }
        }
        let before = Config::default();
        let cat = Catalogue::default_catalogue();
        let ch = crate::tighten::edit(
            &crate::tighten::Choice::AppendOnly,
            &crate::tighten::Input::default(),
            &before,
            &cat,
            gate_core::posture::Level::Basic,
        )
        .unwrap();
        let p = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            ch.config,
            ch.catalogue,
            &host(true, true, false, false),
            ch.actions,
            Vec::new(),
        )
        .unwrap();
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(under(d.path(), &before.paths.state_dir)).unwrap();
        let mut host = Chattr {
            root: d.path(),
            r: active(),
        };
        run_plan_on(&p, d.path(), &mut host).unwrap();
        assert_eq!(
            ran(&host.r)
                .iter()
                .filter(|l| l.starts_with("chattr +a"))
                .count(),
            2
        );
    }

    /// Only a committed configuration decides which channels keep a delivery status: an undone
    /// change keeps the status of the channel that stays, a kept one drops the channel it
    /// removed.
    #[test]
    fn channel_status_follows_the_committed_configuration() {
        let ntfy = |topic: &str| gate_core::config::Notify {
            kind: "ntfy".into(),
            options: [("topic".to_string(), topic.to_string())].into(),
            credentials: None,
            include_operation: true,
        };
        let before = Config {
            notify: vec![ntfy("kept")],
            ..Config::default()
        };
        let cat = Catalogue::default_catalogue();
        let mut after = before.clone();
        after.notify = vec![ntfy("new")];
        let p = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&before, &cat),
            after,
            cat.clone(),
            &host(true, true, false, false),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let d = tempfile::tempdir().unwrap();
        let status = under(d.path(), &before.paths.notify_status());
        fs::create_dir_all(&status).unwrap();
        // A record no configured channel has: only a committed configuration's retirement
        // removes it, as it removes the record of a channel the change took out.
        let stray = status.join(format!("{}.json", "a".repeat(64)));
        fs::write(&stray, "{}").unwrap();
        let mut r = Recorder {
            fail_on: Some("systemctl restart".into()),
            ..active()
        };
        run_plan(&p, d.path(), &mut r).unwrap_err();
        assert!(stray.exists(), "an undone change retired channel status");
        run_plan(&p, d.path(), &mut active()).unwrap();
        assert!(!stray.exists(), "a kept change left a channel's status");
    }
}
