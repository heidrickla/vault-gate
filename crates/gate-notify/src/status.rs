//! How each channel's last delivery went, kept in the state directory so `vault-gate doctor` can
//! say when a channel has stopped working. Each channel has its own file, named by its identity
//! and replaced atomically, so the service's senders and a `vault-gate notify test` in another
//! process never undo each other's record, and a record is never shown for a channel whose
//! configuration has changed. A file holds only the kind, the time, and the error text, which has
//! had every credential removed.
//!
//! The directory and every file in it belong to the state directory's owner (the service
//! account) from the moment they appear: each is made under a temporary name, given that owner
//! and its mode, and only then renamed into place. A `notify test` run as root that is stopped at
//! any point leaves nothing the service cannot write, with no repair needed afterwards.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use gate_core::config::{Config, Notify};
use gate_core::{Error, Result, fsio};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::util::clean;

const MAX_ERROR: usize = 300;

/// The size limit of one status file, for both its writer and its reader.
const MAX_BYTES: u64 = 4096;

/// A channel's identity: a hash of its kind, its options and the name of its credential (never
/// the credential itself), each field length-prefixed so no two configurations share an
/// encoding. A channel keeps its identity when it moves in the list, and a changed one starts
/// with no status. Whether the message carries the operation does not change where it goes, so
/// it is not part of the identity.
pub fn identity(n: &Notify) -> String {
    let mut h = Sha256::new();
    let mut put = |s: &str| {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    };
    put("vault-gate notify channel");
    put(&n.kind);
    put(&n.options.len().to_string());
    for (k, v) in &n.options {
        put(k);
        put(v);
    }
    match &n.credentials {
        Some(r) => {
            put("credentials");
            put(&r.item);
            put(&r.field);
        }
        None => put("no credentials"),
    }
    hex::encode(h.finalize())
}

fn file(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

/// Record the final outcome of a notice for the channel `id` of `kind`.
pub fn record(dir: &Path, id: &str, kind: &str, outcome: &Result<()>) {
    let error: String = match outcome {
        Ok(()) => String::new(),
        Err(e) => clean(&e.to_string()).chars().take(MAX_ERROR).collect(),
    };
    let entry =
        json!({"kind": kind, "at": gate_core::now(), "ok": outcome.is_ok(), "error": error});
    let bytes = serde_json::to_vec_pretty(&entry).unwrap_or_default();
    let written = owned_dir(dir).and_then(|owner| write_owned(&file(dir, id), &bytes, owner));
    if let Err(e) = written {
        eprintln!("vault-gate: notify: cannot record the delivery result: {e}");
    }
}

/// A uid and gid.
type Owner = (u32, u32);

/// Give `path` `owner` when it has another: what root makes in the service's directory goes to
/// the service. A writer without the right to give files away (any account but root) keeps
/// what it makes, as it always would.
fn give(path: &Path, f: Option<&fs::File>, owner: Owner) -> std::io::Result<()> {
    let m = match f {
        Some(f) => f.metadata()?,
        None => fs::symlink_metadata(path)?,
    };
    if (m.uid(), m.gid()) == owner {
        return Ok(());
    }
    let given = match f {
        Some(f) => std::os::unix::fs::fchown(f, Some(owner.0), Some(owner.1)),
        None => std::os::unix::fs::lchown(path, Some(owner.0), Some(owner.1)),
    };
    match given {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        other => other,
    }
}

/// The status directory, made when missing with the owner of the directory it is in (the state
/// directory), and that owner. It is made under a temporary name and renamed into place once it
/// has its owner and mode, so it never exists with any other.
fn owned_dir(dir: &Path) -> Result<Owner> {
    let io = |p: &Path, e: std::io::Error| Error::io(p.display(), e);
    if let Ok(m) = fs::symlink_metadata(dir) {
        if !m.is_dir() {
            return Err(Error::Invalid(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        return Ok((m.uid(), m.gid()));
    }
    let parent = dir
        .parent()
        .ok_or_else(|| Error::Invalid(format!("{} has no parent", dir.display())))?;
    fsio::ensure_dir(parent, 0o750)?;
    let pm = fs::metadata(parent).map_err(|e| io(parent, e))?;
    let owner = (pm.uid(), pm.gid());
    let tmp = parent.join(format!(
        ".notify-status.{}.tmp",
        gate_core::ids::random_hex(6)
    ));
    fs::DirBuilder::new()
        .mode(0o750)
        .create(&tmp)
        .map_err(|e| io(&tmp, e))?;
    let placed = give(&tmp, None, owner)
        .and_then(|()| fs::set_permissions(&tmp, fs::Permissions::from_mode(0o750)))
        .and_then(|()| fsio::rename_noreplace(&tmp, dir));
    if let Err(e) = placed {
        let _ = fs::remove_dir(&tmp);
        // Another writer made it first; theirs stays, with whatever they have put in it.
        if !dir.is_dir() {
            return Err(io(dir, e));
        }
    }
    let m = fs::metadata(dir).map_err(|e| io(dir, e))?;
    Ok((m.uid(), m.gid()))
}

/// Write `bytes` to `path` whole: a temporary file in the same directory, given `owner` and mode
/// 0640, synced, then renamed into place. Bytes over the reader's limit are refused first.
fn write_owned(path: &Path, bytes: &[u8], owner: Owner) -> Result<()> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::Invalid(format!(
            "{} would be {} bytes, more than the {MAX_BYTES} it may hold",
            path.display(),
            bytes.len()
        )));
    }
    let dir = path
        .parent()
        .ok_or_else(|| Error::Invalid(format!("{} has no parent", path.display())))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", gate_core::ids::random_hex(6)));
    let written = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&tmp)?;
        give(&tmp, Some(&f), owner)?;
        f.set_permissions(fs::Permissions::from_mode(0o640))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(Error::io(path.display(), e));
    }
    Ok(())
}

/// The last outcome recorded for channel `id`, if any.
fn read(dir: &Path, id: &str) -> Option<Value> {
    let bytes = fsio::read_capped(&file(dir, id), MAX_BYTES).ok()??;
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
}

/// Remove the records of channels that are no longer configured (any `<identity>.json` whose
/// identity is not in `keep`); other files are left alone.
pub fn retain(dir: &Path, keep: &[&str]) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
            continue;
        };
        let ours = id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if ours && !keep.contains(&id) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn ago(secs: u64) -> String {
    match secs {
        0..=89 => format!("{secs} s ago"),
        90..=5399 => format!("{} min ago", secs / 60),
        5400..=172_799 => format!("{} h ago", secs / 3600),
        _ => format!("{} days ago", secs / 86_400),
    }
}

/// The channels in `cfg` whose last recorded delivery failed: a label and what happened.
pub fn failures(cfg: &Config) -> Vec<(String, String)> {
    let dir = cfg.paths.notify_status();
    let now = gate_core::now();
    let mut out = Vec::new();
    for (i, n) in cfg.notify.iter().enumerate() {
        let Some(e) = read(&dir, &identity(n)) else {
            continue;
        };
        if e["ok"].as_bool() != Some(false) {
            continue;
        }
        let same = cfg.notify.iter().filter(|m| m.kind == n.kind).count();
        let label = if same > 1 {
            format!("{} #{}", n.kind, i + 1)
        } else {
            n.kind.clone()
        };
        let at = e["at"].as_u64().unwrap_or(0);
        out.push((
            label,
            format!(
                "{}, {}",
                ago(now.saturating_sub(at)),
                e["error"].as_str().unwrap_or("")
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::process::Command;

    use gate_core::Error;
    use gate_core::config::SecretRef;

    use super::*;

    fn notify(kind: &str, opts: &[(&str, &str)], item: Option<&str>) -> Notify {
        Notify {
            kind: kind.into(),
            options: opts
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>(),
            credentials: item.map(|i| SecretRef {
                item: i.into(),
                field: "password".into(),
            }),
            include_operation: true,
        }
    }

    #[test]
    fn the_identity_follows_the_destination_and_nothing_else() {
        let a = notify(
            "ntfy",
            &[("url", "https://n.example"), ("topic", "t")],
            None,
        );
        let mut b = a.clone();
        b.include_operation = false;
        assert_eq!(identity(&a), identity(&b));
        for other in [
            notify(
                "ntfy",
                &[("url", "https://n.example"), ("topic", "u")],
                None,
            ),
            notify(
                "ntfy",
                &[("url", "https://n.example"), ("topic", "t")],
                Some("x"),
            ),
            notify(
                "gotify",
                &[("url", "https://n.example"), ("topic", "t")],
                None,
            ),
            // The same bytes split differently are a different configuration.
            notify(
                "ntfy",
                &[("url", "https://n.exampletopic"), ("", "t")],
                None,
            ),
        ] {
            assert_ne!(identity(&a), identity(&other), "{other:?}");
        }
        assert_ne!(
            identity(&notify("slack", &[], Some("a"))),
            identity(&notify("slack", &[], Some("b")))
        );
    }

    const WRITER: &str = "VG_NOTIFY_STATUS_WRITER";
    const WRITES: usize = 150;

    /// One writer process: records `seq 0`, `seq 1`, ... for its channel, and before each write
    /// checks that its last record is still there; only this process writes that channel.
    fn writer(spec: &str) {
        let (dir, id) = spec.split_once('|').unwrap();
        let dir = Path::new(dir);
        for i in 0..WRITES {
            if i > 0 {
                let last = read(dir, id).expect("my record is gone");
                assert_eq!(
                    last["error"],
                    format!("seq {}", i - 1),
                    "another process undid my record"
                );
            }
            record(dir, id, "webhook", &Err(Error::Backend(format!("seq {i}"))));
        }
    }

    #[test]
    fn writers_in_other_processes_never_undo_a_channel_record() {
        if let Ok(spec) = std::env::var(WRITER) {
            writer(&spec);
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "vg-notify-status-{}",
            gate_core::ids::random_hex(6)
        ));
        let ids: Vec<String> = (0..4)
            .map(|i| {
                identity(&notify(
                    "webhook",
                    &[("url", &format!("https://h{i}"))],
                    None,
                ))
            })
            .collect();
        let children: Vec<_> = ids
            .iter()
            .map(|id| {
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "status::tests::writers_in_other_processes_never_undo_a_channel_record",
                        "--test-threads=1",
                    ])
                    .env(WRITER, format!("{}|{id}", dir.display()))
                    .spawn()
                    .unwrap()
            })
            .collect();
        let ok = children
            .into_iter()
            .map(|mut c| c.wait().unwrap().success())
            .collect::<Vec<_>>();
        for id in &ids {
            let last = read(&dir, id).expect("a record is missing");
            assert_eq!(last["error"], format!("seq {}", WRITES - 1));
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            ok.iter().all(|o| *o),
            "a writer saw its record undone: {ok:?}"
        );
    }

    /// The status directory and its files take the state directory's owner as they appear, so a
    /// root writer stopped before any repair leaves them writable by the service. Needs root to
    /// give files to another account; as anyone else it stops.
    #[test]
    fn status_written_as_root_belongs_to_the_state_directorys_owner() {
        if std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(2).map(str::to_string))
            })
            .as_deref()
            != Some("0")
        {
            return;
        }
        let d =
            std::env::temp_dir().join(format!("vg-notify-owner-{}", gate_core::ids::random_hex(6)));
        let state = d.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::os::unix::fs::chown(&state, Some(4242), Some(4243)).unwrap();
        let dir = state.join("notify-status");
        let id = identity(&notify("slack", &[], Some("a")));
        record(&dir, &id, "slack", &Err(Error::Backend("down".into())));
        for p in [dir.clone(), file(&dir, &id)] {
            let m = std::fs::metadata(&p).unwrap();
            assert_eq!((m.uid(), m.gid()), (4242, 4243), "{}", p.display());
        }
        // A file root left behind under its own owner is replaced by one the service owns.
        std::os::unix::fs::chown(file(&dir, &id), Some(0), Some(0)).unwrap();
        record(&dir, &id, "slack", &Ok(()));
        let m = std::fs::metadata(file(&dir, &id)).unwrap();
        assert_eq!((m.uid(), m.gid()), (4242, 4243));
        assert_eq!(m.mode() & 0o777, 0o640);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn retain_removes_only_records_of_channels_no_longer_configured() {
        let dir = std::env::temp_dir().join(format!(
            "vg-notify-retain-{}",
            gate_core::ids::random_hex(6)
        ));
        let (a, b) = (
            identity(&notify("slack", &[], Some("a"))),
            identity(&notify("slack", &[], Some("b"))),
        );
        record(&dir, &a, "slack", &Ok(()));
        record(&dir, &b, "slack", &Ok(()));
        std::fs::write(dir.join("notes.json"), "{}").unwrap();
        retain(&dir, &[a.as_str()]);
        assert!(read(&dir, &a).is_some());
        assert!(read(&dir, &b).is_none());
        assert!(dir.join("notes.json").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
