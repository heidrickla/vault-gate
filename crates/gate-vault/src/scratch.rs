//! Throwaway data directories for vault CLIs started outside the service: the commands that
//! open the store (doctor, notify test, the DNS pin) and setup's login check. The CLI's login
//! state for the vault account (its access and refresh tokens) is written there, so the
//! directory lives exactly as long as something uses it and no longer.
//!
//! A [`Scratch`] is a new directory `vault-gate-check-<random>` under a base directory, mode
//! 0700, held by an exclusive `flock` on the directory itself and marked held once locked. Each
//! vault CLI started in it inherits that lock ([`crate::cli::VaultCli`]), so the lock is
//! released only when the command and every CLI child it started have ended, however they
//! end. Dropping the `Scratch` removes the directory.
//!
//! A command stopped by a signal it can catch (SIGINT from Ctrl-C, SIGTERM, SIGHUP when its
//! terminal goes) first kills the CLIs running in its scratch directories and removes the
//! directories, then ends by that signal as it would have without vault-gate's handler. A CLI
//! runs in a process group of its own, which the terminal's Ctrl-C does not reach: left
//! running, it would go on to log in and write its tokens into a directory nobody removes
//! until the next command. A signal the command was started ignoring (`nohup`, a background
//! job of a script) stays ignored. A command killed outright (SIGKILL) takes its CLIs with it
//! (their parent-death signal), so none goes on to log in; its directory, like one a power cut
//! left, is marked held with nobody holding its lock, and the next `Scratch` made under the
//! same base removes it ([`Scratch::new`] sweeps first).

use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::{AsFd, IntoRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, MutexGuard, Once, PoisonError};

use gate_core::{Error, Result};
use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::process::{Pid, Signal, kill_process_group};

/// The name every scratch directory starts with.
pub const PREFIX: &str = "vault-gate-check-";
/// Written into a scratch directory once its command holds the directory's lock.
const HELD: &str = ".held";
/// The signals that stop a command, caught to take its scratch directories with it.
const STOPS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// This process's live scratch directories, each with the process groups of the CLIs running
/// in it.
static LIVE: Mutex<BTreeMap<PathBuf, Vec<Pid>>> = Mutex::new(BTreeMap::new());
/// The write end of the pipe through which the signal handler wakes the stop thread.
static WAKE: AtomicI32 = AtomicI32::new(-1);

fn live() -> MutexGuard<'static, BTreeMap<PathBuf, Vec<Pid>>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A throwaway data directory and the lock that keeps it while it is used (see the module).
#[derive(Debug)]
pub struct Scratch {
    dir: PathBuf,
    /// Held open for its lock alone; closing it (and every inherited copy) releases the lock.
    lock: OwnedFd,
    /// Remove the directory when dropped; false only for [`Scratch::abandon`].
    remove: bool,
}

impl Scratch {
    /// Sweep `base` of directories whose commands were stopped, then make and hold a new one.
    pub fn new(base: &Path) -> Result<Self> {
        catch_stops();
        Self::sweep(base);
        let dir = base.join(format!("{PREFIX}{}", gate_core::ids::random_hex(6)));
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| Error::io(dir.display(), e))?;
        }
        let io = |e: std::io::Error| Error::io(dir.display(), e);
        let lock = open(&dir).map_err(io)?;
        rustix::fs::flock(&lock, FlockOperation::LockExclusive).map_err(|e| io(e.into()))?;
        // Built now, so a failure below still removes the directory, as does a stop.
        let s = Self {
            dir,
            lock,
            remove: true,
        };
        live().insert(s.dir.clone(), Vec::new());
        std::fs::File::create(s.dir.join(HELD)).map_err(|e| Error::io(s.dir.display(), e))?;
        Ok(s)
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// A CLI running in this directory, in process group `group`, has started (`running`) or
    /// ended; a stopped command kills the groups still running.
    pub(crate) fn cli(&self, group: Pid, running: bool) {
        if let Some(groups) = live().get_mut(&self.dir) {
            groups.retain(|g| *g != group);
            if running {
                groups.push(group);
            }
        }
    }

    /// The descriptor that holds the lock, for a child to inherit.
    pub(crate) fn lock(&self) -> std::os::fd::BorrowedFd<'_> {
        self.lock.as_fd()
    }

    /// Remove every scratch directory under `base` that this account owns, that is marked held
    /// and whose lock no process holds. One not marked is a command's between making it and
    /// taking its lock, and stays. Best effort: what cannot be read or removed is left.
    pub fn sweep(base: &Path) {
        let Ok(entries) = std::fs::read_dir(base) else {
            return;
        };
        let me = rustix::process::geteuid().as_raw();
        for e in entries.flatten() {
            let p = e.path();
            if !e.file_name().to_string_lossy().starts_with(PREFIX)
                || !e.file_type().is_ok_and(|t| t.is_dir())
            {
                continue;
            }
            let Ok(f) = open(&p) else { continue };
            let mine = rustix::fs::fstat(&f).is_ok_and(|st| st.st_uid == me);
            if !mine
                || std::fs::symlink_metadata(p.join(HELD)).is_err()
                || rustix::fs::flock(&f, FlockOperation::NonBlockingLockExclusive).is_err()
            {
                continue;
            }
            let _ = std::fs::remove_dir_all(&p);
        }
    }

    /// Close this process's copy of the lock and leave the directory, as a command that was
    /// killed does.
    #[cfg(test)]
    pub(crate) fn abandon(mut self) {
        self.remove = false;
    }
}

impl Drop for Scratch {
    /// The directory goes first; the lock is released after it, when the field drops.
    fn drop(&mut self) {
        if self.remove {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
        live().remove(&self.dir);
    }
}

/// Catch [`STOPS`] for this process, once (see the module). Best effort: a command that cannot
/// leaves a stopped run's directory to the next command's sweep.
fn catch_stops() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = install_stops();
    });
}

fn install_stops() -> std::io::Result<()> {
    let (rd, wr) = std::io::pipe()?;
    std::thread::Builder::new()
        .name("scratch-stop".into())
        .spawn(move || stopped(rd))?;
    WAKE.store(wr.into_raw_fd(), Ordering::SeqCst);
    for sig in STOPS {
        // SAFETY: sigaction(2) on a zeroed struct, installing a handler that only calls
        // write(2) and saves and restores errno, all async-signal-safe.
        unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(sig, std::ptr::null(), &mut old) != 0
                || old.sa_sigaction == libc::SIG_IGN
            {
                continue;
            }
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = on_stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
            act.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut act.sa_mask);
            libc::sigaction(sig, &act, std::ptr::null_mut());
        }
    }
    Ok(())
}

/// The handler of [`STOPS`]: hand the signal to the stop thread.
extern "C" fn on_stop(sig: libc::c_int) {
    // SAFETY: errno is this thread's; write(2) is async-signal-safe and its result is not
    // needed (a second signal while the stop thread works changes nothing).
    unsafe {
        let errno = *libc::__errno_location();
        let b = sig as u8;
        libc::write(WAKE.load(Ordering::SeqCst), (&raw const b).cast(), 1);
        *libc::__errno_location() = errno;
    }
}

/// The stop thread: at the first stop, kill the CLIs running in every live scratch directory,
/// remove the directories, then end the process by that signal.
fn stopped(mut rd: std::io::PipeReader) {
    let mut b = [0u8; 1];
    if rd.read_exact(&mut b).is_err() {
        return;
    }
    let sig = libc::c_int::from(b[0]);
    // Held to the end, so no new directory appears behind the sweep.
    let live = live();
    for (dir, groups) in live.iter() {
        for g in groups {
            let _ = kill_process_group(*g, Signal::KILL);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    // SAFETY: back to the default action, then raised in this thread: the process ends by
    // the signal (its exit status says so), as it would have without the handler.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
    std::process::exit(128 + sig);
}

/// Open a directory for its lock: never through a symbolic link, closed on exec unless a child
/// is given it on purpose.
fn open(dir: &Path) -> std::io::Result<OwnedFd> {
    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::tests::{child_done, in_child_run};
    use crate::cli::{Kind, VaultCli};
    use gate_core::config::Config;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::Arc;

    fn names(base: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(base)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn name(s: &Scratch) -> String {
        s.path().file_name().unwrap().to_string_lossy().into_owned()
    }

    /// A directory whose command was killed goes with the next one made; one a live command
    /// holds, and one not yet marked held, stay; a dropped one is gone.
    /// Set in the child runs of these tests. They run alone: a test in the same process that
    /// forks a child holds a copy of every descriptor until that child execs, a lock included.
    const CHILD: &str = "VAULT_GATE_TEST_SCRATCH_CHILD";

    #[test]
    fn the_next_scratch_sweeps_only_what_nobody_holds() {
        if std::env::var_os(CHILD).is_none() {
            return in_child_run(
                "scratch::tests::the_next_scratch_sweeps_only_what_nobody_holds",
                CHILD,
            )
            .unwrap();
        }
        let d = tempfile::tempdir().unwrap();
        let base = d.path();
        let killed = Scratch::new(base).unwrap();
        let killed_name = name(&killed);
        std::fs::write(killed.path().join("data.json"), "tokens").unwrap();
        killed.abandon();
        let unmarked = base.join(format!("{PREFIX}unmarked"));
        std::fs::create_dir(&unmarked).unwrap();
        let running = Scratch::new(base).unwrap();
        assert!(!names(base).contains(&killed_name));
        let mode = std::fs::metadata(running.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let next = Scratch::new(base).unwrap();
        let mut want = vec![name(&running), name(&next), format!("{PREFIX}unmarked")];
        want.sort();
        assert_eq!(names(base), want);
        drop(next);
        drop(running);
        assert_eq!(names(base), vec![format!("{PREFIX}unmarked")]);
        child_done(CHILD);
    }

    /// A vault CLI started in a scratch directory holds it for as long as it runs, also after
    /// the command that started it was stopped: the next command's sweep leaves it until the CLI
    /// has ended, and only then removes it.
    #[test]
    fn a_cli_still_running_keeps_its_directory_after_its_command_stopped() {
        if std::env::var_os(CHILD).is_none() {
            return in_child_run(
                "scratch::tests::a_cli_still_running_keeps_its_directory_after_its_command_stopped",
                CHILD,
            )
            .unwrap();
        }
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("tmp");
        std::fs::create_dir(&base).unwrap();
        let started = d.path().join("started");
        let release = d.path().join("release");
        for fifo in [&started, &release] {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                fifo,
                rustix::fs::FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
        }
        // A CLI that says it started, then waits to be released.
        let bin = d.path().join("bws");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\necho go > {started}\nread x < {release}\n",
                started = started.display(),
                release = release.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = Config::default();
        cfg.secrets.cli = bin.display().to_string();
        let scratch = Arc::new(Scratch::new(&base).unwrap());
        let dir = scratch.path().to_path_buf();
        let cli = VaultCli::in_scratch(&cfg, Kind::Bws, scratch.clone()).unwrap();
        cli.prepare().unwrap();
        let mut child = cli
            .command(&["wait"], &[])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(std::fs::read_to_string(&started).unwrap(), "go\n");
        // The command is stopped: its own copy of the lock is gone, the directory left.
        drop(cli);
        Arc::try_unwrap(scratch).unwrap().abandon();
        Scratch::sweep(&base);
        let kept = dir.exists();
        // Released before any assertion, so a failure leaves no CLI waiting.
        std::fs::write(&release, "x\n").unwrap();
        child.wait().unwrap();
        assert!(kept, "swept while the CLI in it still runs");
        Scratch::sweep(&base);
        assert!(!dir.exists());
        child_done(CHILD);
    }

    /// Set in the child run of [`a_stopped_command_takes_its_cli_and_directory_with_it`]: the
    /// stand-in CLI the child runs in a scratch directory under `tmp` beside it.
    const STOP_CHILD: &str = "VAULT_GATE_TEST_SCRATCH_STOP_CHILD";

    /// A command stopped by Ctrl-C (SIGINT), SIGTERM or SIGHUP while a vault CLI runs in its
    /// scratch directory, as setup's login check does while the server is slow, ends by that
    /// signal and takes the CLI and the directory with it: no CLI goes on to log in and leave
    /// its tokens in a directory that stays until the next command. One killed by SIGKILL
    /// takes the CLI with it too, and its directory goes with the next command's sweep.
    #[test]
    fn a_stopped_command_takes_its_cli_and_directory_with_it() {
        if let Some(bin) = std::env::var_os(STOP_CHILD) {
            // The command, as started from a terminal: the stops have their default action.
            for sig in STOPS {
                // SAFETY: setting a signal's default action.
                unsafe { libc::signal(sig, libc::SIG_DFL) };
            }
            let bin = PathBuf::from(bin);
            let mut cfg = Config::default();
            cfg.secrets.cli = bin.display().to_string();
            let scratch = Arc::new(Scratch::new(&bin.parent().unwrap().join("tmp")).unwrap());
            let cli = VaultCli::in_scratch(&cfg, Kind::Bws, scratch).unwrap();
            let ran = cli.run(&["login"], &[], &[]);
            panic!("the CLI ended before the command was stopped: {ran:?}");
        }
        for sig in STOPS.into_iter().chain([libc::SIGKILL]) {
            let d = tempfile::tempdir().unwrap();
            let base = d.path().join("tmp");
            std::fs::create_dir(&base).unwrap();
            let (started, release) = (d.path().join("started"), d.path().join("release"));
            for fifo in [&started, &release] {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    fifo,
                    rustix::fs::FileType::Fifo,
                    Mode::from_raw_mode(0o600),
                    0,
                )
                .unwrap();
            }
            let login = d.path().join("login");
            // A CLI that says it started, waits for the server (until released), then logs in.
            let bin = d.path().join("bws");
            std::fs::write(
                &bin,
                format!(
                    "#!/bin/sh\nsleep 0.2\necho go > {started}\nread x < {release}\necho tokens > {login}\n",
                    started = started.display(),
                    release = release.display(),
                    login = login.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "scratch::tests::a_stopped_command_takes_its_cli_and_directory_with_it",
                    "--test-threads",
                    "1",
                ])
                .env(STOP_CHILD, &bin)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let s = started.clone();
            std::thread::spawn(move || tx.send(std::fs::read_to_string(s)));
            if rx.recv_timeout(std::time::Duration::from_secs(30)).is_err() {
                let _ = child.kill();
                panic!("the CLI did not start");
            }
            // SAFETY: sending a signal to the child this test started and has not reaped.
            unsafe { libc::kill(child.id() as libc::pid_t, sig) };
            let status = child.wait().unwrap();
            // Wait until nobody waits to read the release any more (the CLI has ended),
            // releasing a CLI that still waits: one the stop left running then logs in.
            let ended = (0..100).any(|_| {
                let open = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&release);
                match open {
                    Err(e) if e.raw_os_error() == Some(libc::ENXIO) => true,
                    Ok(mut f) => {
                        let _ = std::io::Write::write_all(&mut f, b"x\n");
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        false
                    }
                    Err(e) => panic!("{e}"),
                }
            });
            assert_eq!(
                std::os::unix::process::ExitStatusExt::signal(&status),
                Some(sig),
                "{status}"
            );
            assert!(ended, "the CLI never ended after a stop by {sig}");
            if sig == libc::SIGKILL {
                // Nothing could remove it; the next command's sweep does.
                assert_eq!(names(&base).len(), 1);
                Scratch::sweep(&base);
            }
            assert_eq!(names(&base), Vec::<String>::new(), "stopped by {sig}");
            assert!(!login.exists(), "the CLI logged in after a stop by {sig}");
        }
    }
}
