//! Running a child with every wait bounded: its own process group, killed at a wall clock;
//! output kept up to a cap (the first or the last bytes); input fed from a thread.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use gate_core::{Error, Result};
use rustix::process::{Pid, Signal, kill_process_group};

/// After the leader exits and its group is killed, how long the output may stay open (held by
/// something that left the group) before it is abandoned.
const DRAIN_WALL: Duration = Duration::from_secs(5);

/// Which bytes of a stream to keep once it passes the cap.
#[derive(Debug, Clone, Copy)]
pub enum Keep {
    /// The first n bytes; the rest is read and dropped.
    Head(usize),
    /// The last n bytes.
    Tail(usize),
}

#[derive(Debug, Default)]
struct Buf {
    data: VecDeque<u8>,
    total: u64,
}

impl Buf {
    fn push(&mut self, b: &[u8], keep: Keep) {
        self.total += b.len() as u64;
        match keep {
            Keep::Head(n) => {
                let room = n.saturating_sub(self.data.len());
                self.data.extend(&b[..b.len().min(room)]);
            }
            Keep::Tail(n) => {
                self.data.extend(b);
                let over = self.data.len().saturating_sub(n);
                self.data.drain(..over);
            }
        }
    }
}

/// One stream's kept bytes and how many there were in all.
#[derive(Debug, Default)]
pub struct Stream {
    pub bytes: Vec<u8>,
    pub total: u64,
}

impl Stream {
    pub fn cut(&self) -> bool {
        self.total > self.bytes.len() as u64
    }
}

/// What the child did.
#[derive(Debug)]
pub struct Ran {
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// stdout, or stdout and stderr together when they were merged.
    pub out: Stream,
    /// stderr when kept apart; empty when merged.
    pub err: Stream,
}

impl Ran {
    pub fn success(&self) -> bool {
        self.exit == Some(0) && !self.timed_out
    }
}

pub struct Opts {
    pub stdin: Option<Vec<u8>>,
    /// stdout and stderr into one pipe, in the order they were written.
    pub merge: bool,
    pub keep_out: Keep,
    pub keep_err: Keep,
    pub wall: Duration,
}

fn reader(mut rd: impl Read + Send + 'static, keep: Keep) -> mpsc::Receiver<Stream> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Buf::default();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            match rd.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.push(&chunk[..n], keep),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = tx.send(Stream {
            bytes: buf.data.into_iter().collect(),
            total: buf.total,
        });
    });
    rx
}

fn kill_group(pgid: Option<Pid>) {
    if let Some(p) = pgid {
        // The group may already be gone; nothing to do then.
        let _ = kill_process_group(p, Signal::KILL);
    }
}

/// Spawn, retrying briefly while the program is busy being written (ETXTBSY: a file just
/// written can still be open in a child another thread forked).
fn spawn(cmd: &mut Command) -> std::io::Result<std::process::Child> {
    let mut tries = 0;
    loop {
        match cmd.spawn() {
            Err(e)
                if e.raw_os_error() == Some(rustix::io::Errno::TXTBSY.raw_os_error())
                    && tries < 5 =>
            {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// Run `cmd` in its own process group. At `wall` the group is killed; when the leader exits,
/// anything it left in the group is killed too.
pub fn run(cmd: Command, opts: Opts) -> Result<Ran> {
    run_watched(cmd, opts, &|_, _| {})
}

/// As [`run`], telling `group` the child's process group once it has started (`true`) and once
/// it has been killed at the end (`false`), so whoever must stop it early (a command stopped by
/// a signal, see [`crate::scratch`]) can.
pub fn run_watched(mut cmd: Command, opts: Opts, group: &dyn Fn(Pid, bool)) -> Result<Ran> {
    let what = cmd.get_program().to_string_lossy().to_string();
    let merged = if opts.merge {
        let (rd, wr) = std::io::pipe().map_err(|e| Error::Backend(format!("pipe: {e}")))?;
        let wr2 = wr
            .try_clone()
            .map_err(|e| Error::Backend(format!("pipe: {e}")))?;
        cmd.stdout(wr).stderr(wr2);
        Some(reader(rd, opts.keep_out))
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        None
    };
    cmd.stdin(if opts.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.process_group(0);
    let mut child =
        spawn(&mut cmd).map_err(|e| Error::Backend(format!("cannot start {what}: {e}")))?;
    // The parent's copies of a merged pipe's write end go with the command, so the reader
    // sees end of file when the child's do.
    drop(cmd);
    let pgid = Pid::from_raw(child.id() as i32);
    if let Some(p) = pgid {
        group(p, true);
    }
    let (out_rx, err_rx) = match merged {
        Some(rx) => (Some(rx), None),
        None => (
            child.stdout.take().map(|s| reader(s, opts.keep_out)),
            child.stderr.take().map(|s| reader(s, opts.keep_err)),
        ),
    };
    if let (Some(input), Some(mut stdin)) = (opts.stdin, child.stdin.take()) {
        std::thread::spawn(move || {
            // A child that stops reading early closes the pipe; that is its choice.
            let _ = stdin.write_all(&input);
        });
    }
    let (wait_tx, wait_rx) = mpsc::channel::<std::io::Result<ExitStatus>>();
    std::thread::spawn(move || {
        let _ = wait_tx.send(child.wait());
    });
    let mut timed_out = false;
    let status = match wait_rx.recv_timeout(opts.wall) {
        Ok(s) => s,
        Err(_) => {
            kill_group(pgid);
            timed_out = true;
            wait_rx
                .recv()
                .map_err(|_| Error::Backend(format!("lost the wait on {what}")))?
        }
    };
    kill_group(pgid);
    if let Some(p) = pgid {
        group(p, false);
    }
    let status = status.map_err(|e| Error::Backend(format!("wait on {what}: {e}")))?;
    let collect = |rx: Option<mpsc::Receiver<Stream>>| {
        rx.and_then(|rx| rx.recv_timeout(DRAIN_WALL).ok())
            .unwrap_or_default()
    };
    let out = collect(out_rx);
    let err = collect(err_rx);
    Ok(Ran {
        exit: status.code(),
        signal: status.signal(),
        timed_out,
        out,
        err,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn opts(wall: u64) -> Opts {
        Opts {
            stdin: None,
            merge: true,
            keep_out: Keep::Tail(1 << 20),
            keep_err: Keep::Head(0),
            wall: Duration::from_secs(wall),
        }
    }

    #[test]
    fn merged_output_and_exit() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "echo out; echo err >&2; exit 3"]);
        let r = run(c, opts(10)).unwrap();
        assert_eq!(r.exit, Some(3));
        assert!(!r.timed_out);
        let text = String::from_utf8_lossy(&r.out.bytes);
        assert!(text.contains("out") && text.contains("err"));
    }

    #[test]
    fn separate_streams_and_stdin() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "cat; echo oops >&2"]);
        let r = run(
            c,
            Opts {
                stdin: Some(b"fed in".to_vec()),
                merge: false,
                keep_out: Keep::Head(1024),
                keep_err: Keep::Head(1024),
                wall: Duration::from_secs(10),
            },
        )
        .unwrap();
        assert_eq!(r.out.bytes, b"fed in");
        assert_eq!(r.err.bytes, b"oops\n");
        assert!(r.success());
    }

    #[test]
    fn kills_the_group_at_the_wall() {
        let mut c = Command::new("/bin/sh");
        // A grandchild in the same group holds the pipe open; it must die with the group.
        c.args(["-c", "sleep 30 & sleep 30"]);
        let start = Instant::now();
        let r = run(c, opts(1)).unwrap();
        assert!(r.timed_out);
        assert_eq!(r.signal, Some(9));
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn keeps_head_or_tail() {
        let mut b = Buf::default();
        b.push(b"abcdef", Keep::Head(4));
        b.push(b"gh", Keep::Head(4));
        assert_eq!(b.data.iter().copied().collect::<Vec<_>>(), b"abcd");
        assert_eq!(b.total, 8);
        let mut t = Buf::default();
        t.push(b"abcdef", Keep::Tail(4));
        t.push(b"gh", Keep::Tail(4));
        assert_eq!(t.data.iter().copied().collect::<Vec<_>>(), b"efgh");
    }
}
