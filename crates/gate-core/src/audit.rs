//! The audit log: one JSON object per line, appended and synced. Each record carries the
//! SHA-256 of the record before it, so a removed or edited line breaks the chain `verify` checks.
//! With `audit.syslog` set, each line is also sent to a remote syslog server (RFC 5424, over UDP
//! or over TCP with octet counting, RFC 6587), so a copy survives someone who gains root here.
//!
//! The service and the CLI write the main log from their own processes, and the root helper
//! writes its own chain in its directory, so a record is committed under an exclusive lock on
//! the log file itself (`flock`): finding the chain's tip, appending, syncing and forwarding to
//! syslog are one step, and no two writers can name the same predecessor or forward out of
//! order. Readers take the shared lock, so they never see a line half written.
//!
//! The chain alone cannot tell a log whose newest records were cut off from a shorter log: what
//! is left is still a valid chain. So each record also appends the chain's head (its sequence
//! number, the hash of its line and where the line ends) to `<log>.head`, under the same lock,
//! and `verify` requires the log to end where the newest head line says and to begin where the
//! first one says. The head file is append-only like the log, and gets the same `chattr +a`
//! and ownership. Someone who can rewrite both files consistently (root, or the service account
//! without `chattr +a`) is not caught by this; the remote syslog copy is what survives that.
//!
//! The protocol holds across a stop at any point:
//! - A log starts with its first record, made in a temporary file and linked into place whole;
//!   its head line follows the same way. A log whose single record has no head yet is what a
//!   stop between the two leaves; the next writer finishes it.
//! - A stop in an append leaves a line cut short. The next writer ends it with a newline, and
//!   its record names the SHA-256 of every byte since the record before (`gap`), so the cut line
//!   is accounted for and the chain still links record to record. A line no record accounts for
//!   is not part of the chain, and neither is anything after it.
//! - A record is committed once its head line is written; a log one record past its head is
//!   what a stop between the two leaves, and is accepted.
//!
//! The log has no total size: a writer finds the tip from the newest head line and reads only
//! what follows it, and `verify` and `tail` read it a line at a time. A record line is at most
//! [`MAX_RECORD`] bytes, for writing and reading alike.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Error, Result, fsio};

/// The longest record line, without its newline. A longer line is never written, and never
/// read as a record.
pub const MAX_RECORD: usize = 1 << 20;
/// The longest head line.
const MAX_HEAD_LINE: usize = 1024;
/// How far from its end the newest head line is looked for.
const HEAD_WINDOW: u64 = 64 * 1024;
/// The root helper's own chain, in its directory (`root_runs.state_dir`).
pub const HELPER_LOG: &str = "audit.log";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub at: u64,
    /// `request`, `approve`, `reject`, `withdraw`, `expire`, `run`, `result`, `enroll`,
    /// `revoke`, `client-add`, `client-remove`, `config`, `setup`, `refuse`.
    pub event: String,
    /// Who did it: an approver, a client, `cli`, `system`.
    pub actor: String,
    #[serde(default)]
    pub request: Option<String>,
    /// Event details. Never secret values.
    #[serde(default)]
    pub detail: Value,
    /// SHA-256 of the previous record's line, hex; empty for the first.
    pub prev: String,
    /// SHA-256 of the bytes between the previous record's line and this one, hex, when a stop
    /// left any there (a line cut short, then ended by this record's writer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
}

pub struct Audit {
    path: PathBuf,
    remote: Option<Remote>,
}

/// One line of `<log>.head`: the record count after a record was written, the SHA-256 of that
/// record's line, and the offset just past its newline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    seq: u64,
    hash: String,
    end: u64,
}

/// The head file of the log at `log`: `<log>.head`.
pub fn head_path(log: &Path) -> PathBuf {
    let mut p = log.as_os_str().to_owned();
    p.push(".head");
    PathBuf::from(p)
}

/// Every chain that is a log of record under `cfg`: the main log, and the root helper's while
/// root runs are on or any of its chain is there (its log or its head file). A chain stays a log
/// of record once it exists: turning root runs off does not take it out of the inventory. One
/// whose presence cannot be told (a directory this account cannot read) is listed, so its
/// check says it could not be read rather than skip it. `audit verify` and `doctor` check each.
pub fn chains(cfg: &crate::config::Config) -> Vec<PathBuf> {
    let mut out = vec![cfg.audit_path()];
    let helper = cfg.root_runs.state_dir.join(HELPER_LOG);
    let present = |p: &Path| p.try_exists().unwrap_or(true);
    if cfg.root_runs.enabled || present(&helper) || present(&head_path(&helper)) {
        out.push(helper);
    }
    out
}

/// A record as one line, refused when longer than [`MAX_RECORD`].
fn record_line(rec: &Record) -> Result<String> {
    let line = serde_json::to_string(rec).map_err(|e| Error::Invalid(e.to_string()))?;
    if line.len() > MAX_RECORD {
        return Err(Error::Invalid(format!(
            "an audit record of {} bytes is longer than the {MAX_RECORD} a record may be",
            line.len()
        )));
    }
    Ok(line)
}

/// What a pass over a log found: the records that chain one to the next from the start (or from
/// a head line), and the bytes after the newest that no record accounts for yet.
#[derive(Default)]
struct Chain {
    /// Records chained so far.
    n: u64,
    /// Hash and end of record 1, of the newest record and of the one before it.
    first: Option<(String, u64)>,
    newest: Option<(String, u64)>,
    before: Option<(String, u64)>,
    /// The bytes since the newest record, hashed.
    gap: Sha256,
    gap_len: u64,
    /// Where the pass is in the file.
    offset: u64,
    /// The line number (from 1) of the first line no record accounted for, when the pass
    /// started at the beginning.
    lines: u64,
    stray: Option<u64>,
    /// The newest records, for `tail`, and how many to keep.
    kept: VecDeque<Record>,
    keep: usize,
}

impl Chain {
    /// A pass that starts just after the record a head line names.
    fn after(h: &Head) -> Self {
        Chain {
            n: h.seq,
            newest: Some((h.hash.clone(), h.end)),
            offset: h.end,
            ..Chain::default()
        }
    }

    fn newest_hash(&self) -> &str {
        self.newest.as_ref().map_or("", |(h, _)| h.as_str())
    }

    /// What the next record must name as its gap.
    fn gap_hash(&self) -> Option<String> {
        (self.gap_len > 0).then(|| hex::encode(self.gap.clone().finalize()))
    }

    /// The hash and end of record `seq`, when it is the newest or the one before.
    fn named(&self, seq: u64) -> Option<&(String, u64)> {
        if seq == self.n {
            self.newest.as_ref()
        } else if seq + 1 == self.n {
            self.before.as_ref()
        } else {
            None
        }
    }

    fn stray_bytes(&mut self, b: &[u8]) {
        self.gap.update(b);
        self.gap_len += b.len() as u64;
        self.offset += b.len() as u64;
    }

    /// One whole line, without its newline: a record when it links to the newest and accounts
    /// for what lies between, else part of the gap.
    fn line(&mut self, line: &[u8]) {
        self.lines += 1;
        let rec = serde_json::from_slice::<Record>(line)
            .ok()
            .filter(|r| r.prev == self.newest_hash() && r.gap == self.gap_hash());
        let Some(rec) = rec else {
            self.stray.get_or_insert(self.lines);
            self.stray_bytes(line);
            self.stray_bytes(b"\n");
            return;
        };
        self.offset += line.len() as u64 + 1;
        self.n += 1;
        self.before = self.newest.take();
        self.newest = Some((fsio::sha256_hex(line), self.offset));
        if self.n == 1 {
            self.first = self.newest.clone();
        }
        self.gap = Sha256::new();
        self.gap_len = 0;
        if self.keep > 0 {
            if self.kept.len() == self.keep {
                self.kept.pop_front();
            }
            self.kept.push_back(rec);
        }
    }

    /// Read `f` from the pass's offset to its end. A last line without its newline is one a
    /// stop cut short: not read.
    fn read(mut self, f: &File, path: &Path) -> Result<Chain> {
        let io = |e| Error::io(path.display(), e);
        let mut r = BufReader::with_capacity(64 * 1024, f);
        r.seek(SeekFrom::Start(self.offset)).map_err(io)?;
        let mut line = Vec::new();
        loop {
            line.clear();
            (&mut r)
                .take(MAX_RECORD as u64 + 1)
                .read_until(b'\n', &mut line)
                .map_err(io)?;
            if line.last() == Some(&b'\n') {
                line.pop();
                self.line(&line);
                continue;
            }
            if line.len() <= MAX_RECORD {
                // The end of the file, after a whole line or a part of one.
                return Ok(self);
            }
            // Longer than any record: part of the gap, read through to its newline.
            self.lines += 1;
            self.stray.get_or_insert(self.lines);
            self.stray_bytes(&line);
            loop {
                let buf = r.fill_buf().map_err(io)?;
                if buf.is_empty() {
                    return Ok(self);
                }
                let (n, done) = match buf.iter().position(|&b| b == b'\n') {
                    Some(i) => (i + 1, true),
                    None => (buf.len(), false),
                };
                self.stray_bytes(&buf[..n]);
                r.consume(n);
                if done {
                    break;
                }
            }
        }
    }
}

/// The first and the newest whole lines of a head file that parse; `None` when it has none.
/// Read with the log's lock held. The first line was linked into place whole, so one that does
/// not parse is an error; a later line cut short by a stop is passed over.
fn heads(path: &Path) -> Result<Option<(Head, Head)>> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(path.display(), e)),
    };
    let io = |e| Error::io(path.display(), e);
    let mut first = Vec::new();
    BufReader::new((&f).take(MAX_HEAD_LINE as u64 + 1))
        .read_until(b'\n', &mut first)
        .map_err(io)?;
    if first.last() != Some(&b'\n') {
        return Ok(None);
    }
    let parse = |l: &[u8]| serde_json::from_slice::<Head>(l).ok();
    let first = parse(&first[..first.len() - 1]).ok_or_else(|| {
        Error::Invalid(format!(
            "{}: the first line is not a head line",
            path.display()
        ))
    })?;
    // The newest: the last whole line that parses, near the end. Bytes after the last newline
    // are a line a stop cut short.
    let len = f.metadata().map_err(io)?.len();
    let start = len.saturating_sub(HEAD_WINDOW);
    let mut w = vec![0u8; (len - start) as usize];
    f.read_exact_at(&mut w, start).map_err(io)?;
    let whole = w
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(&w[..0], |i| &w[..i]);
    let mut lines = whole.split(|&b| b == b'\n');
    if start > 0 {
        // The window began inside a line.
        lines.next();
    }
    let newest = lines.rev().find_map(parse).ok_or_else(|| {
        Error::Invalid(format!(
            "{}: no head line in its last {HEAD_WINDOW} bytes",
            path.display()
        ))
    })?;
    Ok(Some((first, newest)))
}

/// The SHA-256 of the line ending (with its newline) at `end`, if one does: read back from `end`
/// a few kilobytes first, then as far as the longest record.
fn line_before(f: &File, end: u64) -> Option<String> {
    for reach in [4096, MAX_RECORD as u64 + 1] {
        let start = end.saturating_sub(reach);
        let mut w = vec![0u8; (end - start) as usize];
        if end == 0 || f.read_exact_at(&mut w, start).is_err() || w.pop() != Some(b'\n') {
            return None;
        }
        match w.iter().rposition(|&b| b == b'\n') {
            Some(i) => return Some(fsio::sha256_hex(&w[i + 1..])),
            None if start == 0 => return Some(fsio::sha256_hex(&w)),
            None => {}
        }
    }
    None
}

/// How a syslog server is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// Parse `audit.syslog`: empty for none, else `udp://host:port` or `tcp://host:port`.
pub fn parse_syslog(s: &str) -> Result<Option<(Transport, String)>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let bad = || {
        Error::Invalid(format!(
            "audit.syslog must be udp://host:port or tcp://host:port, not {s:?}"
        ))
    };
    let (t, rest) = if let Some(r) = s.strip_prefix("udp://") {
        (Transport::Udp, r)
    } else if let Some(r) = s.strip_prefix("tcp://") {
        (Transport::Tcp, r)
    } else {
        return Err(bad());
    };
    let (host, port) = rest.rsplit_once(':').ok_or_else(bad)?;
    if host.is_empty() || port.parse::<u16>().map_or(true, |p| p == 0) || rest.contains('/') {
        return Err(bad());
    }
    Ok(Some((t, rest.to_string())))
}

/// One audit line as an RFC 5424 message: facility authpriv, severity info, app `vault-gate`,
/// message id `audit`, the time left to the receiver.
fn syslog_message(host: &str, line: &str) -> String {
    format!("<86>1 - {host} vault-gate - audit - {line}")
}

/// The host name for syslog: printable ASCII without spaces, or `-`.
fn syslog_host() -> String {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let h = h.trim();
    if h.is_empty() || h.len() > 255 || !h.bytes().all(|b| b.is_ascii_graphic()) {
        "-".into()
    } else {
        h.to_string()
    }
}

const SYSLOG_TIMEOUT: Duration = Duration::from_secs(2);

/// The remote copy. Sending never fails a record: the file is the log of record, and a
/// failure to send is reported on stderr (the journal).
struct Remote {
    transport: Transport,
    addr: String,
    host: String,
    tcp: Mutex<Option<TcpStream>>,
}

impl Remote {
    fn send(&self, line: &str) -> std::io::Result<()> {
        let msg = syslog_message(&self.host, line);
        match self.transport {
            Transport::Udp => {
                let sock = UdpSocket::bind(if self.addr.starts_with('[') {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                })?;
                sock.send_to(msg.as_bytes(), &self.addr).map(|_| ())
            }
            Transport::Tcp => {
                let mut held = self.tcp.lock().unwrap_or_else(|e| e.into_inner());
                let frame = format!("{} {msg}", msg.len());
                // One retry on a fresh connection, for a server that closed an idle one.
                for _ in 0..2 {
                    if held.is_none() {
                        *held = Some(connect(&self.addr)?);
                    }
                    if let Some(c) = held.as_mut() {
                        match c.write_all(frame.as_bytes()) {
                            Ok(()) => return Ok(()),
                            Err(_) => *held = None,
                        }
                    }
                }
                Err(std::io::Error::other(
                    "the syslog server closed the connection",
                ))
            }
        }
    }
}

fn connect(addr: &str) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::other(format!("{addr} does not resolve"));
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, SYSLOG_TIMEOUT) {
            Ok(c) => {
                c.set_write_timeout(Some(SYSLOG_TIMEOUT))?;
                return Ok(c);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

impl Audit {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            remote: None,
        }
    }

    /// The configured audit log: its file, and the remote syslog copy when `audit.syslog` is set.
    pub fn for_config(cfg: &crate::config::Config) -> Self {
        Self::forwarded(cfg.audit_path(), cfg)
    }

    /// The chain at `path` (the root helper's), forwarded to the configured syslog server like
    /// the main log.
    pub fn forwarded(path: impl Into<PathBuf>, cfg: &crate::config::Config) -> Self {
        let mut a = Self::new(path);
        match parse_syslog(&cfg.audit.syslog) {
            Ok(Some((transport, addr))) => {
                a.remote = Some(Remote {
                    transport,
                    addr,
                    host: syslog_host(),
                    tcp: Mutex::new(None),
                });
            }
            Ok(None) => {}
            Err(e) => eprintln!("vault-gate: {e}; audit records stay in the file only"),
        }
        a
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn io(&self) -> impl Fn(std::io::Error) -> Error + '_ {
        |e| Error::io(self.path.display(), e)
    }

    /// A pass over the whole log keeping the newest `keep` records, with the log's shared lock
    /// still held (it goes with the file); `None` when there is no log.
    fn scan(&self, keep: usize) -> Result<Option<(Chain, File)>> {
        let f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(self.io()(e)),
        };
        f.lock_shared().map_err(self.io())?;
        let c = Chain {
            keep,
            ..Chain::default()
        };
        Ok(Some((c.read(&f, &self.path)?, f)))
    }

    /// Begin the log with `rec` as its first record, if there is no log yet: written and synced
    /// under a temporary name and linked into place, so the log appears whole or not at all.
    /// The new file is locked before it is linked, so the record and its head are in and
    /// forwarded before any other writer can append. True when this call made the log.
    fn create(&self, rec: &Record) -> Result<bool> {
        let io = self.io();
        let line = record_line(rec)?;
        let dir = self
            .path
            .parent()
            .ok_or_else(|| Error::Invalid(format!("{} has no parent", self.path.display())))?;
        let name = self.path.file_name().unwrap_or_default().to_string_lossy();
        let tmp = dir.join(format!(".{name}.{}.new", crate::ids::random_hex(6)));
        let made = (|| -> std::io::Result<File> {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o640)
                .open(&tmp)?;
            f.write_all(format!("{line}\n").as_bytes())?;
            f.sync_all()?;
            f.lock()?;
            std::fs::hard_link(&tmp, &self.path)?;
            Ok(f)
        })();
        let _ = std::fs::remove_file(&tmp);
        let f = match made {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => return Err(io(e)),
        };
        File::open(dir).and_then(|d| d.sync_all()).map_err(&io)?;
        if matches!(heads(&head_path(&self.path)), Ok(None)) {
            self.finish_create(&f)?;
        }
        self.forward(&line);
        Ok(true)
    }

    /// The head line for a log's first record, when a stop (or a writer that has not got to
    /// it yet) left the record without one: the caller found no head file, or one holding no
    /// whole line. The log's exclusive lock is held, so nothing else writes the head meanwhile.
    fn finish_create(&self, f: &File) -> Result<()> {
        let head = head_path(&self.path);
        if f.metadata().map_err(self.io())?.len() > MAX_RECORD as u64 + 1 {
            return Ok(());
        }
        let c = Chain::default().read(f, &self.path)?;
        if let (1, Some((hash, end)), None) = (c.n, &c.newest, c.stray) {
            let line = serde_json::to_string(&Head {
                seq: 1,
                hash: hash.clone(),
                end: *end,
            })
            .map_err(|e| Error::Invalid(e.to_string()))?;
            fsio::write_atomic(&head, format!("{line}\n").as_bytes(), 0o640)?;
        }
        Ok(())
    }

    /// Where the next record goes: from the newest head line when it names a line of the log
    /// (reading only what follows it), else from a pass over the whole log. Only in the first
    /// case does the record account for stray bytes before it: there they lie after a committed
    /// record, where only a stop puts them.
    fn tip(&self, f: &File, len: u64, newest: Option<Head>) -> Result<(Chain, bool)> {
        if let Some(h) = newest
            && h.end <= len
            && line_before(f, h.end).as_deref() == Some(h.hash.as_str())
        {
            return Ok((Chain::after(&h).read(f, &self.path)?, true));
        }
        Ok((Chain::default().read(f, &self.path)?, false))
    }

    /// Append `bytes` in one write and sync, first ending a line a stop cut short.
    fn append(f: &mut File, bytes: &[u8]) -> std::io::Result<()> {
        let len = f.metadata()?.len();
        let mut last = *b"\n";
        if len > 0 {
            f.read_exact_at(&mut last, len - 1)?;
        }
        let mut out = Vec::with_capacity(bytes.len() + 1);
        if last[0] != b'\n' {
            out.push(b'\n');
        }
        out.extend_from_slice(bytes);
        if out.is_empty() {
            return Ok(());
        }
        f.write_all(&out)?;
        f.sync_all()
    }

    fn forward(&self, line: &str) {
        if let Some(r) = &self.remote
            && let Err(e) = r.send(line)
        {
            eprintln!("vault-gate: audit copy to syslog {} failed: {e}", r.addr);
        }
    }

    /// Commit one record: under the exclusive lock, find the chain's tip, append and sync the
    /// line and its head, and forward it, so the chain and the syslog copy both follow commit
    /// order. The first record of a new log is linked into place whole with it.
    pub fn log(
        &self,
        event: &str,
        actor: &str,
        request: Option<&str>,
        detail: Value,
    ) -> Result<Record> {
        let mut rec = Record {
            at: crate::now(),
            event: event.into(),
            actor: actor.into(),
            request: request.map(str::to_string),
            detail,
            prev: String::new(),
            gap: None,
        };
        if self.create(&rec)? {
            return Ok(rec);
        }
        let mut f = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&self.path)
            .map_err(self.io())?;
        // Released when `f` is dropped, after the record and its head are synced and forwarded.
        f.lock().map_err(self.io())?;
        let hp = head_path(&self.path);
        let mut found = heads(&hp);
        if matches!(found, Ok(None)) {
            self.finish_create(&f)?;
            found = heads(&hp);
        }
        // A line a stop cut short is ended first, so it is read as a line like any other.
        Self::append(&mut f, b"").map_err(self.io())?;
        let len = f.metadata().map_err(self.io())?.len();
        let (tip, after_head) = self.tip(&f, len, found.ok().flatten().map(|(_, h)| h))?;
        rec.prev = tip.newest_hash().to_string();
        rec.gap = tip.gap_hash().filter(|_| after_head);
        let line = record_line(&rec)?;
        Self::append(&mut f, format!("{line}\n").as_bytes()).map_err(self.io())?;
        let head = Head {
            seq: tip.n + 1,
            hash: fsio::sha256_hex(line.as_bytes()),
            end: len + line.len() as u64 + 1,
        };
        let head_line = serde_json::to_string(&head).map_err(|e| Error::Invalid(e.to_string()))?;
        let mut h = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o640)
            .open(&hp)
            .map_err(|e| Error::io(hp.display(), e))?;
        Self::append(&mut h, format!("{head_line}\n").as_bytes())
            .map_err(|e| Error::io(hp.display(), e))?;
        self.forward(&line);
        Ok(rec)
    }

    /// Check the hash chain, and that the log begins and ends where its head says; returns the
    /// number of records, or what breaks it. A head one record behind is the one gap a stop
    /// between the two writes can leave, and is accepted.
    pub fn verify(&self) -> Result<usize> {
        let head_file = head_path(&self.path);
        // The head is read while the log's shared lock is held, so no record comes between.
        let Some((c, _locked)) = self.scan(0)? else {
            if head_file.exists() {
                return Err(Error::Invalid(format!(
                    "{} is missing but {} is not: the log was removed",
                    self.path.display(),
                    head_file.display()
                )));
            }
            return Ok(0);
        };
        let n = c.n;
        let broken = |what: String| {
            Error::Invalid(match c.stray {
                Some(l) => format!("audit line {l} does not follow the record before it; {what}"),
                None => what,
            })
        };
        let Some((first, head)) = heads(&head_file)? else {
            // A stop between the first record and its head leaves the head missing.
            if n <= 1 {
                return Ok(n as usize);
            }
            return Err(broken(format!(
                "{} is missing or empty, so the end of the log cannot be checked: it was removed",
                head_file.display()
            )));
        };
        if first.seq != 1 || c.first.as_ref() != Some(&(first.hash.clone(), first.end)) {
            return Err(broken(format!(
                "{} starts at record {} and does not name the log's first: it was removed and started again",
                head_file.display(),
                first.seq
            )));
        }
        if head.seq > n {
            return Err(broken(format!(
                "the log ends at record {n} but {} says {} were written: the newest records were removed",
                head_file.display(),
                head.seq
            )));
        }
        if c.named(head.seq) != Some(&(head.hash.clone(), head.end)) {
            return Err(broken(format!(
                "{} does not match the log (it names record {} of {n})",
                head_file.display(),
                head.seq
            )));
        }
        Ok(n as usize)
    }

    /// The newest `n` records.
    pub fn tail(&self, n: usize) -> Result<Vec<Record>> {
        Ok(self
            .scan(n)?
            .map(|(c, _)| c.kept.into_iter().collect())
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The root helper's chain is in the inventory while root runs are on, and stays in it
    /// after they are turned off for as long as any of it is there: its log, or only its head.
    #[test]
    fn the_helpers_chain_stays_in_the_inventory_once_it_exists() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.audit.path = d.path().join("audit.log");
        cfg.root_runs.state_dir = d.path().join("root");
        let helper = cfg.root_runs.state_dir.join(HELPER_LOG);
        // Never on, nothing there: the main log alone.
        assert_eq!(chains(&cfg), vec![cfg.audit_path()]);
        cfg.root_runs.enabled = true;
        assert_eq!(chains(&cfg), vec![cfg.audit_path(), helper.clone()]);
        std::fs::create_dir(&cfg.root_runs.state_dir).unwrap();
        let log = Audit::new(&helper);
        log.log("request", "ci", None, json!({})).unwrap();
        log.log("approve", "alice", None, json!({})).unwrap();
        // Turned off: the chain is still checked, and a cut in it is still found.
        cfg.root_runs.enabled = false;
        assert_eq!(chains(&cfg), vec![cfg.audit_path(), helper.clone()]);
        let text = std::fs::read_to_string(&helper).unwrap();
        std::fs::write(&helper, text.lines().next().unwrap().to_string() + "\n").unwrap();
        let checked: Vec<_> = chains(&cfg)
            .iter()
            .map(|p| Audit::new(p).verify().is_ok())
            .collect();
        assert_eq!(checked, vec![true, false]);
        // A log removed with its head left behind is still listed, and found removed.
        std::fs::remove_file(&helper).unwrap();
        assert_eq!(chains(&cfg), vec![cfg.audit_path(), helper.clone()]);
        assert!(Audit::new(&helper).verify().is_err());
    }

    fn three_records(a: &Audit) {
        for (event, actor) in [
            ("request", "ci"),
            ("approve", "alice"),
            ("result", "system"),
        ] {
            a.log(event, actor, Some("0123456789abcdef"), json!({}))
                .unwrap();
        }
    }

    fn keep_lines(path: &Path, n: usize) {
        let text = std::fs::read_to_string(path).unwrap();
        let kept: String = text.lines().take(n).map(|l| format!("{l}\n")).collect();
        std::fs::write(path, kept).unwrap();
    }

    /// The newest records removed leave a valid prefix; the head still names the last record
    /// written, so verify notices.
    #[test]
    fn removing_the_newest_records_is_detected() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.log"));
        three_records(&a);
        assert_eq!(a.verify().unwrap(), 3);
        keep_lines(a.path(), 2);
        let e = a.verify().unwrap_err().to_string();
        assert!(e.contains("3"), "{e}");
        keep_lines(a.path(), 0);
        assert!(a.verify().is_err(), "an emptied log is not an intact one");
    }

    #[test]
    fn the_head_is_checked_from_the_first_record() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.log"));
        let head = head_path(a.path());
        three_records(&a);
        let whole = std::fs::read(&head).unwrap();
        // A stop between the record and its head leaves the head one behind: still intact.
        keep_lines(&head, 2);
        assert_eq!(a.verify().unwrap(), 3);
        // Further behind, or naming another line, is not.
        keep_lines(&head, 1);
        assert!(a.verify().is_err());
        std::fs::write(&head, "{\"seq\":3,\"hash\":\"00\"}\n").unwrap();
        assert!(a.verify().is_err());
        // A head line cut short by a stop does not run into the next one.
        std::fs::write(&head, &whole).unwrap();
        let mut f = OpenOptions::new().append(true).open(&head).unwrap();
        f.write_all(b"{\"seq\":4,\"ha").unwrap();
        assert_eq!(a.verify().unwrap(), 3, "the cut line is not read");
        a.log("config", "cli", None, json!({})).unwrap();
        assert_eq!(a.verify().unwrap(), 4);
        // A removed head file is noticed, and so is one the next record started again.
        std::fs::remove_file(&head).unwrap();
        assert!(a.verify().is_err());
        a.log("config", "cli", None, json!({})).unwrap();
        let e = a.verify().unwrap_err();
        assert!(e.to_string().contains("started again"), "{e}");
        // A stop between the very first record and its head: one behind, still intact.
        let one = Audit::new(d.path().join("one.log"));
        one.log("config", "cli", None, json!({})).unwrap();
        std::fs::remove_file(head_path(one.path())).unwrap();
        assert_eq!(one.verify().unwrap(), 1);
        // No log and no head is an empty, intact log.
        let none = Audit::new(d.path().join("none.log"));
        assert_eq!(none.verify().unwrap(), 0);
    }

    /// A stop while a log's first head line is written leaves none of it, or part of it. The
    /// log still verifies, and the next record finishes the head so the chain is checked from
    /// its first record on.
    #[test]
    fn a_stop_while_the_first_head_line_is_written_is_recovered() {
        let d = tempfile::tempdir().unwrap();
        let whole = {
            let a = Audit::new(d.path().join("whole.log"));
            a.log("config", "cli", None, json!({})).unwrap();
            std::fs::read(head_path(a.path())).unwrap()
        };
        for cut in [
            None,
            Some(0),
            Some(1),
            Some(whole.len() / 2),
            Some(whole.len() - 1),
        ] {
            let a = Audit::new(d.path().join(format!("cut-{cut:?}.log")));
            a.log("config", "cli", None, json!({})).unwrap();
            let head = head_path(a.path());
            match cut {
                None => std::fs::remove_file(&head).unwrap(),
                Some(n) => std::fs::write(&head, &whole[..n]).unwrap(),
            }
            assert_eq!(a.verify().unwrap(), 1, "cut at {cut:?}");
            a.log("approve", "alice", None, json!({})).unwrap();
            a.log("result", "system", None, json!({})).unwrap();
            assert_eq!(a.verify().unwrap(), 3, "cut at {cut:?}");
            let first: Value = serde_json::from_slice(
                std::fs::read(&head)
                    .unwrap()
                    .split(|&b| b == b'\n')
                    .next()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(first["seq"], 1, "cut at {cut:?}");
        }
    }

    /// The head's first line names the log's first record by its hash, so a log begun again
    /// under the head file of an earlier one is caught.
    #[test]
    fn the_first_head_line_binds_the_first_record() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.log"));
        three_records(&a);
        let head = head_path(a.path());
        let text = std::fs::read_to_string(&head).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut first: Value = serde_json::from_str(&lines[0]).unwrap();
        first["hash"] = json!("00".repeat(32));
        lines[0] = first.to_string();
        std::fs::write(&head, lines.join("\n") + "\n").unwrap();
        assert!(a.verify().is_err());
    }

    /// A stop partway through a record leaves part of a line. The next record ends that line
    /// and names it as its gap, so the chain goes on through it; a stray line no record names
    /// breaks the chain.
    #[test]
    fn a_record_cut_short_is_accounted_for_by_the_next() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.log"));
        three_records(&a);
        let mut f = OpenOptions::new().append(true).open(a.path()).unwrap();
        f.write_all(br#"{"at":1,"event":"requ"#).unwrap();
        assert_eq!(a.verify().unwrap(), 3, "the cut line is not read");
        a.log("config", "cli", None, json!({})).unwrap();
        a.log("config", "cli", None, json!({})).unwrap();
        assert_eq!(a.verify().unwrap(), 5);
        let events: Vec<String> = a.tail(10).unwrap().into_iter().map(|r| r.event).collect();
        assert_eq!(events, ["request", "approve", "result", "config", "config"]);
        // A line put between two records is not a stop's: no record names it.
        let text = std::fs::read_to_string(a.path()).unwrap();
        let (one, rest) = text.split_once('\n').unwrap();
        std::fs::write(a.path(), format!("{one}\njunk\n{rest}")).unwrap();
        assert!(a.verify().is_err());
    }

    /// The log has no total size: a writer reads only what follows the newest head line, and
    /// `verify` reads a line at a time. A gigabyte of zeros after a record (a sparse file) is
    /// read through.
    #[test]
    fn a_log_past_a_gigabyte_is_written_and_verified() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.log"));
        a.log("config", "cli", None, json!({})).unwrap();
        let f = OpenOptions::new().append(true).open(a.path()).unwrap();
        let len = f.metadata().unwrap().len();
        f.set_len(len + (1 << 30)).unwrap();
        (&f).write_all(b"\n").unwrap();
        a.log("approve", "alice", None, json!({})).unwrap();
        // Each reads the whole gigabyte, so at once.
        std::thread::scope(|scope| {
            let newest = scope.spawn(|| a.tail(1).unwrap());
            assert_eq!(a.verify().unwrap(), 2);
            assert_eq!(newest.join().unwrap()[0].event, "approve");
        });
    }

    #[test]
    fn chain_detects_removed_lines() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path().join("audit.log"));
        a.log(
            "request",
            "ci",
            Some("0123456789abcdef"),
            json!({"op": "secret.get"}),
        )
        .unwrap();
        a.log(
            "approve",
            "alice",
            Some("0123456789abcdef"),
            json!({"method": "passkey"}),
        )
        .unwrap();
        a.log(
            "result",
            "system",
            Some("0123456789abcdef"),
            json!({"exit": 0}),
        )
        .unwrap();
        assert_eq!(a.verify().unwrap(), 3);
        assert_eq!(a.tail(2).unwrap()[0].event, "approve");
        let text = std::fs::read_to_string(a.path()).unwrap();
        let without_second: Vec<&str> = text
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != 1)
            .map(|(_, l)| l)
            .collect();
        std::fs::write(a.path(), without_second.join("\n") + "\n").unwrap();
        assert!(a.verify().is_err());
    }

    /// Writers that share nothing but the path (the service, the CLI and the helper are separate
    /// processes) append at once; every record must still name the one committed before it.
    #[test]
    fn concurrent_writers_keep_one_chain() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("audit.log");
        let writers: Vec<_> = (0..8)
            .map(|w| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let a = Audit::new(path);
                    for i in 0..25 {
                        a.log(
                            "request",
                            &format!("ci-{w}"),
                            None,
                            json!({"op": "secret.get", "n": i}),
                        )
                        .unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        assert_eq!(Audit::new(&path).verify().unwrap(), 200);
    }

    /// One service writing from several threads forwards its records in the order the file
    /// committed them.
    #[test]
    fn syslog_copy_keeps_the_committed_order() {
        use std::io::Read;
        use std::sync::Arc;
        let d = tempfile::tempdir().unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = Arc::new(with_syslog(
            d.path(),
            &format!("tcp://{}", server.local_addr().unwrap()),
        ));
        let total = 8 * 25;
        let reader = std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 65536];
            while String::from_utf8_lossy(&got).matches(" audit - ").count() < total {
                let n = c.read(&mut buf).unwrap();
                assert!(n > 0, "closed early");
                got.extend_from_slice(&buf[..n]);
            }
            String::from_utf8(got).unwrap()
        });
        let writers: Vec<_> = (0..8)
            .map(|w| {
                let a = Arc::clone(&a);
                std::thread::spawn(move || {
                    for i in 0..25 {
                        a.log("request", &format!("ci-{w}"), None, json!({"n": i}))
                            .unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let got = reader.join().unwrap();
        let mut sent = Vec::new();
        let mut rest = got.as_str();
        while !rest.is_empty() {
            let (len, tail) = rest.split_once(' ').unwrap();
            let len: usize = len.parse().unwrap();
            let msg = &tail[..len];
            sent.push(msg.split_once(" audit - ").unwrap().1.to_string());
            rest = &tail[len..];
        }
        let file = std::fs::read_to_string(a.path()).unwrap();
        let committed: Vec<&str> = file.lines().collect();
        assert_eq!(sent, committed);
        assert_eq!(a.verify().unwrap(), total);
    }

    #[test]
    fn syslog_targets_parse() {
        assert_eq!(parse_syslog("").unwrap(), None);
        assert_eq!(
            parse_syslog("udp://192.0.2.20:514").unwrap(),
            Some((Transport::Udp, "192.0.2.20:514".into()))
        );
        assert_eq!(
            parse_syslog("tcp://[2001:db8::1]:6514").unwrap(),
            Some((Transport::Tcp, "[2001:db8::1]:6514".into()))
        );
        for bad in [
            "http://example.com",
            "udp://example.com",
            "udp://:514",
            "tcp://example.com:0",
            "udp://example.com:514/x",
        ] {
            assert!(parse_syslog(bad).is_err(), "{bad}");
        }
    }

    fn with_syslog(dir: &Path, target: &str) -> Audit {
        let mut cfg = crate::config::Config::default();
        cfg.paths.state_dir = dir.to_path_buf();
        cfg.audit.syslog = target.into();
        Audit::for_config(&cfg)
    }

    #[test]
    fn each_record_also_goes_to_syslog_over_udp() {
        let d = tempfile::tempdir().unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let a = with_syslog(d.path(), &format!("udp://{}", server.local_addr().unwrap()));
        a.log(
            "approve",
            "alice",
            Some("0123456789abcdef"),
            json!({"method": "passkey"}),
        )
        .unwrap();
        let mut buf = [0u8; 4096];
        let n = server.recv(&mut buf).unwrap();
        let msg = std::str::from_utf8(&buf[..n]).unwrap();
        let line = std::fs::read_to_string(a.path()).unwrap();
        assert!(msg.starts_with("<86>1 - "), "{msg}");
        assert!(
            msg.ends_with(&format!(" vault-gate - audit - {}", line.trim_end())),
            "{msg}"
        );
    }

    #[test]
    fn each_record_also_goes_to_syslog_over_tcp_and_a_dead_server_loses_nothing() {
        use std::io::Read;
        let d = tempfile::tempdir().unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = with_syslog(d.path(), &format!("tcp://{}", server.local_addr().unwrap()));
        a.log("request", "ci", None, json!({})).unwrap();
        a.log("approve", "alice", None, json!({})).unwrap();
        let (mut c, _) = server.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = String::new();
        let mut buf = [0u8; 4096];
        while got.matches(" audit - ").count() < 2 {
            let n = c.read(&mut buf).unwrap();
            assert!(n > 0, "closed early: {got}");
            got.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
        // Octet counting: each frame is its length, a space, then the message.
        let (len, rest) = got.split_once(' ').unwrap();
        let len: usize = len.parse().unwrap();
        assert!(rest[..len].contains("\"event\":\"request\""));
        assert!(rest[len..].contains("\"event\":\"approve\""));
        // With the server gone, records still land in the file.
        drop(c);
        drop(server);
        let gone = with_syslog(d.path(), "tcp://127.0.0.1:9");
        gone.log("result", "system", None, json!({})).unwrap();
        assert_eq!(a.verify().unwrap(), 3);
    }
}
