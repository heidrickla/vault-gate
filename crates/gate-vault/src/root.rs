//! Root runs.
//!
//! The service never runs anything as root and never decides that a root run is approved. It
//! hands each step to the root helper (`vault-gate-root`) through one sudo rule
//! (`SudoRootRunner`). The helper (`helper_main`) keeps its own copy of each request and its
//! payloads under `<root_runs.state_dir>/<id>/` (a `RootDir`: root-only, and below directories
//! only root can change, never inside the service's state directory), recomputes the digest from
//! that copy, checks each approval's claim (request id, digest, time), spends the nonce in its
//! own ledger, verifies the proof against the approver store itself, and launches the run once
//! when the operation's policy is met by distinct approvers. A compromised service can file,
//! withdraw and pass on proofs, but cannot make the helper run a script nobody approved.
//!
//! The helper owns a root run's lifecycle from filing to delivery. Launching writes a launch
//! record before the detached worker starts; the worker takes the run once, inside a start
//! window, and checks the request's plan (`Plan::release`) and the DNS pin right before it
//! starts the script. The output stays on root's disk until the service acknowledges that its
//! client has it (`ack`), or until its delivery time passes. Deadlines (a request nobody
//! answered within its time, a launch the worker never took, a worker that stopped, an output
//! nobody collected) are one function of the records and the clock (`Helper::effective`). Every
//! step, `status` and `output` included, first settles every request whose deadline has passed
//! (`Helper::sweep`): the deadline is recorded and an output nobody may collect any more leaves
//! the disk. So a deadline does not wait on a timer that a reboot loses, nor on new root
//! activity: the service asks about each root run whose output still waits, and that call
//! settles it. With root runs turned off, nothing new is filed, approved or started (the plan
//! no longer releases), and every step that settles what the helper holds still works.
//!
//! The run is `bash -euo pipefail` on the helper's copy of the script, in a fresh 0700
//! directory holding the payload files, in its own process group killed at the timeout, with
//! the last 4 MiB of stdout and stderr together kept. A run on another host goes over
//! `ssh -o BatchMode=yes <dest> sudo -n bash -euo pipefail -s` with the script on stdin.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use gate_core::audit::Audit;
use gate_core::catalogue::{Catalogue, Kind};
use gate_core::challenge::{Action, Ledger};
use gate_core::config::Config;
use gate_core::plan::{Plan, Target};
use gate_core::plugin::{ApprovalBundle, Method, RootRunner, RootStatus};
use gate_core::policy::Policy;
use gate_core::request::{
    Approval, Delivery, HELD_BY_ROOT_HELPER, OUTPUT_KEEP_SECS, Outcome, Payload, Request, State,
};
use gate_core::store::{Clock, Store};
use gate_core::{Error, Result, fsio, ids};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bounded::{self, Keep, Opts};

/// Output kept per run: the last this many bytes of stdout and stderr together.
pub const OUTPUT_KEEP: usize = 4 << 20;
/// The largest `result.json` a run leaves, for reading and writing alike.
const RESULT_MAX_BYTES: u64 = 64 * 1024;
/// The payload that holds the script.
pub const SCRIPT: &str = "script";
/// Largest input the helper reads: a request with its payloads, base64-encoded.
const MAX_INPUT: u64 = 96 << 20;
/// Largest helper reply the service reads (the kept output, JSON-escaped).
const MAX_REPLY: usize = 32 << 20;
/// How long the service waits for one helper call.
const CALL_WALL: Duration = Duration::from_secs(60);
/// What the helper keeps beside each request's record (`Store::beside`): the launch record, the
/// run's result and its kept output.
const LAUNCH: &str = "launch.json";
const RESULT: &str = "result.json";
const OUTPUT: &str = "output";
/// How long the detached worker has to take a launched run before it can no longer start.
pub const START_GRACE_SECS: u64 = 120;
/// How long past its timeout a run that started may take to record its end before it counts as
/// stopped.
pub const FINISH_GRACE_SECS: u64 = 600;
const ROOT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn kind_name(e: &Error) -> &'static str {
    match e {
        Error::Invalid(_) => "invalid",
        Error::NotFound(_) => "not-found",
        Error::Refused(_) => "refused",
        Error::Conflict(_) => "conflict",
        Error::Io(_) => "io",
        Error::Backend(_) => "backend",
    }
}

fn error_from(kind: &str, msg: String) -> Error {
    match kind {
        "invalid" => Error::Invalid(msg),
        "not-found" => Error::NotFound(msg),
        "refused" => Error::Refused(msg),
        "conflict" => Error::Conflict(msg),
        "io" => Error::Io(msg),
        _ => Error::Backend(msg),
    }
}

/// The message inside an error, without the variant's prefix, so it round-trips.
fn message(e: &Error) -> String {
    match e {
        Error::Invalid(m)
        | Error::NotFound(m)
        | Error::Refused(m)
        | Error::Conflict(m)
        | Error::Io(m)
        | Error::Backend(m) => m.clone(),
    }
}

/// What `file` sends the helper on stdin.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileInput {
    pub request: Request,
    /// Payload bytes by name, base64.
    pub payloads: BTreeMap<String, String>,
}

/// What the helper records about a finished run (`result.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunResult {
    pub state: State,
    pub host: String,
    pub timeout_s: u64,
    pub started: u64,
    pub ended: u64,
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// Everything the script printed; `output` holds its last 4 MiB.
    pub output_bytes: u64,
    pub output_cut: bool,
    pub summary: String,
}

// ---------------------------------------------------------------------------------------------
// Service side

/// The service's `RootRunner`: each call is `sudo -n <helper> <step> <id>` with JSON on stdin
/// and one JSON object on stdout.
pub struct SudoRootRunner {
    prefix: Vec<String>,
    helper: PathBuf,
}

impl SudoRootRunner {
    pub fn new(cfg: &Config) -> Self {
        Self {
            prefix: vec!["sudo".into(), "-n".into()],
            helper: cfg.root_runs.helper.clone(),
        }
    }

    /// Run the helper through another prefix than `sudo -n` (empty runs it directly).
    pub fn with_prefix(mut self, prefix: Vec<String>) -> Self {
        self.prefix = prefix;
        self
    }

    fn call(&self, step: &str, id: &str, input: Option<Vec<u8>>) -> Result<Value> {
        if !ids::is_request_id(id) {
            return Err(Error::Invalid(format!("not a request id: {id:?}")));
        }
        let mut c = match self.prefix.split_first() {
            Some((first, rest)) => {
                let mut c = Command::new(first);
                c.args(rest).arg(&self.helper);
                c
            }
            None => Command::new(&self.helper),
        };
        c.args([step, id])
            .env_clear()
            .env("PATH", ROOT_PATH)
            .env("LANG", "C.UTF-8");
        let ran = bounded::run(
            c,
            Opts {
                stdin: Some(input.unwrap_or_default()),
                merge: false,
                keep_out: Keep::Head(MAX_REPLY),
                keep_err: Keep::Head(16 * 1024),
                wall: CALL_WALL,
            },
        )?;
        if ran.timed_out {
            return Err(Error::Backend(format!(
                "the root helper did not answer {step} within {} s",
                CALL_WALL.as_secs()
            )));
        }
        let reply: Option<Value> = serde_json::from_slice(&ran.out.bytes).ok();
        match reply {
            Some(v) if v.get("ok").and_then(Value::as_bool) == Some(true) => Ok(v),
            Some(v) if v.get("ok").and_then(Value::as_bool) == Some(false) => {
                let msg = v
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("the root helper refused")
                    .to_string();
                Err(error_from(
                    v.get("kind").and_then(Value::as_str).unwrap_or(""),
                    msg,
                ))
            }
            _ => {
                let err = String::from_utf8_lossy(&ran.err.bytes);
                let err: String = err.trim().chars().take(300).collect();
                let hint = if err.contains("password is required") || err.contains("not allowed") {
                    " (check the sudo rule the installer writes for the root helper)"
                } else {
                    ""
                };
                Err(Error::Backend(format!(
                    "the root helper failed on {step} (exit {}): {err}{hint}",
                    ran.exit
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "none".into())
                )))
            }
        }
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| Error::Invalid(e.to_string()))
}

fn parse_state(v: &Value) -> Result<State> {
    serde_json::from_value(v.get("state").cloned().unwrap_or(Value::Null))
        .map_err(|_| Error::Backend("the root helper's reply names no state".into()))
}

impl RootRunner for SudoRootRunner {
    fn file(&self, req: &Request, payloads: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        let input = FileInput {
            request: req.clone(),
            payloads: payloads
                .iter()
                .map(|(k, v)| (k.clone(), STANDARD.encode(v)))
                .collect(),
        };
        self.call("file", &req.id, Some(to_json(&input)?))?;
        Ok(())
    }

    fn approve(&self, request_id: &str, bundle: &ApprovalBundle) -> Result<State> {
        let v = self.call("approve", request_id, Some(to_json(bundle)?))?;
        parse_state(&v)
    }

    fn reject(&self, request_id: &str, bundle: &ApprovalBundle) -> Result<()> {
        self.call("reject", request_id, Some(to_json(bundle)?))?;
        Ok(())
    }

    fn withdraw(&self, request_id: &str) -> Result<()> {
        self.call("withdraw", request_id, None)?;
        Ok(())
    }

    fn status(&self, request_id: &str) -> Result<RootStatus> {
        let v = self.call("status", request_id, None)?;
        serde_json::from_value(v)
            .map_err(|e| Error::Backend(format!("the root helper's status: {e}")))
    }

    fn output(&self, request_id: &str) -> Result<Option<String>> {
        let v = self.call("output", request_id, None)?;
        Ok(v.get("output").and_then(Value::as_str).map(str::to_string))
    }

    fn ack(&self, request_id: &str) -> Result<()> {
        self.call("ack", request_id, None)?;
        Ok(())
    }
}

/// Ask the service, over its unix socket, whether the DNS pin holds now: the pin's records and
/// the provider's credentials are the service's, so the root worker asks it right before a run
/// starts. Anything but a plain yes is a refusal.
pub fn ask_service_pin(socket: &Path) -> Result<()> {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    let refuse = |why: String| {
        Error::Refused(format!(
            "the run waits for the DNS pin, which cannot be confirmed: {why}"
        ))
    };
    let mut s =
        UnixStream::connect(socket).map_err(|e| refuse(format!("{}: {e}", socket.display())))?;
    let wall = Some(CALL_WALL);
    s.set_read_timeout(wall)
        .and_then(|_| s.set_write_timeout(wall))
        .map_err(|e| refuse(e.to_string()))?;
    s.write_all(b"GET /internal/dns-pin HTTP/1.1\r\nHost: vault-gate\r\nConnection: close\r\n\r\n")
        .map_err(|e| refuse(e.to_string()))?;
    let mut reply = Vec::new();
    s.take(64 * 1024)
        .read_to_end(&mut reply)
        .map_err(|e| refuse(e.to_string()))?;
    let text = String::from_utf8_lossy(&reply);
    if text.starts_with("HTTP/1.1 200 ") {
        return Ok(());
    }
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let why = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
        .unwrap_or_else(|| text.lines().next().unwrap_or("no answer").to_string());
    Err(Error::Refused(why))
}

// ---------------------------------------------------------------------------------------------
// Root side

/// How a step is run detached from the helper call that asked for it: `(step, id, at)` runs
/// `<helper> <step> <id>` now, or at `at` (seconds since the epoch) when it is given.
pub type Detacher<'a> = Box<dyn Fn(&str, &str, Option<u64>) -> Result<()> + 'a>;
/// Whether the DNS pin holds right now (always, when `dns.pin` is off).
pub type PinCheck<'a> = Box<dyn Fn() -> Result<()> + 'a>;

/// A launched run's record, `launch.json` beside the request: written before the worker is
/// started, and taken by the worker once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    /// When the helper handed the run to its worker.
    pub launched: u64,
    /// The worker must take the run by then, or it never starts.
    pub start_by: u64,
    /// When the worker took it.
    pub claimed: Option<u64>,
    /// The plan's timeout.
    pub timeout_s: u64,
}

const LAUNCH_MAX_BYTES: u64 = 4096;

impl Launch {
    /// Why a running request with this launch record can no longer end on its own at `now`: its
    /// worker never took it in time, or took it and then stopped without recording an end.
    fn stalled(&self, now: u64) -> Option<String> {
        match self.claimed {
            None if now > self.start_by => Some(format!(
                "not run: its worker did not start within {START_GRACE_SECS} s of the approval"
            )),
            Some(at) if now > at + self.timeout_s + FINISH_GRACE_SECS => {
                Some("the run stopped without recording its end".into())
            }
            _ => None,
        }
    }
}

/// The root helper over one configuration, catalogue and set of methods.
pub struct Helper<'a> {
    cfg: &'a Config,
    cat: &'a Catalogue,
    methods: &'a [Arc<dyn Method>],
    root: RootDir,
    detach: Detacher<'a>,
    pin: PinCheck<'a>,
    clock: Clock,
}

fn read_input(input: &mut dyn Read, max: u64) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    input
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::Io(format!("stdin: {e}")))?;
    if buf.len() as u64 > max {
        return Err(Error::Refused(format!(
            "the input is larger than {max} bytes"
        )));
    }
    Ok(buf)
}

impl<'a> Helper<'a> {
    /// A helper that detaches its steps through systemd (or a detached child) and asks `pin`
    /// whether the DNS pin holds before a run starts.
    pub fn new(
        cfg: &'a Config,
        cat: &'a Catalogue,
        methods: &'a [Arc<dyn Method>],
        root: RootDir,
        pin: PinCheck<'a>,
    ) -> Self {
        Self {
            cfg,
            cat,
            methods,
            root,
            detach: Box::new(move |step, id, at| detach(cfg, step, id, at)),
            pin,
            clock: Arc::new(gate_core::now),
        }
    }

    /// Detach steps some other way (tests run them in place, or record them).
    pub fn with_detacher(mut self, detach: Detacher<'a>) -> Self {
        self.detach = detach;
        self
    }

    /// Read the time from `clock`.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn root_dir(&self) -> &Path {
        self.root.path()
    }

    fn store(&self) -> Result<Store> {
        Ok(Store::open(self.root.path())?.with_clock(self.clock.clone()))
    }

    fn ledger(&self) -> Ledger {
        Ledger::new(self.root.join("used-nonces"))
    }

    fn audit(&self, event: &str, actor: &str, id: &str, detail: Value) {
        // The service keeps the main audit log; this one is the helper's own record, and a
        // failure to write it does not stop a decision already taken.
        // It is an authoritative chain too: `audit verify` and `doctor` check it, and it goes to
        // the configured syslog server like the main log.
        let log = Audit::forwarded(self.root.join(gate_core::audit::HELPER_LOG), self.cfg);
        let _ = log.log(event, actor, Some(id), detail);
    }

    /// The release check of every step that approves or starts a run: the request's plan, as
    /// the helper's own configuration and catalogue resolve it now, is still the one it was
    /// filed under (`Plan::release`: the operation and policy, the host's destination, root runs
    /// on, the effective timeout), and its policy needs a person.
    fn release(&self, req: &Request) -> Result<Plan> {
        if req.kind != Kind::RootRun {
            return Err(Error::Refused(format!(
                "{} is not a root run",
                req.operation
            )));
        }
        let plan = Plan::release(self.cfg, self.cat, req)?;
        if plan.policy.auto {
            return Err(Error::Refused(format!(
                "{} has an auto policy; a root run needs a person's proof",
                req.operation
            )));
        }
        Ok(plan)
    }

    fn method(&self, kind: gate_core::policy::MethodKind) -> Result<&Arc<dyn Method>> {
        self.methods
            .iter()
            .find(|m| m.kind() == kind)
            .ok_or_else(|| {
                Error::Refused(format!(
                    "method {} is not available to the root helper",
                    kind.name()
                ))
            })
    }

    /// A file kept beside request `id`'s record, where the store's layout puts it.
    fn beside(&self, id: &str, name: &str) -> Result<PathBuf> {
        self.store()?.beside(id, name)
    }

    /// The digest of the helper's own copy: every payload hashed again from its file and
    /// checked against the record, then the record's digest recomputed.
    fn own_digest(&self, r: &Request) -> Result<String> {
        let store = self.store()?;
        for p in &r.payloads {
            store.read_payload(&r.id, p)?;
        }
        let digest = r.compute_digest();
        if digest != r.digest {
            return Err(Error::Refused(format!(
                "the helper's copy of {} no longer matches its digest; nothing can approve it",
                r.id
            )));
        }
        Ok(digest)
    }

    fn check_bundle(&self, id: &str, b: &ApprovalBundle, action: Action) -> Result<()> {
        if b.claim.request_id != id {
            return Err(Error::Refused(format!(
                "the approval is for request {}, not {id}",
                b.claim.request_id
            )));
        }
        if b.claim.action != action {
            return Err(Error::Refused(format!(
                "the proof is for {:?}, not {:?}",
                b.claim.action, action
            )));
        }
        self.method(b.method)?;
        b.claim.check_time(self.now())
    }

    /// Verify one proof against the helper's copy of a pending request: the digest, the policy's
    /// methods, the proof itself, then the nonce. Returns the approval it makes, with what the
    /// approver held for the method (unchanged across the verification).
    fn verify(&self, r: &Request, b: &ApprovalBundle, policy: &Policy) -> Result<Approval> {
        if r.state != State::Pending {
            return Err(Error::Conflict(format!(
                "request {} is {:?} and takes no more answers",
                r.id, r.state
            )));
        }
        let digest = self.own_digest(r)?;
        if b.claim.digest != digest {
            return Err(Error::Refused(format!(
                "the approval names another version of request {} (digest differs)",
                r.id
            )));
        }
        if !policy.accepts(b.method) {
            return Err(Error::Refused(format!(
                "{}'s policy does not accept {}",
                r.operation,
                b.method.name()
            )));
        }
        let method = self.method(b.method)?;
        let held = method.holders()?.get(&b.approver).cloned();
        let who = method.verify(&b.approver, &b.claim, &b.state, &b.proof)?;
        if who != b.approver {
            return Err(Error::Refused(format!(
                "the proof is {who}'s, not {}'s",
                b.approver
            )));
        }
        let holder = match (held, method.holders()?.get(&who)) {
            (Some(before), Some(after)) if &before == after => before,
            _ => {
                return Err(Error::Refused(format!(
                    "{who}'s {} credentials changed during the approval; start again",
                    b.method.name()
                )));
            }
        };
        self.ledger().spend(&b.claim.nonce)?;
        Ok(Approval {
            approver: who,
            method: b.method,
            at: self.now(),
            holder,
        })
    }

    fn launch_record(&self, id: &str) -> Result<Option<Launch>> {
        fsio::read_capped(&self.beside(id, LAUNCH)?, LAUNCH_MAX_BYTES)?
            .map(|b| {
                serde_json::from_slice(&b)
                    .map_err(|e| Error::Invalid(format!("launch record of {id}: {e}")))
            })
            .transpose()
    }

    fn write_launch(&self, id: &str, l: &Launch) -> Result<()> {
        fsio::write_capped(
            &self.beside(id, LAUNCH)?,
            &to_json(l)?,
            0o600,
            LAUNCH_MAX_BYTES,
        )
    }

    /// The request as its deadlines make it at `now`: one nobody answered within its time, or
    /// still unanswered while root runs are turned off (nothing can release it then), has
    /// expired; a running request whose launch record says it can no longer end on its own has
    /// failed; and an output past its delivery time has expired. Every step applies this before
    /// it acts, so all of them see one lifecycle.
    fn effective(&self, mut r: Request, now: u64) -> Result<Request> {
        let unanswered = matches!(r.state, State::Pending | State::Approved);
        if r.is_expired(now) || (unanswered && !self.cfg.root_runs.enabled) {
            r.transition(State::Expired)?;
        }
        if r.state == State::Running {
            let why = match self.launch_record(&r.id)? {
                Some(l) => l.stalled(now),
                None => Some("not run: the helper holds no launch record for it".into()),
            };
            if let Some(summary) = why {
                r.finish(
                    State::Failed,
                    Outcome {
                        exit: None,
                        summary,
                        finished: now,
                    },
                )?;
            }
        }
        if matches!(&r.delivery, Some(Delivery::Ready { until, .. }) if now >= *until) {
            r.delivery = Some(Delivery::Expired);
        }
        Ok(r)
    }

    /// Change one request with its deadlines applied first, then drop a kept output once the
    /// record no longer offers it (delivered or expired), after the record is written. A
    /// deadline that has passed is recorded even when the change itself is refused.
    fn update<T>(&self, id: &str, f: impl FnOnce(&mut Request) -> Result<T>) -> Result<T> {
        let now = self.now();
        let store = self.store()?;
        let r = store.get(id)?;
        if self.effective(r.clone(), now)? != r {
            self.settle(&store, id, now, |_| Ok(()))?;
        }
        self.settle(&store, id, now, f)
    }

    /// Write one change with the deadlines applied first. An output whose delivery time this
    /// write ends is audited here, once, whichever step wrote it: its timer, the sweep before
    /// any step, or a step on the request itself.
    fn settle<T>(
        &self,
        store: &Store,
        id: &str,
        now: u64,
        f: impl FnOnce(&mut Request) -> Result<T>,
    ) -> Result<T> {
        let output = store.beside(id, OUTPUT)?;
        let lapsed = std::cell::Cell::new(false);
        let out = store.update_with(
            id,
            |r| {
                let offered = matches!(r.delivery, Some(Delivery::Ready { .. }));
                *r = self.effective(r.clone(), now)?;
                lapsed.set(offered && r.delivery == Some(Delivery::Expired));
                f(r)
            },
            |r, _| {
                // A copy that cannot be removed now is removed by the next step's sweep.
                if !matches!(r.delivery, Some(Delivery::Ready { .. }))
                    && let Err(e) = std::fs::remove_file(&output)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    eprintln!("vault-gate-root: {}: {e}", output.display());
                }
            },
        )?;
        // After the store's lock is released: the log may be forwarded over the network.
        if lapsed.get() {
            self.audit("expire", "system", id, json!({"output": "dropped"}));
        }
        Ok(out)
    }

    /// Apply every request's deadlines and drop every output nobody may collect any more. Every
    /// step runs this first, so a deadline is kept even when the timer that should have kept it
    /// was lost (a reboot) and nothing new comes. A request it cannot settle is audited and left
    /// for the next step.
    fn sweep(&self) {
        let now = self.now();
        let (store, all) = match self.store().and_then(|s| s.snapshot().map(|all| (s, all))) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("vault-gate-root: sweep: {e}");
                return;
            }
        };
        for r in all {
            let offered = matches!(&r.delivery, Some(Delivery::Ready { .. }));
            let stray = !offered && store.beside(&r.id, OUTPUT).is_ok_and(|p| p.exists());
            let settled = self
                .effective(r.clone(), now)
                .map(|e| e != r || stray)
                .and_then(|due| {
                    if due {
                        self.update(&r.id, |_| Ok(()))
                    } else {
                        Ok(())
                    }
                });
            if let Err(e) = settled {
                self.audit(
                    "refuse",
                    "system",
                    &r.id,
                    json!({"step": "sweep", "error": message(&e)}),
                );
            }
        }
    }

    pub fn file(&self, id: &str, input: &[u8]) -> Result<Value> {
        let FileInput {
            request: mut req,
            payloads,
        } = serde_json::from_slice(input)
            .map_err(|e| Error::Invalid(format!("file input: {e}")))?;
        if req.id != id {
            return Err(Error::Refused(
                "the request's id is not the one named".into(),
            ));
        }
        // The plan the service filed under must be the one the helper resolves itself.
        let plan = self.release(&req)?;
        if req.state != State::Pending
            || !req.approvals.is_empty()
            || req.outcome.is_some()
            || req.rejected_by.is_some()
            || req.delivery.is_some()
            || req.grant.is_some()
        {
            return Err(Error::Refused(
                "a filed request starts pending and unanswered".into(),
            ));
        }
        plan.operation.check_args(&req.args)?;
        if req.reason.chars().count() > gate_core::request::MAX_REASON {
            return Err(Error::Refused("the reason is too long".into()));
        }
        let host = req.host.clone().unwrap_or_else(|| "local".into());
        // The payloads in the request's order, each checked against its record.
        let mut ordered: Vec<(String, Vec<u8>)> = Vec::new();
        for p in &req.payloads {
            let b64 = payloads
                .get(&p.name)
                .ok_or_else(|| Error::Refused(format!("payload {} was not sent", p.name)))?;
            let bytes = STANDARD
                .decode(b64)
                .map_err(|_| Error::Invalid(format!("payload {} is not base64", p.name)))?;
            if fsio::sha256_hex(&bytes) != p.sha256 || bytes.len() as u64 != p.size {
                return Err(Error::Refused(format!(
                    "payload {} does not match the request's record of it",
                    p.name
                )));
            }
            ordered.push((p.name.clone(), bytes));
        }
        if payloads.len() != req.payloads.len() {
            return Err(Error::Refused(
                "a payload was sent that the request does not record".into(),
            ));
        }
        if !req.payloads.iter().any(|p| p.name == SCRIPT) {
            return Err(Error::Refused("a root run needs a script payload".into()));
        }
        if host != "local" && req.payloads.len() > 1 {
            return Err(Error::Refused(format!(
                "a run on {host} takes no files besides the script; carry what it needs in the script"
            )));
        }
        if req.compute_digest() != req.digest {
            return Err(Error::Refused(
                "the request's digest does not match its content".into(),
            ));
        }
        let now = self.now();
        if req.created > now + gate_core::challenge::SKEW_SECS {
            return Err(Error::Refused("the request is from the future".into()));
        }
        req.expires = req.expires.min(now + plan.policy.ttl_secs());
        let digest = req.digest.clone();
        let stored = self.store()?.create(req, &ordered)?;
        if stored.digest != digest {
            return Err(Error::Refused("the stored copy's digest differs".into()));
        }
        self.audit(
            "request",
            &stored.client,
            id,
            json!({"operation": stored.operation, "host": host, "digest": digest,
                   "payloads": stored.payloads}),
        );
        Ok(json!({"ok": true, "state": State::Pending}))
    }

    pub fn approve(&self, id: &str, input: &[u8]) -> Result<Value> {
        let b: ApprovalBundle = serde_json::from_slice(input)
            .map_err(|e| Error::Invalid(format!("approval bundle: {e}")))?;
        self.check_bundle(id, &b, Action::Approve)?;
        let (who, launched) = self.update(id, |r| {
            let plan = self.release(r)?;
            let approval = self.verify(r, &b, &plan.policy)?;
            let who = approval.approver.clone();
            if r.approvals.iter().any(|a| a.approver == who) {
                return Err(Error::Conflict(format!(
                    "{who} has already approved request {id}; it needs another approver"
                )));
            }
            r.approvals.push(approval);
            if !plan.policy.satisfied(&r.approvals) {
                return Ok((who, false));
            }
            r.transition(State::Approved)?;
            // The launch record is on disk before the record says running, and both before
            // the worker exists: a run that never started is found by its record.
            let now = self.now();
            self.write_launch(
                id,
                &Launch {
                    launched: now,
                    start_by: now + START_GRACE_SECS,
                    claimed: None,
                    timeout_s: plan.timeout_s().unwrap_or(1),
                },
            )?;
            r.transition(State::Running)?;
            Ok((who, true))
        })?;
        self.audit(
            "approve",
            &who,
            id,
            json!({"method": b.method, "digest": b.claim.digest}),
        );
        if !launched {
            return Ok(json!({"ok": true, "state": State::Pending}));
        }
        if let Err(e) = (self.detach)("exec", id, None) {
            let summary = format!("not run: its worker could not be started: {}", message(&e));
            self.end(id, State::Failed, &summary, None, Vec::new())?;
            return Ok(json!({"ok": true, "state": State::Failed}));
        }
        Ok(json!({"ok": true, "state": State::Running}))
    }

    /// A rejection needs a proof from a method of the policy the request was filed under, and
    /// nothing else: an operation disabled or changed since does not keep a request from being
    /// rejected.
    pub fn reject(&self, id: &str, input: &[u8]) -> Result<Value> {
        let b: ApprovalBundle = serde_json::from_slice(input)
            .map_err(|e| Error::Invalid(format!("rejection bundle: {e}")))?;
        self.check_bundle(id, &b, Action::Reject)?;
        let who = self.update(id, |r| {
            let policy = r.policy.clone();
            let who = self.verify(r, &b, &policy)?.approver;
            r.transition(State::Rejected)?;
            r.rejected_by = Some(who.clone());
            Ok(who)
        })?;
        self.audit("reject", &who, id, json!({"method": b.method}));
        Ok(json!({"ok": true, "state": State::Rejected}))
    }

    pub fn withdraw(&self, id: &str) -> Result<Value> {
        self.update(id, |r| {
            if !matches!(r.state, State::Pending | State::Approved) {
                return Err(Error::Conflict(format!(
                    "request {id} is {:?} and cannot be withdrawn",
                    r.state
                )));
            }
            r.transition(State::Withdrawn)
        })?;
        self.audit("withdraw", "service", id, json!({}));
        Ok(json!({"ok": true, "state": State::Withdrawn}))
    }

    /// Where the request is, with its deadlines applied: its state, its outcome once it has
    /// finished, and its output's delivery. It changes nothing itself; `dispatch` settles every
    /// deadline first.
    pub fn status(&self, id: &str) -> Result<Value> {
        let r = self.effective(self.store()?.get(id)?, self.now())?;
        let status = RootStatus {
            state: r.state,
            outcome: r.outcome.filter(|_| r.state.is_terminal()),
            delivery: r.delivery,
        };
        let mut v = serde_json::to_value(status).map_err(|e| Error::Invalid(e.to_string()))?;
        v["ok"] = json!(true);
        Ok(v)
    }

    /// A finished run's kept output while it waits for its client (an empty output is an
    /// empty string); null once it was delivered or its time passed. It changes nothing itself.
    pub fn output(&self, id: &str) -> Result<Value> {
        let r = self.effective(self.store()?.get(id)?, self.now())?;
        let out = match r.delivery {
            Some(Delivery::Ready { .. }) => {
                fsio::read_capped(&self.beside(id, OUTPUT)?, OUTPUT_KEEP as u64)?
            }
            _ => None,
        };
        Ok(json!({"ok": true,
                  "output": out.map(|b| String::from_utf8_lossy(&b).into_owned())}))
    }

    /// The service has handed the output to its client: drop the helper's copy.
    pub fn ack(&self, id: &str) -> Result<Value> {
        let delivered = self.update(id, |r| {
            let ready = matches!(r.delivery, Some(Delivery::Ready { .. }));
            if ready {
                r.delivery = Some(Delivery::Collected);
            }
            Ok(ready)
        })?;
        if delivered {
            self.audit("collect", "service", id, json!({}));
        }
        Ok(json!({"ok": true, "delivered": delivered}))
    }

    /// The scheduled end of an output's delivery time: once it has come, an output nobody
    /// collected is dropped. Run at that time by a timer; when run early it waits for it. The
    /// expiry is audited where it is written ([`Self::settle`]), here or by an earlier step.
    pub fn expire(&self, id: &str) -> Result<Value> {
        let r = self.store()?.get(id)?;
        if let Some(Delivery::Ready { until, .. }) = r.delivery {
            let wait = until.saturating_sub(self.now()).min(OUTPUT_KEEP_SECS + 60);
            if wait > 0 {
                std::thread::sleep(Duration::from_secs(wait));
            }
        }
        let expired = self.update(id, |r| Ok(r.delivery == Some(Delivery::Expired)))?;
        Ok(json!({"ok": true, "expired": expired}))
    }

    /// Record a run's end: the output and `result.json` beside the record, then the record's
    /// outcome and, for a run that produced one, its output's delivery, and schedule the
    /// delivery's end. A run past its deadlines is not recorded as ending well.
    fn end(
        &self,
        id: &str,
        state: State,
        summary: &str,
        result: Option<&RunResult>,
        output: Vec<u8>,
    ) -> Result<Option<u64>> {
        let (output_path, result_path) = (self.beside(id, OUTPUT)?, self.beside(id, RESULT)?);
        let until = self.update(id, |r| {
            if r.state != State::Running {
                return Err(Error::Conflict(format!(
                    "request {id} is {:?}; its end is not recorded",
                    r.state
                )));
            }
            let now = self.now();
            if let Some(result) = result {
                fsio::write_capped(&output_path, &output, 0o600, OUTPUT_KEEP as u64)?;
                fsio::write_capped(&result_path, &to_json(result)?, 0o600, RESULT_MAX_BYTES)?;
            }
            r.finish(
                state,
                Outcome {
                    exit: result.and_then(|x| x.exit),
                    summary: summary.to_string(),
                    finished: now,
                },
            )?;
            let until = result.map(|_| now + OUTPUT_KEEP_SECS);
            if let Some(until) = until {
                r.delivery = Some(Delivery::Ready {
                    until,
                    holder: HELD_BY_ROOT_HELPER.into(),
                });
            }
            Ok(until)
        })?;
        self.audit(
            "result",
            "system",
            id,
            match result {
                Some(x) => json!({"exit": x.exit, "signal": x.signal, "timed_out": x.timed_out,
                                  "output_bytes": x.output_bytes, "host": x.host}),
                None => json!({"fault": summary}),
            },
        );
        if let Some(until) = until
            && let Err(e) = (self.detach)("expire", id, Some(until))
        {
            // Every later step drops it at its time instead (`sweep`).
            self.audit(
                "refuse",
                "system",
                id,
                json!({"step": "expire", "error": message(&e)}),
            );
        }
        Ok(until)
    }

    /// The one run of a launched request, in its detached worker. It takes the launch once,
    /// inside its start window, then checks the plan and the DNS pin right before the script
    /// starts: a run whose plan changed or whose pin no longer holds is not started.
    pub fn exec(&self, id: &str) -> Result<Value> {
        let now = self.now();
        let r = self.update(id, |r| {
            if r.state != State::Running {
                return Err(Error::Refused(format!(
                    "request {id} is {:?}; only a run the helper launched runs",
                    r.state
                )));
            }
            let mut l = self
                .launch_record(id)?
                .ok_or_else(|| Error::Refused(format!("request {id} has no launch record")))?;
            if l.claimed.is_some() {
                return Err(Error::Conflict(format!(
                    "request {id} has already run; it runs once"
                )));
            }
            l.claimed = Some(now);
            self.write_launch(id, &l)?;
            Ok(r.clone())
        })?;
        let started = now;
        let work = self.root.join("work").join(id);
        let ran = self
            .own_digest(&r)
            .and_then(|_| self.release(&r))
            .and_then(|plan| (self.pin)().map(|_| plan))
            .and_then(|plan| {
                let (script, files) = self.prepare(&r, &work)?;
                let (host, dest, timeout) = match plan.target {
                    Target::Root {
                        host,
                        destination,
                        timeout_s,
                    } => (host, destination, timeout_s),
                    Target::Vault { .. } => {
                        return Err(Error::Refused("not a root run".into()));
                    }
                };
                let ran = self.launch(&r, &dest, &script, &files, timeout)?;
                Ok((host, timeout, ran))
            });
        let _ = std::fs::remove_dir_all(&work);
        let (host, timeout, ran) = match ran {
            Ok(x) => x,
            Err(e) => {
                let summary = format!("not run: {}", message(&e));
                self.end(id, State::Failed, &summary, None, Vec::new())?;
                return Ok(json!({"ok": true, "state": State::Failed, "summary": summary}));
            }
        };
        let mut summary = if ran.timed_out {
            format!("killed at the {timeout} s timeout")
        } else if let Some(sig) = ran.signal {
            format!("killed by signal {sig}")
        } else {
            format!("exit {}", ran.exit.unwrap_or(-1))
        };
        if ran.out.cut() {
            summary.push_str("; output cut to its last 4 MiB");
        }
        let state = if ran.success() {
            State::Done
        } else {
            State::Failed
        };
        let result = RunResult {
            state,
            host,
            timeout_s: timeout,
            started,
            ended: self.now(),
            exit: ran.exit,
            signal: ran.signal,
            timed_out: ran.timed_out,
            output_bytes: ran.out.total,
            output_cut: ran.out.cut(),
            summary: summary.clone(),
        };
        self.end(id, state, &summary, Some(&result), ran.out.bytes)?;
        Ok(json!({"ok": true, "state": state, "summary": summary}))
    }

    /// A fresh 0700 work directory holding the script and, in `files/`, the other payloads.
    fn prepare(&self, r: &Request, work: &Path) -> Result<(PathBuf, PathBuf)> {
        let store = self.store()?;
        let work_root = self.root.join("work");
        fsio::ensure_dir(&work_root, 0o700)?;
        if std::fs::symlink_metadata(work).is_ok() {
            std::fs::remove_dir_all(work).map_err(|e| Error::io(work.display(), e))?;
        }
        let files = work.join("files");
        for d in [work, files.as_path()] {
            std::fs::create_dir(d).map_err(|e| Error::io(d.display(), e))?;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::io(d.display(), e))?;
        }
        let mut script = None;
        for p in &r.payloads {
            let b = store.payload(&r.id, &p.name)?;
            let dest = if p.name == SCRIPT {
                work.join(SCRIPT)
            } else {
                files.join(&p.name)
            };
            write_new(&dest, &b)?;
            if p.name == SCRIPT {
                script = Some(dest);
            }
        }
        let script = script.ok_or_else(|| Error::Refused("the request has no script".into()))?;
        Ok((script, files))
    }

    /// Run the script on `dest` (`local`, or the SSH destination the plan resolved).
    fn launch(
        &self,
        r: &Request,
        dest: &str,
        script: &Path,
        files: &Path,
        timeout: u64,
    ) -> Result<bounded::Ran> {
        let home = if rustix::process::geteuid().is_root() {
            PathBuf::from("/root")
        } else {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| files.to_path_buf())
        };
        let (mut cmd, stdin) = if dest == "local" {
            let mut c = Command::new("/bin/bash");
            c.args(["-euo", "pipefail"]).arg(script).current_dir(files);
            (c, None)
        } else {
            if dest.is_empty() || dest.starts_with('-') || dest.contains(char::is_whitespace) {
                return Err(Error::Invalid(format!("bad SSH destination {dest:?}")));
            }
            let bytes = std::fs::read(script).map_err(|e| Error::io(script.display(), e))?;
            let mut c = Command::new("ssh");
            c.args([
                "-o",
                "BatchMode=yes",
                "--",
                dest,
                "sudo -n bash -euo pipefail -s",
            ])
            .current_dir(files);
            (c, Some(bytes))
        };
        cmd.env_clear()
            .env("PATH", ROOT_PATH)
            .env("HOME", home)
            .env("LANG", "C.UTF-8")
            .env("VAULT_GATE_RUN_ID", &r.id)
            .env("VAULT_GATE_RUN_FILES", files);
        bounded::run(
            cmd,
            Opts {
                stdin,
                merge: true,
                keep_out: Keep::Tail(OUTPUT_KEEP),
                keep_err: Keep::Head(0),
                wall: Duration::from_secs(timeout),
            },
        )
    }

    /// Run one helper step and return its JSON reply. `input` is read only by the steps that
    /// take one (file, approve, reject). Every step first settles every request's deadlines.
    pub fn dispatch(&self, step: &str, id: &str, input: &mut dyn Read) -> Result<Value> {
        if !ids::is_request_id(id) {
            return Err(Error::Invalid(format!("not a request id: {id:?}")));
        }
        self.sweep();
        match step {
            "file" => self.file(id, &read_input(input, MAX_INPUT)?),
            "approve" => self.approve(id, &read_input(input, 256 * 1024)?),
            "reject" => self.reject(id, &read_input(input, 256 * 1024)?),
            "withdraw" => self.withdraw(id),
            "status" => self.status(id),
            "output" => self.output(id),
            "ack" => self.ack(id),
            "exec" => self.exec(id),
            "expire" => self.expire(id),
            other => Err(Error::Invalid(format!(
                "unknown step {other:?}; one of {STEPS}"
            ))),
        }
    }

    /// `dispatch`, with every failure turned into the `{"ok": false}` reply and audited.
    pub fn reply(&self, args: &[String], input: &mut dyn Read) -> (u8, Value) {
        let args: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .skip_while(|a| a.ends_with("vault-gate-root"))
            .collect();
        let (step, id) = match args.as_slice() {
            [step, id] => (*step, *id),
            _ => {
                return (
                    2,
                    json!({"ok": false, "kind": "invalid",
                           "error": format!("usage: vault-gate-root <{}> <request id>", STEPS.replace(", ", "|"))}),
                );
            }
        };
        match self.dispatch(step, id, input) {
            Ok(v) => (0, v),
            Err(e) => {
                if ids::is_request_id(id) && self.root.join(id).is_dir() {
                    self.audit(
                        "refuse",
                        "service",
                        id,
                        json!({"step": step, "error": message(&e)}),
                    );
                }
                (
                    1,
                    json!({"ok": false, "kind": kind_name(&e), "error": message(&e)}),
                )
            }
        }
    }
}

/// The steps the service calls (and the worker's own, which refuse anything they did not set up).
const STEPS: &str = "file, approve, reject, withdraw, status, output, ack";

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::io(path.display(), e))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| Error::io(path.display(), e))
}

/// Run `<helper> <step> <id>` so it outlives this call, now or at `at`: in its own transient
/// systemd unit (or timer) when systemd runs the host (a run's unit also ends anything the run
/// leaves behind), otherwise as a detached child in its own process group.
fn detach(cfg: &Config, step: &str, id: &str, at: Option<u64>) -> Result<()> {
    // The configured helper is a link named vault-gate-root, which the binary recognises by
    // argv[0]; the binary under its own name takes the helper through `root-helper`.
    let (exe, lead): (std::path::PathBuf, &[&str]) = if cfg.root_runs.helper.is_file() {
        (cfg.root_runs.helper.clone(), &[])
    } else {
        (
            std::env::current_exe()
                .map_err(|e| Error::Backend(format!("the helper's path: {e}")))?,
            &["root-helper"],
        )
    };
    let timeout = gate_core::parse_duration(&cfg.root_runs.max_timeout).unwrap_or(7200);
    if Path::new("/run/systemd/system").is_dir() && rustix::process::geteuid().is_root() {
        let mut c = Command::new("systemd-run");
        c.args(["--unit", &format!("vault-gate-{step}-{id}")])
            .args(["--collect", "--quiet", "--no-block"])
            .args([
                "-p",
                &format!(
                    "RuntimeMaxSec={}",
                    timeout + START_GRACE_SECS + FINISH_GRACE_SECS
                ),
            ]);
        if let Some(at) = at {
            let after = at.saturating_sub(gate_core::now()).max(1);
            c.arg(format!("--on-active={after}s"))
                .arg("--timer-property=AccuracySec=1s");
        }
        c.arg(&exe)
            .args(lead)
            .args([step, id])
            .env_clear()
            .env("PATH", ROOT_PATH);
        if let Ok(ran) = bounded::run(
            c,
            Opts {
                stdin: None,
                merge: true,
                keep_out: Keep::Head(16 * 1024),
                keep_err: Keep::Head(0),
                wall: Duration::from_secs(30),
            },
        ) && ran.success()
        {
            return Ok(());
        }
    }
    // Without systemd the step runs now, in a child of its own; `expire` waits for its time.
    Command::new(&exe)
        .args(lead)
        .args([step, id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", ROOT_PATH)
        .env("LANG", "C.UTF-8")
        .process_group(0)
        .spawn()
        .map(drop)
        .map_err(|e| Error::Backend(format!("cannot start {}: {e}", exe.display())))
}

/// The root helper's entry point; the binary calls it when it runs as `vault-gate-root`.
/// `args` are the arguments after the program name (a leading program name ending in
/// `vault-gate-root` is skipped): `<step> <request id>`, with JSON on stdin for file, approve
/// and reject. It prints one JSON object on stdout: `{"ok": true, ...}` or
/// `{"ok": false, "kind": ..., "error": ...}`. `pin` says whether the DNS pin holds.
pub fn helper_main(
    args: &[String],
    cfg: &Config,
    cat: &Catalogue,
    methods: &[Arc<dyn Method>],
    root: RootDir,
    pin: PinCheck<'_>,
) -> ExitCode {
    let helper = Helper::new(cfg, cat, methods, root, pin);
    let (code, reply) = helper.reply(args, &mut std::io::stdin().lock());
    println!("{reply}");
    ExitCode::from(code)
}

/// Whether the root helper's directory at `state_dir` still holds a root run that is not
/// settled: one not finished yet, or one whose output may still be collected or is still on
/// root's disk. Setup keeps the helper reachable (its sudo rule and the service's drop-in) while
/// it does, so turning root runs off strands nothing: the helper then settles what it holds and
/// takes nothing new. A directory that cannot be read counts as holding one. It changes nothing.
pub fn holds_unsettled(state_dir: &Path) -> bool {
    match state_dir.try_exists() {
        Ok(false) => return false,
        Ok(true) => {}
        Err(_) => return true,
    }
    let held = || -> Result<bool> {
        let dir = RootDir::open(state_dir)?;
        let store = Store::open(dir.path())?;
        Ok(store.snapshot()?.iter().any(|r| {
            !r.state.is_terminal()
                || matches!(r.delivery, Some(Delivery::Ready { .. }))
                || store.beside(&r.id, OUTPUT).is_ok_and(|p| p.exists())
        }))
    };
    held().unwrap_or(true)
}

/// The payload list a request records for these bytes, in name order; for building requests.
pub fn payload_records(payloads: &BTreeMap<String, Vec<u8>>) -> Vec<Payload> {
    payloads
        .iter()
        .map(|(name, b)| Payload {
            name: name.clone(),
            sha256: fsio::sha256_hex(b),
            size: b.len() as u64,
        })
        .collect()
}

mod dir;
#[cfg(test)]
mod tests;

pub use dir::RootDir;
