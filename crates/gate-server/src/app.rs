//! The server's shared state and the steps both the API and the pages use: releasing and
//! running an approved request, following a root run, delivering a result once, errors, and
//! rate limits.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use gate_core::catalogue::{Kind, Operation};
use gate_core::challenge::{Claim, SKEW_SECS};
use gate_core::plan::Plan;
use gate_core::plugin::{Method, Notice, RootStatus};
use gate_core::policy::{MethodKind, Policy};
use gate_core::request::{Delivery, HELD_BY_ROOT_HELPER, Outcome, Request, State};
use gate_core::{Error, Result};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::Deps;
use crate::clients::{Client, Registry};

/// How long a run's output waits to be collected.
pub use gate_core::request::OUTPUT_KEEP_SECS;
/// How long an enrollment ceremony may take between its two steps.
pub const ENROLL_CEREMONY_SECS: u64 = 600;
/// Ceremonies held at once, across all requests.
pub const MAX_CEREMONIES: usize = 1024;

/// One approval or rejection ceremony between `begin` and `finish`, kept by its claim's nonce.
pub struct Ceremony {
    pub claim: Claim,
    pub approver: String,
    pub method: MethodKind,
    pub state: Value,
}

/// One enrollment ceremony between its two steps, kept by the link's token hash.
pub struct Enrolling {
    pub approver: String,
    pub method: MethodKind,
    pub label: String,
    pub state: Value,
    pub started: u64,
}

pub struct App {
    pub deps: Deps,
    pub clients: Registry,
    pub ceremonies: Mutex<HashMap<String, Ceremony>>,
    pub enrolling: Mutex<HashMap<String, Enrolling>>,
    /// This process's holder name (`service:<random>`): a record whose output is ready names
    /// the process that keeps it, so one written before a restart reads as lost.
    pub instance: String,
    /// Output of the finished runs whose record says ready and names `instance`. Changed only
    /// under the request store's lock, once the record that says so is written (`finish_run`,
    /// `collect`, `purge`): the record and this map never disagree.
    outputs: Mutex<HashMap<String, String>>,
    pub limiter: Limiter,
    /// Bumped on every request state change; long polls wait on it.
    pub changed: watch::Sender<u64>,
    /// Root runs whose status a call to the helper is fetching now, so only one call at a time
    /// takes a run's output.
    pub following: Mutex<HashSet<String>>,
}

/// Lock a mutex, recovering the data if a holder panicked (every holder leaves it consistent).
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl App {
    pub fn new(deps: Deps) -> Result<Arc<Self>> {
        let clients = Registry::open(&deps.cfg.paths.clients())?;
        let app = Arc::new(Self {
            deps,
            clients,
            ceremonies: Mutex::new(HashMap::new()),
            enrolling: Mutex::new(HashMap::new()),
            instance: format!("service:{}", gate_core::ids::random_hex(8)),
            outputs: Mutex::new(HashMap::new()),
            limiter: Limiter::default(),
            changed: watch::Sender::new(0),
            following: Mutex::new(HashSet::new()),
        });
        app.end_interrupted_runs()?;
        Ok(app)
    }

    /// A run of this service is only ever running in the process that started it. One the store
    /// still says is running when a process starts was cut off with its process (a stop or crash
    /// mid-run, or a published end that a crash undid): it failed, and its output, kept only in
    /// that process, is gone. Root runs are the root helper's, and follow it.
    fn end_interrupted_runs(&self) -> Result<()> {
        let now = self.now();
        for r in self.deps.store.list()? {
            if r.kind == Kind::RootRun || r.state != State::Running {
                continue;
            }
            let ended = self.deps.store.update(&r.id, |r| {
                if r.state != State::Running {
                    return Ok(false);
                }
                r.finish(
                    State::Failed,
                    Outcome {
                        exit: None,
                        summary: "the service stopped before the run ended; its output is lost"
                            .into(),
                        finished: now,
                    },
                )?;
                Ok(true)
            });
            match ended {
                Ok(true) => self.audit(
                    "result",
                    "system",
                    Some(&r.id),
                    json!({ "state": State::Failed, "interrupted": true }),
                ),
                Ok(false) => {}
                Err(e) => eprintln!("vault-gate: request {}: {e}", r.id),
            }
        }
        Ok(())
    }

    pub fn signal(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub fn method(&self, kind: MethodKind) -> Option<Arc<dyn Method>> {
        self.deps.methods.iter().find(|m| m.kind() == kind).cloned()
    }

    /// The operation and its policy, cloned out of the catalogue.
    pub fn operation(&self, name: &str) -> Result<(Operation, Policy)> {
        let cat = self
            .deps
            .catalogue
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let op = cat
            .operation(name)
            .ok_or_else(|| Error::NotFound(format!("no operation {name:?}")))?
            .clone();
        let policy = cat.policy_for(&op)?.clone();
        Ok((op, policy))
    }

    /// The time, from the request store's clock.
    pub fn now(&self) -> u64 {
        self.deps.store.now()
    }

    /// A draft request's plan under the configuration and catalogue in force (`Plan::resolve`).
    pub fn resolve(&self, r: &Request) -> Result<Plan> {
        let cat = self
            .deps
            .catalogue
            .read()
            .unwrap_or_else(|e| e.into_inner());
        Plan::resolve(&self.deps.cfg, &cat, r)
    }

    /// The plan a filed request is approved and run under, while it is still the plan it was
    /// filed under (`Plan::release`): a Conflict otherwise.
    pub fn release(&self, r: &Request) -> Result<Plan> {
        let cat = self
            .deps
            .catalogue
            .read()
            .unwrap_or_else(|e| e.into_inner());
        Plan::release(&self.deps.cfg, &cat, r)
    }

    /// With `dns.pin` on: whether the approval host's records still match the pin. Nothing is
    /// released while they do not (or cannot be read); rejections need no such check.
    pub async fn pin_holds(&self) -> Result<()> {
        let Some(check) = self.deps.dns_pin.clone() else {
            return Ok(());
        };
        blocking(move || check()).await.map_err(|e| {
            Error::Refused(format!(
                "approvals are refused while the DNS pin does not hold: {e}"
            ))
        })
    }

    /// The one check before a request is released by any route (a person's approval, an auto
    /// or reuse approval, the start of a run): its plan still holds (`release`) and so does the
    /// DNS pin. The root helper's worker makes the same two checks right before a root run
    /// starts.
    pub async fn release_gate(&self, r: &Request) -> Result<Plan> {
        let plan = self.release(r)?;
        self.pin_holds().await?;
        Ok(plan)
    }

    /// Whether `client`'s registration is still in force now: the localhost client while
    /// localhost is open, any other while the registry holds the same registration. Read at the
    /// moment a result is claimed, so a removal that came first is seen.
    pub fn client_current(&self, client: &Client) -> Result<bool> {
        if client.id == crate::clients::Client::local().id {
            return Ok(self.deps.cfg.clients.localhost_open);
        }
        Ok(self
            .clients
            .get(&client.name)?
            .is_some_and(|c| c.id == client.id))
    }

    /// One request, with expiry applied (and recorded) if its time has passed.
    pub fn get(&self, id: &str) -> Result<Request> {
        let r = self.deps.store.get(id)?;
        if self.deps.store.expires(&r, self.now()) {
            let r = self.deps.store.update(id, |r| Ok(r.clone()))?;
            self.audit("expire", "system", Some(id), json!({}));
            self.signal();
            return Ok(r);
        }
        Ok(r)
    }

    pub fn url(&self, id: &str) -> String {
        format!("{}/r/{id}", self.deps.cfg.public_url())
    }

    pub fn notify(&self, r: &Request, event: &str) {
        (self.deps.notify)(Notice {
            request_id: r.id.clone(),
            operation: r.operation.clone(),
            client: r.client.clone(),
            url: self.url(&r.id),
            event: event.into(),
        });
    }

    /// Append an audit record; a failure is logged, not returned (for records after the fact).
    pub fn audit(&self, event: &str, actor: &str, request: Option<&str>, detail: Value) {
        if let Err(e) = self.deps.audit.log(event, actor, request, detail) {
            eprintln!("vault-gate: audit log: {e}");
        }
    }

    /// Each method's holders (`Method::holders`); a method whose store cannot be read has none.
    pub async fn holders(self: &Arc<Self>) -> BTreeMap<MethodKind, BTreeMap<String, String>> {
        let app = self.clone();
        blocking(move || {
            let mut out = BTreeMap::new();
            for m in &app.deps.methods {
                match m.holders() {
                    Ok(h) => {
                        out.insert(m.kind(), h);
                    }
                    Err(e) => eprintln!("vault-gate: {} holders: {e}", m.kind().name()),
                }
            }
            Ok(out)
        })
        .await
        .unwrap_or_default()
    }

    /// Every approver some method lists as enrolled, with the methods each has.
    pub async fn enrolled(self: &Arc<Self>) -> BTreeMap<String, Vec<MethodKind>> {
        let app = self.clone();
        blocking(move || {
            let mut out: BTreeMap<String, Vec<MethodKind>> = BTreeMap::new();
            for m in &app.deps.methods {
                match m.enrolled() {
                    Ok(names) => {
                        for n in names {
                            out.entry(n).or_default().push(m.kind());
                        }
                    }
                    Err(e) => eprintln!("vault-gate: {} enrolled: {e}", m.kind().name()),
                }
            }
            Ok(out)
        })
        .await
        .unwrap_or_default()
    }

    /// Whether this process keeps an output for request `id`.
    #[cfg(test)]
    pub fn holds_output(&self, id: &str) -> bool {
        lock(&self.outputs).contains_key(id)
    }

    /// Whether `r` says its output is ready and kept by this process.
    fn held_here(&self, r: &Request) -> bool {
        matches!(&r.delivery, Some(Delivery::Ready { holder, .. }) if *holder == self.instance)
    }

    /// Drop expired ceremonies, enrollment states, outputs and rate-limit windows. An output
    /// nobody collected leaves its record saying so.
    pub fn purge(&self, now: u64) {
        lock(&self.ceremonies).retain(|_, c| now <= c.claim.expiry + SKEW_SECS);
        lock(&self.enrolling).retain(|_, e| now < e.started + ENROLL_CEREMONY_SECS);
        let held: Vec<String> = lock(&self.outputs).keys().cloned().collect();
        for id in held {
            let marked = self.deps.store.update_with(
                &id,
                |r| {
                    if self.held_here(r) && !r.output_waiting(now) {
                        r.delivery = Some(Delivery::Expired);
                    }
                    Ok(())
                },
                |r, _| {
                    if !self.held_here(r) {
                        lock(&self.outputs).remove(&id);
                    }
                },
            );
            if let Err(Error::NotFound(_)) = marked {
                // The record is gone; so is any claim to the output. Any other error is tried
                // again at the next purge.
                lock(&self.outputs).remove(&id);
            }
        }
        self.limiter.purge(now);
    }

    /// Hand a finished request's output to `client`, once. Under the store's lock, in one step:
    /// the client's registration is read again and must still be in force, the record must say
    /// ready and its delivery time must not have passed, and then the record becomes collected
    /// and the output leaves its holder. However many calls race, one gets it. A root run's
    /// output comes from the root helper, which drops its copy once the record says collected.
    pub async fn collect(
        self: &Arc<Self>,
        id: &str,
        client: &Client,
    ) -> Result<(Request, Option<String>)> {
        let filed = self.get(id)?;
        let root_held = matches!(&filed.delivery,
            Some(Delivery::Ready { holder, .. }) if holder == HELD_BY_ROOT_HELPER);
        let fetched = match (root_held, self.deps.root.clone()) {
            (true, Some(root)) => {
                let rid = id.to_string();
                blocking(move || root.output(&rid)).await?
            }
            _ => None,
        };
        let app = self.clone();
        let client = client.clone();
        let rid = id.to_string();
        let (r, output) = blocking(move || {
            app.deps.store.update_with(
                &rid,
                |r| {
                    if r.client != client.name
                        || r.registration != client.id
                        || !app.client_current(&client)?
                    {
                        return Err(Error::NotFound(format!("no request {}", r.id)));
                    }
                    let now = app.now();
                    let output = match r.delivery.clone() {
                        Some(Delivery::Ready { until, .. }) if now >= until => {
                            r.delivery = Some(Delivery::Expired);
                            None
                        }
                        Some(Delivery::Ready { holder, .. }) if holder == app.instance => {
                            lock(&app.outputs).get(&r.id).cloned()
                        }
                        Some(Delivery::Ready { holder, .. }) if holder == HELD_BY_ROOT_HELPER => {
                            // The helper no longer offering it means its time passed there.
                            if fetched.is_none() {
                                r.delivery = Some(Delivery::Expired);
                            }
                            fetched
                        }
                        _ => None,
                    };
                    if output.is_some() {
                        r.delivery = Some(Delivery::Collected);
                    }
                    Ok((r.clone(), output))
                },
                |r, _| {
                    if !app.held_here(r) {
                        lock(&app.outputs).remove(&r.id);
                    }
                },
            )
        })
        .await?;
        if root_held
            && output.is_some()
            && let Some(root) = self.deps.root.clone()
        {
            // Past this point the client has it; the helper drops its copy at its own time if
            // this call does not reach it.
            let rid = id.to_string();
            if let Err(e) = blocking(move || root.ack(&rid)).await {
                eprintln!("vault-gate: root run {id}: the helper did not take the delivery: {e}");
            }
        }
        Ok((r, output))
    }

    /// Where a request's output stands, as the client API names it: read from the record
    /// alone, which names the output's holder and its delivery time.
    pub fn delivery(&self, r: &Request) -> &'static str {
        if !r.state.is_terminal() {
            return "waiting";
        }
        match &r.delivery {
            Some(Delivery::Ready { until, .. }) if self.now() >= *until => "expired",
            Some(Delivery::Ready { holder, .. })
                if *holder == self.instance || holder == HELD_BY_ROOT_HELPER =>
            {
                "ready"
            }
            // Kept by a process that is gone: the service restarted between the run's end and
            // its collection.
            Some(Delivery::Ready { .. }) => "lost",
            Some(Delivery::Collected) => "collected",
            Some(Delivery::Expired) => "expired",
            None => "none",
        }
    }
}

/// Run a blocking plug-in call off the async threads.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Backend(format!("a worker failed: {e}")))?
}

/// Start running an approved, non-root request in the background.
pub fn spawn_run(app: Arc<App>, id: String) {
    tokio::spawn(async move { run(app, id).await });
}

async fn run(app: Arc<App>, id: String) {
    let started = app.deps.store.update(&id, |r| {
        if r.kind == Kind::RootRun {
            return Err(Error::Refused("root runs run in the root helper".into()));
        }
        r.transition(State::Running)?;
        Ok(r.clone())
    });
    let req = match started {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vault-gate: request {id} not started: {e}");
            return;
        }
    };
    app.signal();
    app.audit(
        "run",
        "system",
        Some(&id),
        json!({ "operation": req.operation }),
    );
    let prepared = app.release_gate(&req).await.and_then(|plan| {
        let mut payloads = BTreeMap::new();
        for p in &req.payloads {
            payloads.insert(p.name.clone(), app.deps.store.payload(&id, &p.name)?);
        }
        Ok((plan.operation, payloads))
    });
    let result = match prepared {
        Ok((op, payloads)) => {
            let exec = app.deps.executor.clone();
            let r = req.clone();
            blocking(move || exec.execute(&r, &op, &payloads)).await
        }
        Err(e) => Err(e),
    };
    // The executor's verdict stands as it is. A run that did not happen (refused at its
    // release, or not started) has no output: its outcome says why.
    let (state, outcome, kept) = match result {
        Ok((state, o, out)) => (state, o, Kept::Here(out)),
        Err(e) => (
            State::Failed,
            Outcome {
                exit: None,
                summary: e.to_string(),
                finished: app.now(),
            },
            Kept::Nowhere,
        ),
    };
    finish_run(&app, &id, state, outcome, kept);
}

/// Where a finished run's output is.
enum Kept {
    /// With this process, which ran it.
    Here(String),
    /// With the root helper, which ran it: the delivery as the helper reports it.
    Root(Option<Delivery>),
    /// Nowhere: the run did not happen.
    Nowhere,
}

/// Record a run's end with the verdict (`state`) of whoever ran it: outcome, state and the
/// output's delivery, then audit and notice. An output this process keeps (`Kept::Here`) goes
/// into the map once the record that says so is written, both under the store's lock, so no
/// reader sees a ready record without its output and a record that failed to write leaves no
/// output behind.
fn finish_run(app: &App, id: &str, state: State, outcome: Outcome, kept: Kept) {
    let o = outcome.clone();
    let now = app.now();
    let (output, delivery) = match kept {
        Kept::Here(output) => (
            Some(output),
            Some(Delivery::Ready {
                until: now + OUTPUT_KEEP_SECS,
                holder: app.instance.clone(),
            }),
        ),
        Kept::Root(delivery) => (None, delivery),
        Kept::Nowhere => (None, None),
    };
    let done = app.deps.store.update_with(
        id,
        move |r| {
            if r.state != State::Running {
                return Err(Error::Conflict(format!("request {} is not running", r.id)));
            }
            r.finish(state, o)?;
            r.delivery = delivery;
            Ok(r.clone())
        },
        |r, _| {
            if let Some(output) = output
                && app.held_here(r)
            {
                lock(&app.outputs).insert(r.id.clone(), output);
            }
        },
    );
    match done {
        Ok(r) => {
            app.audit(
                "result",
                "system",
                Some(id),
                json!({ "state": state, "exit": outcome.exit, "summary": r.outcome.as_ref().map(|o| &o.summary) }),
            );
            app.notify(
                &r,
                if state == State::Done {
                    "done"
                } else {
                    "failed"
                },
            );
            app.signal();
        }
        Err(e) => eprintln!("vault-gate: request {id} result not recorded: {e}"),
    }
}

/// How long after filing a root run the service waits before it takes the helper's having no
/// copy of it as lost: the copy may still be on its way.
const ROOT_FILING_GRACE_SECS: u64 = 120;
/// How often the upkeep asks the helper about pending root runs (running ones: every tick).
const PENDING_ROOT_EVERY_TICKS: u64 = 12;

/// Whether the root helper still keeps a finished root run's output, as the record has it.
fn root_kept(r: &Request) -> bool {
    matches!(&r.delivery, Some(Delivery::Ready { holder, .. }) if holder == HELD_BY_ROOT_HELPER)
}

/// Releases a root run's place in `App::following`.
struct Following<'a>(&'a App, String);

impl Drop for Following<'_> {
    fn drop(&mut self) {
        lock(&self.0.following).remove(&self.1);
    }
}

/// Bring the service's record of a root run to where the root helper has it. The helper owns a
/// root run's lifecycle (approval, launch, end, expiry) and its output until delivery; the
/// service's record only follows, whatever the service missed (a restart between the helper's
/// approval and the service's record, a failed call, the request's time running out meanwhile).
/// Asking changes nothing in the helper.
pub async fn follow_root(app: &Arc<App>, id: &str) {
    let Some(root) = app.deps.root.clone() else {
        return;
    };
    if !lock(&app.following).insert(id.to_string()) {
        return;
    }
    let _done = Following(app, id.to_string());
    let rid = id.to_string();
    let status = match blocking(move || root.status(&rid)).await {
        Ok(s) => s,
        Err(Error::NotFound(_)) => {
            let filed = app.deps.store.get(id).map(|r| r.created).unwrap_or(0);
            if app.now() < filed + ROOT_FILING_GRACE_SECS {
                return;
            }
            RootStatus {
                state: State::Failed,
                outcome: Some(Outcome {
                    exit: None,
                    summary: "the root helper has no copy of this request".into(),
                    finished: app.now(),
                }),
                delivery: None,
            }
        }
        Err(e) => {
            eprintln!("vault-gate: root status of {id}: {e}");
            return;
        }
    };
    follow(app, id, status);
}

fn follow(app: &App, id: &str, s: RootStatus) {
    let target = s.state;
    let moved = app.deps.store.update(id, |r| {
        let before = r.state;
        if r.kind != Kind::RootRun {
            return Ok((before, r.state));
        }
        if before.is_terminal() {
            // Only the output's delivery still moves, and only forward: the helper let it
            // expire, or took the acknowledgement of a delivery this record already holds, or
            // holds no copy of it any more. A record that says collected never reads as ready
            // again.
            if matches!(r.delivery, Some(Delivery::Ready { .. }))
                && !matches!(s.delivery, Some(Delivery::Ready { .. }))
            {
                r.delivery = Some(match s.delivery.clone() {
                    Some(Delivery::Collected) => Delivery::Collected,
                    _ => Delivery::Expired,
                });
            }
            return Ok((before, r.state));
        }
        match target {
            State::Pending => {}
            State::Approved | State::Running | State::Done | State::Failed => {
                if r.state == State::Pending {
                    r.transition(State::Approved)?;
                }
                r.transition(State::Running)?;
            }
            State::Rejected | State::Withdrawn | State::Expired => r.transition(target)?,
        }
        Ok((before, r.state))
    });
    let (before, after) = match moved {
        Ok(m) => m,
        Err(e) => {
            eprintln!("vault-gate: root run {id} not brought to {target:?}: {e}");
            return;
        }
    };
    if before == after && !matches!(target, State::Done | State::Failed) {
        return;
    }
    if let Ok(r) = app.deps.store.get(id) {
        match after {
            State::Running if before != State::Running => app.notify(&r, "approved"),
            State::Rejected => app.notify(&r, "rejected"),
            State::Expired => app.audit("expire", "system", Some(id), json!({})),
            _ => {}
        }
    }
    if after == State::Running && matches!(target, State::Done | State::Failed) {
        // The helper ran it and judged it: its verdict stands (a run it killed at the timeout
        // failed, whatever its exit status).
        let outcome = s.outcome.unwrap_or_else(|| Outcome {
            exit: None,
            summary: "the root helper reports no outcome".into(),
            finished: app.now(),
        });
        finish_run(app, id, target, outcome, Kept::Root(s.delivery));
        return;
    }
    app.signal();
}

/// Background upkeep: purge, apply expiry, and bring root runs to where the helper has them:
/// running ones each tick; pending ones, and finished ones whose output the helper keeps, every
/// minute and at start. Each call to the helper settles every deadline there (an output nobody
/// collected leaves root's disk), so that happens whether or not anything new comes, and after
/// a reboot that lost the helper's own timers.
pub async fn maintain(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        upkeep(&app, n.is_multiple_of(PENDING_ROOT_EVERY_TICKS)).await;
        n = n.wrapping_add(1);
    }
}

/// One round of `maintain`: `all_root` asks about every root run the helper may still hold
/// something of, not only the running ones.
pub async fn upkeep(app: &Arc<App>, all_root: bool) {
    app.purge(app.now());
    let store = app.deps.store.clone();
    let asked: Vec<String> = match blocking(move || store.list()).await {
        Ok(all) => all
            .into_iter()
            .filter(|r| {
                r.kind == Kind::RootRun
                    && (r.state == State::Running
                        || (all_root && (!r.state.is_terminal() || root_kept(r))))
            })
            .map(|r| r.id)
            .collect(),
        Err(e) => {
            eprintln!("vault-gate: request store: {e}");
            return;
        }
    };
    for id in asked {
        follow_root(app, &id).await;
    }
}

/// An error as the API returns it: `{"error": {"code": ..., "message": ...}}`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }
    pub fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid", message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }
    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", message)
    }
    pub fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests from this source; wait a minute",
        )
    }
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        match e {
            Error::Invalid(m) => Self::new(StatusCode::BAD_REQUEST, "invalid", m),
            Error::NotFound(m) => Self::new(StatusCode::NOT_FOUND, "not_found", m),
            Error::Refused(m) => Self::new(StatusCode::FORBIDDEN, "refused", m),
            Error::Conflict(m) => Self::new(StatusCode::CONFLICT, "conflict", m),
            Error::Io(m) | Error::Backend(m) => {
                eprintln!("vault-gate: {m}");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error; the server log has the details",
                )
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "error": { "code": self.code, "message": self.message } })),
        )
            .into_response()
    }
}

/// Parse a JSON body, refusing any other content type: a cross-site form cannot send
/// `application/json` without a CORS preflight, which this server never grants.
pub fn parse_json<T: serde::de::DeserializeOwned>(
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> std::result::Result<T, ApiError> {
    let json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        });
    if !json {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "send the body as Content-Type: application/json",
        ));
    }
    serde_json::from_slice(body).map_err(|e| ApiError::bad(format!("the request body: {e}")))
}

/// What a rate limit applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bucket {
    /// The client API.
    Api,
    /// Approval ceremonies (begin and finish).
    Ceremony,
    /// Enrollment links.
    Enroll,
    /// The setup page.
    Setup,
}

impl Bucket {
    /// Calls allowed per source per minute.
    pub fn per_minute(self) -> u32 {
        match self {
            Bucket::Api => 240,
            Bucket::Ceremony => 30,
            Bucket::Enroll => 20,
            Bucket::Setup => 20,
        }
    }
}

/// Fixed one-minute windows per (source, bucket).
#[derive(Default)]
pub struct Limiter {
    windows: Mutex<HashMap<(String, Bucket), (u64, u32)>>,
}

impl Limiter {
    /// Count one call; false when the source is over its limit for this minute.
    pub fn allow(&self, source: &str, bucket: Bucket, now: u64) -> bool {
        let minute = now / 60;
        let mut w = lock(&self.windows);
        if w.len() > 100_000 {
            w.retain(|_, (m, _)| *m == minute);
        }
        let e = w.entry((source.to_string(), bucket)).or_insert((minute, 0));
        if e.0 != minute {
            *e = (minute, 0);
        }
        e.1 += 1;
        e.1 <= bucket.per_minute()
    }

    pub fn purge(&self, now: u64) {
        let minute = now / 60;
        lock(&self.windows).retain(|_, (m, _)| *m == minute);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_windows() {
        let l = Limiter::default();
        for _ in 0..Bucket::Ceremony.per_minute() {
            assert!(l.allow("192.0.2.1", Bucket::Ceremony, 600));
        }
        assert!(!l.allow("192.0.2.1", Bucket::Ceremony, 601));
        // Another source and another bucket are counted apart; the next minute starts over.
        assert!(l.allow("192.0.2.2", Bucket::Ceremony, 601));
        assert!(l.allow("192.0.2.1", Bucket::Api, 601));
        assert!(l.allow("192.0.2.1", Bucket::Ceremony, 660));
    }
}
