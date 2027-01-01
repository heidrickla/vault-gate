//! Server tests through the router (tower `oneshot`) and, for the listeners, on 127.0.0.1 and a
//! unix socket. Methods, the executor and the root runner are fakes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method as HttpMethod, Request as HttpRequest, StatusCode, header};
use gate_core::audit::Audit;
use gate_core::catalogue::{Catalogue, Kind, Operation};
use gate_core::challenge::{Claim, Ledger};
use gate_core::config::Config;
use gate_core::fsio::Commit;
use gate_core::plugin::{
    Admit, ApprovalBundle, Ceremony, Executor, Method, Notice, RootRunner, RootStatus,
};
use gate_core::policy::MethodKind;
use gate_core::posture::{Level, Piece, PieceStatus, Report, Severity};
use gate_core::request::{Delivery, HELD_BY_ROOT_HELPER, Outcome, Request, State};
use gate_core::store::{Fault, Store};
use gate_core::{Error, Result};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::Deps;
use crate::app::App;
use crate::clients::Transport;
use crate::enroll::Links;
use crate::listen::{finish as wrap, full_routes};
use crate::source::ListenerInfo;

const CATALOGUE: &str = r#"
[policy.default]
methods = ["click", "passkey"]
approvals = 1

[policy.pair]
methods = ["passkey"]
approvals = 2

[policy.reuse]
methods = ["click"]
approvals = 1
reuse = "15m"

[policy.auto]
methods = []
auto = true

[policy.root]
methods = ["passkey"]
approvals = 1

[[operation]]
name = "secret.get"
kind = "secret-read"
policy = "default"
[operation.args.item]
pattern = "[a-z]{1,20}"
required = true
[operation.args.field]
pattern = "[a-z]{1,20}"

[[operation]]
name = "secret.free"
kind = "secret-read"
policy = "default"
[operation.args.item]
pattern = "[^\\x00-\\x1f]{1,200}"
required = true

[[operation]]
name = "secret.pair"
kind = "secret-read"
policy = "pair"
[operation.args.item]
pattern = "[a-z]{1,20}"

[[operation]]
name = "secret.reuse"
kind = "secret-read"
policy = "reuse"
[operation.args.item]
pattern = "[a-z]{1,20}"

[[operation]]
name = "secret.auto"
kind = "secret-list"
policy = "auto"

[[operation]]
name = "admin.only"
kind = "secret-list"
tiers = ["admin"]

[[operation]]
name = "root.run"
kind = "root-run"
policy = "root"
hosts = ["local"]
"#;

/// The proof the fake methods accept: the claim's challenge, hex, from the right approver.
fn answer(claim_challenge: &str, approver: &str) -> Value {
    json!({ "answer": claim_challenge, "approver": approver })
}

/// The store, app and fakes share one timestamp. Only H::advance moves it, so even
/// a slow request can exercise the last second before an approval expires.
const START: u64 = 1_800_000_000;
type TestTime = Arc<AtomicU64>;

fn now_of(time: &TestTime) -> u64 {
    time.load(Ordering::SeqCst)
}

struct FakeMethod {
    kind: MethodKind,
    time: TestTime,
    enrolled: Mutex<Vec<String>>,
    /// Bumped by `reenroll`: each approver's credentials are then new ones.
    epoch: AtomicUsize,
    /// While held, `enroll_finish` counts itself in and waits for the release.
    gate: (Mutex<(bool, usize)>, std::sync::Condvar),
    /// Approvers removed since their links were made (`forget`): their links install nothing.
    removed: Mutex<Vec<String>>,
    /// Set by the first credential a link installs, as the approver store's own flag is.
    first_enrolled: std::sync::atomic::AtomicBool,
}

impl FakeMethod {
    fn new(kind: MethodKind, who: &[&str], time: &TestTime) -> Arc<Self> {
        Arc::new(Self {
            kind,
            time: time.clone(),
            enrolled: Mutex::new(who.iter().map(|s| s.to_string()).collect()),
            epoch: AtomicUsize::new(0),
            gate: (Mutex::new((false, 0)), std::sync::Condvar::new()),
            removed: Mutex::new(Vec::new()),
            first_enrolled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// `vault-gate approvers remove <name>`: the approver and their credentials go, and so does
    /// the identity their links were made for.
    fn forget(&self, approver: &str) {
        self.enrolled.lock().unwrap().retain(|a| a != approver);
        self.removed.lock().unwrap().push(approver.into());
    }

    /// The approver store's check, on `enrolled` as the caller holds it.
    fn check(&self, enrolled: &[String], approver: &str, admit: &Admit) -> Result<()> {
        let Admit::Link {
            approver_id,
            first_only,
        } = admit
        else {
            return Ok(());
        };
        let open = enrolled.is_empty() && !self.first_enrolled.load(Ordering::SeqCst);
        if *first_only && !open {
            return Err(Error::Refused(
                "a credential was already enrolled, so this first-approver link is closed".into(),
            ));
        }
        if *approver_id != format!("id-{approver}")
            || self.removed.lock().unwrap().iter().any(|r| r == approver)
        {
            return Err(Error::Refused(format!(
                "this enrollment link was made for an approver {approver:?} who has since been removed"
            )));
        }
        Ok(())
    }

    /// Every approver revokes and enrolls again: same names, new credentials.
    fn reenroll(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    fn hold(&self) {
        self.gate.0.lock().unwrap().0 = true;
    }

    fn release(&self) {
        self.gate.0.lock().unwrap().0 = false;
        self.gate.1.notify_all();
    }

    /// Whether `n` enrollments are waiting at the gate within `ms` milliseconds.
    fn entered(&self, n: usize, ms: u64) -> bool {
        let g = self.gate.0.lock().unwrap();
        let (g, _) = self
            .gate
            .1
            .wait_timeout_while(g, std::time::Duration::from_millis(ms), |(_, e)| *e < n)
            .unwrap();
        g.1 >= n
    }
}

fn check_proof(
    now: u64,
    claim: &Claim,
    state: &Value,
    proof: &Value,
    approver: &str,
) -> Result<String> {
    claim.check_time(now)?;
    let c = hex::encode(claim.challenge());
    if state["challenge"] != json!(c) {
        return Err(Error::Refused("the ceremony is for another claim".into()));
    }
    if proof["answer"] != json!(c) || proof["approver"] != json!(approver) {
        return Err(Error::Refused("wrong proof".into()));
    }
    Ok(approver.to_string())
}

impl Method for FakeMethod {
    fn kind(&self) -> MethodKind {
        self.kind
    }
    fn enrolled(&self) -> Result<Vec<String>> {
        Ok(self.enrolled.lock().unwrap().clone())
    }
    fn holders(&self) -> Result<BTreeMap<String, String>> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        Ok(self
            .enrolled
            .lock()
            .unwrap()
            .iter()
            .map(|a| (a.clone(), format!("{a}-{}-{epoch}", self.kind.name())))
            .collect())
    }
    fn begin(&self, _approver: &str, claim: &Claim) -> Result<(Ceremony, Value)> {
        let c = hex::encode(claim.challenge());
        Ok((
            Ceremony {
                method: self.kind,
                data: json!({ "challenge": c }),
            },
            json!({ "challenge": c }),
        ))
    }
    fn verify(
        &self,
        approver: &str,
        claim: &Claim,
        state: &Value,
        proof: &Value,
    ) -> Result<String> {
        check_proof(now_of(&self.time), claim, state, proof, approver)
    }
    fn enroll_begin(&self, approver: &str, _label: &str) -> Result<(Value, Value)> {
        Ok((
            json!({ "secret": "JBSWY3DPEHPK3PXP", "qr": "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>" }),
            json!({ "approver": approver }),
        ))
    }
    fn enroll_finish(
        &self,
        approver: &str,
        _label: &str,
        state: &Value,
        answer: &Value,
        admit: Admit,
    ) -> Commit {
        if state["approver"] != json!(approver) || answer["code"] != json!("123456") {
            return Err(Error::Refused("wrong code".into()).into());
        }
        {
            let mut g = self.gate.0.lock().unwrap();
            if g.0 {
                g.1 += 1;
                self.gate.1.notify_all();
                let _g = self.gate.1.wait_while(g, |(held, _)| *held).unwrap();
            }
        }
        // As the approver store does: its check and the install under one lock.
        let mut enrolled = self.enrolled.lock().unwrap();
        self.check(&enrolled, approver, &admit)?;
        enrolled.push(approver.into());
        self.first_enrolled.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn revoke(&self, approver: &str, _label: Option<&str>) -> Result<usize> {
        let mut e = self.enrolled.lock().unwrap();
        let before = e.len();
        e.retain(|a| a != approver);
        Ok(before - e.len())
    }
    fn invite(&self, approver: &str, first_only: bool) -> Result<String> {
        if first_only && !self.first_open()? {
            return Err(Error::Refused(
                "a credential was already enrolled, so the setup page makes no more first-approver links".into(),
            ));
        }
        Ok(format!("id-{approver}"))
    }
    fn admits(&self, approver: &str, admit: &Admit) -> Result<()> {
        self.check(&self.enrolled.lock().unwrap(), approver, admit)
    }
    fn first_open(&self) -> Result<bool> {
        Ok(self.enrolled.lock().unwrap().is_empty() && !self.first_enrolled.load(Ordering::SeqCst))
    }
}

#[derive(Default)]
struct FakeExecutor {
    time: TestTime,
    calls: AtomicUsize,
    /// A store the run makes refuse writes as it ends, so the record of its end fails to write.
    seal: Mutex<Option<Arc<Store>>>,
    /// A store the run makes fail its directory syncs as it ends, so the record of its end is in
    /// place but not known to be durable.
    unsync: Mutex<Option<Arc<Store>>>,
    /// What the run prints, when not the secret value.
    prints: Mutex<Option<String>>,
    /// The run's verdict and outcome, when not done with "1 value returned".
    ends: Mutex<Option<(State, Outcome)>>,
    /// Why the run cannot start, when it cannot: it then ends with no output.
    unstartable: Mutex<Option<String>>,
    /// Told each time a run ends.
    ran: tokio::sync::Notify,
}

impl Executor for FakeExecutor {
    fn execute(
        &self,
        _req: &Request,
        _op: &Operation,
        _payloads: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(State, Outcome, String)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(store) = self.seal.lock().unwrap().as_ref() {
            store.fail_writes(true);
        }
        if let Some(store) = self.unsync.lock().unwrap().as_ref() {
            store.fault_writes(Fault::Unsynced);
        }
        self.ran.notify_one();
        if let Some(why) = self.unstartable.lock().unwrap().clone() {
            return Err(Error::Backend(why));
        }
        let (state, outcome) = self.ends.lock().unwrap().clone().unwrap_or_else(|| {
            (
                State::Done,
                Outcome {
                    exit: None,
                    summary: "1 value returned".into(),
                    finished: now_of(&self.time),
                },
            )
        });
        Ok((
            state,
            outcome,
            self.prints
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "s3cret-value".into()),
        ))
    }
}

type Filed = (Request, BTreeMap<String, Vec<u8>>);

#[derive(Default)]
struct FakeRoot {
    time: TestTime,
    filed: Mutex<Vec<Filed>>,
    bundles: Mutex<Vec<ApprovalBundle>>,
    withdrawn: Mutex<Vec<String>>,
    /// The helper's own state of each request it holds.
    states: Mutex<BTreeMap<String, State>>,
    /// Kept output the helper has not handed over yet.
    outputs: Mutex<BTreeMap<String, String>>,
    /// Outputs the helper dropped at their time.
    expired: Mutex<Vec<String>>,
    /// The requests whose delivery the service acknowledged.
    acked: Mutex<Vec<String>>,
}

impl FakeRoot {
    /// The run ends in the helper, its output kept there.
    fn finish(&self, id: &str) {
        self.end(id, State::Done);
    }

    /// The run ends in the helper as `state`, its output kept there.
    fn end(&self, id: &str, state: State) {
        self.states.lock().unwrap().insert(id.into(), state);
        self.outputs
            .lock()
            .unwrap()
            .insert(id.into(), "root output".into());
    }
}

impl RootRunner for FakeRoot {
    fn file(&self, req: &Request, payloads: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        self.filed
            .lock()
            .unwrap()
            .push((req.clone(), payloads.clone()));
        self.states
            .lock()
            .unwrap()
            .insert(req.id.clone(), State::Pending);
        Ok(())
    }
    fn approve(&self, request_id: &str, b: &ApprovalBundle) -> Result<State> {
        // The helper checks the claim against its own copy and the proof itself.
        let filed = self.filed.lock().unwrap();
        let (req, _) = filed
            .iter()
            .find(|(r, _)| r.id == request_id)
            .ok_or_else(|| Error::NotFound(request_id.into()))?;
        if b.claim.request_id != req.id || b.claim.digest != req.digest {
            return Err(Error::Refused("the claim is for other content".into()));
        }
        check_proof(
            now_of(&self.time),
            &b.claim,
            &b.state,
            &b.proof,
            &b.approver,
        )?;
        self.bundles.lock().unwrap().push(b.clone());
        self.states
            .lock()
            .unwrap()
            .insert(request_id.into(), State::Running);
        Ok(State::Running)
    }
    fn reject(&self, request_id: &str, b: &ApprovalBundle) -> Result<()> {
        check_proof(
            now_of(&self.time),
            &b.claim,
            &b.state,
            &b.proof,
            &b.approver,
        )?;
        self.bundles.lock().unwrap().push(b.clone());
        self.states
            .lock()
            .unwrap()
            .insert(request_id.into(), State::Rejected);
        Ok(())
    }
    fn withdraw(&self, request_id: &str) -> Result<()> {
        self.withdrawn.lock().unwrap().push(request_id.into());
        if let Some(s) = self.states.lock().unwrap().get_mut(request_id) {
            *s = State::Withdrawn;
        }
        Ok(())
    }
    fn status(&self, request_id: &str) -> Result<RootStatus> {
        let state = *self
            .states
            .lock()
            .unwrap()
            .get(request_id)
            .ok_or_else(|| Error::NotFound(format!("request {request_id}")))?;
        let done = matches!(state, State::Done | State::Failed);
        let kept = self.outputs.lock().unwrap().contains_key(request_id);
        Ok(RootStatus {
            state,
            // A failed run here is one the helper killed at its timeout as it exited 0.
            outcome: done.then(|| Outcome {
                exit: Some(0),
                summary: if state == State::Failed {
                    "killed at the 60 s timeout".into()
                } else {
                    "exit 0".into()
                },
                finished: now_of(&self.time),
            }),
            delivery: done.then(|| {
                if self.expired.lock().unwrap().iter().any(|e| e == request_id) {
                    Delivery::Expired
                } else if kept {
                    Delivery::Ready {
                        until: now_of(&self.time) + 3600,
                        holder: HELD_BY_ROOT_HELPER.into(),
                    }
                } else {
                    Delivery::Collected
                }
            }),
        })
    }
    fn output(&self, request_id: &str) -> Result<Option<String>> {
        Ok(self.outputs.lock().unwrap().get(request_id).cloned())
    }
    fn ack(&self, request_id: &str) -> Result<()> {
        self.acked.lock().unwrap().push(request_id.into());
        self.outputs.lock().unwrap().remove(request_id);
        Ok(())
    }
}

type Built = (
    Deps,
    Arc<FakeExecutor>,
    Arc<FakeRoot>,
    Arc<Mutex<Vec<Notice>>>,
    Arc<FakeMethod>,
    TestTime,
);

struct H {
    _dir: tempfile::TempDir,
    app: Arc<App>,
    router: Router,
    exec: Arc<FakeExecutor>,
    root: Arc<FakeRoot>,
    notices: Arc<Mutex<Vec<Notice>>>,
    totp: Arc<FakeMethod>,
    time: TestTime,
}

const LOCAL: &str = "127.0.0.1:40000";
const REMOTE: &str = "192.0.2.5:40000";
const OUTSIDE: &str = "198.51.100.7:40000";

fn config(dir: &std::path::Path) -> Config {
    let mut cfg = Config::default();
    cfg.paths.state_dir = dir.join("state");
    cfg.paths.config_dir = dir.join("etc");
    cfg.server.listen = vec!["127.0.0.1:8443".into()];
    cfg.server.public_url = "https://gate.example.com".into();
    cfg
}

fn deps(cfg: Config, passkey: &[&str]) -> Built {
    std::fs::create_dir_all(&cfg.paths.state_dir).unwrap();
    let time = Arc::new(AtomicU64::new(START));
    let exec = Arc::new(FakeExecutor {
        time: time.clone(),
        ..FakeExecutor::default()
    });
    let root = Arc::new(FakeRoot {
        time: time.clone(),
        ..FakeRoot::default()
    });
    let notices = Arc::new(Mutex::new(Vec::new()));
    let n = notices.clone();
    let totp = FakeMethod::new(MethodKind::Totp, &[], &time);
    let methods: Vec<Arc<dyn Method>> = vec![
        FakeMethod::new(MethodKind::Click, &["alice", "bob"], &time),
        totp.clone(),
        FakeMethod::new(MethodKind::Passkey, passkey, &time),
    ];
    let clock = time.clone();
    let d = Deps {
        catalogue: Arc::new(RwLock::new(Catalogue::parse(CATALOGUE).unwrap())),
        store: Arc::new(
            Store::open(cfg.paths.requests())
                .unwrap()
                .with_lifecycle_elsewhere(Kind::RootRun)
                .with_clock(Arc::new(move || now_of(&clock))),
        ),
        audit: Arc::new(Audit::new(cfg.audit_path())),
        ledger: Arc::new(Ledger::new(cfg.paths.nonces())),
        methods,
        executor: exec.clone(),
        root: Some(root.clone()),
        notify: Arc::new(move |x| n.lock().unwrap().push(x)),
        tls: None,
        http01: Arc::new(|t| (t == "tok-1").then(|| "tok-1.thumbprint".to_string())),
        // A fake certificate is its name, then `|` and anything that tells two apart.
        client_cert_name: Arc::new(|der| {
            std::str::from_utf8(der)
                .ok()
                .and_then(|s| s.split('|').next())
                .map(str::to_string)
        }),
        posture: Arc::new(|| {
            let mut r = Report::default();
            r.pieces.push(PieceStatus {
                piece: Piece::Tls,
                level: Level::Open,
                summary: "self-signed".into(),
            });
            r.add(
                Piece::Tls,
                Severity::Info,
                "self-signed certificate",
                "vault-gate tighten tls",
            );
            r
        }),
        enroll: Arc::new(Links::open(&crate::enroll_path(&cfg))),
        dns_pin: None,
        cfg,
    };
    (d, exec, root, notices, totp, time)
}

fn harness_with(tweak: impl FnOnce(&mut Config), passkey: &[&str]) -> H {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.root_runs.enabled = true;
    tweak(&mut cfg);
    let (d, exec, root, notices, totp, time) = deps(cfg, passkey);
    let app = App::new(d).unwrap();
    let router = wrap(full_routes(), app.clone(), ListenerInfo::default());
    H {
        _dir: dir,
        app,
        router,
        exec,
        root,
        notices,
        totp,
        time,
    }
}

fn harness() -> H {
    harness_with(|_| {}, &["alice", "bob"])
}

/// A harness whose DNS pin holds while `holds` is true.
fn harness_pinned(holds: Arc<std::sync::atomic::AtomicBool>) -> H {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.root_runs.enabled = true;
    let (mut d, exec, root, notices, totp, time) = deps(cfg, &["alice", "bob"]);
    d.dns_pin = Some(Arc::new(move || {
        if holds.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(Error::Refused(
                "gate.example.com A changed: 192.0.2.1 -> 192.0.2.66".into(),
            ))
        }
    }));
    let app = App::new(d).unwrap();
    let router = wrap(full_routes(), app.clone(), ListenerInfo::default());
    H {
        _dir: dir,
        app,
        router,
        exec,
        root,
        notices,
        totp,
        time,
    }
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    text: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
}

/// One call through `router`, from `from`, with an optional client certificate (DER).
async fn call_via(
    router: &Router,
    method: &str,
    uri: &str,
    from: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
    cert: Option<&[u8]>,
) -> Resp {
    let mut b = HttpRequest::builder()
        .method(HttpMethod::from_bytes(method.as_bytes()).unwrap())
        .uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut req = b.body(body).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(from.parse::<SocketAddr>().unwrap()));
    if let Some(der) = cert {
        req.extensions_mut()
            .insert(crate::source::PeerCert(Some(Arc::new(der.to_vec()))));
    }
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 64 << 20)
        .await
        .unwrap();
    Resp {
        status,
        headers,
        text: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

impl H {
    async fn call(
        &self,
        method: &str,
        uri: &str,
        from: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> Resp {
        call_via(&self.router, method, uri, from, headers, body, None).await
    }

    async fn file(&self, body: Value) -> Resp {
        self.call("POST", "/api/v1/requests", LOCAL, &[], Some(body))
            .await
    }

    async fn file_ok(&self, body: Value) -> String {
        let r = self.file(body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json()["id"].as_str().unwrap().to_string()
    }

    /// Begin a ceremony; returns (nonce, challenge hex).
    async fn begin(&self, id: &str, approver: &str, method: &str, action: &str) -> Resp {
        self.call(
            "POST",
            &format!("/r/{id}/begin"),
            REMOTE,
            &[],
            Some(json!({ "approver": approver, "method": method, "action": action })),
        )
        .await
    }

    async fn begin_ok(
        &self,
        id: &str,
        approver: &str,
        method: &str,
        action: &str,
    ) -> (String, String) {
        let r = self.begin(id, approver, method, action).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let j = r.json();
        (
            j["nonce"].as_str().unwrap().to_string(),
            j["ceremony"]["data"]["challenge"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    }

    async fn finish(&self, id: &str, nonce: &str, proof: Value) -> Resp {
        self.call(
            "POST",
            &format!("/r/{id}/finish"),
            REMOTE,
            &[],
            Some(json!({ "nonce": nonce, "proof": proof })),
        )
        .await
    }

    async fn approve(&self, id: &str, approver: &str, method: &str) -> Resp {
        let (nonce, ch) = self.begin_ok(id, approver, method, "approve").await;
        self.finish(id, &nonce, answer(&ch, approver)).await
    }

    async fn result(&self, id: &str, wait: u64) -> Value {
        let r = self
            .call(
                "POST",
                &format!("/api/v1/requests/{id}/result"),
                LOCAL,
                &[],
                Some(json!({ "wait": wait })),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.json()
    }

    fn audit_events(&self) -> Vec<(String, String)> {
        self.app
            .deps
            .audit
            .tail(1000)
            .unwrap()
            .into_iter()
            .map(|r| (r.event, r.actor))
            .collect()
    }

    /// Edit the catalogue in place, as a restart over an edited catalogue.toml does.
    fn edit_catalogue(&self, f: impl FnOnce(&mut Catalogue)) {
        let mut c = self.app.deps.catalogue.write().unwrap();
        f(&mut c);
        c.validate().unwrap();
    }

    fn state(&self, id: &str) -> State {
        self.app.deps.store.get(id).unwrap().state
    }

    /// Move the clock of the store, the app and the fakes on.
    fn advance(&self, secs: u64) {
        self.time.fetch_add(secs, Ordering::SeqCst);
    }

    fn events(&self) -> Vec<String> {
        self.notices
            .lock()
            .unwrap()
            .iter()
            .map(|n| n.event.clone())
            .collect()
    }
}

fn get_secret(item: &str) -> Value {
    json!({ "operation": "secret.get", "args": { "item": item }, "reason": "deploy" })
}

#[tokio::test]
async fn filing_and_fetching() {
    let h = harness();
    let r = h.file(get_secret("github")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let j = r.json();
    let id = j["id"].as_str().unwrap();
    assert_eq!(j["state"], "pending");
    assert_eq!(j["url"], format!("https://gate.example.com/r/{id}"));
    let s = h
        .call("GET", &format!("/api/v1/requests/{id}"), LOCAL, &[], None)
        .await;
    assert_eq!(s.status, StatusCode::OK);
    assert_eq!(s.json()["state"], "pending");
    assert_eq!(s.json()["needed"], 1);
    // The state never carries output.
    assert!(s.json().get("output").is_none());
    // Another client cannot see it.
    let t = h
        .app
        .clients
        .add("ci", "agent", Transport::Token)
        .unwrap()
        .token
        .unwrap();
    let other = h
        .call(
            "GET",
            &format!("/api/v1/requests/{id}"),
            REMOTE,
            &[("authorization", &format!("Bearer {t}"))],
            None,
        )
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    // The operation list shows what the tier may file.
    let ops = h.call("GET", "/api/v1/operations", LOCAL, &[], None).await;
    let names: Vec<String> = ops.json()["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"secret.get".to_string()));
    assert!(names.contains(&"root.run".to_string()));
    assert!(!names.contains(&"admin.only".to_string()));
    assert_eq!(h.events(), vec!["new"]);
    assert!(
        h.audit_events()
            .contains(&("request".into(), "local".into()))
    );
    assert!(h.app.deps.audit.verify().is_ok());
}

#[tokio::test]
async fn tier_and_argument_refusals() {
    let h = harness();
    let cases = [
        (json!({ "operation": "admin.only" }), StatusCode::FORBIDDEN),
        (
            json!({ "operation": "secret.get", "args": { "item": "GitHub!" } }),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({ "operation": "secret.get", "args": { "item": "a", "x": "y" } }),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({ "operation": "secret.get", "args": {} }),
            StatusCode::FORBIDDEN,
        ),
        (json!({ "operation": "nope" }), StatusCode::NOT_FOUND),
        (
            json!({ "operation": "secret.get", "args": { "item": "a" }, "script": "id" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "operation": "secret.get", "args": { "item": "a" }, "extra": 1 }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "operation": "secret.get", "args": { "item": "a" }, "reason": "x".repeat(2001) }),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (body, want) in cases {
        let r = h.file(body.clone()).await;
        assert_eq!(r.status, want, "{body} -> {}", r.text);
        assert!(r.json()["error"]["code"].is_string(), "{}", r.text);
    }
    assert!(h.app.deps.store.list().unwrap().is_empty());
    assert!(h.audit_events().iter().any(|(e, _)| e == "refuse"));
    // A tier that may file it.
    let t = h
        .app
        .clients
        .add("ops", "admin", Transport::Token)
        .unwrap()
        .token
        .unwrap();
    let r = h
        .call(
            "POST",
            "/api/v1/requests",
            REMOTE,
            &[("authorization", &format!("Bearer {t}"))],
            Some(json!({ "operation": "admin.only" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
}

#[tokio::test]
async fn source_refusal_and_the_trusted_proxy() {
    let h = harness_with(
        |c| {
            c.server.allowed_sources = vec!["192.0.2.0/24".into(), "127.0.0.1".into()];
            c.server.trusted_proxy = "127.0.0.1".into();
        },
        &["alice"],
    );
    let out = h
        .call("GET", "/api/v1/operations", OUTSIDE, &[], None)
        .await;
    assert_eq!(out.status, StatusCode::FORBIDDEN);
    assert_eq!(out.json()["error"]["code"], "forbidden");
    let page = h.call("GET", "/", OUTSIDE, &[], None).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    // The health check and ACME answers are reachable from anywhere.
    assert_eq!(
        h.call("GET", "/healthz", OUTSIDE, &[], None).await.status,
        StatusCode::OK
    );
    let acme = h
        .call(
            "GET",
            "/.well-known/acme-challenge/tok-1",
            OUTSIDE,
            &[],
            None,
        )
        .await;
    assert_eq!(acme.text, "tok-1.thumbprint");
    assert_eq!(
        h.call(
            "GET",
            "/.well-known/acme-challenge/other",
            OUTSIDE,
            &[],
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    // An allowed network gets as far as authentication.
    let inside = h.call("GET", "/api/v1/operations", REMOTE, &[], None).await;
    assert_eq!(inside.status, StatusCode::UNAUTHORIZED);
    // Through the trusted proxy, the forwarded address is the source, and it is not localhost.
    let via = h
        .call(
            "GET",
            "/api/v1/operations",
            LOCAL,
            &[("x-forwarded-for", "198.51.100.7")],
            None,
        )
        .await;
    assert_eq!(via.status, StatusCode::FORBIDDEN);
    let via = h
        .call(
            "GET",
            "/api/v1/operations",
            LOCAL,
            &[("x-forwarded-for", "192.0.2.9")],
            None,
        )
        .await;
    assert_eq!(via.status, StatusCode::UNAUTHORIZED);
    // A forged entry before the proxy's own does not count.
    let forged = h
        .call(
            "GET",
            "/api/v1/operations",
            LOCAL,
            &[("x-forwarded-for", "127.0.0.1, 198.51.100.7")],
            None,
        )
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    // The proxy itself must say who it forwards.
    let bare = h.call("GET", "/api/v1/operations", LOCAL, &[], None).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST);
    // The health check needs no client address: asked directly from the proxy's own host, as
    // setup's check of a reverse-proxy configuration asks it, it answers.
    let health = h.call("GET", "/healthz", LOCAL, &[], None).await;
    assert_eq!(health.status, StatusCode::OK, "{}", health.text);
    // A client probe from this host says it comes from this host, as the proxy would, and is
    // neither refused as unforwarded nor as from outside.
    let probe = h
        .call(
            "GET",
            "/api/v1/operations",
            LOCAL,
            &[("x-forwarded-for", "127.0.0.1")],
            None,
        )
        .await;
    assert!(
        ![StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN].contains(&probe.status),
        "{} {}",
        probe.status,
        probe.text
    );
}

#[tokio::test]
async fn click_is_refused_outside_allowed_sources() {
    let h = harness_with(
        |c| c.server.allowed_sources = vec!["192.0.2.0/24".into(), "127.0.0.1".into()],
        &["alice"],
    );
    let id = h.file_ok(get_secret("github")).await;
    let r = h
        .call(
            "POST",
            &format!("/r/{id}/begin"),
            OUTSIDE,
            &[],
            Some(json!({ "approver": "alice", "method": "click", "action": "approve" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(h.app.get(&id).unwrap().state, State::Pending);
}

#[tokio::test]
async fn token_auth() {
    let h = harness();
    let t = h
        .app
        .clients
        .add("ci", "agent", Transport::Token)
        .unwrap()
        .token
        .unwrap();
    let bearer = format!("Bearer {t}");
    let ok = h
        .call(
            "GET",
            "/api/v1/operations",
            REMOTE,
            &[("authorization", &bearer)],
            None,
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.json()["client"], "ci");
    let bad = h
        .call(
            "GET",
            "/api/v1/operations",
            REMOTE,
            &[("authorization", "Bearer vgt_0000")],
            None,
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    // A wrong token from localhost is refused, not treated as the local client.
    let bad_local = h
        .call(
            "GET",
            "/api/v1/operations",
            LOCAL,
            &[("authorization", "Bearer vgt_0000")],
            None,
        )
        .await;
    assert_eq!(bad_local.status, StatusCode::UNAUTHORIZED);
    let basic = h
        .call(
            "GET",
            "/api/v1/operations",
            REMOTE,
            &[("authorization", "Basic eDp5")],
            None,
        )
        .await;
    assert_eq!(basic.status, StatusCode::UNAUTHORIZED);
    let none = h.call("GET", "/api/v1/operations", REMOTE, &[], None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    // The socket's client header is not trusted over TCP.
    let header = h
        .call(
            "GET",
            "/api/v1/operations",
            REMOTE,
            &[("x-vault-gate-client", "ci")],
            None,
        )
        .await;
    assert_eq!(header.status, StatusCode::UNAUTHORIZED);

    let off = harness_with(
        |c| {
            c.clients.token = false;
            c.clients.localhost_open = false;
        },
        &["alice"],
    );
    let t = off
        .app
        .clients
        .add("ci", "agent", Transport::Token)
        .unwrap()
        .token
        .unwrap();
    let r = off
        .call(
            "GET",
            "/api/v1/operations",
            REMOTE,
            &[("authorization", &format!("Bearer {t}"))],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let local = off
        .call("GET", "/api/v1/operations", LOCAL, &[], None)
        .await;
    assert_eq!(local.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn full_approve_flow_and_result_once() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    let page = h.call("GET", &format!("/r/{id}"), REMOTE, &[], None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text.contains("value=\"alice|click\""));
    assert!(page.text.contains("value=\"bob|passkey\""));
    let r = h.approve(&id, "alice", "click").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["state"], "approved");
    let first = h.result(&id, 10).await;
    assert_eq!(first["state"], "done");
    assert_eq!(first["output"], "s3cret-value");
    assert_eq!(first["outcome"]["summary"], "1 value returned");
    let second = h.result(&id, 0).await;
    assert_eq!(second["state"], "done");
    assert!(second["output"].is_null());
    assert_eq!(second["outcome"]["summary"], "1 value returned");
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 1);
    assert_eq!(h.events(), vec!["new", "approved", "done"]);
    let events: Vec<String> = h.audit_events().into_iter().map(|(e, _)| e).collect();
    assert_eq!(
        events,
        vec!["request", "approve", "run", "result", "collect"]
    );
    assert!(h.app.deps.audit.verify().is_ok());
    // The output is never on the page.
    let page = h.call("GET", &format!("/r/{id}"), REMOTE, &[], None).await;
    assert!(!page.text.contains("s3cret-value"));
}

#[tokio::test]
async fn a_changed_dns_pin_refuses_approvals_but_not_rejections() {
    let holds = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let h = harness_pinned(holds.clone());
    let id = h.file_ok(get_secret("github")).await;
    let r = h.approve(&id, "alice", "click").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(
        msg.contains("DNS pin") && msg.contains("192.0.2.66"),
        "{msg}"
    );
    let s = h
        .call("GET", &format!("/api/v1/requests/{id}"), LOCAL, &[], None)
        .await;
    assert_eq!(s.json()["state"], "pending");
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 0);
    // Root runs go through the same gate.
    let root_id = h
        .file_ok(json!({ "operation": "root.run", "reason": "check", "script": "#!/bin/sh\nid\n" }))
        .await;
    let r = h.approve(&root_id, "bob", "passkey").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert!(r.text.contains("DNS pin"), "{}", r.text);
    // A rejection needs no trust in the page's address.
    let (nonce, ch) = h.begin_ok(&root_id, "bob", "passkey", "reject").await;
    let r = h.finish(&root_id, &nonce, answer(&ch, "bob")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // Once the records match the pin again, approvals go through.
    holds.store(true, Ordering::SeqCst);
    let r = h.approve(&id, "alice", "click").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

#[tokio::test]
async fn result_waits_then_times_out_without_output() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    let r = h.result(&id, 1).await;
    assert_eq!(r["state"], "pending");
    assert!(r["output"].is_null());
}

#[tokio::test]
async fn replayed_nonce_is_refused() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    let (nonce, ch) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    let proof = answer(&ch, "alice");
    assert_eq!(
        h.finish(&id, &nonce, proof.clone()).await.status,
        StatusCode::OK
    );
    let again = h.finish(&id, &nonce, proof).await;
    assert_eq!(again.status, StatusCode::FORBIDDEN);

    // A nonce already in the ledger is refused even with a fresh ceremony entry.
    let id2 = h.file_ok(get_secret("gitlab")).await;
    let (nonce2, ch2) = h.begin_ok(&id2, "alice", "passkey", "approve").await;
    h.app.deps.ledger.spend(&nonce2).unwrap();
    let r = h.finish(&id2, &nonce2, answer(&ch2, "alice")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already used")
    );
    assert_eq!(h.app.get(&id2).unwrap().state, State::Pending);
}

#[tokio::test]
async fn a_proof_for_another_request_is_refused() {
    let h = harness();
    let a = h.file_ok(get_secret("github")).await;
    let b = h.file_ok(get_secret("gitlab")).await;
    let (nonce, ch) = h.begin_ok(&a, "alice", "passkey", "approve").await;
    let r = h.finish(&b, &nonce, answer(&ch, "alice")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(h.app.get(&a).unwrap().state, State::Pending);
    assert_eq!(h.app.get(&b).unwrap().state, State::Pending);
    // The ceremony was spent by the attempt.
    assert_eq!(
        h.finish(&a, &nonce, answer(&ch, "alice")).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn wrong_proof_changed_digest_and_expired_claim_are_refused() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    // Wrong proof.
    let (nonce, _) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    let r = h.finish(&id, &nonce, answer("00", "alice")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Bob's proof on Alice's ceremony.
    let (nonce, ch) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    assert_eq!(
        h.finish(&id, &nonce, answer(&ch, "bob")).await.status,
        StatusCode::FORBIDDEN
    );
    // An approval proof cannot stand in for a rejection: the claims differ.
    let (nonce_r, _) = h.begin_ok(&id, "alice", "passkey", "reject").await;
    let (_, ch_a) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    assert_eq!(
        h.finish(&id, &nonce_r, answer(&ch_a, "alice")).await.status,
        StatusCode::FORBIDDEN
    );
    // An expired claim.
    let (nonce, ch) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    crate::app::lock(&h.app.ceremonies)
        .get_mut(&nonce)
        .unwrap()
        .claim
        .expiry = h.app.now() - gate_core::challenge::SKEW_SECS - 10;
    let r = h.finish(&id, &nonce, answer(&ch, "alice")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("expired")
    );
    // A request changed on disk after the ceremony began.
    let (nonce, ch) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    let p = h
        .app
        .deps
        .cfg
        .paths
        .requests()
        .join(&id)
        .join("request.json");
    let mut rec: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    rec["filed"]["args"]["item"] = json!("payroll");
    std::fs::write(&p, serde_json::to_vec(&rec).unwrap()).unwrap();
    let r = h.finish(&id, &nonce, answer(&ch, "alice")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    // And a new ceremony cannot start on it.
    assert_eq!(
        h.begin(&id, "alice", "passkey", "approve").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(h.app.get(&id).unwrap().state, State::Pending);
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn begin_checks_method_approver_and_policy() {
    let h = harness_with(|_| {}, &["alice"]);
    let id = h
        .file_ok(json!({ "operation": "secret.pair", "args": { "item": "x" } }))
        .await;
    // pair accepts only passkey.
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::FORBIDDEN
    );
    // bob has no passkey.
    assert_eq!(
        h.begin(&id, "bob", "passkey", "approve").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.begin(&id, "alice", "sms", "approve").await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        h.begin("0123456789abcdef", "alice", "passkey", "approve")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn quorum_of_two() {
    let h = harness();
    let id = h
        .file_ok(json!({ "operation": "secret.pair", "args": { "item": "x" } }))
        .await;
    let r = h.approve(&id, "alice", "passkey").await;
    assert_eq!(r.json()["state"], "pending");
    assert_eq!(r.json()["approvals"], 1);
    assert_eq!(r.json()["needed"], 2);
    // The same approver twice does not count.
    assert_eq!(
        h.begin(&id, "alice", "passkey", "approve").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 0);
    let r = h.approve(&id, "bob", "passkey").await;
    assert_eq!(r.json()["state"], "approved");
    assert_eq!(h.result(&id, 10).await["state"], "done");
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reject() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    let (nonce, ch) = h.begin_ok(&id, "bob", "click", "reject").await;
    let r = h.finish(&id, &nonce, answer(&ch, "bob")).await;
    assert_eq!(r.json()["state"], "rejected");
    let res = h.result(&id, 0).await;
    assert_eq!(res["state"], "rejected");
    assert!(res["output"].is_null());
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.app.get(&id).unwrap().rejected_by.as_deref(), Some("bob"));
    assert!(h.events().contains(&"rejected".to_string()));
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn withdraw() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    let (nonce, ch) = h.begin_ok(&id, "alice", "click", "approve").await;
    let t = h
        .app
        .clients
        .add("ci", "agent", Transport::Token)
        .unwrap()
        .token
        .unwrap();
    let other = h
        .call(
            "DELETE",
            &format!("/api/v1/requests/{id}"),
            REMOTE,
            &[("authorization", &format!("Bearer {t}"))],
            None,
        )
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    let r = h
        .call(
            "DELETE",
            &format!("/api/v1/requests/{id}"),
            LOCAL,
            &[],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["state"], "withdrawn");
    // The open ceremony died with it.
    assert_eq!(
        h.finish(&id, &nonce, answer(&ch, "alice")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::CONFLICT
    );
    let again = h
        .call(
            "DELETE",
            &format!("/api/v1/requests/{id}"),
            LOCAL,
            &[],
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert!(
        h.audit_events()
            .contains(&("withdraw".into(), "local".into()))
    );
}

#[tokio::test]
async fn expiry() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    let expires = h.app.deps.store.get(&id).unwrap().expires;
    h.advance(expires + 1 - h.app.now());
    let s = h
        .call("GET", &format!("/api/v1/requests/{id}"), LOCAL, &[], None)
        .await;
    assert_eq!(s.json()["state"], "expired");
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(h.result(&id, 0).await["state"], "expired");
    assert!(h.audit_events().iter().any(|(e, _)| e == "expire"));
}

#[tokio::test]
async fn reuse_window_and_auto() {
    let h = harness();
    let body = json!({ "operation": "secret.reuse", "args": { "item": "github" } });
    let first = h.file_ok(body.clone()).await;
    assert_eq!(
        h.approve(&first, "alice", "click").await.status,
        StatusCode::OK
    );
    assert_eq!(h.result(&first, 10).await["state"], "done");
    // Reuse in the last second must not start a second window.
    h.advance(15 * 60 - 1);
    let second = h.file(body.clone()).await;
    assert_eq!(second.status, StatusCode::CREATED);
    assert_eq!(second.json()["state"], "approved");
    let id2 = second.json()["id"].as_str().unwrap().to_string();
    let res = h.result(&id2, 10).await;
    assert_eq!(res["state"], "done");
    assert_eq!(res["output"], "s3cret-value");
    assert!(
        h.audit_events()
            .contains(&("approve".into(), "reuse".into()))
    );
    // The original approval expires at this exact second.
    h.advance(1);
    assert_eq!(h.file(body).await.json()["state"], "pending");
    // Other arguments are another call.
    let other = h
        .file(json!({ "operation": "secret.reuse", "args": { "item": "gitlab" } }))
        .await;
    assert_eq!(other.json()["state"], "pending");
    // An auto policy approves at once.
    let auto = h.file(json!({ "operation": "secret.auto" })).await;
    assert_ne!(auto.json()["state"], "pending");
    let id = auto.json()["id"].as_str().unwrap().to_string();
    assert_eq!(h.result(&id, 10).await["state"], "done");
    assert!(
        h.audit_events()
            .contains(&("approve".into(), "auto".into()))
    );
}

fn op_mut<'a>(c: &'a mut Catalogue, name: &str) -> &'a mut Operation {
    c.operations.iter_mut().find(|o| o.name == name).unwrap()
}

/// Put a filed request straight into `approved` and start it, as an approval does.
async fn release_now(h: &H, id: &str) -> Value {
    h.app
        .deps
        .store
        .update(id, |r| r.transition(State::Approved))
        .unwrap();
    crate::app::spawn_run(h.app.clone(), id.to_string());
    h.result(id, 10).await
}

#[tokio::test]
async fn a_disabled_or_changed_operation_is_not_released() {
    let h = harness();
    // Disabled between the start of an approval and its finish.
    let id = h.file_ok(get_secret("github")).await;
    let (nonce, ch) = h.begin_ok(&id, "alice", "click", "approve").await;
    h.edit_catalogue(|c| op_mut(c, "secret.get").enabled = false);
    let r = h.finish(&id, &nonce, answer(&ch, "alice")).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(h.state(&id), State::Pending);
    let page = h.call("GET", &format!("/r/{id}"), REMOTE, &[], None).await;
    assert!(!page.text.contains("id=\"approve\""), "{}", page.text);
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::CONFLICT
    );
    // It can still be rejected: rejecting releases nothing.
    assert!(page.text.contains("id=\"reject\""), "{}", page.text);
    let (nonce, ch) = h.begin_ok(&id, "alice", "click", "reject").await;
    let r = h.finish(&id, &nonce, answer(&ch, "alice")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(h.state(&id), State::Rejected);
    h.edit_catalogue(|c| op_mut(c, "secret.get").enabled = true);
    // What the operation reads changed while the request waited.
    let id = h.file_ok(get_secret("github")).await;
    h.edit_catalogue(|c| {
        op_mut(c, "secret.get").secrets.insert(
            "value".into(),
            gate_core::config::SecretRef {
                item: "other".into(),
                field: "password".into(),
            },
        );
    });
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::CONFLICT
    );
    // The request's tier no longer files the operation.
    let id = h.file_ok(get_secret("github")).await;
    h.edit_catalogue(|c| op_mut(c, "secret.get").tiers = vec!["admin".into()]);
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::CONFLICT
    );
    // A partly approved request whose policy changed takes no more approvals.
    let id = h
        .file_ok(json!({ "operation": "secret.pair", "args": { "item": "x" } }))
        .await;
    assert_eq!(
        h.approve(&id, "alice", "passkey").await.status,
        StatusCode::OK
    );
    h.edit_catalogue(|c| c.policy.get_mut("pair").unwrap().ttl = "1h".into());
    assert_eq!(
        h.begin(&id, "bob", "passkey", "approve").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(h.state(&id), State::Pending);
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 0);
    // The run itself checks again: an approved request whose operation was disabled since
    // fails without running.
    let id = h
        .file_ok(json!({ "operation": "secret.reuse", "args": { "item": "x" } }))
        .await;
    h.edit_catalogue(|c| op_mut(c, "secret.reuse").enabled = false);
    let res = release_now(&h, &id).await;
    assert_eq!(res["state"], "failed", "{res}");
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn reuse_follows_the_policy_in_force() {
    let h = harness();
    h.edit_catalogue(|c| c.policy.get_mut("reuse").unwrap().methods = vec![MethodKind::Passkey]);
    let body = json!({ "operation": "secret.reuse", "args": { "item": "github" } });
    let first = h.file_ok(body.clone()).await;
    assert_eq!(
        h.approve(&first, "alice", "passkey").await.status,
        StatusCode::OK
    );
    assert_eq!(h.result(&first, 10).await["state"], "done");
    assert_ne!(h.file(body.clone()).await.json()["state"], "pending");
    // A tighter method, or a larger quorum, is not met by the earlier approval.
    h.edit_catalogue(|c| c.policy.get_mut("reuse").unwrap().methods = vec![MethodKind::SshSign]);
    assert_eq!(h.file(body.clone()).await.json()["state"], "pending");
    h.edit_catalogue(|c| {
        let p = c.policy.get_mut("reuse").unwrap();
        p.methods = vec![MethodKind::Passkey];
        p.approvals = 2;
    });
    assert_eq!(h.file(body.clone()).await.json()["state"], "pending");
    h.edit_catalogue(|c| c.policy.get_mut("reuse").unwrap().approvals = 1);
    assert_ne!(h.file(body.clone()).await.json()["state"], "pending");
    // An approver whose passkey was removed no longer vouches for the window.
    h.app
        .method(MethodKind::Passkey)
        .unwrap()
        .revoke("alice", None)
        .unwrap();
    assert_eq!(h.file(body).await.json()["state"], "pending");
}

#[tokio::test]
async fn a_failed_dns_pin_holds_back_auto_and_reuse_releases() {
    let holds = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let h = harness_pinned(holds.clone());
    let body = json!({ "operation": "secret.reuse", "args": { "item": "github" } });
    let first = h.file_ok(body.clone()).await;
    assert_eq!(
        h.approve(&first, "alice", "click").await.status,
        StatusCode::OK
    );
    assert_eq!(h.result(&first, 10).await["state"], "done");
    holds.store(false, Ordering::SeqCst);
    let reused = h.file(body.clone()).await;
    assert_eq!(reused.json()["state"], "pending", "{}", reused.text);
    let auto = h.file(json!({ "operation": "secret.auto" })).await;
    assert_eq!(auto.json()["state"], "pending", "{}", auto.text);
    // An approved request is not run while the pin fails either.
    let id = h.file_ok(get_secret("github")).await;
    let res = release_now(&h, &id).await;
    assert_eq!(res["state"], "failed", "{res}");
    assert!(
        res["outcome"]["summary"]
            .as_str()
            .unwrap()
            .contains("DNS pin"),
        "{res}"
    );
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 1);
    // Once the records match the pin again, auto and reuse release as before.
    holds.store(true, Ordering::SeqCst);
    assert_ne!(h.file(body).await.json()["state"], "pending");
    assert_ne!(
        h.file(json!({ "operation": "secret.auto" })).await.json()["state"],
        "pending"
    );
}

#[tokio::test]
async fn root_runs_are_delegated_to_the_helper() {
    let h = harness();
    let script = "#!/bin/bash\necho hello\nsystemctl restart example\n";
    let id = h
        .file_ok(json!({
            "operation": "root.run",
            "reason": "restart",
            "script": script,
            "files": { "unit.conf": "W1VuaXRdCg==" },
        }))
        .await;
    {
        let filed = h.root.filed.lock().unwrap();
        assert_eq!(filed.len(), 1);
        assert_eq!(filed[0].0.host.as_deref(), Some("local"));
        assert_eq!(filed[0].1["script"], script.as_bytes());
        assert_eq!(filed[0].1["unit.conf"], b"[Unit]\n");
        assert!(filed[0].0.digest_ok());
    }
    let page = h.call("GET", &format!("/r/{id}"), REMOTE, &[], None).await;
    assert!(
        page.text
            .contains("<span class=\"ln\">3</span> systemctl restart example")
    );
    // Click is not this policy's method.
    assert_eq!(
        h.begin(&id, "alice", "click", "approve").await.status,
        StatusCode::FORBIDDEN
    );
    let (nonce, ch) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    // A bad proof is refused by the helper.
    let bad = h.finish(&id, &nonce, answer("00", "alice")).await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    let (nonce, ch2) = h.begin_ok(&id, "alice", "passkey", "approve").await;
    assert_ne!(ch, ch2);
    let r = h.finish(&id, &nonce, answer(&ch2, "alice")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["state"], "running");
    // The service neither verified nor spent the nonce: the helper did.
    assert_eq!(h.root.bundles.lock().unwrap()[0].claim.nonce, nonce);
    let ledger = std::fs::read_to_string(h.app.deps.cfg.paths.nonces()).unwrap_or_default();
    assert!(!ledger.contains(&nonce));
    h.root.finish(&id);
    let res = h.result(&id, 10).await;
    assert_eq!(res["state"], "done");
    assert_eq!(res["output"], "root output");
    assert_eq!(h.exec.calls.load(Ordering::SeqCst), 0);

    // Hosts the operation does not name, scripts on the wrong kind, oversized scripts.
    let r = h
        .file(json!({ "operation": "root.run", "script": "id", "host": "elsewhere" }))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.file(json!({ "operation": "root.run" })).await.status,
        StatusCode::BAD_REQUEST
    );
    let big = "#".repeat(crate::api::MAX_SCRIPT_BYTES + 1);
    let r = h
        .file(json!({ "operation": "root.run", "script": big }))
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    // Withdrawing a root run tells the helper.
    let w = h
        .file_ok(json!({ "operation": "root.run", "script": "id" }))
        .await;
    let r = h
        .call("DELETE", &format!("/api/v1/requests/{w}"), LOCAL, &[], None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(h.root.withdrawn.lock().unwrap().as_slice(), [w]);
}

#[tokio::test]
async fn the_service_follows_the_root_helper_whatever_it_missed() {
    let h = harness();
    let script = json!({ "operation": "root.run", "script": "id" });
    let set = |id: &str, s: State| {
        h.root.states.lock().unwrap().insert(id.into(), s);
    };
    // The helper approved and ran it, and the service never recorded that (it restarted between
    // the helper's answer and its own record).
    let id = h.file_ok(script.clone()).await;
    set(&id, State::Running);
    h.root.finish(&id);
    let res = h.result(&id, 0).await;
    assert_eq!(res["state"], "done");
    assert_eq!(res["output"], "root output");
    assert_eq!(h.result(&id, 0).await["output"], Value::Null);
    // The service's copy ran out of time as the helper approved it: the helper's word counts.
    let late = h.file_ok(script.clone()).await;
    let expires = h.app.deps.store.get(&late).unwrap().expires;
    h.advance(expires + 1 - h.app.now());
    let s = h
        .call("GET", &format!("/api/v1/requests/{late}"), LOCAL, &[], None)
        .await;
    assert_eq!(s.json()["state"], "pending");
    set(&late, State::Running);
    assert_eq!(h.result(&late, 0).await["state"], "running");
    h.root.finish(&late);
    assert_eq!(h.result(&late, 0).await["state"], "done");
    // What the helper lets expire, expires here too.
    let stale = h.file_ok(script.clone()).await;
    set(&stale, State::Expired);
    assert_eq!(h.result(&stale, 0).await["state"], "expired");
    // A request the helper holds no copy of, long after filing, failed.
    let lost = h.file_ok(script).await;
    h.root.states.lock().unwrap().remove(&lost);
    assert_eq!(h.result(&lost, 0).await["state"], "pending");
    h.advance(3600);
    let res = h.result(&lost, 0).await;
    assert_eq!(res["state"], "failed");
    assert_eq!(
        res["outcome"]["summary"],
        "the root helper has no copy of this request"
    );
}

#[tokio::test]
async fn root_runs_off() {
    let h = harness_with(|c| c.root_runs.enabled = false, &["alice"]);
    let r = h
        .file(json!({ "operation": "root.run", "script": "id" }))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let ops = h.call("GET", "/api/v1/operations", LOCAL, &[], None).await;
    assert!(!ops.text.contains("root.run"));
}

#[tokio::test]
async fn hostile_request_fields_are_escaped() {
    let h = harness();
    let id = h
        .file_ok(json!({
            "operation": "secret.free",
            "args": { "item": "\"><img src=x onerror=alert(1)>" },
            "reason": "<script>alert('r')</script>\u{202e}gnp.exe",
        }))
        .await;
    for path in [format!("/r/{id}"), "/".to_string()] {
        let page = h.call("GET", &path, REMOTE, &[], None).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(!page.text.contains("<script>alert"), "{path}");
        assert!(!page.text.contains("<img src=x"), "{path}");
        let csp = page.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        assert!(page.text.contains(&format!("<script nonce=\"{nonce}\">")) || path == "/");
        assert!(csp.contains("frame-ancestors 'none'"));
    }
    let page = h.call("GET", &format!("/r/{id}"), REMOTE, &[], None).await;
    assert!(
        page.text.contains(
            "&lt;script&gt;alert(&#39;r&#39;)&lt;/script&gt;\u{27e6}U+202E\u{27e7}gnp.exe"
        )
    );
    assert!(
        page.text
            .contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;")
    );
}

#[tokio::test]
async fn security_headers() {
    let h = harness();
    for path in ["/healthz", "/", "/api/v1/operations", "/nothing-here"] {
        let r = h.call("GET", path, LOCAL, &[], None).await;
        assert_eq!(r.headers[header::CACHE_CONTROL], "no-store", "{path}");
        assert_eq!(r.headers[header::REFERRER_POLICY], "no-referrer", "{path}");
        assert_eq!(r.headers[header::X_FRAME_OPTIONS], "DENY", "{path}");
        assert!(
            r.headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        // Plain HTTP carries no HSTS.
        assert!(!r.headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
    }
}

#[tokio::test]
async fn body_limits_and_rate_limits() {
    let h = harness();
    let big = json!({ "operation": "secret.get", "args": { "item": "a" }, "reason": "x".repeat(100_000) });
    let r = h
        .call("POST", "/r/0123456789abcdef/begin", REMOTE, &[], Some(big))
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let mut limited = false;
    for _ in 0..40 {
        let r = h
            .call(
                "POST",
                "/r/0123456789abcdef/begin",
                OUTSIDE,
                &[],
                Some(json!({})),
            )
            .await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(r.json()["error"]["code"], "rate_limited");
            limited = true;
            break;
        }
    }
    assert!(limited);
}

fn write_setup_token(h: &H, token: &str) {
    std::fs::write(h.app.deps.cfg.paths.setup_token(), format!("{token}\n")).unwrap();
}

#[tokio::test]
async fn setup_token_check() {
    let h = harness_with(|_| {}, &[]);
    let closed = h.call("GET", "/setup?token=abc", LOCAL, &[], None).await;
    assert_eq!(closed.status, StatusCode::NOT_FOUND);
    write_setup_token(&h, "0123456789abcdef0123456789abcdef");
    let wrong = h
        .call(
            "GET",
            "/setup?token=0123456789abcdef0123456789abcdee",
            LOCAL,
            &[],
            None,
        )
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    let empty = h.call("GET", "/setup", LOCAL, &[], None).await;
    assert_eq!(empty.status, StatusCode::FORBIDDEN);
    // A CA certificate (any PEM will do for the fingerprint).
    let tls = h.app.deps.cfg.paths.tls_dir();
    std::fs::create_dir_all(&tls).unwrap();
    std::fs::write(
        tls.join("ca.crt"),
        "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let ok = h
        .call(
            "GET",
            "/setup?token=0123456789abcdef0123456789abcdef",
            LOCAL,
            &[],
            None,
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(ok.text.contains("vault-gate tighten tls"));
    assert!(ok.text.contains("2C:F2:4D:BA"));
    assert!(ok.text.contains("action=\"/setup/enroll\""));
    let ca = h.call("GET", "/ca.crt", LOCAL, &[], None).await;
    assert!(ca.text.starts_with("-----BEGIN CERTIFICATE-----"));
    // Wrong token on the link form.
    let form = |token: &str| {
        HttpRequest::builder()
            .method("POST")
            .uri("/setup/enroll")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "token={token}&approver=alice&method=passkey"
            )))
            .unwrap()
    };
    let mut req = form("nope");
    req.extensions_mut()
        .insert(ConnectInfo(LOCAL.parse::<SocketAddr>().unwrap()));
    let r = h.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let mut req = form("0123456789abcdef0123456789abcdef");
    req.extensions_mut()
        .insert(ConnectInfo(LOCAL.parse::<SocketAddr>().unwrap()));
    let r = h.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let to = r.headers()[header::LOCATION].to_str().unwrap().to_string();
    assert!(to.starts_with("/enroll/"));
    let token = to.trim_start_matches("/enroll/");
    let g = h.app.deps.enroll.start(token).unwrap();
    assert_eq!(
        (g.approver.as_str(), g.method),
        ("alice", MethodKind::Passkey)
    );
    assert!(g.bootstrap);
    // Once an approver has a credential, the page makes no more links.
    let strong = harness_with(|_| {}, &["alice"]);
    write_setup_token(&strong, "0123456789abcdef0123456789abcdef");
    let page = strong
        .call(
            "GET",
            "/setup?token=0123456789abcdef0123456789abcdef",
            LOCAL,
            &[],
            None,
        )
        .await;
    assert!(!page.text.contains("action=\"/setup/enroll\""));
}

/// A link as `vault-gate auth add` makes it.
fn cli_link(h: &H, approver: &str, method: MethodKind) -> String {
    Links::open(&crate::enroll_path(&h.app.deps.cfg))
        .create(approver, &format!("id-{approver}"), method, 600)
        .unwrap()
}

#[tokio::test]
async fn enrollment_links() {
    let h = harness();
    let token = cli_link(&h, "bob", MethodKind::Totp);
    let page = h
        .call("GET", &format!("/enroll/{token}"), REMOTE, &[], None)
        .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text.contains("Enroll totp for bob"));
    let begin = h
        .call(
            "POST",
            &format!("/enroll/{token}/begin"),
            REMOTE,
            &[],
            Some(json!({ "label": "phone" })),
        )
        .await;
    assert_eq!(begin.status, StatusCode::OK, "{}", begin.text);
    assert_eq!(begin.json()["data"]["secret"], "JBSWY3DPEHPK3PXP");
    let wrong = h
        .call(
            "POST",
            &format!("/enroll/{token}/finish"),
            REMOTE,
            &[],
            Some(json!({ "answer": { "code": "000000" } })),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    // A wrong answer ends the ceremony; start again.
    let again = h
        .call(
            "POST",
            &format!("/enroll/{token}/finish"),
            REMOTE,
            &[],
            Some(json!({ "answer": { "code": "123456" } })),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    h.call(
        "POST",
        &format!("/enroll/{token}/begin"),
        REMOTE,
        &[],
        Some(json!({})),
    )
    .await;
    let ok = h
        .call(
            "POST",
            &format!("/enroll/{token}/finish"),
            REMOTE,
            &[],
            Some(json!({ "answer": { "code": "123456" } })),
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text);
    assert_eq!(h.totp.enrolled().unwrap(), vec!["bob"]);
    assert!(h.audit_events().contains(&("enroll".into(), "bob".into())));
    // The link is spent.
    assert_eq!(
        h.call("GET", &format!("/enroll/{token}"), REMOTE, &[], None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // An expired link is refused.
    let t2 = cli_link(&h, "alice", MethodKind::Totp);
    let path = crate::enroll_path(&h.app.deps.cfg);
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for l in doc["links"].as_array_mut().unwrap() {
        l["expires"] = json!(gate_core::now() - 1);
    }
    std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    assert_eq!(
        h.call("GET", &format!("/enroll/{t2}"), REMOTE, &[], None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let r = h
        .call(
            "POST",
            &format!("/enroll/{t2}/begin"),
            REMOTE,
            &[],
            Some(json!({})),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(
        h.call("GET", "/enroll/not-a-token", REMOTE, &[], None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

// Listeners.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn raw_http<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    path: &str,
    extra: &str,
) -> String {
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_for_port(port: u16) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the server did not start on {port}");
}

#[tokio::test]
async fn plain_http_is_refused_off_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.server.listen = vec!["192.0.2.1:8443".into()];
    let (d, ..) = deps(cfg, &[]);
    let owner = crate::own_state_dir(&d.cfg.paths.state_dir).unwrap();
    let e = crate::serve(d, owner).await.unwrap_err();
    assert!(e.to_string().contains("loopback"), "{e}");
}

#[tokio::test]
async fn serves_tcp_and_the_unix_socket() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let port = free_port();
    cfg.server.listen = vec![format!("127.0.0.1:{port}")];
    cfg.clients.ssh = true;
    let (d, ..) = deps(cfg.clone(), &[]);
    let reg = crate::clients::Registry::open(&cfg.paths.clients()).unwrap();
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITQawYjXGpnbZAquc1W0FLMbNSKlavMuNoXGSA1ht6v";
    let builder = Transport::Ssh {
        public_key: key.into(),
    };
    let id = reg.add("builder", "agent", builder).unwrap().client.id;
    let owner = crate::own_state_dir(&d.cfg.paths.state_dir).unwrap();
    let server = tokio::spawn(crate::serve(d, owner));
    wait_for_port(port).await;
    let s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let r = raw_http(s, "/api/v1/operations", "").await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("\"client\":\"local\""));
    let sock = crate::socket_path(&cfg);
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&sock).unwrap().permissions())
            & 0o777;
    assert_eq!(mode, 0o660);
    let u = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let named = format!("X-Vault-Gate-Client: builder\r\nX-Vault-Gate-Client-Id: {id}\r\n");
    let r = raw_http(u, "/api/v1/operations", &named).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("\"client\":\"builder\""));
    let u = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let r = raw_http(u, "/api/v1/operations", "X-Vault-Gate-Client: nobody\r\n").await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    // The socket serves the client API only.
    let u = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let r = raw_http(u, "/setup", "").await;
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");
    server.abort();
}

#[tokio::test]
async fn tls_with_a_client_certificate() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&srv_key, &issuer)
        .unwrap();
    let cli_key = rcgen::KeyPair::generate().unwrap();
    let mut cli_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cli_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "laptop");
    let cli = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let roots = Arc::new(roots);
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots.clone(),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()
    .unwrap();
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![srv.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
        )
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let port = free_port();
    cfg.server.listen = vec![format!("127.0.0.1:{port}")];
    cfg.clients.mtls = true;
    let (mut d, ..) = deps(cfg.clone(), &[]);
    d.tls = Some(Arc::new(server_cfg));
    // The test's name extractor: the CN, found by its DER encoding in the certificate.
    d.client_cert_name = Arc::new(|der| {
        der.windows(6)
            .any(|w| w == b"laptop")
            .then(|| "laptop".to_string())
    });
    crate::clients::Registry::open(&cfg.paths.clients())
        .unwrap()
        .add(
            "laptop",
            "agent",
            Transport::Mtls {
                cert_sha256: crate::clients::cert_sha256(cli.der()),
            },
        )
        .unwrap();
    let owner = crate::own_state_dir(&d.cfg.paths.state_dir).unwrap();
    let server = tokio::spawn(crate::serve(d, owner));
    wait_for_port(port).await;

    let connect = |with_cert: bool| {
        let roots = roots.clone();
        let provider = provider.clone();
        let chain: Vec<CertificateDer<'static>> = vec![cli.der().clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cli_key.serialize_der()));
        async move {
            let b = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots);
            let c = if with_cert {
                b.with_client_auth_cert(chain, key).unwrap()
            } else {
                b.with_no_client_auth()
            };
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            tokio_rustls::TlsConnector::from(Arc::new(c))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap()
        }
    };
    let r = raw_http(connect(true).await, "/api/v1/operations", "").await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("\"client\":\"laptop\""), "{r}");
    assert!(
        r.to_lowercase()
            .contains("strict-transport-security: max-age=31536000")
    );
    // Without a certificate the caller is the localhost client.
    let r = raw_http(connect(false).await, "/api/v1/operations", "").await;
    assert!(r.contains("\"client\":\"local\""), "{r}");
    server.abort();
}

#[tokio::test]
async fn cross_site_shapes_are_refused() {
    let h = harness();
    // A form-shaped body (what a page on another site can send without a preflight).
    let mut req = HttpRequest::builder()
        .method("POST")
        .uri("/api/v1/requests")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(get_secret("github").to_string()))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(LOCAL.parse::<SocketAddr>().unwrap()));
    let r = h.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(h.app.deps.store.list().unwrap().is_empty());
    // A host name that is not this server's (DNS rebinding).
    let r = h
        .call(
            "GET",
            "/api/v1/operations",
            LOCAL,
            &[("host", "attacker.example.org")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::MISDIRECTED_REQUEST);
    let r = h
        .call(
            "GET",
            "/api/v1/operations",
            LOCAL,
            &[("host", "gate.example.com")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

// Review findings on the request and credential lifecycle.

impl H {
    /// Wait until a request has finished and its result is recorded, without collecting it.
    async fn wait_finished(&self, id: &str) {
        let mut rx = self.app.changed.subscribe();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let r = self.app.deps.store.get(id).unwrap();
            let told = self
                .notices
                .lock()
                .unwrap()
                .iter()
                .any(|n| n.request_id == id && (n.event == "done" || n.event == "failed"));
            if r.state.is_terminal() && told {
                return;
            }
            tokio::time::timeout_at(deadline, rx.changed())
                .await
                .expect("the request did not finish")
                .unwrap();
        }
    }

    /// What the state call says of a request's output.
    async fn delivery_of(&self, id: &str) -> Value {
        self.call("GET", &format!("/api/v1/requests/{id}"), LOCAL, &[], None)
            .await
            .json()["delivery"]
            .clone()
    }

    /// The same state directory served by a new process: what a restart leaves.
    fn restarted(&self) -> Router {
        let (mut d, ..) = deps(self.app.deps.cfg.clone(), &["alice", "bob"]);
        // The root helper is not the service: it keeps what it holds across the restart.
        d.root = Some(self.root.clone());
        let app = App::new(d).unwrap();
        wrap(full_routes(), app, ListenerInfo::default())
    }
}

#[tokio::test]
async fn probes_leave_the_result_for_its_collection() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    h.wait_finished(&id).await;
    let uri = format!("/api/v1/requests/{id}/result");
    // Safe methods only probe; a body that is not JSON (a cross-site form) collects nothing.
    for (method, uri) in [
        ("HEAD", uri.clone()),
        ("GET", uri.clone()),
        ("GET", format!("{uri}?wait=0")),
    ] {
        let r = h.call(method, &uri, LOCAL, &[], None).await;
        assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
        if method == "GET" {
            assert_eq!(r.json()["error"]["code"], "method_not_allowed");
        }
    }
    let mut req = HttpRequest::builder()
        .method("POST")
        .uri(&uri)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("{}"))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(LOCAL.parse::<SocketAddr>().unwrap()));
    let r = h.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = h.result(&id, 0).await;
    assert_eq!(r["output"], "s3cret-value", "{r}");
    assert!(h.result(&id, 0).await["output"].is_null());
}

#[tokio::test]
async fn delivery_says_where_the_output_is() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    assert_eq!(h.delivery_of(&id).await, "waiting");
    assert_eq!(h.result(&id, 0).await["delivery"], "waiting");
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    h.wait_finished(&id).await;
    // Finished means collectable: the record is written only once the output is held.
    assert_eq!(h.delivery_of(&id).await, "ready");
    let first = h.result(&id, 0).await;
    assert_eq!(
        (&first["output"], &first["delivery"]),
        (&json!("s3cret-value"), &json!("collected"))
    );
    let again = h.result(&id, 0).await;
    assert_eq!(
        (&again["output"], &again["delivery"]),
        (&Value::Null, &json!("collected"))
    );
    // An output nobody collects is dropped, and the record says so.
    let late = h.file_ok(get_secret("gitlab")).await;
    h.approve(&late, "alice", "click").await;
    h.wait_finished(&late).await;
    h.app.purge(h.app.now() + crate::app::OUTPUT_KEEP_SECS + 1);
    let r = h.result(&late, 0).await;
    assert_eq!(
        (&r["output"], &r["delivery"]),
        (&Value::Null, &json!("expired"))
    );
    // A request that never ran has no output to deliver.
    let rejected = h.file_ok(get_secret("gitea")).await;
    let (nonce, ch) = h.begin_ok(&rejected, "alice", "click", "reject").await;
    h.finish(&rejected, &nonce, answer(&ch, "alice")).await;
    assert_eq!(h.result(&rejected, 0).await["delivery"], "none");
}

#[tokio::test]
async fn a_restart_before_collection_reports_the_output_lost() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    h.wait_finished(&id).await;
    let router = h.restarted();
    let uri = format!("/api/v1/requests/{id}/result");
    let r = call_via(&router, "POST", &uri, LOCAL, &[], Some(json!({})), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["output"], Value::Null);
    assert_eq!(r.json()["delivery"], "lost", "{}", r.text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_collectors_get_the_output_once() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    h.approve(&id, "alice", "click").await;
    h.wait_finished(&id).await;
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let router = h.router.clone();
            let uri = format!("/api/v1/requests/{id}/result");
            tokio::spawn(async move {
                call_via(&router, "POST", &uri, LOCAL, &[], Some(json!({})), None)
                    .await
                    .json()
            })
        })
        .collect();
    let mut outputs = 0;
    for c in calls {
        let v = c.await.unwrap();
        assert_eq!(v["delivery"], "collected", "{v}");
        outputs += usize::from(v["output"] == "s3cret-value");
    }
    assert_eq!(outputs, 1);
}

/// Add a token client; returns its `Authorization` value.
fn token_client(h: &H, name: &str) -> String {
    let t = h
        .app
        .clients
        .add(name, "agent", Transport::Token)
        .unwrap()
        .token
        .unwrap();
    format!("Bearer {t}")
}

#[tokio::test]
async fn a_name_added_again_inherits_no_request() {
    let h = harness();
    let first = token_client(&h, "ci");
    let as_first = [("authorization", first.as_str())];
    let r = h
        .call(
            "POST",
            "/api/v1/requests",
            REMOTE,
            &as_first,
            Some(get_secret("github")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json()["id"].as_str().unwrap().to_string();
    let pending = h
        .call(
            "POST",
            "/api/v1/requests",
            REMOTE,
            &as_first,
            Some(get_secret("gitlab")),
        )
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    h.wait_finished(&id).await;
    h.app.clients.remove("ci").unwrap();
    let second = token_client(&h, "ci");
    let as_second = [("authorization", second.as_str())];
    // Neither the finished request's output nor the pending one is the new client's.
    for (method, uri, body) in [
        ("GET", format!("/api/v1/requests/{id}"), None),
        (
            "POST",
            format!("/api/v1/requests/{id}/result"),
            Some(json!({})),
        ),
        ("DELETE", format!("/api/v1/requests/{pending}"), None),
    ] {
        let r = h.call(method, &uri, REMOTE, &as_second, body).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "{method} {uri}: {}",
            r.text
        );
    }
    let stored = h.app.deps.store.get(&id).unwrap();
    assert_eq!(stored.client, "ci");
    assert!(
        matches!(stored.delivery, Some(Delivery::Ready { .. })),
        "{stored:?}"
    );
}

#[tokio::test]
async fn reuse_belongs_to_the_registration() {
    let h = harness();
    let first = token_client(&h, "ci");
    let body = json!({ "operation": "secret.reuse", "args": { "item": "github" } });
    let r = h
        .call(
            "POST",
            "/api/v1/requests",
            REMOTE,
            &[("authorization", &first)],
            Some(body.clone()),
        )
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    h.wait_finished(&id).await;
    h.app.clients.remove("ci").unwrap();
    let second = token_client(&h, "ci");
    let r = h
        .call(
            "POST",
            "/api/v1/requests",
            REMOTE,
            &[("authorization", &second)],
            Some(body),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.json()["state"], "pending", "{}", r.text);
}

#[tokio::test]
async fn only_the_certificate_issued_to_a_client_authenticates_it() {
    let h = harness_with(|c| c.clients.mtls = true, &["alice", "bob"]);
    let add = |cert: &[u8]| {
        h.app
            .clients
            .add(
                "laptop",
                "agent",
                Transport::Mtls {
                    cert_sha256: crate::clients::cert_sha256(cert),
                },
            )
            .unwrap()
    };
    let ops = |cert: &'static [u8]| {
        let router = h.router.clone();
        async move {
            call_via(
                &router,
                "GET",
                "/api/v1/operations",
                REMOTE,
                &[],
                None,
                Some(cert),
            )
            .await
            .status
        }
    };
    add(b"laptop|1");
    assert_eq!(ops(b"laptop|1").await, StatusCode::OK);
    // Another certificate with the same name, from the same CA, is not this client's.
    assert_eq!(ops(b"laptop|2").await, StatusCode::UNAUTHORIZED);
    h.app.clients.remove("laptop").unwrap();
    assert_eq!(ops(b"laptop|1").await, StatusCode::UNAUTHORIZED);
    add(b"laptop|2");
    // The removed client's certificate is still valid for the CA; it reaches nothing.
    assert_eq!(ops(b"laptop|1").await, StatusCode::UNAUTHORIZED);
    assert_eq!(ops(b"laptop|2").await, StatusCode::OK);
}

#[tokio::test]
async fn a_removed_clients_key_line_reaches_no_successor() {
    let h = harness_with(|c| c.clients.ssh = true, &["alice", "bob"]);
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITQawYjXGpnbZAquc1W0FLMbNSKlavMuNoXGSA1ht6v";
    let socket = wrap(
        full_routes(),
        h.app.clone(),
        ListenerInfo {
            tls: false,
            unix: true,
        },
    );
    let add = || {
        h.app
            .clients
            .add(
                "builder",
                "agent",
                Transport::Ssh {
                    public_key: key.into(),
                },
            )
            .unwrap()
            .client
            .id
    };
    let ops = |id: Option<String>| {
        let socket = socket.clone();
        async move {
            let mut headers = vec![("x-vault-gate-client", "builder".to_string())];
            if let Some(id) = id {
                headers.push(("x-vault-gate-client-id", id));
            }
            let headers: Vec<(&str, &str)> =
                headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            call_via(
                &socket,
                "GET",
                "/api/v1/operations",
                LOCAL,
                &headers,
                None,
                None,
            )
            .await
            .status
        }
    };
    let old = add();
    assert_eq!(ops(Some(old.clone())).await, StatusCode::OK);
    h.app.clients.remove("builder").unwrap();
    let new = add();
    // The old line, still in authorized_keys, names the old registration (or none at all).
    assert_eq!(ops(Some(old)).await, StatusCode::UNAUTHORIZED);
    assert_eq!(ops(None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(ops(Some(new)).await, StatusCode::OK);
}

/// Start a totp enrollment on `token`; the ceremony waits for its finish.
async fn begin_enroll(h: &H, token: &str) -> Resp {
    h.call(
        "POST",
        &format!("/enroll/{token}/begin"),
        REMOTE,
        &[],
        Some(json!({})),
    )
    .await
}

async fn finish_enroll(router: Router, token: String) -> Resp {
    call_via(
        &router,
        "POST",
        &format!("/enroll/{token}/finish"),
        REMOTE,
        &[],
        Some(json!({ "answer": { "code": "123456" } })),
        None,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_finishes_of_one_link_install_one_credential() {
    let h = harness();
    let token = cli_link(&h, "bob", MethodKind::Totp);
    assert_eq!(begin_enroll(&h, &token).await.status, StatusCode::OK);
    h.totp.hold();
    let first = tokio::spawn(finish_enroll(h.router.clone(), token.clone()));
    let totp = h.totp.clone();
    assert!(
        tokio::task::spawn_blocking(move || totp.entered(1, 5000))
            .await
            .unwrap()
    );
    // A second tab starts and finishes the same link while the first is installing.
    let router = h.router.clone();
    let t = token.clone();
    let second = tokio::spawn(async move {
        let r = call_via(
            &router,
            "POST",
            &format!("/enroll/{t}/begin"),
            REMOTE,
            &[],
            Some(json!({})),
            None,
        )
        .await;
        if r.status != StatusCode::OK {
            return r;
        }
        finish_enroll(router, t).await
    });
    let totp = h.totp.clone();
    tokio::task::spawn_blocking(move || totp.entered(2, 500))
        .await
        .unwrap();
    h.totp.release();
    let (a, b) = (first.await.unwrap(), second.await.unwrap());
    let installed = h.totp.enrolled().unwrap().len();
    assert_eq!(
        installed, 1,
        "first {} {}, second {} {}",
        a.status, a.text, b.status, b.text
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_revoked_mid_enrollment_installs_nothing() {
    let h = harness();
    let token = cli_link(&h, "bob", MethodKind::Totp);
    assert_eq!(begin_enroll(&h, &token).await.status, StatusCode::OK);
    h.totp.hold();
    let first = tokio::spawn(finish_enroll(h.router.clone(), token.clone()));
    let totp = h.totp.clone();
    assert!(
        tokio::task::spawn_blocking(move || totp.entered(1, 5000))
            .await
            .unwrap()
    );
    // The operator revokes the link while the credential is being installed.
    let path = crate::enroll_path(&h.app.deps.cfg);
    let (tx, rx) = std::sync::mpsc::channel();
    let revoker = std::thread::spawn(move || {
        let n = Links::open(&path).revoke("bob").unwrap();
        // The test may have stopped waiting for this.
        let _ = tx.send(());
        n
    });
    let _ =
        tokio::task::spawn_blocking(move || rx.recv_timeout(std::time::Duration::from_millis(500)))
            .await;
    h.totp.release();
    let r = first.await.unwrap();
    let revoked = revoker.join().unwrap();
    let installed = h.totp.enrolled().unwrap().len();
    if r.status == StatusCode::OK {
        // The link was spent before the revocation took effect.
        assert_eq!((installed, revoked), (1, 0));
    } else {
        assert_eq!(installed, 0, "{} {}", r.status, r.text);
    }
}

/// A first-approver TOTP link made on the setup page; returns its token.
async fn setup_link(h: &H, who: &str) -> String {
    write_setup_token(h, "0123456789abcdef0123456789abcdef");
    let mut req = HttpRequest::builder()
        .method("POST")
        .uri("/setup/enroll")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token=0123456789abcdef0123456789abcdef&approver={who}&method=totp"
        )))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(LOCAL.parse::<SocketAddr>().unwrap()));
    let r = h.router.clone().oneshot(req).await.unwrap();
    let loc = r.headers()[header::LOCATION].to_str().unwrap().to_string();
    loc.trim_start_matches("/enroll/").to_string()
}

/// The operator enrolls the first credential with the CLI while a first-approver link from the
/// setup page is installing its own: the link sees the store as it is when it installs, so it
/// is refused, not added beside the operator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cli_enrollment_during_a_first_approver_install_closes_the_link() {
    let h = harness_with(|_| {}, &[]);
    let token = setup_link(&h, "bob").await;
    assert_eq!(begin_enroll(&h, &token).await.status, StatusCode::OK);
    h.totp.hold();
    let browser = tokio::spawn(finish_enroll(h.router.clone(), token));
    let totp = h.totp.clone();
    assert!(
        tokio::task::spawn_blocking(move || totp.entered(1, 5000))
            .await
            .unwrap()
    );
    // `vault-gate auth add totp alice` commits in the approver store meanwhile.
    h.totp.enrolled.lock().unwrap().push("alice".into());
    h.totp.release();
    let r = browser.await.unwrap();
    assert_ne!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(h.totp.enrolled().unwrap(), vec!["alice"]);
}

#[tokio::test]
async fn first_approver_links_close_with_the_first_credential() {
    let h = harness_with(|_| {}, &[]);
    let mut tokens = Vec::new();
    for who in ["alice", "bob"] {
        tokens.push(setup_link(&h, who).await);
    }
    assert_eq!(begin_enroll(&h, &tokens[0]).await.status, StatusCode::OK);
    let r = finish_enroll(h.router.clone(), tokens[0].clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // The second link was made while no approver had a credential; that time is over.
    let b = begin_enroll(&h, &tokens[1]).await;
    let r = if b.status == StatusCode::OK {
        finish_enroll(h.router.clone(), tokens[1].clone()).await
    } else {
        b
    };
    assert_ne!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(h.totp.enrolled().unwrap(), vec!["alice"]);
}

/// File `body` as the token client `auth`; returns the request id.
async fn file_as(h: &H, auth: &str, body: Value) -> String {
    let r = h
        .call(
            "POST",
            "/api/v1/requests",
            REMOTE,
            &[("authorization", auth)],
            Some(body),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.json()["id"].as_str().unwrap().to_string()
}

/// A client removed while its poll waits collects nothing: the poll sees the removal, and so
/// does the claim of the result itself, under the store's lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_removed_while_its_poll_waits_collects_nothing() {
    let h = harness();
    let auth = token_client(&h, "ci");
    let id = file_as(&h, &auth, get_secret("github")).await;
    let before = h.app.changed.receiver_count();
    let router = h.router.clone();
    let uri = format!("/api/v1/requests/{id}/result");
    let a = auth.clone();
    let poll = tokio::spawn(async move {
        call_via(
            &router,
            "POST",
            &uri,
            REMOTE,
            &[("authorization", a.as_str())],
            Some(json!({ "wait": 30 })),
            None,
        )
        .await
    });
    // The poll is waiting once it has subscribed to changes.
    let waiting = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while h.app.changed.receiver_count() <= before {
        assert!(
            tokio::time::Instant::now() < waiting,
            "the poll never waited"
        );
        tokio::task::yield_now().await;
    }
    h.app.clients.remove("ci").unwrap();
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    let r = poll.await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    assert!(!r.text.contains("s3cret-value"));
    // The output still waits in the record; nobody collected it.
    h.wait_finished(&id).await;
    let stored = h.app.deps.store.get(&id).unwrap();
    assert!(
        matches!(stored.delivery, Some(Delivery::Ready { .. })),
        "{stored:?}"
    );
}

/// The claim of a result reads the client's registration in the same step that marks the
/// output collected: a client removed just before collects nothing, and the output stays.
#[tokio::test]
async fn the_claim_of_a_result_reads_the_registration_in_force() {
    let h = harness();
    let auth = token_client(&h, "ci");
    let id = file_as(&h, &auth, get_secret("github")).await;
    let client = h.app.clients.get("ci").unwrap().unwrap();
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    h.wait_finished(&id).await;
    h.app.clients.remove("ci").unwrap();
    assert!(matches!(
        h.app.collect(&id, &client).await,
        Err(Error::NotFound(_))
    ));
    let stored = h.app.deps.store.get(&id).unwrap();
    assert!(
        matches!(stored.delivery, Some(Delivery::Ready { .. })),
        "{stored:?}"
    );
    assert_eq!(h.app.delivery(&stored), "ready");
}

/// An output whose delivery time has passed is not handed over, even before the purge runs.
#[tokio::test]
async fn an_output_past_its_time_is_not_collected() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    h.approve(&id, "alice", "click").await;
    h.wait_finished(&id).await;
    assert_eq!(h.delivery_of(&id).await, "ready");
    h.advance(crate::app::OUTPUT_KEEP_SECS);
    assert_eq!(h.delivery_of(&id).await, "expired");
    let r = h.result(&id, 0).await;
    assert_eq!(
        (&r["output"], &r["delivery"]),
        (&Value::Null, &json!("expired"))
    );
    let stored = h.app.deps.store.get(&id).unwrap();
    assert_eq!(stored.delivery, Some(Delivery::Expired));
}

/// A run whose end cannot be recorded leaves no output behind: the output is kept only once
/// the record that offers it is written.
#[tokio::test]
async fn a_failed_record_of_a_runs_end_keeps_no_output() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    *h.exec.seal.lock().unwrap() = Some(h.app.deps.store.clone());
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), h.exec.ran.notified())
        .await
        .expect("the run never ended");
    // The run's end is past: its record failed to write (the store refused it).
    let r = h.result(&id, 1).await;
    h.app.deps.store.fail_writes(false);
    assert_eq!(r["state"], "running", "{r}");
    assert!(!h.app.holds_output(&id));
    assert_eq!(h.app.deps.store.get(&id).unwrap().delivery, None);
}

/// A root run's output stays with the helper until the service's record says it was
/// delivered: following the helper, a cancelled poll or a restart leaves it there.
#[tokio::test]
async fn a_root_runs_output_waits_in_the_helper_until_it_is_delivered() {
    let h = harness();
    let id = h
        .file_ok(json!({ "operation": "root.run", "script": "id" }))
        .await;
    let r = h.approve(&id, "alice", "passkey").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    h.root.finish(&id);
    // Following the helper (status, any number of times) moves no output.
    for _ in 0..3 {
        crate::app::follow_root(&h.app, &id).await;
    }
    assert_eq!(h.state(&id), State::Done);
    assert_eq!(h.delivery_of(&id).await, "ready");
    assert!(h.root.outputs.lock().unwrap().contains_key(&id));
    assert!(h.root.acked.lock().unwrap().is_empty());
    // A poll cancelled before its claim takes nothing.
    let router = h.router.clone();
    let uri = format!("/api/v1/requests/{id}/result");
    let cancelled = tokio::spawn(async move {
        call_via(&router, "POST", &uri, LOCAL, &[], Some(json!({})), None).await
    });
    cancelled.abort();
    let _ = cancelled.await;
    // A restarted service collects it from the helper, once.
    let router = h.restarted();
    let uri = format!("/api/v1/requests/{id}/result");
    let r = call_via(&router, "POST", &uri, LOCAL, &[], Some(json!({})), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["output"], "root output", "{}", r.text);
    assert_eq!(r.json()["delivery"], "collected");
    assert_eq!(
        h.root.acked.lock().unwrap().as_slice(),
        std::slice::from_ref(&id)
    );
    assert!(!h.root.outputs.lock().unwrap().contains_key(&id));
    let again = h.result(&id, 0).await;
    assert_eq!(
        (&again["output"], &again["delivery"]),
        (&Value::Null, &json!("collected"))
    );
}

/// A reuse window is a grant over the plan and the approvals that made the quorum: it is timed
/// from the approval that completed the quorum, and it lapses once any of those approvers
/// holds other credentials than at the approval (a revoked and re-enrolled passkey).
#[tokio::test]
async fn a_reuse_grant_is_the_quorum_that_made_it() {
    let h = harness();
    h.edit_catalogue(|c| {
        let p = c.policy.get_mut("reuse").unwrap();
        p.methods = vec![MethodKind::Totp];
        p.approvals = 2;
    });
    h.totp
        .enrolled
        .lock()
        .unwrap()
        .extend(["alice".to_string(), "bob".to_string()]);
    let body = json!({ "operation": "secret.reuse", "args": { "item": "github" } });
    let first = h.file_ok(body.clone()).await;
    assert_eq!(
        h.approve(&first, "alice", "totp").await.status,
        StatusCode::OK
    );
    h.advance(600);
    assert_eq!(
        h.approve(&first, "bob", "totp").await.status,
        StatusCode::OK
    );
    assert_eq!(h.result(&first, 10).await["state"], "done");
    let stored = h.app.deps.store.get(&first).unwrap();
    let grant = stored.grant.clone().unwrap();
    let by: Vec<&str> = grant.evidence.iter().map(|a| a.approver.as_str()).collect();
    assert_eq!(by, ["alice", "bob"]);
    assert_eq!(grant.at, stored.approvals[1].at);
    assert_eq!(grant.until, grant.at + 15 * 60);
    // The window starts when Bob completes the quorum.
    assert_eq!(grant.at, START + 600);
    h.advance(15 * 60 - 1);
    assert_eq!(h.app.now() + 1, grant.until);
    assert_eq!(h.file(body.clone()).await.json()["state"], "approved");
    // Alice revoked her TOTP and enrolled a new one: her approval no longer stands.
    h.totp.reenroll();
    assert_eq!(h.file(body.clone()).await.json()["state"], "pending");
}

/// Re-enrolling under the same name does not inherit a reuse window: the approval was given
/// with the credentials of that moment.
#[tokio::test]
async fn a_reenrolled_approver_inherits_no_reuse_window() {
    let h = harness();
    h.edit_catalogue(|c| c.policy.get_mut("reuse").unwrap().methods = vec![MethodKind::Totp]);
    h.totp.enrolled.lock().unwrap().push("alice".into());
    let body = json!({ "operation": "secret.reuse", "args": { "item": "github" } });
    let first = h.file_ok(body.clone()).await;
    assert_eq!(
        h.approve(&first, "alice", "totp").await.status,
        StatusCode::OK
    );
    assert_eq!(h.result(&first, 10).await["state"], "done");
    assert_ne!(h.file(body.clone()).await.json()["state"], "pending");
    h.totp.revoke("alice", None).unwrap();
    h.totp.enrolled.lock().unwrap().push("alice".into());
    h.totp.reenroll();
    assert_eq!(h.file(body).await.json()["state"], "pending");
}

/// The root helper's worker asks the service whether the DNS pin holds; only the unix socket
/// answers.
#[tokio::test]
async fn the_dns_pin_state_is_served_on_the_socket_only() {
    let holds = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let h = harness_pinned(holds.clone());
    let unix = wrap(
        crate::listen::socket_routes(),
        h.app.clone(),
        ListenerInfo {
            unix: true,
            ..ListenerInfo::default()
        },
    );
    let ask = |router: Router| async move {
        let mut req = HttpRequest::builder()
            .method("GET")
            .uri("/internal/dns-pin")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(LOCAL.parse::<SocketAddr>().unwrap()));
        router.oneshot(req).await.unwrap().status()
    };
    assert_eq!(ask(unix.clone()).await, StatusCode::OK);
    holds.store(false, Ordering::SeqCst);
    assert_eq!(ask(unix).await, StatusCode::CONFLICT);
    assert_eq!(ask(h.router.clone()).await, StatusCode::NOT_FOUND);
}

/// A run's end whose record is in place but whose directory sync failed is published: every
/// reader sees the record say ready, so the output is held with it and collected once.
#[tokio::test]
async fn an_unsynced_record_of_a_runs_end_is_published_with_its_output() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    *h.exec.unsync.lock().unwrap() = Some(h.app.deps.store.clone());
    assert_eq!(
        h.approve(&id, "alice", "click").await.status,
        StatusCode::OK
    );
    h.wait_finished(&id).await;
    assert_eq!(h.delivery_of(&id).await, "ready");
    assert!(h.app.holds_output(&id));
    let r = h.result(&id, 0).await;
    assert_eq!(
        (&r["output"], &r["delivery"]),
        (&json!("s3cret-value"), &json!("collected")),
        "{r}"
    );
    let again = h.result(&id, 0).await;
    assert_eq!(
        (&again["output"], &again["delivery"]),
        (&Value::Null, &json!("collected"))
    );
    h.app.deps.store.fault_writes(Fault::None);
}

/// A run that printed nothing delivers an empty output, once: an empty string, never null.
#[tokio::test]
async fn an_empty_output_is_delivered_as_one() {
    let h = harness();
    *h.exec.prints.lock().unwrap() = Some(String::new());
    let id = h.file_ok(get_secret("github")).await;
    h.approve(&id, "alice", "click").await;
    h.wait_finished(&id).await;
    let r = h.result(&id, 0).await;
    assert_eq!(
        (&r["output"], &r["delivery"]),
        (&json!(""), &json!("collected")),
        "{r}"
    );
    let again = h.result(&id, 0).await;
    assert_eq!(
        (&again["output"], &again["delivery"]),
        (&Value::Null, &json!("collected"))
    );
}

/// A run the store says is running when the service starts was cut off with the process that
/// ran it: it fails at the start, saying so, rather than wait for ever.
#[tokio::test]
async fn a_run_cut_off_by_a_stop_fails_when_the_service_starts() {
    let h = harness();
    let id = h.file_ok(get_secret("github")).await;
    h.app
        .deps
        .store
        .update(&id, |r| {
            r.transition(State::Approved)?;
            r.transition(State::Running)
        })
        .unwrap();
    let router = h.restarted();
    let uri = format!("/api/v1/requests/{id}/result");
    let r = call_via(&router, "POST", &uri, LOCAL, &[], Some(json!({})), None).await;
    let v = r.json();
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(v["output"], Value::Null);
    assert!(
        v["outcome"]["summary"]
            .as_str()
            .unwrap()
            .contains("stopped before the run ended"),
        "{v}"
    );
}

/// An output the root helper keeps is settled without any client or new root run: the upkeep
/// asks about it, so the helper's call settles its deadline, and the service's record follows
/// (also when the helper no longer holds the request at all).
#[tokio::test]
async fn the_upkeep_follows_a_root_output_until_the_helper_drops_it() {
    let h = harness();
    let script = json!({ "operation": "root.run", "script": "id" });
    let mut ids = Vec::new();
    for _ in 0..2 {
        let id = h.file_ok(script.clone()).await;
        h.root
            .states
            .lock()
            .unwrap()
            .insert(id.clone(), State::Running);
        h.root.finish(&id);
        crate::app::follow_root(&h.app, &id).await;
        assert_eq!(h.delivery_of(&id).await, "ready");
        ids.push(id);
    }
    // The helper drops one at its time, and forgets the other.
    h.root.outputs.lock().unwrap().clear();
    h.root.expired.lock().unwrap().push(ids[0].clone());
    h.root.states.lock().unwrap().remove(&ids[1]);
    h.advance(3600);
    crate::app::upkeep(&h.app, true).await;
    for id in &ids {
        assert_eq!(
            h.app.deps.store.get(id).unwrap().delivery,
            Some(Delivery::Expired),
            "{id}"
        );
    }
}

/// A link the approver store would refuse at the finish is refused from its page on, with the
/// store's reason: one for an approver since removed, and a first-approver link once a
/// credential was enrolled. The setup page stops offering first-approver links at that first
/// credential, and does not offer them again once it is removed.
#[tokio::test]
async fn a_link_the_store_would_refuse_says_so_from_its_page_on() {
    async fn page(h: &H, token: &str) -> Resp {
        h.call("GET", &format!("/enroll/{token}"), REMOTE, &[], None)
            .await
    }
    async fn setup(h: &H) -> Resp {
        h.call(
            "GET",
            "/setup?token=0123456789abcdef0123456789abcdef",
            LOCAL,
            &[],
            None,
        )
        .await
    }
    let h = harness_with(|_| {}, &[]);
    // A link for bob, who is then removed.
    let removed = cli_link(&h, "bob", MethodKind::Totp);
    assert_eq!(page(&h, &removed).await.status, StatusCode::OK);
    h.totp.forget("bob");
    let p = page(&h, &removed).await;
    assert_eq!(p.status, StatusCode::FORBIDDEN, "{}", p.text);
    assert!(
        p.text.contains("This link is no longer valid"),
        "{}",
        p.text
    );
    assert!(p.text.contains("has since been removed"), "{}", p.text);
    let b = begin_enroll(&h, &removed).await;
    assert_eq!(b.status, StatusCode::FORBIDDEN, "{}", b.text);
    assert!(b.text.contains("has since been removed"), "{}", b.text);
    // Two first-approver links; the first enrolls alice, and her credential is then removed.
    let first = setup_link(&h, "alice").await;
    let second = setup_link(&h, "alice").await;
    assert!(setup(&h).await.text.contains("action=\"/setup/enroll\""));
    assert_eq!(begin_enroll(&h, &first).await.status, StatusCode::OK);
    let r = finish_enroll(h.router.clone(), first).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    h.totp.revoke("alice", None).unwrap();
    assert!(h.totp.enrolled().unwrap().is_empty());
    let s = setup(&h).await;
    assert_eq!(s.status, StatusCode::OK);
    assert!(!s.text.contains("action=\"/setup/enroll\""), "{}", s.text);
    assert!(
        s.text.contains("A credential was already enrolled"),
        "{}",
        s.text
    );
    let p = page(&h, &second).await;
    assert_eq!(p.status, StatusCode::FORBIDDEN, "{}", p.text);
    assert!(
        p.text.contains("This link is no longer valid"),
        "{}",
        p.text
    );
    assert_eq!(
        begin_enroll(&h, &second).await.status,
        StatusCode::FORBIDDEN
    );
}

/// A run that did not start has no output, and its result says why: its outcome's summary
/// reaches the client, which prints it when there is no output.
#[tokio::test]
async fn a_run_that_did_not_start_says_why() {
    let h = harness();
    *h.exec.unstartable.lock().unwrap() = Some("cannot start /usr/bin/missing: not found".into());
    let id = h.file_ok(get_secret("github")).await;
    h.approve(&id, "alice", "click").await;
    h.wait_finished(&id).await;
    let v = h.result(&id, 0).await;
    assert_eq!(
        (&v["state"], &v["output"], &v["delivery"]),
        (&json!("failed"), &Value::Null, &json!("none")),
        "{v}"
    );
    assert!(
        v["outcome"]["summary"]
            .as_str()
            .unwrap()
            .contains("cannot start /usr/bin/missing: not found"),
        "{v}"
    );
    assert!(!h.app.holds_output(&id));
}

/// A run's verdict is the one whoever ran it gave, never one worked out again from its exit
/// status: a run killed at its timeout as it exited 0 failed, in the executor and in the root
/// helper alike.
#[tokio::test]
async fn the_verdict_of_whoever_ran_it_stands() {
    let h = harness();
    *h.exec.ends.lock().unwrap() = Some((
        State::Failed,
        Outcome {
            exit: Some(0),
            summary: "killed at the 300 s timeout".into(),
            finished: h.app.now(),
        },
    ));
    let id = h.file_ok(get_secret("github")).await;
    h.approve(&id, "alice", "click").await;
    h.wait_finished(&id).await;
    let v = h.result(&id, 0).await;
    assert_eq!(
        (&v["state"], &v["outcome"]["exit"]),
        (&json!("failed"), &json!(0)),
        "{v}"
    );
    let root = h
        .file_ok(json!({ "operation": "root.run", "script": "id" }))
        .await;
    h.root.end(&root, State::Failed);
    let v = h.result(&root, 0).await;
    assert_eq!(
        (&v["state"], &v["outcome"]["exit"]),
        (&json!("failed"), &json!(0)),
        "{v}"
    );
    assert_eq!(v["outcome"]["summary"], "killed at the 60 s timeout");
    assert_eq!(v["output"], "root output");
}

/// A second service started on a state directory another one serves stops before it changes
/// anything there: the first one's running run stays running, and its socket stays its own.
#[tokio::test]
async fn a_second_service_on_the_same_state_changes_nothing() {
    let h = harness();
    let state_dir = h.app.deps.cfg.paths.state_dir.clone();
    let live = crate::own_state_dir(&state_dir).unwrap();
    let e = crate::own_state_dir(&state_dir)
        .err()
        .expect("a second owner was let in");
    assert!(matches!(e, Error::Conflict(_)), "{e}");
    assert!(e.to_string().contains("another vault-gate service"), "{e}");
    // Serving needs the owner of the directory it serves.
    let other = tempfile::tempdir().unwrap();
    let (d, ..) = deps(h.app.deps.cfg.clone(), &["alice"]);
    let elsewhere = crate::own_state_dir(other.path()).unwrap();
    let e = crate::serve(d, elsewhere).await.unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e}");
    // Once the first one is gone, the directory can be taken again.
    drop(live);
    drop(crate::own_state_dir(&state_dir).unwrap());
}
