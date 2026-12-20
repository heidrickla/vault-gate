use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use gate_core::catalogue::Operation;
use gate_core::challenge::Claim;
use gate_core::fsio::Commit;
use gate_core::plugin::{Admit, Ceremony};
use gate_core::policy::MethodKind;

use super::*;

/// Accepts the fixed proof `{"ok": true}` from an enrolled approver. `{"ok": true, "as": x}`
/// claims to be x's proof, to test an approver mismatch.
struct TestMethod {
    enrolled: Vec<String>,
}

impl Method for TestMethod {
    fn kind(&self) -> MethodKind {
        MethodKind::Passkey
    }
    fn enrolled(&self) -> Result<Vec<String>> {
        Ok(self.enrolled.clone())
    }
    fn holders(&self) -> Result<BTreeMap<String, String>> {
        Ok(self
            .enrolled
            .iter()
            .map(|a| (a.clone(), format!("{a}-passkey-1")))
            .collect())
    }
    fn begin(&self, _: &str, _: &Claim) -> Result<(Ceremony, Value)> {
        Ok((
            Ceremony {
                method: MethodKind::Passkey,
                data: Value::Null,
            },
            Value::Null,
        ))
    }
    fn verify(&self, approver: &str, _: &Claim, _: &Value, proof: &Value) -> Result<String> {
        if !self.enrolled.iter().any(|a| a == approver) {
            return Err(Error::Refused(format!("{approver} has no passkey")));
        }
        if proof.get("ok") != Some(&Value::Bool(true)) {
            return Err(Error::Refused("the proof does not verify".into()));
        }
        Ok(proof
            .get("as")
            .and_then(Value::as_str)
            .unwrap_or(approver)
            .to_string())
    }
    fn enroll_begin(&self, _: &str, _: &str) -> Result<(Value, Value)> {
        Ok((Value::Null, Value::Null))
    }
    fn enroll_finish(&self, _: &str, _: &str, _: &Value, _: &Value, _: Admit) -> Commit {
        Ok(())
    }
    fn revoke(&self, _: &str, _: Option<&str>) -> Result<usize> {
        Ok(0)
    }
}

const CATALOGUE: &str = r#"
[policy.default]
methods = ["click"]

[policy.root]
methods = ["passkey"]
approvals = 1

[policy.two]
methods = ["passkey"]
approvals = 2

[policy.clickonly]
methods = ["click"]

[[operation]]
name = "root.run"
kind = "root-run"
policy = "root"
tiers = ["admin"]
hosts = ["local", "web"]
[operation.args.timeout]
pattern = "[0-9]+[smh]?"

[[operation]]
name = "root.two"
kind = "root-run"
policy = "two"
tiers = ["admin"]
hosts = ["local"]

[[operation]]
name = "root.off"
kind = "root-run"
policy = "root"
tiers = ["admin"]
hosts = ["local"]
enabled = false

[[operation]]
name = "root.click"
kind = "root-run"
policy = "clickonly"
tiers = ["admin"]
hosts = ["local"]
"#;

struct Env {
    dir: tempfile::TempDir,
    cfg: Config,
    cat: Catalogue,
    methods: Vec<Arc<dyn Method>>,
    /// Steps the helper detached: (step, id, at).
    detached: Mutex<Vec<(String, String, Option<u64>)>>,
    /// Whether the DNS pin holds.
    pin: AtomicBool,
    /// Seconds added to the real time: the helper's clock.
    ahead: Arc<AtomicU64>,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = dir.path().join("state");
        cfg.root_runs.state_dir = dir.path().join("root-state");
        cfg.root_runs.enabled = true;
        cfg.root_runs
            .hosts
            .insert("web".into(), "admin@web.example.com".into());
        let methods: Vec<Arc<dyn Method>> = vec![Arc::new(TestMethod {
            enrolled: vec!["alice".into(), "bob".into()],
        })];
        Self {
            dir,
            cfg,
            cat: Catalogue::parse(CATALOGUE).unwrap(),
            methods,
            detached: Mutex::new(Vec::new()),
            pin: AtomicBool::new(true),
            ahead: Arc::new(AtomicU64::new(0)),
        }
    }

    fn helper(&self) -> Helper<'_> {
        let ahead = self.ahead.clone();
        Helper::new(
            &self.cfg,
            &self.cat,
            &self.methods,
            self.root(),
            Box::new(|| {
                if self.pin.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err(Error::Refused("gate.example.com A changed".into()))
                }
            }),
        )
        .with_detacher(Box::new(|step, id, at| {
            self.detached
                .lock()
                .unwrap()
                .push((step.to_string(), id.to_string(), at));
            Ok(())
        }))
        .with_clock(Arc::new(move || {
            gate_core::now() + ahead.load(Ordering::SeqCst)
        }))
    }

    /// Move the helper's clock on.
    fn advance(&self, secs: u64) {
        self.ahead.fetch_add(secs, Ordering::SeqCst);
    }

    /// The run's `result.json` as the helper kept it.
    fn kept(&self, id: &str) -> RunResult {
        let b = std::fs::read(self.helper().root_dir().join(id).join("result.json")).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn root(&self) -> RootDir {
        RootDir::provision(&self.cfg.root_runs.state_dir).unwrap()
    }

    /// A request as the service would file it, with its payloads.
    fn request(
        &self,
        op: &str,
        script: &str,
        args: &[(&str, &str)],
    ) -> (Request, BTreeMap<String, Vec<u8>>) {
        let payloads: BTreeMap<String, Vec<u8>> = [
            (SCRIPT.to_string(), script.as_bytes().to_vec()),
            ("data.txt".to_string(), b"payload file\n".to_vec()),
        ]
        .into();
        let mut r = Request {
            id: ids::request_id(),
            operation: op.into(),
            kind: Kind::RootRun,
            client: "ops".into(),
            registration: "0123456789abcdef".into(),
            tier: "admin".into(),
            args: args
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            reason: "maintenance".into(),
            host: Some("local".into()),
            plan: String::new(),
            policy: Policy::default(),
            payloads: payload_records(&payloads),
            created: gate_core::now(),
            expires: gate_core::now() + 86_400,
            state: State::Pending,
            approvals: vec![],
            rejected_by: None,
            outcome: None,
            digest: String::new(),
            delivery: None,
            grant: None,
        };
        self.seal(&mut r);
        (r, payloads)
    }

    /// Seal a request as the service does at filing, after its fields are set: the plan its
    /// operation resolves to now, then the digest.
    fn seal(&self, r: &mut Request) {
        if let Ok(plan) = Plan::resolve(&self.cfg, &self.cat, r) {
            r.plan = plan.hash();
            r.policy = plan.policy;
        }
        r.digest = r.compute_digest();
    }

    fn file_input(r: &Request, payloads: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        to_json(&FileInput {
            request: r.clone(),
            payloads: payloads
                .iter()
                .map(|(k, v)| (k.clone(), STANDARD.encode(v)))
                .collect(),
        })
        .unwrap()
    }

    fn filed(&self, op: &str, script: &str, args: &[(&str, &str)]) -> Request {
        let (r, p) = self.request(op, script, args);
        self.helper()
            .file(&r.id, &Self::file_input(&r, &p))
            .unwrap();
        r
    }

    /// The runs whose worker the helper started.
    fn started(&self) -> Vec<String> {
        self.detached
            .lock()
            .unwrap()
            .iter()
            .filter(|(step, ..)| step == "exec")
            .map(|(_, id, _)| id.clone())
            .collect()
    }
}

fn bundle(r: &Request, approver: &str, action: Action) -> ApprovalBundle {
    ApprovalBundle {
        approver: approver.into(),
        method: MethodKind::Passkey,
        claim: Claim::new(action, &r.id, &r.digest, gate_core::now()),
        state: Value::Null,
        proof: json!({"ok": true}),
    }
}

fn approve(env: &Env, id: &str, b: &ApprovalBundle) -> Result<Value> {
    env.helper().approve(id, &to_json(b).unwrap())
}

fn state_of(v: &Value) -> &str {
    v["state"].as_str().unwrap()
}

#[test]
fn approve_runs_once_and_keeps_the_result() {
    let env = Env::new();
    let r = env.filed(
        "root.run",
        "echo \"hello from $VAULT_GATE_RUN_ID\"; cat data.txt; echo err >&2",
        &[],
    );
    let root = env.cfg.root_runs.state_dir.clone();
    let mode = std::fs::metadata(&root).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o700);
    let v = approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    assert_eq!(state_of(&v), "running");
    assert_eq!(env.started(), vec![r.id.clone()]);
    // The launch record is on disk before the worker exists; nothing has ended yet.
    assert!(root.join(&r.id).join("launch.json").exists());
    assert_eq!(env.helper().status(&r.id).unwrap()["outcome"], Value::Null);
    let v = env.helper().exec(&r.id).unwrap();
    assert_eq!(state_of(&v), "done");
    let res = env.helper().status(&r.id).unwrap();
    assert_eq!(res["outcome"]["exit"], 0);
    assert!(
        res["delivery"]["ready"]["until"].as_u64().is_some(),
        "{res}"
    );
    // The delivery's end is scheduled.
    assert!(
        env.detached
            .lock()
            .unwrap()
            .iter()
            .any(|(step, id, at)| step == "expire" && *id == r.id && at.is_some())
    );
    // Reading changes nothing: the output is there for every read until it is acknowledged.
    for _ in 0..2 {
        let out = env.helper().output(&r.id).unwrap();
        let out = out["output"].as_str().unwrap().to_string();
        assert!(out.contains(&format!("hello from {}", r.id)), "{out}");
        assert!(out.contains("payload file") && out.contains("err"), "{out}");
    }
    assert_eq!(env.helper().ack(&r.id).unwrap()["delivered"], true);
    assert!(!root.join(&r.id).join("output").exists());
    assert_eq!(env.helper().output(&r.id).unwrap()["output"], Value::Null);
    let again = env.helper().status(&r.id).unwrap();
    assert_eq!(again["state"], "done");
    assert_eq!(again["delivery"], "collected");
    // Once only.
    assert!(env.helper().exec(&r.id).is_err());
    // The work directory is gone.
    assert!(!root.join("work").join(&r.id).exists());
    // Through the service-side types too.
    let s: RootStatus = serde_json::from_value(res).unwrap();
    assert_eq!(s.outcome.unwrap().summary, "exit 0");
}

#[test]
fn a_changed_digest_is_refused() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    // A proof for another version of the request.
    let mut b = bundle(&r, "alice", Action::Approve);
    b.claim.digest = "00".repeat(32);
    let e = approve(&env, &r.id, &b).unwrap_err();
    assert!(e.to_string().contains("digest differs"), "{e}");
    // The helper's own copy of the script changed after filing.
    let script = env
        .helper()
        .root_dir()
        .join(&r.id)
        .join("payloads")
        .join(SCRIPT);
    std::fs::write(&script, "rm -rf /").unwrap();
    let e = approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap_err();
    assert!(e.to_string().contains("has changed"), "{e}");
    // Its record changed after filing.
    std::fs::write(&script, "echo hi").unwrap();
    let rec = env.helper().root_dir().join(&r.id).join("request.json");
    let text = std::fs::read_to_string(&rec)
        .unwrap()
        .replace("maintenance", "maintenanc3");
    std::fs::write(&rec, text).unwrap();
    let e = approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap_err();
    assert!(e.to_string().contains("no longer matches"), "{e}");
    assert!(env.started().is_empty());
}

#[test]
fn a_stale_or_misdirected_claim_is_refused() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    let mut b = bundle(&r, "alice", Action::Approve);
    b.claim.expiry = gate_core::now() - 1000;
    let e = approve(&env, &r.id, &b).unwrap_err();
    assert!(e.to_string().contains("expired"), "{e}");
    let mut b = bundle(&r, "alice", Action::Approve);
    b.claim.expiry = gate_core::now() + 10_000;
    assert!(
        approve(&env, &r.id, &b)
            .unwrap_err()
            .to_string()
            .contains("future")
    );
    // A proof for another request, and a rejection used as an approval.
    let other = env.filed("root.run", "echo other", &[]);
    let b = bundle(&other, "alice", Action::Approve);
    assert!(approve(&env, &r.id, &b).is_err());
    let b = bundle(&r, "alice", Action::Reject);
    assert!(approve(&env, &r.id, &b).is_err());
    assert!(env.started().is_empty());
}

#[test]
fn a_replayed_nonce_is_refused() {
    let env = Env::new();
    let r = env.filed("root.two", "echo hi", &[]);
    let a = bundle(&r, "alice", Action::Approve);
    assert_eq!(state_of(&approve(&env, &r.id, &a).unwrap()), "pending");
    let mut replay = bundle(&r, "bob", Action::Approve);
    replay.claim = a.claim.clone();
    let e = approve(&env, &r.id, &replay).unwrap_err();
    assert!(e.to_string().contains("already used"), "{e}");
    assert!(env.started().is_empty());
}

#[test]
fn a_wrong_approver_is_refused() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    // Not enrolled.
    let e = approve(&env, &r.id, &bundle(&r, "mallory", Action::Approve)).unwrap_err();
    assert!(e.to_string().contains("mallory"), "{e}");
    // A proof that is someone else's.
    let mut b = bundle(&r, "alice", Action::Approve);
    b.proof = json!({"ok": true, "as": "bob"});
    let e = approve(&env, &r.id, &b).unwrap_err();
    assert!(e.to_string().contains("not alice's"), "{e}");
    // A proof that does not verify.
    let mut b = bundle(&r, "alice", Action::Approve);
    b.proof = json!({"ok": false});
    assert!(approve(&env, &r.id, &b).is_err());
    // A method the policy does not accept, and one the helper does not have.
    let c = env.filed("root.click", "echo hi", &[]);
    let e = approve(&env, &c.id, &bundle(&c, "alice", Action::Approve)).unwrap_err();
    assert!(e.to_string().contains("does not accept passkey"), "{e}");
    let mut b = bundle(&r, "alice", Action::Approve);
    b.method = MethodKind::Totp;
    assert!(
        approve(&env, &r.id, &b)
            .unwrap_err()
            .to_string()
            .contains("not available")
    );
    assert!(env.started().is_empty());
}

#[test]
fn a_quorum_of_two_needs_two_distinct_approvers() {
    let env = Env::new();
    let r = env.filed("root.two", "echo hi", &[]);
    let v = approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    assert_eq!(state_of(&v), "pending");
    let e = approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e}");
    assert!(env.started().is_empty());
    let v = approve(&env, &r.id, &bundle(&r, "bob", Action::Approve)).unwrap();
    assert_eq!(state_of(&v), "running");
    assert_eq!(env.started(), vec![r.id.clone()]);
    // Nothing more is taken once it runs.
    let e = approve(&env, &r.id, &bundle(&r, "bob", Action::Approve)).unwrap_err();
    assert!(matches!(e, Error::Conflict(_)));
}

#[test]
fn a_run_is_killed_at_its_timeout() {
    let env = Env::new();
    let r = env.filed(
        "root.run",
        "echo started; sleep 30 & sleep 30",
        &[("timeout", "1s")],
    );
    approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    let t = std::time::Instant::now();
    let v = env.helper().exec(&r.id).unwrap();
    assert!(t.elapsed() < Duration::from_secs(15));
    assert_eq!(state_of(&v), "failed");
    let res = env.helper().status(&r.id).unwrap();
    assert_eq!(res["outcome"]["summary"], "killed at the 1 s timeout");
    assert!(env.kept(&r.id).timed_out);
    let out = env.helper().output(&r.id).unwrap();
    assert!(out["output"].as_str().unwrap().contains("started"));
}

#[test]
fn output_keeps_the_last_four_mib() {
    let env = Env::new();
    let r = env.filed(
        "root.run",
        "head -c 5000000 /dev/zero | tr '\\0' x; echo; echo END; exit 3",
        &[],
    );
    approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    let v = env.helper().exec(&r.id).unwrap();
    assert_eq!(state_of(&v), "failed");
    let res = env.helper().status(&r.id).unwrap();
    let out = env.helper().output(&r.id).unwrap();
    let out = out["output"].as_str().unwrap().to_string();
    assert_eq!(out.len(), OUTPUT_KEEP);
    assert!(out.ends_with("END\n"));
    let kept = env.kept(&r.id);
    assert!(kept.output_cut);
    assert_eq!(kept.output_bytes, 5_000_005);
    assert_eq!(
        res["outcome"]["summary"],
        "exit 3; output cut to its last 4 MiB"
    );
}

#[test]
fn filing_refuses_what_the_helper_would_not_run() {
    let env = Env::new();
    let h = env.helper();
    let try_file =
        |r: &Request, p: &BTreeMap<String, Vec<u8>>| h.file(&r.id, &Env::file_input(r, p));
    // A disabled operation, a wrong tier, a host the operation does not allow.
    let (r, p) = env.request("root.off", "true", &[]);
    assert!(
        try_file(&r, &p)
            .unwrap_err()
            .to_string()
            .contains("disabled")
    );
    let (mut r, p) = env.request("root.run", "true", &[]);
    r.tier = "agent".into();
    r.digest = r.compute_digest();
    assert!(try_file(&r, &p).is_err());
    let (mut r, p) = env.request("root.two", "true", &[]);
    r.host = Some("web".into());
    r.digest = r.compute_digest();
    assert!(
        try_file(&r, &p)
            .unwrap_err()
            .to_string()
            .contains("may not run on host \"web\"")
    );
    // A digest that does not match, and a payload that does not match its record.
    let (mut r, p) = env.request("root.run", "true", &[]);
    r.reason = "changed".into();
    assert!(try_file(&r, &p).unwrap_err().to_string().contains("digest"));
    let (r, mut p) = env.request("root.run", "true", &[]);
    p.insert(SCRIPT.into(), b"false".to_vec());
    assert!(
        try_file(&r, &p)
            .unwrap_err()
            .to_string()
            .contains("does not match")
    );
    // A remote run with files, an unknown argument.
    let (mut r, p) = env.request("root.run", "true", &[]);
    r.host = Some("web".into());
    env.seal(&mut r);
    assert!(
        try_file(&r, &p)
            .unwrap_err()
            .to_string()
            .contains("no files")
    );
    let (r, p) = env.request("root.run", "true", &[("bogus", "1")]);
    assert!(try_file(&r, &p).is_err());
    // An id that is not the one named, and root runs turned off.
    let (r, p) = env.request("root.run", "true", &[]);
    assert!(
        h.file(&ids::request_id(), &Env::file_input(&r, &p))
            .is_err()
    );
    let mut off = Env::new();
    off.cfg.root_runs.enabled = false;
    let (r, p) = off.request("root.run", "true", &[]);
    assert!(
        off.helper()
            .file(&r.id, &Env::file_input(&r, &p))
            .unwrap_err()
            .to_string()
            .contains("off")
    );
    // Filing twice is a conflict.
    let (r, p) = env.request("root.run", "true", &[]);
    try_file(&r, &p).unwrap();
    assert!(matches!(try_file(&r, &p), Err(Error::Conflict(_))));
}

#[test]
fn reject_and_withdraw() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    // An approval cannot stand in for a rejection.
    let e = env
        .helper()
        .reject(
            &r.id,
            &to_json(&bundle(&r, "alice", Action::Approve)).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(e, Error::Refused(_)));
    env.helper()
        .reject(&r.id, &to_json(&bundle(&r, "bob", Action::Reject)).unwrap())
        .unwrap();
    let res = env.helper().status(&r.id).unwrap();
    assert_eq!(res["state"], "rejected");
    assert!(approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).is_err());
    let w = env.filed("root.run", "echo hi", &[]);
    env.helper().withdraw(&w.id).unwrap();
    assert!(approve(&env, &w.id, &bundle(&w, "alice", Action::Approve)).is_err());
    assert!(env.helper().withdraw(&w.id).is_err());
    assert!(env.started().is_empty());
}

#[test]
fn exec_refuses_a_request_the_helper_did_not_approve() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    assert!(matches!(env.helper().exec(&r.id), Err(Error::Refused(_))));
}

fn op_mut<'a>(c: &'a mut Catalogue, name: &str) -> &'a mut Operation {
    c.operations.iter_mut().find(|o| o.name == name).unwrap()
}

#[test]
fn a_changed_plan_is_neither_approved_nor_run() {
    let mut env = Env::new();
    // The operation stops taking the request's tier while it waits.
    let r = env.filed("root.run", "echo hi", &[]);
    op_mut(&mut env.cat, "root.run").tiers = vec!["ops".into()];
    assert!(approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).is_err());
    env.cat = Catalogue::parse(CATALOGUE).unwrap();
    // The host's SSH destination changes while the request waits.
    let (mut r, mut p) = env.request("root.run", "echo hi", &[]);
    p.remove("data.txt");
    r.payloads = payload_records(&p);
    r.host = Some("web".into());
    env.seal(&mut r);
    env.helper().file(&r.id, &Env::file_input(&r, &p)).unwrap();
    env.cfg
        .root_runs
        .hosts
        .insert("web".into(), "admin@other.example.com".into());
    assert!(approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).is_err());
    assert!(env.started().is_empty());
    // The operation is disabled between the approval and the run.
    let r = env.filed("root.run", "echo hi", &[]);
    let v = approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    assert_eq!(state_of(&v), "running");
    op_mut(&mut env.cat, "root.run").enabled = false;
    let v = env.helper().exec(&r.id).unwrap();
    assert_eq!(state_of(&v), "failed");
    let res = env.helper().status(&r.id).unwrap();
    let summary = res["outcome"]["summary"].as_str().unwrap();
    assert!(summary.starts_with("not run"), "{summary}");
}

/// The run a worker starts is the plan that was approved: root runs turned off, or the
/// effective timeout changed, between the approval and the worker's start, and nothing runs.
#[test]
fn the_worker_starts_only_the_approved_plan() {
    let changes: [fn(&mut Config); 3] = [
        |c| c.root_runs.enabled = false,
        |c| c.root_runs.default_timeout = "5m".into(),
        |c| c.root_runs.max_timeout = "10m".into(),
    ];
    for change in changes {
        let mut env = Env::new();
        let mark = env.dir.path().join("ran");
        let r = env.filed("root.run", &format!("touch {}", mark.display()), &[]);
        approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
        change(&mut env.cfg);
        let v = env.helper().exec(&r.id).unwrap();
        assert_eq!(state_of(&v), "failed", "{v}");
        assert!(!mark.exists());
        let s = env.helper().status(&r.id).unwrap();
        let summary = s["outcome"]["summary"].as_str().unwrap();
        assert!(summary.starts_with("not run"), "{summary}");
    }
}

/// The DNS pin is checked by the worker right before the script starts, not only when the
/// approval came in.
#[test]
fn the_worker_checks_the_dns_pin_before_it_starts() {
    let env = Env::new();
    let mark = env.dir.path().join("ran");
    let r = env.filed("root.run", &format!("touch {}", mark.display()), &[]);
    let v = approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    assert_eq!(state_of(&v), "running");
    env.pin.store(false, Ordering::SeqCst);
    let v = env.helper().exec(&r.id).unwrap();
    assert_eq!(state_of(&v), "failed");
    assert!(!mark.exists());
    let s = env.helper().status(&r.id).unwrap();
    let summary = s["outcome"]["summary"].as_str().unwrap();
    assert!(summary.contains("A changed"), "{summary}");
}

/// A request whose plan changed can still be rejected: rejecting releases nothing.
#[test]
fn a_request_whose_plan_changed_can_still_be_rejected() {
    let mut env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    op_mut(&mut env.cat, "root.run").enabled = false;
    env.cfg.root_runs.default_timeout = "1m".into();
    assert!(approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).is_err());
    env.helper()
        .reject(&r.id, &to_json(&bundle(&r, "bob", Action::Reject)).unwrap())
        .unwrap();
    assert_eq!(env.helper().status(&r.id).unwrap()["state"], "rejected");
}

/// A launch whose worker never started fails once its start window passes, and the worker
/// cannot start it then; a worker that took its run and stopped fails once its time is up.
/// Reading the status says so without changing anything; the next step records it.
#[test]
fn a_launch_that_never_ran_or_never_ended_fails_on_its_own() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    assert_eq!(env.helper().status(&r.id).unwrap()["state"], "running");
    env.advance(START_GRACE_SECS + 1);
    let s = env.helper().status(&r.id).unwrap();
    assert_eq!(s["state"], "failed", "{s}");
    let summary = s["outcome"]["summary"].as_str().unwrap();
    assert!(summary.contains("did not start"), "{summary}");
    assert_eq!(
        env.helper().store().unwrap().get(&r.id).unwrap().state,
        State::Running
    );
    assert!(env.helper().exec(&r.id).is_err());
    assert_eq!(
        env.helper().store().unwrap().get(&r.id).unwrap().state,
        State::Failed
    );
    // A worker that took its run and then stopped (a reboot mid-run).
    let r = env.filed("root.run", "echo hi", &[("timeout", "60s")]);
    approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    let launch = env.helper().root_dir().join(&r.id).join("launch.json");
    let mut l: Launch = serde_json::from_slice(&std::fs::read(&launch).unwrap()).unwrap();
    l.claimed = Some(env.helper().now());
    std::fs::write(&launch, to_json(&l).unwrap()).unwrap();
    env.advance(60 + FINISH_GRACE_SECS);
    assert_eq!(env.helper().status(&r.id).unwrap()["state"], "running");
    env.advance(2);
    let s = env.helper().status(&r.id).unwrap();
    assert_eq!(s["state"], "failed", "{s}");
    assert_eq!(
        s["outcome"]["summary"],
        "the run stopped without recording its end"
    );
    // Any step that changes something records it.
    let other = env.filed("root.run", "echo hi", &[]);
    let (code, _) = env.helper().reply(
        &["withdraw".into(), other.id.clone()],
        &mut std::io::empty(),
    );
    assert_eq!(code, 0);
    assert_eq!(
        env.helper().store().unwrap().get(&r.id).unwrap().state,
        State::Failed
    );
}

/// An output nobody collects leaves root's disk at its delivery time: by its scheduled step, or
/// by the next step of any kind when that timer was lost.
#[test]
fn an_uncollected_output_expires_in_the_helper() {
    let env = Env::new();
    let root = env.cfg.root_runs.state_dir.clone();
    let mut ids = Vec::new();
    for _ in 0..2 {
        let r = env.filed("root.run", "echo kept", &[]);
        approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
        env.helper().exec(&r.id).unwrap();
        assert!(root.join(&r.id).join("output").exists());
        ids.push(r.id);
    }
    env.advance(OUTPUT_KEEP_SECS);
    // Reading reports it expired and leaves the disk as it is.
    let s = env.helper().status(&ids[0]).unwrap();
    assert_eq!(s["delivery"], "expired", "{s}");
    assert_eq!(env.helper().output(&ids[0]).unwrap()["output"], Value::Null);
    assert!(root.join(&ids[0]).join("output").exists());
    // The scheduled step drops it, and the record says so.
    assert_eq!(env.helper().expire(&ids[0]).unwrap()["expired"], true);
    assert!(!root.join(&ids[0]).join("output").exists());
    // The other's timer never fired: the next step of any kind drops it.
    let w = env.filed("root.run", "echo hi", &[]);
    let (code, _) = env
        .helper()
        .reply(&["withdraw".into(), w.id.clone()], &mut std::io::empty());
    assert_eq!(code, 0);
    assert!(!root.join(&ids[1]).join("output").exists());
    let rec = env.helper().store().unwrap().get(&ids[1]).unwrap();
    assert_eq!(rec.delivery, Some(Delivery::Expired));
    // An acknowledgement after expiry delivers nothing.
    assert_eq!(env.helper().ack(&ids[1]).unwrap()["delivered"], false);
}

#[test]
fn a_failed_start_fails_the_request() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    let h = env
        .helper()
        .with_detacher(Box::new(|_, _, _| Err(Error::Backend("no systemd".into()))));
    let v = h
        .approve(
            &r.id,
            &to_json(&bundle(&r, "alice", Action::Approve)).unwrap(),
        )
        .unwrap();
    assert_eq!(state_of(&v), "failed");
    let res = h.status(&r.id).unwrap();
    assert_eq!(
        res["outcome"]["summary"],
        "not run: its worker could not be started: no systemd"
    );
}

#[test]
fn the_reply_protocol() {
    let env = Env::new();
    let (r, p) = env.request("root.run", "echo hi", &[]);
    let h = env.helper();
    let input = Env::file_input(&r, &p);
    let (code, v) = h.reply(
        &[
            "/usr/local/sbin/vault-gate-root".into(),
            "file".into(),
            r.id.clone(),
        ],
        &mut input.as_slice(),
    );
    assert_eq!((code, v["ok"].clone()), (0, Value::Bool(true)));
    let (code, v) = h.reply(&["file".into(), r.id.clone()], &mut input.as_slice());
    assert_eq!(code, 1);
    assert_eq!(v["kind"], "conflict");
    let (code, v) = h.reply(&["nope".into()], &mut std::io::empty());
    assert_eq!(code, 2);
    assert_eq!(v["kind"], "invalid");
    let (code, v) = h.reply(&["approve".into(), "../etc".into()], &mut std::io::empty());
    assert_eq!((code, v["kind"].as_str()), (1, Some("invalid")));
    // The helper's own audit log records each step and refusal, and its chain holds.
    let audit = Audit::new(env.helper().root_dir().join("audit.log"));
    assert!(audit.verify().unwrap() >= 2);
}

/// The helper's chain is a log of record like the main one: with `audit.syslog` set, each of
/// its records goes to the syslog server as it is written.
#[test]
fn the_helpers_audit_goes_to_syslog() {
    let mut env = Env::new();
    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    env.cfg.audit.syslog = format!("udp://{}", server.local_addr().unwrap());
    let (r, p) = env.request("root.run", "echo hi", &[]);
    let (code, _) = env.helper().reply(
        &["file".into(), r.id.clone()],
        &mut Env::file_input(&r, &p).as_slice(),
    );
    assert_eq!(code, 0);
    let mut buf = [0u8; 8192];
    let n = server.recv(&mut buf).unwrap();
    let msg = std::str::from_utf8(&buf[..n]).unwrap();
    let log = std::fs::read_to_string(env.root().join(gate_core::audit::HELPER_LOG)).unwrap();
    assert!(
        msg.ends_with(&format!(
            " vault-gate - audit - {}",
            log.lines().next().unwrap()
        )),
        "{msg}"
    );
}

/// The service side against a stand-in helper that records its arguments and input and
/// answers as the real one does.
#[test]
fn the_sudo_runner_speaks_the_helper_protocol() {
    let env = Env::new();
    let bin = env.dir.path().join("fake-helper");
    std::fs::write(
        &bin,
        r#"#!/bin/bash
dir="$(dirname "$0")"
printf '%s\n' "$*" >> "$dir/helper-argv.log"
cat > "$dir/helper-stdin-$1"
if [ "$2" = 0000000000000bad ]; then echo '{"ok":false,"kind":"refused","error":"the approval names another version"}'; exit 1; fi
if [ "$2" = 000000000000dead ]; then echo "sudo: a password is required" >&2; exit 1; fi
case "$1" in
  file|withdraw|reject|ack) echo '{"ok":true,"state":"pending"}' ;;
  approve) echo '{"ok":true,"state":"running"}' ;;
  output) echo '{"ok":true,"output":"hi\n"}' ;;
  status)
    if [ "$2" = 00000000000000ff ]; then echo '{"ok":true,"state":"running","outcome":null,"delivery":null}';
    else echo '{"ok":true,"state":"done","outcome":{"exit":0,"summary":"exit 0","finished":5},"delivery":{"ready":{"until":9,"holder":"root-helper"}}}'; fi ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cfg = env.cfg.clone();
    cfg.root_runs.helper = bin.clone();
    let runner = SudoRootRunner::new(&cfg).with_prefix(vec![]);
    let (r, p) = env.request("root.run", "echo hi", &[]);
    runner.file(&r, &p).unwrap();
    let sent: FileInput =
        serde_json::from_slice(&std::fs::read(env.dir.path().join("helper-stdin-file")).unwrap())
            .unwrap();
    assert_eq!(sent.request, r);
    assert_eq!(STANDARD.decode(&sent.payloads[SCRIPT]).unwrap(), b"echo hi");
    let b = bundle(&r, "alice", Action::Approve);
    assert_eq!(runner.approve(&r.id, &b).unwrap(), State::Running);
    let sent: ApprovalBundle = serde_json::from_slice(
        &std::fs::read(env.dir.path().join("helper-stdin-approve")).unwrap(),
    )
    .unwrap();
    assert_eq!(sent, b);
    runner.withdraw(&r.id).unwrap();
    let s = runner.status(&r.id).unwrap();
    assert_eq!(s.state, State::Done);
    assert_eq!(s.outcome.map(|o| o.exit), Some(Some(0)));
    assert_eq!(
        s.delivery,
        Some(Delivery::Ready {
            until: 9,
            holder: HELD_BY_ROOT_HELPER.into()
        })
    );
    assert_eq!(runner.output(&r.id).unwrap().as_deref(), Some("hi\n"));
    runner.ack(&r.id).unwrap();
    let s = runner.status("00000000000000ff").unwrap();
    assert_eq!(
        (s.state, s.outcome, s.delivery),
        (State::Running, None, None)
    );
    let e = runner.approve("0000000000000bad", &b).unwrap_err();
    assert!(matches!(e, Error::Refused(_)));
    assert_eq!(e.to_string(), "refused: the approval names another version");
    let e = runner.withdraw("000000000000dead").unwrap_err().to_string();
    assert!(e.contains("check the sudo rule"), "{e}");
    assert!(runner.withdraw("../x").is_err());
    let argv = std::fs::read_to_string(env.dir.path().join("helper-argv.log")).unwrap();
    assert!(
        argv.starts_with(&format!("file {}\napprove {}\n", r.id, r.id)),
        "{argv}"
    );
    // With the default prefix the helper goes through sudo -n.
    let sudo = SudoRootRunner::new(&cfg);
    assert_eq!(sudo.prefix, vec!["sudo", "-n"]);
}

/// A file may carry any name a file may have, the names the helper keeps beside a request
/// included: payloads have their own directory in the store's layout, so each one reaches the
/// run as it was sent and nothing the helper keeps takes its place. An empty output is an output.
#[test]
fn a_file_named_like_what_the_helper_keeps_reaches_the_run() {
    let env = Env::new();
    let names = [
        "request.json",
        "output",
        "launch.json",
        "result.json",
        "payloads",
    ];
    let mut p: BTreeMap<String, Vec<u8>> = names
        .iter()
        .map(|n| (n.to_string(), format!("file {n}\n").into_bytes()))
        .collect();
    p.insert(
        SCRIPT.into(),
        b"cat request.json output launch.json result.json payloads".to_vec(),
    );
    let (mut r, _) = env.request("root.run", "true", &[]);
    r.payloads = payload_records(&p);
    r.digest = r.compute_digest();
    env.helper().file(&r.id, &Env::file_input(&r, &p)).unwrap();
    approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    let v = env.helper().exec(&r.id).unwrap();
    assert_eq!(state_of(&v), "done", "{v}");
    let out = env.helper().output(&r.id).unwrap();
    let want: String = names.iter().map(|n| format!("file {n}\n")).collect();
    assert_eq!(out["output"], want.as_str());
    // A run that printed nothing has an empty output, not none.
    let quiet = env.filed("root.run", "true", &[]);
    approve(&env, &quiet.id, &bundle(&quiet, "alice", Action::Approve)).unwrap();
    env.helper().exec(&quiet.id).unwrap();
    assert_eq!(env.helper().output(&quiet.id).unwrap()["output"], "");
}

/// A reboot loses the timer that would drop an output nobody collected. The service still asks
/// about the run (it does every minute while its output waits), and that call, read-only as it
/// is otherwise, settles the deadline: the record says expired and the output leaves the disk.
#[test]
fn a_status_call_settles_what_a_lost_timer_would_have() {
    let env = Env::new();
    let r = env.filed("root.run", "echo kept", &[]);
    approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
    env.helper().exec(&r.id).unwrap();
    let output = env.root().join(&r.id).join("output");
    assert!(output.exists());
    // The timer was scheduled, and never fires: the host restarted.
    env.advance(OUTPUT_KEEP_SECS);
    for step in ["status", "output"] {
        let (code, v) = env
            .helper()
            .reply(&[step.into(), r.id.clone()], &mut std::io::empty());
        assert_eq!(code, 0, "{v}");
    }
    assert!(!output.exists());
    let rec = env.helper().store().unwrap().get(&r.id).unwrap();
    assert_eq!(rec.delivery, Some(Delivery::Expired));
    let (_, v) = env
        .helper()
        .reply(&["status".into(), r.id.clone()], &mut std::io::empty());
    assert_eq!(v["delivery"], "expired", "{v}");
}

/// A request nobody answered within its time is expired by the helper itself, and the status
/// the service polls says so; nothing can approve it then.
#[test]
fn a_pending_request_expires_at_its_time() {
    let env = Env::new();
    let r = env.filed("root.run", "echo hi", &[]);
    let (_, v) = env
        .helper()
        .reply(&["status".into(), r.id.clone()], &mut std::io::empty());
    assert_eq!(v["state"], "pending");
    let expires = env.helper().store().unwrap().get(&r.id).unwrap().expires;
    env.advance(expires - env.helper().now());
    assert_eq!(env.helper().status(&r.id).unwrap()["state"], "expired");
    let (_, v) = env
        .helper()
        .reply(&["status".into(), r.id.clone()], &mut std::io::empty());
    assert_eq!(v["state"], "expired", "{v}");
    assert_eq!(
        env.helper().store().unwrap().get(&r.id).unwrap().state,
        State::Expired
    );
    assert!(approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).is_err());
    assert!(env.started().is_empty());
}

/// Root runs turned off: nothing new is filed or approved, a request still waiting for approval
/// expires, and an output already waiting is still delivered through the helper. The helper
/// says it holds something to settle until the last output is gone.
#[test]
fn root_runs_off_settle_what_the_helper_holds() {
    let mut env = Env::new();
    let state_dir = env.cfg.root_runs.state_dir.clone();
    assert!(!holds_unsettled(&state_dir));
    let ran = env.filed("root.run", "echo kept", &[]);
    approve(&env, &ran.id, &bundle(&ran, "alice", Action::Approve)).unwrap();
    env.helper().exec(&ran.id).unwrap();
    let waiting = env.filed("root.run", "echo never", &[]);
    assert!(holds_unsettled(&state_dir));
    env.cfg.root_runs.enabled = false;
    let reply = |step: &str, id: &str| {
        env.helper()
            .reply(&[step.into(), id.into()], &mut std::io::empty())
            .1
    };
    assert_eq!(reply("status", &waiting.id)["state"], "expired");
    assert!(
        approve(
            &env,
            &waiting.id,
            &bundle(&waiting, "alice", Action::Approve)
        )
        .is_err()
    );
    assert_eq!(reply("output", &ran.id)["output"], "kept\n");
    assert!(holds_unsettled(&state_dir));
    assert_eq!(reply("ack", &ran.id)["delivered"], true);
    assert!(!env.root().join(&ran.id).join("output").exists());
    assert!(!holds_unsettled(&state_dir));
    assert!(env.started().len() == 1);
}

/// Every output that expires leaves exactly one `expire` record in the helper's audit log,
/// whichever step expired it: its timer, the status check the service makes after a reboot
/// lost that timer, or the sweep before a step on another request. A timer that fires after a
/// sweep already expired the output records nothing more.
#[test]
fn each_expired_output_is_audited_once_whichever_step_expires_it() {
    let env = Env::new();
    // Three outputs whose delivery times end ten seconds apart.
    let mut ids = Vec::new();
    for _ in 0..3 {
        let r = env.filed("root.run", "echo kept", &[]);
        approve(&env, &r.id, &bundle(&r, "alice", Action::Approve)).unwrap();
        env.helper().exec(&r.id).unwrap();
        ids.push(r.id);
        env.advance(10);
    }
    let reply = |step: &str, id: &str| {
        let (code, v) = env
            .helper()
            .reply(&[step.into(), id.into()], &mut std::io::empty());
        assert_eq!(code, 0, "{step} {v}");
        v
    };
    let delivery = |id: &str| env.helper().store().unwrap().get(id).unwrap().delivery;
    // The first: the service's status check after a reboot lost its timer.
    env.advance(OUTPUT_KEEP_SECS - 30);
    assert_eq!(reply("status", &ids[0])["delivery"], "expired");
    assert!(matches!(delivery(&ids[1]), Some(Delivery::Ready { .. })));
    // The second: its timer.
    env.advance(10);
    assert_eq!(env.helper().expire(&ids[1]).unwrap()["expired"], true);
    assert!(matches!(delivery(&ids[2]), Some(Delivery::Ready { .. })));
    // The third: the sweep before a step on another request.
    env.advance(10);
    let w = env.filed("root.run", "echo hi", &[]);
    reply("withdraw", &w.id);
    assert_eq!(delivery(&ids[2]), Some(Delivery::Expired));
    // Every timer fires late, and the service asks again.
    for id in &ids {
        assert_eq!(reply("expire", id)["expired"], true);
        reply("status", id);
    }
    let audit = Audit::new(env.root().join(gate_core::audit::HELPER_LOG));
    let records = audit.tail(10_000).unwrap();
    for id in &ids {
        let n = records
            .iter()
            .filter(|r| r.event == "expire" && r.request.as_deref() == Some(id.as_str()))
            .count();
        assert_eq!(n, 1, "{id}: {records:?}");
    }
    assert!(audit.verify().unwrap() > 0);
}
