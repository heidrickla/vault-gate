//! vault-gate's approver authentication methods and the approver credential store. See
//! docs/DESIGN.md and docs/AUTH.md.
//!
//! Every method's `begin` returns, besides the ceremony for the page, a server-side state that
//! names the claim's challenge; every `verify` checks the claim's time, that the state names this
//! claim, and then the proof. The claim's nonce is spent by the caller.

use std::sync::Arc;

use gate_core::challenge::Claim;
use gate_core::config::Config;
use gate_core::plugin::Method;
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use serde_json::{Value, json};

mod click;
mod passkey;
mod password;
mod sshsign;
#[cfg(test)]
mod sshsign_fixtures;
mod store;
mod totp;

pub use password::MIN_PASSWORD_CHARS;
pub use sshsign::{SSH_NAMESPACE, ssh_sign_command};
pub use store::{
    ApproverInfo, Approvers, CredentialInfo, LOCKOUT_FAILURES, LOCKOUT_SECS, STORE_MAX_BYTES,
    STORE_MODE,
};
pub use totp::{totp_code, totp_url};

/// The time source of the methods: the system clock, or a fixed one in tests.
pub(crate) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// All five methods, in `MethodKind` order, over one store.
pub fn methods(cfg: &Config, approvers: Arc<Approvers>) -> Result<Vec<Arc<dyn Method>>> {
    methods_with_clock(cfg, approvers, Arc::new(gate_core::now))
}

pub(crate) fn methods_with_clock(
    cfg: &Config,
    approvers: Arc<Approvers>,
    clock: Clock,
) -> Result<Vec<Arc<dyn Method>>> {
    let all: Vec<Arc<dyn Method>> = vec![
        Arc::new(click::Click::new(approvers.clone(), clock.clone())),
        Arc::new(password::Password::new(approvers.clone(), clock.clone())),
        Arc::new(totp::Totp::new(approvers.clone(), clock.clone())),
        Arc::new(passkey::PasskeyMethod::new(
            cfg,
            approvers.clone(),
            clock.clone(),
        )),
        Arc::new(sshsign::SshSign::new(approvers, clock)),
    ];
    debug_assert!(
        all.iter()
            .map(|m| m.kind())
            .eq(MethodKind::ALL.iter().copied())
    );
    Ok(all)
}

/// One `(approver, method)` per enrolled method, for `posture::Facts::enrolled`. Every approver
/// can click, so each one appears with `click`.
pub fn facts(approvers: &Approvers) -> Result<Vec<(String, MethodKind)>> {
    let mut out = Vec::new();
    for a in approvers.list()? {
        let mut kinds: Vec<MethodKind> = a.credentials.iter().map(|c| c.method).collect();
        kinds.push(MethodKind::Click);
        kinds.sort();
        kinds.dedup();
        out.extend(kinds.into_iter().map(|k| (a.name.clone(), k)));
    }
    Ok(out)
}

/// The server half every `begin` returns: which approver and which claim it was started for.
pub(crate) fn bound_state(approver: &str, claim: &Claim) -> Value {
    json!({
        "approver": approver,
        "challenge": hex::encode(claim.challenge()),
    })
}

/// Refuse a proof whose claim has expired, or whose state was started for another claim or
/// another approver.
pub(crate) fn check_bound(approver: &str, claim: &Claim, state: &Value, now: u64) -> Result<()> {
    claim.check_time(now)?;
    let want = hex::encode(claim.challenge());
    if state.get("challenge").and_then(Value::as_str) != Some(want.as_str()) {
        return Err(Error::Refused(
            "this proof was started for a different request or action; reload the page".into(),
        ));
    }
    if state.get("approver").and_then(Value::as_str) != Some(approver) {
        return Err(Error::Refused(
            "this proof was started for a different approver".into(),
        ));
    }
    Ok(())
}

/// A string field of a proof or an answer, with a cap on its length.
pub(crate) fn field<'a>(v: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    let s = v
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid(format!("expected a string field {key:?}")))?;
    if s.len() > max {
        return Err(Error::Invalid(format!("{key} is longer than {max} bytes")));
    }
    Ok(s)
}

/// Remove one labelled credential, or all, of `kind` from `approver`.
pub(crate) fn revoke_kind(
    store: &Approvers,
    approver: &str,
    kind: MethodKind,
    label: Option<&str>,
) -> Result<usize> {
    store.modify(|s| {
        let rec = match s.get_mut(approver) {
            Ok(r) => r,
            Err(e) => return (Err(e), false),
        };
        let before = rec.credentials.len();
        rec.credentials
            .retain(|c| c.secret.kind() != kind || label.is_some_and(|l| c.label != l));
        let n = before - rec.credentials.len();
        if n == 0 {
            let what = label
                .map(|l| format!(" labelled {l:?}"))
                .unwrap_or_default();
            return (
                Err(Error::NotFound(format!(
                    "{approver} has no {} credential{what}",
                    kind.name()
                ))),
                false,
            );
        }
        (Ok(n), true)
    })
}

/// Equal-length comparison that does not stop at the first difference.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use gate_core::challenge::Action;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub const T0: u64 = 1_800_000_000;

    /// A store in a temporary directory and a clock the test moves.
    pub struct Env {
        _dir: tempfile::TempDir,
        pub store: Arc<Approvers>,
        pub time: Arc<AtomicU64>,
        pub cfg: Config,
    }

    impl Env {
        pub fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Approvers::open(&dir.path().join("approvers.json")).unwrap();
            let mut cfg = Config::default();
            cfg.server.public_url = "https://gate.example.com".into();
            Self {
                _dir: dir,
                store,
                time: Arc::new(AtomicU64::new(T0)),
                cfg,
            }
        }

        pub fn clock(&self) -> Clock {
            let t = self.time.clone();
            Arc::new(move || t.load(Ordering::SeqCst))
        }

        pub fn now(&self) -> u64 {
            self.time.load(Ordering::SeqCst)
        }

        pub fn advance(&self, secs: u64) {
            self.time.fetch_add(secs, Ordering::SeqCst);
        }

        pub fn claim(&self) -> Claim {
            Claim::new(
                Action::Approve,
                "0123456789abcdef",
                &"ab".repeat(32),
                self.now(),
            )
        }
    }

    /// The same claim with another digest, the other action, and another request.
    pub fn others(c: &Claim) -> Vec<Claim> {
        let mut digest = c.clone();
        digest.digest = "cd".repeat(32);
        let mut action = c.clone();
        action.action = Action::Reject;
        let mut request = c.clone();
        request.request_id = "fedcba9876543210".into();
        let mut nonce = c.clone();
        nonce.nonce = gate_core::ids::nonce();
        vec![digest, action, request, nonce]
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use gate_core::plugin::Admit;

    #[test]
    fn all_five_in_order_and_facts() {
        let env = Env::new();
        let ms = methods_with_clock(&env.cfg, env.store.clone(), env.clock()).unwrap();
        let kinds: Vec<_> = ms.iter().map(|m| m.kind()).collect();
        assert_eq!(kinds, MethodKind::ALL);
        env.store.add("bob").unwrap();
        let pw = &ms[1];
        pw.enroll_finish(
            "alice",
            "",
            &Value::Null,
            &json!({"password": "a long passphrase"}),
            Admit::Anyone,
        )
        .unwrap();
        assert_eq!(
            facts(&env.store).unwrap(),
            [
                ("alice".to_string(), MethodKind::Click),
                ("alice".to_string(), MethodKind::Password),
                ("bob".to_string(), MethodKind::Click),
            ]
        );
    }

    #[test]
    fn state_binds_claim_and_approver() {
        let env = Env::new();
        let c = env.claim();
        let st = bound_state("alice", &c);
        check_bound("alice", &c, &st, env.now()).unwrap();
        assert!(check_bound("bob", &c, &st, env.now()).is_err());
        for o in others(&c) {
            assert!(check_bound("alice", &o, &st, env.now()).is_err());
        }
        assert!(check_bound("alice", &c, &Value::Null, env.now()).is_err());
        assert!(check_bound("alice", &c, &st, c.expiry + 31).is_err());
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"123456", b"123456"));
        assert!(!ct_eq(b"123456", b"123457"));
        assert!(!ct_eq(b"12345", b"123456"));
    }
}
