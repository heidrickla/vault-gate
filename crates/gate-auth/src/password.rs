//! password: the approver types a password, kept as an Argon2id PHC string. Failures are counted
//! per approver in the store; five inside fifteen minutes lock the method for fifteen minutes.

use std::sync::Arc;

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use gate_core::challenge::Claim;
use gate_core::fsio::Commit;
use gate_core::plugin::{Admit, Ceremony, Method};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use rand::RngCore;
use serde_json::{Value, json};

use crate::store::{Approvers, Secret};
use crate::{Clock, bound_state, check_bound, field};

/// Shortest password accepted at enrollment, in characters.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Longest password read, in bytes.
const MAX_PASSWORD_BYTES: usize = 1024;

pub(crate) struct Password {
    store: Arc<Approvers>,
    clock: Clock,
}

impl Password {
    pub(crate) fn new(store: Arc<Approvers>, clock: Clock) -> Self {
        Self { store, clock }
    }
}

pub(crate) fn hash(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let salt = SaltString::encode_b64(&salt).map_err(|e| Error::Invalid(format!("salt: {e}")))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| Error::Invalid(format!("password hash: {e}")))
}

/// True when `password` matches the PHC string. The crate compares in constant time.
pub(crate) fn matches(phc: &str, password: &str) -> Result<bool> {
    let parsed =
        PasswordHash::new(phc).map_err(|e| Error::Invalid(format!("stored password hash: {e}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

impl Method for Password {
    fn kind(&self) -> MethodKind {
        MethodKind::Password
    }

    fn enrolled(&self) -> Result<Vec<String>> {
        let s = self.store.load()?;
        Ok(s.approvers
            .iter()
            .filter(|(_, r)| r.of_kind(MethodKind::Password).next().is_some())
            .map(|(n, _)| n.clone())
            .collect())
    }

    fn holders(&self) -> Result<std::collections::BTreeMap<String, String>> {
        self.store.holders(MethodKind::Password)
    }

    fn begin(&self, approver: &str, claim: &Claim) -> Result<(Ceremony, Value)> {
        let s = self.store.load()?;
        if s.get(approver)?
            .of_kind(MethodKind::Password)
            .next()
            .is_none()
        {
            return Err(Error::NotFound(format!(
                "{approver} has no password enrolled"
            )));
        }
        Ok((
            Ceremony {
                method: MethodKind::Password,
                data: json!({"field": "password"}),
            },
            bound_state(approver, claim),
        ))
    }

    fn verify(
        &self,
        approver: &str,
        claim: &Claim,
        state: &Value,
        proof: &Value,
    ) -> Result<String> {
        let now = (self.clock)();
        check_bound(approver, claim, state, now)?;
        let given = field(proof, "password", MAX_PASSWORD_BYTES)?;
        self.store.modify(|s| {
            let rec = match s.get_mut(approver) {
                Ok(r) => r,
                Err(e) => return (Err(e), false),
            };
            if let Err(e) = rec
                .lockout(MethodKind::Password)
                .check(MethodKind::Password, now)
            {
                return (Err(e), false);
            }
            let mut ok = false;
            for c in rec.credentials.iter_mut() {
                if let Secret::Password { phc } = &c.secret {
                    match matches(phc, given) {
                        Ok(true) => {
                            c.last_used = Some(now);
                            ok = true;
                            break;
                        }
                        Ok(false) => {}
                        Err(e) => return (Err(e), false),
                    }
                }
            }
            if ok {
                rec.lockout(MethodKind::Password).failures.clear();
                (Ok(approver.to_string()), true)
            } else {
                rec.lockout(MethodKind::Password).fail(now);
                (Err(Error::Refused("wrong password".into())), true)
            }
        })
    }

    fn enroll_begin(&self, _approver: &str, _label: &str) -> Result<(Value, Value)> {
        Ok((json!({"min_length": MIN_PASSWORD_CHARS}), Value::Null))
    }

    /// Sets the approver's password, replacing any earlier one.
    fn enroll_finish(
        &self,
        approver: &str,
        label: &str,
        _state: &Value,
        answer: &Value,
        admit: Admit,
    ) -> Commit {
        let pw = field(answer, "password", MAX_PASSWORD_BYTES)?;
        if pw.chars().count() < MIN_PASSWORD_CHARS {
            return Err(Error::Invalid(format!(
                "a password needs at least {MIN_PASSWORD_CHARS} characters"
            ))
            .into());
        }
        let phc = hash(pw)?;
        let now = (self.clock)();
        self.store.install(approver, admit, now, |s| {
            let rec = s.get_mut(approver)?;
            rec.credentials
                .retain(|c| c.secret.kind() != MethodKind::Password);
            rec.lockouts.remove(&MethodKind::Password);
            rec.push(label, now, Secret::Password { phc }).map(drop)
        })
    }

    fn revoke(&self, approver: &str, label: Option<&str>) -> Result<usize> {
        crate::revoke_kind(&self.store, approver, MethodKind::Password, label)
    }

    fn invite(&self, approver: &str, first_only: bool) -> Result<String> {
        self.store.invite(approver, first_only)
    }

    fn admits(&self, approver: &str, admit: &Admit) -> Result<()> {
        self.store.admits(approver, admit)
    }

    fn first_open(&self) -> Result<bool> {
        self.store.first_open()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{LOCKOUT_FAILURES, LOCKOUT_SECS};
    use crate::testutil::*;

    fn enrolled(env: &Env) -> Password {
        let m = Password::new(env.store.clone(), env.clock());
        m.enroll_finish(
            "alice",
            "",
            &Value::Null,
            &json!({"password": "correct horse battery"}),
            Admit::Anyone,
        )
        .unwrap();
        m
    }

    #[test]
    fn short_passwords_are_refused_at_enrollment() {
        let env = Env::new();
        let m = Password::new(env.store.clone(), env.clock());
        assert!(
            m.enroll_finish(
                "alice",
                "",
                &Value::Null,
                &json!({"password": "elevenchars"}),
                Admit::Anyone
            )
            .is_err()
        );
        assert!(m.enrolled().unwrap().is_empty());
    }

    #[test]
    fn right_password_approves_wrong_one_is_refused() {
        let env = Env::new();
        let m = enrolled(&env);
        assert_eq!(m.enrolled().unwrap(), ["alice"]);
        let s = env.store.load().unwrap();
        let Secret::Password { phc } = &s.get("alice").unwrap().credentials[0].secret else {
            panic!("not a password");
        };
        assert!(phc.starts_with("$argon2id$"));
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let good = json!({"password": "correct horse battery"});
        let bad = json!({"password": "correct horse battery!"});
        assert!(matches!(
            m.verify("alice", &c, &st, &bad),
            Err(Error::Refused(_))
        ));
        assert_eq!(m.verify("alice", &c, &st, &good).unwrap(), "alice");
        let info = &env.store.list().unwrap()[0].credentials[0];
        assert_eq!(info.last_used, Some(env.now()));
        // The state of one claim does not serve another; an expired claim is refused.
        for o in others(&c) {
            assert!(m.verify("alice", &o, &st, &good).is_err());
        }
        env.advance(gate_core::challenge::TTL_SECS + gate_core::challenge::SKEW_SECS + 1);
        assert!(m.verify("alice", &c, &st, &good).is_err());
    }

    #[test]
    fn five_failures_lock_for_fifteen_minutes_across_instances() {
        let env = Env::new();
        let m = enrolled(&env);
        // A second instance over the same file stands in for the root helper.
        let helper = Password::new(
            crate::Approvers::open(env.store.path()).unwrap(),
            env.clock(),
        );
        let bad = json!({"password": "not the password"});
        let good = json!({"password": "correct horse battery"});
        for i in 0..LOCKOUT_FAILURES {
            let c = env.claim();
            let (_, st) = m.begin("alice", &c).unwrap();
            let who = if i % 2 == 0 { &m } else { &helper };
            assert!(who.verify("alice", &c, &st, &bad).is_err());
            env.advance(10);
        }
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let e = m.verify("alice", &c, &st, &good).unwrap_err().to_string();
        assert!(e.contains("too many"), "{e}");
        env.advance(LOCKOUT_SECS);
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        assert_eq!(helper.verify("alice", &c, &st, &good).unwrap(), "alice");
    }

    #[test]
    fn revoke_removes_the_password() {
        let env = Env::new();
        let m = enrolled(&env);
        assert_eq!(m.revoke("alice", None).unwrap(), 1);
        assert!(m.begin("alice", &env.claim()).is_err());
    }
}
