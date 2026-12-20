//! click: the approver presses Approve. It proves only that someone who can reach the approval
//! page pressed the button; the server restricts which networks may reach it.

use std::sync::Arc;

use gate_core::challenge::Claim;
use gate_core::fsio::Commit;
use gate_core::plugin::{Admit, Ceremony, Method};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use serde_json::{Value, json};

use crate::store::Approvers;
use crate::{Clock, bound_state, check_bound, field};

pub(crate) struct Click {
    store: Arc<Approvers>,
    clock: Clock,
}

impl Click {
    pub(crate) fn new(store: Arc<Approvers>, clock: Clock) -> Self {
        Self { store, clock }
    }
}

impl Method for Click {
    fn kind(&self) -> MethodKind {
        MethodKind::Click
    }

    /// Every approver can click.
    fn enrolled(&self) -> Result<Vec<String>> {
        Ok(self.store.list()?.into_iter().map(|a| a.name).collect())
    }

    fn holders(&self) -> Result<std::collections::BTreeMap<String, String>> {
        self.store.holders(MethodKind::Click)
    }

    fn begin(&self, approver: &str, claim: &Claim) -> Result<(Ceremony, Value)> {
        self.store.load()?.get(approver)?;
        Ok((
            Ceremony {
                method: MethodKind::Click,
                data: json!({}),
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
        check_bound(approver, claim, state, (self.clock)())?;
        let named = field(proof, "approver", 64)?;
        if named != approver {
            return Err(Error::Refused(
                "the approval names a different approver".into(),
            ));
        }
        self.store.load()?.get(approver)?;
        Ok(approver.to_string())
    }

    fn enroll_begin(&self, _approver: &str, _label: &str) -> Result<(Value, Value)> {
        Ok((
            json!({"note": "click needs no credential; the approver only has to exist"}),
            Value::Null,
        ))
    }

    /// Adds the approver if they do not exist yet.
    fn enroll_finish(
        &self,
        approver: &str,
        _label: &str,
        _state: &Value,
        _answer: &Value,
        admit: Admit,
    ) -> Commit {
        let now = (self.clock)();
        self.store.install(approver, admit, now, |_| Ok(()))
    }

    fn revoke(&self, approver: &str, _label: Option<&str>) -> Result<usize> {
        Err(Error::Invalid(format!(
            "click holds no credential to remove; take click out of the policy, or remove the approver {approver:?}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    #[test]
    fn click_needs_an_existing_approver_and_the_bound_state() {
        let env = Env::new();
        let m = Click::new(env.store.clone(), env.clock());
        let c = env.claim();
        assert!(m.begin("alice", &c).is_err());
        m.enroll_finish("alice", "", &Value::Null, &Value::Null, Admit::Anyone)
            .unwrap();
        assert_eq!(m.enrolled().unwrap(), ["alice"]);
        let (cer, st) = m.begin("alice", &c).unwrap();
        assert_eq!(cer.method, MethodKind::Click);
        let proof = json!({"approver": "alice"});
        assert_eq!(m.verify("alice", &c, &st, &proof).unwrap(), "alice");
        // Another approver's name, another claim, or no state are refused.
        assert!(
            m.verify("alice", &c, &st, &json!({"approver": "bob"}))
                .is_err()
        );
        for o in others(&c) {
            assert!(m.verify("alice", &o, &st, &proof).is_err());
        }
        assert!(m.verify("alice", &c, &Value::Null, &proof).is_err());
        // An expired claim is refused.
        env.advance(gate_core::challenge::TTL_SECS + gate_core::challenge::SKEW_SECS + 1);
        assert!(m.verify("alice", &c, &st, &proof).is_err());
        assert!(m.revoke("alice", None).is_err());
    }

    #[test]
    fn a_removed_approver_cannot_click() {
        let env = Env::new();
        let m = Click::new(env.store.clone(), env.clock());
        env.store.add("alice").unwrap();
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        env.store.remove("alice").unwrap();
        assert!(
            m.verify("alice", &c, &st, &json!({"approver": "alice"}))
                .is_err()
        );
    }
}
