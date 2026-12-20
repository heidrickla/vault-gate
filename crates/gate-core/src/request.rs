//! A filed call of one operation and its lifecycle.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalogue::Kind;
use crate::policy::{MethodKind, Policy};
use crate::{Error, Result};

pub const DOMAIN: &[u8] = b"vault-gate/request/v1";
pub const MAX_REASON: usize = 2000;
/// How long a finished run's output waits for its client.
pub const OUTPUT_KEEP_SECS: u64 = 3600;
/// How long past an output's delivery time the service's record of a root run still leads to
/// the root helper's copy: the helper drops the copy at that time, or at the next call the
/// service makes (every minute while the record says the helper keeps it), well inside this.
pub const ROOT_SETTLE_SECS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Pending,
    Approved,
    Running,
    Done,
    Failed,
    Rejected,
    Withdrawn,
    Expired,
}

impl State {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            State::Done | State::Failed | State::Rejected | State::Withdrawn | State::Expired
        )
    }

    /// The transitions the lifecycle allows.
    pub fn can_become(self, next: State) -> bool {
        use State::*;
        matches!(
            (self, next),
            (Pending, Approved | Rejected | Withdrawn | Expired)
                | (Approved, Running | Withdrawn | Expired)
                | (Running, Done | Failed)
        )
    }
}

/// One approver's approval of one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub approver: String,
    pub method: MethodKind,
    pub at: u64,
    /// What the approver held for `method` when they approved (`Method::holders`): it changes
    /// when the approver is removed and added again or their credentials of the method change,
    /// so an approval never vouches for anyone who took the name or the method later.
    pub holder: String,
}

/// A script or file attached to a request, by hash. The bytes live beside the request record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

/// The longest outcome summary a record keeps, in bytes.
pub const MAX_SUMMARY_BYTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// The exit code for command and root-run operations; None for the others.
    pub exit: Option<i32>,
    /// One line for the client and the page, with secret values masked.
    pub summary: String,
    pub finished: u64,
}

impl Outcome {
    /// The outcome with its summary cut to `MAX_SUMMARY_BYTES`, so a record's metadata stays
    /// inside its budget however long the summary a run gave.
    pub fn bounded(mut self) -> Self {
        if self.summary.len() > MAX_SUMMARY_BYTES {
            let mut end = MAX_SUMMARY_BYTES - 3;
            while !self.summary.is_char_boundary(end) {
                end -= 1;
            }
            self.summary.truncate(end);
            self.summary.push_str("...");
        }
        self
    }
}

/// The holder of a service-kept output is `service:<instance>`; a root run's output stays with
/// the root helper until the client has collected it.
pub const HELD_BY_ROOT_HELPER: &str = "root-helper";

/// Where a finished run's output stands for the client that filed it. The output, its expiry and
/// this field change together, under the store's lock, by one owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    /// The output waits for its client until `until`, kept by `holder`.
    Ready { until: u64, holder: String },
    /// Handed to the client, once.
    Collected,
    /// Nobody collected it in time, and its holder dropped it.
    Expired,
}

/// Reuse: the approvals of a request that a person approved, standing for later requests of the
/// same plan until `until`. `evidence` is exactly the approvals that made the quorum, and `at`
/// is when the last of them came in; a later request reuses it only while every approval in
/// `evidence` is still held by the one who gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub plan: String,
    pub evidence: Vec<Approval>,
    pub at: u64,
    pub until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    pub operation: String,
    pub kind: Kind,
    pub client: String,
    /// The registration of the client that filed it (the client registry's id; `local` for the
    /// localhost client). A client removed and added again under the same name is another
    /// registration: it cannot read, collect, withdraw or reuse this request.
    pub registration: String,
    pub tier: String,
    pub args: BTreeMap<String, String>,
    pub reason: String,
    /// For root runs: `local` or a configured host name.
    #[serde(default)]
    pub host: Option<String>,
    /// `Plan::hash` of the plan the request was filed under. Part of the digest, so an approval
    /// names the plan it approves.
    pub plan: String,
    /// The policy of that plan: how it is approved, and who may reject it.
    pub policy: Policy,
    #[serde(default)]
    pub payloads: Vec<Payload>,
    pub created: u64,
    pub expires: u64,
    pub state: State,
    #[serde(default)]
    pub approvals: Vec<Approval>,
    #[serde(default)]
    pub rejected_by: Option<String>,
    #[serde(default)]
    pub outcome: Option<Outcome>,
    /// `digest()` at filing time; every approval proves this value.
    pub digest: String,
    /// The output's delivery, from the run's end on; None before it (and for requests that
    /// never ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Delivery>,
    /// For a request a person approved under a reuse policy: what later requests may reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<Grant>,
}

/// The part of a request fixed when it is filed: what the digest covers, and its time limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filed {
    pub id: String,
    pub operation: String,
    pub kind: Kind,
    pub client: String,
    pub registration: String,
    pub tier: String,
    pub args: BTreeMap<String, String>,
    pub reason: String,
    pub host: Option<String>,
    pub plan: String,
    pub policy: Policy,
    pub payloads: Vec<Payload>,
    pub created: u64,
    pub expires: u64,
    pub digest: String,
}

/// The part of a request that changes as it moves through its lifecycle. Every field is bounded
/// (a quorum is at most `policy::MAX_APPROVALS` approvals, a summary at most
/// `MAX_SUMMARY_BYTES`), so it fits `store::MAX_PROGRESS_BYTES` whatever was filed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub state: State,
    pub approvals: Vec<Approval>,
    pub rejected_by: Option<String>,
    pub outcome: Option<Outcome>,
    pub delivery: Option<Delivery>,
    pub grant: Option<Grant>,
}

/// What a client sends to file a request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NewRequest {
    pub operation: String,
    pub args: BTreeMap<String, String>,
    pub reason: String,
    pub host: Option<String>,
}

impl Request {
    /// SHA-256 over the domain and the canonical fields, each length-prefixed so no value can
    /// imitate a boundary. Arguments are in key order (BTreeMap).
    pub fn compute_digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        let mut field = |b: &[u8]| {
            h.update([0]);
            h.update((b.len() as u64).to_be_bytes());
            h.update(b);
        };
        field(self.id.as_bytes());
        field(self.operation.as_bytes());
        field(self.kind.name().as_bytes());
        field(self.client.as_bytes());
        field(self.created.to_string().as_bytes());
        field(self.reason.as_bytes());
        field(self.host.as_deref().unwrap_or("").as_bytes());
        field(self.plan.as_bytes());
        field(&serde_json::to_vec(&self.policy).unwrap_or_default());
        field(self.args.len().to_string().as_bytes());
        for (k, v) in &self.args {
            field(k.as_bytes());
            field(v.as_bytes());
        }
        field(self.payloads.len().to_string().as_bytes());
        for p in &self.payloads {
            field(p.name.as_bytes());
            field(p.sha256.as_bytes());
            field(p.size.to_string().as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// Whether the stored digest still matches the record (a changed record cannot be approved).
    pub fn digest_ok(&self) -> bool {
        self.digest == self.compute_digest()
    }

    /// Move to `next`, refusing a transition the lifecycle does not allow.
    pub fn transition(&mut self, next: State) -> Result<()> {
        if self.state == next {
            return Ok(());
        }
        if !self.state.can_become(next) {
            return Err(Error::Conflict(format!(
                "request {} is {:?} and cannot become {:?}",
                self.id, self.state, next
            )));
        }
        self.state = next;
        Ok(())
    }

    /// Record a run's end: the outcome (its summary bounded) and the final state.
    pub fn finish(&mut self, state: State, outcome: Outcome) -> Result<()> {
        if !matches!(state, State::Done | State::Failed) {
            return Err(Error::Invalid(format!(
                "a run ends done or failed, not {state:?}"
            )));
        }
        self.transition(state)?;
        self.outcome = Some(outcome.bounded());
        Ok(())
    }

    pub fn is_expired(&self, now: u64) -> bool {
        matches!(self.state, State::Pending | State::Approved) && now >= self.expires
    }

    /// Whether the record still promises an output its client may collect at `now`. A store
    /// never prunes such a record.
    pub fn output_waiting(&self, now: u64) -> bool {
        matches!(&self.delivery, Some(Delivery::Ready { until, .. }) if now < *until)
    }

    /// Whether a holder may still keep this record's output at `now`: one that is waiting, or
    /// one the root helper keeps until it says it dropped it (the service's record of a root run
    /// says ready until the helper's word moves it on, which the service asks for every
    /// minute). A store never prunes such a record, so the record that leads the service to the
    /// helper's copy outlives the copy; past `ROOT_SETTLE_SECS` after its delivery time it is
    /// settled in the helper whatever the record says.
    pub fn output_kept(&self, now: u64) -> bool {
        self.output_waiting(now)
            || matches!(&self.delivery, Some(Delivery::Ready { until, holder })
                if holder == HELD_BY_ROOT_HELPER && now < until.saturating_add(ROOT_SETTLE_SECS))
    }

    /// The two parts a store budgets apart.
    pub fn split(&self) -> (Filed, Progress) {
        let r = self.clone();
        (
            Filed {
                id: r.id,
                operation: r.operation,
                kind: r.kind,
                client: r.client,
                registration: r.registration,
                tier: r.tier,
                args: r.args,
                reason: r.reason,
                host: r.host,
                plan: r.plan,
                policy: r.policy,
                payloads: r.payloads,
                created: r.created,
                expires: r.expires,
                digest: r.digest,
            },
            Progress {
                state: r.state,
                approvals: r.approvals,
                rejected_by: r.rejected_by,
                outcome: r.outcome,
                delivery: r.delivery,
                grant: r.grant,
            },
        )
    }

    pub fn join(f: Filed, p: Progress) -> Request {
        Request {
            id: f.id,
            operation: f.operation,
            kind: f.kind,
            client: f.client,
            registration: f.registration,
            tier: f.tier,
            args: f.args,
            reason: f.reason,
            host: f.host,
            plan: f.plan,
            policy: f.policy,
            payloads: f.payloads,
            created: f.created,
            expires: f.expires,
            digest: f.digest,
            state: p.state,
            approvals: p.approvals,
            rejected_by: p.rejected_by,
            outcome: p.outcome,
            delivery: p.delivery,
            grant: p.grant,
        }
    }
}

#[cfg(test)]
pub(crate) fn sample() -> Request {
    let mut r = Request {
        id: "0123456789abcdef".into(),
        operation: "secret.get".into(),
        kind: Kind::SecretRead,
        client: "ci".into(),
        registration: "0123456789abcdef".into(),
        tier: "agent".into(),
        args: [("item".to_string(), "github".to_string())].into(),
        reason: "deploy".into(),
        host: None,
        plan: "0".repeat(64),
        policy: Policy::default(),
        payloads: vec![],
        created: crate::now(),
        expires: crate::now() + 86_400,
        state: State::Pending,
        approvals: vec![],
        rejected_by: None,
        outcome: None,
        digest: String::new(),
        delivery: None,
        grant: None,
    };
    r.digest = r.compute_digest();
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_binds_every_field() {
        let r = sample();
        assert!(r.digest_ok());
        let mut changed = r.clone();
        changed.args.insert("field".into(), "notes".into());
        assert!(!changed.digest_ok());
        let mut changed = r.clone();
        changed.reason = "other".into();
        assert!(!changed.digest_ok());
        let mut changed = r.clone();
        changed.host = Some("local".into());
        assert!(!changed.digest_ok());
        let mut changed = r.clone();
        changed.plan = "1".repeat(64);
        assert!(!changed.digest_ok());
        let mut changed = r.clone();
        changed.policy.approvals = 2;
        assert!(!changed.digest_ok());
        // State and approvals are not part of what is approved.
        let mut moved = r.clone();
        moved.state = State::Approved;
        assert!(moved.digest_ok());
    }

    #[test]
    fn values_cannot_imitate_boundaries() {
        let mut a = sample();
        a.args = [("a".to_string(), "b\0c".to_string())].into();
        let mut b = sample();
        b.args = [
            ("a".to_string(), "b".to_string()),
            ("c".to_string(), String::new()),
        ]
        .into();
        assert_ne!(a.compute_digest(), b.compute_digest());
    }

    #[test]
    fn lifecycle() {
        let mut r = sample();
        assert!(r.transition(State::Running).is_err());
        r.transition(State::Approved).unwrap();
        r.transition(State::Running).unwrap();
        assert!(r.transition(State::Pending).is_err());
        r.transition(State::Done).unwrap();
        assert!(r.state.is_terminal());
        assert!(r.transition(State::Failed).is_err());
    }

    #[test]
    fn expiry_and_waiting_output() {
        let mut r = sample();
        assert!(!r.is_expired(r.created));
        assert!(r.is_expired(r.expires));
        assert!(!r.output_waiting(0));
        r.delivery = Some(Delivery::Ready {
            until: 100,
            holder: "service:x".into(),
        });
        assert!(r.output_waiting(99));
        assert!(!r.output_waiting(100));
        r.delivery = Some(Delivery::Collected);
        assert!(!r.output_waiting(0));
    }

    #[test]
    fn parts_join_back_and_summaries_are_bounded() {
        let mut r = sample();
        r.state = State::Running;
        r.finish(
            State::Failed,
            Outcome {
                exit: Some(1),
                summary: "\u{e9}".repeat(MAX_SUMMARY_BYTES),
                finished: 5,
            },
        )
        .unwrap();
        let summary = &r.outcome.as_ref().unwrap().summary;
        assert!(summary.len() <= MAX_SUMMARY_BYTES && summary.ends_with("..."));
        let (f, p) = r.split();
        assert_eq!(Request::join(f, p), r);
        let mut done = sample();
        assert!(
            done.finish(State::Done, r.outcome.clone().unwrap())
                .is_err()
        );
    }
}
