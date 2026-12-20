//! The traits every replaceable part implements. They are blocking: network calls use a
//! blocking client, and the server calls them from `spawn_blocking`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Result;
use crate::challenge::Claim;
use crate::config::SecretRef;
use crate::policy::MethodKind;

/// What an approval page receives to start a method's ceremony for one claim: for a passkey the
/// WebAuthn request options, for ssh-sign the text to sign, for password and TOTP nothing more
/// than which field to show.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ceremony {
    pub method: MethodKind,
    pub data: Value,
}

/// Who an enrollment may install a credential for. The approver store decides it under its
/// lock, where the credential is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admit {
    /// The operator's own enrollment on the server: the named approver, added if absent.
    Anyone,
    /// An enrollment link: only the approver identity the link was made for (see
    /// [`Method::invite`]), so a link outlives neither the approver's removal nor a new approver
    /// under the same name; and for a first-approver link from the setup page, only while no
    /// credential was ever installed in the store.
    Link {
        approver_id: String,
        first_only: bool,
    },
}

/// An approver authentication method. One instance serves every approver; the per-approver
/// credentials live in the approver store the implementation owns (`<state_dir>/approvers.json`).
pub trait Method: Send + Sync {
    fn kind(&self) -> MethodKind;

    /// Approvers who have this method enrolled.
    fn enrolled(&self) -> Result<Vec<String>>;

    /// Each enrolled approver's holder of this method: an opaque value that changes whenever
    /// the approver is removed and added again or their credentials of this method change. An
    /// approval records it, and stands only while it is the same.
    fn holders(&self) -> Result<BTreeMap<String, String>>;

    /// Start answering `claim` as `approver`. The returned state is kept by the server until the
    /// proof arrives (it never reaches the browser unless `Ceremony` says so).
    fn begin(&self, approver: &str, claim: &Claim) -> Result<(Ceremony, Value)>;

    /// Check a proof for `claim`. On success returns the approver who proved it. Spends any
    /// one-time element (a TOTP step, a passkey counter) but not the claim's nonce, which the
    /// caller spends in the nonce ledger.
    fn verify(&self, approver: &str, claim: &Claim, state: &Value, proof: &Value)
    -> Result<String>;

    /// Start enrolling this method for `approver`: returns what the user needs (a TOTP secret
    /// and its otpauth URL, WebAuthn creation options, the SSH namespace to use) and the state.
    fn enroll_begin(&self, approver: &str, label: &str) -> Result<(Value, Value)>;

    /// Finish enrolling with the user's answer (the first TOTP code, the WebAuthn attestation,
    /// the SSH public key, the password). The credential is installed under the approver store's
    /// lock, where `admit` is checked against the store as it is then; the result says whether
    /// it was installed, was not, or may have been ([`crate::fsio::Failed`]).
    fn enroll_finish(
        &self,
        approver: &str,
        label: &str,
        state: &Value,
        answer: &Value,
        admit: Admit,
    ) -> crate::fsio::Commit;

    /// Remove one credential (by label) or all of this method's credentials for `approver`.
    fn revoke(&self, approver: &str, label: Option<&str>) -> Result<usize>;

    /// The identity an enrollment link for `approver` is bound to ([`Admit::Link`]): the
    /// approver's own, fixed when they were added, or for a name no approver has yet one kept
    /// for the name, which the approver gets when added. Removing the approver ends it. A
    /// `first_only` link is refused once the store's first credential was installed.
    fn invite(&self, approver: &str, first_only: bool) -> Result<String> {
        let _ = (approver, first_only);
        Err(crate::Error::Invalid(format!(
            "{} cannot make enrollment links",
            self.kind().name()
        )))
    }

    /// Whether an enrollment `admit` lets in would install for `approver` now: the check
    /// [`Method::enroll_finish`] makes under the approver store's lock, made on the store as it
    /// is and installing nothing. The enrollment pages ask it, to say a link no longer works
    /// before anyone starts; only `enroll_finish` decides.
    fn admits(&self, approver: &str, admit: &Admit) -> Result<()> {
        let _ = (approver, admit);
        Err(crate::Error::Invalid(format!(
            "{} cannot make enrollment links",
            self.kind().name()
        )))
    }

    /// Whether a first-approver link may still install: the store's own check, the one
    /// [`Method::enroll_finish`] and [`Method::invite`] apply to a `first_only` link.
    fn first_open(&self) -> Result<bool> {
        Ok(false)
    }
}

/// One item as a backend lists it: its name and which fields it has, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemInfo {
    pub name: String,
    pub fields: Vec<String>,
}

/// A secret store.
pub trait SecretBackend: Send + Sync {
    fn name(&self) -> &'static str;
    /// Read one field. The value is returned to the executor only.
    fn get(&self, r: &SecretRef) -> Result<String>;
    fn list(&self) -> Result<Vec<ItemInfo>>;
    /// Check the backend can be reached and unlocked, for doctor; returns a one-line summary.
    fn check(&self) -> Result<String>;
}

/// A DNS provider for ACME dns-01, CAA pinning and the DNS check.
pub trait DnsProvider: Send + Sync {
    fn name(&self) -> &'static str;
    /// Create a TXT record; returns an id to clear it with.
    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String>;
    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()>;
    /// Set the CAA records on `fqdn` to exactly these values (`0 issue "..."`).
    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()>;
    /// Current records of a type (`A`, `AAAA`, `CAA`, `TXT`) from the provider's API.
    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>>;
    /// Check credentials and zone access, for doctor.
    fn check(&self, zone_hint: &str) -> Result<String>;
}

/// A notification channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub request_id: String,
    /// Empty when the channel is configured not to include it.
    pub operation: String,
    pub client: String,
    pub url: String,
    /// `new`, `approved`, `rejected`, `done`, `failed`.
    pub event: String,
}

/// A resolver for `SecretRef`s used by plug-ins that need credentials (DNS tokens, notifier
/// tokens, EAB keys). The server builds one over the configured backend.
pub trait Secrets: Send + Sync {
    fn resolve(&self, r: &SecretRef) -> Result<String>;
}

impl<T: SecretBackend + ?Sized> Secrets for T {
    fn resolve(&self, r: &SecretRef) -> Result<String> {
        self.get(r)
    }
}

/// Provider-specific options as given in config, with a helper for required keys.
pub trait OptionsExt {
    fn required(&self, key: &str, what: &str) -> Result<&str>;
}

impl OptionsExt for BTreeMap<String, String> {
    fn required(&self, key: &str, what: &str) -> Result<&str> {
        self.get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| crate::Error::Invalid(format!("{what} needs option {key:?}")))
    }
}

/// Runs approved operations other than root runs (secret-read, secret-list, command, http).
pub trait Executor: Send + Sync {
    /// Run `req`, which is approved, as `op` says. Returns how the run ended as the executor
    /// judges it (done or failed; the service records that verdict as it is, so a command that
    /// exited 0 after its timeout fired stays failed), the outcome, and the output for the
    /// client, with every secret value the run touched masked. An error is a run that did not
    /// happen: it has no output.
    fn execute(
        &self,
        req: &crate::request::Request,
        op: &crate::catalogue::Operation,
        payloads: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(crate::request::State, crate::request::Outcome, String)>;
}

/// One approver's answer to a claim, as the root helper receives it. The helper trusts none of
/// it: it re-reads its own copy of the request, checks `claim.digest` against that copy,
/// checks the claim's time and nonce, and verifies `proof` against the root-owned approver
/// store with `state` only as the ceremony's server half.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalBundle {
    pub approver: String,
    pub method: MethodKind,
    pub claim: Claim,
    pub state: Value,
    pub proof: Value,
}

/// The service's side of root runs: everything goes through the root helper (one sudo rule),
/// which verifies approvals itself so a compromised service cannot run anything as root. The
/// helper owns a root run's whole lifecycle: approval, launch, completion and the output until
/// its client has it.
pub trait RootRunner: Send + Sync {
    /// Copy a newly filed root-run request and its payloads into the helper's own store.
    fn file(
        &self,
        req: &crate::request::Request,
        payloads: &BTreeMap<String, Vec<u8>>,
    ) -> Result<()>;
    /// Hand one approver's proof to the helper. Returns the request's state afterwards:
    /// `Pending` while the policy needs more approvers, `Running` once the run is launched,
    /// `Failed` when it could not be.
    fn approve(&self, request_id: &str, bundle: &ApprovalBundle) -> Result<crate::request::State>;
    fn reject(&self, request_id: &str, bundle: &ApprovalBundle) -> Result<()>;
    fn withdraw(&self, request_id: &str) -> Result<()>;
    /// Where the helper has the request now. It changes nothing. A request the helper holds no
    /// copy of is `Error::NotFound`.
    fn status(&self, request_id: &str) -> Result<RootStatus>;
    /// The kept output of a finished run while it waits for its client (`None` once it was
    /// delivered or expired). It changes nothing.
    fn output(&self, request_id: &str) -> Result<Option<String>>;
    /// The client has the output: the helper drops its copy.
    fn ack(&self, request_id: &str) -> Result<()>;
}

/// A root run as the helper reports it. The service's record of the request only follows this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootStatus {
    pub state: crate::request::State,
    /// Once the run has finished.
    pub outcome: Option<crate::request::Outcome>,
    /// Once the run has finished: whether its output waits, and until when.
    pub delivery: Option<crate::request::Delivery>,
}
