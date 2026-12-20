//! passkey: WebAuthn with user verification required. The WebAuthn challenge is the claim's
//! challenge, so the authenticator's signature names the request, its digest and the action.
//!
//! webauthn-rs generates a random challenge inside `start_passkey_authentication`;
//! [`bound_request`] replaces it with the claim's in both the options sent to the browser and the
//! server-side state, and reads the state back to prove the replacement took. Everything else
//! (signature, origin, RP id hash, user verification, counter) is webauthn-rs's check. `verify`
//! rebuilds the state from the store's own credentials, so the state the server kept is only
//! compared, never trusted.

use std::sync::Arc;
use std::time::Duration;

use gate_core::challenge::{Claim, TTL_SECS};
use gate_core::config::Config;
use gate_core::fsio::Commit;
use gate_core::plugin::{Admit, Ceremony, Method};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use serde_json::{Value, json};
use webauthn_rs::prelude::{
    Base64UrlSafeData, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Url, Uuid, Webauthn, WebauthnBuilder,
};

use crate::store::{Approvers, Secret, StoreFile};
use crate::{Clock, bound_state, check_bound};

const RP_NAME: &str = "vault-gate";
/// Largest assertion or attestation read.
const MAX_PROOF_BYTES: usize = 64 * 1024;

/// The relying party: id `cfg.public_host()`, origin `cfg.public_url()`.
pub(crate) fn webauthn(cfg: &Config) -> std::result::Result<Webauthn, String> {
    let origin = Url::parse(&cfg.public_url()).map_err(|e| format!("public URL: {e}"))?;
    WebauthnBuilder::new(&cfg.public_host(), &origin)
        .map_err(|e| format!("passkeys need a host name in server.public_url: {e}"))?
        .rp_name(RP_NAME)
        .timeout(Duration::from_secs(TTL_SECS))
        .build()
        .map_err(|e| format!("webauthn: {e}"))
}

fn state_challenge(state: &Value) -> Result<Vec<u8>> {
    let slot = state
        .get("ast")
        .and_then(|a| a.get("challenge"))
        .ok_or_else(|| {
            Error::Invalid("webauthn state has no ast.challenge; the crate's layout changed".into())
        })?;
    let held: Base64UrlSafeData = serde_json::from_value(slot.clone())
        .map_err(|e| Error::Invalid(format!("webauthn state challenge: {e}")))?;
    Ok(held.to_vec())
}

/// Authentication options and state whose challenge is `challenge` rather than a random one.
pub(crate) fn bound_request(
    wa: &Webauthn,
    keys: &[Passkey],
    challenge: &[u8; 32],
) -> Result<(RequestChallengeResponse, PasskeyAuthentication)> {
    if keys.is_empty() {
        return Err(Error::NotFound("no passkey is enrolled".into()));
    }
    let (mut rcr, state) = wa
        .start_passkey_authentication(keys)
        .map_err(|e| Error::Invalid(format!("webauthn: {e}")))?;
    let ours = Base64UrlSafeData::from(challenge.to_vec());
    rcr.public_key.challenge = ours.clone();

    let bad = |e: serde_json::Error| Error::Invalid(format!("webauthn state: {e}"));
    let mut v = serde_json::to_value(&state).map_err(bad)?;
    let slot = v
        .get_mut("ast")
        .and_then(|a| a.get_mut("challenge"))
        .ok_or_else(|| {
            Error::Invalid("webauthn state has no ast.challenge; the crate's layout changed".into())
        })?;
    if !slot.is_string() {
        return Err(Error::Invalid(
            "webauthn state challenge is not a string; the crate's layout changed".into(),
        ));
    }
    *slot = serde_json::to_value(&ours).map_err(bad)?;
    let state: PasskeyAuthentication = serde_json::from_value(v).map_err(bad)?;

    // Read it back: the state must now hold exactly our bytes.
    let check = serde_json::to_value(&state).map_err(bad)?;
    if state_challenge(&check)? != challenge.as_slice() {
        return Err(Error::Invalid("challenge replacement did not take".into()));
    }
    Ok((rcr, state))
}

fn credential_value(v: &Value) -> Result<&Value> {
    let inner = v.get("credential").unwrap_or(v);
    if serde_json::to_vec(inner)
        .map(|b| b.len())
        .unwrap_or(usize::MAX)
        > MAX_PROOF_BYTES
    {
        return Err(Error::Invalid("the passkey response is too large".into()));
    }
    Ok(inner)
}

/// Store a registered passkey for `approver`. A credential already enrolled for any approver is
/// refused, so one passkey cannot count as two approvers.
fn add_passkey(
    s: &mut StoreFile,
    approver: &str,
    label: &str,
    user_id: &str,
    key: Passkey,
    now: u64,
) -> Result<()> {
    let id = hex::encode(key.cred_id().as_slice());
    let taken = s.approvers.iter().find(|(_, r)| {
        r.credentials.iter().any(
            |c| matches!(&c.secret, Secret::Passkey { credential_id, .. } if *credential_id == id),
        )
    });
    if let Some((who, _)) = taken {
        return Err(Error::Conflict(format!(
            "this passkey is already enrolled for {who}; one passkey cannot stand for two approvers"
        )));
    }
    let rec = s.get_mut(approver)?;
    if rec.user_id.is_empty() {
        rec.user_id = user_id.to_string();
    }
    let secret = Secret::Passkey {
        credential_id: id,
        passkey: Box::new(key),
        counter: 0,
    };
    rec.push(label, now, secret).map(drop)
}

pub(crate) struct PasskeyMethod {
    store: Arc<Approvers>,
    clock: Clock,
    webauthn: std::result::Result<Webauthn, String>,
}

impl PasskeyMethod {
    pub(crate) fn new(cfg: &Config, store: Arc<Approvers>, clock: Clock) -> Self {
        // A public URL that cannot be a WebAuthn origin (an IP address) leaves passkeys
        // unavailable with a clear error rather than stopping the other methods.
        Self {
            store,
            clock,
            webauthn: webauthn(cfg),
        }
    }

    fn wa(&self) -> Result<&Webauthn> {
        self.webauthn
            .as_ref()
            .map_err(|e| Error::Invalid(e.clone()))
    }
}

fn keys_of(rec: &crate::store::ApproverRecord) -> Vec<Passkey> {
    rec.credentials
        .iter()
        .filter_map(|c| match &c.secret {
            Secret::Passkey { passkey, .. } => Some((**passkey).clone()),
            _ => None,
        })
        .collect()
}

impl Method for PasskeyMethod {
    fn kind(&self) -> MethodKind {
        MethodKind::Passkey
    }

    fn enrolled(&self) -> Result<Vec<String>> {
        let s = self.store.load()?;
        Ok(s.approvers
            .iter()
            .filter(|(_, r)| r.of_kind(MethodKind::Passkey).next().is_some())
            .map(|(n, _)| n.clone())
            .collect())
    }

    fn holders(&self) -> Result<std::collections::BTreeMap<String, String>> {
        self.store.holders(MethodKind::Passkey)
    }

    /// The ceremony is the WebAuthn request options (`{"publicKey": {...}}`) with the claim's
    /// challenge; the state adds the serialised authentication state.
    fn begin(&self, approver: &str, claim: &Claim) -> Result<(Ceremony, Value)> {
        let wa = self.wa()?;
        let s = self.store.load()?;
        let keys = keys_of(s.get(approver)?);
        if keys.is_empty() {
            return Err(Error::NotFound(format!(
                "{approver} has no passkey enrolled"
            )));
        }
        let (rcr, auth) = bound_request(wa, &keys, &claim.challenge())?;
        let bad = |e: serde_json::Error| Error::Invalid(format!("webauthn: {e}"));
        let mut state = bound_state(approver, claim);
        state["authentication"] = serde_json::to_value(&auth).map_err(bad)?;
        Ok((
            Ceremony {
                method: MethodKind::Passkey,
                data: serde_json::to_value(&rcr).map_err(bad)?,
            },
            state,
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
        let challenge = claim.challenge();
        let kept = state.get("authentication").ok_or_else(|| {
            Error::Refused("the passkey state is missing; reload the page".into())
        })?;
        if state_challenge(kept)? != challenge.as_slice() {
            return Err(Error::Refused(
                "the passkey challenge does not belong to this request; reload the page".into(),
            ));
        }
        let assertion: PublicKeyCredential =
            serde_json::from_value(credential_value(proof)?.clone())
                .map_err(|e| Error::Invalid(format!("malformed passkey assertion: {e}")))?;
        let wa = self.wa()?;
        self.store.modify(|s| {
            let rec = match s.get_mut(approver) {
                Ok(r) => r,
                Err(e) => return (Err(e), false),
            };
            // The state checked against is rebuilt from the store under the lock, so it holds
            // the latest counters and only this approver's credentials.
            let (_, fresh) = match bound_request(wa, &keys_of(rec), &challenge) {
                Ok(x) => x,
                Err(e) => return (Err(e), false),
            };
            let res = match wa.finish_passkey_authentication(&assertion, &fresh) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        Err(Error::Refused(format!("passkey assertion refused: {e}"))),
                        false,
                    );
                }
            };
            if !res.user_verified() {
                return (
                    Err(Error::Refused(
                        "the passkey did not verify the user (no PIN or biometric)".into(),
                    )),
                    false,
                );
            }
            let id = hex::encode(res.cred_id().as_slice());
            let Some(cred) = rec.credentials.iter_mut().find(
                |c| matches!(&c.secret, Secret::Passkey { credential_id, .. } if *credential_id == id),
            ) else {
                return (
                    Err(Error::Refused("that passkey is not enrolled".into())),
                    false,
                );
            };
            let Secret::Passkey {
                passkey, counter, ..
            } = &mut cred.secret
            else {
                return (Err(Error::Refused("that passkey is not enrolled".into())), false);
            };
            if *counter > 0 && res.counter() <= *counter {
                return (
                    Err(Error::Refused(
                        "the passkey's signature counter went backwards; it may have been cloned"
                            .into(),
                    )),
                    false,
                );
            }
            passkey.update_credential(&res);
            *counter = (*counter).max(res.counter());
            cred.last_used = Some(now);
            (Ok(approver.to_string()), true)
        })
    }

    /// Returns the WebAuthn creation options (`{"publicKey": {...}}`); the state holds the
    /// registration state and the WebAuthn user handle.
    fn enroll_begin(&self, approver: &str, _label: &str) -> Result<(Value, Value)> {
        crate::store::check_name(approver)?;
        let wa = self.wa()?;
        let s = self.store.load()?;
        // The WebAuthn user handle is the approver's identity, or the one kept for the name a
        // link was made for, which the approver gets when this enrollment adds them.
        let user_id = match s.identity(approver).filter(|id| !id.is_empty()) {
            Some(id) => {
                Uuid::parse_str(id).map_err(|e| Error::Invalid(format!("stored user id: {e}")))?
            }
            None => Uuid::new_v4(),
        };
        let exclude = s
            .approvers
            .get(approver)
            .map(|r| keys_of(r).iter().map(|k| k.cred_id().clone()).collect())
            .unwrap_or_default();
        let (ccr, reg) = wa
            .start_passkey_registration(user_id, approver, approver, Some(exclude))
            .map_err(|e| Error::Invalid(format!("webauthn: {e}")))?;
        let bad = |e: serde_json::Error| Error::Invalid(format!("webauthn: {e}"));
        Ok((
            serde_json::to_value(&ccr).map_err(bad)?,
            json!({
                "approver": approver,
                "user_id": user_id.to_string(),
                "registration": serde_json::to_value(&reg).map_err(bad)?,
            }),
        ))
    }

    /// Finishes with the browser's attestation (`RegisterPublicKeyCredential`, or that object
    /// under `credential`).
    fn enroll_finish(
        &self,
        approver: &str,
        label: &str,
        state: &Value,
        answer: &Value,
        admit: Admit,
    ) -> Commit {
        if state.get("approver").and_then(Value::as_str) != Some(approver) {
            return Err(Error::Refused(
                "this enrollment was started for a different approver".into(),
            )
            .into());
        }
        let wa = self.wa()?;
        let reg: PasskeyRegistration = serde_json::from_value(
            state
                .get("registration")
                .cloned()
                .ok_or_else(|| Error::Invalid("enrollment state has no registration".into()))?,
        )
        .map_err(|e| Error::Invalid(format!("enrollment state: {e}")))?;
        let user_id = crate::field(state, "user_id", 64)?.to_string();
        let rsp: RegisterPublicKeyCredential =
            serde_json::from_value(credential_value(answer)?.clone())
                .map_err(|e| Error::Invalid(format!("malformed passkey attestation: {e}")))?;
        let key = wa
            .finish_passkey_registration(&rsp, &reg)
            .map_err(|e| Error::Refused(format!("passkey registration refused: {e}")))?;
        let now = (self.clock)();
        self.store.install(approver, admit, now, |s| {
            add_passkey(s, approver, label, &user_id, key, now)
        })
    }

    fn revoke(&self, approver: &str, label: Option<&str>) -> Result<usize> {
        crate::revoke_kind(&self.store, approver, MethodKind::Passkey, label)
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
    use crate::testutil::*;
    use webauthn_authenticator_rs::WebauthnAuthenticator;
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;
    use webauthn_rs::prelude::CreationChallengeResponse;

    /// A software authenticator standing in for a phone.
    struct Phone {
        auth: WebauthnAuthenticator<SoftPasskey>,
        origin: Url,
    }

    impl Phone {
        fn new(env: &Env) -> Self {
            Self {
                auth: WebauthnAuthenticator::new(SoftPasskey::new(true)),
                origin: Url::parse(&env.cfg.public_url()).unwrap(),
            }
        }

        fn enroll(&mut self, m: &PasskeyMethod, approver: &str, label: &str) -> Result<()> {
            let (opts, st) = m.enroll_begin(approver, label)?;
            let ccr: CreationChallengeResponse = serde_json::from_value(opts).unwrap();
            let rsp = self.auth.do_registration(self.origin.clone(), ccr).unwrap();
            Ok(m.enroll_finish(
                approver,
                label,
                &st,
                &serde_json::to_value(&rsp).unwrap(),
                Admit::Anyone,
            )?)
        }

        fn sign(&mut self, ceremony: &Ceremony) -> Value {
            let rcr: RequestChallengeResponse =
                serde_json::from_value(ceremony.data.clone()).unwrap();
            let a = self
                .auth
                .do_authentication(self.origin.clone(), rcr)
                .unwrap();
            serde_json::to_value(&a).unwrap()
        }
    }

    fn setup() -> (Env, PasskeyMethod, Phone) {
        let env = Env::new();
        let m = PasskeyMethod::new(&env.cfg, env.store.clone(), env.clock());
        let mut phone = Phone::new(&env);
        phone.enroll(&m, "alice", "phone").unwrap();
        (env, m, phone)
    }

    #[test]
    fn the_request_options_carry_the_claims_challenge() {
        let (env, m, _) = setup();
        let c = env.claim();
        let (cer, st) = m.begin("alice", &c).unwrap();
        let rcr: RequestChallengeResponse = serde_json::from_value(cer.data).unwrap();
        assert_eq!(
            rcr.public_key.challenge.as_slice(),
            c.challenge().as_slice()
        );
        assert_eq!(
            state_challenge(&st["authentication"]).unwrap(),
            c.challenge()
        );
        assert_eq!(rcr.public_key.rp_id, "gate.example.com");
    }

    #[test]
    fn a_signature_approves_its_claim_only() {
        let (env, m, mut phone) = setup();
        assert_eq!(m.enrolled().unwrap(), ["alice"]);
        let c = env.claim();
        let (cer, st) = m.begin("alice", &c).unwrap();
        let sig = phone.sign(&cer);
        // Another digest, the other action, another request or another nonce: refused, both
        // with the original state and with a state begun for that claim.
        for o in others(&c) {
            assert!(m.verify("alice", &o, &st, &sig).is_err());
            let (_, st_o) = m.begin("alice", &o).unwrap();
            let e = m.verify("alice", &o, &st_o, &sig).unwrap_err();
            assert!(matches!(e, Error::Refused(_)), "{e}");
        }
        assert_eq!(m.verify("alice", &c, &st, &sig).unwrap(), "alice");
        let info = &env.store.list().unwrap()[0].credentials[0];
        assert_eq!(
            (info.method, info.last_used),
            (MethodKind::Passkey, Some(env.now()))
        );
    }

    #[test]
    fn a_state_whose_challenge_was_swapped_is_refused() {
        let (env, m, mut phone) = setup();
        let c = env.claim();
        let (cer, mut st) = m.begin("alice", &c).unwrap();
        let sig = phone.sign(&cer);
        let (_, other) = m.begin("alice", &others(&c)[0]).unwrap();
        st["authentication"] = other["authentication"].clone();
        assert!(m.verify("alice", &c, &st, &sig).is_err());
    }

    #[test]
    fn an_expired_claim_is_refused() {
        let (env, m, mut phone) = setup();
        let c = env.claim();
        let (cer, st) = m.begin("alice", &c).unwrap();
        let sig = phone.sign(&cer);
        env.advance(TTL_SECS + gate_core::challenge::SKEW_SECS + 1);
        assert!(m.verify("alice", &c, &st, &sig).is_err());
    }

    #[test]
    fn a_counter_that_goes_backwards_is_refused() {
        let (env, m, mut phone) = setup();
        let c1 = env.claim();
        let (cer1, st1) = m.begin("alice", &c1).unwrap();
        let sig1 = phone.sign(&cer1); // counter 1
        let c2 = env.claim();
        let (cer2, st2) = m.begin("alice", &c2).unwrap();
        let sig2 = phone.sign(&cer2); // counter 2
        m.verify("alice", &c2, &st2, &sig2).unwrap();
        let e = m.verify("alice", &c1, &st1, &sig1).unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e}");
        // The same assertion twice is refused as well.
        assert!(m.verify("alice", &c2, &st2, &sig2).is_err());
        let s = env.store.load().unwrap();
        let Secret::Passkey { counter, .. } = &s.get("alice").unwrap().credentials[0].secret else {
            panic!("not a passkey");
        };
        assert_eq!(*counter, 2);
    }

    #[test]
    fn another_approvers_passkey_is_refused() {
        let (env, m, _) = setup();
        let mut bobs = Phone::new(&env);
        bobs.enroll(&m, "bob", "").unwrap();
        let c = env.claim();
        let (cer, _) = m.begin("bob", &c).unwrap();
        let sig = bobs.sign(&cer);
        let (_, st_alice) = m.begin("alice", &c).unwrap();
        assert!(m.verify("alice", &c, &st_alice, &sig).is_err());
    }

    #[test]
    fn a_passkey_cannot_be_enrolled_twice_or_from_another_origin() {
        let (env, m, mut phone) = setup();
        // A second passkey for the same approver is fine.
        phone.enroll(&m, "alice", "again").unwrap();
        // The same credential for another approver, or again for alice, is refused.
        let mut store = env.store.load().unwrap();
        let Secret::Passkey { passkey, .. } = &store.get("alice").unwrap().credentials[0].secret
        else {
            panic!("not a passkey");
        };
        let dup = (**passkey).clone();
        for who in ["bob", "alice"] {
            let r = add_passkey(&mut store, who, "dup", "", dup.clone(), env.now());
            assert!(matches!(r, Err(Error::Conflict(_))));
        }
        let mut evil = Phone::new(&env);
        evil.origin = Url::parse("https://gate.example.net").unwrap();
        let (opts, st) = m.enroll_begin("carol", "").unwrap();
        let ccr: CreationChallengeResponse = serde_json::from_value(opts).unwrap();
        if let Ok(rsp) = evil.auth.do_registration(evil.origin.clone(), ccr) {
            assert!(
                m.enroll_finish(
                    "carol",
                    "",
                    &st,
                    &serde_json::to_value(&rsp).unwrap(),
                    Admit::Anyone
                )
                .is_err()
            );
        }
        // Finishing with a state begun for another approver is refused.
        let (opts, st) = m.enroll_begin("dave", "").unwrap();
        let ccr: CreationChallengeResponse = serde_json::from_value(opts).unwrap();
        let rsp = Phone::new(&env)
            .auth
            .do_registration(phone.origin.clone(), ccr)
            .unwrap();
        assert!(
            m.enroll_finish(
                "erin",
                "",
                &st,
                &serde_json::to_value(&rsp).unwrap(),
                Admit::Anyone
            )
            .is_err()
        );
        assert_eq!(m.enrolled().unwrap(), ["alice"]);
    }

    #[test]
    fn an_ip_address_public_url_disables_passkeys_only() {
        let mut env = Env::new();
        env.cfg.server.public_url = "https://192.0.2.10:8443".into();
        let ms = crate::methods_with_clock(&env.cfg, env.store.clone(), env.clock()).unwrap();
        assert_eq!(ms.len(), 5);
        if webauthn(&env.cfg).is_err() {
            assert!(ms[3].enroll_begin("alice", "").is_err());
        }
    }

    #[test]
    fn revoke_by_label() {
        let (env, m, _) = setup();
        let mut second = Phone::new(&env);
        second.enroll(&m, "alice", "key").unwrap();
        assert!(m.revoke("alice", Some("nope")).is_err());
        assert_eq!(m.revoke("alice", Some("key")).unwrap(), 1);
        assert_eq!(m.revoke("alice", None).unwrap(), 1);
        assert!(m.begin("alice", &env.claim()).is_err());
    }
}
