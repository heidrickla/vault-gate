//! ssh-sign: the approver signs the claim's signing text with `ssh-keygen -Y sign -n vault-gate`
//! and pastes the signature. It is verified here, in Rust, against the approver's enrolled
//! OpenSSH public keys, over exactly `claim.signing_text()`.

use std::sync::Arc;

use gate_core::challenge::Claim;
use gate_core::fsio::Commit;
use gate_core::plugin::{Admit, Ceremony, Method};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use serde_json::{Value, json};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PublicKey, SshSig};

use crate::store::{Approvers, Secret};
use crate::{Clock, bound_state, check_bound, field};

/// The SSHSIG namespace every vault-gate signature uses.
pub const SSH_NAMESPACE: &str = "vault-gate";
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
const MAX_KEY_BYTES: usize = 8 * 1024;

const ALGORITHMS: [&str; 4] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

fn allowed(alg: &Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::Ed25519
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256
            }
            | Algorithm::SkEd25519
            | Algorithm::SkEcdsaSha2NistP256
    )
}

/// Where ssh-keygen puts a key of this algorithm by default, for the command shown.
fn default_key_path(alg: &Algorithm) -> &'static str {
    match alg {
        Algorithm::Ecdsa { .. } => "~/.ssh/id_ecdsa",
        Algorithm::SkEd25519 => "~/.ssh/id_ed25519_sk",
        Algorithm::SkEcdsaSha2NistP256 => "~/.ssh/id_ecdsa_sk",
        _ => "~/.ssh/id_ed25519",
    }
}

/// The command that signs `claim` with the key at `key_path`. It feeds ssh-keygen exactly
/// `claim.signing_text()` (one line ending in a newline); the text is only letters, digits and
/// spaces, so the single quotes need no escaping.
pub fn ssh_sign_command(claim: &Claim, key_path: &str) -> String {
    let text = claim.signing_text();
    format!(
        "printf '%s\\n' '{}' | ssh-keygen -Y sign -n {SSH_NAMESPACE} -f {key_path}",
        text.trim_end_matches('\n')
    )
}

pub(crate) fn parse_public_key(line: &str) -> Result<PublicKey> {
    if line.len() > MAX_KEY_BYTES {
        return Err(Error::Invalid("the public key is too long".into()));
    }
    let key = PublicKey::from_openssh(line.trim())
        .map_err(|e| Error::Invalid(format!("not an OpenSSH public key: {e}")))?;
    if !allowed(&key.algorithm()) {
        return Err(Error::Invalid(format!(
            "{} keys are not accepted; use one of {}",
            key.algorithm(),
            ALGORITHMS.join(", ")
        )));
    }
    Ok(key)
}

/// Verify `armored` as an SSHSIG by one of `keys` over `msg` in the vault-gate namespace.
/// Returns the index of the key that made it.
pub(crate) fn verify_signature(keys: &[PublicKey], msg: &[u8], armored: &str) -> Result<usize> {
    let sig = SshSig::from_pem(armored.trim().as_bytes())
        .map_err(|e| Error::Invalid(format!("not an SSH signature: {e}")))?;
    if sig.namespace() != SSH_NAMESPACE {
        return Err(Error::Refused(format!(
            "the signature is for namespace {:?}; sign with -n {SSH_NAMESPACE}",
            sig.namespace()
        )));
    }
    if !matches!(sig.hash_alg(), HashAlg::Sha256 | HashAlg::Sha512) {
        return Err(Error::Refused("unsupported signature hash".into()));
    }
    let i = keys
        .iter()
        .position(|k| k.key_data() == sig.public_key())
        .ok_or_else(|| {
            Error::Refused("the signing key is not enrolled for this approver".into())
        })?;
    keys[i]
        .verify(SSH_NAMESPACE, msg, &sig)
        .map_err(|_| Error::Refused("the SSH signature does not match this request".into()))?;
    Ok(i)
}

pub(crate) struct SshSign {
    store: Arc<Approvers>,
    clock: Clock,
}

impl SshSign {
    pub(crate) fn new(store: Arc<Approvers>, clock: Clock) -> Self {
        Self { store, clock }
    }
}

/// The approver's keys with the index of each in `credentials`.
fn keys_of(rec: &crate::store::ApproverRecord) -> Result<Vec<(usize, PublicKey, String)>> {
    rec.credentials
        .iter()
        .enumerate()
        .filter_map(|(i, c)| match &c.secret {
            Secret::SshSign { public_key } => {
                Some(parse_public_key(public_key).map(|k| (i, k, c.label.clone())))
            }
            _ => None,
        })
        .collect()
}

impl Method for SshSign {
    fn kind(&self) -> MethodKind {
        MethodKind::SshSign
    }

    fn enrolled(&self) -> Result<Vec<String>> {
        let s = self.store.load()?;
        Ok(s.approvers
            .iter()
            .filter(|(_, r)| r.of_kind(MethodKind::SshSign).next().is_some())
            .map(|(n, _)| n.clone())
            .collect())
    }

    fn holders(&self) -> Result<std::collections::BTreeMap<String, String>> {
        self.store.holders(MethodKind::SshSign)
    }

    /// The ceremony carries the text to sign, the command that signs it, and the enrolled
    /// keys' labels and fingerprints.
    fn begin(&self, approver: &str, claim: &Claim) -> Result<(Ceremony, Value)> {
        let s = self.store.load()?;
        let keys = keys_of(s.get(approver)?)?;
        let Some((_, first, _)) = keys.first() else {
            return Err(Error::NotFound(format!(
                "{approver} has no SSH key enrolled"
            )));
        };
        let listed: Vec<Value> = keys
            .iter()
            .map(|(_, k, label)| {
                json!({
                    "label": label,
                    "algorithm": k.algorithm().as_str(),
                    "fingerprint": k.fingerprint(HashAlg::Sha256).to_string(),
                })
            })
            .collect();
        Ok((
            Ceremony {
                method: MethodKind::SshSign,
                data: json!({
                    "text": claim.signing_text(),
                    "namespace": SSH_NAMESPACE,
                    "command": ssh_sign_command(claim, default_key_path(&first.algorithm())),
                    "keys": listed,
                }),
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
        let armored = field(proof, "signature", MAX_SIGNATURE_BYTES)?;
        let text = claim.signing_text();
        self.store.modify(|s| {
            let rec = match s.get_mut(approver) {
                Ok(r) => r,
                Err(e) => return (Err(e), false),
            };
            let keys = match keys_of(rec) {
                Ok(k) => k,
                Err(e) => return (Err(e), false),
            };
            let pks: Vec<PublicKey> = keys.iter().map(|(_, k, _)| k.clone()).collect();
            match verify_signature(&pks, text.as_bytes(), armored) {
                Ok(i) => {
                    rec.credentials[keys[i].0].last_used = Some(now);
                    (Ok(approver.to_string()), true)
                }
                Err(e) => (Err(e), false),
            }
        })
    }

    fn enroll_begin(&self, approver: &str, _label: &str) -> Result<(Value, Value)> {
        crate::store::check_name(approver)?;
        Ok((
            json!({
                "namespace": SSH_NAMESPACE,
                "algorithms": ALGORITHMS,
                "answer": "the public key line, e.g. the contents of ~/.ssh/id_ed25519.pub",
            }),
            json!({"approver": approver}),
        ))
    }

    /// Stores the public key in `answer.public_key`. A key already enrolled for any approver is
    /// refused, so one key cannot count as two approvers.
    fn enroll_finish(
        &self,
        approver: &str,
        label: &str,
        state: &Value,
        answer: &Value,
        admit: Admit,
    ) -> Commit {
        if !state.is_null() && state.get("approver").and_then(Value::as_str) != Some(approver) {
            return Err(Error::Refused(
                "this enrollment was started for a different approver".into(),
            )
            .into());
        }
        let key = parse_public_key(field(answer, "public_key", MAX_KEY_BYTES)?)?;
        let mut canonical = key.clone();
        canonical.set_comment("");
        let line = canonical
            .to_openssh()
            .map_err(|e| Error::Invalid(format!("public key: {e}")))?;
        let comment = key.comment().as_str().unwrap_or_default();
        let label = if label.is_empty() && crate::store::check_label(comment).is_ok() {
            comment
        } else {
            label
        };
        let now = (self.clock)();
        self.store.install(approver, admit, now, |s| {
            let taken = s.approvers.iter().find(|(_, r)| {
                r.credentials.iter().any(|c| match &c.secret {
                    Secret::SshSign { public_key } => PublicKey::from_openssh(public_key)
                        .is_ok_and(|k| k.key_data() == key.key_data()),
                    _ => false,
                })
            });
            if let Some((who, _)) = taken {
                return Err(Error::Conflict(format!(
                    "this SSH key is already enrolled for {who}; one key cannot stand for two approvers"
                )));
            }
            let rec = s.get_mut(approver)?;
            rec.push(label, now, Secret::SshSign { public_key: line })
                .map(drop)
        })
    }

    fn revoke(&self, approver: &str, label: Option<&str>) -> Result<usize> {
        crate::revoke_kind(&self.store, approver, MethodKind::SshSign, label)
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
    use crate::sshsign_fixtures as fixtures;
    use crate::testutil::*;
    use gate_core::challenge::Action;
    use gate_core::fsio::Failed;
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::{LineEnding, PrivateKey};

    fn key(seed: u8) -> PrivateKey {
        let mut k = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
        k.set_comment("alice@laptop");
        k
    }

    fn sign(k: &PrivateKey, ns: &str, msg: &str) -> String {
        k.sign(ns, HashAlg::Sha512, msg.as_bytes())
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
    }

    fn setup() -> (Env, SshSign, PrivateKey) {
        let env = Env::new();
        let m = SshSign::new(env.store.clone(), env.clock());
        let k = key(7);
        let (_, st) = m.enroll_begin("alice", "").unwrap();
        m.enroll_finish(
            "alice",
            "",
            &st,
            &json!({"public_key": k.public_key().to_openssh().unwrap()}),
            Admit::Anyone,
        )
        .unwrap();
        (env, m, k)
    }

    #[test]
    fn a_signature_approves_its_claim_only() {
        let (env, m, k) = setup();
        assert_eq!(m.enrolled().unwrap(), ["alice"]);
        assert_eq!(
            env.store.list().unwrap()[0].credentials[0].label,
            "alice@laptop"
        );
        let c = env.claim();
        let (cer, st) = m.begin("alice", &c).unwrap();
        assert_eq!(cer.data["text"], c.signing_text());
        let sig = json!({"signature": sign(&k, SSH_NAMESPACE, &c.signing_text())});
        for o in others(&c) {
            assert!(m.verify("alice", &o, &st, &sig).is_err());
            let (_, st_o) = m.begin("alice", &o).unwrap();
            let e = m.verify("alice", &o, &st_o, &sig).unwrap_err();
            assert!(matches!(e, Error::Refused(_)), "{e}");
        }
        assert_eq!(m.verify("alice", &c, &st, &sig).unwrap(), "alice");
        assert!(
            env.store.list().unwrap()[0].credentials[0]
                .last_used
                .is_some()
        );
    }

    #[test]
    fn wrong_namespace_wrong_key_or_text_and_expiry_are_refused() {
        let (env, m, k) = setup();
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let text = c.signing_text();
        let check = |sig: String| m.verify("alice", &c, &st, &json!({"signature": sig}));
        assert!(check(sign(&k, "git", &text)).is_err());
        assert!(check(sign(&key(8), SSH_NAMESPACE, &text)).is_err());
        assert!(check(sign(&k, SSH_NAMESPACE, text.trim_end())).is_err());
        assert!(
            check("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n".into())
                .is_err()
        );
        env.advance(gate_core::challenge::TTL_SECS + gate_core::challenge::SKEW_SECS + 1);
        assert!(check(sign(&k, SSH_NAMESPACE, &text)).is_err());
    }

    #[test]
    fn enrollment_prefers_an_explicit_label_then_a_valid_key_comment() {
        for (label, comment, expected) in [
            ("work", "alice@laptop", "work"),
            ("", "Clé de test", "Clé de test"),
            ("", "", "ssh-sign-1"),
            ("", "two\twords", "ssh-sign-1"),
        ] {
            let env = Env::new();
            let m = SshSign::new(env.store.clone(), env.clock());
            let mut public = key(7).public_key().clone();
            public.set_comment(comment);
            let answer = json!({"public_key": public.to_openssh().unwrap()});
            m.enroll_finish("alice", label, &Value::Null, &answer, Admit::Anyone)
                .unwrap();
            let (ceremony, _) = m.begin("alice", &env.claim()).unwrap();
            assert_eq!(ceremony.data["keys"][0]["label"], expected);
        }
    }

    #[test]
    fn keys_are_checked_at_enrollment() {
        let (env, m, k) = setup();
        let pk = json!({"public_key": k.public_key().to_openssh().unwrap()});
        // The same key for another approver, or twice, is refused.
        assert!(matches!(
            m.enroll_finish("bob", "", &Value::Null, &pk, Admit::Anyone),
            Err(Failed::Uncommitted(Error::Conflict(_)))
        ));
        assert!(
            m.enroll_finish("alice", "again", &Value::Null, &pk, Admit::Anyone)
                .is_err()
        );
        assert!(
            m.enroll_finish(
                "alice",
                "x",
                &json!({"approver": "bob"}),
                &pk,
                Admit::Anyone
            )
            .is_err()
        );
        // RSA is not accepted; garbage is not a key.
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 bob@host";
        assert!(
            m.enroll_finish(
                "bob",
                "",
                &Value::Null,
                &json!({"public_key": rsa}),
                Admit::Anyone
            )
            .is_err()
        );
        assert!(
            m.enroll_finish(
                "bob",
                "",
                &Value::Null,
                &json!({"public_key": "hello"}),
                Admit::Anyone
            )
            .is_err()
        );
        assert!(m.begin("bob", &env.claim()).is_err());
    }

    #[test]
    fn the_command_signs_exactly_the_signing_text() {
        let env = Env::new();
        let c = env.claim();
        let cmd = ssh_sign_command(&c, "~/.ssh/id_ed25519");
        let quoted = cmd.split('\'').nth(3).unwrap();
        assert_eq!(format!("{quoted}\n"), c.signing_text());
        assert!(cmd.starts_with("printf '%s\\n' 'vault-gate approve 0123456789abcdef "));
        assert!(cmd.ends_with("| ssh-keygen -Y sign -n vault-gate -f ~/.ssh/id_ed25519"));
    }

    /// Signatures made by OpenSSH's own `ssh-keygen -Y sign -n vault-gate` over the signing text
    /// of a fixed claim, with throwaway keys made for this test.
    #[test]
    fn signatures_from_ssh_keygen_verify() {
        let c = Claim {
            action: Action::Approve,
            request_id: "0123456789abcdef".into(),
            digest: "ab".repeat(32),
            nonce: "00112233445566778899aabbccddeeff".into(),
            expiry: T0 + 300,
        };
        for (pk, sig) in [
            (fixtures::ED25519_PUB, fixtures::ED25519_SIG),
            (fixtures::ECDSA_PUB, fixtures::ECDSA_SIG),
        ] {
            let keys = vec![parse_public_key(pk).unwrap()];
            verify_signature(&keys, c.signing_text().as_bytes(), sig).unwrap();
            let mut other = c.clone();
            other.action = Action::Reject;
            assert!(verify_signature(&keys, other.signing_text().as_bytes(), sig).is_err());
        }
    }
}
