//! totp: a 6-digit code from an authenticator app. RFC 6238 with HMAC-SHA-1 and 30-second
//! steps; the previous, current and next step are accepted, and each step is accepted once per
//! approver (the store keeps the last step used, and a code for that step or an earlier one is
//! refused). Wrong codes count toward the same lockout as passwords, per method.

use std::sync::Arc;

use data_encoding::BASE32_NOPAD;
use gate_core::challenge::Claim;
use gate_core::fsio::Commit;
use gate_core::plugin::{Admit, Ceremony, Method};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use hmac::{Hmac, Mac};
use qrcode::QrCode;
use rand::RngCore;
use serde_json::{Value, json};
use sha1::Sha1;

use crate::store::{Approvers, Secret};
use crate::{Clock, bound_state, check_bound, ct_eq, field};

pub const STEP_SECS: u64 = 30;
pub const DIGITS: u32 = 6;
const SECRET_BYTES: usize = 20;
const ISSUER: &str = "vault-gate";

/// RFC 4226 HOTP with HMAC-SHA-1, `digits` long.
pub(crate) fn hotp(key: &[u8], counter: u64, digits: u32) -> u32 {
    // HMAC accepts a key of any length, so this cannot fail.
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 10u32.pow(digits)
}

fn decode_secret(b32: &str) -> Result<Vec<u8>> {
    let cleaned: String = b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| Error::Invalid(format!("TOTP secret is not base32: {e}")))
}

fn format_code(n: u32) -> String {
    format!("{n:0width$}", width = DIGITS as usize)
}

/// The 6-digit code for a base32 secret at a Unix time.
pub fn totp_code(secret_b32: &str, unix: u64) -> Result<String> {
    let key = decode_secret(secret_b32)?;
    Ok(format_code(hotp(&key, unix / STEP_SECS, DIGITS)))
}

/// The `otpauth://` URL an authenticator app reads from the QR code.
pub fn totp_url(approver: &str, secret_b32: &str) -> String {
    format!("otpauth://totp/{ISSUER}:{approver}?secret={secret_b32}&issuer={ISSUER}")
}

/// Six ASCII digits, spaces allowed between them.
fn parse_code(s: &str) -> Result<String> {
    let code: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Invalid("a TOTP code is 6 digits".into()));
    }
    Ok(code)
}

/// The step of the window (previous, current, next) whose code is `code`.
fn matching_step(key: &[u8], code: &str, now: u64) -> Option<u64> {
    let cur = now / STEP_SECS;
    // Check all three so the time taken does not say which matched.
    let mut found = None;
    for step in [cur.saturating_sub(1), cur, cur + 1] {
        if ct_eq(
            format_code(hotp(key, step, DIGITS)).as_bytes(),
            code.as_bytes(),
        ) && found.is_none()
        {
            found = Some(step);
        }
    }
    found
}

pub(crate) struct Totp {
    store: Arc<Approvers>,
    clock: Clock,
}

impl Totp {
    pub(crate) fn new(store: Arc<Approvers>, clock: Clock) -> Self {
        Self { store, clock }
    }
}

impl Method for Totp {
    fn kind(&self) -> MethodKind {
        MethodKind::Totp
    }

    fn enrolled(&self) -> Result<Vec<String>> {
        let s = self.store.load()?;
        Ok(s.approvers
            .iter()
            .filter(|(_, r)| r.of_kind(MethodKind::Totp).next().is_some())
            .map(|(n, _)| n.clone())
            .collect())
    }

    fn holders(&self) -> Result<std::collections::BTreeMap<String, String>> {
        self.store.holders(MethodKind::Totp)
    }

    fn begin(&self, approver: &str, claim: &Claim) -> Result<(Ceremony, Value)> {
        let s = self.store.load()?;
        if s.get(approver)?.of_kind(MethodKind::Totp).next().is_none() {
            return Err(Error::NotFound(format!("{approver} has no TOTP enrolled")));
        }
        Ok((
            Ceremony {
                method: MethodKind::Totp,
                data: json!({"field": "code", "digits": DIGITS}),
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
        let code = parse_code(field(proof, "code", 32)?)?;
        self.store.modify(|s| {
            let rec = match s.get_mut(approver) {
                Ok(r) => r,
                Err(e) => return (Err(e), false),
            };
            if let Err(e) = rec.lockout(MethodKind::Totp).check(MethodKind::Totp, now) {
                return (Err(e), false);
            }
            let last = rec.totp_last_step;
            let mut hit: Option<(usize, u64)> = None;
            let mut replay = false;
            for (i, c) in rec.credentials.iter().enumerate() {
                let Secret::Totp { secret } = &c.secret else {
                    continue;
                };
                let key = match decode_secret(secret) {
                    Ok(k) => k,
                    Err(e) => return (Err(e), false),
                };
                if let Some(step) = matching_step(&key, &code, now) {
                    if step > last {
                        hit = Some((i, step));
                        break;
                    }
                    replay = true;
                }
            }
            match hit {
                Some((i, step)) => {
                    rec.totp_last_step = step;
                    rec.credentials[i].last_used = Some(now);
                    rec.lockout(MethodKind::Totp).failures.clear();
                    (Ok(approver.to_string()), true)
                }
                None => {
                    rec.lockout(MethodKind::Totp).fail(now);
                    let msg = if replay {
                        "this code was already used; wait for the next one"
                    } else {
                        "wrong code"
                    };
                    (Err(Error::Refused(msg.into())), true)
                }
            }
        })
    }

    /// A new secret, its otpauth URL and a QR code of it as SVG (for the page) and as text
    /// (for a terminal). The state holds the secret until the first code confirms it.
    fn enroll_begin(&self, approver: &str, _label: &str) -> Result<(Value, Value)> {
        crate::store::check_name(approver)?;
        let mut raw = [0u8; SECRET_BYTES];
        rand::rng().fill_bytes(&mut raw);
        let secret = BASE32_NOPAD.encode(&raw);
        let url = totp_url(approver, &secret);
        let qr =
            QrCode::new(url.as_bytes()).map_err(|e| Error::Invalid(format!("QR code: {e}")))?;
        let svg = qr
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .build();
        let text = qr
            .render::<qrcode::render::unicode::Dense1x2>()
            .quiet_zone(true)
            .build();
        Ok((
            json!({
                "secret": secret,
                "url": url,
                "qr_svg": svg,
                "qr_text": text,
                "confirm": "enter the first code the app shows",
            }),
            json!({"approver": approver, "secret": secret}),
        ))
    }

    /// Stores the secret once `answer.code` is a current code for it.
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
        let secret = field(state, "secret", 128)?.to_string();
        let key = decode_secret(&secret)?;
        let code = parse_code(field(answer, "code", 32)?)?;
        let now = (self.clock)();
        let step = matching_step(&key, &code, now).ok_or_else(|| {
            Error::Refused("that code does not match; check the phone's clock and try again".into())
        })?;
        self.store.install(approver, admit, now, |s| {
            let rec = s.get_mut(approver)?;
            rec.push(label, now, Secret::Totp { secret })?;
            rec.totp_last_step = rec.totp_last_step.max(step);
            Ok(())
        })
    }

    fn revoke(&self, approver: &str, label: Option<&str>) -> Result<usize> {
        crate::revoke_kind(&self.store, approver, MethodKind::Totp, label)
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

    /// RFC 6238 appendix B, SHA-1 rows, 8 digits.
    #[test]
    fn rfc6238_vectors() {
        let key = b"12345678901234567890";
        for (t, want) in [
            (59u64, 94_287_082u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ] {
            assert_eq!(hotp(key, t / STEP_SECS, 8), want, "T = {t}");
        }
        // Six digits are the last six of the eight.
        let b32 = BASE32_NOPAD.encode(key);
        assert_eq!(totp_code(&b32, 59).unwrap(), "287082");
        assert_eq!(totp_code(&b32, 1_111_111_109).unwrap(), "081804");
    }

    #[test]
    fn rfc4226_vectors() {
        let key = b"12345678901234567890";
        let want = [
            755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871,
            520_489,
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp(key, i as u64, 6), *w);
        }
    }

    #[test]
    fn parsing() {
        assert_eq!(parse_code("123 456").unwrap(), "123456");
        assert!(parse_code("12345").is_err());
        assert!(parse_code("12345a").is_err());
        assert!(parse_code("１２３４５６").is_err());
        assert!(decode_secret("not base32!").is_err());
        assert_eq!(
            totp_url("alice", "ABC"),
            "otpauth://totp/vault-gate:alice?secret=ABC&issuer=vault-gate"
        );
    }

    /// A code that matches none of the window's steps.
    fn wrong_code(secret: &str, now: u64) -> String {
        let window: Vec<String> = [now - STEP_SECS, now, now + STEP_SECS]
            .iter()
            .map(|t| totp_code(secret, *t).unwrap())
            .collect();
        (0..1_000_000u32)
            .map(|n| format!("{:06}", (n * 7919 + 13) % 1_000_000))
            .find(|c| !window.contains(c))
            .unwrap()
    }

    fn enroll(env: &Env, m: &Totp) -> String {
        let (show, st) = m.enroll_begin("alice", "phone").unwrap();
        let secret = show["secret"].as_str().unwrap().to_string();
        assert!(show["qr_svg"].as_str().unwrap().contains("<svg"));
        assert!(
            show["url"]
                .as_str()
                .unwrap()
                .starts_with("otpauth://totp/vault-gate:alice?secret=")
        );
        assert!(!show["qr_text"].as_str().unwrap().is_empty());
        // A wrong first code does not enroll.
        let wrong = wrong_code(&secret, env.now());
        assert!(
            m.enroll_finish(
                "alice",
                "phone",
                &st,
                &json!({"code": wrong}),
                Admit::Anyone
            )
            .is_err()
        );
        assert!(
            m.enroll_finish(
                "bob",
                "phone",
                &st,
                &json!({"code": totp_code(&secret, env.now()).unwrap()}),
                Admit::Anyone
            )
            .is_err()
        );
        m.enroll_finish(
            "alice",
            "phone",
            &st,
            &json!({"code": totp_code(&secret, env.now()).unwrap()}),
            Admit::Anyone,
        )
        .unwrap();
        secret
    }

    #[test]
    fn codes_approve_once_and_wrong_codes_fail() {
        let env = Env::new();
        let m = Totp::new(env.store.clone(), env.clock());
        let secret = enroll(&env, &m);
        assert_eq!(m.enrolled().unwrap(), ["alice"]);

        // The enrollment code's step is spent: the same code cannot approve.
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let code = totp_code(&secret, env.now()).unwrap();
        let e = m
            .verify("alice", &c, &st, &json!({"code": code}))
            .unwrap_err();
        assert!(e.to_string().contains("already used"), "{e}");

        // The next step's code works once, a step later; then it is refused.
        env.advance(STEP_SECS);
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let code = totp_code(&secret, env.now()).unwrap();
        assert_eq!(
            m.verify("alice", &c, &st, &json!({"code": code})).unwrap(),
            "alice"
        );
        assert!(m.verify("alice", &c, &st, &json!({"code": code})).is_err());

        // A code from the step before the last one used is refused too.
        env.advance(STEP_SECS);
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let old = totp_code(&secret, env.now() - STEP_SECS).unwrap();
        assert!(m.verify("alice", &c, &st, &json!({"code": old})).is_err());

        // A wrong code is refused; the next step's code (one step of skew) is accepted.
        let next = totp_code(&secret, env.now() + STEP_SECS).unwrap();
        let wrong = wrong_code(&secret, env.now());
        assert!(matches!(
            m.verify("alice", &c, &st, &json!({"code": wrong})),
            Err(Error::Refused(_))
        ));
        assert_eq!(
            m.verify("alice", &c, &st, &json!({"code": next})).unwrap(),
            "alice"
        );

        // Two steps ahead is outside the window.
        env.advance(10 * STEP_SECS);
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let far = totp_code(&secret, env.now() + 2 * STEP_SECS).unwrap();
        assert!(m.verify("alice", &c, &st, &json!({"code": far})).is_err());
    }

    #[test]
    fn state_of_another_claim_and_expired_claims_are_refused() {
        let env = Env::new();
        let m = Totp::new(env.store.clone(), env.clock());
        let secret = enroll(&env, &m);
        env.advance(STEP_SECS);
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let code = json!({"code": totp_code(&secret, env.now()).unwrap()});
        for o in others(&c) {
            assert!(m.verify("alice", &o, &st, &code).is_err());
        }
        env.advance(gate_core::challenge::TTL_SECS + gate_core::challenge::SKEW_SECS + 1);
        let code = json!({"code": totp_code(&secret, env.now()).unwrap()});
        assert!(m.verify("alice", &c, &st, &code).is_err());
    }

    #[test]
    fn wrong_codes_lock_totp() {
        let env = Env::new();
        let m = Totp::new(env.store.clone(), env.clock());
        let secret = enroll(&env, &m);
        for _ in 0..LOCKOUT_FAILURES {
            env.advance(STEP_SECS);
            let c = env.claim();
            let (_, st) = m.begin("alice", &c).unwrap();
            let wrong = wrong_code(&secret, env.now());
            assert!(m.verify("alice", &c, &st, &json!({"code": wrong})).is_err());
        }
        env.advance(STEP_SECS);
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let good = json!({"code": totp_code(&secret, env.now()).unwrap()});
        assert!(
            m.verify("alice", &c, &st, &good)
                .unwrap_err()
                .to_string()
                .contains("too many")
        );
        env.advance(LOCKOUT_SECS);
        let c = env.claim();
        let (_, st) = m.begin("alice", &c).unwrap();
        let good = json!({"code": totp_code(&secret, env.now()).unwrap()});
        assert_eq!(m.verify("alice", &c, &st, &good).unwrap(), "alice");
    }
}
