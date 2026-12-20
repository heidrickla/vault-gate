//! Approval policies and the source-network check.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// The approver authentication methods, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MethodKind {
    Click,
    Password,
    Totp,
    Passkey,
    SshSign,
}

impl MethodKind {
    pub const ALL: [MethodKind; 5] = [
        MethodKind::Click,
        MethodKind::Password,
        MethodKind::Totp,
        MethodKind::Passkey,
        MethodKind::SshSign,
    ];

    pub fn name(self) -> &'static str {
        match self {
            MethodKind::Click => "click",
            MethodKind::Password => "password",
            MethodKind::Totp => "totp",
            MethodKind::Passkey => "passkey",
            MethodKind::SshSign => "ssh-sign",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|m| m.name() == s)
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "unknown method {s:?}; one of click, password, totp, passkey, ssh-sign"
                ))
            })
    }

    /// The posture level this method gives: click is open, a shared secret is basic, a
    /// signature over the request is strict.
    pub fn level(self) -> crate::posture::Level {
        use crate::posture::Level;
        match self {
            MethodKind::Click => Level::Open,
            MethodKind::Password | MethodKind::Totp => Level::Basic,
            MethodKind::Passkey | MethodKind::SshSign => Level::Strict,
        }
    }

    /// Whether the method proves which approver answered. A click proves only that someone on
    /// an allowed network pressed the button, under whatever approver name they picked, so it
    /// can never stand for one of several distinct people.
    pub fn proves_identity(self) -> bool {
        self != MethodKind::Click
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Any of these methods counts toward `approvals`.
    pub methods: Vec<MethodKind>,
    /// Distinct approvers needed.
    pub approvals: u32,
    /// How long a request may wait, e.g. `24h`.
    pub ttl: String,
    /// `none`, or a window such as `15m`: the same client, operation and arguments are approved
    /// again without a person until the window ends.
    pub reuse: String,
    /// Approve with no person at all (every run is still logged). For trusted automation only.
    pub auto: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            methods: vec![MethodKind::Click],
            approvals: 1,
            ttl: "24h".into(),
            reuse: "none".into(),
            auto: false,
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        if !self.auto && self.methods.is_empty() {
            return Err(Error::Invalid("a policy needs at least one method".into()));
        }
        if self.approvals == 0 && !self.auto {
            return Err(Error::Invalid("approvals must be at least 1".into()));
        }
        if self.approvals > MAX_APPROVALS {
            return Err(Error::Invalid(format!(
                "approvals may be at most {MAX_APPROVALS}"
            )));
        }
        if self.approvals > 1
            && let Some(m) = self.methods.iter().find(|m| !m.proves_identity())
        {
            return Err(Error::Invalid(format!(
                "{} proves no approver's identity, so it cannot count toward {} distinct approvers; take it out of the methods or set approvals = 1",
                m.name(),
                self.approvals
            )));
        }
        crate::parse_duration(&self.ttl)?;
        self.reuse_secs()?;
        Ok(())
    }

    pub fn ttl_secs(&self) -> u64 {
        crate::parse_duration(&self.ttl).unwrap_or(86_400)
    }

    /// The reuse window in seconds, 0 for none.
    pub fn reuse_secs(&self) -> Result<u64> {
        if self.reuse == "none" || self.reuse.is_empty() {
            Ok(0)
        } else {
            crate::parse_duration(&self.reuse)
        }
    }

    pub fn accepts(&self, m: MethodKind) -> bool {
        self.methods.contains(&m)
    }

    /// The weakest accepted method's level; `Open` for an auto policy.
    pub fn level(&self) -> crate::posture::Level {
        if self.auto {
            return crate::posture::Level::Open;
        }
        self.methods
            .iter()
            .map(|m| m.level())
            .min()
            .unwrap_or(crate::posture::Level::Open)
    }

    /// The approvals that make this policy's quorum, and when it was made: taking `approvals`
    /// in the order they came, those with a method the policy accepts (and, when it needs more
    /// than one approver, a method that proves who answered), one per approver, until enough
    /// distinct approvers have answered. `at` is the time of the approval that completed it.
    /// None while the approvals do not make a quorum. An auto policy needs none.
    pub fn quorum(&self, approvals: &[crate::request::Approval]) -> Option<Quorum> {
        if self.auto {
            return Some(Quorum {
                evidence: Vec::new(),
                at: 0,
            });
        }
        let mut ordered: Vec<&crate::request::Approval> = approvals
            .iter()
            .filter(|a| self.accepts(a.method))
            .filter(|a| self.approvals <= 1 || a.method.proves_identity())
            .collect();
        ordered.sort_by_key(|a| a.at);
        let mut evidence: Vec<crate::request::Approval> = Vec::new();
        for a in ordered {
            if evidence.iter().any(|e| e.approver == a.approver) {
                continue;
            }
            evidence.push(a.clone());
            if evidence.len() as u32 >= self.approvals {
                let at = a.at;
                return Some(Quorum { evidence, at });
            }
        }
        None
    }

    /// Whether these approvals make this policy's quorum (`quorum`).
    pub fn satisfied(&self, approvals: &[crate::request::Approval]) -> bool {
        self.quorum(approvals).is_some()
    }
}

/// The most approvers a policy may need.
pub const MAX_APPROVALS: u32 = 16;

/// The approvals that make a policy's quorum (`Policy::quorum`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quorum {
    pub evidence: Vec<crate::request::Approval>,
    /// When the last approval the quorum needed came in.
    pub at: u64,
}

/// An IPv4 or IPv6 network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self> {
        let bad = || Error::Invalid(format!("not a network: {s:?}"));
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.trim().parse::<u8>().map_err(|_| bad())?,
            None => max,
        };
        if prefix > max {
            return Err(bad());
        }
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => return false,
            },
            _ => ip,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

/// Whether `ip` may reach the server: any address when `allowed` is empty.
pub fn source_allowed(allowed: &[String], ip: IpAddr) -> bool {
    allowed.is_empty()
        || allowed
            .iter()
            .filter_map(|c| Cidr::parse(c).ok())
            .any(|c| c.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::Approval;

    fn approval(who: &str, m: MethodKind) -> Approval {
        Approval {
            approver: who.into(),
            method: m,
            at: 0,
            holder: format!("{who}-1"),
        }
    }

    #[test]
    fn quorum_counts_distinct_approvers_with_accepted_methods() {
        let p = Policy {
            methods: vec![MethodKind::Passkey, MethodKind::Totp],
            approvals: 2,
            ..Policy::default()
        };
        assert!(!p.satisfied(&[approval("a", MethodKind::Passkey)]));
        assert!(!p.satisfied(&[
            approval("a", MethodKind::Passkey),
            approval("a", MethodKind::Totp)
        ]));
        assert!(!p.satisfied(&[
            approval("a", MethodKind::Passkey),
            approval("b", MethodKind::Click)
        ]));
        assert!(p.satisfied(&[
            approval("a", MethodKind::Passkey),
            approval("b", MethodKind::Totp)
        ]));
        assert_eq!(p.level(), crate::posture::Level::Basic);
    }

    #[test]
    fn clicks_never_make_a_quorum_of_distinct_people() {
        // A click proves presence on an allowed network, not who pressed the button: one
        // person can click under every approver's name.
        let two = Policy {
            methods: vec![MethodKind::Click, MethodKind::Passkey],
            approvals: 2,
            ..Policy::default()
        };
        assert!(two.validate().is_err());
        assert!(!two.satisfied(&[
            approval("a", MethodKind::Click),
            approval("b", MethodKind::Click)
        ]));
        assert!(!two.satisfied(&[
            approval("a", MethodKind::Click),
            approval("b", MethodKind::Passkey)
        ]));
        assert!(two.satisfied(&[
            approval("a", MethodKind::Passkey),
            approval("b", MethodKind::Passkey)
        ]));
        // One click still approves a policy that needs one approver.
        let one = Policy::default();
        assert!(one.validate().is_ok());
        assert!(one.satisfied(&[approval("a", MethodKind::Click)]));
    }

    #[test]
    fn auto_and_validation() {
        let auto = Policy {
            auto: true,
            methods: vec![],
            ..Policy::default()
        };
        assert!(auto.validate().is_ok());
        assert!(auto.satisfied(&[]));
        assert!(
            Policy {
                methods: vec![],
                ..Policy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Policy {
                reuse: "soon".into(),
                ..Policy::default()
            }
            .validate()
            .is_err()
        );
        assert_eq!(
            Policy {
                reuse: "15m".into(),
                ..Policy::default()
            }
            .reuse_secs()
            .unwrap(),
            900
        );
    }

    #[test]
    fn the_quorum_is_the_evidence_that_made_it() {
        let p = Policy {
            methods: vec![MethodKind::Passkey],
            approvals: 2,
            ..Policy::default()
        };
        let at = |who: &str, t: u64| Approval {
            at: t,
            ..approval(who, MethodKind::Passkey)
        };
        // A repeated approver counts once; the quorum is made by the second distinct one.
        let q = p
            .quorum(&[at("a", 10), at("a", 20), at("b", 30), at("c", 40)])
            .unwrap();
        assert_eq!(q.at, 30);
        assert_eq!(
            q.evidence
                .iter()
                .map(|a| a.approver.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(p.quorum(&[at("a", 10)]).is_none());
        assert!(
            Policy {
                approvals: MAX_APPROVALS + 1,
                methods: vec![MethodKind::Passkey],
                ..Policy::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn cidrs() {
        let n = Cidr::parse("192.0.2.0/24").unwrap();
        assert!(n.contains("192.0.2.7".parse().unwrap()));
        assert!(!n.contains("198.51.100.7".parse().unwrap()));
        assert!(n.contains("::ffff:192.0.2.7".parse().unwrap()));
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope").is_err());
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("1.2.3.4".parse().unwrap())
        );
        assert!(source_allowed(&[], "1.2.3.4".parse().unwrap()));
        assert!(!source_allowed(
            &["127.0.0.1".into()],
            "1.2.3.4".parse().unwrap()
        ));
    }

    #[test]
    fn method_names() {
        for m in MethodKind::ALL {
            assert_eq!(MethodKind::parse(m.name()).unwrap(), m);
        }
        assert!(MethodKind::parse("sms").is_err());
    }
}
