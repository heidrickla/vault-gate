//! The deployment's pieces, each at its own posture level, and what `doctor` reports.
//!
//! Checks here look only at the configuration, the catalogue and the credential counts handed in
//! (`Facts`). Checks that need the system or the network (file modes, `chattr +a`, DNS answers,
//! certificate expiry, whether the CLI is installed) live in the binary and add findings to the
//! same report.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::catalogue::{Catalogue, CommandValues, DestinationScope, Kind, Operation};
use crate::config::{Config, SecretBackendKind, TlsSource};
use crate::policy::MethodKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Open,
    Basic,
    Strict,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Open => "open",
            Level::Basic => "basic",
            Level::Strict => "strict",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Piece {
    Network,
    Tls,
    Dns,
    ApproverAuth,
    ClientAuth,
    Secrets,
    RootRuns,
    Notifications,
    Audit,
    Service,
}

impl Piece {
    pub const ALL: [Piece; 10] = [
        Piece::Network,
        Piece::Tls,
        Piece::Dns,
        Piece::ApproverAuth,
        Piece::ClientAuth,
        Piece::Secrets,
        Piece::RootRuns,
        Piece::Notifications,
        Piece::Audit,
        Piece::Service,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Piece::Network => "network",
            Piece::Tls => "tls",
            Piece::Dns => "dns",
            Piece::ApproverAuth => "approver-auth",
            Piece::ClientAuth => "client-auth",
            Piece::Secrets => "secrets",
            Piece::RootRuns => "root-runs",
            Piece::Notifications => "notifications",
            Piece::Audit => "audit",
            Piece::Service => "service",
        }
    }

    pub fn parse(s: &str) -> Option<Piece> {
        Self::ALL.into_iter().find(|p| p.name() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// A suggestion for the next level.
    Info,
    /// Something likely unintended or weaker than the rest of the setup.
    Warn,
    /// Something that will not work as configured.
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub piece: Piece,
    pub severity: Severity,
    pub what: String,
    /// The exact command (or file edit) that fixes or tightens it.
    pub fix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PieceStatus {
    pub piece: Piece,
    pub level: Level,
    /// One line describing the current choice.
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub pieces: Vec<PieceStatus>,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn add(
        &mut self,
        piece: Piece,
        severity: Severity,
        what: impl Into<String>,
        fix: impl Into<String>,
    ) {
        self.findings.push(Finding {
            piece,
            severity,
            what: what.into(),
            fix: fix.into(),
        });
    }

    pub fn level(&self, piece: Piece) -> Option<Level> {
        self.pieces
            .iter()
            .find(|p| p.piece == piece)
            .map(|p| p.level)
    }

    pub fn has_errors(&self) -> bool {
        self.findings.iter().any(|f| f.severity == Severity::Error)
    }
}

/// What the checks need besides the configuration: counts from the credential stores.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    /// Enrolled methods across all approvers, one entry per (approver, method).
    pub enrolled: Vec<(String, MethodKind)>,
    /// Registered clients by transport: `token`, `ssh`, `mtls`.
    pub clients: Vec<(String, String)>,
    /// Notification channels whose last delivery failed: the channel and what happened.
    #[serde(default)]
    pub notify_failures: Vec<(String, String)>,
}

/// How tightly an operation ties its secrets, as its catalogue entry chooses: an http
/// operation by its destination scope (open with plain http to another host), a command by
/// where client values stand. Other kinds have nothing to scope.
pub fn operation_level(op: &Operation) -> Level {
    match op.kind {
        Kind::Http if op.plain_http => Level::Open,
        Kind::Http => match op.destination {
            DestinationScope::Any => Level::Open,
            DestinationScope::Host => Level::Basic,
            DestinationScope::Origin => Level::Strict,
        },
        Kind::Command => match op.values {
            CommandValues::Inline => Level::Open,
            CommandValues::Operands => Level::Strict,
        },
        _ => Level::Strict,
    }
}

/// "operation a", or "operations a, b and c".
fn operations_phrase(names: &[&str]) -> String {
    match names {
        [] => "no operation".into(),
        [one] => format!("operation {one}"),
        [rest @ .., last] => format!("operations {} and {last}", rest.join(", ")),
    }
}

fn tighten(piece: Piece) -> String {
    format!("vault-gate tighten {}", piece.name())
}

/// Evaluate every piece from the configuration, the catalogue and the facts.
pub fn evaluate(cfg: &Config, cat: &Catalogue, facts: &Facts) -> Report {
    let mut r = Report::default();
    let set = |r: &mut Report, piece, level, summary: String| {
        r.pieces.push(PieceStatus {
            piece,
            level,
            summary,
        });
    };

    // network
    let open_bind = cfg
        .server
        .listen
        .iter()
        .any(|l| l.starts_with("0.0.0.0") || l.starts_with("[::]"));
    let level = match (cfg.server.allowed_sources.is_empty(), open_bind) {
        (true, _) => Level::Open,
        (false, true) => Level::Basic,
        (false, false) => Level::Strict,
    };
    set(
        &mut r,
        Piece::Network,
        level,
        format!(
            "listens on {}; {}{}",
            cfg.server.listen.join(", "),
            if cfg.server.allowed_sources.is_empty() {
                "any source".to_string()
            } else {
                format!("sources {}", cfg.server.allowed_sources.join(", "))
            },
            match cfg.outbound_proxy() {
                Ok(Some(p)) => format!("; outbound through the proxy {p}"),
                _ => String::new(),
            }
        ),
    );
    if level == Level::Open {
        r.add(
            Piece::Network,
            Severity::Info,
            "any address can reach the approval pages and the client API",
            tighten(Piece::Network),
        );
    }

    // tls
    let level = match cfg.tls.source {
        TlsSource::SelfSigned => Level::Open,
        TlsSource::Acme if cfg.tls.acme.caa_pin => Level::Strict,
        _ => Level::Basic,
    };
    let summary = match cfg.tls.source {
        TlsSource::SelfSigned => "self-signed certificate from vault-gate's own CA".to_string(),
        TlsSource::Files => format!("certificate from {}", cfg.tls.cert_file.display()),
        TlsSource::Proxy => format!(
            "behind a reverse proxy at {}",
            if cfg.server.trusted_proxy.is_empty() {
                "(unset)"
            } else {
                &cfg.server.trusted_proxy
            }
        ),
        TlsSource::Acme => format!(
            "ACME from {} by {}",
            cfg.tls.acme.directory,
            match cfg.tls.acme.challenge {
                crate::config::AcmeChallenge::Http01 => "http-01",
                crate::config::AcmeChallenge::TlsAlpn01 => "tls-alpn-01",
                crate::config::AcmeChallenge::Dns01 => "dns-01",
            }
        ),
    };
    set(&mut r, Piece::Tls, level, summary);
    if cfg.tls.source == TlsSource::SelfSigned {
        r.add(Piece::Tls, Severity::Info, "approvers must trust vault-gate's own CA; passkeys need a certificate the browser trusts", tighten(Piece::Tls));
    }
    if cfg.tls.source == TlsSource::Proxy && cfg.server.trusted_proxy.is_empty() {
        r.add(
            Piece::Tls,
            Severity::Error,
            "tls.source is proxy but server.trusted_proxy is empty",
            "set server.trusted_proxy to the proxy's address in config.toml",
        );
    }

    // dns
    let has_provider = !matches!(cfg.dns.provider.as_str(), "none" | "");
    let level = if cfg.dns.pin {
        Level::Strict
    } else if has_provider {
        Level::Basic
    } else {
        Level::Open
    };
    set(
        &mut r,
        Piece::Dns,
        level,
        format!(
            "provider {}{}",
            cfg.dns.provider,
            if cfg.dns.pin { ", records pinned" } else { "" }
        ),
    );
    if has_provider && cfg.dns.provider != "manual" && cfg.dns.credentials.is_none() {
        r.add(
            Piece::Dns,
            Severity::Error,
            format!("dns provider {} has no credentials", cfg.dns.provider),
            "vault-gate tighten dns",
        );
    }

    // approver-auth: the weakest policy any enabled operation uses
    let enabled: Vec<_> = cat.operations.iter().filter(|o| o.enabled).collect();
    let weakest = enabled
        .iter()
        .filter_map(|o| cat.policy_for(o).ok())
        .map(|p| p.level())
        .min()
        .unwrap_or(Level::Strict);
    let root_level = enabled
        .iter()
        .filter(|o| o.kind == Kind::RootRun)
        .filter_map(|o| cat.policy_for(o).ok())
        .map(|p| p.level())
        .min();
    let level = weakest;
    let approvers: std::collections::BTreeSet<&str> =
        facts.enrolled.iter().map(|(a, _)| a.as_str()).collect();
    set(
        &mut r,
        Piece::ApproverAuth,
        level,
        format!(
            "{} approver(s); weakest policy in use is {weakest}",
            approvers.len()
        ),
    );
    // A finding about a policy is the policy's: reported once, naming every enabled operation
    // that uses it, in catalogue order.
    let mut by_policy: Vec<(&str, &crate::policy::Policy, Vec<&str>)> = Vec::new();
    for o in &enabled {
        let Ok(p) = cat.policy_for(o) else {
            continue;
        };
        match by_policy.iter_mut().find(|(name, _, _)| *name == o.policy) {
            Some((_, _, ops)) => ops.push(&o.name),
            None => by_policy.push((&o.policy, p, vec![&o.name])),
        }
    }
    for (name, p, ops) in &by_policy {
        let used = operations_phrase(ops);
        if p.auto {
            r.add(
                Piece::ApproverAuth,
                Severity::Warn,
                format!("policy {name} approves automatically (used by {used})"),
                format!("vault-gate policy set {name} --no-auto"),
            );
        }
        // Any listed method counts, so a method nobody enrolled stops approvals only when no
        // other listed method can stand in for it (setup's "passkey or SSH key" for root runs
        // lists two, and an approver enrolls one).
        let usable =
            p.accepts(MethodKind::Click) || facts.enrolled.iter().any(|(_, e)| p.accepts(*e));
        for m in &p.methods {
            if *m != MethodKind::Click && !facts.enrolled.iter().any(|(_, e)| e == m) {
                r.add(
                    Piece::ApproverAuth,
                    if usable {
                        Severity::Info
                    } else {
                        Severity::Error
                    },
                    format!(
                        "policy {name} accepts {} but nobody has enrolled it (used by {used})",
                        m.name()
                    ),
                    format!("vault-gate auth add {} --approver <name>", m.name()),
                );
            }
        }
        let distinct = facts
            .enrolled
            .iter()
            .filter(|(_, m)| p.accepts(*m) || p.accepts(MethodKind::Click))
            .map(|(a, _)| a.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u32;
        if !p.auto && !p.accepts(MethodKind::Click) && distinct < p.approvals {
            r.add(
                Piece::ApproverAuth,
                Severity::Error,
                format!(
                    "policy {name} needs {} approvers but only {distinct} can approve it (used by {used})",
                    p.approvals
                ),
                "vault-gate auth add <method> --approver <another name>",
            );
        }
    }
    if weakest == Level::Open {
        r.add(
            Piece::ApproverAuth,
            Severity::Info,
            "an approval is one click with no login",
            tighten(Piece::ApproverAuth),
        );
    }

    // client-auth
    let level = if cfg.clients.localhost_open {
        Level::Open
    } else if cfg.clients.token {
        Level::Basic
    } else {
        Level::Strict
    };
    let mut transports = Vec::new();
    if cfg.clients.localhost_open {
        transports.push("localhost without token");
    }
    if cfg.clients.token {
        transports.push("tokens");
    }
    if cfg.clients.ssh {
        transports.push("ssh");
    }
    if cfg.clients.mtls {
        transports.push("mtls");
    }
    set(
        &mut r,
        Piece::ClientAuth,
        level,
        format!(
            "{}; {} client(s)",
            transports.join(", "),
            facts.clients.len()
        ),
    );
    if !cfg.clients.localhost_open && !cfg.clients.token && !cfg.clients.ssh && !cfg.clients.mtls {
        r.add(
            Piece::ClientAuth,
            Severity::Error,
            "no client transport is enabled",
            "vault-gate tighten client-auth",
        );
    }
    if cfg.clients.localhost_open {
        r.add(
            Piece::ClientAuth,
            Severity::Info,
            "any process on this host can file requests",
            tighten(Piece::ClientAuth),
        );
    }

    // secrets
    let any_item = enabled
        .iter()
        .any(|o| o.kind == Kind::SecretRead && o.args.contains_key("item"));
    let level = match cfg.secrets.backend {
        SecretBackendKind::File => Level::Open,
        _ if any_item => Level::Open,
        _ if cfg.secrets.unlock.starts_with("file:") || cfg.secrets.unlock.starts_with("env:") => {
            Level::Basic
        }
        _ => Level::Strict,
    };
    // How tightly each operation ties its secrets caps the piece.
    let scoped: Vec<_> = enabled
        .iter()
        .map(|o| (o, operation_level(o)))
        .filter(|(_, l)| *l < Level::Strict)
        .collect();
    let level = scoped.iter().map(|(_, l)| *l).fold(level, Level::min);
    set(
        &mut r,
        Piece::Secrets,
        level,
        format!(
            "backend {:?}, unlock from {}",
            cfg.secrets.backend, cfg.secrets.unlock
        )
        .to_lowercase(),
    );
    if cfg.secrets.backend == SecretBackendKind::Bw
        && (cfg.secrets.server_url.is_empty() || cfg.secrets.account.is_empty())
    {
        r.add(
            Piece::Secrets,
            Severity::Error,
            "the bw backend needs secrets.server_url and secrets.account",
            "vault-gate tighten secrets",
        );
    }
    if any_item {
        r.add(
            Piece::Secrets,
            Severity::Info,
            "clients may name any item; name the items each operation reads instead",
            "edit catalogue.toml: give each operation `secrets` and drop the `item` argument",
        );
    }
    for (o, l) in &scoped {
        let what = match o.kind {
            Kind::Http if o.plain_http => "sends its secrets over plain http to another host",
            Kind::Http if *l == Level::Open => "takes its destination's host from arguments",
            Kind::Http => "takes its destination's port from an argument",
            _ => "lets client values stand inside its own elements",
        };
        r.add(
            Piece::Secrets,
            Severity::Info,
            format!("operation {} {what}", o.name),
            tighten(Piece::Secrets),
        );
    }

    // root-runs
    let root_ops: Vec<_> = enabled.iter().filter(|o| o.kind == Kind::RootRun).collect();
    let level = if !cfg.root_runs.enabled || root_ops.is_empty() {
        Level::Strict
    } else {
        root_level.unwrap_or(Level::Open)
    };
    set(
        &mut r,
        Piece::RootRuns,
        level,
        if cfg.root_runs.enabled {
            format!("on, {} operation(s)", root_ops.len())
        } else {
            "off".into()
        },
    );
    if cfg.root_runs.enabled && root_level == Some(Level::Open) {
        r.add(
            Piece::RootRuns,
            Severity::Warn,
            "root runs are approved with one click",
            "vault-gate policy set root --methods passkey",
        );
    }
    if !root_ops.is_empty() && !cfg.root_runs.enabled {
        r.add(
            Piece::RootRuns,
            Severity::Warn,
            "the catalogue enables a root-run operation but root_runs.enabled is false",
            "vault-gate tighten root-runs",
        );
    }

    // notifications
    let level = if cfg.notify.is_empty() {
        Level::Open
    } else if cfg.notify.iter().all(|n| !n.include_operation) {
        Level::Strict
    } else {
        Level::Basic
    };
    set(
        &mut r,
        Piece::Notifications,
        level,
        if cfg.notify.is_empty() {
            "none".into()
        } else {
            cfg.notify
                .iter()
                .map(|n| n.kind.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        },
    );
    if cfg.notify.is_empty() {
        r.add(
            Piece::Notifications,
            Severity::Info,
            "approvers learn of a request only by opening the page",
            tighten(Piece::Notifications),
        );
    }
    for (channel, what) in &facts.notify_failures {
        r.add(
            Piece::Notifications,
            Severity::Warn,
            format!("the last message on the {channel} channel failed: {what}"),
            "vault-gate notify test",
        );
    }

    // audit
    let level = if !cfg.audit.syslog.is_empty() && cfg.audit.append_only {
        Level::Strict
    } else if cfg.audit.append_only {
        Level::Basic
    } else {
        Level::Open
    };
    set(
        &mut r,
        Piece::Audit,
        level,
        format!(
            "{}{}{}",
            cfg.audit_path().display(),
            if cfg.audit.append_only {
                ", append-only"
            } else {
                ""
            },
            if cfg.audit.syslog.is_empty() {
                String::new()
            } else {
                format!(", also to {}", cfg.audit.syslog)
            }
        ),
    );

    // service (the binary refines this with the real user and sandbox)
    let level = if cfg.service.user.is_empty() || cfg.service.user == "root" {
        Level::Open
    } else {
        Level::Basic
    };
    set(
        &mut r,
        Piece::Service,
        level,
        format!(
            "runs as {}",
            if cfg.service.user.is_empty() {
                "the starting user"
            } else {
                &cfg.service.user
            }
        ),
    );

    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_install_is_open_with_root_runs_off() {
        let r = evaluate(
            &Config::default(),
            &Catalogue::default_catalogue(),
            &Facts::default(),
        );
        assert_eq!(r.pieces.len(), Piece::ALL.len());
        assert_eq!(r.level(Piece::Network), Some(Level::Open));
        assert_eq!(r.level(Piece::Tls), Some(Level::Open));
        assert_eq!(r.level(Piece::ApproverAuth), Some(Level::Open));
        assert_eq!(r.level(Piece::RootRuns), Some(Level::Strict));
        // The bw backend without a server is the one thing a fresh install must still set.
        assert!(
            r.findings
                .iter()
                .any(|f| f.piece == Piece::Secrets && f.severity == Severity::Error)
        );
    }

    /// doctor shows the outbound proxy in the network line, and only when one is set.
    #[test]
    fn the_network_line_shows_the_outbound_proxy() {
        let line = |cfg: &Config| {
            let r = evaluate(cfg, &Catalogue::default_catalogue(), &Facts::default());
            r.pieces
                .into_iter()
                .find(|p| p.piece == Piece::Network)
                .unwrap()
                .summary
        };
        let mut cfg = Config::default();
        assert!(!line(&cfg).contains("proxy"), "{}", line(&cfg));
        cfg.server.outbound_proxy = "http://proxy.example.com:3128".into();
        assert!(
            line(&cfg).ends_with("; outbound through the proxy proxy.example.com:3128"),
            "{}",
            line(&cfg)
        );
    }

    #[test]
    fn policies_naming_unenrolled_methods_are_errors() {
        let mut cat = Catalogue::default_catalogue();
        cat.policy.get_mut("default").unwrap().methods = vec![MethodKind::Passkey];
        let r = evaluate(&Config::default(), &cat, &Facts::default());
        assert!(
            r.findings
                .iter()
                .any(|f| f.severity == Severity::Error && f.what.contains("passkey"))
        );
        let facts = Facts {
            enrolled: vec![("alice".into(), MethodKind::Passkey)],
            clients: vec![],
            ..Default::default()
        };
        let r = evaluate(&Config::default(), &cat, &facts);
        assert!(
            !r.findings
                .iter()
                .any(|f| f.what.contains("nobody has enrolled"))
        );
        assert!(r.level(Piece::ApproverAuth).unwrap() >= Level::Basic);
    }

    /// Setup's root-run choices list two methods ("password or TOTP", "passkey or SSH key"); an
    /// approver enrolled in one of them can approve, so the other is a note, not an error.
    #[test]
    fn a_listed_method_nobody_enrolled_is_an_error_only_when_no_other_can_approve() {
        let mut cat = Catalogue::default_catalogue();
        cat.policy.get_mut("default").unwrap().methods =
            vec![MethodKind::Password, MethodKind::Totp];
        let facts = Facts {
            enrolled: vec![("alice".into(), MethodKind::Password)],
            ..Default::default()
        };
        let r = evaluate(&Config::default(), &cat, &facts);
        let totp: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.what.contains("accepts totp but nobody has enrolled"))
            .collect();
        assert!(!totp.is_empty());
        assert!(
            totp.iter().all(|f| f.severity == Severity::Info),
            "{totp:?}"
        );
        let facts = Facts {
            enrolled: vec![("alice".into(), MethodKind::Passkey)],
            ..Default::default()
        };
        let r = evaluate(&Config::default(), &cat, &facts);
        assert!(r.findings.iter().any(|f| f.severity == Severity::Error
            && f.what.contains("accepts totp but nobody has enrolled")));
    }

    /// A finding about a policy belongs to the policy: doctor reports it once, naming every
    /// enabled operation that uses the policy, however many there are.
    #[test]
    fn a_policys_finding_is_reported_once_naming_its_operations() {
        let mut cat = Catalogue::default_catalogue();
        let base = cat.operation("secret.get").unwrap().clone();
        for name in ["secret.second", "secret.third"] {
            let mut o = base.clone();
            o.name = name.into();
            cat.operations.push(o);
        }
        let users: Vec<String> = cat
            .operations
            .iter()
            .filter(|o| o.enabled && o.policy == base.policy)
            .map(|o| o.name.clone())
            .collect();
        assert!(users.len() >= 3, "{users:?}");
        let about = |r: &Report, what: &str| -> Vec<String> {
            r.findings
                .iter()
                .filter(|f| f.what.contains(what))
                .map(|f| f.what.clone())
                .collect()
        };
        let p = cat.policy.get_mut(&base.policy).unwrap();
        p.methods = vec![MethodKind::Passkey];
        p.approvals = 2;
        let r = evaluate(&Config::default(), &cat, &Facts::default());
        for what in [
            "accepts passkey but nobody has enrolled",
            "needs 2 approvers",
        ] {
            let found = about(&r, what);
            assert_eq!(found.len(), 1, "{found:?}");
            for u in &users {
                assert!(found[0].contains(u.as_str()), "{u} missing from {found:?}");
            }
        }
        let p = cat.policy.get_mut(&base.policy).unwrap();
        p.methods = vec![MethodKind::Click];
        p.approvals = 1;
        p.auto = true;
        let r = evaluate(&Config::default(), &cat, &Facts::default());
        let found = about(&r, "approves automatically");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with(&format!("policy {} ", base.policy)));
        for u in &users {
            assert!(found[0].contains(u.as_str()), "{u} missing from {found:?}");
        }
        assert_eq!(operations_phrase(&["a"]), "operation a");
        assert_eq!(operations_phrase(&["a", "b", "c"]), "operations a, b and c");
    }

    #[test]
    fn piece_names_roundtrip() {
        for p in Piece::ALL {
            assert_eq!(Piece::parse(p.name()), Some(p));
        }
    }

    #[test]
    fn a_channel_whose_last_delivery_failed_is_a_warning_with_notify_test_as_the_fix() {
        let cat = Catalogue::default_catalogue();
        let quiet = evaluate(&Config::default(), &cat, &Facts::default());
        assert!(
            !quiet
                .findings
                .iter()
                .any(|f| f.fix == "vault-gate notify test")
        );
        let facts = Facts {
            notify_failures: vec![("gotify".into(), "5 min ago, gotify: HTTP 503".into())],
            ..Default::default()
        };
        let r = evaluate(&Config::default(), &cat, &facts);
        let f = r
            .findings
            .iter()
            .find(|f| f.fix == "vault-gate notify test")
            .expect("a finding");
        assert_eq!(f.severity, Severity::Warn);
        assert_eq!(f.piece, Piece::Notifications);
        assert!(
            f.what.contains("gotify") && f.what.contains("HTTP 503"),
            "{}",
            f.what
        );
    }
}
