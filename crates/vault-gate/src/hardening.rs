//! The levels table in docs/HARDENING.md. It is generated here and a test checks that the
//! document carries it unchanged and that every row matches what `gate_core::posture` decides.

use gate_core::posture::Piece;

pub struct Row {
    pub piece: Piece,
    pub open: &'static str,
    pub basic: &'static str,
    pub strict: &'static str,
}

pub const ROWS: [Row; 10] = [
    Row {
        piece: Piece::Network,
        open: "no `allowed_sources`: any address can connect",
        basic: "`allowed_sources` set, listening on all addresses",
        strict: "`allowed_sources` set and listening on one address",
    },
    Row {
        piece: Piece::Tls,
        open: "vault-gate's own CA",
        basic: "certificate files, a reverse proxy, or ACME",
        strict: "ACME with a CAA record pinned to the account",
    },
    Row {
        piece: Piece::Dns,
        open: "no DNS provider",
        basic: "a DNS provider (including manual)",
        strict: "the approval host's records pinned (`dns.pin`)",
    },
    Row {
        piece: Piece::ApproverAuth,
        open: "a policy in use accepts click, or approves automatically",
        basic: "every policy in use needs a password or TOTP at least",
        strict: "every policy in use needs a passkey or an SSH signature",
    },
    Row {
        piece: Piece::ClientAuth,
        open: "programs on this host need no token",
        basic: "every client needs a token",
        strict: "tokens off: SSH forced commands or client certificates only",
    },
    Row {
        piece: Piece::Secrets,
        open: "the test file backend, an operation lets clients name any item, an http operation takes its host from arguments or sends plain http to another host, or a command takes client values inside its own elements",
        basic: "bw or bws, items named per operation, each http host written out, unlock secret in a file",
        strict: "as basic, with each http origin written out, command values only as whole operands, and the unlock secret encrypted to the host or typed at start",
    },
    Row {
        piece: Piece::RootRuns,
        open: "on, approved with a click",
        basic: "on, approved with a password or TOTP",
        strict: "off, or on and approved with a passkey or an SSH signature",
    },
    Row {
        piece: Piece::Notifications,
        open: "none",
        basic: "a channel, with operation and client names",
        strict: "channels that leave operation and client names out",
    },
    Row {
        piece: Piece::Audit,
        open: "a log file",
        basic: "the log append-only (`chattr +a`)",
        strict: "append-only and also sent to a remote syslog",
    },
    Row {
        piece: Piece::Service,
        open: "runs as root",
        basic: "runs as its own account",
        strict: "its own account in the systemd sandbox from `deploy/`",
    },
];

/// The Markdown table as it appears in docs/HARDENING.md.
pub fn table() -> String {
    let mut s =
        String::from("| Piece | open | basic | strict | Move up |\n|---|---|---|---|---|\n");
    for r in &ROWS {
        s.push_str(&format!(
            "| {} | {} | {} | {} | `sudo vault-gate tighten {}` |\n",
            r.piece.name(),
            r.open,
            r.basic,
            r.strict,
            r.piece.name()
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use gate_core::catalogue::Catalogue;
    use gate_core::config::{Config, Notify, SecretBackendKind, TlsSource};
    use gate_core::policy::MethodKind;
    use gate_core::posture::{Facts, Level, evaluate};

    fn level(piece: Piece, cfg: &Config, cat: &Catalogue) -> Level {
        evaluate(cfg, cat, &Facts::default()).level(piece).unwrap()
    }

    /// The default catalogue with items named per operation (no `item` argument).
    fn named_items() -> Catalogue {
        let mut cat = Catalogue::default_catalogue();
        let get = cat
            .operations
            .iter_mut()
            .find(|o| o.name == "secret.get")
            .unwrap();
        get.args.clear();
        get.secrets.insert(
            "value".into(),
            gate_core::config::SecretRef {
                item: "github".into(),
                field: "password".into(),
            },
        );
        cat
    }

    fn policies(cat: &mut Catalogue, m: &[MethodKind]) {
        for p in cat.policy.values_mut() {
            p.methods = m.to_vec();
        }
    }

    #[test]
    fn every_row_matches_posture() {
        let base = Config::default();
        let cat = Catalogue::default_catalogue();
        let mut seen = Vec::new();
        let mut check = |piece: Piece, lvl: Level, cfg: &Config, cat: &Catalogue| {
            assert_eq!(level(piece, cfg, cat), lvl, "{} {lvl}", piece.name());
            seen.push((piece, lvl));
        };

        let mut c = base.clone();
        check(Piece::Network, Level::Open, &c, &cat);
        c.server.allowed_sources = vec!["192.0.2.0/24".into()];
        check(Piece::Network, Level::Basic, &c, &cat);
        c.server.listen = vec!["192.0.2.10:8443".into()];
        check(Piece::Network, Level::Strict, &c, &cat);

        let mut c = base.clone();
        check(Piece::Tls, Level::Open, &c, &cat);
        for s in [TlsSource::Files, TlsSource::Proxy, TlsSource::Acme] {
            c.tls.source = s;
            check(Piece::Tls, Level::Basic, &c, &cat);
        }
        c.tls.acme.caa_pin = true;
        check(Piece::Tls, Level::Strict, &c, &cat);

        let mut c = base.clone();
        check(Piece::Dns, Level::Open, &c, &cat);
        c.dns.provider = "manual".into();
        check(Piece::Dns, Level::Basic, &c, &cat);
        c.dns.pin = true;
        check(Piece::Dns, Level::Strict, &c, &cat);

        let mut k = cat.clone();
        check(Piece::ApproverAuth, Level::Open, &base, &k);
        policies(&mut k, &[MethodKind::Password, MethodKind::Totp]);
        check(Piece::ApproverAuth, Level::Basic, &base, &k);
        policies(&mut k, &[MethodKind::Passkey, MethodKind::SshSign]);
        check(Piece::ApproverAuth, Level::Strict, &base, &k);
        k.policy.get_mut("default").unwrap().auto = true;
        check(Piece::ApproverAuth, Level::Open, &base, &k);

        let mut c = base.clone();
        check(Piece::ClientAuth, Level::Open, &c, &cat);
        c.clients.localhost_open = false;
        check(Piece::ClientAuth, Level::Basic, &c, &cat);
        c.clients.token = false;
        c.clients.ssh = true;
        check(Piece::ClientAuth, Level::Strict, &c, &cat);

        let mut c = base.clone();
        c.secrets.backend = SecretBackendKind::File;
        check(Piece::Secrets, Level::Open, &c, &named_items());
        c.secrets.backend = SecretBackendKind::Bw;
        check(Piece::Secrets, Level::Open, &c, &cat);
        check(Piece::Secrets, Level::Basic, &c, &named_items());
        c.secrets.unlock = "systemd-creds:unlock".into();
        check(Piece::Secrets, Level::Strict, &c, &named_items());
        c.secrets.unlock = "prompt".into();
        check(Piece::Secrets, Level::Strict, &c, &named_items());
        // Each operation's own scope caps the piece.
        for (op, lvl) in [
            (
                "kind = \"http\"\nurl = \"https://{a}.example.com/v1\"",
                Level::Open,
            ),
            (
                "kind = \"http\"\nurl = \"https://api.example.com/v1\"\ndestination = \"origin\"\nplain_http = true",
                Level::Open,
            ),
            (
                "kind = \"http\"\nurl = \"https://api.example.com:{a}/v1\"\ndestination = \"host\"",
                Level::Basic,
            ),
            (
                "kind = \"http\"\nurl = \"https://api.example.com/v1\"\ndestination = \"origin\"",
                Level::Strict,
            ),
            ("kind = \"command\"\nargv = [\"/bin/true\"]", Level::Open),
            (
                "kind = \"command\"\nargv = [\"/bin/true\"]\nvalues = \"operands\"",
                Level::Strict,
            ),
        ] {
            let mut k = named_items();
            let extra = Catalogue::parse(&format!(
                "[policy.default]\n[[operation]]\nname = \"x\"\n{op}\n[operation.args.a]\npattern = \"[0-9]+\"\n"
            ))
            .unwrap();
            k.operations.extend(extra.operations);
            check(Piece::Secrets, lvl, &c, &k);
        }

        let mut c = base.clone();
        let mut k = cat.clone();
        check(Piece::RootRuns, Level::Strict, &c, &k);
        c.root_runs.enabled = true;
        k.operations
            .iter_mut()
            .find(|o| o.name == "root.run")
            .unwrap()
            .enabled = true;
        check(Piece::RootRuns, Level::Open, &c, &k);
        k.policy.get_mut("root").unwrap().methods = vec![MethodKind::Totp];
        check(Piece::RootRuns, Level::Basic, &c, &k);
        k.policy.get_mut("root").unwrap().methods = vec![MethodKind::Passkey];
        check(Piece::RootRuns, Level::Strict, &c, &k);

        let mut c = base.clone();
        check(Piece::Notifications, Level::Open, &c, &cat);
        c.notify.push(Notify {
            kind: "ntfy".into(),
            options: [("topic".to_string(), "x".to_string())].into(),
            credentials: None,
            include_operation: true,
        });
        check(Piece::Notifications, Level::Basic, &c, &cat);
        c.notify[0].include_operation = false;
        check(Piece::Notifications, Level::Strict, &c, &cat);

        let mut c = base.clone();
        check(Piece::Audit, Level::Open, &c, &cat);
        c.audit.append_only = true;
        check(Piece::Audit, Level::Basic, &c, &cat);
        c.audit.syslog = "udp://198.51.100.5:514".into();
        check(Piece::Audit, Level::Strict, &c, &cat);

        let mut c = base.clone();
        c.service.user = "root".into();
        check(Piece::Service, Level::Open, &c, &cat);
        c.service.user = "vault-gate".into();
        check(Piece::Service, Level::Basic, &c, &cat);
        // Strict needs the sandboxed unit, which doctor checks on the host (doctor's tests).

        for p in Piece::ALL {
            assert!(ROWS.iter().any(|r| r.piece == p));
            for l in [Level::Open, Level::Basic] {
                assert!(seen.contains(&(p, l)), "{} {l} has no example", p.name());
            }
        }
    }

    #[test]
    fn the_document_carries_the_generated_table() {
        let doc = include_str!("../../../docs/HARDENING.md");
        let t = table();
        assert!(
            doc.contains(&t),
            "docs/HARDENING.md must contain this table unchanged:\n{t}"
        );
    }
}
