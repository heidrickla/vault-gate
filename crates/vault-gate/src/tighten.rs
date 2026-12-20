//! `vault-gate tighten <piece>`: move one piece to its next level. The choices for the next
//! level come from the piece's level as doctor measures it. Every choice becomes one plan, the
//! same kind setup applies: a choice that edits config.toml or catalogue.toml makes the plan
//! from the edit and the host-side changes that follow from it, and one that needs files, a unit
//! or a secret asks setup's questions for that piece and takes setup's plan. The plan is shown
//! and must move the piece exactly one level and no other piece before it is applied; it is
//! applied as one transaction, which restarts a running service, checks it answers where the new
//! configuration binds and that a new client transport works, measures the levels again, and
//! puts everything back when any of that fails.

use std::path::Path;

use gate_core::catalogue::{Catalogue, CommandValues, DestinationScope, Kind};
use gate_core::config::{Config, SecretBackendKind, TlsSource};
use gate_core::policy::MethodKind;
use gate_core::posture::{self, Level, Piece, Report};
use gate_core::{Error, Result};

use crate::setup::plan::{Action, Host, Plan, Ready, catalogue_text, config_text};
use crate::ui::Ui;
use crate::{diff, sys, templates};

/// One way to reach the next level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// network open -> basic: allow only these source networks.
    RestrictSources,
    /// network basic -> strict: listen on one address instead of all.
    BindAddress,
    /// tls open -> basic, or the DNS provider for CAA: run setup's certificate step.
    CertificateStep,
    /// tls basic -> strict: keep a CAA record pinned to the ACME account.
    CaaPin,
    /// dns open -> basic: choose a DNS provider.
    DnsProvider,
    /// dns basic -> strict: pin the approval host's records.
    DnsPin,
    /// approver-auth: these methods for every policy weaker than the target.
    Methods(Vec<MethodKind>),
    /// client-auth open -> basic: tokens only, also on localhost.
    TokensOnly,
    /// client-auth basic -> strict: SSH forced commands instead of tokens.
    SshOnly,
    /// client-auth basic -> strict: client certificates instead of tokens.
    MtlsOnly,
    /// secrets: run setup's vault step (a real vault, or a stronger unlock).
    VaultStep,
    /// secrets: name the items each operation reads (a catalogue edit by hand).
    NameItems,
    /// secrets: tie each http operation's secrets one scope closer to its destination, and put
    /// each command's client values only in whole operands.
    ScopeOperations,
    /// root-runs: the root policy's methods.
    RootMethods(Vec<MethodKind>),
    /// root-runs: turn them off.
    RootOff,
    /// notifications open -> basic: run setup's notification step.
    NotifyStep,
    /// notifications basic -> strict: leave operation and client names out of messages.
    HideNames,
    /// audit open -> basic: chattr +a.
    AppendOnly,
    /// audit basic -> strict: also send records to a remote syslog.
    RemoteSyslog,
    /// service: install the unit with its own user and the sandbox.
    ServiceStep,
}

impl Choice {
    pub fn label(&self) -> String {
        match self {
            Choice::RestrictSources => {
                "Allow only the networks approvers and clients use (server.allowed_sources)".into()
            }
            Choice::BindAddress => "Listen on one address instead of all (server.listen)".into(),
            Choice::CertificateStep => {
                "Use certificate files, ACME, or a reverse proxy (setup's certificate step)".into()
            }
            Choice::CaaPin => "Pin a CAA record to this ACME account (tls.acme.caa_pin)".into(),
            Choice::DnsProvider => "Choose your DNS provider (dns.provider)".into(),
            Choice::DnsPin => {
                "Pin the approval host's A/AAAA and CAA records and refuse approvals when they change (dns.pin)".into()
            }
            Choice::Methods(m) => format!(
                "Accept only {} for these policies",
                m.iter().map(|m| m.name()).collect::<Vec<_>>().join(" or ")
            ),
            Choice::TokensOnly => "Require a token from programs on this host too".into(),
            Choice::SshOnly => "Clients use SSH forced commands; turn tokens off".into(),
            Choice::MtlsOnly => "Clients use client certificates (mTLS); turn tokens off".into(),
            Choice::VaultStep => "Change the secret store or where its unlock secret lives (setup's vault step)".into(),
            Choice::NameItems => "Name the items each operation reads in catalogue.toml".into(),
            Choice::ScopeOperations => {
                "Fix each http operation's destination host (destination, plain_http) and keep command values to whole operands (values) in catalogue.toml".into()
            }
            Choice::RootMethods(m) => format!(
                "Approve root runs with {}",
                m.iter().map(|m| m.name()).collect::<Vec<_>>().join(" or ")
            ),
            Choice::RootOff => "Turn root runs off".into(),
            Choice::NotifyStep => "Add a notification channel (setup's notification step)".into(),
            Choice::HideNames => "Leave operation and client names out of notifications".into(),
            Choice::AppendOnly => "Make the audit log append-only (chattr +a)".into(),
            Choice::RemoteSyslog => "Also send each audit record to a remote syslog server".into(),
            Choice::ServiceStep => {
                "Run as the vault-gate account in the systemd sandbox (setup installs the unit)".into()
            }
        }
    }

    /// The setup step that carries this choice out, for choices that need more than an edit.
    pub fn setup_piece(&self) -> Option<&'static str> {
        match self {
            Choice::CertificateStep => Some("certificate"),
            Choice::VaultStep => Some("vault"),
            Choice::NotifyStep => Some("notifications"),
            Choice::ServiceStep => Some("address"),
            _ => None,
        }
    }
}

/// The piece's level now, the level it moves to, and the ways to get there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Next {
    pub from: Level,
    pub to: Level,
    pub choices: Vec<Choice>,
}

/// What it takes to move `piece` up one level from where `report` (doctor's measure) has it;
/// `None` when it is already strict.
pub fn next(piece: Piece, cfg: &Config, cat: &Catalogue, report: &Report) -> Option<Next> {
    let from = report.level(piece)?;
    let to = match from {
        Level::Open => Level::Basic,
        Level::Basic => Level::Strict,
        Level::Strict => return None,
    };
    let basic = from == Level::Open;
    let choices = match piece {
        Piece::Network if basic => vec![Choice::RestrictSources],
        Piece::Network => vec![Choice::BindAddress],
        Piece::Tls if basic => vec![Choice::CertificateStep],
        Piece::Tls => {
            if cfg.tls.source == TlsSource::Acme {
                vec![Choice::CaaPin]
            } else {
                // Strict TLS is ACME with a CAA pin.
                vec![Choice::CertificateStep]
            }
        }
        Piece::Dns if basic => vec![Choice::DnsProvider],
        Piece::Dns => vec![Choice::DnsPin],
        // One level up: a shared secret from open, a signature from basic. A signature offered at
        // open would skip basic.
        Piece::ApproverAuth if basic => {
            vec![Choice::Methods(vec![
                MethodKind::Password,
                MethodKind::Totp,
            ])]
        }
        Piece::ApproverAuth => vec![Choice::Methods(vec![
            MethodKind::Passkey,
            MethodKind::SshSign,
        ])],
        Piece::ClientAuth if basic => vec![Choice::TokensOnly],
        // Behind a reverse proxy no client certificate reaches vault-gate.
        Piece::ClientAuth if cfg.tls.source == TlsSource::Proxy => vec![Choice::SshOnly],
        Piece::ClientAuth => vec![Choice::SshOnly, Choice::MtlsOnly],
        Piece::Secrets => {
            // Open: the test file backend, or clients may name any item. Basic to strict: an
            // unlock secret that is not a plain file.
            let mut c = Vec::new();
            if cfg.secrets.backend == SecretBackendKind::File || !basic {
                c.push(Choice::VaultStep);
            }
            if any_item(cat) {
                c.push(Choice::NameItems);
            }
            if cat
                .operations
                .iter()
                .any(|o| o.enabled && posture::operation_level(o) < to)
            {
                c.push(Choice::ScopeOperations);
            }
            c
        }
        // Turning root runs off counts as strict, so it is offered from basic only.
        Piece::RootRuns if basic => vec![Choice::RootMethods(vec![
            MethodKind::Password,
            MethodKind::Totp,
        ])],
        Piece::RootRuns => vec![
            Choice::RootMethods(vec![MethodKind::Passkey, MethodKind::SshSign]),
            Choice::RootOff,
        ],
        Piece::Notifications if basic => vec![Choice::NotifyStep],
        Piece::Notifications => vec![Choice::HideNames],
        Piece::Audit if basic => vec![Choice::AppendOnly],
        Piece::Audit => vec![Choice::RemoteSyslog],
        Piece::Service => vec![Choice::ServiceStep],
    };
    Some(Next { from, to, choices })
}

fn any_item(cat: &Catalogue) -> bool {
    cat.operations
        .iter()
        .any(|o| o.enabled && o.kind == Kind::SecretRead && o.args.contains_key("item"))
}

/// What the person typed for a choice that needs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Input {
    pub networks: Vec<String>,
    pub address: String,
    pub syslog: String,
}

/// The edit a choice makes, plus the host commands it needs (each with its undo).
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub config: Config,
    pub catalogue: Catalogue,
    pub actions: Vec<Action>,
}

/// Apply a choice that edits files only. Choices that run a setup step are refused here.
pub fn edit(
    choice: &Choice,
    input: &Input,
    cfg: &Config,
    cat: &Catalogue,
    to: Level,
) -> Result<Change> {
    let mut c = cfg.clone();
    let mut k = cat.clone();
    let mut actions = Vec::new();
    match choice {
        Choice::RestrictSources => {
            if input.networks.is_empty() {
                return Err(Error::Invalid(
                    "name at least one network, such as 192.0.2.0/24".into(),
                ));
            }
            for n in &input.networks {
                gate_core::policy::Cidr::parse(n)?;
            }
            c.server.allowed_sources = input.networks.clone();
            if !c
                .server
                .allowed_sources
                .iter()
                .any(|n| n.starts_with("127.") || n == "::1")
            {
                // Keep programs on this host able to reach it.
                c.server.allowed_sources.push("127.0.0.1/32".into());
                c.server.allowed_sources.push("::1/128".into());
            }
        }
        Choice::BindAddress => {
            let ip: std::net::IpAddr = input
                .address
                .parse()
                .map_err(|_| Error::Invalid(format!("{:?} is not an IP address", input.address)))?;
            if ip.is_unspecified() {
                return Err(Error::Invalid(
                    "choose one address, not 0.0.0.0 or ::".into(),
                ));
            }
            let host = match ip {
                std::net::IpAddr::V6(_) => format!("[{ip}]"),
                std::net::IpAddr::V4(_) => ip.to_string(),
            };
            // Each port once: 0.0.0.0 and [::] on one port would become one address twice.
            let mut listen = Vec::new();
            for l in &c.server.listen {
                let port = l.rsplit(':').next().unwrap_or("8443");
                for w in crate::setup::answers::main_listen(&host, port) {
                    if !listen.contains(&w) {
                        listen.push(w);
                    }
                }
            }
            c.server.listen = listen;
        }
        Choice::CaaPin => {
            if !gate_core::config::dns_sets_caa(&c.dns.provider) {
                return Err(Error::Invalid(format!(
                    "a CAA pin needs a DNS provider that can write CAA records ({}); run vault-gate tighten dns first",
                    gate_core::config::CAA_PROVIDERS.join(", ")
                )));
            }
            c.tls.acme.caa_pin = true;
        }
        Choice::DnsPin => c.dns.pin = true,
        Choice::Methods(methods) => {
            let names: Vec<String> = k.policy.keys().cloned().collect();
            for name in names {
                // The piece's level is its weakest policy in use, so every policy in use
                // below the target level changes.
                let used = k.operations.iter().any(|o| o.enabled && o.policy == name);
                let Some(p) = k.policy.get_mut(&name) else {
                    continue;
                };
                if used && p.level() < to {
                    p.methods = methods.clone();
                    p.auto = false;
                }
            }
        }
        Choice::TokensOnly => {
            c.clients.localhost_open = false;
            c.clients.token = true;
        }
        Choice::SshOnly => {
            c.clients.localhost_open = false;
            c.clients.token = false;
            c.clients.ssh = true;
        }
        Choice::MtlsOnly => {
            c.clients.localhost_open = false;
            c.clients.token = false;
            c.clients.mtls = true;
        }
        Choice::RootMethods(methods) => {
            for o in k
                .operations
                .iter()
                .filter(|o| o.kind == Kind::RootRun && o.enabled)
            {
                let name = o.policy.clone();
                if let Some(p) = k.policy.get_mut(&name) {
                    p.methods = methods.clone();
                    p.auto = false;
                }
            }
        }
        Choice::RootOff => {
            c.root_runs.enabled = false;
            for o in k.operations.iter_mut().filter(|o| o.kind == Kind::RootRun) {
                o.enabled = false;
            }
        }
        Choice::HideNames => {
            for n in c.notify.iter_mut() {
                n.include_operation = false;
            }
        }
        Choice::AppendOnly => {
            c.audit.append_only = true;
            let log = c.audit_path();
            // `chattr +a` needs both files, and fixes their owner: they are made first.
            actions.push(Action::AuditLog { path: log.clone() });
            for file in [log.clone(), gate_core::audit::head_path(&log)] {
                let file = file.display().to_string();
                actions.push(Action::Command {
                    argv: sys::argv(&["chattr", "+a", &file]),
                    undo: Some(sys::argv(&["chattr", "-a", &file])),
                });
            }
        }
        Choice::RemoteSyslog => {
            let s = input.syslog.trim();
            if !(s.starts_with("udp://") || s.starts_with("tcp://")) || s.len() < 9 {
                return Err(Error::Invalid(
                    "give the syslog server as udp://host:514 or tcp://host:514".into(),
                ));
            }
            c.audit.syslog = s.to_string();
            c.audit.append_only = true;
        }
        Choice::ScopeOperations => {
            // The catalogue's own checks below name any operation whose url or argv does not
            // fit the scope it moves to.
            let scope = if to == Level::Strict {
                DestinationScope::Origin
            } else {
                DestinationScope::Host
            };
            for o in k.operations.iter_mut() {
                if !o.enabled || posture::operation_level(o) >= to {
                    continue;
                }
                if o.kind == Kind::Command {
                    o.values = CommandValues::Operands;
                } else {
                    o.plain_http = false;
                    o.destination = o.destination.max(scope);
                }
            }
        }
        Choice::NameItems => {
            return Err(Error::Invalid(
                "naming items is an edit of catalogue.toml: give each secret-read operation `secrets = { value = { item = \"name\" } }` and remove its `item` argument".into(),
            ));
        }
        Choice::DnsProvider
        | Choice::CertificateStep
        | Choice::VaultStep
        | Choice::NotifyStep
        | Choice::ServiceStep => {
            return Err(Error::Invalid(format!(
                "{} runs a setup step",
                choice.label()
            )));
        }
    }
    c.validate()?;
    k.validate()?;
    Ok(Change {
        config: c,
        catalogue: k,
        actions,
    })
}

/// The diff of config.toml and catalogue.toml a change makes.
pub fn change_diff(
    before_cfg: &Config,
    before_cat: &Catalogue,
    cfg: &Config,
    cat: &Catalogue,
) -> Result<String> {
    let mut out = diff::unified(&config_text(before_cfg)?, &config_text(cfg)?, "config.toml");
    out.push_str(&diff::unified(
        &catalogue_text(before_cat)?,
        &catalogue_text(cat)?,
        "catalogue.toml",
    ));
    Ok(out)
}

pub fn run(ui: &mut dyn Ui, piece_name: &str, config_path: &Path) -> Result<()> {
    let piece = Piece::parse(piece_name).ok_or_else(|| {
        Error::Invalid(format!(
            "unknown piece {piece_name:?}; one of {}",
            Piece::ALL.map(|p| p.name()).join(", ")
        ))
    })?;
    sys::require_root("tighten")?;
    let root = Path::new("/");
    let mut real = sys::Real;
    let _lock = crate::setup::apply::lock(root)?;
    if !crate::setup::finish_pending(ui, &Config::load(config_path)?, &mut real, true)? {
        return Ok(());
    }
    let cfg = Config::load(config_path)?;
    let cat = Catalogue::load(&cfg.paths.catalogue())?;
    if piece == Piece::Dns && cfg.dns.pin {
        // Strict already; after a record changed on purpose the pin is taken again here.
        ui.say("dns is strict: every approval is checked against the DNS pin.");
        if ui.confirm(
            "Take the DNS pin again from the records as they are now?",
            false,
        )? {
            pin_again(&cfg, &cat, config_path, root, &mut real)?;
            say_pinned(ui, &cfg);
        }
        return Ok(());
    }
    let expect = crate::doctor::expect_here();
    let before = measure(&cfg, &cat, root, expect, &mut real)?;
    let Some(n) = next(piece, &cfg, &cat, &before) else {
        ui.say(&format!("{} is already strict.", piece.name()));
        return Ok(());
    };
    ui.say(&format!(
        "{} is {}; to reach {}:",
        piece.name(),
        n.from,
        n.to
    ));
    let labels: Vec<String> = n.choices.iter().map(Choice::label).collect();
    let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let pick = ui.choose("Choice", &refs, 1)?;
    let choice = &n.choices[pick - 1];
    let host = Host {
        binary: std::env::current_exe()
            .map_err(|e| Error::Io(format!("cannot find this program's path: {e}")))?,
        packaged_unit: false,
        user_exists: sys::account(root, templates::SERVICE_USER).is_some(),
        running: sys::unit_state(&mut real, templates::UNIT_NAME).0,
        unlock_file: false,
        unlock_cred: false,
    };
    let plan = match choice.setup_piece() {
        Some(step) => {
            ui.say(&format!("This runs setup's {step} step."));
            let Some(mut plan) = crate::setup::plan_piece(ui, step, config_path, &mut real)? else {
                ui.say("Nothing changed.");
                return Ok(());
            };
            if piece == Piece::Tls
                && n.from == Level::Basic
                && plan.config.tls.source == TlsSource::Acme
                && !plan.config.tls.acme.caa_pin
            {
                // Strict TLS is ACME with the CAA pin: the pin is the rest of this one change.
                let ch = edit(
                    &Choice::CaaPin,
                    &Input::default(),
                    &plan.config,
                    &plan.catalogue,
                    n.to,
                )?;
                plan.set_config(ch.config)?;
            }
            plan
        }
        None => {
            let ch = direct_change(ui, choice, &cfg, &cat, n.to)?;
            let facts = crate::wire::facts(&cfg)?;
            let (extra, ready) =
                transport_ready(choice, &cfg, &facts, root, config_path, &mut real)?;
            Plan::change(
                config_path,
                (&cfg, &cat),
                ch.config,
                ch.catalogue,
                &host,
                [ch.actions, extra].concat(),
                ready,
            )?
        }
    };
    // Every file the service will open, asked of it in the sandbox the change leaves.
    crate::setup::check_service_files(&mut real, root, &plan, false)?;
    let facts = crate::wire::facts(&cfg)?;
    check_move(
        piece,
        n.to,
        &posture::evaluate(&cfg, &cat, &facts),
        &posture::evaluate(&plan.config, &plan.catalogue, &facts),
        piece != Piece::Service,
    )?;
    let d = change_diff(&cfg, &cat, &plan.config, &plan.catalogue)?;
    ui.say(&d);
    ui.say(&plan.render());
    if !ui.confirm("Apply this change?", false)? {
        ui.say("Nothing changed.");
        return Ok(());
    }
    // The change is kept only with its record: one that cannot be recorded is undone. The DNS
    // pin a change turns on, and the audit log a change makes append-only, are prepared inside
    // it, as plan steps, so an undone change leaves neither.
    crate::setup::apply::apply_recorded(
        &plan,
        root,
        &mut real,
        None,
        std::time::Duration::from_secs(60),
        (
            "config",
            serde_json::json!({"tighten": piece.name(), "from": n.from.to_string(), "to": n.to.to_string()}),
        ),
        &mut |s| {
            let after = measure(&plan.config, &plan.catalogue, root, expect, s)?;
            check_move(piece, n.to, &before, &after, true)
        },
    )?;
    if plan
        .actions
        .iter()
        .any(|a| matches!(a, Action::DnsPin { .. }))
    {
        say_pinned(ui, &plan.config);
    }
    crate::setup::after_steps(ui, &plan, true)?;
    ui.say("Done. vault-gate doctor shows the new level.");
    Ok(())
}

/// The levels as doctor measures them: the configuration, the credential stores and the host
/// (the unit's sandbox decides the service piece).
fn measure(
    cfg: &Config,
    cat: &Catalogue,
    root: &Path,
    expect: crate::doctor::Expect,
    sys: &mut dyn sys::System,
) -> Result<Report> {
    let facts = crate::wire::facts(cfg)?;
    let mut r = posture::evaluate(cfg, cat, &facts);
    crate::doctor::system_checks(cfg, root, expect, sys, &mut r);
    Ok(r)
}

/// A change moves `piece` to exactly `to` and leaves every other piece where it was. `exact`
/// off: the configuration alone cannot show the level (the service piece before its unit is
/// written), so only an overshoot is refused.
fn check_move(piece: Piece, to: Level, before: &Report, after: &Report, exact: bool) -> Result<()> {
    let got = after.level(piece);
    if got != Some(to) && (exact || got > Some(to)) {
        return Err(Error::Refused(format!(
            "this change would leave {} at {}, not {to}; tighten moves a piece one level, and nothing was kept",
            piece.name(),
            got.map_or("unknown".into(), |l| l.to_string()),
        )));
    }
    for other in Piece::ALL.into_iter().filter(|p| *p != piece) {
        let (was, now) = (before.level(other), after.level(other));
        if was != now {
            return Err(Error::Refused(format!(
                "this change would also move {} from {} to {}; tighten changes one piece, so do that one on its own first, and nothing was kept",
                other.name(),
                was.map_or("unknown".into(), |l| l.to_string()),
                now.map_or("unknown".into(), |l| l.to_string()),
            )));
        }
    }
    Ok(())
}

/// A change `edit` makes, with what it asks for first.
fn direct_change(
    ui: &mut dyn Ui,
    choice: &Choice,
    cfg: &Config,
    cat: &Catalogue,
    to: Level,
) -> Result<Change> {
    if *choice == Choice::DnsProvider {
        let d = crate::setup::collect::dns(ui)?;
        let mut c = cfg.clone();
        c.dns.provider = d.provider;
        c.dns.credentials = d.credentials;
        c.dns.options = d.options;
        c.validate()?;
        return Ok(Change {
            config: c,
            catalogue: cat.clone(),
            actions: vec![],
        });
    }
    let mut input = Input::default();
    match choice {
        Choice::RestrictSources => {
            let s = ui.ask(
                "Networks, separated by commas (for example 192.0.2.0/24)",
                "",
            )?;
            input.networks = s
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
        }
        Choice::BindAddress => input.address = ui.ask("This host's address to listen on", "")?,
        Choice::RemoteSyslog => input.syslog = ui.ask("Syslog server", "udp://192.0.2.20:514")?,
        _ => {}
    }
    edit(choice, &input, cfg, cat, to)
}

/// A client transport replaces the previous one only when a client can use it, and the change
/// owns what that takes. Before anything changes: the client exists (a token client; a
/// certificate client, with TLS served by vault-gate itself, since a reverse proxy passes no
/// client certificate on; an SSH client whose `authorized_keys` line, as `clients add` prints it
/// for this binary and configuration, is installed in the service account's home, on a host
/// with an SSH server and client to log in with). The change gives the account a shell that
/// runs the forced command (undone with the change), and once the service restarted with the
/// new configuration, a client of the new transport must get through it (`Ready`; for SSH a
/// login through this host's sshd and the forced command) before the change is kept.
pub fn transport_ready(
    choice: &Choice,
    cfg: &Config,
    facts: &posture::Facts,
    root: &Path,
    config_path: &Path,
    sys: &mut dyn sys::System,
) -> Result<(Vec<Action>, Vec<Ready>)> {
    let has = |t: &str| facts.clients.iter().any(|(_, k)| k == t);
    let refuse = |what: &str| {
        Err(Error::Refused(format!(
            "{what}, so this change would lock every client out; nothing was changed"
        )))
    };
    match choice {
        Choice::TokensOnly => {
            if !has("token") {
                return refuse(
                    "no token client is registered (sudo vault-gate clients add <name> --tier agent prints a token); programs on this host need one once localhost needs a token",
                );
            }
            Ok((Vec::new(), vec![Ready::Token]))
        }
        Choice::MtlsOnly => {
            if cfg.tls.source == TlsSource::Proxy {
                return refuse(
                    "TLS ends at the reverse proxy, which passes no client certificate on to vault-gate",
                );
            }
            if !has("mtls") {
                return refuse(
                    "no certificate client is registered (sudo vault-gate clients add <name> --transport mtls --out <directory>)",
                );
            }
            Ok((Vec::new(), vec![Ready::Certificate]))
        }
        Choice::SshOnly => {
            let user = templates::SERVICE_USER;
            let missing = format!(
                "no SSH client has its line installed in the {user} account's ~/.ssh/authorized_keys as vault-gate clients add prints it for this binary and configuration (sudo vault-gate clients add <name> --transport ssh --ssh-key <key.pub>)"
            );
            if !has("ssh") {
                return refuse(&missing);
            }
            let registry = gate_server::clients::Registry::open(&crate::setup::plan::under(
                root,
                &cfg.paths.clients(),
            ))?;
            let forced = crate::admin::forced_command(config_path)?;
            let installed = sys::authorized_keys(root, user);
            let installed_client = registry.list()?.into_iter().any(|c| {
                c.public_key.as_deref().is_some_and(|key| {
                    let line = forced.line(&c.name, &c.id, key);
                    installed.iter().any(|l| l.trim() == line)
                })
            });
            if !installed_client {
                return refuse(&missing);
            }
            let (host, port) = sys::sshd_endpoint(sys, user)?;
            let ready = Ready::Ssh { host, port };
            let mut extra = Vec::new();
            // sshd runs the forced command through the account's login shell.
            if let Some(shell) = sys::account_shell(root, user)
                && sys::shell_refuses_commands(&shell)
            {
                extra.push(Action::Command {
                    argv: sys::argv(&["usermod", "--shell", "/bin/sh", user]),
                    undo: Some(sys::argv(&["usermod", "--shell", &shell, user])),
                });
            }
            Ok((extra, vec![ready]))
        }
        _ => Ok((Vec::new(), Vec::new())),
    }
}

/// Take the DNS pin again for a configuration that has it on (after a record changed on
/// purpose), as a change like any other: journaled, recorded in the audit log, and undone with
/// the earlier pin back when it fails or is stopped.
fn pin_again(
    cfg: &Config,
    cat: &Catalogue,
    config_path: &Path,
    root: &Path,
    sys: &mut dyn sys::System,
) -> Result<()> {
    crate::setup::apply::apply_recorded(
        &Plan::pin_again(config_path, cfg, cat),
        root,
        sys,
        None,
        std::time::Duration::from_secs(60),
        (
            "config",
            serde_json::json!({"tighten": Piece::Dns.name(), "dns_pin": "taken again"}),
        ),
        &mut |_| Ok(()),
    )
}

/// What a kept run's DNS pin covers.
fn say_pinned(ui: &mut dyn Ui, cfg: &Config) {
    ui.say(&format!(
        "Pinned the A, AAAA and CAA records of {} name(s), and what their nameservers serve, in {}.",
        gate_net::dns::pin_names(cfg).len(),
        gate_net::dns::pin_path(cfg).display()
    ));
}

/// Restart the service if it runs, so it reads the new files. For the admin commands that can
/// do no more than try; a posture change goes through the setup transaction instead.
pub fn restart(sys: &mut dyn sys::System) {
    if sys::unit_state(sys, templates::UNIT_NAME).0 {
        let _ = sys.run(
            &sys::argv(&["systemctl", "restart", templates::UNIT_NAME]),
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::plan::SUDOERS_PATH;

    /// Taking the DNS pin again on a strict piece is a change like the first pin: taken by the
    /// host's pin step inside a run, kept only with its audit record, and undone with the earlier
    /// pin back when it is not kept.
    #[test]
    fn taking_the_dns_pin_again_goes_through_the_change_transaction() {
        use crate::setup::plan::under;
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let etc = Path::new("/etc/vault-gate");
        let config_path = etc.join("config.toml");
        let mut cfg = Config::default();
        cfg.dns.pin = true;
        let cat = Catalogue::default_catalogue();
        let file = under(root, &config_path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, config_text(&cfg).unwrap()).unwrap();
        let pin = under(root, &crate::wire::dns_pin_path(&cfg));
        std::fs::create_dir_all(pin.parent().unwrap()).unwrap();
        std::fs::write(&pin, "the earlier pin").unwrap();

        let mut r = sys::Recorder::default();
        pin_again(&cfg, &cat, &config_path, root, &mut r).unwrap();
        assert!(r.ran.iter().any(|(l, _)| l.starts_with("take dns pin")));
        assert_eq!(std::fs::read_to_string(&pin).unwrap(), "{}");
        let log = under(root, &cfg.audit_path());
        let last = gate_core::audit::Audit::new(log.clone()).tail(1).unwrap();
        assert_eq!(last[0].event, "config");
        assert_eq!(last[0].detail["dns_pin"], "taken again");
        assert!(!crate::setup::apply::pending(root, etc));
        // Nothing restarts: the service reads the pin at each check.
        assert!(
            !r.ran
                .iter()
                .any(|(l, _)| l.starts_with("systemctl restart") || l.starts_with("probe"))
        );

        // The record cannot be written (the log's path is a directory, for root too): the
        // change is not kept, and the earlier pin is back.
        std::fs::write(&pin, "the earlier pin").unwrap();
        std::fs::remove_file(&log).unwrap();
        std::fs::remove_file(gate_core::audit::head_path(&log)).unwrap();
        std::fs::create_dir(&log).unwrap();
        let mut r = sys::Recorder::default();
        let e = pin_again(&cfg, &cat, &config_path, root, &mut r).unwrap_err();
        assert!(e.to_string().contains("audit record"), "{e}");
        assert!(r.ran.iter().any(|(l, _)| l.starts_with("take dns pin")));
        assert_eq!(std::fs::read_to_string(&pin).unwrap(), "the earlier pin");
        assert!(!crate::setup::apply::pending(root, etc));
    }

    #[test]
    fn tightening_secrets_scopes_each_operation_one_step_and_names_the_ones_that_do_not_fit() {
        let mut cfg = Config::default();
        cfg.secrets.backend = SecretBackendKind::Bw;
        cfg.secrets.unlock = "prompt".into();
        let text = |url: &str| {
            format!(
                r#"[policy.default]
[[operation]]
name = "api.call"
kind = "http"
url = "{url}"
[operation.args.port]
pattern = "[0-9]+"
[[operation]]
name = "db.dump"
kind = "command"
argv = ["/usr/bin/pg_dump", "--", "{{table}}"]
[operation.args.table]
pattern = "[a-z]+"
"#
            )
        };
        // Open: the http host may come from arguments and the command takes inline values.
        let cat = Catalogue::parse(&text("https://api.example.com:{port}/v1")).unwrap();
        let n = nx(Piece::Secrets, &cfg, &cat).unwrap();
        assert_eq!((n.from, n.to), (Level::Open, Level::Basic));
        assert!(n.choices.contains(&Choice::ScopeOperations));
        let ch = edit(
            &Choice::ScopeOperations,
            &Input::default(),
            &cfg,
            &cat,
            n.to,
        )
        .unwrap();
        assert_eq!(
            report(&cfg, &ch.catalogue).level(Piece::Secrets),
            Some(Level::Basic)
        );
        // Basic to strict: the port placeholder does not fit an origin the operator writes out,
        // and the refusal names the operation.
        let n = nx(Piece::Secrets, &cfg, &ch.catalogue).unwrap();
        assert!(n.choices.contains(&Choice::ScopeOperations));
        let e = edit(
            &Choice::ScopeOperations,
            &Input::default(),
            &cfg,
            &ch.catalogue,
            n.to,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("api.call"), "{e}");
        let cat = Catalogue::parse(&text("https://api.example.com/v1")).unwrap();
        let ch = edit(
            &Choice::ScopeOperations,
            &Input::default(),
            &cfg,
            &cat,
            Level::Strict,
        )
        .unwrap();
        assert_eq!(
            report(&cfg, &ch.catalogue).level(Piece::Secrets),
            Some(Level::Strict)
        );
        assert!(nx(Piece::Secrets, &cfg, &ch.catalogue).is_none());
    }

    fn report(cfg: &Config, cat: &Catalogue) -> Report {
        let facts = posture::Facts {
            enrolled: vec![
                ("alice".into(), MethodKind::Password),
                ("alice".into(), MethodKind::Passkey),
            ],
            clients: vec![],
            ..Default::default()
        };
        posture::evaluate(cfg, cat, &facts)
    }

    fn eval(cfg: &Config, cat: &Catalogue, piece: Piece) -> Level {
        report(cfg, cat).level(piece).unwrap()
    }

    fn nx(piece: Piece, cfg: &Config, cat: &Catalogue) -> Option<Next> {
        next(piece, cfg, cat, &report(cfg, cat))
    }

    /// Take the first edit-only choice at each level until the piece is strict.
    fn climb(
        piece: Piece,
        mut cfg: Config,
        mut cat: Catalogue,
        input: &Input,
    ) -> (Config, Catalogue, Vec<Level>) {
        let mut seen = vec![eval(&cfg, &cat, piece)];
        while let Some(n) = nx(piece, &cfg, &cat) {
            let choice = n
                .choices
                .iter()
                .find(|c| {
                    c.setup_piece().is_none()
                        && **c != Choice::DnsProvider
                        && **c != Choice::NameItems
                })
                .unwrap_or_else(|| panic!("{piece:?} at {} has no edit-only choice", n.from))
                .clone();
            let ch = edit(&choice, input, &cfg, &cat, n.to).unwrap();
            check_move(
                piece,
                n.to,
                &report(&cfg, &cat),
                &report(&ch.config, &ch.catalogue),
                true,
            )
            .unwrap();
            cfg = ch.config;
            cat = ch.catalogue;
            seen.push(eval(&cfg, &cat, piece));
        }
        (cfg, cat, seen)
    }

    fn input() -> Input {
        Input {
            networks: vec!["192.0.2.0/24".into()],
            address: "192.0.2.10".into(),
            syslog: "udp://198.51.100.5:514".into(),
        }
    }

    #[test]
    fn next_choices_by_level() {
        let cfg = Config::default();
        let cat = Catalogue::default_catalogue();
        let n = nx(Piece::Network, &cfg, &cat).unwrap();
        assert_eq!((n.from, n.to), (Level::Open, Level::Basic));
        assert_eq!(n.choices, [Choice::RestrictSources]);
        assert_eq!(
            nx(Piece::Tls, &cfg, &cat).unwrap().choices,
            [Choice::CertificateStep]
        );
        assert_eq!(
            nx(Piece::ClientAuth, &cfg, &cat).unwrap().choices,
            [Choice::TokensOnly]
        );
        assert_eq!(
            nx(Piece::Notifications, &cfg, &cat).unwrap().choices,
            [Choice::NotifyStep]
        );
        assert_eq!(
            nx(Piece::Audit, &cfg, &cat).unwrap().choices,
            [Choice::AppendOnly]
        );
        assert!(
            nx(Piece::RootRuns, &cfg, &cat).is_none(),
            "off counts as strict"
        );
        let secrets = nx(Piece::Secrets, &cfg, &cat).unwrap().choices;
        assert!(secrets.contains(&Choice::NameItems));
        let mut acme = cfg.clone();
        acme.tls.source = TlsSource::Acme;
        assert_eq!(
            nx(Piece::Tls, &acme, &cat).unwrap().choices,
            [Choice::CaaPin]
        );
        let mut basic = cfg.clone();
        basic.clients.localhost_open = false;
        assert_eq!(
            nx(Piece::ClientAuth, &basic, &cat).unwrap().choices,
            [Choice::SshOnly, Choice::MtlsOnly]
        );
        // Behind a reverse proxy no client certificate reaches vault-gate.
        basic.tls.source = TlsSource::Proxy;
        basic.server.trusted_proxy = "127.0.0.1".into();
        assert_eq!(
            nx(Piece::ClientAuth, &basic, &cat).unwrap().choices,
            [Choice::SshOnly]
        );
    }

    /// The level offered comes from the measure handed in (doctor's), not from the files alone:
    /// a service whose unit lacks the sandbox is basic even when its configuration names the
    /// account.
    #[test]
    fn the_next_level_starts_from_the_measured_level() {
        let cfg = Config::default();
        let cat = Catalogue::default_catalogue();
        let mut measured = report(&cfg, &cat);
        for p in &mut measured.pieces {
            if p.piece == Piece::Network {
                p.level = Level::Basic;
            }
        }
        let n = next(Piece::Network, &cfg, &cat, &measured).unwrap();
        assert_eq!((n.from, n.to), (Level::Basic, Level::Strict));
        assert_eq!(n.choices, [Choice::BindAddress]);
    }

    #[test]
    fn edit_only_pieces_climb_to_strict() {
        let input = input();
        let cat = Catalogue::default_catalogue();
        let (cfg, _, seen) = climb(Piece::Network, Config::default(), cat.clone(), &input);
        assert_eq!(seen, [Level::Open, Level::Basic, Level::Strict]);
        assert_eq!(cfg.server.listen, ["192.0.2.10:8443", "127.0.0.1:8443"]);
        assert!(
            cfg.server
                .allowed_sources
                .contains(&"127.0.0.1/32".to_string())
        );

        let (_, _, seen) = climb(Piece::ClientAuth, Config::default(), cat.clone(), &input);
        assert_eq!(seen, [Level::Open, Level::Basic, Level::Strict]);

        let (cfg, _, seen) = climb(Piece::Audit, Config::default(), cat.clone(), &input);
        assert_eq!(seen, [Level::Open, Level::Basic, Level::Strict]);
        assert_eq!(cfg.audit.syslog, "udp://198.51.100.5:514");

        let (_, cat2, seen) = climb(Piece::ApproverAuth, Config::default(), cat.clone(), &input);
        assert_eq!(seen, [Level::Open, Level::Basic, Level::Strict]);
        assert!(cat2.policy["default"].level() >= Level::Basic);

        let mut dns = Config::default();
        dns.dns.provider = "cloudflare".into();
        let (cfg, _, seen) = climb(Piece::Dns, dns, cat.clone(), &input);
        assert_eq!(seen, [Level::Basic, Level::Strict]);
        assert!(cfg.dns.pin);
    }

    #[test]
    fn root_runs_tighten_their_own_policy() {
        let mut cfg = Config::default();
        cfg.root_runs.enabled = true;
        let mut cat = Catalogue::default_catalogue();
        cat.operations
            .iter_mut()
            .find(|o| o.name == "root.run")
            .unwrap()
            .enabled = true;
        let n = nx(Piece::RootRuns, &cfg, &cat).unwrap();
        assert_eq!(n.from, Level::Open);
        assert!(
            !n.choices.contains(&Choice::RootOff),
            "off is strict, two levels up from open"
        );
        let mut basic = cat.clone();
        basic.policy.get_mut("root").unwrap().methods = vec![MethodKind::Password];
        assert!(
            nx(Piece::RootRuns, &cfg, &basic)
                .unwrap()
                .choices
                .contains(&Choice::RootOff)
        );
        let (_, cat2, seen) = climb(Piece::RootRuns, cfg.clone(), cat.clone(), &Input::default());
        assert_eq!(seen.last(), Some(&Level::Strict));
        assert_eq!(
            cat2.policy["default"].methods,
            [MethodKind::Click],
            "only root's policy changes"
        );
        let off = edit(
            &Choice::RootOff,
            &Input::default(),
            &cfg,
            &cat,
            Level::Strict,
        )
        .unwrap();
        assert!(!off.config.root_runs.enabled);
        assert!(!off.catalogue.operation("root.run").unwrap().enabled);
    }

    fn host(running: bool) -> Host {
        Host {
            binary: "/usr/bin/vault-gate".into(),
            packaged_unit: true,
            user_exists: true,
            running,
            unlock_file: false,
            unlock_cred: false,
        }
    }

    /// Root runs turned off by tighten take the sudo rule and the drop-in that lifts the
    /// sandbox with them, exactly as setup's root-runs step does.
    #[test]
    fn turning_root_runs_off_removes_what_setup_would() {
        let mut cfg = Config::default();
        cfg.root_runs.enabled = true;
        let mut cat = Catalogue::default_catalogue();
        cat.operations
            .iter_mut()
            .find(|o| o.name == "root.run")
            .unwrap()
            .enabled = true;
        let off = edit(
            &Choice::RootOff,
            &Input::default(),
            &cfg,
            &cat,
            Level::Strict,
        )
        .unwrap();
        let p = Plan::change(
            Path::new("/etc/vault-gate/config.toml"),
            (&cfg, &cat),
            off.config,
            off.catalogue,
            &host(true),
            off.actions,
            vec![],
        )
        .unwrap();
        for path in [
            SUDOERS_PATH,
            "/etc/systemd/system/vault-gate.service.d/root-runs.conf",
        ] {
            assert!(
                p.actions.contains(&Action::Remove { path: path.into() }),
                "{path}"
            );
        }
        let reload = p
            .actions
            .iter()
            .position(|a| matches!(a, Action::Command { argv, .. } if argv.join(" ") == "systemctl daemon-reload"))
            .unwrap();
        let restart = p
            .actions
            .iter()
            .position(|a| matches!(a, Action::Command { argv, .. } if argv.join(" ") == "systemctl restart vault-gate.service"))
            .unwrap();
        assert!(reload < restart);
    }

    /// Listening on one address keeps loopback on the same port, so programs on this host still
    /// reach the service (the client's default is https://localhost:8443) and still count as
    /// this host; each address is bound once, and the piece is strict.
    #[test]
    fn binding_one_address_keeps_loopback_for_this_host() {
        let mut cfg = Config::default();
        cfg.server.allowed_sources = vec!["192.0.2.0/24".into()];
        cfg.server.listen = vec!["0.0.0.0:8443".into(), "[::]:8443".into()];
        let cat = Catalogue::default_catalogue();
        let bind = |address: &str| {
            let mut i = input();
            i.address = address.into();
            edit(&Choice::BindAddress, &i, &cfg, &cat, Level::Strict)
                .unwrap()
                .config
        };
        let c = bind("192.0.2.10");
        assert_eq!(c.server.listen, ["192.0.2.10:8443", "127.0.0.1:8443"]);
        assert_eq!(eval(&c, &cat, Piece::Network), Level::Strict);
        assert_eq!(
            bind("2001:db8::10").server.listen,
            ["[2001:db8::10]:8443", "[::1]:8443"]
        );
        assert_eq!(bind("127.0.0.1").server.listen, ["127.0.0.1:8443"]);
    }

    /// The candidate binds one address: the health check asks that address, not loopback.
    #[test]
    fn the_health_check_asks_the_address_the_candidate_binds() {
        let mut cfg = Config::default();
        cfg.server.allowed_sources = vec!["192.0.2.0/24".into()];
        let cat = Catalogue::default_catalogue();
        let url = |address: &str| {
            let mut i = input();
            i.address = address.into();
            let ch = edit(&Choice::BindAddress, &i, &cfg, &cat, Level::Strict).unwrap();
            let p = Plan::change(
                Path::new("/etc/vault-gate/config.toml"),
                (&cfg, &cat),
                ch.config,
                ch.catalogue,
                &host(true),
                vec![],
                vec![],
            )
            .unwrap();
            p.actions
                .iter()
                .find_map(|a| match a {
                    Action::WaitHealthy { url } => Some(url.clone()),
                    _ => None,
                })
                .unwrap()
        };
        assert_eq!(url("192.0.2.10"), "https://192.0.2.10:8443/healthz");
        assert_eq!(url("2001:db8::10"), "https://[2001:db8::10]:8443/healthz");
        let mut any6 = cfg.clone();
        any6.server.listen = vec!["[::]:9443".into()];
        assert_eq!(
            crate::setup::plan::health_url(&any6),
            "https://[::1]:9443/healthz"
        );
        assert_eq!(
            crate::setup::plan::health_url(&Config::default()),
            "https://127.0.0.1:8443/healthz"
        );
    }

    #[test]
    fn bad_inputs_and_preconditions_are_refused() {
        let cfg = Config::default();
        let cat = Catalogue::default_catalogue();
        let bad = Input {
            networks: vec!["192.0.2.0/33".into()],
            address: "0.0.0.0".into(),
            syslog: "http://example.com".into(),
        };
        assert!(edit(&Choice::RestrictSources, &bad, &cfg, &cat, Level::Basic).is_err());
        assert!(edit(&Choice::BindAddress, &bad, &cfg, &cat, Level::Strict).is_err());
        assert!(edit(&Choice::RemoteSyslog, &bad, &cfg, &cat, Level::Strict).is_err());
        assert!(edit(&Choice::CaaPin, &bad, &cfg, &cat, Level::Strict).is_err());
        assert!(edit(&Choice::VaultStep, &bad, &cfg, &cat, Level::Basic).is_err());
    }

    #[test]
    fn the_diff_shows_the_change_and_its_undo() {
        let cfg = Config::default();
        let cat = Catalogue::default_catalogue();
        let ch = edit(
            &Choice::AppendOnly,
            &Input::default(),
            &cfg,
            &cat,
            Level::Basic,
        )
        .unwrap();
        let d = change_diff(&cfg, &cat, &ch.config, &ch.catalogue).unwrap();
        assert!(d.contains("--- config.toml"));
        assert!(d.contains("-append_only = false"));
        assert!(d.contains("+append_only = true"));
        assert!(
            !d.contains("catalogue.toml"),
            "an unchanged catalogue shows no diff"
        );
        assert_eq!(
            ch.actions,
            [
                Action::AuditLog {
                    path: "/var/lib/vault-gate/audit.log".into()
                },
                Action::Command {
                    argv: sys::argv(&["chattr", "+a", "/var/lib/vault-gate/audit.log"]),
                    undo: Some(sys::argv(&[
                        "chattr",
                        "-a",
                        "/var/lib/vault-gate/audit.log"
                    ])),
                },
                Action::Command {
                    argv: sys::argv(&["chattr", "+a", "/var/lib/vault-gate/audit.log.head"]),
                    undo: Some(sys::argv(&[
                        "chattr",
                        "-a",
                        "/var/lib/vault-gate/audit.log.head"
                    ])),
                },
            ]
        );
    }

    /// Every edit-only choice offered at each level of a piece, taken from the same starting point:
    /// the piece must be at exactly the level the menu named, no higher and no lower.
    fn each_choice_lands_on_the_next_level(piece: Piece, cfg: Config, cat: Catalogue) {
        let input = input();
        let (mut cfg, mut cat) = (cfg, cat);
        while let Some(n) = nx(piece, &cfg, &cat) {
            let mut stepped = None;
            for choice in &n.choices {
                if choice.setup_piece().is_some()
                    || matches!(choice, Choice::DnsProvider | Choice::NameItems)
                {
                    continue;
                }
                let ch = edit(choice, &input, &cfg, &cat, n.to).unwrap();
                assert_eq!(
                    eval(&ch.config, &ch.catalogue, piece),
                    n.to,
                    "{piece:?} at {}: {choice:?}",
                    n.from
                );
                stepped.get_or_insert((ch.config, ch.catalogue));
            }
            let Some((c, k)) = stepped else { break };
            (cfg, cat) = (c, k);
        }
    }

    #[test]
    fn no_offered_choice_skips_a_level() {
        let cat = Catalogue::default_catalogue();
        for piece in [
            Piece::Network,
            Piece::ApproverAuth,
            Piece::ClientAuth,
            Piece::Audit,
        ] {
            each_choice_lands_on_the_next_level(piece, Config::default(), cat.clone());
        }
        let mut dns = Config::default();
        dns.dns.provider = "cloudflare".into();
        each_choice_lands_on_the_next_level(Piece::Dns, dns, cat.clone());
        let mut root = Config::default();
        root.root_runs.enabled = true;
        let mut rcat = cat.clone();
        rcat.operations
            .iter_mut()
            .find(|o| o.name == "root.run")
            .unwrap()
            .enabled = true;
        each_choice_lands_on_the_next_level(Piece::RootRuns, root, rcat);
        let mut acme = Config::default();
        acme.tls.source = TlsSource::Acme;
        acme.dns.provider = "cloudflare".into();
        each_choice_lands_on_the_next_level(Piece::Tls, acme, cat);
    }

    /// What setup's notification step makes from open with the names hidden is strict: two
    /// levels at once, refused before anything is applied. So is a step that also moves another
    /// piece, and one that stops short.
    #[test]
    fn a_change_must_move_its_piece_exactly_one_level_and_nothing_else() {
        let cfg = Config::default();
        let cat = Catalogue::default_catalogue();
        let before = report(&cfg, &cat);
        let mut hidden = cfg.clone();
        hidden.notify = vec![gate_core::config::Notify {
            kind: "ntfy".into(),
            options: [("topic".to_string(), "approvals".to_string())].into(),
            credentials: None,
            include_operation: false,
        }];
        let e = check_move(
            Piece::Notifications,
            Level::Basic,
            &before,
            &report(&hidden, &cat),
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("notifications at strict, not basic"), "{e}");
        let mut shown = hidden.clone();
        shown.notify[0].include_operation = true;
        check_move(
            Piece::Notifications,
            Level::Basic,
            &before,
            &report(&shown, &cat),
            true,
        )
        .unwrap();
        // ACME by dns-01 sets a DNS provider: dns would move too.
        let mut acme = cfg.clone();
        acme.tls.source = TlsSource::Files;
        acme.dns.provider = "cloudflare".into();
        let e = check_move(
            Piece::Tls,
            Level::Basic,
            &before,
            &report(&acme, &cat),
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("also move dns from open to basic"), "{e}");
        let e = check_move(Piece::ClientAuth, Level::Basic, &before, &before, true)
            .unwrap_err()
            .to_string();
        assert!(e.contains("would leave client-auth at open"), "{e}");
        // The service piece's files cannot show strict before the unit is written.
        check_move(Piece::Service, Level::Strict, &before, &before, false).unwrap();
    }

    fn facts_with(client: &str, transport: &str) -> posture::Facts {
        posture::Facts {
            enrolled: vec![],
            clients: vec![(client.into(), transport.into())],
            ..Default::default()
        }
    }

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITQawYjXGpnbZAquc1W0FLMbNSKlavMuNoXGSA1ht6v ci";

    /// A host under a temp root: the service account (home `/var/lib/vault-gate`, `shell`), its
    /// authorized_keys (`keys`), and an SSH client `ci` registered in the default state dir.
    fn ssh_host(shell: &str, keys: impl Fn(&str) -> String) -> (tempfile::TempDir, Config) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::write(
            d.path().join("etc/passwd"),
            format!("vault-gate:x:998:997::/var/lib/vault-gate:{shell}\n"),
        )
        .unwrap();
        let cfg = Config::default();
        let state = crate::setup::plan::under(d.path(), &cfg.paths.state_dir);
        std::fs::create_dir_all(state.join(".ssh")).unwrap();
        let reg = gate_server::clients::Registry::open(&state.join("clients.json")).unwrap();
        let id = reg
            .add(
                "ci",
                "agent",
                gate_server::clients::Transport::Ssh {
                    public_key: KEY.into(),
                },
            )
            .unwrap()
            .client
            .id;
        std::fs::write(state.join(".ssh/authorized_keys"), keys(&id)).unwrap();
        (d, cfg)
    }

    #[test]
    fn tokens_stay_on_until_a_client_can_use_the_new_transport() {
        let cfg = Config::default();
        let d = tempfile::tempdir().unwrap();
        let config = Path::new("/etc/vault-gate/config.toml");
        let none = posture::Facts::default();
        let tr = |c: &Choice, cfg: &Config, f: &posture::Facts| {
            transport_ready(c, cfg, f, d.path(), config, &mut sys::Recorder::default())
        };
        let e = tr(&Choice::SshOnly, &cfg, &none).unwrap_err();
        assert!(
            e.to_string()
                .contains("no SSH client has its line installed"),
            "{e}"
        );
        let e = tr(&Choice::MtlsOnly, &cfg, &facts_with("ci", "token")).unwrap_err();
        assert!(e.to_string().contains("no certificate client"), "{e}");
        assert_eq!(
            tr(&Choice::MtlsOnly, &cfg, &facts_with("ci", "mtls")).unwrap(),
            (vec![], vec![Ready::Certificate])
        );
        // Localhost needs a token once this is done: a token client must exist.
        let e = tr(&Choice::TokensOnly, &cfg, &none).unwrap_err();
        assert!(e.to_string().contains("no token client"), "{e}");
        assert_eq!(
            tr(&Choice::TokensOnly, &cfg, &facts_with("ci", "token")).unwrap(),
            (vec![], vec![Ready::Token])
        );
        // A reverse proxy passes no client certificate on.
        let mut proxied = cfg.clone();
        proxied.tls.source = TlsSource::Proxy;
        let e = tr(&Choice::MtlsOnly, &proxied, &facts_with("ci", "mtls")).unwrap_err();
        assert!(e.to_string().contains("reverse proxy"), "{e}");
        // Nothing runs a transport check while the service is down.
        let e = Plan::change(
            config,
            (&cfg, &Catalogue::default_catalogue()),
            cfg.clone(),
            Catalogue::default_catalogue(),
            &host(false),
            vec![],
            vec![Ready::Token],
        )
        .unwrap_err();
        assert!(e.to_string().contains("not running"), "{e}");
    }

    #[test]
    fn an_ssh_client_counts_only_with_its_current_line_installed() {
        let config = Path::new("/etc/vault-gate/config.toml");
        let line = |id: &str| {
            crate::admin::forced_command(config)
                .unwrap()
                .line("ci", id, KEY)
        };
        let facts = facts_with("ci", "ssh");
        let tr = |root: &Path, cfg: &Config, sys: &mut dyn sys::System| {
            transport_ready(&Choice::SshOnly, cfg, &facts, root, config, sys)
        };
        let sshd = || sys::Recorder {
            answers: vec![(
                "sshd -T".into(),
                "port 2222\nlistenaddress 0.0.0.0:2222\n".into(),
            )],
            ..sys::Recorder::default()
        };
        // Registered but not installed.
        let (d, cfg) = ssh_host("/bin/sh", |_| String::new());
        let e = tr(d.path(), &cfg, &mut sshd()).unwrap_err();
        assert!(
            e.to_string()
                .contains("no SSH client has its line installed"),
            "{e}"
        );
        // An older line without this instance's configuration does not count either.
        let (d, cfg) = ssh_host("/bin/sh", |id| {
            format!("restrict,command=\"vault-gate ssh-entry --client ci --id {id}\" {KEY}\n")
        });
        assert!(tr(d.path(), &cfg, &mut sshd()).is_err());
        // The line as clients add prints it: ready, by a login through this host's sshd.
        let (d, cfg) = ssh_host("/bin/sh", |id| format!("# keys\n{}\n", line(id)));
        let (extra, ready) = tr(d.path(), &cfg, &mut sshd()).unwrap();
        assert!(extra.is_empty());
        assert_eq!(
            ready,
            [Ready::Ssh {
                host: "127.0.0.1".into(),
                port: 2222
            }]
        );
        // Without an SSH server nothing can log in: tokens stay, and the refusal says why.
        let mut no_sshd = sys::Recorder {
            fail_on: Some("sshd".into()),
            ..sys::Recorder::default()
        };
        let e = tr(d.path(), &cfg, &mut no_sshd).unwrap_err().to_string();
        assert!(e.contains("OpenSSH server"), "{e}");
        // An account whose shell refuses commands gets /bin/sh, undone with the change.
        let (d, cfg) = ssh_host("/usr/sbin/nologin", |id| line(id));
        let (extra, _) = tr(d.path(), &cfg, &mut sshd()).unwrap();
        assert_eq!(
            extra,
            [Action::Command {
                argv: sys::argv(&["usermod", "--shell", "/bin/sh", "vault-gate"]),
                undo: Some(sys::argv(&[
                    "usermod",
                    "--shell",
                    "/usr/sbin/nologin",
                    "vault-gate"
                ])),
            }]
        );
    }
}
