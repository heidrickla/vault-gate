//! `sudo vault-gate setup`: the guided installer. It asks, shows the whole plan, and changes
//! nothing until the plan is confirmed. Every question has a flag, so `--non-interactive` does
//! the same from a script; `--dry-run` prints the plan only.

pub mod answers;
pub mod apply;
pub mod collect;
pub mod plan;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use gate_core::catalogue::Catalogue;
use gate_core::config::{AcmeChallenge, Config, Notify, SecretRef};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};

use answers::{
    AcmeChoice, Answers, ApproverChoice, ClientsChoice, DnsAnswer, RootChoice, TlsChoice, Unlock,
    VaultChoice,
};
use plan::{After, Host, Plan};

use crate::sys::{self, System};
use crate::ui::{Terminal, Ui};
use crate::{admin, templates, wire};

#[derive(Debug, Clone, Default, Args)]
pub struct SetupArgs {
    /// Take every answer from the flags below; ask nothing.
    #[arg(long)]
    pub non_interactive: bool,
    /// Print the plan and stop.
    #[arg(long)]
    pub dry_run: bool,
    /// Apply without asking for confirmation (implied by --non-interactive).
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// On a configured host, change one piece: address, certificate, vault, approver, clients,
    /// notifications, root-runs.
    #[arg(long)]
    pub piece: Option<String>,

    /// 1. The name or IP address approvers open.
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,

    /// 2. own-ca, files, acme or proxy.
    #[arg(long, value_name = "SOURCE")]
    pub tls: Option<String>,
    #[arg(long)]
    pub cert_file: Option<PathBuf>,
    #[arg(long)]
    pub key_file: Option<PathBuf>,
    /// A CA name (letsencrypt, zerossl, buypass, google, or -staging) or a directory URL.
    #[arg(long)]
    pub acme_directory: Option<String>,
    #[arg(long)]
    pub acme_email: Option<String>,
    /// http-01, tls-alpn-01 or dns-01.
    #[arg(long)]
    pub acme_challenge: Option<String>,
    #[arg(long)]
    pub acme_eab_kid: Option<String>,
    /// Vault item holding the EAB HMAC key (item or item/field).
    #[arg(long)]
    pub acme_eab_item: Option<String>,
    #[arg(long)]
    pub acme_ca_bundle: Option<PathBuf>,
    /// DNS provider for dns-01: cloudflare, route53, digitalocean, hetzner, desec, gandi,
    /// porkbun, duckdns, rfc2136, acme-dns, manual.
    #[arg(long)]
    pub dns: Option<String>,
    /// Vault item holding the DNS credential (item or item/field).
    #[arg(long)]
    pub dns_item: Option<String>,
    /// A provider option, key=value; repeat.
    #[arg(long, value_name = "KEY=VALUE")]
    pub dns_option: Vec<String>,
    /// caddy, nginx or traefik.
    #[arg(long)]
    pub proxy: Option<String>,
    #[arg(long)]
    pub trusted_proxy: Option<String>,

    /// 3. bw, bws or file.
    #[arg(long)]
    pub vault: Option<String>,
    #[arg(long)]
    pub vault_url: Option<String>,
    #[arg(long)]
    pub vault_account: Option<String>,
    /// A PEM file of CA certificates for a vault server behind a private CA.
    #[arg(long)]
    pub vault_ca_file: Option<PathBuf>,
    /// A file (mode 0600) holding the master password or access token.
    #[arg(long)]
    pub vault_password_file: Option<PathBuf>,
    /// file, systemd-creds or prompt.
    #[arg(long)]
    pub unlock: Option<String>,
    /// The test file backend's path.
    #[arg(long)]
    pub secrets_file: Option<PathBuf>,
    /// Do not check the vault login with bw.
    #[arg(long)]
    pub skip_login_check: bool,

    /// 4. The first approver's name.
    #[arg(long)]
    pub approver: Option<String>,
    /// click, password, totp, passkey or ssh-sign.
    #[arg(long)]
    pub approver_method: Option<String>,
    /// A file (mode 0600) holding the approver's password.
    #[arg(long)]
    pub approver_password_file: Option<PathBuf>,
    /// The approver's OpenSSH public key file, for ssh-sign.
    #[arg(long)]
    pub approver_ssh_key: Option<PathBuf>,

    /// 5. Require a token from programs on this host too.
    #[arg(long)]
    pub no_localhost: bool,
    /// Register a first client with a token.
    #[arg(long)]
    pub client: Option<String>,
    #[arg(long, default_value = "agent")]
    pub client_tier: String,

    /// 6. none, ntfy, gotify, pushover, email, matrix, discord, slack or webhook.
    #[arg(long)]
    pub notify: Option<String>,
    #[arg(long, value_name = "KEY=VALUE")]
    pub notify_option: Vec<String>,
    /// Vault item holding the channel's credential (item or item/field).
    #[arg(long)]
    pub notify_item: Option<String>,
    /// Leave the operation and client names out of messages.
    #[arg(long)]
    pub notify_no_operation: bool,

    /// 7. off or on.
    #[arg(long)]
    pub root_runs: Option<String>,
    /// Methods for root runs, comma separated.
    #[arg(long, value_delimiter = ',')]
    pub root_methods: Vec<String>,
    #[arg(long)]
    pub root_approvals: Option<u32>,

    /// Seconds to wait for /healthz after starting (0 skips the wait).
    #[arg(long, default_value_t = 60)]
    pub health_timeout: u64,
}

fn secret_ref(s: &str) -> SecretRef {
    match s.split_once('/') {
        Some((item, field)) => SecretRef {
            item: item.into(),
            field: field.into(),
        },
        None => SecretRef {
            item: s.into(),
            field: "password".into(),
        },
    }
}

fn kv(list: &[String], flag: &str) -> Result<std::collections::BTreeMap<String, String>> {
    list.iter()
        .map(|s| {
            s.split_once('=')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .filter(|(k, _)| !k.is_empty())
                .ok_or_else(|| Error::Invalid(format!("{flag} takes key=value, not {s:?}")))
        })
        .collect()
}

/// Apply the flags onto `a` (the defaults, or the answers of the existing configuration).
pub fn from_flags(f: &SetupArgs, mut a: Answers) -> Result<Answers> {
    if let Some(h) = &f.host {
        a.host = h.clone();
    }
    if let Some(p) = f.port {
        a.port = p;
    }
    if let Some(t) = &f.tls {
        a.tls = match t.as_str() {
            "own-ca" | "self-signed" => TlsChoice::OwnCa,
            "files" => TlsChoice::Files {
                cert: f
                    .cert_file
                    .clone()
                    .ok_or_else(|| Error::Invalid("--tls files needs --cert-file".into()))?,
                key: f
                    .key_file
                    .clone()
                    .ok_or_else(|| Error::Invalid("--tls files needs --key-file".into()))?,
            },
            "acme" => {
                let challenge = match f.acme_challenge.as_deref().unwrap_or("http-01") {
                    "http-01" => AcmeChallenge::Http01,
                    "tls-alpn-01" => AcmeChallenge::TlsAlpn01,
                    "dns-01" => AcmeChallenge::Dns01,
                    other => {
                        return Err(Error::Invalid(format!(
                            "--acme-challenge is http-01, tls-alpn-01 or dns-01, not {other:?}"
                        )));
                    }
                };
                let dns = match &f.dns {
                    Some(p) if p != "none" => Some(DnsAnswer {
                        provider: p.clone(),
                        credentials: f.dns_item.as_deref().map(secret_ref),
                        options: kv(&f.dns_option, "--dns-option")?,
                    }),
                    _ => None,
                };
                TlsChoice::Acme(AcmeChoice {
                    directory: f
                        .acme_directory
                        .clone()
                        .unwrap_or_else(|| "letsencrypt".into()),
                    email: f.acme_email.clone().unwrap_or_default(),
                    challenge,
                    eab_kid: f.acme_eab_kid.clone().unwrap_or_default(),
                    eab_hmac: f.acme_eab_item.as_deref().map(secret_ref),
                    ca_bundle: f.acme_ca_bundle.clone().unwrap_or_default(),
                    dns,
                })
            }
            "proxy" => TlsChoice::Proxy {
                proxy: f.proxy.clone().unwrap_or_else(|| "caddy".into()),
                trusted: f
                    .trusted_proxy
                    .clone()
                    .unwrap_or_else(|| "127.0.0.1".into()),
            },
            other => {
                return Err(Error::Invalid(format!(
                    "--tls is own-ca, files, acme or proxy, not {other:?}"
                )));
            }
        };
    }
    if let Some(v) = &f.vault {
        let unlock = Unlock::parse(f.unlock.as_deref().unwrap_or("file"))?;
        let secret = f
            .vault_password_file
            .as_deref()
            .map(collect::secret_file)
            .transpose()?;
        a.vault = match v.as_str() {
            "bw" => VaultChoice::Bw {
                server_url: f
                    .vault_url
                    .clone()
                    .ok_or_else(|| Error::Invalid("--vault bw needs --vault-url".into()))?,
                account: f
                    .vault_account
                    .clone()
                    .ok_or_else(|| Error::Invalid("--vault bw needs --vault-account".into()))?,
                ca_file: f.vault_ca_file.clone().unwrap_or_default(),
                unlock,
                password: secret,
            },
            "bws" => VaultChoice::Bws {
                unlock,
                token: secret,
            },
            "file" => VaultChoice::File {
                path: f
                    .secrets_file
                    .clone()
                    .unwrap_or_else(|| "/etc/vault-gate/secrets.toml".into()),
            },
            other => {
                return Err(Error::Invalid(format!(
                    "--vault is bw, bws or file, not {other:?}"
                )));
            }
        };
    }
    if let Some(name) = &f.approver {
        let method = MethodKind::parse(f.approver_method.as_deref().unwrap_or("click"))?;
        let password = f
            .approver_password_file
            .as_deref()
            .map(collect::secret_file)
            .transpose()?;
        let ssh_key = f
            .approver_ssh_key
            .as_deref()
            .map(|p| {
                std::fs::read_to_string(p)
                    .map(|s| s.trim().to_string())
                    .map_err(|e| Error::io(p.display(), e))
            })
            .transpose()?;
        if let Some(k) = &ssh_key
            && !collect::looks_like_ssh_key(k)
        {
            return Err(Error::Invalid(
                "--approver-ssh-key is not an OpenSSH public key".into(),
            ));
        }
        if method == MethodKind::Totp && f.non_interactive {
            return Err(Error::Invalid(
                "TOTP is confirmed with a first code; enroll it with vault-gate auth add totp after setup, or use --approver-method passkey for a link".into(),
            ));
        }
        a.approver = Some(ApproverChoice {
            name: name.clone(),
            method,
            password,
            ssh_key,
        });
    }
    if f.no_localhost {
        a.clients.localhost_open = false;
    }
    if let Some(c) = &f.client {
        a.clients = ClientsChoice {
            localhost_open: a.clients.localhost_open,
            first: Some((c.clone(), f.client_tier.clone())),
        };
    }
    if let Some(n) = &f.notify {
        a.notify = if n == "none" {
            None
        } else {
            Some(Notify {
                kind: n.clone(),
                options: kv(&f.notify_option, "--notify-option")?,
                credentials: f.notify_item.as_deref().map(secret_ref),
                include_operation: !f.notify_no_operation,
            })
        };
    }
    if let Some(r) = &f.root_runs {
        a.root = match r.as_str() {
            "off" => RootChoice::default(),
            "on" => RootChoice {
                enabled: true,
                methods: if f.root_methods.is_empty() {
                    RootChoice::default().methods
                } else {
                    f.root_methods
                        .iter()
                        .map(|m| MethodKind::parse(m.trim()))
                        .collect::<Result<_>>()?
                },
                approvals: f.root_approvals.unwrap_or(1),
            },
            other => {
                return Err(Error::Invalid(format!(
                    "--root-runs is off or on, not {other:?}"
                )));
            }
        };
    }
    a.validate()?;
    Ok(a)
}

fn piece_number(name: &str) -> Result<usize> {
    Ok(match name {
        "address" | "network" => 1,
        "certificate" | "tls" => 2,
        "vault" | "secrets" => 3,
        "approver" | "approver-auth" => 4,
        "clients" | "client-auth" => 5,
        "notifications" | "notify" => 6,
        "root-runs" => 7,
        _ => {
            return Err(Error::Invalid(format!(
                "--piece is address, certificate, vault, approver, clients, notifications or root-runs, not {name:?}"
            )));
        }
    })
}

pub fn run(f: &SetupArgs, config_path: &Path) -> Result<()> {
    let root = Path::new("/");
    if !f.dry_run {
        sys::require_root("setup")?;
    }
    let interactive = !f.non_interactive;
    if interactive && !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Err(Error::Refused(
            "run setup in a terminal, or pass --non-interactive with the answers as flags".into(),
        ));
    }
    let _lock = if f.dry_run {
        None
    } else {
        Some(apply::lock(root)?)
    };
    let mut ui = Terminal;
    let mut real = sys::Real;

    let existing = std::fs::metadata(config_path).is_ok();
    let base_cfg = Config::load(config_path)?;
    let base_cat = Catalogue::load(&base_cfg.paths.catalogue())?;

    if !f.dry_run && !finish_pending(&mut ui, &base_cfg, &mut real, interactive)? {
        return Ok(());
    }

    let mut a = if existing {
        Answers::from_config(&base_cfg, &base_cat)
    } else {
        Answers::starter(&default_host())
    };
    let check_login = login_check(f.skip_login_check, &base_cfg);
    if interactive {
        ui.say("vault-gate setup\nPress Enter to take the answer in brackets. Nothing changes until you confirm the plan.");
        if let Some(p) = &f.piece {
            collect::one(&mut ui, piece_number(p)?, &mut a, &check_login)?;
        } else if existing {
            ui.say(&format!(
                "This host is already set up ({}). Change one piece:",
                config_path.display()
            ));
            let n = ui.choose("Piece", collect::PIECES, collect::PIECES.len())?;
            collect::one(&mut ui, n, &mut a, &check_login)?;
        } else {
            collect::all(&mut ui, &mut a, &check_login)?;
        }
        a = from_flags(f, a)?;
    } else {
        a = from_flags(f, a)?;
        if let VaultChoice::Bw {
            server_url,
            account,
            ca_file,
            password: Some(pw),
            ..
        } = &a.vault
        {
            match check_login(server_url, account, pw, ca_file) {
                Ok(true) => println!("The vault login works."),
                Ok(false) => println!(
                    "The vault login was not checked (bw not installed or --skip-login-check)."
                ),
                Err(e) => return Err(e),
            }
        }
    }

    let host = detect_host(root, &base_cfg, &mut real)?;
    let plan = Plan::build(&a, &base_cfg, &base_cat, &host)?;
    let unchecked = check_service_files(&mut real, root, &plan, f.dry_run)?;
    println!("\nThe plan\n{}", plan.render());
    for n in plan.notes.iter().chain(&unchecked) {
        println!("Note: {n}\n");
    }
    if f.dry_run {
        println!("Dry run: nothing changed.");
        return Ok(());
    }
    if interactive && !f.yes && !ui.confirm("Apply this plan?", false)? {
        println!("Cancelled. Nothing changed.");
        return Ok(());
    }
    if plan.config.root_runs.enabled {
        check_binary_owned_by_root(&host.binary)?;
    }
    // The plan is kept only with its record: one that cannot be recorded is undone.
    apply::apply_recorded(
        &plan,
        root,
        &mut real,
        None,
        Duration::from_secs(f.health_timeout),
        (
            "setup",
            serde_json::json!({"public_url": plan.config.public_url(), "root_runs": plan.config.root_runs.enabled}),
        ),
        &mut |_| Ok(()),
    )?;
    finish(&mut ui, &plan, interactive)
}

/// An earlier setup or tighten that stopped: one that was committed is finished (its clean-up
/// done) and this run goes on; any other is put back, when the person agrees, and this run
/// stops. Returns whether this run goes on.
pub fn finish_pending(
    ui: &mut dyn Ui,
    cfg: &Config,
    sys: &mut dyn System,
    interactive: bool,
) -> Result<bool> {
    finish_pending_at(Path::new("/"), ui, cfg, sys, interactive)
}

fn finish_pending_at(
    root: &Path,
    ui: &mut dyn Ui,
    cfg: &Config,
    sys: &mut dyn System,
    interactive: bool,
) -> Result<bool> {
    let dir = &cfg.paths.config_dir;
    if !apply::pending(root, dir) {
        return Ok(true);
    }
    if apply::pending_committed(root, dir)? {
        apply::recover(root, dir, sys)?;
        ui.say("Finished the clean-up of an earlier run that stopped after its change was kept.");
        return Ok(true);
    }
    ui.say("An earlier setup or tighten stopped before it finished. Its saved files can be put back first.");
    if !interactive {
        // A script must not read "put the old files back" as "applied what I asked for".
        apply::recover(root, dir, sys)?;
        return Err(Error::Conflict(
            "an earlier setup or tighten stopped before it finished; its earlier files are back, and this run changed nothing else: run the command again".into(),
        ));
    }
    if ui.confirm("Restore the earlier files now?", true)? {
        match apply::recover(root, dir, sys) {
            Ok(_) => ui.say("Restored. Run the command again to continue."),
            // Every file and host change is back and only the service does not answer: the
            // undo stays pending unless the person keeps the earlier files as they are.
            Err(e) if apply::pending_restored(root, dir)? => {
                ui.say(&e.to_string());
                if !ui.confirm(
                    "Keep the earlier files as they are, with the service not answering?",
                    false,
                )? {
                    return Err(e);
                }
                apply::keep_restored(root, dir)?;
                ui.say("Kept. Run the command again to continue.");
            }
            Err(e) => return Err(e),
        }
        return Ok(false);
    }
    Err(Error::Refused(
        "the interrupted run is still pending; nothing changed".into(),
    ))
}

/// The vault login check setup's questions make (`skip`: never, as --skip-login-check): `bw`
/// run as the service will run it, for the server, account and CA file asked for, with `base`'s
/// outbound proxy, in a throwaway directory under the temporary directory
/// ([`wire::bw_login_check`]).
fn login_check(
    skip: bool,
    base: &Config,
) -> impl Fn(&str, &str, &str, &Path) -> Result<bool> + use<> {
    let mut cfg = base.clone();
    if cfg.secrets.backend != gate_core::config::SecretBackendKind::Bw {
        // Another backend's program is not bw.
        cfg.secrets.cli.clear();
    }
    cfg.secrets.backend = gate_core::config::SecretBackendKind::Bw;
    move |url: &str, account: &str, pw: &str, ca: &Path| -> Result<bool> {
        if skip {
            return Ok(false);
        }
        let mut cfg = cfg.clone();
        cfg.secrets.server_url = url.trim_end_matches('/').to_string();
        cfg.secrets.account = account.to_string();
        cfg.secrets.ca_file = ca.to_path_buf();
        wire::bw_login_check(&cfg, pw, &std::env::temp_dir())
    }
}

/// Setup's questions for one piece (`step`, as `--piece` takes it) on a configured host, and the
/// plan they make, applied by nobody yet: `tighten` applies it as its own change. `None` when
/// the answers change nothing.
pub fn plan_piece(
    ui: &mut dyn Ui,
    step: &str,
    config_path: &Path,
    sys: &mut dyn System,
) -> Result<Option<Plan>> {
    let root = Path::new("/");
    let base_cfg = Config::load(config_path)?;
    let base_cat = Catalogue::load(&base_cfg.paths.catalogue())?;
    let mut a = Answers::from_config(&base_cfg, &base_cat);
    collect::one(
        ui,
        piece_number(step)?,
        &mut a,
        &login_check(false, &base_cfg),
    )?;
    let host = detect_host(root, &base_cfg, sys)?;
    let plan = Plan::build(&a, &base_cfg, &base_cat, &host)?;
    if plan.config == base_cfg
        && plan.catalogue == base_cat
        && a.vault.secret().is_none()
        && plan.after.is_empty()
    {
        return Ok(None);
    }
    if plan.config.root_runs.enabled {
        check_binary_owned_by_root(&host.binary)?;
    }
    Ok(Some(plan))
}

/// After the service runs: the approver, the first client and the CA copy a plan asks for.
pub fn after_steps(
    ui: &mut dyn Ui,
    plan: &Plan,
    interactive: bool,
) -> Result<Vec<(String, String)>> {
    let cfg = &plan.config;
    let mut links = Vec::new();
    for step in &plan.after {
        match step {
            After::AddApprover(ap) => match admin::add_approver_with(ui, cfg, ap, interactive) {
                Ok(Some(link)) => links.push((ap.name.clone(), link)),
                Ok(None) => {}
                Err(e) => ui.say(&format!("Approver {} was not added: {e}", ap.name)),
            },
            After::AddClient { name, tier } => {
                match wire::clients_add(cfg, name, tier, wire::Transport::Token) {
                    Ok(wire::Issued::Token(t)) => {
                        sys::fix_store_owner(&cfg.paths.clients(), false)?;
                        ui.say(&format!(
                            "Client {name}'s token, shown once ({} characters). Give it to the client as VAULT_GATE_TOKEN or in ~/.config/vault-gate/client.toml:\n  {t}",
                            t.len()
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => ui.say(&format!(
                        "Client {name} was not registered: {e}. Register it later with sudo vault-gate clients add {name} --tier {tier}."
                    )),
                }
            }
            After::PublishCa { path } => {
                if let Ok(pem) = std::fs::read(cfg.paths.tls_dir().join("ca.crt")) {
                    gate_core::fsio::write_atomic(path, &pem, 0o644)?;
                }
            }
        }
    }
    Ok(links)
}

/// After the service runs: the steps after it, and the closing text.
fn finish(ui: &mut dyn Ui, plan: &Plan, interactive: bool) -> Result<()> {
    let cfg = &plan.config;
    let links = after_steps(ui, plan, interactive)?;
    println!("\nvault-gate is running.");
    println!("Open {}", cfg.public_url());
    // Setup runs as root: the approvers it leaves are the ones root runs accept.
    if let Err(e) = wire::trust_approvers(cfg) {
        println!(
            "Root runs could not take over the approvers: {e}. Run sudo vault-gate approvers trust."
        );
    }
    // Only vault-gate's own CA has a fingerprint to compare; with any other source the old CA
    // in the state directory is not what browsers see.
    if cfg.tls.source == gate_core::config::TlsSource::SelfSigned
        && let Some(fp) = wire::ca_fingerprint(cfg)
    {
        println!("Its CA certificate's SHA-256 fingerprint is\n  {fp}");
        println!(
            "Compare it with the fingerprint your browser or phone shows before you trust the CA. Stop if they differ."
        );
    }
    if let Ok(t) = std::fs::read_to_string(cfg.paths.setup_token()) {
        println!(
            "Setup page (shows where each piece stands): {}/setup?token={}",
            cfg.public_url(),
            t.trim()
        );
    }
    for (name, link) in links {
        println!("Enrollment link for {name}, valid once: {link}");
    }
    println!("\nWhere each piece stands:");
    crate::doctor::print_report(cfg)?;
    Ok(())
}

fn default_host() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| answers::check_host(s).is_ok())
        .unwrap_or_else(|| "localhost".into())
}

/// The service opens some files itself, as its own account inside its sandbox
/// (`sys::service_files`). Ask that account about each, in the sandbox the plan leaves
/// (`sys::service_reach`), and refuse the plan when the service could not open one, before
/// anything changes, rather than at the restarted service's health check. A missing file setup
/// writes (the starter secrets file) needs only a directory the account can enter; any other
/// must exist. A dry run without the means to ask (not root, no systemd) says so in its notes
/// and goes on.
pub(crate) fn check_service_files(
    sys: &mut dyn System,
    root: &Path,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<String>> {
    let unit = plan.service_unit(root);
    let exists = sys::account(root, templates::SERVICE_USER).is_some();
    let mut refused = Vec::new();
    let mut notes = Vec::new();
    for f in sys::service_files(&plan.config) {
        let why = match sys::service_reach(sys, root, &unit, exists, &f.path) {
            sys::Reach::Opens => continue,
            sys::Reach::Missing if f.setup_writes => continue,
            sys::Reach::Missing => "it does not exist".to_string(),
            sys::Reach::Refused(why) => why,
            sys::Reach::Unknown(why) if dry_run => {
                notes.push(format!(
                    "whether the service can open {} {} was not checked ({why}); setup checks it when it runs as root",
                    f.what,
                    f.path.display()
                ));
                continue;
            }
            sys::Reach::Unknown(why) => {
                return Err(Error::Backend(format!(
                    "cannot check that the service can open {} {}: {why}",
                    f.what,
                    f.path.display()
                )));
            }
        };
        refused.push(format!(
            "the service account {} cannot open {} {}: {why}; {}",
            templates::SERVICE_USER,
            f.what,
            f.path.display(),
            sys::reach_advice(&f, &plan.config, exists)
        ));
    }
    if refused.is_empty() {
        Ok(notes)
    } else {
        Err(Error::Invalid(refused.join("\n")))
    }
}

fn detect_host(root: &Path, cfg: &Config, sys: &mut dyn System) -> Result<Host> {
    let binary = std::env::current_exe()
        .map_err(|e| Error::Io(format!("cannot find this program's path: {e}")))?;
    let (running, _) = sys::unit_state(sys, templates::UNIT_NAME);
    let _ = cfg;
    Ok(Host {
        binary,
        packaged_unit: ["usr/lib/systemd/system", "lib/systemd/system"]
            .iter()
            .any(|d| root.join(d).join(templates::UNIT_NAME).is_file()),
        user_exists: sys::account(root, templates::SERVICE_USER).is_some(),
        running,
        unlock_file: plan::under(root, Path::new(answers::UNLOCK_FILE)).is_file(),
        unlock_cred: plan::under(root, Path::new(answers::UNLOCK_CRED)).is_file(),
    })
}

/// The root helper links to this binary, so it must be root-owned and not writable by others.
fn check_binary_owned_by_root(p: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).map_err(|e| Error::io(p.display(), e))?;
    if m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(Error::Refused(format!(
            "{} must be owned by root and writable only by root before root runs can use it",
            p.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct T {
        #[command(flatten)]
        s: SetupArgs,
    }

    fn parse(args: &[&str]) -> SetupArgs {
        T::try_parse_from(std::iter::once("setup").chain(args.iter().copied()))
            .unwrap()
            .s
    }

    /// A non-interactive run that finds an interrupted one puts the earlier files back and
    /// exits non-zero, so a script does not take the restore for the change it asked for; a
    /// person who agrees to the restore is told to run the command again.
    #[test]
    fn a_script_that_finds_an_interrupted_run_fails_after_restoring() {
        let pend = |root: &Path| {
            let dir = root.join("etc/vault-gate");
            let j = dir.join("before-setup-000000000000");
            std::fs::create_dir_all(&j).unwrap();
            std::fs::write(
                j.join("journal.json"),
                r#"{"was_active":false,"was_enabled":false,"health":"","saved":[],"meta":[],"undo":[],"committed":false,"restored":false}"#,
            )
            .unwrap();
            std::fs::write(dir.join(".setup-pending"), "before-setup-000000000000").unwrap();
        };
        let cfg = Config::default();
        let d = tempfile::tempdir().unwrap();
        pend(d.path());
        let mut ui = crate::ui::Scripted::new(&[]);
        let e = finish_pending_at(
            d.path(),
            &mut ui,
            &cfg,
            &mut sys::Recorder::default(),
            false,
        )
        .unwrap_err();
        assert!(e.to_string().contains("run the command again"), "{e}");
        assert!(!apply::pending(d.path(), &cfg.paths.config_dir));

        let d = tempfile::tempdir().unwrap();
        pend(d.path());
        let mut ui = crate::ui::Scripted::new(&["y"]);
        let go_on = finish_pending_at(d.path(), &mut ui, &cfg, &mut sys::Recorder::default(), true)
            .unwrap();
        assert!(!go_on);
        assert!(!apply::pending(d.path(), &cfg.paths.config_dir));
    }

    /// An undo whose only failure is the service not answering again stays pending: a script is
    /// told so and changes nothing; a person may leave it for the next run, or keep the earlier
    /// files as they are and go on.
    #[test]
    fn an_undo_the_service_does_not_answer_stays_pending_until_kept() {
        let pend = |root: &Path| {
            let dir = root.join("etc/vault-gate");
            let j = dir.join("before-setup-000000000000");
            std::fs::create_dir_all(&j).unwrap();
            std::fs::write(
                j.join("journal.json"),
                r#"{"was_active":true,"was_enabled":true,"health":"https://127.0.0.1:8443/healthz","saved":[],"meta":[],"undo":[],"committed":false,"restored":false}"#,
            )
            .unwrap();
            std::fs::write(dir.join(".setup-pending"), "before-setup-000000000000").unwrap();
        };
        let down = || sys::Recorder {
            fail_on: Some("probe health".into()),
            ..sys::Recorder::default()
        };
        let cfg = Config::default();
        let etc = &cfg.paths.config_dir;
        let d = tempfile::tempdir().unwrap();
        pend(d.path());
        let mut ui = crate::ui::Scripted::new(&[]);
        let e = finish_pending_at(d.path(), &mut ui, &cfg, &mut down(), false).unwrap_err();
        assert!(e.to_string().contains("stays pending"), "{e}");
        assert!(apply::pending(d.path(), etc));
        // Left for the next run.
        let mut ui = crate::ui::Scripted::new(&["y", "n"]);
        finish_pending_at(d.path(), &mut ui, &cfg, &mut down(), true).unwrap_err();
        assert!(apply::pending(d.path(), etc));
        // Kept as they are.
        let mut ui = crate::ui::Scripted::new(&["y", "y"]);
        let go_on = finish_pending_at(d.path(), &mut ui, &cfg, &mut down(), true).unwrap();
        assert!(!go_on);
        assert!(!apply::pending(d.path(), etc));
    }

    /// Answers the reach probe by the path it asks about ("opens" when the table has none),
    /// and records each command.
    #[derive(Default)]
    struct Reach {
        ran: Vec<String>,
        answers: Vec<(&'static str, &'static str)>,
        down: bool,
    }

    impl System for Reach {
        fn run(&mut self, argv: &[String], _: Option<&[u8]>) -> Result<String> {
            self.ran.push(argv.join(" "));
            if self.down {
                return Err(Error::Backend("systemd-run failed".into()));
            }
            let path = argv.last().unwrap().as_str();
            Ok(self
                .answers
                .iter()
                .find(|(p, _)| *p == path)
                .map_or("opens", |(_, a)| a)
                .to_string()
                + "\n")
        }

        fn dns_pin(&mut self, _: &Config) -> Result<usize> {
            Ok(0)
        }

        fn probe(&mut self, _: &sys::Probe) -> Result<()> {
            Ok(())
        }
    }

    fn reach(answers: &[(&'static str, &'static str)]) -> Reach {
        Reach {
            answers: answers.to_vec(),
            ..Reach::default()
        }
    }

    const CERT: &str = "/etc/ssl/gate/fullchain.pem";
    const KEY: &str = "/etc/ssl/gate/privkey.pem";
    const VAULT_CA: &str = "/etc/ssl/vault-ca.pem";

    fn fresh() -> Host {
        Host {
            binary: "/usr/local/bin/vault-gate".into(),
            packaged_unit: false,
            user_exists: false,
            running: false,
            unlock_file: false,
            unlock_cred: false,
        }
    }

    /// Certificate files, a vault behind a private CA, and the unlock file systemd hands over.
    fn with_files() -> Plan {
        let mut a = Answers::starter("gate.example.com");
        a.tls = TlsChoice::Files {
            cert: CERT.into(),
            key: KEY.into(),
        };
        a.vault = VaultChoice::Bw {
            server_url: "https://vault.example.com".into(),
            account: "gate@example.com".into(),
            ca_file: VAULT_CA.into(),
            unlock: Unlock::RootFile,
            password: Some(zeroize::Zeroizing::new("a long master password".into())),
        };
        Plan::build(
            &a,
            &Config::default(),
            &Catalogue::default_catalogue(),
            &fresh(),
        )
        .unwrap()
    }

    /// Setup asks the service's account, in the sandbox the plan leaves, about every file the
    /// service opens itself, through the one probe, and refuses the plan before anything changes
    /// when any cannot be opened: the certificate and its key, the vault's CA file, the secrets
    /// file. The answers are the probe's, so no file mode has to stop the account running the
    /// test.
    #[test]
    fn setup_refuses_a_file_the_service_cannot_open() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let p = with_files();
        let mut r = reach(&[]);
        assert_eq!(
            check_service_files(&mut r, root, &p, false).unwrap(),
            Vec::<String>::new()
        );
        let asked: Vec<&str> = r
            .ran
            .iter()
            .map(|l| l.rsplit(' ').next().unwrap())
            .collect();
        assert_eq!(asked, [CERT, KEY, VAULT_CA]);
        // Each through the one probe, as a stand-in for the account setup has not made yet.
        for line in &r.ran {
            assert!(line.starts_with("systemd-run "), "{line}");
            assert!(line.contains("--property=DynamicUser=yes"), "{line}");
            assert!(line.contains("--property=ProtectHome=yes"), "{line}");
        }

        let mut r = reach(&[(KEY, "refused: head: privkey.pem: Permission denied")]);
        let e = check_service_files(&mut r, root, &p, false)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!(
                "cannot open the certificate's key file {KEY}: head"
            )),
            "{e}"
        );
        assert!(!e.contains(CERT), "{e}");
        let mut r = reach(&[
            (CERT, "missing"),
            (VAULT_CA, "refused: cannot enter /etc/ssl"),
        ]);
        let e = check_service_files(&mut r, root, &p, false)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("the certificate file {CERT}: it does not exist")),
            "{e}"
        );
        assert!(
            e.contains(&format!("the vault's CA file {VAULT_CA}: cannot enter")),
            "{e}"
        );

        // The file backend: its starter file may be missing, but not unreachable.
        let mut a = Answers::starter("gate.example.com");
        a.vault = VaultChoice::File {
            path: "/srv/secrets.toml".into(),
        };
        let p = Plan::build(
            &a,
            &Config::default(),
            &Catalogue::default_catalogue(),
            &fresh(),
        )
        .unwrap();
        let e = check_service_files(
            &mut reach(&[("/srv/secrets.toml", "refused: Permission denied")]),
            root,
            &p,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("cannot open the secrets file /srv/secrets.toml"),
            "{e}"
        );
        assert!(
            check_service_files(
                &mut reach(&[("/srv/secrets.toml", "missing")]),
                root,
                &p,
                false
            )
            .is_ok()
        );
        // A probe that cannot run refuses the real run and is a note in a dry run.
        let mut down = Reach {
            down: true,
            ..Reach::default()
        };
        assert!(check_service_files(&mut down, root, &p, false).is_err());
        assert_eq!(
            check_service_files(&mut down, root, &p, true)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn non_interactive_flags_make_answers() {
        let d = tempfile::tempdir().unwrap();
        let pw = d.path().join("pw");
        std::fs::write(&pw, "a long master password\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        let f = parse(&[
            "--non-interactive",
            "--host",
            "gate.example.com",
            "--port",
            "443",
            "--tls",
            "acme",
            "--acme-directory",
            "zerossl",
            "--acme-eab-kid",
            "kid-1",
            "--acme-eab-item",
            "zerossl-eab/hmac",
            "--acme-challenge",
            "dns-01",
            "--dns",
            "rfc2136",
            "--dns-item",
            "tsig",
            "--dns-option",
            "server=192.0.2.53:53",
            "--dns-option",
            "key_name=gate",
            "--vault",
            "bw",
            "--vault-url",
            "https://vault.example.com",
            "--vault-account",
            "gate@example.com",
            "--vault-password-file",
            pw.to_str().unwrap(),
            "--unlock",
            "systemd-creds",
            "--approver",
            "bob",
            "--approver-method",
            "passkey",
            "--no-localhost",
            "--client",
            "ci",
            "--notify",
            "ntfy",
            "--notify-option",
            "topic=approvals",
            "--notify-no-operation",
            "--root-runs",
            "on",
            "--root-methods",
            "passkey,ssh-sign",
            "--root-approvals",
            "2",
        ]);
        assert!(f.non_interactive);
        let a = from_flags(&f, Answers::starter("localhost")).unwrap();
        let TlsChoice::Acme(acme) = &a.tls else {
            panic!()
        };
        assert_eq!(acme.eab_hmac.as_ref().unwrap().field, "hmac");
        assert_eq!(acme.dns.as_ref().unwrap().options["key_name"], "gate");
        assert_eq!(
            acme.dns
                .as_ref()
                .unwrap()
                .credentials
                .as_ref()
                .unwrap()
                .field,
            "password"
        );
        assert_eq!(a.vault.secret().unwrap().as_str(), "a long master password");
        assert!(!a.clients.localhost_open);
        assert_eq!(a.clients.first, Some(("ci".into(), "agent".into())));
        assert!(!a.notify.as_ref().unwrap().include_operation);
        assert_eq!(a.root.methods, [MethodKind::Passkey, MethodKind::SshSign]);
        assert_eq!(a.root.approvals, 2);
        let cfg = a.config(&Config::default()).unwrap();
        assert_eq!(cfg.dns.provider, "rfc2136");
        assert_eq!(cfg.public_url(), "https://gate.example.com");
    }

    #[test]
    fn bad_flags_are_refused() {
        let base = || Answers::starter("gate.example.com");
        for args in [
            &["--tls", "files"][..],
            &["--tls", "acme", "--acme-challenge", "dns-02"],
            &["--tls", "acme", "--acme-challenge", "dns-01"],
            &["--vault", "bw"],
            &["--unlock", "plain", "--vault", "bws"],
            &["--notify", "ntfy"],
            &["--notify", "pager"],
            &["--root-runs", "maybe"],
            &["--root-runs", "on", "--root-methods", "sms"],
            &[
                "--dns-option",
                "novalue",
                "--tls",
                "acme",
                "--dns",
                "manual",
            ],
            &[
                "--non-interactive",
                "--approver",
                "alice",
                "--approver-method",
                "totp",
            ],
            &["--approver", "alice", "--approver-method", "password"],
        ] {
            assert!(from_flags(&parse(args), base()).is_err(), "{args:?}");
        }
        assert_eq!(piece_number("tls").unwrap(), 2);
        assert!(piece_number("everything").is_err());
    }

    #[test]
    fn flags_change_only_what_they_name_on_a_configured_host() {
        let mut a = Answers::starter("gate.example.com");
        a.port = 9443;
        let cfg = a.config(&Config::default()).unwrap();
        let back = Answers::from_config(&cfg, &Catalogue::default_catalogue());
        let changed = from_flags(
            &parse(&[
                "--notify",
                "gotify",
                "--notify-option",
                "url=https://push.example.com",
                "--notify-item",
                "gotify-app",
            ]),
            back,
        )
        .unwrap();
        let new = changed.config(&cfg).unwrap();
        assert_eq!(new.server, cfg.server);
        assert_eq!(new.tls, cfg.tls);
        assert_eq!(new.notify[0].kind, "gotify");
    }
}
