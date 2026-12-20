//! vault-gate: a person approves what automated clients do with a Vaultwarden or Bitwarden
//! vault. See docs/DESIGN.md, docs/SETUP.md and docs/HARDENING.md.

mod admin;
mod choices;
mod client;
mod diff;
mod doctor;
#[cfg(test)]
mod hardening;
mod setup;
mod sys;
mod templates;
mod tighten;
mod ui;
mod wire;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use gate_core::catalogue::Catalogue;
use gate_core::config::Config;
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};

#[derive(Debug, Parser)]
#[command(
    name = "vault-gate",
    version,
    about = "A person approves what automated clients do with a Vaultwarden or Bitwarden vault"
)]
struct Cli {
    /// The configuration file.
    #[arg(long, global = true, env = "VAULT_GATE_CONFIG", default_value = gate_core::config::DEFAULT_CONFIG)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run the server (the systemd unit runs this).
    Serve,
    /// The guided installer: sudo vault-gate setup.
    Setup(Box<setup::SetupArgs>),
    /// Print the setup page's link with its token (root or the service's account).
    SetupLink,
    /// Where each piece stands and the command that tightens it next.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Move one piece to its next level: network, tls, dns, approver-auth, client-auth,
    /// secrets, root-runs, notifications, audit, service.
    Tighten { piece: String },
    /// Approvers' authentication methods.
    Auth {
        #[command(subcommand)]
        cmd: AuthCmd,
    },
    /// The people who approve.
    Approvers {
        #[command(subcommand)]
        cmd: ApproversCmd,
    },
    /// Registered clients (agents, scripts, CI jobs).
    Clients {
        #[command(subcommand)]
        cmd: ClientsCmd,
    },
    /// Approval policies.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Operations in the catalogue.
    Ops {
        #[command(subcommand)]
        cmd: OpsCmd,
    },
    /// Notification channels.
    Notify {
        #[command(subcommand)]
        cmd: NotifyCmd,
    },
    /// The audit log.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// The client side: file requests and fetch results.
    Client {
        /// client.toml (default ~/.config/vault-gate/client.toml).
        #[arg(long)]
        client_config: Option<PathBuf>,
        #[command(subcommand)]
        call: client::Call,
    },
    /// The SSH forced command: forwards SSH_ORIGINAL_COMMAND to the server's socket.
    SshEntry {
        #[arg(long)]
        client: String,
        /// The client's registration, as `vault-gate clients add` wrote it into the line.
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCmd {
    /// Enroll a method: password, totp, passkey, ssh-sign.
    Add {
        method: String,
        #[arg(long)]
        approver: String,
        /// A name for this credential; an SSH key's comment by default, else "default".
        #[arg(long)]
        label: Option<String>,
        /// Print a one-time link to enroll from a phone instead of in this terminal.
        #[arg(long)]
        link: bool,
    },
    List {
        #[arg(long)]
        approver: Option<String>,
    },
    Remove {
        method: String,
        #[arg(long)]
        approver: String,
        /// One credential by its label; all of this method's when omitted.
        #[arg(long)]
        label: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ApproversCmd {
    Add {
        name: String,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    Remove {
        name: String,
    },
    /// Let root runs accept credentials enrolled from a phone or browser since the last copy.
    Trust,
}

#[derive(Debug, Subcommand)]
enum ClientsCmd {
    Add {
        name: String,
        #[arg(long, default_value = "agent")]
        tier: String,
        /// token, ssh or mtls.
        #[arg(long, default_value = "token")]
        transport: String,
        /// For ssh: the client's public key file.
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        /// For mtls: where to write the certificate bundle.
        #[arg(long)]
        out: Option<PathBuf>,
        /// For mtls: certificate lifetime in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
    },
    List,
    Remove {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCmd {
    List,
    Set {
        name: String,
        /// Methods that count, comma separated.
        #[arg(long, value_delimiter = ',')]
        methods: Option<Vec<String>>,
        #[arg(long)]
        approvals: Option<u32>,
        #[arg(long)]
        ttl: Option<String>,
        /// none, or a window such as 15m.
        #[arg(long)]
        reuse: Option<String>,
        #[arg(long, conflicts_with = "no_auto")]
        auto: bool,
        #[arg(long)]
        no_auto: bool,
        /// Allow a change that loosens the policy (it is written to the audit log).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
enum OpsCmd {
    List,
    Enable { name: String },
    Disable { name: String },
}

#[derive(Debug, Subcommand)]
enum NotifyCmd {
    /// Send a test message on every channel.
    Test,
}

#[derive(Debug, Subcommand)]
enum AuditCmd {
    /// Check the hash chain.
    Verify,
    Tail {
        #[arg(short, long, default_value_t = 20)]
        n: usize,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().collect();
    // The root helper: one sudo rule runs this binary through a link named vault-gate-root.
    // `vault-gate root-helper ...` reaches it too, for a detached run started without the link.
    let by_link = args.first().is_some_and(|a| {
        a.rsplit('/')
            .next()
            .is_some_and(|n| n.ends_with("vault-gate-root"))
    });
    let by_word = args.get(1).is_some_and(|a| a == "root-helper");
    if by_link || by_word {
        let rest = args.split_off(if by_link { 1 } else { 2 });
        let cfg = match Config::load(Path::new(gate_core::config::DEFAULT_CONFIG)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("vault-gate-root: {e}");
                return ExitCode::from(2);
            }
        };
        return wire::root_helper_main(&rest, &cfg);
    }
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("vault-gate: {e}");
            ExitCode::FAILURE
        }
    }
}

fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn run(cli: Cli) -> Result<u8> {
    let serve = matches!(cli.cmd, Cmd::Serve);
    let config = cli.config.clone();
    let code = run_command(cli);
    // A command run as root may have created files the service has to own.
    if !serve
        && let Ok(cfg) = Config::load(&config)
        && let Err(e) = sys::fix_state_owners(&cfg)
    {
        eprintln!("vault-gate: {e}");
    }
    code
}

fn run_command(cli: Cli) -> Result<u8> {
    let path = cli.config.as_path();
    let load = || Config::load(path);
    let catalogue = |cfg: &Config| Catalogue::load(&cfg.paths.catalogue());
    let mut ui = ui::Terminal;
    match cli.cmd {
        Cmd::Serve => {
            let cfg = load()?;
            if cfg.secrets.unlock == "prompt" {
                wire::set_prompted_secret(prompt_unlock(&cfg)?.to_string());
            }
            wire::serve(&cfg)?;
        }
        Cmd::Setup(args) => setup::run(&args, path)?,
        Cmd::SetupLink => println!("{}", wire::setup_link(&load()?)?),
        Cmd::Doctor { json } => {
            if !doctor::run(&load()?, json)? {
                return Ok(1);
            }
        }
        Cmd::Tighten { piece } => tighten::run(&mut ui, &piece, path)?,
        Cmd::Auth { cmd } => {
            sys::require_root("auth")?;
            let cfg = load()?;
            match cmd {
                AuthCmd::Add {
                    method,
                    approver,
                    label,
                    link,
                } => admin::auth_add(
                    &mut ui,
                    &cfg,
                    &method,
                    &approver,
                    label.as_deref(),
                    if link {
                        admin::EnrollBy::Link
                    } else if interactive() {
                        admin::EnrollBy::Terminal
                    } else {
                        admin::EnrollBy::Script
                    },
                )?,
                AuthCmd::List { approver } => admin::auth_list(&cfg, approver.as_deref())?,
                AuthCmd::Remove {
                    method,
                    approver,
                    label,
                } => admin::auth_remove(&cfg, &method, &approver, label.as_deref())?,
            }
        }
        Cmd::Approvers { cmd } => {
            sys::require_root("approvers")?;
            let cfg = load()?;
            match cmd {
                ApproversCmd::Add { name } => admin::approvers_add(&cfg, &name)?,
                ApproversCmd::List { json } => admin::approvers_list(&cfg, json)?,
                ApproversCmd::Remove { name } => admin::approvers_remove(&cfg, &name)?,
                ApproversCmd::Trust => admin::approvers_trust(&cfg)?,
            }
        }
        Cmd::Clients { cmd } => {
            sys::require_root("clients")?;
            let cfg = load()?;
            match cmd {
                ClientsCmd::Add {
                    name,
                    tier,
                    transport,
                    ssh_key,
                    out,
                    days,
                } => admin::clients_add(
                    &cfg,
                    path,
                    admin::NewClient {
                        name: &name,
                        tier: &tier,
                        transport: &transport,
                        ssh_key: ssh_key.as_deref(),
                        days,
                        out_dir: out.as_deref(),
                    },
                )?,
                ClientsCmd::List => admin::clients_list(&cfg)?,
                ClientsCmd::Remove { name } => admin::clients_remove(&cfg, &name)?,
            }
        }
        Cmd::Policy { cmd } => {
            let cfg = load()?;
            let cat = catalogue(&cfg)?;
            match cmd {
                PolicyCmd::List => admin::policy_list(&cat),
                PolicyCmd::Set {
                    name,
                    methods,
                    approvals,
                    ttl,
                    reuse,
                    auto,
                    no_auto,
                    force,
                } => {
                    sys::require_root("policy set")?;
                    let edit = admin::PolicyEdit {
                        methods: methods
                            .map(|m| {
                                m.iter()
                                    .map(|s| MethodKind::parse(s.trim()))
                                    .collect::<Result<_>>()
                            })
                            .transpose()?,
                        approvals,
                        ttl,
                        reuse,
                        auto: if auto {
                            Some(true)
                        } else if no_auto {
                            Some(false)
                        } else {
                            None
                        },
                    };
                    let (new, loosened) = admin::policy_set(&cat, &name, &edit, force)?;
                    admin::write_catalogue(
                        &cfg,
                        &cat,
                        &new,
                        serde_json::json!({"policy": name, "loosened": loosened, "forced": force && !loosened.is_empty()}),
                    )?;
                }
            }
        }
        Cmd::Ops { cmd } => {
            let cfg = load()?;
            let cat = catalogue(&cfg)?;
            match cmd {
                OpsCmd::List => admin::ops_list(&cat),
                OpsCmd::Enable { name } => {
                    sys::require_root("ops enable")?;
                    let new = admin::ops_toggle(&cfg, &cat, &name, true)?;
                    admin::write_catalogue(
                        &cfg,
                        &cat,
                        &new,
                        serde_json::json!({"operation": name, "enabled": true}),
                    )?;
                }
                OpsCmd::Disable { name } => {
                    sys::require_root("ops disable")?;
                    let new = admin::ops_toggle(&cfg, &cat, &name, false)?;
                    admin::write_catalogue(
                        &cfg,
                        &cat,
                        &new,
                        serde_json::json!({"operation": name, "enabled": false}),
                    )?;
                }
            }
        }
        Cmd::Notify {
            cmd: NotifyCmd::Test,
        } => {
            if !admin::notify_test(&load()?)? {
                return Ok(1);
            }
        }
        Cmd::Audit { cmd } => {
            let cfg = load()?;
            match cmd {
                AuditCmd::Verify => admin::audit_verify(&cfg)?,
                AuditCmd::Tail { n, json } => admin::audit_tail(&cfg, n, json)?,
            }
        }
        Cmd::Client {
            client_config,
            call,
        } => {
            let path = client_config.or_else(client::ClientConfig::default_path);
            let c = client::ClientConfig::load(path.as_deref())?;
            let t = client::Https::new(&c)?;
            return client::dispatch(&t, &call, true);
        }
        Cmd::SshEntry { client, id } => {
            let cfg = load()?;
            return client::ssh_entry(&client, &id, &wire::api_socket(&cfg));
        }
    }
    Ok(0)
}

/// `secrets.unlock = "prompt"`: read the secret from the terminal, or through systemd's
/// password agent when the service has none.
fn prompt_unlock(cfg: &Config) -> Result<zeroize::Zeroizing<String>> {
    let what = if cfg.secrets.account.is_empty() {
        "vault-gate: the vault's unlock secret".to_string()
    } else {
        format!("vault-gate: master password for {}", cfg.secrets.account)
    };
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(format!("{what}: "))
            .map(zeroize::Zeroizing::new)
            .map_err(|_| Error::Refused("cannot read hidden input".into()));
    }
    let out = std::process::Command::new("systemd-ask-password")
        .args(["--id=vault-gate", "--timeout=0", &what])
        .output()
        .map_err(|e| Error::Backend(format!("cannot run systemd-ask-password: {e}")))?;
    if !out.status.success() {
        return Err(Error::Refused("no unlock secret was given".into()));
    }
    let s = String::from_utf8(out.stdout)
        .map_err(|_| Error::Invalid("the unlock secret is not text".into()))?;
    Ok(zeroize::Zeroizing::new(
        s.trim_end_matches('\n').to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn commands_parse() {
        let p = |a: &[&str]| {
            Cli::try_parse_from(std::iter::once("vault-gate").chain(a.iter().copied()))
        };
        assert!(matches!(
            p(&["doctor", "--json"]).unwrap().cmd,
            Cmd::Doctor { json: true }
        ));
        let c = p(&[
            "policy",
            "set",
            "root",
            "--methods",
            "passkey,ssh-sign",
            "--approvals",
            "2",
            "--ttl",
            "24h",
            "--reuse",
            "15m",
            "--no-auto",
        ])
        .unwrap();
        let Cmd::Policy {
            cmd:
                PolicyCmd::Set {
                    methods,
                    approvals,
                    no_auto,
                    ..
                },
        } = c.cmd
        else {
            panic!()
        };
        assert_eq!(methods.unwrap(), ["passkey", "ssh-sign"]);
        assert_eq!(approvals, Some(2));
        assert!(no_auto);
        assert!(p(&["policy", "set", "x", "--auto", "--no-auto"]).is_err());
        let c = p(&[
            "client",
            "request",
            "secret.get",
            "item=github",
            "field=token",
            "--wait",
        ])
        .unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Client {
                call: client::Call::Request { wait: true, .. },
                ..
            }
        ));
        // The forced command always names the registration.
        assert!(p(&["ssh-entry", "--client", "ci"]).is_err());
        assert!(matches!(
            p(&["ssh-entry", "--client", "ci", "--id", "0123456789abcdef"])
                .unwrap()
                .cmd,
            Cmd::SshEntry { .. }
        ));
        assert!(matches!(
            p(&["setup", "--dry-run", "--host", "gate.example.com"])
                .unwrap()
                .cmd,
            Cmd::Setup(_)
        ));
        assert!(matches!(
            p(&["auth", "add", "totp", "--approver", "alice"])
                .unwrap()
                .cmd,
            Cmd::Auth { .. }
        ));
        assert!(matches!(
            p(&[
                "clients",
                "add",
                "ci",
                "--transport",
                "ssh",
                "--ssh-key",
                "/tmp/k.pub"
            ])
            .unwrap()
            .cmd,
            Cmd::Clients { .. }
        ));
        assert!(p(&["tighten"]).is_err());
    }
}
