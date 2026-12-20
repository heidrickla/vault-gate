//! The plan: every user, directory, file, permission, unit, sudo rule and command setup will
//! make, built from `Answers` with no questions and no system changes, shown in full before
//! anything changes, and applied under a root prefix (`/` for real, a temp dir in tests).

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use gate_core::catalogue::Catalogue;
use gate_core::config::Config;
use gate_core::{Error, Result};
use zeroize::Zeroizing;

use super::answers::{Answers, TlsChoice, UNLOCK_CRED, UNLOCK_FILE, Unlock, VaultChoice};
use crate::{choices, templates, wire};

/// Who owns a path: root or the service account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    Root,
    Service,
}

impl Who {
    fn name(self) -> &'static str {
        match self {
            Who::Root => "root",
            Who::Service => templates::SERVICE_USER,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Contents {
    Text(String),
    /// Never shown; the plan prints its length.
    Secret(Zeroizing<String>),
}

impl Contents {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Contents::Text(s) => s.as_bytes(),
            Contents::Secret(s) => s.as_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Create the system account (no login shell, home is the state directory).
    User {
        name: String,
        home: PathBuf,
    },
    Dir {
        path: PathBuf,
        mode: u32,
        owner: Who,
        group: Who,
    },
    File {
        path: PathBuf,
        contents: Contents,
        mode: u32,
        owner: Who,
        group: Who,
        /// Show the whole file in the plan.
        show: bool,
        /// Write it only when it does not exist yet (a starter file the user then edits).
        keep_existing: bool,
        /// Check it with `visudo -cf` before it is installed.
        sudoers: bool,
    },
    /// Set the owner, group and mode of a file when it exists.
    Own {
        path: PathBuf,
        mode: u32,
        owner: Who,
        group: Who,
    },
    Symlink {
        path: PathBuf,
        target: PathBuf,
    },
    /// The root helper's directory, made or taken through its one privileged boundary
    /// (`gate_vault::RootDir::provision`): root's, mode 0700, below directories only root can
    /// change, and new or empty, never a directory holding files vault-gate did not put there.
    RootDir {
        path: PathBuf,
    },
    Remove {
        path: PathBuf,
    },
    /// `systemd-creds encrypt --name=unlock - <path>` with the secret on stdin.
    EncryptCredential {
        path: PathBuf,
        secret: Zeroizing<String>,
    },
    /// A host command. `undo` reverses it; the journal records it before the command runs, so
    /// a failed or interrupted run reverses whatever it may have done.
    Command {
        argv: Vec<String>,
        undo: Option<Vec<String>>,
    },
    /// `systemctl enable` for the service's unit. A unit that was not enabled before the run is
    /// disabled again when the run is undone.
    Enable,
    WaitHealthy {
        url: String,
    },
    /// An authenticated request through a client transport the plan turns on, made after the
    /// service restarted and before the plan is committed.
    Ready(Ready),
    /// Take the DNS pin for the new configuration into `path` (`<state_dir>/dns-pin.json`),
    /// before the service restarts with the pin check on. The file is journaled like any other
    /// the plan writes, so an undone run leaves the pin that was there before.
    DnsPin {
        path: PathBuf,
    },
    /// Make the audit log at `path` and its head file exist before `chattr +a` fixes their
    /// owner: when either is missing, a record that the run makes the log append-only creates
    /// them, for the service account.
    AuditLog {
        path: PathBuf,
    },
}

/// A client transport's readiness check: the request a client of it makes, answered by the
/// service running the new configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ready {
    /// A token registered for this check alone, removed after it.
    Token,
    /// A client certificate issued and registered for this check alone, removed after it.
    Certificate,
    /// An SSH login to the service account through the host's sshd at `host`:`port`, with a
    /// key and client registered for this check alone and its forced-command line put in the
    /// account's `authorized_keys` next to the installed clients' lines; all three are removed
    /// after it.
    Ssh { host: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// The file the plan writes `config` to: config.toml in the config directory for setup, the
    /// file `--config` named for tighten's own edits.
    pub config_path: PathBuf,
    pub config: Config,
    pub catalogue: Catalogue,
    pub actions: Vec<Action>,
    /// Things to do after the service runs: approver, enrollment, first client.
    pub after: Vec<After>,
    /// Lines for the person: certificates to trust, proxy snippets, DNS records.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum After {
    AddApprover(super::answers::ApproverChoice),
    AddClient { name: String, tier: String },
    PublishCa { path: PathBuf },
}

/// What the plan needs to know about the host, found by setup before planning.
#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    /// This binary, for ExecStart and the root helper link.
    pub binary: PathBuf,
    /// A packaged unit exists in /usr/lib/systemd/system.
    pub packaged_unit: bool,
    pub user_exists: bool,
    /// The service is running now (restart rather than start).
    pub running: bool,
    /// The root-only unlock file an earlier run wrote exists.
    pub unlock_file: bool,
    /// The encrypted unlock credential an earlier run wrote exists.
    pub unlock_cred: bool,
}

pub const UNIT_PATH: &str = "/etc/systemd/system/vault-gate.service";
pub const DROPIN_DIR: &str = "/etc/systemd/system/vault-gate.service.d";
pub const SUDOERS_PATH: &str = "/etc/sudoers.d/vault-gate";
pub const PUBLIC_CA: &str = "/etc/vault-gate/ca.crt";

const STARTER_SECRETS: &str = "# vault-gate's file backend, for testing and first steps. One table per item:\n# [item.\"name\"] with password, username, notes and fields = { key = \"value\" }.\n# Move to a real vault with: sudo vault-gate tighten secrets\n\n[item.\"example\"]\npassword = \"change-me\"\n";

impl Plan {
    pub fn build(
        a: &Answers,
        base_cfg: &Config,
        base_cat: &Catalogue,
        host: &Host,
    ) -> Result<Plan> {
        let config = a.config(base_cfg)?;
        let catalogue = a.catalogue(base_cat)?;
        let paths = &config.paths;
        let mut actions = Vec::new();
        let mut notes = Vec::new();
        let mut after = Vec::new();

        if !host.user_exists {
            actions.push(Action::User {
                name: templates::SERVICE_USER.into(),
                home: paths.state_dir.clone(),
            });
        }
        // 0755 so programs on the host can read the public CA certificate in it; every
        // file in it that is not public carries its own narrower mode.
        actions.push(Action::Dir {
            path: paths.config_dir.clone(),
            mode: 0o755,
            owner: Who::Root,
            group: Who::Service,
        });
        actions.push(Action::Dir {
            path: paths.state_dir.clone(),
            mode: 0o750,
            owner: Who::Service,
            group: Who::Service,
        });
        let config_path = config.paths.config_dir.join("config.toml");
        actions.push(config_file(&config_path, &config)?);
        actions.push(catalogue_file(&config, &catalogue)?);

        // The vault's unlock secret and how the service receives it.
        let dropin_unlock = PathBuf::from(DROPIN_DIR).join("unlock.conf");
        match (a.vault.unlock(), a.vault.secret()) {
            (Some(Unlock::RootFile), secret) => {
                if let Some(s) = secret {
                    actions.push(Action::File {
                        path: UNLOCK_FILE.into(),
                        contents: Contents::Secret(s.clone()),
                        mode: 0o600,
                        owner: Who::Root,
                        group: Who::Root,
                        show: false,
                        keep_existing: false,
                        sudoers: false,
                    });
                } else if !host.unlock_file {
                    // Only the file this choice hands to the service counts: an encrypted
                    // credential left from the other choice is not it.
                    return Err(Error::Invalid(format!(
                        "{UNLOCK_FILE} does not exist; type the secret to store"
                    )));
                }
                actions.push(Action::Remove {
                    path: UNLOCK_CRED.into(),
                });
                actions.push(dropin(
                    &dropin_unlock,
                    templates::unlock_dropin(Path::new(UNLOCK_FILE), false),
                ));
            }
            (Some(Unlock::SystemdCreds), secret) => {
                if let Some(s) = secret {
                    actions.push(Action::EncryptCredential {
                        path: UNLOCK_CRED.into(),
                        secret: s.clone(),
                    });
                } else if !host.unlock_cred {
                    return Err(Error::Invalid(format!(
                        "{UNLOCK_CRED} does not exist; type the secret to encrypt"
                    )));
                }
                actions.push(Action::Remove {
                    path: UNLOCK_FILE.into(),
                });
                actions.push(dropin(
                    &dropin_unlock,
                    templates::unlock_dropin(Path::new(UNLOCK_CRED), true),
                ));
            }
            (Some(Unlock::Prompt), _) => {
                for p in [UNLOCK_FILE, UNLOCK_CRED] {
                    actions.push(Action::Remove { path: p.into() });
                }
                actions.push(Action::Remove {
                    path: dropin_unlock.clone(),
                });
                notes.push("The vault's secret is typed at each start: after a restart, run sudo systemd-tty-ask-password-agent and type it.".into());
            }
            (None, _) => {
                if let VaultChoice::File { path } = &a.vault {
                    actions.push(Action::File {
                        path: path.clone(),
                        contents: Contents::Text(STARTER_SECRETS.into()),
                        mode: 0o600,
                        owner: Who::Service,
                        group: Who::Service,
                        show: false,
                        keep_existing: true,
                        sudoers: false,
                    });
                    notes.push(format!(
                        "Secrets come from the test file {}. Put a few test items there, then move to your vault with sudo vault-gate tighten secrets.",
                        path.display()
                    ));
                }
                actions.push(Action::Remove {
                    path: dropin_unlock.clone(),
                });
            }
        }

        // The unit, with the sandbox. A packaged unit is used as it is.
        if !host.packaged_unit {
            actions.push(Action::File {
                path: UNIT_PATH.into(),
                contents: Contents::Text(templates::unit(&host.binary, &paths.state_dir)),
                mode: 0o644,
                owner: Who::Root,
                group: Who::Root,
                show: false,
                keep_existing: false,
                sudoers: false,
            });
        }

        actions.extend(root_runs_actions(&config, host));
        actions.extend(pin_action(base_cfg, &config));

        actions.push(command(&["systemctl", "daemon-reload"]));
        actions.push(Action::Enable);
        actions.extend(start(if host.running { "restart" } else { "start" }));
        actions.push(Action::WaitHealthy {
            url: health_url(&config),
        });

        if let Some(ap) = &a.approver {
            after.push(After::AddApprover(ap.clone()));
        }
        if let Some((name, tier)) = &a.clients.first {
            after.push(After::AddClient {
                name: name.clone(),
                tier: tier.clone(),
            });
        }

        if !matches!(a.tls, TlsChoice::OwnCa) {
            // The client on this host trusts only this file when it exists; a copy of vault-gate's
            // own CA left behind would make it refuse every other certificate.
            actions.push(Action::Remove {
                path: PUBLIC_CA.into(),
            });
        }
        match &a.tls {
            TlsChoice::OwnCa => {
                after.push(After::PublishCa {
                    path: PUBLIC_CA.into(),
                });
                notes.push("vault-gate creates its own CA at first start. Compare the fingerprint printed at the end with the one your phone or browser shows. To trust it on a phone, open the setup page, download the CA certificate and install it (iPhone: Settings, General, VPN and Device Management, then About, Certificate Trust Settings; Android: Settings, Security, Encryption and credentials, Install a certificate, CA certificate).".into());
            }
            TlsChoice::Proxy { proxy, trusted } => {
                if let Some(p) = choices::proxy(proxy) {
                    notes.push(format!(
                        "Configure {} to forward {} to http://127.0.0.1:{} (from {} in the vault-gate sources; requests must arrive from {trusted}):\n{}",
                        p.label,
                        a.public_url(),
                        a.port,
                        p.example_path,
                        choices::proxy_snippet(p, &a.host, a.port)
                    ));
                }
            }
            TlsChoice::Acme(acme) => {
                if let Some(d) = &acme.dns
                    && let Some(p) = choices::dns_provider(&d.provider)
                    && !p.credential.is_empty()
                    && let Some(r) = &d.credentials
                {
                    notes.push(format!(
                        "Store {} in your vault as item {:?}, field {:?}, before the first start.",
                        p.credential, r.item, r.field
                    ));
                }
                if acme.challenge == gate_core::config::AcmeChallenge::Http01 {
                    notes.push(format!(
                        "The CA checks http://{}/.well-known/acme-challenge/ on port 80; it must reach this host.",
                        a.host
                    ));
                }
            }
            TlsChoice::Files { .. } => {}
        }

        Ok(Plan {
            config_path,
            config,
            catalogue,
            actions,
            after,
            notes,
        })
    }

    /// A change to config.toml and catalogue.toml that `tighten` makes without a setup step,
    /// with the host-side changes that follow from it: root runs turned off take their sudo
    /// rule and drop-in with them, as setup does. `extra` are the host commands the choice
    /// needs; `ready` the transports to check once the service restarted. A running service is
    /// restarted and must answer at the address the new configuration binds.
    pub fn change(
        config_path: &Path,
        before: (&Config, &Catalogue),
        config: Config,
        catalogue: Catalogue,
        host: &Host,
        extra: Vec<Action>,
        ready: Vec<Ready>,
    ) -> Result<Plan> {
        let mut actions = Vec::new();
        if config != *before.0 {
            actions.push(config_file(config_path, &config)?);
        }
        if catalogue != *before.1 {
            actions.push(catalogue_file(&config, &catalogue)?);
        }
        let units = config.root_runs.enabled != before.0.root_runs.enabled;
        if units {
            actions.extend(root_runs_actions(&config, host));
        }
        actions.extend(pin_action(before.0, &config));
        actions.extend(extra);
        if units {
            actions.push(command(&["systemctl", "daemon-reload"]));
        }
        if host.running {
            actions.extend(start("restart"));
            actions.push(Action::WaitHealthy {
                url: health_url(&config),
            });
            actions.extend(ready.into_iter().map(Action::Ready));
        } else if !ready.is_empty() {
            return Err(Error::Refused(
                "vault-gate is not running, so the new client transport cannot be checked before the old one goes; start it first".into(),
            ));
        }
        Ok(Plan {
            config_path: config_path.to_path_buf(),
            config,
            catalogue,
            actions,
            after: Vec::new(),
            notes: Vec::new(),
        })
    }

    /// Take the DNS pin again for a configuration that has it on: the pin file is the plan's one
    /// change, journaled like any file a plan writes. The service reads the pin at each check,
    /// so nothing restarts.
    pub fn pin_again(config_path: &Path, config: &Config, catalogue: &Catalogue) -> Plan {
        Plan {
            config_path: config_path.to_path_buf(),
            config: config.clone(),
            catalogue: catalogue.clone(),
            actions: vec![Action::DnsPin {
                path: wire::dns_pin_path(config),
            }],
            after: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Replace the configuration the plan writes (a setup step's plan that `tighten` completes).
    pub fn set_config(&mut self, config: Config) -> Result<()> {
        let file = config_file(&self.config_path, &config)?;
        for a in &mut self.actions {
            if matches!(a, Action::File { path: p, .. } if *p == self.config_path) {
                *a = file.clone();
            }
        }
        self.config = config;
        Ok(())
    }

    /// The plan as the person reads it before confirming.
    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "Approvers open {}", self.config.public_url());
        for a in &self.actions {
            match a {
                Action::User { name, home } => {
                    let _ = writeln!(
                        s,
                        "  create system user {name} (no login shell, home {})",
                        home.display()
                    );
                }
                Action::Dir {
                    path,
                    mode,
                    owner,
                    group,
                } => {
                    let _ = writeln!(
                        s,
                        "  directory {} {mode:04o} {}:{}",
                        path.display(),
                        owner.name(),
                        group.name()
                    );
                }
                Action::File {
                    path,
                    contents,
                    mode,
                    owner,
                    group,
                    show,
                    keep_existing,
                    sudoers,
                } => {
                    let what = match contents {
                        Contents::Secret(sec) => {
                            format!(" (secret, {} characters, not shown)", sec.chars().count())
                        }
                        Contents::Text(_) if *keep_existing => " (only if missing)".into(),
                        Contents::Text(_) if *sudoers => " (checked with visudo -cf first)".into(),
                        Contents::Text(_) => String::new(),
                    };
                    let _ = writeln!(
                        s,
                        "  file {} {mode:04o} {}:{}{what}",
                        path.display(),
                        owner.name(),
                        group.name()
                    );
                    if *show && let Contents::Text(t) = contents {
                        for line in t.lines() {
                            let _ = writeln!(s, "      | {line}");
                        }
                    }
                }
                Action::Own {
                    path,
                    mode,
                    owner,
                    group,
                } => {
                    let _ = writeln!(
                        s,
                        "  if it exists, set {} to {mode:04o} {}:{}",
                        path.display(),
                        owner.name(),
                        group.name()
                    );
                }
                Action::Symlink { path, target } => {
                    let _ = writeln!(s, "  link {} -> {}", path.display(), target.display());
                }
                Action::RootDir { path } => {
                    let _ = writeln!(
                        s,
                        "  root helper directory {} 0700 root:root (made new, or an empty one taken)",
                        path.display()
                    );
                }
                Action::Remove { path } => {
                    let _ = writeln!(s, "  remove {} if present", path.display());
                }
                Action::EncryptCredential { path, secret } => {
                    let _ = writeln!(
                        s,
                        "  encrypt the secret ({} characters) to this host: systemd-creds encrypt --name=unlock - {}",
                        secret.chars().count(),
                        path.display()
                    );
                }
                Action::Command { argv, .. } => {
                    let _ = writeln!(s, "  run {}", argv.join(" "));
                }
                Action::Enable => {
                    let _ = writeln!(s, "  run systemctl enable {}", templates::UNIT_NAME);
                }
                Action::WaitHealthy { url } => {
                    let _ = writeln!(s, "  wait until {url} answers");
                }
                Action::DnsPin { path } => {
                    let _ = writeln!(
                        s,
                        "  take the DNS pin from the records as they are now into {}",
                        path.display()
                    );
                }
                Action::AuditLog { path } => {
                    let _ = writeln!(
                        s,
                        "  make sure {} and its head file exist (a first record makes them)",
                        path.display()
                    );
                }
                Action::Ready(r) => {
                    let _ = writeln!(
                        s,
                        "  check that {} gets through before the change is kept",
                        match r {
                            Ready::Token => "a client with a token".to_string(),
                            Ready::Certificate => "a client with a certificate".to_string(),
                            Ready::Ssh { host, port } => {
                                format!("an SSH login through sshd at {host} port {port}")
                            }
                        }
                    );
                }
            }
        }
        for a in &self.after {
            match a {
                After::AddApprover(ap) => {
                    let _ = writeln!(
                        s,
                        "  then add approver {} with method {}",
                        ap.name,
                        ap.method.name()
                    );
                }
                After::AddClient { name, tier } => {
                    let _ = writeln!(
                        s,
                        "  then register client {name} (tier {tier}) and show its token once"
                    );
                }
                After::PublishCa { path } => {
                    let _ = writeln!(
                        s,
                        "  then copy vault-gate's CA certificate (public) to {} 0644",
                        path.display()
                    );
                }
            }
        }
        s
    }

    /// Every path the plan writes or removes, for the recovery journal.
    pub fn touched(&self) -> Vec<PathBuf> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::File {
                    path,
                    keep_existing: false,
                    ..
                }
                | Action::Remove { path }
                | Action::Symlink { path, .. }
                | Action::EncryptCredential { path, .. }
                | Action::DnsPin { path } => Some(path.clone()),
                _ => None,
            })
            .collect()
    }

    /// Every path whose owner and mode the plan sets, or whose directory it makes, for the
    /// recovery journal: an undo gives each back its earlier owner and mode, and removes a
    /// directory the run made when nothing else is in it.
    pub fn owned(&self) -> Vec<PathBuf> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::Dir { path, .. } | Action::Own { path, .. } | Action::RootDir { path } => {
                    Some(path.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// The service's unit (with its drop-ins) as systemd will read it once this plan is
    /// applied under `root`: the sandbox and account the service will open its files in.
    pub fn service_unit(&self, root: &Path) -> String {
        let planned: Vec<(PathBuf, Option<String>)> = self
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::File {
                    path,
                    contents: Contents::Text(t),
                    keep_existing,
                    ..
                } if !(*keep_existing && under(root, path).exists()) => {
                    Some((path.clone(), Some(t.clone())))
                }
                Action::Remove { path } => Some((path.clone(), None)),
                _ => None,
            })
            .collect();
        crate::sys::service_unit_planned(root, &planned)
    }

    /// Write the directories, files, links and removals under `root`. `owners` maps root and
    /// the service account to (uid, gid); `None` leaves ownership as the writer's (tests).
    /// Users, credentials, commands and health checks are not done here.
    #[cfg(test)]
    pub fn write_files(&self, root: &Path, owners: Option<Owners>) -> Result<()> {
        for a in &self.actions {
            write_action(a, root, owners)?;
        }
        Ok(())
    }
}

/// Do one file action under `root` (any other action is left to the caller).
pub fn write_action(a: &Action, root: &Path, owners: Option<Owners>) -> Result<()> {
    {
        {
            match a {
                Action::Dir {
                    path,
                    mode,
                    owner,
                    group,
                } => {
                    let p = under(root, path);
                    if !p.is_dir() {
                        fs::DirBuilder::new()
                            .recursive(true)
                            .mode(*mode)
                            .create(&p)
                            .map_err(|e| Error::io(p.display(), e))?;
                    }
                    set_access(&p, *mode, *owner, *group, owners)?;
                }
                Action::File {
                    path,
                    contents,
                    mode,
                    owner,
                    group,
                    keep_existing,
                    sudoers,
                    ..
                } => {
                    let p = under(root, path);
                    if *keep_existing && p.exists() {
                        return Ok(());
                    }
                    if let Some(dir) = p.parent() {
                        gate_core::fsio::ensure_dir(dir, 0o755)?;
                    }
                    if *sudoers && owners.is_some() {
                        check_sudoers(contents.bytes(), dir_of(&p)?)?;
                    }
                    gate_core::fsio::write_atomic(&p, contents.bytes(), *mode)?;
                    set_access(&p, *mode, *owner, *group, owners)?;
                }
                Action::Own {
                    path,
                    mode,
                    owner,
                    group,
                } => {
                    let p = under(root, path);
                    if p.is_file() {
                        set_access(&p, *mode, *owner, *group, owners)?;
                    }
                }
                Action::Symlink { path, target } => {
                    let p = under(root, path);
                    if let Some(dir) = p.parent() {
                        gate_core::fsio::ensure_dir(dir, 0o755)?;
                    }
                    if fs::symlink_metadata(&p).is_ok() {
                        fs::remove_file(&p).map_err(|e| Error::io(p.display(), e))?;
                    }
                    std::os::unix::fs::symlink(target, &p)
                        .map_err(|e| Error::io(p.display(), e))?;
                }
                Action::RootDir { path } => {
                    gate_vault::RootDir::provision(&under(root, path))?;
                }
                Action::Remove { path } => {
                    let p = under(root, path);
                    match fs::remove_file(&p) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(Error::io(p.display(), e)),
                    }
                }
                Action::User { .. }
                | Action::EncryptCredential { .. }
                | Action::Command { .. }
                | Action::Enable
                | Action::WaitHealthy { .. }
                | Action::Ready(_)
                | Action::DnsPin { .. }
                | Action::AuditLog { .. } => {}
            }
        }
    }
    Ok(())
}

/// Numeric owners for root and the service account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owners {
    pub root: (u32, u32),
    pub service: (u32, u32),
}

/// Set a path's owner and mode through a descriptor opened without following a symbolic link,
/// so a link the service plants in a directory it owns cannot turn root's chown or chmod onto
/// another file.
fn set_access(p: &Path, mode: u32, owner: Who, group: Who, owners: Option<Owners>) -> Result<()> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => Error::Refused(format!(
                "{} is a symbolic link; setup changes the owner and mode only of the file itself",
                p.display()
            )),
            _ => Error::io(p.display(), e),
        })?;
    let kind = f
        .metadata()
        .map_err(|e| Error::io(p.display(), e))?
        .file_type();
    if !(kind.is_file() || kind.is_dir()) {
        return Err(Error::Refused(format!(
            "{} is neither a file nor a directory",
            p.display()
        )));
    }
    if let Some(o) = owners {
        let uid = match owner {
            Who::Root => o.root.0,
            Who::Service => o.service.0,
        };
        let gid = match group {
            Who::Root => o.root.1,
            Who::Service => o.service.1,
        };
        std::os::unix::fs::fchown(&f, Some(uid), Some(gid))
            .map_err(|e| Error::io(p.display(), e))?;
    }
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| Error::io(p.display(), e))
}

fn dir_of(p: &Path) -> Result<&Path> {
    p.parent()
        .ok_or_else(|| Error::Invalid(format!("{} has no parent", p.display())))
}

/// Check a sudoers file with `visudo -cf` from a private temporary copy before installing it.
fn check_sudoers(bytes: &[u8], dir: &Path) -> Result<()> {
    let tmp = dir.join(format!(
        ".vault-gate.{}.check",
        gate_core::ids::random_hex(6)
    ));
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o440)
            .open(&tmp)
            .map_err(|e| Error::io(tmp.display(), e))?;
        std::io::Write::write_all(&mut f, bytes).map_err(|e| Error::io(tmp.display(), e))?;
        drop(f);
        let out = std::process::Command::new("visudo")
            .arg("-cf")
            .arg(&tmp)
            .output()
            .map_err(|e| Error::Backend(format!("cannot run visudo: {e}")))?;
        if !out.status.success() {
            return Err(Error::Invalid(format!(
                "visudo refused the sudo rule: {}",
                String::from_utf8_lossy(&out.stdout).trim()
            )));
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp);
    result
}

/// `path` under `root`.
pub fn under(root: &Path, path: &Path) -> PathBuf {
    if path.is_relative() && root == Path::new("/") {
        // Relative to the working directory, as the program reads it.
        return path.to_path_buf();
    }
    root.join(path.strip_prefix("/").unwrap_or(path))
}

fn dropin(path: &Path, text: String) -> Action {
    Action::File {
        path: path.to_path_buf(),
        contents: Contents::Text(text),
        mode: 0o644,
        owner: Who::Root,
        group: Who::Root,
        show: true,
        keep_existing: false,
        sudoers: false,
    }
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Start or restart the service. A unit that crashed or was restarted often in a short time is
/// held by systemd's start limit, which would refuse this start; the plan's start is the one the
/// administrator asked for, so the limit is reset first.
fn start(verb: &str) -> [Action; 2] {
    [
        command(&["systemctl", "reset-failed", templates::UNIT_NAME]),
        command(&["systemctl", verb, templates::UNIT_NAME]),
    ]
}

fn command(a: &[&str]) -> Action {
    Action::Command {
        argv: argv(a),
        undo: None,
    }
}

fn config_file(path: &Path, config: &Config) -> Result<Action> {
    Ok(Action::File {
        path: path.to_path_buf(),
        contents: Contents::Text(config_text(config)?),
        mode: 0o640,
        owner: Who::Root,
        group: Who::Service,
        show: true,
        keep_existing: false,
        sudoers: false,
    })
}

fn catalogue_file(config: &Config, catalogue: &Catalogue) -> Result<Action> {
    Ok(Action::File {
        path: config.paths.catalogue(),
        contents: Contents::Text(catalogue_text(catalogue)?),
        mode: 0o640,
        owner: Who::Root,
        group: Who::Service,
        show: true,
        keep_existing: false,
        sudoers: false,
    })
}

/// What root runs need on the host, or their removal: one owner for both setup and tighten. On:
/// the drop-in, the helper link, its store, the sudo rule. Off: the drop-in and the sudo rule go,
/// once the helper holds nothing to settle; until then they stay, so a run already started still
/// ends and an output already waiting can still be collected, and setup run again removes them.
fn root_runs_actions(config: &Config, host: &Host) -> Vec<Action> {
    let dropin_root = PathBuf::from(DROPIN_DIR).join("root-runs.conf");
    if !config.root_runs.enabled {
        if gate_vault::root::holds_unsettled(&wire::root_state_dir(config)) {
            return Vec::new();
        }
        return vec![
            Action::Remove { path: dropin_root },
            Action::Remove {
                path: SUDOERS_PATH.into(),
            },
        ];
    }
    let root_state = wire::root_state_dir(config);
    vec![
        dropin(&dropin_root, templates::root_runs_dropin(&root_state)),
        Action::RootDir { path: root_state },
        Action::Symlink {
            path: config.root_runs.helper.clone(),
            target: host.binary.clone(),
        },
        // The service owns its approver store; the root helper trusts only root's copy.
        Action::Own {
            path: config.paths.approvers(),
            mode: 0o640,
            owner: Who::Service,
            group: Who::Service,
        },
        Action::File {
            path: SUDOERS_PATH.into(),
            contents: Contents::Text(templates::sudoers(
                templates::SERVICE_USER,
                &config.root_runs.helper,
            )),
            mode: 0o440,
            owner: Who::Root,
            group: Who::Root,
            show: true,
            keep_existing: false,
            sudoers: true,
        },
    ]
}

/// A configuration that turns the DNS pin check on takes the pin first, inside the run: the
/// service checks every approval against it from its first start with the new configuration.
fn pin_action(before: &Config, after: &Config) -> Option<Action> {
    (after.dns.pin && !before.dns.pin).then(|| Action::DnsPin {
        path: wire::dns_pin_path(after),
    })
}

/// Where the service answers on this host with `cfg`: the address it binds (loopback for an
/// address that binds every interface) and its port, with the scheme it serves.
pub fn endpoint(cfg: &Config) -> String {
    let first = cfg
        .server
        .listen
        .iter()
        .find(|l| !l.ends_with(":80") || cfg.server.listen.len() == 1)
        .map(String::as_str)
        .unwrap_or("127.0.0.1:8443");
    let (host, port) = first.rsplit_once(':').unwrap_or(("127.0.0.1", first));
    let host = match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) if ip.is_unspecified() => "127.0.0.1".to_string(),
        Ok(std::net::IpAddr::V6(ip)) if ip.is_unspecified() => "[::1]".to_string(),
        Ok(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_string(),
    };
    let scheme = if cfg.tls.source == gate_core::config::TlsSource::Proxy {
        "http"
    } else {
        "https"
    };
    format!("{scheme}://{host}:{port}")
}

/// The address `/healthz` answers on: the endpoint the configuration binds.
pub fn health_url(cfg: &Config) -> String {
    format!("{}/healthz", endpoint(cfg))
}

/// The text of a file whose loader refuses more than `max` bytes; refused here when longer, so
/// setup, tighten and the admin commands never write a file vault-gate cannot load.
fn within(text: String, max: u64, file: &str) -> Result<String> {
    if text.len() as u64 > max {
        return Err(Error::Invalid(format!(
            "{file} would be {} bytes, more than the {max} vault-gate reads",
            text.len()
        )));
    }
    Ok(text)
}

pub fn config_text(cfg: &Config) -> Result<String> {
    within(
        format!(
            "# vault-gate configuration, written by vault-gate setup. `vault-gate doctor` shows what to\n# tighten; `vault-gate tighten <piece>` changes one piece and shows the difference first.\n\n{}",
            cfg.to_toml()?
        ),
        gate_core::config::MAX_CONFIG_BYTES,
        "config.toml",
    )
}

pub fn catalogue_text(cat: &Catalogue) -> Result<String> {
    within(
        format!(
            "# vault-gate catalogue, written by vault-gate setup. `vault-gate doctor` reports what to\n# tighten here.\n\n{}",
            cat.to_toml()?
        ),
        gate_core::catalogue::MAX_CATALOGUE_BYTES,
        "catalogue.toml",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::answers::{ApproverChoice, ClientsChoice, RootChoice};
    use gate_core::policy::MethodKind;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn written_files_stay_loadable() {
        assert!(catalogue_text(&Catalogue::default_catalogue()).is_ok());
        let mut c = Catalogue::default_catalogue();
        c.operations[0].description =
            "x".repeat(gate_core::catalogue::MAX_CATALOGUE_BYTES as usize);
        assert!(catalogue_text(&c).is_err());
    }

    fn host() -> Host {
        Host {
            binary: "/usr/local/bin/vault-gate".into(),
            packaged_unit: false,
            user_exists: false,
            running: false,
            unlock_file: false,
            unlock_cred: false,
        }
    }

    fn bw(unlock: Unlock) -> VaultChoice {
        VaultChoice::Bw {
            server_url: "https://vault.example.com".into(),
            account: "gate@example.com".into(),
            ca_file: PathBuf::new(),
            unlock,
            password: Some(Zeroizing::new("a long master password".into())),
        }
    }

    fn full() -> Answers {
        let mut a = Answers::starter("gate.example.com");
        a.vault = bw(Unlock::RootFile);
        a.approver = Some(ApproverChoice {
            name: "alice".into(),
            method: MethodKind::Totp,
            password: None,
            ssh_key: None,
        });
        a.clients = ClientsChoice {
            localhost_open: true,
            first: Some(("ci".into(), "agent".into())),
        };
        a.root = RootChoice {
            enabled: true,
            methods: vec![MethodKind::Passkey],
            approvals: 1,
        };
        a
    }

    fn build(a: &Answers) -> Plan {
        Plan::build(
            a,
            &Config::default(),
            &Catalogue::default_catalogue(),
            &host(),
        )
        .unwrap()
    }

    #[test]
    fn plan_lists_everything_and_hides_secrets() {
        let p = build(&full());
        let text = p.render();
        assert!(text.contains("create system user vault-gate"));
        assert!(text.contains("directory /var/lib/vault-gate 0750 vault-gate:vault-gate"));
        assert!(text.contains("file /etc/vault-gate/config.toml 0640 root:vault-gate"));
        assert!(text.contains(
            "file /etc/vault-gate/unlock 0600 root:root (secret, 22 characters, not shown)"
        ));
        assert!(!text.contains("a long master password"));
        assert!(text.contains(
            "file /etc/sudoers.d/vault-gate 0440 root:root (checked with visudo -cf first)"
        ));
        assert!(text.contains("| vault-gate ALL=(root) NOPASSWD: /usr/local/sbin/vault-gate-root"));
        assert!(text.contains("run systemctl enable vault-gate.service"));
        assert!(text.contains("wait until https://127.0.0.1:8443/healthz answers"));
        assert!(text.contains("then add approver alice with method totp"));
        assert!(text.contains("then register client ci (tier agent)"));
        // config.toml is shown in full.
        assert!(text.contains("| public_url = \"https://gate.example.com:8443\""));
    }

    #[test]
    fn the_public_ca_copy_goes_with_vault_gates_own_ca() {
        let mut a = full();
        a.tls = TlsChoice::OwnCa;
        let own = build(&a);
        let remove = Action::Remove {
            path: PUBLIC_CA.into(),
        };
        assert!(!own.actions.contains(&remove));
        a.tls = TlsChoice::Files {
            cert: "/etc/ssl/vault-gate/fullchain.pem".into(),
            key: "/etc/ssl/vault-gate/privkey.pem".into(),
        };
        assert!(
            build(&a).actions.contains(&remove),
            "a stale CA copy is removed"
        );
    }

    #[test]
    fn root_runs_off_removes_the_sudo_rule_and_dropin() {
        let mut a = full();
        a.root.enabled = false;
        let p = build(&a);
        assert!(p.actions.contains(&Action::Remove {
            path: SUDOERS_PATH.into()
        }));
        assert!(!p.render().contains("NOPASSWD"));
        assert!(
            !p.actions
                .iter()
                .any(|x| matches!(x, Action::Symlink { .. }))
        );
    }

    /// Root runs turned off while the root helper still holds an output waiting for its client:
    /// the sudo rule and the drop-in stay until it is settled, then go.
    #[test]
    fn root_runs_off_keep_the_helper_reachable_while_it_holds_an_output() {
        use gate_core::request::{Delivery, HELD_BY_ROOT_HELPER, Request, State};
        let d = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.root_runs.enabled = false;
        config.root_runs.state_dir = d.path().join("root-state");
        let removes = |c: &Config| {
            root_runs_actions(c, &host()).contains(&Action::Remove {
                path: SUDOERS_PATH.into(),
            })
        };
        // Never on: nothing to settle.
        assert!(removes(&config));
        let dir = gate_vault::RootDir::provision(&config.root_runs.state_dir).unwrap();
        let store = gate_core::store::Store::open(dir.path()).unwrap();
        assert!(removes(&config));
        let mut r = Request {
            id: gate_core::ids::request_id(),
            operation: "root.run".into(),
            kind: gate_core::catalogue::Kind::RootRun,
            client: "ops".into(),
            registration: "0123456789abcdef".into(),
            tier: "admin".into(),
            args: Default::default(),
            reason: String::new(),
            host: Some("local".into()),
            plan: "0".repeat(64),
            policy: Default::default(),
            payloads: Vec::new(),
            created: 1,
            expires: u64::MAX,
            state: State::Pending,
            approvals: Vec::new(),
            rejected_by: None,
            outcome: None,
            digest: String::new(),
            delivery: None,
            grant: None,
        };
        r.digest = r.compute_digest();
        let r = store.create(r, &[]).unwrap();
        let settle = |delivery: Delivery| {
            store
                .update(&r.id, |r| {
                    r.state = State::Done;
                    r.delivery = Some(delivery);
                    Ok(())
                })
                .unwrap();
        };
        settle(Delivery::Ready {
            until: 1,
            holder: HELD_BY_ROOT_HELPER.into(),
        });
        assert!(!removes(&config));
        assert!(root_runs_actions(&config, &host()).is_empty());
        settle(Delivery::Collected);
        assert!(removes(&config));
    }

    #[test]
    fn unlock_choices() {
        let mut a = full();
        a.vault = bw(Unlock::SystemdCreds);
        let p = build(&a);
        assert!(p.actions.iter().any(|x| matches!(x, Action::EncryptCredential { path, .. } if path == Path::new(UNLOCK_CRED))));
        assert!(
            p.render()
                .contains("LoadCredentialEncrypted=unlock:/etc/vault-gate/unlock.cred")
        );
        a.vault = bw(Unlock::Prompt);
        let p = build(&a);
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("systemd-tty-ask-password-agent"))
        );
        assert!(!p.render().contains("LoadCredential"));
        // Keeping a stored secret needs one to exist.
        a.vault = VaultChoice::Bw {
            server_url: "https://vault.example.com".into(),
            account: "gate@example.com".into(),
            ca_file: PathBuf::new(),
            unlock: Unlock::RootFile,
            password: None,
        };
        assert!(
            Plan::build(
                &a,
                &Config::default(),
                &Catalogue::default_catalogue(),
                &host()
            )
            .is_err()
        );
        let mut h = host();
        h.unlock_cred = true;
        assert!(
            Plan::build(&a, &Config::default(), &Catalogue::default_catalogue(), &h).is_err(),
            "an encrypted credential is not the root-only file this choice keeps"
        );
        h.unlock_file = true;
        Plan::build(&a, &Config::default(), &Catalogue::default_catalogue(), &h).unwrap();
        // And the other way round: keeping the encrypted credential needs that one.
        a.vault = VaultChoice::Bw {
            server_url: "https://vault.example.com".into(),
            account: "gate@example.com".into(),
            ca_file: PathBuf::new(),
            unlock: Unlock::SystemdCreds,
            password: None,
        };
        h.unlock_cred = false;
        let e = Plan::build(&a, &Config::default(), &Catalogue::default_catalogue(), &h)
            .unwrap_err()
            .to_string();
        assert!(e.contains("unlock.cred does not exist"), "{e}");
    }

    #[test]
    fn files_written_under_a_temp_root() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let p = build(&full());
        p.write_files(root, None).unwrap();

        let cfg_text =
            fs::read_to_string(under(root, Path::new("/etc/vault-gate/config.toml"))).unwrap();
        let cfg = Config::parse(&cfg_text).unwrap();
        assert_eq!(cfg, p.config);
        assert_eq!(cfg.public_url(), "https://gate.example.com:8443");

        let cat_text =
            fs::read_to_string(under(root, Path::new("/etc/vault-gate/catalogue.toml"))).unwrap();
        let cat = Catalogue::parse(&cat_text).unwrap();
        cat.validate().unwrap();
        assert!(cat.operation("root.run").unwrap().enabled);

        let unit = fs::read_to_string(under(root, Path::new(UNIT_PATH))).unwrap();
        for line in templates::SANDBOX {
            assert!(unit.lines().any(|l| l == *line), "unit misses {line}");
        }
        assert!(unit.contains("ExecStart=/usr/local/bin/vault-gate serve\n"));

        let sudoers = fs::read_to_string(under(root, Path::new(SUDOERS_PATH))).unwrap();
        let rules: Vec<_> = sudoers.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            rules,
            ["vault-gate ALL=(root) NOPASSWD: /usr/local/sbin/vault-gate-root"]
        );

        let unlock = under(root, Path::new(UNLOCK_FILE));
        assert_eq!(fs::metadata(&unlock).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read_to_string(&unlock).unwrap(),
            "a long master password"
        );
        assert_eq!(
            fs::metadata(under(root, Path::new("/var/lib/vault-gate")))
                .unwrap()
                .mode()
                & 0o777,
            0o750
        );
        // Others can reach the public CA certificate in /etc/vault-gate, not the config.
        assert_eq!(
            fs::metadata(under(root, Path::new("/etc/vault-gate")))
                .unwrap()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(under(root, Path::new("/etc/vault-gate/config.toml")))
                .unwrap()
                .mode()
                & 0o777,
            0o640
        );
        let dropin = fs::read_to_string(under(
            root,
            Path::new("/etc/systemd/system/vault-gate.service.d/root-runs.conf"),
        ))
        .unwrap();
        assert!(dropin.contains("NoNewPrivileges=no"));
        let link =
            fs::read_link(under(root, Path::new("/usr/local/sbin/vault-gate-root"))).unwrap();
        assert_eq!(link, Path::new("/usr/local/bin/vault-gate"));

        // Running it again is harmless, and turning root runs off removes the rule.
        let mut a = full();
        a.root.enabled = false;
        build(&a).write_files(root, None).unwrap();
        assert!(!under(root, Path::new(SUDOERS_PATH)).exists());
    }

    /// Setup makes the root helper's directory, or takes an empty one; a directory already
    /// there with someone else's files in it is neither changed nor adopted.
    #[test]
    fn setup_does_not_adopt_an_existing_root_helper_directory() {
        let d = tempfile::tempdir().unwrap();
        let p = build(&full());
        let dir = under(d.path(), &p.config.root_runs.state_dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join("theirs"), "x").unwrap();
        assert!(p.write_files(d.path(), None).is_err());
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn setup_changes_no_file_through_a_link() {
        let d = tempfile::tempdir().unwrap();
        let mut p = build(&Answers::starter("gate.example.com"));
        let elsewhere = d.path().join("elsewhere");
        fs::write(&elsewhere, "x").unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).unwrap();
        let other_dir = d.path().join("other-dir");
        fs::create_dir(&other_dir).unwrap();
        fs::set_permissions(&other_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let state = under(d.path(), Path::new("/var/lib/vault-gate"));
        fs::create_dir_all(&state).unwrap();
        // The service owns its state directory, so it can put links where setup changes access.
        std::os::unix::fs::symlink(&elsewhere, state.join("approvers.json")).unwrap();
        std::os::unix::fs::symlink(&other_dir, state.join("dir")).unwrap();
        for a in [
            Action::Own {
                path: "/var/lib/vault-gate/approvers.json".into(),
                mode: 0o640,
                owner: Who::Service,
                group: Who::Service,
            },
            Action::Dir {
                path: "/var/lib/vault-gate/dir".into(),
                mode: 0o700,
                owner: Who::Root,
                group: Who::Root,
            },
        ] {
            p.actions = vec![a];
            assert!(p.write_files(d.path(), None).is_err());
        }
        assert_eq!(fs::metadata(&elsewhere).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&other_dir).unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn starter_file_backend_is_kept_once_edited() {
        let d = tempfile::tempdir().unwrap();
        let a = Answers::starter("gate.example.com");
        let p = build(&a);
        p.write_files(d.path(), None).unwrap();
        let f = under(d.path(), Path::new("/etc/vault-gate/secrets.toml"));
        assert_eq!(fs::metadata(&f).unwrap().mode() & 0o777, 0o600);
        fs::write(&f, "[item.\"mine\"]\npassword = \"x\"\n").unwrap();
        p.write_files(d.path(), None).unwrap();
        assert!(fs::read_to_string(&f).unwrap().contains("mine"));
    }

    #[test]
    fn packaged_unit_is_not_overwritten_and_proxy_notes_show_the_snippet() {
        let mut a = Answers::starter("gate.example.com");
        a.tls = TlsChoice::Proxy {
            proxy: "nginx".into(),
            trusted: "127.0.0.1".into(),
        };
        let mut h = host();
        h.packaged_unit = true;
        h.user_exists = true;
        let p = Plan::build(&a, &Config::default(), &Catalogue::default_catalogue(), &h).unwrap();
        assert!(!p.render().contains(&format!("file {UNIT_PATH} ")));
        assert!(!p.render().contains("create system user"));
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("proxy_pass http://127.0.0.1:8443"))
        );
        assert_eq!(health_url(&p.config), "http://127.0.0.1:8443/healthz");
    }
}
