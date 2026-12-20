//! The administration commands: approvers and their methods, clients, policies, operations,
//! notifications and the audit log. They run as root on the vault-gate host and change the
//! files the service reads; the service picks the change up at its next restart.

use std::path::Path;

use gate_core::audit::Audit;
use gate_core::catalogue::Catalogue;
use gate_core::config::Config;
use gate_core::plugin::Admit;
use gate_core::policy::{MethodKind, Policy};
use gate_core::{Error, Result};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::setup::answers::ApproverChoice;
use crate::setup::plan::catalogue_text;
use crate::ui::Ui;
use crate::{diff, sys, wire};

fn audit(cfg: &Config, event: &str, detail: Value) {
    if let Err(e) = Audit::for_config(cfg).log(event, "cli", None, detail) {
        eprintln!("warning: could not write the audit log: {e}");
    }
}

/// After root changed the approver store: hand it to the service, and give the root helper the
/// same credentials (a change made by root is trusted for root runs).
fn after_store_write(cfg: &Config) -> Result<()> {
    sys::fix_store_owner(&cfg.paths.approvers(), false)?;
    wire::trust_approvers(cfg)?;
    Ok(())
}

/// `vault-gate approvers trust`: let root runs accept the credentials approvers enrolled from a
/// phone or browser since root last copied the store.
pub fn approvers_trust(cfg: &Config) -> Result<()> {
    match wire::trust_approvers(cfg)? {
        None => println!("Root runs are off; there is nothing to trust."),
        Some(names) => {
            audit(
                cfg,
                "approvers-trust",
                serde_json::json!({ "approvers": names }),
            );
            println!(
                "Root runs now accept the credentials of: {}",
                if names.is_empty() {
                    "nobody".to_string()
                } else {
                    names.join(", ")
                }
            );
        }
    }
    Ok(())
}

// ---- approvers and methods ----------------------------------------------------------------

pub fn approvers_list(cfg: &Config, json_out: bool) -> Result<()> {
    let list = wire::approvers_list(cfg)?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&list).map_err(|e| Error::Invalid(e.to_string()))?
        );
        return Ok(());
    }
    if list.is_empty() {
        println!("No approvers. Add one with sudo vault-gate approvers add <name>.");
    }
    for a in list {
        let methods: Vec<String> = a
            .credentials
            .iter()
            .map(|c| format!("{} ({})", c.method.name(), c.label))
            .collect();
        println!(
            "{:<20} {}",
            a.name,
            if methods.is_empty() {
                "click only".to_string()
            } else {
                methods.join(", ")
            }
        );
    }
    Ok(())
}

pub fn approvers_add(cfg: &Config, name: &str) -> Result<()> {
    check_name(name)?;
    wire::approvers_add(cfg, name)?;
    after_store_write(cfg)?;
    audit(cfg, "enroll", json!({"approver": name, "method": "click"}));
    println!(
        "Added approver {name}. Add a method with sudo vault-gate auth add <method> --approver {name}."
    );
    Ok(())
}

pub fn approvers_remove(cfg: &Config, name: &str) -> Result<()> {
    wire::approvers_remove(cfg, name)?;
    after_store_write(cfg)?;
    audit(cfg, "revoke", json!({"approver": name, "all": true}));
    println!("Removed approver {name} and every method they had.");
    Ok(())
}

fn check_name(name: &str) -> Result<()> {
    if gate_core::ids::is_name(name) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{name:?}: use 1 to 64 letters, digits, . _ - (not starting with . or -)"
        )))
    }
}

/// The answer each method's `enroll_finish` takes.
// todo(gate-auth): align the keys with gate-auth's enrollment answers.
pub fn enroll_answer(kind: MethodKind, value: &str) -> Value {
    match kind {
        MethodKind::Password => json!({"password": value}),
        MethodKind::Totp => json!({"code": value}),
        MethodKind::SshSign => json!({"public_key": value}),
        MethodKind::Passkey | MethodKind::Click => json!({}),
    }
}

/// Find the otpauth:// URL anywhere in TOTP's enrollment data.
pub fn otpauth_url(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if s.starts_with("otpauth://") => Some(s.clone()),
        Value::Object(m) => m.values().find_map(otpauth_url),
        Value::Array(a) => a.iter().find_map(otpauth_url),
        _ => None,
    }
}

/// A QR code for the terminal, two rows per character.
pub fn qr_text(data: &str) -> Result<String> {
    let code = qrcode::QrCode::new(data.as_bytes())
        .map_err(|e| Error::Invalid(format!("cannot make a QR code: {e}")))?;
    Ok(code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

/// What the terminal shows to enroll TOTP: the QR code, then the secret and the otpauth link
/// for apps that take them typed.
pub fn totp_enroll_text(info: &Value) -> Result<Vec<String>> {
    let url = otpauth_url(info)
        .ok_or_else(|| Error::Backend("TOTP enrollment returned no otpauth URL".into()))?;
    let mut out = vec![
        "Scan this with the authenticator app:".to_string(),
        qr_text(&url)?,
    ];
    if let Some(secret) = info.get("secret").and_then(Value::as_str) {
        out.push(format!("Or type this secret into the app: {secret}"));
    }
    out.push(format!("otpauth link: {url}"));
    Ok(out)
}

/// How an enrollment reaches the approver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollBy {
    /// In this terminal (a QR code and a first code for TOTP).
    Terminal,
    /// From a script: no questions, so TOTP is refused.
    Script,
    /// A one-time link to open on the phone or browser that will approve.
    Link,
}

/// Enroll `kind` for `approver`, or make a one-time link (always for a passkey). `preset`
/// carries an answer gathered earlier (the setup wizard's password or SSH key). Returns the
/// link when one was made.
pub fn enroll(
    ui: &mut dyn Ui,
    cfg: &Config,
    approver: &str,
    kind: MethodKind,
    label: &str,
    preset: Option<&str>,
    by: EnrollBy,
) -> Result<Option<String>> {
    if kind == MethodKind::Click {
        // Nothing to enroll: every approver can click. The approver still has to exist, or
        // the approval page offers nobody to approve with.
        match wire::approvers_add(cfg, approver) {
            Ok(()) => {
                after_store_write(cfg)?;
                audit(
                    cfg,
                    "enroll",
                    json!({"approver": approver, "method": kind.name()}),
                );
            }
            Err(Error::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
        return Ok(None);
    }
    if kind == MethodKind::Passkey || by == EnrollBy::Link {
        let link = wire::enroll_link(cfg, approver, kind)?;
        // The link's approver identity may be new in the store.
        after_store_write(cfg)?;
        audit(
            cfg,
            "enroll",
            json!({"approver": approver, "method": kind.name(), "link": true}),
        );
        return Ok(Some(link));
    }
    let method = wire::method(cfg, kind)?;
    let (info, state) = method.enroll_begin(approver, label)?;
    let answer: Zeroizing<String> = match kind {
        MethodKind::Password => match preset {
            Some(p) => Zeroizing::new(p.to_string()),
            None => ui.new_secret(
                &format!("Password for {approver} (at least 12 characters, hidden)"),
                12,
            )?,
        },
        MethodKind::SshSign => match preset {
            Some(k) => Zeroizing::new(k.to_string()),
            None => Zeroizing::new(crate::setup::collect::ssh_key(ui)?),
        },
        MethodKind::Totp => {
            if by != EnrollBy::Terminal {
                return Err(Error::Refused(
                    "TOTP is confirmed with a first code; run this in a terminal or use --link"
                        .into(),
                ));
            }
            for line in totp_enroll_text(&info)? {
                ui.say(&line);
            }
            loop {
                let code = ui.ask("The 6-digit code the app shows now", "")?;
                if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
                    break Zeroizing::new(code);
                }
                ui.say("Enter the 6 digits.");
            }
        }
        MethodKind::Passkey | MethodKind::Click => {
            return Err(Error::Invalid("this method enrolls by link".into()));
        }
    };
    // Installed under the approver store's lock, where a first-approver link from the setup page
    // also installs: whichever commits second sees the other's credential.
    method.enroll_finish(
        approver,
        label,
        &state,
        &enroll_answer(kind, &answer),
        Admit::Anyone,
    )?;
    after_store_write(cfg)?;
    audit(
        cfg,
        "enroll",
        json!({"approver": approver, "method": kind.name(), "label": label}),
    );
    Ok(None)
}

/// Setup's last step for the first approver.
pub fn add_approver_with(
    ui: &mut dyn Ui,
    cfg: &Config,
    ap: &ApproverChoice,
    interactive: bool,
) -> Result<Option<String>> {
    wire::approvers_add(cfg, &ap.name)?;
    after_store_write(cfg)?;
    let preset = ap
        .password
        .as_ref()
        .map(|p| p.as_str())
        .or(ap.ssh_key.as_deref());
    let by = if interactive {
        EnrollBy::Terminal
    } else {
        EnrollBy::Script
    };
    enroll(ui, cfg, &ap.name, ap.method, "first", preset, by)
}

/// The label `auth add` enrolls with: the one given, else "default", except that an SSH key
/// left unlabelled is labelled by its comment (the method falls back to "default").
pub fn default_label(kind: MethodKind, given: Option<&str>) -> &str {
    match (given, kind) {
        (Some(l), _) => l,
        (None, MethodKind::SshSign) => "",
        (None, _) => "default",
    }
}

pub fn auth_add(
    ui: &mut dyn Ui,
    cfg: &Config,
    method: &str,
    approver: &str,
    label: Option<&str>,
    by: EnrollBy,
) -> Result<()> {
    let kind = MethodKind::parse(method)?;
    check_name(approver)?;
    match enroll(
        ui,
        cfg,
        approver,
        kind,
        default_label(kind, label),
        None,
        by,
    )? {
        Some(link) => println!(
            "Open this link once, on the device that will approve ({}):\n  {link}",
            kind.name()
        ),
        None => println!("Enrolled {} for {approver}.", kind.name()),
    }
    Ok(())
}

pub fn auth_list(cfg: &Config, approver: Option<&str>) -> Result<()> {
    for a in wire::approvers_list(cfg)? {
        if approver.is_some_and(|n| n != a.name) {
            continue;
        }
        for c in &a.credentials {
            println!(
                "{:<20} {:<9} {:<16} enrolled {}{}",
                a.name,
                c.method.name(),
                c.label,
                c.created,
                c.last_used
                    .map(|t| format!(", last used {t}"))
                    .unwrap_or_default()
            );
        }
    }
    Ok(())
}

pub fn auth_remove(cfg: &Config, method: &str, approver: &str, label: Option<&str>) -> Result<()> {
    let kind = MethodKind::parse(method)?;
    let n = wire::method(cfg, kind)?.revoke(approver, label)?;
    after_store_write(cfg)?;
    audit(
        cfg,
        "revoke",
        json!({"approver": approver, "method": kind.name(), "label": label}),
    );
    println!("Removed {n} {} credential(s) from {approver}.", kind.name());
    Ok(())
}

// ---- clients ------------------------------------------------------------------------------

/// What `clients add` was asked for.
#[derive(Debug, Clone, Copy)]
pub struct NewClient<'a> {
    pub name: &'a str,
    pub tier: &'a str,
    pub transport: &'a str,
    pub ssh_key: Option<&'a Path>,
    pub days: u32,
    pub out_dir: Option<&'a Path>,
}

/// `clients add`. Everything the client needs is made before the client is registered, so a
/// failure leaves no registration behind: an SSH client's forced command (this binary and
/// `config_path`, the instance's configuration file), a certificate client's bundle. A
/// certificate client is registered and its bundle published as one transaction (see
/// [`add_certificate_client`]).
pub fn clients_add(cfg: &Config, config_path: &Path, new: NewClient<'_>) -> Result<()> {
    let NewClient {
        name,
        tier,
        transport,
        ssh_key,
        days,
        out_dir,
    } = new;
    check_name(name)?;
    check_name(tier)?;
    let issued = match transport {
        "token" => wire::clients_add(cfg, name, tier, wire::Transport::Token)?,
        "ssh" => {
            let p = ssh_key.ok_or_else(|| {
                Error::Invalid("--transport ssh needs --ssh-key <file.pub>".into())
            })?;
            let key = std::fs::read_to_string(p).map_err(|e| Error::io(p.display(), e))?;
            let t = wire::Transport::Ssh {
                public_key: key.trim().to_string(),
                forced: forced_command(config_path)?,
            };
            wire::clients_add(cfg, name, tier, t)?
        }
        "mtls" => {
            let dir = out_dir.ok_or_else(|| {
                Error::Invalid(
                    "--transport mtls needs --out <directory> for the certificate bundle".into(),
                )
            })?;
            let fingerprint = add_certificate_client(cfg, name, tier, days, dir)?;
            println!(
                "Client {name} (tier {tier}). Certificate {name}.crt (SHA-256 {fingerprint}), key and CA written to {}.",
                dir.display()
            );
            wire::Issued::Nothing
        }
        other => {
            return Err(Error::Invalid(format!(
                "--transport is token, ssh or mtls, not {other:?}"
            )));
        }
    };
    sys::fix_store_owner(&cfg.paths.clients(), false)?;
    audit(
        cfg,
        "client-add",
        json!({"client": name, "tier": tier, "transport": transport}),
    );
    match issued {
        wire::Issued::Token(tok) => {
            println!(
                "Client {name} (tier {tier}). Its token, shown once ({} characters):",
                tok.len()
            );
            println!("  {tok}");
            println!(
                "Give it to the client as VAULT_GATE_TOKEN or as token in ~/.config/vault-gate/client.toml."
            );
        }
        wire::Issued::AuthorizedKeys(line) => {
            println!(
                "Client {name} (tier {tier}). Add this line to the vault-gate account's authorized_keys:"
            );
            println!("  {line}");
        }
        wire::Issued::Nothing if !cfg.clients.mtls => println!(
            "Client certificates are off, so the server will not accept this one yet: sudo vault-gate tighten client-auth turns them on once a client can use them."
        ),
        wire::Issued::Nothing => println!(
            "Restart vault-gate if this is the first client certificate, so the server trusts the new client CA: sudo systemctl restart vault-gate"
        ),
    }
    Ok(())
}

/// The CA certificate's file name in a certificate client's bundle directory; every client
/// whose bundle goes to that directory shares it.
const CLIENT_CA_FILE: &str = "vault-gate-client-ca.crt";

/// Register a certificate client and publish its bundle (`<name>.crt`, `<name>.key` and the
/// client CA) to `dir` as one transaction; returns the certificate's fingerprint. The bundle is
/// written to a private directory inside `dir` first; under the registry's lock, once the name
/// is known to be free, each file is linked into place under a name that must not exist yet, so
/// no file already there is replaced (a CA file with the same content is left as it is), and
/// then the registration is written. A failure takes back only the files this attempt linked.
fn add_certificate_client(
    cfg: &Config,
    name: &str,
    tier: &str,
    days: u32,
    dir: &Path,
) -> Result<String> {
    // The certificate is issued first so the registration can hold its fingerprint: only this
    // certificate authenticates the client, not any with its name.
    let bundle = wire::issue_client_cert(cfg, name, days)?;
    let cert_sha256 = wire::cert_sha256(&bundle.cert_pem)?;
    let staged = Staged::write(
        dir,
        name,
        &[
            (format!("{name}.crt"), bundle.cert_pem.as_bytes(), 0o644),
            (format!("{name}.key"), bundle.key_pem.as_bytes(), 0o600),
            (CLIENT_CA_FILE.into(), bundle.ca_pem.as_bytes(), 0o644),
        ],
    )?;
    gate_server::clients::Registry::open(&cfg.paths.clients())?.add_with(
        name,
        tier,
        gate_server::clients::Transport::Mtls { cert_sha256 },
        || staged.publish(),
    )?;
    Ok(bundle.fingerprint)
}

/// Files written to a private directory inside their destination, to be linked into place;
/// the private directory goes when this does.
struct Staged {
    dir: std::path::PathBuf,
    stage: std::path::PathBuf,
    files: Vec<String>,
}

impl Staged {
    fn write(dir: &Path, name: &str, files: &[(String, &[u8], u32)]) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        gate_core::fsio::ensure_dir(dir, 0o700)?;
        let stage = dir.join(format!(".{name}.{}.staged", gate_core::ids::random_hex(6)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&stage)
            .map_err(|e| Error::io(stage.display(), e))?;
        let staged = Self {
            dir: dir.to_path_buf(),
            stage,
            files: files.iter().map(|(f, _, _)| f.clone()).collect(),
        };
        for (file, bytes, mode) in files {
            gate_core::fsio::write_atomic(&staged.stage.join(file), bytes, *mode)?;
        }
        Ok(staged)
    }

    /// Link each file into the destination under a name that does not exist yet. A file that
    /// exists stops the publication, except a CA file with the same content. On a failure the
    /// files this call linked are removed; on success it returns what removes them.
    fn publish(&self) -> Result<gate_server::clients::Unpublish> {
        let mut linked: Vec<std::path::PathBuf> = Vec::new();
        let undo = |linked: &[std::path::PathBuf]| {
            for p in linked {
                let _ = std::fs::remove_file(p);
            }
        };
        for file in &self.files {
            let (from, to) = (self.stage.join(file), self.dir.join(file));
            match std::fs::hard_link(&from, &to) {
                Ok(()) => linked.push(to),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let same = file == CLIENT_CA_FILE
                        && std::fs::read(&from).ok().is_some_and(|ours| {
                            std::fs::read(&to).is_ok_and(|theirs| theirs == ours)
                        });
                    if !same {
                        undo(&linked);
                        return Err(Error::Conflict(format!(
                            "{} exists; a client's bundle never replaces a file, so move it away or choose another --out",
                            to.display()
                        )));
                    }
                }
                Err(e) => {
                    undo(&linked);
                    return Err(Error::io(to.display(), e));
                }
            }
        }
        if let Err(e) = std::fs::File::open(&self.dir).and_then(|d| d.sync_all()) {
            undo(&linked);
            return Err(Error::io(self.dir.display(), e));
        }
        Ok(Box::new(move || undo(&linked)))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = std::fs::remove_file(self.stage.join(file));
        }
        let _ = std::fs::remove_dir(&self.stage);
    }
}

/// The forced command for this binary and the instance whose configuration is `config_path`
/// (made absolute: sshd starts the command in the account's home directory).
pub(crate) fn forced_command(config_path: &Path) -> Result<gate_server::clients::ForcedCommand> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::Io(format!("cannot find this program's path: {e}")))?;
    let config =
        std::path::absolute(config_path).map_err(|e| Error::io(config_path.display(), e))?;
    gate_server::clients::ForcedCommand::new(&exe, &config)
}

pub fn clients_list(cfg: &Config) -> Result<()> {
    for c in wire::clients_list(cfg)? {
        println!("{:<20} {:<8} {}", c.name, c.tier, c.transport);
    }
    if cfg.clients.localhost_open {
        println!("{:<20} {:<8} localhost without a token", "local", "agent");
    }
    Ok(())
}

pub fn clients_remove(cfg: &Config, name: &str) -> Result<()> {
    wire::clients_remove(cfg, name)?;
    audit(cfg, "client-remove", json!({"client": name}));
    println!(
        "Removed client {name}. Its token, key line and certificate no longer work, also for a client added again under this name. For an SSH client, also remove its line from authorized_keys."
    );
    Ok(())
}

// ---- policies -----------------------------------------------------------------------------

/// What `policy set` asks for; unset fields stay as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyEdit {
    pub methods: Option<Vec<MethodKind>>,
    pub approvals: Option<u32>,
    pub ttl: Option<String>,
    pub reuse: Option<String>,
    pub auto: Option<bool>,
}

pub fn edited(old: &Policy, e: &PolicyEdit) -> Result<Policy> {
    let mut p = old.clone();
    if let Some(m) = &e.methods {
        p.methods = m.clone();
    }
    if let Some(n) = e.approvals {
        p.approvals = n;
    }
    if let Some(t) = &e.ttl {
        p.ttl = t.clone();
    }
    if let Some(r) = &e.reuse {
        p.reuse = r.clone();
    }
    if let Some(a) = e.auto {
        p.auto = a;
    }
    p.validate()?;
    Ok(p)
}

/// Every way `new` is weaker than `old`.
pub fn loosening(old: &Policy, new: &Policy) -> Vec<String> {
    let mut why = Vec::new();
    if new.auto && !old.auto {
        why.push("approves with no person (auto)".into());
    }
    if new.level() < old.level() {
        why.push(format!(
            "level drops from {} to {}",
            old.level(),
            new.level()
        ));
    }
    if new.approvals < old.approvals {
        why.push(format!(
            "needs {} approver(s) instead of {}",
            new.approvals, old.approvals
        ));
    }
    if new.ttl_secs() > old.ttl_secs() {
        why.push(format!("requests wait {} instead of {}", new.ttl, old.ttl));
    }
    if new.reuse_secs().unwrap_or(0) > old.reuse_secs().unwrap_or(0) {
        why.push(format!(
            "an approval is reused for {} instead of {}",
            new.reuse, old.reuse
        ));
    }
    why
}

/// Change one policy in the catalogue. Loosening it needs `force` and is audited.
pub fn policy_set(
    cat: &Catalogue,
    name: &str,
    e: &PolicyEdit,
    force: bool,
) -> Result<(Catalogue, Vec<String>)> {
    let old = cat.policy.get(name).cloned().ok_or_else(|| {
        Error::NotFound(format!(
            "no policy {name:?}; vault-gate policy list shows them"
        ))
    })?;
    let new = edited(&old, e)?;
    let why = loosening(&old, &new);
    if !why.is_empty() && !force {
        return Err(Error::Refused(format!(
            "this loosens policy {name}: {}. Add --force to do it anyway; it is written to the audit log.",
            why.join("; ")
        )));
    }
    let mut out = cat.clone();
    out.policy.insert(name.to_string(), new);
    out.validate()?;
    Ok((out, why))
}

pub fn policy_list(cat: &Catalogue) {
    println!(
        "{:<12} {:<22} {:<9} {:<6} {:<6} {:<5} USED BY",
        "POLICY", "METHODS", "APPROVALS", "TTL", "REUSE", "AUTO"
    );
    for (name, p) in &cat.policy {
        let used: Vec<&str> = cat
            .operations
            .iter()
            .filter(|o| o.policy == *name)
            .map(|o| o.name.as_str())
            .collect();
        println!(
            "{:<12} {:<22} {:<9} {:<6} {:<6} {:<5} {}",
            name,
            p.methods
                .iter()
                .map(|m| m.name())
                .collect::<Vec<_>>()
                .join(","),
            p.approvals,
            p.ttl,
            p.reuse,
            p.auto,
            used.join(", ")
        );
    }
}

/// Write a changed catalogue, show its diff, audit it, and restart the service.
pub fn write_catalogue(
    cfg: &Config,
    old: &Catalogue,
    new: &Catalogue,
    detail: Value,
) -> Result<()> {
    let before = catalogue_text(old)?;
    let after = catalogue_text(new)?;
    let d = diff::unified(&before, &after, "catalogue.toml");
    if d.is_empty() {
        println!("Nothing to change.");
        return Ok(());
    }
    print!("{d}");
    let p = cfg.paths.catalogue();
    gate_core::fsio::write_atomic(&p, after.as_bytes(), 0o640)?;
    sys::fix_store_owner(&p, true)?;
    audit(cfg, "config", detail);
    crate::tighten::restart(&mut sys::Real);
    Ok(())
}

// ---- operations ---------------------------------------------------------------------------

pub fn ops_list(cat: &Catalogue) {
    println!(
        "{:<16} {:<12} {:<8} {:<10} {:<16} DESCRIPTION",
        "OPERATION", "KIND", "ENABLED", "POLICY", "TIERS"
    );
    for o in &cat.operations {
        println!(
            "{:<16} {:<12} {:<8} {:<10} {:<16} {}",
            o.name,
            o.kind.name(),
            o.enabled,
            o.policy,
            o.tiers.join(","),
            o.description
        );
    }
}

pub fn ops_toggle(cfg: &Config, cat: &Catalogue, name: &str, enable: bool) -> Result<Catalogue> {
    let mut out = cat.clone();
    let op = out
        .operations
        .iter_mut()
        .find(|o| o.name == name)
        .ok_or_else(|| {
            Error::NotFound(format!(
                "no operation {name:?}; vault-gate ops list shows them"
            ))
        })?;
    if enable && op.kind == gate_core::catalogue::Kind::RootRun && !cfg.root_runs.enabled {
        return Err(Error::Refused(
            "root runs are off; turn them on with sudo vault-gate setup --piece root-runs".into(),
        ));
    }
    op.enabled = enable;
    out.validate()?;
    Ok(out)
}

// ---- notifications and audit ----------------------------------------------------------------

pub fn notify_test(cfg: &Config) -> Result<bool> {
    if cfg.notify.is_empty() {
        println!(
            "No notification channel is set. Add one with sudo vault-gate tighten notifications."
        );
        return Ok(true);
    }
    let mut ok = true;
    for (kind, r) in wire::notify_test(cfg)? {
        match r {
            Ok(()) => println!("{kind}: sent"),
            Err(e) => {
                ok = false;
                println!("{kind}: failed: {e}");
            }
        }
    }
    Ok(ok)
}

/// Verify every chain of record: the main log, and the root helper's while root runs are on.
pub fn audit_verify(cfg: &Config) -> Result<()> {
    for log in gate_core::audit::chains(cfg) {
        let n = Audit::new(&log)
            .verify()
            .map_err(|e| Error::Invalid(format!("{}: {e}", log.display())))?;
        println!("{}: {n} records, the chain is intact.", log.display());
    }
    Ok(())
}

pub fn audit_tail(cfg: &Config, n: usize, json_out: bool) -> Result<()> {
    for r in Audit::new(cfg.audit_path()).tail(n)? {
        if json_out {
            println!(
                "{}",
                serde_json::to_string(&r).map_err(|e| Error::Invalid(e.to_string()))?
            );
        } else {
            println!(
                "{} {:<14} {:<12} {} {}",
                r.at,
                r.event,
                r.actor,
                r.request.as_deref().unwrap_or("-"),
                r.detail
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(methods: &[MethodKind], approvals: u32) -> Policy {
        Policy {
            methods: methods.to_vec(),
            approvals,
            ..Policy::default()
        }
    }

    #[test]
    fn tightening_needs_no_force_and_loosening_does() {
        let mut cat = Catalogue::default_catalogue();
        cat.policy
            .insert("root".into(), p(&[MethodKind::Passkey], 2));
        let tighter = PolicyEdit {
            methods: Some(vec![MethodKind::Passkey, MethodKind::SshSign]),
            approvals: Some(2),
            ..Default::default()
        };
        // Adding ssh-sign beside a passkey keeps the policy strict: no force needed.
        let (out, why) = policy_set(&cat, "root", &tighter, false).unwrap();
        assert!(why.is_empty());
        assert_eq!(out.policy["root"].methods.len(), 2);
        let weaker = PolicyEdit {
            methods: Some(vec![MethodKind::Passkey, MethodKind::Totp]),
            ..Default::default()
        };
        let e = policy_set(&cat, "root", &weaker, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("level drops from strict to basic"), "{e}");
        let fewer = PolicyEdit {
            approvals: Some(1),
            ..Default::default()
        };
        let e = policy_set(&cat, "root", &fewer, false)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("needs 1 approver(s) instead of 2") && e.contains("--force"),
            "{e}"
        );
        let (out, why) = policy_set(&cat, "root", &fewer, true).unwrap();
        assert_eq!(out.policy["root"].approvals, 1);
        assert_eq!(why.len(), 1);

        let stricter = PolicyEdit {
            methods: Some(vec![MethodKind::Passkey]),
            approvals: Some(1),
            ttl: Some("1h".into()),
            ..Default::default()
        };
        let (out, why) = policy_set(&cat, "default", &stricter, false).unwrap();
        assert!(why.is_empty(), "{why:?}");
        assert_eq!(out.policy["default"].methods, [MethodKind::Passkey]);

        for e in [
            PolicyEdit {
                auto: Some(true),
                ..Default::default()
            },
            PolicyEdit {
                ttl: Some("48h".into()),
                ..Default::default()
            },
            PolicyEdit {
                reuse: Some("15m".into()),
                ..Default::default()
            },
        ] {
            assert!(policy_set(&cat, "default", &e, false).is_err(), "{e:?}");
        }
        assert!(policy_set(&cat, "missing", &PolicyEdit::default(), false).is_err());
        let bad = PolicyEdit {
            ttl: Some("soon".into()),
            ..Default::default()
        };
        assert!(policy_set(&cat, "default", &bad, true).is_err());
    }

    #[test]
    fn operations_toggle() {
        let cat = Catalogue::default_catalogue();
        let mut cfg = Config::default();
        assert!(ops_toggle(&cfg, &cat, "root.run", true).is_err());
        cfg.root_runs.enabled = true;
        assert!(
            ops_toggle(&cfg, &cat, "root.run", true)
                .unwrap()
                .operation("root.run")
                .unwrap()
                .enabled
        );
        let off = ops_toggle(&cfg, &cat, "secret.get", false).unwrap();
        assert!(!off.operation("secret.get").unwrap().enabled);
        assert!(ops_toggle(&cfg, &cat, "nope", true).is_err());
    }

    #[test]
    fn an_ssh_key_is_labelled_by_its_comment_unless_a_label_is_given() {
        assert_eq!(default_label(MethodKind::SshSign, None), "");
        assert_eq!(
            default_label(MethodKind::SshSign, Some("yubikey")),
            "yubikey"
        );
        assert_eq!(default_label(MethodKind::Totp, None), "default");
        assert_eq!(default_label(MethodKind::Password, Some("p")), "p");
    }

    #[test]
    fn enrollment_helpers() {
        let v = json!({"secret": "JBSWY3DPEHPK3PXP", "url": "otpauth://totp/vault-gate:alice?secret=JBSWY3DPEHPK3PXP&issuer=vault-gate"});
        assert!(otpauth_url(&v).unwrap().starts_with("otpauth://totp/"));
        assert!(otpauth_url(&json!({"x": 1})).is_none());
        let text = totp_enroll_text(&v).unwrap();
        assert!(
            text.iter().any(|l| l.ends_with("JBSWY3DPEHPK3PXP")),
            "{text:?}"
        );
        assert!(
            text.iter()
                .any(|l| l.contains("otpauth://totp/vault-gate:alice"))
        );
        assert!(text.iter().any(|l| l.lines().count() > 10), "the QR code");
        assert!(totp_enroll_text(&json!({"secret": "X"})).is_err());
        let qr = qr_text("otpauth://totp/vault-gate:alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert!(qr.lines().count() > 10);
        assert_eq!(
            enroll_answer(MethodKind::Password, "pw"),
            json!({"password": "pw"})
        );
    }

    #[test]
    fn auth_add_click_creates_the_approver_once() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().to_path_buf();
        cfg.audit.path = d.path().join("audit.log");
        let mut ui = crate::ui::Scripted::new(&[]);
        auth_add(&mut ui, &cfg, "click", "alice", None, EnrollBy::Script).unwrap();
        assert!(
            wire::approvers_list(&cfg)
                .unwrap()
                .iter()
                .any(|a| a.name == "alice")
        );
        // A second click enrollment, or one for an approver who exists, is not an error.
        auth_add(&mut ui, &cfg, "click", "alice", None, EnrollBy::Script).unwrap();
        assert_eq!(wire::approvers_list(&cfg).unwrap().len(), 1);
    }

    #[test]
    fn audit_verify_and_tail_on_a_temp_log() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.audit.path = d.path().join("audit.log");
        audit(&cfg, "config", json!({"policy": "default"}));
        audit(&cfg, "config", json!({"policy": "root"}));
        audit_verify(&cfg).unwrap();
        audit_tail(&cfg, 1, true).unwrap();
        assert_eq!(Audit::new(&cfg.audit.path).tail(5).unwrap().len(), 2);
    }

    fn temp_cfg(d: &Path) -> Config {
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.join("state");
        cfg.paths.config_dir = d.join("etc");
        cfg.audit.path = d.join("audit.log");
        std::fs::create_dir_all(&cfg.paths.state_dir).unwrap();
        cfg
    }

    fn mtls<'a>(name: &'a str, out: &'a Path) -> NewClient<'a> {
        NewClient {
            name,
            tier: "agent",
            transport: "mtls",
            ssh_key: None,
            days: 30,
            out_dir: Some(out),
        }
    }

    #[test]
    fn a_certificate_client_is_registered_only_with_its_bundle_written() {
        let d = tempfile::tempdir().unwrap();
        let cfg = temp_cfg(d.path());
        let config = d.path().join("etc/config.toml");
        // The bundle cannot be written: --out names a file.
        let blocked = d.path().join("not-a-dir");
        std::fs::write(&blocked, "x").unwrap();
        assert!(clients_add(&cfg, &config, mtls("laptop", &blocked)).is_err());
        assert!(
            wire::clients_list(&cfg).unwrap().is_empty(),
            "a client whose key was never written was registered"
        );
        let out = d.path().join("bundle");
        clients_add(&cfg, &config, mtls("laptop", &out)).unwrap();
        assert!(out.join("laptop.key").is_file());
        assert_eq!(wire::clients_list(&cfg).unwrap().len(), 1);
        // A registration that fails (the name is taken) leaves no second bundle behind.
        let again = d.path().join("again");
        assert!(clients_add(&cfg, &config, mtls("laptop", &again)).is_err());
        assert!(!again.join("laptop.key").exists());
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    fn registered_cert(cfg: &Config, name: &str) -> Option<String> {
        gate_server::clients::Registry::open(&cfg.paths.clients())
            .unwrap()
            .get(name)
            .unwrap()
            .and_then(|c| c.cert_sha256)
    }

    /// `clients add` repeated for a certificate client with the same output directory is
    /// refused and leaves the first registration and its bundle as they were; another client
    /// shares the directory and its CA file.
    #[test]
    fn adding_a_certificate_client_again_keeps_its_bundle() {
        let d = tempfile::tempdir().unwrap();
        let cfg = temp_cfg(d.path());
        let config = d.path().join("etc/config.toml");
        let out = d.path().join("bundle");
        clients_add(&cfg, &config, mtls("laptop", &out)).unwrap();
        let files = ["laptop.crt", "laptop.key", CLIENT_CA_FILE];
        let read = || files.map(|f| std::fs::read(out.join(f)).unwrap());
        let before = read();
        let e = clients_add(&cfg, &config, mtls("laptop", &out)).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert_eq!(read(), before, "the first bundle changed");
        let pem = String::from_utf8(before[0].clone()).unwrap();
        assert_eq!(
            registered_cert(&cfg, "laptop"),
            Some(wire::cert_sha256(&pem).unwrap())
        );
        assert_eq!(entries(&out), files.map(String::from), "left behind");
        clients_add(&cfg, &config, mtls("desk", &out)).unwrap();
        assert_eq!(std::fs::read(out.join(CLIENT_CA_FILE)).unwrap(), before[2]);
        assert_eq!(read(), before);
        assert!(registered_cert(&cfg, "desk").is_some());
    }

    /// A file already at one of a bundle's names is never replaced: the client is not
    /// registered, and only what this attempt linked is taken back.
    #[test]
    fn a_bundle_never_replaces_a_file() {
        let d = tempfile::tempdir().unwrap();
        let cfg = temp_cfg(d.path());
        let config = d.path().join("etc/config.toml");
        let out = d.path().join("bundle");
        clients_add(&cfg, &config, mtls("laptop", &out)).unwrap();
        std::fs::write(out.join("desk.key"), "a key kept from before").unwrap();
        let before = entries(&out);
        let e = clients_add(&cfg, &config, mtls("desk", &out)).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert_eq!(
            std::fs::read_to_string(out.join("desk.key")).unwrap(),
            "a key kept from before"
        );
        assert_eq!(entries(&out), before);
        assert_eq!(registered_cert(&cfg, "desk"), None);
        // A CA file that is not this server's client CA is not replaced either.
        let other = d.path().join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join(CLIENT_CA_FILE), "another CA").unwrap();
        assert!(clients_add(&cfg, &config, mtls("desk", &other)).is_err());
        assert_eq!(entries(&other), [CLIENT_CA_FILE]);
        assert_eq!(registered_cert(&cfg, "desk"), None);
    }

    /// Redeem an enrollment link for a password the way the server does.
    fn redeem_password(cfg: &Config, link: &str) -> Result<gate_server::Grant> {
        let token = link.rsplit('/').next().unwrap();
        let pw = wire::method(cfg, MethodKind::Password)?;
        gate_server::EnrollHooks::redeem(
            &gate_server::Links::open(&gate_server::enroll_path(cfg)),
            token,
            &mut |g| {
                pw.enroll_finish(
                    &g.approver,
                    "phone",
                    &Value::Null,
                    &json!({"password": "a long passphrase"}),
                    Admit::Link {
                        approver_id: g.approver_id.clone(),
                        first_only: g.bootstrap,
                    },
                )
            },
        )
    }

    fn has_password(cfg: &Config, name: &str) -> bool {
        wire::approvers_list(cfg).unwrap().iter().any(|a| {
            a.name == name
                && a.credentials
                    .iter()
                    .any(|c| c.method == MethodKind::Password)
        })
    }

    /// A link from `auth add --link` is the approver's it was made for: removing the approver
    /// ends it, also once the name is added again; a link made before the approver exists is
    /// theirs once they do.
    #[test]
    fn an_enrollment_link_ends_with_its_approver() {
        let d = tempfile::tempdir().unwrap();
        let cfg = temp_cfg(d.path());
        let mut ui = crate::ui::Scripted::new(&[]);
        let mut link = |who: &str| {
            enroll(
                &mut ui,
                &cfg,
                who,
                MethodKind::Password,
                "phone",
                None,
                EnrollBy::Link,
            )
            .unwrap()
            .unwrap()
        };
        wire::approvers_add(&cfg, "bob").unwrap();
        let removed = link("bob");
        wire::approvers_remove(&cfg, "bob").unwrap();
        assert!(redeem_password(&cfg, &removed).is_err());
        assert!(wire::approvers_list(&cfg).unwrap().is_empty());
        let again = link("bob");
        wire::approvers_add(&cfg, "bob").unwrap();
        assert!(redeem_password(&cfg, &removed).is_err());
        assert!(!has_password(&cfg, "bob"));
        // A name links were made for, removed before anyone was added under it.
        let dropped = link("carol");
        wire::approvers_remove(&cfg, "carol").unwrap();
        assert!(redeem_password(&cfg, &dropped).is_err());
        assert!(!has_password(&cfg, "carol"));
        // The link made for the name before bob was added again is the new bob's.
        redeem_password(&cfg, &again).unwrap();
        assert!(has_password(&cfg, "bob"));
    }

    #[test]
    fn an_ssh_client_line_names_this_instances_config() {
        let exe = std::env::current_exe().unwrap();
        let cwd = std::env::current_dir().unwrap();
        let line = forced_command(Path::new("my etc/config.toml"))
            .unwrap()
            .line("ci", "0123", "ssh-ed25519 AAAA");
        let expect =
            gate_server::clients::ForcedCommand::new(&exe, &cwd.join("my etc/config.toml"))
                .unwrap()
                .line("ci", "0123", "ssh-ed25519 AAAA");
        assert_eq!(line, expect);
        assert!(line.contains(&format!("--config '{}/my etc/config.toml'", cwd.display())));
    }

    /// With root runs on, `audit verify` checks the root helper's chain as well.
    #[test]
    fn audit_verify_checks_the_root_helpers_chain() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.audit.path = d.path().join("audit.log");
        cfg.root_runs.enabled = true;
        cfg.root_runs.state_dir = d.path().join("root");
        std::fs::create_dir(&cfg.root_runs.state_dir).unwrap();
        audit(&cfg, "config", json!({}));
        let helper = Audit::new(cfg.root_runs.state_dir.join(gate_core::audit::HELPER_LOG));
        helper.log("file", "service", None, json!({})).unwrap();
        helper.log("approve", "alice", None, json!({})).unwrap();
        audit_verify(&cfg).unwrap();
        let text = std::fs::read_to_string(helper.path()).unwrap();
        std::fs::write(
            helper.path(),
            text.lines().next().unwrap().to_string() + "\n",
        )
        .unwrap();
        assert!(audit_verify(&cfg).is_err());
    }
}
