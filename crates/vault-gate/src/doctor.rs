//! `vault-gate doctor`: gate_core's posture report plus what only the host can show: file
//! modes and owners, append-only audit, the service account and its sandbox, and the checks
//! the other crates provide (certificate expiry, the vault login, DNS pins).

use std::fmt::Write as _;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use gate_core::catalogue::Catalogue;
use gate_core::config::{Config, SecretBackendKind};
use gate_core::posture::{self, Level, Piece, Report, Severity};
use gate_core::{Error, Result};
use serde::Serialize;

use crate::setup::answers::{UNLOCK_CRED, UNLOCK_FILE, UNLOCK_RUNTIME};
use crate::setup::plan::{DROPIN_DIR, UNIT_PATH, under};
use crate::{sys, templates, wire};

/// Who should own what, on this host or in a test tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expect {
    pub root_uid: u32,
    /// The service account's (uid, gid), when it exists.
    pub service: Option<(u32, u32)>,
}

#[derive(Debug, Serialize)]
pub struct Doctor {
    #[serde(flatten)]
    pub report: Report,
    /// Checks this build could not make.
    pub not_checked: Vec<String>,
}

/// Everything doctor reports for `cfg` on the host under `root`.
pub fn examine(cfg: &Config, root: &Path, expect: Expect) -> Result<Doctor> {
    let cat = Catalogue::load(&under(root, &cfg.paths.catalogue()))?;
    let mut not_checked = Vec::new();
    let (facts, known) = match wire::facts(cfg) {
        Ok(f) => (f, true),
        Err(e) => {
            not_checked.push(format!("enrolled methods and clients ({e})"));
            (posture::Facts::default(), false)
        }
    };
    let mut report = posture::evaluate(cfg, &cat, &facts);
    if !known {
        // Without the stores, "nobody has enrolled" findings are unknown, not errors.
        report
            .findings
            .retain(|f| !(f.piece == Piece::ApproverAuth && f.severity == Severity::Error));
    }
    system_checks(cfg, root, expect, &mut sys::Real, &mut report);
    wire_checks(cfg, &mut report);
    Ok(Doctor {
        report,
        not_checked,
    })
}

fn mode_of(p: &Path) -> Option<(u32, u32, u32)> {
    std::fs::metadata(p)
        .ok()
        .map(|m| (m.mode() & 0o7777, m.uid(), m.gid()))
}

/// The checks that look at the host's files and units.
pub fn system_checks(
    cfg: &Config,
    root: &Path,
    expect: Expect,
    sys: &mut dyn sys::System,
    r: &mut Report,
) {
    let p = &cfg.paths;
    let svc_gid = expect.service.map(|s| s.1);

    // A setup or tighten that stopped part way leaves its change in force but not kept, until
    // the next run finishes or undoes it.
    if crate::setup::apply::pending(root, &p.config_dir) {
        r.add(
            Piece::Service,
            Severity::Error,
            "an earlier setup or tighten stopped before it finished; what runs now is neither the earlier configuration nor a kept change",
            "sudo vault-gate setup",
        );
    }

    // config.toml and catalogue.toml: root-owned, group-readable by the service, no others.
    for (file, label) in [
        (p.config_dir.join("config.toml"), "config.toml"),
        (p.catalogue(), "catalogue.toml"),
    ] {
        let Some((mode, uid, gid)) = mode_of(&under(root, &file)) else {
            if label == "config.toml" {
                r.add(
                    Piece::Service,
                    Severity::Info,
                    format!("{} does not exist; the defaults are in use", file.display()),
                    "sudo vault-gate setup",
                );
            }
            continue;
        };
        let fix = format!(
            "sudo chown root:{} {f} && sudo chmod 640 {f}",
            templates::SERVICE_USER,
            f = file.display()
        );
        if uid != expect.root_uid || mode & 0o022 != 0 {
            r.add(
                Piece::Service,
                Severity::Error,
                format!("{label} can be changed by an account other than root ({mode:04o})"),
                fix,
            );
        } else if mode & 0o004 != 0 {
            r.add(
                Piece::Service,
                Severity::Warn,
                format!("{label} is readable by every account ({mode:04o})"),
                fix,
            );
        } else if svc_gid.is_some_and(|g| g != gid) && mode & 0o040 != 0 {
            r.add(
                Piece::Service,
                Severity::Warn,
                format!("{label}'s group is not {}", templates::SERVICE_USER),
                fix,
            );
        }
    }

    // The unlock secret.
    let unlock = cfg.secrets.unlock.as_str();
    if cfg.secrets.backend != SecretBackendKind::File {
        if let Some(path) = unlock.strip_prefix("file:") {
            let source = if path == UNLOCK_RUNTIME {
                PathBuf::from(UNLOCK_FILE)
            } else {
                PathBuf::from(path)
            };
            match mode_of(&under(root, &source)) {
                // One the service opens itself is among the service's files below.
                None if Path::new(path).starts_with("/run/credentials") => r.add(
                    Piece::Secrets,
                    Severity::Error,
                    format!("the unlock file {} does not exist", source.display()),
                    "sudo vault-gate setup --piece vault",
                ),
                None => {}
                Some((mode, uid, _)) if mode & 0o077 != 0 => r.add(
                    Piece::Secrets,
                    Severity::Error,
                    format!(
                        "the unlock file {} is open to group or others ({mode:04o}){}",
                        source.display(),
                        if uid != expect.root_uid {
                            " and not owned by root"
                        } else {
                            ""
                        }
                    ),
                    format!("sudo chmod 600 {}", source.display()),
                ),
                Some((_, uid, _)) if uid != expect.root_uid && source == Path::new(UNLOCK_FILE) => {
                    r.add(
                        Piece::Secrets,
                        Severity::Error,
                        format!("the unlock file {} is not owned by root", source.display()),
                        format!("sudo chown root:root {}", source.display()),
                    );
                }
                Some(_) => {}
            }
        } else if unlock.starts_with("systemd-creds:")
            && !under(root, Path::new(UNLOCK_CRED)).is_file()
        {
            r.add(
                Piece::Secrets,
                Severity::Error,
                format!("the encrypted credential {UNLOCK_CRED} does not exist"),
                "sudo vault-gate setup --piece vault",
            );
        }
    } else {
        match mode_of(&under(root, &cfg.secrets.file)) {
            None => r.add(
                Piece::Secrets,
                Severity::Error,
                format!(
                    "the secrets file {} does not exist",
                    cfg.secrets.file.display()
                ),
                "sudo vault-gate setup --piece vault",
            ),
            Some((mode, _, _)) if mode & 0o077 != 0 => r.add(
                Piece::Secrets,
                Severity::Error,
                format!(
                    "the secrets file {} is open to group or others ({mode:04o})",
                    cfg.secrets.file.display()
                ),
                format!("sudo chmod 600 {}", cfg.secrets.file.display()),
            ),
            Some(_) => {}
        }
    }

    // The files the service opens itself, each asked of the service's account in its sandbox.
    let unit = sys::service_unit(root);
    for f in sys::service_files(cfg) {
        let here = std::fs::symlink_metadata(under(root, &f.path)).is_ok();
        let missing = |r: &mut Report| {
            r.add(
                f.piece,
                Severity::Error,
                format!("{} {} does not exist", f.what, f.path.display()),
                if f.piece == Piece::Tls {
                    "sudo vault-gate setup --piece certificate"
                } else {
                    "sudo vault-gate setup --piece vault"
                },
            );
        };
        match sys::service_reach(sys, root, &unit, expect.service.is_some(), &f.path) {
            sys::Reach::Opens => {}
            // The secrets file's own check above says it is missing.
            sys::Reach::Missing if f.setup_writes => {}
            sys::Reach::Missing => missing(r),
            sys::Reach::Unknown(_) if !here && !f.setup_writes => missing(r),
            sys::Reach::Unknown(why) => r.add(
                f.piece,
                Severity::Info,
                format!(
                    "whether the service can open {} {} was not checked: {why}",
                    f.what,
                    f.path.display()
                ),
                "sudo vault-gate doctor",
            ),
            sys::Reach::Refused(why) => r.add(
                f.piece,
                Severity::Error,
                format!(
                    "the service account {} cannot open {} {}: {why}",
                    templates::SERVICE_USER,
                    f.what,
                    f.path.display()
                ),
                sys::reach_advice(&f, cfg, expect.service.is_some()),
            ),
        }
    }

    // The state directory.
    match mode_of(&under(root, &p.state_dir)) {
        None => r.add(
            Piece::Service,
            Severity::Error,
            format!(
                "the state directory {} does not exist",
                p.state_dir.display()
            ),
            "sudo vault-gate setup",
        ),
        Some((mode, uid, _)) => {
            if mode & 0o007 != 0 || mode & 0o020 != 0 {
                r.add(
                    Piece::Service,
                    Severity::Error,
                    format!(
                        "the state directory {} is open to other accounts ({mode:04o})",
                        p.state_dir.display()
                    ),
                    format!("sudo chmod 750 {}", p.state_dir.display()),
                );
            }
            if let Some((svc_uid, _)) = expect.service
                && uid != svc_uid
            {
                r.add(
                    Piece::Service,
                    Severity::Warn,
                    format!(
                        "the state directory {} is not owned by {}",
                        p.state_dir.display(),
                        templates::SERVICE_USER
                    ),
                    format!(
                        "sudo chown {u}:{u} {}",
                        p.state_dir.display(),
                        u = templates::SERVICE_USER
                    ),
                );
            }
        }
    }

    // The approver store.
    if let Some((mode, uid, _)) = mode_of(&under(root, &p.approvers())) {
        let f = p.approvers();
        if mode & 0o002 != 0 {
            r.add(
                Piece::ApproverAuth,
                Severity::Error,
                format!(
                    "{} can be changed by every account ({mode:04o})",
                    f.display()
                ),
                format!("sudo chmod 640 {}", f.display()),
            );
        } else if mode & 0o004 != 0 {
            r.add(
                Piece::ApproverAuth,
                Severity::Warn,
                format!("{} is readable by every account ({mode:04o})", f.display()),
                format!("sudo chmod 640 {}", f.display()),
            );
        }
        let _ = uid;
    }
    // Root's copy of the approvers, the only one the root helper trusts.
    if cfg.root_runs.enabled {
        let copy = wire::root_approvers_path(cfg);
        match mode_of(&under(root, &copy)) {
            None => r.add(
                Piece::RootRuns,
                Severity::Warn,
                format!(
                    "root runs are on but {} does not exist, so no approval can start one",
                    copy.display()
                ),
                "sudo vault-gate approvers trust",
            ),
            // Group read by root's own group reaches nobody else.
            Some((mode, uid, gid))
                if uid != expect.root_uid
                    || mode & 0o022 != 0
                    || mode & 0o004 != 0
                    || (mode & 0o040 != 0 && gid != expect.root_uid) =>
            {
                r.add(
                Piece::RootRuns,
                Severity::Error,
                format!(
                    "{} is the approver copy the root helper trusts, but it is not root's alone ({mode:04o})",
                    copy.display()
                ),
                    format!("sudo chown root:root {c} && sudo chmod 600 {c}", c = copy.display()),
                )
            }
            Some(_) => {}
        }
    }

    // Every audit chain of record (the main log, and the root helper's while root runs are
    // on): its chain and its ends against its head file. The main log's files are append-only.
    for log in gate_core::audit::chains(cfg) {
        let at = under(root, &log);
        if let Err(e) = std::fs::File::open(&at)
            && e.kind() == std::io::ErrorKind::PermissionDenied
        {
            r.add(
                Piece::Audit,
                Severity::Warn,
                format!("cannot read {} to check its chain", log.display()),
                "sudo vault-gate doctor",
            );
            continue;
        }
        if let Err(e) = gate_core::audit::Audit::new(at).verify() {
            r.add(
                Piece::Audit,
                Severity::Error,
                format!("the audit log {} does not verify: {e}", log.display()),
                "sudo vault-gate audit verify",
            );
        }
    }
    let log = cfg.audit_path();
    if cfg.audit.append_only {
        for file in [log.clone(), gate_core::audit::head_path(&log)] {
            match lsattr(&under(root, &file)) {
                Some(true) => {}
                Some(false) => r.add(
                    Piece::Audit,
                    Severity::Error,
                    format!("{} should be append-only but is not", file.display()),
                    format!("sudo chattr +a {}", file.display()),
                ),
                None => r.add(
                    Piece::Audit,
                    Severity::Warn,
                    format!("cannot read the attributes of {}", file.display()),
                    format!("sudo lsattr {}", file.display()),
                ),
            }
        }
    }

    // The service account and the unit's sandbox.
    if !cfg.service.user.is_empty()
        && cfg.service.user != "root"
        && sys::account(root, &cfg.service.user).is_none()
    {
        r.add(
            Piece::Service,
            Severity::Error,
            format!("the service account {} does not exist", cfg.service.user),
            "sudo vault-gate setup",
        );
    }
    // An SSH client runs its forced command through the account's login shell.
    if cfg.clients.ssh
        && let Some(shell) = sys::account_shell(root, templates::SERVICE_USER)
        && sys::shell_refuses_commands(&shell)
    {
        r.add(
            Piece::ClientAuth,
            Severity::Error,
            format!(
                "SSH clients are on but the {} account's shell is {shell}, which refuses the forced command",
                templates::SERVICE_USER
            ),
            format!("sudo usermod --shell /bin/sh {}", templates::SERVICE_USER),
        );
    }
    let unit = unit_text(root);
    match unit {
        None => r.add(
            Piece::Service,
            Severity::Info,
            "no vault-gate systemd unit is installed",
            "sudo vault-gate setup",
        ),
        Some(text) => {
            let missing: Vec<&str> = templates::SANDBOX
                .iter()
                .copied()
                .filter(|l| !text.lines().any(|t| t.trim() == *l))
                .collect();
            let user_line = text
                .lines()
                .rev()
                .find_map(|l| l.trim().strip_prefix("User="))
                .unwrap_or("")
                .to_string();
            for l in &missing {
                r.add(
                    Piece::Service,
                    Severity::Warn,
                    format!("the unit lacks the sandbox line {l}"),
                    "sudo vault-gate tighten service",
                );
            }
            let nnp_off = text.lines().any(|l| l.trim() == "NoNewPrivileges=no");
            // Root runs off: setup keeps the drop-in and the sudo rule while the root helper still
            // holds something to settle (the same answer its root-runs step uses), and removes
            // them once it holds nothing.
            if nnp_off && !cfg.root_runs.enabled {
                let setup = "sudo vault-gate setup --piece root-runs";
                if gate_vault::root::holds_unsettled(&under(root, &cfg.root_runs.state_dir)) {
                    r.add(
                        Piece::Service,
                        Severity::Info,
                        "root runs are off and the root helper still holds runs or outputs to settle: its sudo rule and the drop-in that turns NoNewPrivileges off stay until they are settled",
                        format!(
                            "once the last output was collected or its hour has passed: {setup}"
                        ),
                    );
                } else {
                    r.add(
                        Piece::Service,
                        Severity::Warn,
                        "NoNewPrivileges is off but root runs are off and the root helper holds nothing to settle",
                        setup,
                    );
                }
            }
            if user_line.is_empty() || user_line == "root" {
                set_level(
                    r,
                    Piece::Service,
                    Level::Open,
                    "the unit runs as root".into(),
                );
            } else if missing.is_empty() {
                set_level(
                    r,
                    Piece::Service,
                    Level::Strict,
                    format!("runs as {user_line} in the systemd sandbox"),
                );
            }
        }
    }
}

fn set_level(r: &mut Report, piece: Piece, level: Level, summary: String) {
    if let Some(p) = r.pieces.iter_mut().find(|p| p.piece == piece) {
        p.level = level;
        p.summary = summary;
    }
}

/// The unit file and its drop-ins, concatenated.
fn unit_text(root: &Path) -> Option<String> {
    let mut text = [
        UNIT_PATH,
        "/usr/lib/systemd/system/vault-gate.service",
        "/lib/systemd/system/vault-gate.service",
    ]
    .iter()
    .find_map(|p| std::fs::read_to_string(under(root, Path::new(p))).ok())?;
    if let Ok(dir) = std::fs::read_dir(under(root, Path::new(DROPIN_DIR))) {
        let mut files: Vec<_> = dir
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect();
        files.sort();
        for f in files {
            if let Ok(t) = std::fs::read_to_string(f) {
                text.push('\n');
                text.push_str(&t);
            }
        }
    }
    Some(text)
}

/// Whether `path` carries the append-only attribute; `None` when lsattr cannot tell.
fn lsattr(path: &Path) -> Option<bool> {
    let out = std::process::Command::new("lsattr")
        .arg("-d")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_lsattr(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_lsattr(out: &str) -> Option<bool> {
    let flags = out.split_whitespace().next()?;
    Some(flags.contains('a'))
}

fn wire_checks(cfg: &Config, r: &mut Report) {
    if cfg.tls.source != gate_core::config::TlsSource::Proxy {
        match wire::tls_status(cfg) {
            Ok(s) => {
                let now = gate_core::now();
                if s.placeholder {
                    r.add(
                        Piece::Tls,
                        Severity::Warn,
                        format!(
                            "no certificate from the ACME CA yet for {}; a placeholder is served until it arrives",
                            s.names.join(", ")
                        ),
                        "journalctl -u vault-gate",
                    );
                } else if s.not_after <= now {
                    r.add(
                        Piece::Tls,
                        Severity::Error,
                        format!("the certificate for {} has expired", s.names.join(", ")),
                        "sudo systemctl restart vault-gate",
                    );
                } else if expires_soon(s.not_before, s.not_after, now) {
                    r.add(
                        Piece::Tls,
                        Severity::Warn,
                        format!(
                            "the certificate expires in {} days",
                            (s.not_after - now) / 86_400
                        ),
                        "journalctl -u vault-gate",
                    );
                }
            }
            Err(e) => {
                r.add(
                    Piece::Tls,
                    Severity::Warn,
                    format!("cannot read the certificate: {e}"),
                    "journalctl -u vault-gate",
                );
            }
        }
    }
    if cfg.secrets.backend == SecretBackendKind::Bw {
        let cli = if cfg.secrets.cli.is_empty() {
            "bw"
        } else {
            cfg.secrets.cli.as_str()
        };
        if wire::which(cli).is_none() {
            r.add(
                Piece::Secrets,
                Severity::Error,
                format!("the Bitwarden CLI ({cli}) is not installed"),
                "sudo npm install -g @bitwarden/cli",
            );
        }
    }
    let checks = wire::doctor_vault_checks(cfg);
    if let Err(e) = checks.backend {
        r.add(
            Piece::Secrets,
            Severity::Error,
            format!("the secret store does not answer: {e}"),
            "sudo vault-gate setup --piece vault",
        );
    }
    if let Some(Err(e)) = checks.provider {
        r.add(
            Piece::Dns,
            Severity::Error,
            format!(
                "the DNS provider {} refuses its credential or zone: {e}",
                cfg.dns.provider
            ),
            "sudo vault-gate setup --piece certificate",
        );
    }
    match checks.pins {
        Some(Ok(changed)) => {
            for c in changed {
                r.add(
                    Piece::Dns,
                    Severity::Error,
                    format!("a pinned DNS record changed: {c}"),
                    "check the zone, then sudo vault-gate tighten dns to pin again",
                );
            }
        }
        Some(Err(e)) => {
            r.add(
                Piece::Dns,
                Severity::Warn,
                format!("cannot check the DNS pins: {e}"),
                "vault-gate doctor",
            );
        }
        None => {}
    }
}

/// The table: each piece's level and summary, then the findings with their fixes.
pub fn render(d: &Doctor) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{:<14} {:<7} NOW", "PIECE", "LEVEL");
    for p in &d.report.pieces {
        let _ = writeln!(
            s,
            "{:<14} {:<7} {}",
            p.piece.name(),
            p.level.to_string(),
            p.summary
        );
    }
    let mut findings = d.report.findings.clone();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.piece.cmp(&b.piece)));
    if !findings.is_empty() {
        let _ = writeln!(s);
    }
    for f in &findings {
        let sev = match f.severity {
            Severity::Error => "error",
            Severity::Warn => "warn",
            Severity::Info => "next",
        };
        let _ = writeln!(s, "{sev:<5} {}: {}", f.piece.name(), f.what);
        let _ = writeln!(s, "      {}", f.fix);
    }
    if !d.not_checked.is_empty() {
        let _ = writeln!(s, "\nNot checked:");
        for n in &d.not_checked {
            let _ = writeln!(s, "  {n}");
        }
    }
    s
}

pub fn expect_here() -> Expect {
    Expect {
        root_uid: 0,
        service: sys::account(Path::new("/"), templates::SERVICE_USER)
            .map(|(u, _)| u)
            .and_then(|u| sys::group(Path::new("/"), templates::SERVICE_USER).map(|g| (u, g))),
    }
}

/// Print the table for setup's closing message.
pub fn print_report(cfg: &Config) -> Result<()> {
    let d = examine(cfg, Path::new("/"), expect_here())?;
    print!("{}", render(&d));
    Ok(())
}

/// `vault-gate doctor`: exits 1 when any finding is an error.
pub fn run(cfg: &Config, json: bool) -> Result<bool> {
    let d = examine(cfg, Path::new("/"), expect_here())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&d).map_err(|e| Error::Invalid(e.to_string()))?
        );
    } else {
        print!("{}", render(&d));
    }
    Ok(!d.report.has_errors())
}

/// Whether a certificate that still holds is close enough to its end to warn about: inside the
/// last 14 days, or the last third of its life when that is shorter (a CA that issues one-day
/// certificates renews them every day, and a one-day certificate is always inside 14 days).
fn expires_soon(not_before: u64, not_after: u64, now: u64) -> bool {
    not_after.saturating_sub(now) < gate_net::tls::due_window_secs(not_before, not_after, 14)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::answers::{Answers, Unlock, VaultChoice};
    use crate::setup::plan::{Host, Plan};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> (u32, u32) {
        let d = tempfile::tempdir().unwrap();
        let m = fs::metadata(d.path()).unwrap();
        (m.uid(), m.gid())
    }

    /// A tree written by the installer, with the test user standing in for root.
    fn tree(root_runs: bool) -> (tempfile::TempDir, Config) {
        let d = tempfile::tempdir().unwrap();
        let mut a = Answers::starter("gate.example.com");
        a.vault = VaultChoice::Bw {
            server_url: "https://vault.example.com".into(),
            account: "gate@example.com".into(),
            ca_file: std::path::PathBuf::new(),
            unlock: Unlock::RootFile,
            password: Some(zeroize::Zeroizing::new("a long master password".into())),
        };
        a.root.enabled = root_runs;
        let plan = Plan::build(
            &a,
            &Config::default(),
            &Catalogue::default_catalogue(),
            &Host {
                binary: "/usr/bin/vault-gate".into(),
                packaged_unit: false,
                user_exists: true,
                running: false,
                unlock_file: false,
                unlock_cred: false,
            },
        )
        .unwrap();
        plan.write_files(d.path(), None).unwrap();
        let mut cfg = plan.config.clone();
        cfg.service.user = "vault-gate".into();
        fs::create_dir_all(d.path().join("etc")).unwrap();
        fs::write(
            d.path().join("etc/passwd"),
            format!(
                "vault-gate:x:{}:{}::/var/lib/vault-gate:/usr/sbin/nologin\n",
                me().0,
                me().1
            ),
        )
        .unwrap();
        (d, cfg)
    }

    fn expect() -> Expect {
        Expect {
            root_uid: me().0,
            service: Some(me()),
        }
    }

    fn errors(r: &Report) -> Vec<String> {
        r.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .map(|f| f.what.clone())
            .collect()
    }

    #[test]
    fn a_fresh_install_passes_the_system_checks() {
        let (d, cfg) = tree(false);
        let mut r = Report {
            pieces: posture::evaluate(&cfg, &Catalogue::default_catalogue(), &Default::default())
                .pieces,
            ..Report::default()
        };
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut sys::Recorder::default(),
            &mut r,
        );
        assert!(errors(&r).is_empty(), "{:?}", r.findings);
        assert!(
            !r.findings.iter().any(|f| f.severity == Severity::Warn),
            "{:?}",
            r.findings
        );
        assert_eq!(r.level(Piece::Service), Some(Level::Strict));
    }

    /// A run killed part way leaves its pending mark; until setup finishes or undoes it, the
    /// host runs a change nobody kept, and doctor says so.
    #[test]
    fn an_interrupted_setup_is_an_error() {
        let (d, cfg) = tree(false);
        let mark = under(d.path(), &cfg.paths.config_dir).join(".setup-pending");
        std::fs::write(&mark, "before-setup-000000000000").unwrap();
        let mut r = Report::default();
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut sys::Recorder::default(),
            &mut r,
        );
        assert!(
            errors(&r)
                .iter()
                .any(|e| e.contains("stopped before it finished")),
            "{:?}",
            r.findings
        );
    }

    /// doctor asks the service's account, through the same probe setup uses, about every file
    /// the service opens itself, and reports each one it cannot open. The answers are the
    /// probe's, so no file mode has to stop the account running the test.
    #[test]
    fn a_file_the_service_cannot_open_is_an_error() {
        let (d, mut cfg) = tree(false);
        cfg.tls.source = gate_core::config::TlsSource::Files;
        cfg.tls.cert_file = "/etc/ssl/gate/fullchain.pem".into();
        cfg.tls.key_file = "/etc/ssl/gate/privkey.pem".into();
        cfg.secrets.ca_file = "/etc/ssl/vault-ca.pem".into();
        let probe = |answer: &str| sys::Recorder {
            answers: vec![("systemd-run".into(), format!("{answer}\n"))],
            ..sys::Recorder::default()
        };
        let mut r = Report::default();
        let mut opens = probe("opens");
        system_checks(&cfg, d.path(), expect(), &mut opens, &mut r);
        assert!(errors(&r).is_empty(), "{:?}", r.findings);
        let asked: Vec<&str> = opens
            .ran
            .iter()
            .map(|(l, _)| l.rsplit(' ').next().unwrap())
            .collect();
        assert_eq!(
            asked,
            [
                "/etc/ssl/gate/fullchain.pem",
                "/etc/ssl/gate/privkey.pem",
                "/etc/ssl/vault-ca.pem"
            ]
        );
        let mut r = Report::default();
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut probe("refused: head: Permission denied"),
            &mut r,
        );
        let found = errors(&r);
        for (what, path) in [
            ("the certificate file", "/etc/ssl/gate/fullchain.pem"),
            ("the certificate's key file", "/etc/ssl/gate/privkey.pem"),
            ("the vault's CA file", "/etc/ssl/vault-ca.pem"),
        ] {
            let line = format!("cannot open {what} {path}: head: Permission denied");
            assert_eq!(
                found.iter().filter(|e| e.contains(&line)).count(),
                1,
                "{line} in {found:?}"
            );
        }
        // Missing, and not one setup writes: an error too.
        let mut r = Report::default();
        system_checks(&cfg, d.path(), expect(), &mut probe("missing"), &mut r);
        assert!(
            errors(&r)
                .iter()
                .any(|e| e == "the certificate file /etc/ssl/gate/fullchain.pem does not exist"),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn a_short_certificate_is_not_reported_as_expiring_while_it_is_fresh() {
        let day = 86_400;
        // 90 days: the warning starts 14 days before the end.
        assert!(!expires_soon(0, 90 * day, 70 * day));
        assert!(expires_soon(0, 90 * day, 77 * day));
        // One day: fresh is fine, the last third is not.
        assert!(!expires_soon(0, day, day / 2));
        assert!(expires_soon(0, day, day * 3 / 4));
    }

    #[test]
    fn an_acme_placeholder_is_reported_as_no_certificate_yet() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().join("state");
        cfg.paths.config_dir = d.path().join("etc");
        cfg.server.public_url = "https://gate.example.com".into();
        cfg.tls.source = gate_core::config::TlsSource::Acme;
        cfg.tls.acme.challenge = gate_core::config::AcmeChallenge::Http01;
        let mut r = Report::default();
        wire_checks(&cfg, &mut r);
        let tls: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.piece == Piece::Tls)
            .collect();
        assert_eq!(tls.len(), 1, "{tls:?}");
        assert!(
            tls[0].what.contains("no certificate from the ACME CA yet"),
            "{tls:?}"
        );
        assert!(!tls[0].what.contains("expires in"), "{tls:?}");
    }

    /// The root helper's chain is a log of record too: a broken one is an error like the main
    /// log's.
    #[test]
    fn the_root_helpers_audit_chain_is_checked() {
        let (d, cfg) = tree(true);
        let helper = gate_core::audit::Audit::new(under(
            d.path(),
            &cfg.root_runs.state_dir.join(gate_core::audit::HELPER_LOG),
        ));
        for event in ["file", "approve", "run"] {
            helper
                .log(
                    event,
                    "system",
                    Some("0123456789abcdef"),
                    serde_json::json!({}),
                )
                .unwrap();
        }
        let check = || {
            let mut r = Report::default();
            system_checks(
                &cfg,
                d.path(),
                expect(),
                &mut sys::Recorder::default(),
                &mut r,
            );
            errors(&r)
        };
        assert!(
            !check().iter().any(|e| e.contains("audit")),
            "{:?}",
            check()
        );
        // Its newest record removed.
        let text = fs::read_to_string(helper.path()).unwrap();
        let kept: String = text.lines().take(2).map(|l| format!("{l}\n")).collect();
        fs::write(helper.path(), kept).unwrap();
        let found = check();
        assert!(
            found
                .iter()
                .any(|e| e.contains(&*cfg.root_runs.state_dir.to_string_lossy())
                    && e.contains("does not verify")),
            "{found:?}"
        );
    }

    #[test]
    fn wrong_modes_are_errors() {
        let (d, cfg) = tree(true);
        let set = |p: &str, mode: u32| {
            fs::set_permissions(
                under(d.path(), Path::new(p)),
                fs::Permissions::from_mode(mode),
            )
            .unwrap()
        };
        set("/etc/vault-gate/config.toml", 0o666);
        set("/etc/vault-gate/unlock", 0o644);
        set("/var/lib/vault-gate", 0o777);
        let approvers = under(d.path(), &cfg.paths.approvers());
        fs::write(&approvers, "{}").unwrap();
        fs::set_permissions(&approvers, fs::Permissions::from_mode(0o662)).unwrap();
        let copy = under(d.path(), &wire::root_approvers_path(&cfg));
        fs::create_dir_all(copy.parent().unwrap()).unwrap();
        fs::write(&copy, "{}").unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o644)).unwrap();
        let mut r = Report::default();
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut sys::Recorder::default(),
            &mut r,
        );
        let e = errors(&r).join("\n");
        assert!(e.contains("config.toml can be changed"), "{e}");
        assert!(
            e.contains("unlock file /etc/vault-gate/unlock is open"),
            "{e}"
        );
        assert!(
            e.contains("state directory /var/lib/vault-gate is open"),
            "{e}"
        );
        assert!(
            e.contains("approvers.json can be changed by every account"),
            "{e}"
        );
        assert!(
            e.contains("the approver copy the root helper trusts, but it is not root's alone"),
            "{e}"
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.fix == "sudo chmod 600 /etc/vault-gate/unlock")
        );
    }

    /// Root runs turned off with the drop-in still in place: while the root helper holds an
    /// output to settle, doctor says the sudo rule and drop-in stay (a note, no removal); once it
    /// holds nothing, it sends the operator to setup's root-runs step, never to rm.
    #[test]
    fn root_runs_off_point_to_setup_only_once_the_helper_has_settled() {
        use gate_core::request::{Delivery, HELD_BY_ROOT_HELPER, Request, State};
        let (d, mut cfg) = tree(true);
        cfg.root_runs.enabled = false;
        let findings = |cfg: &Config| {
            let mut r = Report::default();
            system_checks(
                cfg,
                d.path(),
                expect(),
                &mut sys::Recorder::default(),
                &mut r,
            );
            r.findings
                .into_iter()
                .filter(|f| f.what.contains("NoNewPrivileges"))
                .map(|f| (f.severity, f.fix))
                .collect::<Vec<_>>()
        };
        let setup = "sudo vault-gate setup --piece root-runs";
        assert_eq!(findings(&cfg), vec![(Severity::Warn, setup.to_string())]);
        let state = under(d.path(), &cfg.root_runs.state_dir);
        let dir = gate_vault::RootDir::provision(&state).unwrap();
        let store = gate_core::store::Store::open(dir.path()).unwrap();
        let mut req = Request {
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
            state: State::Done,
            approvals: Vec::new(),
            rejected_by: None,
            outcome: None,
            digest: String::new(),
            delivery: Some(Delivery::Ready {
                until: u64::MAX,
                holder: HELD_BY_ROOT_HELPER.into(),
            }),
            grant: None,
        };
        req.digest = req.compute_digest();
        store.create(req, &[]).unwrap();
        let held = findings(&cfg);
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].0, Severity::Info);
        assert!(
            held[0].1.ends_with(setup) && !held[0].1.contains("rm "),
            "{held:?}"
        );
    }

    #[test]
    fn a_missing_sandbox_line_and_a_missing_account_are_reported() {
        let (d, mut cfg) = tree(false);
        let unit = under(d.path(), Path::new(UNIT_PATH));
        let text = fs::read_to_string(&unit)
            .unwrap()
            .replace("ProtectSystem=strict\n", "");
        fs::write(&unit, text).unwrap();
        cfg.service.user = "someone-else".into();
        let mut r = Report {
            pieces: posture::evaluate(&cfg, &Catalogue::default_catalogue(), &Default::default())
                .pieces,
            ..Report::default()
        };
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut sys::Recorder::default(),
            &mut r,
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.what.contains("ProtectSystem=strict"))
        );
        assert!(
            errors(&r)
                .iter()
                .any(|e| e.contains("someone-else does not exist"))
        );
        assert_ne!(r.level(Piece::Service), Some(Level::Strict));
        // The unlock file missing is an error too.
        fs::remove_file(under(d.path(), Path::new(UNLOCK_FILE))).unwrap();
        let mut r = Report::default();
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut sys::Recorder::default(),
            &mut r,
        );
        assert!(
            errors(&r)
                .iter()
                .any(|e| e.contains("unlock file /etc/vault-gate/unlock does not exist"))
        );
    }

    #[test]
    fn lsattr_output() {
        assert_eq!(
            parse_lsattr("-----a--------e------- /var/lib/vault-gate/audit.log\n"),
            Some(true)
        );
        assert_eq!(
            parse_lsattr("--------------e------- /var/lib/vault-gate/audit.log\n"),
            Some(false)
        );
        assert_eq!(parse_lsattr(""), None);
    }

    #[test]
    fn examine_renders_and_serialises() {
        let (d, cfg) = tree(false);
        let mut e = expect();
        e.service = None;
        let doc = examine(&cfg, d.path(), e).unwrap();
        let text = render(&doc);
        assert!(text.starts_with("PIECE"));
        for p in Piece::ALL {
            assert!(text.contains(p.name()), "{}", p.name());
        }
        let json = serde_json::to_value(&doc).unwrap();
        assert!(json["pieces"].is_array() && json["findings"].is_array());
    }

    #[test]
    fn ssh_clients_with_a_nologin_account_are_reported() {
        let (d, mut cfg) = tree(false);
        cfg.clients.ssh = true;
        let mut r = Report::default();
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut sys::Recorder::default(),
            &mut r,
        );
        assert!(
            errors(&r)
                .iter()
                .any(|e| e.contains("refuses the forced command")),
            "{:?}",
            r.findings
        );
        fs::write(
            d.path().join("etc/passwd"),
            format!(
                "vault-gate:x:{}:{}::/var/lib/vault-gate:/bin/sh\n",
                me().0,
                me().1
            ),
        )
        .unwrap();
        let mut r = Report::default();
        system_checks(
            &cfg,
            d.path(),
            expect(),
            &mut sys::Recorder::default(),
            &mut r,
        );
        assert!(
            !errors(&r).iter().any(|e| e.contains("forced command")),
            "{:?}",
            r.findings
        );
    }
}
