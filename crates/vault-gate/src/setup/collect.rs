//! The wizard's questions, one function per step. Each takes the current answers as defaults
//! and returns that step's answer; nothing here changes the system.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use gate_core::config::{AcmeChallenge, Notify, SecretRef};
use gate_core::policy::MethodKind;
use gate_core::{Error, Result};
use zeroize::Zeroizing;

use super::answers::{
    AcmeChoice, Answers, ApproverChoice, ClientsChoice, DnsAnswer, RootChoice, TlsChoice, Unlock,
    VaultChoice, check_host,
};
use crate::choices;
use crate::ui::Ui;

/// Checks a vault login before going on: `Ok(true)` checked, `Ok(false)` could not check.
/// Checks a bw login: server URL, account, master password and the extra CA file (may be empty).
pub type LoginCheck<'a> = &'a dyn Fn(&str, &str, &str, &Path) -> Result<bool>;

pub fn address(ui: &mut dyn Ui, a: &mut Answers) -> Result<()> {
    ui.say("\n1. Address");
    ui.say("The name or IP address approvers will open on their phone or browser, such as gate.example.com or 192.0.2.10. Use localhost only if every approver uses this machine.");
    loop {
        let host = ui.ask("Name or IP address", &a.host)?;
        match check_host(&host) {
            Ok(()) => {
                a.host = host;
                break;
            }
            Err(e) => ui.say(&e.to_string()),
        }
    }
    loop {
        let port = ui.ask("Port", &a.port.to_string())?;
        match port.parse::<u16>() {
            Ok(p) if p > 0 => {
                a.port = p;
                return Ok(());
            }
            _ => ui.say("Enter a port from 1 to 65535."),
        }
    }
}

pub fn certificate(ui: &mut dyn Ui, a: &mut Answers) -> Result<()> {
    ui.say("\n2. Certificate");
    ui.say(
        "Approvers' browsers check the server's certificate. Passkeys need one the browser trusts.",
    );
    let current = match a.tls {
        TlsChoice::OwnCa => 1,
        TlsChoice::Files { .. } => 2,
        TlsChoice::Acme(_) => 3,
        TlsChoice::Proxy { .. } => 4,
    };
    let n = ui.choose(
        "Certificate",
        &[
            "vault-gate's own CA: works at once; trust its CA on each phone once (start here)",
            "Certificate files you already have",
            "ACME: Let's Encrypt, ZeroSSL, Buypass, Google, or your own ACME server",
            "Behind a reverse proxy you run (Caddy, nginx, Traefik)",
        ],
        current,
    )?;
    a.tls = match n {
        1 => TlsChoice::OwnCa,
        2 => {
            ui.say("Give absolute paths. The certificate file starts with the server certificate, followed by its chain (PEM).");
            let cert = absolute(ui, "Certificate file", "/etc/ssl/vault-gate/fullchain.pem")?;
            let key = absolute(ui, "Private key file", "/etc/ssl/vault-gate/privkey.pem")?;
            TlsChoice::Files { cert, key }
        }
        3 => TlsChoice::Acme(acme(ui, a)?),
        _ => {
            let names: Vec<&str> = choices::PROXIES.iter().map(|p| p.label).collect();
            let p = ui.choose("Reverse proxy", &names, 1)?;
            let proxy = &choices::PROXIES[p - 1];
            ui.say("vault-gate will listen on plain HTTP on 127.0.0.1 only; the proxy holds the certificate.");
            let trusted = loop {
                let t = ui.ask("Address the proxy connects from", "127.0.0.1")?;
                if t.parse::<std::net::IpAddr>().is_ok() {
                    break t;
                }
                ui.say("Enter an IP address.");
            };
            ui.say(&format!(
                "Use this in {} ({}):\n{}",
                proxy.label,
                proxy.example_path,
                choices::proxy_snippet(proxy, &a.host, a.port)
            ));
            TlsChoice::Proxy {
                proxy: proxy.name.into(),
                trusted,
            }
        }
    };
    Ok(())
}

fn acme(ui: &mut dyn Ui, a: &Answers) -> Result<AcmeChoice> {
    let mut labels: Vec<String> = choices::ACME_CAS
        .iter()
        .map(|c| c.label.to_string())
        .collect();
    labels.push("Another ACME directory URL (a private step-ca, a corporate CA)".into());
    let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let n = ui.choose("Certificate authority", &refs, 1)?;
    let directory = if n <= choices::ACME_CAS.len() {
        let ca = &choices::ACME_CAS[n - 1];
        if ui.confirm(
            "Use the CA's staging directory first (test certificates, higher limits)?",
            false,
        )? && gate_core::config::acme_directory_url(&format!("{}-staging", ca.name)).is_some()
        {
            format!("{}-staging", ca.name)
        } else {
            ca.name.to_string()
        }
    } else {
        loop {
            let url = ui.ask(
                "Directory URL",
                "https://ca.example.com/acme/acme/directory",
            )?;
            if url.starts_with("https://") {
                break url;
            }
            ui.say("The directory URL starts with https://.");
        }
    };
    let email = ui.ask_optional("Contact email for the CA (expiry notices)")?;
    let (mut eab_kid, mut eab_hmac) = (String::new(), None);
    if choices::acme_needs_eab(&directory) {
        ui.say("This CA needs external account binding: a key id and an HMAC key from its dashboard. Store the HMAC key in your vault; give its item here.");
        eab_kid = ui.ask("EAB key id", "")?;
        eab_hmac = Some(secret_ref(
            ui,
            "Vault item holding the EAB HMAC key",
            "acme-eab",
        )?);
    }
    let ca_bundle = if n > choices::ACME_CAS.len() {
        let p = ui.ask_optional("PEM file of the private CA's root certificate")?;
        PathBuf::from(p)
    } else {
        PathBuf::new()
    };
    let c = ui.choose(
        "Challenge",
        &[
            "http-01: the CA fetches a file over port 80 (port 80 must reach this host)",
            "tls-alpn-01: the CA connects to port 443 (vault-gate must listen on 443)",
            "dns-01: a TXT record through your DNS provider (works behind firewalls, needed for CAA pinning)",
        ],
        1,
    )?;
    let challenge = [
        AcmeChallenge::Http01,
        AcmeChallenge::TlsAlpn01,
        AcmeChallenge::Dns01,
    ][c - 1];
    let dns = if challenge == AcmeChallenge::Dns01 {
        Some(dns(ui)?)
    } else {
        None
    };
    let _ = a;
    Ok(AcmeChoice {
        directory,
        email,
        challenge,
        eab_kid,
        eab_hmac,
        ca_bundle,
        dns,
    })
}

/// Choose a DNS provider, its credential's vault item and its options.
pub fn dns(ui: &mut dyn Ui) -> Result<DnsAnswer> {
    let labels: Vec<&str> = choices::DNS_PROVIDERS.iter().map(|p| p.label).collect();
    let n = ui.choose("DNS provider", &labels, 1)?;
    let p = &choices::DNS_PROVIDERS[n - 1];
    let credentials = if p.credential.is_empty() {
        None
    } else {
        ui.say(&format!(
            "{} needs {}. Store it in your vault and give the item here; vault-gate reads it through itself.",
            p.label, p.credential
        ));
        Some(secret_ref(ui, "Vault item", &format!("{}-dns", p.name))?)
    };
    let options = options(ui, p.options)?;
    Ok(DnsAnswer {
        provider: p.name.into(),
        credentials,
        options,
    })
}

pub fn vault(ui: &mut dyn Ui, a: &mut Answers, check: LoginCheck<'_>) -> Result<()> {
    ui.say("\n3. Vault");
    let current = match a.vault {
        VaultChoice::Bw { .. } => 1,
        VaultChoice::Bws { .. } => 2,
        VaultChoice::File { .. } => 3,
    };
    let n = ui.choose(
        "Secret store",
        &[
            "Vaultwarden or Bitwarden through the bw CLI, logged in as a dedicated account",
            "Bitwarden Secrets Manager with a machine-account access token",
            "A test file on this host (no vault yet; move later with vault-gate tighten secrets)",
        ],
        current,
    )?;
    a.vault = match n {
        1 => {
            let (url0, acct0) = match &a.vault {
                VaultChoice::Bw {
                    server_url,
                    account,
                    ..
                } => (server_url.clone(), account.clone()),
                _ => ("https://vault.example.com".into(), String::new()),
            };
            let server_url = loop {
                let u = ui.ask("Vault server URL", &url0)?;
                if u.starts_with("https://") || u.starts_with("http://") {
                    break u;
                }
                ui.say("Enter the URL, starting with https://.");
            };
            let ca0 = match &a.vault {
                VaultChoice::Bw { ca_file, .. } => ca_file.display().to_string(),
                _ => String::new(),
            };
            let ca_file = loop {
                let question = if ca0.is_empty() {
                    "CA certificate file (PEM) for the vault server, if a private CA signs it"
                        .to_string()
                } else {
                    format!("CA certificate file for the vault server, now {ca0}; none to clear it")
                };
                let c = ui.ask_optional(&question)?;
                if c.is_empty() {
                    break PathBuf::from(&ca0);
                }
                if c == "none" {
                    break PathBuf::new();
                }
                if Path::new(&c).is_file() {
                    break PathBuf::from(c);
                }
                ui.say("That file does not exist. Enter its full path, or press Enter to skip.");
            };
            ui.say("Use an account made for vault-gate, holding only what clients may ask for.");
            let account = loop {
                let e = ui.ask("The account's email", &acct0)?;
                if e.contains('@') {
                    break e;
                }
                ui.say("Enter an email address.");
            };
            let unlock = unlock(ui)?;
            let password = loop {
                let pw = ui.secret("The account's master password (hidden): ")?;
                if pw.is_empty() {
                    ui.say("Enter the password.");
                    continue;
                }
                match check(&server_url, &account, &pw, &ca_file) {
                    Ok(true) => {
                        ui.say("The login works.");
                        break pw;
                    }
                    Ok(false) => {
                        ui.say("bw is not installed, so the login was not checked. Install the Bitwarden CLI before the first start.");
                        break pw;
                    }
                    Err(e) => {
                        ui.say(&e.to_string());
                        if !ui.confirm("Try again?", true)? {
                            break pw;
                        }
                    }
                }
            };
            VaultChoice::Bw {
                server_url,
                account,
                ca_file,
                unlock,
                password: Some(password),
            }
        }
        2 => {
            let unlock = unlock(ui)?;
            let token = ui.secret("The machine account's access token (hidden): ")?;
            VaultChoice::Bws {
                unlock,
                token: Some(token),
            }
        }
        _ => VaultChoice::File {
            path: "/etc/vault-gate/secrets.toml".into(),
        },
    };
    Ok(())
}

fn unlock(ui: &mut dyn Ui) -> Result<Unlock> {
    ui.say("Where should the unlock secret be kept?");
    let n = ui.choose(
        "Unlock",
        &[
            "A root-only file handed to the service at start",
            "A systemd credential encrypted to this host (systemd-creds encrypt)",
            "Typed at each start, kept only in memory",
        ],
        1,
    )?;
    Ok([Unlock::RootFile, Unlock::SystemdCreds, Unlock::Prompt][n - 1])
}

pub fn approver(ui: &mut dyn Ui, a: &mut Answers) -> Result<()> {
    ui.say("\n4. First approver");
    ui.say("The person who approves requests. You can add methods and people later with vault-gate auth add and vault-gate approvers add.");
    let name = loop {
        let n = ui.ask("Approver name", "alice")?;
        if gate_core::ids::is_name(&n) {
            break n;
        }
        ui.say("Use 1 to 64 letters, digits, . _ -");
    };
    let n = ui.choose(
        "First method",
        &[
            "click: press Approve on the page, no login, from allowed networks (start here; tighten later)",
            "password",
            "TOTP: a 6-digit code from an authenticator app (QR code shown after the service starts)",
            "passkey: phone, security key or password manager (a one-time enrollment link is printed)",
            "SSH key: sign each approval with ssh-keygen from a terminal",
        ],
        1,
    )?;
    let method = [
        MethodKind::Click,
        MethodKind::Password,
        MethodKind::Totp,
        MethodKind::Passkey,
        MethodKind::SshSign,
    ][n - 1];
    let password = if method == MethodKind::Password {
        Some(ui.new_secret(
            "The approver's password (at least 12 characters, hidden)",
            12,
        )?)
    } else {
        None
    };
    let ssh_key = if method == MethodKind::SshSign {
        Some(ssh_key(ui)?)
    } else {
        None
    };
    a.approver = Some(ApproverChoice {
        name,
        method,
        password,
        ssh_key,
    });
    Ok(())
}

/// An OpenSSH public key, typed or read from a .pub file.
pub fn ssh_key(ui: &mut dyn Ui) -> Result<String> {
    loop {
        let k = ui.ask("Public key, or the path of its .pub file", "")?;
        let line = if k.starts_with('/') || k.starts_with('~') {
            match std::fs::read_to_string(&k) {
                Ok(s) => s.trim().to_string(),
                Err(e) => {
                    ui.say(&format!("Cannot read {k}: {e}"));
                    continue;
                }
            }
        } else {
            k
        };
        if looks_like_ssh_key(&line) {
            return Ok(line);
        }
        ui.say("That is not an OpenSSH public key (ssh-ed25519, ecdsa-sha2-nistp256 or sk-ssh-ed25519@openssh.com).");
    }
}

pub fn looks_like_ssh_key(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    matches!(
        parts.next(),
        Some("ssh-ed25519" | "ecdsa-sha2-nistp256" | "sk-ssh-ed25519@openssh.com")
    ) && parts.next().is_some_and(|b| b.len() > 20)
}

pub fn clients(ui: &mut dyn Ui, a: &mut Answers) -> Result<()> {
    ui.say("\n5. Clients");
    ui.say(
        "Programs on this host can file requests without a token at first; others need a token.",
    );
    let localhost_open = ui.confirm(
        "Let programs on this host file requests without a token (recommended to start)?",
        true,
    )?;
    let first = if ui.confirm("Create a first client with a token now?", !localhost_open)? {
        let name = loop {
            let n = ui.ask("Client name", "agent-1")?;
            if gate_core::ids::is_name(&n) {
                break n;
            }
            ui.say("Use 1 to 64 letters, digits, . _ -");
        };
        let t = ui.choose(
            "Tier",
            &[
                "agent: files the usual operations",
                "read: only reads",
                "admin: may also file root runs",
            ],
            1,
        )?;
        Some((name, ["agent", "read", "admin"][t - 1].to_string()))
    } else {
        None
    };
    a.clients = ClientsChoice {
        localhost_open,
        first,
    };
    Ok(())
}

pub fn notify(ui: &mut dyn Ui, a: &mut Answers) -> Result<()> {
    ui.say("\n6. Notifications");
    let mut labels = vec!["None: approvers open the page themselves"];
    labels.extend(choices::NOTIFY_KINDS.iter().map(|n| n.label));
    let n = ui.choose("Tell approvers about new requests", &labels, 1)?;
    a.notify = if n == 1 {
        None
    } else {
        let c = &choices::NOTIFY_KINDS[n - 2];
        let options = options(ui, c.options)?;
        let credentials =
            if c.credential_required || ui.confirm(&format!("Use {}?", c.credential), false)? {
                ui.say(&format!(
                    "Store {} in your vault and give the item here.",
                    c.credential
                ));
                Some(secret_ref(ui, "Vault item", &format!("notify-{}", c.kind))?)
            } else {
                None
            };
        let include_operation = ui.confirm(
            "Include the operation and client names in the message (never arguments or secrets)?",
            true,
        )?;
        Some(Notify {
            kind: c.kind.into(),
            options,
            credentials,
            include_operation,
        })
    };
    Ok(())
}

pub fn root_runs(ui: &mut dyn Ui, a: &mut Answers) -> Result<()> {
    ui.say("\n7. Root runs");
    ui.say("Clients can file a bash script to run as root once approved. Off is safest; turn it on only if you need it.");
    let on = ui.choose(
        "Root runs",
        &[
            "Off (recommended)",
            "On, through the root helper and one sudo rule",
        ],
        if a.root.enabled { 2 } else { 1 },
    )? == 2;
    if !on {
        a.root = RootChoice::default();
        return Ok(());
    }
    let m = ui.choose(
        "Approve root runs with",
        &[
            "passkey or SSH key (recommended)",
            "password or TOTP",
            "click (not recommended for root)",
        ],
        1,
    )?;
    let methods = match m {
        1 => vec![MethodKind::Passkey, MethodKind::SshSign],
        2 => vec![MethodKind::Password, MethodKind::Totp],
        _ => vec![MethodKind::Click],
    };
    let approvals = loop {
        let n = ui.ask("Distinct approvers needed", "1")?;
        match n.parse::<u32>() {
            Ok(n) if (1..=10).contains(&n) => break n,
            _ => ui.say("Enter 1 to 10."),
        }
    };
    a.root = RootChoice {
        enabled: true,
        methods,
        approvals,
    };
    Ok(())
}

fn options(ui: &mut dyn Ui, spec: &[(&str, &str, bool)]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (key, what, required) in spec {
        let v = if *required {
            ui.ask(&format!("{key} ({what})"), "")?
        } else {
            ui.ask_optional(&format!("{key} ({what})"))?
        };
        if !v.is_empty() {
            out.insert(key.to_string(), v);
        }
    }
    Ok(out)
}

fn secret_ref(ui: &mut dyn Ui, question: &str, default_item: &str) -> Result<SecretRef> {
    let item = ui.ask(question, default_item)?;
    let field = ui.ask("Field", "password")?;
    Ok(SecretRef { item, field })
}

fn absolute(ui: &mut dyn Ui, question: &str, example: &str) -> Result<PathBuf> {
    loop {
        let p = ui.ask(&format!("{question} (for example {example})"), "")?;
        if p.starts_with('/') {
            return Ok(p.into());
        }
        ui.say("Give an absolute path.");
    }
}

/// All seven steps in order.
pub fn all(ui: &mut dyn Ui, a: &mut Answers, check: LoginCheck<'_>) -> Result<()> {
    address(ui, a)?;
    certificate(ui, a)?;
    vault(ui, a, check)?;
    approver(ui, a)?;
    clients(ui, a)?;
    notify(ui, a)?;
    root_runs(ui, a)?;
    Ok(())
}

/// The pieces setup can change one at a time on a configured host.
pub const PIECES: &[&str] = &[
    "Address",
    "Certificate",
    "Vault",
    "Add an approver",
    "Clients",
    "Notifications",
    "Root runs",
    "Start over with every step",
];

/// Ask one step by its number in `PIECES`.
pub fn one(ui: &mut dyn Ui, n: usize, a: &mut Answers, check: LoginCheck<'_>) -> Result<()> {
    match n {
        1 => address(ui, a),
        2 => certificate(ui, a),
        3 => vault(ui, a, check),
        4 => approver(ui, a),
        5 => clients(ui, a),
        6 => notify(ui, a),
        7 => root_runs(ui, a),
        8 => all(ui, a, check),
        _ => Err(Error::Invalid(format!("no step {n}"))),
    }
}

/// A secret read from a file named on the command line, for `--non-interactive`.
pub fn secret_file(path: &std::path::Path) -> Result<Zeroizing<String>> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).map_err(|e| Error::io(path.display(), e))?;
    if m.mode() & 0o077 != 0 {
        return Err(Error::Refused(format!(
            "{} is readable by others; chmod 600 it first",
            path.display()
        )));
    }
    let bytes = gate_core::fsio::read_capped(path, 4096)?
        .ok_or_else(|| Error::NotFound(path.display().to_string()))?;
    let s = String::from_utf8(bytes)
        .map_err(|_| Error::Invalid(format!("{} is not text", path.display())))?;
    Ok(Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Scripted;

    fn no_check(_: &str, _: &str, _: &str, _: &Path) -> Result<bool> {
        Ok(false)
    }

    #[test]
    fn the_whole_wizard_from_scripted_answers() {
        let mut ui = Scripted::new(&[
            // 1 address
            "gate.example.com",
            "",
            // 2 certificate: ACME, Let's Encrypt, no staging, email, dns-01, Cloudflare
            "3",
            "1",
            "n",
            "admin@example.com",
            "3",
            "1",
            "cloudflare-dns",
            "",
            // 3 vault: bw, URL, account, systemd-creds, password
            "1",
            "https://vault.example.com",
            "",
            "gate@example.com",
            "2",
            "a long master password",
            // 4 approver alice, TOTP
            "alice",
            "3",
            // 5 clients: keep localhost, create ci-runner agent
            "y",
            "y",
            "ci-runner",
            "1",
            // 6 ntfy
            "2",
            "https://ntfy.example.com",
            "approvals",
            "n",
            "y",
            // 7 root runs on, passkey, 2 approvers
            "2",
            "1",
            "2",
        ]);
        let mut a = Answers::starter("localhost");
        all(&mut ui, &mut a, &no_check).unwrap();
        assert!(ui.answers.is_empty(), "unused answers: {:?}", ui.answers);
        assert_eq!(a.host, "gate.example.com");
        assert_eq!(a.port, 8443);
        let TlsChoice::Acme(acme) = &a.tls else {
            panic!("{:?}", a.tls)
        };
        assert_eq!(acme.directory, "letsencrypt");
        assert_eq!(acme.challenge, AcmeChallenge::Dns01);
        assert_eq!(acme.dns.as_ref().unwrap().provider, "cloudflare");
        assert!(matches!(
            a.vault,
            VaultChoice::Bw {
                unlock: Unlock::SystemdCreds,
                ..
            }
        ));
        assert_eq!(a.approver.as_ref().unwrap().method, MethodKind::Totp);
        assert_eq!(a.clients.first, Some(("ci-runner".into(), "agent".into())));
        assert_eq!(a.notify.as_ref().unwrap().options["topic"], "approvals");
        assert!(a.root.enabled && a.root.approvals == 2);
        a.validate().unwrap();
        assert!(ui.out.contains("bw is not installed"));
        assert!(!ui.out.contains("a long master password"));
    }

    #[test]
    fn a_failed_login_is_offered_again() {
        let check = |_: &str, _: &str, pw: &str, _: &Path| -> Result<bool> {
            if pw == "right one" {
                Ok(true)
            } else {
                Err(Error::Refused("bw could not log in".into()))
            }
        };
        let mut ui = Scripted::new(&[
            "1",
            "https://vault.example.com",
            "",
            "gate@example.com",
            "1",
            "wrong one",
            "y",
            "right one",
        ]);
        let mut a = Answers::starter("gate.example.com");
        vault(&mut ui, &mut a, &check).unwrap();
        assert!(ui.out.contains("bw could not log in"));
        assert!(ui.out.contains("The login works."));
        assert_eq!(a.vault.secret().map(|s| s.as_str()), Some("right one"));
    }

    #[test]
    fn ssh_keys_and_secret_files() {
        assert!(looks_like_ssh_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExample alice@example.com"
        ));
        assert!(!looks_like_ssh_key("ssh-rsa AAAAB3Nza"));
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("pw");
        std::fs::write(&f, "secret value\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(secret_file(&f).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(secret_file(&f).unwrap().as_str(), "secret value");
    }
}
