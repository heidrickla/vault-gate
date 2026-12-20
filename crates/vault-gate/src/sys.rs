//! The host: who we run as, accounts, commands, and the service's state. Commands go through
//! `System` so the installer's sequence can be tested without changing the machine.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use gate_core::{Error, Result};
use zeroize::Zeroizing;

/// Runs host commands and probes the service. The real one does; tests record them.
pub trait System {
    /// Run `argv` with `stdin` (if any) and return its stdout. A nonzero exit is an error that
    /// carries the first line of stderr.
    fn run(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<String>;
    /// Ask the running service something; an error when it does not answer as expected.
    fn probe(&mut self, p: &Probe) -> Result<()>;
    /// Take the DNS pin for `cfg` (its provider, names and state directory); returns how many
    /// names it covers.
    fn dns_pin(&mut self, cfg: &gate_core::config::Config) -> Result<usize>;
}

/// A question to the running service, through the endpoint and transport it names.
#[derive(Clone, PartialEq)]
pub enum Probe {
    /// `/healthz` answers 200 within `timeout` (zero skips the wait).
    Healthy { url: String, timeout: Duration },
    /// The client API answers 200 to this bearer token.
    Token {
        url: String,
        token: Zeroizing<String>,
    },
    /// The client API answers 200 to this client certificate.
    Certificate {
        url: String,
        cert_pem: String,
        key_pem: Zeroizing<String>,
    },
    /// An SSH login as `user` at `host`:`port` with the private key `key`, whose
    /// `authorized_keys` line runs the forced command: it asks for the status of `request`, an
    /// id no request has, and the service's answer that there is no such request comes back
    /// only once sshd, the account's shell, the forced command and the service all let the
    /// client through.
    Ssh {
        user: String,
        host: String,
        port: u16,
        key: PathBuf,
        request: String,
    },
}

impl Probe {
    /// What the probe asks, without its credential.
    pub fn describe(&self) -> String {
        match self {
            Probe::Healthy { url, .. } => format!("probe health {url}"),
            Probe::Token { url, .. } => format!("probe token {url}"),
            Probe::Certificate { url, .. } => format!("probe certificate {url}"),
            Probe::Ssh {
                user, host, port, ..
            } => format!("probe ssh {user}@{host} port {port}"),
        }
    }
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

/// The path the client API's operation list answers on, for a probe at `base` (scheme, host
/// and port).
pub const PROBE_PATH: &str = "/api/v1/operations";

fn agent(cert: Option<ureq::tls::ClientCert>) -> ureq::Agent {
    // Only this host's own address is probed (the one the service binds), and a token or
    // certificate sent here is a throwaway registered for this probe alone, so the server's
    // certificate is not checked: vault-gate's own CA is not in the system store.
    ureq::Agent::config_builder()
        // This host's own listener is always reached directly; left unset, ureq would take a
        // proxy from ALL_PROXY, HTTPS_PROXY or HTTP_PROXY.
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(5)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .client_cert(cert)
                .build(),
        )
        .http_status_as_error(false)
        .build()
        .into()
}

/// The address a probe of `url` (this host's own listener) comes from: a connection to one of
/// this host's addresses comes from that same address. A client probe names it in
/// `X-Forwarded-For`, as a reverse proxy on this host names the client it forwards, so the
/// service reads the same source whether or not this host is its trusted proxy; without a
/// trusted proxy the header is not read.
fn local_source(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?']).next()?;
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    host.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

/// A GET of `url` with the probe's `X-Forwarded-For`.
fn get(a: &ureq::Agent, url: &str) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
    let r = a.get(url);
    match local_source(url) {
        Some(ip) => r.header("X-Forwarded-For", ip),
        None => r,
    }
}

/// The `ssh` command of a [`Probe::Ssh`]: nothing from root's own SSH configuration, agent or
/// known hosts, the key alone, no questions, and a bound on every wait.
fn ssh_argv(user: &str, host: &str, port: u16, key: &Path, request: &str) -> Vec<String> {
    let mut a = argv(&[
        "ssh",
        "-F",
        "/dev/null",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=3",
        "-i",
    ]);
    a.push(key.display().to_string());
    a.push("-p".into());
    a.push(port.to_string());
    a.push(format!("{user}@{host}"));
    a.push("status".into());
    a.push(request.into());
    a
}

/// What an SSH probe's run says: the service answering that `request` does not exist is the
/// one answer that came through every step; anything else is the step that refused, as ssh or
/// the forced command printed it.
fn ssh_answer(stderr: &str, request: &str) -> Result<()> {
    if stderr.contains(&format!("no request {request}")) {
        return Ok(());
    }
    let why = stderr
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("no answer");
    Err(Error::Backend(format!(
        "an SSH login with the client's forced command did not reach the service: {why}"
    )))
}

fn expect_200(what: &str, r: std::result::Result<u16, String>) -> Result<()> {
    match r {
        Ok(200) => Ok(()),
        Ok(s) => Err(Error::Backend(format!("{what} answered status {s}"))),
        Err(e) => Err(Error::Backend(format!("{what}: {e}"))),
    }
}

fn real_probe(p: &Probe) -> Result<()> {
    match p {
        Probe::Healthy { url, timeout } => {
            if timeout.is_zero() {
                return Ok(());
            }
            let a = agent(None);
            let start = Instant::now();
            let mut last = String::new();
            while start.elapsed() < *timeout {
                match a.get(url).call() {
                    Ok(r) if r.status() == 200 => return Ok(()),
                    Ok(r) => last = format!("status {}", r.status()),
                    Err(e) => last = e.to_string(),
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(Error::Backend(format!(
                "the service did not answer {url} within {} seconds ({last}); see journalctl -u vault-gate",
                timeout.as_secs()
            )))
        }
        Probe::Token { url, token } => expect_200(
            &format!("a token client at {url}"),
            get(&agent(None), url)
                .header("Authorization", format!("Bearer {}", token.as_str()))
                .call()
                .map(|r| r.status().as_u16())
                .map_err(|e| e.to_string()),
        ),
        Probe::Certificate {
            url,
            cert_pem,
            key_pem,
        } => {
            use ureq::tls::{Certificate, ClientCert, PemItem, PrivateKey, parse_pem};
            let certs: Vec<Certificate<'static>> = parse_pem(cert_pem.as_bytes())
                .filter_map(|i| match i {
                    Ok(PemItem::Certificate(c)) => Some(c),
                    _ => None,
                })
                .collect();
            let key: PrivateKey<'static> = parse_pem(key_pem.as_bytes())
                .find_map(|i| match i {
                    Ok(PemItem::PrivateKey(k)) => Some(k),
                    _ => None,
                })
                .ok_or_else(|| Error::Invalid("the probe certificate has no key".into()))?;
            expect_200(
                &format!("a certificate client at {url}"),
                get(&agent(Some(ClientCert::new_with_certs(&certs, key))), url)
                    .call()
                    .map(|r| r.status().as_u16())
                    .map_err(|e| e.to_string()),
            )
        }
        Probe::Ssh {
            user,
            host,
            port,
            key,
            request,
        } => {
            let a = ssh_argv(user, host, *port, key, request);
            let out = Command::new(&a[0])
                .args(&a[1..])
                .env("PATH", SAFE_PATH)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| Error::Backend(format!("cannot run ssh: {e}")))?;
            ssh_answer(&String::from_utf8_lossy(&out.stderr), request)
        }
    }
}

/// The PATH host commands run with.
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Where this host's sshd takes logins for `user` from this host: the first address it listens
/// on (loopback for one that listens on every address) and its port, from `sshd -T` with the
/// connection as the probe makes it. No sshd means no SSH client can log in.
pub fn sshd_endpoint(sys: &mut dyn System, user: &str) -> Result<(String, u16)> {
    let spec = format!("user={user},host=localhost,addr=127.0.0.1");
    let out = sys
        .run(&argv(&["sshd", "-T", "-C", &spec]), None)
        .map_err(|e| {
            Error::Refused(format!(
                "this host's SSH server cannot be asked where it listens ({e}); SSH clients log in through sshd, so turning tokens off for them cannot be checked: install and start the OpenSSH server first"
            ))
        })?;
    sys.run(&argv(&["ssh", "-V"]), None).map_err(|e| {
        Error::Refused(format!(
            "the ssh client is not installed ({e}); it makes the login that checks SSH clients get through before tokens go: install the OpenSSH client first"
        ))
    })?;
    Ok(parse_sshd_listen(&out))
}

fn parse_sshd_listen(text: &str) -> (String, u16) {
    let mut port = 22;
    let mut first = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("port"), Some(p)) if first.is_none() => port = p.parse().unwrap_or(port),
            (Some("listenaddress"), Some(a)) if first.is_none() => first = Some(a.to_string()),
            _ => {}
        }
    }
    let Some(addr) = first else {
        return ("127.0.0.1".into(), port);
    };
    let (host, p) = match addr.strip_prefix('[') {
        Some(v6) => v6
            .split_once("]:")
            .map_or((v6.trim_end_matches(']'), None), |(h, p)| (h, Some(p))),
        None => addr
            .rsplit_once(':')
            .map_or((addr.as_str(), None), |(h, p)| (h, Some(p))),
    };
    let port = p.and_then(|p| p.parse().ok()).unwrap_or(port);
    let host = match host.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_unspecified() && ip.is_ipv4() => "127.0.0.1".to_string(),
        Ok(ip) if ip.is_unspecified() => "::1".to_string(),
        _ => host.to_string(),
    };
    (host, port)
}

pub struct Real;

impl System for Real {
    fn run(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<String> {
        let (prog, args) = argv
            .split_first()
            .ok_or_else(|| Error::Invalid("empty command".into()))?;
        let mut cmd = Command::new(prog);
        cmd.args(args)
            .env("PATH", SAFE_PATH)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| Error::Backend(format!("cannot run {prog}: {e}")))?;
        if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(bytes)
                .map_err(|e| Error::Backend(format!("{prog}: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| Error::Backend(format!("{prog}: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(Error::Backend(format!(
                "{} failed ({}): {}",
                argv.join(" "),
                out.status,
                err.lines().next().unwrap_or("").trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn probe(&mut self, p: &Probe) -> Result<()> {
        real_probe(p)
    }

    fn dns_pin(&mut self, cfg: &gate_core::config::Config) -> Result<usize> {
        crate::wire::dns_pin_now(cfg)
    }
}

/// Records every command; answers from a table of prefixes.
#[cfg(test)]
#[derive(Default)]
pub struct Recorder {
    pub ran: Vec<(String, Option<Vec<u8>>)>,
    pub fail_on: Option<String>,
    pub answers: Vec<(String, String)>,
}

#[cfg(test)]
impl System for Recorder {
    fn run(&mut self, argv: &[String], stdin: Option<&[u8]>) -> Result<String> {
        let line = argv.join(" ");
        self.ran.push((line.clone(), stdin.map(<[u8]>::to_vec)));
        if self.fail_on.as_deref().is_some_and(|f| line.starts_with(f)) {
            return Err(Error::Backend(format!("{line} failed")));
        }
        // A key pair, as ssh-keygen writes one: the private key and `<it>.pub`.
        if argv[0] == "ssh-keygen"
            && let Some(f) = argv.iter().position(|a| a == "-f").map(|i| &argv[i + 1])
        {
            std::fs::write(f, "test private key\n").map_err(|e| Error::io(f, e))?;
            std::fs::write(format!("{f}.pub"), format!("{TEST_KEY}\n"))
                .map_err(|e| Error::io(f, e))?;
        }
        Ok(self
            .answers
            .iter()
            .find(|(p, _)| line.starts_with(p.as_str()))
            .map(|(_, a)| a.clone())
            .unwrap_or_default())
    }

    fn probe(&mut self, p: &Probe) -> Result<()> {
        self.run(&[p.describe()], None).map(|_| ())
    }

    fn dns_pin(&mut self, cfg: &gate_core::config::Config) -> Result<usize> {
        let path = crate::wire::dns_pin_path(cfg);
        self.run(&[format!("take dns pin {}", path.display())], None)?;
        std::fs::write(&path, "{}").map_err(|e| Error::io(path.display(), e))?;
        Ok(1)
    }
}

/// The public key the recorder's `ssh-keygen` writes.
#[cfg(test)]
pub const TEST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITQawYjXGpnbZAquc1W0FLMbNSKlavMuNoXGSA1ht6v check";

pub fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// The effective user id, from /proc/self/status (no libc call needed).
pub fn euid() -> Option<u32> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_status_uid(&s)
}

fn parse_status_uid(status: &str) -> Option<u32> {
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

pub fn require_root(what: &str) -> Result<()> {
    if euid() == Some(0) {
        Ok(())
    } else {
        Err(Error::Refused(format!(
            "run it as root: sudo vault-gate {what}"
        )))
    }
}

/// An account from `<root>/etc/passwd`: (uid, gid).
pub fn account(root: &Path, name: &str) -> Option<(u32, u32)> {
    let text = std::fs::read_to_string(root.join("etc/passwd")).ok()?;
    parse_passwd(&text, name)
}

fn parse_passwd(text: &str, name: &str) -> Option<(u32, u32)> {
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 4 && f[0] == name)
            .then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))
            .flatten()
    })
}

/// An account's login shell from `<root>/etc/passwd`; `None` when the account does not exist.
pub fn account_shell(root: &Path, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(root.join("etc/passwd")).ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 7 && f[0] == name).then(|| f[6].to_string())
    })
}

/// An account's `~/.ssh/authorized_keys` (home from `<root>/etc/passwd`), where `vault-gate
/// clients add` tells the operator to put a client's line; `None` without the account.
pub fn authorized_keys_path(root: &Path, name: &str) -> Option<PathBuf> {
    let text = std::fs::read_to_string(root.join("etc/passwd")).ok()?;
    let home = text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 7 && f[0] == name).then(|| f[5].to_string())
    })?;
    Some(Path::new(&home).join(".ssh/authorized_keys"))
}

/// The lines of an account's `authorized_keys` under `root`; none when the account or the file
/// is missing.
pub fn authorized_keys(root: &Path, name: &str) -> Vec<String> {
    let Some(p) = authorized_keys_path(root, name) else {
        return Vec::new();
    };
    std::fs::read_to_string(crate::setup::plan::under(root, &p))
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Whether a login shell cannot run an SSH forced command: none, `nologin` or `false`. An empty
/// field means `/bin/sh`.
pub fn shell_refuses_commands(shell: &str) -> bool {
    let name = shell.rsplit('/').next().unwrap_or(shell);
    matches!(name, "nologin" | "false" | "true")
}

/// Whether the service can open a file it reads, judged from where the service stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// The service's account opens it in the service's own view of the filesystem.
    Opens,
    /// It does not exist on this host yet, and the service could reach the directory it would
    /// be created in (setup's starter file).
    Missing,
    /// The service cannot open it, and why.
    Refused(String),
    /// The probe could not run (no systemd, not root).
    Unknown(String),
}

/// Unit settings that shape what the service sees of the filesystem or who it runs as; the
/// probe runs with the same ones.
const VIEW_SETTINGS: &[&str] = &[
    "User",
    "Group",
    "SupplementaryGroups",
    "DynamicUser",
    "ProtectSystem",
    "ProtectHome",
    "PrivateTmp",
    "PrivateDevices",
    "PrivateUsers",
    "ProtectProc",
    "ProcSubset",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "ExecPaths",
    "NoExecPaths",
    "TemporaryFileSystem",
    "BindPaths",
    "BindReadOnlyPaths",
    "RootDirectory",
    "WorkingDirectory",
    "UMask",
];

/// The service's unit as systemd reads it under `root`: the installed unit (setup's, else the
/// package's) with its drop-ins, or the unit setup installs when there is none yet.
pub fn service_unit(root: &Path) -> String {
    service_unit_planned(root, &[])
}

/// [`service_unit`] as it reads once `planned` is in place: each entry a unit or drop-in path
/// with the text a plan writes there, or `None` for one it removes.
pub fn service_unit_planned(root: &Path, planned: &[(PathBuf, Option<String>)]) -> String {
    use crate::setup::plan::{DROPIN_DIR, UNIT_PATH, under};
    let read = |p: &Path| -> Option<String> {
        match planned.iter().rev().find(|(q, _)| q == p) {
            Some((_, text)) => text.clone(),
            None => std::fs::read_to_string(under(root, p)).ok(),
        }
    };
    let mut text = [
        UNIT_PATH,
        "/usr/lib/systemd/system/vault-gate.service",
        "/lib/systemd/system/vault-gate.service",
    ]
    .iter()
    .find_map(|p| read(Path::new(p)))
    .unwrap_or_else(|| crate::templates::UNIT.to_string());
    let dir = Path::new(DROPIN_DIR);
    let conf = |p: &Path| p.extension().is_some_and(|x| x == "conf");
    let mut files: std::collections::BTreeSet<PathBuf> = std::fs::read_dir(under(root, dir))
        .map(|d| {
            d.filter_map(|e| e.ok().map(|e| dir.join(e.file_name())))
                .filter(|p| conf(p))
                .collect()
        })
        .unwrap_or_default();
    files.extend(
        planned
            .iter()
            .map(|(p, _)| p)
            .filter(|p| p.parent() == Some(dir) && conf(p))
            .cloned(),
    );
    for f in files {
        if let Some(t) = read(&f) {
            text.push('\n');
            text.push_str(&t);
        }
    }
    text
}

/// The script the probe runs as the service: open the file without reading from it; when it is
/// not there, enter the nearest directory above it that is, where setup would create it. It
/// answers on one line, `opens`, `missing` or `refused: <why>`, and exits 0 whenever it ran.
pub const REACH_SCRIPT: &str = r#"p=$1
if [ -e "$p" ] || [ -L "$p" ]; then
  if e=$(head -c 0 -- "$p" 2>&1); then echo opens; else echo "refused: $e"; fi
  exit 0
fi
d=$(dirname -- "$p")
while [ ! -e "$d" ]; do d=$(dirname -- "$d"); done
if e=$(cd -- "$d" 2>&1); then echo missing; else echo "refused: cannot enter $d: $e"; fi"#;

/// The command that runs the probe as the service: a transient unit with the service unit's
/// account and filesystem settings (`unit`). An account that does not exist yet (setup creates
/// it) is stood in for by a dynamic user, which like a new system account owns nothing and is
/// in no other group.
pub fn reach_argv(unit: &str, account_exists: bool, path: &Path) -> Vec<String> {
    let mut argv = argv(&[
        "systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "--no-ask-password",
    ]);
    let mut in_service = false;
    for line in unit.lines().map(str::trim) {
        if line.starts_with('[') {
            in_service = line == "[Service]";
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !in_service || !VIEW_SETTINGS.contains(&key) {
            continue;
        }
        if !account_exists && matches!(key, "User" | "Group" | "SupplementaryGroups") {
            continue;
        }
        let value = if OPTIONAL_PATHS.contains(&key) {
            optional_paths(value.trim())
        } else {
            value.trim().to_string()
        };
        argv.push(format!("--property={key}={value}"));
    }
    if !account_exists {
        argv.push("--property=DynamicUser=yes".into());
    }
    argv.extend(argv_owned([
        "--",
        "/bin/sh",
        "-c",
        REACH_SCRIPT,
        "vault-gate-reach",
    ]));
    argv.push(path.display().to_string());
    argv
}

/// Path-list settings where a path that does not exist yet changes nothing about how the probe
/// sees a file that does: nothing there to make writable, read-only or hidden. systemd refuses
/// to start a unit naming a missing one (226/NAMESPACE) unless it carries `-`, and on a host
/// setup has not prepared, `/var/lib/vault-gate` does not exist yet.
const OPTIONAL_PATHS: &[&str] = &[
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "ExecPaths",
    "NoExecPaths",
];

/// Each entry of a path list (separated by whitespace outside quotes) with systemd's `-`
/// prefix, which lets the probe start when the path is missing.
fn optional_paths(value: &str) -> String {
    let mut entries = Vec::new();
    let mut entry = String::new();
    let mut quote = None;
    for c in value.chars() {
        match quote {
            None if c.is_whitespace() => {
                if !entry.is_empty() {
                    entries.push(std::mem::take(&mut entry));
                }
                continue;
            }
            None if c == '"' || c == '\'' => quote = Some(c),
            Some(q) if c == q => quote = None,
            _ => {}
        }
        entry.push(c);
    }
    if !entry.is_empty() {
        entries.push(entry);
    }
    entries
        .into_iter()
        .map(|e| {
            if e.trim_start_matches(['"', '\'']).starts_with('-') {
                e
            } else {
                format!("-{e}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn argv_owned<const N: usize>(a: [&str; N]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// A file the configuration has the service open itself, as its own account inside its sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFile {
    /// What it is, as a message names it ("the certificate file").
    pub what: &'static str,
    pub path: PathBuf,
    pub piece: gate_core::posture::Piece,
    /// Setup writes it when it is missing (the file backend's starter file); any other must
    /// exist before the service starts.
    pub setup_writes: bool,
}

/// Every file the configuration names that the service opens itself: the certificate and key
/// for certificate files, a private ACME server's CA bundle, the file backend's secrets, the
/// vault's CA file (bw reads it as the service), and an unlock file systemd does not hand over.
/// One probe, [`service_reach`], asks about each. Files setup writes into its own directories
/// with their owners are not here, nor what systemd reads for the service (a credential under
/// `/run/credentials`).
pub fn service_files(cfg: &gate_core::config::Config) -> Vec<ServiceFile> {
    use gate_core::config::{SecretBackendKind, TlsSource};
    use gate_core::posture::Piece;
    let mut out = Vec::new();
    let mut add = |what: &'static str, path: &Path, piece: Piece, setup_writes: bool| {
        if !path.as_os_str().is_empty() {
            out.push(ServiceFile {
                what,
                path: path.to_path_buf(),
                piece,
                setup_writes,
            });
        }
    };
    match cfg.tls.source {
        TlsSource::Files => {
            add(
                "the certificate file",
                &cfg.tls.cert_file,
                Piece::Tls,
                false,
            );
            add(
                "the certificate's key file",
                &cfg.tls.key_file,
                Piece::Tls,
                false,
            );
        }
        TlsSource::Acme => add(
            "the ACME server's CA bundle",
            &cfg.tls.acme.ca_bundle,
            Piece::Tls,
            false,
        ),
        TlsSource::SelfSigned | TlsSource::Proxy => {}
    }
    match cfg.secrets.backend {
        SecretBackendKind::File => add("the secrets file", &cfg.secrets.file, Piece::Secrets, true),
        backend => {
            if backend == SecretBackendKind::Bw {
                add(
                    "the vault's CA file",
                    &cfg.secrets.ca_file,
                    Piece::Secrets,
                    false,
                );
            }
            if let Some(p) = cfg.secrets.unlock.strip_prefix("file:")
                && !Path::new(p).starts_with("/run/credentials")
            {
                add("the unlock file", Path::new(p), Piece::Secrets, false);
            }
        }
    }
    out
}

/// What to do about a file the service cannot open (`account_exists`: the service account is
/// there to be given files).
pub fn reach_advice(
    f: &ServiceFile,
    cfg: &gate_core::config::Config,
    account_exists: bool,
) -> String {
    let u = crate::templates::SERVICE_USER;
    let p = &cfg.paths;
    if f.setup_writes {
        if account_exists && (f.path.starts_with(&p.config_dir) || f.path.starts_with(&p.state_dir))
        {
            // Already where the service can see it: only its owner is wrong.
            return format!(
                "sudo chown {u}:{u} {f} && sudo chmod 600 {f}",
                f = f.path.display()
            );
        }
        return format!(
            "choose a path under {} or {}",
            p.config_dir.display(),
            p.state_dir.display()
        );
    }
    let mut advice = format!(
        "the service opens it as the {u} account inside its sandbox, which hides /home, /root and /run/user: keep it outside those, in directories that account can enter, and readable by it (a key with group {u} and mode 0640)"
    );
    if !account_exists {
        advice.push_str(&format!(
            "; to give it to the account before setup creates it, make the account first: sudo useradd --system --user-group --home-dir {} --no-create-home --shell /usr/sbin/nologin {u}",
            p.state_dir.display()
        ));
    }
    advice
}

/// Whether the service can open `path` (under `root`), asked of the service's own identity and
/// filesystem view: the probe runs as the account and with the namespace settings of `unit`
/// (the unit text the service runs under), opens the file without reading it, and so follows
/// symbolic links, ProtectHome, PrivateTmp and the rest exactly as the service will. A file
/// this host has but the service does not see is refused as hidden.
pub fn service_reach(
    sys: &mut dyn System,
    root: &Path,
    unit: &str,
    account_exists: bool,
    path: &Path,
) -> Reach {
    if !path.is_absolute() {
        return Reach::Refused(format!("{} is not an absolute path", path.display()));
    }
    let here = std::fs::symlink_metadata(crate::setup::plan::under(root, path)).is_ok();
    let out = match sys.run(&reach_argv(unit, account_exists, path), None) {
        Ok(out) => out,
        Err(e) => return Reach::Unknown(e.to_string()),
    };
    match out.trim() {
        "opens" => Reach::Opens,
        "missing" if here => Reach::Refused(
            "it exists on this host, but the service unit's sandbox hides it from the service"
                .into(),
        ),
        "missing" => Reach::Missing,
        other => match other.strip_prefix("refused: ") {
            Some(why) => Reach::Refused(why.to_string()),
            None => Reach::Unknown(format!("the probe answered {other:?}")),
        },
    }
}

/// A group id from `<root>/etc/group`.
pub fn group(root: &Path, name: &str) -> Option<u32> {
    let text = std::fs::read_to_string(root.join("etc/group")).ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 3 && f[0] == name)
            .then(|| f[2].parse().ok())
            .flatten()
    })
}

/// `systemctl is-active` / `is-enabled` for the unit; false when systemd is absent.
pub fn unit_state(sys: &mut dyn System, unit: &str) -> (bool, bool) {
    let q = |sys: &mut dyn System, verb: &str| {
        sys.run(&argv(&["systemctl", verb, unit]), None)
            .map(|s| matches!(s.trim(), "active" | "enabled"))
            .unwrap_or(false)
    };
    (q(sys, "is-active"), q(sys, "is-enabled"))
}

/// Make a store file the CLI just wrote as root readable by the service: group `vault-gate`,
/// owner `vault-gate` unless `root_owned` (the approver store when root runs are on).
pub fn fix_store_owner(path: &Path, root_owned: bool) -> Result<()> {
    if euid() != Some(0) || !path.exists() {
        return Ok(());
    }
    let Some((uid, gid)) = account(Path::new("/"), crate::templates::SERVICE_USER) else {
        return Ok(());
    };
    let owner = if root_owned { 0 } else { uid };
    std::os::unix::fs::chown(path, Some(owner), Some(gid)).map_err(|e| Error::io(path.display(), e))
}

/// Give the service back what a command run as root created in its state directory. The
/// service runs as `vault-gate` and cannot open a root-owned audit log, request record or bw
/// data directory, so after a root command every such path goes to the service account, the
/// approver store's lock file with the store. The root helper's own directory, `root/`, with
/// its copy of the approvers, stays root's.
pub fn fix_state_owners(cfg: &gate_core::config::Config) -> Result<()> {
    if euid() != Some(0) {
        return Ok(());
    }
    let Some((uid, gid)) = account(Path::new("/"), crate::templates::SERVICE_USER) else {
        return Ok(());
    };
    let p = &cfg.paths;
    for path in state_made_by(cfg, 0)? {
        std::os::unix::fs::lchown(&path, Some(uid), Some(gid))
            .map_err(|e| Error::io(path.display(), e))?;
    }
    // The approver lock follows the store, so whoever may read the store may lock it.
    let lock = p.state_dir.join("approvers.lock");
    if let (Ok(store), true) = (std::fs::metadata(p.approvers()), lock.exists()) {
        use std::os::unix::fs::MetadataExt;
        std::os::unix::fs::chown(&lock, Some(store.uid()), Some(gid))
            .map_err(|e| Error::io(lock.display(), e))?;
        std::fs::set_permissions(&lock, std::os::unix::fs::PermissionsExt::from_mode(0o640))
            .map_err(|e| Error::io(lock.display(), e))?;
    }
    Ok(())
}

/// The state the service writes, which a command run as root may have created. This list is
/// the one owner of what the service account is handed: setup's handover and the repair after
/// every root command both go through it. A JSON store comes with its sibling `.lock` file: the
/// service opens that for writing to lock the store, so a root-owned lock would stop it reading
/// the store at all. The notification status directory is here too: a `notify test` run as
/// root before setup has made the account makes it root's, and setup hands it over with the
/// rest.
fn service_owned(cfg: &gate_core::config::Config) -> Vec<std::path::PathBuf> {
    let p = &cfg.paths;
    let enroll = gate_server::enroll_path(cfg);
    let mut out = vec![
        cfg.audit_path(),
        gate_core::audit::head_path(&cfg.audit_path()),
        p.requests(),
        p.clients(),
        p.state_dir.join("clients.json.lock"),
        enroll.with_file_name("enroll.json.lock"),
        enroll,
        p.nonces(),
        p.state_dir.join("bw"),
        p.tls_dir(),
        p.setup_token(),
        p.notify_status(),
    ];
    out.push(p.approvers());
    out
}

/// Every path of the service's state (`service_owned`, and what is under each directory) that
/// `uid` owns, links left out; a path that is not there has nothing to hand over, and one that
/// cannot be read is an error.
fn state_made_by(cfg: &gate_core::config::Config, uid: u32) -> Result<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    for path in service_owned(cfg) {
        tree_made_by(&path, uid, &mut out)?;
    }
    Ok(out)
}

fn tree_made_by(path: &Path, uid: u32, out: &mut Vec<std::path::PathBuf>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io(path.display(), e)),
    };
    if m.file_type().is_symlink() {
        return Ok(());
    }
    if m.uid() == uid {
        out.push(path.to_path_buf());
    }
    if m.is_dir() {
        for entry in std::fs::read_dir(path).map_err(|e| Error::io(path.display(), e))? {
            let entry = entry.map_err(|e| Error::io(path.display(), e))?;
            tree_made_by(&entry.path(), uid, out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that answers 200 with `{}` to each connection and records its request line.
    fn standin() -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let s = s.unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                let mut h = String::new();
                while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                    h.clear();
                }
                let _ = (&s).write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = tx.send(line.trim_end().to_string());
            }
        });
        (base, rx)
    }

    /// A proxy that records the first line of each connection and answers nothing.
    fn recording_proxy() -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{BufRead, BufReader};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut line = String::new();
                let _ = BufReader::new(s.unwrap()).read_line(&mut line);
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        (addr, rx)
    }

    fn client(url: &str, proxy: &str) -> crate::client::ClientConfig {
        crate::client::ClientConfig {
            url: url.into(),
            token: "t".into(),
            proxy: proxy.into(),
            ..Default::default()
        }
    }

    /// Set in the child run of [`outbound_calls_ignore_the_environments_proxy`] to the stand-in's
    /// URL and the recording proxy's `host:port`.
    const CHILD: &str = "VAULT_GATE_TEST_CLIENT_EGRESS_CHILD";

    /// With every proxy variable naming a proxy, the command-line client and the probes of this
    /// host's own listener still connect directly: the client with no proxy configured, and to
    /// this host's loopback with one configured. The variables are set only in a child run of
    /// this test, never in this process.
    #[test]
    fn outbound_calls_ignore_the_environments_proxy() {
        use crate::client::{Https, Transport};
        if let Ok(v) = std::env::var(CHILD) {
            let (base, proxy) = v.split_once(' ').unwrap();
            for configured in [String::new(), format!("http://{proxy}")] {
                let (status, _) = Https::new(&client(base, &configured))
                    .unwrap()
                    .call("GET", PROBE_PATH, None)
                    .unwrap();
                assert_eq!(status, 200, "{configured:?}");
            }
            real_probe(&Probe::Token {
                url: format!("{base}{PROBE_PATH}"),
                token: Zeroizing::new("t".into()),
            })
            .unwrap();
            real_probe(&Probe::Healthy {
                url: format!("{base}/healthz"),
                timeout: Duration::from_secs(5),
            })
            .unwrap();
            return;
        }
        let (base, seen) = standin();
        let (proxy, proxied) = recording_proxy();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "sys::tests::outbound_calls_ignore_the_environments_proxy",
            ])
            .env(CHILD, format!("{base} {proxy}"))
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        for name in [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            child.env(name, format!("http://{proxy}"));
        }
        let ran = child.output().unwrap();
        assert!(
            ran.status.success(),
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        let lines: Vec<String> = seen.try_iter().collect();
        assert_eq!(
            lines,
            [
                "GET /api/v1/operations HTTP/1.1",
                "GET /api/v1/operations HTTP/1.1",
                "GET /api/v1/operations HTTP/1.1",
                "GET /healthz HTTP/1.1",
            ]
        );
        assert_eq!(
            proxied.try_recv().ok(),
            None,
            "the proxy received a request"
        );
    }

    /// The client's own `proxy` carries its calls to a server elsewhere; a proxy that is not
    /// `http://host:port` is refused.
    #[test]
    fn the_client_goes_through_its_configured_proxy() {
        use crate::client::{ClientConfig, Https, Transport};
        let (proxy, proxied) = recording_proxy();
        let c = client("https://gate.example.com", &format!("http://{proxy}"));
        assert!(
            Https::new(&c)
                .unwrap()
                .call("GET", PROBE_PATH, None)
                .is_err()
        );
        let line = proxied.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(line.trim_end(), "CONNECT gate.example.com:443 HTTP/1.1");
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("client.toml");
        std::fs::write(&p, "proxy = \"http://proxy.internal:3128\"\n").unwrap();
        assert_eq!(
            ClientConfig::load(Some(&p)).unwrap().proxy,
            "http://proxy.internal:3128"
        );
        for bad in [
            "proxy.internal:3128",
            "socks5://127.0.0.1:1080",
            "http://u@p:1/",
        ] {
            std::fs::write(&p, format!("proxy = \"{bad}\"\n")).unwrap();
            assert!(ClientConfig::load(Some(&p)).is_err(), "{bad}");
        }
    }

    /// A server that answers 200 to each connection and sends back its `X-Forwarded-For`.
    fn forwarded_standin() -> (String, std::sync::mpsc::Receiver<Option<String>>) {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let s = s.unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut forwarded = None;
                let mut h = String::new();
                while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("x-forwarded-for")
                    {
                        forwarded = Some(v.trim().to_string());
                    }
                    h.clear();
                }
                let _ = (&s).write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = tx.send(forwarded);
            }
        });
        (base, rx)
    }

    /// A client probe of this host's listener says it comes from the address it connects from,
    /// as a reverse proxy on this host says whom it forwards: a configuration whose trusted proxy
    /// is loopback reads that source, where it refuses a call with no forwarded address.
    #[test]
    fn a_client_probe_names_this_host_as_its_source() {
        let (base, seen) = forwarded_standin();
        real_probe(&Probe::Token {
            url: format!("{base}{PROBE_PATH}"),
            token: Zeroizing::new("t".into()),
        })
        .unwrap();
        assert_eq!(
            seen.recv_timeout(Duration::from_secs(10))
                .unwrap()
                .as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            local_source("https://[::1]:8443/api").as_deref(),
            Some("::1")
        );
        assert_eq!(
            local_source("http://192.0.2.10:8443").as_deref(),
            Some("192.0.2.10")
        );
        assert_eq!(local_source("https://gate.example.com/x"), None);
    }

    /// Where the probe logs in: sshd's first listening address (loopback for one on every
    /// address) and port, from `sshd -T`.
    #[test]
    fn the_ssh_probe_logs_in_where_sshd_listens() {
        let t = |s: &str| parse_sshd_listen(s);
        assert_eq!(t(""), ("127.0.0.1".into(), 22));
        assert_eq!(
            t("port 2222\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:2222\n"),
            ("::1".into(), 2222)
        );
        assert_eq!(
            t("port 22\nlistenaddress 0.0.0.0:22\n"),
            ("127.0.0.1".into(), 22)
        );
        assert_eq!(
            t("port 22\nlistenaddress 192.0.2.10:2200\n"),
            ("192.0.2.10".into(), 2200)
        );
        // No sshd: the SSH-only step cannot be checked, and says so.
        let mut none = Recorder {
            fail_on: Some("sshd".into()),
            ..Recorder::default()
        };
        let e = sshd_endpoint(&mut none, "vault-gate")
            .unwrap_err()
            .to_string();
        assert!(e.contains("OpenSSH server"), "{e}");
        let mut r = Recorder {
            answers: vec![(
                "sshd -T".into(),
                "port 22\nlistenaddress 0.0.0.0:22\n".into(),
            )],
            ..Recorder::default()
        };
        assert_eq!(
            sshd_endpoint(&mut r, "vault-gate").unwrap(),
            ("127.0.0.1".into(), 22)
        );
        assert_eq!(
            r.ran[0].0,
            "sshd -T -C user=vault-gate,host=localhost,addr=127.0.0.1"
        );
    }

    /// Only the service's answer about the made-up request counts as a login that got through;
    /// a refusal names the step that refused. The login takes nothing from root's own SSH setup.
    #[test]
    fn an_ssh_login_counts_only_when_the_service_answered() {
        let id = "0123456789abcdef";
        ssh_answer(&format!("vault-gate: not found: no request {id}\n"), id).unwrap();
        for refused in [
            "vault-gate@127.0.0.1: Permission denied (publickey).\n",
            "ssh: connect to host 127.0.0.1 port 22: Connection refused\n",
            "This account is currently not available.\n",
            "vault-gate: refused: 401: \"vault-gate-check-1\" is not a registered SSH client\n",
            "",
        ] {
            let e = ssh_answer(refused, id).unwrap_err().to_string();
            assert!(e.contains("did not reach the service"), "{e}");
        }
        let a = ssh_argv("vault-gate", "::1", 2222, Path::new("/k"), id);
        let line = a.join(" ");
        for part in [
            "-F /dev/null",
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "-i /k -p 2222 vault-gate@::1 status 0123456789abcdef",
        ] {
            assert!(line.contains(part), "{part} missing from {line}");
        }
    }

    #[test]
    fn parses_status_and_passwd() {
        assert_eq!(
            parse_status_uid("Name:\tx\nUid:\t1000\t0\t0\t0\nGid:\t1\n"),
            Some(0)
        );
        assert_eq!(parse_status_uid("Name:\tx\n"), None);
        let pw = "root:x:0:0:root:/root:/bin/bash\nvault-gate:x:998:997::/var/lib/vault-gate:/usr/sbin/nologin\n";
        assert_eq!(parse_passwd(pw, "vault-gate"), Some((998, 997)));
        assert_eq!(parse_passwd(pw, "vault"), None);
        assert!(euid().is_some());
    }

    /// What a command run as root made in the service's state goes to the service account at the
    /// next handover (setup's, and the repair after every root command), the notification status
    /// directory and its records included: a `notify test` run before setup made the account
    /// leaves them root's. The root helper's own directory is not the service's.
    #[test]
    fn the_handover_takes_the_notification_status_with_the_rest() {
        let me = euid().unwrap();
        let d = tempfile::tempdir().unwrap();
        let mut cfg = gate_core::config::Config::default();
        cfg.paths.state_dir = d.path().join("state");
        cfg.root_runs.state_dir = d.path().join("state/root");
        let status = cfg.paths.notify_status();
        std::fs::create_dir_all(&status).unwrap();
        let record = status.join(format!("{}.json", "0".repeat(64)));
        std::fs::write(&record, "{}").unwrap();
        let helper = cfg.root_runs.state_dir.clone();
        std::fs::create_dir_all(&helper).unwrap();
        std::fs::write(helper.join("approvers.json"), "{}").unwrap();
        let made = state_made_by(&cfg, me).unwrap();
        assert!(made.contains(&status), "{made:?}");
        assert!(made.contains(&record), "{made:?}");
        assert!(!made.iter().any(|p| p.starts_with(&helper)), "{made:?}");
        // Owned by another account already: nothing to hand over.
        assert!(state_made_by(&cfg, me.wrapping_add(1)).unwrap().is_empty());
    }

    #[test]
    fn every_service_store_brings_its_lock() {
        let mut cfg = gate_core::config::Config::default();
        cfg.paths.state_dir = "/var/lib/vault-gate".into();
        let owned = service_owned(&cfg);
        for store in [gate_server::enroll_path(&cfg), cfg.paths.clients()] {
            assert!(owned.contains(&store), "{}", store.display());
            let mut lock = store.into_os_string();
            lock.push(".lock");
            assert!(
                owned.contains(&std::path::PathBuf::from(&lock)),
                "{}",
                lock.display()
            );
        }
    }

    #[test]
    fn recorder_and_unit_state() {
        let mut r = Recorder {
            answers: vec![
                ("systemctl is-active".into(), "active\n".into()),
                ("systemctl is-enabled".into(), "disabled\n".into()),
            ],
            ..Recorder::default()
        };
        assert_eq!(unit_state(&mut r, "vault-gate.service"), (true, false));
        assert_eq!(r.ran.len(), 2);
    }

    #[test]
    fn shells_that_cannot_run_a_forced_command() {
        assert!(shell_refuses_commands("/usr/sbin/nologin"));
        assert!(shell_refuses_commands("/bin/false"));
        assert!(!shell_refuses_commands("/bin/sh"));
        assert!(!shell_refuses_commands(""));
        let pw = "vault-gate:x:998:997::/var/lib/vault-gate:/usr/sbin/nologin\n";
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("etc")).unwrap();
        std::fs::write(d.path().join("etc/passwd"), pw).unwrap();
        assert_eq!(
            account_shell(d.path(), "vault-gate").as_deref(),
            Some("/usr/sbin/nologin")
        );
        assert_eq!(account_shell(d.path(), "nobody-here"), None);
    }

    #[test]
    fn the_reach_probe_runs_as_the_service_with_its_filesystem_view() {
        let d = tempfile::tempdir().unwrap();
        let dropins = d.path().join("etc/systemd/system/vault-gate.service.d");
        std::fs::create_dir_all(&dropins).unwrap();
        std::fs::write(
            dropins.join("groups.conf"),
            "[Service]\nSupplementaryGroups=secrets\nInaccessiblePaths=/srv/private\n",
        )
        .unwrap();
        let unit = service_unit(d.path());
        let argv = reach_argv(&unit, true, Path::new("/etc/vault-gate/secrets.toml"));
        for p in [
            "--property=User=vault-gate",
            "--property=Group=vault-gate",
            "--property=SupplementaryGroups=secrets",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=PrivateTmp=yes",
            "--property=InaccessiblePaths=-/srv/private",
        ] {
            assert!(argv.iter().any(|a| a == p), "{p} missing from {argv:?}");
        }
        assert!(
            !argv
                .iter()
                .any(|a| a.contains("ExecStart") || a.contains("Capability"))
        );
        assert_eq!(argv.last().unwrap(), "/etc/vault-gate/secrets.toml");
        assert_eq!(argv[..2], ["systemd-run", "--quiet"]);
        // An account setup has not created yet: a dynamic user stands in, owning nothing.
        let new = reach_argv(&unit, false, Path::new("/etc/vault-gate/secrets.toml"));
        assert!(new.iter().any(|a| a == "--property=DynamicUser=yes"));
        assert!(!new.iter().any(|a| a.starts_with("--property=User=")));
        assert!(new.iter().any(|a| a == "--property=ProtectHome=yes"));
    }

    /// On a host setup has not prepared, the unit's state directory does not exist yet; systemd
    /// refuses a unit naming a missing path (226/NAMESPACE) unless it is marked optional, so
    /// every path-list entry the probe copies carries `-`.
    #[test]
    fn the_reach_probe_starts_before_the_state_directory_exists() {
        let unit = "[Service]\nReadWritePaths=/var/lib/vault-gate\nReadWritePaths=-/run/sudo /var/lib/vault-gate-root\nInaccessiblePaths=\"/srv/a b\" '-/srv/c'\nUMask=0027\n";
        let argv = reach_argv(unit, false, Path::new("/etc/vault-gate/secrets.toml"));
        for p in [
            "--property=ReadWritePaths=-/var/lib/vault-gate",
            "--property=ReadWritePaths=-/run/sudo -/var/lib/vault-gate-root",
            "--property=InaccessiblePaths=-\"/srv/a b\" '-/srv/c'",
            "--property=UMask=0027",
        ] {
            assert!(argv.iter().any(|a| a == p), "{p} missing from {argv:?}");
        }
    }

    /// The probe's script, run here as this user without the sandbox: it opens, refuses or finds
    /// missing exactly as the account running it can.
    #[test]
    fn the_reach_script_opens_without_reading() {
        use std::os::unix::fs::PermissionsExt;
        if euid() == Some(0) {
            return; // root opens everything; the modes below would prove nothing.
        }
        let d = tempfile::tempdir().unwrap();
        let ask = |p: &Path| {
            let out = Command::new("/bin/sh")
                .args(["-c", REACH_SCRIPT, "vault-gate-reach"])
                .arg(p)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let file = d.path().join("secrets.toml");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(ask(&file), "opens");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(ask(&file).starts_with("refused: "));
        // A link is followed as the account follows it.
        let link = d.path().join("link.toml");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(ask(&link).starts_with("refused: "));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(ask(&link), "opens");
        std::os::unix::fs::symlink(d.path().join("gone"), d.path().join("dangling")).unwrap();
        assert!(ask(&d.path().join("dangling")).starts_with("refused: "));
        assert_eq!(ask(&d.path().join("new/dir/secrets.toml")), "missing");
        let shut = d.path().join("shut");
        std::fs::create_dir(&shut).unwrap();
        std::fs::write(shut.join("s.toml"), "x").unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let a = ask(&shut.join("s.toml"));
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(a.starts_with("refused: cannot enter"), "{a}");
    }

    /// The reach probe takes the unit a plan leaves: its unit and drop-ins over the host's, and
    /// without a drop-in it removes.
    #[test]
    fn the_planned_unit_is_the_one_the_probe_takes() {
        let d = tempfile::tempdir().unwrap();
        let dropins = d.path().join("etc/systemd/system/vault-gate.service.d");
        std::fs::create_dir_all(&dropins).unwrap();
        std::fs::write(
            d.path().join("etc/systemd/system/vault-gate.service"),
            "[Service]\nUser=old\n",
        )
        .unwrap();
        std::fs::write(
            dropins.join("a.conf"),
            "[Service]\nSupplementaryGroups=gone\n",
        )
        .unwrap();
        std::fs::write(dropins.join("c.conf"), "[Service]\nPrivateTmp=yes\n").unwrap();
        let dir = Path::new(crate::setup::plan::DROPIN_DIR);
        let planned = [
            (
                PathBuf::from(crate::setup::plan::UNIT_PATH),
                Some("[Service]\nUser=vault-gate\n".to_string()),
            ),
            (dir.join("a.conf"), None),
            (
                dir.join("b.conf"),
                Some("[Service]\nSupplementaryGroups=ssl-cert\n".to_string()),
            ),
        ];
        assert_eq!(
            service_unit_planned(d.path(), &planned),
            "[Service]\nUser=vault-gate\n\n[Service]\nSupplementaryGroups=ssl-cert\n\n[Service]\nPrivateTmp=yes\n"
        );
        assert_eq!(
            service_unit(d.path()),
            "[Service]\nUser=old\n\n[Service]\nSupplementaryGroups=gone\n\n[Service]\nPrivateTmp=yes\n"
        );
    }

    /// Every file the service opens itself, by what the configuration chooses; never what
    /// systemd hands over.
    #[test]
    fn the_files_the_service_opens_follow_the_configuration() {
        use gate_core::config::{Config, SecretBackendKind, TlsSource};
        let paths = |c: &Config| -> Vec<String> {
            service_files(c)
                .into_iter()
                .map(|f| f.path.display().to_string())
                .collect()
        };
        let mut c = Config::default();
        c.secrets.unlock = format!("file:{}", crate::setup::answers::UNLOCK_RUNTIME);
        assert!(paths(&c).is_empty(), "{:?}", paths(&c));
        c.tls.source = TlsSource::Files;
        c.tls.cert_file = "/etc/ssl/c.pem".into();
        c.tls.key_file = "/etc/ssl/k.pem".into();
        c.secrets.ca_file = "/etc/ssl/v.pem".into();
        c.secrets.unlock = "file:/etc/vault-gate/my-unlock".into();
        assert_eq!(
            paths(&c),
            [
                "/etc/ssl/c.pem",
                "/etc/ssl/k.pem",
                "/etc/ssl/v.pem",
                "/etc/vault-gate/my-unlock"
            ]
        );
        c.tls.source = TlsSource::Acme;
        c.tls.acme.ca_bundle = "/etc/ssl/acme.pem".into();
        c.secrets.backend = SecretBackendKind::File;
        c.secrets.file = "/etc/vault-gate/secrets.toml".into();
        assert_eq!(
            paths(&c),
            ["/etc/ssl/acme.pem", "/etc/vault-gate/secrets.toml"]
        );
        assert!(service_files(&c)[1].setup_writes);
    }

    #[test]
    fn a_file_the_host_has_but_the_service_does_not_see_is_refused() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("tmp")).unwrap();
        std::fs::write(d.path().join("tmp/secrets.toml"), "x").unwrap();
        let answer = |a: &str| Recorder {
            answers: vec![("systemd-run".into(), format!("{a}\n"))],
            ..Recorder::default()
        };
        let unit = service_unit(d.path());
        let reach =
            |r: &mut Recorder, p: &str| service_reach(r, d.path(), &unit, true, Path::new(p));
        // PrivateTmp: /tmp/secrets.toml exists here, not in the service's /tmp.
        assert!(matches!(
            reach(&mut answer("missing"), "/tmp/secrets.toml"),
            Reach::Refused(w) if w.contains("hides it")
        ));
        assert_eq!(
            reach(&mut answer("missing"), "/etc/vault-gate/secrets.toml"),
            Reach::Missing
        );
        assert_eq!(
            reach(&mut answer("opens"), "/tmp/secrets.toml"),
            Reach::Opens
        );
        assert_eq!(
            reach(
                &mut answer("refused: Permission denied"),
                "/tmp/secrets.toml"
            ),
            Reach::Refused("Permission denied".into())
        );
        let mut down = Recorder {
            fail_on: Some("systemd-run".into()),
            ..Recorder::default()
        };
        assert!(matches!(
            reach(&mut down, "/tmp/secrets.toml"),
            Reach::Unknown(_)
        ));
        let mut r = answer("opens");
        reach(&mut r, "/tmp/secrets.toml");
        assert!(
            r.ran[0].0.starts_with("systemd-run "),
            "the probe runs as the service"
        );
        assert!(matches!(
            reach(&mut answer("opens"), "secrets.toml"),
            Reach::Refused(_)
        ));
    }
}
