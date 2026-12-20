//! The one way vault-gate starts a vault CLI (`bw`, `bws`): for the service's backends, for the
//! commands that open the store outside the service (doctor, notify test, the DNS pin) and for
//! setup's login check alike. A [`VaultCli`] owns everything the child gets:
//!
//! - Its environment, built from nothing: `PATH` (to find the program and its interpreter),
//!   `HOME` and the CLI's data directory, `LANG`, `BW_NOINTERACTION` for `bw`, the CA
//!   certificates (`secrets.ca_file` as `NODE_EXTRA_CA_CERTS`, and `NODE_EXTRA_CA_CERTS` and
//!   `SSL_CERT_FILE` as the caller's own environment names them), the proxy vault-gate decided
//!   ([`cli_proxy`]), and what each call adds (a session key, a password). Nothing else of the
//!   caller's reaches it: an operator's shell running setup and the service's unit alike, so a
//!   proxy named there (`HTTPS_PROXY`, `NO_PROXY` and the like) never routes or breaks a call.
//! - Its server ([`Server`]): a server by its URL, or the vendor's cloud for an empty one.
//!   Before `bw` first runs in a data directory, its state file is made to name that server
//!   ([`crate::bw::seed_appdata`]).
//! - Its data directory: `<state_dir>/bw` or `<state_dir>/bws` for the service; a
//!   [`Scratch`] for anything else, whose lock each child inherits, so the directory stays
//!   held while a CLI started in it still runs. A command stopped by a signal it can catch
//!   kills the CLI first and removes the directory; one killed outright takes the CLI with it
//!   (its parent-death signal) and leaves the directory to the next command's sweep.

use std::ffi::OsString;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use gate_core::config::Config;
use gate_core::{Error, Result, fsio};
use zeroize::Zeroizing;

use crate::bounded::{self, Keep, Opts};
use crate::mask::mask;
use crate::scratch::Scratch;

const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const MAX_STDERR: usize = 64 * 1024;

/// Which vault CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bw,
    Bws,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Bw => "bw",
            Kind::Bws => "bws",
        }
    }

    fn wall(self) -> Duration {
        match self {
            Kind::Bw => Duration::from_secs(120),
            Kind::Bws => Duration::from_secs(60),
        }
    }

    fn max_stdout(self) -> usize {
        match self {
            Kind::Bw => 64 << 20,
            Kind::Bws => 32 << 20,
        }
    }
}

/// The server a vault CLI works against: `secrets.server_url`, normalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Server {
    /// An empty `server_url`: the vendor's cloud (bitwarden.com), the CLI's default.
    Cloud,
    /// A server by its URL, with no surrounding space or trailing slash.
    Url(String),
}

impl Server {
    pub fn parse(server_url: &str) -> Self {
        match norm_url(server_url) {
            "" => Server::Cloud,
            u => Server::Url(u.to_string()),
        }
    }

    /// The URL, None for the cloud.
    pub fn url(&self) -> Option<&str> {
        match self {
            Server::Cloud => None,
            Server::Url(u) => Some(u),
        }
    }

    /// Whether `url`, as the CLI reports or stores it, is this server. The cloud is named by
    /// its region, not a URL (see [`crate::bw::seed_appdata`]), so no URL is the cloud here.
    pub fn is(&self, url: &str) -> bool {
        self.url() == Some(norm_url(url))
    }

    /// For people: the URL or the cloud.
    pub fn describe(&self) -> &str {
        self.url().unwrap_or("the default Bitwarden cloud")
    }
}

fn norm_url(u: &str) -> &str {
    u.trim().trim_end_matches('/')
}

/// The proxy, `host:port`, a vault CLI reaches `server` through: the configuration's
/// `server.outbound_proxy`, except that a server on this host's loopback is reached directly.
/// The cloud is never on this host. Never a proxy from anyone's environment.
pub fn cli_proxy(cfg: &Config, server: &Server) -> Result<Option<String>> {
    let configured = cfg.outbound_proxy()?;
    let url = server.url().unwrap_or("https://bitwarden.com");
    Ok(gate_core::catalogue::proxy_for(configured.as_deref(), url).map(str::to_string))
}

/// One vault CLI as vault-gate starts it (see the module).
#[derive(Debug, Clone)]
pub struct VaultCli {
    kind: Kind,
    program: OsString,
    server: Server,
    /// Extra CA certificates for the CLI's TLS (`secrets.ca_file`); empty for none.
    ca_file: PathBuf,
    proxy: Option<String>,
    /// The CLI's data directory, its `HOME` and working directory.
    home: PathBuf,
    /// The throwaway directory `home` is in, when it is one.
    scratch: Option<Arc<Scratch>>,
}

impl VaultCli {
    /// The service's: the configuration's program, server, CA file and proxy, with its data in
    /// `<state_dir>/bw` or `<state_dir>/bws`.
    pub fn configured(cfg: &Config, kind: Kind) -> Result<Self> {
        let s = &cfg.secrets;
        let server = Server::parse(&s.server_url);
        Ok(Self {
            kind,
            program: if s.cli.is_empty() {
                kind.name().into()
            } else {
                s.cli.clone().into()
            },
            proxy: cli_proxy(cfg, &server)?,
            server,
            ca_file: s.ca_file.clone(),
            home: cfg.paths.state_dir.join(kind.name()),
            scratch: None,
        })
    }

    /// As [`VaultCli::configured`], with its data in `scratch` instead of the service's.
    pub fn in_scratch(cfg: &Config, kind: Kind, scratch: Arc<Scratch>) -> Result<Self> {
        let mut c = Self::configured(cfg, kind)?;
        c.home = scratch.path().join(kind.name());
        c.scratch = Some(scratch);
        Ok(c)
    }

    pub fn server(&self) -> &Server {
        &self.server
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Make the data directory ready for a call: there, private, and for `bw` naming the
    /// server in its state file.
    pub fn prepare(&self) -> Result<()> {
        fsio::ensure_dir(&self.home, 0o700)?;
        if self.kind == Kind::Bw {
            crate::bw::seed_appdata(&self.home, &self.server)?;
        }
        Ok(())
    }

    /// The command for `args`, in the environment described in the module, plus `env`.
    pub fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut c = Command::new(&self.program);
        c.args(args)
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| DEFAULT_PATH.into()),
            )
            .env("HOME", &self.home)
            .env("LANG", "C.UTF-8")
            .current_dir(&self.home);
        if self.kind == Kind::Bw {
            c.env("BITWARDENCLI_APPDATA_DIR", &self.home)
                .env("BW_NOINTERACTION", "true");
        }
        // A server behind a private CA needs its root: Node's TLS (bw) reads
        // NODE_EXTRA_CA_CERTS, rustls's native roots (bws) SSL_CERT_FILE.
        for pass in ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"] {
            if let Some(v) = std::env::var_os(pass) {
                c.env(pass, v);
            }
        }
        if !self.ca_file.as_os_str().is_empty() {
            c.env("NODE_EXTRA_CA_CERTS", &self.ca_file);
        }
        if let Some(p) = &self.proxy {
            // Under each name the vendors' HTTP stacks read (Node's and Rust's, both cases).
            let url = format!("http://{p}");
            for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                c.env(name, &url);
            }
        }
        for (k, v) in env {
            c.env(k, v);
        }
        if let Some(s) = &self.scratch {
            let fd = s.lock().as_raw_fd();
            let command = rustix::process::getpid();
            // SAFETY: the closure runs in the child between fork and exec and only calls
            // fcntl(F_SETFD) on a descriptor the parent holds open while the command exists
            // (`self` keeps the scratch alive), prctl(PR_SET_PDEATHSIG) and getppid, all
            // async-signal-safe.
            unsafe {
                c.pre_exec(move || {
                    // The child keeps the scratch's lock across exec, so the directory stays
                    // held while it runs.
                    let fd = std::os::fd::BorrowedFd::borrow_raw(fd);
                    rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty())?;
                    // It dies with its command, also one killed by SIGKILL, which nothing can
                    // catch: it does not go on to log in into a directory that stays until the
                    // next command's sweep. The thread that starts it waits for it to end.
                    rustix::process::set_parent_process_death_signal(Some(
                        rustix::process::Signal::KILL,
                    ))?;
                    if rustix::process::getppid() != Some(command) {
                        return Err(std::io::Error::other("its command ended before it started"));
                    }
                    Ok(())
                });
            }
        }
        c
    }

    /// Run one call and return its standard output. `env` adds to the environment (a session
    /// key, a password, a token); `hide` lists the values masked out of an error. Errors carry
    /// the CLI's standard error, else its standard output, masked.
    pub fn run(
        &self,
        args: &[&str],
        env: &[(&str, &str)],
        hide: &[&str],
    ) -> Result<Zeroizing<Vec<u8>>> {
        // Seeding reads the state file, which holds bw's copy of the vault: it is done once
        // per session ([`VaultCli::prepare`]), not for every call.
        fsio::ensure_dir(&self.home, 0o700)?;
        let name = self.kind.name();
        let what = args.iter().take(2).copied().collect::<Vec<_>>().join(" ");
        let wall = self.kind.wall();
        let max = self.kind.max_stdout();
        let ran = bounded::run_watched(
            self.command(args, env),
            Opts {
                stdin: None,
                merge: false,
                keep_out: Keep::Head(max),
                keep_err: Keep::Head(MAX_STDERR),
                wall,
            },
            // A CLI in a scratch directory goes with it when the command is stopped.
            &|group, running| {
                if let Some(s) = &self.scratch {
                    s.cli(group, running);
                }
            },
        )?;
        let cut = ran.out.cut();
        let out = Zeroizing::new(ran.out.bytes);
        if ran.timed_out {
            return Err(Error::Backend(format!(
                "{name} {what} did not finish within {} s",
                wall.as_secs()
            )));
        }
        if ran.exit != Some(0) {
            let hide: Vec<String> = hide.iter().map(|s| s.to_string()).collect();
            let err = String::from_utf8_lossy(&ran.err.bytes);
            let mut why = mask(err.trim(), &hide);
            if why.is_empty() {
                why = mask(String::from_utf8_lossy(&out).trim(), &hide);
            }
            let why: String = why.chars().take(500).collect();
            return Err(Error::Backend(format!("{name} {what} failed: {why}")));
        }
        if cut {
            return Err(Error::Backend(format!(
                "{name} {what} printed more than {max} bytes"
            )));
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The marker a child run writes once its assertions have all passed.
    const DONE: &str = "assertions ran";

    /// Re-run the test `name` of this test binary alone in a child process whose environment
    /// names every proxy variable (never this process's own environment, which other tests
    /// share; and no other test's fork holds a copy of its descriptors), with `child` set to a
    /// file. The child runs its assertions and then writes [`DONE`] to that file
    /// ([`child_done`]). Passing needs both its success and the marker: a filter that no longer
    /// matches the test (renamed or moved) runs nothing and exits 0.
    pub(crate) fn in_child_run(name: &str, child: &str) -> std::result::Result<(), String> {
        let d = tempfile::tempdir().unwrap();
        let marker = d.path().join("done");
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", name, "--test-threads", "1"])
            .env(child, &marker);
        for var in [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            c.env(var, "http://env-proxy.example.com:3128");
        }
        c.env("NO_PROXY", "vault.example.com")
            .env("no_proxy", "vault.example.com");
        let ran = c.output().unwrap();
        let said = || {
            format!(
                "{}{}",
                String::from_utf8_lossy(&ran.stdout),
                String::from_utf8_lossy(&ran.stderr)
            )
        };
        if !ran.status.success() {
            return Err(format!("the child failed: {}", said()));
        }
        match std::fs::read_to_string(&marker) {
            Ok(m) if m == DONE => Ok(()),
            _ => Err(format!(
                "the child ran no assertions for {name:?}: {}",
                said()
            )),
        }
    }

    /// In the child run of [`in_child_run`] (the variable `child` is set): record that
    /// its assertions all ran.
    pub(crate) fn child_done(child: &str) {
        let marker = std::env::var_os(child).expect("a child run");
        std::fs::write(marker, DONE).unwrap();
    }

    /// A stand-in CLI that records the environment it actually started with, one `NAME=value`
    /// per line, in `env.log` beside it.
    const RECORDER: &str = "#!/bin/sh\nenv > \"$(dirname \"$0\")/env.log\"\necho '[]'\n";

    fn recorder(dir: &Path, name: &str) -> PathBuf {
        let bin = dir.join(name);
        std::fs::write(&bin, RECORDER).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    /// The variables a child started with, by name, without those the shell itself sets.
    pub(crate) fn started_with(log: &Path) -> std::collections::BTreeMap<String, String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once('='))
            .filter(|(k, _)| !matches!(*k, "PWD" | "SHLVL" | "_" | "OLDPWD"))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// The proxy variables of `env`.
    pub(crate) fn proxies(
        env: &std::collections::BTreeMap<String, String>,
    ) -> Vec<(String, String)> {
        env.iter()
            .filter(|(k, _)| k.to_ascii_lowercase().ends_with("proxy"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// What the configured proxy `p` gives a CLI, sorted by name.
    pub(crate) fn proxied(p: &str) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> =
            ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
                .map(|k| (k.to_string(), format!("http://{p}")))
                .into();
        v.sort();
        v
    }

    /// Set in the child run of [`each_cli_starts_with_only_what_vault_gate_gives_it`].
    const PROXY_CHILD: &str = "VAULT_GATE_TEST_CLI_PROXY_CHILD";

    /// `bw` and `bws`, the service's and a scratch directory's alike, start with only the
    /// variables vault-gate gives them, whatever the caller's environment names: the proxy
    /// `server.outbound_proxy` decides for the server (none for this host's loopback), never
    /// the caller's. Checked in the environment each child actually started with.
    #[test]
    fn each_cli_starts_with_only_what_vault_gate_gives_it() {
        if std::env::var_os(PROXY_CHILD).is_none() {
            return in_child_run(
                "cli::tests::each_cli_starts_with_only_what_vault_gate_gives_it",
                PROXY_CHILD,
            )
            .unwrap();
        }
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("tmp");
        std::fs::create_dir(&base).unwrap();
        for kind in [Kind::Bw, Kind::Bws] {
            let bin = recorder(d.path(), kind.name());
            for (server, outbound, want) in [
                ("https://vault.example.com", "", vec![]),
                ("", "", vec![]),
                (
                    "https://vault.example.com/",
                    "http://192.0.2.7:3128",
                    proxied("192.0.2.7:3128"),
                ),
                ("", "http://192.0.2.7:3128", proxied("192.0.2.7:3128")),
                ("https://localhost:8443", "http://192.0.2.7:3128", vec![]),
                ("http://127.0.0.1:8080", "http://192.0.2.7:3128", vec![]),
                ("https://[::1]:8443", "http://192.0.2.7:3128", vec![]),
            ] {
                let mut cfg = Config::default();
                cfg.paths.state_dir = d.path().join("state");
                cfg.secrets.cli = bin.display().to_string();
                cfg.secrets.server_url = server.into();
                cfg.server.outbound_proxy = outbound.into();
                let scratch = Arc::new(Scratch::new(&base).unwrap());
                for cli in [
                    VaultCli::configured(&cfg, kind).unwrap(),
                    VaultCli::in_scratch(&cfg, kind, scratch).unwrap(),
                ] {
                    cli.run(&["status"], &[("BW_SESSION", "k")], &[]).unwrap();
                    let env = started_with(&d.path().join("env.log"));
                    let what = format!("{kind:?} {server:?} {outbound:?} {}", cli.home.display());
                    assert_eq!(proxies(&env), want, "{what}");
                    let mut names: Vec<&str> = env.keys().map(String::as_str).collect();
                    names.retain(|n| !n.to_ascii_lowercase().ends_with("proxy"));
                    let mut expected = vec!["BW_SESSION", "HOME", "LANG", "PATH"];
                    if kind == Kind::Bw {
                        expected.extend(["BITWARDENCLI_APPDATA_DIR", "BW_NOINTERACTION"]);
                    }
                    for pass in ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"] {
                        if std::env::var_os(pass).is_some() {
                            expected.push(pass);
                        }
                    }
                    expected.sort();
                    assert_eq!(names, expected, "{what}");
                    assert_eq!(env["HOME"], cli.home.display().to_string(), "{what}");
                }
            }
        }
        child_done(PROXY_CHILD);
    }

    /// The child-run launcher fails when its filter matches no test: a renamed or moved test
    /// cannot pass with its assertions never run.
    #[test]
    fn a_child_run_that_matches_no_test_fails() {
        let e = in_child_run("cli::tests::no_such_test", PROXY_CHILD).unwrap_err();
        assert!(e.contains("ran no assertions"), "{e}");
    }

    #[test]
    fn a_server_is_its_url_without_a_trailing_slash_or_the_cloud() {
        assert_eq!(Server::parse(""), Server::Cloud);
        assert_eq!(Server::parse("  "), Server::Cloud);
        let s = Server::parse(" https://vault.example.com/ ");
        assert_eq!(s.url(), Some("https://vault.example.com"));
        assert!(s.is("https://vault.example.com/"));
        assert!(!s.is("https://old.example.com"));
        assert!(!Server::Cloud.is("https://vault.bitwarden.com"));
    }
}
