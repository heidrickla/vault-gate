//! `LocalExecutor`: runs approved operations other than root runs.
//!
//! - secret-read returns one value; it is the one kind whose output is the secret, so its
//!   outcome says "1 value returned" and nothing else.
//! - secret-list returns item names only.
//! - command runs the operation's [`Command`](gate_core::catalogue::Command): its fixed
//!   program, the operator's elements and the request's values where its level lets them stand, in an
//!   environment of [`COMMAND_ENV`] set by vault-gate and the operation's secrets under their
//!   own names; no shell, a 5 minute timeout, output capped at 1 MiB and masked. It is done
//!   when it exited 0 before its timeout fired, and failed otherwise.
//! - http sends one request (`method`, to the [`Destination`] its `url` and the request's
//!   arguments give under the operation's scope, with percent-encoded arguments in its path
//!   and query and the `header` templates with secrets) with a 30 s timeout, to that
//!   destination only: directly or through the operation's own `proxy`, never a proxy from
//!   the environment, and http or https to this host at the loopback addresses the
//!   destination fixes. The response body is capped at 1 MiB and masked, and the outcome's exit is the
//!   HTTP status: done for 2xx, failed otherwise.
//!
//! Each run's verdict (done or failed) is this executor's, returned with its outcome; the
//! service records it as it is.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use gate_core::catalogue::{COMMAND_ENV, Destination, Kind, Operation, fill};
use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{Executor, SecretBackend};
use gate_core::request::{Outcome, Request, State};
use gate_core::{Error, Result, fsio, ids};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use crate::bounded::{self, Keep, Opts};
use crate::mask::{mask, mask_cut_end};

pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest output a command or an HTTP response returns.
pub const OUTPUT_CAP: usize = 1 << 20;
const COMMAND_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Everything but the RFC 3986 unreserved characters is percent-encoded in a URL argument.
const URL_ARG: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub struct LocalExecutor {
    backend: Arc<dyn SecretBackend>,
    work_dir: PathBuf,
    command_timeout: Duration,
    http_timeout: Duration,
}

impl LocalExecutor {
    pub fn new(cfg: &Config, backend: Arc<dyn SecretBackend>) -> Self {
        Self {
            backend,
            work_dir: cfg.paths.state_dir.join("work"),
            command_timeout: COMMAND_TIMEOUT,
            http_timeout: HTTP_TIMEOUT,
        }
    }

    /// Other timeouts than the 5 minutes for a command and 30 s for an HTTP call.
    pub fn with_timeouts(mut self, command: Duration, http: Duration) -> Self {
        self.command_timeout = command;
        self.http_timeout = http;
        self
    }

    fn resolve(&self, op: &Operation) -> Result<BTreeMap<String, String>> {
        op.secrets
            .iter()
            .map(|(name, r)| Ok((name.clone(), self.backend.get(r)?)))
            .collect()
    }

    fn secret_read(&self, op: &Operation, req: &Request) -> Result<Ended> {
        let r = read_ref(op, &req.args)?;
        let v = self.backend.get(&r)?;
        Ok(ended(true, None, "1 value returned".into(), v))
    }

    fn secret_list(&self) -> Result<Ended> {
        let mut names: Vec<String> = self.backend.list()?.into_iter().map(|i| i.name).collect();
        names.sort();
        let mut out = names.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        Ok(ended(
            true,
            None,
            format!("{} item names", names.len()),
            out,
        ))
    }

    fn command(
        &self,
        op: &Operation,
        req: &Request,
        payloads: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Ended> {
        let argv = op.command_argv(&req.args)?;
        let secrets = self.resolve(op)?;
        let work = self
            .work_dir
            .join(format!("{}-{}", req.id, ids::random_hex(4)));
        fsio::ensure_dir(&self.work_dir, 0o700)?;
        fsio::ensure_dir(&work, 0o700)?;
        let ran = (|| {
            std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::io(work.display(), e))?;
            for (name, bytes) in payloads {
                if !ids::is_name(name) {
                    return Err(Error::Invalid(format!("bad payload name {name:?}")));
                }
                write_new(&work.join(name), bytes)?;
            }
            let [path, home, lang, request] = COMMAND_ENV;
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..])
                .env_clear()
                .envs(&secrets)
                .env(path, COMMAND_PATH)
                .env(home, &work)
                .env(lang, "C.UTF-8")
                .env(request, &req.id)
                .current_dir(&work);
            bounded::run(
                c,
                Opts {
                    stdin: None,
                    merge: true,
                    keep_out: Keep::Head(OUTPUT_CAP),
                    keep_err: Keep::Head(0),
                    wall: self.command_timeout,
                },
            )
        })();
        let _ = std::fs::remove_dir_all(&work);
        let ran = ran?;
        let values: Vec<String> = secrets.into_values().collect();
        let cut = ran.out.cut();
        let text = String::from_utf8_lossy(&ran.out.bytes);
        let mut out = if cut {
            mask_cut_end(&text, &values)
        } else {
            mask(&text, &values)
        };
        let mut summary = if ran.timed_out {
            format!("killed at the {} s timeout", self.command_timeout.as_secs())
        } else if let Some(sig) = ran.signal {
            format!("killed by signal {sig}")
        } else {
            format!("exit {}", ran.exit.unwrap_or(-1))
        };
        if cut {
            summary.push_str("; output cut at 1 MiB");
            out.push_str("\n[output cut at 1 MiB]\n");
        }
        Ok(ended(ran.success(), ran.exit, summary, out))
    }

    fn http(
        &self,
        op: &Operation,
        req: &Request,
        payloads: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Ended> {
        let secrets = self.resolve(op)?;
        let built = build_http(op, &req.args, &secrets, payloads.get("body").cloned())?;
        let values: Vec<String> = secrets.into_values().collect();
        let agent = direct_agent(&built.destination, self.http_timeout)?;
        let mut rb = ureq::http::Request::builder()
            .method(built.method.as_str())
            .uri(built.url.as_str());
        for (k, v) in &built.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let fail = |e: &dyn std::fmt::Display| {
            Error::Backend(format!("{}: {}", op.name, mask(&e.to_string(), &values)))
        };
        let resp = match built.body {
            Some(b) => agent.run(rb.body(b).map_err(|e| fail(&e))?),
            None => agent.run(rb.body(()).map_err(|e| fail(&e))?),
        }
        .map_err(|e| fail(&e))?;
        let status = resp.status().as_u16();
        let mut body = Vec::new();
        resp.into_body()
            .into_reader()
            .take(OUTPUT_CAP as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| fail(&e))?;
        let cut = body.len() > OUTPUT_CAP;
        body.truncate(OUTPUT_CAP);
        let text = String::from_utf8_lossy(&body);
        let mut out = if cut {
            mask_cut_end(&text, &values)
        } else {
            mask(&text, &values)
        };
        let mut summary = format!("HTTP {status}");
        if cut {
            summary.push_str("; body cut at 1 MiB");
            out.push_str("\n[body cut at 1 MiB]\n");
        }
        Ok(ended(
            (200..300).contains(&status),
            Some(i32::from(status)),
            summary,
            out,
        ))
    }
}

/// A run's end as this executor judges it: done or failed, the outcome, and the output.
type Ended = (State, Outcome, String);

fn ended(ok: bool, exit: Option<i32>, summary: String, output: String) -> Ended {
    let state = if ok { State::Done } else { State::Failed };
    let outcome = Outcome {
        exit,
        summary,
        finished: gate_core::now(),
    };
    (state, outcome, output)
}

fn write_new(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::io(path.display(), e))?;
    f.write_all(bytes).map_err(|e| Error::io(path.display(), e))
}

/// Which secret a secret-read returns: the operation's one secret; one of several by the
/// `name` argument; or, when the operation names none, the `item` and `field` arguments.
pub fn read_ref(op: &Operation, args: &BTreeMap<String, String>) -> Result<SecretRef> {
    match op.secrets.len() {
        0 => {
            let item = args.get("item").ok_or_else(|| {
                Error::Invalid(format!(
                    "{} names no secret and the request names no item",
                    op.name
                ))
            })?;
            Ok(SecretRef {
                item: item.clone(),
                field: args
                    .get("field")
                    .filter(|f| !f.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "password".into()),
            })
        }
        1 => Ok(op
            .secrets
            .values()
            .next()
            .cloned()
            .ok_or_else(|| Error::Invalid(format!("{} names no secret", op.name)))?),
        _ => {
            let name = args.get("name").ok_or_else(|| {
                Error::Invalid(format!(
                    "{} names several secrets; the request picks one with the name argument",
                    op.name
                ))
            })?;
            op.secrets
                .get(name)
                .cloned()
                .ok_or_else(|| Error::NotFound(format!("{} has no secret {name:?}", op.name)))
        }
    }
}

/// The HTTP request an operation sends, before it is sent, and the destination it goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCall {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub destination: Destination,
}

/// An agent that connects only to `dest`: through the operation's own proxy when it names one,
/// otherwise directly (ureq would otherwise take a proxy from `ALL_PROXY`, `HTTPS_PROXY` or
/// `HTTP_PROXY`); no redirect, and addresses from [`Pinned`].
fn direct_agent(dest: &Destination, timeout: Duration) -> Result<ureq::Agent> {
    let proxy = match &dest.proxy {
        None => None,
        Some(p) => Some(
            ureq::Proxy::new(&format!("http://{p}"))
                .map_err(|e| Error::Invalid(format!("proxy {p}: {e}")))?,
        ),
    };
    let config = ureq::Agent::config_builder()
        .proxy(proxy)
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .user_agent("vault-gate")
        .build();
    Ok(ureq::Agent::with_parts(
        config,
        ureq::unversioned::transport::DefaultConnector::default(),
        Pinned::new(dest),
    ))
}

/// The addresses of the one host a call connects to, the destination or the operation's
/// proxy: a connection to any other scheme or authority is refused, and a destination on this
/// host, http or https, gets its fixed loopback addresses, never a lookup.
#[derive(Debug)]
struct Pinned {
    scheme: &'static str,
    authority: String,
    port: u16,
    loopback: Option<Vec<std::net::IpAddr>>,
}

impl Pinned {
    fn new(dest: &Destination) -> Self {
        match &dest.proxy {
            Some(p) => Self {
                scheme: "http",
                authority: p.clone(),
                port: 0,
                loopback: None,
            },
            None => Self {
                scheme: if dest.tls { "https" } else { "http" },
                authority: dest.authority.clone(),
                port: dest.port,
                loopback: dest.loopback.clone(),
            },
        }
    }
}

impl ureq::unversioned::resolver::Resolver for Pinned {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        if uri.scheme_str() != Some(self.scheme)
            || uri.authority().map(|a| a.as_str()) != Some(self.authority.as_str())
        {
            return Err(ureq::Error::BadUri(format!(
                "{uri} is not the operation's destination"
            )));
        }
        let Some(ips) = &self.loopback else {
            return ureq::unversioned::resolver::DefaultResolver::default()
                .resolve(uri, config, timeout);
        };
        let mut out = self.empty();
        for ip in ips {
            out.push(SocketAddr::new(*ip, self.port));
        }
        Ok(out)
    }
}

/// Build the request: `{name}` in the URL is a declared argument or a secret, percent-encoded;
/// in a header value it is a secret or a declared argument, as is. A name that is both, or
/// neither, is refused.
pub fn build_http(
    op: &Operation,
    args: &BTreeMap<String, String>,
    secrets: &BTreeMap<String, String>,
    body: Option<Vec<u8>>,
) -> Result<HttpCall> {
    let method = if op.method.is_empty() {
        "GET".to_string()
    } else {
        op.method.to_ascii_uppercase()
    };
    if !method.bytes().all(|c| c.is_ascii_uppercase()) || method.len() > 16 {
        return Err(Error::Invalid(format!(
            "{}: bad method {:?}",
            op.name, op.method
        )));
    }
    let lookup = |name: &str| -> Result<Option<String>> {
        let arg = op.args.contains_key(name);
        let secret = secrets.get(name);
        match (arg, secret) {
            (true, Some(_)) => Err(Error::Invalid(format!(
                "{}: {{{name}}} is both an argument and a secret",
                op.name
            ))),
            (true, None) => Ok(Some(args.get(name).cloned().unwrap_or_default())),
            (false, Some(s)) => Ok(Some(s.clone())),
            (false, None) => Err(Error::Invalid(format!(
                "{}: {{{name}}} is neither an argument nor a secret",
                op.name
            ))),
        }
    };
    // The destination is resolved from the operation's template and the request's arguments
    // by the rules of its scope; values fill the path and query encoded.
    let template = op.http_template()?;
    let destination = template.destination(args)?;
    let url = format!(
        "{}{}",
        destination.origin,
        fill(template.rest, &|name| {
            Ok(lookup(name)?.map(|v| utf8_percent_encode(&v, URL_ARG).to_string()))
        })?
    );
    let mut headers = Vec::new();
    for (k, tmpl) in &op.header {
        let v = fill(tmpl, &lookup)?;
        if v.contains(['\r', '\n']) {
            return Err(Error::Invalid(format!(
                "{}: header {k} would hold a line break",
                op.name
            )));
        }
        headers.push((k.clone(), v));
    }
    // A method that carries a body gets an empty one rather than an open-ended chunked one.
    let body = match body {
        None if matches!(method.as_str(), "POST" | "PUT" | "PATCH") => Some(Vec::new()),
        other => other,
    };
    Ok(HttpCall {
        method,
        url,
        headers,
        body,
        destination,
    })
}

impl Executor for LocalExecutor {
    fn execute(
        &self,
        req: &Request,
        op: &Operation,
        payloads: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Ended> {
        if req.operation != op.name || req.kind != op.kind {
            return Err(Error::Invalid(format!(
                "request {} is for {} ({}), not {} ({})",
                req.id,
                req.operation,
                req.kind.name(),
                op.name,
                op.kind.name()
            )));
        }
        if !matches!(req.state, State::Approved | State::Running) {
            return Err(Error::Refused(format!(
                "request {} is {:?}; only an approved request runs",
                req.id, req.state
            )));
        }
        if !req.digest_ok() {
            return Err(Error::Refused(format!(
                "request {} has changed since it was approved",
                req.id
            )));
        }
        op.check_args(&req.args)?;
        match op.kind {
            Kind::SecretRead => self.secret_read(op, req),
            Kind::SecretList => self.secret_list(),
            Kind::Command => self.command(op, req, payloads),
            Kind::Http => self.http(op, req, payloads),
            Kind::RootRun => Err(Error::Refused(
                "a root run goes through the root helper, not the executor".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gate_core::catalogue::Catalogue;
    use gate_core::plugin::ItemInfo;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    struct Fixed;
    impl SecretBackend for Fixed {
        fn name(&self) -> &'static str {
            "fixed"
        }
        fn get(&self, r: &SecretRef) -> Result<String> {
            match (r.item.as_str(), r.field.as_str()) {
                ("api", "password") => Ok("tok/en+42 value".into()),
                ("db", "password") => Ok("pg-pass-77".into()),
                ("db", "username") => Ok("alice".into()),
                _ => Err(Error::NotFound(format!("{}/{}", r.item, r.field))),
            }
        }
        fn list(&self) -> Result<Vec<ItemInfo>> {
            Ok(vec![
                ItemInfo {
                    name: "db".into(),
                    fields: vec!["password".into()],
                },
                ItemInfo {
                    name: "api".into(),
                    fields: vec!["password".into()],
                },
            ])
        }
        fn check(&self) -> Result<String> {
            Ok("fixed".into())
        }
    }

    fn catalogue(extra: &str) -> Catalogue {
        Catalogue::parse(&format!(
            "{}\n{extra}",
            gate_core::catalogue::DEFAULT_CATALOGUE
        ))
        .unwrap()
    }

    fn request(op: &Operation, args: &[(&str, &str)]) -> Request {
        let mut r = Request {
            id: ids::request_id(),
            operation: op.name.clone(),
            kind: op.kind,
            client: "ci".into(),
            registration: "0123456789abcdef".into(),
            tier: "agent".into(),
            args: args
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            reason: "test".into(),
            host: None,
            plan: String::new(),
            policy: Default::default(),
            payloads: vec![],
            created: gate_core::now(),
            expires: gate_core::now() + 3600,
            state: State::Approved,
            approvals: vec![],
            rejected_by: None,
            outcome: None,
            digest: String::new(),
            delivery: None,
            grant: None,
        };
        r.digest = r.compute_digest();
        r
    }

    fn executor() -> (tempfile::TempDir, LocalExecutor) {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = d.path().to_path_buf();
        (d, LocalExecutor::new(&cfg, Arc::new(Fixed)))
    }

    #[test]
    fn secret_read_returns_the_value_and_says_nothing_else() {
        let (_d, x) = executor();
        let c = catalogue("");
        let op = c.operation("secret.get").unwrap();
        let req = request(op, &[("item", "db"), ("field", "username")]);
        let (state, o, out) = x.execute(&req, op, &BTreeMap::new()).unwrap();
        assert_eq!(out, "alice");
        assert_eq!(o.summary, "1 value returned");
        assert_eq!(o.exit, None);
        assert_eq!(state, State::Done);
        let req = request(op, &[("item", "db")]);
        assert_eq!(
            x.execute(&req, op, &BTreeMap::new()).unwrap().2,
            "pg-pass-77"
        );
    }

    #[test]
    fn secret_read_by_the_operations_secrets() {
        let (_d, x) = executor();
        let c = catalogue(
            r#"
[[operation]]
name = "db.password"
kind = "secret-read"
[operation.secrets.pw]
item = "db"

[[operation]]
name = "db.pick"
kind = "secret-read"
[operation.secrets.pw]
item = "db"
[operation.secrets.user]
item = "db"
field = "username"
[operation.args.name]
pattern = "pw|user"
"#,
        );
        let op = c.operation("db.password").unwrap();
        let (_, _, out) = x.execute(&request(op, &[]), op, &BTreeMap::new()).unwrap();
        assert_eq!(out, "pg-pass-77");
        let op = c.operation("db.pick").unwrap();
        let (_, _, out) = x
            .execute(&request(op, &[("name", "user")]), op, &BTreeMap::new())
            .unwrap();
        assert_eq!(out, "alice");
        assert!(x.execute(&request(op, &[]), op, &BTreeMap::new()).is_err());
    }

    #[test]
    fn secret_list_returns_names_only() {
        let (_d, x) = executor();
        let c = catalogue("");
        let op = c.operation("secret.list").unwrap();
        let (state, o, out) = x.execute(&request(op, &[]), op, &BTreeMap::new()).unwrap();
        assert_eq!(out, "api\ndb\n");
        assert_eq!(o.summary, "2 item names");
        assert_eq!(state, State::Done);
    }

    #[test]
    fn refuses_unapproved_changed_or_mismatched_requests() {
        let (_d, x) = executor();
        let c = catalogue("");
        let op = c.operation("secret.get").unwrap();
        let mut req = request(op, &[("item", "db")]);
        req.state = State::Pending;
        assert!(matches!(
            x.execute(&req, op, &BTreeMap::new()),
            Err(Error::Refused(_))
        ));
        let mut req = request(op, &[("item", "db")]);
        req.args.insert("item".into(), "api".into());
        assert!(matches!(
            x.execute(&req, op, &BTreeMap::new()),
            Err(Error::Refused(_))
        ));
        let other = c.operation("secret.list").unwrap();
        let req = request(op, &[("item", "db")]);
        assert!(x.execute(&req, other, &BTreeMap::new()).is_err());
        let root = c.operation("root.run").unwrap();
        let req = request(root, &[]);
        assert!(matches!(
            x.execute(&req, root, &BTreeMap::new()),
            Err(Error::Refused(_))
        ));
        // Arguments are checked again against the operation.
        let req = request(op, &[("item", "db"), ("field", "a/b")]);
        assert!(x.execute(&req, op, &BTreeMap::new()).is_err());
    }

    const COMMAND_OPS: &str = r#"
[[operation]]
name = "db.dump"
kind = "command"
argv = ["/bin/sh", "-c", "echo user=$DB_USER pass=$DB_PASS table=$1 b64=$(printf %s \"$DB_PASS\" | base64); cat payload.txt; echo \"$1\" {not_an_arg}", "sh", "{table}"]
[operation.secrets.DB_PASS]
item = "db"
[operation.secrets.DB_USER]
item = "db"
field = "username"
[operation.args.table]
pattern = "[a-z_]+"

[[operation]]
name = "argv.only"
kind = "command"
argv = ["/bin/echo", "{first}", "{second}", "{third}"]
[operation.args.first]
pattern = ".*"
[operation.args.second]
pattern = ".*"
[operation.args.third]
pattern = ".*"

[[operation]]
name = "slow"
kind = "command"
argv = ["/bin/sh", "-c", "echo started; sleep 30"]

[[operation]]
name = "loud"
kind = "command"
argv = ["/bin/sh", "-c", "head -c 2000000 /dev/zero | tr '\\0' a; echo; echo pg-pass-77"]
[operation.secrets.DB_PASS]
item = "db"
"#;

    #[test]
    fn command_substitutes_arguments_passes_secrets_in_the_environment_and_masks() {
        let (d, x) = executor();
        let c = catalogue(COMMAND_OPS);
        let op = c.operation("db.dump").unwrap();
        let req = request(op, &[("table", "users")]);
        let payloads: BTreeMap<_, _> =
            [("payload.txt".to_string(), b"from payload\n".to_vec())].into();
        let (state, o, out) = x.execute(&req, op, &payloads).unwrap();
        assert_eq!(o.exit, Some(0), "{out}");
        assert_eq!(o.summary, "exit 0");
        assert_eq!(state, State::Done);
        // Every secret the run touched is masked, the username too.
        assert!(out.contains("user=[masked]"), "{out}");
        assert!(out.contains("pass=[masked]"), "{out}");
        assert!(out.contains("b64=[masked]"), "{out}");
        assert!(out.contains("table=users"));
        assert!(out.contains("from payload"));
        // Braces that name no argument stay as written; the shell gets the value as an operand,
        // never inside its script.
        assert!(out.contains("users {not_an_arg}"), "{out}");
        assert!(!out.contains("pg-pass-77"));
        // The work directory is gone.
        assert_eq!(std::fs::read_dir(d.path().join("work")).unwrap().count(), 0);
    }

    #[test]
    fn command_argv_drops_absent_whole_placeholders_and_never_rescans_values() {
        let c = catalogue(COMMAND_OPS);
        let op = c.operation("argv.only").unwrap();
        let args: BTreeMap<_, _> = [
            ("first".to_string(), "{second}".to_string()),
            ("third".to_string(), "x y".to_string()),
        ]
        .into();
        assert_eq!(
            op.command_argv(&args).unwrap(),
            vec!["/bin/echo", "{second}", "x y"]
        );
    }

    #[test]
    fn command_refuses_a_value_the_program_would_read_as_an_option() {
        let (_d, x) = executor();
        let c = catalogue(COMMAND_OPS);
        let op = c.operation("argv.only").unwrap();
        for slot in ["first", "second", "third"] {
            let req = request(op, &[(slot, "-n")]);
            assert!(matches!(
                x.execute(&req, op, &BTreeMap::new()),
                Err(Error::Refused(_))
            ));
        }
    }

    /// An inert adapter: a shell that prints each operand it gets in brackets, then the
    /// environment vault-gate gave it.
    const ADAPTER: &str = r#"
[[operation]]
name = "adapter"
kind = "command"
argv = ["/bin/sh", "-c", "for a; do printf '[%s]' \"$a\"; done; echo; /usr/bin/env | /usr/bin/sort", "sh", "fixed", "{a}", "{b}"]
[operation.secrets.DB_PASS]
item = "db"
[operation.args.a]
pattern = ".*"
[operation.args.b]
pattern = ".*"
"#;

    #[test]
    fn command_runs_the_fixed_program_with_operands_in_place_and_the_fixed_environment() {
        let (d, x) = executor();
        let c = catalogue(ADAPTER);
        let op = c.operation("adapter").unwrap();
        let req = request(op, &[("a", "x y;$(id)"), ("b", "{a}")]);
        let (state, o, out) = x.execute(&req, op, &BTreeMap::new()).unwrap();
        assert_eq!((state, o.exit), (State::Done, Some(0)), "{out}");
        let mut lines = out.lines();
        // Each value is one whole operand, in its slot, never split or expanded.
        assert_eq!(lines.next(), Some("[fixed][x y;$(id)][{a}]"));
        let env: Vec<&str> = lines.collect();
        let work = d.path().join("work");
        let home = env.iter().find_map(|l| l.strip_prefix("HOME=")).unwrap();
        assert!(
            home.starts_with(&format!("{}/{}-", work.display(), req.id)),
            "{home}"
        );
        // Besides HOME, only what vault-gate set, and what a shell sets for itself.
        let shell_own = ["HOME", "PWD", "OLDPWD", "SHLVL", "_"];
        assert_eq!(
            env.iter()
                .filter(|l| !shell_own.iter().any(|n| l.starts_with(&format!("{n}="))))
                .copied()
                .collect::<Vec<_>>(),
            vec![
                "DB_PASS=[masked]",
                "LANG=C.UTF-8",
                &format!("PATH={COMMAND_PATH}"),
                &format!("VAULT_GATE_REQUEST={}", req.id),
            ]
        );
    }

    #[test]
    fn a_secret_never_replaces_the_fixed_environment() {
        let (_d, x) = executor();
        let c = catalogue(ADAPTER);
        // The catalogue refuses a secret named like a variable vault-gate sets; the executor
        // refuses it too for an operation that skipped the catalogue's checks, and runs nothing.
        for name in COMMAND_ENV {
            let text = ADAPTER.replace("secrets.DB_PASS", &format!("secrets.{name}"));
            assert!(Catalogue::parse(&format!("[policy.default]\n{text}")).is_err());
            let mut op = c.operation("adapter").unwrap().clone();
            let r = op.secrets.remove("DB_PASS").unwrap();
            op.secrets.insert(name.to_string(), r);
            let req = request(&op, &[("a", "x")]);
            let e = x.execute(&req, &op, &BTreeMap::new()).unwrap_err();
            assert!(matches!(e, Error::Invalid(_)), "{name}: {e}");
        }
    }

    #[test]
    fn command_is_killed_at_its_timeout() {
        let (_d, x) = executor();
        let x = x.with_timeouts(Duration::from_secs(1), HTTP_TIMEOUT);
        let c = catalogue(COMMAND_OPS);
        let op = c.operation("slow").unwrap();
        let (state, o, out) = x.execute(&request(op, &[]), op, &BTreeMap::new()).unwrap();
        assert_eq!(o.summary, "killed at the 1 s timeout");
        assert_eq!(state, State::Failed);
        assert!(out.contains("started"));
    }

    #[test]
    fn command_output_is_capped_at_one_mib() {
        let (_d, x) = executor();
        let c = catalogue(COMMAND_OPS);
        let op = c.operation("loud").unwrap();
        let (_, o, out) = x.execute(&request(op, &[]), op, &BTreeMap::new()).unwrap();
        assert!(o.summary.ends_with("output cut at 1 MiB"), "{}", o.summary);
        assert!(out.len() <= OUTPUT_CAP + 64);
        assert!(out.ends_with("[output cut at 1 MiB]\n"));
    }

    /// The request line, the headers and the body a mock server received.
    type Seen = (String, Vec<String>, Vec<u8>);

    /// A one-shot HTTP server on 127.0.0.1: returns its URL and a channel with the raw request.
    fn mock(response: Vec<u8>) -> (String, mpsc::Receiver<Seen>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut headers = Vec::new();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end().to_string();
                if h.is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                headers.push(h);
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let mut s = s;
            s.write_all(&response).unwrap();
            tx.send((line.trim_end().to_string(), headers, body))
                .unwrap();
        });
        (url, rx)
    }

    fn http_ops(url: &str) -> Catalogue {
        catalogue(&format!(
            r#"
[[operation]]
name = "api.call"
kind = "http"
method = "post"
url = "{url}/v1/items/{{item}}?q={{query}}&key={{token}}"
header = {{ Authorization = "Bearer {{token}}", Accept = "application/json" }}
[operation.secrets.token]
item = "api"
[operation.args.item]
pattern = ".+"
[operation.args.query]
pattern = ".*"
"#
        ))
    }

    #[test]
    fn http_builds_the_exact_request_and_masks_the_response() {
        let (_d, x) = executor();
        let body = "echo: tok/en+42 value and dG9rL2VuKzQyIHZhbHVl";
        let resp = format!(
            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (url, rx) = mock(resp.into_bytes());
        let c = http_ops(&url);
        let op = c.operation("api.call").unwrap();
        let req = request(op, &[("item", "a b/c?"), ("query", "x&y=z")]);
        let payloads: BTreeMap<_, _> = [("body".to_string(), b"{\"k\":1}".to_vec())].into();
        let (state, o, out) = x.execute(&req, op, &payloads).unwrap();
        let (line, headers, sent) = rx.recv().unwrap();
        assert_eq!(
            line,
            "POST /v1/items/a%20b%2Fc%3F?q=x%26y%3Dz&key=tok%2Fen%2B42%20value HTTP/1.1"
        );
        assert!(
            headers
                .iter()
                .any(|h| h == "authorization: Bearer tok/en+42 value"
                    || h == "Authorization: Bearer tok/en+42 value"),
            "{headers:?}"
        );
        assert!(
            headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case("accept: application/json"))
        );
        assert_eq!(sent, b"{\"k\":1}");
        assert_eq!((state, o.exit), (State::Done, Some(201)));
        assert_eq!(o.summary, "HTTP 201");
        assert_eq!(out, "echo: [masked] and [masked]");
    }

    #[test]
    fn http_request_building_refuses_bad_templates() {
        let c = catalogue(
            r#"
[[operation]]
name = "unknown.name"
kind = "http"
url = "https://example.com/{nope}"

[[operation]]
name = "both"
kind = "http"
url = "https://example.com/{t}"
[operation.args.t]
pattern = ".*"
[operation.secrets.t]
item = "api"
"#,
        );
        let none = BTreeMap::new();
        // The catalogue refuses this url; the executor does too, for an operation that skipped
        // the catalogue's checks.
        let mut bad = c.operation("unknown.name").unwrap().clone();
        bad.url = "ftp://example.com/x".into();
        assert!(build_http(&bad, &none, &none, None).is_err());
        assert!(build_http(c.operation("unknown.name").unwrap(), &none, &none, None).is_err());
        let secrets: BTreeMap<_, _> = [("t".to_string(), "v".to_string())].into();
        assert!(build_http(c.operation("both").unwrap(), &none, &secrets, None).is_err());
        let call = build_http(&bad, &none, &none, None);
        assert!(call.unwrap_err().to_string().contains("https://"));
        // A POST with no body payload sends an empty body, not a chunked one.
        let post = http_ops("https://example.com");
        let op = post.operation("api.call").unwrap();
        let args: BTreeMap<_, _> = [("item".to_string(), "x".to_string())].into();
        let secrets: BTreeMap<_, _> = [("token".to_string(), "t".to_string())].into();
        let call = build_http(op, &args, &secrets, None).unwrap();
        assert_eq!(call.method, "POST");
        assert_eq!(call.url, "https://example.com/v1/items/x?q=&key=t");
        assert_eq!(call.body, Some(Vec::new()));
        assert_eq!(
            call.headers,
            vec![
                ("Accept".to_string(), "application/json".to_string()),
                ("Authorization".to_string(), "Bearer t".to_string())
            ]
        );
    }

    /// An operation whose host and port come from arguments, at the scope `scope`.
    fn scoped(scope: &str) -> String {
        format!(
            r#"
[[operation]]
name = "api.scoped"
kind = "http"
destination = "{scope}"
url = "http://{{host}}:{{port}}/v1"
header = {{ Authorization = "Bearer {{token}}" }}
[operation.secrets.token]
item = "api"
[operation.args.host]
pattern = ".*"
[operation.args.port]
pattern = ".*"
"#
        )
    }

    #[test]
    fn http_takes_its_host_from_arguments_only_as_far_as_its_scope_allows() {
        let (_d, x) = executor();
        let (url, rx) =
            mock(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        let port = url.rsplit(':').next().unwrap().to_string();
        // At "host" and "origin" the catalogue refuses a host placeholder, and the executor
        // refuses it too for an operation that skipped the catalogue's checks: nothing is sent.
        for scope in ["host", "origin"] {
            let text = scoped(scope);
            assert!(Catalogue::parse(&format!("[policy.default]\n{text}")).is_err());
            let mut op = catalogue(&scoped("any"))
                .operation("api.scoped")
                .unwrap()
                .clone();
            op.destination = if scope == "host" {
                gate_core::catalogue::DestinationScope::Host
            } else {
                gate_core::catalogue::DestinationScope::Origin
            };
            let req = request(&op, &[("host", "127.0.0.1"), ("port", &port)]);
            assert!(x.execute(&req, &op, &BTreeMap::new()).is_err(), "{scope}");
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        // At "any" the arguments pick the host and port, but plain http still goes only to this
        // host's loopback, and a value cannot smuggle a user name, a path or another port in.
        let c = catalogue(&scoped("any"));
        let op = c.operation("api.scoped").unwrap();
        for (host, p) in [
            ("192.0.2.10", port.as_str()),
            ("evil.example@127.0.0.1", port.as_str()),
            ("127.0.0.1/x", port.as_str()),
            ("127.0.0.1", "80:81"),
            ("", port.as_str()),
        ] {
            let req = request(op, &[("host", host), ("port", p)]);
            // Refused before any connection, not a failed one.
            let e = x.execute(&req, op, &BTreeMap::new()).unwrap_err();
            assert!(matches!(e, Error::Invalid(_)), "{host}:{p}: {e}");
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        let req = request(op, &[("host", "127.0.0.1"), ("port", &port)]);
        let (state, o, _) = x.execute(&req, op, &BTreeMap::new()).unwrap();
        assert_eq!((state, o.exit), (State::Done, Some(200)));
        assert_eq!(rx.recv().unwrap().0, "GET /v1 HTTP/1.1");
    }

    #[test]
    fn plain_http_to_another_host_needs_the_operations_opt_in() {
        let text = |opt: &str| {
            format!(
                "[policy.default]\n[[operation]]\nname = \"x\"\nkind = \"http\"\nurl = \"http://192.0.2.10/v1\"\n{opt}\n"
            )
        };
        assert!(Catalogue::parse(&text("")).is_err());
        let c = Catalogue::parse(&text("plain_http = true")).unwrap();
        let call = build_http(
            c.operation("x").unwrap(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(call.url, "http://192.0.2.10/v1");
        assert_eq!(call.destination.loopback, None);
    }

    #[test]
    fn http_goes_through_the_operations_own_proxy_and_never_for_loopback() {
        let (_d, x) = executor();
        // A proxy that records the first line it gets and closes.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = proxy.local_addr().unwrap();
        let (ptx, prx) = mpsc::channel();
        std::thread::spawn(move || {
            let (s, _) = proxy.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(s).read_line(&mut line);
            let _ = ptx.send(line);
        });
        let c = catalogue(&format!(
            r#"
[[operation]]
name = "via.proxy"
kind = "http"
destination = "origin"
url = "https://api.example.com/v1"
proxy = "http://{addr}"
"#
        ));
        let op = c.operation("via.proxy").unwrap();
        // The proxy answers nothing, so the call fails, but it went there and nowhere else.
        assert!(x.execute(&request(op, &[]), op, &BTreeMap::new()).is_err());
        let line = prx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(line.trim_end(), "CONNECT api.example.com:443 HTTP/1.1");
        // This host's loopback is reached directly, at any scope: the request goes to the
        // server there and the proxy gets no connection.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = proxy.local_addr().unwrap();
        for scope in ["origin", "any"] {
            let (url, rx) = mock(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec());
            let port = url.rsplit(':').next().unwrap().to_string();
            let (url, args, decl) = match scope {
                "origin" => (format!("http://localhost:{port}/v1"), vec![], ""),
                _ => (
                    "http://{h}:{p}/v1".to_string(),
                    vec![("h", "127.0.0.1"), ("p", port.as_str())],
                    "[operation.args.h]\npattern = \"[0-9.]+\"\n[operation.args.p]\npattern = \"[0-9]+\"\n",
                ),
            };
            let c = catalogue(&format!(
                "[[operation]]\nname = \"local.via.proxy\"\nkind = \"http\"\ndestination = \"{scope}\"\nurl = \"{url}\"\nproxy = \"http://{addr}\"\n{decl}"
            ));
            let op = c.operation("local.via.proxy").unwrap();
            let (_, o, _) = x
                .execute(&request(op, &args), op, &BTreeMap::new())
                .unwrap();
            assert_eq!(o.exit, Some(204), "{scope}");
            assert_eq!(rx.recv().unwrap().0, "GET /v1 HTTP/1.1", "{scope}");
        }
        proxy.set_nonblocking(true).unwrap();
        assert!(proxy.accept().is_err(), "the proxy got a connection");
        for proxy in [
            "socks5://127.0.0.1:1080",
            "http://user@127.0.0.1:3128",
            "http://127.0.0.1",
            "http://127.0.0.1:3128/x",
        ] {
            let text = format!(
                "[policy.default]\n[[operation]]\nname = \"x\"\nkind = \"http\"\nurl = \"https://api.example.com\"\nproxy = \"{proxy}\"\n"
            );
            assert!(Catalogue::parse(&text).is_err(), "{proxy}");
        }
    }

    /// Set in the child run of [`http_ignores_a_proxy_the_environment_names`] to the mock
    /// destination's URL.
    const PROXY_CHILD: &str = "VAULT_GATE_TEST_PROXY_CHILD";

    #[test]
    fn http_ignores_a_proxy_the_environment_names() {
        if let Some(url) = std::env::var_os(PROXY_CHILD) {
            // The child, with every proxy variable set: the call reaches the destination.
            let (_d, x) = executor();
            let c = http_ops(url.to_str().unwrap());
            let op = c.operation("api.call").unwrap();
            let req = request(op, &[("item", "x"), ("query", "")]);
            let (state, o, out) = x.execute(&req, op, &BTreeMap::new()).unwrap();
            assert_eq!((state, o.exit), (State::Done, Some(200)), "{out}");
            return;
        }
        let (url, rx) =
            mock(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        // A proxy that records what reaches it and answers nothing.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let (ptx, prx) = mpsc::channel();
        std::thread::spawn(move || {
            for s in proxy.incoming() {
                let mut line = String::new();
                let _ = BufReader::new(s.unwrap()).read_line(&mut line);
                if ptx.send(line).is_err() {
                    return;
                }
            }
        });
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "exec::tests::http_ignores_a_proxy_the_environment_names",
            ])
            .env(PROXY_CHILD, &url)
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
            child.env(name, &proxy_url);
        }
        let ran = child.output().unwrap();
        let (line, headers, _) = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the destination received nothing");
        assert!(line.starts_with("POST /v1/items/x?"), "{line}");
        assert!(
            headers
                .iter()
                .any(|h| h.ends_with("Bearer tok/en+42 value"))
        );
        assert!(
            ran.status.success(),
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        assert_eq!(prx.try_recv().ok(), None, "the proxy received a request");
    }

    #[test]
    fn a_destination_resolves_only_to_itself_and_loopback_is_never_looked_up() {
        use ureq::unversioned::resolver::Resolver;
        let resolve = |url: &str, uri: &str| {
            let c = http_ops(url);
            let d = c
                .operation("api.call")
                .unwrap()
                .http_template()
                .unwrap()
                .destination(&BTreeMap::new())
                .unwrap();
            Pinned::new(&d)
                .resolve(
                    &uri.parse().unwrap(),
                    &ureq::config::Config::default(),
                    Default::default(),
                )
                .map(|a| a.to_vec())
        };
        let v4: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let v6: SocketAddr = "[::1]:9".parse().unwrap();
        assert_eq!(
            resolve("http://localhost:9", "http://localhost:9/v1").unwrap(),
            vec![v4, v6]
        );
        assert_eq!(
            resolve("http://[::1]:9", "http://[::1]:9/v1").unwrap(),
            vec![v6]
        );
        // Any other scheme or authority (a proxy's, a redirect's) is refused.
        for uri in [
            "http://127.0.0.1:9/v1",
            "http://localhost:10/v1",
            "https://localhost:9/v1",
            "http://proxy.example.com:3128/",
        ] {
            assert!(resolve("http://localhost:9", uri).is_err(), "{uri}");
        }
        assert!(resolve("https://api.example.com", "https://other.example.com/").is_err());
    }

    #[test]
    fn http_reaches_localhost_on_its_loopback_address() {
        let (_d, x) = executor();
        let (url, rx) = mock(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec());
        let c = http_ops(&url.replace("127.0.0.1", "localhost"));
        let op = c.operation("api.call").unwrap();
        let req = request(op, &[("item", "x"), ("query", "")]);
        let (state, o, _) = x.execute(&req, op, &BTreeMap::new()).unwrap();
        assert_eq!((state, o.exit), (State::Done, Some(204)));
        assert!(rx.recv().unwrap().0.starts_with("POST /v1/items/x?"));
    }

    /// A status outside 2xx is a failed call, its body still the output.
    #[test]
    fn http_outside_2xx_fails_with_its_body() {
        let (_d, x) = executor();
        let (url, _rx) = mock(
            b"HTTP/1.1 503 Busy\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_vec(),
        );
        let c = http_ops(&url);
        let op = c.operation("api.call").unwrap();
        let req = request(op, &[("item", "x"), ("query", "")]);
        let (state, o, out) = x.execute(&req, op, &BTreeMap::new()).unwrap();
        assert_eq!(
            (state, o.exit, out.as_str()),
            (State::Failed, Some(503), "busy")
        );
    }

    #[test]
    fn http_body_is_capped_and_errors_are_masked() {
        let (_d, x) = executor();
        let big = "z".repeat(OUTPUT_CAP + 10);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        );
        let (url, _rx) = mock(resp.into_bytes());
        let c = http_ops(&url);
        let op = c.operation("api.call").unwrap();
        let req = request(op, &[("item", "x"), ("query", "")]);
        let (state, o, out) = x.execute(&req, op, &BTreeMap::new()).unwrap();
        assert_eq!(o.summary, "HTTP 200; body cut at 1 MiB");
        assert_eq!(state, State::Done);
        assert!(out.ends_with("[body cut at 1 MiB]\n"));
        // Nothing listens here: the error names the URL with the secret masked.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = format!("http://{}", l.local_addr().unwrap());
        drop(l);
        let c = http_ops(&dead);
        let op = c.operation("api.call").unwrap();
        let req = request(op, &[("item", "x"), ("query", "")]);
        let e = x
            .execute(&req, op, &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(!e.contains("tok/en") && !e.contains("tok%2Fen"), "{e}");
    }
}
