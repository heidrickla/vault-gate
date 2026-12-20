//! The client side: `vault-gate client request|status|result|withdraw` over HTTPS with a
//! token and a pinned CA, and `vault-gate ssh-entry`, which an SSH forced command runs to
//! forward the same calls to the server's unix socket.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};
use gate_core::{Error, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Scripts for root runs are capped by the server at 256 KiB.
pub const MAX_SCRIPT: u64 = 256 * 1024;
const TERMINAL: &[&str] = &["done", "failed", "rejected", "withdrawn", "expired"];

/// `~/.config/vault-gate/client.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientConfig {
    pub url: String,
    pub token: String,
    /// The server's CA certificate (PEM); only it is trusted.
    pub ca_file: PathBuf,
    /// A client certificate (PEM) from `clients add --transport mtls`, sent when the server
    /// asks for one. Needs `key_file`.
    pub cert_file: PathBuf,
    /// The client certificate's private key (PEM, mode 0600).
    pub key_file: PathBuf,
    /// An `http://host:port` proxy to reach the server through. Empty means direct; a server on
    /// this host's loopback is always reached directly, and no proxy is taken from the
    /// environment.
    pub proxy: String,
}

impl ClientConfig {
    pub fn default_path() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("VAULT_GATE_CLIENT_CONFIG") {
            return Some(p.into());
        }
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("vault-gate").join("client.toml"))
    }

    /// Read the file (if any), then let the environment override it.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut c = match path {
            Some(p) => match gate_core::fsio::read_capped(p, 64 * 1024)? {
                Some(b) => {
                    let text = String::from_utf8(b)
                        .map_err(|_| Error::Invalid(format!("{} is not text", p.display())))?;
                    let c: ClientConfig = toml::from_str(&text)
                        .map_err(|e| Error::Invalid(format!("{}: {e}", p.display())))?;
                    if !c.token.is_empty() {
                        use std::os::unix::fs::MetadataExt;
                        let mode = std::fs::metadata(p).map(|m| m.mode()).unwrap_or(0);
                        if mode & 0o077 != 0 {
                            return Err(Error::Refused(format!(
                                "{} holds a token and is readable by others; chmod 600 it",
                                p.display()
                            )));
                        }
                    }
                    c
                }
                None => ClientConfig::default(),
            },
            None => ClientConfig::default(),
        };
        if let Ok(u) = std::env::var("VAULT_GATE_URL") {
            c.url = u;
        }
        if let Ok(t) = std::env::var("VAULT_GATE_TOKEN") {
            c.token = t;
        }
        if let Some(p) = std::env::var_os("VAULT_GATE_CERT") {
            c.cert_file = p.into();
        }
        if let Some(p) = std::env::var_os("VAULT_GATE_KEY") {
            c.key_file = p.into();
        }
        if c.cert_file.as_os_str().is_empty() != c.key_file.as_os_str().is_empty() {
            return Err(Error::Invalid(
                "a client certificate needs both cert_file and key_file".into(),
            ));
        }
        gate_core::catalogue::proxy_authority("the client's proxy", &c.proxy)?;
        if c.url.is_empty() {
            c.url = "https://localhost:8443".into();
        }
        if c.ca_file.as_os_str().is_empty() {
            let installed = Path::new(crate::setup::plan::PUBLIC_CA);
            if installed.is_file() {
                c.ca_file = installed.into();
            }
        }
        c.url = c.url.trim_end_matches('/').to_string();
        Ok(c)
    }
}

/// `key=value` arguments; each key once.
pub fn parse_args(kvs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for kv in kvs {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| Error::Invalid(format!("arguments are key=value, not {kv:?}")))?;
        if !gate_core::ids::is_name(k) {
            return Err(Error::Invalid(format!("bad argument name {k:?}")));
        }
        if out.insert(k.to_string(), v.to_string()).is_some() {
            return Err(Error::Invalid(format!("argument {k} is given twice")));
        }
    }
    Ok(out)
}

/// The JSON body of `POST /api/v1/requests`.
pub fn build_request(
    operation: &str,
    kvs: &[String],
    reason: &str,
    host: Option<&str>,
    script: Option<&str>,
) -> Result<Value> {
    if !gate_core::ids::is_name(operation) {
        return Err(Error::Invalid(format!("bad operation name {operation:?}")));
    }
    if reason.len() > gate_core::request::MAX_REASON {
        return Err(Error::Invalid(format!(
            "the reason is longer than {} bytes",
            gate_core::request::MAX_REASON
        )));
    }
    let mut body = json!({
        "operation": operation,
        "args": parse_args(kvs)?,
        "reason": reason,
        "host": host,
    });
    if let Some(s) = script {
        body["script"] = json!(s);
    }
    Ok(body)
}

/// Read a script from a file or `-` for stdin, capped at 256 KiB.
pub fn read_script(path: &str) -> Result<String> {
    let mut buf = Vec::new();
    if path == "-" {
        std::io::stdin()
            .take(MAX_SCRIPT + 1)
            .read_to_end(&mut buf)
            .map_err(|e| Error::Io(format!("stdin: {e}")))?;
    } else {
        buf = gate_core::fsio::read_capped(Path::new(path), MAX_SCRIPT)?
            .ok_or_else(|| Error::NotFound(path.to_string()))?;
    }
    if buf.len() as u64 > MAX_SCRIPT {
        return Err(Error::Invalid("the script is larger than 256 KiB".into()));
    }
    String::from_utf8(buf).map_err(|_| Error::Invalid("the script is not UTF-8 text".into()))
}

fn check_id(id: &str) -> Result<()> {
    if gate_core::ids::is_request_id(id) {
        Ok(())
    } else {
        Err(Error::Invalid(format!("{id:?} is not a request id")))
    }
}

/// How a call reaches the server.
pub trait Transport {
    /// Send `method path` with an optional JSON body; returns the status and the JSON answer.
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)>;
}

/// HTTPS (or HTTP on localhost behind a proxy) with a bearer token and a pinned CA.
pub struct Https {
    agent: ureq::Agent,
    base: String,
    token: Zeroizing<String>,
}

impl Https {
    pub fn new(c: &ClientConfig) -> Result<Self> {
        let mut tls = ureq::tls::TlsConfig::builder();
        if !c.ca_file.as_os_str().is_empty() {
            let pem = std::fs::read(&c.ca_file).map_err(|e| Error::io(c.ca_file.display(), e))?;
            let certs: Vec<_> = ureq::tls::parse_pem(&pem)
                .filter_map(|i| match i {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                    _ => None,
                })
                .collect();
            if certs.is_empty() {
                return Err(Error::Invalid(format!(
                    "{} holds no certificate",
                    c.ca_file.display()
                )));
            }
            tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&certs));
        }
        if !c.cert_file.as_os_str().is_empty() {
            tls = tls.client_cert(Some(client_cert(&c.cert_file, &c.key_file)?));
        }
        let proxy = gate_core::catalogue::proxy_authority("the client's proxy", &c.proxy)?;
        let proxy = gate_core::catalogue::proxy_for(proxy.as_deref(), &c.url)
            .map(|a| {
                ureq::Proxy::new(&format!("http://{a}"))
                    .map_err(|e| Error::Invalid(format!("the client's proxy {a}: {e}")))
            })
            .transpose()?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            // Set always: left unset, ureq takes a proxy from ALL_PROXY, HTTPS_PROXY or
            // HTTP_PROXY.
            .proxy(proxy)
            .tls_config(tls.build())
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(330)))
            .build()
            .into();
        Ok(Self {
            agent,
            base: c.url.clone(),
            token: Zeroizing::new(c.token.clone()),
        })
    }
}

/// The client certificate chain and its key, from the files `clients add --transport mtls`
/// wrote. A key readable by others is refused, as a readable token file is.
fn client_cert(cert_file: &Path, key_file: &Path) -> Result<ureq::tls::ClientCert> {
    let pem = gate_core::fsio::read_capped(cert_file, 64 * 1024)?
        .ok_or_else(|| Error::NotFound(cert_file.display().to_string()))?;
    let chain: Vec<_> = ureq::tls::parse_pem(&pem)
        .filter_map(|i| match i {
            Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.to_owned()),
            _ => None,
        })
        .collect();
    if chain.is_empty() {
        return Err(Error::Invalid(format!(
            "{} holds no certificate",
            cert_file.display()
        )));
    }
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(key_file)
            .map_err(|e| Error::io(key_file.display(), e))?
            .mode();
        if mode & 0o077 != 0 {
            return Err(Error::Refused(format!(
                "{} is a private key readable by others; chmod 600 it",
                key_file.display()
            )));
        }
    }
    let key_pem = Zeroizing::new(
        gate_core::fsio::read_capped(key_file, 64 * 1024)?
            .ok_or_else(|| Error::NotFound(key_file.display().to_string()))?,
    );
    let key = ureq::tls::parse_pem(&key_pem)
        .find_map(|i| match i {
            Ok(ureq::tls::PemItem::PrivateKey(k)) => Some(k.to_owned()),
            _ => None,
        })
        .ok_or_else(|| Error::Invalid(format!("{} holds no private key", key_file.display())))?;
    Ok(ureq::tls::ClientCert::new_with_certs(&chain, key))
}

impl Transport for Https {
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        let url = format!("{}{path}", self.base);
        let auth = format!("Bearer {}", self.token.as_str());
        let res = match (method, body) {
            ("POST", Some(b)) => {
                let mut r = self.agent.post(&url);
                if !self.token.is_empty() {
                    r = r.header("Authorization", &auth);
                }
                r.send_json(b)
            }
            ("DELETE", _) => {
                let mut r = self.agent.delete(&url);
                if !self.token.is_empty() {
                    r = r.header("Authorization", &auth);
                }
                r.call()
            }
            _ => {
                let mut r = self.agent.get(&url);
                if !self.token.is_empty() {
                    r = r.header("Authorization", &auth);
                }
                r.call()
            }
        };
        let mut res = res.map_err(|e| Error::Backend(format!("{url}: {e}")))?;
        let status = res.status().as_u16();
        let text = res
            .body_mut()
            .with_config()
            .limit(32 * 1024 * 1024)
            .read_to_string()
            .map_err(|e| Error::Backend(format!("{url}: {e}")))?;
        Ok((
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        ))
    }
}

/// The server's unix socket, with the client's name and registration in the headers only that
/// socket trusts.
pub struct Socket {
    pub path: PathBuf,
    pub client: String,
    /// The registration id from the forced command's `--id`.
    pub registration: String,
}

impl Transport for Socket {
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        let mut s =
            UnixStream::connect(&self.path).map_err(|e| Error::io(self.path.display(), e))?;
        s.set_read_timeout(Some(Duration::from_secs(330))).ok();
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let req = http_request(method, path, &self.client, &self.registration, &payload);
        s.write_all(req.as_bytes())
            .map_err(|e| Error::io(self.path.display(), e))?;
        let mut raw = Vec::new();
        s.take(32 * 1024 * 1024 + 65_536)
            .read_to_end(&mut raw)
            .map_err(|e| Error::io(self.path.display(), e))?;
        let (status, body) = parse_response(&raw)?;
        Ok((
            status,
            serde_json::from_slice(&body)
                .unwrap_or(Value::String(String::from_utf8_lossy(&body).into_owned())),
        ))
    }
}

/// An HTTP/1.1 request for the unix socket.
pub fn http_request(
    method: &str,
    path: &str,
    client: &str,
    registration: &str,
    body: &str,
) -> String {
    let mut r = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{}: {client}\r\nAccept: application/json\r\nConnection: close\r\n",
        crate::wire::SOCKET_CLIENT_HEADER
    );
    r.push_str(&format!(
        "{}: {registration}\r\n",
        crate::wire::SOCKET_CLIENT_ID_HEADER
    ));
    if !body.is_empty() {
        r.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    r.push_str("\r\n");
    r.push_str(body);
    r
}

/// Status and body of an HTTP/1.1 response, de-chunked.
pub fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let bad = || Error::Backend("the server's answer is not HTTP".into());
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(bad)?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| bad())?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    let chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    if !chunked {
        return Ok((status, body.to_vec()));
    }
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let eol = rest.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let size_text = std::str::from_utf8(&rest[..eol]).map_err(|_| bad())?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| bad())?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok((status, out));
        }
        if rest.len() < size + 2 {
            return Err(bad());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn error_text(status: u16, v: &Value) -> Error {
    let msg = v
        .get("error")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| v.to_string());
    match status {
        401 | 403 => Error::Refused(format!("{status}: {msg}")),
        404 => Error::NotFound(msg),
        409 => Error::Conflict(msg),
        _ => Error::Backend(format!("{status}: {msg}")),
    }
}

/// File a request; returns the server's answer (`id`, `state`, `url`).
pub fn file(t: &dyn Transport, body: &Value) -> Result<Value> {
    let (status, v) = t.call("POST", "/api/v1/requests", Some(body))?;
    if !(200..300).contains(&status) {
        return Err(error_text(status, &v));
    }
    Ok(v)
}

pub fn status(t: &dyn Transport, id: &str) -> Result<Value> {
    check_id(id)?;
    let (s, v) = t.call("GET", &format!("/api/v1/requests/{id}"), None)?;
    if !(200..300).contains(&s) {
        return Err(error_text(s, &v));
    }
    Ok(v)
}

pub fn withdraw(t: &dyn Transport, id: &str) -> Result<Value> {
    check_id(id)?;
    let (s, v) = t.call("DELETE", &format!("/api/v1/requests/{id}"), None)?;
    if !(200..300).contains(&s) {
        return Err(error_text(s, &v));
    }
    Ok(v)
}

/// Collect the result, long-polling until the request is finished when `wait` is set.
pub fn result(t: &dyn Transport, id: &str, wait: bool) -> Result<Value> {
    check_id(id)?;
    loop {
        let secs = if wait { 300 } else { 0 };
        let (s, v) = t.call(
            "POST",
            &format!("/api/v1/requests/{id}/result"),
            Some(&serde_json::json!({ "wait": secs })),
        )?;
        if !(200..300).contains(&s) {
            return Err(error_text(s, &v));
        }
        let state = v.get("state").and_then(Value::as_str).unwrap_or("done");
        if !wait || TERMINAL.contains(&state) {
            return Ok(v);
        }
    }
}

/// What to print and the exit code for a result. An output this call collected is printed as it
/// is, an empty one too (a command that succeeded and printed nothing); a missing output (null)
/// is not an empty one, and a finished request whose output this call did not get says why.
pub fn present(v: &Value) -> (String, u8) {
    let state = v.get("state").and_then(Value::as_str).unwrap_or("");
    let output = v.get("output").and_then(Value::as_str);
    let exit = v
        .pointer("/outcome/exit")
        .and_then(Value::as_i64)
        .map(|n| n.clamp(0, 255) as u8);
    let mut code = match state {
        "done" => exit.unwrap_or(0),
        "failed" => exit.filter(|n| *n != 0).unwrap_or(1),
        "" | "pending" | "approved" | "running" => 0,
        _ => 1,
    };
    // A finished request whose output this call did not get: say why, and do not exit 0.
    let gone = match v.get("delivery").and_then(Value::as_str) {
        _ if output.is_some() => None,
        Some("collected") => Some("its output was already collected"),
        Some("expired") => Some("nobody collected its output within an hour"),
        Some("lost") => Some("the server restarted before its output was collected"),
        Some("ready") => Some("its output was not handed over; ask for the result again"),
        _ => None,
    };
    if gone.is_some() && code == 0 {
        code = 1;
    }
    let text = if let Some(output) = output {
        if output.is_empty() || output.ends_with('\n') {
            output.to_string()
        } else {
            format!("{output}\n")
        }
    } else {
        let summary = v
            .pointer("/outcome/summary")
            .and_then(Value::as_str)
            .unwrap_or("");
        let line = if summary.is_empty() {
            state.to_string()
        } else {
            format!("{state}: {summary}")
        };
        match gone {
            Some(why) => format!("{line}; {why}\n"),
            None => format!("{line}\n"),
        }
    };
    (text, code)
}

/// The line for standard error beside a failed request's output: the output goes to standard
/// output as the program wrote it, and why the request failed (a timeout, a status) would
/// otherwise be lost. None when the output is not shown or the request did not fail.
pub fn failure_note(v: &Value) -> Option<String> {
    if v.get("state").and_then(Value::as_str) != Some("failed") || v.get("output")?.is_null() {
        return None;
    }
    let summary = v.pointer("/outcome/summary").and_then(Value::as_str)?;
    (!summary.is_empty()).then(|| format!("failed: {summary}"))
}

/// The SSH-side commands: what `SSH_ORIGINAL_COMMAND` may hold.
#[derive(Debug, Parser)]
#[command(
    name = "vault-gate",
    no_binary_name = true,
    disable_help_subcommand = true
)]
pub struct SshCommand {
    #[command(subcommand)]
    pub cmd: Call,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Call {
    /// File a request: OPERATION key=value...
    Request {
        operation: String,
        args: Vec<String>,
        #[arg(long, default_value = "")]
        reason: String,
        /// A bash script for a root run: a file, or - for stdin.
        #[arg(long)]
        script: Option<String>,
        /// For a root run: local or a configured host.
        #[arg(long)]
        host: Option<String>,
        /// Wait for the result and print it.
        #[arg(long)]
        wait: bool,
    },
    /// A request's state.
    Status { id: String },
    /// A finished request's result (printed once).
    Result {
        id: String,
        #[arg(long)]
        wait: bool,
    },
    /// Withdraw a pending request.
    Withdraw { id: String },
}

/// Run one client call and return the exit code.
pub fn dispatch(t: &dyn Transport, call: &Call, allow_script_files: bool) -> Result<u8> {
    match call {
        Call::Request {
            operation,
            args,
            reason,
            script,
            host,
            wait,
        } => {
            let script = match script.as_deref() {
                None => None,
                Some("-") => Some(read_script("-")?),
                Some(p) if allow_script_files => Some(read_script(p)?),
                Some(_) => {
                    return Err(Error::Refused(
                        "over SSH, pass the script on stdin with --script -".into(),
                    ));
                }
            };
            let body = build_request(operation, args, reason, host.as_deref(), script.as_deref())?;
            let filed = file(t, &body)?;
            let id = filed
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let url = filed.get("url").and_then(Value::as_str).unwrap_or("");
            eprintln!("Filed {id}; approve it at {url}");
            if !*wait {
                println!("{id}");
                return Ok(0);
            }
            let v = result(t, &id, true)?;
            let (text, code) = present(&v);
            print!("{text}");
            if let Some(note) = failure_note(&v) {
                eprintln!("{note}");
            }
            Ok(code)
        }
        Call::Status { id } => {
            let v = status(t, id)?;
            println!(
                "{}",
                v.get("state").and_then(Value::as_str).unwrap_or("unknown")
            );
            Ok(0)
        }
        Call::Result { id, wait } => {
            let v = result(t, id, *wait)?;
            let (text, code) = present(&v);
            print!("{text}");
            if let Some(note) = failure_note(&v) {
                eprintln!("{note}");
            }
            Ok(code)
        }
        Call::Withdraw { id } => {
            withdraw(t, id)?;
            println!("withdrawn");
            Ok(0)
        }
    }
}

/// Split `SSH_ORIGINAL_COMMAND` into words: whitespace separates, single quotes keep text as
/// it is, double quotes allow `\"` and `\\`. Nothing is expanded.
pub fn split_command(s: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => cur.push(c),
                        None => return Err(Error::Invalid("unclosed ' in the command".into())),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(c @ ('"' | '\\')) => cur.push(c),
                            Some(c) => {
                                cur.push('\\');
                                cur.push(c);
                            }
                            None => {
                                return Err(Error::Invalid("unclosed \" in the command".into()));
                            }
                        },
                        Some(c) => cur.push(c),
                        None => return Err(Error::Invalid("unclosed \" in the command".into())),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(c) = chars.next() {
                    cur.push(c);
                }
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    Ok(out)
}

/// `vault-gate ssh-entry --client <name> --id <registration>`: the forced command's whole job.
pub fn ssh_entry(client: &str, registration: &str, socket: &Path) -> Result<u8> {
    if !gate_core::ids::is_name(client) {
        return Err(Error::Invalid(format!("bad client name {client:?}")));
    }
    if registration.is_empty()
        || !registration.bytes().all(|c| c.is_ascii_hexdigit())
        || registration.len() > 64
    {
        return Err(Error::Invalid(format!(
            "bad client registration {registration:?}"
        )));
    }
    let original = std::env::var("SSH_ORIGINAL_COMMAND").map_err(|_| {
        Error::Refused(
            "no command given; use ssh <host> request <operation> key=value... [--wait]".into(),
        )
    })?;
    let words = split_command(&original)?;
    let words: Vec<String> = match words.first().map(String::as_str) {
        Some("vault-gate") => words[1..].to_vec(),
        _ => words,
    };
    let words: Vec<String> = match words.first().map(String::as_str) {
        Some("client") => words[1..].to_vec(),
        _ => words,
    };
    let parsed = SshCommand::try_parse_from(&words).map_err(|e| Error::Invalid(e.to_string()))?;
    let t = Socket {
        path: socket.to_path_buf(),
        client: client.to_string(),
        registration: registration.to_string(),
    };
    dispatch(&t, &parsed.cmd, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    #[test]
    fn request_bodies() {
        let b = build_request(
            "secret.get",
            &["item=github".into(), "field=token".into()],
            "deploy",
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            b,
            json!({"operation": "secret.get", "args": {"field": "token", "item": "github"}, "reason": "deploy", "host": null})
        );
        let r = build_request("root.run", &[], "", Some("local"), Some("echo hi\n")).unwrap();
        assert_eq!(r["script"], "echo hi\n");
        assert_eq!(r["host"], "local");
        // Values may hold = signs; keys may not repeat or be odd.
        assert_eq!(parse_args(&["q=a=b".into()]).unwrap()["q"], "a=b");
        assert!(parse_args(&["a=1".into(), "a=2".into()]).is_err());
        assert!(parse_args(&["novalue".into()]).is_err());
        assert!(parse_args(&["../x=1".into()]).is_err());
        assert!(build_request("bad op", &[], "", None, None).is_err());
        assert!(build_request("x", &[], &"r".repeat(5000), None, None).is_err());
    }

    #[test]
    fn ids_are_checked_before_any_url_is_built() {
        struct Never;
        impl Transport for Never {
            fn call(&self, _: &str, _: &str, _: Option<&Value>) -> Result<(u16, Value)> {
                panic!("no call expected")
            }
        }
        for id in ["../../etc", "0123456789ABCDEF", "short"] {
            assert!(status(&Never, id).is_err());
            assert!(result(&Never, id, false).is_err());
            assert!(withdraw(&Never, id).is_err());
        }
    }

    #[test]
    fn responses_and_presentation() {
        let (s, b) =
            parse_response(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!((s, b.as_slice()), (201, &b"{}"[..]));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        let (s, b) = parse_response(chunked).unwrap();
        assert_eq!(s, 200);
        assert_eq!(b, b"{\"a\":1}");
        assert!(parse_response(b"garbage").is_err());
        assert_eq!(
            present(&json!({"state": "done", "output": "s3cr3t"})),
            ("s3cr3t\n".into(), 0)
        );
        assert_eq!(
            present(
                &json!({"state": "done", "outcome": {"exit": 3, "summary": "x"}, "output": "out\n"})
            )
            .1,
            3
        );
        assert_eq!(
            present(&json!({"state": "rejected"})),
            ("rejected\n".into(), 1)
        );
        // A finished request whose output is gone is not a success.
        assert_eq!(
            present(
                &json!({"state": "done", "outcome": {"exit": null, "summary": "1 value returned"}, "delivery": "lost", "output": null})
            ),
            (
                "done: 1 value returned; the server restarted before its output was collected\n"
                    .into(),
                1
            )
        );
        assert_eq!(
            present(&json!({"state": "failed", "outcome": {"exit": 0, "summary": "boom"}})),
            ("failed: boom\n".into(), 1)
        );
        // A run that did not start, as the server returns it: no output, and the reason.
        assert_eq!(
            present(
                &json!({"state": "failed", "outcome": {"exit": null, "summary": "cannot start x"},
                        "delivery": "none", "output": null})
            ),
            ("failed: cannot start x\n".into(), 1)
        );
    }

    /// A failed request that still hands over output (a command killed at its timeout after
    /// printing) says why on standard error; its output stays as the program wrote it.
    #[test]
    fn a_failed_request_with_output_says_why() {
        let v = json!({"state": "failed", "outcome": {"exit": 0, "summary": "killed at the 300 s timeout"},
                       "delivery": "collected", "output": "partial\n"});
        assert_eq!(present(&v), ("partial\n".into(), 1));
        assert_eq!(
            failure_note(&v).as_deref(),
            Some("failed: killed at the 300 s timeout")
        );
        // Without output the reason is already the printed line.
        assert_eq!(
            failure_note(&json!({"state": "failed", "outcome": {"summary": "x"}, "output": null})),
            None
        );
        assert_eq!(
            failure_note(&json!({"state": "done", "outcome": {"summary": "exit 0"}, "output": ""})),
            None
        );
    }

    /// A command that succeeded and printed nothing: the server hands over an empty output and
    /// says collected. That is this call's output, so it succeeds and prints nothing; only a
    /// missing output (null) is one this call did not get.
    #[test]
    fn an_empty_output_collected_is_a_success() {
        let collected = |output: Value| {
            json!({"id": "0123456789abcdef", "state": "done",
                   "outcome": {"exit": 0, "summary": "exit 0"},
                   "delivery": "collected", "output": output})
        };
        assert_eq!(present(&collected(json!(""))), (String::new(), 0));
        assert_eq!(
            present(&collected(Value::Null)),
            ("done: exit 0; its output was already collected\n".into(), 1)
        );
        // A finished request whose output this call did not get, said ready: not a success.
        assert_eq!(
            present(&json!({"state": "done", "delivery": "ready", "output": null})).1,
            1
        );
    }

    #[test]
    fn splitting_ssh_commands() {
        assert_eq!(
            split_command(r#"request secret.get item='my item' --reason "say \"hi\"""#).unwrap(),
            [
                "request",
                "secret.get",
                "item=my item",
                "--reason",
                "say \"hi\""
            ]
        );
        assert_eq!(split_command("  a   b ").unwrap(), ["a", "b"]);
        assert_eq!(split_command("''").unwrap(), [""]);
        assert_eq!(
            split_command("$(id) `id` ;rm").unwrap(),
            ["$(id)", "`id`", ";rm"]
        );
        assert!(split_command("'open").is_err());
        assert!(split_command("\"open").is_err());
        let p = SshCommand::try_parse_from(
            split_command("request secret.get item=github --wait").unwrap(),
        )
        .unwrap();
        assert_eq!(
            p.cmd,
            Call::Request {
                operation: "secret.get".into(),
                args: vec!["item=github".into()],
                reason: String::new(),
                script: None,
                host: None,
                wait: true
            }
        );
        assert!(SshCommand::try_parse_from(["shell"]).is_err());
    }

    /// A one-request-at-a-time fake server on a unix socket that records what it received.
    fn fake_server(
        answers: Vec<&'static str>,
    ) -> (tempfile::TempDir, PathBuf, mpsc::Receiver<String>) {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for answer in answers {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = s.read(&mut chunk).unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len = text
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                tx.send(String::from_utf8_lossy(&buf).to_string()).unwrap();
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    if answer.contains("\"id\"") {
                        "201 Created"
                    } else {
                        "200 OK"
                    },
                    answer.len(),
                    answer
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        });
        (d, path, rx)
    }

    #[test]
    fn ssh_calls_go_to_the_socket_with_the_client_header() {
        let (_d, path, rx) = fake_server(vec![
            r#"{"id":"0123456789abcdef","state":"pending","url":"https://gate.example.com/r/0123456789abcdef"}"#,
            r#"{"state":"pending"}"#,
            r#"{"state":"done","outcome":{"exit":null,"summary":"ok"},"output":"value"}"#,
        ]);
        let t = Socket {
            path,
            client: "ci".into(),
            registration: "0123456789abcdef".into(),
        };
        let call = Call::Request {
            operation: "secret.get".into(),
            args: vec!["item=github".into()],
            reason: "deploy".into(),
            script: None,
            host: None,
            wait: true,
        };
        assert_eq!(dispatch(&t, &call, false).unwrap(), 0);
        let first = rx.recv().unwrap();
        assert!(
            first.starts_with("POST /api/v1/requests HTTP/1.1\r\n"),
            "{first}"
        );
        let head = first.to_ascii_lowercase();
        assert!(head.contains("\r\nx-vault-gate-client: ci\r\n"), "{first}");
        assert!(
            head.contains("\r\nx-vault-gate-client-id: 0123456789abcdef\r\n"),
            "{first}"
        );
        assert!(first.ends_with(r#"{"args":{"item":"github"},"host":null,"operation":"secret.get","reason":"deploy"}"#), "{first}");
        let second = rx.recv().unwrap();
        assert!(
            second.starts_with("POST /api/v1/requests/0123456789abcdef/result HTTP/1.1"),
            "{second}"
        );
        assert!(second.ends_with(r#"{"wait":300}"#), "{second}");
        rx.recv().unwrap();
        // A script file path is refused over SSH; only stdin is accepted.
        let call = Call::Request {
            operation: "root.run".into(),
            args: vec![],
            reason: String::new(),
            script: Some("/etc/shadow".into()),
            host: Some("local".into()),
            wait: false,
        };
        assert!(dispatch(&t, &call, false).is_err());
    }

    #[test]
    fn client_config_and_environment() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("client.toml");
        std::fs::write(
            &p,
            "url = \"https://gate.example.com:8443/\"\ntoken = \"t\"\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            ClientConfig::load(Some(&p)).is_err(),
            "a readable token file is refused"
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let c = ClientConfig::load(Some(&p)).unwrap();
        assert_eq!(c.url, "https://gate.example.com:8443");
        std::fs::write(&p, "bogus = 1\n").unwrap();
        assert!(ClientConfig::load(Some(&p)).is_err());
        let missing = ClientConfig::load(Some(&d.path().join("none.toml"))).unwrap();
        assert!(missing.url.starts_with("https://"));
    }

    #[test]
    fn https_client_presents_its_client_certificate() {
        use std::os::unix::fs::PermissionsExt;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let d = tempfile::tempdir().unwrap();
        let mut cfg = gate_core::config::Config::default();
        cfg.paths.state_dir = d.path().to_path_buf();
        cfg.clients.mtls = true;
        let tls = gate_net::tls::Tls::start(&cfg, None, None).unwrap();
        let server = tls.server_config().unwrap();
        let ca = d.path().join("server-ca.crt");
        std::fs::write(&ca, tls.ca_pem().unwrap()).unwrap();
        let bundle = gate_net::pki::issue_client(&cfg, "alice", 30).unwrap();
        let cert = d.path().join("alice.crt");
        let key = d.path().join("alice.key");
        std::fs::write(&cert, &bundle.cert_pem).unwrap();
        std::fs::write(&key, &bundle.key_pem).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

        // A server that answers once with the common name of the certificate it was shown.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server).unwrap();
            let mut s = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0);
                req.extend_from_slice(&buf[..n]);
            }
            let name = s
                .conn
                .peer_certificates()
                .and_then(|c| gate_net::pki::client_name_from_cert(c[0].as_ref()))
                .unwrap_or_default();
            let body = format!("{{\"client\":\"{name}\"}}");
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            s.flush().unwrap();
            s.conn.send_close_notify();
            let _ = s.flush();
        });
        let c = ClientConfig {
            url: format!("https://localhost:{port}"),
            ca_file: ca.clone(),
            cert_file: cert.clone(),
            key_file: key.clone(),
            ..ClientConfig::default()
        };
        let (status, v) = Https::new(&c)
            .unwrap()
            .call("GET", "/api/v1/operations", None)
            .unwrap();
        seen.join().unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            v["client"], "alice",
            "the server saw the client certificate"
        );

        // A key readable by others, a certificate without its key, or a file holding no
        // key are refused before any connection.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Https::new(&c).is_err());
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let no_key = ClientConfig {
            key_file: cert.clone(),
            ..c.clone()
        };
        assert!(Https::new(&no_key).is_err());
        let p = d.path().join("client.toml");
        std::fs::write(
            &p,
            format!("cert_file = {:?}\n", cert.display().to_string()),
        )
        .unwrap();
        assert!(
            ClientConfig::load(Some(&p)).is_err(),
            "a certificate without its key is refused"
        );
    }

    #[test]
    fn https_client_pins_the_given_ca() {
        let d = tempfile::tempdir().unwrap();
        let ca = d.path().join("ca.pem");
        std::fs::write(&ca, "not a certificate").unwrap();
        let c = ClientConfig {
            url: "https://gate.example.com".into(),
            ca_file: ca,
            ..ClientConfig::default()
        };
        assert!(Https::new(&c).is_err());
    }
}
