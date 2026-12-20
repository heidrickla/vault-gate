//! A small HTTP/1.1 server on 127.0.0.1 that answers from per-provider state, records every
//! request, and can be told to fail every request in one of the ways a real API fails. One
//! connection per request, so nothing is pooled.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{DnsProvider, Secrets};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Req {
    pub method: String,
    /// Path and query exactly as sent.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    pub fn raw_query(&self) -> &str {
        self.target.split_once('?').map(|(_, q)| q).unwrap_or("")
    }

    /// The query parameters, percent-decoded, in the order sent.
    pub fn query(&self) -> Vec<(String, String)> {
        self.raw_query()
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (decode(k), decode(v))
            })
            .collect()
    }

    pub fn param(&self, name: &str) -> Option<String> {
        self.query()
            .into_iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Everything the request carried, as one string (for "does the credential appear").
    pub fn everything(&self) -> String {
        let mut s = format!("{} {}\n", self.method, self.target);
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\n"));
        }
        s.push_str(&self.text());
        s
    }
}

pub fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(n);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(status: u16, v: Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: v.to_string().into_bytes(),
        }
    }

    pub fn xml(status: u16, s: &str) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "text/xml".into())],
            body: s.as_bytes().to_vec(),
        }
    }

    pub fn text(status: u16, s: &str) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: s.as_bytes().to_vec(),
        }
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

/// How every request is made to fail, in place of the handler.
#[derive(Clone)]
pub enum Fault {
    /// A fixed reply.
    Reply(Reply),
    /// A 400 whose body repeats the whole request (a hostile or careless server).
    Echo,
}

type Handler<S> = dyn Fn(&mut S, &Req) -> Reply + Send + Sync;

pub struct Server<S: Send + 'static> {
    pub url: String,
    pub state: Arc<Mutex<S>>,
    log: Arc<Mutex<Vec<Req>>>,
    fault: Arc<Mutex<Option<Fault>>>,
    stop: Arc<AtomicBool>,
    addr: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl<S: Send + 'static> Server<S> {
    pub fn start(
        state: S,
        handler: impl Fn(&mut S, &Req) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(state));
        let log = Arc::new(Mutex::new(Vec::new()));
        let fault = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Arc<Handler<S>> = Arc::new(handler);
        let thread = {
            let (state, log, fault, stop) =
                (state.clone(), log.clone(), fault.clone(), stop.clone());
            std::thread::spawn(move || {
                for conn in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(conn) = conn else { continue };
                    let (state, log, fault, handler) =
                        (state.clone(), log.clone(), fault.clone(), handler.clone());
                    std::thread::spawn(move || serve(conn, &state, &log, &fault, &*handler));
                }
            })
        };
        Self {
            url: format!("http://{addr}"),
            state,
            log,
            fault,
            stop,
            addr,
            thread: Some(thread),
        }
    }

    pub fn requests(&self) -> Vec<Req> {
        self.log.lock().unwrap().clone()
    }

    pub fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }

    pub fn fail_with(&self, f: Option<Fault>) {
        *self.fault.lock().unwrap() = f;
    }

    /// Run `f` on the state.
    pub fn with<R>(&self, f: impl FnOnce(&mut S) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }
}

impl<S: Send + 'static> Drop for Server<S> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve<S>(
    conn: TcpStream,
    state: &Mutex<S>,
    log: &Mutex<Vec<Req>>,
    fault: &Mutex<Option<Fault>>,
    handler: &Handler<S>,
) {
    let Ok(mut write_half) = conn.try_clone() else {
        return;
    };
    let mut r = BufReader::new(conn);
    let mut line = String::new();
    if r.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).unwrap_or(0) == 0 {
            return;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if r.read_exact(&mut body).is_err() {
        return;
    }
    let req = Req {
        method,
        target,
        headers,
        body,
    };
    log.lock().unwrap().push(req.clone());
    let injected = fault.lock().unwrap().clone();
    let reply = match injected {
        Some(Fault::Reply(r)) => r,
        Some(Fault::Echo) => Reply::text(400, &req.everything()),
        None => {
            // A panic in a handler (a failed assertion in a stand-in) must not hang the client.
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            handler(&mut s, &req)
        }
    };
    let reason = match reply.status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", reply.status);
    for (k, v) in &reply.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        reply.body.len()
    ));
    let _ = write_half.write_all(out.as_bytes());
    let _ = write_half.write_all(&reply.body);
    let _ = write_half.flush();
}

struct One(String);
impl Secrets for One {
    fn resolve(&self, _: &SecretRef) -> gate_core::Result<String> {
        Ok(self.0.clone())
    }
}

/// The provider `name`, built the way the binary builds it from `[dns]`: the credential
/// comes from the secret store, `api_url` points at the stand-in.
pub fn build(
    name: &str,
    url: &str,
    credential: &str,
    opts: &[(&str, &str)],
) -> Arc<dyn DnsProvider> {
    try_build(name, url, credential, opts).unwrap()
}

pub fn try_build(
    name: &str,
    url: &str,
    credential: &str,
    opts: &[(&str, &str)],
) -> gate_core::Result<Arc<dyn DnsProvider>> {
    let mut c = Config::default();
    c.dns.provider = name.to_string();
    c.dns.credentials = Some(SecretRef {
        item: "dns".into(),
        field: "password".into(),
    });
    c.dns.options.insert("api_url".into(), url.to_string());
    for (k, v) in opts {
        c.dns.options.insert((*k).to_string(), (*v).to_string());
    }
    Ok(gate_net::dns::provider(&c, Arc::new(One(credential.to_string())))?.unwrap())
}

/// The fixed ways an API fails, with what a careful client must do with each.
pub fn faults() -> Vec<(&'static str, Fault)> {
    vec![
        ("401", Fault::Reply(Reply::text(401, "unauthorized"))),
        ("403", Fault::Reply(Reply::text(403, "forbidden"))),
        (
            "429 with Retry-After",
            Fault::Reply(Reply::text(429, "slow down").with("Retry-After", "7")),
        ),
        ("500", Fault::Reply(Reply::text(500, "internal error"))),
        ("503", Fault::Reply(Reply::text(503, "unavailable"))),
        (
            "302 to a page carrying the request's credentials",
            Fault::Reply(Reply::empty(302).with("Location", "http://127.0.0.1:9/login")),
        ),
        (
            "a body that is not JSON or XML",
            Fault::Reply(Reply::text(200, "<html>maintenance</html>")),
        ),
        (
            "a body cut short",
            Fault::Reply(Reply::text(200, "{\"records\": [")),
        ),
        ("an echo of the request", Fault::Echo),
    ]
}

/// Every credential string must stay out of `text`.
pub fn assert_no_secret(text: &str, secrets: &[&str], what: &str) {
    for s in secrets {
        assert!(!s.is_empty());
        assert!(
            !text.contains(s),
            "{what}: a credential of {} characters is in {text:?}",
            s.len()
        );
    }
}
