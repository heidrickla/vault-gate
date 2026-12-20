//! Where notifications go: directly, or through the operator's `server.outbound_proxy`; never
//! through a proxy the environment names (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{Notice, Secrets};
use gate_core::{Error, Result};
use gate_notify::notifiers;

struct Store(BTreeMap<String, String>);

impl Secrets for Store {
    fn resolve(&self, r: &SecretRef) -> Result<String> {
        self.0
            .get(&r.item)
            .cloned()
            .ok_or_else(|| Error::NotFound(r.item.clone()))
    }
}

fn notice() -> Notice {
    Notice {
        request_id: "req-1".into(),
        operation: "read-backup-key".into(),
        client: "alice-laptop".into(),
        url: "https://gate.example.com/r/req-1".into(),
        event: "test".into(),
    }
}

/// Every HTTP channel kind, each sending to `base`, with `server.outbound_proxy` set to `proxy`.
fn every_http_channel(base: &str, proxy: &str) -> Vec<Arc<gate_notify::Channel>> {
    let cfg = Config::parse(&format!(
        r#"
[server]
outbound_proxy = "{proxy}"
[[notify]]
kind = "ntfy"
options = {{ url = "{base}", topic = "approvals" }}
[[notify]]
kind = "gotify"
options = {{ url = "{base}" }}
credentials = {{ item = "t" }}
[[notify]]
kind = "pushover"
options = {{ user = "u", endpoint = "{base}/1/messages.json" }}
credentials = {{ item = "t" }}
[[notify]]
kind = "matrix"
options = {{ homeserver = "{base}", room = "!r:example.com" }}
credentials = {{ item = "t" }}
[[notify]]
kind = "discord"
credentials = {{ item = "d" }}
[[notify]]
kind = "slack"
credentials = {{ item = "s" }}
[[notify]]
kind = "webhook"
options = {{ url = "{base}/hook" }}
"#
    ))
    .unwrap();
    let secrets = Store(
        [
            ("t", "token".to_string()),
            ("d", format!("{base}/api/webhooks/1/x")),
            ("s", format!("{base}/services/T/B/x")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
    );
    let list = notifiers(&cfg, Arc::new(secrets)).unwrap();
    assert_eq!(list.len(), 7);
    list
}

/// A server that answers 200 to everything and records each request line.
fn standin() -> (String, Receiver<String>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            let _ = tx.send(format!("{} {}", req.method(), req.url()));
            let _ = req.respond(tiny_http::Response::from_string("{}"));
        }
    });
    (base, rx)
}

/// A proxy that records the first line of each connection and answers nothing.
fn recording_proxy() -> (String, Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (tx, rx) = channel();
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

/// Set in the child run of [`notifications_ignore_the_environments_proxy`] to the stand-in's URL
/// and the recording proxy's `host:port`.
const CHILD: &str = "VAULT_GATE_TEST_NOTIFY_EGRESS_CHILD";

/// With every proxy variable naming a proxy, each HTTP channel still reaches the stand-in
/// directly: with no proxy configured, and on this host's loopback with one configured. The
/// variables are set only in a child run of this test, never in this process.
#[test]
fn notifications_ignore_the_environments_proxy() {
    if let Ok(v) = std::env::var(CHILD) {
        let (base, proxy) = v.split_once(' ').unwrap();
        for configured in [String::new(), format!("http://{proxy}")] {
            for c in every_http_channel(base, &configured) {
                c.send(&notice())
                    .unwrap_or_else(|e| panic!("{} with {configured:?}: {e}", c.kind()));
            }
        }
        return;
    }
    let (base, seen) = standin();
    let (proxy, proxied) = recording_proxy();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", "notifications_ignore_the_environments_proxy"])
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
    assert_eq!(seen.try_iter().count(), 14, "every channel, twice");
    assert_eq!(
        proxied.try_recv().ok(),
        None,
        "the proxy received a request"
    );
}

/// The operator's `server.outbound_proxy` carries every HTTP channel to a host elsewhere.
#[test]
fn notifications_go_through_the_configured_proxy() {
    let (proxy, proxied) = recording_proxy();
    for c in every_http_channel("https://notify.example.com", &format!("http://{proxy}")) {
        assert!(c.send(&notice()).is_err(), "{}", c.kind());
        let line = proxied.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(
            line.trim_end(),
            "CONNECT notify.example.com:443 HTTP/1.1",
            "{}",
            c.kind()
        );
    }
}
