//! Every channel's exact request against a local mock server, the SMTP conversation against a
//! local SMTP mock, option validation, and dispatch. Nothing here leaves the machine.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{Notice, Secrets};
use gate_core::{Error, Result};
use gate_notify::{Channel, Clock, deliver, dispatch, notifiers, test_message};
use hmac::{Hmac, Mac};
use sha2::Sha256;

// ---------------------------------------------------------------- helpers

struct Store(BTreeMap<(String, String), String>);

impl Secrets for Store {
    fn resolve(&self, r: &SecretRef) -> Result<String> {
        self.0
            .get(&(r.item.clone(), r.field.clone()))
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("{}/{}", r.item, r.field)))
    }
}

fn store(items: &[(&str, &str, &str)]) -> Arc<dyn Secrets> {
    Arc::new(Store(
        items
            .iter()
            .map(|(i, f, v)| ((i.to_string(), f.to_string()), v.to_string()))
            .collect(),
    ))
}

#[derive(Debug, Clone)]
struct Rec {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Rec {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

/// A mock HTTP server: answers with the queued statuses (then 200) and reports each request.
struct Mock {
    base: String,
    seen: Receiver<Rec>,
}

fn mock(statuses: Vec<u16>) -> Mock {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let (tx, seen) = channel();
    std::thread::spawn(move || {
        let mut statuses = statuses.into_iter();
        for mut req in server.incoming_requests() {
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let rec = Rec {
                method: req.method().to_string(),
                url: req.url().to_string(),
                headers: req
                    .headers()
                    .iter()
                    .map(|h| (h.field.to_string(), h.value.to_string()))
                    .collect(),
                body,
            };
            let _ = tx.send(rec);
            let code = statuses.next().unwrap_or(200);
            let _ = req.respond(tiny_http::Response::empty(code));
        }
    });
    Mock { base, seen }
}

impl Mock {
    fn next(&self) -> Rec {
        self.seen.recv_timeout(Duration::from_secs(5)).unwrap()
    }
}

fn notice(event: &str) -> Notice {
    Notice {
        request_id: "req-1".into(),
        operation: "read-backup-key".into(),
        client: "alice-laptop".into(),
        url: "https://gate.example.com/r/req-1".into(),
        event: event.into(),
    }
}

fn build(toml: &str, secrets: Arc<dyn Secrets>) -> Result<Vec<Arc<Channel>>> {
    let cfg = Config::parse(toml).unwrap();
    notifiers(&cfg, secrets)
}

fn one(toml: &str, secrets: Arc<dyn Secrets>) -> Arc<Channel> {
    let mut v = build(toml, secrets).unwrap();
    assert_eq!(v.len(), 1);
    v.remove(0)
}

const NEW_TEXT: &str = "vault-gate: alice-laptop asks to run read-backup-key. Approve or reject: https://gate.example.com/r/req-1";

// ---------------------------------------------------------------- ntfy

#[test]
fn ntfy_with_a_token() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            r#"[[notify]]
kind = "ntfy"
options = {{ url = "{}/", topic = "vault gate", priority = "high" }}
credentials = {{ item = "ntfy", field = "token" }}
"#,
            m.base
        ),
        store(&[("ntfy", "token", "tk_abcdef")]),
    );
    assert_eq!(n.kind(), "ntfy");
    n.send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "/vault%20gate");
    assert_eq!(r.header("Authorization"), Some("Bearer tk_abcdef"));
    assert_eq!(r.header("Title"), Some("vault-gate: approval needed"));
    assert_eq!(r.header("Priority"), Some("high"));
    assert_eq!(r.header("Click"), Some("https://gate.example.com/r/req-1"));
    assert!(r.header("Content-Type").unwrap().starts_with("text/plain"));
    assert_eq!(r.body, NEW_TEXT);
}

#[test]
fn ntfy_with_user_and_password_and_with_nothing() {
    let m = mock(vec![]);
    let toml = format!(
        r#"[[notify]]
kind = "ntfy"
options = {{ url = "{}", topic = "approvals" }}
credentials = {{ item = "ntfy" }}
"#,
        m.base
    );
    one(&toml, store(&[("ntfy", "password", "alice:s3cret")]))
        .send(&notice("new"))
        .unwrap();
    let r = m.next();
    assert_eq!(r.header("Authorization"), Some("Basic YWxpY2U6czNjcmV0"));
    assert_eq!(r.header("Priority"), None);

    let open = format!(
        "[[notify]]\nkind = \"ntfy\"\noptions = {{ url = \"{}\", topic = \"approvals\" }}\n",
        m.base
    );
    one(&open, store(&[])).send(&notice("done")).unwrap();
    let r = m.next();
    assert_eq!(r.header("Authorization"), None);
    assert_eq!(
        r.body,
        "vault-gate: read-backup-key for alice-laptop is done: https://gate.example.com/r/req-1"
    );
}

#[test]
fn ntfy_defaults_to_the_public_server() {
    // Nothing is sent: only the option check is run.
    let v = build(
        "[[notify]]\nkind = \"ntfy\"\noptions = { topic = \"approvals\" }\n",
        store(&[]),
    )
    .unwrap();
    assert_eq!(v.len(), 1);
}

#[test]
fn include_operation_false_hides_operation_and_client() {
    let m = mock(vec![]);
    let toml = format!(
        "[[notify]]\nkind = \"ntfy\"\ninclude_operation = false\noptions = {{ url = \"{}\", topic = \"t\" }}\n",
        m.base
    );
    one(&toml, store(&[])).send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(
        r.body,
        "vault-gate: a request is waiting: https://gate.example.com/r/req-1"
    );
    assert!(!r.body.contains("alice") && !r.body.contains("backup"));
}

// ---------------------------------------------------------------- gotify, pushover

#[test]
fn gotify_request() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            r#"[[notify]]
kind = "gotify"
options = {{ url = "{}", priority = "8" }}
credentials = {{ item = "gotify" }}
"#,
            m.base
        ),
        store(&[("gotify", "password", "AppToken123")]),
    );
    n.send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "/message");
    assert_eq!(r.header("X-Gotify-Key"), Some("AppToken123"));
    assert_eq!(r.header("Content-Type"), Some("application/json"));
    let j = r.json();
    assert_eq!(j["title"], "vault-gate: approval needed");
    assert_eq!(j["message"], NEW_TEXT);
    assert_eq!(j["priority"], 8);
    assert_eq!(
        j["extras"]["client::notification"]["click"]["url"],
        "https://gate.example.com/r/req-1"
    );
    assert!(!r.url.contains("AppToken123"));
}

#[test]
fn pushover_request() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            r#"[[notify]]
kind = "pushover"
options = {{ user = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG", endpoint = "{}/1/messages.json" }}
credentials = {{ item = "pushover" }}
"#,
            m.base
        ),
        store(&[("pushover", "password", "azGDORePK8gMaC0QOYAMyEEuzJnyUi")]),
    );
    n.send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "/1/messages.json");
    assert_eq!(
        r.header("Content-Type"),
        Some("application/x-www-form-urlencoded")
    );
    let expected = format!(
        "token=azGDORePK8gMaC0QOYAMyEEuzJnyUi&user=uQiRzpo4DXghDmr9QzzfQu27cmVRsG&title=vault-gate%3A%20approval%20needed&message={}&url=https%3A%2F%2Fgate.example.com%2Fr%2Freq-1&url_title=Open%20the%20request",
        NEW_TEXT
            .replace(' ', "%20")
            .replace(':', "%3A")
            .replace('/', "%2F")
            .replace(',', "%2C")
    );
    assert_eq!(r.body, expected);
}

// ---------------------------------------------------------------- matrix, discord, slack

#[test]
fn matrix_request() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            r#"[[notify]]
kind = "matrix"
options = {{ homeserver = "{}", room = "!abc123:example.com" }}
credentials = {{ item = "matrix" }}
"#,
            m.base
        ),
        store(&[("matrix", "password", "syt_token")]),
    );
    n.send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(r.method, "PUT");
    assert_eq!(
        r.url,
        "/_matrix/client/v3/rooms/%21abc123%3Aexample.com/send/m.room.message/vg-req-1-new"
    );
    assert_eq!(r.header("Authorization"), Some("Bearer syt_token"));
    let j = r.json();
    assert_eq!(j["msgtype"], "m.text");
    assert_eq!(j["body"], NEW_TEXT);
    assert_eq!(j["format"], "org.matrix.custom.html");
    assert_eq!(
        j["formatted_body"],
        "vault-gate: alice-laptop asks to run read-backup-key. Approve or reject: <a href=\"https://gate.example.com/r/req-1\">https://gate.example.com/r/req-1</a>"
    );
}

#[test]
fn matrix_escapes_html_in_names() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            "[[notify]]\nkind = \"matrix\"\noptions = {{ homeserver = \"{}\", room = \"!r:example.com\" }}\ncredentials = {{ item = \"m\" }}\n",
            m.base
        ),
        store(&[("m", "password", "tok")]),
    );
    let mut nn = notice("new");
    nn.client = "<b>bob</b>".into();
    n.send(&nn).unwrap();
    let j = m.next().json();
    let html = j["formatted_body"].as_str().unwrap();
    assert!(html.contains("&lt;b&gt;bob&lt;/b&gt;"));
    assert!(!html.contains("<b>"));
}

#[test]
fn discord_request() {
    let m = mock(vec![]);
    let hook = format!("{}/api/webhooks/123/SECRETTOKEN", m.base);
    let n = one(
        "[[notify]]\nkind = \"discord\"\ncredentials = { item = \"discord\" }\n",
        store(&[("discord", "password", &hook)]),
    );
    n.send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "/api/webhooks/123/SECRETTOKEN");
    assert_eq!(r.header("Content-Type"), Some("application/json"));
    let j = r.json();
    assert_eq!(j["content"], NEW_TEXT);
    assert_eq!(j["allowed_mentions"]["parse"], serde_json::json!([]));
}

#[test]
fn slack_request() {
    let m = mock(vec![]);
    let hook = format!("{}/services/T000/B000/XXXX", m.base);
    let n = one(
        "[[notify]]\nkind = \"slack\"\ncredentials = { item = \"slack\" }\n",
        store(&[("slack", "password", &hook)]),
    );
    n.send(&notice("rejected")).unwrap();
    let r = m.next();
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "/services/T000/B000/XXXX");
    assert_eq!(
        r.json(),
        serde_json::json!({"text": "vault-gate: read-backup-key for alice-laptop was rejected: https://gate.example.com/r/req-1"})
    );
}

#[test]
fn webhook_urls_with_a_secret_must_be_https() {
    let n = one(
        "[[notify]]\nkind = \"slack\"\ncredentials = { item = \"slack\" }\n",
        store(&[(
            "slack",
            "password",
            "http://hooks.example.com/services/SECRETPART",
        )]),
    );
    let e = n.send(&notice("new")).unwrap_err().to_string();
    assert!(e.contains("https"), "{e}");
    assert!(!e.contains("SECRETPART"), "{e}");
}

// ---------------------------------------------------------------- generic webhook

#[test]
fn webhook_body_header_and_signature() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            r#"[[notify]]
kind = "webhook"
options = {{ url = "{}/hook", header = "X-Api-Key", signing_item = "hook-signing", signing_field = "key" }}
credentials = {{ item = "hook" }}
"#,
            m.base
        ),
        store(&[
            ("hook", "password", "api-key-value"),
            ("hook-signing", "key", "shared-secret"),
        ]),
    );
    n.send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "/hook");
    assert_eq!(r.header("Content-Type"), Some("application/json"));
    assert_eq!(r.header("X-Api-Key"), Some("api-key-value"));
    assert_eq!(
        r.json(),
        serde_json::json!({
            "request_id": "req-1",
            "operation": "read-backup-key",
            "client": "alice-laptop",
            "url": "https://gate.example.com/r/req-1",
            "event": "new",
        })
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(b"shared-secret").unwrap();
    mac.update(r.body.as_bytes());
    assert_eq!(
        r.header("X-Vault-Gate-Signature").unwrap(),
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    );
}

#[test]
fn webhook_signature_rejects_a_wrong_key_and_a_changed_body() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            "[[notify]]\nkind = \"webhook\"\noptions = {{ url = \"{}\", signing_item = \"s\" }}\n",
            m.base
        ),
        store(&[("s", "password", "right-key")]),
    );
    n.send(&notice("new")).unwrap();
    let r = m.next();
    let sig = r.header("X-Vault-Gate-Signature").unwrap().to_string();
    let check = |key: &str, body: &str| {
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        format!("sha256={}", hex::encode(mac.finalize().into_bytes())) == sig
    };
    assert!(check("right-key", &r.body));
    assert!(!check("wrong-key", &r.body));
    assert!(!check("right-key", &r.body.replace("new", "done")));
}

#[test]
fn webhook_without_signing_has_no_signature_and_honours_include_operation() {
    let m = mock(vec![]);
    let n = one(
        &format!(
            "[[notify]]\nkind = \"webhook\"\ninclude_operation = false\noptions = {{ url = \"{}\" }}\n",
            m.base
        ),
        store(&[]),
    );
    n.send(&notice("new")).unwrap();
    let r = m.next();
    assert_eq!(r.header("X-Vault-Gate-Signature"), None);
    let j = r.json();
    assert_eq!(j["operation"], "");
    assert_eq!(j["client"], "");
    assert_eq!(j["request_id"], "req-1");
}

// ---------------------------------------------------------------- errors

#[test]
fn http_errors_are_reported_without_secrets() {
    let m = mock(vec![500]);
    let hook = format!("{}/api/webhooks/9/TOPSECRETVALUE", m.base);
    let n = one(
        "[[notify]]\nkind = \"discord\"\ncredentials = { item = \"d\" }\n",
        store(&[("d", "password", &hook)]),
    );
    let e = n.send(&notice("new")).unwrap_err().to_string();
    assert!(e.contains("500"), "{e}");
    assert!(!e.contains("TOPSECRETVALUE"), "{e}");
}

#[test]
fn an_unreachable_server_is_an_error_not_a_hang() {
    let n = one(
        "[[notify]]\nkind = \"ntfy\"\noptions = { url = \"http://127.0.0.1:1\", topic = \"t\" }\n",
        store(&[]),
    );
    let t = Instant::now();
    assert!(n.send(&notice("new")).is_err());
    assert!(t.elapsed() < Duration::from_secs(11));
}

#[test]
fn a_missing_secret_is_an_error() {
    let n = one(
        "[[notify]]\nkind = \"gotify\"\noptions = { url = \"http://127.0.0.1:1\" }\ncredentials = { item = \"nope\" }\n",
        store(&[]),
    );
    assert!(matches!(
        n.send(&notice("new")).unwrap_err(),
        Error::NotFound(_)
    ));
}

// ---------------------------------------------------------------- validation

fn invalid(toml: &str) -> String {
    match build(toml, store(&[])) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("accepted: {toml}"),
    }
}

#[test]
fn validation_names_the_missing_option() {
    let e = invalid("[[notify]]\nkind = \"ntfy\"\n");
    assert!(e.contains("topic") && e.contains("[[notify]] #1"), "{e}");
    assert!(invalid("[[notify]]\nkind = \"gotify\"\n").contains("\"url\""));
    assert!(
        invalid("[[notify]]\nkind = \"gotify\"\noptions = { url = \"http://x.example.com\" }\n")
            .contains("credentials")
    );
    assert!(invalid("[[notify]]\nkind = \"pushover\"\n").contains("\"user\""));
    assert!(
        invalid("[[notify]]\nkind = \"pushover\"\noptions = { user = \"u\" }\n")
            .contains("credentials")
    );
    assert!(invalid("[[notify]]\nkind = \"matrix\"\n").contains("homeserver"));
    assert!(
        invalid("[[notify]]\nkind = \"matrix\"\noptions = { homeserver = \"https://m.example.com\" }\ncredentials = { item = \"m\" }\n")
            .contains("\"room\"")
    );
    assert!(invalid("[[notify]]\nkind = \"discord\"\n").contains("webhook URL"));
    assert!(invalid("[[notify]]\nkind = \"slack\"\n").contains("webhook URL"));
    assert!(invalid("[[notify]]\nkind = \"webhook\"\n").contains("\"url\""));
    assert!(invalid("[[notify]]\nkind = \"email\"\n").contains("smtp_host"));
}

#[test]
fn validation_refuses_bad_values_and_typos() {
    assert!(invalid("[[notify]]\nkind = \"pagerduty\"\n").contains("unknown notification kind"));
    let e = invalid("[[notify]]\nkind = \"ntfy\"\noptions = { topic = \"t\", topc = \"x\" }\n");
    assert!(e.contains("unknown option") && e.contains("topc"), "{e}");
    assert!(
        invalid("[[notify]]\nkind = \"ntfy\"\noptions = { topic = \"t\", url = \"ntfy.sh\" }\n")
            .contains("http")
    );
    assert!(
        invalid("[[notify]]\nkind = \"ntfy\"\noptions = { topic = \"t\", priority = \"loud\" }\n")
            .contains("priority")
    );
    assert!(
        invalid("[[notify]]\nkind = \"gotify\"\noptions = { url = \"http://g.example.com\", priority = \"11\" }\ncredentials = { item = \"g\" }\n")
            .contains("priority")
    );
    assert!(
        invalid("[[notify]]\nkind = \"webhook\"\noptions = { url = \"https://h.example.com\", header = \"X-Key\" }\n")
            .contains("credentials")
    );
    assert!(
        invalid("[[notify]]\nkind = \"webhook\"\noptions = { url = \"https://h.example.com\" }\ncredentials = { item = \"h\" }\n")
            .contains("header")
    );
    assert!(
        invalid("[[notify]]\nkind = \"webhook\"\noptions = { url = \"https://h.example.com\", header = \"Bad Name\" }\ncredentials = { item = \"h\" }\n")
            .contains("header")
    );
    assert!(
        invalid("[[notify]]\nkind = \"webhook\"\noptions = { url = \"https://h.example.com\", signing_field = \"k\" }\n")
            .contains("signing_item")
    );
}

#[test]
fn email_validation() {
    let base = "kind = \"email\"\n";
    let ok = "smtp_host = \"mail.example.com\", from = \"vault-gate@example.com\", to = \"alice@example.com, bob@example.com\"";
    assert!(
        build(
            &format!("[[notify]]\n{base}options = {{ {ok} }}\n"),
            store(&[])
        )
        .is_ok()
    );
    assert!(
        invalid(&format!(
            "[[notify]]\n{base}options = {{ {ok}, security = \"ssl\" }}\n"
        ))
        .contains("security")
    );
    assert!(
        invalid(&format!(
            "[[notify]]\n{base}options = {{ {ok}, smtp_port = \"99999\" }}\n"
        ))
        .contains("smtp_port")
    );
    assert!(
        invalid(&format!(
            "[[notify]]\n{base}options = {{ {ok}, username = \"vg\" }}\n"
        ))
        .contains("credentials")
    );
    assert!(
        invalid(&format!(
            "[[notify]]\n{base}options = {{ {ok} }}\ncredentials = {{ item = \"smtp\" }}\n"
        ))
        .contains("username")
    );
    assert!(
        invalid(&format!("[[notify]]\n{base}options = {{ smtp_host = \"m.example.com\", from = \"nobody\", to = \"a@example.com\" }}\n"))
            .contains("from")
    );
    assert!(
        invalid(&format!("[[notify]]\n{base}options = {{ smtp_host = \"m.example.com\", from = \"a@example.com\", to = \"a@example.com, nope\" }}\n"))
            .contains("to")
    );
}

#[test]
fn several_channels_report_the_failing_one() {
    let e = invalid(
        "[[notify]]\nkind = \"ntfy\"\noptions = { topic = \"t\" }\n[[notify]]\nkind = \"slack\"\n",
    );
    assert!(e.contains("#2"), "{e}");
}

#[test]
fn no_channels_is_an_empty_list() {
    assert!(build("", store(&[])).unwrap().is_empty());
}

// ---------------------------------------------------------------- dispatch and test message

#[test]
fn dispatch_does_not_block_and_retries_once() {
    let m = mock(vec![500, 200]);
    let n = one(
        &format!(
            "[[notify]]\nkind = \"ntfy\"\noptions = {{ url = \"{}\", topic = \"t\" }}\n",
            m.base
        ),
        store(&[]),
    );
    let t = Instant::now();
    dispatch(&[n], notice("new"));
    assert!(t.elapsed() < Duration::from_millis(500), "dispatch blocked");
    assert_eq!(m.next().body, NEW_TEXT);
    // The retry arrives after the pause and is a second, identical request.
    assert_eq!(m.next().body, NEW_TEXT);
    assert!(m.seen.recv_timeout(Duration::from_secs(3)).is_err());
}

#[test]
fn test_message_goes_through_the_channel_once() {
    let m = mock(vec![500]);
    let n = one(
        &format!(
            "[[notify]]\nkind = \"ntfy\"\noptions = {{ url = \"{}\", topic = \"t\" }}\n",
            m.base
        ),
        store(&[]),
    );
    assert!(test_message(n.as_ref(), "https://gate.example.com").is_err());
    let r = m.next();
    assert_eq!(r.header("Title"), Some("vault-gate: test"));
    assert!(r.body.contains("test notification"));
    assert!(r.body.contains("https://gate.example.com"));
    test_message(n.as_ref(), "https://gate.example.com").unwrap();
    m.next();
}

// ---------------------------------------------------------------- SMTP

type Transcript = Arc<Mutex<Vec<String>>>;

/// A minimal SMTP server for one connection: records every client line and the message data.
fn smtp_mock() -> (u16, Transcript, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Transcript = Arc::new(Mutex::new(Vec::new()));
    let l = log.clone();
    let h = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut w = stream.try_clone().unwrap();
        let mut r = BufReader::new(stream);
        let mut say = |s: &str| {
            w.write_all(s.as_bytes()).unwrap();
            w.write_all(b"\r\n").unwrap();
        };
        say("220 mock ESMTP");
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).unwrap() == 0 {
                return;
            }
            let cmd = line.trim_end().to_string();
            l.lock().unwrap().push(cmd.clone());
            let up = cmd.to_ascii_uppercase();
            if up.starts_with("EHLO") {
                say("250-mock");
                say("250-AUTH PLAIN LOGIN");
                say("250 8BITMIME");
            } else if up == "AUTH PLAIN" {
                say("334 ");
                line.clear();
                r.read_line(&mut line).unwrap();
                l.lock()
                    .unwrap()
                    .push(format!("AUTH-DATA {}", line.trim_end()));
                say("235 ok");
            } else if up.starts_with("AUTH PLAIN ") {
                say("235 ok");
            } else if up.starts_with("AUTH LOGIN") {
                say("334 VXNlcm5hbWU6");
                line.clear();
                r.read_line(&mut line).unwrap();
                l.lock()
                    .unwrap()
                    .push(format!("AUTH-USER {}", line.trim_end()));
                say("334 UGFzc3dvcmQ6");
                line.clear();
                r.read_line(&mut line).unwrap();
                l.lock()
                    .unwrap()
                    .push(format!("AUTH-PASS {}", line.trim_end()));
                say("235 ok");
            } else if up.starts_with("MAIL FROM") || up.starts_with("RCPT TO") {
                say("250 ok");
            } else if up == "DATA" {
                say("354 go");
                let mut data = String::new();
                loop {
                    line.clear();
                    r.read_line(&mut line).unwrap();
                    if line == ".\r\n" {
                        break;
                    }
                    data.push_str(&line);
                }
                l.lock().unwrap().push(format!("DATA\n{data}"));
                say("250 queued");
            } else if up == "QUIT" {
                say("221 bye");
                return;
            } else {
                say("250 ok");
            }
        }
    });
    (port, log, h)
}

#[test]
fn email_over_plain_smtp_with_login() {
    let (port, log, h) = smtp_mock();
    let n = one(
        &format!(
            r#"[[notify]]
kind = "email"
options = {{ smtp_host = "127.0.0.1", smtp_port = "{port}", security = "none", from = "vault-gate@example.com", to = "alice@example.com, bob@example.com", username = "vg" }}
credentials = {{ item = "smtp" }}
"#
        ),
        store(&[("smtp", "password", "mailpass")]),
    );
    assert_eq!(n.kind(), "email");
    n.send(&notice("new")).unwrap();
    h.join().unwrap();
    let log = log.lock().unwrap().join("\n");
    assert!(log.contains("MAIL FROM:<vault-gate@example.com>"), "{log}");
    assert!(log.contains("RCPT TO:<alice@example.com>"), "{log}");
    assert!(log.contains("RCPT TO:<bob@example.com>"), "{log}");
    assert!(log.contains("AUTH"), "{log}");
    // Undo quoted-printable soft line breaks.
    let data = log.rsplit_once("DATA\n").unwrap().1.replace("=\r\n", "");
    let data = data.as_str();
    assert!(
        data.contains("From: <vault-gate@example.com>")
            || data.contains("From: vault-gate@example.com"),
        "{data}"
    );
    assert!(data.contains("alice@example.com") && data.contains("bob@example.com"));
    assert!(
        data.contains("Subject: vault-gate: approval needed"),
        "{data}"
    );
    assert!(data.contains("Content-Type: text/plain"), "{data}");
    assert!(data.contains(NEW_TEXT), "{data}");
    // The SMTP password is never part of the message.
    assert!(!data.contains("mailpass"));
}

#[test]
fn email_without_login_and_without_operation() {
    let (port, log, h) = smtp_mock();
    let n = one(
        &format!(
            r#"[[notify]]
kind = "email"
include_operation = false
options = {{ smtp_host = "127.0.0.1", smtp_port = "{port}", security = "none", from = "Vault Gate <vault-gate@example.com>", to = "alice@example.com" }}
"#
        ),
        store(&[]),
    );
    n.send(&notice("new")).unwrap();
    h.join().unwrap();
    let log = log.lock().unwrap().join("\n");
    assert!(!log.contains("AUTH"), "{log}");
    assert!(
        log.contains("vault-gate: a request is waiting: https://gate.example.com/r/req-1"),
        "{log}"
    );
    assert!(
        !log.contains("alice-laptop") && !log.contains("read-backup-key"),
        "{log}"
    );
}

#[test]
fn email_tls_options_build_without_a_network() {
    // Implicit TLS and STARTTLS both set up their TLS configuration (and so the crypto provider)
    // before connecting; a refused connection is an error, not a panic.
    for sec in ["tls", "starttls"] {
        let n = one(
            &format!(
                "[[notify]]\nkind = \"email\"\noptions = {{ smtp_host = \"localhost\", smtp_port = \"1\", security = \"{sec}\", from = \"a@example.com\", to = \"b@example.com\" }}\n"
            ),
            store(&[]),
        );
        assert!(n.send(&notice("new")).is_err());
    }
}

// ---------------------------------------------------------------- the retry policy

/// A clock that stands still and records each wait instead of sleeping.
struct MockClock {
    now: SystemTime,
    slept: Mutex<Vec<Duration>>,
}

impl MockClock {
    fn new() -> Self {
        Self {
            now: SystemTime::UNIX_EPOCH + Duration::from_secs(1_766_000_000),
            slept: Mutex::new(Vec::new()),
        }
    }
    fn slept(&self) -> Vec<Duration> {
        self.slept.lock().unwrap().clone()
    }
}

impl Clock for MockClock {
    fn now(&self) -> SystemTime {
        self.now
    }
    fn sleep(&self, d: Duration) {
        self.slept.lock().unwrap().push(d);
    }
}

/// An HTTP server whose first answer is `status` with `Retry-After: retry_after`, then 200.
fn delaying(status: u16, retry_after: String) -> Mock {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let (tx, seen) = channel();
    std::thread::spawn(move || {
        for (i, req) in server.incoming_requests().enumerate() {
            let _ = tx.send(Rec {
                method: req.method().to_string(),
                url: req.url().to_string(),
                headers: Vec::new(),
                body: String::new(),
            });
            let mut r = tiny_http::Response::empty(if i == 0 { status } else { 200 });
            if i == 0 {
                r = r.with_header(
                    format!("Retry-After: {retry_after}")
                        .parse::<tiny_http::Header>()
                        .unwrap(),
                );
            }
            let _ = req.respond(r);
        }
    });
    Mock { base, seen }
}

fn ntfy_at(base: &str) -> Arc<Channel> {
    one(
        &format!("[[notify]]\nkind = \"ntfy\"\noptions = {{ url = \"{base}\", topic = \"t\" }}\n"),
        store(&[]),
    )
}

#[test]
fn a_server_delay_given_as_an_http_date_is_waited_for() {
    for status in [429, 503] {
        let clock = MockClock::new();
        let date = httpdate::fmt_http_date(clock.now + Duration::from_secs(7));
        let m = delaying(status, date);
        deliver(&ntfy_at(&m.base), &notice("new"), &clock).unwrap();
        m.next();
        m.next();
        assert_eq!(clock.slept(), vec![Duration::from_secs(7)], "{status}");
    }
    // A date further away than vault-gate waits is not retried.
    let clock = MockClock::new();
    let m = delaying(
        503,
        httpdate::fmt_http_date(clock.now + Duration::from_secs(120)),
    );
    assert!(deliver(&ntfy_at(&m.base), &notice("new"), &clock).is_err());
    m.next();
    assert!(clock.slept().is_empty());
    assert!(m.seen.recv_timeout(Duration::from_millis(300)).is_err());
}

/// A secret store that cannot be read, counting each attempt.
struct Locked(AtomicUsize);

impl Secrets for Locked {
    fn resolve(&self, _r: &SecretRef) -> Result<String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Error::Backend("the store is locked".into()))
    }
}

#[test]
fn a_credential_that_cannot_be_read_is_not_retried() {
    let locked = Arc::new(Locked(AtomicUsize::new(0)));
    let n = build(
        "[[notify]]\nkind = \"slack\"\ncredentials = { item = \"s\" }\n",
        locked.clone(),
    )
    .unwrap()
    .remove(0);
    let clock = MockClock::new();
    assert!(deliver(&n, &notice("new"), &clock).is_err());
    assert_eq!(locked.0.load(Ordering::SeqCst), 1);
    assert!(clock.slept().is_empty());
}

/// An SMTP server that answers `MAIL FROM` on connection `i` with `replies[i]` (then `250 ok`),
/// and counts the connections.
fn smtp_scripted(replies: Vec<&'static str>) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let i = c.fetch_add(1, Ordering::SeqCst);
            let mut w = stream.try_clone().unwrap();
            let mut r = BufReader::new(stream);
            let mut say = |s: &str| {
                let _ = w.write_all(format!("{s}\r\n").as_bytes());
            };
            say("220 mock ESMTP");
            let mut line = String::new();
            loop {
                line.clear();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let up = line.trim_end().to_ascii_uppercase();
                if up.starts_with("MAIL FROM") {
                    say(replies.get(i).copied().unwrap_or("250 ok"));
                } else if up == "DATA" {
                    say("354 go");
                    while r.read_line(&mut line).unwrap_or(0) > 0 && !line.ends_with("\r\n.\r\n") {}
                    say("250 queued");
                } else if up == "QUIT" {
                    say("221 bye");
                    break;
                } else {
                    say("250 ok");
                }
            }
        }
    });
    (port, count)
}

fn email_at(host: &str, port: u16, security: &str) -> Arc<Channel> {
    one(
        &format!(
            "[[notify]]\nkind = \"email\"\noptions = {{ smtp_host = \"{host}\", smtp_port = \"{port}\", security = \"{security}\", from = \"a@example.com\", to = \"b@example.com\" }}\n"
        ),
        store(&[]),
    )
}

#[test]
fn an_smtp_4yz_reply_is_retried_and_the_retry_can_succeed() {
    let (port, conns) = smtp_scripted(vec!["451 4.3.0 try again later"]);
    let clock = MockClock::new();
    deliver(&email_at("127.0.0.1", port, "none"), &notice("new"), &clock).unwrap();
    assert_eq!(conns.load(Ordering::SeqCst), 2);
    assert_eq!(clock.slept().len(), 1);
}

#[test]
fn an_smtp_5yz_reply_is_not_retried() {
    let (port, conns) = smtp_scripted(vec!["550 5.7.1 relaying denied"; 2]);
    let clock = MockClock::new();
    let e = deliver(&email_at("127.0.0.1", port, "none"), &notice("new"), &clock).unwrap_err();
    assert!(e.to_string().contains("550"), "{e}");
    assert_eq!(conns.load(Ordering::SeqCst), 1);
    assert!(clock.slept().is_empty());
}

/// A TLS server with a self-signed certificate no client trusts; counts the connections.
fn untrusted_tls() -> (u16, Arc<AtomicUsize>) {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            c.fetch_add(1, Ordering::SeqCst);
            let mut conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
            while conn.complete_io(&mut stream).is_ok() && conn.is_handshaking() {}
        }
    });
    (port, count)
}

#[test]
fn a_certificate_failure_is_not_retried() {
    let (port, conns) = untrusted_tls();
    let clock = MockClock::new();
    let e = deliver(
        &ntfy_at(&format!("https://127.0.0.1:{port}")),
        &notice("new"),
        &clock,
    )
    .unwrap_err();
    assert_eq!(conns.load(Ordering::SeqCst), 1, "{e}");
    assert!(clock.slept().is_empty(), "{e}");

    let (port, conns) = untrusted_tls();
    let clock = MockClock::new();
    let e = deliver(&email_at("127.0.0.1", port, "tls"), &notice("new"), &clock).unwrap_err();
    assert_eq!(conns.load(Ordering::SeqCst), 1, "{e}");
    assert!(clock.slept().is_empty(), "{e}");
}

#[test]
fn a_refused_connection_is_retried() {
    let clock = MockClock::new();
    assert!(deliver(&ntfy_at("http://127.0.0.1:1"), &notice("new"), &clock).is_err());
    assert_eq!(clock.slept(), vec![Duration::from_secs(2)]);
    let clock = MockClock::new();
    assert!(deliver(&email_at("127.0.0.1", 1, "none"), &notice("new"), &clock).is_err());
    assert_eq!(clock.slept(), vec![Duration::from_secs(2)]);
}
