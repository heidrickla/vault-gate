//! Stand-ins for Pushover, Discord and Slack, which have no server to run locally. Each stand-in
//! answers as the service's published API documentation says (Pushover's messages API, Discord's
//! execute-webhook endpoint, Slack's incoming webhooks), and each test checks what vault-gate sent
//! against that documentation: method, path, headers, body and where the credential travels. These
//! are not the real services. Also here: how every channel treats hostile text, and what a failing
//! channel does. Nothing leaves the machine.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use gate_core::config::{Config, SecretRef};
use gate_core::plugin::{Notice, Secrets};
use gate_core::{Error, Result};
use gate_notify::{Channel, Clock, deliver, dispatch, failures, notifiers, test_message};
use serde_json::{Value, json};

// ---------------------------------------------------------------- helpers

struct Store(BTreeMap<String, String>);

impl Secrets for Store {
    fn resolve(&self, r: &SecretRef) -> Result<String> {
        self.0
            .get(&r.item)
            .cloned()
            .ok_or_else(|| Error::NotFound(r.item.clone()))
    }
}

fn store(items: &[(&str, &str)]) -> Arc<dyn Secrets> {
    Arc::new(Store(
        items
            .iter()
            .map(|(i, v)| (i.to_string(), v.to_string()))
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
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
    /// The urlencoded form body as a map.
    fn form(&self) -> BTreeMap<String, String> {
        self.body
            .split('&')
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap();
                (k.to_string(), unpct(v))
            })
            .collect()
    }
}

fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            assert_ne!(b[i], b'+', "a form body from vault-gate uses %20, not +");
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// A stand-in server: answers with the queued (status, body, content type) and then with `ok`.
struct Standin {
    base: String,
    seen: Receiver<Rec>,
}

fn standin(
    answers: Vec<(u16, &'static str, &'static str)>,
    ok: (u16, &'static str, &'static str),
) -> Standin {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let (tx, seen) = channel();
    std::thread::spawn(move || {
        let mut answers = answers.into_iter();
        for mut req in server.incoming_requests() {
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let _ = tx.send(Rec {
                method: req.method().to_string(),
                url: req.url().to_string(),
                headers: req
                    .headers()
                    .iter()
                    .map(|h| (h.field.to_string(), h.value.to_string()))
                    .collect(),
                body,
            });
            let (code, text, ctype) = answers.next().unwrap_or(ok);
            let resp = tiny_http::Response::from_string(text)
                .with_status_code(code)
                .with_header(
                    format!("Content-Type: {ctype}")
                        .parse::<tiny_http::Header>()
                        .unwrap(),
                );
            let _ = req.respond(resp);
        }
    });
    Standin { base, seen }
}

const PUSHOVER_OK: (u16, &str, &str) = (
    200,
    r#"{"status":1,"request":"647d2300-702c-4b38-8b2f-d56326ae460b"}"#,
    "application/json",
);
const DISCORD_OK: (u16, &str, &str) = (204, "", "text/plain");
const SLACK_OK: (u16, &str, &str) = (200, "ok", "text/plain");

impl Standin {
    fn next(&self) -> Rec {
        self.seen.recv_timeout(Duration::from_secs(5)).unwrap()
    }
    fn none_more(&self) {
        assert!(self.seen.recv_timeout(Duration::from_millis(300)).is_err());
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

fn one(toml: &str, secrets: Arc<dyn Secrets>) -> Arc<Channel> {
    let cfg = Config::parse(toml).unwrap();
    let mut v = notifiers(&cfg, secrets).unwrap();
    assert_eq!(v.len(), 1);
    v.remove(0)
}

const PUSHOVER_TOKEN: &str = "azGDORePK8gMaC0QOYAMyEEuzJnyUi";
const PUSHOVER_USER: &str = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG";

fn pushover(s: &Standin) -> Arc<Channel> {
    one(
        &format!(
            "[[notify]]\nkind = \"pushover\"\noptions = {{ user = \"{PUSHOVER_USER}\", endpoint = \"{}/1/messages.json\" }}\ncredentials = {{ item = \"p\" }}\n",
            s.base
        ),
        store(&[("p", PUSHOVER_TOKEN)]),
    )
}

const DISCORD_SECRET: &str = "Zk3q9xV1b7Yc2LmN8aPd4RtUe6WfHgJi0KoS5vXy1CzAb";

fn discord(s: &Standin) -> Arc<Channel> {
    let hook = format!(
        "{}/api/webhooks/123456789012345678/{DISCORD_SECRET}",
        s.base
    );
    one(
        "[[notify]]\nkind = \"discord\"\ncredentials = { item = \"d\" }\n",
        store(&[("d", &hook)]),
    )
}

const SLACK_SECRET: &str = "Xx7Qm2Lp9Rt4Vb8Nc1Za5Sd3";

fn slack(s: &Standin) -> Arc<Channel> {
    let hook = format!("{}/services/T0AAAAAAA/B0BBBBBBB/{SLACK_SECRET}", s.base);
    one(
        "[[notify]]\nkind = \"slack\"\ncredentials = { item = \"s\" }\n",
        store(&[("s", &hook)]),
    )
}

const NEW_TEXT: &str = "vault-gate: alice-laptop asks to run read-backup-key. Approve or reject: https://gate.example.com/r/req-1";

// ---------------------------------------------------------------- the documentation, point by point

#[test]
fn pushover_request_matches_the_messages_api() {
    // https://pushover.net/api: POST https://api.pushover.net/1/messages.json with token (the
    // 30 character application token), user (the 30 character user key) and message (at most
    // 1024 characters) in the body; title at most 250, url at most 512, url_title at most 100.
    // The credential travels in the body only. Success is 200 with {"status":1,...}.
    let s = standin(vec![], PUSHOVER_OK);
    pushover(&s).send(&notice("new")).unwrap();
    let r = s.next();
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "/1/messages.json");
    assert_eq!(
        r.header("Content-Type"),
        Some("application/x-www-form-urlencoded")
    );
    let f = r.form();
    assert_eq!(f["token"], PUSHOVER_TOKEN);
    assert_eq!(f["token"].len(), 30);
    assert_eq!(f["user"], PUSHOVER_USER);
    assert_eq!(f["user"].len(), 30);
    assert_eq!(f["message"], NEW_TEXT);
    assert!(f["message"].len() <= 1024);
    assert!(f["title"].len() <= 250);
    assert!(f["url"].len() <= 512 && f["url_title"].len() <= 100);
    // Only documented parameters; nothing that turns HTML or monospace on.
    for k in f.keys() {
        assert!(
            ["token", "user", "message", "title", "url", "url_title"].contains(&k.as_str()),
            "unexpected parameter {k}"
        );
    }
    assert!(!r.url.contains(PUSHOVER_TOKEN));
    assert!(
        r.headers.iter().all(|(_, v)| !v.contains(PUSHOVER_TOKEN)),
        "the token is in a header"
    );
}

#[test]
fn discord_request_matches_the_execute_webhook_endpoint() {
    // Discord's Execute Webhook: POST /api/webhooks/{id}/{token} with a JSON body whose content
    // is at most 2000 characters; allowed_mentions.parse lists what may ping; no wait parameter
    // means 204 No Content. The webhook token is in the path, never a header or the query.
    let s = standin(vec![], DISCORD_OK);
    discord(&s).send(&notice("new")).unwrap();
    let r = s.next();
    assert_eq!(r.method, "POST");
    assert_eq!(
        r.url,
        format!("/api/webhooks/123456789012345678/{DISCORD_SECRET}")
    );
    assert_eq!(r.header("Content-Type"), Some("application/json"));
    assert!(r.header("Authorization").is_none());
    let j = r.json();
    assert_eq!(j["content"], NEW_TEXT);
    assert!(j["content"].as_str().unwrap().len() <= 2000);
    assert_eq!(j["allowed_mentions"], json!({"parse": []}));
    let keys: Vec<&String> = j.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["allowed_mentions", "content"]);
}

#[test]
fn slack_request_matches_the_incoming_webhook() {
    // Slack incoming webhooks: POST a JSON object with a text field to the webhook URL; the
    // answer is 200 with the body "ok". The secret is in the path.
    let s = standin(vec![], SLACK_OK);
    slack(&s).send(&notice("new")).unwrap();
    let r = s.next();
    assert_eq!(r.method, "POST");
    assert_eq!(
        r.url,
        format!("/services/T0AAAAAAA/B0BBBBBBB/{SLACK_SECRET}")
    );
    assert_eq!(r.header("Content-Type"), Some("application/json"));
    assert!(r.header("Authorization").is_none());
    assert_eq!(r.json(), json!({"text": NEW_TEXT}));
}

// ---------------------------------------------------------------- the strict level

fn strict_set(s: &Standin) -> Vec<(&'static str, Arc<Channel>)> {
    let hook_d = format!("{}/api/webhooks/1/{DISCORD_SECRET}", s.base);
    let hook_s = format!("{}/services/T/B/{SLACK_SECRET}", s.base);
    let cfg = Config::parse(&format!(
        r#"
[[notify]]
kind = "gotify"
options = {{ url = "{b}" }}
credentials = {{ item = "g" }}
include_operation = false
[[notify]]
kind = "matrix"
options = {{ homeserver = "{b}", room = "!r:example.com" }}
credentials = {{ item = "m" }}
include_operation = false
[[notify]]
kind = "pushover"
options = {{ user = "{PUSHOVER_USER}", endpoint = "{b}/1/messages.json" }}
credentials = {{ item = "p" }}
include_operation = false
[[notify]]
kind = "discord"
credentials = {{ item = "d" }}
include_operation = false
[[notify]]
kind = "slack"
credentials = {{ item = "s" }}
include_operation = false
"#,
        b = s.base
    ))
    .unwrap();
    let secrets = store(&[
        ("g", "GotifyAppToken1"),
        ("m", "syt_matrix_token"),
        ("p", PUSHOVER_TOKEN),
        ("d", &hook_d),
        ("s", &hook_s),
    ]);
    ["gotify", "matrix", "pushover", "discord", "slack"]
        .into_iter()
        .zip(notifiers(&cfg, secrets).unwrap())
        .collect()
}

#[test]
fn at_the_strict_level_no_channel_carries_the_operation_or_the_client() {
    let s = standin(vec![], SLACK_OK);
    let mut n = notice("new");
    n.operation = "read-backup-key".into();
    n.client = "alice-laptop".into();
    for event in ["new", "approved", "rejected", "done", "failed", "test"] {
        n.event = event.into();
        for (kind, ch) in strict_set(&s) {
            ch.send(&n).unwrap();
            let r = s.next();
            let body = if kind == "pushover" {
                unpct(&r.body)
            } else {
                r.body.clone()
            };
            let everything = format!("{} {} {:?} {}", r.url, body, r.headers, kind);
            for secret_name in ["read-backup-key", "alice-laptop", "backup", "alice"] {
                assert!(
                    !everything.contains(secret_name),
                    "{kind} {event} carries {secret_name}: {}",
                    r.body
                );
            }
            assert!(
                everything.contains("gate.example.com/r/req-1"),
                "{kind} {event} lost the link"
            );
        }
    }
}

// ---------------------------------------------------------------- hostile text

const HOSTILE: &str = "<b>bob</b> @everyone @here <!channel> <!here> <@U024BE7LH> <https://evil.example|click> *bold* _it_ `code` ~s~ ||spoiler|| [l](https://evil.example) &amp; \"q\" 'a' end";

fn hostile() -> Notice {
    let mut n = notice("new");
    n.client = format!("{HOSTILE}\nsecond line\r\n\tthird");
    n.operation = format!("{HOSTILE}\u{202e}rtl\u{0}nul");
    n
}

#[test]
fn hostile_names_stay_one_line_of_plain_text_on_every_channel() {
    let s = standin(vec![], SLACK_OK);
    let hook_d = format!("{}/api/webhooks/1/{DISCORD_SECRET}", s.base);
    let hook_s = format!("{}/services/T/B/{SLACK_SECRET}", s.base);
    let cfg = Config::parse(&format!(
        r#"
[[notify]]
kind = "gotify"
options = {{ url = "{b}" }}
credentials = {{ item = "g" }}
[[notify]]
kind = "pushover"
options = {{ user = "{PUSHOVER_USER}", endpoint = "{b}/1/messages.json" }}
credentials = {{ item = "p" }}
[[notify]]
kind = "discord"
credentials = {{ item = "d" }}
[[notify]]
kind = "slack"
credentials = {{ item = "s" }}
[[notify]]
kind = "matrix"
options = {{ homeserver = "{b}", room = "!r:example.com" }}
credentials = {{ item = "m" }}
"#,
        b = s.base
    ))
    .unwrap();
    let secrets = store(&[
        ("g", "GotifyAppToken1"),
        ("p", PUSHOVER_TOKEN),
        ("d", &hook_d),
        ("s", &hook_s),
        ("m", "syt_matrix_token"),
    ]);
    let list = notifiers(&cfg, secrets).unwrap();
    let n = hostile();

    // gotify: the message is plain text (no client::display markdown content type) and is one line.
    list[0].send(&n).unwrap();
    let j = s.next().json();
    let msg = j["message"].as_str().unwrap();
    assert!(!msg.contains(['\n', '\r', '\t', '\0']), "{msg:?}");
    assert!(
        !msg.contains(['\u{202e}', '\u{200b}']),
        "a bidi override or zero-width mark survives: {msg:?}"
    );
    assert!(j["extras"].get("client::display").is_none(), "{j}");

    // pushover: no html or monospace flag; the form round-trips to one line.
    list[1].send(&n).unwrap();
    let f = s.next().form();
    assert!(!f.contains_key("html") && !f.contains_key("monospace"));
    assert!(
        !f["message"].contains(['\n', '\r', '\t', '\0']),
        "{:?}",
        f["message"]
    );

    // discord: nothing may ping, whatever the text.
    list[2].send(&n).unwrap();
    let j = s.next().json();
    assert_eq!(j["allowed_mentions"], json!({"parse": []}));
    assert!(!j["content"].as_str().unwrap().contains(['\n', '\r']));

    // slack: the text field is mrkdwn, where <!channel>, <!here>, <@U...> and <url|text> are
    // control sequences; Slack's documentation says to send & < > as &amp; &lt; &gt;.
    list[3].send(&n).unwrap();
    let text = s.next().json()["text"].as_str().unwrap().to_string();
    assert!(
        !text.contains(['<', '>']),
        "slack text has control characters: {text}"
    );
    assert!(
        text.contains("&lt;!channel&gt;") && text.contains("&amp;amp;"),
        "{text}"
    );
    assert!(!text.contains('\n'));

    // matrix: the HTML body has the one anchor vault-gate builds and no markup from the names.
    list[4].send(&n).unwrap();
    let j = s.next().json();
    let html = j["formatted_body"].as_str().unwrap();
    assert_eq!(
        html.matches('<').count(),
        2,
        "only the anchor's tags: {html}"
    );
    assert!(html.contains("&lt;b&gt;bob&lt;/b&gt;"));
    assert!(!j["body"].as_str().unwrap().contains('\n'));
    s.none_more();
}

#[test]
fn a_secret_is_never_part_of_any_message() {
    let s = standin(vec![], SLACK_OK);
    let n = notice("new");
    pushover(&s).send(&n).unwrap();
    let r = s.next();
    assert!(!r.form()["message"].contains(PUSHOVER_TOKEN));
    discord(&s).send(&n).unwrap();
    assert!(
        !s.next().json()["content"]
            .as_str()
            .unwrap()
            .contains(DISCORD_SECRET)
    );
    slack(&s).send(&n).unwrap();
    assert!(
        !s.next().json()["text"]
            .as_str()
            .unwrap()
            .contains(SLACK_SECRET)
    );
}

// ---------------------------------------------------------------- failing channels

#[test]
fn error_answers_are_reported_with_the_status_and_without_the_secret() {
    for (code, body, ctype) in [
        (
            400,
            r#"{"status":0,"errors":["application token is invalid"]}"#,
            "application/json",
        ),
        (429, "", "text/plain"),
        (500, "rollup_error", "text/plain"),
        (503, "", "text/plain"),
    ] {
        let s = standin(vec![(code, body, ctype)], PUSHOVER_OK);
        let e = pushover(&s).send(&notice("new")).unwrap_err().to_string();
        assert!(e.contains(&code.to_string()), "{e}");
        assert!(
            !e.contains(PUSHOVER_TOKEN) && !e.contains(PUSHOVER_USER),
            "{e}"
        );

        let s = standin(vec![(code, "", "text/plain")], DISCORD_OK);
        let e = discord(&s).send(&notice("new")).unwrap_err().to_string();
        assert!(e.contains(&code.to_string()), "{e}");
        assert!(
            !e.contains(DISCORD_SECRET) && !e.contains("123456789012345678"),
            "{e}"
        );

        let s = standin(vec![(code, body, ctype)], SLACK_OK);
        let e = slack(&s).send(&notice("new")).unwrap_err().to_string();
        assert!(e.contains(&code.to_string()), "{e}");
        assert!(!e.contains(SLACK_SECRET), "{e}");
    }
}

#[test]
fn a_redirect_is_a_failure_and_is_not_followed() {
    // A gotify url of http://... behind a proxy that answers 301 to https is the usual way to
    // meet a redirect. Following it turns the POST into a GET that the server answers 200, so the
    // notice would be reported as sent and never arrive; and the application token header would
    // go along to wherever Location points. A redirect is an error that names its status.
    let target = standin(vec![], SLACK_OK);
    let redirect = format!("{}/message", target.base);
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            let r = tiny_http::Response::empty(301).with_header(
                format!("Location: {redirect}")
                    .parse::<tiny_http::Header>()
                    .unwrap(),
            );
            let _ = req.respond(r);
        }
    });
    let g = one(
        &format!(
            "[[notify]]\nkind = \"gotify\"\noptions = {{ url = \"{base}\" }}\ncredentials = {{ item = \"g\" }}\n"
        ),
        store(&[("g", "GotifyAppToken1")]),
    );
    let e = g.send(&notice("new")).unwrap_err().to_string();
    assert!(e.contains("301"), "{e}");
    assert!(!e.contains("GotifyAppToken1"), "{e}");
    target.none_more();

    let hook = format!("{base}/services/T/B/{SLACK_SECRET}");
    let n = one(
        "[[notify]]\nkind = \"slack\"\ncredentials = { item = \"s\" }\n",
        store(&[("s", &hook)]),
    );
    let e = n.send(&notice("new")).unwrap_err().to_string();
    assert!(e.contains("301") && !e.contains(SLACK_SECRET), "{e}");
    target.none_more();
}

#[test]
fn an_unreachable_host_does_not_echo_the_secret() {
    for hook in [
        format!("http://127.0.0.1:1/api/webhooks/1/{DISCORD_SECRET}"),
        format!("https://127.0.0.1:1/api/webhooks/1/{DISCORD_SECRET}"),
    ] {
        let n = one(
            "[[notify]]\nkind = \"discord\"\ncredentials = { item = \"d\" }\n",
            store(&[("d", &hook)]),
        );
        let e = n.send(&notice("new")).unwrap_err().to_string();
        assert!(!e.contains(DISCORD_SECRET), "{e}");
        assert!(e.starts_with("discord:"), "{e}");
    }
}

#[test]
fn a_credential_with_a_stray_newline_fails_without_echoing_it() {
    // A secret saved with a trailing newline (a pasted token usually has one) must not make the
    // channel fail for ever with an error that quotes the secret.
    let s = standin(vec![], PUSHOVER_OK);
    let hook = format!("{}/services/T/B/{SLACK_SECRET}\n", s.base);
    let n = one(
        "[[notify]]\nkind = \"slack\"\ncredentials = { item = \"s\" }\n",
        store(&[("s", &hook)]),
    );
    let r = n.send(&notice("new"));
    match r {
        Ok(()) => assert!(s.next().url.ends_with(SLACK_SECRET)),
        Err(e) => assert!(!e.to_string().contains(SLACK_SECRET), "{e}"),
    }
    let g = one(
        &format!(
            "[[notify]]\nkind = \"gotify\"\noptions = {{ url = \"{}\" }}\ncredentials = {{ item = \"g\" }}\n",
            s.base
        ),
        store(&[("g", "GotifyAppToken1\n")]),
    );
    match g.send(&notice("new")) {
        Ok(()) => assert_eq!(s.next().header("X-Gotify-Key"), Some("GotifyAppToken1")),
        Err(e) => assert!(!e.to_string().contains("GotifyAppToken1"), "{e}"),
    }
}

#[test]
fn a_server_that_never_answers_ends_at_the_time_limit() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let held = Arc::new(Mutex::new(Vec::new()));
    let h2 = held.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            h2.lock().unwrap().push(c); // accept and say nothing
        }
    });
    let hook = format!("http://127.0.0.1:{port}/api/webhooks/1/{DISCORD_SECRET}");
    let n = one(
        "[[notify]]\nkind = \"discord\"\ncredentials = { item = \"d\" }\n",
        store(&[("d", &hook)]),
    );
    let t = Instant::now();
    let e = n.send(&notice("new")).unwrap_err().to_string();
    let took = t.elapsed();
    assert!(
        took >= Duration::from_secs(9) && took < Duration::from_secs(12),
        "{took:?}"
    );
    assert!(!e.contains(DISCORD_SECRET), "{e}");
}

#[test]
fn the_test_message_is_a_new_message_every_time() {
    // A homeserver answers a repeated transaction id with the first event instead of posting
    // again, so two `notify test` runs must not share one.
    let s = standin(vec![], SLACK_OK);
    let n = one(
        &format!(
            "[[notify]]\nkind = \"matrix\"\noptions = {{ homeserver = \"{}\", room = \"!r:example.com\" }}\ncredentials = {{ item = \"m\" }}\n",
            s.base
        ),
        store(&[("m", "syt_matrix_token")]),
    );
    test_message(n.as_ref(), "https://gate.example.com").unwrap();
    test_message(n.as_ref(), "https://gate.example.com").unwrap();
    let a = s.next().url;
    let b = s.next().url;
    assert_ne!(a, b, "both test messages used one transaction id");
}

#[test]
fn a_retry_of_one_notice_keeps_its_transaction_id() {
    let s = standin(vec![(500, "", "text/plain")], SLACK_OK);
    let n = one(
        &format!(
            "[[notify]]\nkind = \"matrix\"\noptions = {{ homeserver = \"{}\", room = \"!r:example.com\" }}\ncredentials = {{ item = \"m\" }}\n",
            s.base
        ),
        store(&[("m", "syt_matrix_token")]),
    );
    let nn = notice("new");
    assert!(n.send(&nn).is_err());
    n.send(&nn).unwrap();
    assert_eq!(s.next().url, s.next().url);
}

// ---------------------------------------------------------------- what a retry can fix

/// A stand-in whose first answer is `first` (status and an optional Retry-After header) and whose
/// later answers are `ok`; with `repeat` the first answer is every answer.
fn scripted(
    first: (u16, Option<&'static str>),
    repeat: bool,
    ok: (u16, &'static str, &'static str),
) -> Standin {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let (tx, seen) = channel();
    std::thread::spawn(move || {
        for (n, mut req) in server.incoming_requests().enumerate() {
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let _ = tx.send(Rec {
                method: req.method().to_string(),
                url: req.url().to_string(),
                headers: Vec::new(),
                body,
            });
            let resp = if n == 0 || repeat {
                let mut r = tiny_http::Response::from_string("").with_status_code(first.0);
                if let Some(secs) = first.1 {
                    r = r.with_header(
                        format!("Retry-After: {secs}")
                            .parse::<tiny_http::Header>()
                            .unwrap(),
                    );
                }
                r
            } else {
                tiny_http::Response::from_string(ok.1).with_status_code(ok.0)
            };
            let _ = req.respond(resp);
        }
    });
    Standin { base, seen }
}

fn cloud(s: &Standin) -> Vec<(&'static str, Arc<Channel>)> {
    vec![
        ("pushover", pushover(s)),
        ("discord", discord(s)),
        ("slack", slack(s)),
    ]
}

/// A clock that stands still and records each wait instead of sleeping.
struct MockClock {
    now: SystemTime,
    slept: Mutex<Vec<Duration>>,
}

impl MockClock {
    fn new() -> Self {
        Self {
            now: SystemTime::now(),
            slept: Mutex::new(Vec::new()),
        }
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

/// Deliver once through the retry policy against a server that keeps failing: the final error
/// and the wait before the retry, if one was made.
fn retry_of(n: &Arc<Channel>) -> (String, Option<Duration>) {
    let clock = MockClock::new();
    let e = deliver(n, &notice("new"), &clock).unwrap_err().to_string();
    let slept = clock.slept.lock().unwrap().clone();
    assert!(slept.len() <= 1, "{slept:?}");
    (e, slept.first().copied())
}

#[test]
fn only_what_a_retry_can_fix_is_marked_retryable() {
    // A 4xx other than 429, and a redirect, answer the same again: no retry.
    for code in [400, 401, 403, 404, 410, 422, 301, 307] {
        let s = scripted((code, None), true, SLACK_OK);
        for (kind, n) in cloud(&s) {
            assert_eq!(retry_of(&n).1, None, "{kind} {code}");
        }
    }
    // A server error may pass; Pushover asks for at least 5 seconds before a repeat.
    for code in [500, 502, 503, 504] {
        let s = scripted((code, None), true, SLACK_OK);
        for (kind, n) in cloud(&s) {
            let wait = retry_of(&n).1.unwrap_or_else(|| panic!("{kind} {code}"));
            let least = if kind == "pushover" { 5 } else { 2 };
            assert_eq!(wait, Duration::from_secs(least), "{kind} {code}");
        }
    }
    // 429 waits as long as Retry-After says (Pushover's 429 is the monthly quota: never).
    let s = scripted((429, Some("7")), true, SLACK_OK);
    assert_eq!(retry_of(&discord(&s)).1, Some(Duration::from_secs(7)));
    assert_eq!(retry_of(&slack(&s)).1, Some(Duration::from_secs(7)));
    assert_eq!(retry_of(&pushover(&s)).1, None);
    let s = scripted((429, None), true, SLACK_OK);
    assert_eq!(retry_of(&discord(&s)).1, Some(Duration::from_secs(2)));
    // A Retry-After beyond the cap is not waited for.
    let s = scripted((429, Some("120")), true, SLACK_OK);
    let (e, retry) = retry_of(&slack(&s));
    assert_eq!(retry, None);
    assert!(e.contains("120"), "{e}");
}

#[test]
fn a_connection_that_fails_is_retryable() {
    let n = one(
        "[[notify]]\nkind = \"ntfy\"\noptions = { url = \"http://127.0.0.1:1\", topic = \"t\" }\n",
        store(&[]),
    );
    assert!(retry_of(&n).1.is_some());
}

#[test]
fn a_secret_that_is_missing_is_not_retried() {
    let n = one(
        "[[notify]]\nkind = \"slack\"\ncredentials = { item = \"nope\" }\n",
        store(&[]),
    );
    assert_eq!(retry_of(&n).1, None);
}

#[test]
fn dispatch_sends_a_rejected_notice_once() {
    let s = scripted((404, None), true, SLACK_OK);
    dispatch(&[slack(&s)], notice("new"));
    s.next();
    // The retry would come after 2 seconds.
    assert!(s.seen.recv_timeout(Duration::from_secs(3)).is_err());
}

#[test]
fn dispatch_retries_a_server_error_once() {
    let s = scripted((503, None), false, SLACK_OK);
    dispatch(&[slack(&s)], notice("new"));
    s.next();
    s.next();
    assert!(s.seen.recv_timeout(Duration::from_secs(3)).is_err());
}

#[test]
fn dispatch_waits_for_retry_after_and_then_sends_again() {
    let s = scripted((429, Some("1")), false, DISCORD_OK);
    dispatch(&[discord(&s)], notice("new"));
    s.next();
    let t = Instant::now();
    s.next();
    let waited = t.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_millis(1900),
        "{waited:?}"
    );
}

// ---------------------------------------------------------------- Discord markdown

#[test]
fn discord_markdown_in_names_is_escaped_and_the_link_is_not() {
    let s = standin(vec![], DISCORD_OK);
    let mut n = notice("new");
    n.client = "alice_laptop".into();
    n.operation = "*a*~b~`c`||d||>e#f[g](h)<@1>".into();
    discord(&s).send(&n).unwrap();
    let j = s.next().json();
    let content = j["content"].as_str().unwrap();
    assert_eq!(
        content,
        "vault-gate: alice\\_laptop asks to run \\*a\\*\\~b\\~\\`c\\`\\|\\|d\\|\\|\\>e\\#f\\[g\\]\\(h\\)\\<\\@1\\>. Approve or reject: https://gate.example.com/r/req-1"
    );
    assert_eq!(j["allowed_mentions"], json!({"parse": []}));
    // The other channels keep the names as they are.
    let s = standin(vec![], SLACK_OK);
    slack(&s).send(&n).unwrap();
    assert!(
        s.next().json()["text"]
            .as_str()
            .unwrap()
            .contains("alice_laptop")
    );
}

// ---------------------------------------------------------------- last delivery, for doctor

fn temp_state() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("vg-notify-test-{}", gate_core::ids::random_hex(6)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A config under `state` with the given `[[notify]]` entries.
fn config(state: &std::path::Path, entries: &[&str]) -> Config {
    Config::parse(&format!(
        "[paths]\nstate_dir = \"{}\"\n{}",
        state.display(),
        entries
            .iter()
            .map(|e| format!("[[notify]]\n{e}\n"))
            .collect::<String>()
    ))
    .unwrap()
}

fn slack_entry(item: &str) -> String {
    format!("kind = \"slack\"\ncredentials = {{ item = \"{item}\" }}")
}

#[test]
fn the_last_delivery_is_recorded_and_doctor_can_see_it_fail() {
    let state = temp_state();
    let down = scripted((503, None), true, SLACK_OK);
    let gone = scripted((404, None), true, SLACK_OK);
    let up = standin(vec![], SLACK_OK);
    let hook = |s: &Standin| format!("{}/services/T/B/{SLACK_SECRET}", s.base);
    let secrets = store(&[("s", &hook(&down)), ("t", &hook(&gone)), ("u", &hook(&up))]);
    let ntfy = format!(
        "kind = \"ntfy\"\noptions = {{ url = \"{}\", topic = \"t\" }}",
        up.base
    );
    let cfg = config(&state, &[&ntfy, &slack_entry("s"), &slack_entry("t")]);
    let list = notifiers(&cfg, secrets.clone()).unwrap();
    assert!(failures(&cfg).is_empty(), "nothing recorded yet");

    // A test that fails is recorded for its own channel only.
    assert!(test_message(list[1].as_ref(), "https://gate.example.com").is_err());
    let f = failures(&cfg);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].0, "slack #2");
    assert!(f[0].1.contains("503") && f[0].1.contains("s ago"), "{f:?}");
    assert!(!f[0].1.contains(SLACK_SECRET));
    for e in std::fs::read_dir(state.join("notify-status")).unwrap() {
        let file = std::fs::read_to_string(e.unwrap().path()).unwrap();
        assert!(!file.contains(SLACK_SECRET), "a status file holds a secret");
    }

    // A notice that fails after the retry policy is recorded too (a 404 is not retried).
    deliver(&list[2], &notice("new"), &MockClock::new()).unwrap_err();
    let f = failures(&cfg);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f[1].0 == "slack #3" && f[1].1.contains("404"), "{f:?}");

    // The same channels in another order: each failure stays with its own destination.
    let moved = config(
        &state,
        &[
            &slack_entry("t"),
            &slack_entry("u"),
            &ntfy,
            &slack_entry("s"),
        ],
    );
    let f = failures(&moved);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f[0].0 == "slack #1" && f[0].1.contains("404"), "{f:?}");
    assert!(f[1].0 == "slack #4" && f[1].1.contains("503"), "{f:?}");

    // A later success clears its own channel and leaves the other's failure.
    let fixed = store(&[("s", &hook(&up)), ("t", &hook(&gone)), ("u", &hook(&up))]);
    let fixed_list = notifiers(&moved, fixed).unwrap();
    test_message(fixed_list[3].as_ref(), "https://gate.example.com").unwrap();
    let f = failures(&moved);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].0, "slack #1");

    // A channel replaced by another of the same kind at the same place starts with no status,
    // and so does a channel whose destination changed.
    let replaced = config(&state, &[&slack_entry("u"), &ntfy]);
    assert!(failures(&replaced).is_empty(), "{:?}", failures(&replaced));
    let changed = config(
        &state,
        &[&slack_entry("t").replace("item = \"t\"", "item = \"t\", field = \"url\"")],
    );
    assert!(failures(&changed).is_empty(), "{:?}", failures(&changed));
    std::fs::remove_dir_all(&state).unwrap();
}
