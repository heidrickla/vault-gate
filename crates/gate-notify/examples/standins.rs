//! A local stand-in for Pushover, Discord and Slack, for running the real vault-gate binary
//! against channels that have no server of their own. It answers as each service's published API
//! documentation says (Pushover's messages API, Discord's execute-webhook endpoint, Slack's
//! incoming webhooks), checks every request against it, and appends one JSON line per request to
//! a log file: the channel, the path with its secret part cut, the decoded body, and a list of
//! documentation violations (empty when the request is as documented).
//!
//!   standins <port> <log file>
//!
//! `POST /__mode` with a status code as its body (`200`, `404`, `429`, `503`) makes every later
//! answer that status, with `Retry-After: 1` for 429; `ok` restores the documented answers.
//! This is not the real service, and nothing leaves the machine.

use std::io::Write;
use std::sync::Mutex;

use serde_json::{Value, json};

fn form(body: &str) -> serde_json::Map<String, Value> {
    body.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), Value::String(unpct(v))))
        .collect()
}

fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn alnum30(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 30 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn main() {
    let mut args = std::env::args().skip(1);
    let port = args.next().expect("port");
    let log_path = args.next().expect("log file");
    let server = tiny_http::Server::http(format!("127.0.0.1:{port}")).expect("listen");
    let mode = Mutex::new(String::from("ok"));
    for mut req in server.incoming_requests() {
        let mut body = String::new();
        let _ = req.as_reader().read_to_string(&mut body);
        let path = req.url().split('?').next().unwrap_or("").to_string();
        if path == "/__mode" {
            *mode.lock().unwrap() = body.trim().to_string();
            let _ = req.respond(tiny_http::Response::from_string("{}"));
            continue;
        }
        let ctype = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("Content-Type"))
            .map(|h| h.value.to_string())
            .unwrap_or_default();
        let has_auth = req.headers().iter().any(|h| h.field.equiv("Authorization"));
        let mut viol: Vec<&str> = Vec::new();
        let (kind, shown_path, data): (&str, String, Value);
        if path == "/1/messages.json" {
            kind = "pushover";
            shown_path = path.clone();
            let f = form(&body);
            if !ctype.starts_with("application/x-www-form-urlencoded")
                && !ctype.starts_with("application/json")
            {
                viol.push("content type");
            }
            for k in ["token", "user", "message"] {
                if f.get(k).and_then(Value::as_str).is_none_or(str::is_empty) {
                    viol.push("a required parameter is missing");
                }
            }
            if !alnum30(f.get("token").unwrap_or(&Value::Null)) {
                viol.push("token is not 30 letters and digits");
            }
            if !alnum30(f.get("user").unwrap_or(&Value::Null)) {
                viol.push("user is not 30 letters and digits");
            }
            for (k, lim) in [
                ("message", 1024),
                ("title", 250),
                ("url", 512),
                ("url_title", 100),
            ] {
                if f.get(k)
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.chars().count() > lim)
                {
                    viol.push("a parameter is over its documented length");
                }
            }
            if has_auth || req.url().contains("token=") {
                viol.push("the token is outside the body");
            }
            // The credentials are not logged.
            let mut shown = f.clone();
            shown.remove("token");
            shown.remove("user");
            data = Value::Object(shown);
        } else if let Some(rest) = path.strip_prefix("/api/webhooks/") {
            kind = "discord";
            let parts: Vec<&str> = rest.split('/').collect();
            shown_path = format!("/api/webhooks/{}/<token>", parts.first().unwrap_or(&""));
            if parts.len() != 2 || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
                viol.push("path is not /webhooks/{id}/{token}");
            }
            if !ctype.starts_with("application/json") || has_auth {
                viol.push("content type or authorization header");
            }
            let j: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            match j["content"].as_str() {
                Some(c) if !c.is_empty() && c.chars().count() <= 2000 => {}
                _ => viol.push("content is empty or over 2000 characters"),
            }
            if j["allowed_mentions"]["parse"] != json!([]) {
                viol.push("allowed_mentions.parse is not empty");
            }
            data = j;
        } else if path.starts_with("/services/") {
            kind = "slack";
            shown_path = "/services/<T>/<B>/<token>".into();
            if !ctype.starts_with("application/json") || has_auth {
                viol.push("content type or authorization header");
            }
            let j: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            if j["text"].as_str().is_none_or(str::is_empty) {
                viol.push("text is empty");
            }
            data = j;
        } else {
            kind = "unknown";
            shown_path = path.clone();
            viol.push("unknown path");
            data = Value::Null;
        }
        let line = json!({"kind": kind, "path": shown_path, "data": data, "violations": viol});
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&log_path)
        {
            let _ = writeln!(f, "{line}");
        }
        let m = mode.lock().unwrap().clone();
        let resp = match m.parse::<u16>() {
            Ok(code) if code != 200 => {
                let mut r = tiny_http::Response::from_string("").with_status_code(code);
                if code == 429 {
                    r = r.with_header("Retry-After: 1".parse::<tiny_http::Header>().unwrap());
                }
                r
            }
            _ if !viol.is_empty() => {
                tiny_http::Response::from_string("violation").with_status_code(400)
            }
            _ => match kind {
                "pushover" => tiny_http::Response::from_string(
                    r#"{"status":1,"request":"647d2300-702c-4b38-8b2f-d56326ae460b"}"#,
                ),
                "discord" => tiny_http::Response::from_string("").with_status_code(204),
                _ => tiny_http::Response::from_string("ok"),
            },
        };
        let _ = req.respond(resp);
    }
}
