//! deSEC API v1 (desec.io): domains and record sets, as its published reference describes it.
//! Not the real service.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::common;
use crate::harness::*;

const TOKEN: &str = "tK3o9Zq2uXv8LmN5pR7sT1wY4aB6";

#[derive(Default)]
struct Desec {
    domains: Vec<String>,
    /// (domain, subname, type) -> (ttl, records as deSEC shows them).
    sets: BTreeMap<(String, String, String), (u64, Vec<String>)>,
    violations: Vec<String>,
    puts: usize,
}

fn detail(status: u16, msg: &str) -> Reply {
    Reply::json(status, json!({"detail": msg}))
}

fn valid(ty: &str, r: &str) -> Result<(), String> {
    match ty {
        "TXT" if !(r.starts_with('"') && r.ends_with('"') && r.len() >= 2) => Err(format!(
            "Record content for type TXT malformed: Unquoted text: {r}"
        )),
        "CAA" => {
            let mut it = r.splitn(3, ' ');
            let (f, t, v) = (
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
            );
            if f.parse::<u8>().is_ok()
                && !t.is_empty()
                && v.starts_with('"')
                && v.ends_with('"')
                && v.len() >= 2
            {
                Ok(())
            } else {
                Err(format!("Record content for type CAA malformed: {r}"))
            }
        }
        _ => Ok(()),
    }
}

fn handle(st: &mut Desec, req: &Req) -> Reply {
    if req.header("authorization") != Some(&format!("Token {TOKEN}")) {
        return detail(401, "Invalid token.");
    }
    let Some(p) = req.path().strip_prefix("/api/v1/domains/") else {
        st.violations.push(format!("path {}", req.path()));
        return detail(404, "Not found.");
    };
    if p.is_empty() {
        if req.method != "GET" {
            return detail(405, "Method not allowed.");
        }
        let q = req.param("owns_qname");
        let found: Vec<Value> = q
            .as_ref()
            .map(|q| {
                st.domains
                    .iter()
                    .filter(|d| *q == **d || q.ends_with(&format!(".{d}")))
                    .max_by_key(|d| d.len())
                    .map(|d| json!({"name": d, "minimum_ttl": 3600, "created": "2026-12-01T10:00:00Z"}))
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default();
        return Reply::json(200, Value::Array(found));
    }
    // Every path below a domain ends in a slash; without it deSEC redirects.
    let segs: Vec<&str> = p.split('/').collect();
    let domain = segs[0].to_string();
    if !st.domains.contains(&domain) {
        return detail(404, "Not found.");
    }
    if !p.ends_with('/') {
        st.violations
            .push(format!("no trailing slash: {}", req.path()));
        return Reply::empty(301).with("Location", &format!("{}/", req.path()));
    }
    match (req.method.as_str(), &segs[1..]) {
        ("GET", ["rrsets", sub, ty, ""]) => {
            let sub = if *sub == "@" { "" } else { sub };
            match st
                .sets
                .get(&(domain.clone(), sub.to_string(), ty.to_string()))
            {
                Some((ttl, rr)) => Reply::json(
                    200,
                    json!({"created": "2026-12-01T10:00:00Z", "domain": domain, "subname": sub, "name": format!("{sub}.{domain}."), "records": rr, "ttl": ttl, "type": ty, "touched": "2026-12-01T10:00:00Z"}),
                ),
                None => detail(404, "Not found."),
            }
        }
        ("PUT", ["rrsets", ""]) => {
            if req.header("content-type") != Some("application/json") {
                st.violations
                    .push(format!("content-type {:?}", req.header("content-type")));
            }
            let Some(items) = req.json().as_array().cloned() else {
                return Reply::json(
                    400,
                    json!({"non_field_errors": ["Expected a list of items but got type \"dict\"."]}),
                );
            };
            let mut staged = st.sets.clone();
            let mut out = Vec::new();
            for (i, it) in items.iter().enumerate() {
                let sub = it["subname"].as_str();
                let ty = it["type"].as_str().unwrap_or("");
                let ttl = it["ttl"].as_u64();
                let recs: Vec<String> = it["records"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let (Some(sub), Some(ttl)) = (sub, ttl) else {
                    return Reply::json(400, json!([{"subname": ["This field is required."]}]));
                };
                if it["records"].as_array().is_none() {
                    return Reply::json(400, json!([{"records": ["This field is required."]}]));
                }
                if ttl < 3600 {
                    return Reply::json(
                        400,
                        json!({"ttl": ["Ensure this value is greater than or equal to 3600."], "index": i}),
                    );
                }
                for r in &recs {
                    if let Err(m) = valid(ty, r) {
                        return Reply::json(400, json!([{"records": [m]}]));
                    }
                }
                let key = (domain.clone(), sub.to_string(), ty.to_string());
                if recs.is_empty() {
                    staged.remove(&key);
                } else {
                    staged.insert(key, (ttl, recs.clone()));
                    out.push(json!({"subname": sub, "type": ty, "ttl": ttl, "records": recs}));
                }
            }
            st.sets = staged;
            st.puts += 1;
            Reply::json(200, Value::Array(out))
        }
        _ => detail(404, "Not found."),
    }
}

fn stand_in() -> Server<Desec> {
    Server::start(
        Desec {
            domains: vec!["example.com".into(), "example.net".into()],
            ..Desec::default()
        },
        handle,
    )
}

fn provider(srv: &Server<Desec>) -> std::sync::Arc<dyn gate_core::plugin::DnsProvider> {
    build("desec", &format!("{}/api/v1", srv.url), TOKEN, &[])
}

fn rel(n: &str) -> String {
    n.strip_suffix(".example.com").unwrap_or("").to_string()
}

fn set_of(srv: &Server<Desec>, sub: &str, ty: &str) -> Vec<String> {
    srv.with(|s| {
        s.sets
            .get(&("example.com".into(), sub.into(), ty.into()))
            .map(|v| common::sorted(v.1.clone()))
            .unwrap_or_default()
    })
}

#[test]
fn txt_records_for_dns_01() {
    let srv = stand_in();
    let p = provider(&srv);
    common::txt_flow(
        &*p,
        "_acme-challenge.gate.example.com",
        &|n| {
            // deSEC stores TXT quoted.
            set_of(&srv, &rel(n), "TXT")
                .iter()
                .map(|v| {
                    v.trim_matches('"')
                        .replace("\\\"", "\"")
                        .replace("\\\\", "\\")
                })
                .collect()
        },
        true,
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
    let put = srv
        .requests()
        .into_iter()
        .find(|r| r.method == "PUT")
        .unwrap();
    assert_eq!(put.path(), "/api/v1/domains/example.com/rrsets/");
    let b = put.json();
    assert_eq!(b[0]["subname"], "_acme-challenge.gate");
    assert_eq!(b[0]["type"], "TXT");
    assert_eq!(b[0]["ttl"], 3600, "deSEC's minimum TTL is an hour");
    // The domain is found in one call by the name it must own.
    let owns: Vec<String> = srv
        .requests()
        .iter()
        .filter(|r| r.path() == "/api/v1/domains/")
        .map(|r| r.target.clone())
        .take(1)
        .collect();
    assert_eq!(
        owns,
        vec!["/api/v1/domains/?owns_qname=_acme-challenge.gate.example.com"]
    );
    for r in srv.requests() {
        assert!(!r.target.contains(TOKEN));
    }
}

#[test]
fn the_apex_is_at() {
    let srv = stand_in();
    let p = provider(&srv);
    p.set_txt("example.com", "v").unwrap();
    assert_eq!(set_of(&srv, "", "TXT"), vec!["\"v\""]);
    srv.with(|s| {
        s.sets.insert(
            ("example.com".into(), "".into(), "A".into()),
            (3600, vec!["192.0.2.1".into()]),
        );
    });
    assert_eq!(p.records("example.com", "A").unwrap(), vec!["192.0.2.1"]);
    assert!(
        srv.requests()
            .iter()
            .any(|r| r.path() == "/api/v1/domains/example.com/rrsets/@/A/")
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn caa_is_replaced_as_a_whole_record_set() {
    let srv = stand_in();
    let p = provider(&srv);
    common::caa_flow(
        &*p,
        "gate.example.com",
        &|n| set_of(&srv, &rel(n), "CAA"),
        &|| false,
        &|| {},
        None,
    );
    srv.with(|s| {
        assert!(s.violations.is_empty(), "{:?}", s.violations);
        // Each change was one call that carried the whole set (or deleted it).
        assert!(s.puts >= 8);
    });
    // Deleting is a PUT with no records, as the reference says.
    assert!(srv.requests().iter().any(|r| r.method == "PUT"
        && r.json()[0]["records"] == json!([])
        && r.json()[0]["type"] == "CAA"));
}

#[test]
fn record_sets_that_do_not_exist_are_empty() {
    let srv = stand_in();
    let p = provider(&srv);
    assert!(p.records("gate.example.com", "A").unwrap().is_empty());
    assert!(p.records("gate.example.com", "CAA").unwrap().is_empty());
    let e = p
        .set_txt("_acme-challenge.gate.example.org", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("no domain in this account"), "{e}");
    assert!(p.check("gate.example.com").unwrap().contains("example.com"));
}

#[test]
fn errors_throttling_and_credentials() {
    let srv = stand_in();
    let p = provider(&srv);
    srv.fail_with(Some(Fault::Reply(
        detail(
            429,
            "Request was throttled. Expected available in 3 seconds.",
        )
        .with("Retry-After", "3"),
    )));
    let e = p
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("429") && e.contains("throttled"), "{e}");
    srv.fail_with(None);
    let bad = build(
        "desec",
        &format!("{}/api/v1", srv.url),
        "wrong-token-value",
        &[],
    );
    let e = bad.check("gate.example.com").unwrap_err().to_string();
    assert!(
        e.contains("401") && e.contains("Invalid token") && !e.contains("wrong-token-value"),
        "{e}"
    );
    common::fault_flow(&*p, &|f| srv.fail_with(f), &[TOKEN], "gate.example.com");
    // The domain can be named.
    let z = build(
        "desec",
        &format!("{}/api/v1", srv.url),
        TOKEN,
        &[("zone", "example.com")],
    );
    srv.clear_log();
    z.set_txt("_acme-challenge.gate.example.com", "v").unwrap();
    assert!(
        srv.requests()
            .iter()
            .all(|r| r.path() != "/api/v1/domains/")
    );
}
