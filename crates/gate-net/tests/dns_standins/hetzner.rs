//! Hetzner DNS Console API v1 (dns.hetzner.com) as its published reference describes it.
//! Not the real service.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::common;
use crate::harness::*;

const TOKEN: &str = "hz0123456789abcdef0123456789abcdef";

#[derive(Clone)]
struct Rec {
    id: String,
    zone_id: String,
    ty: String,
    name: String,
    value: String,
    ttl: u64,
}

#[derive(Default)]
struct Hz {
    zones: Vec<(String, String)>,
    recs: Vec<Rec>,
    next: u64,
    violations: Vec<String>,
    emptied: BTreeSet<String>,
    empty_caa: bool,
}

fn pagination(page: usize, per_page: usize, total: usize) -> Value {
    let last = total.div_ceil(per_page.max(1)).max(1);
    json!({"pagination": {"page": page, "per_page": per_page, "previous_page": page.saturating_sub(1).max(1), "next_page": (page + 1).min(last), "last_page": last, "total_entries": total}})
}

fn rec_json(r: &Rec) -> Value {
    json!({"id": r.id, "type": r.ty, "name": r.name, "value": r.value, "ttl": r.ttl, "zone_id": r.zone_id, "created": "2026-12-01 10:00:00.000 +0000 UTC", "modified": "2026-12-01 10:00:00.000 +0000 UTC"})
}

fn handle(st: &mut Hz, req: &Req) -> Reply {
    if req.header("auth-api-token") != Some(TOKEN) {
        return Reply::json(
            401,
            json!({"message": "Invalid authentication credentials"}),
        );
    }
    if req.header("authorization").is_some() {
        st.violations
            .push("an Authorization header (the API wants Auth-API-Token)".into());
    }
    let Some(p) = req.path().strip_prefix("/api/v1/") else {
        st.violations.push(format!("path {}", req.path()));
        return Reply::json(404, json!({"message": "not found"}));
    };
    let page: usize = req.param("page").and_then(|v| v.parse().ok()).unwrap_or(1);
    let per_page: usize = req
        .param("per_page")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    if per_page == 0 || per_page > 100 {
        st.violations
            .push(format!("per_page {per_page} is outside 1..=100"));
    }
    match (
        req.method.as_str(),
        p.split('/').collect::<Vec<_>>().as_slice(),
    ) {
        ("GET", ["zones"]) => {
            // A name that matches nothing is an empty list, not a 404.
            let name = req.param("name");
            let zs: Vec<Value> = st
                .zones
                .iter()
                .filter(|(_, n)| name.as_ref().is_none_or(|w| w == n))
                .map(|(id, n)| json!({"id": id, "name": n, "ttl": 86400, "status": "verified"}))
                .collect();
            let total = zs.len();
            Reply::json(
                200,
                json!({"zones": zs, "meta": pagination(page, per_page, total)}),
            )
        }
        ("GET", ["zones", id]) => match st.zones.iter().find(|(i, _)| i == id) {
            Some((i, n)) => Reply::json(200, json!({"zone": {"id": i, "name": n, "ttl": 86400}})),
            None => Reply::json(404, json!({"message": "zone not found"})),
        },
        ("GET", ["records"]) => {
            let Some(zid) = req.param("zone_id") else {
                return Reply::json(
                    422,
                    json!({"error": {"message": "zone_id is required", "code": 422}}),
                );
            };
            let all: Vec<&Rec> = st.recs.iter().filter(|r| r.zone_id == zid).collect();
            let slice: Vec<Value> = all
                .iter()
                .skip((page - 1) * per_page)
                .take(per_page)
                .map(|r| rec_json(r))
                .collect();
            Reply::json(
                200,
                json!({"records": slice, "meta": pagination(page, per_page, all.len())}),
            )
        }
        ("POST", ["records"]) => {
            if req.header("content-type") != Some("application/json") {
                st.violations
                    .push(format!("content-type {:?}", req.header("content-type")));
            }
            let b = req.json();
            let (zone_id, ty, name, value) = (
                b["zone_id"].as_str().unwrap_or(""),
                b["type"].as_str().unwrap_or(""),
                b["name"].as_str().unwrap_or(""),
                b["value"].as_str().unwrap_or(""),
            );
            let Some((_, zn)) = st.zones.iter().find(|(i, _)| i == zone_id) else {
                return Reply::json(
                    422,
                    json!({"error": {"message": "422 Unprocessable Entity: zone not found", "code": 422}}),
                );
            };
            if ty.is_empty() || name.is_empty() || value.is_empty() {
                return Reply::json(
                    422,
                    json!({"error": {"message": "422 Unprocessable Entity: missing type, name or value", "code": 422}}),
                );
            }
            if name.ends_with(zn.as_str()) && name != "@" || name.ends_with('.') {
                st.violations
                    .push(format!("name {name:?} must be relative to the zone"));
            }
            if ty == "CAA"
                && !(value.starts_with(|c: char| c.is_ascii_digit())
                    && value.matches('"').count() == 2)
            {
                return Reply::json(
                    422,
                    json!({"error": {"message": "422 Unprocessable Entity: invalid CAA value", "code": 422}}),
                );
            }
            if ty == "CAA" && st.emptied.contains(name) {
                st.empty_caa = true;
            }
            st.next += 1;
            let r = Rec {
                id: format!("rec{}", st.next),
                zone_id: zone_id.into(),
                ty: ty.into(),
                name: name.into(),
                value: value.into(),
                ttl: b["ttl"].as_u64().unwrap_or(86400),
            };
            let j = rec_json(&r);
            st.recs.push(r);
            Reply::json(200, json!({"record": j}))
        }
        ("DELETE", ["records", id]) => {
            let Some(r) = st.recs.iter().find(|r| r.id == *id).cloned() else {
                return Reply::json(404, json!({"message": "record not found"}));
            };
            st.recs.retain(|x| x.id != r.id);
            if r.ty == "CAA" && !st.recs.iter().any(|x| x.ty == "CAA" && x.name == r.name) {
                st.emptied.insert(r.name);
            }
            Reply::json(200, json!({}))
        }
        _ => Reply::json(404, json!({"message": "not found"})),
    }
}

fn stand_in() -> Server<Hz> {
    Server::start(
        Hz {
            zones: vec![
                ("zoneA".into(), "example.com".into()),
                ("zoneB".into(), "example.net".into()),
            ],
            next: 100,
            ..Hz::default()
        },
        handle,
    )
}

fn provider(
    srv: &Server<Hz>,
    opts: &[(&str, &str)],
) -> std::sync::Arc<dyn gate_core::plugin::DnsProvider> {
    build("hetzner", &format!("{}/api/v1", srv.url), TOKEN, opts)
}

fn add(srv: &Server<Hz>, ty: &str, name: &str, value: &str) {
    srv.with(|s| {
        s.next += 1;
        let id = format!("rec{}", s.next);
        s.recs.push(Rec {
            id,
            zone_id: "zoneA".into(),
            ty: ty.into(),
            name: name.into(),
            value: value.into(),
            ttl: 300,
        });
    });
}

fn rel(n: &str) -> String {
    n.strip_suffix(".example.com").unwrap_or("@").to_string()
}

#[test]
fn txt_records_for_dns_01() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    common::txt_flow(
        &*p,
        "_acme-challenge.gate.example.com",
        &|n| {
            srv.with(|s| {
                common::sorted(
                    s.recs
                        .iter()
                        .filter(|r| r.ty == "TXT" && r.name == rel(n))
                        .map(|r| r.value.clone())
                        .collect(),
                )
            })
        },
        true,
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
    let post = srv
        .requests()
        .into_iter()
        .find(|r| r.method == "POST")
        .unwrap();
    assert_eq!(post.path(), "/api/v1/records");
    let b = post.json();
    assert_eq!(
        (
            b["zone_id"].as_str(),
            b["type"].as_str(),
            b["name"].as_str(),
            b["ttl"].as_u64()
        ),
        (
            Some("zoneA"),
            Some("TXT"),
            Some("_acme-challenge.gate"),
            Some(60)
        )
    );
    // The zone is found by name, longest candidate first; a miss is an empty list.
    let zl: Vec<String> = srv
        .requests()
        .iter()
        .filter(|r| r.path() == "/api/v1/zones")
        .map(|r| r.target.clone())
        .take(3)
        .collect();
    assert_eq!(
        zl,
        vec![
            "/api/v1/zones?name=_acme-challenge.gate.example.com",
            "/api/v1/zones?name=gate.example.com",
            "/api/v1/zones?name=example.com"
        ]
    );
    for r in srv.requests() {
        assert!(!r.target.contains(TOKEN));
    }
}

#[test]
fn caa_sets_are_added_before_old_ones_are_deleted() {
    let srv = stand_in();
    let p = provider(&srv, &[("zone_id", "zoneA")]);
    common::caa_flow(
        &*p,
        "gate.example.com",
        &|n| {
            srv.with(|s| {
                common::sorted(
                    s.recs
                        .iter()
                        .filter(|r| r.ty == "CAA" && r.name == rel(n))
                        .map(|r| r.value.clone())
                        .collect(),
                )
            })
        },
        &|| srv.with(|s| s.empty_caa),
        &|| {
            srv.with(|s| {
                s.empty_caa = false;
                s.emptied.clear();
            })
        },
        Some(&|| srv.requests().iter().filter(|r| r.method != "GET").count()),
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn a_zone_of_many_records_is_read_across_pages() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    // 250 other records come first, so the records of interest are on the third page.
    for i in 0..250 {
        add(&srv, "TXT", &format!("filler{i}"), "\"x\"");
    }
    add(&srv, "A", "gate", "192.0.2.10");
    add(&srv, "AAAA", "gate", "2001:db8::10");
    add(&srv, "CAA", "gate", "0 issue \"letsencrypt.org\"");
    add(&srv, "TXT", "gate", "\"hello\"");
    assert_eq!(
        p.records("gate.example.com", "A").unwrap(),
        vec!["192.0.2.10"]
    );
    assert_eq!(
        p.records("gate.example.com", "AAAA").unwrap(),
        vec!["2001:db8::10"]
    );
    assert_eq!(
        p.records("gate.example.com", "CAA").unwrap(),
        vec!["0 issue \"letsencrypt.org\""]
    );
    // Quoted TXT values are unquoted.
    assert_eq!(p.records("gate.example.com", "TXT").unwrap(), vec!["hello"]);
    // Replacing the CAA set sees the record on the last page too, so it is not added twice.
    srv.clear_log();
    p.set_caa("gate.example.com", &["0 issue \"letsencrypt.org\"".into()])
        .unwrap();
    assert_eq!(
        srv.requests().iter().filter(|r| r.method != "GET").count(),
        0
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn an_unknown_zone_name_or_id() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    let e = p
        .set_txt("_acme-challenge.gate.example.org", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("no zone this token can see"), "{e}");
    let z = provider(&srv, &[("zone_id", "nope")]);
    let e = z
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("404") && e.contains("zone not found"), "{e}");
    assert!(p.check("gate.example.com").unwrap().contains("zoneA"));
}

#[test]
fn errors_and_rate_limits_without_credentials() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    srv.fail_with(Some(Fault::Reply(
        Reply::json(429, json!({"message": "Too many requests"}))
            .with("x-ratelimit-limit-minute", "60")
            .with("x-ratelimit-remaining-minute", "0"),
    )));
    let e = p
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("429") && e.contains("Too many requests"), "{e}");
    srv.fail_with(None);
    let bad = build(
        "hetzner",
        &format!("{}/api/v1", srv.url),
        "wrong-token-value",
        &[],
    );
    let e = bad.check("gate.example.com").unwrap_err().to_string();
    assert!(e.contains("401") && !e.contains("wrong-token-value"), "{e}");
    common::fault_flow(&*p, &|f| srv.fail_with(f), &[TOKEN], "gate.example.com");
}

#[test]
fn deleting_a_record_that_is_already_gone_is_not_an_error() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    let id = p.set_txt("_acme-challenge.gate.example.com", "v").unwrap();
    p.clear_txt("_acme-challenge.gate.example.com", &id)
        .unwrap();
    p.clear_txt("_acme-challenge.gate.example.com", &id)
        .unwrap();
}
