//! Porkbun API v3 as its published reference describes it. Not the real service.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::common;
use crate::harness::*;

const KEY: &str = "pk1_0123456789abcdef0123456789abcdef";
const SECRET: &str = "sk1_fedcba9876543210fedcba9876543210";
const CRED: &str = "pk1_0123456789abcdef0123456789abcdef:sk1_fedcba9876543210fedcba9876543210";

#[derive(Clone)]
struct Rec {
    id: u64,
    name: String,
    ty: String,
    content: String,
}

#[derive(Default)]
struct Pb {
    /// Domains with API access on.
    domains: Vec<String>,
    recs: Vec<Rec>,
    next: u64,
    violations: Vec<String>,
    emptied: BTreeSet<String>,
    empty_caa: bool,
}

fn error(status: u16, msg: &str) -> Reply {
    Reply::json(status, json!({"status": "ERROR", "message": msg}))
}

fn handle(st: &mut Pb, req: &Req) -> Reply {
    if req.method != "POST" || req.header("content-type") != Some("application/json") {
        st.violations.push(format!(
            "{} with content-type {:?}",
            req.method,
            req.header("content-type")
        ));
    }
    let b = req.json();
    if req.target.contains("key") || req.target.contains(KEY) {
        st.violations.push("a credential in the URL".into());
    }
    if b["apikey"] != KEY || b["secretapikey"] != SECRET {
        return error(400, "Invalid API key. (001)");
    }
    let Some(p) = req.path().strip_prefix("/api/json/v3/") else {
        st.violations.push(format!("path {}", req.path()));
        return error(404, "Not found");
    };
    let segs: Vec<&str> = p.split('/').collect();
    if segs == ["ping"] {
        return Reply::json(200, json!({"status": "SUCCESS", "yourIp": "192.0.2.99"}));
    }
    if segs.len() < 3 || segs[0] != "dns" {
        return error(404, "Not found");
    }
    let domain = segs[2];
    if !st.domains.iter().any(|d| d == domain) {
        return error(400, "Domain is not opted in to API access.");
    }
    let full = |r: &Rec| {
        if r.name.is_empty() {
            domain.to_string()
        } else {
            format!("{}.{domain}", r.name)
        }
    };
    let rj = |r: &Rec| json!({"id": r.id.to_string(), "name": full(r), "type": r.ty, "content": r.content, "ttl": "600", "prio": "0", "notes": ""});
    match (segs[1], &segs[3..]) {
        ("retrieve", []) => Reply::json(
            200,
            json!({"status": "SUCCESS", "records": st.recs.iter().map(rj).collect::<Vec<_>>()}),
        ),
        ("retrieveByNameType", [ty]) | ("retrieveByNameType", [ty, _]) => {
            let sub = segs.get(4).copied().unwrap_or("");
            let v: Vec<Value> = st
                .recs
                .iter()
                .filter(|r| r.ty == *ty && r.name == sub)
                .map(rj)
                .collect();
            Reply::json(200, json!({"status": "SUCCESS", "records": v}))
        }
        ("create", []) => {
            let (name, ty, content) = (
                b["name"].as_str(),
                b["type"].as_str().unwrap_or(""),
                b["content"].as_str().unwrap_or(""),
            );
            let Some(name) = name else {
                return error(400, "name is required");
            };
            // The TTL is a string, at least 600.
            if !b["ttl"]
                .as_str()
                .and_then(|t| t.parse::<u32>().ok())
                .is_some_and(|t| t >= 600)
            {
                return error(400, "TTL must be a string holding at least 600.");
            }
            if name.ends_with(domain) && !name.is_empty() {
                st.violations
                    .push(format!("name {name:?} must not include the domain"));
            }
            if ty.is_empty() || content.is_empty() {
                return error(400, "type and content are required");
            }
            if ty == "CAA" {
                if content.matches('"').count() != 2 {
                    return error(400, "Invalid CAA content.");
                }
                if st.emptied.contains(name) {
                    st.empty_caa = true;
                }
            }
            st.next += 1;
            let id = st.next;
            st.recs.push(Rec {
                id,
                name: name.into(),
                ty: ty.into(),
                content: content.into(),
            });
            // The id is a number here, a string elsewhere.
            Reply::json(200, json!({"status": "SUCCESS", "id": id}))
        }
        ("delete", [id]) => {
            let Some(r) = id
                .parse::<u64>()
                .ok()
                .and_then(|i| st.recs.iter().find(|r| r.id == i).cloned())
            else {
                return error(400, "Invalid record id.");
            };
            st.recs.retain(|x| x.id != r.id);
            if r.ty == "CAA" && !st.recs.iter().any(|x| x.ty == "CAA" && x.name == r.name) {
                st.emptied.insert(r.name);
            }
            Reply::json(200, json!({"status": "SUCCESS"}))
        }
        _ => error(404, "Not found"),
    }
}

fn stand_in() -> Server<Pb> {
    Server::start(
        Pb {
            domains: vec!["example.com".into()],
            next: 100,
            ..Pb::default()
        },
        handle,
    )
}

fn provider(
    srv: &Server<Pb>,
    opts: &[(&str, &str)],
) -> std::sync::Arc<dyn gate_core::plugin::DnsProvider> {
    build("porkbun", &format!("{}/api/json/v3", srv.url), CRED, opts)
}

fn rel(n: &str) -> String {
    n.strip_suffix(".example.com").unwrap_or("").to_string()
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
                        .map(|r| r.content.clone())
                        .collect(),
                )
            })
        },
        false,
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
    let create = srv
        .requests()
        .into_iter()
        .find(|r| r.path().contains("/dns/create/"))
        .unwrap();
    assert_eq!(create.path(), "/api/json/v3/dns/create/example.com");
    let b = create.json();
    assert_eq!(
        (b["name"].as_str(), b["type"].as_str(), b["ttl"].as_str()),
        (Some("_acme-challenge.gate"), Some("TXT"), Some("600"))
    );
    // Both keys travel in every body, never in the URL.
    for r in srv.requests() {
        let b = r.json();
        assert_eq!(
            (b["apikey"].as_str(), b["secretapikey"].as_str()),
            (Some(KEY), Some(SECRET))
        );
        assert!(!r.target.contains(KEY) && !r.target.contains(SECRET));
    }
}

#[test]
fn the_apex_has_no_name_part() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    p.set_txt("example.com", "v").unwrap();
    srv.with(|s| assert_eq!(s.recs[0].name, ""));
    srv.with(|s| {
        s.recs.push(Rec {
            id: 1,
            name: "".into(),
            ty: "A".into(),
            content: "192.0.2.1".into(),
        })
    });
    assert_eq!(p.records("example.com", "A").unwrap(), vec!["192.0.2.1"]);
    assert!(
        srv.requests()
            .iter()
            .any(|r| r.path() == "/api/json/v3/dns/retrieveByNameType/example.com/A")
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn caa_sets_are_added_before_old_ones_are_deleted() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    common::caa_flow(
        &*p,
        "gate.example.com",
        &|n| {
            srv.with(|s| {
                common::sorted(
                    s.recs
                        .iter()
                        .filter(|r| r.ty == "CAA" && r.name == rel(n))
                        .map(|r| r.content.clone())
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
        Some(&|| {
            srv.requests()
                .iter()
                .filter(|r| !r.path().contains("/retrieve"))
                .count()
        }),
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn a_refusal_is_told_apart_from_a_missing_domain() {
    let srv = stand_in();
    // Wrong keys: Porkbun's own message reaches the caller, and no key does.
    let bad = build(
        "porkbun",
        &format!("{}/api/json/v3", srv.url),
        "pk1_bad:sk1_bad",
        &[],
    );
    let e = bad
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("Invalid API key"), "{e}");
    // A domain without API access is not found, with the way out named.
    let p = provider(&srv, &[]);
    let e = p
        .set_txt("_acme-challenge.gate.example.org", "v")
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("not opted in") && e.contains("API access"),
        "{e}"
    );
    // A server error while looking is an error, not "no such domain".
    srv.fail_with(Some(Fault::Reply(Reply::text(503, "unavailable"))));
    let e = p
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("503") && !e.contains("no domain"), "{e}");
    srv.fail_with(None);
    assert!(p.check("gate.example.com").unwrap().contains("example.com"));
}

#[test]
fn errors_rate_limits_and_credentials() {
    let srv = stand_in();
    let p = provider(&srv, &[]);
    srv.fail_with(Some(Fault::Reply(Reply::json(
        429,
        json!({"status": "ERROR", "message": "Rate limit exceeded"}),
    ))));
    let e = p
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("429") && e.contains("Rate limit"), "{e}");
    srv.fail_with(None);
    common::fault_flow(
        &*p,
        &|f| srv.fail_with(f),
        &[KEY, SECRET],
        "gate.example.com",
    );
    assert!(try_build("porkbun", &srv.url, "nocolon", &[]).is_err());
}
