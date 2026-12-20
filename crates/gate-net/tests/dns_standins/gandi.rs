//! Gandi LiveDNS API v5 as its published reference describes it. Not the real service.

use std::collections::BTreeMap;

use serde_json::json;

use crate::common;
use crate::harness::*;

const TOKEN: &str = "0123456789abcdef0123456789abcdef01234567";

#[derive(Default)]
struct Gandi {
    domains: Vec<String>,
    sets: BTreeMap<(String, String, String), (u64, Vec<String>)>,
    violations: Vec<String>,
}

fn cause(status: u16, c: &str) -> Reply {
    Reply::json(
        status,
        json!({"cause": c, "code": status, "message": c, "object": "HTTPNotFound"}),
    )
}

fn handle(st: &mut Gandi, req: &Req) -> Reply {
    if req.header("authorization") != Some(&format!("Bearer {TOKEN}")) {
        return Reply::json(
            401,
            json!({"cause": "Unauthorized", "code": 401, "message": "The server could not verify that you are authorized to access the URL requested."}),
        );
    }
    let Some(p) = req.path().strip_prefix("/v5/livedns/domains/") else {
        st.violations.push(format!("path {}", req.path()));
        return cause(404, "Not Found");
    };
    let segs: Vec<&str> = p.split('/').collect();
    let domain = segs[0].to_string();
    if !st.domains.contains(&domain) {
        // A domain that is not in the account's organization is forbidden, not missing.
        return if domain.ends_with(".org") {
            cause(403, "Forbidden")
        } else {
            cause(404, "Not Found")
        };
    }
    match (req.method.as_str(), &segs[1..]) {
        ("GET", []) => Reply::json(
            200,
            json!({"fqdn": domain, "domain_href": "x", "domain_records_href": "y"}),
        ),
        (m, ["records", name, ty]) => {
            let key = (domain.clone(), name.to_string(), ty.to_string());
            match m {
                "GET" => match st.sets.get(&key) {
                    Some((ttl, v)) => Reply::json(
                        200,
                        json!({"rrset_name": name, "rrset_type": ty, "rrset_ttl": ttl, "rrset_values": v, "rrset_href": "z"}),
                    ),
                    None => Reply::json(
                        404,
                        json!({"cause": "Not Found", "code": 404, "message": "The requested resource could not be found.", "object": "HTTPNotFound"}),
                    ),
                },
                "PUT" => {
                    if req.header("content-type") != Some("application/json") {
                        st.violations
                            .push(format!("content-type {:?}", req.header("content-type")));
                    }
                    let b = req.json();
                    let vals: Vec<String> = b["rrset_values"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let ttl = b["rrset_ttl"].as_u64().unwrap_or(0);
                    if vals.is_empty() || !(300..=2_592_000).contains(&ttl) {
                        return Reply::json(
                            400,
                            json!({"status": "error", "errors": [{"location": "body", "name": "rrset_ttl", "description": "rrset_ttl must be between 300 and 2592000 and rrset_values must not be empty"}]}),
                        );
                    }
                    if *ty == "CAA"
                        && vals
                            .iter()
                            .any(|v| v.splitn(3, ' ').count() != 3 || !v.ends_with('"'))
                    {
                        return Reply::json(
                            400,
                            json!({"status": "error", "errors": [{"location": "body", "name": "rrset_values", "description": "invalid CAA"}]}),
                        );
                    }
                    st.sets.insert(key, (ttl, vals));
                    Reply::json(201, json!({"message": "DNS Record Created"}))
                }
                "DELETE" => {
                    if st.sets.remove(&key).is_some() {
                        Reply::empty(204)
                    } else {
                        cause(404, "Not Found")
                    }
                }
                _ => cause(405, "Method Not Allowed"),
            }
        }
        _ => cause(404, "Not Found"),
    }
}

fn stand_in() -> Server<Gandi> {
    Server::start(
        Gandi {
            domains: vec!["example.com".into(), "example.net".into()],
            ..Gandi::default()
        },
        handle,
    )
}

fn provider(srv: &Server<Gandi>) -> std::sync::Arc<dyn gate_core::plugin::DnsProvider> {
    build("gandi", &format!("{}/v5/livedns", srv.url), TOKEN, &[])
}

fn rel(n: &str) -> String {
    n.strip_suffix(".example.com")
        .map(str::to_string)
        .unwrap_or("@".into())
}

fn set_of(srv: &Server<Gandi>, name: &str, ty: &str) -> Vec<String> {
    srv.with(|s| {
        s.sets
            .get(&("example.com".into(), name.into(), ty.into()))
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
    srv.with(|s| {
        assert!(s.violations.is_empty(), "{:?}", s.violations);
        assert!(
            s.sets.is_empty(),
            "an emptied set is deleted, not left empty"
        );
    });
    let put = srv
        .requests()
        .into_iter()
        .find(|r| r.method == "PUT")
        .unwrap();
    assert_eq!(
        put.path(),
        "/v5/livedns/domains/example.com/records/_acme-challenge.gate/TXT"
    );
    assert_eq!(put.json()["rrset_ttl"], 300);
    let doms: Vec<String> = srv
        .requests()
        .iter()
        .filter(|r| r.method == "GET" && r.path().matches('/').count() == 4)
        .map(|r| r.path().to_string())
        .take(3)
        .collect();
    assert_eq!(
        doms,
        vec![
            "/v5/livedns/domains/_acme-challenge.gate.example.com",
            "/v5/livedns/domains/gate.example.com",
            "/v5/livedns/domains/example.com"
        ]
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
    assert_eq!(set_of(&srv, "@", "TXT"), vec!["\"v\""]);
    assert_eq!(p.records("example.com", "TXT").unwrap(), vec!["v"]);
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
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
    // Clearing the set deletes the record set.
    assert!(
        srv.requests()
            .iter()
            .any(|r| r.method == "DELETE" && r.path().ends_with("/records/gate/CAA"))
    );
    // Deleting what is not there is not an error.
    p.set_caa("gate.example.com", &[]).unwrap();
    p.set_caa("gate.example.com", &[]).unwrap();
}

#[test]
fn missing_sets_and_domains() {
    let srv = stand_in();
    let p = provider(&srv);
    assert!(p.records("gate.example.com", "A").unwrap().is_empty());
    // 403 and 404 both mean "not this domain" for a token limited to some domains; the error
    // is NotFound when no candidate matches.
    let e = p
        .set_txt("_acme-challenge.gate.example.org", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("no LiveDNS domain this token can see"), "{e}");
    assert!(p.check("gate.example.com").unwrap().contains("example.com"));
}

#[test]
fn errors_rate_limits_and_credentials() {
    let srv = stand_in();
    let p = provider(&srv);
    srv.fail_with(Some(Fault::Reply(
        Reply::json(
            429,
            json!({"cause": "Too Many Requests", "code": 429, "message": "Rate limit exceeded"}),
        )
        .with("Retry-After", "30"),
    )));
    let e = p
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("429") && e.contains("Rate limit"), "{e}");
    srv.fail_with(None);
    let bad = build(
        "gandi",
        &format!("{}/v5/livedns", srv.url),
        "wrong-token-value",
        &[],
    );
    let e = bad.check("gate.example.com").unwrap_err().to_string();
    assert!(e.contains("401") && !e.contains("wrong-token-value"), "{e}");
    common::fault_flow(&*p, &|f| srv.fail_with(f), &[TOKEN], "gate.example.com");
}
