//! DigitalOcean API v2 (domains and domain records) as its published reference describes it.
//! Not the real service.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::common;
use crate::harness::*;

const TOKEN: &str = "do-standin-token-not-a-real-credential";

#[derive(Clone)]
struct Rec {
    id: u64,
    ty: String,
    /// Relative to the domain; `@` for the apex.
    name: String,
    data: String,
    ttl: u64,
    flags: Option<u64>,
    tag: Option<String>,
}

#[derive(Default)]
struct Do {
    domains: Vec<String>,
    recs: Vec<Rec>,
    next: u64,
    violations: Vec<String>,
    /// Names whose CAA set a delete emptied; adding to one of them afterwards is the fault.
    emptied: BTreeSet<String>,
    empty_caa: bool,
}

fn err(status: u16, id: &str, msg: &str) -> Reply {
    Reply::json(status, json!({"id": id, "message": msg}))
}

fn not_found() -> Reply {
    err(
        404,
        "not_found",
        "The resource you were accessing could not be found.",
    )
}

fn rec_json(r: &Rec) -> Value {
    json!({"id": r.id, "type": r.ty, "name": r.name, "data": r.data, "priority": null, "port": null, "ttl": r.ttl, "weight": null, "flags": r.flags, "tag": r.tag})
}

fn handle(st: &mut Do, req: &Req) -> Reply {
    if req.header("authorization") != Some(&format!("Bearer {TOKEN}")) {
        return err(401, "unauthorized", "Unable to authenticate you");
    }
    let Some(p) = req.path().strip_prefix("/v2/domains/") else {
        st.violations.push(format!("path {}", req.path()));
        return not_found();
    };
    let segs: Vec<&str> = p.split('/').collect();
    let domain = segs[0].to_string();
    if !st.domains.contains(&domain) {
        return not_found();
    }
    match (req.method.as_str(), &segs[1..]) {
        ("GET", []) => Reply::json(
            200,
            json!({"domain": {"name": domain, "ttl": 1800, "zone_file": "..."}}),
        ),
        ("GET", ["records"]) => {
            let per_page: usize = req
                .param("per_page")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20);
            let page: usize = req.param("page").and_then(|v| v.parse().ok()).unwrap_or(1);
            if per_page == 0 || per_page > 200 {
                st.violations
                    .push(format!("per_page {per_page} is outside 1..=200"));
            }
            let want_ty = req.param("type");
            // "name" is a fully qualified record name.
            let want_name = req.param("name");
            if let Some(n) = &want_name
                && (n.chars().any(|c| c.is_ascii_uppercase())
                    || n.ends_with('.')
                    || !(n == &domain || n.ends_with(&format!(".{domain}"))))
            {
                st.violations.push(format!(
                    "name filter {n:?} is not a lower case name in {domain}"
                ));
            }
            let all: Vec<&Rec> = st
                .recs
                .iter()
                .filter(|r| want_ty.as_ref().is_none_or(|t| *t == r.ty))
                .filter(|r| {
                    want_name.as_ref().is_none_or(|n| {
                        let fq = if r.name == "@" {
                            domain.clone()
                        } else {
                            format!("{}.{domain}", r.name)
                        };
                        *n == fq
                    })
                })
                .collect();
            let pages = all.len().div_ceil(per_page.max(1)).max(1);
            let slice: Vec<Value> = all
                .iter()
                .skip((page - 1) * per_page)
                .take(per_page)
                .map(|r| rec_json(r))
                .collect();
            let mut links = json!({});
            if page < pages {
                let base = format!("https://api.digitalocean.com/v2/domains/{domain}/records");
                links = json!({"pages": {
                    "last": format!("{base}?page={pages}&per_page={per_page}"),
                    "next": format!("{base}?page={}&per_page={per_page}", page + 1),
                }});
            }
            Reply::json(
                200,
                json!({"domain_records": slice, "links": links, "meta": {"total": all.len()}}),
            )
        }
        ("POST", ["records"]) => {
            if req.header("content-type") != Some("application/json") {
                st.violations
                    .push(format!("content-type {:?}", req.header("content-type")));
            }
            let b = req.json();
            let ty = b["type"].as_str().unwrap_or("").to_string();
            let name = b["name"].as_str().unwrap_or("").to_string();
            let data = b["data"].as_str().unwrap_or("").to_string();
            if ty.is_empty() || name.is_empty() || data.is_empty() {
                return err(
                    422,
                    "unprocessable_entity",
                    "name, type and data are required",
                );
            }
            if name != name.to_ascii_lowercase() || name.ends_with('.') || name.ends_with(&domain) {
                st.violations.push(format!(
                    "record name {name:?} must be relative to the domain"
                ));
            }
            let ttl = b["ttl"].as_u64();
            if !ttl.is_some_and(|t| t >= 30) {
                return err(
                    422,
                    "unprocessable_entity",
                    "ttl must be an integer of at least 30",
                );
            }
            let (mut flags, mut tag) = (None, None);
            if ty == "CAA" {
                flags = b["flags"].as_u64();
                tag = b["tag"].as_str().map(str::to_string);
                if flags.is_none()
                    || !matches!(tag.as_deref(), Some("issue" | "issuewild" | "iodef"))
                {
                    return err(
                        422,
                        "unprocessable_entity",
                        "CAA records need flags and a tag of issue, issuewild or iodef",
                    );
                }
                if st.emptied.contains(&name) {
                    st.empty_caa = true;
                }
            }
            st.next += 1;
            let r = Rec {
                id: st.next,
                ty,
                name,
                data,
                ttl: ttl.unwrap(),
                flags,
                tag,
            };
            let j = rec_json(&r);
            st.recs.push(r);
            Reply::json(201, json!({"domain_record": j}))
        }
        ("DELETE", ["records", id]) => {
            let Some(r) = id
                .parse::<u64>()
                .ok()
                .and_then(|id| st.recs.iter().find(|r| r.id == id).cloned())
            else {
                return not_found();
            };
            st.recs.retain(|x| x.id != r.id);
            if r.ty == "CAA" && !st.recs.iter().any(|x| x.ty == "CAA" && x.name == r.name) {
                st.emptied.insert(r.name);
            }
            Reply::empty(204)
        }
        _ => not_found(),
    }
}

fn caa_text(r: &Rec) -> String {
    format!(
        "{} {} \"{}\"",
        r.flags.unwrap_or(0),
        r.tag.clone().unwrap_or_default(),
        r.data
    )
}

fn stand_in() -> Server<Do> {
    Server::start(
        Do {
            domains: vec!["example.com".into(), "example.net".into()],
            next: 3_000_000,
            ..Do::default()
        },
        handle,
    )
}

fn provider(srv: &Server<Do>) -> std::sync::Arc<dyn gate_core::plugin::DnsProvider> {
    build("digitalocean", &format!("{}/v2", srv.url), TOKEN, &[])
}

fn add(srv: &Server<Do>, ty: &str, name: &str, data: &str) {
    srv.with(|s| {
        s.next += 1;
        let id = s.next;
        let (flags, tag) = if ty == "CAA" {
            (Some(0), Some("issue".to_string()))
        } else {
            (None, None)
        };
        s.recs.push(Rec {
            id,
            ty: ty.into(),
            name: name.into(),
            data: data.into(),
            ttl: 300,
            flags,
            tag,
        });
    });
}

fn rel(n: &str) -> String {
    n.strip_suffix(".example.com").unwrap_or("@").to_string()
}

#[test]
fn txt_records_for_dns_01() {
    let srv = stand_in();
    let p = provider(&srv);
    let name = "_acme-challenge.gate.example.com";
    common::txt_flow(
        &*p,
        name,
        &|n| {
            srv.with(|s| {
                common::sorted(
                    s.recs
                        .iter()
                        .filter(|r| r.ty == "TXT" && r.name == rel(n))
                        .map(|r| r.data.clone())
                        .collect(),
                )
            })
        },
        true,
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
    // The domain is looked for from the longest name down.
    let paths: Vec<String> = srv
        .requests()
        .iter()
        .filter(|r| r.method == "GET" && !r.path().ends_with("/records"))
        .map(|r| r.path().to_string())
        .take(3)
        .collect();
    assert_eq!(
        paths,
        vec![
            "/v2/domains/_acme-challenge.gate.example.com",
            "/v2/domains/gate.example.com",
            "/v2/domains/example.com"
        ]
    );
    let post = srv
        .requests()
        .into_iter()
        .find(|r| r.method == "POST")
        .unwrap();
    assert_eq!(post.path(), "/v2/domains/example.com/records");
    assert_eq!(post.json()["type"], "TXT");
    assert_eq!(post.json()["name"], "_acme-challenge.gate");
    assert_eq!(post.json()["ttl"], 60);
    for r in srv.requests() {
        assert_eq!(r.header("authorization"), Some(&*format!("Bearer {TOKEN}")));
        assert!(!r.target.contains(TOKEN));
    }
}

#[test]
fn the_apex_is_at() {
    let srv = stand_in();
    let p = provider(&srv);
    p.set_txt("example.com", "v").unwrap();
    srv.with(|s| assert_eq!(s.recs[0].name, "@"));
    add(&srv, "A", "@", "192.0.2.1");
    assert_eq!(p.records("example.com", "A").unwrap(), vec!["192.0.2.1"]);
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn caa_sets_are_added_before_old_ones_are_deleted() {
    let srv = stand_in();
    let p = provider(&srv);
    // The API shows a bare issuer with a trailing dot; it is the same record as without one.
    add(&srv, "CAA", "gate", "letsencrypt.org.");
    p.set_caa("gate.example.com", &["0 issue \"letsencrypt.org\"".into()])
        .unwrap();
    assert_eq!(
        srv.requests().iter().filter(|r| r.method != "GET").count(),
        0
    );
    srv.with(|s| s.recs.clear());
    common::caa_flow(
        &*p,
        "gate.example.com",
        &|n| {
            srv.with(|s| {
                common::sorted(
                    s.recs
                        .iter()
                        .filter(|r| r.ty == "CAA" && r.name == rel(n))
                        .map(caa_text)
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
    // CAA records carry flags and a tag, not the presentation text.
    let post = srv
        .requests()
        .into_iter()
        .find(|r| r.method == "POST" && r.json()["type"] == "CAA")
        .unwrap()
        .json();
    assert!(post["flags"].is_u64() && post["tag"].is_string());
    assert!(!post["data"].as_str().unwrap().starts_with("0 "), "{post}");
}

#[test]
fn records_are_read_across_pages() {
    let srv = stand_in();
    let p = provider(&srv);
    // 450 records at the name: three pages of 200 at most.
    for i in 0..450 {
        add(&srv, "A", "gate", &format!("192.0.2.{}", i % 250));
    }
    for i in 0..450u32 {
        add(&srv, "AAAA", "gate", &format!("2001:db8::{i:x}"));
    }
    add(&srv, "A", "other", "198.51.100.1");
    let a = p.records("gate.example.com", "A").unwrap();
    assert_eq!(a.len(), 450, "all pages are read");
    assert_eq!(p.records("gate.example.com", "AAAA").unwrap().len(), 450);
    assert_eq!(
        srv.requests()
            .iter()
            .filter(|r| r.param("page").is_some())
            .count(),
        6,
        "the pages of A and of AAAA"
    );
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn errors_and_rate_limits_without_credentials() {
    let srv = stand_in();
    let p = provider(&srv);
    // Documented error bodies.
    srv.fail_with(Some(Fault::Reply(
        Reply::json(
            429,
            json!({"id": "too_many_requests", "message": "API Rate limit exceeded."}),
        )
        .with("ratelimit-limit", "5000")
        .with("ratelimit-remaining", "0")
        .with("ratelimit-reset", "1440938160"),
    )));
    let e = p
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("429") && e.contains("API Rate limit exceeded"),
        "{e}"
    );
    srv.fail_with(Some(Fault::Reply(err(
        401,
        "unauthorized",
        "Unable to authenticate you",
    ))));
    let e = p.check("gate.example.com").unwrap_err().to_string();
    assert!(e.contains("401") && e.contains("authenticate"), "{e}");
    srv.fail_with(None);
    // A token the API refuses.
    let bad = build(
        "digitalocean",
        &format!("{}/v2", srv.url),
        "dop_v1_wrong",
        &[],
    );
    let e = bad.check("gate.example.com").unwrap_err().to_string();
    assert!(e.contains("401") && !e.contains("dop_v1_wrong"), "{e}");
    // A name in no domain of the account.
    let e = p
        .set_txt("_acme-challenge.gate.example.org", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("no domain in this account"), "{e}");
    common::fault_flow(
        &*p,
        &|f| srv.fail_with(f),
        &[TOKEN, "0123456789abcdef0123456789abcdef"],
        "gate.example.com",
    );
    // The zone can be named, which skips the lookup.
    srv.clear_log();
    let z = build(
        "digitalocean",
        &format!("{}/v2", srv.url),
        TOKEN,
        &[("zone", "Example.COM.")],
    );
    z.set_txt("_acme-challenge.gate.example.com", "v").unwrap();
    assert!(
        srv.requests()
            .iter()
            .all(|r| r.method != "GET" || r.path().ends_with("/records")),
        "{:?}",
        srv.requests()
            .iter()
            .map(|r| r.target.clone())
            .collect::<Vec<_>>()
    );
}
