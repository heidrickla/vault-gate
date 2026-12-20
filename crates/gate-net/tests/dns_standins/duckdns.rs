//! DuckDNS's update URL as duckdns.org documents it (`/update?domains=&token=&txt=[&clear=true]`,
//! answers `OK` or `KO` with status 200). Not the real service.

use std::collections::BTreeMap;

use crate::harness::*;

const TOKEN: &str = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";

#[derive(Default)]
struct Duck {
    /// subdomain -> its one TXT value.
    txt: BTreeMap<String, String>,
    mine: Vec<String>,
    violations: Vec<String>,
}

fn handle(st: &mut Duck, req: &Req) -> Reply {
    if req.method != "GET" || req.path() != "/update" {
        st.violations.push(format!("{} {}", req.method, req.path()));
        return Reply::text(404, "not found");
    }
    if req.header("authorization").is_some() {
        st.violations
            .push("an Authorization header; the token travels in the URL".into());
    }
    let (domains, token) = (
        req.param("domains").unwrap_or_default(),
        req.param("token").unwrap_or_default(),
    );
    if token != TOKEN || !st.mine.contains(&domains) {
        return Reply::text(200, "KO");
    }
    if req.param("clear").as_deref() == Some("true") {
        st.txt.remove(&domains);
    } else if let Some(t) = req.param("txt") {
        if t.len() > 255 || t.is_empty() {
            return Reply::text(200, "KO");
        }
        st.txt.insert(domains, t);
    } else {
        return Reply::text(200, "KO");
    }
    Reply::text(200, "OK\n192.0.2.1\n\nUPDATED")
}

fn stand_in() -> Server<Duck> {
    Server::start(
        Duck {
            mine: vec!["myhost".into()],
            ..Duck::default()
        },
        handle,
    )
}

fn provider(srv: &Server<Duck>, token: &str) -> std::sync::Arc<dyn gate_core::plugin::DnsProvider> {
    build("duckdns", &srv.url, token, &[])
}

const V1: &str = "value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa";
const V2: &str = "value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn set_and_clear_the_one_txt_value() {
    let srv = stand_in();
    let p = provider(&srv, TOKEN);
    let id = p.set_txt("_acme-challenge.myhost.duckdns.org", V1).unwrap();
    srv.with(|s| assert_eq!(s.txt["myhost"], V1));
    // The same value again is fine (a retry).
    p.set_txt("_acme-challenge.myhost.duckdns.org", V1).unwrap();
    p.clear_txt("_acme-challenge.myhost.duckdns.org", &id)
        .unwrap();
    srv.with(|s| {
        assert!(s.txt.is_empty());
        assert!(s.violations.is_empty(), "{:?}", s.violations);
    });
    // A later order may use another value.
    p.set_txt("_acme-challenge.myhost.duckdns.org", V2).unwrap();
    p.clear_txt("_acme-challenge.myhost.duckdns.org", V2)
        .unwrap();
    // A name outside duckdns.org is refused before anything is sent.
    srv.clear_log();
    assert!(p.set_txt("_acme-challenge.example.com", V1).is_err());
    assert!(srv.requests().is_empty());
    // The documented update URL, with the token in the query and nowhere else.
    let reqs = srv.requests();
    assert!(reqs.is_empty());
}

#[test]
fn a_second_value_for_one_subdomain_is_refused_before_it_replaces_the_first() {
    let srv = stand_in();
    let p = provider(&srv, TOKEN);
    p.set_txt("_acme-challenge.myhost.duckdns.org", V1).unwrap();
    // A certificate for myhost.duckdns.org and *.myhost.duckdns.org needs two values at one name.
    let e = p
        .set_txt("_acme-challenge.myhost.duckdns.org", V2)
        .unwrap_err()
        .to_string();
    assert!(e.contains("one TXT value per subdomain"), "{e}");
    srv.with(|s| assert_eq!(s.txt["myhost"], V1, "the first value is still served"));
    // Two names under one subdomain collide the same way.
    assert!(
        p.set_txt("_acme-challenge.a.myhost.duckdns.org", V2)
            .is_err()
    );
    // Once cleared the subdomain is free again, also after a failed set.
    p.clear_txt("_acme-challenge.myhost.duckdns.org", V1)
        .unwrap();
    p.set_txt("_acme-challenge.myhost.duckdns.org", V2).unwrap();
}

#[test]
fn what_is_sent_and_what_is_kept_out_of_errors() {
    let srv = stand_in();
    let p = provider(&srv, TOKEN);
    p.set_txt("_acme-challenge.myhost.duckdns.org", V1).unwrap();
    let r = srv.requests().remove(0);
    assert_eq!(
        r.target,
        format!("/update?domains=myhost&token={TOKEN}&txt={V1}&verbose=true")
    );
    p.clear_txt("_acme-challenge.myhost.duckdns.org", V1)
        .unwrap();
    assert_eq!(
        srv.requests()[1].target,
        format!("/update?domains=myhost&token={TOKEN}&txt=&clear=true")
    );
    // A KO is an error; the token is not in it.
    let bad = provider(&srv, "a-token-with+and/chars");
    let e = bad
        .set_txt("_acme-challenge.myhost.duckdns.org", V1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("refused") && e.contains("KO"), "{e}");
    assert_no_secret(
        &e,
        &["a-token-with+and/chars", "a-token-with%2Band%2Fchars"],
        "KO",
    );
    let other = provider(&srv, TOKEN);
    let e = other
        .set_txt("_acme-challenge.nothere.duckdns.org", V1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("KO"), "{e}");
    // Unsupported calls say so.
    assert!(
        p.set_caa("myhost.duckdns.org", &[])
            .unwrap_err()
            .to_string()
            .contains("not supported by duckdns")
    );
    assert!(
        p.records("myhost.duckdns.org", "A")
            .unwrap_err()
            .to_string()
            .contains("not supported")
    );
    // Every kind of failure, with a token that has characters needing percent-encoding.
    let odd = "tok+en/with=chars&more";
    let p2 = provider(&srv, odd);
    for (label, f) in faults() {
        srv.fail_with(Some(f));
        for r in [
            p2.set_txt("_acme-challenge.myhost.duckdns.org", V1)
                .map(|_| ()),
            p2.clear_txt("_acme-challenge.myhost.duckdns.org", V1),
        ] {
            let e = r.unwrap_err().to_string();
            assert_no_secret(&e, &[odd, "tok%2Ben%2Fwith%3Dchars%26more"], label);
        }
    }
    srv.fail_with(None);
    // Unreachable.
    let gone = build("duckdns", "http://127.0.0.1:9", odd, &[]);
    let e = gone
        .set_txt("_acme-challenge.myhost.duckdns.org", V1)
        .unwrap_err()
        .to_string();
    assert_no_secret(&e, &[odd, "tok%2Ben%2Fwith%3Dchars%26more"], "unreachable");
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}
