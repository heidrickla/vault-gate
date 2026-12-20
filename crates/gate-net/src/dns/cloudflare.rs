//! Cloudflare (API v4) with an API token. The zone is `options.zone_id`, or found by asking for
//! each parent of the name in turn (which needs Zone Read as well as DNS Edit).

use std::collections::HashMap;
use std::sync::Mutex;

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};
use serde_json::{Value, json};

use super::{Api, Egress, norm, replace_caa, unquote_txt};
use crate::http::query;

pub(crate) const BASE: &str = "https://api.cloudflare.com/client/v4";

pub(crate) struct Cloudflare {
    api: Api,
    auth: String,
    zone_id: Option<String>,
    zones: Mutex<HashMap<String, String>>,
}

impl Cloudflare {
    pub fn new(base: String, token: String, zone_id: Option<String>, egress: &Egress) -> Self {
        Self {
            api: Api::new("cloudflare", base, egress).keeping_out(&[token.as_str()]),
            auth: format!("Bearer {token}"),
            zone_id,
            zones: Mutex::new(HashMap::new()),
        }
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let r = self
            .api
            .send(method, path, &[("Authorization", &self.auth)], body)?;
        self.call_result(method, path, &r)
    }

    /// The JSON body of a reply, or the error Cloudflare gave.
    fn call_result(&self, method: &str, path: &str, r: &crate::http::Response) -> Result<Value> {
        let v = r.json().unwrap_or(Value::Null);
        if !r.ok() || v["success"].as_bool() != Some(true) {
            let msg = v["errors"][0]["message"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| r.snippet());
            return Err(Error::Backend(format!(
                "cloudflare: {method} {}: HTTP {}: {msg}",
                path.split('?').next().unwrap_or(path),
                r.status
            )));
        }
        Ok(v)
    }

    fn zone(&self, name: &str) -> Result<String> {
        if let Some(z) = &self.zone_id {
            return Ok(z.clone());
        }
        let name = norm(name);
        if let Some(z) = self.zones.lock().ok().and_then(|m| m.get(&name).cloned()) {
            return Ok(z);
        }
        for cand in super::candidates(&name) {
            let v = self.call(
                "GET",
                &format!("/zones?{}", query(&[("name", &cand)])),
                None,
            )?;
            if let Some(id) = v["result"][0]["id"].as_str() {
                if let Ok(mut m) = self.zones.lock() {
                    m.insert(name.clone(), id.to_string());
                }
                return Ok(id.to_string());
            }
        }
        Err(Error::NotFound(format!(
            "cloudflare: no zone this token can see holds {name} (set dns.options.zone_id, or give the token Zone Read)"
        )))
    }

    /// Every record of one type at a name, across all pages of the listing.
    fn list(&self, zone: &str, name: &str, rtype: &str) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut page = 1u64;
        loop {
            let p = page.to_string();
            let v = self.call(
                "GET",
                &format!(
                    "/zones/{zone}/dns_records?{}",
                    query(&[
                        ("type", rtype),
                        ("name", &norm(name)),
                        ("per_page", "100"),
                        ("page", &p),
                    ])
                ),
                None,
            )?;
            out.extend(v["result"].as_array().cloned().unwrap_or_default());
            let pages = v["result_info"]["total_pages"].as_u64().unwrap_or(1);
            if page >= pages {
                return Ok(out);
            }
            page += 1;
        }
    }

    /// Delete a record. A record that is already gone (404) is the state asked for.
    fn delete(&self, zone: &str, id: &str) -> Result<()> {
        let path = format!("/zones/{zone}/dns_records/{}", crate::http::enc(id));
        let r = self
            .api
            .send("DELETE", &path, &[("Authorization", &self.auth)], None)?;
        if r.status == 404 {
            return Ok(());
        }
        self.call_result("DELETE", &path, &r).map(|_| ())
    }
}

/// A CAA record from the API in presentation form, from its structured data when it has some.
fn caa_text(r: &Value) -> Option<String> {
    let d = &r["data"];
    if d.is_object() {
        return Some(format!(
            "{} {} \"{}\"",
            d["flags"].as_u64().unwrap_or(0),
            d["tag"].as_str().unwrap_or(""),
            d["value"].as_str().unwrap_or("")
        ));
    }
    r["content"].as_str().map(str::to_string)
}

impl DnsProvider for Cloudflare {
    fn name(&self) -> &'static str {
        "cloudflare"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let z = self.zone(fqdn)?;
        let body = json!({"type": "TXT", "name": norm(fqdn), "content": value, "ttl": 60});
        let v = self.call("POST", &format!("/zones/{z}/dns_records"), Some(&body))?;
        v["result"]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| Error::Backend("cloudflare: the new record has no id".into()))
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        let z = self.zone(fqdn)?;
        self.delete(&z, id)
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let z = self.zone(fqdn)?;
        let present: Vec<(String, String)> = self
            .list(&z, fqdn, "CAA")?
            .iter()
            .filter_map(|r| Some((r["id"].as_str()?.to_string(), caa_text(r)?)))
            .collect();
        replace_caa(
            &present,
            values,
            |c| {
                let body = json!({
                    "type": "CAA",
                    "name": norm(fqdn),
                    "ttl": 300,
                    "data": {"flags": c.flags, "tag": c.tag, "value": c.value},
                });
                self.call("POST", &format!("/zones/{z}/dns_records"), Some(&body))
                    .map(|_| ())
            },
            |id| self.delete(&z, id),
        )
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let z = self.zone(fqdn)?;
        let mut out: Vec<String> = self
            .list(&z, fqdn, rtype)?
            .iter()
            .filter_map(|r| {
                if rtype == "CAA" {
                    return caa_text(r);
                }
                let c = r["content"].as_str()?;
                Some(if rtype == "TXT" {
                    unquote_txt(c)
                } else {
                    c.to_string()
                })
            })
            .collect();
        out.sort();
        Ok(out)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let z = self.zone(zone_hint)?;
        self.list(&z, zone_hint, "TXT")?;
        Ok(format!("cloudflare: zone {z} for {zone_hint} is readable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};

    #[test]
    fn requests() {
        let srv = MockServer::start(|req| {
            let ok = |result: Value| {
                Reply::json(
                    200,
                    json!({"success": true, "errors": [], "result": result}),
                )
            };
            match (req.method.as_str(), req.route()) {
                ("GET", "/zones") if req.query() == "name=example.com" => {
                    ok(json!([{"id": "zone1", "name": "example.com"}]))
                }
                ("GET", "/zones") => ok(json!([])),
                ("POST", "/zones/zone1/dns_records") => ok(json!({"id": "rec9"})),
                ("DELETE", _) => ok(json!({"id": "x"})),
                ("GET", "/zones/zone1/dns_records") if req.query().starts_with("type=CAA") => {
                    ok(json!([
                        {"id": "caa1", "type": "CAA", "content": "0 issue \"other.example\"",
                         "data": {"flags": 0, "tag": "issue", "value": "other.example"}}
                    ]))
                }
                ("GET", "/zones/zone1/dns_records") => ok(json!([
                    {"id": "t1", "type": "TXT", "content": "\"hello\""}
                ])),
                _ => Reply::json(
                    404,
                    json!({"success": false, "errors": [{"message": "no route"}]}),
                ),
            }
        });
        let cf = Cloudflare::new(srv.url.clone(), "tok-123".into(), None, &Egress::default());
        assert_eq!(
            cf.set_txt("_acme-challenge.gate.example.com", "abc")
                .unwrap(),
            "rec9"
        );
        cf.clear_txt("_acme-challenge.gate.example.com", "rec9")
            .unwrap();
        assert_eq!(
            cf.records("gate.example.com", "TXT").unwrap(),
            vec!["hello"]
        );
        cf.set_caa(
            "gate.example.com",
            &[
                "0 issue \"letsencrypt.org; accounturi=https://a/1\"".into(),
                "0 issuewild \";\"".into(),
            ],
        )
        .unwrap();

        let reqs = srv.requests();
        assert!(
            reqs.iter()
                .all(|r| r.header("authorization") == Some("Bearer tok-123"))
        );
        // Zone found by walking up: three candidates, then cached.
        let zone_lookups: Vec<&str> = reqs
            .iter()
            .filter(|r| r.route() == "/zones")
            .map(|r| r.query())
            .collect();
        assert_eq!(
            zone_lookups,
            vec![
                "name=_acme-challenge.gate.example.com",
                "name=gate.example.com",
                "name=example.com",
                "name=gate.example.com",
                "name=example.com",
            ]
        );
        let create = reqs.iter().find(|r| r.method == "POST").unwrap();
        assert_eq!(create.path, "/zones/zone1/dns_records");
        assert_eq!(create.header("content-type"), Some("application/json"));
        assert_eq!(
            create.json(),
            json!({"type": "TXT", "name": "_acme-challenge.gate.example.com", "content": "abc", "ttl": 60})
        );
        let del = reqs.iter().find(|r| r.method == "DELETE").unwrap();
        assert_eq!(del.path, "/zones/zone1/dns_records/rec9");
        let list = reqs
            .iter()
            .find(|r| r.method == "GET" && r.route().ends_with("dns_records"))
            .unwrap();
        assert_eq!(
            list.query(),
            "type=TXT&name=gate.example.com&per_page=100&page=1"
        );
        // CAA: the old record deleted, each new one created with structured data.
        assert!(
            reqs.iter()
                .any(|r| r.method == "DELETE" && r.path == "/zones/zone1/dns_records/caa1")
        );
        let caa: Vec<Value> = reqs
            .iter()
            .filter(|r| r.method == "POST" && r.json()["type"] == "CAA")
            .map(|r| r.json())
            .collect();
        assert_eq!(caa.len(), 2);
        assert_eq!(
            caa[0]["data"],
            json!({"flags": 0, "tag": "issue", "value": "letsencrypt.org; accounturi=https://a/1"})
        );
        assert_eq!(
            caa[1]["data"],
            json!({"flags": 0, "tag": "issuewild", "value": ";"})
        );
        assert_eq!(
            cf.records("gate.example.com", "CAA").unwrap(),
            vec!["0 issue \"other.example\""]
        );
    }

    #[test]
    fn api_errors_are_reported() {
        let srv = MockServer::start(|_| {
            Reply::json(
                403,
                json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            )
        });
        let cf = Cloudflare::new(
            srv.url.clone(),
            "bad".into(),
            Some("zone1".into()),
            &Egress::default(),
        );
        let e = cf.set_txt("x.example.com", "v").unwrap_err().to_string();
        assert!(
            e.contains("HTTP 403") && e.contains("Authentication error"),
            "{e}"
        );
        assert!(
            !e.contains("bad"),
            "the token must not appear in errors: {e}"
        );
        // With zone_id set, no zone lookup is made.
        assert!(srv.requests().iter().all(|r| r.route() != "/zones"));
    }

    /// Replacing a CAA set adds what is missing before it deletes what is no longer wanted, so
    /// a failure part way leaves the old restrictions in force; a record already wanted is
    /// left alone.
    #[test]
    fn caa_is_replaced_without_a_gap() {
        for fail in [true, false] {
            let srv = MockServer::start(move |req| {
                let ok = |result: Value| {
                    Reply::json(
                        200,
                        json!({"success": true, "errors": [], "result": result}),
                    )
                };
                match (req.method.as_str(), req.route()) {
                    ("GET", "/zones/zone1/dns_records") => ok(json!([
                        {"id": "old1", "type": "CAA", "data": {"flags": 0, "tag": "issue", "value": "old.example"}},
                        {"id": "keep1", "type": "CAA", "data": {"flags": 0, "tag": "issue", "value": "ca.example"}}
                    ])),
                    ("POST", _) if fail => Reply::json(
                        500,
                        json!({"success": false, "errors": [{"message": "try later"}]}),
                    ),
                    ("POST", _) => ok(json!({"id": "new1"})),
                    ("DELETE", _) => ok(json!({"id": "x"})),
                    _ => Reply::json(404, json!({"success": false, "errors": []})),
                }
            });
            let cf = Cloudflare::new(
                srv.url.clone(),
                "tok".into(),
                Some("zone1".into()),
                &Egress::default(),
            );
            let r = cf.set_caa(
                "gate.example.com",
                &["0 issue \"ca.example\"".into(), "0 issuewild \";\"".into()],
            );
            let writes: Vec<(String, String)> = srv
                .requests()
                .iter()
                .filter(|r| r.method != "GET")
                .map(|r| (r.method.clone(), r.path.clone()))
                .collect();
            if fail {
                assert!(r.is_err());
                assert!(writes.iter().all(|(m, _)| m != "DELETE"), "{writes:?}");
            } else {
                r.unwrap();
                assert_eq!(
                    writes,
                    vec![
                        ("POST".into(), "/zones/zone1/dns_records".into()),
                        ("DELETE".into(), "/zones/zone1/dns_records/old1".into()),
                    ]
                );
            }
        }
    }

    /// Every page of a listing is read, and deleting a record that is already gone succeeds,
    /// both for a challenge record and inside a CAA replacement.
    #[test]
    fn reads_every_page_and_deletes_idempotently() {
        let srv = MockServer::start(|req| {
            let page = |result: Value, n: u64| {
                Reply::json(
                    200,
                    json!({"success": true, "errors": [], "result": result,
                           "result_info": {"page": n, "total_pages": 2}}),
                )
            };
            let gone = || {
                Reply::json(
                    404,
                    json!({"success": false, "errors": [{"code": 81044, "message": "Record does not exist."}]}),
                )
            };
            match (req.method.as_str(), req.route()) {
                ("GET", "/zones/zone1/dns_records") if req.query().ends_with("page=1") => page(
                    json!([{"id": "a", "type": "CAA",
                        "data": {"flags": 0, "tag": "issue", "value": "one.example"}}]),
                    1,
                ),
                ("GET", "/zones/zone1/dns_records") if req.query().ends_with("page=2") => page(
                    json!([{"id": "b", "type": "CAA",
                        "data": {"flags": 0, "tag": "issue", "value": "two.example"}}]),
                    2,
                ),
                ("POST", "/zones/zone1/dns_records") => Reply::json(
                    200,
                    json!({"success": true, "errors": [], "result": {"id": "new"}}),
                ),
                ("DELETE", _) => gone(),
                _ => Reply::json(500, json!({"success": false, "errors": []})),
            }
        });
        let cf = Cloudflare::new(
            srv.url.clone(),
            "tok".into(),
            Some("zone1".into()),
            &Egress::default(),
        );
        let mut got = cf.records("gate.example.com", "CAA").unwrap();
        got.sort();
        assert_eq!(
            got,
            vec!["0 issue \"one.example\"", "0 issue \"two.example\""]
        );
        cf.clear_txt("_acme-challenge.gate.example.com", "already-gone")
            .unwrap();
        cf.set_caa("gate.example.com", &["0 issue \"letsencrypt.org\"".into()])
            .unwrap();
        let deletes: Vec<String> = srv
            .requests()
            .iter()
            .filter(|r| r.method == "DELETE")
            .map(|r| r.path.clone())
            .collect();
        assert!(
            deletes.contains(&"/zones/zone1/dns_records/b".to_string()),
            "{deletes:?}"
        );
    }
}
