//! Hetzner DNS Console (dns.hetzner.com API v1) with an API token. The zone is
//! `options.zone_id` or found by name.

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};
use serde_json::{Value, json};

use super::{Api, Egress, norm, relative, replace_caa, unquote_txt};
use crate::http::{enc, query};

pub(crate) const BASE: &str = "https://dns.hetzner.com/api/v1";

pub(crate) struct Hetzner {
    api: Api,
    token: String,
    zone_id: Option<String>,
}

impl Hetzner {
    pub fn new(base: String, token: String, zone_id: Option<String>, egress: &Egress) -> Self {
        Self {
            api: Api::new("hetzner", base, egress).keeping_out(&[token.as_str()]),
            token,
            zone_id,
        }
    }

    fn h(&self) -> [(&str, &str); 1] {
        [("Auth-API-Token", self.token.as_str())]
    }

    /// The zone's id and name.
    fn zone(&self, name: &str) -> Result<(String, String)> {
        if let Some(id) = &self.zone_id {
            let v = self
                .api
                .json("GET", &format!("/zones/{}", enc(id)), &self.h(), None)?;
            let zname = v["zone"]["name"]
                .as_str()
                .ok_or_else(|| Error::Backend("hetzner: the zone has no name".into()))?;
            return Ok((id.clone(), norm(zname)));
        }
        for cand in super::candidates(name) {
            let path = format!("/zones?{}", query(&[("name", &cand)]));
            let r = self.api.send("GET", &path, &self.h(), None)?;
            if r.status == 404 {
                continue;
            }
            self.api.ok("GET", &path, &r)?;
            let v = r.json()?;
            let id = v["zones"]
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|z| z["name"].as_str().map(norm) == Some(cand.clone()))
                })
                .and_then(|z| z["id"].as_str());
            if let Some(id) = id {
                return Ok((id.to_string(), cand));
            }
        }
        Err(Error::NotFound(format!(
            "hetzner: no zone this token can see holds {name}"
        )))
    }

    fn rel(name: &str, zone: &str) -> Result<String> {
        let r = relative(name, zone)?;
        Ok(if r.is_empty() { "@".into() } else { r })
    }

    /// The records of a zone with this name and type. The API pages its answers (100 a page,
    /// `meta.pagination.last_page` says how many), and has no filter for a name, so every page
    /// of the zone is read.
    fn list(&self, zone_id: &str, rel: &str, rtype: &str) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut page = 1u64;
        loop {
            let p = page.to_string();
            let v = self.api.json(
                "GET",
                &format!(
                    "/records?{}",
                    query(&[("zone_id", zone_id), ("page", &p), ("per_page", "100")])
                ),
                &self.h(),
                None,
            )?;
            out.extend(
                v["records"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["type"] == rtype && r["name"].as_str() == Some(rel))
                    .cloned(),
            );
            let last = v["meta"]["pagination"]["last_page"].as_u64().unwrap_or(1);
            if page >= last {
                return Ok(out);
            }
            page += 1;
        }
    }

    /// Delete a record. A record that is already gone (404) is the state asked for.
    fn delete(&self, id: &str) -> Result<()> {
        let path = format!("/records/{}", enc(id));
        let r = self.api.send("DELETE", &path, &self.h(), None)?;
        if r.status == 404 {
            return Ok(());
        }
        self.api.ok("DELETE", &path, &r)
    }
}

impl DnsProvider for Hetzner {
    fn name(&self) -> &'static str {
        "hetzner"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let (id, zname) = self.zone(fqdn)?;
        let body = json!({"zone_id": id, "type": "TXT", "name": Self::rel(fqdn, &zname)?, "value": value, "ttl": 60});
        let v = self.api.json("POST", "/records", &self.h(), Some(&body))?;
        v["record"]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| Error::Backend("hetzner: the new record has no id".into()))
    }

    fn clear_txt(&self, _fqdn: &str, id: &str) -> Result<()> {
        self.delete(id)
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let (zid, zname) = self.zone(fqdn)?;
        let rel = Self::rel(fqdn, &zname)?;
        let present: Vec<(String, String)> = self
            .list(&zid, &rel, "CAA")?
            .iter()
            .filter_map(|r| {
                Some((
                    r["id"].as_str()?.to_string(),
                    r["value"].as_str()?.to_string(),
                ))
            })
            .collect();
        replace_caa(
            &present,
            values,
            |c| {
                let body = json!({"zone_id": zid, "type": "CAA", "name": rel, "value": c.to_string(), "ttl": 300});
                self.api
                    .json("POST", "/records", &self.h(), Some(&body))
                    .map(|_| ())
            },
            |id| self.delete(id),
        )
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let (zid, zname) = self.zone(fqdn)?;
        let mut out: Vec<String> = self
            .list(&zid, &Self::rel(fqdn, &zname)?, rtype)?
            .iter()
            .filter_map(|r| r["value"].as_str())
            .map(|v| {
                if rtype == "TXT" {
                    unquote_txt(v)
                } else {
                    v.to_string()
                }
            })
            .collect();
        out.sort();
        Ok(out)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let (id, name) = self.zone(zone_hint)?;
        Ok(format!("hetzner: zone {name} ({id}) is readable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};

    #[test]
    fn requests() {
        let srv = MockServer::start(|req| match (req.method.as_str(), req.route()) {
            ("GET", "/zones") if req.query() == "name=example.com" => {
                Reply::json(200, json!({"zones": [{"id": "zA", "name": "example.com"}]}))
            }
            ("GET", "/zones") => Reply::json(404, json!({"error": {"message": "zone not found"}})),
            ("GET", "/records") => Reply::json(
                200,
                json!({"records": [
                    {"id": "r1", "type": "CAA", "name": "gate", "value": "0 issue \"letsencrypt.org\""},
                    {"id": "r2", "type": "TXT", "name": "gate", "value": "\"hello\""},
                    {"id": "r3", "type": "CAA", "name": "other", "value": "0 issue \"x\""}
                ]}),
            ),
            ("POST", "/records") => Reply::json(200, json!({"record": {"id": "new1"}})),
            ("DELETE", _) => Reply::json(200, json!({})),
            _ => Reply::json(404, json!({})),
        });
        let h = Hetzner::new(srv.url.clone(), "hz-token".into(), None, &Egress::default());
        assert_eq!(
            h.set_txt("_acme-challenge.gate.example.com", "abc")
                .unwrap(),
            "new1"
        );
        h.clear_txt("_acme-challenge.gate.example.com", "new1")
            .unwrap();
        assert_eq!(h.records("gate.example.com", "TXT").unwrap(), vec!["hello"]);
        h.set_caa("gate.example.com", &["0 issue \"ca.example\"".into()])
            .unwrap();

        let reqs = srv.requests();
        assert!(
            reqs.iter()
                .all(|r| r.header("auth-api-token") == Some("hz-token"))
        );
        let posts: Vec<Value> = reqs
            .iter()
            .filter(|r| r.method == "POST")
            .map(|r| r.json())
            .collect();
        assert_eq!(
            posts[0],
            json!({"zone_id": "zA", "type": "TXT", "name": "_acme-challenge.gate", "value": "abc", "ttl": 60})
        );
        assert_eq!(
            posts[1],
            json!({"zone_id": "zA", "type": "CAA", "name": "gate", "value": "0 issue \"ca.example\"", "ttl": 300})
        );
        let deletes: Vec<&str> = reqs
            .iter()
            .filter(|r| r.method == "DELETE")
            .map(|r| r.path.as_str())
            .collect();
        assert_eq!(deletes, vec!["/records/new1", "/records/r1"]);
        assert!(
            reqs.iter()
                .any(|r| r.path == "/records?zone_id=zA&page=1&per_page=100")
        );
    }

    /// Replacing a CAA set adds what is missing before it deletes what is no longer wanted, so
    /// a failure part way leaves the old restrictions in force; a record already wanted is
    /// left alone.
    #[test]
    fn caa_is_replaced_without_a_gap() {
        for fail in [true, false] {
            let srv = MockServer::start(move |req| match (req.method.as_str(), req.route()) {
                ("GET", "/zones/zA") => {
                    Reply::json(200, json!({"zone": {"id": "zA", "name": "example.com"}}))
                }
                ("GET", "/records") => Reply::json(
                    200,
                    json!({"records": [
                        {"id": "r1", "type": "CAA", "name": "gate", "value": "0 issue \"old.example\""},
                        {"id": "r2", "type": "CAA", "name": "gate", "value": "0 issue \"ca.example\""}
                    ]}),
                ),
                ("POST", _) if fail => Reply::json(500, json!({"error": {"message": "down"}})),
                ("POST", _) => Reply::json(200, json!({"record": {"id": "new1"}})),
                ("DELETE", _) => Reply::json(200, json!({})),
                _ => Reply::json(404, json!({})),
            });
            let h = Hetzner::new(
                srv.url.clone(),
                "t".into(),
                Some("zA".into()),
                &Egress::default(),
            );
            let r = h.set_caa(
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
                        ("POST".into(), "/records".into()),
                        ("DELETE".into(), "/records/r1".into()),
                    ]
                );
            }
        }
    }
}
