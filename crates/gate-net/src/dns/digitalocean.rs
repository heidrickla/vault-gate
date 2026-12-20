//! DigitalOcean (API v2, domains) with a personal access token. The zone (a DigitalOcean
//! "domain") is `options.zone` or found by asking for each parent of the name.

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};
use serde_json::{Value, json};

use super::{Api, Egress, norm, relative, replace_caa};
use crate::http::{enc, query};

pub(crate) const BASE: &str = "https://api.digitalocean.com/v2";
/// More pages than any zone has; a server that keeps naming a next page cannot hold us.
const MAX_PAGES: usize = 1000;

pub(crate) struct DigitalOcean {
    api: Api,
    auth: String,
    zone: Option<String>,
}

impl DigitalOcean {
    pub fn new(base: String, token: String, zone: Option<String>, egress: &Egress) -> Self {
        Self {
            api: Api::new("digitalocean", base, egress).keeping_out(&[token.as_str()]),
            auth: format!("Bearer {token}"),
            zone: zone.map(|z| norm(&z)),
        }
    }

    fn h(&self) -> [(&str, &str); 1] {
        [("Authorization", self.auth.as_str())]
    }

    fn zone(&self, name: &str) -> Result<String> {
        if let Some(z) = &self.zone {
            return Ok(z.clone());
        }
        for cand in super::candidates(name) {
            let path = format!("/domains/{}", enc(&cand));
            let r = self.api.send("GET", &path, &self.h(), None)?;
            match r.status {
                200 if r.json().is_ok_and(|v| {
                    v["domain"]["name"].as_str().map(norm) == Some(cand.clone())
                }) =>
                {
                    return Ok(cand);
                }
                200 => {
                    return Err(Error::Backend(format!(
                        "digitalocean: GET {path}: HTTP 200 without the domain's description"
                    )));
                }
                404 => continue,
                _ => self.api.ok("GET", &path, &r)?,
            }
        }
        Err(Error::NotFound(format!(
            "digitalocean: no domain in this account holds {name}"
        )))
    }

    fn rel(name: &str, zone: &str) -> Result<String> {
        let r = relative(name, zone)?;
        Ok(if r.is_empty() { "@".into() } else { r })
    }

    /// Every record of a type at a name. DigitalOcean pages its answers (at most 200 a page) and
    /// names the next page in `links.pages.next`; read on until there is none.
    fn list(&self, zone: &str, name: &str, rtype: &str) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let page_no = page.to_string();
            let v = self.api.json(
                "GET",
                &format!(
                    "/domains/{zone}/records?{}",
                    query(&[
                        ("type", rtype),
                        ("name", &norm(name)),
                        ("per_page", "200"),
                        ("page", &page_no)
                    ])
                ),
                &self.h(),
                None,
            )?;
            out.extend(v["domain_records"].as_array().cloned().unwrap_or_default());
            if v["links"]["pages"]["next"].as_str().is_none() {
                return Ok(out);
            }
        }
        Err(Error::Backend(format!(
            "digitalocean: more than {MAX_PAGES} pages of {rtype} records at {name}"
        )))
    }

    /// Delete a record. A record that is already gone (404) is the state asked for.
    fn delete(&self, zone: &str, id: &str) -> Result<()> {
        let path = format!("/domains/{zone}/records/{}", enc(id));
        let r = self.api.send("DELETE", &path, &self.h(), None)?;
        if r.status == 404 {
            return Ok(());
        }
        self.api.ok("DELETE", &path, &r)
    }
}

/// A CAA record from the API in presentation form.
fn caa_text(r: &Value) -> Option<String> {
    Some(format!(
        "{} {} \"{}\"",
        r["flags"].as_u64().unwrap_or(0),
        r["tag"].as_str().unwrap_or(""),
        r["data"].as_str()?
    ))
}

impl DnsProvider for DigitalOcean {
    fn name(&self) -> &'static str {
        "digitalocean"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let z = self.zone(fqdn)?;
        let body = json!({"type": "TXT", "name": Self::rel(fqdn, &z)?, "data": value, "ttl": 60});
        let v = self.api.json(
            "POST",
            &format!("/domains/{z}/records"),
            &self.h(),
            Some(&body),
        )?;
        v["domain_record"]["id"]
            .as_u64()
            .map(|id| id.to_string())
            .ok_or_else(|| Error::Backend("digitalocean: the new record has no id".into()))
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        let z = self.zone(fqdn)?;
        self.delete(&z, id)
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let z = self.zone(fqdn)?;
        let present: Vec<(u64, String)> = self
            .list(&z, fqdn, "CAA")?
            .iter()
            .filter_map(|r| Some((r["id"].as_u64()?, caa_text(r)?)))
            .collect();
        let name = Self::rel(fqdn, &z)?;
        replace_caa(
            &present,
            values,
            |c| {
                let body = json!({
                    "type": "CAA", "name": name, "data": c.value, "flags": c.flags, "tag": c.tag, "ttl": 300,
                });
                self.api
                    .json(
                        "POST",
                        &format!("/domains/{z}/records"),
                        &self.h(),
                        Some(&body),
                    )
                    .map(|_| ())
            },
            |id| self.delete(&z, &id.to_string()),
        )
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let z = self.zone(fqdn)?;
        let mut out: Vec<String> = self
            .list(&z, fqdn, rtype)?
            .iter()
            .filter_map(|r| {
                if rtype == "CAA" {
                    caa_text(r)
                } else {
                    r["data"].as_str().map(str::to_string)
                }
            })
            .collect();
        out.sort();
        Ok(out)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let z = self.zone(zone_hint)?;
        self.list(&z, zone_hint, "TXT")?;
        Ok(format!("digitalocean: domain {z} is readable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};

    #[test]
    fn requests() {
        let srv = MockServer::start(|req| match (req.method.as_str(), req.route()) {
            ("GET", "/domains/example.com") => {
                Reply::json(200, json!({"domain": {"name": "example.com"}}))
            }
            ("GET", "/domains/example.com/records") if req.query().starts_with("type=CAA") => {
                Reply::json(
                    200,
                    json!({"domain_records": [{"id": 7, "type": "CAA", "name": "gate", "data": "letsencrypt.org.", "flags": 0, "tag": "issue"}]}),
                )
            }
            ("GET", "/domains/example.com/records") => {
                Reply::json(200, json!({"domain_records": []}))
            }
            ("GET", _) => Reply::json(
                404,
                json!({"id": "not_found", "message": "The resource you were accessing could not be found."}),
            ),
            ("POST", "/domains/example.com/records") => {
                Reply::json(201, json!({"domain_record": {"id": 3352896}}))
            }
            ("DELETE", _) => Reply::text(204, ""),
            _ => Reply::json(404, json!({})),
        });
        let d = DigitalOcean::new(srv.url.clone(), "do-token".into(), None, &Egress::default());
        assert_eq!(
            d.set_txt("_acme-challenge.gate.example.com", "abc")
                .unwrap(),
            "3352896"
        );
        d.clear_txt("_acme-challenge.gate.example.com", "3352896")
            .unwrap();
        assert_eq!(
            d.records("gate.example.com", "CAA").unwrap(),
            vec!["0 issue \"letsencrypt.org.\""]
        );
        d.set_caa("example.com", &["0 issuewild \";\"".into()])
            .unwrap();

        let reqs = srv.requests();
        assert!(
            reqs.iter()
                .all(|r| r.header("authorization") == Some("Bearer do-token"))
        );
        let lookups: Vec<&str> = reqs
            .iter()
            .filter(|r| r.method == "GET" && !r.route().ends_with("/records"))
            .map(|r| r.route())
            .collect();
        assert_eq!(
            &lookups[..3],
            &[
                "/domains/_acme-challenge.gate.example.com",
                "/domains/gate.example.com",
                "/domains/example.com"
            ]
        );
        let posts: Vec<Value> = reqs
            .iter()
            .filter(|r| r.method == "POST")
            .map(|r| r.json())
            .collect();
        assert_eq!(
            posts[0],
            json!({"type": "TXT", "name": "_acme-challenge.gate", "data": "abc", "ttl": 60})
        );
        assert_eq!(
            posts[1],
            json!({"type": "CAA", "name": "@", "data": ";", "flags": 0, "tag": "issuewild", "ttl": 300})
        );
        assert!(
            reqs.iter()
                .any(|r| r.method == "DELETE" && r.path == "/domains/example.com/records/3352896")
        );
        assert!(
            reqs.iter()
                .any(|r| r.method == "DELETE" && r.path == "/domains/example.com/records/7")
        );
        let list = reqs
            .iter()
            .find(|r| r.route() == "/domains/example.com/records" && r.method == "GET")
            .unwrap();
        assert_eq!(
            list.query(),
            "type=CAA&name=gate.example.com&per_page=200&page=1"
        );
    }

    /// Replacing a CAA set adds what is missing before it deletes what is no longer wanted, so
    /// a failure part way leaves the old restrictions in force; a record already wanted is
    /// left alone.
    #[test]
    fn caa_is_replaced_without_a_gap() {
        for fail in [true, false] {
            let srv = MockServer::start(move |req| match (req.method.as_str(), req.route()) {
                ("GET", "/domains/example.com/records") => Reply::json(
                    200,
                    json!({"domain_records": [
                        {"id": 7, "type": "CAA", "name": "gate", "data": "old.example.", "flags": 0, "tag": "issue"},
                        {"id": 8, "type": "CAA", "name": "gate", "data": "ca.example", "flags": 0, "tag": "issue"}
                    ]}),
                ),
                ("POST", _) if fail => Reply::json(500, json!({"id": "server_error"})),
                ("POST", _) => Reply::json(201, json!({"domain_record": {"id": 9}})),
                ("DELETE", _) => Reply::text(204, ""),
                _ => Reply::json(404, json!({})),
            });
            let d = DigitalOcean::new(
                srv.url.clone(),
                "t".into(),
                Some("example.com".into()),
                &Egress::default(),
            );
            let r = d.set_caa(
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
                        ("POST".into(), "/domains/example.com/records".into()),
                        ("DELETE".into(), "/domains/example.com/records/7".into()),
                    ]
                );
            }
        }
    }
}
