//! deSEC (desec.io API v1) with a token. The domain is `options.zone` or the one that owns the
//! name. deSEC keeps one record set per name and type; TXT values are merged into it. deSEC's
//! smallest TTL is 3600 seconds, so dns-01 waits for propagation rather than for caches.

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};
use serde_json::json;

use super::{Api, Egress, norm, parse_caa, quote_txt, relative, unquote_txt};
use crate::http::{enc, query};

pub(crate) const BASE: &str = "https://desec.io/api/v1";
const TTL: u32 = 3600;

pub(crate) struct Desec {
    api: Api,
    auth: String,
    zone: Option<String>,
}

impl Desec {
    pub fn new(base: String, token: String, zone: Option<String>, egress: &Egress) -> Self {
        Self {
            api: Api::new("desec", base, egress).keeping_out(&[token.as_str()]),
            auth: format!("Token {token}"),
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
        let v = self.api.json(
            "GET",
            &format!("/domains/?{}", query(&[("owns_qname", &norm(name))])),
            &self.h(),
            None,
        )?;
        v[0]["name"]
            .as_str()
            .map(norm)
            .ok_or_else(|| Error::NotFound(format!("desec: no domain in this account owns {name}")))
    }

    /// The record set's records, as deSEC stores them (TXT quoted).
    fn get(&self, zone: &str, sub: &str, rtype: &str) -> Result<Vec<String>> {
        let seg = if sub.is_empty() {
            "@".to_string()
        } else {
            enc(sub)
        };
        let path = format!("/domains/{zone}/rrsets/{seg}/{rtype}/");
        let r = self.api.send("GET", &path, &self.h(), None)?;
        if r.status == 404 {
            return Ok(Vec::new());
        }
        self.api.ok("GET", &path, &r)?;
        Ok(r.json()?["records"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Replace the record set (an empty list deletes it).
    fn put(&self, zone: &str, sub: &str, rtype: &str, records: &[String]) -> Result<()> {
        let body = json!([{"subname": sub, "type": rtype, "ttl": TTL, "records": records}]);
        self.api.json(
            "PUT",
            &format!("/domains/{zone}/rrsets/"),
            &self.h(),
            Some(&body),
        )?;
        Ok(())
    }
}

impl DnsProvider for Desec {
    fn name(&self) -> &'static str {
        "desec"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let z = self.zone(fqdn)?;
        let sub = relative(fqdn, &z)?;
        let mut records = self.get(&z, &sub, "TXT")?;
        if !records.iter().any(|r| unquote_txt(r) == value) {
            records.push(quote_txt(value));
        }
        self.put(&z, &sub, "TXT", &records)?;
        Ok(value.to_string())
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        let z = self.zone(fqdn)?;
        let sub = relative(fqdn, &z)?;
        let records = self.get(&z, &sub, "TXT")?;
        let rest: Vec<String> = records
            .iter()
            .filter(|r| unquote_txt(r) != id)
            .cloned()
            .collect();
        if rest.len() != records.len() {
            self.put(&z, &sub, "TXT", &rest)?;
        }
        Ok(())
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let z = self.zone(fqdn)?;
        let records = values
            .iter()
            .map(|v| parse_caa(v).map(|c| c.to_string()))
            .collect::<Result<Vec<_>>>()?;
        self.put(&z, &relative(fqdn, &z)?, "CAA", &records)
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let z = self.zone(fqdn)?;
        let mut out: Vec<String> = self
            .get(&z, &relative(fqdn, &z)?, &rtype.to_ascii_uppercase())?
            .into_iter()
            .map(|r| if rtype == "TXT" { unquote_txt(&r) } else { r })
            .collect();
        out.sort();
        Ok(out)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let z = self.zone(zone_hint)?;
        Ok(format!("desec: domain {z} is readable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};
    use serde_json::Value;

    #[test]
    fn requests() {
        let srv = MockServer::start(|req| match (req.method.as_str(), req.route()) {
            ("GET", "/domains/") => Reply::json(200, json!([{"name": "example.com"}])),
            ("GET", "/domains/example.com/rrsets/_acme-challenge.gate/TXT/") => Reply::json(
                200,
                json!({"subname": "_acme-challenge.gate", "type": "TXT", "records": ["\"first\""], "ttl": 3600}),
            ),
            ("GET", "/domains/example.com/rrsets/@/CAA/") => {
                Reply::json(200, json!({"records": ["0 issue \"letsencrypt.org\""]}))
            }
            ("GET", _) => Reply::json(404, json!({"detail": "Not found."})),
            ("PUT", "/domains/example.com/rrsets/") => Reply::json(200, json!([])),
            _ => Reply::json(404, json!({})),
        });
        let d = Desec::new(srv.url.clone(), "ds-token".into(), None, &Egress::default());
        assert_eq!(
            d.set_txt("_acme-challenge.gate.example.com", "second")
                .unwrap(),
            "second"
        );
        d.clear_txt("_acme-challenge.gate.example.com", "first")
            .unwrap();
        assert_eq!(
            d.records("example.com", "CAA").unwrap(),
            vec!["0 issue \"letsencrypt.org\""]
        );
        assert_eq!(
            d.records("gate.example.com", "A").unwrap(),
            Vec::<String>::new()
        );
        d.set_caa(
            "example.com",
            &["0 issue \"ca.example\"".into(), "0 issuewild \";\"".into()],
        )
        .unwrap();

        let reqs = srv.requests();
        assert!(
            reqs.iter()
                .all(|r| r.header("authorization") == Some("Token ds-token"))
        );
        assert_eq!(
            reqs[0].path,
            "/domains/?owns_qname=_acme-challenge.gate.example.com"
        );
        let puts: Vec<Value> = reqs
            .iter()
            .filter(|r| r.method == "PUT")
            .map(|r| r.json())
            .collect();
        assert_eq!(
            puts[0],
            json!([{"subname": "_acme-challenge.gate", "type": "TXT", "ttl": 3600, "records": ["\"first\"", "\"second\""]}])
        );
        // The mock still holds "first" only, so clearing it leaves an empty set, which deletes it.
        assert_eq!(
            puts[1],
            json!([{"subname": "_acme-challenge.gate", "type": "TXT", "ttl": 3600, "records": []}])
        );
        assert_eq!(
            puts[2],
            json!([{"subname": "", "type": "CAA", "ttl": 3600, "records": ["0 issue \"ca.example\"", "0 issuewild \";\""]}])
        );
    }
}
