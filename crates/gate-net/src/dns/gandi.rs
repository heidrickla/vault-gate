//! Gandi LiveDNS (API v5) with a personal access token. The zone is `options.zone` or found by
//! asking for each parent of the name. One record set per name and type; TXT values are merged.

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};
use serde_json::json;

use super::{Api, Egress, norm, parse_caa, quote_txt, relative, unquote_txt};
use crate::http::enc;

pub(crate) const BASE: &str = "https://api.gandi.net/v5/livedns";
const TTL: u32 = 300;

pub(crate) struct Gandi {
    api: Api,
    auth: String,
    zone: Option<String>,
}

impl Gandi {
    pub fn new(base: String, token: String, zone: Option<String>, egress: &Egress) -> Self {
        Self {
            api: Api::new("gandi", base, egress).keeping_out(&[token.as_str()]),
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
                // A 200 that is not LiveDNS's description of the domain (a captive portal, a
                // proxy's error page) is no proof that the token reaches it.
                200 if r
                    .json()
                    .is_ok_and(|v| v["fqdn"].as_str().map(norm) == Some(cand.clone())) =>
                {
                    return Ok(cand);
                }
                200 => {
                    return Err(Error::Backend(format!(
                        "gandi: GET {path}: HTTP 200 without the domain's description"
                    )));
                }
                404 | 403 => continue,
                _ => self.api.ok("GET", &path, &r)?,
            }
        }
        Err(Error::NotFound(format!(
            "gandi: no LiveDNS domain this token can see holds {name}"
        )))
    }

    fn path(zone: &str, name: &str, rtype: &str) -> Result<String> {
        let r = relative(name, zone)?;
        let r = if r.is_empty() {
            "@".to_string()
        } else {
            enc(&r)
        };
        Ok(format!("/domains/{zone}/records/{r}/{rtype}"))
    }

    fn get(&self, path: &str) -> Result<Vec<String>> {
        let r = self.api.send("GET", path, &self.h(), None)?;
        if r.status == 404 {
            return Ok(Vec::new());
        }
        self.api.ok("GET", path, &r)?;
        Ok(r.json()?["rrset_values"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    fn put(&self, path: &str, values: &[String]) -> Result<()> {
        if values.is_empty() {
            let r = self.api.send("DELETE", path, &self.h(), None)?;
            if r.status != 404 {
                self.api.ok("DELETE", path, &r)?;
            }
            return Ok(());
        }
        let body = json!({"rrset_values": values, "rrset_ttl": TTL});
        self.api.json("PUT", path, &self.h(), Some(&body))?;
        Ok(())
    }
}

impl DnsProvider for Gandi {
    fn name(&self) -> &'static str {
        "gandi"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let path = Self::path(&self.zone(fqdn)?, fqdn, "TXT")?;
        let mut v = self.get(&path)?;
        if !v.iter().any(|r| unquote_txt(r) == value) {
            v.push(quote_txt(value));
        }
        self.put(&path, &v)?;
        Ok(value.to_string())
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        let path = Self::path(&self.zone(fqdn)?, fqdn, "TXT")?;
        let v = self.get(&path)?;
        let rest: Vec<String> = v.iter().filter(|r| unquote_txt(r) != id).cloned().collect();
        if rest.len() != v.len() {
            self.put(&path, &rest)?;
        }
        Ok(())
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let path = Self::path(&self.zone(fqdn)?, fqdn, "CAA")?;
        let v = values
            .iter()
            .map(|v| parse_caa(v).map(|c| c.to_string()))
            .collect::<Result<Vec<_>>>()?;
        self.put(&path, &v)
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let path = Self::path(&self.zone(fqdn)?, fqdn, &rtype.to_ascii_uppercase())?;
        let mut out: Vec<String> = self
            .get(&path)?
            .into_iter()
            .map(|r| if rtype == "TXT" { unquote_txt(&r) } else { r })
            .collect();
        out.sort();
        Ok(out)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let z = self.zone(zone_hint)?;
        Ok(format!("gandi: LiveDNS domain {z} is readable"))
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
            ("GET", "/domains/example.com") => Reply::json(200, json!({"fqdn": "example.com"})),
            ("GET", "/domains/example.com/records/_acme-challenge.gate/TXT") => Reply::json(
                200,
                json!({"rrset_values": ["\"first\""], "rrset_ttl": 300}),
            ),
            ("GET", _) => Reply::json(404, json!({"code": 404, "message": "Not found"})),
            ("PUT", _) => Reply::json(201, json!({"message": "DNS Record Created"})),
            ("DELETE", _) => Reply::text(204, ""),
            _ => Reply::json(404, json!({})),
        });
        let g = Gandi::new(srv.url.clone(), "pat-1".into(), None, &Egress::default());
        g.set_txt("_acme-challenge.gate.example.com", "second")
            .unwrap();
        g.clear_txt("_acme-challenge.gate.example.com", "first")
            .unwrap();
        g.set_caa("example.com", &["0 issue \"ca.example\"".into()])
            .unwrap();
        g.set_caa("example.com", &[]).unwrap();

        let reqs = srv.requests();
        assert!(
            reqs.iter()
                .all(|r| r.header("authorization") == Some("Bearer pat-1"))
        );
        let writes: Vec<(String, String, Value)> = reqs
            .iter()
            .filter(|r| r.method != "GET")
            .map(|r| (r.method.clone(), r.path.clone(), r.json()))
            .collect();
        assert_eq!(writes[0].0, "PUT");
        assert_eq!(
            writes[0].1,
            "/domains/example.com/records/_acme-challenge.gate/TXT"
        );
        assert_eq!(
            writes[0].2,
            json!({"rrset_values": ["\"first\"", "\"second\""], "rrset_ttl": 300})
        );
        // Clearing the only value the mock holds deletes the set.
        assert_eq!(
            (writes[1].0.as_str(), writes[1].1.as_str()),
            (
                "DELETE",
                "/domains/example.com/records/_acme-challenge.gate/TXT"
            )
        );
        assert_eq!(writes[2].1, "/domains/example.com/records/@/CAA");
        assert_eq!(
            writes[2].2,
            json!({"rrset_values": ["0 issue \"ca.example\""], "rrset_ttl": 300})
        );
        assert_eq!(writes[3].0, "DELETE");
    }
}
