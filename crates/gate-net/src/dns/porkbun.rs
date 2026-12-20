//! Porkbun (API v3). The credential is `<api key>:<secret api key>`; both travel in each JSON
//! body, as Porkbun's API wants. API access must be turned on for the domain in Porkbun's
//! dashboard. The zone is `options.zone` or found by asking for each parent of the name.

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};
use serde_json::{Value, json};

use super::{Api, Egress, norm, relative, replace_caa};
use crate::http::enc;
use crate::invalid;

pub(crate) const BASE: &str = "https://api.porkbun.com/api/json/v3";

pub(crate) struct Porkbun {
    api: Api,
    key: String,
    secret: String,
    zone: Option<String>,
}

impl Porkbun {
    pub fn new(
        base: String,
        credential: &str,
        zone: Option<String>,
        egress: &Egress,
    ) -> Result<Self> {
        let (key, secret) = credential
            .split_once(':')
            .ok_or_else(|| invalid("the porkbun credential must be <api key>:<secret api key>"))?;
        let (key, secret) = (key.trim().to_string(), secret.trim().to_string());
        Ok(Self {
            api: Api::new("porkbun", base, egress).keeping_out(&[&key, &secret]),
            key,
            secret,
            zone: zone.map(|z| norm(&z)),
        })
    }

    /// One call: the HTTP status and the JSON body, or an error when the server could not be
    /// reached or sent no usable reply.
    fn call(&self, path: &str, mut body: Value) -> Result<(u16, Value)> {
        body["apikey"] = json!(self.key);
        body["secretapikey"] = json!(self.secret);
        let r = self.api.send("POST", path, &[], Some(&body))?;
        let v = r.json().unwrap_or(Value::Null);
        Ok((r.status, v))
    }

    fn refused(&self, path: &str, status: u16, v: &Value) -> Error {
        Error::Backend(self.api.clean(&format!(
            "porkbun: {}: HTTP {}: {}",
            path,
            status,
            v["message"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("no usable reply (status {})", v["status"]))
        )))
    }

    fn post(&self, path: &str, body: Value) -> Result<Value> {
        let (status, v) = self.call(path, body)?;
        if !(200..300).contains(&status) || v["status"] != "SUCCESS" {
            return Err(self.refused(path, status, &v));
        }
        Ok(v)
    }

    /// The domain that holds `name`: the longest parent for which Porkbun answers with API
    /// access. Only Porkbun's own refusals (an error status with its message) mean "not this
    /// one"; a server that cannot be reached or answers badly is an error, not a missing domain.
    fn zone(&self, name: &str) -> Result<String> {
        if let Some(z) = &self.zone {
            return Ok(z.clone());
        }
        let mut last = String::new();
        for cand in super::candidates(name) {
            let path = format!("/dns/retrieve/{}", enc(&cand));
            let (status, v) = self.call(&path, json!({}))?;
            if (200..300).contains(&status) && v["status"] == "SUCCESS" {
                return Ok(cand);
            }
            if !matches!(status, 400 | 403 | 404)
                || v["status"] != "ERROR"
                || v["message"].as_str().is_none()
            {
                return Err(self.refused(&path, status, &v));
            }
            last = v["message"].as_str().unwrap_or_default().to_string();
        }
        Err(Error::NotFound(self.api.clean(&format!(
            "porkbun: no domain with API access holds {name}: {last} (turn API access on for the domain, or set dns.options.zone)"
        ))))
    }

    fn list(&self, zone: &str, sub: &str, rtype: &str) -> Result<Vec<Value>> {
        let path = if sub.is_empty() {
            format!("/dns/retrieveByNameType/{zone}/{rtype}")
        } else {
            format!("/dns/retrieveByNameType/{zone}/{rtype}/{}", enc(sub))
        };
        Ok(self.post(&path, json!({}))?["records"]
            .as_array()
            .cloned()
            .unwrap_or_default())
    }

    fn create(&self, zone: &str, sub: &str, rtype: &str, content: &str) -> Result<String> {
        let v = self.post(
            &format!("/dns/create/{zone}"),
            json!({"name": sub, "type": rtype, "content": content, "ttl": "600"}),
        )?;
        match &v["id"] {
            Value::Number(n) => Ok(n.to_string()),
            Value::String(s) => Ok(s.clone()),
            _ => Err(Error::Backend("porkbun: the new record has no id".into())),
        }
    }
}

fn id_of(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

impl DnsProvider for Porkbun {
    fn name(&self) -> &'static str {
        "porkbun"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let z = self.zone(fqdn)?;
        self.create(&z, &relative(fqdn, &z)?, "TXT", value)
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        let z = self.zone(fqdn)?;
        self.post(&format!("/dns/delete/{z}/{}", enc(id)), json!({}))?;
        Ok(())
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let z = self.zone(fqdn)?;
        let sub = relative(fqdn, &z)?;
        let present: Vec<(String, String)> = self
            .list(&z, &sub, "CAA")?
            .iter()
            .filter_map(|r| Some((id_of(&r["id"])?, r["content"].as_str()?.to_string())))
            .collect();
        replace_caa(
            &present,
            values,
            |c| self.create(&z, &sub, "CAA", &c.to_string()).map(|_| ()),
            |id| {
                self.post(&format!("/dns/delete/{z}/{}", enc(id)), json!({}))
                    .map(|_| ())
            },
        )
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let z = self.zone(fqdn)?;
        let mut out: Vec<String> = self
            .list(&z, &relative(fqdn, &z)?, &rtype.to_ascii_uppercase())?
            .iter()
            .filter_map(|r| r["content"].as_str().map(str::to_string))
            .collect();
        out.sort();
        Ok(out)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        self.post("/ping", json!({}))?;
        let z = self.zone(zone_hint)?;
        Ok(format!("porkbun: domain {z} has API access"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};

    #[test]
    fn requests() {
        let srv = MockServer::start(|req| {
            let ok = |extra: Value| {
                let mut v = json!({"status": "SUCCESS"});
                if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
                    o.extend(e.clone());
                }
                Reply::json(200, v)
            };
            match req.route() {
                "/dns/retrieve/example.com" => ok(json!({"records": []})),
                r if r.starts_with("/dns/retrieve/") => Reply::json(
                    400,
                    json!({"status": "ERROR", "message": "Invalid domain."}),
                ),
                "/dns/create/example.com" => ok(json!({"id": 106926659})),
                "/dns/retrieveByNameType/example.com/CAA/gate" => ok(json!({"records": [
                    {"id": "55", "name": "gate.example.com", "type": "CAA", "content": "0 issue \"letsencrypt.org\""}
                ]})),
                r if r.starts_with("/dns/delete/") => ok(json!({})),
                _ => Reply::json(404, json!({"status": "ERROR", "message": "no route"})),
            }
        });
        let p = Porkbun::new(
            srv.url.clone(),
            "pk1_key:sk1_secret",
            None,
            &Egress::default(),
        )
        .unwrap();
        assert_eq!(
            p.set_txt("_acme-challenge.gate.example.com", "abc")
                .unwrap(),
            "106926659"
        );
        p.clear_txt("_acme-challenge.gate.example.com", "106926659")
            .unwrap();
        assert_eq!(
            p.records("gate.example.com", "CAA").unwrap(),
            vec!["0 issue \"letsencrypt.org\""]
        );
        p.set_caa("gate.example.com", &["0 issue \"ca.example\"".into()])
            .unwrap();

        let reqs = srv.requests();
        assert!(reqs.iter().all(|r| r.method == "POST"
            && r.json()["apikey"] == "pk1_key"
            && r.json()["secretapikey"] == "sk1_secret"));
        let create = reqs
            .iter()
            .find(|r| r.route() == "/dns/create/example.com")
            .unwrap();
        assert_eq!(
            create.json(),
            json!({"apikey": "pk1_key", "secretapikey": "sk1_secret", "name": "_acme-challenge.gate", "type": "TXT", "content": "abc", "ttl": "600"})
        );
        let deletes: Vec<&str> = reqs
            .iter()
            .filter(|r| r.route().starts_with("/dns/delete/"))
            .map(|r| r.route())
            .collect();
        assert_eq!(
            deletes,
            vec![
                "/dns/delete/example.com/106926659",
                "/dns/delete/example.com/55"
            ]
        );
        let caa = reqs
            .iter()
            .filter(|r| r.route() == "/dns/create/example.com")
            .nth(1)
            .unwrap();
        assert_eq!(caa.json()["content"], "0 issue \"ca.example\"");
        assert_eq!(caa.json()["name"], "gate");
        assert!(Porkbun::new(srv.url.clone(), "nocolon", None, &Egress::default()).is_err());
    }

    /// Replacing a CAA set adds what is missing before it deletes what is no longer wanted, so
    /// a failure part way leaves the old restrictions in force; a record already wanted is
    /// left alone.
    #[test]
    fn caa_is_replaced_without_a_gap() {
        for fail in [true, false] {
            let srv = MockServer::start(move |req| {
                let ok = |extra: Value| {
                    let mut v = json!({"status": "SUCCESS"});
                    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
                        o.extend(e.clone());
                    }
                    Reply::json(200, v)
                };
                match req.route() {
                    "/dns/retrieveByNameType/example.com/CAA/gate" => ok(json!({"records": [
                        {"id": "55", "type": "CAA", "content": "0 issue \"old.example\""},
                        {"id": "56", "type": "CAA", "content": "0 issue \"ca.example\""}
                    ]})),
                    "/dns/create/example.com" if fail => {
                        Reply::json(500, json!({"status": "ERROR", "message": "try later"}))
                    }
                    "/dns/create/example.com" => ok(json!({"id": 77})),
                    r if r.starts_with("/dns/delete/") => ok(json!({})),
                    _ => Reply::json(404, json!({"status": "ERROR", "message": "no route"})),
                }
            });
            let p = Porkbun::new(
                srv.url.clone(),
                "k:s",
                Some("example.com".into()),
                &Egress::default(),
            )
            .unwrap();
            let r = p.set_caa(
                "gate.example.com",
                &["0 issue \"ca.example\"".into(), "0 issuewild \";\"".into()],
            );
            let writes: Vec<String> = srv
                .requests()
                .iter()
                .map(|r| r.route().to_string())
                .filter(|r| !r.starts_with("/dns/retrieve"))
                .collect();
            if fail {
                assert!(r.is_err());
                assert!(
                    writes.iter().all(|w| !w.starts_with("/dns/delete/")),
                    "{writes:?}"
                );
            } else {
                r.unwrap();
                assert_eq!(
                    writes,
                    vec!["/dns/create/example.com", "/dns/delete/example.com/55"]
                );
            }
        }
    }
}
