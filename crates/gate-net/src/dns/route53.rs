//! Amazon Route 53 (REST API 2013-04-01, SigV4). The credential is `<access key id>:<secret
//! access key>`; the hosted zone is `options.hosted_zone_id` or found by name (public zones only).
//! Route 53 keeps one record set per name and type, so TXT values are merged into the set and
//! removed from it one at a time.

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};

use super::sigv4::{self, Credentials};
use super::{norm, parse_caa, quote_txt, unquote_txt};
use crate::http::{self, Egress, Response};
use crate::invalid;

pub(crate) const BASE: &str = "https://route53.amazonaws.com";
const API: &str = "/2013-04-01";

pub(crate) struct Route53 {
    base: String,
    host: String,
    agent: http::Client,
    key_id: String,
    secret: String,
    zone_id: Option<String>,
    clock: fn() -> u64,
}

/// The inner text of each `<tag>...</tag>` in `s` (no nesting of the same tag).
fn tags<'a>(s: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A Route 53 name: `\052` and other `\ddd` escapes decoded, lower case, no trailing dot.
fn decode_name(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 4 <= b.len() && b[i + 1..i + 4].iter().all(u8::is_ascii_digit) {
            let n = (b[i + 1] - b'0') as u32 * 64
                + (b[i + 2] - b'0') as u32 * 8
                + (b[i + 3] - b'0') as u32;
            out.push(n as u8);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    norm(&String::from_utf8_lossy(&out))
}

impl Route53 {
    pub fn new(
        base: String,
        credential: &str,
        zone_id: Option<String>,
        egress: &Egress,
    ) -> Result<Self> {
        let (key_id, secret) = credential.split_once(':').ok_or_else(|| {
            invalid("the route53 credential must be <access key id>:<secret access key>")
        })?;
        let host = base
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(&base)
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        Ok(Self {
            agent: http::Client::new(&[], egress),
            base,
            host,
            key_id: key_id.trim().to_string(),
            secret: secret.trim().to_string(),
            zone_id: zone_id.map(|z| z.trim_start_matches("/hostedzone/").to_string()),
            clock: gate_core::now,
        })
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Response> {
        let date = sigv4::amz_date((self.clock)());
        let headers = [("host", self.host.as_str()), ("x-amz-date", date.as_str())];
        let (_, _, auth) = sigv4::sign(
            &sigv4::Request {
                method,
                path,
                query,
                headers: &headers,
                payload: body,
            },
            &Credentials {
                access_key: &self.key_id,
                secret_key: &self.secret,
                region: "us-east-1",
                service: "route53",
            },
            &date,
        );
        let q = sigv4::canonical_query(query);
        let url = if q.is_empty() {
            format!("{}{path}", self.base)
        } else {
            format!("{}{path}?{q}", self.base)
        };
        let mut h = vec![
            ("Authorization", auth.as_str()),
            ("X-Amz-Date", date.as_str()),
        ];
        if !body.is_empty() {
            h.push(("Content-Type", "application/xml"));
        }
        let r = http::send(&self.agent, "route53", method, &url, &h, body, &[])?;
        if !r.ok() {
            let text = r.text();
            let msg = tags(&text, "Message")
                .first()
                .map(|m| unescape(m))
                .unwrap_or_else(|| r.snippet());
            return Err(Error::Backend(super::scrub(
                &format!("route53: {method} {path}: HTTP {}: {msg}", r.status),
                std::slice::from_ref(&self.secret),
            )));
        }
        Ok(r)
    }

    fn zone(&self, name: &str) -> Result<String> {
        if let Some(z) = &self.zone_id {
            return Ok(z.clone());
        }
        for cand in super::candidates(name) {
            // Zones come back sorted by name and then id, starting at `cand`. Several zones
            // may carry the name (a private zone beside the public one), so read on while the
            // name is the same, following the pages, until a public one turns up.
            let mut next_id: Option<String> = None;
            loop {
                let mut q = vec![("dnsname", cand.as_str()), ("maxitems", "100")];
                if let Some(id) = &next_id {
                    q.push(("hostedzoneid", id.as_str()));
                }
                let r = self.call("GET", &format!("{API}/hostedzonesbyname"), &q, &[])?;
                let text = r.text();
                for z in tags(&text, "HostedZone") {
                    let zname = tags(z, "Name").first().map(|n| decode_name(n));
                    if zname.as_deref() != Some(cand.as_str()) {
                        // Past the zones of this name.
                        break;
                    }
                    let private = tags(z, "PrivateZone").first() == Some(&"true");
                    if !private && let Some(id) = tags(z, "Id").first() {
                        return Ok(id.trim_start_matches("/hostedzone/").to_string());
                    }
                }
                let same = tags(&text, "NextDNSName")
                    .first()
                    .map(|n| decode_name(n))
                    .as_deref()
                    == Some(cand.as_str());
                match (tags(&text, "IsTruncated").first(), same) {
                    (Some(&"true"), true) => {
                        next_id = tags(&text, "NextHostedZoneId")
                            .first()
                            .map(|i| i.to_string());
                        if next_id.is_none() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
        Err(Error::NotFound(format!(
            "route53: no public hosted zone holds {name} (set dns.options.hosted_zone_id)"
        )))
    }

    /// The record set's TTL and values (as Route 53 shows them), if there is one.
    fn rrset(&self, zone: &str, name: &str, rtype: &str) -> Result<Option<(u32, Vec<String>)>> {
        let fq = format!("{}.", norm(name));
        let r = self.call(
            "GET",
            &format!("{API}/hostedzone/{zone}/rrset"),
            &[("name", &fq), ("type", rtype), ("maxitems", "1")],
            &[],
        )?;
        let text = r.text();
        let Some(set) = tags(&text, "ResourceRecordSet").first().copied() else {
            return Ok(None);
        };
        let same_name = tags(set, "Name").first().map(|n| decode_name(n)) == Some(norm(name));
        let same_type = tags(set, "Type").first() == Some(&rtype);
        if !same_name || !same_type {
            return Ok(None);
        }
        let ttl = tags(set, "TTL")
            .first()
            .and_then(|t| t.parse().ok())
            .unwrap_or(300);
        let values = tags(set, "Value").iter().map(|v| unescape(v)).collect();
        Ok(Some((ttl, values)))
    }

    fn change(
        &self,
        zone: &str,
        action: &str,
        name: &str,
        rtype: &str,
        ttl: u32,
        values: &[String],
    ) -> Result<()> {
        let records: String = values
            .iter()
            .map(|v| {
                format!(
                    "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                    escape(v)
                )
            })
            .collect();
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>{action}</Action><ResourceRecordSet><Name>{}.</Name><Type>{rtype}</Type><TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
            escape(&norm(name))
        );
        self.call(
            "POST",
            &format!("{API}/hostedzone/{zone}/rrset"),
            &[],
            body.as_bytes(),
        )?;
        Ok(())
    }
}

impl DnsProvider for Route53 {
    fn name(&self) -> &'static str {
        "route53"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let z = self.zone(fqdn)?;
        let mut values = self
            .rrset(&z, fqdn, "TXT")?
            .map(|s| s.1)
            .unwrap_or_default();
        let q = quote_txt(value);
        if !values.iter().any(|v| unquote_txt(v) == value) {
            values.push(q);
        }
        self.change(&z, "UPSERT", fqdn, "TXT", 60, &values)?;
        Ok(value.to_string())
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        let z = self.zone(fqdn)?;
        let Some((ttl, values)) = self.rrset(&z, fqdn, "TXT")? else {
            return Ok(());
        };
        let rest: Vec<String> = values
            .iter()
            .filter(|v| unquote_txt(v) != id)
            .cloned()
            .collect();
        if rest.len() == values.len() {
            return Ok(());
        }
        if rest.is_empty() {
            self.change(&z, "DELETE", fqdn, "TXT", ttl, &values)
        } else {
            self.change(&z, "UPSERT", fqdn, "TXT", ttl, &rest)
        }
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let z = self.zone(fqdn)?;
        let values = values
            .iter()
            .map(|v| parse_caa(v).map(|c| c.to_string()))
            .collect::<Result<Vec<_>>>()?;
        if values.is_empty() {
            if let Some((ttl, old)) = self.rrset(&z, fqdn, "CAA")? {
                return self.change(&z, "DELETE", fqdn, "CAA", ttl, &old);
            }
            return Ok(());
        }
        self.change(&z, "UPSERT", fqdn, "CAA", 300, &values)
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let z = self.zone(fqdn)?;
        let mut v: Vec<String> = self
            .rrset(&z, fqdn, &rtype.to_ascii_uppercase())?
            .map(|s| s.1)
            .unwrap_or_default()
            .into_iter()
            .map(|v| if rtype == "TXT" { unquote_txt(&v) } else { v })
            .collect();
        v.sort();
        Ok(v)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let z = self.zone(zone_hint)?;
        self.rrset(&z, zone_hint, "TXT")?;
        Ok(format!(
            "route53: hosted zone {z} for {zone_hint} is readable"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};
    use std::sync::{Arc, Mutex};

    fn xml(s: &str) -> Reply {
        Reply::text(200, s).with("Content-Type", "text/xml")
    }

    #[test]
    fn requests_are_signed_and_merge_txt_values() {
        let txt: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec!["\"old\"".into()]));
        let srv = {
            let txt = txt.clone();
            MockServer::start(move |req| match (req.method.as_str(), req.route()) {
                ("GET", "/2013-04-01/hostedzonesbyname") => {
                    let name = if req.query().contains("dnsname=example.com&") {
                        "example.com."
                    } else {
                        "com."
                    };
                    xml(&format!(
                        "<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z123</Id><Name>{name}</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones></ListHostedZonesByNameResponse>"
                    ))
                }
                ("GET", "/2013-04-01/hostedzone/Z123/rrset") => {
                    let values: String = txt
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|v| format!("<ResourceRecord><Value>{v}</Value></ResourceRecord>"))
                        .collect();
                    xml(&format!(
                        "<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>\\052.gate.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>{values}</ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>"
                    ))
                }
                ("POST", "/2013-04-01/hostedzone/Z123/rrset") => xml(
                    "<ChangeResourceRecordSetsResponse><ChangeInfo><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>",
                ),
                _ => Reply::text(
                    404,
                    "<ErrorResponse><Error><Message>no route</Message></Error></ErrorResponse>",
                ),
            })
        };
        let mut r = Route53::new(
            srv.url.clone(),
            "AKIDEXAMPLE:secret/key+1",
            None,
            &Egress::default(),
        )
        .unwrap();
        r.clock = || 1_440_938_160;
        assert_eq!(
            r.set_txt("*.gate.example.com", "new-value").unwrap(),
            "new-value"
        );

        let reqs = srv.requests();
        // Every request carries a SigV4 signature over host and x-amz-date that verifies.
        for q in &reqs {
            let query: Vec<(String, String)> = q
                .query()
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap();
                    (k.to_string(), v.replace("%2A", "*"))
                })
                .collect();
            let qref: Vec<(&str, &str)> = query
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let host = srv.url.trim_start_matches("http://");
            let (_, _, auth) = sigv4::sign(
                &sigv4::Request {
                    method: &q.method,
                    path: q.route(),
                    query: &qref,
                    headers: &[("host", host), ("x-amz-date", "20150830T123600Z")],
                    payload: &q.body,
                },
                &Credentials {
                    access_key: "AKIDEXAMPLE",
                    secret_key: "secret/key+1",
                    region: "us-east-1",
                    service: "route53",
                },
                "20150830T123600Z",
            );
            assert_eq!(q.header("authorization"), Some(auth.as_str()));
            assert_eq!(q.header("x-amz-date"), Some("20150830T123600Z"));
            assert!(
                auth.contains("Credential=AKIDEXAMPLE/20150830/us-east-1/route53/aws4_request")
            );
            assert!(auth.contains("SignedHeaders=host;x-amz-date"));
        }
        // The zone search walks up to example.com.
        let zq: Vec<&str> = reqs
            .iter()
            .filter(|q| q.route().ends_with("hostedzonesbyname"))
            .map(|q| q.query())
            .collect();
        assert_eq!(
            zq,
            vec![
                "dnsname=%2A.gate.example.com&maxitems=100",
                "dnsname=gate.example.com&maxitems=100",
                "dnsname=example.com&maxitems=100"
            ]
        );
        let get = reqs
            .iter()
            .find(|q| q.route().ends_with("/rrset") && q.method == "GET")
            .unwrap();
        assert_eq!(
            get.query(),
            "maxitems=1&name=%2A.gate.example.com.&type=TXT"
        );
        // The change keeps the old value and adds the new one.
        let post = reqs.iter().find(|q| q.method == "POST").unwrap();
        assert_eq!(post.header("content-type"), Some("application/xml"));
        let body = post.text();
        assert!(body.contains("<Action>UPSERT</Action>"));
        assert!(body.contains("<Name>*.gate.example.com.</Name><Type>TXT</Type><TTL>60</TTL>"));
        assert!(body.contains("<ResourceRecord><Value>\"old\"</Value></ResourceRecord><ResourceRecord><Value>\"new-value\"</Value></ResourceRecord>"));
    }

    #[test]
    fn clearing_and_caa() {
        let srv = MockServer::start(|req| match (req.method.as_str(), req.route()) {
            ("GET", "/2013-04-01/hostedzone/Z9/rrset") if req.query().contains("type=CAA") => xml(
                "<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>gate.example.com.</Name><Type>CAA</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>0 issue &quot;letsencrypt.org&quot;</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>",
            ),
            ("GET", "/2013-04-01/hostedzone/Z9/rrset") => xml(
                "<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.gate.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>\"abc\"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>",
            ),
            _ => xml("<ok/>"),
        });
        let r = Route53::new(
            srv.url.clone(),
            "id:secret",
            Some("/hostedzone/Z9".into()),
            &Egress::default(),
        )
        .unwrap();
        r.clear_txt("_acme-challenge.gate.example.com", "abc")
            .unwrap();
        r.set_caa(
            "gate.example.com",
            &["0 issue \"ca.example; accounturi=https://ca.example/a&b\"".into()],
        )
        .unwrap();
        assert_eq!(
            r.records("gate.example.com", "CAA").unwrap(),
            vec!["0 issue \"letsencrypt.org\""]
        );
        let posts: Vec<String> = srv
            .requests()
            .iter()
            .filter(|q| q.method == "POST")
            .map(|q| q.text())
            .collect();
        // The last value goes: the set is deleted with its exact contents.
        assert!(posts[0].contains("<Action>DELETE</Action>"));
        assert!(
            posts[0]
                .contains("<TTL>60</TTL><ResourceRecords><ResourceRecord><Value>\"abc\"</Value>")
        );
        // CAA values are XML-escaped.
        assert!(posts[1].contains("<Action>UPSERT</Action>"));
        assert!(posts[1].contains("<Type>CAA</Type><TTL>300</TTL>"));
        assert!(posts[1].contains("accounturi=https://ca.example/a&amp;b"));
        assert!(Route53::new(srv.url.clone(), "no-colon", None, &Egress::default()).is_err());
    }

    #[test]
    fn xml_helpers() {
        assert_eq!(tags("<a>1</a><b>x</b><a>2</a>", "a"), vec!["1", "2"]);
        assert_eq!(decode_name("\\052.Example.com."), "*.example.com");
        assert_eq!(unescape("&quot;a&amp;b&quot;"), "\"a&b\"");
        assert_eq!(escape("a&b<c>"), "a&amp;b&lt;c&gt;");
    }
}
