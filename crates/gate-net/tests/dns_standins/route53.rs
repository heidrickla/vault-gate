//! Amazon Route 53 as the REST API reference (2013-04-01) and the Signature Version 4 guide
//! describe it: a stateful stand-in that checks every request's signature with its own SigV4
//! implementation (not vault-gate's), the request's XML against the documented shapes, and
//! Route 53's own rules for changes. It is not the real service.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::harness::*;

const NS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";
const KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const CRED: &str = "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

// ---- SigV4, written from the AWS documentation ("Create a signed AWS API request") ----

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn aws_encode(s: &str, slash: bool) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (b == b'/' && !slash) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub struct Signed<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: &'a [u8],
}

/// The signature for `s` as documented: canonical request, string to sign, derived key.
pub fn sigv4_signature(
    s: &Signed,
    signed_headers: &[&str],
    date_time: &str,
    region: &str,
    service: &str,
    secret: &str,
) -> String {
    let mut q: Vec<(String, String)> = s
        .query
        .iter()
        .map(|(k, v)| (aws_encode(k, true), aws_encode(v, true)))
        .collect();
    q.sort();
    let canonical_query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut hs: Vec<(String, String)> = signed_headers
        .iter()
        .map(|n| {
            let v = s
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            (n.to_ascii_lowercase(), v)
        })
        .collect();
    hs.sort();
    let canonical_headers: String = hs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed = hs
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    // For every service but S3 the path is encoded twice.
    let uri = aws_encode(
        &aws_encode(if s.path.is_empty() { "/" } else { s.path }, false),
        false,
    );
    let canonical = format!(
        "{}\n{uri}\n{canonical_query}\n{canonical_headers}\n{signed}\n{}",
        s.method,
        hex::encode(Sha256::digest(s.body))
    );
    let date = &date_time[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date_time}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    let k = hmac(&k, b"aws4_request");
    hex::encode(hmac(&k, to_sign.as_bytes()))
}

/// The verifier agrees with the signatures AWS publishes, so it can be trusted below.
#[test]
fn the_verifier_reproduces_aws_published_signatures() {
    let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    // "Create a signed AWS API request" (IAM ListUsers) in the SigV4 guide.
    let s = Signed {
        method: "GET",
        path: "/",
        query: vec![
            ("Action".into(), "ListUsers".into()),
            ("Version".into(), "2010-05-08".into()),
        ],
        headers: vec![
            (
                "Content-Type".into(),
                "application/x-www-form-urlencoded; charset=utf-8".into(),
            ),
            ("Host".into(), "iam.amazonaws.com".into()),
            ("X-Amz-Date".into(), "20150830T123600Z".into()),
        ],
        body: b"",
    };
    assert_eq!(
        sigv4_signature(
            &s,
            &["content-type", "host", "x-amz-date"],
            "20150830T123600Z",
            "us-east-1",
            "iam",
            secret
        ),
        "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    );
    // The SigV4 test suite: get-vanilla, post-vanilla and get-vanilla-query-order-key-case.
    let base = |method, query: Vec<(String, String)>| Signed {
        method,
        path: "/",
        query,
        headers: vec![
            ("Host".into(), "example.amazonaws.com".into()),
            ("X-Amz-Date".into(), "20150830T123600Z".into()),
        ],
        body: b"",
    };
    let sig = |s: &Signed| {
        sigv4_signature(
            s,
            &["host", "x-amz-date"],
            "20150830T123600Z",
            "us-east-1",
            "service",
            secret,
        )
    };
    assert_eq!(
        sig(&base("GET", vec![])),
        "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
    assert_eq!(
        sig(&base("POST", vec![])),
        "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
    );
    assert_eq!(
        sig(&base(
            "GET",
            vec![
                ("Param2".into(), "value2".into()),
                ("Param1".into(), "value1".into())
            ]
        )),
        "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
    );
}

// ---- The stand-in ----

#[derive(Clone)]
struct Zone {
    id: String,
    name: String,
    private: bool,
}

struct R53 {
    zones: Vec<Zone>,
    /// (zone id, name with \052 escapes, type) -> (ttl, values).
    sets: BTreeMap<(String, String, String), (u32, Vec<String>)>,
    now: u64,
    violations: Vec<String>,
    changes: Vec<String>,
}

fn escape_name(n: &str) -> String {
    n.to_ascii_lowercase().replace('*', "\\052")
}

/// Route 53's sort order: the labels from the right.
fn order_key(name: &str) -> Vec<String> {
    name.trim_end_matches('.')
        .split('.')
        .rev()
        .map(str::to_string)
        .collect()
}

fn tag<'a>(s: &'a str, t: &str) -> Option<&'a str> {
    let (o, c) = (format!("<{t}>"), format!("</{t}>"));
    let i = s.find(&o)? + o.len();
    let j = s[i..].find(&c)?;
    Some(&s[i..i + j])
}

fn tags<'a>(s: &'a str, t: &str) -> Vec<&'a str> {
    let (o, c) = (format!("<{t}>"), format!("</{t}>"));
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find(&o) {
        let a = &rest[i + o.len()..];
        let Some(j) = a.find(&c) else { break };
        out.push(&a[..j]);
        rest = &a[j + c.len()..];
    }
    out
}

fn unesc(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn error(status: u16, kind: &str, code: &str, msg: &str) -> Reply {
    Reply::xml(
        status,
        &format!(
            "<ErrorResponse xmlns=\"{NS}\"><Error><Type>{kind}</Type><Code>{code}</Code><Message>{}</Message></Error><RequestId>1d2f4c3a</RequestId></ErrorResponse>",
            esc(msg)
        ),
    )
}

fn invalid_batch(msg: &str) -> Reply {
    Reply::xml(
        400,
        &format!(
            "<InvalidChangeBatch xmlns=\"{NS}\"><Messages><Message>{}</Message></Messages><RequestId>1d2f4c3a</RequestId></InvalidChangeBatch>",
            esc(msg)
        ),
    )
}

/// Check the Authorization header the way Route 53 does; `Err` is the error reply.
fn authenticate(st: &mut R53, req: &Req) -> Result<(), Reply> {
    let Some(auth) = req.header("authorization") else {
        return Err(error(
            403,
            "Sender",
            "MissingAuthenticationToken",
            "Missing Authentication Token",
        ));
    };
    let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
        return Err(error(
            403,
            "Sender",
            "IncompleteSignature",
            "unsupported algorithm",
        ));
    };
    let field = |name: &str| {
        rest.split(", ").find_map(|p| {
            p.trim()
                .strip_prefix(&format!("{name}="))
                .map(str::to_string)
        })
    };
    let (Some(cred), Some(signed), Some(sig)) = (
        field("Credential"),
        field("SignedHeaders"),
        field("Signature"),
    ) else {
        st.violations
            .push(format!("malformed Authorization: {auth}"));
        return Err(error(403, "Sender", "IncompleteSignature", "malformed"));
    };
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" {
        st.violations.push(format!("bad credential scope {cred}"));
        return Err(error(403, "Sender", "IncompleteSignature", "bad scope"));
    }
    if parts[0] != KEY {
        return Err(error(
            403,
            "Sender",
            "InvalidClientTokenId",
            "The security token included in the request is invalid.",
        ));
    }
    // Route 53 is a global service signed for us-east-1.
    if parts[2] != "us-east-1" || parts[3] != "route53" {
        st.violations.push(format!(
            "scope is {}/{}, not us-east-1/route53",
            parts[2], parts[3]
        ));
    }
    let Some(date_time) = req.header("x-amz-date") else {
        st.violations.push("no x-amz-date header".into());
        return Err(error(403, "Sender", "IncompleteSignature", "no date"));
    };
    if date_time.len() != 16
        || !date_time.ends_with('Z')
        || date_time.as_bytes()[8] != b'T'
        || &date_time[..8] != parts[1]
    {
        st.violations.push(format!(
            "x-amz-date {date_time} does not match scope date {}",
            parts[1]
        ));
    }
    // The request time may not differ from the server's by more than five minutes.
    let sent = parse_amz_date(date_time);
    if sent.abs_diff(st.now) > 300 {
        return Err(error(
            403,
            "Sender",
            "RequestExpired",
            &format!("Signature expired: {date_time} is now earlier than a minute ago"),
        ));
    }
    let signed_names: Vec<&str> = signed.split(';').collect();
    for need in ["host", "x-amz-date"] {
        if !signed_names.contains(&need) {
            st.violations.push(format!("{need} is not a signed header"));
        }
    }
    if signed_names.windows(2).any(|w| w[0] >= w[1])
        || signed_names
            .iter()
            .any(|n| n.chars().any(|c| c.is_ascii_uppercase()))
    {
        st.violations
            .push(format!("signed headers not sorted lower case: {signed}"));
    }
    let s = Signed {
        method: &req.method,
        path: req.path(),
        query: req.query(),
        headers: req.headers.clone(),
        body: &req.body,
    };
    let want = sigv4_signature(&s, &signed_names, date_time, parts[2], parts[3], SECRET);
    if want != sig {
        st.violations.push("the signature does not verify".into());
        return Err(error(
            403,
            "Sender",
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided.",
        ));
    }
    Ok(())
}

fn parse_amz_date(d: &str) -> u64 {
    let n = |a: usize, b: usize| d[a..b].parse::<i64>().unwrap_or(0);
    let (y, m, day) = (n(0, 4), n(4, 6), n(6, 8));
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + n(9, 11) * 3600 + n(11, 13) * 60 + n(13, 15)) as u64
}

fn zone_xml(z: &Zone) -> String {
    format!(
        "<HostedZone><Id>/hostedzone/{}</Id><Name>{}.</Name><CallerReference>ref-{}</CallerReference><Config><PrivateZone>{}</PrivateZone></Config><ResourceRecordSetCount>2</ResourceRecordSetCount></HostedZone>",
        z.id, z.name, z.id, z.private
    )
}

fn handle(st: &mut R53, req: &Req) -> Reply {
    if let Err(r) = authenticate(st, req) {
        return r;
    }
    let path = req.path().to_string();
    let Some(p) = path.strip_prefix("/2013-04-01/") else {
        return error(404, "Sender", "InvalidAction", "no such API version");
    };
    if p == "hostedzonesbyname" && req.method == "GET" {
        let dnsname = req.param("dnsname").unwrap_or_default();
        let max: usize = req
            .param("maxitems")
            .and_then(|m| m.parse().ok())
            .unwrap_or(100);
        if max == 0 || max > 100 {
            st.violations
                .push(format!("maxitems {max} outside 1..=100"));
        }
        let mut zs = st.zones.clone();
        zs.sort_by(|a, b| (order_key(&a.name), &a.id).cmp(&(order_key(&b.name), &b.id)));
        // Start at the zone named by dnsname (and hostedzoneid, when sent).
        let start = req.param("hostedzoneid");
        let from: Vec<Zone> = zs
            .into_iter()
            .filter(|z| {
                let k = (order_key(&z.name), z.id.clone());
                let s = (order_key(&dnsname), start.clone().unwrap_or_default());
                k >= s
            })
            .collect();
        let page: Vec<&Zone> = from.iter().take(max).collect();
        let truncated = from.len() > max;
        let mut out = format!("<ListHostedZonesByNameResponse xmlns=\"{NS}\"><HostedZones>");
        for z in &page {
            out.push_str(&zone_xml(z));
        }
        out.push_str("</HostedZones>");
        if !dnsname.is_empty() {
            out.push_str(&format!("<DNSName>{dnsname}</DNSName>"));
        }
        out.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
        if truncated {
            let n = &from[max];
            out.push_str(&format!(
                "<NextDNSName>{}.</NextDNSName><NextHostedZoneId>{}</NextHostedZoneId>",
                n.name, n.id
            ));
        }
        out.push_str(&format!(
            "<MaxItems>{max}</MaxItems></ListHostedZonesByNameResponse>"
        ));
        return Reply::xml(200, &out);
    }
    let Some(rest) = p.strip_prefix("hostedzone/") else {
        return error(404, "Sender", "InvalidAction", "no such resource");
    };
    let Some((zid, tail)) = rest.split_once('/') else {
        return error(404, "Sender", "InvalidAction", "no such resource");
    };
    let Some(zone) = st.zones.iter().find(|z| z.id == zid).cloned() else {
        return error(
            404,
            "Sender",
            "NoSuchHostedZone",
            &format!("No hosted zone found with ID: {zid}"),
        );
    };
    if tail != "rrset" {
        return error(404, "Sender", "InvalidAction", "no such resource");
    }
    match req.method.as_str() {
        "GET" => list_sets(st, req, &zone),
        "POST" => change_sets(st, req, &zone),
        _ => error(405, "Sender", "InvalidAction", "method"),
    }
}

fn list_sets(st: &mut R53, req: &Req, zone: &Zone) -> Reply {
    let name = req.param("name").map(|n| escape_name(&n));
    let ty = req.param("type");
    if ty.is_some() && name.is_none() {
        return error(
            400,
            "Sender",
            "InvalidInput",
            "Invalid request: type requires name",
        );
    }
    let max: usize = req
        .param("maxitems")
        .and_then(|m| m.parse().ok())
        .unwrap_or(300);
    if max == 0 || max > 300 {
        st.violations
            .push(format!("maxitems {max} outside 1..=300"));
    }
    #[allow(clippy::type_complexity)]
    let mut sets: Vec<(&(String, String, String), &(u32, Vec<String>))> =
        st.sets.iter().filter(|(k, _)| k.0 == zone.id).collect();
    sets.sort_by(|a, b| (order_key(&a.0.1), &a.0.2).cmp(&(order_key(&b.0.1), &b.0.2)));
    let start = name.map(|n| (order_key(&n), ty.clone().unwrap_or_default()));
    let from: Vec<_> = sets
        .into_iter()
        .filter(|(k, _)| {
            start
                .as_ref()
                .is_none_or(|s| (order_key(&k.1), k.2.clone()) >= *s)
        })
        .collect();
    let mut out = format!("<ListResourceRecordSetsResponse xmlns=\"{NS}\"><ResourceRecordSets>");
    for (k, (ttl, vals)) in from.iter().take(max) {
        out.push_str(&format!(
            "<ResourceRecordSet><Name>{}.</Name><Type>{}</Type><TTL>{ttl}</TTL><ResourceRecords>",
            k.1, k.2
        ));
        for v in vals {
            out.push_str(&format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                esc(v)
            ));
        }
        out.push_str("</ResourceRecords></ResourceRecordSet>");
    }
    let truncated = from.len() > max;
    out.push_str(&format!(
        "</ResourceRecordSets><IsTruncated>{truncated}</IsTruncated>"
    ));
    if truncated {
        out.push_str(&format!(
            "<NextRecordName>{}.</NextRecordName><NextRecordType>{}</NextRecordType>",
            from[max].0.1, from[max].0.2
        ));
    }
    out.push_str(&format!(
        "<MaxItems>{max}</MaxItems></ListResourceRecordSetsResponse>"
    ));
    Reply::xml(200, &out)
}

fn valid_value(ty: &str, v: &str) -> Result<(), String> {
    match ty {
        // Every string in a TXT value is double-quoted and at most 255 characters.
        "TXT" => {
            if !(v.starts_with('"') && v.ends_with('"') && v.len() >= 2) {
                return Err(format!(
                    "Invalid Resource Record: FATAL problem: InvalidCharacterString (Value should be enclosed in quotation marks) encountered with '{v}'"
                ));
            }
            if v.len() > 257 {
                return Err("Invalid Resource Record: FATAL problem: InvalidCharacterString (Value is too long)".into());
            }
            Ok(())
        }
        "CAA" => {
            let mut it = v.splitn(3, ' ');
            let (f, t, val) = (
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
            );
            let ok = f.parse::<u8>().is_ok()
                && !t.is_empty()
                && t.chars().all(|c| c.is_ascii_alphanumeric())
                && val.starts_with('"')
                && val.ends_with('"')
                && val.len() >= 2;
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "Invalid Resource Record: FATAL problem: CAA record value must be 'flags tag \"value\"', got '{v}'"
                ))
            }
        }
        _ => Ok(()),
    }
}

fn change_sets(st: &mut R53, req: &Req, zone: &Zone) -> Reply {
    let body = req.text();
    if req
        .header("content-type")
        .map(|c| c.starts_with("application/xml") || c.starts_with("text/xml"))
        != Some(true)
    {
        st.violations
            .push(format!("content-type {:?}", req.header("content-type")));
    }
    if !body.contains(&format!("<ChangeResourceRecordSetsRequest xmlns=\"{NS}\">")) {
        st.violations
            .push("the request element is not in the 2013-04-01 namespace".into());
        return error(400, "Sender", "MalformedInput", "Unable to parse request");
    }
    let changes = tags(&body, "Change");
    if changes.is_empty() || changes.len() > 1000 {
        return error(
            400,
            "Sender",
            "MalformedInput",
            "ChangeBatch needs between 1 and 1000 changes",
        );
    }
    // Validate the whole batch before applying any of it: a batch is atomic.
    let mut staged = st.sets.clone();
    let mut log = Vec::new();
    for c in changes {
        let action = tag(c, "Action").unwrap_or("");
        let set = tag(c, "ResourceRecordSet").unwrap_or("");
        let name = unesc(tag(set, "Name").unwrap_or(""));
        let ty = tag(set, "Type").unwrap_or("").to_string();
        let ttl: Option<u32> = tag(set, "TTL").and_then(|t| t.parse().ok());
        let values: Vec<String> = tags(set, "Value").iter().map(|v| unesc(v)).collect();
        if !["CREATE", "DELETE", "UPSERT"].contains(&action) {
            return error(400, "Sender", "MalformedInput", "Invalid action");
        }
        if !name.ends_with('.') {
            st.violations
                .push(format!("name {name:?} is not fully qualified"));
        }
        if name != name.to_ascii_lowercase() {
            st.violations
                .push(format!("name {name:?} is not lower case"));
        }
        let nn = escape_name(name.trim_end_matches('.'));
        if nn != zone.name && !nn.ends_with(&format!(".{}", zone.name)) {
            return invalid_batch(&format!(
                "RRSet with DNS name {name} is not permitted in zone {}.",
                zone.name
            ));
        }
        if ttl.is_none() || values.is_empty() {
            return invalid_batch(&format!(
                "Invalid request: Expected exactly one of [AliasTarget, all of [TTL, and ResourceRecords], or TrafficPolicyInstanceId], but found none in Change with [Action={action}, Name={name}, Type={ty}]"
            ));
        }
        for v in &values {
            if let Err(m) = valid_value(&ty, v) {
                return invalid_batch(&m);
            }
        }
        log.push(format!("{action} {name} {ty} {values:?}"));
        let key = (zone.id.clone(), nn, ty.clone());
        match action {
            "CREATE" => {
                if staged.contains_key(&key) {
                    return invalid_batch(&format!(
                        "Tried to create resource record set [name='{name}', type='{ty}'] but it already exists"
                    ));
                }
                staged.insert(key, (ttl.unwrap(), values));
            }
            "UPSERT" => {
                staged.insert(key, (ttl.unwrap(), values));
            }
            _ => match staged.get(&key) {
                None => {
                    return invalid_batch(&format!(
                        "Tried to delete resource record set [name='{name}', type='{ty}'] but it was not found"
                    ));
                }
                Some((t, v)) => {
                    let mut a = v.clone();
                    let mut b = values.clone();
                    a.sort();
                    b.sort();
                    if *t != ttl.unwrap() || a != b {
                        return invalid_batch(&format!(
                            "Tried to delete resource record set [name='{name}', type='{ty}'] but the values provided do not match the current values"
                        ));
                    }
                    staged.remove(&key);
                }
            },
        }
    }
    st.sets = staged;
    st.changes.extend(log);
    Reply::xml(
        200,
        &format!(
            "<ChangeResourceRecordSetsResponse xmlns=\"{NS}\"><ChangeInfo><Id>/change/C2682N5HXP0BZ4</Id><Status>PENDING</Status><SubmittedAt>2015-08-30T12:36:00.000Z</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>"
        ),
    )
}

fn stand_in() -> Server<R53> {
    let z = |id: &str, name: &str, private| Zone {
        id: id.into(),
        name: name.into(),
        private,
    };
    let mut sets = BTreeMap::new();
    let mut put = |zone: &str, name: &str, ty: &str, ttl: u32, vals: &[&str]| {
        sets.insert(
            (zone.to_string(), name.to_string(), ty.to_string()),
            (ttl, vals.iter().map(|s| s.to_string()).collect()),
        );
    };
    put(
        "ZPUB",
        "gate.example.com",
        "A",
        300,
        &["192.0.2.10", "192.0.2.11"],
    );
    put("ZPUB", "gate.example.com", "AAAA", 300, &["2001:db8::10"]);
    put(
        "ZPUB",
        "gate.example.com",
        "CAA",
        300,
        &["0 issue \"old-ca.example\""],
    );
    put(
        "ZPUB",
        "example.com",
        "NS",
        172_800,
        &["ns-1.awsdns-01.org."],
    );
    // Plenty of other record sets, so a lookup that ignores order would find the wrong one.
    for i in 0..150 {
        put(
            "ZPUB",
            &format!("host{i}.example.com"),
            "TXT",
            60,
            &["\"filler\""],
        );
    }
    Server::start(
        R53 {
            zones: vec![
                // Two zones of the same name, a private one first, as a split-horizon setup has.
                z("ZPRIV1", "example.com", true),
                z("ZPRIV2", "example.com", true),
                z("ZPUB", "example.com", false),
                z("ZOTHER", "example.net", false),
            ],
            sets,
            now: gate_core::now(),
            violations: Vec::new(),
            changes: Vec::new(),
        },
        handle,
    )
}

fn txt(st: &R53, name: &str) -> Vec<String> {
    let mut v = st
        .sets
        .get(&("ZPUB".into(), name.into(), "TXT".into()))
        .map(|s| s.1.clone())
        .unwrap_or_default();
    v.sort();
    v
}

#[test]
fn txt_records_for_dns_01_with_a_wildcard_and_its_apex() {
    let srv = stand_in();
    let p = build("route53", &srv.url, CRED, &[]);
    let name = "_acme-challenge.gate.example.com";
    // A certificate for gate.example.com and *.gate.example.com puts two values on one name.
    assert_eq!(
        p.set_txt(name, "value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap(),
        "value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa"
    );
    p.set_txt(name, "value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb")
        .unwrap();
    // Setting a value that is already there changes nothing.
    p.set_txt(name, "value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb")
        .unwrap();
    srv.with(|s| {
        assert_eq!(
            txt(s, name),
            vec![
                "\"value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa\"",
                "\"value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb\""
            ]
        );
        assert_eq!(s.sets[&("ZPUB".into(), name.into(), "TXT".into())].0, 60);
    });
    assert_eq!(
        p.records(name, "TXT").unwrap(),
        vec![
            "value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa",
            "value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb"
        ]
    );
    // Clearing one leaves the other; clearing again is not an error; the last one deletes the set.
    p.clear_txt(name, "value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa")
        .unwrap();
    srv.with(|s| {
        assert_eq!(
            txt(s, name),
            vec!["\"value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb\""]
        )
    });
    p.clear_txt(name, "value-one-43-characters-aaaaaaaaaaaaaaaaaaaaaaa")
        .unwrap();
    p.clear_txt(name, "value-two-43-characters-bbbbbbbbbbbbbbbbbbbbbbb")
        .unwrap();
    srv.with(|s| {
        assert!(txt(s, name).is_empty());
        assert!(
            !s.sets
                .contains_key(&("ZPUB".into(), name.into(), "TXT".into()))
        );
        assert!(s.violations.is_empty(), "{:?}", s.violations);
    });
    p.clear_txt(name, "never-there").unwrap();
    // A value carrying characters that are special in XML and in TXT presentation form.
    p.set_txt(name, "a\"b\\c&d<e>").unwrap();
    srv.with(|s| assert_eq!(txt(s, name), vec!["\"a\\\"b\\\\c&d<e>\""]));
    p.clear_txt(name, "a\"b\\c&d<e>").unwrap();
    srv.with(|s| {
        assert!(txt(s, name).is_empty());
        assert!(s.violations.is_empty(), "{:?}", s.violations);
    });
}

#[test]
fn every_request_is_signed_as_the_documentation_says() {
    let srv = stand_in();
    let p = build("route53", &srv.url, CRED, &[]);
    p.set_txt("_acme-challenge.gate.example.com", "v").unwrap();
    p.records("gate.example.com", "A").unwrap();
    p.set_caa("gate.example.com", &["0 issue \"ca.example\"".into()])
        .unwrap();
    p.check("gate.example.com").unwrap();
    let reqs = srv.requests();
    assert!(reqs.len() >= 8, "{}", reqs.len());
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
    for r in &reqs {
        // The secret key itself is never sent; the key id is only in the Authorization header.
        assert!(!r.everything().contains(SECRET));
        assert!(!r.everything().contains("secret"), "{}", r.everything());
        assert!(
            r.header("authorization")
                .unwrap()
                .contains(&format!("Credential={KEY}/"))
        );
        assert_eq!(r.header("x-amz-security-token"), None);
    }
    // A wrong secret is refused by the verifier (so the checks above mean something).
    let bad = build(
        "route53",
        &srv.url,
        "AKIAIOSFODNN7EXAMPLE:not-the-secret",
        &[],
    );
    let e = bad
        .records("gate.example.com", "A")
        .unwrap_err()
        .to_string();
    assert!(e.contains("403") && e.contains("signature"), "{e}");
    assert!(!e.contains("not-the-secret"));
    srv.with(|s| assert_eq!(s.violations, vec!["the signature does not verify"]));
}

#[test]
fn the_public_zone_is_found_when_private_zones_share_its_name() {
    let srv = stand_in();
    // Route 53 sorts the zones named example.com by id, and the private ones come first.
    let p = build("route53", &srv.url, CRED, &[]);
    p.set_txt("_acme-challenge.gate.example.com", "v").unwrap();
    srv.with(|s| {
        assert_eq!(txt(s, "_acme-challenge.gate.example.com"), vec!["\"v\""]);
        assert!(s.violations.is_empty(), "{:?}", s.violations);
    });
    // A name in no zone of the account is NotFound, with the way out named.
    let e = p
        .set_txt("_acme-challenge.gate.example.org", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("hosted_zone_id"), "{e}");
    // The zone id can be given, with or without the /hostedzone/ prefix.
    for z in ["ZPUB", "/hostedzone/ZPUB"] {
        let p = build("route53", &srv.url, CRED, &[("hosted_zone_id", z)]);
        assert_eq!(
            p.records("gate.example.com", "A").unwrap(),
            vec!["192.0.2.10", "192.0.2.11"]
        );
    }
}

#[test]
fn caa_is_replaced_in_one_change_and_read_back() {
    let srv = stand_in();
    let p = build("route53", &srv.url, CRED, &[]);
    assert_eq!(
        p.records("gate.example.com", "CAA").unwrap(),
        vec!["0 issue \"old-ca.example\""]
    );
    let wanted = vec![
        "0 issue \"letsencrypt.org; accounturi=https://acme.example/acct/1?a=b&c=d; validationmethods=dns-01\"".to_string(),
        "0 issuewild \";\"".to_string(),
    ];
    p.set_caa("gate.example.com", &wanted).unwrap();
    let mut got = p.records("gate.example.com", "CAA").unwrap();
    got.sort();
    let mut w = wanted.clone();
    w.sort();
    assert_eq!(got, w);
    srv.with(|s| {
        // One UPSERT: the name never holds an empty set on the way.
        assert_eq!(s.changes.last().unwrap().split(' ').next(), Some("UPSERT"));
        assert_eq!(
            s.sets[&("ZPUB".into(), "gate.example.com".into(), "CAA".into())].0,
            300
        );
        assert!(s.violations.is_empty(), "{:?}", s.violations);
    });
    // Replace with a smaller set, then with none (the set is deleted with its exact contents).
    p.set_caa("gate.example.com", &["0 issue \"ca.example\"".into()])
        .unwrap();
    assert_eq!(
        p.records("gate.example.com", "CAA").unwrap(),
        vec!["0 issue \"ca.example\""]
    );
    p.set_caa("gate.example.com", &[]).unwrap();
    assert!(p.records("gate.example.com", "CAA").unwrap().is_empty());
    p.set_caa("gate.example.com", &[]).unwrap();
    // Something that is not a CAA record is refused before anything is sent.
    srv.clear_log();
    assert!(
        p.set_caa("gate.example.com", &["issue letsencrypt.org".into()])
            .is_err()
    );
    assert!(srv.requests().iter().all(|r| r.method == "GET"));
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn records_for_the_dns_pin() {
    let srv = stand_in();
    let p = build("route53", &srv.url, CRED, &[]);
    assert_eq!(
        p.records("gate.example.com", "A").unwrap(),
        vec!["192.0.2.10", "192.0.2.11"]
    );
    assert_eq!(
        p.records("gate.example.com", "AAAA").unwrap(),
        vec!["2001:db8::10"]
    );
    // Lower case and a trailing dot on the name make no difference; a missing set is empty,
    // not an error, though other sets sort right after where it would be.
    assert_eq!(
        p.records("Gate.Example.Com.", "A").unwrap(),
        vec!["192.0.2.10", "192.0.2.11"]
    );
    assert!(
        p.records("nothing.gate.example.com", "A")
            .unwrap()
            .is_empty()
    );
    assert!(p.records("host77.example.com", "A").unwrap().is_empty());
    assert_eq!(
        p.records("host77.example.com", "TXT").unwrap(),
        vec!["filler"]
    );
    assert!(p.check("gate.example.com").unwrap().contains("ZPUB"));
    srv.with(|s| assert!(s.violations.is_empty(), "{:?}", s.violations));
}

#[test]
fn a_record_set_that_is_an_alias_has_no_values_to_pin() {
    // An alias record set (AliasTarget) has no ResourceRecords; the pin's served half covers it.
    let srv = stand_in();
    srv.with(|s| {
        s.sets
            .remove(&("ZPUB".into(), "gate.example.com".into(), "A".into()));
    });
    let p = build("route53", &srv.url, CRED, &[]);
    assert!(p.records("gate.example.com", "A").unwrap().is_empty());
}

#[test]
fn api_errors_and_throttling_reach_the_caller_without_credentials() {
    let srv = stand_in();
    let p = build("route53", &srv.url, CRED, &[]);
    let secrets = [SECRET, "wJalrXUtnFEMI"];
    // Route 53's documented error shapes.
    for (label, reply) in [
        (
            "throttled",
            error(400, "Sender", "Throttling", "Rate exceeded").with("x-amzn-RequestId", "abc"),
        ),
        (
            "prior request",
            error(
                400,
                "Sender",
                "PriorRequestNotComplete",
                "The request was rejected because Route 53 was still processing a prior request.",
            ),
        ),
        (
            "access denied",
            error(
                403,
                "Sender",
                "AccessDenied",
                "User: arn:aws:iam::123456789012:user/vault-gate is not authorized to perform: route53:ChangeResourceRecordSets",
            ),
        ),
        (
            "server error",
            Reply::xml(
                500,
                "<ErrorResponse><Error><Type>Receiver</Type><Code>InternalFailure</Code><Message>try again</Message></Error></ErrorResponse>",
            ),
        ),
    ] {
        srv.fail_with(Some(Fault::Reply(reply)));
        let e = p
            .set_txt("_acme-challenge.gate.example.com", "v")
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("route53:") || e.contains("route53"),
            "{label}: {e}"
        );
        assert_no_secret(&e, &secrets, label);
    }
    srv.fail_with(Some(Fault::Reply(error(
        400,
        "Sender",
        "Throttling",
        "Rate exceeded",
    ))));
    let e = p
        .set_txt("_acme-challenge.gate.example.com", "v")
        .unwrap_err()
        .to_string();
    assert!(e.contains("HTTP 400") && e.contains("Rate exceeded"), "{e}");
    // The generic faults, each on every kind of call.
    for (label, f) in faults() {
        srv.fail_with(Some(f));
        for (call, r) in [
            (
                "set_txt",
                p.set_txt("_acme-challenge.gate.example.com", "v")
                    .map(|_| ()),
            ),
            (
                "clear_txt",
                p.clear_txt("_acme-challenge.gate.example.com", "v"),
            ),
            (
                "set_caa",
                p.set_caa("gate.example.com", &["0 issue \"x\"".into()]),
            ),
            ("records", p.records("gate.example.com", "A").map(|_| ())),
            ("check", p.check("gate.example.com").map(|_| ())),
        ] {
            // A reply that is not an error status but carries no zone is an error too, never a
            // silent success that would leave a challenge unanswered.
            let e = r.unwrap_err().to_string();
            assert_no_secret(&e, &secrets, &format!("{label}/{call}"));
        }
    }
    srv.fail_with(None);
    p.set_txt("_acme-challenge.gate.example.com", "v").unwrap();
}

#[test]
fn a_clock_off_by_more_than_five_minutes_is_reported_by_the_service() {
    let srv = stand_in();
    srv.with(|s| s.now += 3600);
    let p = build("route53", &srv.url, CRED, &[]);
    let e = p.records("gate.example.com", "A").unwrap_err().to_string();
    assert!(e.contains("403") && e.contains("Signature expired"), "{e}");
}

#[test]
fn a_credential_without_a_colon_is_refused_without_echoing_it() {
    let e = try_build("route53", "http://127.0.0.1:1", "justonepart", &[])
        .err()
        .unwrap()
        .to_string();
    assert!(
        e.contains("access key id") && !e.contains("justonepart"),
        "{e}"
    );
}

#[test]
fn the_zone_lookup_follows_pages_of_same_named_zones() {
    let srv = stand_in();
    // 105 private zones named example.com sort ahead of the public one: the first page of 100
    // holds none of the public zone, and the answer says where the next page starts.
    srv.with(|s| {
        for i in 0..105 {
            s.zones.push(Zone {
                id: format!("ZP{i:03}"),
                name: "example.com".into(),
                private: true,
            });
        }
    });
    let p = build("route53", &srv.url, CRED, &[]);
    p.set_txt("_acme-challenge.gate.example.com", "v").unwrap();
    srv.with(|s| {
        assert_eq!(txt(s, "_acme-challenge.gate.example.com"), vec!["\"v\""]);
        assert!(s.violations.is_empty(), "{:?}", s.violations);
    });
    let lookups: Vec<Req> = srv
        .requests()
        .into_iter()
        .filter(|r| {
            r.path().ends_with("hostedzonesbyname")
                && r.param("dnsname").as_deref() == Some("example.com")
        })
        .collect();
    assert!(lookups.len() >= 2, "{}", lookups.len());
    assert!(lookups[1].param("hostedzoneid").is_some());
}
