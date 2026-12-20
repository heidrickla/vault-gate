//! RFC 2136 DNS UPDATE over TCP, signed with TSIG HMAC-SHA256 (BIND, Knot, PowerDNS, Technitium
//! and others). Options: `server` (`host` or `host:port`), `key_name`, and optionally `zone`;
//! the credential is the key's base64 secret. Every reply must carry a valid TSIG from the same
//! key, so an answer cannot be forged on the way back.

use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use base64::Engine;
use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};

use super::wire::{self, Change, TsigKey};
use super::{norm, parse_caa, resolve};
use crate::invalid;

const FUDGE: u16 = 300;

pub(crate) struct Rfc2136 {
    server: String,
    key: TsigKey,
    zone: Option<String>,
    timeout: Duration,
}

impl Rfc2136 {
    pub fn new(server: &str, key_name: &str, secret: &str, zone: Option<String>) -> Result<Self> {
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
        let secret = STANDARD
            .decode(secret.trim())
            .or_else(|_| STANDARD_NO_PAD.decode(secret.trim()))
            .map_err(|_| invalid("the rfc2136 credential must be the TSIG key's base64 secret"))?;
        if secret.len() < 16 {
            return Err(invalid("the TSIG key is shorter than 16 bytes"));
        }
        let server = if server.parse::<SocketAddr>().is_ok()
            || server
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.contains(':') && p.parse::<u16>().is_ok())
        {
            server.to_string()
        } else if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]:53")
        } else {
            format!("{server}:53")
        };
        Ok(Self {
            server,
            key: TsigKey {
                name: norm(key_name),
                secret,
            },
            zone: zone.map(|z| norm(&z)),
            timeout: Duration::from_secs(10),
        })
    }

    fn addr(&self) -> Result<SocketAddr> {
        self.server
            .to_socket_addrs()
            .map_err(|e| Error::Backend(format!("rfc2136: {}: {e}", self.server)))?
            .next()
            .ok_or_else(|| Error::Backend(format!("rfc2136: {} has no address", self.server)))
    }

    /// Send an unsigned query and return the reply.
    fn query(&self, name: &str, qtype: u16) -> Result<(Vec<u8>, wire::Message)> {
        let id: u16 = rand::random();
        let q = wire::query(id, name, qtype, false)?;
        let b = resolve::tcp(self.addr()?, &q, self.timeout)?;
        let m = wire::parse(&b)?;
        if m.id != id || !m.is_reply() {
            return Err(Error::Backend(
                "rfc2136: the reply does not match the query".into(),
            ));
        }
        Ok((b, m))
    }

    /// Send a signed UPDATE and check the signed reply.
    fn update(&self, zone: &str, changes: &[Change]) -> Result<()> {
        let id: u16 = rand::random();
        let msg = wire::update(id, zone, changes)?;
        let (signed, mac) = wire::tsig_sign(&msg, &self.key, gate_core::now(), FUDGE, None)?;
        let b = resolve::tcp(self.addr()?, &signed, self.timeout)?;
        let m = wire::parse(&b)?;
        if m.id != id || !m.is_reply() {
            return Err(Error::Backend(
                "rfc2136: the reply does not match the update".into(),
            ));
        }
        wire::tsig_verify(&b, &self.key, Some(&mac), gate_core::now()).map_err(|e| {
            Error::Backend(format!(
                "rfc2136: update of {zone} {}: {e}",
                wire::rcode_name(m.rcode())
            ))
        })?;
        if m.rcode() != wire::RCODE_NOERROR {
            return Err(Error::Backend(format!(
                "rfc2136: the server refused the update of {zone}: {}",
                wire::rcode_name(m.rcode())
            )));
        }
        Ok(())
    }

    fn zone(&self, name: &str) -> Result<String> {
        if let Some(z) = &self.zone {
            return Ok(z.clone());
        }
        for cand in super::candidates(name) {
            let (_, m) = self.query(&cand, wire::SOA)?;
            if m.answers
                .iter()
                .any(|r| r.rtype == wire::SOA && r.owner == cand)
            {
                return Ok(cand);
            }
        }
        Err(Error::NotFound(format!(
            "rfc2136: {} serves no zone holding {name} (set dns.options.zone)",
            self.server
        )))
    }
}

impl DnsProvider for Rfc2136 {
    fn name(&self) -> &'static str {
        "rfc2136"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let z = self.zone(fqdn)?;
        self.update(
            &z,
            &[Change::Add {
                name: norm(fqdn),
                rtype: wire::TXT,
                ttl: 60,
                rdata: wire::txt_rdata(value),
            }],
        )?;
        Ok(value.to_string())
    }

    fn clear_txt(&self, fqdn: &str, id: &str) -> Result<()> {
        let z = self.zone(fqdn)?;
        self.update(
            &z,
            &[Change::Delete {
                name: norm(fqdn),
                rtype: wire::TXT,
                rdata: wire::txt_rdata(id),
            }],
        )
    }

    fn set_caa(&self, fqdn: &str, values: &[String]) -> Result<()> {
        let z = self.zone(fqdn)?;
        let name = norm(fqdn);
        let mut changes = vec![Change::DeleteSet {
            name: name.clone(),
            rtype: wire::CAA,
        }];
        for v in values {
            let c = parse_caa(v)?;
            changes.push(Change::Add {
                name: name.clone(),
                rtype: wire::CAA,
                ttl: 300,
                rdata: wire::caa_rdata(c.flags, &c.tag, &c.value),
            });
        }
        self.update(&z, &changes)
    }

    fn records(&self, fqdn: &str, rtype: &str) -> Result<Vec<String>> {
        let t = wire::type_code(rtype)?;
        let name = norm(fqdn);
        let (b, m) = self.query(&name, t)?;
        let mut out: Vec<String> = m
            .answers
            .iter()
            .filter(|r| r.rtype == t && r.owner == name)
            .filter_map(|r| wire::render(&b, r).ok())
            .collect();
        out.sort();
        Ok(out)
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let z = self.zone(zone_hint)?;
        // An UPDATE with no changes proves the key is accepted for the zone and changes nothing.
        self.update(&z, &[])?;
        Ok(format!(
            "rfc2136: key {} may update zone {z} on {}",
            self.key.name, self.server
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// A DNS server over TCP that checks each UPDATE's TSIG, records the update, and answers
    /// signed with `reply_key`; SOA queries for example.com get an answer.
    fn server(
        reply_key: TsigKey,
        n: usize,
    ) -> (
        String,
        Arc<Mutex<Vec<wire::Message>>>,
        std::thread::JoinHandle<()>,
    ) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let h = std::thread::spawn(move || {
            let key = TsigKey {
                name: "update-key.example".into(),
                secret: base64::engine::general_purpose::STANDARD
                    .decode(SECRET)
                    .unwrap(),
            };
            for conn in l.incoming().take(n) {
                let mut c = conn.unwrap();
                let mut len = [0u8; 2];
                c.read_exact(&mut len).unwrap();
                let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                c.read_exact(&mut buf).unwrap();
                let m = wire::parse(&buf).unwrap();
                let mut reply = buf.clone();
                reply[2] |= 0x80;
                let reply = if (m.flags >> 11) & 0xf == 5 {
                    let req_mac = wire::tsig_verify(&buf, &key, None, gate_core::now())
                        .expect("the update is signed with the key");
                    s2.lock().unwrap().push(m.clone());
                    // Drop the request's TSIG, then sign the reply with the request's MAC.
                    let tsig = m.additional.last().unwrap();
                    let mut r = reply[..tsig.start].to_vec();
                    r[10..12].copy_from_slice(&0u16.to_be_bytes());
                    wire::tsig_sign(&r, &reply_key, gate_core::now(), 300, Some(&req_mac))
                        .unwrap()
                        .0
                } else {
                    // A query: answer example.com SOA, nothing else.
                    let (name, qtype) = m.questions[0].clone();
                    let mut r = buf[..buf.len() - 11].to_vec(); // drop the OPT record
                    r[2] = 0x84;
                    r[10..12].copy_from_slice(&0u16.to_be_bytes());
                    if name == "example.com" && qtype == wire::SOA {
                        r[6..8].copy_from_slice(&1u16.to_be_bytes());
                        let mut rd = Vec::new();
                        wire::put_name(&mut rd, "ns1.example.com").unwrap();
                        wire::put_name(&mut rd, "hostmaster.example.com").unwrap();
                        rd.extend_from_slice(&[0; 20]);
                        r.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 60]);
                        r.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                        r.extend_from_slice(&rd);
                    }
                    r
                };
                let mut out = (reply.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&reply);
                c.write_all(&out).unwrap();
            }
        });
        (addr, seen, h)
    }

    fn good_key() -> TsigKey {
        TsigKey {
            name: "update-key.example".into(),
            secret: base64::engine::general_purpose::STANDARD
                .decode(SECRET)
                .unwrap(),
        }
    }

    #[test]
    fn signed_updates() {
        // Three SOA queries to find the zone, then the add, the delete and the CAA update.
        let (addr, seen, h) = server(good_key(), 6);
        let p = Rfc2136::new(&addr, "update-key.example.", SECRET, None).unwrap();
        assert_eq!(
            p.set_txt("_acme-challenge.gate.example.com", "abc")
                .unwrap(),
            "abc"
        );
        let p = Rfc2136 {
            zone: Some("example.com".into()),
            ..p
        };
        p.clear_txt("_acme-challenge.gate.example.com", "abc")
            .unwrap();
        p.set_caa("gate.example.com", &["0 issue \"ca.example\"".into()])
            .unwrap();
        h.join().unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        for m in seen.iter() {
            assert_eq!(m.questions, vec![("example.com".to_string(), wire::SOA)]);
        }
        let add = &seen[0].authority[0];
        assert_eq!(add.owner, "_acme-challenge.gate.example.com");
        assert_eq!(
            (add.rtype, add.class, add.ttl),
            (wire::TXT, wire::CLASS_IN, 60)
        );
        assert_eq!(add.rdata, wire::txt_rdata("abc"));
        let del = &seen[1].authority[0];
        assert_eq!(
            (del.rtype, del.class, del.ttl),
            (wire::TXT, wire::CLASS_NONE, 0)
        );
        let caa = &seen[2].authority;
        assert_eq!((caa[0].rtype, caa[0].class), (wire::CAA, wire::CLASS_ANY));
        assert_eq!(caa[1].rdata, wire::caa_rdata(0, "issue", "ca.example"));
    }

    #[test]
    fn a_reply_signed_with_another_key_is_refused() {
        let mut wrong = good_key();
        wrong.secret[0] ^= 0xff;
        let (addr, _, h) = server(wrong, 1);
        let p = Rfc2136::new(
            &addr,
            "update-key.example",
            SECRET,
            Some("example.com".into()),
        )
        .unwrap();
        let e = p
            .set_txt("_acme-challenge.gate.example.com", "abc")
            .unwrap_err()
            .to_string();
        assert!(e.contains("does not verify"), "{e}");
        h.join().unwrap();
    }

    #[test]
    fn options() {
        assert!(
            Rfc2136::new("192.0.2.53", "k", "c2hvcnQ=", None).is_err(),
            "short key"
        );
        assert!(Rfc2136::new("192.0.2.53", "k", "not base64!", None).is_err());
        let p = Rfc2136::new("192.0.2.53", "k", SECRET, None).unwrap();
        assert_eq!(p.server, "192.0.2.53:53");
        let p = Rfc2136::new("ns1.example.com:5353", "k", SECRET, None).unwrap();
        assert_eq!(p.server, "ns1.example.com:5353");
        let p = Rfc2136::new("2001:db8::53", "k", SECRET, None).unwrap();
        assert_eq!(p.server, "[2001:db8::53]:53");
    }
}
