//! The DNS wire format, as much as vault-gate needs: queries (with EDNS0), DNS UPDATE (RFC 2136)
//! messages, parsing replies with name compression, rendering A, AAAA, CNAME, NS, SOA, TXT and
//! CAA data, and TSIG (RFC 8945) with HMAC-SHA256.

use std::net::{Ipv4Addr, Ipv6Addr};

use gate_core::{Error, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub(crate) const A: u16 = 1;
pub(crate) const NS: u16 = 2;
pub(crate) const CNAME: u16 = 5;
pub(crate) const SOA: u16 = 6;
pub(crate) const TXT: u16 = 16;
pub(crate) const AAAA: u16 = 28;
pub(crate) const OPT: u16 = 41;
pub(crate) const TSIG: u16 = 250;
pub(crate) const CAA: u16 = 257;

pub(crate) const CLASS_IN: u16 = 1;
pub(crate) const CLASS_NONE: u16 = 254;
pub(crate) const CLASS_ANY: u16 = 255;

pub(crate) const RCODE_NOERROR: u8 = 0;
pub(crate) const RCODE_NXDOMAIN: u8 = 3;

const TSIG_ALG: &str = "hmac-sha256";

fn bad(what: impl std::fmt::Display) -> Error {
    Error::Backend(format!("DNS: {what}"))
}

pub(crate) fn type_code(t: &str) -> Result<u16> {
    Ok(match t.to_ascii_uppercase().as_str() {
        "A" => A,
        "NS" => NS,
        "CNAME" => CNAME,
        "SOA" => SOA,
        "TXT" => TXT,
        "AAAA" => AAAA,
        "CAA" => CAA,
        other => return Err(Error::Invalid(format!("unsupported record type {other:?}"))),
    })
}

pub(crate) fn rcode_name(rc: u8) -> &'static str {
    match rc {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADSIG",
        17 => "BADKEY",
        18 => "BADTIME",
        _ => "error",
    }
}

/// Append `name` uncompressed. Empty or `.` is the root.
pub(crate) fn put_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    let name = name.trim_end_matches('.');
    if !name.is_empty() {
        if name.len() > 253 {
            return Err(Error::Invalid(format!("DNS name too long: {name:?}")));
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(Error::Invalid(format!("bad DNS name {name:?}")));
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    Ok(())
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put48(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes()[2..]);
}

fn u16_at(b: &[u8], i: usize) -> Result<u16> {
    b.get(i..i + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
        .ok_or_else(|| bad("truncated message"))
}

fn u32_at(b: &[u8], i: usize) -> Result<u32> {
    b.get(i..i + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| bad("truncated message"))
}

/// A query for one name and type. `rd` asks a recursive resolver to recurse; an authoritative
/// server is asked without it. Carries an EDNS0 OPT record for 1232-byte UDP replies.
pub(crate) fn query(id: u16, name: &str, qtype: u16, rd: bool) -> Result<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    put16(&mut q, id);
    put16(&mut q, if rd { 0x0100 } else { 0 });
    for n in [1, 0, 0, 1] {
        put16(&mut q, n);
    }
    put_name(&mut q, name)?;
    put16(&mut q, qtype);
    put16(&mut q, CLASS_IN);
    // OPT: root owner, type 41, class = UDP payload size, TTL 0, no options.
    q.push(0);
    put16(&mut q, OPT);
    put16(&mut q, 1232);
    put32(&mut q, 0);
    put16(&mut q, 0);
    Ok(q)
}

/// One change in a DNS UPDATE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    /// Add one record.
    Add {
        name: String,
        rtype: u16,
        ttl: u32,
        rdata: Vec<u8>,
    },
    /// Delete one record (class NONE).
    Delete {
        name: String,
        rtype: u16,
        rdata: Vec<u8>,
    },
    /// Delete every record of a type at a name (class ANY).
    DeleteSet { name: String, rtype: u16 },
}

/// A DNS UPDATE message (RFC 2136) for `zone` with no prerequisites.
pub(crate) fn update(id: u16, zone: &str, changes: &[Change]) -> Result<Vec<u8>> {
    let mut m = Vec::with_capacity(128);
    put16(&mut m, id);
    put16(&mut m, 5 << 11); // opcode UPDATE
    put16(&mut m, 1);
    put16(&mut m, 0);
    put16(
        &mut m,
        u16::try_from(changes.len()).map_err(|_| Error::Invalid("too many changes".into()))?,
    );
    put16(&mut m, 0);
    put_name(&mut m, zone)?;
    put16(&mut m, SOA);
    put16(&mut m, CLASS_IN);
    for c in changes {
        let (name, rtype, class, ttl, rdata): (&str, u16, u16, u32, &[u8]) = match c {
            Change::Add {
                name,
                rtype,
                ttl,
                rdata,
            } => (name, *rtype, CLASS_IN, *ttl, rdata),
            Change::Delete { name, rtype, rdata } => (name, *rtype, CLASS_NONE, 0, rdata),
            Change::DeleteSet { name, rtype } => (name, *rtype, CLASS_ANY, 0, &[]),
        };
        put_name(&mut m, name)?;
        put16(&mut m, rtype);
        put16(&mut m, class);
        put32(&mut m, ttl);
        put16(
            &mut m,
            u16::try_from(rdata.len()).map_err(|_| Error::Invalid("record too long".into()))?,
        );
        m.extend_from_slice(rdata);
    }
    Ok(m)
}

/// TXT RDATA: the value as character-strings of at most 255 bytes.
pub(crate) fn txt_rdata(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 2);
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        out.push(0);
    }
    for chunk in bytes.chunks(255) {
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
    out
}

/// CAA RDATA (RFC 8659): flags, tag length, tag, value.
pub(crate) fn caa_rdata(flags: u8, tag: &str, value: &str) -> Vec<u8> {
    let mut out = vec![flags, tag.len() as u8];
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(value.as_bytes());
    out
}

/// One resource record of a parsed message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rr {
    pub owner: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// Offset of the record's first byte (its owner name) in the message.
    pub start: usize,
    pub rdata_start: usize,
    pub rdata: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<(String, u16)>,
    pub answers: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub additional: Vec<Rr>,
}

impl Message {
    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }
    pub fn is_reply(&self) -> bool {
        self.flags & 0x8000 != 0
    }
}

/// A possibly compressed name at `pos`: the name (lowercase, no trailing dot) and the position
/// after it.
pub(crate) fn read_name(b: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *b.get(pos).ok_or_else(|| bad("truncated name"))? as usize;
        if len == 0 {
            return Ok((
                labels.join(".").to_ascii_lowercase(),
                end.unwrap_or(pos + 1),
            ));
        }
        if len & 0xc0 == 0xc0 {
            let ptr = (u16_at(b, pos)? & 0x3fff) as usize;
            end.get_or_insert(pos + 2);
            pos = ptr;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err(bad("unsupported label type"));
        }
        let label = b
            .get(pos + 1..pos + 1 + len)
            .ok_or_else(|| bad("truncated label"))?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += 1 + len;
    }
    Err(bad("name compression loop"))
}

fn read_rr(b: &[u8], pos: usize) -> Result<(Rr, usize)> {
    let (owner, p) = read_name(b, pos)?;
    let rtype = u16_at(b, p)?;
    let class = u16_at(b, p + 2)?;
    let ttl = u32_at(b, p + 4)?;
    let len = u16_at(b, p + 8)? as usize;
    let rdata_start = p + 10;
    let rdata = b
        .get(rdata_start..rdata_start + len)
        .ok_or_else(|| bad("truncated record"))?
        .to_vec();
    Ok((
        Rr {
            owner,
            rtype,
            class,
            ttl,
            start: pos,
            rdata_start,
            rdata,
        },
        rdata_start + len,
    ))
}

pub(crate) fn parse(b: &[u8]) -> Result<Message> {
    let id = u16_at(b, 0)?;
    let flags = u16_at(b, 2)?;
    let counts = [u16_at(b, 4)?, u16_at(b, 6)?, u16_at(b, 8)?, u16_at(b, 10)?];
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..counts[0] {
        let (name, p) = read_name(b, pos)?;
        questions.push((name, u16_at(b, p)?));
        pos = p + 4;
    }
    let mut sections: [Vec<Rr>; 3] = Default::default();
    for (i, section) in sections.iter_mut().enumerate() {
        for _ in 0..counts[i + 1] {
            let (rr, p) = read_rr(b, pos)?;
            section.push(rr);
            pos = p;
        }
    }
    let [answers, authority, additional] = sections;
    Ok(Message {
        id,
        flags,
        questions,
        answers,
        authority,
        additional,
    })
}

/// A record's data in presentation form: an address, a name, TXT text (strings joined), or CAA
/// as `flags tag "value"`.
pub(crate) fn render(msg: &[u8], rr: &Rr) -> Result<String> {
    let rd = &rr.rdata;
    Ok(match rr.rtype {
        A if rd.len() == 4 => Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]).to_string(),
        AAAA if rd.len() == 16 => {
            let a: [u8; 16] = rd.as_slice().try_into().map_err(|_| bad("bad AAAA"))?;
            Ipv6Addr::from(a).to_string()
        }
        CNAME | NS | SOA => read_name(msg, rr.rdata_start)?.0,
        TXT => {
            let mut out = Vec::new();
            let mut i = 0;
            while i < rd.len() {
                let l = rd[i] as usize;
                out.extend_from_slice(rd.get(i + 1..i + 1 + l).ok_or_else(|| bad("bad TXT"))?);
                i += 1 + l;
            }
            String::from_utf8_lossy(&out).into_owned()
        }
        CAA if rd.len() >= 2 => {
            let tl = rd[1] as usize;
            let tag = rd.get(2..2 + tl).ok_or_else(|| bad("bad CAA"))?;
            format!(
                "{} {} \"{}\"",
                rd[0],
                String::from_utf8_lossy(tag).to_ascii_lowercase(),
                String::from_utf8_lossy(&rd[2 + tl..])
            )
        }
        t => format!("TYPE{t} {}", hex::encode(rd)),
    })
}

/// A TSIG key: its name and the shared secret.
#[derive(Clone)]
pub(crate) struct TsigKey {
    pub name: String,
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for TsigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsigKey")
            .field("name", &self.name)
            .field("secret_len", &self.secret.len())
            .finish()
    }
}

fn tsig_variables(
    key: &TsigKey,
    time: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
) -> Result<Vec<u8>> {
    let mut v = Vec::with_capacity(64);
    put_name(&mut v, &key.name.to_ascii_lowercase())?;
    put16(&mut v, CLASS_ANY);
    put32(&mut v, 0);
    put_name(&mut v, TSIG_ALG)?;
    put48(&mut v, time);
    put16(&mut v, fudge);
    put16(&mut v, error);
    put16(&mut v, other.len() as u16);
    v.extend_from_slice(other);
    Ok(v)
}

fn mac(key: &TsigKey) -> Result<Hmac<Sha256>> {
    Hmac::<Sha256>::new_from_slice(&key.secret).map_err(|_| Error::Invalid("bad TSIG key".into()))
}

/// Sign `msg` (no TSIG record yet) with `key` at `time`. `request_mac` is the request's MAC when
/// signing a reply. Returns the signed message and its MAC.
pub(crate) fn tsig_sign(
    msg: &[u8],
    key: &TsigKey,
    time: u64,
    fudge: u16,
    request_mac: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if msg.len() < 12 {
        return Err(bad("message too short to sign"));
    }
    let mut h = mac(key)?;
    if let Some(rm) = request_mac {
        h.update(&(rm.len() as u16).to_be_bytes());
        h.update(rm);
    }
    h.update(msg);
    h.update(&tsig_variables(key, time, fudge, 0, &[])?);
    let digest = h.finalize().into_bytes().to_vec();

    let mut out = msg.to_vec();
    let ar = u16_at(msg, 10)?
        .checked_add(1)
        .ok_or_else(|| bad("too many records"))?;
    out[10..12].copy_from_slice(&ar.to_be_bytes());
    let mut rdata = Vec::with_capacity(64);
    put_name(&mut rdata, TSIG_ALG)?;
    put48(&mut rdata, time);
    put16(&mut rdata, fudge);
    put16(&mut rdata, digest.len() as u16);
    rdata.extend_from_slice(&digest);
    rdata.extend_from_slice(&msg[0..2]);
    put16(&mut rdata, 0);
    put16(&mut rdata, 0);
    put_name(&mut out, &key.name.to_ascii_lowercase())?;
    put16(&mut out, TSIG);
    put16(&mut out, CLASS_ANY);
    put32(&mut out, 0);
    put16(&mut out, rdata.len() as u16);
    out.extend_from_slice(&rdata);
    Ok((out, digest))
}

/// What a TSIG error code (RFC 8945, section 6) means for the person fixing the key.
fn tsig_error_text(error: u16, key_name: &str) -> String {
    let key = key_name.trim_end_matches('.');
    match error {
        16 => format!(
            "the server rejected the signature of TSIG key {key} (BADSIG): the key's secret differs from the server's"
        ),
        17 => format!(
            "the server does not know a TSIG key named {key} (BADKEY): check dns.options.key_name, and that the key in the server's configuration uses hmac-sha256 (a server answers BADKEY for a key it holds with another algorithm too)"
        ),
        18 => "the server found this host's clock too far from its own (BADTIME): set the time on both".to_string(),
        19 => "the server does not accept the TSIG mode (BADMODE)".to_string(),
        20 => format!("the server does not accept the TSIG key name {key} (BADNAME)"),
        21 => "the server does not accept the TSIG algorithm hmac-sha256 (BADALG): give the key that algorithm".to_string(),
        22 => "the server rejected the TSIG truncation (BADTRUNC)".to_string(),
        n => format!("the server reports TSIG error {n}"),
    }
}

/// Verify a message's TSIG: the last additional record must be a TSIG by `key` with
/// HMAC-SHA256, its MAC must match (over the request's MAC first, for a reply), its error must be
/// zero, and its time must be within its fudge of `now`. Returns the message's MAC.
pub(crate) fn tsig_verify(
    reply: &[u8],
    key: &TsigKey,
    request_mac: Option<&[u8]>,
    now: u64,
) -> Result<Vec<u8>> {
    let m = parse(reply)?;
    let rr = m
        .additional
        .last()
        .filter(|r| r.rtype == TSIG)
        .ok_or_else(|| {
            bad(format!(
                "the server answered {} without a TSIG signature: it does not know a key named {} or does not take signed updates for this zone",
                rcode_name(m.rcode()),
                key.name.trim_end_matches('.')
            ))
        })?;
    if rr.owner != key.name.trim_end_matches('.').to_ascii_lowercase() {
        return Err(bad("the reply is signed with another key"));
    }
    let (alg, mut p) = read_name(reply, rr.rdata_start)?;
    if alg != TSIG_ALG {
        return Err(bad(format!("the reply uses TSIG algorithm {alg}")));
    }
    let tb = reply.get(p..p + 6).ok_or_else(|| bad("truncated TSIG"))?;
    let time = tb.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let fudge = u16_at(reply, p + 6)?;
    let mac_len = u16_at(reply, p + 8)? as usize;
    p += 10;
    let their_mac = reply
        .get(p..p + mac_len)
        .ok_or_else(|| bad("truncated TSIG"))?;
    p += mac_len;
    let original_id = u16_at(reply, p)?;
    let error = u16_at(reply, p + 2)?;
    let other_len = u16_at(reply, p + 4)? as usize;
    let other = reply
        .get(p + 6..p + 6 + other_len)
        .ok_or_else(|| bad("truncated TSIG"))?;

    if error != 0 {
        // A server that cannot check a request's signature answers with a TSIG error and no
        // usable MAC (RFC 8945, section 5.3), so the signature below cannot be verified. The
        // error only ever refuses an update, so it is reported as it stands: the person
        // fixing the key has to be told the key or its secret is wrong, not that a signature
        // "does not verify".
        return Err(bad(tsig_error_text(error, &key.name)));
    }
    let mut unsigned = reply[..rr.start].to_vec();
    let ar = u16_at(&unsigned, 10)?.saturating_sub(1);
    unsigned[10..12].copy_from_slice(&ar.to_be_bytes());
    unsigned[0..2].copy_from_slice(&original_id.to_be_bytes());
    let mut h = mac(key)?;
    if let Some(rm) = request_mac {
        h.update(&(rm.len() as u16).to_be_bytes());
        h.update(rm);
    }
    h.update(&unsigned);
    h.update(&tsig_variables(key, time, fudge, error, other)?);
    h.verify_slice(their_mac)
        .map_err(|_| bad("the reply's TSIG signature does not verify"))?;
    if now.abs_diff(time) > u64::from(fudge) {
        return Err(bad("the reply's TSIG time is outside its fudge"));
    }
    Ok(their_mac.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DNS UPDATE signed by BIND's nsupdate 9 (key `tsig-key.example.`, HMAC-SHA256, secret
    /// bytes 0..32), captured from the wire: add `_acme-challenge.gate.example.com. 60 TXT
    /// "test-value"` in zone example.com.
    const NSUPDATE: &str = "1cbf28000001000000010001076578616d706c6503636f6d00000600010f5f61636d652d6368616c6c656e67650467617465c00c001000010000003c000b0a746573742d76616c756508747369672d6b6579076578616d706c650000fa00ff00000000003d0b686d61632d7368613235360000006b270b6d012c002016f12a01915a9ec6a508df169b69abb0995bf87fc906a9d9b43d0b446e0d35d11cbf00000000";

    fn key() -> TsigKey {
        TsigKey {
            name: "tsig-key.example".into(),
            secret: (0u8..32).collect(),
        }
    }

    #[test]
    fn tsig_matches_bind() {
        let signed = hex::decode(NSUPDATE).unwrap();
        let m = parse(&signed).unwrap();
        let tsig = m.additional.last().unwrap();
        assert_eq!(tsig.rtype, TSIG);
        // Strip BIND's TSIG and sign the same bytes at the same time: identical output.
        let mut unsigned = signed[..tsig.start].to_vec();
        unsigned[10..12].copy_from_slice(&0u16.to_be_bytes());
        let (ours, mac) = tsig_sign(&unsigned, &key(), 0x6b27_0b6d, 300, None).unwrap();
        assert_eq!(hex::encode(&ours), NSUPDATE);
        assert_eq!(
            hex::encode(mac),
            "16f12a01915a9ec6a508df169b69abb0995bf87fc906a9d9b43d0b446e0d35d1"
        );
        // A different secret gives a different MAC.
        let mut other = key();
        other.secret[0] = 1;
        assert_ne!(
            tsig_sign(&unsigned, &other, 0x6b27_0b6d, 300, None)
                .unwrap()
                .0,
            signed
        );
    }

    #[test]
    fn update_messages_match_the_rfc_layout() {
        let m = update(
            0x1cbf,
            "example.com",
            &[Change::Add {
                name: "_acme-challenge.gate.example.com".into(),
                rtype: TXT,
                ttl: 60,
                rdata: txt_rdata("test-value"),
            }],
        )
        .unwrap();
        // The same as nsupdate's, except that nsupdate compresses the owner name.
        let p = parse(&m).unwrap();
        assert_eq!(p.flags, 0x2800);
        assert_eq!(p.questions, vec![("example.com".to_string(), SOA)]);
        // UPDATE's sections: zone, prerequisites, updates, additional.
        let rr = &p.authority[0];
        assert_eq!(rr.owner, "_acme-challenge.gate.example.com");
        assert_eq!((rr.rtype, rr.class, rr.ttl), (TXT, CLASS_IN, 60));
        assert_eq!(render(&m, rr).unwrap(), "test-value");

        let m = update(
            7,
            "example.com",
            &[
                Change::Delete {
                    name: "x.example.com".into(),
                    rtype: TXT,
                    rdata: txt_rdata("v"),
                },
                Change::DeleteSet {
                    name: "example.com".into(),
                    rtype: CAA,
                },
            ],
        )
        .unwrap();
        let p = parse(&m).unwrap();
        assert_eq!((p.authority[0].class, p.authority[0].ttl), (CLASS_NONE, 0));
        assert_eq!(
            (p.authority[1].class, p.authority[1].rdata.len()),
            (CLASS_ANY, 0)
        );
    }

    fn reply_to(req: &[u8], rcode: u8) -> Vec<u8> {
        let mut r = req.to_vec();
        r[2] |= 0x80;
        r[3] = (r[3] & 0xf0) | rcode;
        r
    }

    /// A reply as a server sends it when it cannot check the request's signature: NOTAUTH, and a
    /// TSIG record under the key's name that carries the TSIG error and no MAC (RFC 8945, 5.3).
    fn tsig_error_reply(req: &[u8], key_name: &str, error: u16, time: u64) -> Vec<u8> {
        let mut r = reply_to(req, 9);
        r[10..12].copy_from_slice(&1u16.to_be_bytes());
        let mut rdata = Vec::new();
        put_name(&mut rdata, TSIG_ALG).unwrap();
        put48(&mut rdata, time);
        put16(&mut rdata, 300);
        put16(&mut rdata, 0); // no MAC
        rdata.extend_from_slice(&req[0..2]);
        put16(&mut rdata, error);
        put16(&mut rdata, 0);
        put_name(&mut r, key_name).unwrap();
        put16(&mut r, TSIG);
        put16(&mut r, CLASS_ANY);
        put32(&mut r, 0);
        put16(&mut r, rdata.len() as u16);
        r.extend_from_slice(&rdata);
        r
    }

    #[test]
    fn a_tsig_error_from_the_server_is_named_not_called_a_bad_signature() {
        let k = key();
        let now = 1_800_000_000;
        let req = update(9, "example.com", &[]).unwrap();
        let (_, req_mac) = tsig_sign(&req, &k, now, 300, None).unwrap();
        for (code, wanted) in [
            (16, "BADSIG): the key's secret differs"),
            (
                17,
                "does not know a TSIG key named tsig-key.example (BADKEY)",
            ),
            (18, "clock"),
            (21, "BADALG"),
            (99, "TSIG error 99"),
        ] {
            let reply = tsig_error_reply(&req, "tsig-key.example", code, now);
            let e = tsig_verify(&reply, &k, Some(&req_mac), now)
                .unwrap_err()
                .to_string();
            assert!(e.contains(wanted), "{code}: {e}");
            assert!(!e.contains("does not verify"), "{code}: {e}");
        }
        // A server that does not know the key at all may answer with no TSIG record.
        let e = tsig_verify(&reply_to(&req, 5), &k, Some(&req_mac), now)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("REFUSED without a TSIG signature") && e.contains("tsig-key.example"),
            "{e}"
        );
        // An error under another key's name is still not taken for ours.
        let other = tsig_error_reply(&req, "other.example", 17, now);
        let e = tsig_verify(&other, &k, Some(&req_mac), now)
            .unwrap_err()
            .to_string();
        assert!(e.contains("another key"), "{e}");
    }

    #[test]
    fn tsig_replies_are_verified() {
        let k = key();
        let now = 1_800_000_000;
        let req = update(9, "example.com", &[]).unwrap();
        let (_, req_mac) = tsig_sign(&req, &k, now, 300, None).unwrap();
        let (reply, _) = tsig_sign(&reply_to(&req, 0), &k, now + 2, 300, Some(&req_mac)).unwrap();
        tsig_verify(&reply, &k, Some(&req_mac), now + 3).unwrap();
        let (signed_req, _) = tsig_sign(&req, &k, now, 300, None).unwrap();
        assert_eq!(tsig_verify(&signed_req, &k, None, now).unwrap(), req_mac);

        // Changed bytes, another request's MAC, another key, a stale time, no signature.
        let mut t = reply.clone();
        t[3] ^= 0x05;
        assert!(tsig_verify(&t, &k, Some(&req_mac), now).is_err());
        let mut other_mac = req_mac.clone();
        other_mac[0] ^= 1;
        assert!(tsig_verify(&reply, &k, Some(&other_mac), now).is_err());
        let mut k2 = k.clone();
        k2.secret[5] ^= 1;
        assert!(tsig_verify(&reply, &k2, Some(&req_mac), now).is_err());
        assert!(tsig_verify(&reply, &k, Some(&req_mac), now + 1000).is_err());
        assert!(tsig_verify(&reply_to(&req, 9), &k, Some(&req_mac), now).is_err());
        let mut renamed = k.clone();
        renamed.name = "other.example".into();
        assert!(tsig_verify(&reply, &renamed, Some(&req_mac), now).is_err());
    }

    #[test]
    fn parse_and_render_answers() {
        // A reply for gate.example.com CAA with a compressed owner, plus A, AAAA and TXT.
        let mut m = Vec::new();
        put16(&mut m, 1);
        put16(&mut m, 0x8400);
        for n in [1, 4, 0, 0] {
            put16(&mut m, n);
        }
        put_name(&mut m, "gate.example.com").unwrap();
        put16(&mut m, CAA);
        put16(&mut m, CLASS_IN);
        let rr = |m: &mut Vec<u8>, t: u16, rd: &[u8]| {
            m.extend_from_slice(&[0xc0, 12]);
            put16(m, t);
            put16(m, CLASS_IN);
            put32(m, 300);
            put16(m, rd.len() as u16);
            m.extend_from_slice(rd);
        };
        rr(&mut m, CAA, &caa_rdata(0, "issue", "letsencrypt.org"));
        rr(&mut m, A, &[192, 0, 2, 1]);
        rr(
            &mut m,
            AAAA,
            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
        );
        let mut long = "x".repeat(300);
        rr(&mut m, TXT, &txt_rdata(&long));
        let p = parse(&m).unwrap();
        let got: Vec<String> = p.answers.iter().map(|r| render(&m, r).unwrap()).collect();
        long.truncate(300);
        assert_eq!(
            got,
            vec![
                "0 issue \"letsencrypt.org\"".to_string(),
                "192.0.2.1".to_string(),
                "2001:db8::1".to_string(),
                long
            ]
        );
        assert!(p.answers.iter().all(|r| r.owner == "gate.example.com"));

        // Truncated or looping input is an error, not a panic.
        assert!(parse(&m[..m.len() - 3]).is_err());
        let mut lp = m[..12].to_vec();
        lp[5] = 1;
        lp.extend_from_slice(&[0xc0, 12]);
        assert!(parse(&lp).is_err());
    }

    #[test]
    fn queries() {
        let q = query(0x1234, "example.com", TXT, false).unwrap();
        let p = parse(&q).unwrap();
        assert_eq!(p.id, 0x1234);
        assert_eq!(p.flags, 0);
        assert_eq!(p.questions, vec![("example.com".to_string(), TXT)]);
        assert_eq!(p.additional[0].rtype, OPT);
        assert!(query(1, "a..b", TXT, true).is_err());
        assert!(query(1, &"a".repeat(64), TXT, true).is_err());
    }
}
