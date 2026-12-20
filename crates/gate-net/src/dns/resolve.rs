//! Asking public DNS directly: find a zone's authoritative servers and ask each of them, so a
//! dns-01 record is known to be served everywhere before the CA is told to look, and the DNS pin
//! sees what every one of them serves (no resolver cache in between). UDP, with TCP for a
//! truncated reply. Answers over UDP are not authenticated, so they only ever delay or refuse;
//! nothing is trusted because of them.
//!
//! One server's reply is an `Answer`: records, proven absence (NXDOMAIN or NODATA with the
//! zone's SOA, from a server that says it is authoritative), or an alias chain that leaves the
//! zone. A referral, a reply that is not authoritative, an error code, a truncated TCP reply or
//! an alias chain longer than `MAX_ALIASES` is an error, never an empty set.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use gate_core::{Error, Result};

use super::norm;
use super::wire::{self, Message};

/// The most aliases followed for one name, inside answers and across zones together.
const MAX_ALIASES: usize = 8;

/// One nameserver of a zone: its name and the addresses it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Nameserver {
    pub name: String,
    pub addrs: Vec<SocketAddr>,
}

/// A zone as the recursive resolver delegates it: its apex and its nameservers (the NS set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delegation {
    pub zone: String,
    pub servers: Vec<Nameserver>,
}

/// What one authoritative server's reply proves about a name and type. Aliases are followed
/// inside the reply only while they stay in the zone the server is authoritative for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// The records (sorted) at the end of `aliases`.
    Records {
        aliases: Vec<String>,
        values: Vec<String>,
    },
    /// The name at the end of `aliases` has no records of the type: NXDOMAIN, or NODATA with
    /// the zone's SOA.
    Absent { aliases: Vec<String> },
    /// The chain leaves this reply at its last alias, which its own zone's servers answer for.
    Leaves { aliases: Vec<String> },
}

/// What the authoritative servers say about a name and type, every nameserver of every zone on
/// the way asked and agreeing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Observation {
    /// The aliases followed, in order; the last holds the records.
    pub aliases: Vec<String>,
    /// The records, sorted. Empty only when their absence is proven.
    pub records: Vec<String>,
    /// Each zone asked on the way, in order.
    pub zones: Vec<Delegation>,
}

/// What the nameservers that answered say about a record.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Served {
    /// Every nameserver that answered serves it.
    Everywhere,
    /// At least one answering nameserver does not serve it yet.
    NotYet,
    /// Every answering nameserver says the name is an alias; check its target.
    Alias(String),
}

#[derive(Debug, Clone)]
pub(crate) struct Resolver {
    /// A recursive resolver, for finding the zone's nameservers.
    pub recursive: SocketAddr,
    /// The port authoritative servers are asked on (53, except in tests).
    pub auth_port: u16,
    pub timeout: Duration,
}

fn in_zone(name: &str, zone: &str) -> bool {
    name == zone || name.ends_with(&format!(".{zone}"))
}

/// Whether a reply's header sets TC. Read before the rest is parsed: a truncated reply may end
/// part way through a record.
fn truncated(b: &[u8]) -> bool {
    b.get(2).is_some_and(|f| f & 0x02 != 0)
}

fn type_name(t: u16) -> String {
    match t {
        wire::A => "A".into(),
        wire::AAAA => "AAAA".into(),
        wire::CAA => "CAA".into(),
        wire::TXT => "TXT".into(),
        wire::NS => "NS".into(),
        wire::CNAME => "CNAME".into(),
        t => format!("TYPE{t}"),
    }
}

/// What `server`'s reply (`b`, `m`) for `name` proves, `server` being one of `zone`'s.
fn classify(b: &[u8], m: &Message, zone: &str, name: &str, qtype: u16) -> Result<Answer> {
    let fail = |why: String| Error::Backend(format!("DNS: {name} {}: {why}", type_name(qtype)));
    let rc = m.rcode();
    if rc != wire::RCODE_NOERROR && rc != wire::RCODE_NXDOMAIN {
        return Err(fail(wire::rcode_name(rc).into()));
    }
    let referral = m
        .authority
        .iter()
        .find(|r| r.rtype == wire::NS && r.owner != zone && in_zone(&r.owner, zone))
        .map(|r| r.owner.clone());
    if m.flags & 0x0400 == 0 {
        return Err(fail(match referral {
            Some(child) => format!("a referral to {child}, not an answer from {zone}"),
            None => format!("the reply is not authoritative for {zone}"),
        }));
    }
    let mut cur = name.to_string();
    let mut aliases: Vec<String> = Vec::new();
    loop {
        let values: Vec<String> = m
            .answers
            .iter()
            .filter(|r| r.rtype == qtype && r.owner == cur)
            .map(|r| wire::render(b, r))
            .collect::<Result<_>>()?;
        if !values.is_empty() {
            let mut values = values;
            values.sort();
            values.dedup();
            return Ok(Answer::Records { aliases, values });
        }
        let Some(target) = m
            .answers
            .iter()
            .find(|r| r.rtype == wire::CNAME && r.owner == cur)
            .map(|r| wire::render(b, r))
            .transpose()?
        else {
            break;
        };
        aliases.push(target.clone());
        if aliases.len() > MAX_ALIASES {
            return Err(fail(format!("more than {MAX_ALIASES} aliases")));
        }
        if !in_zone(&target, zone) {
            return Ok(Answer::Leaves { aliases });
        }
        cur = target;
    }
    let soa = m
        .authority
        .iter()
        .any(|r| r.rtype == wire::SOA && r.owner == zone);
    if soa {
        return Ok(Answer::Absent { aliases });
    }
    if !aliases.is_empty() {
        return Ok(Answer::Leaves { aliases });
    }
    Err(fail(match referral {
        Some(child) => format!("a referral to {child}, not an answer from {zone}"),
        None => format!("neither records nor {zone}'s SOA proving there are none"),
    }))
}

impl Resolver {
    /// The first nameserver in `/etc/resolv.conf`, or 127.0.0.1.
    pub fn system() -> Self {
        let recursive = std::fs::read_to_string("/etc/resolv.conf")
            .ok()
            .and_then(|t| {
                t.lines().find_map(|l| {
                    let mut w = l.split_whitespace();
                    (w.next() == Some("nameserver"))
                        .then(|| w.next())
                        .flatten()
                        .and_then(|a| a.parse::<std::net::IpAddr>().ok())
                })
            })
            .map(|ip| SocketAddr::new(ip, 53))
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 53)));
        Self {
            recursive,
            auth_port: 53,
            timeout: Duration::from_secs(3),
        }
    }

    /// One question to one server; the reply must answer exactly that question. A reply
    /// truncated over UDP is asked again over TCP; one truncated over TCP is an error.
    pub fn ask(
        &self,
        server: SocketAddr,
        name: &str,
        qtype: u16,
        rd: bool,
    ) -> Result<(Vec<u8>, Message)> {
        let id: u16 = rand::random();
        let q = wire::query(id, name, qtype, rd)?;
        let mut b = udp(server, &q, self.timeout)?;
        if truncated(&b) {
            b = tcp(server, &q, self.timeout)?;
            if truncated(&b) {
                return Err(Error::Backend(format!(
                    "DNS: {server} sent a truncated reply over TCP"
                )));
            }
        }
        let m = wire::parse(&b)?;
        let want = norm(name);
        if m.id != id || !m.is_reply() || m.questions != vec![(want, qtype)] {
            return Err(Error::Backend(format!(
                "DNS: {server} answered another question"
            )));
        }
        Ok((b, m))
    }

    /// The zone that holds `name` (the nearest enclosing zone cut, a top-level domain
    /// included) and its nameservers, as the recursive resolver reports the delegation. A
    /// nameserver whose name has no address is kept, with none. `Error::NotFound` when the
    /// resolver says `name` and every parent of it do not exist (NXDOMAIN): a top-level domain
    /// that is not in the public DNS, as with names used only inside a network.
    pub fn delegation(&self, name: &str) -> Result<Delegation> {
        let n = norm(name);
        let labels: Vec<&str> = n.split('.').collect();
        let mut none_exist = true;
        for i in 0..labels.len() {
            let cand = labels[i..].join(".");
            let (b, m) = self.ask(self.recursive, &cand, wire::NS, true)?;
            let rc = m.rcode();
            if rc != wire::RCODE_NOERROR && rc != wire::RCODE_NXDOMAIN {
                return Err(Error::Backend(format!(
                    "DNS: the nameservers of {cand}: {}",
                    wire::rcode_name(rc)
                )));
            }
            none_exist &= rc == wire::RCODE_NXDOMAIN;
            let mut ns: Vec<String> = m
                .answers
                .iter()
                .filter(|r| r.rtype == wire::NS && r.owner == cand)
                .map(|r| wire::render(&b, r))
                .collect::<Result<_>>()?;
            if ns.is_empty() {
                continue;
            }
            ns.sort();
            ns.dedup();
            let servers = ns
                .into_iter()
                .map(|n| {
                    let mut addrs: Vec<SocketAddr> = Vec::new();
                    for a in (n.as_str(), self.auth_port)
                        .to_socket_addrs()
                        .into_iter()
                        .flatten()
                    {
                        if !addrs.contains(&a) {
                            addrs.push(a);
                        }
                    }
                    Nameserver { name: n, addrs }
                })
                .collect();
            return Ok(Delegation {
                zone: cand,
                servers,
            });
        }
        if none_exist {
            return Err(Error::NotFound(format!("DNS: {n} does not exist")));
        }
        Err(Error::Backend(format!("DNS: no zone found for {n}")))
    }

    /// Ask one nameserver at each of its addresses in turn until one replies, so an address
    /// this host cannot reach (an IPv6 address on a host with no IPv6 route, say) does not count
    /// against it.
    fn ask_server(&self, ns: &Nameserver, name: &str, qtype: u16) -> Result<(Vec<u8>, Message)> {
        let mut last = None;
        for &a in &ns.addrs {
            match self.ask(a, name, qtype, false) {
                Ok(x) => return Ok(x),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            Error::Backend(format!("DNS: nameserver {} has no address", ns.name))
        }))
    }

    /// What every nameserver of `d` says about `name`: each must reply with an answer and all
    /// must agree, else an error.
    fn agreed(&self, d: &Delegation, name: &str, qtype: u16) -> Result<Answer> {
        let mut first: Option<(&str, Answer)> = None;
        for ns in &d.servers {
            let (b, m) = self.ask_server(ns, name, qtype)?;
            let a = classify(&b, &m, &d.zone, name, qtype)
                .map_err(|e| Error::Backend(format!("{e} (from {})", ns.name)))?;
            match &first {
                None => first = Some((&ns.name, a)),
                Some((n0, a0)) if *a0 != a => {
                    return Err(Error::Backend(format!(
                        "DNS: the nameservers of {} disagree about {name} {}: {n0} says {a0:?}, {} says {a:?}",
                        d.zone,
                        type_name(qtype),
                        ns.name
                    )));
                }
                Some(_) => {}
            }
        }
        first
            .map(|(_, a)| a)
            .ok_or_else(|| Error::Backend(format!("DNS: {} has no nameservers", d.zone)))
    }

    /// The records of `qtype` at `name` as every authoritative nameserver serves them,
    /// following aliases into other zones. Anything short of every nameserver answering alike
    /// with records or proven absence is an error.
    pub fn observe(&self, name: &str, qtype: u16) -> Result<Observation> {
        let mut obs = Observation::default();
        let mut name = norm(name);
        loop {
            let d = self.delegation(&name)?;
            let a = self.agreed(&d, &name, qtype)?;
            if !obs.zones.contains(&d) {
                obs.zones.push(d);
            }
            let (aliases, records, next) = match a {
                Answer::Records { aliases, values } => (aliases, values, None),
                Answer::Absent { aliases } => (aliases, Vec::new(), None),
                Answer::Leaves { aliases } => {
                    let next = aliases.last().cloned();
                    (aliases, Vec::new(), next)
                }
            };
            obs.aliases.extend(aliases);
            if obs.aliases.len() > MAX_ALIASES {
                return Err(Error::Backend(format!(
                    "DNS: more than {MAX_ALIASES} aliases from {name}"
                )));
            }
            match next {
                None => {
                    obs.records = records;
                    return Ok(obs);
                }
                Some(t) => name = t,
            }
        }
    }

    /// `observe`'s records.
    pub fn lookup(&self, name: &str, qtype: u16) -> Result<Vec<String>> {
        Ok(self.observe(name, qtype)?.records)
    }

    /// Whether every authoritative nameserver for `name` (following an alias to another zone)
    /// serves `want` among its records of `qtype`. This only decides when to tell the CA to
    /// look, so it is lenient where the DNS pin is strict: a nameserver none of whose addresses
    /// answer is left out; when none answers at all, the last error is returned.
    pub fn visible(&self, name: &str, qtype: u16, want: &str) -> Result<bool> {
        let mut name = norm(name);
        for _ in 0..=MAX_ALIASES {
            let d = self.delegation(&name)?;
            match self.served_by(&d, &name, qtype, want)? {
                Served::Everywhere => return Ok(true),
                Served::NotYet => return Ok(false),
                Served::Alias(t) => name = t,
            }
        }
        Err(Error::Backend(format!(
            "DNS: more than {MAX_ALIASES} aliases at {name}"
        )))
    }

    /// What the nameservers of `d` that answer say about `want`.
    fn served_by(&self, d: &Delegation, name: &str, qtype: u16, want: &str) -> Result<Served> {
        let mut answered = 0usize;
        let mut alias: Option<String> = None;
        let mut last = None;
        for ns in &d.servers {
            let (b, m) = match self.ask_server(ns, name, qtype) {
                Ok(x) => x,
                Err(e) => {
                    last = Some(e);
                    continue;
                }
            };
            answered += 1;
            match classify(&b, &m, &d.zone, name, qtype) {
                Ok(Answer::Records { values, .. }) if values.iter().any(|x| x == want) => {}
                Ok(Answer::Leaves { aliases })
                    if alias.is_none() || alias.as_ref() == aliases.last() =>
                {
                    alias = aliases.last().cloned();
                }
                _ => return Ok(Served::NotYet),
            }
        }
        if answered == 0 {
            return Err(last.unwrap_or_else(|| {
                Error::Backend(format!("DNS: no nameserver of {name} answered"))
            }));
        }
        Ok(match alias {
            Some(t) => Served::Alias(t),
            None => Served::Everywhere,
        })
    }

    /// Wait until every authoritative server serves the TXT value, checking every 10 seconds.
    /// After `timeout` it gives up waiting and lets the CA decide, with a warning.
    pub fn wait_for_txt(&self, name: &str, value: &str, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let last = match self.visible(name, wire::TXT, value) {
                Ok(true) => return Ok(()),
                Ok(false) => "not yet on every authoritative server".to_string(),
                Err(e) => e.to_string(),
            };
            if Instant::now() >= deadline {
                eprintln!(
                    "vault-gate: dns: {name}: {last} after {} s; asking the CA to check anyway",
                    timeout.as_secs()
                );
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(10).min(timeout));
        }
    }
}

/// Wait for a dns-01 record on the zone's authoritative servers, as ACME does before telling
/// the CA to look.
pub(crate) fn wait_for_txt(name: &str, value: &str, timeout: Duration) -> Result<()> {
    Resolver::system().wait_for_txt(name, value, timeout)
}

fn udp(server: SocketAddr, q: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let io = |e: std::io::Error| Error::Backend(format!("DNS: {server}: {e}"));
    let s = UdpSocket::bind(bind).map_err(io)?;
    s.set_read_timeout(Some(timeout)).map_err(io)?;
    s.connect(server).map_err(io)?;
    let mut last = None;
    for _ in 0..2 {
        s.send(q).map_err(io)?;
        let mut buf = vec![0u8; 4096];
        match s.recv(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(io(last.unwrap_or_else(|| std::io::Error::other("no reply"))))
}

/// One message over TCP with its two-byte length prefix.
pub(crate) fn tcp(server: SocketAddr, q: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let io = |e: std::io::Error| Error::Backend(format!("DNS: {server}: {e}"));
    let mut s = TcpStream::connect_timeout(&server, timeout).map_err(io)?;
    s.set_read_timeout(Some(timeout)).map_err(io)?;
    s.set_write_timeout(Some(timeout)).map_err(io)?;
    let len = u16::try_from(q.len()).map_err(|_| Error::Invalid("DNS message too long".into()))?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(q);
    s.write_all(&out).map_err(io)?;
    let mut l = [0u8; 2];
    s.read_exact(&mut l).map_err(io)?;
    let mut buf = vec![0u8; u16::from_be_bytes(l) as usize];
    s.read_exact(&mut buf).map_err(io)?;
    Ok(buf)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    /// A name as record data.
    pub(crate) fn name_rdata(n: &str) -> Vec<u8> {
        let mut v = Vec::new();
        wire::put_name(&mut v, n).unwrap();
        v
    }

    /// A record: owner, type, data.
    pub(crate) type Rr = (String, u16, Vec<u8>);

    /// The records answered for one question, as (type, data).
    pub(crate) type Records = Vec<(u16, Vec<u8>)>;

    /// One query a mock server got: (server index, transport, name, type).
    pub(crate) type Query = (usize, Via, String, u16);

    /// The zones a mock nameserver is authoritative for.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Zones {
        /// Each zone's apex and its nameservers (IP literals: the mock servers' addresses).
        pub cuts: BTreeMap<String, Vec<String>>,
        /// (name, type asked) -> the records answered, as (type, data): a CNAME placed under
        /// one type answers only that type. Records under `CNAME` answer every type.
        pub rrs: BTreeMap<(String, u16), Records>,
        /// A name in none of the zones gets NXDOMAIN, as a recursive resolver answers for a
        /// top-level domain the root does not have, instead of REFUSED.
        pub absent_outside: bool,
    }

    impl Zones {
        pub fn zone(mut self, apex: &str, ns: &[&str]) -> Self {
            self.cuts
                .insert(apex.into(), ns.iter().map(|s| s.to_string()).collect());
            self
        }

        pub fn rr(mut self, owner: &str, t: u16, rdata: Vec<u8>) -> Self {
            self.rrs
                .entry((owner.into(), t))
                .or_default()
                .push((t, rdata));
            self
        }

        /// Names outside every zone do not exist (see `absent_outside`).
        pub fn absent_outside(mut self) -> Self {
            self.absent_outside = true;
            self
        }

        /// A CNAME answered for `qtype` only.
        pub fn alias_for(mut self, owner: &str, qtype: u16, target: &str) -> Self {
            self.rrs
                .entry((owner.into(), qtype))
                .or_default()
                .push((wire::CNAME, name_rdata(target)));
            self
        }

        fn cut_for(&self, name: &str) -> Option<String> {
            self.cuts
                .keys()
                .filter(|z| in_zone(name, z))
                .max_by_key(|z| z.len())
                .cloned()
        }

        fn exists(&self, name: &str) -> bool {
            self.cuts.contains_key(name)
                || self
                    .rrs
                    .keys()
                    .any(|(o, _)| o == name || o.ends_with(&format!(".{name}")))
        }

        /// What an authoritative server (or, for NS questions, a recursive resolver) for these
        /// zones answers.
        pub fn answer(&self, q: &Message) -> Reply {
            let (name, qt) = q.questions[0].clone();
            let Some(zone) = self.cut_for(&name) else {
                return Reply {
                    rcode: if self.absent_outside {
                        wire::RCODE_NXDOMAIN
                    } else {
                        5
                    },
                    ..Reply::default()
                };
            };
            let mut r = Reply {
                aa: true,
                ..Reply::default()
            };
            let mut cur = name;
            for _ in 0..16 {
                if qt == wire::NS
                    && let Some(ns) = self.cuts.get(&cur)
                {
                    for n in ns {
                        r.answers.push((cur.clone(), wire::NS, name_rdata(n)));
                    }
                    return r;
                }
                let here = self
                    .rrs
                    .get(&(cur.clone(), qt))
                    .or_else(|| self.rrs.get(&(cur.clone(), wire::CNAME)));
                let Some(here) = here else { break };
                let mut next = None;
                for (t, rd) in here {
                    r.answers.push((cur.clone(), *t, rd.clone()));
                    if *t == wire::CNAME {
                        next = Some(wire::read_name(rd, 0).unwrap().0);
                    }
                }
                match next {
                    Some(t) if self.cut_for(&t).as_deref() == Some(zone.as_str()) => cur = t,
                    _ => return r,
                }
            }
            if !self.exists(&cur) {
                r.rcode = wire::RCODE_NXDOMAIN;
            }
            r.authority
                .push((zone.clone(), wire::SOA, soa_rdata(&zone)));
            r
        }
    }

    pub(crate) fn soa_rdata(zone: &str) -> Vec<u8> {
        let mut v = name_rdata(&format!("ns.{zone}"));
        v.extend(name_rdata(&format!("hostmaster.{zone}")));
        for n in [1u32, 3600, 600, 86400, 60] {
            v.extend_from_slice(&n.to_be_bytes());
        }
        v
    }

    /// A reply a mock server sends.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Reply {
        pub rcode: u8,
        pub aa: bool,
        pub tc: bool,
        pub answers: Vec<Rr>,
        pub authority: Vec<Rr>,
        /// Send only this many bytes.
        pub cut: Option<usize>,
    }

    impl Reply {
        pub fn encode(&self, id: u16, q: &(String, u16)) -> Vec<u8> {
            let aa = if self.aa { 0x0400 } else { 0 };
            let tc = if self.tc { 0x0200 } else { 0 };
            let flags = 0x8000 | aa | tc | u16::from(self.rcode);
            let mut out = Vec::new();
            for v in [
                id,
                flags,
                1,
                self.answers.len() as u16,
                self.authority.len() as u16,
                0,
            ] {
                out.extend_from_slice(&v.to_be_bytes());
            }
            wire::put_name(&mut out, &q.0).unwrap();
            out.extend_from_slice(&q.1.to_be_bytes());
            out.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
            for (owner, t, rd) in self.answers.iter().chain(&self.authority) {
                wire::put_name(&mut out, owner).unwrap();
                out.extend_from_slice(&t.to_be_bytes());
                out.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                out.extend_from_slice(rd);
            }
            if let Some(n) = self.cut {
                out.truncate(n);
            }
            out
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Via {
        Udp,
        Tcp,
    }

    /// How a mock server answers a query; `None` sends nothing.
    pub(crate) type Handler = Arc<dyn Fn(&Message, Via) -> Option<Reply> + Send + Sync>;

    /// Mock nameservers on 127.0.0.1, 127.0.0.2, ... sharing one port, over UDP and TCP. The
    /// first also serves as the recursive resolver. They stop when dropped.
    pub(crate) struct MockNet {
        pub port: u16,
        stop: Arc<AtomicBool>,
        threads: Vec<JoinHandle<()>>,
        n: usize,
        /// Every query, in order.
        pub queries: Arc<Mutex<Vec<Query>>>,
    }

    pub(crate) fn ip(i: usize) -> Ipv4Addr {
        Ipv4Addr::new(127, 0, 0, 1 + i as u8)
    }

    impl MockNet {
        pub fn start(handlers: Vec<Handler>) -> Self {
            'retry: for _ in 0..20 {
                let first = UdpSocket::bind((ip(0), 0)).unwrap();
                let port = first.local_addr().unwrap().port();
                let mut socks = vec![first];
                let mut listeners = Vec::new();
                for i in 0..handlers.len() {
                    if i > 0 {
                        match UdpSocket::bind((ip(i), port)) {
                            Ok(s) => socks.push(s),
                            Err(_) => continue 'retry,
                        }
                    }
                    match TcpListener::bind((ip(i), port)) {
                        Ok(l) => listeners.push(l),
                        Err(_) => continue 'retry,
                    }
                }
                let stop = Arc::new(AtomicBool::new(false));
                let queries = Arc::new(Mutex::new(Vec::new()));
                let mut threads = Vec::new();
                for (i, (s, l)) in socks.into_iter().zip(listeners).enumerate() {
                    let (h, st, qs) = (handlers[i].clone(), stop.clone(), queries.clone());
                    threads.push(std::thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        while let Ok((n, from)) = s.recv_from(&mut buf) {
                            if st.load(Ordering::SeqCst) {
                                break;
                            }
                            let Ok(m) = wire::parse(&buf[..n]) else {
                                continue;
                            };
                            let Some(q) = m.questions.first().cloned() else {
                                continue;
                            };
                            qs.lock().unwrap().push((i, Via::Udp, q.0.clone(), q.1));
                            if let Some(r) = h(&m, Via::Udp) {
                                let _ = s.send_to(&r.encode(m.id, &q), from);
                            }
                        }
                    }));
                    let (h, st, qs) = (handlers[i].clone(), stop.clone(), queries.clone());
                    threads.push(std::thread::spawn(move || {
                        for c in l.incoming() {
                            if st.load(Ordering::SeqCst) {
                                break;
                            }
                            let Ok(mut c) = c else { continue };
                            let mut len = [0u8; 2];
                            if c.read_exact(&mut len).is_err() {
                                continue;
                            }
                            let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                            if c.read_exact(&mut q).is_err() {
                                continue;
                            }
                            let Ok(m) = wire::parse(&q) else { continue };
                            let Some(qq) = m.questions.first().cloned() else {
                                continue;
                            };
                            qs.lock().unwrap().push((i, Via::Tcp, qq.0.clone(), qq.1));
                            if let Some(r) = h(&m, Via::Tcp) {
                                let b = r.encode(m.id, &qq);
                                let mut out = (b.len() as u16).to_be_bytes().to_vec();
                                out.extend(b);
                                let _ = c.write_all(&out);
                            }
                        }
                    }));
                }
                return Self {
                    port,
                    stop,
                    threads,
                    n: handlers.len(),
                    queries,
                };
            }
            panic!("no free port on the loopback addresses");
        }

        /// `n` servers answering from the same zones.
        pub fn serving(n: usize, z: Zones) -> Self {
            let z = Arc::new(z);
            Self::start(
                (0..n)
                    .map(|_| {
                        let z = z.clone();
                        Arc::new(move |m: &Message, _: Via| Some(z.answer(m))) as Handler
                    })
                    .collect(),
            )
        }

        pub fn addr(&self, i: usize) -> SocketAddr {
            SocketAddr::from((ip(i), self.port))
        }

        pub fn resolver(&self) -> Resolver {
            Resolver {
                recursive: self.addr(0),
                auth_port: self.port,
                timeout: Duration::from_millis(500),
            }
        }
    }

    impl Drop for MockNet {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            for i in 0..self.n {
                let s = UdpSocket::bind((ip(i), 0)).unwrap();
                let _ = s.send_to(&[0], self.addr(i));
                let _ = TcpStream::connect(self.addr(i));
            }
            for t in self.threads.drain(..) {
                let _ = t.join();
            }
        }
    }

    fn txt(v: &str) -> Vec<u8> {
        wire::txt_rdata(v)
    }

    /// example.com served by the first `n` mock servers, and its parent com.
    fn example(n: usize) -> Zones {
        let ns: Vec<String> = (0..n).map(|i| ip(i).to_string()).collect();
        let ns: Vec<&str> = ns.iter().map(String::as_str).collect();
        Zones::default()
            .zone("com", &["127.0.0.1"])
            .zone("example.com", &ns)
    }

    #[test]
    fn finds_the_zone_and_checks_every_server() {
        let z = example(1)
            .zone("example.net", &["127.0.0.1"])
            .rr("_acme-challenge.gate.example.com", wire::TXT, txt("v1"))
            .rr(
                "gate.example.com",
                wire::CAA,
                wire::caa_rdata(0, "issue", "ca.example"),
            )
            .alias_for(
                "_acme-challenge.alias.example.com",
                wire::TXT,
                "target.example.net",
            )
            .rr("target.example.net", wire::TXT, txt("v2"));
        let net = MockNet::serving(1, z);
        let r = net.resolver();
        let d = r.delegation("_acme-challenge.gate.example.com").unwrap();
        assert_eq!(d.zone, "example.com");
        assert_eq!(d.servers[0].addrs, vec![net.addr(0)]);
        assert_eq!(
            r.lookup("gate.example.com", wire::CAA).unwrap(),
            vec!["0 issue \"ca.example\""]
        );
        // Proven absence is an empty set.
        assert_eq!(
            r.lookup("nothing.example.com", wire::A).unwrap(),
            Vec::<String>::new()
        );
        // An alias into another zone is followed through that zone's servers.
        let o = r
            .observe("_acme-challenge.alias.example.com", wire::TXT)
            .unwrap();
        assert_eq!(o.aliases, vec!["target.example.net"]);
        assert_eq!(o.records, vec!["v2"]);
        assert_eq!(
            o.zones.iter().map(|d| d.zone.as_str()).collect::<Vec<_>>(),
            vec!["example.com", "example.net"]
        );
        let name = "_acme-challenge.gate.example.com";
        assert!(r.visible(name, wire::TXT, "v1").unwrap());
        assert!(!r.visible(name, wire::TXT, "v9").unwrap());
        assert!(
            r.visible("_acme-challenge.alias.example.com", wire::TXT, "v2")
                .unwrap()
        );
        r.wait_for_txt(name, "v1", Duration::from_secs(1)).unwrap();
    }

    #[test]
    fn an_unreachable_address_does_not_hold_a_nameserver_back() {
        let z = example(1).rr("_acme-challenge.gate.example.com", wire::TXT, txt("v1"));
        let net = MockNet::serving(1, z);
        let r = net.resolver();
        // A port nothing listens on: the address of a nameserver this host cannot reach.
        let dead = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let live = net.addr(0);
        let d = |groups: &[&[SocketAddr]]| Delegation {
            zone: "example.com".into(),
            servers: groups
                .iter()
                .enumerate()
                .map(|(i, a)| Nameserver {
                    name: format!("ns{i}.example.com"),
                    addrs: a.to_vec(),
                })
                .collect(),
        };
        let name = "_acme-challenge.gate.example.com";
        // One nameserver with an unreachable address first, then a reachable one.
        assert_eq!(
            r.served_by(&d(&[&[dead, live]]), name, wire::TXT, "v1")
                .unwrap(),
            Served::Everywhere
        );
        // For dns-01 propagation, a nameserver that cannot be reached at all is left out...
        assert_eq!(
            r.served_by(&d(&[&[live], &[dead]]), name, wire::TXT, "v1")
                .unwrap(),
            Served::Everywhere
        );
        // ...but the strict observation the DNS pin uses fails.
        assert!(r.agreed(&d(&[&[live], &[dead]]), name, wire::TXT).is_err());
        assert!(r.agreed(&d(&[&[live], &[]]), name, wire::TXT).is_err());
        // A reachable nameserver without the value still holds the check back.
        assert_eq!(
            r.served_by(&d(&[&[dead, live]]), name, wire::TXT, "v9")
                .unwrap(),
            Served::NotYet
        );
        // No nameserver answering at all is an error, not a yes.
        assert!(r.served_by(&d(&[&[dead]]), name, wire::TXT, "v1").is_err());
    }

    #[test]
    fn a_reply_to_another_question_is_refused() {
        // A server that answers every query with a reply to another question.
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (_, from) = s.recv_from(&mut buf).unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            let r = Reply {
                aa: true,
                ..Reply::default()
            }
            .encode(id, &("other.example.com".into(), wire::TXT));
            s.send_to(&r, from).unwrap();
        });
        let r = Resolver {
            recursive: addr,
            auth_port: addr.port(),
            timeout: Duration::from_secs(2),
        };
        assert!(r.ask(addr, "gate.example.com", wire::TXT, false).is_err());
        h.join().unwrap();
    }

    /// A UDP reply cut short with TC set is asked again over TCP, before anything parses it.
    #[test]
    fn a_truncated_udp_reply_is_asked_again_over_tcp() {
        let z = Arc::new(example(1).rr("gate.example.com", wire::A, vec![192, 0, 2, 10]));
        let net = MockNet::start(vec![Arc::new(move |m: &Message, via: Via| {
            let mut r = z.answer(m);
            if via == Via::Udp && m.questions[0].1 == wire::A {
                r.tc = true;
                // Part way through the answer record, as a server truncating at a byte limit.
                r.cut = Some(40);
            }
            Some(r)
        })]);
        let r = net.resolver();
        assert_eq!(
            r.lookup("gate.example.com", wire::A).unwrap(),
            vec!["192.0.2.10"]
        );
        assert!(
            net.queries
                .lock()
                .unwrap()
                .iter()
                .any(|q| q.1 == Via::Tcp && q.2 == "gate.example.com")
        );
    }

    /// Only NXDOMAIN for the name and every parent says a name does not exist; a resolver that
    /// answers without the nameservers, or refuses, leaves it unknown: an error, not absence.
    #[test]
    fn only_nxdomain_says_a_top_level_domain_does_not_exist() {
        let absent = MockNet::serving(1, Zones::default().absent_outside());
        assert!(matches!(
            absent.resolver().delegation("example.lan"),
            Err(Error::NotFound(_))
        ));
        let empty = MockNet::start(vec![Arc::new(|_: &Message, _: Via| Some(Reply::default()))]);
        assert!(matches!(
            empty.resolver().delegation("example.lan"),
            Err(Error::Backend(_))
        ));
        let refused = MockNet::serving(1, Zones::default());
        assert!(matches!(
            refused.resolver().delegation("example.lan"),
            Err(Error::Backend(_))
        ));
    }

    /// TC over TCP means the answer is incomplete: an error, not the part that arrived.
    #[test]
    fn a_truncated_tcp_reply_is_an_error() {
        let z = Arc::new(example(1).rr("gate.example.com", wire::A, vec![192, 0, 2, 10]));
        let net = MockNet::start(vec![Arc::new(move |m: &Message, _: Via| {
            let mut r = z.answer(m);
            if m.questions[0].1 == wire::A {
                r.tc = true;
            }
            Some(r)
        })]);
        let r = net.resolver();
        let e = r
            .lookup("gate.example.com", wire::A)
            .unwrap_err()
            .to_string();
        assert!(e.contains("truncated"), "{e}");
    }

    /// Two nameservers of the zone serving different records: the observation fails closed.
    #[test]
    fn nameservers_that_disagree_are_an_error() {
        let z = example(2).rr("gate.example.com", wire::A, vec![192, 0, 2, 10]);
        let other = Arc::new(example(2).rr("gate.example.com", wire::A, vec![198, 51, 100, 7]));
        let z = Arc::new(z);
        let net = MockNet::start(vec![
            Arc::new(move |m: &Message, _: Via| Some(z.answer(m))),
            Arc::new(move |m: &Message, _: Via| Some(other.answer(m))),
        ]);
        let r = net.resolver();
        let e = r
            .lookup("gate.example.com", wire::A)
            .unwrap_err()
            .to_string();
        assert!(e.contains("disagree"), "{e}");
        // Each was asked.
        let q = net.queries.lock().unwrap();
        for i in 0..2 {
            assert!(q.iter().any(|q| q.0 == i && q.2 == "gate.example.com"));
        }
    }

    /// One of two nameservers serving nothing for the name (a replica not yet updated) is a
    /// disagreement too, not a set of records.
    #[test]
    fn a_nameserver_without_the_records_disagrees() {
        let z = Arc::new(example(2).rr("gate.example.com", wire::A, vec![192, 0, 2, 10]));
        let empty = Arc::new(example(2));
        let net = MockNet::start(vec![
            Arc::new(move |m: &Message, _: Via| Some(z.answer(m))),
            Arc::new(move |m: &Message, _: Via| Some(empty.answer(m))),
        ]);
        assert!(net.resolver().lookup("gate.example.com", wire::A).is_err());
    }

    /// A referral to a child zone, or a reply with neither records nor the zone's SOA, is not
    /// proof that the name has no records.
    #[test]
    fn a_referral_or_an_unproven_empty_answer_is_an_error() {
        let z = Arc::new(example(1));
        let net = MockNet::start(vec![Arc::new(move |m: &Message, _: Via| {
            let (name, _) = &m.questions[0];
            Some(match name.as_str() {
                "x.sub.example.com" => Reply {
                    authority: vec![(
                        "sub.example.com".into(),
                        wire::NS,
                        name_rdata("ns.elsewhere.example"),
                    )],
                    ..Reply::default()
                },
                "bare.example.com" => Reply {
                    aa: true,
                    ..Reply::default()
                },
                "nx.example.com" => Reply {
                    aa: true,
                    rcode: wire::RCODE_NXDOMAIN,
                    ..Reply::default()
                },
                "servfail.example.com" => Reply {
                    aa: true,
                    rcode: 2,
                    ..Reply::default()
                },
                _ => z.answer(m),
            })
        })]);
        let r = net.resolver();
        let e = r
            .lookup("x.sub.example.com", wire::A)
            .unwrap_err()
            .to_string();
        assert!(e.contains("referral to sub.example.com"), "{e}");
        let e = r
            .lookup("bare.example.com", wire::A)
            .unwrap_err()
            .to_string();
        assert!(e.contains("SOA"), "{e}");
        assert!(r.lookup("nx.example.com", wire::A).is_err());
        assert!(r.lookup("servfail.example.com", wire::A).is_err());
    }

    /// An alias chain inside one answer that runs past the budget is an error, not an empty
    /// set.
    #[test]
    fn an_exhausted_alias_chain_is_an_error() {
        let mut z = example(1);
        for i in 0..MAX_ALIASES + 2 {
            z = z.rr(
                &format!("a{i}.example.com"),
                wire::CNAME,
                name_rdata(&format!("a{}.example.com", i + 1)),
            );
        }
        let net = MockNet::serving(1, z);
        let e = net
            .resolver()
            .lookup("a0.example.com", wire::A)
            .unwrap_err()
            .to_string();
        assert!(e.contains("aliases"), "{e}");
    }
}
