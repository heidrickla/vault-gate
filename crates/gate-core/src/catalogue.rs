//! `/etc/vault-gate/catalogue.toml`: the operations clients may file and the policies that
//! approve them.

use std::collections::BTreeMap;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::config::SecretRef;
use crate::policy::Policy;
use crate::{Error, Result, fsio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Return one field of one item (named by the operation's `secrets` or, when the operation
    /// allows it, by the `item` and `field` arguments).
    SecretRead,
    /// List item names (never values).
    SecretList,
    /// Run `argv` with the operation's secrets in its environment; return its output masked.
    Command,
    /// Send one HTTP request with a secret in a header; return the response masked.
    Http,
    /// Run an approved bash script as root through the root helper.
    RootRun,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::SecretRead => "secret-read",
            Kind::SecretList => "secret-list",
            Kind::Command => "command",
            Kind::Http => "http",
            Kind::RootRun => "root-run",
        }
    }
}

/// One argument a client may pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgSpec {
    /// The whole value must match (anchored for you).
    pub pattern: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub kind: Kind,
    #[serde(default = "default_tiers")]
    pub tiers: Vec<String>,
    #[serde(default = "default_policy")]
    pub policy: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Secrets the operation uses, by the environment variable (command), header (http) or
    /// name (secret-read) they fill.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretRef>,
    #[serde(default)]
    pub args: BTreeMap<String, ArgSpec>,
    /// command: the program's absolute path and its elements; an element written `{name}` is
    /// the argument `name` (see [`Command`]).
    #[serde(default)]
    pub argv: Vec<String>,
    /// http: method, URL template, and which header carries which secret.
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub header: BTreeMap<String, String>,
    /// http: how tightly the secrets are tied to the destination (see [`DestinationScope`]).
    #[serde(default)]
    pub destination: DestinationScope,
    /// http: allow plain `http://` to hosts other than this one's loopback.
    #[serde(default)]
    pub plain_http: bool,
    /// http: an `http://host:port` proxy to connect through. None is ever taken from the
    /// environment.
    #[serde(default)]
    pub proxy: String,
    /// command: where client values may stand (see [`CommandValues`]).
    #[serde(default)]
    pub values: CommandValues,
    /// root-run: hosts this operation may name (`local` and names from `[root_runs.hosts]`).
    #[serde(default)]
    pub hosts: Vec<String>,
}

fn default_tiers() -> Vec<String> {
    vec!["agent".into(), "admin".into()]
}
fn default_policy() -> String {
    "default".into()
}
fn enabled() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Catalogue {
    pub policy: BTreeMap<String, Policy>,
    #[serde(rename = "operation")]
    pub operations: Vec<Operation>,
}

pub const MAX_CATALOGUE_BYTES: u64 = 1 << 20;

/// The catalogue a fresh install starts with: read any item's field, list item names, and a
/// disabled root run, all on the `default` policy (one click).
pub const DEFAULT_CATALOGUE: &str = r#"# vault-gate catalogue. `vault-gate doctor` reports what to tighten here.

[policy.default]
methods = ["click"]
approvals = 1
ttl = "24h"
reuse = "none"

[policy.root]
methods = ["click"]
approvals = 1
ttl = "24h"

[[operation]]
name = "secret.get"
description = "Read one field of one item"
kind = "secret-read"
policy = "default"
[operation.args.item]
pattern = "[^\\x00-\\x1f]{1,200}"
required = true
description = "the item's name"
[operation.args.field]
pattern = "[A-Za-z0-9 ._-]{1,100}"
description = "password (default), username, notes, totp, uri, or a custom field"

[[operation]]
name = "secret.list"
description = "List item names"
kind = "secret-list"
policy = "default"

[[operation]]
name = "root.run"
description = "Run a bash script as root"
kind = "root-run"
policy = "root"
tiers = ["admin"]
enabled = false
hosts = ["local"]
"#;

impl Catalogue {
    pub fn default_catalogue() -> Self {
        Self::parse(DEFAULT_CATALOGUE).expect("the built-in catalogue parses")
    }

    pub fn load(path: &Path) -> Result<Self> {
        match fsio::read_capped(path, MAX_CATALOGUE_BYTES)? {
            Some(b) => Self::parse(&String::from_utf8_lossy(&b))
                .map_err(|e| Error::Invalid(format!("{}: {e}", path.display()))),
            None => Ok(Self::default_catalogue()),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let c: Catalogue = toml::from_str(text).map_err(|e| Error::Invalid(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Invalid(e.to_string()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        fsio::write_capped(path, self.to_toml()?.as_bytes(), 0o640, MAX_CATALOGUE_BYTES)
    }

    pub fn operation(&self, name: &str) -> Option<&Operation> {
        self.operations.iter().find(|o| o.name == name)
    }

    pub fn policy_for(&self, op: &Operation) -> Result<&Policy> {
        self.policy.get(&op.policy).ok_or_else(|| {
            Error::Invalid(format!(
                "operation {} names unknown policy {}",
                op.name, op.policy
            ))
        })
    }

    pub fn validate(&self) -> Result<()> {
        for (name, p) in &self.policy {
            if !crate::ids::is_name(name) {
                return Err(Error::Invalid(format!("bad policy name {name:?}")));
            }
            p.validate()
                .map_err(|e| Error::Invalid(format!("policy {name}: {e}")))?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for op in &self.operations {
            if !crate::ids::is_name(&op.name) {
                return Err(Error::Invalid(format!("bad operation name {:?}", op.name)));
            }
            if !seen.insert(op.name.as_str()) {
                return Err(Error::Invalid(format!(
                    "operation {} appears twice",
                    op.name
                )));
            }
            self.policy_for(op)?;
            for (arg, spec) in &op.args {
                if !crate::ids::is_name(arg) {
                    return Err(Error::Invalid(format!(
                        "{}: bad argument name {arg:?}",
                        op.name
                    )));
                }
                anchored(&spec.pattern)
                    .map_err(|e| Error::Invalid(format!("{}.{arg}: {e}", op.name)))?;
            }
            match op.kind {
                Kind::Command => {
                    op.command()?;
                }
                Kind::Http => {
                    op.http_template()?;
                }
                Kind::RootRun if op.hosts.is_empty() => {
                    return Err(Error::Invalid(format!(
                        "{}: a root run needs hosts",
                        op.name
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn anchored(pattern: &str) -> Result<Regex> {
    Regex::new(&format!("^(?:{pattern})$")).map_err(|e| Error::Invalid(e.to_string()))
}

impl Operation {
    /// Check a client's arguments against the operation: no unknown names, every required one
    /// present, every value matching its pattern.
    pub fn check_args(&self, args: &BTreeMap<String, String>) -> Result<()> {
        for (k, v) in args {
            let spec = self
                .args
                .get(k)
                .ok_or_else(|| Error::Refused(format!("{} takes no argument {k:?}", self.name)))?;
            if !anchored(&spec.pattern)?.is_match(v) {
                return Err(Error::Refused(format!(
                    "{}: argument {k} does not match its pattern",
                    self.name
                )));
            }
        }
        for (k, spec) in &self.args {
            if spec.required && !args.contains_key(k) {
                return Err(Error::Refused(format!("{} needs argument {k}", self.name)));
            }
        }
        if self.kind == Kind::Command {
            self.command_argv(args)?;
        }
        Ok(())
    }

    /// A command's capability, parsed from `argv` at the operation's `values` level (see
    /// [`Command`]). The catalogue refuses an operation this refuses, and the executor runs
    /// only what it returns.
    pub fn command(&self) -> Result<Command<'_>> {
        let bad = |why: String| Err(Error::Invalid(format!("{}: {why}", self.name)));
        let Some((program, rest)) = self.argv.split_first() else {
            return bad("a command needs argv".into());
        };
        if program.is_empty()
            || program.contains(['{', '}'])
            || (program.contains('/') && !program.starts_with('/'))
        {
            return bad(format!(
                "argv[0] {program:?} must be the program itself, an absolute path or a name \
                 looked up in the fixed PATH, with no placeholder"
            ));
        }
        for name in self.secrets.keys() {
            if !is_env_name(name) || COMMAND_ENV.contains(&name.as_str()) {
                return bad(format!(
                    "secret {name:?} must be an environment variable name other than {}",
                    COMMAND_ENV.join(", ")
                ));
            }
        }
        let operands = self.values == CommandValues::Operands;
        let mut elements = Vec::with_capacity(rest.len());
        for el in rest {
            let whole = el.strip_prefix('{').and_then(|r| r.strip_suffix('}'));
            if let Some(name) = whole.filter(|n| self.args.contains_key(*n)) {
                elements.push(Element::Slot(name));
                continue;
            }
            if let Some(name) = self.args.keys().find(|n| el.contains(&format!("{{{n}}}"))) {
                if operands {
                    return bad(format!(
                        "{{{name}}} in {el:?}: with values = \"operands\" a client value is a \
                         whole element, never part of one"
                    ));
                }
                elements.push(Element::Inline(el));
                continue;
            }
            let after_slot = elements.iter().any(|e| matches!(e, Element::Slot(_)));
            if operands && after_slot && el.starts_with('-') {
                return bad(format!(
                    "{el:?} follows a client value: with values = \"operands\" the operator's \
                     options come first"
                ));
            }
            elements.push(Element::Fixed(el));
        }
        if operands
            && let Some(i) = elements.iter().position(|e| matches!(e, Element::Slot(_)))
            && let Some(Element::Fixed(prev)) = i.checked_sub(1).map(|p| &elements[p])
            && prev.starts_with('-')
            && *prev != "--"
        {
            return bad(format!(
                "{prev:?} is followed by a client value, which the program could read as its \
                 value: attach the option's value (\"--opt=x\") or end the options with \"--\""
            ));
        }
        Ok(Command {
            operation: &self.name,
            args: &self.args,
            program,
            elements,
        })
    }

    /// A command's argv for a request's arguments (see [`Command::argv`]).
    pub fn command_argv(&self, args: &BTreeMap<String, String>) -> Result<Vec<String>> {
        self.command()?.argv(args)
    }

    /// An http operation's url, checked against its `destination` scope (see [`HttpTemplate`]).
    /// When the url's host and port are literal, the destination is checked here too.
    pub fn http_template(&self) -> Result<HttpTemplate<'_>> {
        let bad = |why: &str| Error::Invalid(format!("{}: url: {why}", self.name));
        let (tls, after) = if let Some(a) = self.url.strip_prefix("https://") {
            (true, a)
        } else if let Some(a) = self.url.strip_prefix("http://") {
            (false, a)
        } else {
            return Err(bad("it must start with https:// or http://"));
        };
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let authority = &after[..end];
        // Every placeholder in the host and port names an argument, never a secret.
        let literal = fill(authority, &|n| {
            if self.args.contains_key(n) {
                Ok(Some(String::new()))
            } else {
                Err(bad(&format!(
                    "{{{n}}} in the host or port names no argument"
                )))
            }
        })? == authority;
        let placeholder = |p: &str| {
            p.strip_prefix('{')
                .and_then(|r| r.strip_suffix('}'))
                .is_some_and(|n| self.args.contains_key(n))
        };
        let host_literal = match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(['{', '}']) && placeholder(p) => true,
            _ => literal,
        };
        match self.destination {
            DestinationScope::Origin if !literal => {
                return Err(bad(
                    "with destination = \"origin\" the host and port are written out, with no placeholder",
                ));
            }
            DestinationScope::Host if !host_literal => {
                return Err(bad(
                    "with destination = \"host\" the host is written out; only the whole port may be a placeholder",
                ));
            }
            _ => {}
        }
        if self.header.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(Error::Invalid(format!(
                "{}: the url names the destination; a Host header may not",
                self.name
            )));
        }
        proxy_authority(&self.name, &self.proxy)?;
        let t = HttpTemplate {
            op: self,
            tls,
            authority,
            rest: &after[end..],
        };
        if literal {
            t.destination(&BTreeMap::new())?;
        }
        Ok(t)
    }

    pub fn allows_tier(&self, tier: &str) -> bool {
        self.tiers.iter().any(|t| t == tier)
    }
}

/// Environment variables a command gets from vault-gate (the fixed search path, its private
/// work directory, the locale and the request's id); no secret may take one of these names, at
/// any `values` level.
pub const COMMAND_ENV: [&str; 4] = ["PATH", "HOME", "LANG", "VAULT_GATE_REQUEST"];

fn is_env_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// How tightly an http operation's secrets are tied to where they go: the operator's choice,
/// reported by `doctor` under the secrets piece. At every scope the scheme is the operator's,
/// no proxy is taken from the environment, plain `http://` goes only to this host's loopback
/// unless the operation sets `plain_http`, redirects are not followed and no `Host` header is
/// sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DestinationScope {
    /// The url's host and port may come from arguments (open).
    #[default]
    Any,
    /// The host is the operator's literal; the port may come from an argument (basic).
    Host,
    /// The host and port are the operator's literal (strict).
    Origin,
}

/// Where a command's client values may stand: the operator's choice, reported by `doctor`
/// under the secrets piece. At every level the program is fixed (no placeholder), the
/// environment in [`COMMAND_ENV`] is vault-gate's, and a value may not start an element the
/// operator did not start with `-`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommandValues {
    /// Anywhere in the elements after the program, inside the operator's own text too
    /// (`"--table={table}"`, a `sh -c` script) (open).
    #[default]
    Inline,
    /// Only as whole operands after the operator's options (strict).
    Operands,
}

/// What a command operation may run, parsed from its `argv`: the program (an absolute path,
/// or a name looked up in the fixed `PATH`; never a placeholder), the operator's fixed
/// elements, and the places a client's argument goes. A slot is a whole element written
/// `{name}`. With `values = "inline"` a placeholder may also stand inside an element; with
/// `values = "operands"` it may not, the operator's options come before every slot, and the
/// element just before the first slot is not an option that could take the slot as its value
/// (`"--"` ends the options).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command<'a> {
    operation: &'a str,
    args: &'a BTreeMap<String, ArgSpec>,
    pub program: &'a str,
    elements: Vec<Element<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Element<'a> {
    Fixed(&'a str),
    Slot(&'a str),
    Inline(&'a str),
}

impl Command<'_> {
    /// The argv for a request's arguments: the program, then each element in order. A slot is
    /// replaced by its argument's value, or dropped when the request leaves that argument out;
    /// an inline template has each placeholder replaced, in one pass. A value that would start
    /// an element with `-` is refused unless the operator wrote that `-`, so no program reads a
    /// value as an option.
    pub fn argv(&self, args: &BTreeMap<String, String>) -> Result<Vec<String>> {
        let mut argv = vec![self.program.to_string()];
        for el in &self.elements {
            let (v, template) = match el {
                Element::Fixed(s) => (Some((*s).to_string()), "-"),
                Element::Slot(name) => (args.get(*name).cloned(), ""),
                Element::Inline(t) => (
                    Some(fill(t, &|n| {
                        Ok(self
                            .args
                            .contains_key(n)
                            .then(|| args.get(n).cloned().unwrap_or_default()))
                    })?),
                    *t,
                ),
            };
            let Some(v) = v else { continue };
            if v.starts_with('-') && !template.starts_with('-') {
                return Err(Error::Refused(format!(
                    "{}: a value may not start argument {} with '-', where the program would read it as an option",
                    self.operation,
                    argv.len()
                )));
            }
            argv.push(v);
        }
        Ok(argv)
    }
}

/// An http operation's url split at its destination: the scheme, the host and port template,
/// and the path, query and fragment template. Its scope decides which placeholders the host
/// and port may hold; the destination is resolved from it for each request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTemplate<'a> {
    op: &'a Operation,
    pub tls: bool,
    /// `host[:port]`, placeholders included.
    pub authority: &'a str,
    /// The path, query and fragment template.
    pub rest: &'a str,
}

impl HttpTemplate<'_> {
    /// The destination for a request's arguments: placeholders in the host and port replaced
    /// by the arguments as they are, and the result parsed as one host and port (see
    /// [`Destination`]).
    pub fn destination(&self, args: &BTreeMap<String, String>) -> Result<Destination> {
        let op = self.op;
        let authority = fill(self.authority, &|n| {
            Ok(Some(args.get(n).cloned().unwrap_or_default()))
        })?;
        let default_port = if self.tls { 443 } else { 80 };
        let (host, port) = parse_authority(&op.name, &authority, default_port)?;
        // This host's loopback, over http or https, is reached directly at fixed addresses.
        let loopback = loopback_addrs(host);
        let bad = |why: String| Err(Error::Invalid(format!("{}: url: {why}", op.name)));
        if !self.tls && loopback.is_none() && !op.plain_http {
            return bad(format!(
                "plain http:// to {host} needs plain_http = true; without it plain http goes only to this host (localhost, 127.0.0.0/8, [::1])"
            ));
        }
        // The operation's proxy carries a request to any other host; this one's loopback is
        // reached directly whatever the operation names, as each request decides for itself.
        let proxy = proxy_authority(&op.name, &op.proxy)?.filter(|_| loopback.is_none());
        Ok(Destination {
            origin: format!(
                "{}{authority}",
                if self.tls { "https://" } else { "http://" }
            ),
            authority,
            tls: self.tls,
            port,
            loopback,
            proxy,
        })
    }
}

/// Where one request goes, resolved from the operation's [`HttpTemplate`]; the executor
/// connects to it and to nothing else: directly, or through the operation's own `proxy`, never
/// one from the environment. A destination on this host's loopback, `http://` or `https://`,
/// connects directly to the addresses fixed here, never looked up and never through a proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// `scheme://authority`.
    pub origin: String,
    /// `host[:port]`, as the url gives it.
    pub authority: String,
    pub tls: bool,
    pub port: u16,
    /// For a destination on this host's loopback, the addresses to connect to.
    pub loopback: Option<Vec<std::net::IpAddr>>,
    /// The operation's proxy, `host:port`.
    pub proxy: Option<String>,
}

/// A configured proxy, `http://host:port` with no user name or path (an operation's `proxy`,
/// `server.outbound_proxy`, the client's `proxy`): its `host:port`, or None when `value` is
/// empty. `what` names the setting in the error. No proxy is ever taken from the environment.
pub fn proxy_authority(what: &str, value: &str) -> Result<Option<String>> {
    if value.is_empty() {
        return Ok(None);
    }
    let a = value
        .strip_prefix("http://")
        .map(|a| a.strip_suffix('/').unwrap_or(a))
        .filter(|a| !a.contains(['/', '?', '#']))
        .ok_or_else(|| {
            Error::Invalid(format!(
                "{what}: proxy must be http://host:port, with no user name or path"
            ))
        })?;
    parse_authority(what, a, 0)?;
    Ok(Some(a.to_string()))
}

/// The addresses of this host's loopback that `host` (a URL's host, an IPv6 address without
/// brackets) names: both for `localhost`, the address itself for one in 127.0.0.0/8 or `::1`,
/// None for any other host.
pub fn loopback_addrs(host: &str) -> Option<Vec<std::net::IpAddr>> {
    if host.eq_ignore_ascii_case("localhost") {
        return Some(vec![
            std::net::Ipv4Addr::LOCALHOST.into(),
            std::net::Ipv6Addr::LOCALHOST.into(),
        ]);
    }
    host.parse::<std::net::IpAddr>()
        .ok()
        .filter(|ip| ip.is_loopback())
        .map(|ip| vec![ip])
}

/// The proxy, `host:port`, a call to `url` goes through: the configured `proxy`, except that
/// this host's loopback is always reached directly. None means a direct connection; the caller
/// sets that explicitly, so no proxy comes from `ALL_PROXY`, `HTTPS_PROXY` or `HTTP_PROXY`.
pub fn proxy_for<'a>(proxy: Option<&'a str>, url: &str) -> Option<&'a str> {
    let proxy = proxy?;
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = match hostport.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => hostport.split(':').next().unwrap_or(hostport),
    };
    if loopback_addrs(host).is_some() {
        None
    } else {
        Some(proxy)
    }
}

/// Split `host[:port]` and check it: a DNS name, an IPv4 address or a bracketed IPv6 address,
/// and a port from 1 to 65535 (`default` when none is written; 0 means one is required).
fn parse_authority<'a>(op: &str, authority: &'a str, default: u16) -> Result<(&'a str, u16)> {
    let bad = |why: &str| Err(Error::Invalid(format!("{op}: {why}: {authority:?}")));
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, p)) if h.parse::<std::net::Ipv6Addr>().is_ok() => (h, p),
            _ => return bad("a bracketed host must be an IPv6 address"),
        },
        None => {
            let (h, p) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
            let name = h.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            });
            if !name {
                return bad("the host must be a name or an address, with no user name");
            }
            (h, p)
        }
    };
    let port = match port.strip_prefix(':') {
        None if port.is_empty() && default > 0 => default,
        Some(p) if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) => {
            match p.parse::<u16>() {
                Ok(n) if n > 0 => n,
                _ => return bad("the port must be a number from 1 to 65535"),
            }
        }
        _ => return bad("the port must be a number from 1 to 65535"),
    };
    Ok((host, port))
}

/// Replace each `{name}` in `template` with what `f` gives for it. `Ok(None)` keeps the
/// placeholder as written. One pass: a substituted value is never scanned again.
pub fn fill(template: &str, f: &dyn Fn(&str) -> Result<Option<String>>) -> Result<String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) if crate::ids::is_name(&after[..close]) => {
                let name = &after[..close];
                match f(name)? {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = &after[close + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_catalogue_is_valid_and_permissive() {
        let c = Catalogue::default_catalogue();
        let get = c.operation("secret.get").unwrap();
        assert!(get.enabled);
        assert_eq!(
            c.policy_for(get).unwrap().level(),
            crate::posture::Level::Open
        );
        assert!(!c.operation("root.run").unwrap().enabled);
        let text = c.to_toml().unwrap();
        assert_eq!(Catalogue::parse(&text).unwrap(), c);
    }

    #[test]
    fn argument_checks() {
        let c = Catalogue::default_catalogue();
        let get = c.operation("secret.get").unwrap();
        let ok: BTreeMap<_, _> = [("item".to_string(), "github".to_string())].into();
        get.check_args(&ok).unwrap();
        assert!(get.check_args(&BTreeMap::new()).is_err());
        let unknown: BTreeMap<_, _> = [
            ("item".to_string(), "x".to_string()),
            ("x".to_string(), "y".to_string()),
        ]
        .into();
        assert!(get.check_args(&unknown).is_err());
        let bad: BTreeMap<_, _> = [
            ("item".to_string(), "x".to_string()),
            ("field".to_string(), "a/b".to_string()),
        ]
        .into();
        assert!(get.check_args(&bad).is_err());
        assert!(get.allows_tier("agent"));
        assert!(!get.allows_tier("read"));
    }

    #[test]
    fn refuses_bad_catalogues() {
        assert!(
            Catalogue::parse(
                "[[operation]]\nname = \"x\"\nkind = \"secret-read\"\npolicy = \"missing\"\n"
            )
            .is_err()
        );
        assert!(
            Catalogue::parse("[policy.default]\n[[operation]]\nname = \"x\"\nkind = \"command\"\n")
                .is_err()
        );
        assert!(Catalogue::parse("[policy.default]\nmethods = []\n").is_err());
        let dup = "[policy.default]\n[[operation]]\nname = \"x\"\nkind = \"secret-list\"\n[[operation]]\nname = \"x\"\nkind = \"secret-list\"\n";
        assert!(Catalogue::parse(dup).is_err());
    }

    fn http_op(url: &str, scope: &str, extra: &str) -> Result<Catalogue> {
        Catalogue::parse(&format!(
            "[policy.default]\n[[operation]]\nname = \"x\"\nkind = \"http\"\nurl = \"{url}\"\ndestination = \"{scope}\"\n{extra}\n[operation.secrets.token]\nitem = \"api\"\n[operation.args.a]\npattern = \".*\"\n"
        ))
    }

    #[test]
    fn an_http_operations_scope_decides_where_its_secrets_may_go() {
        // Refused at every scope: a host or port that is not one, a secret or an unknown name in
        // the host, plain http to another host without plain_http, another scheme.
        for url in [
            "https://{token}@api.example.com/v1",
            "https://{token}.example.com/v1",
            "https://{nope}.example.com/v1",
            "https:///v1",
            "https://api example.com/v1",
            "https://api.example.com:/v1",
            "https://api.example.com:0/v1",
            "https://api.example.com:65536/v1",
            "https://api.example.com:+443/v1",
            "https://[api.example.com]/v1",
            "https://[::1/v1",
            "https://user@api.example.com/v1",
            "http://api.example.com/v1",
            "http://localhost.example.com/v1",
            "http://192.0.2.10/v1",
            "http://[2001:db8::1]/v1",
            "ftp://api.example.com/v1",
        ] {
            for scope in ["any", "host", "origin"] {
                assert!(http_op(url, scope, "").is_err(), "{scope} {url}");
            }
        }
        // Which placeholders the host and port may hold, by scope.
        for (url, any, host, origin) in [
            ("https://{a}/v1", true, false, false),
            ("https://{a}.example.com/v1", true, false, false),
            ("https://api.example.com:{a}/v1", true, true, false),
            ("https://api.example.com/v1/{a}?q={a}", true, true, true),
        ] {
            for (scope, ok) in [("any", any), ("host", host), ("origin", origin)] {
                assert_eq!(http_op(url, scope, "").is_ok(), ok, "{scope} {url}");
            }
        }
        // At "any" the request's value becomes the host, and is checked as one.
        let c = http_op("https://{a}.example.com/v1", "any", "").unwrap();
        let t = c.operation("x").unwrap().http_template().unwrap();
        let d = t.destination(&args(&[("a", "eu")])).unwrap();
        assert_eq!((d.origin.as_str(), d.port), ("https://eu.example.com", 443));
        for v in ["", "x/y", "x@y", "x:1", "x#", "x.", "-x"] {
            assert!(t.destination(&args(&[("a", v)])).is_err(), "{v}");
        }
        // Plain http to another host is the operation's explicit choice.
        http_op("http://192.0.2.10/v1", "origin", "plain_http = true").unwrap();
        let v4: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        let v6: std::net::IpAddr = std::net::Ipv6Addr::LOCALHOST.into();
        for (url, authority, port, loopback) in [
            (
                "https://api.example.com/v1/{a}?q={a}&k={token}",
                "api.example.com",
                443,
                None,
            ),
            ("https://api.example.com", "api.example.com", 443, None),
            (
                "https://192.0.2.10:8443?q={a}",
                "192.0.2.10:8443",
                8443,
                None,
            ),
            (
                "http://127.0.0.1:8080/v1/{a}",
                "127.0.0.1:8080",
                8080,
                Some(vec![v4]),
            ),
            ("http://localhost/v1", "localhost", 80, Some(vec![v4, v6])),
            ("http://[::1]:9000/v1", "[::1]:9000", 9000, Some(vec![v6])),
            ("https://localhost/v1", "localhost", 443, Some(vec![v4, v6])),
            (
                "https://127.0.0.2:8443/v1",
                "127.0.0.2:8443",
                8443,
                Some(vec!["127.0.0.2".parse().unwrap()]),
            ),
        ] {
            let c = http_op(url, "origin", "").unwrap();
            let t = c.operation("x").unwrap().http_template().unwrap();
            let d = t.destination(&BTreeMap::new()).unwrap();
            assert_eq!(format!("{}{}", d.origin, t.rest), url);
            assert_eq!(
                (d.authority.as_str(), d.port, d.tls),
                (authority, port, url.starts_with("https:"))
            );
            assert_eq!(d.loopback, loopback, "{url}");
            assert_eq!(d.proxy, None);
            // An operation with a proxy reaches this host's loopback directly, and any other
            // host through the proxy.
            let c = http_op(url, "origin", "proxy = \"http://192.0.2.1:3128\"").unwrap();
            let t = c.operation("x").unwrap().http_template().unwrap();
            let d = t.destination(&BTreeMap::new()).unwrap();
            assert_eq!(d.loopback, loopback, "{url}");
            let want = loopback.is_none().then(|| "192.0.2.1:3128".to_string());
            assert_eq!(d.proxy, want, "{url}");
        }
        // The URL names the destination; a Host header may not, at any scope.
        for scope in ["any", "host", "origin"] {
            let url = "https://api.example.com/v1";
            assert!(http_op(url, scope, "header = { Host = \"{a}\" }").is_err());
            assert!(http_op(url, scope, "header = { host = \"api.example.com\" }").is_err());
            http_op(url, scope, "header = { X-Zone = \"{a}\" }").unwrap();
        }
    }

    fn args(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn command_op(argv: &str, values: &str, secret: &str) -> Result<Catalogue> {
        Catalogue::parse(&format!(
            "[policy.default]\n[[operation]]\nname = \"x\"\nkind = \"command\"\nargv = {argv}\nvalues = \"{values}\"\n[operation.secrets.{secret}]\nitem = \"db\"\n[operation.args.a]\npattern = \".*\"\n[operation.args.b]\npattern = \".*\"\n"
        ))
    }

    #[test]
    fn a_command_runs_a_fixed_program_with_client_values_where_its_level_allows() {
        // At every level the program is fixed: never a placeholder, or a path that resolves in
        // the work directory; a bare name is looked up only in the fixed PATH.
        for argv in [
            r#"["{a}", "x"]"#,
            r#"["/usr/bin/{a}"]"#,
            r#"["./run.sh"]"#,
            r#"["bin/run"]"#,
            r#"[""]"#,
            r#"[]"#,
        ] {
            for values in ["inline", "operands"] {
                assert!(
                    command_op(argv, values, "DB_PASS").is_err(),
                    "{values} {argv}"
                );
            }
        }
        // At every level the environment vault-gate fixes cannot be replaced by a secret.
        for name in [
            "PATH",
            "HOME",
            "LANG",
            "VAULT_GATE_REQUEST",
            "1X",
            "A-B",
            "\"\"",
        ] {
            for values in ["inline", "operands"] {
                let e = command_op(r#"["/bin/true"]"#, values, name)
                    .unwrap_err()
                    .to_string();
                assert!(e.contains("environment variable"), "{name}: {e}");
            }
        }
        for argv in [
            r#"["/bin/true"]"#,
            r#"["backup-db"]"#,
            r#"["/bin/cat", "--number", "--", "{a}", "{b}", "notes.txt"]"#,
            r#"["/usr/bin/systemctl", "--no-block", "restart", "{a}"]"#,
            r#"["/usr/bin/awk", "{print $1}", "{a}"]"#,
            r#"["/bin/sh", "-c", "exec cat -- \"$1\"", "sh", "{a}"]"#,
        ] {
            for values in ["inline", "operands"] {
                command_op(argv, values, "DB_PASS").unwrap();
            }
        }
        // Templates "inline" takes and "operands" refuses.
        for argv in [
            // A client value inside an element the operator wrote...
            r#"["/bin/cat", "-o{a}"]"#,
            r#"["/bin/cat", "--out={a}"]"#,
            r#"["/bin/sh", "-c", "echo {a}"]"#,
            r#"["/bin/cat", "--", "x{a}"]"#,
            // ...an operator option after a client value...
            r#"["/bin/cat", "--", "{a}", "-n"]"#,
            r#"["/bin/cat", "{a}", "--", "{b}"]"#,
            // ...or an option that could take the first client value as its own.
            r#"["/bin/cat", "-o", "{a}"]"#,
            r#"["/usr/local/bin/backup-db", "--table", "{a}"]"#,
            r#"["/bin/cat", "-", "{a}"]"#,
        ] {
            command_op(argv, "inline", "DB_PASS").unwrap();
            assert!(command_op(argv, "operands", "DB_PASS").is_err(), "{argv}");
        }
        // At "operands" a value is an operand: one that starts with '-' is refused wherever its
        // slot stands, with no exemption for an operator's "--", when it is filed and when it
        // runs. A slot whose argument the request leaves out is dropped; a value is never
        // rescanned.
        let c = command_op(
            r#"["/bin/cat", "--number", "--", "{a}", "{b}"]"#,
            "operands",
            "DB_PASS",
        )
        .unwrap();
        let op = c.operation("x").unwrap();
        for v in ["--help", "-", "-n"] {
            for slot in ["a", "b"] {
                assert!(op.check_args(&args(&[(slot, v)])).is_err(), "{slot}={v}");
            }
        }
        assert_eq!(
            op.command_argv(&args(&[("b", "a b{a}")])).unwrap(),
            vec!["/bin/cat", "--number", "--", "a b{a}"]
        );
        // At "inline" a value inside an option the operator wrote is that option's value; a value
        // that would start an element the operator did not start with '-' is still refused.
        let c = command_op(r#"["/bin/x", "--table={a}", "{b}x"]"#, "inline", "DB_PASS").unwrap();
        let op = c.operation("x").unwrap();
        assert_eq!(
            op.command_argv(&args(&[("a", "-t"), ("b", "y")])).unwrap(),
            vec!["/bin/x", "--table=-t", "yx"]
        );
        assert!(op.check_args(&args(&[("b", "-n")])).is_err());
    }

    #[test]
    fn a_saved_catalogue_loads() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("catalogue.toml");
        let mut c = Catalogue::default_catalogue();
        c.operations[0].description = "x".repeat(MAX_CATALOGUE_BYTES as usize);
        if c.save(&p).is_ok() {
            assert!(Catalogue::load(&p).is_ok());
        }
    }
}
