//! The DNS providers other than Cloudflare and RFC 2136, checked against stand-ins written from
//! each provider's published API documentation. Each stand-in is stateful, checks every request
//! vault-gate sends (method, path, headers, body, authentication, and for Route 53 the SigV4
//! signature) and answers as the documentation says, including pagination, rate limits and
//! errors. They are not the real services; docs/TLS-AND-DNS.md says what each check covers.
//!
//! The tests build each provider through `gate_net::dns::provider`, as the binary does, with
//! `dns.options.api_url` pointing at the stand-in.

mod common;
mod desec;
mod digitalocean;
mod duckdns;
mod gandi;
mod harness;
mod hetzner;
mod porkbun;
mod route53;
