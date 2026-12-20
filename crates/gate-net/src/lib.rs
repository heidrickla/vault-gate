//! vault-gate's network pieces: where the server's TLS certificate comes from (its own CA, files
//! the user already has, or any ACME directory), the client CA that issues mTLS certificates to
//! automated clients, and the DNS providers used for ACME dns-01, CAA pinning and the DNS pin.
//! docs/TLS-AND-DNS.md is the user's guide; docs/DESIGN.md has the overall model.
//!
//! Everything here is blocking. ACME runs on a private single-thread runtime inside the
//! maintenance thread, so callers never need an async context.

pub mod dns;
pub mod pki;
pub mod tls;

mod acme;
mod certs;
mod http;
#[cfg(test)]
mod mock;

use std::sync::Arc;

use gate_core::Error;

/// The one rustls crypto provider vault-gate uses, for the server, the client verifier and every
/// outgoing connection.
pub(crate) fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub(crate) fn invalid(what: impl std::fmt::Display) -> Error {
    Error::Invalid(what.to_string())
}
