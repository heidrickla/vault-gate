//! vault-gate's HTTP server: the client API, the approval pages, one-time enrollment links, the
//! setup page and the client registry. See docs/DESIGN.md and docs/API.md.
//!
//! The crate depends only on gate-core. Everything else (approver methods, the executor, the
//! root runner, notifications, TLS, the posture checks) is handed in through [`Deps`].

use std::sync::{Arc, RwLock};

use gate_core::audit::Audit;
use gate_core::catalogue::Catalogue;
use gate_core::challenge::Ledger;
use gate_core::config::Config;
use gate_core::plugin::{Executor, Method, Notice, RootRunner};
use gate_core::posture;
use gate_core::store::Store;

mod api;
mod app;
pub mod clients;
pub mod enroll;
pub mod html;
mod jsonfile;
mod listen;
mod pages;
mod setup;
mod source;

#[cfg(test)]
mod tests;

pub use enroll::{EnrollHooks, Grant, Links};
pub use gate_core::{Error, Result};
pub use listen::{StateOwner, own_state_dir, serve};

/// The key authorization for an ACME http-01 token, if one is pending.
pub type Http01Fn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
/// The client name a client certificate (DER) carries.
pub type CertNameFn = Arc<dyn Fn(&[u8]) -> Option<String> + Send + Sync>;

/// Everything the server needs from the rest of vault-gate.
pub struct Deps {
    pub cfg: Config,
    /// The catalogue; the binary may swap it in place when the file changes.
    pub catalogue: Arc<RwLock<Catalogue>>,
    pub store: Arc<Store>,
    pub audit: Arc<Audit>,
    /// The nonce ledger approvals are spent in (`cfg.paths.nonces()`).
    pub ledger: Arc<Ledger>,
    /// The approver methods, one per kind (gate-auth's `methods`).
    pub methods: Vec<Arc<dyn Method>>,
    /// Runs approved operations other than root runs.
    pub executor: Arc<dyn Executor>,
    /// The root helper's service side; None when root runs are off.
    pub root: Option<Arc<dyn RootRunner>>,
    /// Sends a notice to the configured channels without blocking.
    pub notify: Arc<dyn Fn(Notice) + Send + Sync>,
    /// The TLS configuration; None serves plain HTTP (loopback only unless
    /// `tls.source = "proxy"`).
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// The key authorization for an ACME http-01 token.
    pub http01: Http01Fn,
    /// The client name in a client certificate (DER), for mTLS clients.
    pub client_cert_name: CertNameFn,
    /// The posture report the setup page shows.
    pub posture: Arc<dyn Fn() -> posture::Report + Send + Sync>,
    /// One-time enrollment links (usually [`Links`] over `<state_dir>/enroll.json`).
    pub enroll: Arc<dyn EnrollHooks>,
    /// With `dns.pin` on: compares the approval host's records with the DNS pin, and fails when
    /// one changed or the records cannot be read. Every approval is refused while it fails.
    pub dns_pin: Option<DnsPinFn>,
}

/// The DNS pin check (see [`Deps::dns_pin`]).
pub type DnsPinFn = Arc<dyn Fn() -> gate_core::Result<()> + Send + Sync>;

/// Where enrollment links are kept.
pub fn enroll_path(cfg: &Config) -> std::path::PathBuf {
    cfg.paths.state_dir.join("enroll.json")
}

/// The unix socket `vault-gate ssh-entry` talks to.
pub fn socket_path(cfg: &Config) -> std::path::PathBuf {
    cfg.paths.state_dir.join("api.sock")
}

/// The header `vault-gate ssh-entry` names its client in. Only the unix socket trusts it.
pub const CLIENT_HEADER: &str = "x-vault-gate-client";
/// The header `vault-gate ssh-entry` names its client's registration in (`--id` of the forced
/// command), so a key line left behind by a removed client does not reach one added later under
/// its name.
pub const CLIENT_ID_HEADER: &str = "x-vault-gate-client-id";
