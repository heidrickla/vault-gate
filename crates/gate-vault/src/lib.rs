//! vault-gate's secret side: the secret backends (`bw`, `bws`, `file`), masking, the executor
//! for approved operations, and root runs (the service's `SudoRootRunner` and the root helper's
//! `helper_main`). See docs/SECRETS.md and docs/ROOT-RUNS.md.

use std::sync::Arc;

use gate_core::Result;
use gate_core::config::{Config, SecretBackendKind};
use gate_core::plugin::SecretBackend;

mod bounded;
pub mod bw;
pub mod bws;
pub mod cli;
pub mod exec;
pub mod file;
pub mod mask;
pub mod root;
pub mod scratch;
pub mod unlock;

pub use bw::BwBackend;
pub use bws::BwsBackend;
pub use cli::VaultCli;
pub use exec::LocalExecutor;
pub use file::FileBackend;
pub use mask::mask;
pub use root::{RootDir, SudoRootRunner, helper_main};
pub use scratch::Scratch;
pub use unlock::set_prompted_secret;

/// The configured secret backend. Nothing is contacted here: the first `get`, `list` or
/// `check` logs in and unlocks.
pub fn backend(cfg: &Config) -> Result<Arc<dyn SecretBackend>> {
    Ok(match cfg.secrets.backend {
        SecretBackendKind::Bw => Arc::new(BwBackend::new(cfg)?),
        SecretBackendKind::Bws => Arc::new(BwsBackend::new(cfg)?),
        SecretBackendKind::File => Arc::new(FileBackend::new(cfg)),
    })
}

/// The configured secret backend for a command outside the service: a vault CLI keeps its data
/// in `scratch` (see [`Scratch`]), never in the service's `state_dir`.
pub fn backend_in(cfg: &Config, scratch: Arc<Scratch>) -> Result<Arc<dyn SecretBackend>> {
    use cli::Kind;
    Ok(match cfg.secrets.backend {
        SecretBackendKind::Bw => Arc::new(BwBackend::with_cli(
            cfg,
            VaultCli::in_scratch(cfg, Kind::Bw, scratch)?,
        )?),
        SecretBackendKind::Bws => Arc::new(BwsBackend::with_cli(
            cfg,
            VaultCli::in_scratch(cfg, Kind::Bws, scratch)?,
        )?),
        SecretBackendKind::File => Arc::new(FileBackend::new(cfg)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_by_config() {
        let mut cfg = Config::default();
        assert_eq!(backend(&cfg).unwrap().name(), "bw");
        cfg.secrets.backend = SecretBackendKind::Bws;
        assert_eq!(backend(&cfg).unwrap().name(), "bws");
        cfg.secrets.backend = SecretBackendKind::File;
        assert_eq!(backend(&cfg).unwrap().name(), "file");
        cfg.secrets.backend = SecretBackendKind::Bw;
        cfg.secrets.unlock = "nonsense".into();
        assert!(backend(&cfg).is_err());
    }
}
