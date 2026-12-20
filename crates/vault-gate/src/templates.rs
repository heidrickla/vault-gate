//! The files the installer writes besides config.toml and catalogue.toml: the systemd unit from
//! deploy/, its drop-ins, and the sudo rule for the root helper.

use std::path::Path;

pub const UNIT: &str = include_str!("../../../deploy/vault-gate.service");
pub const UNIT_NAME: &str = "vault-gate.service";
pub const SERVICE_USER: &str = "vault-gate";

/// The sandbox lines doctor expects in the unit (or its drop-ins).
pub const SANDBOX: &[&str] = &[
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "SystemCallFilter=@system-service",
];

/// The unit with its ExecStart pointing at `binary` and its writable state at `state_dir`.
pub fn unit(binary: &Path, state_dir: &Path) -> String {
    UNIT.replace(
        "ExecStart=/usr/bin/vault-gate serve",
        &format!("ExecStart={} serve", binary.display()),
    )
    .replace(
        "ReadWritePaths=/var/lib/vault-gate",
        &format!("ReadWritePaths={}", state_dir.display()),
    )
}

/// The drop-in that hands the unlock secret to the service as a systemd credential:
/// `LoadCredential` for a root-only file, `LoadCredentialEncrypted` for one encrypted to this
/// host with `systemd-creds encrypt`.
pub fn unlock_dropin(source: &Path, encrypted: bool) -> String {
    format!(
        "# Written by vault-gate setup: the vault's unlock secret as a systemd credential.\n[Service]\n{}=unlock:{}\n",
        if encrypted {
            "LoadCredentialEncrypted"
        } else {
            "LoadCredential"
        },
        source.display()
    )
}

/// The drop-in for root runs: sudo needs NoNewPrivileges off and the capabilities to change
/// user; the root helper, root without CAP_DAC_OVERRIDE inside the sandbox, needs
/// CAP_DAC_READ_SEARCH to read requests in the service's directory, and its own store writable.
pub fn root_runs_dropin(root_state: &Path) -> String {
    format!(
        "# Written by vault-gate setup because root runs are on. Remove this file and run\n# systemctl daemon-reload to turn the service's NoNewPrivileges back on.\n[Service]\nNoNewPrivileges=no\nCapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE CAP_DAC_READ_SEARCH\nReadWritePaths=-/run/sudo {}\n",
        root_state.display()
    )
}

/// The one sudo rule: the service user may run the root helper, and nothing else, as root.
pub fn sudoers_line(user: &str, helper: &Path) -> String {
    format!("{user} ALL=(root) NOPASSWD: {}", helper.display())
}

pub fn sudoers(user: &str, helper: &Path) -> String {
    format!(
        "# Written by vault-gate setup because root runs are on. The helper verifies every\n# approval itself before it runs anything.\n{}\n",
        sudoers_line(user, helper)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_carries_the_sandbox() {
        let u = unit(
            Path::new("/usr/local/bin/vault-gate"),
            Path::new("/var/lib/vault-gate"),
        );
        assert!(u.contains("ExecStart=/usr/local/bin/vault-gate serve\n"));
        assert!(u.contains("User=vault-gate\n"));
        assert!(u.contains("NoNewPrivileges=yes\n"));
        assert!(u.contains("ReadWritePaths=/var/lib/vault-gate\n"));
        for line in SANDBOX {
            assert!(u.lines().any(|l| l == *line), "missing {line}");
        }
    }

    #[test]
    fn the_docker_example_config_parses() {
        let c =
            gate_core::config::Config::parse(include_str!("../../../deploy/config.docker.toml"))
                .unwrap();
        assert_eq!(c.secrets.unlock, "file:/run/secrets/vault_unlock");
        assert!(!c.clients.localhost_open);
    }

    #[test]
    fn dropins_and_sudo_rule() {
        let d = root_runs_dropin(Path::new("/var/lib/vault-gate-root"));
        assert!(d.contains("NoNewPrivileges=no\n"));
        assert!(d.contains("ReadWritePaths=-/run/sudo /var/lib/vault-gate-root\n"));
        assert_eq!(
            unlock_dropin(Path::new("/etc/vault-gate/unlock.cred"), true)
                .lines()
                .last(),
            Some("LoadCredentialEncrypted=unlock:/etc/vault-gate/unlock.cred")
        );
        assert_eq!(
            sudoers_line("vault-gate", Path::new("/usr/local/sbin/vault-gate-root")),
            "vault-gate ALL=(root) NOPASSWD: /usr/local/sbin/vault-gate-root"
        );
    }
}
