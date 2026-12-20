# Changelog

## [0.1.0] - Unreleased

The first release.

- Operations: read one field of one item, list item names, run a command with secrets in its environment, call an HTTP API with a secret header, and run an approved bash script as root through a separate root helper.
- Approvals by click, password, TOTP, passkey or SSH signature, from one or several approvers, with policies per operation, time limits and an optional reuse window; enrollment links for phones and browsers.
- Clients on the host, by token, by SSH forced command or by client certificate.
- Secrets from Vaultwarden or Bitwarden through `bw`, Bitwarden Secrets Manager through `bws`, or a test file.
- Certificates from its own CA, your files, ACME (http-01, tls-alpn-01, or dns-01 through ten DNS providers or by hand), or a reverse proxy; an optional DNS pin that refuses approvals when the approval hostname's records change.
- Notifications through ntfy, Gotify, Pushover, email, Matrix, Discord, Slack or a webhook.
- A hash-chained audit log, optionally append-only and sent to syslog.
- `vault-gate setup`, a guided installer that shows every change before it makes one; `doctor`, which shows each piece's level and the command that tightens it; and `tighten`.
- A Debian package, an Arch `PKGBUILD`, static release binaries for x86-64 and aarch64 with `install.sh`, and Docker Compose with Vaultwarden.
