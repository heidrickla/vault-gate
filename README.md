# vault-gate

A person approves what automated clients do with a Vaultwarden or Bitwarden vault. An AI agent, script or CI job asks for a secret, a command run with secrets, or a root script; vault-gate sends the request to an approver's phone or browser, and runs it only after the approval its policy requires. Clients never hold the vault's master password.

<img src="docs/images/approval.png" alt="The approval page on a phone: the request's operation, client, reason and arguments, then the approver, method and the Approve and Reject buttons" width="320">

## Install

On a Linux host with systemd, read the installer, then run it:

```sh
curl -fsSLO https://github.com/heidrickla/vault-gate/releases/latest/download/install.sh
sudo sh install.sh
```

It downloads the release, checks its SHA-256, installs `vault-gate` and starts the guided installer, which asks a few questions, shows every file and command it will change, and changes nothing until you confirm. The `.deb` (Debian, Ubuntu), the Arch `PKGBUILD` in `packaging/arch/`, and a Docker Compose file that runs Vaultwarden next to vault-gate are the other ways in; a package installs the program and the service unit and leaves the service off until you run `sudo vault-gate setup`. See [docs/SETUP.md](docs/SETUP.md).

## A first request

```sh
vault-gate client request secret.get item=github field=token --reason "deploy the site" --wait
```

The approver gets the request on their phone, sees who asked, for what and why, and approves it; the command prints the value. A root script goes the same way and the approver reads every byte before it runs:

```sh
vault-gate client request root.run --script ./rotate-logs.sh --reason "logs filled /var" --wait
```

## What it does

- Operations: read one field of one item, list item names, run a command with secrets in its environment, call an HTTP API with a secret header, and run a bash script as root. Each one is named in a catalogue with the policy that guards it.
- Approvals: click, password, TOTP, passkey or SSH signature, one or several approvers, with a time limit and an optional reuse window.
- Clients: programs on the host, tokens, SSH forced commands or client certificates.
- Certificates: its own CA, your files, ACME (Let's Encrypt, ZeroSSL, Buypass, Google, step-ca) with http-01, tls-alpn-01 or dns-01 through ten DNS providers or by hand, or a reverse proxy.
- Notifications: ntfy, Gotify, Pushover, email, Matrix, Discord, Slack or a webhook.
- An audit log where every line carries the hash of the line before it.

It starts permissive so the first request works in minutes. `sudo vault-gate doctor` shows each piece's level (open, basic or strict) and the command that tightens it; [docs/HARDENING.md](docs/HARDENING.md) explains the levels.

## Requirements

- Linux with systemd (or Docker).
- A Vaultwarden or Bitwarden account made for vault-gate, and the Bitwarden CLI (`bw`), or a Bitwarden Secrets Manager machine account and `bws`. A test file backend needs neither.
- An address approvers' phones or browsers can reach.
- sudo, only if root runs are turned on.

## Documentation

- [docs/SETUP.md](docs/SETUP.md): install, the guided installer step by step, Docker, reverse proxies.
- [docs/HARDENING.md](docs/HARDENING.md): the three levels of each piece and how to move up.
- [docs/AUTH.md](docs/AUTH.md): approval methods, approvers and policies.
- [docs/SECRETS.md](docs/SECRETS.md): the Vaultwarden, Bitwarden and Secrets Manager backends and the catalogue.
- [docs/ROOT-RUNS.md](docs/ROOT-RUNS.md): approved root scripts and the root helper.
- [docs/TLS-AND-DNS.md](docs/TLS-AND-DNS.md): certificates, ACME, DNS providers and the DNS pin.
- [docs/NOTIFICATIONS.md](docs/NOTIFICATIONS.md): telling approvers a request is waiting.
- [docs/API.md](docs/API.md): the client API.
- [docs/DESIGN.md](docs/DESIGN.md): how it works and why.
- [docs/development.md](docs/development.md): building, testing and packaging.
- `vault-gate --help` and `vault-gate <command> --help`.

Changes are in [CHANGELOG.md](CHANGELOG.md); report a vulnerability as [SECURITY.md](SECURITY.md) describes.

License: [MIT](LICENSE).
