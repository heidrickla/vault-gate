# Hardening vault-gate

vault-gate starts permissive so a first install works in minutes. Each part of the deployment, a piece, has its own level: `open`, `basic` or `strict`. You tighten one piece at a time, when you are ready for it, and the others keep working.

```sh
sudo vault-gate doctor          # every piece's level, what is wrong, and the command that fixes it
sudo vault-gate tighten <piece> # move one piece up one level
```

`doctor` exits with status 1 when any finding is an error, so it also works in a monitoring check (`vault-gate doctor --json` for scripts). `tighten` shows the choices for the next level, asks what it needs, shows the difference it will make to `config.toml` and `catalogue.toml`, and changes nothing until you confirm. Choices that need files, a unit or a secret run the matching step of `sudo vault-gate setup`. Every change is written to the audit log: the record is the last step before the change is kept, and a change whose record cannot be written is undone.

`tighten` starts from the level `doctor` measures, the unit's sandbox included, and moves a piece exactly one level. It offers only changes that land on the next level (from open, approver-auth offers a password or TOTP, not a passkey). Every choice becomes one plan, the kind setup applies: an edit of `config.toml` or `catalogue.toml` together with what follows from it on the host, or the plan of a setup step. Before anything is written it refuses a plan that would leave the piece short of the next level or past it, or that would move another piece too (ACME with dns-01 from open would also set a DNS provider: tighten dns first). The plan is applied as one transaction, as setup applies its own (see [SETUP.md](SETUP.md)): a running service is restarted and must answer `/healthz` at the address the new configuration listens on, a client transport the change turns on must let a client through, and the levels are measured again, all before the change is kept. When any of that fails, everything is put back and the service is returned to its earlier state, and the error says whether it answered again.

## The levels

This table is generated from the same rules `doctor` uses; a test keeps the two in step.

| Piece | open | basic | strict | Move up |
|---|---|---|---|---|
| network | no `allowed_sources`: any address can connect | `allowed_sources` set, listening on all addresses | `allowed_sources` set and listening on one address | `sudo vault-gate tighten network` |
| tls | vault-gate's own CA | certificate files, a reverse proxy, or ACME | ACME with a CAA record pinned to the account | `sudo vault-gate tighten tls` |
| dns | no DNS provider | a DNS provider (including manual) | the approval host's records pinned (`dns.pin`) | `sudo vault-gate tighten dns` |
| approver-auth | a policy in use accepts click, or approves automatically | every policy in use needs a password or TOTP at least | every policy in use needs a passkey or an SSH signature | `sudo vault-gate tighten approver-auth` |
| client-auth | programs on this host need no token | every client needs a token | tokens off: SSH forced commands or client certificates only | `sudo vault-gate tighten client-auth` |
| secrets | the test file backend, an operation lets clients name any item, an http operation takes its host from arguments or sends plain http to another host, or a command takes client values inside its own elements | bw or bws, items named per operation, each http host written out, unlock secret in a file | as basic, with each http origin written out, command values only as whole operands, and the unlock secret encrypted to the host or typed at start | `sudo vault-gate tighten secrets` |
| root-runs | on, approved with a click | on, approved with a password or TOTP | off, or on and approved with a passkey or an SSH signature | `sudo vault-gate tighten root-runs` |
| notifications | none | a channel, with operation and client names | channels that leave operation and client names out | `sudo vault-gate tighten notifications` |
| audit | a log file | the log append-only (`chattr +a`) | append-only and also sent to a remote syslog | `sudo vault-gate tighten audit` |
| service | runs as root | runs as its own account | its own account in the systemd sandbox from `deploy/` | `sudo vault-gate tighten service` |

A piece at `strict` has nothing left to tighten; `tighten` says so. Root runs that are off count as strict.

## A sensible order

1. service: the installer already runs vault-gate as its own account in the sandbox, so this is usually strict from the start.
2. secrets: move from the test file to your vault, then name the items each operation may read.
3. approver-auth: enroll a password, TOTP or passkey for each approver, then require it.
4. client-auth: give each client a token, then require tokens on localhost too.
5. network: limit the source networks to the ones approvers and clients use.
6. tls: a certificate the phone trusts without installing a CA, which passkeys prefer.
7. audit, notifications, dns: as your setup grows.

## network

- open: vault-gate listens on every address and accepts any source.
- basic: `server.allowed_sources` lists the networks (CIDR) that may reach the approval pages and the client API. `tighten network` asks for them and keeps `127.0.0.1/32` and `::1/128` so programs on the host still reach it.
- strict: as basic, and vault-gate listens on one address instead of all (`server.listen`). `tighten network` asks for the address and keeps loopback on the same port, so programs on this host still reach `https://localhost:<port>` and still count as this host.

Behind a reverse proxy, vault-gate listens on `127.0.0.1` only and takes the client address from the one proxy named in `server.trusted_proxy`.

Going out, vault-gate never uses a proxy from its environment (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`): ACME, the DNS providers, notifications and the `bw` and `bws` CLIs connect directly, or through the one proxy `server.outbound_proxy` names, and this host's loopback always directly. An `http` operation uses only the `proxy` it names itself. `doctor` shows the outbound proxy in the network line.

## tls

- open: vault-gate creates its own CA at first start. Each approver trusts that CA once on their phone or browser. Compare the fingerprint `setup` prints with the one the device shows before trusting it.
- basic: one of
  - certificate files you already have (from your own CA or a reverse proxy); vault-gate reloads them when they change;
  - ACME from Let's Encrypt, ZeroSSL, Buypass, Google Trust Services, or any ACME directory URL such as a private step-ca, with the http-01, tls-alpn-01 or dns-01 challenge;
  - a reverse proxy (Caddy, nginx, Traefik) that holds the certificate; the examples are in `deploy/`.
- strict: ACME with a CAA record pinned to vault-gate's ACME account, so no other account or CA can issue for the name. This needs a DNS provider that can write CAA records (not `manual`, `duckdns` or `acme-dns`).

`tighten tls` runs setup's certificate step from open. From basic it runs the certificate step when the certificate is not ACME yet, then sets `tls.acme.caa_pin`.

## dns

- open: no DNS provider.
- basic: a DNS provider for dns-01 challenges, CAA records and the DNS check: Cloudflare, Route 53, DigitalOcean, Hetzner, deSEC, Gandi, Porkbun, Duck DNS, RFC 2136 (BIND, Knot, PowerDNS, Technitium), acme-dns, or manual. The provider's credential is an item in your vault, so it too is reached only through vault-gate.
- strict: `dns.pin`: vault-gate records the approval host's A, AAAA and CAA records, and the aliases, addresses and CAA set its nameservers serve for it, and releases nothing while any of them differ or cannot be read: no approval, no auto or reuse approval, no run. `doctor` reports a changed record as an error.

## approver-auth

The level is the weakest policy any enabled operation uses.

- open: a policy accepts `click` (press Approve, no login, only from allowed networks), or approves automatically (`auto = true`, which `doctor` always flags).
- basic: every policy in use needs a password or a TOTP code at least.
- strict: every policy in use needs a passkey or an SSH signature, which sign the exact request.

Enroll before you require: `sudo vault-gate auth add totp --approver alice` shows a QR code and asks for a first code; `sudo vault-gate auth add passkey --approver alice` prints a one-time link to open on the phone. Then `sudo vault-gate tighten approver-auth`, or set one policy yourself:

```sh
sudo vault-gate policy set default --methods passkey,totp
sudo vault-gate policy set root --methods passkey,ssh-sign --approvals 2
```

`policy set` refuses a change that loosens a policy (a weaker method, fewer approvers, a longer wait or reuse window, or `--auto`) unless you add `--force`, and writes every change to the audit log. `doctor` reports a policy that names a method nobody has enrolled, once per policy, naming the operations that use it.

## client-auth

- open: programs on the vault-gate host file requests without a token, as the client `local` with tier `agent`.
- basic: every client has its own token (`sudo vault-gate clients add ci --tier agent` prints it once). `tighten client-auth` turns `clients.localhost_open` off.
- strict: tokens off; clients use an SSH forced command (`sudo vault-gate clients add ci --transport ssh --ssh-key ci.pub` prints the `authorized_keys` line) or a client certificate (`--transport mtls --out <dir>`). `tighten client-auth` turns tokens off only when a client of the new transport can get in: for SSH, a registered client whose line, exactly as `clients add` prints it for this binary and configuration, is in the vault-gate account's `~/.ssh/authorized_keys`; for certificates, a registered certificate client, and vault-gate serving TLS itself (behind a reverse proxy no client certificate reaches it, so only SSH is offered there). The service must be running; after the restart a request through the new transport must get through before tokens are off. For certificates that is a certificate issued for the check and removed after it. For SSH it is a real login through this host's sshd (at the first address `sshd -T` says it listens on, loopback for every address): a key pair and a client made for the check, its line exactly as `clients add` prints it put in the account's `authorized_keys` beside the installed clients' lines, and a status call through the forced command that the service answers. So sshd's view of the account (`AllowUsers`, a locked account, `StrictModes` on `~/.ssh` and the file), the login shell, the forced command and the service socket are all checked as a client meets them. The key, the client and the line are removed after the login, and by the undo when the run stops part way. Without an SSH server or the `ssh` client on the host the check cannot run, and the SSH-only step is refused with that reason; install OpenSSH first. For SSH it also gives the vault-gate account the login shell `/bin/sh` (setup creates the account with `nologin`, which cannot run the forced command; the key's `restrict,command=` line is all it can run), and puts the old shell back if the change is undone. `doctor` reports SSH clients on an account whose shell refuses the command.

From open, `tighten client-auth` makes programs on this host need a token. It refuses unless a token client is registered, and after the restart a token issued for the check and removed after it must get through. Behind a reverse proxy on this host the check says, in `X-Forwarded-For`, that it comes from this host, as the proxy would.

## secrets

- open: the test file backend, an operation that lets clients name any item (the default `secret.get` takes an `item` argument), an http operation at `destination = "any"` (its host may come from arguments) or with `plain_http = true`, or a command at `values = "inline"` (client values may stand inside its own elements). These are the defaults for a new http or command operation.
- basic: the `bw` CLI against Vaultwarden or Bitwarden as a dedicated account (or `bws` with a machine-account token), with the items each operation reads named in `catalogue.toml` instead of an `item` argument, every http operation at `destination = "host"` or stricter, and the unlock secret in a root-only file handed to the service at start.
- strict: as basic, with every http operation at `destination = "origin"`, every command at `values = "operands"`, and the unlock secret encrypted to this host with `systemd-creds encrypt`, or typed at each start and kept only in memory.

`tighten secrets` runs setup's vault step. Naming the items is an edit of `catalogue.toml`: give each `secret-read` operation `secrets = { value = { item = "github", field = "token" } }` and remove its `item` argument. Its other choice moves each http operation one scope up (and turns `plain_http` off) and each command to `values = "operands"`; the catalogue's checks then name any operation whose `url` or `argv` does not fit, for you to rewrite. See [SECRETS.md](SECRETS.md#the-catalogues-secrets-map) for what each level allows. Use an account made for vault-gate that holds only what clients may ask for.

## root-runs

Off by default, which counts as strict. When they are on, a client files a bash script and an approver sees every byte before it runs as root, through one sudo rule for the root helper. The helper checks each approval itself against root's own copy of the approvers in `/var/lib/vault-gate-root`, outside the service's state directory, so a compromised service cannot run anything as root. Changes made with `sudo vault-gate` reach that copy at once; a credential an approver enrolls from a phone or browser counts for root runs only after `sudo vault-gate approvers trust`.

- open: on, approved with a click.
- basic: on, approved with a password or TOTP.
- strict: on and approved with a passkey or an SSH signature, or off.

`tighten root-runs` changes the `root` policy's methods or turns root runs off. Turning them off also removes the sudo rule and the drop-in that lifts the sandbox for them, as setup's root-runs step does, once the root helper holds nothing to settle: while a run it started has not ended or an output waits for collection, they stay so the helper can still settle it, and `sudo vault-gate setup --piece root-runs` removes them later (see [ROOT-RUNS.md](ROOT-RUNS.md#turning-root-runs-off)). A change to another piece leaves the root-run operations' own on and off settings as they are. Requiring two approvers: `sudo vault-gate policy set root --approvals 2`, once the policy no longer accepts click (a click proves no identity, so it cannot stand for one of two people).

## notifications

- open: approvers learn of a request only by opening the page.
- basic: a channel tells them, with a link: ntfy, Gotify, Pushover, email, Matrix, Discord, Slack or a webhook. A message carries the link, and the operation and client names; never arguments or secrets.
- strict: every channel leaves the operation and client names out too (`include_operation = false`).

`sudo vault-gate notify test` sends a test message on each channel.

## audit

- open: the log at `/var/lib/vault-gate/audit.log`, one JSON record per line, each carrying the hash of the record before it. The service and the CLI append under a lock on the file, so records written at the same moment still form one chain. The root helper keeps its own chain the same way, `/var/lib/vault-gate-root/audit.log`, and it is a log of record too while root runs are on or the log exists, also after root runs are turned off: `audit verify` and `doctor` check it, and at strict its records go to syslog like the main log's.
- basic: the log and its head file are append-only (`chattr +a`), so even root must remove the attribute before editing them. `doctor` checks the attribute with `lsattr`. When either file does not exist yet, the change's run makes both first with a record saying the log is being made append-only, for the service account, so `chattr +a` finds them.
- strict: each record is also sent to a remote syslog server (`audit.syslog = "udp://192.0.2.20:514"`, or `tcp://`). Each line goes out as it is written, as an RFC 5424 message (facility authpriv, app name `vault-gate`, message id `audit`, the JSON record as its text; over TCP framed by octet counting). Lines go out in the order the file holds them, because each is sent before the lock on the file is released; an unreachable server therefore delays each record by the send timeout, two seconds a try. The file stays the log of record: when the server cannot be reached the record is still written, and the failure is logged to the journal.

Each record also appends the chain's head, its sequence number, the hash of its line and where the line ends, to `audit.log.head`, under the same lock. `sudo vault-gate audit verify` checks the hash chain, that the log ends where the newest head line says and that it begins with the record the first head line names, so a removed or edited line anywhere, including the newest records cut off the end, is reported, and so is a log begun again under an old head file; `doctor` runs the same check on every chain and reports a failure as an error. `sudo vault-gate audit tail -n 50` shows recent records.

The chain survives a stop at any point. A new log appears with its first record already in it (written under a temporary name and linked into place), and its first head line follows the same way; a log whose single record has no head yet is what a stop between the two leaves, and the next record finishes it. A head one record behind the log is accepted, since a stop between the record and its head leaves exactly that. A stop partway through a line leaves part of it; the next record ends that line and carries the SHA-256 of everything since the record before (`gap`), so the chain links record to record through it. A line no record accounts for breaks the chain from there on.

The log has no size limit: a writer reads only what follows the newest head line, and `verify` and `tail` read the log a line at a time. One record is at most 1 MiB.

What the head cannot catch: someone who rewrites the log and the head together, consistently. Without `chattr +a` the service account can do that; with it, only root can, after removing the attribute. Root on the host can also replace both with any history it likes. The remote syslog copy at strict is the record that survives both; compare it with the file when root on the host is in doubt.

## service

- open: vault-gate runs as root.
- basic: it runs as its own account, `vault-gate`.
- strict: its own account in the systemd sandbox of `deploy/vault-gate.service`: `ProtectSystem=strict` with only the state directory writable, `ProtectHome`, `PrivateTmp`, `NoNewPrivileges`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` and `SystemCallFilter=@system-service`. `doctor` checks each of these lines in the unit and its drop-ins.

When root runs are on, setup adds a drop-in, `/etc/systemd/system/vault-gate.service.d/root-runs.conf`, that turns `NoNewPrivileges` off and allows the capabilities sudo needs, so the service can start the root helper. Turning root runs off removes it once the root helper holds nothing to settle. With root runs off, `doctor` notes that the drop-in stays while the helper still holds something to settle, and warns once it holds nothing, pointing to `sudo vault-gate setup --piece root-runs` to remove it.

## Files and permissions

| Path | Owner | Mode | Holds |
|---|---|---|---|
| `/etc/vault-gate` | root:vault-gate | 0755 | the configuration directory; open so programs on the host can read `ca.crt` |
| `/etc/vault-gate/ca.crt` | root:root | 0644 | a public copy of vault-gate's own CA certificate, for clients |
| `/etc/vault-gate/config.toml` | root:vault-gate | 0640 | the configuration |
| `/etc/vault-gate/catalogue.toml` | root:vault-gate | 0640 | operations and policies |
| `/etc/vault-gate/unlock` | root:root | 0600 | the vault's unlock secret (root-only file choice) |
| `/etc/vault-gate/unlock.cred` | root:root | 0600 | the same, encrypted to this host (systemd credential choice) |
| `/var/lib/vault-gate` | vault-gate:vault-gate | 0750 | requests, credentials, certificates, the audit log |
| `/var/lib/vault-gate/approvers.json` | vault-gate:vault-gate | 0640 | approvers' credentials, as the service uses them |
| `/var/lib/vault-gate-root` | root:root | 0700 | the root helper's own copies of root-run requests, and `approvers.json`, root's copy of the approvers |
| `/etc/sudoers.d/vault-gate` | root:root | 0440 | the one sudo rule, only when root runs are on |

`doctor` reports each of these when its owner or mode is wider than shown, with the `chown` or `chmod` that fixes it.
