# vault-gate design

vault-gate stands between automated clients (AI agents, scripts, CI jobs) and a Vaultwarden or Bitwarden store. A client asks for an operation; a person approves it from a phone or browser with the authentication method that operation's policy names; vault-gate then performs the operation and hands back the result with secret values masked. Clients never hold the vault's master password, and a person sees every request before it runs.

It starts permissive so a first install works in minutes, and every piece can be tightened on its own later. `vault-gate doctor` shows where each piece stands and the one command that tightens it next.

## Concepts

| Term | Meaning |
|---|---|
| Operation | A named action in the catalogue: read a secret field, run a command template with secrets in its environment, call an HTTP API with a secret header, or run a script as root. |
| Client | An automated caller with an identity (an API token, an SSH key, or a client certificate) and a tier. |
| Tier | A label on a client (`read`, `agent`, `admin` by default) that the catalogue uses to say who may file which operation. |
| Request | One filed call of one operation with its arguments. It has a digest over its canonical bytes, and every approval signs or proves that digest. |
| Approver | A person who can approve. Each approver enrolls one or more authentication methods. |
| Policy | Per operation: which methods count, how many distinct approvers, how long a request waits, and whether an approval may be reused for a window. |
| Piece | One part of the deployment with its own posture level: network, tls, dns, approver-auth, client-auth, secrets, root-runs, notifications, audit, service. |
| Posture level | `open`, `basic` or `strict` for each piece. Defaults are `open`; `doctor` reports each piece's level and findings. |

## Request lifecycle

`pending` -> `approved` -> `running` -> `done` or `failed`. From `pending` a request can also become `rejected`, `withdrawn` (by its client) or `expired` (after the policy's TTL, 24 h by default). Each approval is spent once.

The request store is a directory with one directory per request: its record, `request.json`, written atomically under one lock, and its payload files in `payloads/`, a directory of their own, so no payload name can take the record's place or that of a file the record's owner keeps beside it (the root helper's launch record, result and output). The store is the one owner of this layout, for the service and the root helper alike. A record has two parts: what was filed (the request, its plan, its payload list), which never changes after filing, and its progress (state, approvals, outcome, delivery, reuse grant), which is bounded. The store admits a request only when its filed part leaves room for the largest progress any request can reach (`store::MAX_PROGRESS_BYTES`, out of 256 KiB in all), so every admitted request can finish its whole lifecycle. A full store prunes the oldest finished request whose output nobody is still waiting for; it never prunes an output that waits for collection, nor, until an hour past its delivery time, a root run's record that says the root helper keeps its output.

The digest is SHA-256 over a domain string (`vault-gate/request/v1`) and the canonical fields, each length-prefixed: request id, operation name, kind, client, created time, reason, host, the plan, the policy as filed, each argument, and the name, SHA-256 and size of every attached payload (script, files). An approval proof binds `(action, request id, digest, nonce, expiry)` (see `gate_core::challenge`), so an approval cannot be replayed onto another request or used to reject.

### The release plan

A request's plan (`gate_core::plan::Plan`) is everything that decides what an approval releases, resolved once when the request is filed: the operation's whole definition and its policy, the client's name, registration and tier, the arguments, and where it acts (for a vault operation the backend, server and account; for a root run the host, its SSH destination, that root runs are on, and the effective timeout). The request records the plan's hash and the policy. Every route that releases a request checks `Plan::release` (the plan resolved again now has the same hash) and, with `dns.pin` on, the DNS pin: a person's approval, an auto or reuse approval, the start of a run, and in the root helper its approval and its worker right before the script starts. When anything in the plan changed while a request waited, it can no longer be approved or run, even if some approvers already approved it; the client files it again and the approvers see the new version. A rejection releases nothing: it needs only a proof from a method of the policy the request was filed under.

A reuse window is a grant: when people's approvals meet a policy with `reuse`, the request records its plan hash, the approvals that made the quorum (each with what the approver held for the method at that moment, `Method::holders`), and a window timed from the approval that completed the quorum. A new request is reuse-approved only by a grant over the same plan whose window is open and whose approvers each still hold the same credentials.

### Delivery

A finished request's output is delivered once. The record owns its delivery: `ready` (with the time the delivery ends and who holds the output: this service process, or the root helper), `collected` or `expired`. The service keeps its outputs in memory and changes them only under the store's lock, once the record that says so is published: a run's output is kept only once its `ready` record is in place, and the collection that marks it `collected` is the one that takes it. A record is published once its new file is in place, also when only the directory's sync after the rename failed: every reader sees it from then on, so the output follows it (a crash that undoes such a record takes the process's memory with it). An empty output is an output: it is delivered as an empty string, and a missing one as null. One service process owns the state directory: it holds an exclusive lock on the directory for its life, taken before anything there changes, so a second `vault-gate serve` on the same directory stops at once with an error and changes nothing (it neither fails the first one's runs nor takes its socket). A run the store still says is running when the service starts was cut off with the process that ran it: it is marked failed, its output lost. A run that could not start (refused at its release, or its program not started) ends failed with no output, its outcome saying why. A run's verdict, done or failed, is the one whoever ran it gave, recorded as it is: the executor's for the service's runs, the helper's for root runs. The same step reads the client's registration from the registry, so a client removed while it waited collects nothing, and refuses an output whose time has passed. A record that says `ready` for a process that is gone reads as `lost`. A root run's output stays with the root helper until the service has recorded its collection and acknowledged it (see [ROOT-RUNS.md](ROOT-RUNS.md)).

## Catalogue

`/etc/vault-gate/catalogue.toml`. Each `[[operation]]` has:

- `name`, `description`
- `kind`: `secret-read`, `command`, `http`, `root-run`
- `tiers`: which client tiers may file it
- `policy`: the name of a `[policy.<name>]` table
- `secrets`: references `{ item = "...", field = "password" }` resolved from the store at run time, never shown to the client
- kind-specific fields (`argv` template for `command`, `url`/`method`/`header` for `http`, `host` for `root-run`)
- `args`: allowed arguments with a regex each

The default catalogue ships `secret.get` (any item and field, policy `default`), `secret.list` (item names only), and a disabled `root.run`.

## Policies

```toml
[policy.default]
methods = ["click"]      # any of these methods counts
approvals = 1            # distinct approvers needed; 2 or more needs methods that prove identity (not click)
ttl = "24h"              # pending lifetime
reuse = "none"           # or "15m": the same client, operation and arguments are auto-approved for the window
auto = false             # true approves with no person (logged); doctor flags it
```

`vault-gate policy set <name> --methods passkey,totp --approvals 2` changes one. An operation's policy can only be loosened by editing the file or with `--force`; `doctor` reports any policy weaker than the piece's level.

## Authentication methods (approvers)

Each method implements `gate_core::auth::Method`: start a challenge bound to a claim, verify a proof, enroll, and revoke. Approvers can hold several methods at once and switch which ones a policy accepts at any time, so the choice can follow their use: click on a home LAN at first, a passkey once the phone is set up, two approvers for root runs.

| Method | What the approver does | Level |
|---|---|---|
| `click` | presses Approve on the page; no login. Only from allowed networks. | open |
| `password` | enters a password (Argon2id hash). | basic |
| `totp` | enters a 6-digit code from an authenticator app (RFC 6238, SHA-1, 30 s, one step of skew, each code once). | basic |
| `passkey` | approves with a passkey (WebAuthn; phone, YubiKey, Windows Hello, a password manager). The WebAuthn challenge is the claim's digest, so the signature names the request. | strict |
| `ssh-sign` | signs the claim with an SSH key (`ssh-keygen -Y sign`) from a terminal; for approvers who live in a shell. | strict |

Enrollment: `vault-gate auth add <method> --approver <name>` in a terminal, or on the web setup page with a one-time enrollment link the CLI prints. `vault-gate auth list|remove`.

## Clients (agents)

| Transport | How a client authenticates | Level |
|---|---|---|
| HTTP API on localhost | nothing (localhost only) | open |
| HTTP API | bearer token per client (stored hashed) | basic |
| SSH forced command | an SSH key in `authorized_keys` with `command="'<binary>' --config '<config>' ssh-entry --client <name> --id <registration>"`, `restrict` | strict |
| HTTP API with mTLS | the client certificate vault-gate's client CA issued for that registration (bound by its SHA-256) | strict |

A client's name can be used again after it is removed, so the name is not the client: each registration has an immutable id, its credential is bound to that registration, and requests (with their results and reuse windows) belong to the registration that filed them.

The `vault-gate client` subcommand is the client side: `vault-gate client request secret.get item=github field=token --wait` prints the result. `vault-gate clients add <id> --tier agent --transport token|ssh|mtls` registers one and prints its token, its authorized_keys line or its certificate bundle.

## Secret backends

| Backend | How | Notes |
|---|---|---|
| `bw` | the Bitwarden CLI against a Vaultwarden or Bitwarden server, logged in as a dedicated account; the session stays unlocked in memory for `session_ttl` and is re-synced every `sync_age`. | default; works with any Vaultwarden |
| `bws` | Bitwarden Secrets Manager CLI with a machine-account access token | for Bitwarden cloud Secrets Manager |
| `file` | a TOML file of secrets, mode 0600 | for testing and first steps; doctor flags it |

The unlock secret's own storage is a posture choice: a 0600 file (`open`), a systemd credential encrypted to the host (`basic`), or typed at start and kept only in memory (`strict`).

## TLS and certificate authorities

| Source | How | Level |
|---|---|---|
| `self-signed` | vault-gate creates a local CA and a server certificate at first start and prints the CA's fingerprint; install the CA on the approver's phone or accept it once. | open |
| `files` | a certificate and key the user already has (e.g. from their reverse proxy or internal PKI); reloaded on change. | basic |
| `acme` | any ACME directory: Let's Encrypt (default), Let's Encrypt staging, ZeroSSL (with EAB), Buypass, Google Trust Services (with EAB), or a private ACME server such as smallstep step-ca, by `directory = "<url>"`. Challenges: `http-01`, `tls-alpn-01`, `dns-01`. | basic, strict with CAA pinning |
| behind a reverse proxy | vault-gate listens on plain HTTP on localhost and trusts one proxy's `X-Forwarded-For`; Caddy, nginx, Traefik examples in `deploy/`. | basic |

Strict TLS adds a CAA record pinned to the ACME account (`accounturi`, `validationmethods`), which `doctor` checks.

## DNS providers (for dns-01, CAA and the DNS check)

`[dns] provider = "<name>"` with that provider's credential reference (a vault item, so the DNS token is itself behind vault-gate). Providers: `cloudflare`, `route53`, `digitalocean`, `hetzner`, `desec`, `gandi`, `porkbun`, `duckdns`, `rfc2136` (TSIG; BIND, Knot, PowerDNS, Technitium), `acme-dns`, and `manual` (vault-gate prints the TXT record and waits for you to add it). Each implements `set_txt`, `clear_txt`, and optionally `get_records` for the DNS check (`dns` piece): strict DNS posture pins the approval hostname's A/AAAA and CAA records, with the aliases, addresses and effective CAA set its authoritative nameservers serve, and refuses approvals when they change.

## Notifications

When a request arrives, vault-gate can tell approvers, with a link to that request's approval page. Options: `ntfy` (self-hosted or ntfy.sh), `gotify`, `pushover`, `email` (SMTP), `matrix`, `discord`/`slack` webhook, a generic `webhook` (JSON POST), and `none`. A notification only carries the link and the operation name, never arguments or secrets. Several can be on at once.

## Root runs

Off by default. When enabled, a client files a bash script (and optional files) for a host (`local`, or a named SSH target). The approval page shows every byte. Verification of a root-run approval happens in the root helper (`vault-gate-root`, run through one sudo rule), which re-reads the request from its own root-owned copy, recomputes the digest, and verifies the proof against root's own copy of the approver store (`/var/lib/vault-gate-root/approvers.json`, outside the service's state directory, updated only by root: every `sudo vault-gate` change, and `vault-gate approvers trust` for credentials enrolled from a phone), so a compromised service cannot run anything as root. The script runs once with `bash -euo pipefail`, a timeout, and the last 4 MiB of output kept.

## Posture and doctor

`gate_core::posture` defines the pieces and a `check` per piece that returns its level and findings (each finding: severity, what, and the exact command that fixes or tightens it). `vault-gate doctor` prints a table and exits nonzero on any `error` finding; `--json` for scripts. `vault-gate tighten <piece>` makes one plan that moves the piece exactly one level, from a config edit or that piece's setup step, and applies it with setup's transaction. The web setup page (`/setup`, opened with the one-time setup token printed at first start) shows the same table.

| Piece | open | basic | strict |
|---|---|---|---|
| network | listens on all addresses, any source | allowed source networks set | allowed sources plus a dedicated bind address |
| tls | self-signed | files, proxy or ACME | ACME with CAA pin |
| dns | unchecked | hostname resolves to this host | pinned records checked at each approval |
| approver-auth | click allowed | password or TOTP required everywhere | passkey or ssh-sign required for root runs and admin operations |
| client-auth | localhost without token | tokens | SSH forced command or mTLS |
| secrets | file backend or any item readable | bw/bws with catalogue-scoped items | items named per operation, unlock secret not on disk in plain text |
| root-runs | off (counts as strict) or on with click | on with password/TOTP | on with passkey/ssh-sign and the root helper |
| notifications | none | one channel | one channel that carries no item names |
| audit | a log file | the log append-only (`chattr +a`) | also sent to a remote syslog |
| service | runs as root | its own user | its own user with the systemd sandbox in `deploy/` |

## Setup helpers

- `vault-gate setup`: an interactive wizard that walks the pieces in order, each skippable, writes `/etc/vault-gate/config.toml` and the catalogue, and finishes with `doctor`. Every prompt has a flag, so `vault-gate setup --non-interactive --tls acme --acme-directory letsencrypt --dns cloudflare ...` does the same in a script.
- `vault-gate doctor`, `vault-gate tighten <piece>`, `vault-gate setup-link`.
- `deploy/docker-compose.yml`: Vaultwarden and vault-gate together; `deploy/install.sh` for a systemd host; `deploy/caddy|nginx|traefik` examples.
- The web setup page.

## Crates

| Crate | Holds |
|---|---|
| `gate-core` | config schema and defaults, requests and their store, digests and claims, policies, the catalogue model, the audit log, the posture model, and the `Method`, `SecretBackend`, `DnsProvider`, `Executor` and `RootRunner` traits |
| `gate-auth` | the approver methods: click, password, totp, passkey, ssh-sign; the approver credential store |
| `gate-vault` | secret backends (bw, bws, file), masking, the `Executor` (secret-read, secret-list, command, http), the root helper (`RootRunner` on the service side, verification and the run on the root side) |
| `gate-net` | TLS sources (vault-gate's own CA, files, ACME with any directory and challenge), client certificates for mTLS, DNS providers |
| `gate-notify` | notification channels, the one retry policy for their failures, and each channel's last-delivery record |
| `gate-server` | the HTTP server: approval pages, the client API, the setup page, the client registry |
| `vault-gate` | the binary: serve, setup, doctor, tighten, auth, clients, policy, client, ssh-entry, root helper entry |
