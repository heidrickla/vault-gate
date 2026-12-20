# Set up vault-gate

vault-gate runs on a Linux host with systemd, next to or in front of your Vaultwarden or Bitwarden vault. The guided installer asks a few questions, shows everything it will change, and changes nothing until you confirm. It starts permissive (one click to approve, programs on the host need no token) so a first request works in minutes; [HARDENING.md](HARDENING.md) shows how to tighten each piece later.

- On a systemd host: [install](#install), then [run the installer](#run-the-installer).
- With Docker: [Vaultwarden and vault-gate together](#docker).
- Behind Caddy, nginx or Traefik: [reverse proxy](#behind-a-reverse-proxy).

## Requirements

| What | Why |
|---|---|
| Linux with systemd | the service, its sandbox, and `systemd-creds` for an encrypted unlock secret |
| sudo | only when root runs are on: the one rule for the root helper |
| The Bitwarden CLI (`bw`) | for the Vaultwarden or Bitwarden backend: `sudo npm install -g @bitwarden/cli`, or your distribution's `bitwarden-cli` package |
| A dedicated vault account | holding only what clients may ask for; vault-gate logs in as it |
| An address approvers can reach | a name or IP address their phone or browser opens |

`bws` (Bitwarden Secrets Manager) replaces `bw` if you use Secrets Manager. The test file backend needs neither.

## Install

From a release, with the installer script. Read it first; it downloads the binary, checks its SHA-256, installs it to `/usr/local/bin` and starts the guided installer.

```sh
curl -fsSLO https://github.com/heidrickla/vault-gate/releases/latest/download/install.sh
less install.sh
sudo sh install.sh
```

The checksum file must hold one entry for the archive's own name and it must equal the digest of the downloaded bytes; a file with no such entry, two entries or another name is refused. The script runs setup as a child and removes its download directory when setup ends, passing setup's exit status on. If the checksum does not match, stop and download again from the same release. Compare the checksum it prints with the one on the release page.

A release carries `install.sh`, `vault-gate-x86_64-unknown-linux-musl.tar.gz` and `vault-gate-aarch64-unknown-linux-musl.tar.gz` with a `.sha256` file for each (static builds, so they run on any Linux of that CPU), and a `.deb` for amd64 and one for arm64. [development.md](development.md) shows how to build them.

On Debian or Ubuntu, install the `.deb` from the release (amd64 or arm64):

```sh
sudo apt install ./vault-gate_<version>-1_<amd64 or arm64>.deb
sudo vault-gate setup
```

On Arch Linux, build the package from `packaging/arch/PKGBUILD` and install it:

```sh
cd packaging/arch
makepkg -si
sudo vault-gate setup
```

`makepkg` downloads the source tarball of the release tag named in the `PKGBUILD` and runs the tests. To build a tree that has no release yet, put `git archive --prefix=vault-gate-<version>/ -o packaging/arch/vault-gate-<version>.tar.gz HEAD` next to the `PKGBUILD` first; `makepkg` uses a source file that is already there. Until the first release exists the `PKGBUILD` carries `sha256sums=('SKIP')`, so the package does not verify its source archive; once v0.1.0 is released the digest is filled in with `updpkgsums` and checked against the release page.

A package owns the binary, the unit file (`/usr/lib/systemd/system/vault-gate.service`), the documentation in `/usr/share/doc/vault-gate/` and the proxy examples in `/usr/share/vault-gate/examples/`. It does not create the `vault-gate` account, `/etc/vault-gate`, `/var/lib/vault-gate`, the unit's drop-ins or the sudo rule: `sudo vault-gate setup` does, and it leaves the packaged unit as it is. Installing leaves the service off and disabled; upgrading restarts a service that is running and never starts or enables one. See [Remove vault-gate](#remove-vault-gate) for what removing does.

From source, with Rust 1.100.1:

```sh
cargo install --locked --path crates/vault-gate
sudo ~/.cargo/bin/vault-gate setup
```

The service runs the binary setup was started from, so install it somewhere root owns (`sudo install -m 0755 ~/.cargo/bin/vault-gate /usr/local/bin/`) and run setup from there.

## Run the installer

```sh
sudo vault-gate setup
```

Press Enter to take the answer in brackets. Each numbered choice marks the recommended one.

### 1. Address

Enter the name or IP address approvers will open, such as `gate.example.com` or `192.0.2.10`, and the port (8443 by default). Use `localhost` only if every approver uses this machine.

### 2. Certificate

- `1` vault-gate's own CA (start here). It works at once. Each approver trusts the CA once on their phone; setup prints its fingerprint to compare.
- `2` Certificate files you already have. Give the absolute paths of the PEM certificate chain and key.
- `3` ACME. Choose the CA: Let's Encrypt, ZeroSSL, Buypass, Google Trust Services, or another ACME directory URL such as a private step-ca. ZeroSSL and Google need an EAB key id and HMAC key from their dashboard; store the HMAC key in your vault and give its item. Then the challenge: `http-01` (port 80 must reach this host), `tls-alpn-01` (vault-gate must listen on 443), or `dns-01` (a TXT record through your DNS provider; works behind a firewall). For dns-01, choose the provider and give the vault item holding its credential:

  | Provider | Credential in the vault item | Options |
  |---|---|---|
  | Cloudflare | an API token with Zone.DNS edit on the zone | |
  | Route 53 | an IAM access key as `<access key id>:<secret>`, allowed to change one hosted zone | `hosted_zone_id`, `region` |
  | DigitalOcean | a personal access token with the domain scopes | |
  | Hetzner DNS | a DNS console API token | |
  | deSEC | a deSEC token | |
  | Gandi LiveDNS | a personal access token with LiveDNS rights | |
  | Porkbun | the API key and secret as `<api key>:<secret>` | |
  | Duck DNS | the Duck DNS token | `domain` |
  | RFC 2136 (BIND, Knot, PowerDNS, Technitium) | the TSIG key's base64 secret | `server`, `key_name`, `zone` |
  | acme-dns | none (it registers once and asks you for one CNAME) | `server` |
  | Manual | none (vault-gate prints each TXT record and waits) | |

- `4` Behind a reverse proxy you run. See [Behind a reverse proxy](#behind-a-reverse-proxy).

### 3. Vault

- `1` Vaultwarden or Bitwarden through `bw`. Enter the server URL (the CLI refuses a plain `http://` address), the CA certificate that signs the server's certificate if a private CA does (empty for a public one), and the dedicated account's email, choose where the unlock secret is kept, then type the master password (hidden). Setup checks the login with `bw` when it is installed and offers to try again if it fails. Where the secret is kept:
  - `1` a root-only file, `/etc/vault-gate/unlock` (0600), handed to the service at start as a systemd credential;
  - `2` a systemd credential encrypted to this host with `systemd-creds encrypt`, `/etc/vault-gate/unlock.cred`;
  - `3` typed at each start and kept only in memory: after a restart, run `sudo systemd-tty-ask-password-agent` and type it.
- `2` Bitwarden Secrets Manager: the same choice of storage, then the machine account's access token.
- `3` A test file, `/etc/vault-gate/secrets.toml` (0600), for a first try without a vault. Move to your vault later with `sudo vault-gate tighten secrets`. The service reads the file as its own account, so keep it under `/etc/vault-gate` or `/var/lib/vault-gate`. Setup checks that the service can open it, as it checks every file the service opens itself (see [Files the service opens](#files-the-service-opens)).

### 4. First approver

A name, such as `alice`, and the first method:
- `1` click: press Approve on the page, no login, only from allowed networks. Start here and tighten later.
- `2` password (at least 12 characters, typed twice, hidden).
- `3` TOTP: after the service starts, setup shows a QR code for the authenticator app and asks for the first code.
- `4` passkey: setup prints a one-time enrollment link to open on the phone once the service runs.
- `5` SSH key: give the public key or its `.pub` file; the approver signs each approval with `ssh-keygen`.

With a method other than click, the `default` policy accepts that method only.

### 5. Clients

Keep programs on this host able to file requests without a token (recommended to start), and optionally create a first client with a token. The token is shown once at the end.

### 6. Notifications

None, or one channel: ntfy, Gotify, Pushover, email, Matrix, Discord, Slack or a webhook, with its options. A channel's token or webhook URL is an item in your vault.

### 7. Root runs

Off (recommended) or on. On asks which methods approve them (passkey or SSH key recommended) and how many distinct approvers.

### 8. The plan

Setup shows every user, directory, file (with `config.toml`, `catalogue.toml`, drop-ins and the sudo rule in full), permission, command and link it will create. Secrets are shown only by their length. Confirm to apply it. Setup then:

- creates the `vault-gate` system account;
- writes `/etc/vault-gate` (0755, so programs on the host can read the public `ca.crt` in it) with `config.toml` and `catalogue.toml` (0640, root:vault-gate) and creates `/var/lib/vault-gate` (0750);
- stores the unlock secret as you chose, with its drop-in;
- installs the unit from `deploy/vault-gate.service` with its sandbox (unless your package installed it);
- only when root runs are on: the root-runs drop-in, `/var/lib/vault-gate-root` (0700, made new or taken only when empty; an existing directory holding other files, or with another mode or owner, stops setup unchanged), the helper link `/usr/local/sbin/vault-gate-root`, and `/etc/sudoers.d/vault-gate`, which setup checks with `visudo -cf` before installing it;
- enables and starts the service and waits for `/healthz` to answer.

### 9. Finish

Setup prints the exact HTTPS address, the CA's SHA-256 fingerprint, the setup page link with its one-time token, any enrollment link, and the `doctor` table. The service's log carries the setup page's address but never its token; `sudo vault-gate setup-link` prints the link again later. Open the address, compare the fingerprint your browser or phone shows with the printed one, and stop if they differ.

### Files the service opens

The service opens some files itself, as its own account inside its sandbox: the certificate and its key with certificate files, a private ACME server's CA bundle, the test file backend's secrets file, the vault's CA file (`bw` reads it as the service), and an unlock file named as `file:` outside `/run/credentials`. Before it changes anything, setup (and `tighten`) asks the service account itself about each: it opens the file (without reading it) in a transient unit started with `systemd-run` as the service's user and groups, with the filesystem settings of the unit and drop-ins the plan leaves in place (`ProtectHome`, `PrivateTmp`, `ProtectSystem`, `InaccessiblePaths` and the like), so symbolic links, supplementary groups and hidden directories count as the service will see them. When the account does not exist yet, a dynamic user stands in for it, which like a new system account owns nothing and is in no other group. Setup refuses a plan while the service could not open one of these files, naming each, and changes nothing; a missing file is refused too, except the starter secrets file setup writes. `doctor` asks the same of every such file and reports each one the service cannot open as an error. Run as a user other than root (one in the `vault-gate` group, since the configuration is readable only by root and that group), `doctor` cannot start the probe and says the file was not checked.

A file under `/home`, `/root` or `/run/user` is hidden by the sandbox, and a key in a directory only root may enter (mode 0700) cannot be reached. Keep such files where the account can enter every directory above them, readable by it: for a key, group `vault-gate` and mode 0640. To give a file to the account before setup creates it, create the account first (`sudo useradd --system --user-group --home-dir /var/lib/vault-gate --no-create-home --shell /usr/sbin/nologin vault-gate`); setup then uses it, and an undo leaves it in place.

### After the steps

Setup (and `tighten`, which applies its changes the same way) holds a lock, so a second run is refused while the first is running. Before it changes anything it writes a journal in a root-only `before-setup-*` folder under `/etc/vault-gate`, naming every file it will replace or remove, and marks the run pending; only then does it keep the earlier files. A file others may read is copied into the folder. A credential (the unlock file, the encrypted credential, or any file only its owner may read) is never copied: it is moved aside, next to itself, so the one plaintext copy that existed stays the only one. The owner and mode of each directory and file the run sets them on are written there too, with whether the run makes the directory. A host command the run makes (such as `chattr +a` or `usermod --shell`) has its undo written to the journal before it runs, and so does a throwaway client a readiness check registers, with its line in an `authorized_keys` file. So does the `vault-gate` system account when the run creates it: an undo gives root whatever the account came to own under `/etc/vault-gate` and `/var/lib/vault-gate` (so no file keeps an owner id a later account could be given; the next setup hands it back), then removes the account and its group. An account that existed before the run is never removed.

The run then writes the files, encrypts a new unlock secret and reads it back with `systemd-creds decrypt` (a credential that does not give back the secret fails the run while its predecessor is still in place), takes the DNS pin when the change turns `dns.pin` on (into `dns-pin.json`, one of the files the journal keeps), makes the audit log and its head file when a change makes them append-only and they do not exist yet, restarts the service, and waits until it answers `/healthz` at the address the new configuration listens on. `/healthz` answers whatever the source, a reverse proxy on this host included: a call from the trusted proxy without `X-Forwarded-For` reaches it too. When the run turns on a client transport, a client of it must get through before the change is kept; a check that runs as a client sends `X-Forwarded-For` with this host's own address, as a proxy on this host would. Only then is the run committed: the journal is marked so, then the credentials moved aside are deleted, the pending mark goes, and the status of notification channels the configuration no longer has is removed.

The last step before a run is kept is its record in the audit log, so a run whose record cannot be written fails like any other step. If any step fails, the service is stopped, the commands are undone in reverse (a unit the run enabled is disabled again, its disable journaled before the enable ran), the earlier files are put back (the credentials by moving them back) with the owners and modes the run changed, a directory the run made goes again when nothing is in it, systemd is reloaded, and the service is started again if it was running, which is checked at the address the earlier configuration answered on. The run stays pending until all of that holds: when the stop fails while the unit is still seen running, a reload or a command's undo fails, a saved copy or a path cannot be read (it is never taken for one that is not there), or the service does not answer again, the error says so and the next `setup` or `tighten` tries the undo again. When only the service's answer is missing (every file and host change is back), the next run in a terminal also offers to keep the earlier files as they are and settle the run. If the machine stops mid-way, the next `sudo vault-gate setup` or `tighten` finishes a run that was committed (deleting what was left aside) and offers to undo one that was not; with `--non-interactive` it undoes it and exits with an error, so a script runs the command again. Until then `doctor` reports the interrupted run as an error.

Only the journal of a run that is still pending is kept: it is what an undo, the next run and `doctor` read. Once a run is committed or undone, its `before-setup-*` folder is removed, with any other such folder no pending run names (one left by a run stopped between its last two steps, or by an earlier version). With nothing pending, `/etc/vault-gate` holds no `before-setup-*` folder; the earlier configuration of a kept change is not kept, so copy `/etc/vault-gate` first if you want it. When no new secret is typed, setup keeps the unlock secret only from the store the chosen kind uses: the root-only file for the file choice, the encrypted credential for the encrypted one.

### Without questions

Every question has a flag, so a script can do the same. Secrets come from files you name (mode 0600), never from the command line.

```sh
sudo vault-gate setup --non-interactive \
  --host gate.example.com --port 443 \
  --tls acme --acme-directory letsencrypt --acme-email admin@example.com \
  --acme-challenge dns-01 --dns cloudflare --dns-item cloudflare-dns \
  --vault bw --vault-url https://vault.example.com --vault-account gate@example.com \
  --vault-ca-file /etc/ssl/private-ca.crt \
  --vault-password-file /root/vault-gate-password --unlock systemd-creds \
  --approver alice --approver-method passkey \
  --client ci --client-tier agent \
  --notify ntfy --notify-option url=https://ntfy.example.com --notify-option topic=approvals \
  --root-runs off
```

`--dry-run` prints the plan and stops. `vault-gate setup --help` lists every flag. TOTP needs a first code, so in a script enroll it afterwards with `sudo vault-gate auth add totp --approver alice` or use `--link`.

### Change one piece

On a host that is already set up, `sudo vault-gate setup` offers to change one piece (address, certificate, vault, an approver, clients, notifications, root runs) instead of starting over, starting from the current answers. `sudo vault-gate setup --piece certificate` goes straight to one. The plan shows the whole result before anything changes. Settings setup does not ask about stay as they are: a listen address that `tighten network` narrowed keeps its address and its loopback listener (the port follows your answer), and notification channels after the first are kept. Leaving vault-gate's own CA for another certificate source removes the public copy `/etc/vault-gate/ca.crt`, so the command-line client on this host trusts the public CAs built into vault-gate (Mozilla's list) again, not the system's trust store: with certificate files from a private CA, name that CA as `ca_file` in the client's `client.toml`.

## Check the setup

```sh
sudo vault-gate doctor
```

It shows each piece's level and every finding with the command that fixes it, and exits with status 1 on an error. It checks the files' owners and modes, the unlock file, the state directory, the approver store, each audit chain (the main log, and the root helper's with root runs on) against its head file, the main log's append-only attribute, the service account and the unit's sandbox lines, that the service can open each file it opens itself, the certificate's expiry, that `bw` is installed and can log in, and the DNS pins. [HARDENING.md](HARDENING.md) explains each level.

## A first request

On the vault-gate host, with programs allowed without a token:

```sh
vault-gate client request secret.get item=github field=token --reason "deploy" --wait
```

The command prints the request's approval address on stderr and waits. Open it, approve, and the value is printed. From another machine, give the client a token and the server's CA in `~/.config/vault-gate/client.toml` (mode 0600):

```toml
url = "https://gate.example.com:8443"
token = "the token clients add printed"
ca_file = "/home/alice/.config/vault-gate/ca.crt"
```

With a client certificate instead of a token (`sudo vault-gate clients add ci --transport mtls --out <dir>`, and `clients.mtls = true` on the server), copy the `.crt` and `.key` it wrote to the client, keep the key at mode 0600, and name them instead of `token`:

```toml
url = "https://gate.example.com:8443"
ca_file = "/home/alice/.config/vault-gate/ca.crt"
cert_file = "/home/alice/.config/vault-gate/ci.crt"
key_file = "/home/alice/.config/vault-gate/ci.key"
```

Where the client reaches the server only through a proxy, add `proxy = "http://proxy.example.com:3128"` (host and port, no user name). The client never uses a proxy from its environment (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`), and a server on this machine's loopback is always reached directly.

`VAULT_GATE_URL` and `VAULT_GATE_TOKEN` override the file, as do `VAULT_GATE_CERT` and `VAULT_GATE_KEY`. With vault-gate's own CA, copy `/etc/vault-gate/ca.crt` from the server; only that CA is trusted for the connection. `vault-gate client status <id>`, `client result <id> --wait` and `client withdraw <id>` follow a request. `client result` prints the output as the operation produced it and exits with its status; for a failed request that still has output (a command killed at its timeout), the reason goes to standard error.

Over SSH, register the client with `sudo vault-gate clients add ci --transport ssh --ssh-key ci.pub`, add the printed line to the vault-gate account's `authorized_keys`, and run `ssh vault-gate@gate.example.com request secret.get item=github --wait`. A root-run script goes on stdin with `--script -`.

## Docker

`deploy/docker-compose.yml` runs Vaultwarden and vault-gate together; `deploy/Dockerfile` builds vault-gate with the Bitwarden CLI for amd64 and arm64 (on an arm64 host `docker compose up --build` builds the arm64 image; [development.md](development.md) shows how to build either from any host). From the repository root:

1. In Vaultwarden, create an account for vault-gate and share with it only the items clients may ask for.
2. `mkdir -p deploy/vault-gate/etc && cp deploy/config.docker.toml deploy/vault-gate/etc/config.toml`, then set `public_url`, `server_url` and `account` in it. The directory `deploy/vault-gate/etc` is what the container sees as `/etc/vault-gate`: put a private CA's certificate for the vault there too (`vault-ca.crt`, with `ca_file = "/etc/vault-gate/vault-ca.crt"`). `server_url` must be an `https://` address: the Bitwarden CLI refuses plain `http://`, so the compose network's `http://vaultwarden` does not work; use the address your reverse proxy serves Vaultwarden on. Give the file to the container's group: `sudo chown root:10001 deploy/vault-gate/etc/config.toml && sudo chmod 640 deploy/vault-gate/etc/config.toml`.
3. Put the account's master password in `deploy/vault-gate/unlock` and give it to the container's account: `sudo chown 10001:10001 deploy/vault-gate/unlock && sudo chmod 600 deploy/vault-gate/unlock`.
4. `docker compose -f deploy/docker-compose.yml up -d --build`, then `docker compose -f deploy/docker-compose.yml logs vault-gate`. At each start vault-gate logs the CA's SHA-256 fingerprint (compare it with what the browser or phone shows before trusting the CA) and the setup page's address, never its token. Print the link with its token with `docker compose -f deploy/docker-compose.yml exec vault-gate vault-gate setup-link`.

The compose file publishes vault-gate's port 8443 on every address of the host, so approvers' phones can reach it, and Vaultwarden's port on `127.0.0.1` only. To keep vault-gate local too, change its `ports` line to `"127.0.0.1:8443:8443"`.

Inside a container, "localhost" is the container itself, so the example requires tokens. The commands that change who may approve and who may ask (`auth`, `approvers`, `clients`, `policy`) refuse to run unless they are root, and root in a container with no capabilities cannot write the files the service's account owns. So the compose file has a second service, `vault-gate-admin`, that starts only when you name it and runs as root with just the three capabilities those commands need (`DAC_OVERRIDE`, `CHOWN`, `FOWNER`), on the same state volume and with `deploy/vault-gate/etc` writable (for `catalogue.toml`):

```sh
docker compose -f deploy/docker-compose.yml run --rm vault-gate-admin auth add password --approver alice
docker compose -f deploy/docker-compose.yml run --rm vault-gate-admin policy set default --methods password
docker compose -f deploy/docker-compose.yml run --rm vault-gate-admin clients add ci
docker compose -f deploy/docker-compose.yml restart vault-gate
```

The policy of a fresh setup accepts a click only, so the second command is what lets the password approve. The restart makes sure the service has read the change; the arm64 test restarts it before the first request.  Check the setup with `docker compose -f deploy/docker-compose.yml exec vault-gate vault-gate doctor`; until the vault answers it reports the secret store as an error. The systemd sandbox does not apply in a container; the compose file runs it read-only, with no capabilities and no new privileges instead. Root runs are not available in the container. `docker compose -f deploy/docker-compose.yml down -v` also deletes the volumes: vault-gate's state (credentials, certificates, audit log) and Vaultwarden's data.

## Behind a reverse proxy

Choose certificate `4` in setup (or `--tls proxy --proxy caddy|nginx|traefik --trusted-proxy 127.0.0.1`). vault-gate then listens on plain HTTP on `127.0.0.1` only, approvers open `https://<your name>` on the proxy, and vault-gate takes the client's address from `X-Forwarded-For` only when the connection comes from the trusted proxy address. Setup prints the proxy configuration with your name and port filled in; the examples are:

- Caddy: `deploy/caddy/Caddyfile`
- nginx: `deploy/nginx/vault-gate.conf`
- Traefik: `deploy/traefik/vault-gate.yml` (file provider)

Each one replaces any `X-Forwarded-For` the client sent, allows request bodies up to 17 MB for root-run scripts and files, and keeps connections open for 320 seconds for clients waiting on a result.

## Remove vault-gate

`/etc/vault-gate` and `/var/lib/vault-gate` hold the configuration, the vault's unlock secret, the approver and client credentials, the certificates and the audit log, so removing the program keeps them unless you purge.

| | `apt remove vault-gate` | `apt purge vault-gate` | `pacman -R vault-gate` |
|---|---|---|---|
| Stops and disables the service | yes | yes | yes |
| Deletes the binary, the packaged unit, the docs and examples | yes | yes | yes |
| Deletes `/etc/sudoers.d/vault-gate` and `/usr/local/sbin/vault-gate-root` | yes | yes | yes |
| Keeps `/etc/vault-gate` and `/var/lib/vault-gate` | yes | no, deleted | yes |
| Keeps the drop-ins in `/etc/systemd/system/vault-gate.service.d` | yes | no, deleted | yes |
| Keeps the `vault-gate` account and group | yes | no, deleted | yes |

Purge first lifts the append-only attribute from `/var/lib/vault-gate/audit.log` and `audit.log.head` so the log can go. It deletes nothing outside those two directories: a certificate or audit log you pointed the configuration at elsewhere stays. After a remove and a reinstall, the service starts again with the kept configuration once you enable it, but the sudo rule for root runs is gone: run `sudo vault-gate setup --piece root-runs` to put it back. With pacman, delete what is kept yourself: `sudo rm -rf /etc/vault-gate /var/lib/vault-gate /etc/systemd/system/vault-gate.service.d && sudo userdel vault-gate`.

Without a package:

```sh
sudo systemctl disable --now vault-gate
sudo rm -f /etc/sudoers.d/vault-gate /usr/local/sbin/vault-gate-root
```

Then remove `/usr/local/bin/vault-gate` and `/etc/systemd/system/vault-gate.service*`. Keep or delete `/etc/vault-gate` and `/var/lib/vault-gate` as you need (`sudo chattr -a /var/lib/vault-gate/audit.log /var/lib/vault-gate/audit.log.head` first if the audit log is append-only).

## Troubleshooting

| Symptom | Next step |
|---|---|
| `another vault-gate setup is running` | Let it finish. The lock is `/run/lock/vault-gate-setup.lock` and goes away with the process. |
| `An earlier setup or tighten stopped before it finished` | Accept the restore, then run the command again. |
| `the service did not answer .../healthz` | `journalctl -u vault-gate -n 50`. Setup has already put the earlier files back. When the earlier configuration did not answer either, the run stays pending: once the service runs, the next `setup` or `tighten` checks it again and settles it, or in a terminal offers to keep the earlier files as they are. |
| `the service account vault-gate cannot open ...` | Nothing changed. Make the file readable by the account from a directory it can enter, outside `/home`, `/root` and `/run/user` (see [Files the service opens](#files-the-service-opens)), then run setup again. |
| `bw could not log in` | Check the server URL, the account's email and its master password; log in once with `bw` by hand to see the full message. |
| The phone refuses the certificate | Compare the fingerprint, then install the CA from the setup page, or move to ACME or a reverse proxy with `sudo vault-gate tighten tls`. |
| `doctor` reports a mode or owner | Run the `chown` or `chmod` it prints. |
