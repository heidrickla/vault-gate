# Secrets

vault-gate reads secrets from one backend, chosen by `[secrets] backend` in `/etc/vault-gate/config.toml`. Clients never see the backend's credentials; they file a request, a person approves it, and vault-gate reads what the operation needs and returns the result with every secret value masked (except for `secret-read`, whose output is the value itself).

| Backend | What it talks to | Good for |
|---|---|---|
| `bw` (default) | the Bitwarden CLI, against a Vaultwarden or Bitwarden server, logged in as a dedicated account | any Vaultwarden or Bitwarden password vault |
| `bws` | the Bitwarden Secrets Manager CLI, with a machine account's access token | Bitwarden Secrets Manager (cloud or self-hosted) |
| `file` | a TOML file on the host, mode 0600 | trying vault-gate out, tests |

`vault-gate doctor` reports where the `secrets` piece stands and what to tighten next.

## A dedicated Vaultwarden account

vault-gate should log in as its own account, never yours. It then sees only what you share with it, and you can revoke it in one place.

1. Create the account. On Vaultwarden, invite it from the admin page (`https://vault.example.com/admin`, Users, Invite User) or let it sign up if signups are open, for example as `vault-gate@example.com`. Give it a long random master password, and keep that password where the unlock source below will read it.
2. Leave two-step login off for this account, or log it in once by hand (see "Logging in by hand" below). vault-gate logs in without a person at the keyboard, so it cannot answer a two-step prompt.
3. Share a collection with it. In the web vault, as yourself: create an organization if you have none (Vaultwarden allows them freely), create a collection such as `vault-gate`, and invite `vault-gate@example.com` to the organization with access to that collection only. Accept the invitation as the vault-gate account, then confirm the member as the organization owner.
4. Put into that collection the items vault-gate may serve, and nothing else. Item names must be unique within what the account can see: vault-gate refuses a lookup that finds two items with the same exact name, and the error says how many there are.
5. Install the Bitwarden CLI on the vault-gate host (`npm install -g @bitwarden/cli`, or the standalone `bw` binary from Bitwarden's releases). If it is not on the service's `PATH`, set `secrets.cli` to its full path.

```toml
[secrets]
backend = "bw"
server_url = "https://vault.example.com"
account = "vault-gate@example.com"
unlock = "systemd-creds:vault-gate-unlock"
session_ttl = "2h"
sync_age = "5m"
# Only when a private CA signs the server's certificate:
ca_file = "/etc/ssl/private-ca.crt"
```

The CLI needs `https://`: it refuses a plain HTTP server address, and Vaultwarden's own web vault needs HTTPS to create accounts. When a private CA signs the server's certificate, `ca_file` names its PEM file; vault-gate hands it to the CLI as `NODE_EXTRA_CA_CERTS`. A systemd credential arrives under `/run/credentials/vault-gate.service/`, which systemd makes root-owned with read access for the service only; vault-gate accepts that directory as private.

How vault-gate drives the CLI:

- It keeps the CLI's state in `<state_dir>/bw` (`BITWARDENCLI_APPDATA_DIR`), apart from any user's own `bw` setup.
- With `server_url` set, the CLI never reaches Bitwarden's cloud. A CLI that starts without a state file naming its server first asks `https://api.bitwarden.com/config` for its settings, before it does anything else, `bw config server` included. So before the first call of each session vault-gate makes sure the CLI's state file (`data.json`) names `server_url`, as `bw config server` would write it; a state file that names another server, with that server's login, is replaced by one that names only `server_url`. With `server_url` empty (bitwarden.com), a state file is kept when it names no server or only the cloud, and one naming any other server (a self-hosted server used before, the EU cloud), with that server's login, is removed, so the CLI starts again against the cloud. The same goes for the throwaway directories of the commands that open the vault (`doctor`, `notify test`, the DNS pin) and of setup's login check.
- At the first lookup it runs `bw status`; when the CLI is logged out (or logged in as another account or server) it runs `bw config server <server_url>` if the CLI names another server, and `bw login <account> --passwordenv ...`, then `bw unlock --passwordenv ... --raw` to get a session key, then `bw sync`.
- The master password is passed only in the CLI's environment for `login` and `unlock`; it is never on a command line, and it is masked out of any error the CLI prints.
- The session key is kept in memory only (wiped when dropped) and reused for `session_ttl`; after that vault-gate unlocks again. The vault is re-synced before a lookup when the last sync is older than `sync_age`, so a change in the web vault shows up within that time.
- One lock serialises every CLI call, so concurrent requests never run two `bw` processes at once.
- Each call has a two minute limit.
- The CLI starts with an environment vault-gate builds from nothing, the same for the service, the commands that open the vault and setup's login check: `PATH`, `HOME` and `BITWARDENCLI_APPDATA_DIR` set to its data directory, `LANG`, `BW_NOINTERACTION`, the CA file (below), the proxy, and the session key or password of the call. It reaches the server through `server.outbound_proxy` when one is set ([TLS-AND-DNS.md](TLS-AND-DNS.md#outbound-connections)), given to it as `HTTPS_PROXY` and `HTTP_PROXY` (upper and lower case), and directly otherwise or when `server_url` is on this host's loopback. Nothing else of the caller's environment reaches it: a proxy named in the service's environment or in the shell setup runs in (`HTTPS_PROXY`, `NO_PROXY` and the like) never routes or breaks a call.

Fields an operation can name: `password`, `username`, `notes`, `totp` (the current code, from `bw get totp`), `uri` (the item's first URI), or the name of a custom field.

### Logging in by hand

If the account needs two-step login, or the server asks for a new-device code, log in once yourself as the service user, with the same app-data directory. Give the CLI its server in its state file first, as vault-gate does, rather than with `bw config server`, which would ask Bitwarden's cloud for its settings before it changes anything:

```sh
sudo -u vault-gate sh -c 'umask 077; mkdir -p /var/lib/vault-gate/bw && printf "%s" \
  "{\"global_environment_environment\":{\"region\":\"Self-hosted\",\"urls\":{\"base\":\"https://vault.example.com\"}}}" \
  > /var/lib/vault-gate/bw/data.json'
sudo -u vault-gate env BITWARDENCLI_APPDATA_DIR=/var/lib/vault-gate/bw HOME=/var/lib/vault-gate/bw \
  bw login vault-gate@example.com
```

vault-gate finds the CLI logged in as the right account and from then on only unlocks it with the master password.

### A server with a private certificate authority

The Bitwarden CLI is a Node program and does not use the system's trust store for a private CA. Name the CA's PEM file as `ca_file` (setup asks for it); vault-gate gives it to the CLI as `NODE_EXTRA_CA_CERTS`. `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE` set in vault-gate's own environment (for systemd, `Environment=` in a drop-in) are passed on too, the only variables of that environment the CLI gets besides `PATH`.

## Bitwarden Secrets Manager (`bws`)

1. In Secrets Manager, create a project and put the secrets vault-gate may read in it.
2. Create a machine account with read access to that project, and create an access token for it.
3. Install the `bws` CLI and set `secrets.cli` if it is not on `PATH`.

```toml
[secrets]
backend = "bws"
server_url = ""          # empty for bitwarden.com; set it for the EU cloud or a self-hosted server
unlock = "systemd-creds:vault-gate-bws-token"
```

The unlock source holds the access token, which reaches `bws` only as `BWS_ACCESS_TOKEN` in its environment. An item is a secret by its key: field `password` is the secret's value and `notes` its note. As with `bw`, vault-gate refuses a lookup that finds two secrets with the same key. `bws` keeps its state in `<state_dir>/bws`. It gets its proxy as `bw` does: `server.outbound_proxy`, none for a server on this host's loopback, never one from the service's environment.

## The file backend

For a first try, or for tests: a TOML file, by default `/etc/vault-gate/secrets.toml`.

```toml
[item."github"]
password = "..."
username = "alice"
notes = "..."
uri = "https://github.com"
fields = { api_key = "..." }
```

The file must be readable by its owner only (mode 0600); vault-gate refuses one its group or others can read or write, and says which mode to set. A parse error names the line but never quotes it. `doctor` always reports the file backend as `open`: move to `bw` or `bws` once you have tried things out.

## Unlock sources

`secrets.unlock` says where the unlock secret (the master password for `bw`, the access token for `bws`) comes from.

| Source | How | Secrets level it allows |
|---|---|---|
| `file:<path>` | a file holding the secret, mode 0600 (refused otherwise); one trailing newline is ignored | basic |
| `env:<VAR>` | an environment variable of the vault-gate process | basic |
| `systemd-creds:<name>` | a systemd credential, encrypted to the host (and its TPM when it has one), read from `$CREDENTIALS_DIRECTORY/<name>` | strict |
| `prompt` | typed at the terminal when vault-gate starts and kept only in memory; a restart needs it typed again | strict |

The `secrets` level `doctor` reports also depends on the catalogue: while any enabled `secret-read` operation takes an `item` argument (so a client may name any item), the level stays `open` whatever the unlock source; with the `file` backend it is always `open`. With `bw` or `bws`, items named per operation and a `file:` or `env:` unlock source give `basic`; a `systemd-creds:` or `prompt` source gives `strict`.

Setting up a systemd credential:

```sh
sudo mkdir -p /etc/credstore.encrypted
printf '%s' 'the-master-password' | sudo systemd-creds encrypt --name=vault-gate-unlock - /etc/credstore.encrypted/vault-gate-unlock
```

and in the unit (or a drop-in): `LoadCredentialEncrypted=vault-gate-unlock:/etc/credstore.encrypted/vault-gate-unlock`. Then `unlock = "systemd-creds:vault-gate-unlock"`. Clear your shell history afterwards, or type the password through `systemd-ask-password` instead of `printf`.

The credential exists only inside the running service, so commands run as root that open the vault themselves (`doctor`'s login check and DNS pin check, `tighten dns`, `notify test`) decrypt the file the unit names in `LoadCredentialEncrypted=` with `systemd-creds decrypt` to a pipe, and hold the secret in an anonymous in-memory file (`memfd_create`) that the store reads as `/proc/self/fd/<n>`. It is never written to a filesystem, so a command stopped at any point leaves no plaintext copy.

The `bw` CLI's own state for such a command, and for setup's login check (its login tokens for the vault account), lives in a throwaway root-only directory, `vault-gate-check-*` in the temporary directory, which the command removes when it ends. The directory is locked while the command or a CLI it started runs (each CLI inherits the lock), so one left by a command that was killed or stopped with Ctrl-C is removed by the next command that opens the vault or checks a login, once no CLI in it is still running. With `prompt` only the running service holds the secret, so those commands cannot open the vault and `doctor` skips its login check.

## The catalogue's `secrets` map

Each operation in `/etc/vault-gate/catalogue.toml` can name the secrets it uses. A secret is an item and a field (`field` defaults to `password`):

```toml
[operation.secrets.DB_PASSWORD]
item = "postgres"
field = "password"
```

What the key means depends on the operation's kind:

- `secret-read`: with one secret, the operation returns it. With several, the request picks one with a `name` argument (declare `name` in `args`). With none, the request names the item and field itself with the `item` and `field` arguments; this is what the default `secret.get` does, and it is the permissive choice `doctor` asks you to replace by named secrets.
- `command`: each key is an environment variable name, and the command gets the value in that variable. vault-gate sets `PATH` (`/usr/local/bin:/usr/bin:/bin`), `HOME` (the run's private directory), `LANG` (`C.UTF-8`) and `VAULT_GATE_REQUEST` (the request's id) itself, so a catalogue that names a secret after one of them is refused when it loads. `argv[0]` is the program, written out with no placeholder: an absolute path, or a name looked up in that fixed `PATH`, so a request can never pick or redirect what runs. In the later elements, an element written exactly `{name}` is the argument `name`, dropped when the request leaves it out. At every level a value that would start an element with `-` is refused, when the request is filed and when it runs, unless the operator wrote that `-` (`"--table={table}"`), so no program reads a value as an option. How far client values reach into the command is the operation's `values` setting:
  - `values = "inline"` (the default; `doctor` reports it as open): `{name}` may also stand inside a longer element, such as an option's value (`"--table={table}"`) or a `sh -c` script, where the program reads it as part of the operator's own text.
  - `values = "operands"` (strict): a client value is only ever a whole element, an operand. A placeholder inside a longer element is refused; the operator's options come before every slot, and the element just before the first slot is not an option that could take that slot as its value (end the options with `"--"`, or attach an option's value: `"--format=custom"`); a literal after a slot may not start with `-`; and a value that starts with `-` is refused in every slot, `"--"` or not. A shell script reads its values as `"$1"`, `"$2"` from slots after the script's name (`["/bin/sh", "-c", "pg_dump -- \"$1\"", "sh", "{table}"]`).

  There is no shell unless the operator names one. A command runs in a fresh private directory (holding any files the request attached), with a clean environment, a 5 minute limit and its output (stdout and stderr together) capped at 1 MiB.
- `http`: each key is a placeholder name. The `url`'s scheme is the operator's, `https://` or `http://`. How tightly the operation's secrets are tied to where they go is its `destination` setting:
  - `destination = "any"` (the default; open): the host and port may come from arguments (`https://{tenant}.example.com/v1`). The request's value is put in as it is and must make one host and port: a value that would add a user name, a path or another port is refused.
  - `destination = "host"` (basic): the host is written out; only the whole port may be an argument (`https://api.example.com:{port}/v1`).
  - `destination = "origin"` (strict): the host and port are written out, with no placeholder.

  Whatever the level, a placeholder in the host or port names an argument, never a secret; a `Host` header is refused; redirects are not followed; plain `http://` goes only to this host (`localhost`, `127.0.0.0/8`, `[::1]`), connecting to `127.0.0.1` and `::1` for `localhost` or to the loopback address written, without a name lookup, unless the operation sets `plain_http = true` (reported as open), and `https://` to this host connects the same way; and vault-gate never uses a proxy from its environment (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` are ignored), so an ambient proxy never receives a credential. An operation that must go through a proxy names it: `proxy = "http://proxy.example.com:3128"` (host and port, no user name). An `https://` call then tunnels through it with `CONNECT`, so the proxy sees the host and port but not the request; this host's loopback is always reached directly, never through a proxy. In the rest of the `url` (path and query), `{name}` is replaced by an argument or a secret, percent-encoded; in a `header` value, by a secret or an argument as is. vault-gate refuses a name that is both an argument and a secret, or neither. A file attached as `body` is sent as the request body. The limit is 30 s, the response body is capped at 1 MiB, and the outcome's exit is the HTTP status.

`sudo vault-gate tighten secrets` moves these settings up a level for every operation below it, and refuses, naming the operation, when its `url` or `argv` does not fit the stricter level.

```toml
[[operation]]
name = "db.backup"
kind = "command"
argv = ["/usr/local/bin/backup-db", "--format=custom", "--", "{table}"]
values = "operands"
[operation.secrets.PGPASSWORD]
item = "postgres"
[operation.args.table]
pattern = "[a-z_]{1,63}"

[[operation]]
name = "dns.purge"
kind = "http"
method = "POST"
url = "https://api.example.com/v1/zones/{zone}/purge"
destination = "origin"
header = { Authorization = "Bearer {token}" }
[operation.secrets.token]
item = "dns-api"
[operation.args.zone]
pattern = "[a-z0-9.-]{1,253}"
```

## Masking

Before any output leaves vault-gate (a command's output, an HTTP response, an error), every secret value the operation used is replaced by `[masked]`, longest first. For values of 4 or more characters, their base64, base64url and percent-encoded forms are masked too, so a value that a program prints encoded is still hidden. Output cut at its cap is also masked where the cut could have left the start of a value. `secret-read` is the one kind whose output is the secret; its outcome says "1 value returned" and nothing else.
