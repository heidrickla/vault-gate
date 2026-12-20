# Client API

Automated clients talk to vault-gate over a small JSON API. A client lists the operations its tier may file, files a request, and waits for its result. A person approves the request on the approval page in between; the client never sees the approval and never sees the secrets an operation used, only the masked result.

`vault-gate client request ...` is a ready-made client for this API. Everything below is what it does, for clients that call the API themselves.

The examples use `https://gate.example.com:8443` as the server. With the default self-signed certificate, pass the CA with `--cacert vault-gate-ca.crt` (download it from `/ca.crt` or copy `<state_dir>/tls/ca.crt`), and check its fingerprint against the one `vault-gate setup` printed.

## Authentication

Each call is made as one client. Which ways are open is set in `[clients]` of config.toml; `vault-gate doctor` reports them as the `client-auth` piece.

| Transport | How the call names its client | Config |
|---|---|---|
| Localhost | nothing: a call from 127.0.0.1 or ::1 with no `Authorization` header is the built-in client `local`, tier `agent` | `localhost_open = true` (the default) |
| Bearer token | `Authorization: Bearer vgt_...` | `token = true` (the default) |
| Client certificate | the TLS client certificate vault-gate's client CA issued when the client was added; its name finds the client, and only that certificate (by its SHA-256) authenticates it | `mtls = true` |
| SSH forced command | `ssh vault-gate@gate.example.com <command>`; the key's `authorized_keys` line runs `vault-gate ssh-entry --client <name> --id <registration>`, which forwards to the server's unix socket | `ssh = true` |

Register clients with `vault-gate clients add <name> --tier <tier> --transport token|ssh|mtls`. A token is printed once and only its SHA-256 is kept; an SSH client gets the `authorized_keys` line (`restrict,command="'/path/to/vault-gate' --config '/etc/vault-gate/config.toml' ssh-entry --client <name> --id <registration>" <key>`, with the absolute paths of the installed binary and of the configuration it was registered with, each quoted for the shell, because sshd runs the command through the account's shell with its own PATH and environment); an mTLS client gets its certificate bundle in `--out`, published with the registration as one step: the bundle is written to a private directory first, and its files are put in place under the registry's lock once the name is known to be free, each under a name that must not exist yet. A file already there (`<name>.crt`, `<name>.key`, or a `vault-gate-client-ca.crt` with other content) is never replaced, so adding a client again, even with the same `--out`, is refused and leaves the first client's files as they were; a registration that fails takes back only the files that attempt put in place. To issue a new certificate for a client, remove it, move its old files away, and add it again. `vault-gate clients remove <name>` stops it at once.

Each registration has an id of its own, and its requests belong to that registration, not to the name. When a client is removed, its token, its key line and its certificate stop working, and a client added later under the same name is a new client: it cannot read, collect, withdraw or reuse anything the removed one filed, and the removed one's key line or certificate does not work for it. To replace a lost certificate or key, remove the client and add it again.

A call with an `Authorization` header is never treated as the localhost client, even from localhost: a wrong token is refused. Through a reverse proxy (`server.trusted_proxy`), the source is the address the proxy forwards, so callers behind the proxy are not "localhost".

Tiers are names. The default catalogue uses `read`, `agent` and `admin`; an operation's `tiers` list says which may file it.

## Sources

When `server.allowed_sources` is set, a call from any other network is refused with 403 before anything else, on the API and the approval pages alike. `/healthz` and `/.well-known/acme-challenge/` answer any source, including a call from the trusted proxy that carries no `X-Forwarded-For` (any other path refuses that call with 400). `X-Forwarded-For` is read only when the connection comes from `server.trusted_proxy`, and only its last entry (the address the proxy itself saw) counts.

The server also refuses (421) a `Host` header that is not one of its names: an IP address, `localhost`, the public URL's host, or a name in `tls.names` or `tls.acme.domains`. This stops a web page on another site from reaching the server by pointing its own name at the server's address.

## List operations

`GET /api/v1/operations`

```bash
curl -s --cacert vault-gate-ca.crt -H "Authorization: Bearer $VAULT_GATE_TOKEN" \
  https://gate.example.com:8443/api/v1/operations
```

```json
{
  "client": "ci",
  "tier": "agent",
  "operations": [
    {
      "name": "secret.get",
      "description": "Read one field of one item",
      "kind": "secret-read",
      "args": {
        "item": { "pattern": "[^\\x00-\\x1f]{1,200}", "required": true, "description": "the item's name" },
        "field": { "pattern": "[A-Za-z0-9 ._-]{1,100}", "required": false, "description": "password (default), username, notes, totp, uri, or a custom field" }
      },
      "hosts": [],
      "policy": { "methods": ["click"], "approvals": 1, "ttl": "24h", "reuse": "none", "auto": false }
    }
  ]
}
```

Only enabled operations the client's tier may file are listed. Root-run operations are listed only when root runs are on.

## File a request

`POST /api/v1/requests` with `Content-Type: application/json`.

| Field | Meaning |
|---|---|
| `operation` | the operation's name |
| `args` | an object of string arguments; each must be one the operation declares and match its pattern, and every required one must be there |
| `reason` | shown to the approver; up to 2000 bytes |
| `script` | root runs only: the bash script, up to 256 KiB |
| `files` | root runs only: extra files, `{"name": "<base64>"}`, up to 64 files and 16 MiB in total; names use `A-Z a-z 0-9 . _ -` |
| `host` | root runs only: `local` (the default) or a host from `[root_runs.hosts]` that the operation lists |

```bash
curl -s --cacert vault-gate-ca.crt -H "Authorization: Bearer $VAULT_GATE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"operation": "secret.get", "args": {"item": "github", "field": "token"}, "reason": "release build"}' \
  https://gate.example.com:8443/api/v1/requests
```

```json
{ "id": "3f9a0c4e5b6d7e81", "state": "pending", "url": "https://gate.example.com:8443/r/3f9a0c4e5b6d7e81" }
```

The answer is 201. `url` is the approval page; approvers who have notifications set up get the same link. The state is `pending` unless the operation's policy approves it at once:

- `auto = true` approves every request with no person (each is still in the audit log as approved by `auto`).
- `reuse = "15m"` approves a request at once when people's approvals of an earlier request with the same plan granted it, and that request finished `done`. A request's plan is fixed when it is filed: the client's registration, the operation's definition and policy, the arguments, and where it acts. When people's approvals meet a reuse policy, the request records a grant: its plan, the approvals that made the quorum, and a window that starts at the approval that completed it. The grant holds for a new request with the same plan until the window ends, while each of those approvers still holds the same credentials for the method they approved with: removing that method, or removing it and enrolling again under the same name, ends it. So tightening the policy, any edit to the operation, or another client registration ends the window. The audit log records it as approved by `reuse` with the request it reused. A reuse-approved request does not itself start a new window.

Auto and reuse approvals pass the same checks as a person's approval: while the DNS pin does not hold (`dns.pin`), or the request's plan changed since it was filed, the request stays `pending` and the audit log records the refusal. A request whose plan changed can no longer be approved or run, but it can still be rejected.

Root runs are never auto- or reuse-approved: their approvals are verified by the root helper.

A root run example:

```bash
jq -n --rawfile script deploy.sh --arg conf "$(base64 -w0 app.conf)" \
  '{operation: "root.run", reason: "deploy the new config", script: $script, files: {"app.conf": $conf}}' |
curl -s --cacert vault-gate-ca.crt -H "Authorization: Bearer $VAULT_GATE_TOKEN" \
  -H 'Content-Type: application/json' --data-binary @- \
  https://gate.example.com:8443/api/v1/requests
```

## Read a request's state

`GET /api/v1/requests/{id}`

```json
{
  "id": "3f9a0c4e5b6d7e81",
  "operation": "secret.get",
  "state": "pending",
  "created": 1798675200,
  "expires": 1798761600,
  "approvals": 0,
  "needed": 1,
  "delivery": "waiting",
  "url": "https://gate.example.com:8443/r/3f9a0c4e5b6d7e81"
}
```

States: `pending`, `approved`, `running`, `done`, `failed`, `rejected`, `withdrawn`, `expired`. A client sees only the requests it filed while its registration is in force; any other id is 404, and a removed client's call is 401. This call never carries output.

`delivery` says where the output stands:

| `delivery` | Meaning |
|---|---|
| `waiting` | the request has not finished |
| `ready` | it finished and its output is held for collection, until an hour after it finished |
| `collected` | the output was handed out, once |
| `expired` | nobody collected the output within its hour, and it was dropped |
| `lost` | the service restarted after the request finished and before its output was collected; the service keeps outputs only in memory, so it is gone (file the request again). A root run's output is kept by the root helper and survives a restart. |
| `none` | the request ended without running (rejected, withdrawn or expired, or `failed` because the run could not start), so it has no output; a failed one says why in `outcome.summary` |

A request is `done` or `failed` only once its output is held, so a client that sees it finished and collects gets the output. Whoever ran it gives the verdict: the service for its own runs, the root helper for root runs. A run killed at its timeout is `failed` even when its process exited 0 as it was killed.

## Collect the result

`POST /api/v1/requests/{id}/result` with `Content-Type: application/json` and the body `{"wait": <seconds>}` (or `{}`).

Waits up to `wait` seconds (at most 300; 0 or no `wait` answers at once) for the request to finish, then answers with its state, its outcome and its output. Collecting spends the output, so it takes a POST with a JSON body: a GET or HEAD on this path is refused with 405 and leaves the output where it is. To check on a request without collecting anything, read its state.

```bash
curl -s --cacert vault-gate-ca.crt -H "Authorization: Bearer $VAULT_GATE_TOKEN" \
  -H 'Content-Type: application/json' -d '{"wait": 300}' \
  https://gate.example.com:8443/api/v1/requests/3f9a0c4e5b6d7e81/result
```

```json
{
  "id": "3f9a0c4e5b6d7e81",
  "state": "done",
  "outcome": { "exit": null, "summary": "1 value returned", "finished": 1798675321 },
  "delivery": "collected",
  "output": "ghp_..."
}
```

The output is given exactly once, to the client that filed the request, even when several calls race; later calls return the state and outcome with `"output": null` and `"delivery": "collected"`. An output that is empty (a command that succeeded and printed nothing) is `"output": ""`: `null` always means this call got no output, `""` that it got an empty one. The client's registration is read again in the same step that hands the output over, so a client removed while its call waits gets 401 and nothing. Output that nobody collects is dropped an hour after the request finished (`"delivery": "expired"`); a call after that hour gets nothing even if the drop has not happened yet. A restart drops the service's outputs too (`"delivery": "lost"`). When the wait ends before the request finishes, the answer has the current state, `"delivery": "waiting"` and `"outcome": null, "output": null`; call again. For `secret-read` operations the output is the secret value itself; for `command`, `http` and root runs it is the run's output with every secret value masked. `outcome.exit` is the exit code for commands and root runs and the HTTP status for `http` operations.

## Withdraw a request

`DELETE /api/v1/requests/{id}`

```bash
curl -s -X DELETE --cacert vault-gate-ca.crt -H "Authorization: Bearer $VAULT_GATE_TOKEN" \
  https://gate.example.com:8443/api/v1/requests/3f9a0c4e5b6d7e81
```

Only the client that filed it can withdraw it, and only while it is `pending` or `approved` (409 after that). The answer has the same shape as the state call. A withdrawn root run is also withdrawn from the root helper.

## Errors

Every API error is JSON with one shape:

```json
{ "error": { "code": "refused", "message": "tier read may not file secret.get" } }
```

| Status | `code` | When |
|---|---|---|
| 400 | `invalid` | malformed JSON, an unknown field, a bad name, `script` or `files` on an operation that is not a root run, a reason over 2000 bytes, arguments too long for the request record (256 KiB) |
| 401 | `unauthorized` | no usable client identity: no token where one is needed, an unknown token, a turned-off transport |
| 403 | `forbidden` | a source outside `server.allowed_sources`, a click approval from outside them |
| 403 | `refused` | the tier may not file the operation, an argument is missing, unknown or does not match its pattern, root runs are off, a host the operation does not allow, a proof that does not verify |
| 404 | `not_found` | no such operation (or it is disabled), no such request, or a request another client filed |
| 405 | `method_not_allowed` | a method the path does not take, such as a GET or HEAD on the result path, which only a POST collects |
| 409 | `conflict` | the request is no longer in a state that allows the call, or its operation, policy or host changed after it was filed (file it again) |
| 413 | `too_large` | a script over 256 KiB, files over 16 MiB, more than 64 files, a body over the route's limit |
| 415 | `unsupported_media_type` | a POST body without `Content-Type: application/json` |
| 421 | `unknown_host` | a `Host` header that is not one of the server's names |
| 429 | `rate_limited` | too many calls from one source in the current minute |
| 500 | `internal` | a store, audit log or plug-in failure; the server log has the details |

Refusals that concern a client (tier, arguments, root runs) are also written to the audit log as `refuse` records.

## Limits

| What | Limit |
|---|---|
| Client API calls | 240 per source per minute |
| Approval ceremonies (`/r/{id}/begin` and `/finish`) | 30 per source per minute |
| Enrollment and setup pages | 20 per source per minute each |
| Request body | 64 KiB, except filing a request (enough for a 256 KiB script and 16 MiB of files, base64) |
| Result wait | 300 seconds |
| Open approval ceremonies | 1024 across the server; each lasts 5 minutes |

## The SSH transport

`vault-gate ssh-entry --client <name> --id <registration>` runs as the SSH forced command. It reads the command the caller asked for from `SSH_ORIGINAL_COMMAND` and forwards it to the server's unix socket, `<state_dir>/api.sock` (mode 0660, so the SSH account must be in the service's group), naming the client in the `X-Vault-Gate-Client` header and its registration in `X-Vault-Gate-Client-Id`. Only the socket trusts those headers; over TCP they are ignored. The socket serves the client API routes above and `/healthz`, nothing else.

## Pages

These are for people, not clients; they are listed so a reverse proxy can be configured.

| Path | What |
|---|---|
| `/` | waiting requests and recent results |
| `/r/{id}` | one request: every argument, the reason, attached files with their SHA-256, a root run's script in full with line numbers, and Approve and Reject with a choice of approver and method among those the operation's policy accepts |
| `/r/{id}/status` | the request's state, for the page's own polling |
| `/r/{id}/begin`, `/r/{id}/finish` | the two steps of an approval: begin makes a claim bound to the request's digest and a one-time nonce and starts the method's ceremony; finish checks the proof, spends the nonce and records the approval |
| `/enroll/{token}` | a one-time enrollment link the CLI prints, to enroll a passkey or another method from a phone. Finishing spends the link and installs the credential in one step, so a link installs at most one credential: a second tab, a link revoked or expired meanwhile (judged once the link's lock is held), installs nothing. A link is bound to the approver it was made for: removing the approver (`vault-gate approvers remove`) ends every link made for them, also once someone is added under the same name. A link made for a name no approver has yet is for whoever is first added under that name, by the link itself or by `vault-gate approvers add`. A wrong answer installs nothing and leaves the link usable; a failure after which the credential may be in (the store replaced but not yet synced to disk) leaves the link spent. The page and its first step already say a link is no longer valid (403) when the approver store would refuse it at the finish, its approver removed or a first-approver link closed: they ask the store the check the finish makes, and the finish decides again under the store's lock. |
| `/setup?token=...` | the setup page: the same posture report as `vault-gate doctor` with each finding's fix, the CA fingerprint and download for a self-signed server, and links to enroll the first approver. A first-approver link works only until the first credential is enrolled: once one is, through a link or with `vault-gate auth add` on the server, every such link is closed for good, also if every credential is removed again later (enroll with `vault-gate auth add` on the server then). The approver store decides this under its own lock as the credential goes in, and records it there, so a CLI enrollment and a link finishing at the same moment cannot both install a first credential. The page offers the form only while the store says first-approver links are open. It only reads; it never changes configuration. The token is in `<state_dir>/setup-token`. |
| `/ca.crt` | vault-gate's own CA certificate, when TLS is self-signed |
| `/.well-known/acme-challenge/{token}` | ACME http-01 answers; on port 80 when the configuration listens there, which otherwise redirects to the approval URL |
| `/healthz` | `ok` |

Every response carries `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, a Content-Security-Policy with `frame-ancestors 'none'` (pages allow only their own script and style by a per-response nonce), and HSTS when served over TLS. Every value on a page that came from a client is shown by an allow-list renderer: printable ASCII as it is, and every other character as a visible `⟦U+XXXX⟧` mark, so nothing in a request can hide, reorder or imitate text.

Plain HTTP is served only on loopback addresses, unless `tls.source = "proxy"` puts a TLS-terminating reverse proxy in front.
