# Notifications

When a request arrives, vault-gate can tell the people who approve it, with a link to that request's approval page. Several channels can be on at once; each is one `[[notify]]` entry in `config.toml`. With no entries nothing is sent and approvers open the page themselves.

A notification carries only the client name, the operation name and the link. It never carries arguments, reasons or secret values: the notice the channels receive does not hold them. Set `include_operation = false` on a channel to drop the client and operation too, so the message reads "vault-gate: a request is waiting: https://gate.example.com/r/1234" and nothing else.

The link is the approval page, so a notification is only as private as the channel it goes to. The page still needs the approver to prove who they are; the link alone approves nothing.

## What has been tested against what

Tested against a real server, with the message read back through the server's own API: Gotify (the official `gotify/server` image) and Matrix (the official `matrixdotorg/synapse` image, a throwaway user and room), by `packaging/test-notify.sh`; ntfy, the generic webhook and email in earlier test rounds.

Tested only against stand-ins: Pushover, Discord and Slack. No real message is sent to those services. Each stand-in is a small local server written from the provider's published API documentation, which was read from the vendors' own sites on 2026-12-20: for Pushover the messages API (https://pushover.net/api); for Discord Execute Webhook (https://discord.com/developers/docs/resources/webhook), the allowed mentions object (https://discord.com/developers/docs/resources/message) and rate limits (https://discord.com/developers/docs/topics/rate-limits); for Slack incoming webhooks (https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks) and text escaping (https://docs.slack.dev/messaging/formatting-message-text). The tests check each request vault-gate sends against that documentation: method, path, headers, body, and that the credential travels only where the documentation puts it. They show that vault-gate follows the documented API, not that the live services accept the message; run `vault-gate notify test` after adding one of these channels to see the live answer. The same stand-in (`crates/gate-notify/examples/standins.rs`) answers the real binary in `packaging/test-notify.sh`. See [development.md](development.md).

## What the messages say

For a new request:

```
vault-gate: alice-laptop asks to run read-backup-key. Approve or reject: https://gate.example.com/r/1234
```

Later events are short lines: "vault-gate: read-backup-key for alice-laptop was approved: <url>", the same for rejected, done and failed. `vault-gate notify test` sends "vault-gate: test notification. Approval pages open at <url>".

## How sending behaves

Sending never holds up the request. Each channel is sent from its own background thread, with a 10 second limit per attempt and at most one retry. Whether to retry is decided in one place, from the failure as the connection reported it. A failure that may pass is retried: a 429, a 5xx, a connection that was refused, reset or timed out, and an SMTP reply in the 4yz range. When a 429 or a 5xx carries `Retry-After`, as a number of seconds or as an HTTP date, the retry waits that long (a date is measured against the clock at the time of the failure, and one already past means no wait); without it the wait is 2 seconds, and a server that asks for more than 30 seconds is not retried. A failure that would happen again is not retried: a TLS or certificate failure, a name that does not resolve, any other 4xx, a redirect, an SMTP reply in the 5yz range, and anything on this machine (a credential the store cannot give, a message or request that cannot be built). Pushover is the exception that follows its own documentation: a 429 is its monthly quota and is not retried, and a repeat waits at least 5 seconds. A channel that fails is logged to stderr (kind, request id, why it was or was not retried, and the error, with any credential removed) and the request carries on.

The last result of each channel is kept in the state directory under `notify-status/`, one file per channel named by the channel's identity: a SHA-256 of its kind, its options and the name of its credential item and field (never the credential's value). Each file is replaced atomically by whichever process sends on that channel, the service or `vault-gate notify test`, so neither can undo the other's record or another channel's. A channel keeps its record when the list is reordered; a channel whose kind, options or credential reference change starts with no record, and so does a new one in the place of an old one. `include_operation` is not part of the identity, so `tighten notifications` keeps the records. For Discord and Slack the whole destination is the secret webhook URL, so a new URL saved in the same item keeps the old record until the next message. Records of channels no longer in the configuration are removed when a setup or tighten run that changes the configuration is kept, never by the service or `notify test`: a service started with a candidate configuration that the run then undoes leaves the records of the channels that stay. A configuration edited by hand leaves the old records until the next kept run; they are not shown, since only configured channels are read. The directory and each file are given the state directory's owner (the service account) before they appear, so a `notify test` run as root and stopped at any point leaves nothing the service cannot write. A `notify test` run before setup has made the service account can only make them root's; the directory is part of the state setup hands to the account, with the audit log and the stores, so setup gives it and its files to the service, as does the owner repair after every command run as root. `vault-gate doctor` shows a warning for a channel whose last message failed, with `vault-gate notify test` as the fix; the warning goes when a later message or test succeeds. Notifications are a convenience, not a gate: an approver who is never told can still find the request in the approval page.

Options are checked when the service starts. A missing option, an option name that is not recognized (so a typo is caught), a bad port or address, or a webhook that is not https stops the start with a message that names the entry, for example `[[notify]] #2: slack notification needs credentials (the incoming webhook URL)`.

Notifications connect directly unless `server.outbound_proxy = "http://host:port"` names a proxy, as for ACME and the DNS providers ([TLS-AND-DNS.md](TLS-AND-DNS.md#outbound-connections)); a server on this host's loopback, such as a local ntfy, is always reached directly. A proxy named in the service's environment (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`) is never used, so it never sees a channel's token or webhook URL. Email goes straight to its SMTP server either way.

A redirect is not followed. A server that answers 301, 302, 303, 307 or 308 makes the send fail with "HTTP 301 (a redirect ...)": following it would turn the POST into a GET that the new address may answer with 200, so the message would count as sent and never arrive, and a credential in a header would travel to wherever the answer points. The usual cause is an `http://` address behind a proxy that redirects to `https://`; put the address it leads to in the options.

Text that comes from a request (the client and operation names, which are limited to letters, digits and `. _ -`) goes into each channel as plain text. Control characters and the invisible characters that reorder or hide text become spaces, Discord is told to mention nobody (`allowed_mentions` with no parse types) and its markdown characters in the names are escaped with a backslash, Slack's `&`, `<` and `>` are sent as entities so a name cannot become `<!channel>` or a link, and Matrix's HTML body escapes everything but the one link it builds. The reason a client gives for a request is never sent.

Credentials are secret references, `credentials = { item = "name", field = "password" }`, read from the secret store when a message is sent. A locked store does not stop the service starting; it makes sends fail until it is unlocked. The `field` defaults to `password`.

## Testing a channel

```
vault-gate notify test
```

sends one test message through each configured channel, once and without the retry, and reports for each whether it was accepted or the error (an HTTP status, a refused connection, an SMTP reply). Run it after adding a channel and again after rotating its credential. Every run posts a new message, so the room or the app shows each run.

`vault-gate doctor` reports the notifications level and which kinds are configured, and warns about a channel whose last real or test message failed. It sends nothing itself, so a channel that has not been used since it broke shows no warning: `notify test` is the check.

## ntfy

ntfy sends a push message to a topic; it works with the public server or your own.

Create the credential only if your server needs one. On a server with access control, make an access token (`ntfy token add alice`, or Account then Access tokens in the web app) or use a user and password. Store a token as it is (it starts with `tk_`) or store `user:password` as one value; vault-gate sends the first as a bearer token and the second as HTTP Basic. A public topic needs no credential, but then anyone who guesses the topic name can read your approval links, so pick a long random topic name.

```toml
[[notify]]
kind = "ntfy"
options = { url = "https://ntfy.example.com", topic = "vault-gate-9f3a1c7e2b", priority = "high" }
credentials = { item = "ntfy-token", field = "password" }
```

Options: `topic` (required), `url` (default `https://ntfy.sh`), `priority` (1 to 5, or min, low, default, high, max, urgent). The message opens the approval page when tapped.

## Gotify

Create an application in the Gotify web interface (Apps, Create Application) and copy its token. Store the token as the credential.

```toml
[[notify]]
kind = "gotify"
options = { url = "https://gotify.example.com", priority = "7" }
credentials = { item = "gotify-app", field = "password" }
```

Options: `url` (required), `priority` (0 to 10, default 5). Tapping the message opens the approval page.

## Pushover

In the Pushover website, register an application (Create an Application/API Token) and copy its API token: that is the credential. Your user key is on your dashboard; it goes in the options because it identifies the recipient rather than authorizing anything alone.

```toml
[[notify]]
kind = "pushover"
options = { user = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG" }
credentials = { item = "pushover-app", field = "password" }
```

The approval link is sent as the message's supplementary URL. `endpoint` overrides the API address (default `https://api.pushover.net/1/messages.json`), for a proxy or a test.

## Email

Any SMTP server will do: your own, or a provider's relay. Create a mailbox or an app password for vault-gate and store the password as the credential. `security` is `starttls` (default, port 587), `tls` (implicit TLS, port 465) or `none` (port 25; use only to a server on the same machine or a trusted network, as the password and message travel in clear). `smtp_port` overrides the port. `to` is a comma-separated list. Leave out `username` and the credential for a relay that accepts mail without logging in.

```toml
[[notify]]
kind = "email"
options = { smtp_host = "smtp.example.com", smtp_port = "587", security = "starttls", from = "vault-gate@example.com", to = "alice@example.com, bob@example.com", username = "vault-gate@example.com" }
credentials = { item = "smtp-password", field = "password" }
```

The message is plain text with the subject "vault-gate: approval needed".

## Matrix

Create an account for vault-gate on your homeserver (or use a bot account), join it to the room, and get an access token (in Element: Settings, Help and About, Access Token; for a bot, log in through the client API). Store the token as the credential. The room is the internal room id (Room settings, Advanced), which starts with `!`, not the alias.

```toml
[[notify]]
kind = "matrix"
options = { homeserver = "https://matrix.example.com", room = "!abc123def456:example.com" }
credentials = { item = "matrix-token", field = "password" }
```

The message is an `m.room.message` with a plain body and an HTML body where the link is a real link. Each notice has a fixed transaction id, so the retry cannot post twice.

## Discord

In the channel's settings choose Integrations, Webhooks, New Webhook, and copy the webhook URL. The URL contains a secret, so it is the credential, not an option. The message mentions nobody.

```toml
[[notify]]
kind = "discord"
credentials = { item = "discord-webhook", field = "password" }
```

## Slack

Create a Slack app with an incoming webhook (api.slack.com/apps, Incoming Webhooks, Add New Webhook to Workspace), pick the channel, and copy the webhook URL. Store it as the credential.

```toml
[[notify]]
kind = "slack"
credentials = { item = "slack-webhook", field = "password" }
```

Discord and Slack webhook URLs must be https (a plain http URL is accepted only to this machine, for testing). Error messages never contain the URL.

## Generic webhook

For anything else: vault-gate POSTs the notice as JSON to a URL.

```toml
[[notify]]
kind = "webhook"
options = { url = "https://hooks.example.com/vault-gate", header = "X-Api-Key", signing_item = "webhook-signing", signing_field = "password" }
credentials = { item = "webhook-api-key", field = "password" }
```

The body is the notice:

```json
{"request_id":"1234","operation":"read-backup-key","client":"alice-laptop","url":"https://gate.example.com/r/1234","event":"new"}
```

With `include_operation = false`, `operation` and `client` are empty strings. `event` is one of new, approved, rejected, done, failed, or test.

Options: `url` (required); `header`, the name of one extra request header, whose value is the channel's credential (give both or neither); `signing_item` and `signing_field` (default `password`), a second secret used to sign the body. When a signing secret is set, every request carries `X-Vault-Gate-Signature: sha256=<hex>`, the HMAC-SHA256 of the exact request body bytes keyed with that secret. A receiver recomputes it over the body it received and compares in constant time; refuse a request whose signature is missing or differs. Generate the signing secret as 32 random bytes, for example `openssl rand -hex 32`.
