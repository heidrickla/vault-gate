# TLS, certificate authorities and DNS

Approvers open vault-gate's approval page in a browser, and passkeys only work on a page the browser trusts. This guide covers where vault-gate's certificate comes from, which certificate authorities it can use, the DNS providers it can drive for ACME and pinning, client certificates for automated clients, and the two DNS protections (CAA pinning and the DNS pin).

Everything here is set in `/etc/vault-gate/config.toml`. Credentials are never written in that file: each one is a reference to an item in the secret store (`{ item = "...", field = "password" }`), so a DNS token is itself behind vault-gate. `vault-gate doctor` shows where the `tls` and `dns` pieces stand, and asks the configured DNS provider to check its credential and its access to the approval host's zone, so a wrong token shows there and not at the first certificate order. `vault-gate tighten tls` or `vault-gate tighten dns` moves a piece a step up.

Every TLS connection vault-gate accepts or makes itself prefers the hybrid post-quantum key exchange X25519MLKEM768, and falls back to X25519 or TLS 1.2 with a peer that lacks it. Behind a reverse proxy, the proxy decides what browsers get.

## Choosing a TLS source

| `tls.source` | Use it when | Posture |
|---|---|---|
| `self-signed` | You are trying vault-gate out, or every approver's device can be made to trust a private CA. | open |
| `files` | You already have a certificate and key, from a reverse proxy, an internal PKI or another ACME client. | basic |
| `acme` | vault-gate has a public DNS name and should get and renew its own certificate. | basic; strict with `caa_pin` |
| `proxy` | A reverse proxy (Caddy, nginx, Traefik) terminates TLS in front of vault-gate. | basic |

### self-signed

The default. On first start vault-gate creates its own certificate authority in `<state_dir>/tls/ca.crt` and `ca.key` (ECDSA P-256, valid ten years) and prints its SHA-256 fingerprint. The CA carries X.509 name constraints that limit it to the server's names and the loopback names (`localhost`, `127.0.0.1`, `::1`), so even if its key leaked it could not sign a certificate for any other site. It then signs a server certificate for the public URL's host, every entry in `tls.names` and the loopback names, valid 397 days (the longest browsers accept), kept in `<state_dir>/tls/server.pem` and re-issued automatically 30 days before it expires or as soon as the names change. The loopback names let `vault-gate client` on the server itself reach `https://localhost:8443` with no configuration; a CA created by an earlier version without them is kept, and its server certificate leaves them out.

```toml
[server]
public_url = "https://gate.example.com:8443"

[tls]
source = "self-signed"
names = ["192.0.2.10", "gate.internal.example.com"]
```

Each approver then installs `ca.crt` once, after checking its fingerprint against the one vault-gate printed:

- iPhone and iPad: open the file, install the profile in Settings, then turn on full trust for it in Settings, General, About, Certificate Trust Settings.
- Android: Settings, Security, Encryption and credentials, Install a certificate, CA certificate.
- Windows: import it into "Trusted Root Certification Authorities" for the current user.
- macOS: add it to the login keychain and set it to "Always Trust".
- Firefox keeps its own store: Settings, Privacy and Security, Certificates, View Certificates, Authorities, Import.

If you later add a name outside the CA's constraints (for example a second domain), vault-gate sets the old CA aside as `ca.crt.old-<time>`, creates a new one and logs it; approvers have to trust the new fingerprint. Names under a domain the CA already covers (`approve.gate.example.com` under `gate.example.com`) need no new CA.

Passkeys need a DNS name: browsers refuse WebAuthn on a bare IP address, so give the server a name even on a home network.

### files

vault-gate reads a PEM certificate chain (leaf first) and a PEM private key (PKCS#8, SEC1 or PKCS#1). It checks every 30 seconds whether either file changed and swaps the new pair in without restarting; a pair whose key does not match its certificate is refused and the old one stays in use.

```toml
[tls]
source = "files"
cert_file = "/etc/vault-gate/tls/fullchain.pem"
key_file = "/etc/vault-gate/tls/privkey.pem"
```

Make the key readable by vault-gate's service user only (mode 0600 or 0640 with a dedicated group), in directories that user can enter outside `/home`, `/root` and `/run/user`, which the service's sandbox hides. Setup refuses certificate files the service account cannot open, asked of the account inside the service's sandbox, and `doctor` reports them ([SETUP.md](SETUP.md#files-the-service-opens)). This is the source to use with an existing certbot, acme.sh or lego setup: point it at their output files and the renewals are picked up on their own.

### acme

vault-gate runs its own ACME client (RFC 8555). The account is created on first use and kept in `<state_dir>/tls/acme-account.json`; the certificate chain, its key and its issuance record are kept together in `<state_dir>/tls/acme.pem` (both mode 0600), written in one atomic step. The issuance record (a `VAULT-GATE ACME ISSUANCE` block after the key) names the leaf certificate and its public key by SHA-256, and the directory and account that ordered it. A stored certificate is served only when that record names this leaf and key, the key matches the leaf, the directory is the configured one, the account is the one kept here for that directory, and the certificate is unexpired and covers the configured names. This is checked at every start and at every maintenance pass (hourly), and a certificate fresh from the CA is served only once it passes the same check. Until a certificate passes, vault-gate serves a short-lived self-signed placeholder, so the listener can answer the CA, and orders one. The certificate is renewed when fewer than `renew_days` (default 30) remain, or when a third of its lifetime remains if that is less (a CA that issues one-day certificates, as step-ca does by default, gets one renewal a day, not one on every check); a failed attempt is retried after 5 minutes, then with growing gaps up to 6 hours, and logged each time.

So the old certificate is never served once it no longer matches: when `tls.acme.directory` changes (from a staging CA to production, say), the placeholder is served from the next start until the new directory's certificate arrives, ordered with a new account and a CAA pin on that account; the old directory's account is set aside (`acme-account.json.old-<time>`) and never pinned again. An account file that is missing or cannot be read means the account is unknown: the certificate it ordered is withdrawn, an unreadable file is set aside (`acme-account.json.unreadable-<time>`), and a new account orders a new certificate. A certificate file without its issuance record, or with a record for another leaf or account, is never served.

```toml
[server]
public_url = "https://gate.example.com"

[tls]
source = "acme"

[tls.acme]
directory = "letsencrypt"
email = "admin@example.com"
challenge = "dns-01"
domains = ["gate.example.com"]   # empty means the public URL's host
renew_days = 30
```

Challenges:

| `challenge` | How the CA checks | Needs |
|---|---|---|
| `http-01` | fetches `http://<name>/.well-known/acme-challenge/<token>` | port 80 on the name reaching vault-gate's plain-HTTP listener (or a forward to it) |
| `tls-alpn-01` | opens TLS to `<name>:443` with ALPN `acme-tls/1` | port 443 on the name reaching vault-gate's TLS listener |
| `dns-01` | looks up `_acme-challenge.<name>` TXT | a `[dns]` provider; works with no inbound port at all, and is the only one for wildcard names |

With `dns-01`, vault-gate waits until every authoritative nameserver of the zone serves the record (it asks them directly, so no resolver cache sits in between) before telling the CA to look, for up to ten minutes, and removes the record afterwards. Each nameserver is asked at its addresses in turn until one answers, so a host without an IPv6 route checks over IPv4 and is not held back; a nameserver none of whose addresses answer is left out of the check. Since `dns-01` needs nothing open to the internet, it is the best fit for a vault-gate that should only be reachable from a home or office network.

### proxy

vault-gate listens on plain HTTP (keep it on `127.0.0.1`) and a reverse proxy in front does TLS. Set `server.trusted_proxy` to the proxy's address so vault-gate trusts its `X-Forwarded-For` and no one else's. The proxy's own certificate handling applies; vault-gate's ACME, CAA and client-certificate features are not used. Examples for Caddy, nginx and Traefik are in `deploy/`.

## Outbound connections

vault-gate's own calls out, to the ACME CA and to the DNS provider's API (and its notifications, see [NOTIFICATIONS.md](NOTIFICATIONS.md)), connect directly. A proxy named in the service's environment (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) is never used, so an ambient proxy never receives the ACME account's traffic or a provider's API credential. Where the host can reach the internet only through a proxy, name it:

```toml
[server]
outbound_proxy = "http://proxy.example.com:3128"
```

It is `http://host:port`, with no user name or path; anything else stops the start. An `https://` call tunnels through it with `CONNECT`, so the proxy sees the host and port but not the request. This host's loopback (`localhost`, `127.0.0.0/8`, `::1`), such as a local Pebble or acme-dns, is always reached directly. The choice is made for each call's own address: the endpoints an ACME directory names go through the proxy or directly as their own host requires, whatever the directory's address was. `vault-gate doctor` shows the proxy in its network line when one is set. The `bw` and `bws` CLIs get the same proxy, and none for a vault server on this host's loopback ([SECRETS.md](SECRETS.md)). The setting does not apply to an `http` operation in the catalogue, which names its own `proxy` ([SECRETS.md](SECRETS.md)), or to `rfc2136` and the DNS checks, which speak DNS, not HTTP.

## Certificate authorities

`tls.acme.directory` takes one of these names, or any ACME directory URL.

| Name | CA | EAB | Notes |
|---|---|---|---|
| `letsencrypt` | Let's Encrypt | no | The default. CAA identity `letsencrypt.org`. |
| `letsencrypt-staging` | Let's Encrypt staging | no | Untrusted test certificates with generous rate limits; use it while setting up, then switch. |
| `zerossl` | ZeroSSL (issued by Sectigo) | required | CAA identity `sectigo.com`. |
| `buypass` | Buypass Go SSL | no | CAA identity `buypass.com`. Check Buypass's site for the current status of this free service before relying on it. |
| `buypass-staging` | Buypass test | no | |
| `google` | Google Trust Services | required | CAA identity `pki.goog`. |
| `google-staging` | Google Trust Services staging | required | Keys come from the staging endpoint. |

External account binding (EAB) ties the new ACME account to an account you hold with the CA. Put the key ID in `tls.acme.eab_kid` and the HMAC key (as given, base64url) in a vault item referenced by `tls.acme.eab_hmac`. EAB is only used when the ACME account is created; after that the stored account is reused.

```toml
[tls.acme]
directory = "zerossl"
eab_kid = "kid-from-the-ca"
eab_hmac = { item = "zerossl-eab", field = "password" }
```

Where to get EAB credentials:

- ZeroSSL: sign in at zerossl.com, open Developer, and choose "Generate" under EAB Credentials.
- Google Trust Services: in a Google Cloud project, enable the Public Certificate Authority API, then run `gcloud publicca external-account-keys create`. For `google-staging`, first point gcloud at the staging endpoint with `gcloud config set api_endpoint_overrides/publicca https://preprod-publicca.googleapis.com/`. The command prints `keyId` (use it as `eab_kid`) and `b64MacKey` (store it as the vault item).

Changing `directory` later makes vault-gate set the old account file aside and create a new account at the new CA on the next renewal.

### A private ACME server

Any RFC 8555 server works: smallstep step-ca, a corporate PKI with ACME, or Pebble for testing. Give the full directory URL, and give the server's root certificate in `ca_bundle` so vault-gate trusts its TLS (it is added to the public roots, not used instead of them):

```toml
[tls.acme]
directory = "https://ca.example.com/acme/acme/directory"   # step-ca: /acme/<provisioner>/directory
ca_bundle = "/etc/vault-gate/tls/internal-root.pem"        # step-ca: `step ca root internal-root.pem`
challenge = "http-01"
```

Approvers' devices must trust that root as well, exactly as with `self-signed`. vault-gate accepts plain `http://` directory URLs only on `127.0.0.1`, `localhost` or `[::1]`, for a local Pebble. For CAA pinning with a private CA, vault-gate uses the `caaIdentities` the directory publishes in its `meta`; if it publishes none, `caa_pin` reports that there is nothing to pin to.

## DNS providers

`[dns]` names one provider. It is used for ACME `dns-01`, for writing the CAA pin, and for reading records for the DNS pin.

```toml
[dns]
provider = "cloudflare"
credentials = { item = "cloudflare-dns-token", field = "password" }
options = { zone_id = "023e105f4ecef8ad9ca31a8372d0c353" }
```

`options.api_url` replaces a provider's API address (for a compatible endpoint or a test server); it must be `https://`, or `http://` on the loopback address. Every provider finds the zone that holds a name by itself unless an option names it.

| Provider | dns-01 | CAA pin | DNS pin | Credential |
|---|---|---|---|---|
| `cloudflare` | yes | yes | yes | API token |
| `route53` | yes | yes | yes | `<access key id>:<secret access key>` |
| `digitalocean` | yes | yes | yes | personal access token |
| `hetzner` | yes | yes | yes | DNS Console API token |
| `desec` | yes | yes | yes | deSEC token |
| `gandi` | yes | yes | yes | personal access token |
| `porkbun` | yes | yes | yes | `<api key>:<secret api key>` |
| `duckdns` | yes | no | no | account token |
| `rfc2136` | yes | yes | yes | TSIG key secret (base64) |
| `acme-dns` | yes | no | no | none (registers itself) |
| `manual` | yes | no | yes (reads public DNS) | none |

Give each credential the least it needs: write access to the one zone vault-gate's name lives in, and where the provider allows it, to the TXT and CAA records of that name only.

### What was tested against what

Testing uses no real provider account. Cloudflare was checked against the real service in an earlier round, RFC 2136 against a real name server. For the rest:

| Provider | Tested against | Where |
|---|---|---|
| `acme-dns` | the real server (the official `joohoi/acme-dns` image) and a real local Pebble CA: registration, the stored account, the wait for the CNAME, a certificate for a name and its wildcard, a rejected credential | `packaging/test-acme-dns.sh` |
| `route53`, `digitalocean`, `hetzner`, `desec`, `gandi`, `porkbun`, `duckdns` | a stand-in written from the provider's published API documentation, not the real service. Route 53's stand-in verifies every SigV4 signature with its own implementation, checked against AWS's published test vectors | `crates/gate-net/tests/dns_standins/` |

The stand-ins check method, path, headers, body and authentication of every request, TXT add and removal, CAA write and replacement (never leaving the name without a CAA set on the way), reading records for the DNS pin, pagination, rate limit and error replies, and that no credential reaches an error message even when the server echoes the request. What a real service does that its documentation does not say (undocumented limits, error texts, behaviour of a record vault-gate did not create) is not covered.

### cloudflare

Create an API token in the Cloudflare dashboard (My Profile, API Tokens, Create Token, "Edit zone DNS" template) with the permission Zone, DNS, Edit, and under Zone Resources include only the specific zone. Either also grant Zone, Zone, Read for that zone so vault-gate can find the zone by name, or set `options.zone_id` (shown on the zone's Overview page) and leave the token at DNS Edit alone. Restricting the token to vault-gate's IP address under Client IP Address Filtering narrows it further.

### route53

Create an IAM user (or use an existing identity that issues long-lived keys) with a policy for the one hosted zone, and store `<access key id>:<secret access key>` in the vault item. Temporary STS credentials (with a session token) are not supported.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["route53:ListResourceRecordSets", "route53:ChangeResourceRecordSets"],
      "Resource": "arn:aws:route53:::hostedzone/Z0123456789EXAMPLE",
      "Condition": {
        "ForAllValues:StringEquals": {
          "route53:ChangeResourceRecordSetsNormalizedRecordNames": ["_acme-challenge.gate.example.com", "gate.example.com"],
          "route53:ChangeResourceRecordSetsRecordTypes": ["TXT", "CAA"]
        }
      }
    },
    {
      "Effect": "Allow",
      "Action": "route53:ListHostedZonesByName",
      "Resource": "*"
    }
  ]
}
```

Set `options.hosted_zone_id = "Z0123456789EXAMPLE"` and the second statement can go. The lookup by name finds only public hosted zones, and finds the public one when private zones of the same name exist beside it.

### digitalocean

Create a personal access token (API, Tokens) with custom scopes, choosing only the domain scopes (create, read, update and delete). DigitalOcean tokens cannot be limited to one domain, so a dedicated team for the domain is the way to contain it. `options.zone` names the domain if you want to skip the lookup.

### hetzner

Create an API token in the Hetzner DNS Console (API tokens). These tokens reach every zone in the DNS Console account, so keep vault-gate's zone in an account of its own if that matters. This provider speaks the DNS Console API at dns.hetzner.com; zones that have moved to the newer Hetzner Console may not be reachable through it. `options.zone_id` names the zone.

### desec

Create a token at desec.io (Token management) without the "manage tokens" permission. deSEC tokens can carry record-set policies: give the token a default policy that denies writes, and policies allowing writes to `_acme-challenge.gate` TXT and `gate` CAA in your domain (and read access for the DNS pin). deSEC's minimum TTL is one hour, which does not slow `dns-01` down because vault-gate checks the authoritative servers directly. `options.zone` names the domain.

### gandi

Create a personal access token in the Gandi dashboard with the permission to manage the domain's technical configuration (LiveDNS), limited to the one domain and with a short expiry you renew. `options.zone` names the domain.

### porkbun

Create an API key at porkbun.com (Account, API Access), then turn on "API Access" for the one domain in Domain Management; the key only reaches domains where it is on. Store `<api key>:<secret api key>`. `options.zone` names the domain.

### duckdns

The account token from the duckdns.org page, for names under `duckdns.org`. DuckDNS keeps one TXT record per subdomain and has no API for CAA or for reading records, so neither pin is available. The token has to travel in the update URL; vault-gate keeps it out of every log message. DuckDNS holds one TXT value per subdomain, so a certificate cannot cover a name and its wildcard (or two names under one subdomain): vault-gate refuses the second value with an error instead of replacing the first before the CA has checked it.

### rfc2136

DNS UPDATE (RFC 2136) over TCP, signed with TSIG HMAC-SHA256, for a nameserver you run: BIND, Knot, PowerDNS, Technitium and others. Every reply must carry a valid signature from the same key.

```toml
[dns]
provider = "rfc2136"
credentials = { item = "tsig-vault-gate", field = "password" }   # the key's base64 secret
options = { server = "ns1.example.com:53", key_name = "vault-gate", zone = "example.com" }
```

With BIND, create the key with `tsig-keygen -a hmac-sha256 vault-gate`, include it in `named.conf`, and grant it only the records it needs:

```
zone "example.com" {
    type primary;
    file "/var/lib/bind/example.com.zone";
    update-policy {
        grant vault-gate name _acme-challenge.gate.example.com. TXT;
        grant vault-gate name gate.example.com. CAA;
    };
};
```

Knot DNS does the same with an `acl` using `update-type: [TXT, CAA]` and `update-owner-match: equal`; PowerDNS uses the `TSIG-ALLOW-DNSUPDATE` zone metadata; Technitium allows dynamic updates per zone with a TSIG key and a record list. The DNS pin reads records by asking `server` directly.

When the nameserver rejects the TSIG signature, vault-gate says which part is wrong, from the TSIG error the server returns (RFC 8945): the key's name is unknown to the server (`BADKEY`), its secret differs (`BADSIG`), the clocks differ by more than five minutes (`BADTIME`), or the algorithm is not accepted (`BADALG`). A server that answers without any signature (some refuse an unknown key that way) gives an error saying so and naming the key. The credential is checked only when a record is first written, which for `dns-01` is the first order, so run `vault-gate serve` once against the zone (or order a certificate) after changing the key.

### acme-dns

[acme-dns](https://github.com/joohoi/acme-dns) is a small DNS server that holds nothing but ACME challenge records, so the credential vault-gate keeps can change nothing else. Set `options.server` to its API URL. On first use vault-gate registers with it, keeps the returned credentials in `<state_dir>/acme-dns.json` (mode 0600), and prints the one record you add to your zone:

```
_acme-challenge.gate.example.com. CNAME d420c923-5c35-4e3c-a7a0-7c1e1a1f0b2d.auth.example.org.
```

vault-gate follows that alias when it waits for propagation. `options.server` must be an `https://` URL, except on the loopback address, where plain `http://` is accepted. acme-dns keeps the two newest values per registration, which is what a name and its wildcard need. acme-dns cannot write CAA records or report your zone's records, so neither pin is available.

### manual

vault-gate prints each TXT record to add and waits until the zone's authoritative servers serve it, or until you press Enter in the terminal that runs it, for up to an hour. It reads records from public DNS for the DNS pin. It cannot write CAA records.

## CAA pinning

A CAA record (RFC 8659) says which CAs may issue for a name. With `tls.acme.caa_pin = true` vault-gate writes, on each certificate name, a pin to its own ACME account and challenge method (RFC 8657):

```
gate.example.com. CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789; validationmethods=dns-01"
gate.example.com. CAA 0 issuewild ";"
```

Then no other CA, no other account at the same CA, and no other validation method can get a certificate for the name, and no wildcard can be issued over it (a wildcard name in `domains` puts the same pin in `issuewild` as well, in place of the `;`). vault-gate sets the records right after the ACME account exists and before ordering, checks them at every renewal and once a day, and puts them back if they changed. It needs a provider that can write CAA records (not `manual`, `duckdns` or `acme-dns`; config validation and `tighten tls` refuse the others) and makes the `tls` piece `strict`. A change never leaves the name without CAA records on the way: route53, desec, gandi and rfc2136 replace the record set in one call, and with cloudflare, digitalocean, hetzner and porkbun vault-gate adds the new records before it deletes the old ones, so a provider error or a stop part way leaves the old restrictions in force and the next check finishes the change. `vault-gate tighten tls` changes configuration only; the service writes the records when it starts (the tighten step restarts it). Until then `doctor` reports the level from the configuration, and the zone has no pin. When the pin changes because vault-gate moved to another account or directory, the old account is no longer admitted: a CA that checks CAA (Let's Encrypt, and any CA that follows RFC 8659) refuses orders from it. CAs look up CAA at the name and then each parent, so a pin on `gate.example.com` applies to that name even if the parent zone has other CAA records.

## The DNS pin

With `dns.pin = true` vault-gate records the approval hostname's DNS state (and the ACME names' when ACME is the source) in `<state_dir>/dns-pin.json`, taken with `vault-gate tighten dns` inside the change's run (an undone change leaves the pin that was there before), and compares it again before any request is released: before accepting a person's approval, before an auto or reuse approval, and again when a run starts. The state has two halves. From the provider's API: the zone's own A, AAAA and CAA records at the name. From the zone's authoritative nameservers, asked directly the way a CA asks them: the delegation (each zone asked on the way and its NS set), the aliases (CNAME) the name leads to for A and for AAAA, the A and AAAA addresses at the end of them, and the CAA set a CA would apply (RFC 8659): the name's own or else the nearest parent's, up to and including the top-level domain, following aliases at each, and for a wildcard name `*.example.com` the set of `example.com`. A parent the DNS says does not exist (NXDOMAIN for it and every name above it, as for a top-level domain used only inside a network, such as `.lan`) has no CAA set. Wildcard names in `tls.acme.domains` are pinned like any other. The second half is what browsers and CAs act on, so it catches what the zone's records alone do not show: an alias target that moved, a provider's proxy turned on or off, a CAA change on a parent name, or the domain delegated to other nameservers.

Every nameserver of every zone on the way is asked (at each of its addresses until one replies, over UDP and again over TCP when the reply is truncated), and each must answer the same: records, or proof that there are none (NXDOMAIN, or an empty answer with the zone's SOA, from a server that says it is authoritative for the zone). A nameserver that cannot be reached, a referral, an error, an answer that is not authoritative, a reply truncated over TCP, an alias chain longer than 8 names, or two nameservers that disagree (one replica updated before another, during a rollout) is not a state the pin can hold, and the check fails closed. If anything changed, or the provider or the nameservers cannot be asked, nothing is released until you look and take the pin again: approvals are refused, auto and reuse requests stay pending, and an approved request that has not started fails without running. Rejections still go through. `vault-gate tighten dns` takes the pin before it turns `dns.pin` on, and once the piece is strict, running it again offers to take the pin again from the records as they are now. Both are runs like any other change: the pin file is journaled first, the change is kept only with its record in the audit log, and a run that fails or is stopped puts the earlier pin back. The pin file belongs to the service account, mode 0600. The pin holds vault-gate's own CAA records too, so when vault-gate moves its CAA pin to another account or directory the pin no longer holds and approvals are refused until a person has looked at the zone and run `vault-gate tighten dns` to take it again. That is deliberate: taking the pin again automatically would also accept whatever else changed in the zone at that moment. This catches someone who gained access to your DNS account redirecting the approval page elsewhere. It needs a provider that can read records (see the table above); the comparison treats differently written but equal CAA records as the same.

## Client certificates (mTLS)

With `clients.mtls = true`, automated clients can authenticate with a certificate from vault-gate's client CA, a second CA kept apart from the server's in `<state_dir>/tls/client-ca.crt` and `client-ca.key` (ECDSA P-256, ten years). `vault-gate clients add <id> --transport mtls` issues one: an ECDSA P-256 key and a certificate whose common name is the client's id, with the client-authentication purpose only. The bundle holds the certificate, the key, the client CA and the certificate's SHA-256 fingerprint. The client's registration keeps that fingerprint, and only that certificate authenticates the client: another certificate with the same common name, from the same CA, does not.

The server asks every TLS client for a certificate but lets those without one through, and each route decides whether a certificate is required. Keep the client CA's key off backups that others can read; anyone with it can mint client certificates. To withdraw a client, remove it from vault-gate's client registry; its certificate then no longer maps to a registered client, also when a client is added again under the same name (that one gets a certificate of its own). There is no revocation list, so a removed client's certificate stays cryptographically valid for the CA until it expires; vault-gate refuses it because no registration holds its fingerprint. Issue short lifetimes all the same.

## Files vault-gate keeps

| Path under `<state_dir>` | What | Mode |
|---|---|---|
| `tls/ca.crt`, `tls/ca.key` | the self-signed source's CA | 0644, 0600 |
| `tls/server.pem` | the self-signed server certificate, its CA and key | 0600 |
| `tls/acme-account.json` | the ACME account (key, URL, CA identities) | 0600 |
| `tls/acme.pem` | the ACME certificate chain, key and issuance record | 0600 |
| `tls/client-ca.crt`, `tls/client-ca.key` | the client CA for mTLS | 0644, 0600 |
| `acme-dns.json` | acme-dns registrations | 0600 |
| `dns-pin.json` | the DNS pin | 0600 |

The `tls` directory is created with mode 0700.

## What has been tested, and against what

`packaging/test-tls-strict.sh` (see [development.md](development.md)) runs the real vault-gate binary against real servers in containers, on a private network:

| Part | Run against |
|---|---|
| ACME order, dns-01, account creation, certificate issue, serving the certificate | Pebble, the Let's Encrypt project's test CA (the real ACME protocol, a test CA that signs with a throwaway root) |
| the rfc2136 provider: TSIG-signed updates, record reads, the replacement of the CAA set | BIND 9 (the official ISC image), with a policy that lets vault-gate's key write only the challenge record and the CAA records |
| the CAA pin: the records written, replaced on a new account or directory in one update, put back when changed | BIND, read back with dig and from BIND's own journal |
| `tighten tls`, `tighten dns`, `doctor`, the DNS pin refusing an approval after a record changed | the real binary, with BIND as the zone and the real approval flow over HTTPS |
| a CA refusing to issue because of a CAA record | not shown. Pebble does not check CAA (the script shows that it issues for a name whose CAA forbids it). A small check in the script applies RFC 8659 and RFC 8657 to the records vault-gate wrote and shows they admit vault-gate's account and no other account, CA, method or wildcard; that is a stand-in for a CA's check, not a CA. |
| Let's Encrypt, ZeroSSL, Buypass and Google; Cloudflare, Route 53 and the other provider APIs | Let's Encrypt with Cloudflare was run by hand against the real services in an earlier round; the other CAs and providers only against stand-ins in the unit tests |
| `tighten tls` from the self-signed level (the interactive certificate step of `vault-gate setup`) | not run against a CA in this script |
| the daily CAA check and renewal timers | not waited for; the check runs at every start and the script restarts the service |

