# Approver authentication

An approver is a person who can approve or reject requests. Each approver can enroll any of five methods, and can hold several at once. Each policy says which methods it accepts, so you can start with the simplest method and move a policy to a stronger one when the approver has set it up, without touching the others.

| Method | What the approver does | Proves | Posture level |
|---|---|---|---|
| `click` | presses Approve on the approval page | someone on an allowed network pressed the button | open |
| `password` | types a password | they know the approver's password | basic |
| `totp` | types a 6-digit code from an authenticator app | they hold the approver's phone or app | basic |
| `passkey` | confirms with a passkey (fingerprint, face, PIN, security key) | they hold the approver's passkey, and the signature names this request | strict |
| `ssh-sign` | runs one `ssh-keygen` command and pastes its output | they hold the approver's SSH key, and the signature names this request | strict |

Every approval is bound to one claim: the action (approve or reject), the request id, the request's digest, a one-time nonce and an expiry five minutes ahead. A passkey or SSH signature is made over the claim itself, so it cannot be moved to another request, turned into a rejection, or used after it expires. Password, TOTP and click are checked against the claim the server started the ceremony for, which the server keeps; the method also checks the claim's time. The server spends the nonce once.

## click

The approver opens the approval link and presses Approve. Nothing is typed and nothing is enrolled: every approver can click.

Click proves presence on an allowed network only. vault-gate does not authenticate the person; it relies on the server's network restriction (`server.allowed_sources`) so that only people on, for example, your home LAN or VPN can reach the page. Choose it for a first install on a trusted network, or for low-risk operations such as listing item names. Do not use it for policies that protect secrets you would mind leaking to anyone on that network.

Because a click does not prove who pressed the button, one person can click under every approver's name. A policy that needs two or more approvers therefore cannot accept click: the catalogue refuses it, and the quorum counts only methods that prove the approver's identity.

Enroll: `vault-gate auth add click --approver alice` only creates the approver `alice` if she does not exist yet.

## password

The approver types a password on the approval page. It is stored as an Argon2id hash (a PHC string, the crate's default parameters) and compared in constant time.

Five wrong passwords for one approver within 15 minutes lock that approver's password for 15 minutes. The service counts in its approver store and the root helper in its own copy, so a compromised service cannot reset the count the helper keeps. A password needs at least 12 characters; a passphrase of several words is easiest to type on a phone. Each approver has one password; enrolling again replaces it.

Choose it when approvers have no authenticator app or passkey yet, or as a second method beside one. A password can be phished or shoulder-surfed, so it is a basic, not a strict, method.

Enroll: `vault-gate auth add password --approver alice`, then type the password twice at the prompt.

## totp

The approver types the current 6-digit code from an authenticator app (Aegis, 2FAS, Google Authenticator, a password manager, and so on). Codes follow RFC 6238 with SHA-1 and 30-second steps. The previous, current and next step are accepted to allow for a phone clock that is a little off, and each step works once per approver: once an approver uses a code, vault-gate refuses that code and every earlier one, so nobody can replay a code they read over the approver's shoulder. Wrong codes count toward a lockout the same way wrong passwords do (five in 15 minutes lock TOTP for 15 minutes).

Choose it when approvers already use an authenticator app. It is a basic method: a code can be phished in real time, and it does not name the request it approves.

Enroll: `vault-gate auth add totp --approver alice`. The terminal shows a QR code (and the secret and `otpauth://` link, for apps that take them typed). Scan it, then type the first code the app shows; enrollment finishes only when that code matches, which also proves the phone's clock is right. The same QR code is shown on the web enrollment page.

## passkey

The approver confirms with a passkey: a phone's or laptop's screen lock, a security key such as a YubiKey, Windows Hello, or a password manager that stores passkeys. vault-gate requires user verification (a PIN, fingerprint or face), not just a touch.

The WebAuthn challenge is the claim's 32-byte challenge, so the authenticator's signature names the exact request, its digest and the action. A signature for one request cannot approve another, and an approval cannot be turned into a rejection. The authenticator's signature counter is stored and must go up when it is non-zero; a counter that goes backwards suggests a cloned key and is refused. Passkeys are bound to the host name in `server.public_url` (the relying party id) and refuse to work on any other origin, which also defeats look-alike phishing pages. A public URL that is a bare IP address cannot carry passkeys; set a host name first (see the TLS and DNS sections of the design).

Choose it for anything that matters: root runs, admin operations, and secrets you would not hand to someone on your network. It is a strict method.

Enroll: `vault-gate auth add passkey --approver alice` prints a one-time enrollment link. Open it on the device that holds (or will hold) the passkey, over the same host name the approval pages use, and follow the browser's prompt. Enroll a second passkey on another device as a spare. One passkey can belong to one approver only.

## ssh-sign

The approver signs the claim with an SSH key from a terminal. The approval page shows the text to sign and a command like this one:

```sh
printf '%s\n' 'vault-gate approve 0123456789abcdef 8d94de85...' | ssh-keygen -Y sign -n vault-gate -f ~/.ssh/id_ed25519
```

The approver pastes the `-----BEGIN SSH SIGNATURE-----` block it prints back into the page (or the CLI). vault-gate verifies the signature itself, in the `vault-gate` namespace, over exactly that text, against the approver's enrolled public keys; it does not run `ssh-keygen`. The text names the action, the request id and the claim's challenge, so the signature approves that request and nothing else.

Accepted keys: `ssh-ed25519`, `ecdsa-sha2-nistp256`, and the hardware-backed `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` (a FIDO security key, which also asks for a touch). RSA keys are not accepted. One key can belong to one approver only.

Choose it for approvers who live in a shell or on a server without a browser, and for root runs when the approver already guards an SSH key well. With an `sk-` key it is as strong as a passkey. It is a strict method.

Enroll: `vault-gate auth add ssh-sign --approver alice`, then paste the public key line (for example the contents of `~/.ssh/id_ed25519.pub`). The key's comment becomes its label unless you give one with `--label`.

## Changing which methods a policy accepts

A policy lists the methods that count toward its approvals. Change it with:

```sh
vault-gate policy set default --methods passkey,totp
vault-gate policy set root --methods passkey,ssh-sign --approvals 2
```

Any listed method counts; `--approvals` sets how many distinct approvers must approve. A policy with `--approvals` of 2 or more must name only methods that prove who approved (password, totp, passkey, ssh-sign), not click. Enroll the method for at least as many approvers as the policy needs before you switch, or requests under that policy cannot be approved; `vault-gate doctor` reports a policy that names a method nobody has enrolled, once per policy, naming the operations that use it. A typical path is `click` on a home network at first, `totp` or `password` once approvers are set up, then `passkey` for everything and `passkey,ssh-sign` with two approvers for root runs.

## Listing and removing

`vault-gate auth list` shows every approver, the methods and labels they have enrolled, when each was enrolled and when it was last used. Secrets are never shown.

`vault-gate auth remove <method> --approver alice` removes all of Alice's credentials of that method; add `--label <label>` to remove one, for example a lost phone's passkey. Removing the last credential of a method that a policy relies on can leave that policy without enough approvers, so enroll the replacement first. Click holds no credential; to stop an approver from clicking, take `click` out of the policies or remove the approver.

## Where credentials live

Approvers and their credentials are in `<state_dir>/approvers.json` (by default `/var/lib/vault-gate/approvers.json`), written atomically at mode 0640 under a lock on the sibling `approvers.lock`. It holds password hashes, TOTP secrets, passkey public keys and SSH public keys, plus each approver's spent TOTP step and failure counts. Back it up with the rest of the state directory and keep it unreadable by other users: the TOTP secrets in it are enough to produce codes.

## For integrators

The `gate-auth` crate implements `gate_core::plugin::Method` for each method; `gate_auth::methods(&cfg, approvers)` returns all five in `MethodKind` order. The server keeps the state `begin` returns and passes it back to `verify` unchanged; every `verify` refuses a state begun for another claim or approver. Proofs and enrollment answers are JSON:

| Method | Ceremony data | Proof | Enrollment shows | Enrollment answer |
|---|---|---|---|---|
| click | `{}` | `{"approver": "<name>"}` | a note | nothing |
| password | `{"field": "password"}` | `{"password": "..."}` | `{"min_length": 12}` | `{"password": "..."}` |
| totp | `{"field": "code", "digits": 6}` | `{"code": "123456"}` | `secret`, `url`, `qr_svg`, `qr_text` | `{"code": "123456"}` |
| passkey | WebAuthn request options `{"publicKey": {...}}` | the `PublicKeyCredential` JSON, alone or under `credential` | WebAuthn creation options `{"publicKey": {...}}` | the `RegisterPublicKeyCredential` JSON, alone or under `credential` |
| ssh-sign | `text`, `namespace`, `command`, `keys` | `{"signature": "-----BEGIN SSH SIGNATURE-----..."}` | `namespace`, `algorithms` | `{"public_key": "ssh-ed25519 AAAA... comment"}` |

Enrolling any method for a name that is not yet an approver adds the approver. `gate_auth::facts(&approvers)` gives `posture::Facts::enrolled`, with every approver listed for `click`.
