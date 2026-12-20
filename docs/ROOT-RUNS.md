# Root runs

A root run lets a client file a bash script (and optional files) to run as root, on this host or on a named SSH host, once a person has approved it. The approval page shows every byte of the script. Root runs are off by default, and `doctor` counts them as `strict` while they are off.

## How it fits together

The vault-gate service runs as its own user and never runs anything as root. Every step of a root run goes through the root helper, `vault-gate-root`, which the service may run through one sudo rule:

```
vault-gate ALL=(root) NOPASSWD: /usr/local/sbin/vault-gate-root *
```

The service calls it as `sudo -n vault-gate-root <step> <request id>` with JSON on stdin, and reads one JSON object back on stdout:

| Step | Input | What the helper does |
|---|---|---|
| `file` | the request and its payloads | resolves the request's plan from its own copy of the catalogue and the config and refuses a request filed under another one, recomputes its digest from the bytes it was sent, and keeps its own copy |
| `approve` | one approver's proof | verifies it (see below), records the approval, and launches the run once the policy is met |
| `reject` | one approver's proof of a rejection | verifies it the same way and marks the request rejected |
| `withdraw` | nothing | marks a pending request withdrawn (its client asked) |
| `status` | nothing | returns where the request is, its outcome once the run has finished, and its output's delivery |
| `output` | nothing | returns the kept output while its delivery is open (an empty output as an empty string) |
| `ack` | nothing | the service handed the output to its client: the helper marks it collected and deletes its copy |

Two steps are the helper's own: `exec`, the run itself, which `approve` starts detached so it returns at once, and `expire`, which ends an output's delivery at its time. `exec` refuses any request the helper has not itself launched, and takes each launch once, so calling either directly through the sudo rule achieves nothing.

Every step, `status` and `output` included, first settles each request whose deadline has passed: a request nobody answered within its time expires, a launch that never started or a run that stopped without recording its end fails, and an output nobody collected in time is deleted. Apart from that, `status` and `output` change nothing.

## Why verification happens in the helper

If the service decided that a root run was approved and only asked root to run it, anyone who took over the service (through a bug in its web server, say) could run anything as root. So the helper trusts nothing the service tells it:

- It keeps its own copy of each request under `/var/lib/vault-gate-root/<id>/` (`root_runs.state_dir`): the record `request.json`, the payloads in `payloads/` under the names the client gave them, and beside the record its own `launch.json`, `result.json` and `output`. The request store owns this layout for the service and the helper alike, and a payload's directory is its own, so a file a client names `request.json` or `output` is just a file. `root_runs.state_dir` is root-owned, mode 0700, and outside the service's state directory. Setup makes that directory, or takes an existing one only when it is empty; it never changes the mode of a directory that is already there and never adopts files it did not put there, and it leaves a mark in the directory it made. The helper works only in a marked directory, reached from `/` one name at a time as the configuration writes it: every directory on the way must be root's and writable by no other account or group, by its mode or by an ACL entry (or sticky, like `/tmp`), and a link on the way is followed only when root owns it. The directory itself must be root's, mode 0700, with no default ACL for another account. So the service cannot rename it away and put its own copy in its place.
- On every approval it hashes each payload again from its own copy and recomputes the request's digest, and refuses a proof whose `claim.digest` or `claim.request_id` differs, so a proof for one script cannot approve another.
- It checks the claim's time window and the action (an approval cannot stand in for a rejection, or the reverse).
- It spends the claim's nonce in its own ledger, `/var/lib/vault-gate-root/used-nonces`, so nobody can replay a proof.
- It verifies the proof itself with the approver's method (passkey, ssh-sign, TOTP, password), against root's own copy of the approvers, `/var/lib/vault-gate-root/approvers.json`. Only root writes that copy: every `sudo vault-gate` change to approvers updates it, and `sudo vault-gate approvers trust` copies in what approvers enrolled from a phone or browser since. `config.toml` and `catalogue.toml` are root-owned and only readable by the service, so the service cannot enroll a key of its own or loosen a policy for root runs.
- It starts the run only when distinct approvers, each with a method the request's policy accepts, have approved. A request carries its plan, resolved once at filing: the operation's definition and policy, the client's registration, the arguments, the host's SSH destination, that root runs are on, and the effective timeout. The helper resolves the plan again from its own configuration and catalogue at every approval and, in the worker, right before the script starts, and refuses a request whose plan changed (an operation disabled or edited, a tier no longer allowed, another destination or timeout, root runs turned off). It refuses an `auto` policy for root runs: it needs a person's proof.
- With `dns.pin` on, the worker asks the service over its unix socket (`GET /internal/dns-pin`) whether the approval host's records still match the pin right before the script starts, and does not start it when they do not or the service cannot say.
- A rejection needs only a proof from a method of the policy the request was filed under. It releases nothing, so a request whose plan changed can still be rejected.
- It keeps its own audit log, `/var/lib/vault-gate-root/audit.log`, hash-chained and headed like the main one. `sudo vault-gate audit verify` and `doctor` check it with the main log whenever it exists, also after root runs are turned off, and with `audit.syslog` set its records go to the syslog server too.

This protection is only as strong as the methods the policy accepts. A `click` approval carries no proof the helper can check, so a root-run policy that accepts `click` is no stronger than the service itself; `doctor` warns about it. Use `passkey` or `ssh-sign`, and two approvers for hosts that matter.

## Enabling root runs

1. Turn them on in `/etc/vault-gate/config.toml`:

   ```toml
   [root_runs]
   enabled = true
   default_timeout = "30m"
   max_timeout = "2h"
   helper = "/usr/local/sbin/vault-gate-root"
   ```

2. Run `vault-gate tighten root-runs`, or the installer. It installs the helper (the vault-gate binary, root-owned, mode 0755, at the `helper` path), writes the sudo rule above to `/etc/sudoers.d/vault-gate` with the service's user (checked with `visudo -c`), creates `/var/lib/vault-gate-root` owned by root with mode 0700 (or takes it when it exists and is empty) with root's copy of the approvers in it, and makes the config and catalogue root-owned. The service's sandbox gets the capabilities sudo needs plus `CAP_DAC_READ_SEARCH`, so the helper can read requests in the service's directory.
3. Enable the `root.run` operation in the catalogue and give its policy a strong method:

   ```toml
   [policy.root]
   methods = ["passkey"]
   approvals = 1
   ttl = "24h"

   [[operation]]
   name = "root.run"
   description = "Run a bash script as root"
   kind = "root-run"
   policy = "root"
   tiers = ["admin"]
   hosts = ["local"]
   [operation.args.timeout]
   pattern = "[0-9]{1,5}[smh]?"
   description = "how long the script may run"
   ```

   or `vault-gate ops enable root.run` and `vault-gate policy set root --methods passkey`.
4. Check with `vault-gate doctor`.

## Turning root runs off

Set `enabled = false` and run `sudo vault-gate setup --piece root-runs`, or `vault-gate tighten root-runs`. From then on nothing new is filed, approved or started, and a request still waiting for approval expires. What the helper already holds still settles through it: a run already started ends, and its output can be collected for its hour. So setup removes the sudo rule and the drop-in only once the helper holds nothing to settle (no request still open, no output waiting or still on its disk); until then it leaves them in place. Once the last output was collected or its hour has passed, run `sudo vault-gate setup --piece root-runs` again, and it removes them. `doctor` says which of the two holds: a note while the helper still has something to settle, a warning naming that command once it has none. The helper's audit log stays a log of record: `audit verify` and `doctor` keep checking it while it exists.

## What a run does

- A request carries its script as the payload named `script`; any other payloads are files.
- The script runs as `bash -euo pipefail <script>` in a fresh directory of mode 0700 that holds the files, as root, with a clean environment: `PATH`, `HOME=/root`, `LANG=C.UTF-8`, `VAULT_GATE_RUN_ID` (the request id) and `VAULT_GATE_RUN_FILES` (the directory with the files, also the working directory). Its stdin is empty.
- The timeout is the request's `timeout` argument (when the operation declares one) or `default_timeout`, never more than `max_timeout`. At the timeout the run's whole process group is killed; when the script exits, anything it left behind in its group is killed too.
- stdout and stderr are kept together, the last 4 MiB of them. The helper writes `result.json` (exit code, signal, whether it timed out, how much output there was in all) and `output` beside its copy of the request.
- A run that exits 0 within its time is `done`; anything else is `failed`. The client collects the outcome and the output with `vault-gate client result <id>`.
- Approval and launch are one step: when the policy is met, the helper writes a launch record (`launch.json`) beside its copy, marks the request running, and only then starts the worker. The worker takes the launch once, within two minutes; a launch nobody took by then, or a run that has not recorded its end ten minutes after its timeout (the host restarted mid-run), is failed with an outcome that says so. Reading the status reports this at once; the next step that changes anything records it.
- The helper alone decides where a root run is: pending, approved and running, finished, rejected, withdrawn or expired. The service's record only follows it. The service asks the helper after every answer it passes on (also when the call failed, since the helper may have acted first), at start, every minute for pending root runs and for finished ones whose output the helper still keeps, every few seconds for running ones, and when a client asks for the result. So a restart of the service, or a request whose time runs out while an approval is on its way, cannot leave a run the helper started looking pending or expired, and the service never expires a root run on its own. A finished root run is done or failed as the helper judged it, never as its exit status alone would say: a run killed at its timeout failed. A root run the helper holds no copy of two minutes after filing is marked failed.
- The helper keeps the output until it is delivered, for an hour at most. The service reads it with `output`, marks its own record collected as it hands it to the client, and then tells the helper with `ack`, which deletes the helper's copy. Reading the status or the output deletes nothing that may still be collected, so a restart of the service, a poll cancelled on its way, or a failed call loses no output: a later collection still gets it. An output nobody collects is deleted at its time by the helper's `expire` step (a systemd timer). When that timer was lost (the host restarted), the service's next question about the run, at most a minute later, settles it, so no output outlives its hour by more than that, whether or not any new root run comes. Whichever step drops it, the timer, that question or the check every step makes first, the helper's audit log gets one `expire` record for it.
- When systemd runs the host, the helper starts the run in its own transient unit, `vault-gate-exec-<id>`, and the end of its output's delivery as a timer, `vault-gate-expire-<id>`, so both survive a restart of the service and systemd cleans up after them; otherwise it starts each as a detached process in its own process group.

## Remote hosts

A run can target another host by name:

```toml
[root_runs.hosts]
web = "admin@web.example.com"
```

and the operation lists it in `hosts = ["local", "web"]`. The helper runs, as root on the vault-gate host, `ssh -o BatchMode=yes <destination> sudo -n bash -euo pipefail -s` with the script on stdin. So:

- root on the vault-gate host needs an SSH key the remote host accepts, and the remote host's key in root's `known_hosts` (BatchMode never asks).
- the remote account needs to run `bash` through sudo without a password (or be root itself). That is full root on the remote host, so give that key to nothing else, and consider `from="<vault-gate host address>"` on its `authorized_keys` line.
- a remote run takes no files besides the script; carry what it needs inside the script.
- the timeout ends the local `ssh`. Whether the remote shell stops with it depends on the remote host; wrap long work in `timeout` inside the script if it must stop.

## Troubleshooting

- "check the sudo rule": the service could not run the helper through `sudo -n`. Run `sudo -l -U vault-gate` and check the rule's path matches `root_runs.helper`.
- "does not exist" or "was not made by setup": run `sudo vault-gate setup --piece root-runs`, which makes `root_runs.state_dir`; the helper does not make it.
- "not owned by root", "has mode", "already holds files vault-gate did not put there": `root_runs.state_dir` names a directory someone else made. Point it at a new or empty directory (or remove that one), then run `sudo vault-gate setup --piece root-runs`.
- "can be changed by an account other than root": a directory above `root_runs.state_dir`, a link on the way to it, or an ACL entry on one of them lets another account change it; move `root_runs.state_dir` below directories only root can change, such as `/var/lib`.
- "the approval names another version": the request changed between the page loading and the approval; reload the page and approve again.
- A request that failed with "the run stopped without recording its end": the host restarted mid-run; check what the script had done, then file it again.
