# Development

```bash
cargo test --workspace
```

The toolchain is pinned in `rust-toolchain.toml`. The gates in `gates.toml` are the same steps CI runs.

## Notification channels

`crates/gate-notify/tests/channels.rs` checks each channel's exact request against a local mock server. `crates/gate-notify/tests/standins.rs` adds stand-ins for Pushover, Discord and Slack, which have no server to run: each answers as the service's published API documentation says, and the tests check what vault-gate sends against it (method, path, headers, body, where the credential travels), the strict level on every channel, hostile text, and failing channels (error statuses, a redirect, an unreachable host, a server that never answers). They are not the real services. Both run with `cargo test`.

`packaging/test-notify.sh` runs the real binary against a real Gotify server and a real Matrix homeserver (the official `gotify/server` and `matrixdotorg/synapse` images, in throwaway containers on 127.0.0.1) and against the same stand-in for Pushover, Discord and Slack, built as the example `crates/gate-notify/examples/standins.rs`, and reads the messages back through their APIs and the stand-in's log:

```bash
cargo build -p vault-gate && cargo build -p gate-notify --example standins
packaging/test-notify.sh target/debug/vault-gate target/debug/examples/standins
```

It checks `vault-gate notify test` run twice; a request approved by a click through the HTTP approval flow and another rejected, with the new, approved, done and rejected messages on every channel; a failure a retry cannot fix (not retried) and a server that is down (retried, logged, doctor's warning, the same warnings with the channel list reversed, and their clearing); and `vault-gate tighten notifications` itself, run under `unshare -r`, with the strict messages that follow. It needs docker, curl, jq, python3 and unshare, and writes only to a temporary directory.

## DNS providers

`crates/gate-net/tests/dns_standins/` checks Route 53, DigitalOcean, Hetzner, deSEC, Gandi, Porkbun and Duck DNS through `gate_net::dns::provider`, each against a stateful stand-in written from the provider's published API documentation (not the real service; Route 53's verifies SigV4 signatures with its own implementation). It runs with `cargo test`.

`packaging/test-acme-dns.sh` runs the real binary against the real acme-dns server (the official `joohoi/acme-dns` image) and a local Pebble (`ghcr.io/letsencrypt/pebble`) on an internal Docker network, with `packaging/acme-dns-stub-dns.py` serving the zone's delegation and the CNAME the user adds:

```bash
cargo build -p vault-gate
packaging/test-acme-dns.sh target/debug/vault-gate
```

It needs docker, openssl and python3, and writes only to a temporary directory.

## TLS and DNS at strict

`packaging/test-tls-strict.sh` runs the real binary against a real ACME server (Pebble, `ghcr.io/letsencrypt/pebble`) and a real authoritative DNS server (BIND 9, `internetsystemsconsortium/bind9`) with RFC 2136 updates signed by TSIG, in throwaway containers on a private network, and checks the tls and dns pieces at strict: issuing with dns-01, `tighten tls` and the CAA pin it keeps (read back with dig and from BIND's journal), a new account or directory replacing the pin in one update, the served certificate following, `tighten dns` and the DNS pin refusing approvals after the zone changes, wrong TSIG keys, and a CA that issues one-day certificates. Pebble does not check CAA, so a CA refusing an order because of the records is not shown; [TLS-AND-DNS.md](TLS-AND-DNS.md#what-has-been-tested-and-against-what) says what was tested against what.

```bash
cargo build -p vault-gate
docker build -t vgtls-runner:local packaging/tls-strict-runner
packaging/test-tls-strict.sh target/debug/vault-gate
```

It needs docker, python3 and jq, and takes about ten minutes.

## Packages and release assets

Each way vault-gate is installed has a build step and a test script. The test scripts run in throwaway containers (Docker), write nothing on the host except in a temporary directory, and are run from the repository root.

The Debian package (amd64 and arm64) is built with [cargo-deb](https://github.com/kornelski/cargo-deb), configured in `crates/vault-gate/Cargo.toml` and `packaging/debian/`:

```bash
cargo install --locked cargo-deb
cargo build --release --locked -p vault-gate
cargo deb -p vault-gate --no-build --locked    # target/debian/vault-gate_<version>-1_amd64.deb
packaging/test-deb.sh debian:trixie target/debian/vault-gate_<version>-1_amd64.deb
packaging/test-deb.sh ubuntu:26.04 target/debian/vault-gate_<version>-1_amd64.deb
```

The amd64 package holds the glibc build. The arm64 package holds the static aarch64 musl build, so building it needs no arm64 libraries on the build host: `cargo zigbuild --release --locked -p vault-gate --target aarch64-unknown-linux-musl`, then `cargo deb -p vault-gate --no-build --no-strip --locked --target aarch64-unknown-linux-musl` (`--no-strip` because the release profile has stripped the binary already and the host's `strip` cannot read an aarch64 file). It depends on `sudo` and `systemd` only; cargo-deb warns that it found no `$auto` dependencies, which is right for a static binary. `packaging/release.sh --deb` builds both.

The test installs the package with `apt`, checks that the files land where [SETUP.md](SETUP.md) says, runs `--version`, `--help` and `doctor`, simulates what `vault-gate setup` leaves behind, and checks upgrade, remove and purge against the table in SETUP.md. A stub `systemctl` and `chattr` stand in for systemd, which a container does not run, so what the scripts do with a real systemd and a real append-only file is not covered there. `packaging/test-deb-vm.sh` covers it, and covers arm64, in a virtual machine:

```bash
apt-get download qemu-system-arm qemu-efi-aarch64            # or install them; unpack with dpkg-deb -x and set QEMU_ROOT to run without root
curl -fsSLO https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2
packaging/test-deb-vm.sh dist/vault-gate_<version>-1_arm64.deb debian-13-genericcloud-arm64.qcow2 /path/to/workdir dist
```

It boots the Debian 13 arm64 cloud image under qemu's TCG emulation (no KVM and no root needed; the boot takes about a minute), with a cloud-init seed holding a throwaway SSH key and user-mode networking that forwards `127.0.0.1:2222` (`SSH_PORT`) to the VM's ssh. In the VM, under real systemd, `packaging/test-deb-vm-inner.sh` installs the package, runs `vault-gate setup --non-interactive` with the file backend and a password approver, files a `secret.get`, approves it with a wrong and then the right password, runs `vault-gate tighten audit` and checks with `lsattr` and failed overwrite, delete and truncate that the log is append-only. The wrapper then reboots the VM and the script checks that the service came back by itself, the log is still append-only and a second request is approved. It also reinstalls the same version over the running service (the service restarts, config, state and the append-only attribute stay) and over a stopped one (it stays stopped). Last it removes and purges the package and checks that config, state, account and the append-only attribute are gone. The shared VM start is `packaging/vm-boot.sh`. The base image is never written to; the VM's disk is a copy-on-write overlay in the work directory.

The Arch package is `packaging/arch/PKGBUILD` with `packaging/arch/vault-gate.install`. It builds from a source tarball of the repository with a non-root `makepkg`:

```bash
packaging/test-arch.sh    # builds a tarball of the working tree, then makepkg, namcap, pacman -U, run, pacman -R in archlinux:latest
```

The release assets are built by `packaging/release.sh`, which needs [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild), zig and the Rust targets (`rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl`):

```bash
packaging/release.sh --deb dist    # the two tarballs, their .sha256 files, install.sh and the .deb
packaging/test-install.sh alpine:latest dist
packaging/test-install.sh debian:trixie dist
```

Each tarball holds one file, `vault-gate`, and each `.sha256` file holds one line in the form `sha256sum --check` reads, which is what `deploy/install.sh` expects. `test-install.sh` runs `deploy/install.sh` unchanged: the container resolves `github.com` to a local HTTPS server that serves the assets at the paths a GitHub release uses, with a throwaway CA given to curl through `CURL_CA_BUNDLE`. So the script's https-only download, SHA-256 check and extraction run as for a user, and it also checks that a tampered asset and a missing checksum file are refused. To check the binaries by hand: `file` on the extracted binary shows an x86-64 or ARM aarch64 static ELF, and the x86-64 one runs on Alpine (`--version`). The aarch64 one runs on an x86-64 host under qemu's user-mode emulation (`qemu-aarch64 ./vault-gate --version`, from the `qemu-user` package) and on any aarch64 Linux. `test-install-inner.sh` picks the asset for the CPU it runs on, so the same script tests `install.sh` against the aarch64 tarball: `packaging/test-deb-vm.sh` runs it in the arm64 VM when it is given a `dist` directory as a fourth argument (it points `github.com` at the VM for the run and removes what the run leaves).

The vendored OpenSSL (the passkey library's) is built from C source. `release.sh` sets `-mevex512` for the x86-64 musl build because zig's clang rejects the AVX-512 code in it otherwise, and the Arch `PKGBUILD` sets `!lto` because makepkg's default LTO flags make the C objects unreadable to the Rust linker.

The Docker image and Compose file. `deploy/Dockerfile` builds for amd64 and arm64 from any host, without emulation (no binfmt registration, no `--privileged`): the Rust build runs on the build host's own CPU and cross-compiles to a static musl binary for the target with cargo-zigbuild (zig and cargo-zigbuild come from PyPI, pinned in the Dockerfile); the Bitwarden CLI, which is JavaScript, is installed on the build host too; and the final stage is the target's `node` image with files copied in, so no command ever runs on the target's CPU. The Dockerfile refuses to build if a future Bitwarden CLI ships native code. You need a BuildKit builder (`docker buildx`, or `docker build` on a host whose Docker has BuildKit built in):

```bash
docker build -f deploy/Dockerfile -t vault-gate:test .                                              # for this host
docker buildx build --platform linux/arm64 -f deploy/Dockerfile -t vault-gate:arm64 --load .        # arm64 on any host
docker save --platform linux/arm64 -o vault-gate-arm64.tar vault-gate:arm64                          # to copy to an arm64 machine
```

`--load` of a foreign-architecture image needs Docker's containerd image store (the default on a new Docker Engine). `docker run --platform linux/arm64` on an x86-64 host does need qemu-user registered in binfmt_misc, which changes the host's settings and which none of the scripts here does; the arm64 image is run in the arm64 VM instead:

```bash
packaging/test-compose-vm.sh vault-gate-arm64.tar debian-13-genericcloud-arm64.qcow2 /path/to/workdir
```

It boots the same Debian 13 arm64 VM as `test-deb-vm.sh`, installs `docker.io` and `docker-compose` from the Debian archive, loads the image, and runs `packaging/test-compose-vm-inner.sh`: it makes a throwaway CA, starts a real Vaultwarden (the arm64 image from Docker Hub, with TLS because the Bitwarden CLI refuses plain http) and vault-gate from `deploy/docker-compose.yml`, registers the vault account with `packaging/vaultwarden-register.py` (what a Bitwarden client does, with python3-cryptography), creates an item with `bw` from the vault-gate image, enrolls a password approver and a client with the `vault-gate-admin` service, files a `secret.get` with the client's token, approves it with a wrong and then the right password, checks that the value came from Vaultwarden, and runs `doctor` in the container.

Then follow [SETUP.md](SETUP.md#docker); `.dockerignore` keeps `target/` and `.git/` out of the build context.

`packaging/test-sshd.sh <absolute path of the vault-gate binary> <short scratch directory>` copies the binary into a directory whose name holds a space, keeps the configuration in another, takes the `authorized_keys` line from `vault-gate clients add --transport ssh` itself (run under `unshare -r`), runs an unprivileged sshd on loopback with it for the invoking user, and checks that the forced command, with no `VAULT_GATE_CONFIG` in its environment, reaches the Unix socket naming the client and its registration id. It needs no root and `unshare -r` to work; the user's login shell must run `sh -c`.
