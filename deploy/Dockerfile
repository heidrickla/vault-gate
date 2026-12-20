# vault-gate with the Bitwarden CLI, for deploy/docker-compose.yml.
# Build from the repository root: docker build -f deploy/Dockerfile -t vault-gate .
#
# The image is multi-architecture (linux/amd64 and linux/arm64) and is built without emulation:
# every stage that runs a command runs on the build host's own CPU, and the vault-gate binary is
# cross-compiled to a static musl binary for the target with cargo-zigbuild. The last stage only
# copies files into the target's node image. To build for another CPU than the host's:
#   docker build --platform linux/arm64 -f deploy/Dockerfile -t vault-gate:arm64 .

# Build stage, on the build host's CPU.
FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-trixie AS build
ARG TARGETARCH
# zig is the C compiler and linker for the cross build. The vendored OpenSSL (the passkey
# library's) is built from source and needs the full perl and make.
RUN apt-get update \
    && apt-get install -y --no-install-recommends perl make gcc libc6-dev python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --break-system-packages ziglang==0.16.0 cargo-zigbuild==0.24.1
WORKDIR /src
COPY . .
# zig's clang refuses the AVX-512 intrinsics in the vendored OpenSSL unless evex512 is on.
RUN case "$TARGETARCH" in \
        amd64) target=x86_64-unknown-linux-musl; export CFLAGS_x86_64_unknown_linux_musl=-mevex512 ;; \
        arm64) target=aarch64-unknown-linux-musl ;; \
        *) echo "no build for $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && rustup target add "$target" \
    && cargo zigbuild --release --locked -p vault-gate --target "$target" \
    && install -D -m 0755 "target/$target/release/vault-gate" /out/vault-gate

# The Bitwarden CLI the bw backend runs, installed on the build host's CPU: it is JavaScript, and
# the target's node image runs it. Pin the version you have checked.
FROM --platform=$BUILDPLATFORM node:24-trixie-slim AS bw
ARG BW_VERSION=2026.11.2
RUN npm install --global "@bitwarden/cli@${BW_VERSION}" \
    && npm cache clean --force \
    && if find /usr/local/lib/node_modules/@bitwarden -name '*.node' | grep -q .; then \
        echo "the Bitwarden CLI holds native code; it cannot be installed for another CPU" >&2; exit 1; fi

# The target's own account files, to which vault-gate's account is added: a fixed uid and gid, so
# files on the host can be given to this account (chown 10001, or root:10001 for the
# configuration file). Nothing here runs on the target's CPU.
FROM node:24-trixie-slim AS target-base
FROM --platform=$BUILDPLATFORM node:24-trixie-slim AS prep
COPY --from=target-base /etc/passwd /etc/group /overlay/etc/
RUN echo 'vault-gate:x:10001:10001::/var/lib/vault-gate:/usr/sbin/nologin' >> /overlay/etc/passwd \
    && echo 'vault-gate:x:10001:' >> /overlay/etc/group \
    && mkdir -p /overlay/usr/local/lib/node_modules /overlay/usr/local/bin /state/etc/vault-gate /state/var/lib/vault-gate \
    && chmod 0755 /state/etc/vault-gate \
    && chmod 0750 /state/var/lib/vault-gate
COPY --from=bw /usr/local/lib/node_modules/@bitwarden /overlay/usr/local/lib/node_modules/@bitwarden
RUN ln -s ../lib/node_modules/@bitwarden/cli/build/bw.js /overlay/usr/local/bin/bw \
    && test -f /overlay/usr/local/lib/node_modules/@bitwarden/cli/build/bw.js

# The image: the target's node image and copies only.
FROM node:24-trixie-slim
COPY --from=prep /overlay/ /
COPY --from=prep /state/etc/vault-gate /etc/vault-gate
COPY --from=prep --chown=10001:10001 --chmod=0750 /state/var/lib/vault-gate /var/lib/vault-gate
COPY --from=build /out/vault-gate /usr/local/bin/vault-gate
USER vault-gate
VOLUME /var/lib/vault-gate
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/vault-gate"]
CMD ["serve"]
