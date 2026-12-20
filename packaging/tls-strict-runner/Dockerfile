FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends curl openssl jq bind9-dnsutils ca-certificates procps && rm -rf /var/lib/apt/lists/*
# No systemd here: see the stand-in.
COPY systemd-run /usr/local/bin/systemd-run
