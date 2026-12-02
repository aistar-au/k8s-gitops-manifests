FROM debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG SNAPSHOT
RUN set -eu; \
    printf '%s\n' "$SNAPSHOT" | grep -Eq '^[0-9]{8}T[0-9]{6}Z$'; \
    printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s/ trixie main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s/ trixie-security main\n' "$SNAPSHOT" "$SNAPSHOT" > /etc/apt/sources.list; \
    rm -f /etc/apt/sources.list.d/debian.sources; \
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 0755 /usr/sbin/policy-rc.d; \
    apt-get -o Acquire::Retries=3 update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends frr iproute2; \
    sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons; \
    rm -rf /var/lib/apt/lists/*
