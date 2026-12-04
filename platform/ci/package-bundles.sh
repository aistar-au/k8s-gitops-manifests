#!/usr/bin/env bash
# Resolve against an empty installed-state database: dependencies are not borrowed
# from the CI image. APT authenticates each archive via the dated signed indexes.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && $(id -u) == 0 && -f /.dockerenv ]]
[[ ${RUNNER_TEMP:-} == /build/temporary && -d /output ]]
snapshot=$(jq -er '.debian_kvm.snapshot' kvm/toolchain.lock.json)
bundle() {
    local kind=$1
    shift
    local work="$RUNNER_TEMP/packages-$kind"
    mkdir -p "$work/cache/partial" "$work/files"
    touch "$work/status"
    apt-get -o Acquire::Retries=3 -o Acquire::AllowInsecureRepositories=false \
        -o "Dir::State::status=$work/status" -o "Dir::Cache::archives=$work/cache" \
        -y --download-only --no-install-recommends install "$@"
    local file name
    for file in "$work"/cache/*.deb; do
        name=$(dpkg-deb -f "$file" Package)
        [[ "$name" =~ ^[a-z0-9][a-z0-9+.-]+$ && ! -e "$work/files/$name.deb" ]]
        cp "$file" "$work/files/$name.deb"
        dpkg-deb -f "$file" Package Version Architecture
        sha256sum "$work/files/$name.deb"
    done > "$work/archive-fields"
    BUNDLE_KIND="$kind" BUNDLE_WORK="$work" BUNDLE_SNAPSHOT="$snapshot" python3 -IB - <<'PY' > "$work/files/package-lock.json"
import hashlib, json, os, pathlib, subprocess
work = pathlib.Path(os.environ['BUNDLE_WORK']) / 'files'
packages = {}
for archive in sorted(work.glob('*.deb')):
    fields = subprocess.check_output(['dpkg-deb', '-f', str(archive), 'Package', 'Version', 'Architecture'], text=True)
    data = dict(line.split(': ', 1) for line in fields.splitlines())
    packages[data['Package']] = {'version': data['Version'], 'architecture': data['Architecture'],
        'sha256': hashlib.sha256(archive.read_bytes()).hexdigest()}
assert packages and all(row['architecture'] in ('all', 'amd64') for row in packages.values())
print(json.dumps({'schema': 1, 'kind': os.environ['BUNDLE_KIND'], 'architecture': 'amd64',
    'suite': 'trixie', 'snapshot': os.environ['BUNDLE_SNAPSHOT'], 'packages': packages}, sort_keys=True, indent=2))
PY
    cp "$work/files/package-lock.json" "/output/$kind-packages.json"
    (cd "$work/files"; sha256sum -- *.deb package-lock.json > SHA256SUMS)
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "/output/$kind-packages.tar.gz" -C "$work/files" .
}
bundle python python3 python3-apt python3-venv python3-pip ca-certificates openssh-client
# The source-built libvirt prefix supplies libvirt itself. This set contains
# external ELF dependencies and native provider tools, never a distro daemon.
bundle host qemu-system-x86 qemu-utils ovmf genisoimage apparmor network-manager \
    bridge-utils iproute2 dnsmasq-base nftables nfs-common libnl-3-200 libnl-route-3-200 \
    libxml2 libglib2.0-0t64 libgnutls30t64 libyajl2 libnuma1 libpciaccess0 \
    libapparmor1 libaudit1 libcap-ng0 libdevmapper1.02.1 libreadline8t64 libtirpc3t64
bundle guest python3 python3-apt gpgv conntrack ethtool iptables nfs-common socat
# ifupdown2 is recovery material only; consumers must never activate it alongside NM.
bundle rollback ifupdown2
