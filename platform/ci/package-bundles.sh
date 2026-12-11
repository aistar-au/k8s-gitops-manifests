#!/usr/bin/env bash
# Resolve against an empty installed-state database: dependencies are not borrowed
# from the CI image. APT authenticates each archive via the dated signed indexes.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && $(id -u) == 0 && -f /.dockerenv ]]
[[ ${RUNNER_TEMP:-} == /build/temporary && -d /output ]]
export BUNDLE_ARCH="$(dpkg --print-architecture)"
[[ "$BUNDLE_ARCH" == amd64 || "$BUNDLE_ARCH" == arm64 ]]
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
arch = os.environ['BUNDLE_ARCH']
assert packages and all(row['architecture'] in ('all', arch) for row in packages.values())
print(json.dumps({'schema': 1, 'kind': os.environ['BUNDLE_KIND'], 'architecture': arch,
    'suite': 'trixie', 'snapshot': os.environ['BUNDLE_SNAPSHOT'], 'packages': packages}, sort_keys=True, indent=2))
PY
    cp "$work/files/package-lock.json" "/output/$kind-packages.json"
    (cd "$work/files"; sha256sum -- *.deb package-lock.json > SHA256SUMS)
    (cd "$work/files"; tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "/output/$kind-packages.tar.gz" -- ./*.deb package-lock.json SHA256SUMS)
}
if [[ "$BUNDLE_ARCH" == arm64 ]]; then
    bundle guest python3 python3-apt gpgv conntrack ethtool iptables nfs-common socat
    exit 0
fi
bundle python python3 python3-apt python3-venv python3-pip ca-certificates openssh-client
# Resolve external ELF dependencies from the actual compiled payload; compiler
# libraries and services are not inferred from the CI installed-state database.
[[ ${CI_LIBVIRT_PREFIX:-} == /var/cache/homelab-libvirt-build/*/staging/opt/homelab/libvirt/12.9.0 ]]
external="$RUNNER_TEMP/libvirt-runtime-roots"
: > "$external"
while IFS= read -r -d '' object; do
    while IFS= read -r library; do
        [[ "$library" == "$CI_LIBVIRT_PREFIX"/* ]] && continue
        owner=$(dpkg-query -S "$(readlink -f "$library")")
        name=${owner%%: /*}
        printf '%s\n' "${name%:amd64}" >> "$external"
    done < <(LD_LIBRARY_PATH="$CI_LIBVIRT_PREFIX/lib" ldd "$object" 2>/dev/null |
        awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' || true)
done < <(find "$CI_LIBVIRT_PREFIX" -type f \( -perm /111 -o -name '*.so*' \) -print0)
mapfile -t external_roots < <(sort -u "$external")
[[ ${#external_roots[@]} -gt 8 ]]
cp "$external" /output/libvirt-runtime-roots
# The prefix supplies libvirt itself, never install a distro libvirt daemon.
bundle host qemu-system-x86 qemu-utils ovmf genisoimage apparmor network-manager \
    bridge-utils iproute2 dnsmasq-base nftables nfs-common "${external_roots[@]}"
bundle guest python3 python3-apt gpgv conntrack ethtool iptables nfs-common socat
# ifupdown2 is recovery material only; consumers must never activate it alongside NM.
bundle rollback ifupdown2
