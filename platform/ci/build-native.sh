#!/usr/bin/env bash
# Manufacture public KIT sources only, inside the pinned disposable Debian container.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${CI_ARCH:-} == amd64 && $(id -u) == 0 ]]
[[ -f /.dockerenv && ${CI_REVISION:-} =~ ^[a-f0-9]{40}$ ]]
export CI_LIBVIRT_REVISION=${CI_LIBVIRT_REVISION:-}
export CI_IMAGE_DISTRO=${CI_IMAGE_DISTRO:-ubuntu}
[[ "$CI_IMAGE_DISTRO" == debian || "$CI_IMAGE_DISTRO" == ubuntu ]]
if [[ -n "$CI_LIBVIRT_REVISION" ]]; then
    [[ "$CI_LIBVIRT_REVISION" =~ ^[a-f0-9]{40}$ && -s /qualified-libvirt/guest-packages.tar.gz ]]
    export CI_GUEST_PACKAGES=/qualified-libvirt/guest-packages.tar.gz
else
    export CI_GUEST_PACKAGES=/output/libvirt/guest-packages.tar.gz
fi
[[ $(dpkg --print-architecture) == "$CI_ARCH" ]]
# shellcheck source=/dev/null
. /etc/os-release
[[ "$ID/$VERSION_ID" == Debian/13 || "$ID/$VERSION_ID" == debian/13 ]]
[[ ${CI_DEBIAN_SNAPSHOT:-} =~ ^https://snapshot[.]debian[.]org/archive/debian/[0-9]{8}T[0-9]{6}Z$ ]]
snapshot=${CI_DEBIAN_SNAPSHOT##*/}
export RUNNER_TEMP=/build/temporary
mkdir -p /build/kit /output "$RUNNER_TEMP"
cp -a /src/. /build/kit/
chown -R 0:0 /build/kit
cd /build/kit/platform
seal() {
    local bundle=$1 key
    key=$(mktemp -d "$RUNNER_TEMP/artifact-key.XXXXXXXX")
    # Consumers pin this disposable public key from the workflow attestation.
    ssh-keygen -q -t ed25519 -N '' -f "$key/ed25519"
    printf 'release-ci namespaces="kit-libvirt-artifact" %s\n' "$(cat "$key/ed25519.pub")" > "$bundle/allowed_signers"
    bash /src/.github/scripts/hash-evidence.sh "$bundle"
    ssh-keygen -Y sign -f "$key/ed25519" -n kit-libvirt-artifact "$bundle/CHECKSUMS"
    ssh-keygen -Y verify -f "$bundle/allowed_signers" -I release-ci -n kit-libvirt-artifact \
        -s "$bundle/CHECKSUMS.sig" < "$bundle/CHECKSUMS"
    (cd "$bundle"; sha256sum --strict -c CHECKSUMS)
    rm -f -- "$key/ed25519" "$key/ed25519.pub"
    rmdir -- "$key"
    find "$bundle" -maxdepth 1 -type f -exec chmod 0644 {} +
    chmod 0755 "$bundle"
}
printf '%s\n' 'KIT_PHASE Snapshot dependencies and locked Ansible controller'
printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s/ trixie main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s/ trixie-security main\n' "$snapshot" "$snapshot" > /etc/apt/sources.list
rm -f /etc/apt/sources.list.d/debian.sources
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
apt_safe=(apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::AllowInsecureRepositories=false)
"${apt_safe[@]}" update
DEBIAN_FRONTEND=noninteractive "${apt_safe[@]}" -y --no-remove --no-install-recommends install python3 python3-venv ca-certificates curl git openssh-client jq
mapfile -t packages < <(/usr/bin/python3 -IB - <<'PY'
import json, os
from pathlib import Path
lock = json.loads(Path('kvm/toolchain.lock.json').read_text())
host = lock['debian_kvm']['host']
if os.environ['CI_LIBVIRT_REVISION']:
    roots = {name: host[name] for name in ('qemu-system-x86', 'qemu-utils', 'genisoimage', 'ovmf')}
else:
    roots = dict(lock['build_packages'])
    roots.update({name: version for name, version in host.items()
                  if not name.startswith('libvirt') and name != 'ifupdown2'})
    roots['apparmor'] = lock['build_packages']['libapparmor-dev']
roots['age'] = lock['packages']['age']
# Debian APT can authenticate its archives with sqv; the cloud-image role explicitly needs gpgv.
roots['gpgv'] = lock['debian_kvm']['guest']['gpgv']
for name, version in sorted(roots.items()):
    print(name + '=' + version)
PY
)
[[ ${#packages[@]} -ge 4 ]]
DEBIAN_FRONTEND=noninteractive "${apt_safe[@]}" -y --no-remove --no-install-recommends install "${packages[@]}"
# Fail before image acquisition if the explicitly locked verifier is unavailable.
test -x /usr/bin/gpgv
test "$(dpkg-query -W -f='${Version}' gpgv)" = "$(jq -er '.debian_kvm.guest.gpgv' kvm/toolchain.lock.json)"
/usr/bin/gpgv --version
export KIT_CONTROLLER_DIR=/build/controller KIT_CONTROLLER_PYTHON=/usr/bin/python3
bash ci/install-controller.sh
build_libvirt() {
    local libvirt_work prefix
    dpkg-query -W -f '${binary:Package}\t${Version}\n' > /output/build-packages.tsv
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf /output/controller-runtime.tar.gz -C /build/controller share/homelab
    libvirt_work=$(/build/controller/bin/python -IB - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path('ansible').resolve()))
from libvirt_contract import libvirt_source_contract
print('/var/cache/homelab-libvirt-build/' + libvirt_source_contract(json.loads(Path('kvm/toolchain.lock.json').read_text()))['sha256'])
PY
    )
    printf '%s\n' 'KIT_PHASE Build and test libvirt'
    /build/controller/bin/ansible-playbook -i localhost, tests/ci/native-build.yaml
    test -s "$libvirt_work/build/meson-logs/testlog.txt"
    cp "$libvirt_work/build/meson-logs/testlog.txt" /output/upstream-tests.log
    prefix="$libvirt_work/staging/opt/homelab/libvirt/12.9.0"
    LD_LIBRARY_PATH="$prefix/lib" "$prefix/bin/virsh" --version > /output/staged-virsh-version
    getconf GNU_LIBC_VERSION > /output/glibc-version
    printf '%s\n' 'KIT_PHASE Resolve and verify Debian package closures'
    CI_LIBVIRT_PREFIX="$prefix" bash ci/package-bundles.sh
    mkdir -m 0700 /output/libvirt
    mv -- /output/*.tar.gz /output/*.json /output/build-packages.tsv /output/libvirt-runtime-roots \
        /output/staged-virsh-version /output/glibc-version /output/upstream-tests.log /output/libvirt/
    printf '%s\n' 'Public Debian 13 amd64 source compilation, upstream Meson tests and signed-snapshot package closures. Native KVM, AppArmor enforcement, promotion and hardware qualification were not tested.' > /output/libvirt/scope
    printf '%s\n' 'KIT_PHASE Sign the completed libvirt bundle'
    seal /output/libvirt
}
if [[ -z "$CI_LIBVIRT_REVISION" ]]; then
    build_libvirt
    CI_LIBVIRT_REVISION=$CI_REVISION
fi
# The source role makes the payload parent private inside the container.
# Let the hosted runner traverse the mount after the public bundle is sealed.
chmod 0755 /output

printf '%s\n' 'KIT_PHASE Exercise synthetic encrypted backup recovery'
export CI_BACKUP_EVIDENCE="$RUNNER_TEMP/backup-evidence"
mkdir -m 700 "$CI_BACKUP_EVIDENCE"
/build/controller/bin/ansible-playbook -i localhost, tests/ci/backup-verify.yaml
mkdir -m 0700 /output/runtime
cp "$CI_BACKUP_EVIDENCE/result.json" /output/runtime/backup-restore.json
if [[ "$CI_IMAGE_DISTRO" == debian ]]; then
    printf '%s\n' 'KIT_PHASE Manufacture an authenticated local control-plane diagnostics package bundle'
    CI_DIAGNOSTICS_BUNDLE_ONLY=1 bash ci/package-bundles.sh
    mv -- /output/diagnostics-packages.tar.gz /output/diagnostics-packages.json /output/runtime/
fi
export CI_IMAGE_WORK CI_IMAGE_DISTRO CI_IMAGE_ARCH=amd64
CI_IMAGE_WORK=$(mktemp -d "$RUNNER_TEMP/homelab-image.XXXXXXXX")
printf '%s\n' 'KIT_PHASE Bake and independently boot the version-locked runtime image'
/build/controller/bin/ansible-playbook -i localhost, tests/ci/runtime-image-factory.yaml
printf '%s\n' "The sealed $CI_IMAGE_DISTRO image and independent network-restricted TCG clone passed selected locked OCI content, unpack and CRI identity checks. See runtime-image.json for unresolved controller images. Full offline deployment, native KVM and physical-site workload qualification were not tested." > /output/runtime/scope
printf '%s\n' 'KIT_PHASE Prepare bounded transport for the independently booted runtime image'
(
    cd /output/runtime
    image=$(jq -er '.filename' runtime-image.json)
    if (( $(stat -c %s "$image") >= 2147483648 )); then
        split -b 1073741824 -d -a 3 -- "$image" "$image.part-"
        [[ "$(cat -- "$image".part-* | sha256sum | cut -d ' ' -f1)" == "$(jq -er '.image_sha256' runtime-image.json)" ]]
        sha256sum -- "$image".part-* > image-parts.sha256
        jq -Rsc '[split("\n")[] | select(length > 0) | split("  ") | {sha256: .[0], name: .[1]}]' \
            image-parts.sha256 > image-parts.json
        jq --slurpfile parts image-parts.json '. + {image_parts: $parts[0]}' runtime-image.json > runtime-image.json.new
        mv -- runtime-image.json.new runtime-image.json
        rm -- "$image" image-parts.json
    fi
)
printf '%s\n' 'KIT_PHASE Sign the independently booted version-locked runtime image'
seal /output/runtime
