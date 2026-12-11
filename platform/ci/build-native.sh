#!/usr/bin/env bash
# Manufacture public KIT sources only, inside the pinned disposable Debian container.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${CI_ARCH:-} =~ ^(amd64|arm64)$ && $(id -u) == 0 ]]
[[ -f /.dockerenv && ${CI_REVISION:-} =~ ^[a-f0-9]{40}$ ]]
export CI_LIBVIRT_REVISION=${CI_LIBVIRT_REVISION:-}
export CI_IMAGE_DISTRO=${CI_IMAGE_DISTRO:-debian}
[[ "$CI_IMAGE_DISTRO" == debian || ("$CI_IMAGE_DISTRO" == ubuntu && "$CI_ARCH" == arm64) ]]
if [[ "$CI_ARCH" == arm64 ]]; then
    [[ -z "$CI_LIBVIRT_REVISION" && ${CI_KIT_VERSION:-} == v0.2.0 ]]
    if [[ "$CI_IMAGE_DISTRO" == ubuntu ]]; then
        [[ -s /qualified-amd64/runtime-evidence.json ]]
    else
        [[ -s /qualified-amd64/guest-packages.json ]]
    fi
    export CI_GUEST_PACKAGES=/output/guest-packages.tar.gz
elif [[ -n "$CI_LIBVIRT_REVISION" ]]; then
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
if os.environ['CI_ARCH'] == 'arm64':
    roots = {'qemu-system-arm': host['qemu-system-x86'], 'qemu-efi-aarch64': host['ovmf'],
             'qemu-utils': host['qemu-utils'], 'genisoimage': host['genisoimage']}
elif os.environ['CI_LIBVIRT_REVISION']:
    roots = {name: host[name] for name in ('qemu-system-x86', 'qemu-utils', 'genisoimage')}
else:
    roots = dict(lock['build_packages'])
    roots.update({name: version for name, version in host.items()
                  if not name.startswith('libvirt') and name != 'ifupdown2'})
    roots['apparmor'] = lock['build_packages']['libapparmor-dev']
roots['age'] = lock['packages']['age']
if os.environ['CI_IMAGE_DISTRO'] == 'ubuntu':
    roots['gpgv'] = lock['debian_kvm']['guest']['gpgv']
for name, version in sorted(roots.items()):
    print(name + '=' + version)
PY
)
[[ ${#packages[@]} -ge 4 ]]
DEBIAN_FRONTEND=noninteractive "${apt_safe[@]}" -y --no-remove --no-install-recommends install "${packages[@]}"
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
if [[ "$CI_IMAGE_DISTRO" == ubuntu ]]; then
    printf '%s\n' 'KIT_PHASE Ubuntu guest packages will be installed from the locked signed Ubuntu snapshot'
elif [[ "$CI_ARCH" == arm64 ]]; then
    printf '%s\n' 'KIT_PHASE Resolve native ARM64 guest package closure'
    bash ci/package-bundles.sh
    jq -n --slurpfile a /qualified-amd64/guest-packages.json --slurpfile b /output/guest-packages.json '
      $a[0] as $x | $b[0] as $y |
      {amd64_snapshot:$x.snapshot,arm64_snapshot:$y.snapshot,
       amd64_arch:$x.architecture,arm64_arch:$y.architecture,
       common:[($x.packages|keys[]) as $k | select($y.packages[$k] != null) |
         {package:$k,amd64:$x.packages[$k].version,arm64:$y.packages[$k].version}],
       amd64_only:(($x.packages|keys) - ($y.packages|keys)),
       arm64_only:(($y.packages|keys) - ($x.packages|keys))}
    ' > /output/package-parity.json
    jq -e '
      .amd64_arch == "amd64" and .arm64_arch == "arm64" and
      .amd64_snapshot == .arm64_snapshot and (.common|length > 0) and
      (.common|all((.amd64|sub("\\+b[0-9]+$";"")) == (.arm64|sub("\\+b[0-9]+$";"")))) and
      ((["python3","python3-apt","gpgv","conntrack","ethtool","iptables","nfs-common","socat"] -
        [.common[].package]) | length == 0)
    ' /output/package-parity.json >/dev/null
elif [[ -z "$CI_LIBVIRT_REVISION" ]]; then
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
export CI_IMAGE_WORK CI_IMAGE_DISTRO CI_IMAGE_ARCH="$CI_ARCH"
export CI_ARTIFACT_FILENAME="runtime-debian13-$CI_ARCH.qcow2"
if [[ "$CI_ARCH" == arm64 ]]; then
    variant=debian13
    if [[ "$CI_IMAGE_DISTRO" == ubuntu ]]; then variant=ubuntu2604; fi
    CI_ARTIFACT_FILENAME="kit-$CI_KIT_VERSION-$variant-arm64.qcow2"
fi
CI_IMAGE_WORK=$(mktemp -d "$RUNNER_TEMP/homelab-image.XXXXXXXX")
printf '%s\n' 'KIT_PHASE Bake and independently boot the runtime image'
/build/controller/bin/python -IB ci/check-export.py
/build/controller/bin/ansible-playbook -i localhost, tests/ci/runtime-factory.yaml --syntax-check
/build/controller/bin/ansible-playbook -i localhost, tests/ci/runtime-factory.yaml
if [[ "$CI_ARCH" == arm64 ]]; then
    if [[ "$CI_IMAGE_DISTRO" == ubuntu ]]; then
        jq -n --slurpfile a /qualified-amd64/runtime-evidence.json --slurpfile b /output/runtime/runtime-evidence.json '
          def byname: map({key:(.name|sub(":(amd64|arm64)$";"")),value:.}) | from_entries;
          $a[0] as $x | $b[0] as $y |
          ($x.packages|byname) as $xp | ($y.packages|byname) as $yp |
          {amd64_revision:$x.source_revision,arm64_revision:$y.source_revision,
           amd64_snapshot:$x.apt_snapshot,arm64_snapshot:$y.apt_snapshot,
           amd64_roots:$x.locked_guest_package_roots,arm64_roots:$y.locked_guest_package_roots,
           common:[($xp|keys[]) as $k | select($yp[$k] != null) |
             {package:$k,amd64:$xp[$k].version,arm64:$yp[$k].version}],
           amd64_only:(($xp|keys) - ($yp|keys)),arm64_only:(($yp|keys) - ($xp|keys))}
        ' > /output/runtime/package-parity.json
        jq -e '.amd64_snapshot == .arm64_snapshot and .amd64_roots == .arm64_roots and (.common|length > 0)' /output/runtime/package-parity.json >/dev/null
    else
        mv /output/guest-packages.json /output/guest-packages.tar.gz /output/package-parity.json /output/runtime/
    fi
    qemu-img convert -f qcow2 -O raw -S 4k "/output/runtime/$CI_ARTIFACT_FILENAME" "$CI_IMAGE_WORK/tart-disk.raw"
    qemu-img compare -f qcow2 -F raw "/output/runtime/$CI_ARTIFACT_FILENAME" "$CI_IMAGE_WORK/tart-disk.raw"
    rm -- "$CI_IMAGE_WORK/tart-disk.raw"
    printf '%s\n' 'QCOW2 to sparse raw conversion and virtual disk comparison: PASS. Native Tart boot: NOT_TESTED.' > /output/runtime/tart-disk-conversion.txt
fi
printf '%s\n' "The sealed $CI_IMAGE_DISTRO $CI_ARCH image and independent clone booted under TCG with the common runtime. Native KVM, Tart, OCI preloading and physical-site workloads were not tested." > /output/runtime/scope
printf '%s\n' 'KIT_PHASE Sign the independently booted runtime image'
seal /output/runtime
