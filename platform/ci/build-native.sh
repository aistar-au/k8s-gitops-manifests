#!/usr/bin/env bash
# Manufacture public KIT sources only, inside the pinned disposable Debian container.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${CI_ARCH:-} == amd64 && $(id -u) == 0 ]]
[[ -f /.dockerenv && ${CI_REVISION:-} =~ ^[a-f0-9]{40}$ ]]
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
libvirt_work=
finish() {
    if [[ -n "$libvirt_work" && -f "$libvirt_work/build/meson-logs/testlog.txt" ]]; then
        cp "$libvirt_work/build/meson-logs/testlog.txt" /output/upstream-tests.log
    fi
    find /output -maxdepth 1 -type f -exec chmod 0644 {} +
    chmod 0755 /output
}
trap finish EXIT
printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s/ trixie main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s/ trixie-security main\n' "$snapshot" "$snapshot" > /etc/apt/sources.list
rm -f /etc/apt/sources.list.d/debian.sources
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
apt_safe=(apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::AllowInsecureRepositories=false)
"${apt_safe[@]}" update
DEBIAN_FRONTEND=noninteractive "${apt_safe[@]}" -y --no-remove --no-install-recommends install python3 python3-venv ca-certificates curl git openssh-client jq
mapfile -t packages < <(/usr/bin/python3 -IB - <<'PY'
import json
from pathlib import Path
lock = json.loads(Path('kvm/toolchain.lock.json').read_text())
roots = dict(lock['build_packages'])
roots.update({name: version for name, version in lock['debian_kvm']['host'].items()
              if not name.startswith('libvirt') and name != 'ifupdown2'})
roots['apparmor'] = lock['build_packages']['libapparmor-dev']
roots['age'] = lock['packages']['age']
for name, version in sorted(roots.items()):
    print(name + '=' + version)
PY
)
[[ ${#packages[@]} -gt 20 ]]
DEBIAN_FRONTEND=noninteractive "${apt_safe[@]}" -y --no-remove --no-install-recommends install "${packages[@]}"
dpkg-query -W -f '${binary:Package}\t${Version}\n' > /output/build-packages.tsv
export KIT_CONTROLLER_DIR=/build/controller KIT_CONTROLLER_PYTHON=/usr/bin/python3
bash ci/install-controller.sh
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf /output/controller-runtime.tar.gz -C /build/controller share/homelab
libvirt_work=$(/build/controller/bin/python -IB - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path('ansible').resolve()))
from libvirt_contract import libvirt_source_contract
print('/var/cache/homelab-libvirt-build/' + libvirt_source_contract(json.loads(Path('kvm/toolchain.lock.json').read_text()))['sha256'])
PY
)
/build/controller/bin/ansible-playbook -i localhost, tests/ci/native-build.yaml
test -s "$libvirt_work/build/meson-logs/testlog.txt"
prefix="$libvirt_work/staging/opt/homelab/libvirt/12.9.0"
LD_LIBRARY_PATH="$prefix/lib" "$prefix/bin/virsh" --version > /output/staged-virsh-version
getconf GNU_LIBC_VERSION > /output/glibc-version
export CI_LIBVIRT_PREFIX="$prefix"
bash ci/package-bundles.sh
export CI_BACKUP_EVIDENCE="$RUNNER_TEMP/backup-evidence"
mkdir -m 700 "$CI_BACKUP_EVIDENCE"
/build/controller/bin/ansible-playbook -i localhost, tests/ci/backup-verify.yaml
cp "$CI_BACKUP_EVIDENCE/result.json" /output/backup-restore.json
export CI_IMAGE_WORK CI_IMAGE_DISTRO=debian CI_IMAGE_ARCH=amd64
CI_IMAGE_WORK=$(mktemp -d "$RUNNER_TEMP/homelab-image.XXXXXXXX")
/build/controller/bin/ansible-playbook -i localhost, tests/ci/golden-factory.yaml
printf '%s\n' 'Public Debian 13 amd64 source compilation, upstream Meson tests, closed signed-snapshot OS bundles, synthetic backup restore and sealed common-runtime image boot under bounded TCG. No host devices, native KVM, AppArmor enforcement, private inputs or live cluster qualification.' > /output/scope
finish
trap - EXIT
# This disposable artifact key is authenticated by the workflow's Sigstore
# attestation. Consumers must independently pin its public bytes; never TOFU it.
ssh-keygen -q -t ed25519 -N '' -f "$RUNNER_TEMP/artifact-ed25519"
printf 'release-ci namespaces="kit-libvirt-artifact" %s\n' "$(cat "$RUNNER_TEMP/artifact-ed25519.pub")" > /output/allowed_signers
bash /src/.github/scripts/hash-evidence.sh /output
ssh-keygen -Y sign -f "$RUNNER_TEMP/artifact-ed25519" -n kit-libvirt-artifact /output/CHECKSUMS
ssh-keygen -Y verify -f /output/allowed_signers -I release-ci -n kit-libvirt-artifact \
  -s /output/CHECKSUMS.sig < /output/CHECKSUMS
cat /output/CHECKSUMS
sha256sum /output/allowed_signers
rm -f "$RUNNER_TEMP/artifact-ed25519" "$RUNNER_TEMP/artifact-ed25519.pub"
chmod 0644 /output/CHECKSUMS /output/CHECKSUMS.sig /output/allowed_signers
