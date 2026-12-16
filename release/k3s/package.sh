#!/usr/bin/env bash
set -euo pipefail
trap 'echo "Packaging failed at line $LINENO" >&2' ERR
umask 077
test "$(uname -m)" = aarch64
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
work=$(mktemp -d "$RUNNER_TEMP/kit-input.XXXXXXXX")
root="$RUNNER_TEMP/kit-k3s"
mkdir -p "$root/out" "$work/bundle"
cd platform
ansible-playbook -i localhost, tests/r4-k3s.yaml --tags prefetch -e "r4_k3s_cache=$work/cache"
cd ..
cp platform/tests/fixtures/r4-k3s-assets.yml "$work/bundle/assets.yml"
cp release/k3s/{config.yaml.j2,logs.yaml.j2,kit-k3s.service.j2,stage.yml,verify.yml,README.md} "$work/bundle/"
version=$(jq -er '.version' release/version.json)
k3s=$(awk '/^r4_k3s_version:/ {print $2}' "$work/bundle/assets.yml")
[[ "$k3s" =~ ^v[0-9]+\.[0-9]+\.[0-9]+\+k3s[0-9]+$ ]]
tag="kit-$version-k3s-${k3s/+/-}-arm64-$GITHUB_SHA"
printf '%s\n' "$tag" > "$root/tag"
ansible-playbook -i localhost, release/k3s/test.yml
source_dir="$PWD/release/k3s"
cd "$work/bundle"
# The existing Ansible prefetch stores each authenticated object by SHA-256.
awk '/^  [^ ]+:$/ {key=$1; sub(/:$/, "", key)} /^    sha256:/ {print $2, key}' assets.yml > "$work/pins"
test "$(wc -l < "$work/pins")" -eq 3
while read -r hash name; do
  [[ "$hash" =~ ^[a-f0-9]{64}$ ]]
  case "$name" in k3s-arm64|k3s-airgap-images-arm64.tar.zst|sha256sum-arm64.txt) ;; *) exit 1;; esac
  cp "$work/cache/sha256/$hash" "$name"
done < "$work/pins"
awk '{print $1 "  " $2}' "$work/pins" | sha256sum -c --strict -
for name in k3s-arm64 k3s-airgap-images-arm64.tar.zst; do
  hash=$(sha256sum "$name" | cut -d' ' -f1)
  awk -v h="$hash" -v n="$name" '$1==h && $2==n {ok=1} END {exit !ok}' sha256sum-arm64.txt
done
bash "$source_dir/verify-upstream.sh" "$k3s" "$work"
chmod 0700 k3s-arm64
ln k3s-arm64 "$work/k3s"
"$work/k3s" --version 2>&1 | tee "$work/version"
awk -v expected="$k3s" '$1=="k3s" && $2=="version" && $3==expected {ok=1} END {exit !ok}' "$work/version"
tar --zstd -tf k3s-airgap-images-arm64.tar.zst > "$work/images"
grep -E '^(\./)?(index|manifest)\.json
jq -n --arg tag "$tag" --arg version "$k3s" --arg revision "$GITHUB_SHA" \
  '{tag:$tag,k3s:$version,revision:$revision,platform:"linux/arm64",live_qualified:false}' > runtime.json
sha256sum ./* > "$work/manifest"
mv "$work/manifest" SHA256SUMS
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf "$root/out/$tag.tar" .
mkdir "$work/verify"
tar -xf "$root/out/$tag.tar" -C "$work/verify"
(cd "$work/verify" && sha256sum -c --strict SHA256SUMS)
cp verification.json runtime.json "$root/out/"
cd "$root/out"
sha256sum "$tag.tar" runtime.json verification.json > CHECKSUMS
 "$work/images"
jq -n --arg tag "$tag" --arg version "$k3s" --arg revision "$GITHUB_SHA" \
  '{tag:$tag,k3s:$version,revision:$revision,platform:"linux/arm64",live_qualified:false}' > runtime.json
sha256sum ./* > "$work/manifest"
mv "$work/manifest" SHA256SUMS
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf "$root/out/$tag.tar" .
mkdir "$work/verify"
tar -xf "$root/out/$tag.tar" -C "$work/verify"
(cd "$work/verify" && sha256sum -c --strict SHA256SUMS)
cp verification.json runtime.json "$root/out/"
cd "$root/out"
sha256sum "$tag.tar" runtime.json verification.json > CHECKSUMS
