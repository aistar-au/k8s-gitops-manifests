#!/usr/bin/env bash
# Run inside the bundle directory before executing any upstream binary.
set -euo pipefail
version=${1:?K3s version required}
work=${2:?private verification directory required}
here=$(cd "$(dirname "$0")" && pwd)
api=https://api.github.com/repos/k3s-io/k3s
case "$version" in
  v1.37.2+k3s1)
    release=433015778
    commit=f6973cb850e9b245585363d15bde80904ac862fd
    policy=unsigned-upstream
    ;;
  *) echo "Review release identity, signing key and checksum pins for $version" >&2; exit 1;;
esac
fetch() {
  curl --proto '=https' -fsS --retry 3 --max-time 90 "$1" -o "$2"
}
fetch "$api/releases/$release" "$work/release.json"
fetch "$api/git/ref/tags/${version/+/%2B}" "$work/ref.json"
jq -e --arg v "$version" --arg c "$commit" \
  '.ref == ("refs/tags/" + $v) and .object.type == "commit" and .object.sha == $c' "$work/ref.json" >/dev/null
jq -e --arg v "$version" --argjson id "$release" \
  '.id == $id and .tag_name == $v and (.draft | not) and (.prerelease | not)' "$work/release.json" >/dev/null
for name in k3s-arm64 k3s-airgap-images-arm64.tar.zst sha256sum-arm64.txt; do
  digest=$(sha256sum "$name" | cut -d' ' -f1)
  jq -e --arg n "$name" --arg d "sha256:$digest" --argjson size "$(stat -c%s "$name")" \
    '[.assets[] | select(.name==$n)] | length==1 and .[0].state=="uploaded" and .[0].digest==$d and .[0].size==$size' "$work/release.json" >/dev/null
done
# Only a reviewed, repository-pinned keyring can authorize a detached signature.
sig=$(jq -r '.assets[] | select(.name | test("[.](asc|sig|gpg|pgp)$"; "i")) | .name' "$work/release.json")
if [[ -n "$sig" ]]; then
  [[ "$policy" == signed && "$sig" == sha256sum-arm64.txt.asc && -s "$here/upstream.gpg" ]] || {
    echo 'Unexpected signature assets. Review the upstream signing key and update the pinned policy.' >&2
    exit 1
  }
  curl --proto '=https' --proto-redir '=https' -fsSL -H 'Accept: application/octet-stream' "$(jq -er --arg n "$sig" '.assets[] | select(.name==$n) | .url' "$work/release.json")" -o "$work/signature"
  gpgv --keyring "$here/upstream.gpg" "$work/signature" sha256sum-arm64.txt
  status=verified
else
  test "$policy" = unsigned-upstream
  status=not-provided
fi
jq -n --arg gpg "$status" --arg commit "$commit" --argjson release "$release" \
  '{upstream_release_id:$release,upstream_commit:$commit,upstream_openpgp:$gpg,sha256_pins:true,github_asset_digests:true}' > verification.json
cat verification.json
