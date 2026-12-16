#!/usr/bin/env bash
set -euo pipefail
root="$RUNNER_TEMP/kit-k3s"
tag=$(cat "$root/tag")
repo=$GITHUB_REPOSITORY
test "$(gh api "repos/$repo/git/ref/heads/$GITHUB_REF_NAME" --jq .object.sha)" = "$GITHUB_SHA"
cd "$root/out"
sha256sum --strict -c CHECKSUMS
for file in CHECKSUMS runtime.json verification.json "$tag.tar"; do
  gh attestation verify "$file" --repo "$repo" --signer-workflow "$repo/.github/workflows/release-candidate.yml" --source-digest "$GITHUB_SHA" --deny-self-hosted-runners
done
gh release create "$tag" CHECKSUMS runtime.json verification.json "$tag.tar" --repo "$repo" \
  --target "$GITHUB_SHA" --prerelease --latest=false --title "$tag" \
  --notes "KIT native ARM64 K3s offline companion. Tested binary, image archive and Ansible templates. Hardware activation is separate. Attested by $GITHUB_SERVER_URL/$repo/actions/runs/$GITHUB_RUN_ID."
gh release download "$tag" --repo "$repo" --dir "$root/readback"
cd "$root/readback"
cmp CHECKSUMS "$root/out/CHECKSUMS"
sha256sum --strict -c CHECKSUMS
test "$(gh api "repos/$repo/commits/$tag" --jq .sha)" = "$GITHUB_SHA"
gh attestation verify CHECKSUMS --repo "$repo" --signer-workflow "$repo/.github/workflows/release-candidate.yml" --source-digest "$GITHUB_SHA"
