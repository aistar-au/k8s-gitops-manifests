#!/usr/bin/env bash
set -euo pipefail
evidence=${1:?Pass the evidence directory}
temporary=$(mktemp "${RUNNER_TEMP:?Set RUNNER_TEMP}/kit-checksums.XXXXXXXX")
trap 'rm -f -- "$temporary"' EXIT
# Keep output outside the scanned directory, including during enumeration.
(
  cd "$evidence"
  find . -maxdepth 1 -type f ! -name CHECKSUMS -print0 |
    sort -z | xargs -0 -r sha256sum
) > "$temporary"
mv -- "$temporary" "$evidence/CHECKSUMS"
