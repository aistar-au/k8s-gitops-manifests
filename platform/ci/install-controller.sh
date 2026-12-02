#!/usr/bin/env bash
set -euo pipefail
umask 077
runtime="${KIT_CONTROLLER_DIR:-${RUNNER_TEMP:?Set RUNNER_TEMP or KIT_CONTROLLER_DIR}/kit-controller}"
if [[ ! -x "$runtime/bin/python" ]]; then
  "${KIT_CONTROLLER_PYTHON:-python3.13}" -Im venv "$runtime"
fi
controller="$runtime/bin/python"
cache="$runtime/share/homelab"
mkdir -p "$cache"
artifacts=$("$controller" -IB - <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, str(Path('ansible').resolve()))
from runtime_bootstrap import check_lock
lock, _ = check_lock()
print(lock['wheel']['filename'], lock['requirements_sha256'], lock['index'])
PY
)
while read -r url filename digest; do
  curl --fail --silent --show-error --location --retry 3 --connect-timeout 15 --max-time 120 "$url" --output "$cache/$filename"
  "$controller" -IB - "$cache/$filename" "$digest" <<'PY'
import hashlib, pathlib, sys
assert hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() == sys.argv[2]
PY
done < <("$controller" -IB - <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, str(Path('ansible').resolve()))
from runtime_bootstrap import check_lock
lock, _ = check_lock()
for kind in ('source', 'wheel'):
    pin = lock[kind]
    print(pin['url'], pin['filename'], pin['sha256'])
PY
)
read -r wheel digest index <<< "$artifacts"
wheelhouse="$cache/$digest"
export PIP_CONFIG_FILE=/dev/null
pip=("$controller" -Im pip --isolated --disable-pip-version-check)
"${pip[@]}" download --no-cache-dir --no-deps --only-binary=:all: --require-hashes \
  --index-url "$index" --dest "$wheelhouse" -r ansible/requirements.lock
"$controller" -IB ansible/runtime_bootstrap.py wheels "$wheelhouse"
"${pip[@]}" install --no-index --no-deps --only-binary=:all: --require-hashes --no-compile \
  --find-links "$wheelhouse" -r ansible/requirements.lock
"${pip[@]}" install --no-index --no-deps --only-binary=:all: --no-compile "$cache/$wheel"
"$controller" -IB ansible/runtime_bootstrap.py verify
if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "$runtime/bin" >> "$GITHUB_PATH"
fi
printf 'Locked controller: %s/bin/ansible-playbook\n' "$runtime"
