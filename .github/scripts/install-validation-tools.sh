#!/usr/bin/env bash
set -euo pipefail
tools_dir="${KIT_VALIDATION_TOOLS:-${RUNNER_TEMP:?Set RUNNER_TEMP or KIT_VALIDATION_TOOLS}/kit-validation-tools}"
mkdir -p "$tools_dir"
fetch_archive() {
  local name="$1" url="$2" digest="$3"
  curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 180 "$url" -o "$tools_dir/$name.tar.gz"
  printf '%s  %s\n' "$digest" "$tools_dir/$name.tar.gz" | sha256sum --strict -c -
  tar -xzf "$tools_dir/$name.tar.gz" -C "$tools_dir" "$name"
}
fetch_archive kustomize https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/v5.8.3/kustomize_v5.8.3_linux_amd64.tar.gz cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61
fetch_archive kubeconform https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz 9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883
fetch_archive actionlint https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 180 \
  https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.gz \
  -o "$tools_dir/shellcheck.tar.gz"
printf '%s  %s\n' b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6 "$tools_dir/shellcheck.tar.gz" | sha256sum --strict -c -
tar -xzf "$tools_dir/shellcheck.tar.gz" -C "$tools_dir" --strip-components=1 shellcheck-v0.11.0/shellcheck
fetch_archive gitleaks https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "$tools_dir" >> "$GITHUB_PATH"; fi
printf 'Validation tools: %s\n' "$tools_dir"
