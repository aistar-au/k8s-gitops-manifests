#!/usr/bin/env bash
# Disposable read-only application API checks, not an installation entrypoint.
set -euo pipefail
set +x
: "${CI_CLUSTER:?CI_CLUSTER is required}"
: "${CI_EVIDENCE:?CI_EVIDENCE is required}"
: "${KUBECONFIG:?An isolated kind kubeconfig is required}"
test "$CI_CLUSTER" = gitops-kit-applications
test "$(kubectl config current-context)" = "kind-$CI_CLUSTER"
mkdir -p "$CI_EVIDENCE"
trap 'printf "%s\n" "$?" > "$CI_EVIDENCE/verification-exit"' EXIT

kubectl -n kit-apps rollout status deployment/jellyfin --timeout=600s
kubectl -n kit-apps rollout status deployment/transmission --timeout=360s
kubectl -n kit-apps wait --for=condition=Ready pod/application-fixture-client --timeout=180s

for app in jellyfin transmission; do
  kubectl -n kit-apps get deployment "$app" -o json |
    jq -e '.status.observedGeneration == .metadata.generation and
      .spec.replicas == 1 and .status.readyReplicas == 1 and .status.availableReplicas == 1' >/dev/null
done
printf 'actual-application-deployments-ready PASS\n' >> "$CI_EVIDENCE/checks.txt"

health=false
for _ in $(seq 1 40); do
  if body=$(kubectl -n kit-apps exec application-fixture-client -- curl \
      --silent --show-error --fail --connect-timeout 2 --max-time 5 \
      http://jellyfin.kit-apps.svc.cluster.local:8096/health) && [[ "$body" == Healthy ]]; then
    health=true
    break
  fi
  sleep 2
done
test "$health" = true
printf 'jellyfin-health PASS\n' >> "$CI_EVIDENCE/checks.txt"

expected_jellyfin=$(jq -er '.applications[] | select(.name == "jellyfin") | .tag' kubernetes/images.lock.json)
info=$(kubectl -n kit-apps exec application-fixture-client -- curl \
  --silent --show-error --fail --connect-timeout 2 --max-time 5 \
  http://jellyfin.kit-apps.svc.cluster.local:8096/System/Info/Public)
jq -e --arg expected "$expected_jellyfin" '
  (.Version == $expected or (.Version | startswith($expected + "."))) and
  .ProductName == "Jellyfin Server" and .StartupWizardCompleted == false and
  (.Id | type == "string" and length > 0)' <<< "$info" >/dev/null
jq '{Version,ProductName,StartupWizardCompleted}' <<< "$info" > "$CI_EVIDENCE/jellyfin-public-info.json"
printf 'jellyfin-public-api PASS\n' >> "$CI_EVIDENCE/checks.txt"

# Observe only public access-policy fields from the effective daemon config.
# Keep both supported key spellings so a publisher/config-format mismatch is
# visible. Credential values, password hashes and session tokens never leave
# the pod; only credential-presence booleans are returned.
transmission_policy_query='{
  legacy:{
    authentication_required:.["rpc-authentication-required"],
    ip_whitelist_enabled:.["rpc-whitelist-enabled"],
    ip_whitelist:.["rpc-whitelist"],
    host_whitelist_enabled:.["rpc-host-whitelist-enabled"],
    host_whitelist:.["rpc-host-whitelist"],
    anti_brute_force_enabled:.["anti-brute-force-enabled"],
    anti_brute_force_threshold:.["anti-brute-force-threshold"],
    bind_address:.["rpc-bind-address"],
    port:.["rpc-port"],
    url:.["rpc-url"]},
  current:{
    authentication_required:.rpc_authentication_required,
    ip_whitelist_enabled:.rpc_whitelist_enabled,
    ip_whitelist:.rpc_whitelist,
    host_whitelist_enabled:.rpc_host_whitelist_enabled,
    host_whitelist:.rpc_host_whitelist,
    anti_brute_force_enabled:.anti_brute_force_enabled,
    anti_brute_force_threshold:.anti_brute_force_threshold,
    bind_address:.rpc_bind_address,
    port:.rpc_port,
    url:.rpc_url},
  username_present:((.["rpc-username"] // .rpc_username // "") | length > 0),
  password_present:((.["rpc-password"] // .rpc_password // "") | length > 0)
}'
kubectl -n kit-apps exec deployment/transmission -- jq -c "$transmission_policy_query" \
  /config/settings.json > "$CI_EVIDENCE/transmission-access-policy.json"

kubectl -n kit-apps exec -i deployment/transmission -- /bin/sh -s \
  > "$CI_EVIDENCE/transmission-config-ownership.txt" <<'OWNERSHIP'
set -eu
printf 'exec_uid=%s exec_gid=%s\n' "$(id -u)" "$(id -g)"
printf 'abc_uid=%s abc_gid=%s\n' "$(id -u abc)" "$(id -g abc)"
stat -c 'config_directory uid=%u gid=%g mode=%a' /config
stat -c 'config_file uid=%u gid=%g mode=%a' /config/settings.json
for pid in $(pidof transmission-daemon); do
  awk '/^(Name|Uid|Gid):/ {print}' "/proc/$pid/status"
  tr '\000' '\n' < "/proc/$pid/cmdline" |
    awk '
      previous == "-g" || previous == "--config-dir" {expected_config = ($0 == "/config")}
      $0 == "-f" || $0 == "--foreground" {foreground = 1}
      {previous = $0}
      END {printf "expected_config_argument=%s foreground_argument=%s\n", expected_config ? "true" : "false", foreground ? "true" : "false"}
    '
done
OWNERSHIP

# The daemon's dump mode parses settings and exits without starting a second
# service. Filter inside the pod, including when checking as its actual user.
for identity in root abc; do
  kubectl -n kit-apps exec -i deployment/transmission -- /bin/bash -o pipefail -s \
    -- "$identity" "$transmission_policy_query" \
    > "$CI_EVIDENCE/transmission-parsed-policy-$identity.json" <<'PARSED_POLICY'
if [[ "$1" = abc ]]; then
  s6-setuidgid abc /usr/bin/transmission-daemon --config-dir /config --dump-settings 2>/dev/null
else
  /usr/bin/transmission-daemon --config-dir /config --dump-settings 2>/dev/null
fi | jq -ec "select(type == \"object\") | $2"
PARSED_POLICY
  test -s "$CI_EVIDENCE/transmission-parsed-policy-$identity.json"
done

# The mounted credentials and CSRF token stay inside the disposable client.
# Neither appears in kubectl argv, stdout, artifacts, or response-header logs.
transmission_request() {
  local mode="$1" payload="$2"
  kubectl -n kit-apps exec -i application-fixture-client -- /bin/sh -s -- "$mode" "$payload" <<'CLIENT'
set -eu
set +x
mode=$1
payload=$2
headers=$(mktemp)
body=$(mktemp)
status=$(mktemp)
trap 'rm -f "$headers" "$body" "$status"' EXIT
if [ "$mode" != unauthenticated ]; then
  username=$(cat /run/ci-auth/username)
  password=$(cat /run/ci-auth/password)
  test -n "$username"
  test -n "$password"
  case "$username$password" in ''|*[!a-zA-Z0-9]*) exit 2 ;; esac
  if [ "$mode" = wrong-password ]; then password="invalid$password"; fi
fi
{
  printf '%s\n' 'silent' 'show-error' 'connect-timeout = 2' 'max-time = 5'
  printf '%s\n' 'url = "http://transmission.kit-apps.svc.cluster.local:9091/transmission/rpc"'
  printf '%s\n' 'header = "Host: transmission.example.test"' 'header = "Content-Type: application/json"'
  if [ "$mode" != unauthenticated ]; then
    printf 'user = "%s:%s"\n' "$username" "$password"
  fi
  if [ "$mode" = rpc ]; then
    token=$(cat /tmp/kit-transmission-session)
    case "$token" in ''|*[!a-zA-Z0-9]*) exit 2 ;; esac
    printf 'header = "X-Transmission-Session-Id: %s"\n' "$token"
  fi
} | curl --config - --request POST --data "$payload" \
    --dump-header "$headers" --output "$body" --write-out '%{http_code}' > "$status"
code=$(cat "$status")
if [ "$mode" = handshake ] && [ "$code" = 409 ]; then
  token=$(awk 'tolower($1) == "x-transmission-session-id:" {gsub("\r", "", $2); print $2}' "$headers")
  case "$token" in ''|*[!a-zA-Z0-9]*) exit 2 ;; esac
  umask 077
  printf '%s' "$token" > /tmp/kit-transmission-session
fi
# A 409 body also embeds the CSRF token. Return only status for all non-200
# responses and for the authentication/handshake checks.
if [ "$mode" = rpc ] && [ "$code" = 200 ]; then cat "$body"; fi
printf '\n%s' "$code"
CLIENT
}

wait_response() {
  local phase="$1" mode="$2" expected="$3" payload="$4" response code
  for attempt in $(seq 1 30); do
    if response=$(transmission_request "$mode" "$payload"); then
      code=${response##*$'\n'}
      printf '%s attempt=%s status=%s\n' "$phase" "$attempt" "$code" >> "$CI_EVIDENCE/http-observations.txt"
      if [[ "$code" == "$expected" ]]; then
        RPC_BODY=${response%$'\n'*}
        printf '%s HTTP-%s PASS\n' "$phase" "$expected" >> "$CI_EVIDENCE/checks.txt"
        return 0
      fi
    fi
    sleep 2
  done
  # Reduce daemon diagnostics to fixed counters inside the pipeline. Never
  # export raw daemon lines, which may contain configuration or auth data.
  kubectl -n kit-apps logs deployment/transmission --tail=300 2>/dev/null |
    awk '
      /IP not whitelisted/ {ip++}
      /brute force protection active/ {brute++}
      /failed authentication/ {auth++}
      /[Pp]ermission denied/ {permission++}
      /[Cc]ouldn.t (read|save)/ {file_error++}
      END {printf "{\"ip_not_whitelisted\":%d,\"brute_force_active\":%d,\"failed_authentication\":%d,\"permission_denied\":%d,\"file_error\":%d}\n", ip, brute, auth, permission, file_error}
    ' > "$CI_EVIDENCE/transmission-refusal-counts.json" || true
  printf '%s failed: expected HTTP %s\n' "$phase" "$expected" >&2
  return 1
}

# Transmission 4.1 uses JSON-RPC 2.0 and snake_case; only read-only methods.
session='{"jsonrpc":"2.0","method":"session_get","params":{"fields":["version","rpc_version_semver","dht_enabled","pex_enabled","lpd_enabled","port_forwarding_enabled","start_added_torrents","blocklist_enabled"]},"id":1}'
wait_response transmission-auth-required unauthenticated 401 "$session"
wait_response transmission-rejects-wrong-password wrong-password 401 "$session"
wait_response transmission-session-handshake handshake 409 "$session"
wait_response transmission-session-read rpc 200 "$session"
expected_transmission=$(jq -er '.applications[] | select(.name == "transmission") | .tag | split("-r")[0]' kubernetes/images.lock.json)
jq -e --arg expected "$expected_transmission" '.jsonrpc == "2.0" and .id == 1 and (has("error") | not) and
  (.result.version | startswith($expected)) and (.result.rpc_version_semver | startswith("6.")) and
  .result.dht_enabled == false and .result.pex_enabled == false and .result.lpd_enabled == false and
  .result.port_forwarding_enabled == false and .result.start_added_torrents == false and
  .result.blocklist_enabled == false' <<< "$RPC_BODY" >/dev/null
jq '{jsonrpc,id,result:{version:.result.version,rpc_version_semver:.result.rpc_version_semver,
  dht_enabled:.result.dht_enabled,pex_enabled:.result.pex_enabled,lpd_enabled:.result.lpd_enabled,
  port_forwarding_enabled:.result.port_forwarding_enabled,start_added_torrents:.result.start_added_torrents,
  blocklist_enabled:.result.blocklist_enabled}}' <<< "$RPC_BODY" > "$CI_EVIDENCE/transmission-session.json"

wait_response transmission-empty-torrent-inventory rpc 200 \
  '{"jsonrpc":"2.0","method":"torrent_get","params":{"fields":["id","name","status"]},"id":2}'
jq -e '.jsonrpc == "2.0" and .id == 2 and (has("error") | not) and .result.torrents == []' <<< "$RPC_BODY" >/dev/null
jq '{jsonrpc,id,result:{torrents:.result.torrents}}' <<< "$RPC_BODY" > "$CI_EVIDENCE/transmission-torrents.json"

wait_response transmission-idle-session-statistics rpc 200 \
  '{"jsonrpc":"2.0","method":"session_stats","params":{},"id":3}'
jq -e '.jsonrpc == "2.0" and .id == 3 and (has("error") | not) and
  .result.torrent_count == 0 and .result.active_torrent_count == 0 and
  .result.paused_torrent_count == 0 and
  .result.download_speed == 0 and .result.upload_speed == 0 and
  .result.current_stats.downloaded_bytes == 0 and .result.current_stats.uploaded_bytes == 0 and
  .result.current_stats.files_added == 0' <<< "$RPC_BODY" >/dev/null
jq '{jsonrpc,id,result:{torrent_count:.result.torrent_count,active_torrent_count:.result.active_torrent_count,
  paused_torrent_count:.result.paused_torrent_count,
  download_speed:.result.download_speed,upload_speed:.result.upload_speed,
  downloaded_bytes:.result.current_stats.downloaded_bytes,uploaded_bytes:.result.current_stats.uploaded_bytes,
  files_added:.result.current_stats.files_added}}' <<< "$RPC_BODY" > "$CI_EVIDENCE/transmission-idle-statistics.json"
printf 'transmission-jsonrpc-read-only-semantics PASS\n' >> "$CI_EVIDENCE/checks.txt"

kubectl -n kit-apps get pods -o json |
  jq '[.items[] | {name:.metadata.name,node:.spec.nodeName,
    images:[.status.containerStatuses[]? | {name,image,imageID,ready,restartCount}]}]' > "$CI_EVIDENCE/application-images.json"
