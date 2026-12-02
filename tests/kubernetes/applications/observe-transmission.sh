#!/usr/bin/env bash
# Run only inside the disposable Transmission pod. Output is an allowlisted
# observation; the independent client still owns the authentication assertions.
set -euo pipefail
set +x
umask 077
scratch=$(mktemp -d /tmp/kit-transmission-observation.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
: "${USER:?Synthetic RPC username is required}"
: "${PASS:?Synthetic RPC password is required}"
case "$USER$PASS" in ''|*[!a-zA-Z0-9]*) exit 2 ;; esac

payload='{"jsonrpc":"2.0","method":"session_get","params":{"fields":["version","rpc_version_semver","config_dir","dht_enabled","pex_enabled","lpd_enabled","port_forwarding_enabled","start_added_torrents","blocklist_enabled"]},"id":91}'
request() {
  local authenticated="$1" session_token="$2"
  {
    printf '%s\n' 'silent' 'show-error' 'connect-timeout = 2' 'max-time = 5'
    printf '%s\n' 'url = "http://127.0.0.1:9091/transmission/rpc"'
    printf '%s\n' 'header = "Host: localhost"' 'header = "Content-Type: application/json"'
    if [[ "$authenticated" = true ]]; then
      printf 'user = "%s:%s"\n' "$USER" "$PASS"
    fi
    if [[ -n "$session_token" ]]; then
      printf 'header = "X-Transmission-Session-Id: %s"\n' "$session_token"
    fi
  } > "$scratch/curl.conf"
  curl --config "$scratch/curl.conf" --request POST --data "$payload" \
    --dump-header "$scratch/headers" --output "$scratch/body" --write-out '%{http_code}' 2>/dev/null
}

unauthenticated_status=$(request false '' || true)
authenticated_status=$(request true '' || true)
rpc_status=not_attempted
printf '{}\n' > "$scratch/session.json"
if [[ "$authenticated_status" = 409 ]]; then
  token=$(awk 'tolower($1) == "x-transmission-session-id:" {gsub("\r", "", $2); print $2}' "$scratch/headers")
  case "$token" in ''|*[!a-zA-Z0-9]*) exit 2 ;; esac
  rpc_status=$(request true "$token" || true)
  if [[ "$rpc_status" = 200 ]]; then
    # JSON parsing and projection occur inside the pod. No raw response leaves it.
    if ! jq -ec 'select(type == "object") | {
      jsonrpc, id, rpc_error:has("error"),
      version:.result.version,
      rpc_version_semver:.result.rpc_version_semver,
      config_directory:(if .result.config_dir == "/config" then "/config"
        elif .result.config_dir == "/root/.config/transmission-daemon" then "/root/.config/transmission-daemon"
        else "unexpected_or_missing" end),
      dht_enabled:.result.dht_enabled,
      pex_enabled:.result.pex_enabled,
      lpd_enabled:.result.lpd_enabled,
      port_forwarding_enabled:.result.port_forwarding_enabled,
      start_added_torrents:.result.start_added_torrents,
      blocklist_enabled:.result.blocklist_enabled
    }' "$scratch/body" > "$scratch/session.json" 2>/dev/null; then
      printf '{"parse_error":true}\n' > "$scratch/session.json"
    fi
  fi
fi

daemon_sha=$(sha256sum /usr/bin/transmission-daemon | cut -d ' ' -f1)
loader_sha=$(sha256sum /lib/ld-musl-x86_64.so.1 | cut -d ' ' -f1)
profiles='[]'
for pid in $(pidof transmission-daemon); do
  current=$(cat "/proc/$pid/attr/current" 2>/dev/null || true)
  if [[ -z "$current" ]]; then
    current=$(s6-setuidgid abc cat "/proc/$pid/attr/current" 2>/dev/null || true)
  fi
  case "$current" in
    *transmission-daemon*) profile=distribution-transmission ;;
    *cri-containerd.apparmor.d*) profile=containerd-runtime-default ;;
    *docker-default*) profile=docker-default ;;
    unconfined) profile=unconfined ;;
    '') profile=unavailable ;;
    *) profile=other-confined-profile ;;
  esac
  enforced=false
  if [[ "$current" == *'(enforce)'* ]]; then enforced=true; fi
  profiles=$(jq -c --arg profile "$profile" --argjson enforced "$enforced" \
    '. + [{profile:$profile,enforced:$enforced}]' <<< "$profiles")
done
jq -n --arg unauthenticated "$unauthenticated_status" \
  --arg authenticated "$authenticated_status" --arg rpc "$rpc_status" \
  --arg daemon_sha "$daemon_sha" --arg loader_sha "$loader_sha" \
  --argjson profiles "$profiles" --slurpfile live "$scratch/session.json" '{
    loopback_unauthenticated_status:$unauthenticated,
    loopback_authenticated_handshake_status:$authenticated,
    loopback_rpc_status:$rpc,
    daemon_sha256:$daemon_sha,
    loader_sha256:$loader_sha,
    daemon_profiles:$profiles,
    live:$live[0]
  }'
