#!/usr/bin/env bash
# Disposable CI assertions only. This is not an installation entrypoint.
set -euo pipefail
: "${CI_CLUSTER:?CI_CLUSTER is required}"
: "${CI_EVIDENCE:?CI_EVIDENCE is required}"
: "${KUBECONFIG:?An isolated kind kubeconfig is required}"
test "$(kubectl config current-context)" = "kind-$CI_CLUSTER"
test "$CI_CLUSTER" = gitops-kit-gateway
mkdir -p "$CI_EVIDENCE"
trap 'result=$?; printf "%s\n" "$result" > "$CI_EVIDENCE/verification-exit"' EXIT

wait_gateway() {
  for _ in $(seq 1 60); do
    if kubectl -n envoy-gateway-system get gateway kit-public -o json |
      jq -e '. as $o | .metadata.generation as $g |
        ["Accepted", "Programmed"] | all(.[]; . as $type |
          any($o.status.conditions[]?; .type == $type and .status == "True" and .observedGeneration == $g))' >/dev/null; then
      return 0
    fi
    sleep 3
  done
  kubectl -n envoy-gateway-system get gateway kit-public -o yaml
  return 1
}

wait_route() {
  for _ in $(seq 1 60); do
    if kubectl -n kit-apps get httproute gateway-fixture -o json |
      jq -e '.metadata.generation as $g |
        any(.status.parents[]?;
          .controllerName == "gateway.envoyproxy.io/gatewayclass-controller" and
          .parentRef.name == "kit-public" and
          .parentRef.namespace == "envoy-gateway-system" and
          .parentRef.sectionName == "http" and
          (. as $p | ["Accepted", "ResolvedRefs"] | all(.[]; . as $type |
            any($p.conditions[]?; .type == $type and .status == "True" and .observedGeneration == $g))))' >/dev/null; then
      return 0
    fi
    sleep 3
  done
  kubectl -n kit-apps get httproute gateway-fixture -o yaml
  return 1
}

wait_http() {
  local phase="$1" host="$2" expected="$3" response code body
  for attempt in $(seq 1 40); do
    if response=$(kubectl -n ci-apps exec gateway-fixture-client -- curl --silent --show-error \
      --connect-timeout 1 --max-time 3 --header "Host: $host" \
      --write-out $'\n%{http_code}' "$endpoint"); then
      code=${response##*$'\n'}
      body=${response%$'\n'*}
      printf '%s attempt=%s status=%s\n' "$phase" "$attempt" "$code" | tee -a "$CI_EVIDENCE/http-observations.txt"
      if [[ "$code" == "$expected" ]]; then
        if [[ "$expected" != 200 ]] || [[ "$body" == $'gitops-kit-media-ok\n' ]]; then
          printf '%s PASS\n' "$phase" >> "$CI_EVIDENCE/checks.txt"
          return 0
        fi
      fi
    fi
    sleep 2
  done
  printf '%s failed: expected HTTP %s and the fixture body for HTTP 200\n' "$phase" "$expected" >&2
  return 1
}

wait_probe() {
  local phase="$1" expected="$2" response
  local query='probe_success{job="blackbox",instance="http://media-static.kit-apps.svc.cluster.local/static/healthz"}'
  for _ in $(seq 1 60); do
    if response=$(kubectl -n ci-apps exec gateway-fixture-client -- curl --silent --show-error --fail \
      --connect-timeout 1 --max-time 3 --get --data-urlencode "query=$query" \
      http://prometheus.kit-monitoring.svc.cluster.local:9090/api/v1/query) &&
      jq -e --arg expected "$expected" '.status == "success" and .data.resultType == "vector" and
        (.data.result | length == 1) and .data.result[0].value[1] == $expected' <<< "$response" >/dev/null; then
      printf '%s\n' "$response" > "$CI_EVIDENCE/probe-$phase.json"
      printf 'prometheus-blackbox-%s PASS\n' "$phase" >> "$CI_EVIDENCE/checks.txt"
      return 0
    fi
    sleep 3
  done
  printf 'Prometheus/Blackbox %s did not observe probe_success=%s\n' "$phase" "$expected" >&2
  return 1
}

wait_gateway
wait_route
selector='gateway.envoyproxy.io/owning-gateway-name=kit-public,gateway.envoyproxy.io/owning-gateway-namespace=envoy-gateway-system'
proxy=$(kubectl -n envoy-gateway-system get deployments -l "$selector" -o json |
  jq -er '.items | if length == 1 then .[0].metadata.name else error("expected one generated Envoy deployment") end')
kubectl -n envoy-gateway-system rollout status "deployment/$proxy" --timeout=240s
kubectl -n envoy-gateway-system get deployment "$proxy" -o json |
  jq -e '.spec.replicas == 2 and .status.readyReplicas == 2 and .status.observedGeneration == .metadata.generation' >/dev/null
kubectl -n envoy-gateway-system get pods -l "$selector" -o json |
  jq -e '[.items[] | select(.metadata.deletionTimestamp == null) | .spec.nodeName] |
    length == 2 and (unique | length == 2)' >/dev/null
service=$(kubectl -n envoy-gateway-system get services -l "$selector" -o json |
  jq -er '.items | if length == 1 and .[0].spec.type == "ClusterIP"
    then .[0].metadata.name else error("expected one generated ClusterIP Envoy service") end')
endpoint="http://$service.envoy-gateway-system.svc.cluster.local/static/healthz"

kubectl -n kit-apps rollout status deployment/media-static --timeout=180s
kubectl -n kit-monitoring rollout status deployment/blackbox-exporter --timeout=180s
kubectl -n kit-monitoring rollout status deployment/prometheus --timeout=180s
kubectl -n ci-apps wait --for=condition=Ready pod/gateway-fixture-client --timeout=180s
backend_node=$(kubectl -n kit-apps get pods -l app.kubernetes.io/name=media-static -o json |
  jq -er '[.items[] | select(.metadata.deletionTimestamp == null) | .spec.nodeName] |
    if length == 2 and (unique | length == 1) then .[0] else error("expected two media replicas on the fixture backend node") end')
client_node=$(kubectl -n ci-apps get pod gateway-fixture-client -o jsonpath='{.spec.nodeName}')
test -n "$client_node"
test -n "$backend_node"
test "$backend_node" != "$client_node"
printf 'backend=%s\nclient=%s\n' "$backend_node" "$client_node" > "$CI_EVIDENCE/pod-placement.txt"
printf 'two-envoy-nodes PASS\ncross-node-fixture-placement PASS\n' >> "$CI_EVIDENCE/checks.txt"

wait_http initial media.example.test 200
wait_http unmatched-host unmatched.example.test 404
wait_probe initial 1

# Require a real HTTP error from Envoy; an unreachable proxy or a curl error
# cannot satisfy the negative case.
kubectl -n kit-apps scale deployment/media-static --replicas=0
empty=false
for _ in $(seq 1 60); do
  if kubectl -n kit-apps get endpointslices -l kubernetes.io/service-name=media-static -o json |
    jq -e '[.items[].endpoints[]? | select(.conditions.ready == true)] | length == 0' >/dev/null; then
    empty=true
    break
  fi
  sleep 2
done
test "$empty" = true
wait_http backend-absent media.example.test 503
wait_probe backend-absent 0

kubectl -n kit-apps scale deployment/media-static --replicas=2
kubectl -n kit-apps rollout status deployment/media-static --timeout=180s
wait_gateway
wait_route
wait_http backend-recovered media.example.test 200
wait_probe backend-recovered 1
kubectl -n envoy-gateway-system get gateway kit-public -o json > "$CI_EVIDENCE/gateway.json"
kubectl -n kit-apps get httproute gateway-fixture -o json > "$CI_EVIDENCE/httproute.json"
kubectl -n envoy-gateway-system get pods -l "$selector" -o json |
  jq '[.items[] | {name: .metadata.name, node: .spec.nodeName,
    images: [.status.containerStatuses[]? | {name, image, imageID, ready}]}]' > "$CI_EVIDENCE/proxy-images.json"
kubectl get pods -n kit-monitoring -o json |
  jq '[.items[] | {name: .metadata.name,
    images: [.status.containerStatuses[]? | {name, image, imageID, ready}]}]' > "$CI_EVIDENCE/monitoring-images.json"
