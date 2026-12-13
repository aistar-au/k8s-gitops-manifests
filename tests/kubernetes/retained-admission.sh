#!/usr/bin/env bash
# Reuse only the disposable Flux source. All consumer requests are server dry runs.
set -euo pipefail
test "$(kubectl config current-context)" = kind-homelab-ci
test "$CI_CLUSTER" = homelab-ci
kubectl -n flux-system apply -f - <<'YAML'
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: ci-retained
spec:
  interval: 1m
  sourceRef: {kind: GitRepository, name: ci-source}
  path: ./kubernetes/apps/retained-admission
  prune: false
  deletionPolicy: Orphan
  wait: true
  postBuild:
    substitute:
      retained_server: nfs.example.invalid
      retained_address: 192.0.2.20
      retained_writer_pv: ci-writer
      retained_reader_pv: ci-reader
      transmission_image: example.invalid/transmission:fixture
YAML
kubectl -n flux-system wait --for=condition=Ready --timeout=180s kustomization/ci-retained
kubectl get validatingadmissionpolicies acv-retained-consumer acv-retained-volume acv-retained-claim -o json |
  jq -e '(.items | length) == 3 and all(.items[]; .status.observedGeneration == .metadata.generation)'
probe_admission() {
  kubectl create --dry-run=server -f - -o name <<< "$1"
}
require_denial() {
  local outcome
  if outcome=$(probe_admission "$1" 2>&1); then echo "Unexpected acceptance $outcome"; return 1; fi
  if [[ $outcome != *"$2"* ]]; then echo "$outcome"; return 1; fi
  echo "Refusal verified $2"
}
reader=$(jq -nc '{apiVersion:"v1",kind:"Pod",metadata:{namespace:"kit-apps",name:"ci-reader"},
  spec:{automountServiceAccountToken:false,containers:[{name:"reader",image:"example.invalid/reader:fixture",
  volumeMounts:[{name:"retained",mountPath:"/media",readOnly:true}]}],
  volumes:[{name:"retained",persistentVolumeClaim:{claimName:"retained-shared-published",readOnly:true}}]}}')
writer=$(jq -c '.spec.volumes[0].persistentVolumeClaim={claimName:"retained-shared-downloads"} |
  .spec.containers[0]={name:"transmission",image:"example.invalid/transmission:fixture",command:["/bin/sh","/defaults/start.sh"],
  securityContext:{runAsUser:1000,allowPrivilegeEscalation:false},volumeMounts:[{name:"retained",mountPath:"/downloads/retained"}]}' <<< "$reader")
deployment=$(jq -c '{apiVersion:"apps/v1",kind:"Deployment",metadata:{namespace:"kit-apps",name:"transmission"},
  spec:{selector:{matchLabels:{app:"transmission"}},template:{metadata:{labels:{app:"transmission"}},spec:.spec}}}' <<< "$writer")
probe_admission "$reader"
probe_admission "$deployment"
require_denial "$writer" ACV_RETAINED_ACCESS_DENIED
require_denial "$(jq -c '.spec.volumes[0].persistentVolumeClaim.readOnly=false' <<< "$reader")" RETAINED_READER_DENIED
require_denial "$(jq -c '.spec.volumes[0]={name:"retained",nfs:{server:"nfs.example.invalid",path:"/library/shared"}}' <<< "$reader")" RETAINED_INLINE_DENIED
require_denial "$(jq -c '.spec.template.spec.containers[0].image="example.invalid/other:fixture"' <<< "$deployment")" RETAINED_TEMPLATE_DENIED
require_denial '{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"alternate"},"spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteMany"],"nfs":{"server":"192.0.2.20","path":"/library/shared"}}}' RETAINED_VOLUME_DENIED
require_denial '{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"namespace":"kit-apps","name":"alternate"},"spec":{"volumeName":"ci-writer","accessModes":["ReadWriteMany"],"resources":{"requests":{"storage":"1Gi"}}}}' RETAINED_CLAIM_DENIED
