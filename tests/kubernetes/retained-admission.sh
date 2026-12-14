#!/usr/bin/env bash
# Reuse only the disposable Flux source. Admit consumers only after active refusals.
set -euo pipefail
test "$(kubectl config current-context)" = kind-homelab-ci
test "$CI_CLUSTER" = homelab-ci
# Check effective authorization and the running identities without adding grants.
kubectl auth whoami -o json | jq -r '.status.userInfo.username'
kubectl auth can-i update validatingadmissionpolicies.admissionregistration.k8s.io/acv-retained-consumer
kubectl -n kube-system get pods -l component=kube-controller-manager -o json |
  jq -e '.items | length > 0 and all(.[]; .spec.containers[0].command | index("--use-service-account-credentials=true") != null)'
for controller in deployment-controller replicaset-controller generic-garbage-collector; do
  kubectl get clusterrolebinding "system:controller:$controller" -o json |
    jq -er --arg name "$controller" '.subjects[] | select(.kind=="ServiceAccount" and .namespace=="kube-system" and .name==$name) | .name'
done
for controller in source-controller kustomize-controller; do
  kubectl -n flux-system get deployment "$controller" -o json |
    jq -er --arg name "$controller" '.spec.template.spec.serviceAccountName | select(.==$name)'
done
kubectl auth can-i update validatingadmissionpolicies.admissionregistration.k8s.io/acv-retained-consumer \
  --as=system:serviceaccount:flux-system:kustomize-controller
for resource in deployments.apps/transmission configmaps/transmission-defaults persistentvolumeclaims/retained-shared-downloads; do
  if answer=$(kubectl -n kit-apps auth can-i update "$resource" --as=system:serviceaccount:kit-apps:default); then exit 1; fi
  test "$answer" = no
done
# Two disposable, prebound claims share a directory on the existing kind node.
# No NFS daemon or additional runtime is needed to exercise volume permissions.
writer_image=$(jq -er '.applications[] | select(.name=="transmission") | .image' kubernetes/images.lock.json)
reader_image=$(jq -er '.retained_media.image' kubernetes/images.lock.json)
apps=(kubectl -n kit-apps)
node="$CI_CLUSTER-control-plane"
docker exec "$node" install -d -m 0755 -o 1000 -g 1000 /var/local/retained-ci
for backend in writer reader; do
  claim=retained-shared-downloads
  mode=ReadWriteMany
  if test "$backend" = reader; then claim=retained-shared-published; mode=ReadOnlyMany; fi
  kubectl create -f - <<YAML
apiVersion: v1
kind: PersistentVolume
metadata: {name: ci-$backend}
spec:
  storageClassName: ""
  capacity: {storage: 1Gi}
  accessModes: [$mode]
  persistentVolumeReclaimPolicy: Retain
  claimRef: {namespace: kit-apps, name: $claim}
  hostPath: {path: /var/local/retained-ci, type: Directory}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {namespace: kit-apps, name: $claim}
spec:
  storageClassName: ""
  resources: {requests: {storage: 1Gi}}
  accessModes: [$mode]
  volumeName: ci-$backend
YAML
  "${apps[@]}" wait --for=jsonpath='{.status.phase}'=Bound --timeout=60s pvc/"$claim"
done
kubectl -n flux-system apply -f - <<YAML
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
      retained_writer_pv: ci-nfs-writer
      retained_reader_pv: ci-nfs-reader
      transmission_image: "$writer_image"
YAML
kubectl -n flux-system wait --for=condition=Ready --timeout=180s kustomization/ci-retained
for policy in consumer volume claim; do
  kubectl wait --for=jsonpath='{.status.observedGeneration}'=1 --timeout=60s validatingadmissionpolicy/acv-retained-"$policy"
done
probe_admission() {
  kubectl create --dry-run=server -f - -o name <<< "$1"
}
require_denial() {
  local outcome
  if outcome=$(probe_admission "$1" 2>&1); then echo "Expected $2, received $outcome"; return 1; fi
  if [[ $outcome != *"$2"* ]]; then echo "$outcome"; return 1; fi
  echo "Refusal verified $2"
}
reader=$(jq -nc '{apiVersion:"v1",kind:"Pod",metadata:{namespace:"kit-apps",name:"ci-reader"},
  spec:{automountServiceAccountToken:false,containers:[{name:"reader",image:"example.invalid/reader:fixture",
  volumeMounts:[{name:"retained",mountPath:"/media",readOnly:true}]}],
  volumes:[{name:"retained",persistentVolumeClaim:{claimName:"retained-shared-published",readOnly:true}}]}}')
writer=$(jq -c --arg image "$writer_image" '.spec.volumes[0].persistentVolumeClaim={claimName:"retained-shared-downloads"} |
  .spec.volumes += [{name:"defaults",configMap:{name:"transmission-defaults"}}] |
  .spec.containers[0]={name:"transmission",image:$image,command:["/bin/sh","/defaults/start.sh"],
  securityContext:{runAsUser:1000,allowPrivilegeEscalation:false},volumeMounts:[{name:"retained",mountPath:"/downloads/retained"},{name:"defaults",mountPath:"/defaults",readOnly:true}]}' <<< "$reader")
deployment=$(jq -c '{apiVersion:"apps/v1",kind:"Deployment",metadata:{namespace:"kit-apps",name:"transmission"},
  spec:{selector:{matchLabels:{app:"transmission"}},template:{metadata:{labels:{app:"transmission"}},spec:.spec}}}' <<< "$writer")
# Observed generation alone cannot establish admission cache propagation.
for attempt in {1..30}; do
  if response=$(probe_admission "$writer" 2>&1); then
    echo "Waiting for writer denial ($attempt)"
    sleep 1
  elif [[ "$response" == *ACV_RETAINED_ACCESS_DENIED* ]]; then
    break
  else
    echo "$response"
    exit 1
  fi
done
require_denial "$writer" ACV_RETAINED_ACCESS_DENIED
# Test the real NFS projection without mounting anything on the disposable node.
for kind in writer reader; do
  volume=$(jq -nc --arg kind "$kind" '
    ($kind == "reader") as $ro |
    {apiVersion:"v1",kind:"PersistentVolume",metadata:{name:("ci-nfs-"+$kind)},
     spec:{persistentVolumeReclaimPolicy:"Retain",storageClassName:"",capacity:{storage:"1Gi"},
       accessModes:[if $ro then "ReadOnlyMany" else "ReadWriteMany" end],
       claimRef:{namespace:"kit-apps",name:(if $ro then "retained-shared-published" else "retained-shared-downloads" end)},
       mountOptions:[(if $ro then "ro" else "rw" end),"nfsvers=4.2","hard","timeo=600","retrans=2"],
       nfs:{server:"nfs.example.invalid",readOnly:$ro,path:(if $ro then "/completed/shared" else "/library/shared" end)}}}')
  probe_admission "$volume"
  for change in '.spec.nfs.server="192.0.2.20"' '.spec.nfs.server="foreign.invalid"' \
      '.spec.mountOptions+=["addr=192.0.2.20"]' '.spec.nfs.path="/foreign"' \
      '.spec.mountOptions[0]="soft"' '.spec.nfs.readOnly |= not' '.spec.claimRef.name="foreign"'; do
    require_denial "$(jq -c "$change" <<< "$volume")" RETAINED_VOLUME_DENIED
  done
done
# Rebind the fixture to the prebound hostPath pair before running consumers.
kubectl -n flux-system patch kustomization ci-retained --type=merge -p \
  '{"spec":{"postBuild":{"substitute":{"retained_writer_pv":"ci-writer","retained_reader_pv":"ci-reader"}}}}'
for policy in volume claim; do
  kubectl wait --for=jsonpath='{.status.observedGeneration}'=2 --timeout=90s validatingadmissionpolicy/acv-retained-"$policy"
done
require_denial "$(jq -c '.spec.volumes[0]={name:"retained",csi:{driver:"nfs.csi.k8s.io",volumeAttributes:{server:"foreign.invalid",share:"/library/shared"}}}' <<< "$reader")" RETAINED_INLINE_DENIED
probe_admission "$reader"
require_denial "$(jq -c '.spec.containers[0].volumeMounts[0].readOnly=false' <<< "$reader")" RETAINED_MOUNT_DENIED
require_denial "$(jq -c '.spec.template.spec.volumes[1].configMap.name="imitation"' <<< "$deployment")" RETAINED_TEMPLATE_DENIED
probe_admission "$deployment"
require_denial "$(jq -c '.metadata.name="impostor"' <<< "$deployment")" ACV_RETAINED_ACCESS_DENIED
require_denial "$(jq -c '.metadata.labels={"app":"transmission"} | .metadata.ownerReferences=[{apiVersion:"apps/v1",kind:"ReplicaSet",name:"transmission-copy",uid:"12345678-1234-1234-1234-123456789012",controller:true}]' <<< "$writer")" ACV_RETAINED_ACCESS_DENIED
require_denial "$(jq -c '.spec.volumes[0].persistentVolumeClaim.readOnly=false' <<< "$reader")" RETAINED_READER_DENIED
require_denial "$(jq -c '.spec.volumes[0]={name:"retained",nfs:{server:"nfs.example.invalid",path:"/library/shared"}}' <<< "$reader")" RETAINED_INLINE_DENIED
require_denial "$(jq -c '.spec.template.spec.containers[0].image="example.invalid/other:fixture"' <<< "$deployment")" RETAINED_TEMPLATE_DENIED
require_denial '{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"alternate"},"spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteMany"],"nfs":{"server":"192.0.2.20","path":"/library/shared"}}}' RETAINED_VOLUME_DENIED
require_denial '{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"namespace":"kit-apps","name":"alternate"},"spec":{"volumeName":"ci-writer","accessModes":["ReadWriteMany"],"resources":{"requests":{"storage":"1Gi"}}}}' RETAINED_CLAIM_DENIED
# Reuse the pinned application images. Only the two authorized Deployments persist.
"${apps[@]}" create configmap transmission-defaults --from-literal=start.sh='exec transmission-daemon -f -g /tmp/config -w /downloads/retained'
writer_workload=$deployment
reader_workload=$(jq -c --arg image "$reader_image" '
  .spec.containers[0].image=$image | .spec.containers[0].name="media-static" |
  {apiVersion:"apps/v1",kind:"Deployment",metadata:{namespace:"kit-apps",name:"media-static"},
  spec:{selector:{matchLabels:{app:"media-static"}},template:{metadata:{labels:{app:"media-static"}},spec:.spec}}}' <<< "$reader")
apply_consumers() {
  for workload in "$writer_workload" "$reader_workload"; do
    "${apps[@]}" apply -f - <<< "$workload"
  done
}
wait_consumers() {
  for app in transmission media-static; do
    if ! "${apps[@]}" rollout status deployment/"$app" --timeout=150s; then
      "${apps[@]}" get events --sort-by=.metadata.creationTimestamp | tail -25
      return 1
    fi
  done
}
access_check() {
  "${apps[@]}" exec deployment/transmission -- /bin/sh -ec '
    test "$(id -u)" = 1000
    printf retained > /downloads/retained/probe
    test "$(cat /downloads/retained/probe)" = retained'
  "${apps[@]}" exec deployment/media-static -- /bin/sh -ec '
    test "$(cat /media/probe)" = retained
    if result=$(LC_ALL=C mktemp /media/.denied.XXXXXXXX 2>&1); then exit 1; fi
    case "$result" in *"Read-only file system"*) ;; *) echo "$result"; exit 1 ;; esac'
  echo "Transmission write and NGINX read and refusal passed"
}
identities() {
  "${apps[@]}" get deployments,pods,pvc -o json |
    jq -Sc '[.items[] | [.kind,.metadata.uid,.metadata.generation]] | sort'
}
apply_consumers
wait_consumers
access_check
before=$(identities)
"${apps[@]}" delete pods -l 'app in (transmission,media-static)' --wait=true --timeout=90s
wait_consumers
test "$before" != "$(identities)"
"${apps[@]}" exec deployment/media-static -- /bin/sh -ec 'test "$(cat /media/probe)" = retained'
access_check
before=$(identities)
stamp=$(date +%s)
kubectl -n flux-system annotate kustomization/ci-retained reconcile.fluxcd.io/requestedAt="$stamp" --overwrite
kubectl -n flux-system wait --for=jsonpath='{.status.lastHandledReconcileAt}'="$stamp" --timeout=90s kustomization/ci-retained
kubectl -n flux-system wait --for=condition=Ready --timeout=60s kustomization/ci-retained
apply_consumers
wait_consumers
test "$before" = "$(identities)"
"${apps[@]}" exec deployment/transmission -- /bin/sh -ec 'rm /downloads/retained/probe && test ! -e /downloads/retained/probe'
echo "Recreation, unchanged repeat and cleanup passed"
# Bind the whole foreground chain before the API server accepts deletion.
gc=system:serviceaccount:kube-system:generic-garbage-collector
deploy_uid=$("${apps[@]}" get deployment transmission -o json | jq -er '.metadata.uid')
replica=$("${apps[@]}" get rs -l app=transmission -o json | jq -ec --arg uid "$deploy_uid" '
  .items | select(length==1) | .[0] |
  select(.metadata.ownerReferences | length==1 and .[0].uid==$uid and .[0].controller and .[0].blockOwnerDeletion)')
rs_name=$(jq -er '.metadata.name' <<< "$replica")
rs_uid=$(jq -er '.metadata.uid' <<< "$replica")
pod=$("${apps[@]}" get pods -l app=transmission -o json | jq -er --arg uid "$rs_uid" '
  .items | select(length==1) | .[0] |
  select(.metadata.ownerReferences | length==1 and .[0].uid==$uid and .[0].controller) | .metadata.name')
deny_update() {
  local response
  if response=$("${apps[@]}" patch "rs/$rs_name" --type=merge --dry-run=server -p "$1" "${@:2}" 2>&1); then
    echo "Unexpected ReplicaSet mutation admission"
    return 1
  fi
  [[ "$response" == *ACV_RETAINED_ACCESS_DENIED* ]] || { echo "$response"; return 1; }
  echo "ReplicaSet mutation denied"
}
deny_update '{"metadata":{"labels":{"unrelated":"true"}}}'
deny_update '{"metadata":{"annotations":{"unrelated":"true"}}}' --as="$gc"
deny_update '{"spec":{"replicas":2}}' --as="$gc"
deny_update '{"metadata":{"ownerReferences":[]}}' --as="$gc"
"${apps[@]}" delete deployment transmission --cascade=foreground --wait=true --timeout=150s
test -z "$("${apps[@]}" get deployment/transmission "rs/$rs_name" "pod/$pod" --ignore-not-found -o name)"
test -z "$("${apps[@]}" get rs,pods -l app=transmission -o name)"
kubectl -n kube-system logs "kube-apiserver-$node" | jq -Rscer --arg gc "$gc" --arg rs "$rs_name" '
  [split("\n")[] | fromjson? | select(.stage=="ResponseComplete" and .verb=="patch"
    and .user.username==$gc and .impersonatedUser==null and .objectRef.namespace=="kit-apps"
    and .responseStatus.code==200 and .requestObject.metadata.resourceVersion!=null
    and (.requestObject|keys)==["metadata"]
    and (.requestObject.metadata|keys)==["finalizers","resourceVersion"]
    and (.requestObject.metadata.finalizers // [])==[])
    | [.objectRef.resource,.objectRef.name]] | unique |
  select(.==[["deployments","transmission"],["replicasets",$rs]])'
require_denial "$writer" ACV_RETAINED_ACCESS_DENIED
echo "Foreground deletion, GC metadata patch and dependent absence verified"
