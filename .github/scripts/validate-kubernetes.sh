#!/usr/bin/env bash
set -euo pipefail
evidence="${KIT_VALIDATION_EVIDENCE:-${RUNNER_TEMP:?Set RUNNER_TEMP or KIT_VALIDATION_EVIDENCE}/iac-evidence}"
rendered="$evidence/rendered"
schemas="$evidence/schemas"
mkdir -p "$rendered" "$schemas"
python -IB tests/validate_iac.py --list-roots > "$evidence/kustomize-roots.txt"
test -s "$evidence/kustomize-roots.txt"
while IFS= read -r path; do
  label="${path//\//__}"
  if [[ "$path" == kubernetes/examples/retained ]]; then
    kustomize build "$path" | python -IB tests/kubernetes/retained-inputs.py > "$rendered/$label.yaml"
  else
    kustomize build "$path" --load-restrictor LoadRestrictionsNone > "$rendered/$label.yaml"
  fi
  test -s "$rendered/$label.yaml"
done < "$evidence/kustomize-roots.txt"
gzip -dc k8s-yaml-manifest-init/manifests/upstream/calico/calico.yaml.gz > "$rendered/bootstrap-calico.yaml"
python -IB tests/kubernetes/validate.py "$rendered"
python -IB tests/validate_iac.py --schema-records > "$evidence/schema-records.tsv"
test -s "$evidence/schema-records.tsv"
while IFS=$'\t' read -r relative schema; do
  [[ "$relative" =~ ^[a-z0-9.-]+/[a-z0-9_-]+\.json$ ]]
  mkdir -p "$schemas/$(dirname "$relative")"
  printf '%s\n' "$schema" > "$schemas/$relative"
done < "$evidence/schema-records.tsv"
kubeconform -strict -skip CustomResourceDefinition -summary -kubernetes-version 1.37.2 \
  -schema-location "$schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" \
  -schema-location 'https://raw.githubusercontent.com/yannh/kubernetes-json-schema/e62c03bd5a52fd34ff6ac28d083e2a300e0ae7c1/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json' \
  "$rendered" | tee "$evidence/kubernetes-schema-results.txt"
