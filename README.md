# gitops-manifests-kit

Reusable, public infrastructure-as-code source for an Ansible-managed Kubernetes
platform: pinned upstream manifests, shareable Ansible roles and fixtures,
Kustomize application and gateway resources, and disposable integration tests.

The **v0.2.0 candidate** expands the v0.1.0 upstream-manifest bundle to cover the
complete shareable IaC source surface. Every one of the **328 source YAML-like
inputs** has a disposition in [release/source-scope.json](release/source-scope.json).
Every YAML-like file in the published tree has a validation category in
[release/yaml-inventory.json](release/yaml-inventory.json). The detailed
[coverage contract](release/COVERAGE.md) separates syntax, schema, API admission,
controller behavior and application traffic checks.

This document describes the candidate and its required gates. Successful CI for
a particular commit must be established by that commit's workflow run; no current
CI success is asserted here. The existing **v0.1.0 tag remains unchanged**.

## Platform direction

The supported gateway design uses **Calico BGP, FRR/ECMP and Envoy Gateway**.
Calico supplies cluster networking and eligible service-address advertisements;
FRR supplies routing and multipath forwarding; Envoy supplies the in-cluster
application gateway. **NGINX remains the static-media application server.**

F5 NGINX Ingress, Keepalived, VRRP and the old forwarding gateway are excluded
from the current deployment resources. Historical source needed for regression
coverage is explicitly quarantined or guarded by unconditional effect refusals
inside [platform/](platform/README.md). Its presence does not select it for a new
deployment.

Ansible remains the single infrastructure and lifecycle path. Python helpers
observe, validate and plan. After an admitted ownership handoff, Flux can reconcile
the selected Kubernetes resources. The examples contain documentation addresses
and domains; consumers supply their own reviewed overlays, enrollment, credentials,
storage and effect authority.

## Contents

| Location | Contents and intended use |
| --- | --- |
| [Upstream manifests](k8s-yaml-manifest-init/manifests/upstream/) | Byte-verified native Calico, Envoy Gateway and Gateway API CRDs, Flux's source/kustomize controllers, cert-manager and metrics-server. |
| [Kubernetes source](kubernetes/README.md) | Twenty-two current Kustomize roots for controllers, Calico configuration, gateway, certificates, Flux, DNS and applications. Includes static media, Jellyfin, Transmission, Prometheus and Blackbox. |
| [Ansible platform](platform/README.md) | All 165 source Ansible YAML files, 8 YAML Jinja templates and 64 source test YAML files, with required helpers, roles, package indexes, public verification keyrings and fixtures. |
| [Release locks](kvm/releases.lock.json), [toolchain lock](kvm/toolchain.lock.json), [application image pins](kubernetes/images.lock.json) | Versions, artifact URLs, hashes and image digests. Binary archives and container image layers are acquired separately. |
| [Platform source coverage](platform/source-coverage.json) | Source mapping, public transformations, exported digests, retired-source classifications and shared dependency links. |
| [Kubernetes root inventory](tests/kubernetes/roots.yaml) | Every current Kustomize root, independent stages and the native Calico/K3s bootstrap inputs. |
| [Release policy](release/version.json) and [release workflow](.github/workflows/release-candidate.yml) | Candidate identity, required gates and creation of the annotated release tag at the tested commit. |

No private site values, enrolled SSH identities, private evidence or checked-in
Secret payloads are included. Credential dependencies remain explicit external
Secret references. Disposable tests create synthetic credentials only at runtime.

## Seven required public test lanes

The [release workflow](.github/workflows/release-candidate.yml) requires every lane
below, including **both Linux architectures** in the Ansible matrix.

| Lane | Required observations |
| --- | --- |
| [Inventory and schemas](.github/workflows/iac-validation.yml) | Complete source/public inventories; YAML and template parsing; publication checks; workflow/shell validation; every public Kustomize render; strict native and vendored-CRD resource schemas. |
| [Portable Ansible](.github/workflows/ansible-iac.yml) | Exact hash-locked Core 2.22.0; all playbook/task syntax; inherited offline and native contract fixtures on Linux amd64 and ARM64; retired-effect refusals; source-archive digest preservation; deterministic synthetic planning. |
| [Kubernetes, controllers and Flux](.github/workflows/kubernetes-integration.yml) | Vendored CRD establishment; server dry-run admission of all 22 current Kubernetes roots; actual cert-manager/Envoy/metrics readiness; three disposable example-CA certificates; anonymous exact-commit Flux reconciliation, drift correction, pruning and strict missing-variable refusal. |
| [FRR routing](.github/workflows/bgp-integration.yml) | Three isolated FRR processes, service `/32` advertisement, Linux ECMP, withdrawal and re-advertisement. |
| [Calico and Envoy traffic](.github/workflows/gateway-integration.yml) | Three-node kind using native Calico without IPIP/VXLAN; real Envoy controller/proxies; cross-node static-media traffic; unmatched-host refusal, backend loss/recovery and Prometheus/Blackbox probe transitions. |
| [Jellyfin and Transmission](.github/workflows/application-integration.yml) | Actual pinned application bases in disposable kind; readiness and Jellyfin health/public API; Transmission authentication/CSRF refusal and successful read-only JSON-RPC requests using synthetic credentials. |
| [Upstream release review](.github/workflows/upstream-refresh.yml) | Vendored checksum and lock verification, plus upstream release reporting without automatically changing pins. |

These reusable calls are made **inside the public kit's release workflow**. No
private repository is checked out, and this change adds no `workflow_call` caller
to a private repository. A private consumer pins an accepted kit commit and keeps
its site-specific checks in its own appropriate execution environment.

## Run local source checks

The following commands target **Linux amd64** with Python 3.13 and its venv support
installed. The validation-tool installer pins Linux amd64 binaries. Other hosts
can use matching supported tools or the public workflow.

```bash
python3.13 -m venv /tmp/gitops-kit-validation
/tmp/gitops-kit-validation/bin/python -m pip install \
  --require-hashes --only-binary=:all: -r tests/validation-requirements.lock
export PATH=/tmp/gitops-kit-validation/bin:$PATH

export KIT_VALIDATION_TOOLS="$(mktemp -d /tmp/gitops-kit-tools.XXXXXXXX)"
bash .github/scripts/install-validation-tools.sh
export PATH="$KIT_VALIDATION_TOOLS:$PATH"

python -IB tests/validate_iac.py
python -IB tests/test_release_gate.py
actionlint -color
gitleaks dir . --redact --no-banner --config .gitleaks.toml
KIT_VALIDATION_EVIDENCE=/tmp/gitops-kit-evidence \
  bash .github/scripts/validate-kubernetes.sh
```

For the exact Core installation and all portable Ansible commands, follow the
[platform instructions](platform/README.md#run-the-public-checks). They include
the source-archive fixture that proves shared locks and upstream payloads survive
staging as regular files with the same source digest. Full fixture execution
requires an environment supporting Ansible's local RPC sockets.

To inspect an application or gateway overlay without starting a cluster:

```bash
kustomize build kubernetes/examples/all --load-restrictor LoadRestrictionsNone
kustomize build tests/kubernetes/gateway --load-restrictor LoadRestrictionsNone
kustomize build tests/kubernetes/applications --load-restrictor LoadRestrictionsNone
```

The combined example is a render/review root. Installation sequencing and readiness
belong to the admitted lifecycle. Actual disposable integration runs require the
Docker/kind execution environment described by their workflows and fixture READMEs.

## Release and consumption

The push-triggered release workflow creates **annotated `v0.2.0`** only after all
seven required lanes succeed for the same candidate SHA. Immediately before tag
creation it checks the live `release/v0.2.0-iac` branch head still equals that SHA.
It refuses to overwrite an existing tag; an existing annotated `v0.2.0` is accepted
only when it already identifies that same tested commit. Manual dispatch runs the
checks without enabling the push-only tag-creation job.

Consumers should inspect the successful run and peel the accepted tag to its full
commit SHA, then use that immutable revision in their submodule or Flux source.
The Flux example remains suspended until the installation owner supplies and
admits its immutable source binding. [v0.1.0](https://github.com/aistar-au/gitops-manifests-kit/tree/v0.1.0)
and its original commit remain available; this candidate does not rewrite them.

Hardware deployment, physical routing, R4/K3s, NFS persistence, external DNS/ACME,
live FRR and real recovery acceptance remain **NOT_TESTED by these public lanes**.
Optional image acquisition, a full native source build and CVE scanning are also
outside the required release claims. See [release/COVERAGE.md](release/COVERAGE.md)
for the exact boundaries of each fixture.

## Updating pins or source

Follow [the upstream pin contract](k8s-yaml-manifest-init/manifests/upstream/GITOPS_UPSTREAM_PINS.md),
update the relevant lock and [version catalogue](k8s-yaml-manifest-init/manifests/upstream/PINNED_VERSIONS),
and regenerate the upstream [checksums](k8s-yaml-manifest-init/manifests/upstream/CHECKSUMS).
Review source-disposition and published-inventory changes together with any new
files. Re-run every required lane for the resulting commit before creating a new
release; prior-tag results do not supply evidence for changed source.
