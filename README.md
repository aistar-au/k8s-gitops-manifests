# k8s-gitops-manifests

Public, reusable Infrastructure-as-Code repository for a managed Kubernetes platform: byte-verified upstream manifests, portable automation roles and fixtures, Kustomize gateway and application stacks, and disposable integration tests.

## Architecture

- **Networking & Gateway:** **Calico BGP**, **FRR/ECMP**, and **Envoy Gateway** (Calico handles cluster networking and `/32` service advertisements, FRR handles multipath routing, and Envoy serves in-cluster HTTP/HTTPS traffic).
- **Lifecycle & GitOps:** **Automation** owns host provisioning, cluster bootstrap, credentials, storage, and recovery. Python helpers handle observation, validation, and planning. Once bootstrapped, **Flux** reconciles the selected Kubernetes resources.
- **Workloads:** Includes Kustomize roots for **NGINX** (static media), **Jellyfin**, **Transmission**, **Prometheus**, and **Blackbox Exporter**.
- **Retired components:** F5 NGINX Ingress, Keepalived, VRRP, and the legacy forwarding gateway are excluded from active deployment paths. Legacy source retained for regression coverage under [platform/](platform/README.md) is quarantined behind unconditional execution refusals.

All addresses, domains, ASNs, and credentials in this repository are documentation-only examples. Consumers provide their own overlays, enrollment, secrets, and storage bindings.

## Locked Upstream Versions

Tracked in [PINNED_VERSIONS](k8s-yaml-manifest-init/manifests/upstream/PINNED_VERSIONS) and verified against [CHECKSUMS](k8s-yaml-manifest-init/manifests/upstream/CHECKSUMS):

| Component | Version |
| --- | --- |
| Calico | `v3.33.1` |
| Envoy Gateway (+ Gateway API CRDs) | `v1.10.1` |
| Flux (source & kustomize controllers) | `v2.10.2` |
| cert-manager | `v1.22.0` |
| metrics-server | `v0.9.2` |

## Repository Layout

| Path | Description |
| --- | --- |
| [k8s-yaml-manifest-init/manifests/upstream/](k8s-yaml-manifest-init/manifests/upstream/) | Byte-verified upstream manifests and checksums for Calico, Envoy Gateway, Flux, cert-manager, and metrics-server. |
| [kubernetes/](kubernetes/README.md) | 22 Kustomize roots covering controllers, Calico BGP, TLS, Envoy Gateway, Flux stages, CoreDNS, and applications. |
| [platform/](platform/README.md) | Shareable Automation playbooks, roles, Jinja templates, verification keyrings, and offline/native regression fixtures. |
| [kvm/releases.lock.json](kvm/releases.lock.json), [kvm/toolchain.lock.json](kvm/toolchain.lock.json), [kubernetes/images.lock.json](kubernetes/images.lock.json) | Version locks, artifact URLs, checksums, and container image digests. |
| [tests/kubernetes/roots.yaml](tests/kubernetes/roots.yaml) | Inventory of all Kustomize roots and bootstrap inputs. |
| [release/](release/COVERAGE.md) | Release metadata ([version.json](release/version.json)), source/YAML inventories ([source-scope.json](release/source-scope.json), [yaml-inventory.json](release/yaml-inventory.json)), and the [coverage contract](release/COVERAGE.md). |

## CI & Verification Lanes

The [release workflow](.github/workflows/release-candidate.yml) gates the `v0.3.0` tag on seven test lanes:

| Workflow | What it verifies |
| --- | --- |
| [iac-validation.yml](.github/workflows/iac-validation.yml) | Source/YAML inventories, Jinja/YAML parsing, `actionlint`, `gitleaks`, Kustomize builds, and strict native + vendored-CRD schema checks. |
| [ansible-iac.yml](.github/workflows/ansible-iac.yml) | Hash-locked automation Core `2.22.1`, playbook/task syntax, offline and native contract fixtures on Linux `amd64` and `arm64`, retired-path refusals, and source-archive digest preservation. |
| [kubernetes-integration.yml](.github/workflows/kubernetes-integration.yml) | Vendored CRD admission, server dry-run of all 22 Kustomize roots, cert-manager/Envoy/metrics readiness, disposable CA certificates, and Flux reconciliation/drift/pruning/refusal behavior. |
| [bgp-integration.yml](.github/workflows/bgp-integration.yml) | Three-peer FRR lab verifying `/32` advertisement, Linux ECMP, withdrawal, and re-advertisement. |
| [gateway-integration.yml](.github/workflows/gateway-integration.yml) | Three-node `kind` cluster with native Calico (no IPIP/VXLAN) and Envoy Gateway: cross-node static media traffic, host refusal, backend failover/recovery, and Prometheus/Blackbox probes. |
| [application-integration.yml](.github/workflows/application-integration.yml) | Version-locked Jellyfin and Transmission workloads in `kind`: health/public API, auth/CSRF refusal, and read-only JSON-RPC checks using synthetic runtime credentials. |
| [upstream-refresh.yml](.github/workflows/upstream-refresh.yml) | Checksum and lock integrity verification plus upstream release checks (read-only; never auto-upgrades versions). |

## Running Local Checks

The local validation tooling targets **Linux `amd64`** with Python 3.13 (`venv` enabled):

```bash
python3.13 -m venv /tmp/gitops-kit-validation
/tmp/gitops-kit-validation/bin/python -m pip install \
  --require-hashes --only-binary=:all: -r tests/validation-requirements.lock
export PATH="/tmp/gitops-kit-validation/bin:$PATH"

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

To inspect Kustomize renders without starting a cluster:

```bash
kustomize build kubernetes/examples/all --load-restrictor LoadRestrictionsNone
kustomize build tests/kubernetes/gateway --load-restrictor LoadRestrictionsNone
kustomize build tests/kubernetes/applications --load-restrictor LoadRestrictionsNone
```

For portable automation checks, see [platform/README.md](platform/README.md#run-the-public-checks). Full integration suites require Docker and `kind`.

## Consuming a Release

Reference an immutable commit SHA resolved from a verified release tag (for example `v0.3.0` or [v0.2.0](https://github.com/aistar-au/k8s-gitops-manifests/tree/v0.2.0)) in your Git submodule or Flux `GitRepository` source. The example Flux graph ships suspended until you bind your own approved commit and enable each stage.

For native ARM64 single-node K3s, use the attested offline runtime and Ansible tasks. The runtime comes with the upstream K3s images and a connection readback for shared Flux and Headlamp onboarding. [K3s companion release](release/k3s/README.md)

### Scope Boundaries

Public CI covers disposable containers and `kind` clusters only. Hardware provisioning, physical routing, live FRR/R4/K3s estates, NFS persistence, external DNS/ACME, and live recovery are **out of scope** for these public lanes—see [release/COVERAGE.md](release/COVERAGE.md) for exact boundaries.

## Upgrading Upstream Components

Follow [GITOPS_UPSTREAM_PINS.md](k8s-yaml-manifest-init/manifests/upstream/GITOPS_UPSTREAM_PINS.md): update [PINNED_VERSIONS](k8s-yaml-manifest-init/manifests/upstream/PINNED_VERSIONS) and the relevant lockfiles, regenerate [CHECKSUMS](k8s-yaml-manifest-init/manifests/upstream/CHECKSUMS), update the inventory files if paths change, and verify all seven CI lanes pass on the resulting commit before tagging a release.
