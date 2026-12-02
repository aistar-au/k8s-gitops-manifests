# k8s-gitops-manifests

Byte-verified vendored upstream Kubernetes manifests and isolated CI integration tests for GitOps controller and BGP control-plane validation.

## Pinned Upstream Manifests

All vendored payloads live under [k8s-yaml-manifest-init/manifests/upstream/](k8s-yaml-manifest-init/manifests/upstream/) and are verified against [CHECKSUMS](k8s-yaml-manifest-init/manifests/upstream/CHECKSUMS) and [kvm/releases.lock.json](kvm/releases.lock.json).

| Component | Version | Notes |
| --- | --- | --- |
| Calico | `v3.33.0` | `calico.yaml.gz` + `tigera-operator.yaml` |
| Envoy Gateway | `v1.10.0` | Includes Gateway API `v1.6.3` CRDs |
| Flux | `v2.10.1` | Two-controller export (`source-controller`, `kustomize-controller`) |
| cert-manager | `v1.21.3` | Standard upstream install manifest |
| NGINX Ingress Controller | `5.7.1` | CRDs, RBAC, IngressClass, and controller manifests |
| metrics-server | `v0.9.1` | Standard upstream components manifest |

## Repository Layout

| Path | Contents |
| --- | --- |
| [k8s-yaml-manifest-init/manifests/upstream/](k8s-yaml-manifest-init/manifests/upstream/) | Vendored manifests, [PINNED_VERSIONS](k8s-yaml-manifest-init/manifests/upstream/PINNED_VERSIONS), [CHECKSUMS](k8s-yaml-manifest-init/manifests/upstream/CHECKSUMS), and [GITOPS_UPSTREAM_PINS.md](k8s-yaml-manifest-init/manifests/upstream/GITOPS_UPSTREAM_PINS.md). |
| [kvm/releases.lock.json](kvm/releases.lock.json), [kvm/toolchain.lock.json](kvm/toolchain.lock.json) | Upstream release and toolchain version/hash locks. |
| [tests/fixtures/ci-flux/](tests/fixtures/ci-flux/) | Five-stage Flux fixture (`controllers`, `config`, `domains`, `ingress`, `apps`, `apps-pruned`, `config-missing`). |
| [tests/fixtures/ci-frr/](tests/fixtures/ci-frr/) | Three-peer FRR container lab (`router.conf`, `peer-a.conf`, `peer-b.conf`). |
| [.github/workflows/](.github/workflows/) | CI pipelines for checksum/release verification, Kubernetes/Flux admission, and FRR BGP routing. |

## CI Workflows

- **[upstream-refresh.yml](.github/workflows/upstream-refresh.yml)** — Verifies vendored manifests against `CHECKSUMS` and the Calico lock in `kvm/releases.lock.json`, and reports newer upstream releases without modifying pins.
- **[kubernetes-integration.yml](.github/workflows/kubernetes-integration.yml)** — Admits vendored CRDs (including Calico CRDs from `releases.lock.json`) into a disposable `kind` cluster, runs the two Flux controllers with strict variable substitution, and exercises a five-stage fixture covering reconciliation, drift correction, pruning, and refusal on missing variables.
- **[bgp-integration.yml](.github/workflows/bgp-integration.yml)** — Runs a three-peer FRR lab verifying `/32` service advertisement, ECMP multipath routing, withdrawal, and re-advertisement.

## Scope

These workflows validate manifest integrity, CRD admission, Flux reconciliation, and BGP control-plane behavior in isolation. They do not test Calico and Envoy Gateway running together, live data-plane traffic, or physical cluster estates.

## Updating an Upstream Pin

1. Update the target version in [PINNED_VERSIONS](k8s-yaml-manifest-init/manifests/upstream/PINNED_VERSIONS) (and [kvm/releases.lock.json](kvm/releases.lock.json) if applicable).
2. Regenerate the vendored payload following [GITOPS_UPSTREAM_PINS.md](k8s-yaml-manifest-init/manifests/upstream/GITOPS_UPSTREAM_PINS.md).
3. Refresh [CHECKSUMS](k8s-yaml-manifest-init/manifests/upstream/CHECKSUMS) and verify locally:
   ```bash
   (cd k8s-yaml-manifest-init/manifests/upstream && sha256sum -c CHECKSUMS)
   ```
4. Open a PR or push to `main` and confirm all three CI workflows pass.
