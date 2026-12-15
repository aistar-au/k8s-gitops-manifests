# Pinned Upstream GitOps Manifests & Verified Digests

> **Current upgrade policy:** [versions.lock.json](../../../versions.lock.json)
> owns approved version intent, compatibility edges and one-component candidates.
> The releases and digest examples below describe the 2026-12-01 *byte evidence*,
> not a second version authority. On a bump, re-vendor official bytes, update
> PINNED_VERSIONS and all derived locks and image references, and refresh
> CHECKSUMS **including PINNED_VERSIONS' own hash**. See
> [VERSION_AUTHORITY.md](../../../VERSION_AUTHORITY.md). No automatic bump.

The following official upstream releases, digests, and CRD schemas were verified on 2026-12-01.
All PR #41 custom resources (`BGPConfiguration`, `BGPPeer`, `BGPFilter`, `IPPool`, `GatewayClass`,
`EnvoyProxy`, `Gateway`, `ReferenceGrant`, `HTTPRoute`) passed strict OpenAPI v3 validation
(10/10 passed, 0 failed) against the extracted upstream CRDs from Calico `v3.33.0`,
Envoy Gateway `v1.10.0`, and Gateway API `v1.6.1`.

## 1. Flux v2 `v2.10.1` (Two Controllers Only)

- Release: https://github.com/fluxcd/flux2/releases/tag/v2.10.1
- CLI tarball (`flux_2.10.1_linux_amd64.tar.gz`) SHA-256: `967365ff84aabc97871827ff33713ef0c09f62dd83c18759e3a5e39adcea9285`
- Full upstream `install.yaml` SHA-256: `4db2fb9ce179622327d3a9a36a765bbfc0329fd50690e8d37da7dd0918b09392`
- Exported 2-controller `install.yaml` SHA-256: `a107a9479aad7b177b61e2b400e3e73e62de2bf8e2d6de3f8f7f465962a1e9a5` (152 KB, 22 docs; Deployments: `source-controller`, `kustomize-controller` only — no `helm-controller` or `HelmRelease` CRD; note `source-controller` retains `helmcharts.source.toolkit.fluxcd.io` and `helmrepositories.source.toolkit.fluxcd.io` CRDs).

```bash
mkdir -p k8s-yaml-manifest-init/manifests/upstream/flux
flux install \
  --version=v2.10.1 \
  --components=source-controller,kustomize-controller \
  --export > k8s-yaml-manifest-init/manifests/upstream/flux/install.yaml
echo "a107a9479aad7b177b61e2b400e3e73e62de2bf8e2d6de3f8f7f465962a1e9a5  k8s-yaml-manifest-init/manifests/upstream/flux/install.yaml" | sha256sum -c -
```

## 2. Envoy Gateway `v1.10.0` (Includes Gateway API v1.6.1 CRDs)

- Release: https://github.com/envoyproxy/gateway/releases/tag/v1.10.0
- Asset URL: https://github.com/envoyproxy/gateway/releases/download/v1.10.0/install.yaml
- Asset size: `4287180` bytes (4.1 MB)
- Asset SHA-256: `f87f4d59b983aa760da52a2a0002c612028106fe69beefdf3d30cfb03905944e`

```bash
mkdir -p k8s-yaml-manifest-init/manifests/upstream/envoy-gateway
curl -fsSL https://github.com/envoyproxy/gateway/releases/download/v1.10.0/install.yaml \
  -o k8s-yaml-manifest-init/manifests/upstream/envoy-gateway/install.yaml
echo "f87f4d59b983aa760da52a2a0002c612028106fe69beefdf3d30cfb03905944e  k8s-yaml-manifest-init/manifests/upstream/envoy-gateway/install.yaml" | sha256sum -c -
```

## 3. Immutable Static Media Image Digest

- Resolved multi-arch manifest list digest for `nginxinc/nginx-unprivileged:1.27-alpine` on 2026-12-01:
  `nginxinc/nginx-unprivileged@sha256:65e3e85dbaed8ba248841d9d58a899b6197106c23cb0ff1a132b7bfe0547e4c0`
