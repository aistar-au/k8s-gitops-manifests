# Pinned Upstream GitOps Manifests & Verified Digests

The following official upstream releases, digests, and CRD schemas were verified on 2026-12-23.
All PR #41 custom resources (`BGPConfiguration`, `BGPPeer`, `BGPFilter`, `IPPool`, `GatewayClass`,
`EnvoyProxy`, `Gateway`, `ReferenceGrant`, `HTTPRoute`) passed strict OpenAPI v3 validation
(10/10 passed, 0 failed) against the extracted upstream CRDs from Calico `v3.33.0`,
Envoy Gateway `v1.10.0`, and Gateway API `v1.6.1` at v0.2.0. The v0.3.0 set (Calico `v3.33.1`,
Envoy Gateway `v1.10.1`, Gateway API `v1.6.1`) is re-validated by CI (iac-validation).

## 1. Flux v2 `v2.10.2` (Two Controllers Only)

- Release: https://github.com/fluxcd/flux2/releases/tag/v2.10.2
- CLI tarball (`flux_2.10.2_linux_amd64.tar.gz`) SHA-256: `bb8d4e122bbd22224ecbbd519e0ef65d74e2468410f4293ad56926d1db769544`
- Full upstream `install.yaml` SHA-256: `428a968ef6b2bcb3c2b9b99ec03add8cf2384374c2df3fedb2e8c32e3c8fc374`
- Exported 2-controller `install.yaml` SHA-256: `e8575646c3c519e3433511b96a949c4c510409b53a66c1f5e0a1b305f7cb35d7` (152 KB, 22 docs; Deployments: `source-controller`, `kustomize-controller` only — no `helm-controller` or `HelmRelease` CRD; note `source-controller` retains `helmcharts.source.toolkit.fluxcd.io` and `helmrepositories.source.toolkit.fluxcd.io` CRDs).

```bash
mkdir -p k8s-yaml-manifest-init/manifests/upstream/flux
flux install \
  --version=v2.10.2 \
  --components=source-controller,kustomize-controller \
  --export > k8s-yaml-manifest-init/manifests/upstream/flux/install.yaml
echo "e8575646c3c519e3433511b96a949c4c510409b53a66c1f5e0a1b305f7cb35d7  k8s-yaml-manifest-init/manifests/upstream/flux/install.yaml" | sha256sum -c -
```

The v2.10.2 export ships controller images `v1.10.3` (not `v1.10.2`, which the v2.10.1 export shipped): `ghcr.io/fluxcd/source-controller:v1.10.3` (`sha256:bd319b86a104e1e9ead3b72031f6c34effb667d05392e5ac6dda2b3ada53637d`) and `ghcr.io/fluxcd/kustomize-controller:v1.10.3` (`sha256:1602681c9415de22d3dd9164b9e12713716e82856e1010c383b5f6dd3d5ccf4d`), resolved via ghcr.io on 2026-12-23.
```

## 2. Envoy Gateway `v1.10.1` (Includes Gateway API v1.6.1 CRDs)

- Release: https://github.com/envoyproxy/gateway/releases/tag/v1.10.1
- Asset URL: https://github.com/envoyproxy/gateway/releases/download/v1.10.1/install.yaml
- Asset size: `4287181` bytes (4.1 MB)
- Asset SHA-256: `fee298f4b50aecf1e61a356ca89df7efa12b07e897ed1e1a86f57e9fbe0ffb70`

```bash
mkdir -p k8s-yaml-manifest-init/manifests/upstream/envoy-gateway
curl -fsSL https://github.com/envoyproxy/gateway/releases/download/v1.10.1/install.yaml \
  -o k8s-yaml-manifest-init/manifests/upstream/envoy-gateway/install.yaml
echo "fee298f4b50aecf1e61a356ca89df7efa12b07e897ed1e1a86f57e9fbe0ffb70  k8s-yaml-manifest-init/manifests/upstream/envoy-gateway/install.yaml" | sha256sum -c -
```

The v1.10.1 install ships `envoyproxy/gateway:v1.10.1` (`sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd`) and `docker.io/envoyproxy/ratelimit:a7a61514` (`sha256:0277b070ac7c1856d7bf430cecc413d84d7cb2023443e8560aaa12d30aba6e55`), resolved via Docker Hub on 2026-12-23. Gateway API CRDs remain `v1.6.1` (bundle-version label).
```

## 3. cert-manager `v1.22.0`

- Release: https://github.com/cert-manager/cert-manager/releases/tag/v1.22.0
- Asset URL: https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.yaml
- Asset size: `1042978` bytes
- Asset SHA-256: `31988d40b809e2a07393c3fbcb954601bc262fb50e2c6bfb394f8acf57a348fd`

```bash
mkdir -p k8s-yaml-manifest-init/manifests/upstream/cert-manager
curl -fsSL https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.yaml \
  -o k8s-yaml-manifest-init/manifests/upstream/cert-manager/cert-manager.yaml
echo "31988d40b809e2a07393c3fbcb954601bc262fb50e2c6bfb394f8acf57a348fd  k8s-yaml-manifest-init/manifests/upstream/cert-manager/cert-manager.yaml" | sha256sum -c -
```

The v1.22.0 manifest ships `quay.io/jetstack/cert-manager-cainjector:v1.22.0` (`sha256:aae23e8d3d15ae0761558c49fe922268b6695a4eac5fc0e7f827382102f0ffaa`), `quay.io/jetstack/cert-manager-controller:v1.22.0` (`sha256:645c027a291f06d80b7c2a8877334d4467627bf20538e9bd9b9b9343146f2199`) and `quay.io/jetstack/cert-manager-webhook:v1.22.0` (`sha256:364c49f089e0425bb33d538950789296e8d57f61efded02bc991f2e1b28bd5af`), resolved via quay.io on 2026-12-23.

## 4. metrics-server `v0.9.2`

- Release: https://github.com/kubernetes-sigs/metrics-server/releases/tag/v0.9.2
- Asset URL: https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.9.2/components.yaml
- Asset size: `4330` bytes
- Asset SHA-256: `2c8b89d78dadd8e0b73c8d00a684d5e5e067f622616ef0f6af9b0278638cf504`

```bash
mkdir -p k8s-yaml-manifest-init/manifests/upstream/metrics-server
curl -fsSL https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.9.2/components.yaml \
  -o k8s-yaml-manifest-init/manifests/upstream/metrics-server/components.yaml
echo "2c8b89d78dadd8e0b73c8d00a684d5e5e067f622616ef0f6af9b0278638cf504  k8s-yaml-manifest-init/manifests/upstream/metrics-server/components.yaml" | sha256sum -c -
```

The v0.9.2 manifest ships `registry.k8s.io/metrics-server/metrics-server:v0.9.2` (`sha256:4d9d1c00911c693b5c17f5306c76955822a9c4b822ae6e8d37ff6829b5eadbd1`), resolved via registry.k8s.io on 2026-12-23.

## 5. Immutable Static Media Image Digest

- Resolved multi-arch manifest list digest for `nginxinc/nginx-unprivileged:1.27-alpine` on 2026-12-01:
  `nginxinc/nginx-unprivileged@sha256:65e3e85dbaed8ba248841d9d58a899b6197106c23cb0ff1a132b7bfe0547e4c0`
