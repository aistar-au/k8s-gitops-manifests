# homelab-controller-kit

Byte-exact vendored upstream Kubernetes manifests (Calico, Envoy Gateway with
Gateway API CRDs, Flux two-controller export, cert-manager, NGINX Ingress,
metrics-server) plus the CI that proves they stay intact and usable:

- `upstream-refresh.yml` verifies the vendored payloads against `CHECKSUMS` and
  the Calico lock, and reports newer upstream releases without changing locks.
- `kubernetes-integration.yml` applies the vendored CRDs to a disposable kind
  cluster, runs the two Flux controllers with strict substitution, and exercises
  a five-stage fixture: reconciliation, drift correction, pruning and refusal on
  a missing variable.
- `bgp-integration.yml` runs a three-peer FRR lab: /32 advertisement, ECMP,
  withdrawal and re-advertisement.

## Scope

These checks cover manifests, CRD admission, Flux reconciliation and BGP control
plane behaviour in isolation. They do not exercise Calico or Envoy Gateway
running together, data-plane traffic, or any live estate.

## Updating a pin

Edit `k8s-yaml-manifest-init/manifests/upstream/PINNED_VERSIONS`, regenerate the
payload as documented in `GITOPS_UPSTREAM_PINS.md`, refresh `CHECKSUMS`, and let
CI confirm.
