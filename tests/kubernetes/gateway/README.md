# Disposable Calico and Envoy test

The `gateway-integration.yml` workflow creates a new three-node kind cluster with
kind's default CNI disabled. It applies the exact vendored native Calico manifest,
checks its release-lock digest, uses the existing immutable Calico image pins,
and selects native BGP with IPIP and VXLAN disabled. All three nodes must become
Ready with Calico installed as their CNI.

The workflow installs the vendored Envoy Gateway controller and renders this
Kustomize overlay over `kubernetes/gateway`, `kubernetes/apps/static-media` and
`kubernetes/apps/monitoring`. It changes the proxy Service to ClusterIP and the
listener set to HTTP for this isolated fixture. Media storage changes from its
NFS-backed claim to `emptyDir`; it does not test NFS. The two gateway replicas
must occupy two nodes. The client and both media replicas are constrained to
different worker nodes so a successful request must cross nodes. This media
placement is a traffic fixture, not a media availability claim. The client reaches
the generated Envoy Service through cluster DNS and Calico networking.

The assertions require current-generation Gateway `Accepted`/`Programmed` and
HTTPRoute `Accepted`/`ResolvedRefs` conditions, the exact media health response
over HTTP, a 404 for an unmatched hostname, a 503 after every media endpoint
disappears, and a successful response after the media replicas return. Real
Prometheus and Blackbox processes must also report `probe_success` changing from
1 to 0 and back to 1 for the media Service. Connection failures do not count as
the expected negative HTTP result. The workflow uploads observations, image
identities, diagnostic state and the verifier exit code, including on failure,
then removes the disposable cluster.

This lane does not exercise an external LoadBalancer address, FRR, ECMP, routed
client subnets, TLS issuance, DNS-01 credentials, NFS, Jellyfin or Transmission
startup, persistent application data, or physical-host failover. The separate FRR lane covers its isolated control
plane. This fixture is not a second deployment entrypoint; Ansible retains
deployment authority.

To inspect the render without a cluster:

```bash
kubectl kustomize tests/kubernetes/gateway
bash -n tests/kubernetes/gateway/verify.sh
```

The complete disposable run is the public workflow. `verify.sh` refuses a
kubeconfig whose current context is not its explicitly named kind fixture.
