# v0.2.0 coverage and release contract

This document defines the evidence required for the public v0.2.0 candidate. It
does not assert that the candidate has passed CI. Successful acceptance is bound
to the exact commit recorded by the required workflow runs and annotated tag.

## Account for the complete source surface

[source-scope.json](source-scope.json) gives a disposition for **all 328 source
YAML-like inputs**: reusable export, sanitized replacement, shared upstream
dependency, isolated regression material, superseded content or explicit exclusion.
It accounts for input source even where the public layout consolidates files.
[yaml-inventory.json](yaml-inventory.json) separately enumerates the YAML-like
files actually published in this repository and the checks assigned to them.
The two inventories describe different populations and need not have equal counts.

The [Ansible coverage manifest](../platform/source-coverage.json) records individual
export digests and transformations for the platform. It includes all **165 source
Ansible YAML files, 8 YAML Jinja templates and 64 source test YAML files**. The
[Kubernetes source map](../kubernetes/source-map.yaml) and
[root inventory](../tests/kubernetes/roots.yaml) cover the public Kubernetes layout.
New or changed source must update the appropriate reviewed inventory.

Public source uses example domains and documentation addresses. Private site
configuration, enrolled SSH identities, actual host evidence and credential values
are excluded. Manifests declare external Secret dependencies; tests create their
own temporary credentials and certificate material. Historical gateway fixtures
are explicitly separated from the current Calico BGP / FRR / ECMP / Envoy design.
NGINX static-media workloads remain current application resources.

## Levels of evidence

| Level | What the check establishes | Remaining boundary |
| --- | --- | --- |
| Source inventory and parsing | Every declared file is present and classified; YAML, Jinja, Python, workflow and shell syntax is checked. | Parsing does not execute a role or start a controller. |
| Rendering and schema validation | Every declared public Kustomize root renders; cross-resource contracts and strict native/custom-resource schemas accept the rendered objects. | A valid schema does not establish API admission or resource readiness. |
| API admission | Vendored CRDs become Established and a real disposable Kubernetes API accepts each current root using server-side dry-run. | Dry-run does not persist every object or satisfy its runtime dependencies. |
| Controller and reconciliation behavior | Named real controllers start; observed generations, certificates, metrics or Flux outcomes satisfy fixture assertions. | Fixture resources do not establish physical-site configuration or external services. |
| Network and application runtime | Actual process readiness, routed in-cluster traffic, defined failures/recovery and read-only application APIs meet the named checks. | The claim remains limited to the fixture topology, storage and client paths. |

Custom-resource schemas are derived from the vendored served CRD versions.
The schema gate validates their instances strictly. CRD definitions themselves
are separately applied to the disposable API server and required to become
Established. Templates are parsed and exercised by their selected rendering or
behavior fixtures; hardware task files also receive full Ansible syntax coverage.

## Required lanes

### 1. Complete inventory, schemas and publication checks

[iac-validation.yml](../.github/workflows/iac-validation.yml) checks the published
YAML census, duplicate keys, public-source rules, workflow expressions and shell
entrypoints. It renders all public Kustomize roots, including integration overlays
and the shared upstream roots, then runs cross-resource checks and strict
Kubernetes schema validation. Seven negative cases exercise the parser and
publication rules. The release workflow receives parsing and actionlint checks;
its required-job dependencies are independently reviewed. The current Kubernetes
source contains **22 roots**; its complete list is compared with the repository
before API admission.

### 2. Portable Ansible on Linux amd64 and ARM64

[ansible-iac.yml](../.github/workflows/ansible-iac.yml) uses **Core 2.22.0** with
hash-locked dependencies and verifies installed bytes against the pinned source
archive and wheels. Both architecture jobs must pass. The source gate parses all
playbooks and imports every task file through a syntax-only wrapper, including
hardware and transition files. It also checks Jinja and Python source and the
read-only Python contract.

The inherited offline suite exercises production planners, artifact integrity,
DNS and identity validation, source/lock recovery, authority refusals and bounded
continuation in disposable local fixtures. Native contract tests cover additional
effect-admission boundaries. Retired gateway entrypoints and the former live ACME
play must refuse before effects. A source-archive fixture reuses the production
archive task, extracts it in isolated storage, and requires unchanged source
identity with regular lock/upstream dependency files. Synthetic planning records
no effect authority. See [platform/README.md](../platform/README.md) for commands
and per-file classifications.

### 3. Kubernetes API, controllers, certificates and Flux

[kubernetes-integration.yml](../.github/workflows/kubernetes-integration.yml)
requires the vendored Calico, Gateway API/Envoy, Flux and cert-manager CRDs to be
Established. It performs **server-side dry-run admission of all 22 current
Kubernetes roots** after the controller prerequisites are ready.

The workflow starts the actual vendored cert-manager deployments, Envoy Gateway
controller and metrics-server. It waits for rollout readiness and a nonempty
node-metrics API response. The metrics-server kubelet TLS exception is confined
to the disposable kind cluster; the vendored deployment remains unchanged.
The synthetic certificate fixture starts an example CA/issuer and requires three
example-domain Certificates to become Ready. It makes no ACME request and uses no
private DNS credential.

Flux runs the two vendored controllers with strict post-build substitutions. It
clones this public repository anonymously at the exact candidate commit, requires
five ordered fixture stages to reconcile, repairs introduced drift, prunes a
removed resource, refuses a missing variable without creating its dependent
resource, and recovers after the valid inputs return. Assertions bind Ready
conditions to the requested generation/revision.

### 4. Isolated FRR routing

[bgp-integration.yml](../.github/workflows/bgp-integration.yml) runs one router and
two advertising peers in isolated containers. It verifies service `/32`
advertisement, the corresponding Linux ECMP route, withdrawal and re-advertisement.
This is an isolated routing-control fixture. It does not peer with a physical R4,
prove the site's client return routes or integrate external ECMP with the Envoy
traffic fixture.

### 5. Native Calico, Envoy, static media and monitoring

[gateway-integration.yml](../.github/workflows/gateway-integration.yml) creates a
three-node kind cluster with its default CNI disabled. It runs native Calico with
BGP and both IPIP and VXLAN disabled, requires all nodes and Calico components to
be ready, and starts real Envoy Gateway/controller and proxy workloads.

The [fixture](../tests/kubernetes/gateway/README.md) uses the shared gateway,
static-media and monitoring roots. It requires current Gateway/HTTPRoute status,
cross-node HTTP media responses, an unmatched-host 404, an expected 503 after all
media endpoints disappear and successful recovery. Real Prometheus/Blackbox
processes must observe `probe_success` changing **1 → 0 → 1**. The fixture uses
ClusterIP/HTTP and `emptyDir` storage; external LoadBalancer addressing, external
ECMP, TLS delivery and NFS persistence remain outside this lane.

### 6. Actual Jellyfin and Transmission APIs

[application-integration.yml](../.github/workflows/application-integration.yml)
runs the immutable application images from the reusable bases in a one-node kind
cluster. The [overlay](../tests/kubernetes/applications/README.md) substitutes
disposable storage/placement and creates synthetic Transmission credentials at
runtime. Both Deployments must become available at their current generations.
The runner is explicitly `ubuntu-24.04`; runner image and observed AppArmor
profile are recorded. kind does not support nested AppArmor enforcement, so
this lane makes no AppArmor confinement claim and changes no host policy.

Jellyfin must return its expected health response and public system information.
Transmission must reject absent/wrong credentials with HTTP 401, require its
CSRF token with HTTP 409, and then accept authenticated read-only JSON-RPC 2.0
`session_get`, `torrent_get` and `session_stats` requests. Assertions require the
expected release, empty torrent inventory and idle transfer statistics. Peer
discovery, automatic forwarding and automatic starts are disabled; the fixture
adds no torrent and performs no download. Playback, transcoding, durable storage,
production authentication and ingress/TLS remain untested by this lane.

### 7. Upstream integrity and release review

[upstream-refresh.yml](../.github/workflows/upstream-refresh.yml) verifies vendored
bytes and the Calico lock, then reports upstream release information. The check
does not automatically update a pin or turn a newer release into an approved
runtime. Updated source requires a new complete candidate run.

## Explicitly outside these release claims

The following remain **NOT_TESTED** by the seven required public lanes:

- Physical host installation, NIC handover, bridge recovery, KVM/libvirt/Tart
  lifecycle, hardware interruption/reboot and unattended estate convergence.
- Actual R4 and K3s operation; live FRR peering, upstream client routing, NAT,
  return-path correctness, physical failures and external BGP/ECMP-to-Envoy service
  delivery as one integrated system.
- NFS export admission, permissions, durable application state, storage fencing,
  replication and recovery after storage or host loss.
- External DNS changes, ACME DNS-01 or production certificate renewal/rotation,
  public TLS delivery and actual deployment credentials.
- Real backup/restore acceptance, off-host recovery or production data continuity.
- Optional image acquisition/factory execution, a full native dependency/source
  build, and CVE or container vulnerability scanning. Present source or checksum
  verification alone does not establish these results.

Hardware plays and optional CI source remain visible in the inventory and receive
their declared source/syntax checks. Their execution requires separate appropriate
resources and evidence. A blocked, skipped or unstarted job cannot establish its
runtime acceptance.

## Exact-commit release rule

[release-candidate.yml](../.github/workflows/release-candidate.yml) joins all seven
required lanes. The Ansible lane succeeds only after **both amd64 and ARM64** jobs
succeed. On an eligible push, the tag job checks that its checkout and the live
`release/v0.2.0-iac` branch head both equal the tested event SHA, then creates an
annotated `v0.2.0` tag at that commit. It never force-moves a tag; an existing
annotated tag is acceptable only if it already peels to that same SHA. Manual
dispatch does not enable this push-only tag job. Existing `v0.1.0` remains intact.

The reusable-workflow calls belong to this public repository's test orchestration.
No private caller or private checkout is introduced. Consumers bind an accepted
public release to its full immutable commit and continue to validate their own
private overlays and live infrastructure separately.

Uploaded evidence names the candidate revision, tools, scoped assertions and
fixture outcomes. Review that evidence and the complete required-run result before
treating the tag as accepted. This document and the inventories define coverage;
they do not substitute for an executed green run.
