# Public Ansible infrastructure source

This directory carries the reusable Ansible source and regression fixtures from a
named source snapshot. It accounts for all 165 Ansible YAML files, 8 YAML Jinja
templates and 64 test YAML files in that input. [source-coverage.json](source-coverage.json) records each
mapping, classification, transformation and exported digest. Private host evidence,
enrolled SSH identities, real domain names and credentials are excluded.

## Current architecture and retained transition source

The gateway target is **Calico BGP, FRR/ECMP and Envoy Gateway**. Calico advertises
eligible service addresses; FRR supplies the routed multipath fabric; Envoy serves
the in-cluster application gateway. NGINX remains an application option for static
media.

The inherited foundation installer and its regression suite still reference an
older site contract. Its F5 NGINX Ingress, Keepalived, VRRP and forwarding source is
retained for syntax and regression coverage. The public export adds unconditional
refusals to its orchestration and effect entrypoints. These paths cannot deploy
the retired gateway. The old cluster/domain graph is confined to
[tests/fixtures/legacy-site](tests/fixtures/legacy-site), with example domains and
documentation addresses. It is test data, outside the current deployment roots.
The former production ACME play also refuses unconditionally; its selection and
shared-dependency behavior is exercised with a disposable command stub.

This export does not complete the physical network, provider or gateway migration.
The default Ansible policy requests only the Kubernetes LAN foundation. A hardware
play passing syntax checks supplies no proof that its effects work on a host.

## One lifecycle path and explicit inputs

The deployment entrypoint remains `ansible-playbook -i inventory.ini deploy.yml`,
from this directory, with the verified controller runtime already installed.
Ansible owns effects, publication, fencing and recovery. Python helpers observe,
validate and plan; they do not create a parallel writer. The supplied inventory
uses documentation FQDNs. Consumers provide their own enrollment, strict SSH host
trust, reviewed inventory, identities and signed effect authority. No live
enrollment or authority is included in the kit.

[deploy.yml](deploy.yml) derives the default operator public key from the enrolled
controller identity or explicit operator input. The original enrolled public key
is absent. The two files in [keys](keys) are public Ubuntu package/image signature
verification keyrings, not SSH credentials.

## Dependencies and pinning

The controller is Ansible Core **2.22.0**, with Python 3.13 through 3.15 and the
hash-locked packages in [ansible/requirements.lock](ansible/requirements.lock).
The installer verifies both the Core source archive and wheel, every dependency
wheel, and installed package bytes against those artifacts. It installs into an
isolated environment. It is CI/tool installation, not a deployment controller.

The shared release/toolchain locks and upstream manifests have one source in the
kit. Relative links under `kvm/` and
`k8s-yaml-manifest-init/manifests/upstream` refer to those root copies. Package-index
manifests, public keyrings, KVM templates and cloud-init metadata dependencies are
included here. Artifact URLs and image digests are pins; their binary/image bytes
are acquired separately and are not stored in Git.

## Run the public checks

Use an isolated Python 3.13+ environment. On a workstation without Python's venv
seed package, create the environment with a supported venv tool first; the
installer can populate an existing isolated environment.

```bash
cd platform
KIT_CONTROLLER_DIR=/tmp/kit-controller bash ci/install-controller.sh
export PATH=/tmp/kit-controller/bin:$PATH
python -IB ansible/runtime_bootstrap.py verify
python -IB ci/check-export.py
python -IB ansible/readonly_python.py
ansible-playbook -i localhost, tests/public-syntax.yaml
ansible-playbook -i localhost, tests/offline.yaml
ansible-playbook -i localhost, tests/native-checks.yaml
ansible-playbook -i localhost, tests/public-retired.yaml
ansible-playbook -i localhost, tests/public-source-archive.yaml
```

The [public workflow](../.github/workflows/ansible-iac.yml) runs the portable suite
on Linux amd64 and ARM64 and can be called by the public release gate. It uses no
private repository, SSH key, deployment credential or ACME token. Logs and reports
contain synthetic inputs and test outcomes only.

| Coverage | What is established |
| --- | --- |
| Complete inventory and syntax | YAML parsing, complete-playbook syntax, every task list imported by a syntax-only wrapper, Jinja parsing, Python compilation and dependency closure. Includes hardware and transition files. |
| Existing offline suite | Production planner/refusal behavior, artifact cache integrity, DNS validation, CoreDNS forwarding, guest identity, controller selection, source/lock recovery and bounded continuation using disposable local fixtures. |
| Native contract fixtures | Signed source/package boundaries, read-only Python rules and effect-admission refusals on the local controller. |
| Retired entrypoint fixtures | Retired gateway effects and the former live ACME play refuse before external effects. |
| Source archive closure | The actual production archive task includes shared dependencies as regular files; extraction preserves the source digest. |
| Hardware and live application gates | Source and syntax only in this portable workflow. KVM/networkd reboot, R4/K3s, physical routing/failure drills, actual TLS issuance and production restore require separately admitted hardware execution. |

The full source test YAML remains available so missing hardware evidence is
visible. Optional CI plans, source builds and synthetic backups also have declared
input/tool dependencies. Their presence is not a claim that they executed in the
portable gate. A release report must name the exact revision, suites and runner
platforms that actually passed.

## Versioned runtime image factory

The trusted manufacturing branch builds Debian 13 GenericCloud amd64 and
Ubuntu 26.04 Minimal amd64v3 from the same immutable KIT revision. The portable
pull-request jobs do not manufacture or publish images. Manual manufacturing
can select one distribution and reuse an admitted libvirt bundle using
`runtime_from_libvirt_revision`.

New QCOW2 filenames are derived from the locked image profile, upstream base
build ID, authenticated APT snapshot timestamp, kubeadm, containerd and runc
versions:

`<profile>-base-<build>-apt-<snapshot>-kubeadm-<version>-containerd-<version>-runc-<version>.qcow2`

The snapshot timestamp identifies the package source; it does not imply that
every base-image package was upgraded. The source revision is in the
revision-addressed release tag. Previously published releases and consumer
pins remain immutable.

Each newly manufactured image must pass authenticated SSH, independent clone
boot, exact locked guest package roots, kernel feature checks and artifact
signature/provenance verification. Both distributions export the same
`runtime-image.json`, `runtime-evidence.json` and `kernel.config` schema.
After both push manufacturing lanes succeed, the comparison job verifies
same-revision build attestations and exports a package-by-package TSV, kernel
config diff and runtime observations. TCG memory observations are not native
KVM or workload performance qualification.

## Registry-independent OCI cache candidate

The isolated `ci/oci-preloaded-runtime-images` branch uses the existing
Ansible guest-runtime image tasks to pull the exact digest references from
`kvm/releases.lock.json` and `kubernetes/images.lock.json`. It adds the
reviewed public controller digest pins, preserves the kubeadm and manifest tag
aliases, and checks containerd content, unpacked overlayfs snapshots and CRI
image identities on both the bake and independent clone. The clone's QEMU
user network uses `restrict=on`; its loopback SSH forward remains available.
A cached witness runs without an image pull. No cluster identity or registry
credentials enter the sealed image.

The candidate includes the locked public applications (including optional
examples), the generated Envoy data-plane, configured shutdown manager and
HTTP-01 cert-manager solver digest. Fresh `kubeadm init` and a digest-pinned
workload must complete on the registry-isolated clone. The fixture checks API
readiness, waits up to 180 seconds for the controller-created default
ServiceAccount, then requires workload completion and no network image-pull attempts.
Failures retain bounded controller and workload diagnostics and block
qualification.

The branch publishes attested, revision-addressed bundles only after the
offline cache and Kubernetes checks pass. Publication refuses unresolved
image pins and individual assets at or above 2 GiB. The factory splits oversized
images into 1 GiB parts, verifies the reassembled image digest, and signs the
bundle containing the part digests. Consumers must verify the signed parts and
whole-image digest before admission. The installed package snapshot and Kubernetes
component versions are unchanged. This qualifies the isolated kubeadm and
cached-workload path; native KVM and the full application stack remain
separate acceptance gates. The private consumer and its current recovery
artifacts are not changed.
