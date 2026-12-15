# Version intent and independently verified byte evidence

[versions.lock.json](versions.lock.json) is the one reviewed **version-intent**
authority for the initial migration. It was transcribed from the current locks
without changing the approved versions, vendored upstream payloads, OCI digests,
checksums or deployment behavior. It is not an alternative deployment executor.

The authority covers Kubernetes and its crictl/CoreDNS/etcd/pause companions,
Calico, Flux (explicit two-controller export recipe), cert-manager,
metrics-server, Envoy Gateway with its bundled Gateway API CRDs, Jellyfin,
Prometheus, Blackbox Exporter, Transmission, and Ansible Core.

## What stays separate

- The five upstream PINNED_VERSIONS entries and **all** CHECKSUMS lines,
  including the SHA-256 of PINNED_VERSIONS itself, remain source-byte evidence.
  The Calico lock authenticates the **uncompressed** payload separately.
- kvm/releases.lock.json and kvm/toolchain.lock.json retain binary URLs,
  digests, Kubernetes and kubeadm image closure and Ansible source/wheel hashes.
  platform/ansible/requirements.lock remains hash-locked.
- kubernetes/images.lock.json retains registry digests and platform observations,
  cross-checked against the actual four Deployment image references.
- release/version.json remains the authority for the **release tag**, not the
  version of any runtime component. Actions SHA pins, validation-tool pins,
  package snapshots and date-stamped cloud images are intentionally excluded.

Run the read-only round-trip verifier with:

```bash
python -IB tests/version_authority.py
python -IB tests/test_version_authority.py
```

The inventory-and-schemas lane runs both and compares the authority with the
PR base commit. More than one unrelated component change fails, including
a Kubernetes-and-Calico pair without a separately reviewed support-matrix
exception. Kubernetes may advance together with explicitly declared kubeadm
companions. Changing the authority without updating all projected byte
evidence fails; changing the byte evidence without updating its version intent
also fails.

## Rolling version bump

1. The weekly upstream review emits release and digest observations and a
   separate ordered next-component **proposal**. It never changes a pin.
2. Review one component, its compatibility constraints, and any required
   companion. A forced compatibility bundle requires an explicit, reviewed
   exception; the planner never silently broadens the candidate.
3. Edit the approved version in versions.lock.json. Re-vendor the exact official
   payload as **bytes**, never template vendor YAML from a version string.
4. Materialize PINNED_VERSIONS, the relevant release/toolchain and OCI locks,
   workload image digests and CHECKSUMS as appropriate. Always regenerate the
   PINNED_VERSIONS checksum when that file changes. Newly resolved artifact
   hashes must come from verified primary sources; never invent byte evidence.
5. Run the verifier and existing seven full CI lanes on the exact commit before
   accepting or tagging. PR CI parsing alone does not prove runtime image
   manufacturing. The shared immutable consumer-release index remains a
   separate admission requirement.

There is intentionally **no automatic materialization writer** in this
migration: Python is read-only, and unattended approval is forbidden. This is
an additive enforcement and documentation change, not a blanket rewrite of
existing lock-consuming scripts and workflows.
