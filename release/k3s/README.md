# KIT ARM64 K3s companion

This offline runtime is for a native Linux ARM64 single server. It contains the unmodified upstream executable, image archive and checksum list, the asset lock, two Ansible task files and templates. No operating system, machine credentials or site configuration are included.

Verify the GitHub build attestation on CHECKSUMS against the expected repository, release-candidate workflow and full source commit. Run sha256sum -c CHECKSUMS, extract the tar into a new private controller directory and check SHA256SUMS inside it. Keep the verified bundle read-only.

## Consumer contract

A signed, fenced consumer validates ownership and allocation before importing stage.yml with gathered facts on an explicitly enrolled host. Set kit_bundle to the absolute controller extraction directory. Provide kit_mount, kit_uuid and kit_root (a reserved immediate child on trusted, root-controlled local ext4 or XFS). Admit the device identity, writable space, no nested mounts or links and no competing service before staging. Place remote Ansible temporary files on the admitted storage. Provide kit_node_ip, kit_api_fqdn, kit_pod_cidr, kit_service_cidr and kit_dns_ip from the validated, non-overlapping allocation. Choose kit_network explicitly. host-gw and vxlan use kit_interface. Only select none with a separately managed CNI and policy provider. Never change CNI in place.

The stage tasks install an inactive kit-k3s.service. They refuse partial installations and drift. Review conflicts rather than deleting existing state. The consumer handles service activation, access policy, log rotation, resource reserves and rollback. After activation import verify.yml and separately qualify DNS, workload traffic, routing, storage, service recovery and unchanged repeat. Never clean the parent mount. Keep tokens and admin.yaml private.

CI runs an offline ARM64 version probe and archive and template tests. It does not start a privileged server or certify hardware.

## Signature policy

K3s v1.37.2+k3s1 offers no OpenPGP release signatures. This specific release is pinned by ID, tag target and all three SHA-256 digests. CI compares every object to upstream asset metadata and checks both payloads against the pinned checksum list before execution. A different release or an unexpected signature requires policy review. A signed release must use a separately authenticated, repository-pinned gpgv keyring. No key is obtained from the download site. verification.json distinguishes upstream signature availability from KIT GitHub provenance. Build-only controller dependencies use the existing hash-locked installation.
