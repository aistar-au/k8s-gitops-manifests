# KIT ARM64 K3s companion

This offline runtime is for a native Linux ARM64 single server. It contains the unmodified upstream executable, image archive and checksum list, the asset lock, two Ansible task files and templates. No operating system, machine credentials or site configuration are included.

Verify the GitHub build attestation on CHECKSUMS against the expected repository, release-candidate workflow and full source commit. Run sha256sum -c CHECKSUMS, extract the tar into a new private controller directory and check SHA256SUMS inside it. Keep the verified bundle read-only.

## Consumer contract

A signed, fenced consumer validates ownership and allocation before importing stage.yml with gathered facts on an explicitly enrolled host. Set kit_bundle to the absolute controller extraction directory. Provide kit_mount, kit_uuid and kit_root (a reserved immediate child on trusted, root-controlled local ext4 or XFS). Admit the device identity, writable space, no nested mounts or links and no competing service before staging. Place remote Ansible temporary files on the admitted storage. Provide kit_node_ip, kit_api_fqdn, kit_pod_cidr, kit_service_cidr and kit_dns_ip from the validated, non-overlapping allocation. Choose kit_network explicitly. host-gw and vxlan use kit_interface. Only select none with a separately managed CNI and policy provider. Never change CNI in place.

The stage tasks install an inactive kit-k3s.service. They refuse partial installations and drift. Review conflicts rather than deleting existing state. The consumer handles service activation, access policy, log rotation, resource reserves and rollback. After activation import verify.yml and separately qualify DNS, workload traffic, routing, storage, service recovery and unchanged repeat. Never clean the parent mount. Keep tokens and admin.yaml private.

The configuration disables the embedded Helm controller, Traefik, ServiceLB and local-path provisioning for the Flux-managed platform. CoreDNS remains available for cluster DNS. The archive contains the upstream K3s image set. The consumer supplies the separately pinned platform and workload images.

After readiness and single-node checks, `verify.yml` provides `kit_k3s_connection` with the enrolled `server` URL and base64 `certificate-authority-data`. Use these in shared Flux and Headlamp onboarding after verifying reachability and TLS from the consuming clients. The admin kubeconfig stays on the server. The dashboard hub supplies its digest-pinned Headlamp plugins and per-cluster identities.

CI runs an offline ARM64 version probe, verifies each image's Linux ARM64 manifest, config and layers, and renders the templates extracted from the finished bundle. The `arm64_images` field in `runtime.json` lists image references and their verified platform manifest digests. Live hardware acceptance is separate.

## BPI-R4 hardware

The host kernel and drivers provide wired Ethernet checksum, scatter-gather and segmentation offloads where supported, and NVMe DMA for the admitted data mount. PPE and WED apply to eligible forwarded flows. Local NFSD and same-node pod traffic follow the host or CNI path. Measure wired NFS and IRQ deltas first and preserve CAKE and firewall policy. Inspect `kit-k3s.service` and `kit_root/data` when collecting host evidence.

## Signature policy

K3s v1.37.2+k3s1 offers no OpenPGP release signatures. This specific release is pinned by ID, tag target and all three SHA-256 digests. CI compares every object to upstream asset metadata and checks both payloads against the pinned checksum list before execution. A different release or an unexpected signature requires policy review. A signed release must use a separately authenticated, repository-pinned gpgv keyring. No key is obtained from the download site. verification.json distinguishes upstream signature availability from KIT GitHub provenance. Build-only controller dependencies use the existing hash-locked installation.
