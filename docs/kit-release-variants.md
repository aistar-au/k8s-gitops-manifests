# KIT release variants

A KIT version identifies its locked software stack. Each version supports Debian and Ubuntu VM image variants for amd64 and arm64. Artifact names follow `kit-<version>-<distribution><release>-<arch>.qcow2`. A future BPI-R4 K3s artifact is separate. The source revision, upstream base image, package snapshot, architecture-specific digests, signature and verification scope remain in the immutable release receipt.

The v0.2.0 Debian 13 ARM64 image uses the common runtime manufacturing recipe actually consumed by automated-cluster-vms at e9ddbfddf943cf13239a59341677f618eab16ea3. The original AMD64 artifact and the v0.2.0 Git tag remain unchanged. The ARM64 companion is separately revision-addressed. No OCI preloading or native Tart qualification is claimed by this build. The dated ARM64 base digest matches the Tart artifact fixture in automated-cluster-vms PR #28.

The Ubuntu 26.04 Minimal ARM64 companion uses the same v0.2.0 binary pins, Canonical-verified dated image, exact signed Ubuntu snapshot roots, and bounded snap removal as the previously qualified Ubuntu AMD64 non-OCI runtime. The signed package inventory records architecture differences. The reusable factory keeps cloud-init for fresh instance identity and does not claim native Tart boot acceptance.
