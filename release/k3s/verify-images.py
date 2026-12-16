"""Verify the Linux ARM64 image closure in the pinned K3s OCI archive."""

import hashlib
import json
import sys
import tarfile


def open_member(archive, name, size=None):
    member = archive.getmember(name)
    if not member.isfile() or (size is not None and member.size != size):
        raise ValueError(f"Invalid OCI archive member {name}")
    return archive.extractfile(member)


def read_blob(archive, descriptor, *, metadata=False):
    digest = descriptor["digest"]
    algorithm, _, value = digest.partition(":")
    if algorithm != "sha256" or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(f"Invalid OCI digest {digest}")
    name = f"blobs/sha256/{value}"
    with open_member(archive, name, descriptor["size"]) as blob:
        if hashlib.file_digest(blob, "sha256").hexdigest() != value:
            raise ValueError(f"OCI digest mismatch for {name}")
        if metadata:
            blob.seek(0)
            return json.load(blob)


def linux_arm64(platform):
    return platform.get("os") == "linux" and platform.get("architecture") == "arm64"


def verify(archive, pause_image):
    with open_member(archive, "index.json") as stream:
        root = json.load(stream)
    images = {}
    for entry in root["manifests"]:
        name = entry["annotations"]["io.containerd.image.name"]
        if not name or name in images:
            raise ValueError(f"Missing or duplicate image reference {name!r}")
        index = read_blob(archive, entry, metadata=True)
        # The pinned archive retains multi-platform indexes and ships ARM64 blobs.
        matches = [item for item in index["manifests"] if linux_arm64(item.get("platform", {}))]
        if len(matches) != 1:
            raise ValueError(f"Expected one Linux ARM64 manifest for {name}")
        manifest = read_blob(archive, matches[0], metadata=True)
        config = read_blob(archive, manifest["config"], metadata=True)
        if not linux_arm64(config) or not manifest["layers"]:
            raise ValueError(f"Invalid Linux ARM64 image config or layers for {name}")
        for layer in manifest["layers"]:
            read_blob(archive, layer)
        images[name] = matches[0]["digest"]
    if pause_image not in images:
        raise ValueError(f"Runtime archive is missing the pinned pause image {pause_image!r}")
    return images


if __name__ == "__main__":
    try:
        with tarfile.open(sys.argv[1], "r:") as archive:
            images = verify(archive, sys.argv[2])
    except (KeyError, ValueError, tarfile.TarError) as error:
        sys.exit(f"K3s image archive verification failed: {error}")
    print(json.dumps(images, sort_keys=True))
