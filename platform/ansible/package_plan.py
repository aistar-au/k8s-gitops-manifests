"""Turn a native APT simulation and signed index records into an exact archive closure."""
import re
from pathlib import PurePosixPath

from admission import SHA, check, fields


def package_plan(observed, snapshot, roots, architecture='amd64'):
    check(architecture in {'amd64', 'arm64'}, 'unsupported native package architecture')
    conflict = observed.get("replacements", [])
    check(not conflict, "installed packages need explicit reconciliation: " + " | ".join(conflict), "CONFLICT")
    expected = dict(roots)
    for line in observed["simulation"]:
        if line.startswith("Remv "):
            check(False, "APT proposed removing an installed package", "CONFLICT")
        if not line.startswith("Inst "):
            continue
        proposed = re.match(r"^Inst ([a-z0-9.+-]+)(?::" + architecture + r")? \((\S+)", line)
        check(proposed is not None, "APT proposed replacement or unknown architecture", "CONFLICT")
        name, version = proposed.groups()
        check(expected.get(name, version) == version, "APT version differs from the native package pin", "CONFLICT")
        expected[name] = version

    archives = {}
    for stanza in observed["metadata"].split("\n\n"):
        metadata = dict(line.split(": ", 1) for line in stanza.splitlines()
                        if line and not line[0].isspace() and ": " in line)
        name = metadata.get("Package")
        if name not in expected or metadata.get("Version") != expected[name] or "Filename" not in metadata:
            continue
        archive = {"arch": metadata["Architecture"], "version": expected[name],
                   "path": metadata["Filename"], "sha256": metadata.get("SHA256", "")}
        check(archive["arch"] in {architecture, "all"} and SHA.fullmatch(archive["sha256"]),
              "APT record is missing the archive checksum or expected architecture")
        check(name not in archives or archives[name] == archive, "conflicting archive identities in the APT index", "CONFLICT")
        archives[name] = archive
    check(archives.keys() == expected.keys(), "signed snapshot is missing archive records for " + ", ".join(sorted(expected.keys() - archives.keys())), "CONFLICT")
    return {"snapshot": snapshot, "packages": archives}


def package_bundle(document, locks, guest_image="debian"):
    bundle = fields(document, {"host"}, {"guest"})
    for target, entry in bundle.items():
        fields(entry, {"snapshot", "packages"})
        section = locks["ubuntu_guest"] if (target == "guest" and guest_image == "ubuntu") else locks["debian_kvm"]
        check(entry["snapshot"] == section["snapshot"], f"{target} archive snapshot differs from the toolchain lock")
        from libvirt_contract import host_package_roots
        legacy_host = target == 'host' and any(name.startswith('libvirt') for name in entry['packages'])
        roots = (section['host'] if legacy_host else host_package_roots(locks)) if target == 'host' else section[target]
        check(isinstance(entry["packages"], dict) and set(roots) <= entry["packages"].keys(),
              f"{target} package dependency lock is incomplete")
        forbidden = {"libvirt-daemon-config-network", "ifupdown", "haproxy", "keepalived", "snapd"}
        check(not (entry["packages"].keys() & forbidden), "package lock includes conflicting network, gateway or snap packages")
        for name, pkg in entry["packages"].items():
            fields(pkg, {"version", "arch", "path", "sha256"})
            check(re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name)
                  and re.fullmatch(r"[0-9][a-zA-Z0-9:.+~\-]*", pkg["version"])
                  and pkg["arch"] in {"amd64", "all"}
                  and re.fullmatch(r"pool/main/[a-zA-Z0-9_+./~\-]+\.deb", pkg["path"])
                  and ".." not in PurePosixPath(pkg["path"]).parts and SHA.fullmatch(pkg["sha256"]),
                  "invalid APT package lock entry")
            check(name not in roots or pkg["version"] == roots[name], f"{name} differs from repository pin")
    return bundle
