#!/usr/bin/env python3
"""Read-only KIT version-intent verifier and proposal planner."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
UP = "k8s-yaml-manifest-init/manifests/upstream"
PINS = {"calico": "CALICO_VERSION", "cert-manager": "CERT_MANAGER_VERSION",
        "metrics-server": "METRICS_SERVER_VERSION", "flux": "FLUX_VERSION",
        "envoy-gateway": "ENVOY_GATEWAY_VERSION"}
APPS = {"jellyfin": "kubernetes/apps/jellyfin/resources.yaml",
        "prometheus": "kubernetes/apps/monitoring/resources.yaml",
        "blackbox": "kubernetes/apps/monitoring/resources.yaml",
        "transmission": "kubernetes/apps/transmission/resources.yaml"}
PRIORITY = ("jellyfin", "transmission", "prometheus", "blackbox",
            "metrics-server", "cert-manager", "flux", "envoy-gateway", "calico", "kubernetes")
RELEASE_NAMES = {"metrics-server": "METRICS_SERVER_VERSION",
                 "cert-manager": "CERT_MANAGER_VERSION", "flux": "FLUX_VERSION",
                 "envoy-gateway": "ENVOY_GATEWAY_VERSION"}
EXPECTED = {
    "kubernetes": ["kvm/releases.lock.json#/kubernetes", "kvm/releases.lock.json#/controller_clients",
                   "kvm/releases.lock.json#/deployment_images"],
    "crictl": ["kvm/releases.lock.json#/crictl"],
    "coredns": ["kvm/releases.lock.json#/deployment_images"],
    "etcd": ["kvm/releases.lock.json#/deployment_images"],
    "pause": ["kvm/releases.lock.json#/deployment_images"],
    "calico": [UP + "/PINNED_VERSIONS:CALICO_VERSION", "kvm/releases.lock.json#/calico",
               UP + "/calico/calico.yaml.gz"],
    "cert-manager": [UP + "/PINNED_VERSIONS:CERT_MANAGER_VERSION",
                     UP + "/cert-manager/cert-manager.yaml"],
    "metrics-server": [UP + "/PINNED_VERSIONS:METRICS_SERVER_VERSION",
                       UP + "/metrics-server/components.yaml"],
    "flux": [UP + "/PINNED_VERSIONS:FLUX_VERSION", UP + "/flux/install.yaml"],
    "envoy-gateway": [UP + "/PINNED_VERSIONS:ENVOY_GATEWAY_VERSION",
                      UP + "/envoy-gateway/install.yaml"],
    "jellyfin": ["kubernetes/images.lock.json#/applications/jellyfin", APPS["jellyfin"]],
    "prometheus": ["kubernetes/images.lock.json#/applications/prometheus", APPS["prometheus"]],
    "blackbox": ["kubernetes/images.lock.json#/applications/blackbox", APPS["blackbox"]],
    "transmission": ["kubernetes/images.lock.json#/applications/transmission", APPS["transmission"]],
    "ansible-core": ["kvm/toolchain.lock.json#/ansible_core", "platform/ansible/requirements.lock"],
}


class Violation(ValueError):
    """Version intent differs from its independently verified materialization."""


def require(ok, reason):
    if not ok:
        raise Violation(reason)


def read_json(root, path):
    result = json.loads((root / path).read_text(encoding="utf-8"))
    require(isinstance(result, dict), "invalid JSON object: " + path)
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def authority_schema(data):
    require(data.get("schema_version") == 1, "unsupported authority schema")
    policy = data.get("policy", {})
    require(policy.get("max_components_per_candidate") == 1 and
            policy.get("auto_upgrade") is False and policy.get("rolling") is True,
            "manual one-component rolling policy required")
    components = data.get("components", {})
    require(isinstance(components, dict) and set(components) == set(EXPECTED),
            "authority component inventory is not fully covered by the verifier")
    for name, item in components.items():
        require(isinstance(item, dict) and isinstance(item.get("version"), str)
                and bool(item["version"]) and item.get("materializations") == EXPECTED[name],
                "unsupported or missing materialization: " + name)
        for edge in item.get("companions", []) + item.get("constrains", []):
            require(edge in components and edge != name, "invalid compatibility edge: " + name)
    require(components["kubernetes"].get("role") == "hub" and
            components["kubernetes"].get("companions") == ["crictl", "coredns", "etcd", "pause"],
            "Kubernetes hub companion contract drift")
    require(components["flux"].get("export_recipe") ==
            {"components": ["source-controller", "kustomize-controller"]},
            "Flux must export exactly two reviewed controllers")
    require(components["envoy-gateway"].get("bundles") == ["gateway-api-crds"] and
            bool(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",
                              components["envoy-gateway"].get("gateway_api_crds_version", ""))),
            "Envoy/Gateway API CRDs must be one bundled component")
    require(bool(re.fullmatch(r"[a-f0-9]{40}",
            data.get("workflow_defaults", {}).get("libvirt_reuse_revision", ""))),
            "invalid libvirt reuse revision")
    return components


def changed_components(before, after):
    old, new = before["components"], after["components"]
    require(set(old) == set(new), "component inventory edits require separate schema review")
    changed = sorted(n for n in new if (old[n]["version"], old[n].get("gateway_api_crds_version"))
                     != (new[n]["version"], new[n].get("gateway_api_crds_version")))
    if len(changed) > 1:
        companions = set(new["kubernetes"].get("companions", []))
        require("kubernetes" in changed and set(changed) <= companions | {"kubernetes"},
                "multiple unrelated component deltas: " + ", ".join(changed))
    return changed


def check_vendor_checksums(root):
    base = (root / UP).resolve()
    necessary = {"PINNED_VERSIONS", "cert-manager/cert-manager.yaml",
                 "metrics-server/components.yaml", "flux/install.yaml",
                 "envoy-gateway/install.yaml"}
    seen = set()
    for line in (base / "CHECKSUMS").read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  \./([A-Za-z0-9._/-]+)", line)
        require(match is not None, "malformed vendor CHECKSUMS row")
        hash_value, name = match.groups()
        path = (base / name).resolve()
        require(name not in seen and path.is_relative_to(base) and path.is_file(),
                "duplicate or unsafe vendored path: " + name)
        seen.add(name)
        require(digest(path.read_bytes()) == hash_value, "vendor checksum drift: " + name)
    require(necessary <= seen, "missing vendor checksum (including PINNED_VERSIONS)")


def versioned(lock, name, approved):
    entries = lock.get(name, {})
    require(isinstance(entries, dict) and set(entries) == {approved},
            "version drift in runtime lock: " + name)
    return entries[approved]


def image_version(lock, prefix, approved):
    pairs = [(k, v) for k, v in lock["deployment_images"].items() if k.startswith(prefix)]
    require(len(pairs) == 1 and pairs[0][0] == prefix + approved,
            "image tag differs from approved version: " + prefix)
    require(bool(re.search(r"@sha256:[a-f0-9]{64}$", pairs[0][1])),
            "missing immutable OCI digest: " + prefix)


def verify(root, data):
    components = authority_schema(data)
    check_vendor_checksums(root)
    pins = {}
    for line in (root / UP / "PINNED_VERSIONS").read_text(encoding="utf-8").splitlines():
        require(bool(re.fullmatch(r"[A-Z_]+=[A-Za-z0-9.+-]+", line)),
                "invalid upstream version record")
        key, value = line.split("=", 1)
        require(key not in pins, "duplicate upstream pin")
        pins[key] = value
    require(set(pins) == set(PINS.values()), "unreviewed upstream version keys")
    for name, key in PINS.items():
        require(pins[key] == components[name]["version"], "upstream pin differs: " + name)
    runtime = read_json(root, "kvm/releases.lock.json")
    tools = read_json(root, "kvm/toolchain.lock.json")
    apps = read_json(root, "kubernetes/images.lock.json")
    require(all(x.get("schema_version") == 1 for x in (runtime, tools, apps)),
            "unsupported byte-evidence lock schema")
    kube = components["kubernetes"]["version"]
    versioned(runtime, "kubernetes", kube)
    versioned(runtime, "controller_clients", kube)
    versioned(runtime, "crictl", components["crictl"]["version"])
    for binary in ("kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy"):
        image_version(runtime, "registry.k8s.io/" + binary + ":", kube)
    for name, prefix in (("coredns", "registry.k8s.io/coredns/coredns:"),
                         ("etcd", "registry.k8s.io/etcd:"),
                         ("pause", "registry.k8s.io/pause:")):
        image_version(runtime, prefix, components[name]["version"])
    for name in ("calico", "node", "third-party-cni-plugins"):
        image_version(runtime, "quay.io/calico/" + name + ":", components["calico"]["version"])
    calico = versioned(runtime, "calico", components["calico"]["version"])["calico"]
    require(calico["repo_path"] == UP + "/calico/calico.yaml.gz" and
            "/" + components["calico"]["version"] + "/" in calico["url"],
            "Calico locked source version/path drift")
    require(digest(gzip.decompress((root / calico["repo_path"]).read_bytes())) ==
            calico["sha256"], "Calico uncompressed byte evidence drift")
    import yaml  # The proposal path uses stdlib only.
    flux = (root / UP / "flux/install.yaml").read_text(encoding="utf-8")
    recipe = components["flux"]["export_recipe"]["components"]
    require("# Flux Version: " + components["flux"]["version"] in flux and
            "# Components: " + ",".join(recipe) in flux, "Flux version/export recipe drift")
    deployments = {d["metadata"]["name"] for d in yaml.safe_load_all(flux)
                   if isinstance(d, dict) and d.get("kind") == "Deployment"}
    require(deployments == set(recipe), "Flux deployments are not exactly the two controllers")
    cert = (root / UP / "cert-manager/cert-manager.yaml").read_text(encoding="utf-8")
    cert_images = re.findall(r"(?m)^\s*image:\s*['\"]?(quay\.io/jetstack/cert-manager-[^\s'\"]+)", cert)
    require(len(cert_images) == 3 and all(
            s.endswith(":" + components["cert-manager"]["version"]) for s in cert_images),
            "cert-manager vendored image version drift")
    metrics = (root / UP / "metrics-server/components.yaml").read_text(encoding="utf-8")
    require("image: registry.k8s.io/metrics-server/metrics-server:" +
            components["metrics-server"]["version"] in metrics, "metrics-server image drift")
    envoy = (root / UP / "envoy-gateway/install.yaml").read_text(encoding="utf-8")
    require("image: envoyproxy/gateway:" + components["envoy-gateway"]["version"] in envoy
            and components["envoy-gateway"]["gateway_api_crds_version"] in envoy,
            "Envoy/Gateway API bundle version drift")
    for crd in ("gatewayclasses", "gateways", "httproutes", "referencegrants"):
        require("name: " + crd + ".gateway.networking.k8s.io" in envoy,
                "required bundled CRD missing: " + crd)
    rows = apps.get("applications", [])
    require(isinstance(rows, list) and len(rows) == len(APPS) and
            {r["name"] for r in rows} == set(APPS), "application image coverage drift")
    for row in rows:
        name = row["name"]
        require(row["tag"] == components[name]["version"] and
                bool(re.fullmatch(r"sha256:[a-f0-9]{64}", row["digest"])) and
                row["image"].endswith("@" + row["digest"]), "app tag/digest drift: " + name)
        workload = (root / APPS[name]).read_text(encoding="utf-8")
        expected_name = "blackbox-exporter" if name == "blackbox" else name
        images = [c["image"] for d in yaml.safe_load_all(workload)
                  if isinstance(d, dict) and d.get("kind") == "Deployment" and
                  d.get("metadata", {}).get("name") == expected_name
                  for c in d["spec"]["template"]["spec"]["containers"]]
        require(images == [row["image"]], "app YAML/OCI digest mismatch: " + name)
    ansible = tools["ansible_core"]
    require(ansible["version"] == components["ansible-core"]["version"], "Ansible Core pin drift")
    for kind, suffix in (("source", ".tar.gz"), ("wheel", "-py3-none-any.whl")):
        filename = "ansible_core-" + ansible["version"] + suffix
        require(ansible[kind]["filename"] == filename and
                ansible[kind]["url"].endswith("/" + filename) and
                bool(re.fullmatch(r"[a-f0-9]{64}", ansible[kind]["sha256"])),
                "Ansible Core source/wheel byte evidence drift")
    require(digest((root / "platform/ansible/requirements.lock").read_bytes()) ==
            ansible["requirements_sha256"], "hash-locked Ansible dependencies differ")
    workflow = (root / ".github/workflows/ansible-iac.yml").read_text(encoding="utf-8")
    require("jq -er '.workflow_defaults.libvirt_reuse_revision' versions.lock.json" in workflow
            and data["workflow_defaults"]["libvirt_reuse_revision"] not in workflow,
            "libvirt reuse SHA is still hardcoded in the workflow")
    release = (root / ".github/workflows/release-candidate.yml").read_text(encoding="utf-8")
    require("release/version.json" in release and 'test "$version" = v0.2.0' not in release,
            "release tag duplicates version intent")
    return {"status": "pass", "components": len(components),
            "verified": ["vendor_checksums", "upstream_pins", "Calico_payload",
                         "Kubernetes_and_OCI", "Flux_export", "Envoy_CRD_bundle",
                         "application_image_digests", "Ansible_dependency_hash",
                         "workflow_defaults"]}


def check_pr_delta(root, data, sha):
    require(bool(re.fullmatch(r"[a-f0-9]{40}", sha)), "invalid PR base SHA")
    available = subprocess.run(["git", "cat-file", "-e", sha + "^{commit}"],
                               cwd=root, capture_output=True, check=False)
    require(available.returncode == 0, "PR base not present: check checkout fetch-depth")
    previous = subprocess.run(["git", "show", sha + ":versions.lock.json"],
                              cwd=root, capture_output=True, text=True, check=False)
    if previous.returncode != 0:
        return {"mode": "initial_migration", "changed": []}
    return {"mode": "version_delta",
            "changed": changed_components(json.loads(previous.stdout), data)}


def ordered_proposals(data, upstream):
    components = authority_schema(data)
    releases = {r.get("component"): r for r in upstream.get("releases", [])
                if isinstance(r, dict)}
    proposals = []
    for name in PRIORITY:
        row = releases.get(RELEASE_NAMES.get(name, name), {})
        candidate, current = row.get("candidate"), components[name]["version"]
        if not isinstance(candidate, str) or not re.fullmatch(r"v?[0-9][A-Za-z0-9.+-]*", candidate):
            continue
        if candidate.removeprefix("v") == current.removeprefix("v"):
            continue
        proposals.append({
            "component": name, "current": current, "candidate": candidate,
            "companions": components[name].get("companions", []),
            "constrains": components[name].get("constrains", []),
            "bundles": components[name].get("bundles", []),
            "compatibility_review_required": bool(
                components[name].get("companions") or components[name].get("constrains")
                or components[name].get("bundles")),
            "approved": False})
    return {"schema_version": 1, "mode": "read_only_proposal",
            "auto_upgrade": False, "max_components_per_candidate": 1,
            "preferred_next": proposals[0] if proposals else None,
            "ordered_candidates": proposals, "lookup_errors": upstream.get("errors", [])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base-sha", default="")
    parser.add_argument("--propose", type=Path)
    args = parser.parse_args()
    try:
        root = args.root.resolve()
        data = read_json(root, "versions.lock.json")
        if args.propose:
            report = ordered_proposals(data, json.loads(args.propose.read_text(encoding="utf-8")))
        else:
            report = verify(root, data)
            if args.base_sha:
                report["pr_diff"] = check_pr_delta(root, data, args.base_sha)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, gzip.BadGzipFile) as error:
        print("version authority: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
