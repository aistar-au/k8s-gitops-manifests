#!/usr/bin/env python3
"""Read-only validation of independently rendered Kustomize resources.

The CI shell owns Kustomize execution and its output files. This verifier never
starts a process, writes a file, contacts a cluster, or modifies repository data.
"""

import gzip
import hashlib
import ipaddress
import json
import pathlib
import re
import sys

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[2]
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def read_docs(path):
    return [d for d in yaml.load_all(path.read_bytes(), Loader=LOADER) if d is not None]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    matrix = read_docs(ROOT / "tests/kubernetes/roots.yaml")[0]
    paths = [r["path"] for r in matrix["roots"]]
    actual = sorted(str(p.parent.relative_to(ROOT)) for p in (ROOT / "kubernetes").rglob("kustomization.yaml"))
    components = matrix['components']
    combined = ROOT / 'kubernetes/examples/retained'
    included = read_docs(combined / 'kustomization.yaml')[0]['components']
    require(sorted(components) == sorted(str((combined / name).resolve().relative_to(ROOT)) for name in included),
            'the combined fixture must consume every named component')
    require(sorted(paths + components) == actual, "root inventory must cover every Kubernetes Kustomization exactly once")
    if sys.argv[1:] == ["--list-roots"]:
        print("\n".join(paths))
        return
    require(len(sys.argv) == 2, "usage: validate.py RENDERED_DIRECTORY | --list-roots")
    directory = pathlib.Path(sys.argv[1])
    roots = {}
    for path in paths:
        rendered = directory / (path.replace("/", "__") + ".yaml")
        roots[path] = read_docs(rendered)
        require(roots[path], f"empty rendered root: {path}")
        for d in roots[path]:
            require(isinstance(d, dict) and all(k in d for k in ("apiVersion", "kind", "metadata")), f"invalid resource in {path}")
            require(d["kind"] not in {"Ingress", "IngressClass", "HelmRelease", "HelmRepository", "HelmChart"}, f"retired/unsupported resource in {path}: {d['kind']}")
            require("helm.toolkit.fluxcd.io/" not in d["apiVersion"], f"Helm controller resource in {path}")
        if "/controllers" not in path and path != "kubernetes/examples/all":
            require(not any(d["kind"] == "Secret" for d in roots[path]), f"committed Secret in {path}")
            require(not re.search(r"\$\{[A-Z_]|@[A-Z_]+@", rendered.read_text()), f"unresolved example input in {path}")

    retained = roots['kubernetes/examples/retained']
    names = {(doc['kind'], doc['metadata']['name']) for doc in retained}
    require(len(names) == len(retained) == 13, 'ambiguous combined manifest ownership')
    for suffix in ('claim', 'consumer', 'volume'):
        for kind in ('ValidatingAdmissionPolicy', 'ValidatingAdmissionPolicyBinding'):
            require((kind, 'acv-retained-' + suffix) in names, 'retained admission layer missing')
    cert = next(doc['spec'] for doc in retained if doc['kind'] == 'Certificate')
    require(cert['issuerRef']['name'] == 'application-ca-issuer' and cert['privateKey']['rotationPolicy'] == 'Always',
            'unexpected internal issuer or key rotation')
    for route in (doc['spec'] for doc in retained if doc['kind'] == 'HTTPRoute'):
        require(set(route['hostnames']) <= set(cert['dnsNames']), 'route lacks a certificate SAN')

    lock = json.loads((ROOT / "kvm/releases.lock.json").read_text())
    calico_pin, = lock["calico"].values()
    calico_pin = calico_pin["calico"]
    calico_bytes = gzip.decompress((ROOT / calico_pin["repo_path"]).read_bytes())
    require(hashlib.sha256(calico_bytes).hexdigest() == calico_pin["sha256"], "native Calico digest mismatch")
    calico = [d for d in yaml.load_all(calico_bytes, Loader=LOADER) if d]

    scopes, versions = {}, set()
    combined = [("native-calico-bootstrap", calico)] + [(p, roots[p]) for p in matrix["independent_stages"]]
    cluster_kinds = {"Namespace", "Node", "PersistentVolume", "CustomResourceDefinition", "ClusterRole", "ClusterRoleBinding", "StorageClass", "IngressClass", "PriorityClass", "APIService", "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "RuntimeClass", "CSIDriver", "CSINode", "VolumeAttachment", "GatewayClass"}
    for _, docs in combined:
        for d in docs:
            if d["kind"] == "CustomResourceDefinition":
                spec = d["spec"]
                scopes[spec["group"], spec["names"]["kind"]] = spec["scope"]
                versions.update((spec["group"] + "/" + v["name"], spec["names"]["kind"]) for v in spec["versions"] if v["served"])

    inventory = {}
    # Calico owns kube-system controller resources separately. Check duplicate
    # ownership across the proposed Flux/bootstrap roots as well as its CRDs.
    for owner, docs in combined:
        for d in docs:
            group = d["apiVersion"].split("/")[0] if "/" in d["apiVersion"] else ""
            kind, meta = d["kind"], d["metadata"]
            scope = scopes.get((group, kind), "Cluster" if kind in cluster_kinds else "Namespaced")
            key = group, kind, "" if scope == "Cluster" else meta.get("namespace", "default"), meta["name"]
            require(key not in inventory, f"duplicate resource ownership {key}: {inventory.get(key)}, {owner}")
            inventory[key] = owner

    stack = roots["kubernetes/examples/all"]
    native_groups = {
        '',
        'admissionregistration.k8s.io',
        'apiextensions.k8s.io',
        'apiregistration.k8s.io',
        'apps',
        'autoscaling',
        'batch',
        'certificates.k8s.io',
        'coordination.k8s.io',
        'discovery.k8s.io',
        'flowcontrol.apiserver.k8s.io',
        'networking.k8s.io',
        'node.k8s.io',
        'policy',
        'rbac.authorization.k8s.io',
        'scheduling.k8s.io',
        'storage.k8s.io',
    }
    for d in stack:
        api = d["apiVersion"]
        group = api.split("/")[0] if "/" in api else ""
        if group not in native_groups:
            require((api, d["kind"]) in versions, f"custom API not served by vendored CRD: {api}/{d['kind']}")
    lookup = {(d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]): d for d in stack}
    namespaces = {d["metadata"]["name"]: d for d in stack if d["kind"] == "Namespace"}
    first_party = roots["kubernetes/apps"] + roots["kubernetes/gateway"] + roots["kubernetes/config"] + roots["kubernetes/domains"]
    for d in first_party:
        ns = d["metadata"].get("namespace")
        require(ns is None or ns in namespaces, f"undeclared namespace for {d['kind']}/{d['metadata']['name']}")

    gateway = lookup["Gateway", "envoy-gateway-system", "kit-public"]
    listeners = {l["name"]: l for l in gateway["spec"]["listeners"]}
    secret_names = {d["spec"]["secretName"] for d in roots["kubernetes/domains"]}
    grant = lookup["ReferenceGrant", "kit-certificates", "kit-gateway-tls"]["spec"]
    require(grant["from"] == [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": "envoy-gateway-system"}], "TLS reference grant exceeds expected Gateway namespace")
    require({t["name"] for t in grant["to"]} == secret_names and all(t["group"] == "" and t["kind"] == "Secret" for t in grant["to"]), "TLS grant does not match certificate inventory")
    for listener in listeners.values():
        for ref in listener.get("tls", {}).get("certificateRefs", []):
            require(ref["namespace"] == "kit-certificates" and ref["name"] in secret_names, "Gateway has an unowned TLS reference")

    deployments = roots["kubernetes/apps"]
    deployments = [d for d in deployments if d["kind"] == "Deployment"]
    services = {(d["metadata"]["namespace"], d["metadata"]["name"]): d for d in roots["kubernetes/apps"] if d["kind"] == "Service"}
    for (namespace, name), service in services.items():
        selector = service["spec"]["selector"]
        matches = [d for d in deployments if d["metadata"]["namespace"] == namespace and all(d["spec"]["template"]["metadata"]["labels"].get(k) == v for k, v in selector.items())]
        require(matches, f"Service has no selected Deployment: {namespace}/{name}")
        for port in service["spec"]["ports"]:
            target = port.get("targetPort", port["port"])
            require(any(target in (p.get("name"), p["containerPort"]) for d in matches for c in d["spec"]["template"]["spec"]["containers"] for p in c.get("ports", [])), f"Service port has no container target: {namespace}/{name}")

    routes = [d for d in roots["kubernetes/apps/routes"] if d["kind"] == "HTTPRoute"]
    require(len(routes) == 8, "all four application routes and redirects must be present")
    for route in routes:
        ns = route["metadata"]["namespace"]
        require(namespaces[ns]["metadata"]["labels"].get("gitops-kit.example/route-access") == "enabled", f"namespace not admitted to Gateway: {ns}")
        for ref in route["spec"]["parentRefs"]:
            require(ref["name"] == "kit-public" and ref["namespace"] == "envoy-gateway-system" and ref["sectionName"] in listeners, "unknown Gateway parent/listener")
            listener = listeners[ref["sectionName"]]
            suffix = listener.get("hostname", "").removeprefix("*")
            require(not suffix or any(h.endswith(suffix) for h in route["spec"]["hostnames"]), "route hostnames do not intersect listener")
        for rule in route["spec"]["rules"]:
            for ref in rule.get("backendRefs", []):
                key = ref.get("namespace", ns), ref["name"]
                require(key in services, f"missing route backend Service: {key}")
                require(ref["port"] in [p["port"] for p in services[key]["spec"]["ports"]], f"missing route backend port: {key}")

    pvs = {d["metadata"]["name"]: d for d in roots["kubernetes/apps/storage"] if d["kind"] == "PersistentVolume"}
    claims = {d["metadata"]["name"]: d for d in roots["kubernetes/apps/storage"] if d["kind"] == "PersistentVolumeClaim"}
    for name, claim in claims.items():
        pv = pvs[claim["spec"]["volumeName"]]["spec"]
        require(pv["claimRef"] == {"namespace": "kit-apps", "name": name}, f"PV claim binding mismatch: {name}")
        require(pv["persistentVolumeReclaimPolicy"] == "Retain", f"unsafe example reclaim policy: {name}")
        require(ipaddress.ip_address(pv["nfs"]["server"]) in ipaddress.ip_network("192.0.2.0/24"), f"non-documentation NFS address: {name}")
        require(pv["accessModes"] == claim["spec"]["accessModes"], f"PV/PVC access mismatch: {name}")
    require(pvs["kit-media-library"]["spec"]["nfs"]["readOnly"] is True, "media library must remain read-only")
    require(len({p["spec"]["nfs"]["path"] for p in pvs.values()}) == len(pvs), "read-only and writable NFS data sets must use distinct exports")

    image_lock = json.loads((ROOT / "kubernetes/images.lock.json").read_text())
    allowed_images = {p["image"] for p in image_lock["applications"]} | {image_lock["retained_media"]["image"]}
    seen_images = set()
    for d in deployments:
        pod = d["spec"]["template"]["spec"]
        require("hostNetwork" not in pod and not any("hostPath" in v for v in pod.get("volumes", [])), "application example must not own host networking or host paths")
        for c in pod["containers"] + pod.get("initContainers", []):
            require(re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", c["image"]) is not None and c["image"] in allowed_images, f"unverified application image: {c['image']}")
            seen_images.add(c["image"])
        for volume in pod.get("volumes", []):
            if "persistentVolumeClaim" in volume:
                require(volume["persistentVolumeClaim"]["claimName"] in claims, "unknown application PVC")
                if volume["persistentVolumeClaim"]["claimName"] == "media-library":
                    require(volume["persistentVolumeClaim"].get("readOnly") is True, "application requests writable media library")
    require(seen_images == allowed_images, "application image inventory is incomplete or stale")

    proxy = lookup["EnvoyProxy", "envoy-gateway-system", "kit-proxy"]["spec"]["provider"]["kubernetes"]
    vip, = json.loads(proxy["envoyService"]["annotations"]["projectcalico.org/loadBalancerIPs"])
    require(proxy["envoyService"]["externalTrafficPolicy"] == "Local", "Envoy must preserve node-local endpoint eligibility")
    require(proxy["envoyDeployment"]["replicas"] == 2, "routed example requires two proxy replicas")
    require(lookup["IPPool", "", "gateway-vip"]["spec"]["cidr"] == vip + "/32", "Calico pool and Envoy requested VIP disagree")
    require(lookup["BGPConfiguration", "", "default"]["spec"]["serviceLoadBalancerIPs"] == [{"cidr": vip + "/32"}], "BGP advertised prefix and Envoy requested VIP disagree")

    flux = roots["kubernetes/flux"]
    source, = [d for d in flux if d["kind"] == "GitRepository"]
    require(source["spec"]["suspend"] is True and "secretRef" not in source["spec"], "public source example must remain suspended and credential-free")
    stages = {d["metadata"]["name"]: d for d in flux if d["kind"] == "Kustomization"}
    expected = ["kit-namespaces", "kit-controllers", "kit-config", "kit-domains", "kit-gateway", "kit-apps"]
    require(set(stages) == set(expected), "Flux stage inventory changed without dependency review")
    for i, name in enumerate(expected):
        spec = stages[name]["spec"]
        require(spec["suspend"] and spec["prune"] and spec["wait"], f"unreviewed Flux ownership mode: {name}")
        require([d["name"] for d in spec.get("dependsOn", [])] == expected[max(0, i - 1):i], f"Flux stage dependency mismatch: {name}")
        require(spec["path"].removeprefix("./") in paths, f"unknown Flux path: {name}")
    print(f"PASS: {len(paths)} rendered roots; {len(inventory)} distinct bootstrap/stage resources; {len(routes)} routes; {len(seen_images)} pinned application images")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, StopIteration, yaml.YAMLError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
