"""Prepare private operator inputs without activating a profile or signing authority."""
import copy
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path

import yaml

from admission import CONFIG, STATE_ROOT, Refusal, check, checked_id, digest, expiry, load_intent, private_json, receipt, sha, source_digest
from configuration import bootstrap_policy
from discover import (GIB, PROFILE, PROFILE_NAME, ROOT, STATE, UniqueLoader,
                      check_private_dir, declared_host_observations, internal_zone, load_profile,
                      profile_workspace, tilde_path, trusted_file)
from install_envelope import envelope_request, extend_binding, prerequisite_binding
from placement import (candidate_names, deployment_limits, lan_topology, node_identity,
                       pool_path, proposal_pool, proposal_networks)

def proposal_identity(policy, machine_id):
    """Draft identity only; never rename an enrolled installation."""
    check(isinstance(machine_id, str) and len(machine_id) == 32
          and all(c in "0123456789abcdef" for c in machine_id),
          "missing authenticated physical machine identity")
    installation = checked_id(policy.get("installation", "site-" + digest(machine_id)[:12]))
    if lan_topology(policy):
        layout = copy.deepcopy(policy["layout"]) if "layout" in policy else {
            "debian": candidate_names(policy, installation), "tart": installation[:32] + "-tart"}
    else:
        layout = copy.deepcopy(policy.get("layout", {
            "debian": [installation + "-a", installation + "-b"],
            "tart": installation + "-tart",
        }))
    deployment_limits({**bootstrap_policy(), **policy, "layout": layout})
    names = [checked_id(name) for name in [*layout["debian"], layout["tart"]]]
    check(len(set(names)) == len(names), "duplicate proposed cluster identity")
    return installation, layout


def proposal_effects(required, api_dns=False):
    """Request only effects needed by the selected adapter capabilities."""
    effects = ["discover", "prerequisites", "bridge", "pool", "vm", "kubernetes", "guest-ssh"]
    if set(required) & {"apps", "public_tls", "ingress_ha", "storage_replica_ro"}:
        # The current site adapter applies storage, TLS and ingress together.
        effects.extend(("storage", "tls", "ingress"))
    if "ingress_ha" in required:
        effects.append("vip-drill")
    if "gitops" in required:
        effects.append("gitops")
    if api_dns:
        effects.append("lan-dns")
    return effects


def proposal_routes(debian, lan):
    record = debian.get("linux", {}).get("routes", {})
    check(record.get("rc") == 0, "authenticated route observations unavailable", "AMBIGUOUS_STATE")
    try:
        rows = json.loads(record["stdout"])
        check(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
              "unexpected route observation shape", "AMBIGUOUS_STATE")
        return sorted({str(ipaddress.IPv4Network(lan["cidr"], strict=False)),
                       *(str(ipaddress.IPv4Network(row["dst"], strict=False)) for row in rows
                         if row.get("dst") not in {None, "default"} and ":" not in row["dst"])})
    except (ValueError, TypeError, KeyError) as exc:
        raise Refusal("AMBIGUOUS_STATE", "invalid authenticated IPv4 route observations") from exc


def review_directory():
    return (STATE.parent if PROFILE_NAME else STATE_ROOT) / "operator-review"


def capacity_selected(profile):
    low, high = profile["policy"]["limits"]["clusters"]
    return low != high and profile["policy"].get("unattended") is True and "api_dns" in profile.get("network", {})


def prepare_review(profile, report, package_observation=None):
    networkd = report["networkd_preflight"]
    directory = review_directory()
    if directory.exists() or directory.is_symlink():
        check_private_dir(directory)
    files = {}
    plan = networkd["candidate"]
    controller, debian = declared_host_observations(profile, report["observations"])
    target = directory / "homelab.deployment.proposed.yaml"
    draft = None
    if target.exists() or target.is_symlink():
        trusted_file(str(target), secret=True)
        draft = yaml.load(target.read_text(encoding="utf-8"), Loader=UniqueLoader)
        check(isinstance(draft, dict) and isinstance(draft.get("policy"), dict),
              "saved proposal policy is unavailable", "APPROVAL_REQUIRED")
    policy = copy.deepcopy(profile["policy"])
    if capacity_selected(profile):
        forecast = report.get("plan_preview", {})
        check(bool(forecast.get("clusters")), forecast.get("reason", "measured Debian capacity is required"),
              forecast.get("refusal_class", "CAPACITY_SHORTFALL"))
        count = len(draft["policy"]["layout"]["debian"]) if draft else len(forecast["clusters"])
        check(max(1, policy["limits"]["clusters"][0] - 1) <= count <= len(forecast["clusters"]),
              "the reviewed cluster count exceeds current capacity", "CAPACITY_SHORTFALL")
        policy["layout"]["debian"] = policy["layout"]["debian"][:count]
        policy["limits"]["clusters"] = [count + 1, count + 1]
    if draft:
        # Keep the original planned count if new observations leave additional capacity.
        check(all(draft["policy"].get(key) == value for key, value in policy.items()),
              "saved proposal differs from canonical policy; retain it for separate review",
              "APPROVAL_REQUIRED")
    else:
        policy.setdefault("guest_image", "ubuntu")
        draft = {**copy.deepcopy(profile), "policy": policy}
        site, layout = proposal_identity(draft["policy"], debian["machine_id"])
        draft["policy"].update(installation=site, layout=layout)
        deployment_limits(draft["policy"])
        for host in draft["hosts"]:
            if host["address"] == "self":
                host["authorize"] = ["discover", "verify-lan"]
            else:
                host["authorize"] = proposal_effects(draft["policy"]["require"], "api_dns" in draft.get("network", {}))
        installation = STATE_ROOT / "installations" / site
        network = draft.setdefault("network", {})
        if zone := internal_zone(network):
            network["internal_zone"] = zone
        network.setdefault("lan", plan["lan"])
        network["storage_pool"] = proposal_pool(network, site, debian["mounts"])
        network["clusters"] = proposal_networks(draft["policy"], network.get("clusters", {}), layout,
                                               proposal_routes(debian, plan["lan"]))
        refs = draft.setdefault("refs", {})
        refs["installation_envelope"] = tilde_path(installation / "installation-envelope-request.json")
        refs.setdefault("lan", tilde_path(CONFIG / "lan-provider.json"))
        files[str(target)] = "# Proposed scopes for operator review. The canonical profile grants live consent.\n" + yaml.safe_dump(draft, sort_keys=False)
    load_intent(draft)
    deployment_limits(draft["policy"])
    site, layout = proposal_identity(draft["policy"], debian["machine_id"])
    names = layout["debian"]
    installation = STATE_ROOT / "installations" / site
    check(Path(draft["refs"]["installation_envelope"]).expanduser() == installation / "installation-envelope-request.json",
          "review request path differs from proposed installation", "APPROVAL_REQUIRED")
    pool = pool_path(draft["network"]["storage_pool"])
    mount = next((m for m in debian["mounts"] if m["mount"] == pool["filesystem"]
                  and m["device"] == pool["source"]), None)
    proposals = [node_identity(site, cluster, role, index) for cluster in names
                 for role, index in [("control-plane", 1)] + [("worker", i) for i in
                     range(1, draft["policy"]["limits"]["workers_per_cluster"][1] + 1)]]
    files[str(directory / "dhcp-provider-request.json")] = {
        "observed_host": {"mac": plan["lan"]["mac"], "address": plan["lan"]["dhcp_cidr"].split("/")[0]},
        "network": plan["lan"]["cidr"], "provider": plan["lan"]["server"], "status": "NOT_TESTED",
        "provisional_guest_candidates": proposals,
    }
    tart = controller["mac"].get("tart_inventory") or controller["linux"].get("tart_inventory", {})
    catalog = [entry["Name"] for entry in json.loads(tart["stdout"])] if tart.get("rc") == 0 else []
    saved = directory / "host-package-candidate.json"
    if package_observation is None and saved.exists():
        package_observation = {"host": private_json(saved)}
    packages = (package_observation or {}).get("host", {}).get("packages", {})
    authorization = installation / "installation-envelope-request.json"
    directories = [str(directory)]
    if packages:
        host_packages = package_observation["host"]
        files[str(saved)] = host_packages
        locks = {name: json.loads((ROOT / f"kvm/{name}.lock.json").read_bytes()) for name in ("toolchain", "releases")}
        source = source_digest()
        candidate = envelope_request(draft, debian["machine_id"], source, locks, host_packages)
        if installation.exists() or installation.is_symlink():
            check_private_dir(installation)
        directories.append(str(installation))
        cache = installation / "host-packages.json"
        existing = private_json(cache) if cache.exists() or cache.is_symlink() else None
        if existing is None:
            files[str(cache)] = host_packages
        signature = authorization.with_suffix(".json.sig")
        if existing in (None, host_packages) and not (signature.exists() or signature.is_symlink()):
            now = dt.datetime.now(dt.timezone.utc)
            previous = private_json(authorization) if authorization.exists() or authorization.is_symlink() else {}
            if (previous.get("scope") != candidate["scope"] or previous.get("effects") != candidate["effects"]
                    or expiry(previous["expires"]) <= now):
                files[str(authorization)] = candidate
            files[str(directory / "activation-base.json")] = {"profile_sha256": digest(profile), "candidate_sha256": digest(draft)}
    occupied = ", ".join(sorted(catalog)) if tart.get("rc") == 0 else "inventory unavailable"
    package_text = "\n".join(f"- {name}={value['version']}" for name, value in sorted(packages.items()))
    storage_text = (f"{mount['size_available'] / GIB:.1f} GiB previously observed at {mount['device']}"
                    if mount else "mount not yet observed")
    body = f"""# Operator review for {site}

## Prepared controller evidence

- Draft profile at {tilde_path(target)} with {len(names)} proposed Debian cluster candidates and the existing Tart reservation.
- Rendered bridge files in the discovery report under `networkd_preflight.candidate`. Attach {plan['lan']['uplink']} with MAC {plan['lan']['mac']} to br-lan. Preserve DHCP address {plan['lan']['dhcp_cidr']}, secondary addresses {', '.join(plan['lan']['static'])}, gateway {plan['lan']['gateway']} and DNS.
- Proposed directory pool {pool['path']} with a {pool['reserve_gib']} GiB reserve and {storage_text}. Pool admission checks the mount, free space and both libvirt inventories.
- The recorded Tart guests are {occupied}. The solver counts observed guests before Debian allocation.
- Provider request at {tilde_path(directory / 'dhcp-provider-request.json')}. Its {len(proposals)} guest MACs describe the possible layout. The concrete plan identifies the exact subset to reserve.

## Requested effects

Install the pinned Debian prerequisites, stage dormant ifupdown2 and enable the libvirt sockets with KVM access for libvirt-qemu. Arm the local timer and boot rollback before the one-uplink networkd handoff. Create the approved pool and guests, enroll SSH and bootstrap the selected Kubernetes clusters. Requested capabilities: {", ".join(draft["policy"]["require"])}. Apply site configuration and perform the scoped VIP drill only under the corresponding reviewed authority.

### Host package candidates

{package_text or "The controller will publish the closure after native APT simulation verifies the pinned snapshot records."}

## Operator inputs

1. Review the proposed CIDRs, names and package closure. New cluster CIDRs are candidates from canonical network pools and observed routes. Existing Tart CIDRs are explicit recorded configuration. Final admission checks live routes and libvirt networks.
2. Review the enrolled signing principal and existing Debian privilege. The bridge uses its host-local rollback timer. Ansible uses an approved guest identity when available and otherwise generates an installation-scoped key under guest SSH enrollment authority.
3. Ordinary guest DHCP is verified against authenticated guest leases. A separately reviewed site operation supplies service VIP exclusion and any production TLS recovery evidence after the Kubernetes clusters pass verification and a zero-effect infrastructure repeat.

The provider and recovery records have independent evidence signatures. Signing the installation envelope approves activation of this exact draft and the bounded deployment effects above. Run the selected setup command from the Ansible worktree. The controller saves the current profile byte for byte, activates the approved candidate and uses the same command for reconciliation and resumption.

    ssh-keygen -Y sign -f "$APPROVAL_SIGNER" -n homelab-deploy "{tilde_path(installation / 'installation-envelope-request.json')}"
    {profile_workspace()["command"]}
"""
    destination = directory / "operator-review.md"
    files[str(destination)] = body
    return {"path": str(destination), "directories": directories, "files": files, "draft": str(target)}


def admit_review(current, *, observations=()):
    directory = review_directory()
    target = directory / "homelab.deployment.proposed.yaml"
    if not target.exists() and not target.is_symlink():
        return None
    check_private_dir(directory)
    active, first = load_profile()
    if not first and "installation" in active["policy"]:
        return None
    target = trusted_file(str(target), secret=True)
    with open(target, encoding="utf-8", newline="") as draft:
        content = draft.read()
    candidate = yaml.load(content, Loader=UniqueLoader)
    load_intent(candidate)
    site = checked_id(candidate["policy"]["installation"])
    installation = STATE_ROOT / "installations" / site
    request = installation / "installation-envelope-request.json"
    from operational_authority import enabled, prepare_bootstrap
    signature = request.with_name(request.name + ".sig")
    automated = not signature.exists() and enabled(site, active)
    if not signature.exists() and (not automated or not request.exists()):
        return None
    check_private_dir(installation)
    facts = private_json(STATE / "discovery.json")
    if capacity_selected(current):
        check(len(facts.get("plan_preview", {}).get("clusters", [])) >= len(candidate["policy"]["layout"]["debian"]),
              "the reviewed cluster count exceeds current capacity", "CAPACITY_SHORTFALL")
    _, debian = declared_host_observations(candidate, facts["observations"])
    previous = private_json(directory / "activation-base.json")
    check(not first and digest(active) == previous["profile_sha256"] and active == current
          and digest(candidate) == previous["candidate_sha256"]
          and Path(candidate["refs"]["installation_envelope"]).expanduser() == request,
          "activation inputs differ from the reviewed profile", "APPROVAL_REQUIRED")
    packages = private_json(installation / "host-packages.json")
    locks = {name: json.loads((ROOT / f"kvm/{name}.lock.json").read_bytes()) for name in ("toolchain", "releases")}
    source = source_digest()
    expected = envelope_request(candidate, debian["machine_id"], source, locks, packages)
    signing = None
    if automated:
        declared = {h["id"]: h for h in active["hosts"]}
        check(all(h["id"] in declared and set(h["authorize"]) <= set(declared[h["id"]]["authorize"])
                  and h.get("wipe") == declared[h["id"]].get("wipe") == []
                  and h["address"] == declared[h["id"]]["address"]
                  and h.get("transport") == declared[h["id"]].get("transport")
                  for h in candidate["hosts"]),
              "canonical unattended profile lacks explicit host effects", "APPROVAL_REQUIRED")
        host = next((h for h in candidate["hosts"] if h["address"] != "self"), None)
        _, live = declared_host_observations(candidate, observations)
        current_host = next(h for h in current["hosts"] if h["id"] == host["id"])
        check(all(current_host[k] == host[k] for k in ("address", "transport"))
              and live["machine_id"] == debian["machine_id"]
              and live["distribution"] == "Debian" and live["distribution_major_version"] == "13"
              and live["architecture"] == "x86_64" and live["kvm"].get("ischr"),
              "bootstrap host observation differs from reviewed machine", "OWNERSHIP_PROTECTED")
        signing = prepare_bootstrap(request, expected, active, installation)
        check(signing, "unattended owner delegation is unavailable", "APPROVAL_REQUIRED")
        document = sha(request.read_bytes())
    else:
        binding = prerequisite_binding(candidate, debian["machine_id"], source, locks, packages)
        authority, document = receipt(str(request), extend_binding(binding, expected["scope"], "prerequisites"), ["prerequisites"])
        check(sorted(authority["effects"]) == expected["effects"], "activation requires the reviewed deployment effect set",
              "APPROVAL_REQUIRED")
    return {"profile": candidate, "canonical": str(PROFILE), "canonical_sha256": sha(PROFILE.read_bytes()),
            "candidate": str(target), "candidate_sha256": sha(content.encode()),
            "candidate_sha1": hashlib.sha1(content.encode()).hexdigest(),
            "backup": str(installation / f"pre-activation-{document[:16]}.yaml"), "signing": signing}

def observe_packages(profile, report):
    from package_plan import package_plan

    _, host = declared_host_observations(profile, report["observations"])
    saved = review_directory() / "host-package-candidate.json"
    if saved.exists():
        return {"host": private_json(saved)}
    if not host.get("package_plan"):
        return None
    from libvirt_contract import host_package_roots
    locks = json.loads((ROOT / "kvm/toolchain.lock.json").read_bytes())
    return {"host": package_plan(host["package_plan"], locks['debian_kvm']["snapshot"], host_package_roots(locks))}
