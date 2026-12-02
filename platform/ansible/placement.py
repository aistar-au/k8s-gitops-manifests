"""Deterministic allocation against observed and reserved resources."""
import copy
import datetime as dt
import math
import ipaddress
from itertools import product
import re
import uuid
from pathlib import PurePosixPath

from admission import Refusal, check, checked_id, digest, fields, owned_values, private_json
from configuration import (DEFAULT_PROFILES, MINIMUM_MEMORY, MEMORY_INCREMENT_MIB, RESOURCES, WORKLOAD_BASELINE,
                           guest_image_policy, resource_policy, topology_limits, validate_profile_shape, validated_profiles)
from discover import GIB
from estate import linux_json, same_node

MIB = 1024**2
ALGORITHM = 5


def target_nodes(nodes, changes, *, worker_floor=None):
    """Resource changes cannot change membership or any non-memory field."""
    by_name = {n["name"]: n for n in nodes}
    check(len(by_name) == len(nodes) and bool(changes), "invalid memory change membership")
    targets = {name: dict(node) for name, node in by_name.items()}
    seen = set()
    for change in changes:
        name = change["name"]
        check(name in by_name and name not in seen, "duplicate or unknown memory target", "OWNERSHIP_PROTECTED")
        node = by_name[name]
        check(set(change) == {"name", "uuid", "cluster", "before_memory_mib", "after_memory_mib"}
              and change["uuid"] == node["uuid"] and change["cluster"] == node["cluster"]
              and type(change["before_memory_mib"]) is int and change["before_memory_mib"] == node["memory_mib"]
              and type(change["after_memory_mib"]) is int
              and (change["after_memory_mib"] > node["memory_mib"] if worker_floor is None else
                   node["role"] == "worker" and change["after_memory_mib"] == worker_floor < node["memory_mib"]),
              "memory change differs from immutable guest identity or is outside the permitted sizing direction", "OWNERSHIP_PROTECTED")
        targets[name]["memory_mib"] = change["after_memory_mib"]
        seen.add(name)
    return [targets[n["name"]] for n in nodes]


def worker_retire_changes(nodes, targets):
    per_cluster = targets.get("per_cluster")
    if per_cluster is None:
        return []
    controls = {n["cluster"]: n["name"] for n in nodes if n["role"] == "control-plane"}
    retire = []
    for node in nodes:
        if node["role"] != "worker":
            continue
        prefix = node["cluster"] + "-w"
        ordinal = int(node["name"][len(prefix):])
        if ordinal > per_cluster:
            retire.append({"name": node["name"], "uuid": node["uuid"], "cluster": node["cluster"],
                           "control_plane": controls[node["cluster"]], "role": "worker",
                           "before_memory_mib": node["memory_mib"], "before_vcpus": node["vcpus"]})
    return retire


def worker_growth_changes(nodes, targets):
    retired = {r["name"] for r in worker_retire_changes(nodes, targets)}
    changes = {}
    for node in nodes:
        if node["role"] != "worker" or node["name"] in retired:
            continue
        memory = max(node["memory_mib"], targets.get("memory_mib", 0))
        vcpus = max(node["vcpus"], targets.get("vcpus", 0))
        if memory == node["memory_mib"] and vcpus == node["vcpus"]:
            continue
        row = {k: node[k] for k in ("name", "uuid", "cluster")}
        row.update(before_memory_mib=node["memory_mib"], after_memory_mib=memory)
        if vcpus != node["vcpus"]:
            row.update(before_vcpus=node["vcpus"], after_vcpus=vcpus)
        changes[node["name"]] = row
    return changes


def compact_targets(nodes, resizes, worker_floor, *, growth=None, retires=()):
    check(all(r['role'] == 'worker' and r['mode'] == 'serial-cold-restart'
              and r['control_plane_api_outage'] is False and r['guest_stop_start_required'] is True
              and r['workload_disruption_possible'] is True for r in resizes),
          'memory reconciliation requires exact serial worker-only targets', 'APPROVAL_REQUIRED')
    fields = ('name', 'uuid', 'cluster', 'before_memory_mib', 'after_memory_mib', 'before_vcpus', 'after_vcpus')
    changes = [{k: r[k] for k in fields if k in r} for r in resizes]
    if growth:
        expected_retires = worker_retire_changes(nodes, growth)
        expected = worker_growth_changes(nodes, growth)
        check(list(retires) == expected_retires and changes == list(expected.values())
              and bool(expected_retires or changes),
              'reconcile targets differ from the reviewed worker count and resource targets', 'APPROVAL_REQUIRED')
        retired_names = {r['name'] for r in expected_retires}
        return [{**n, **{key.removeprefix('after_'): value for key, value in expected.get(n['name'], {}).items()
                         if key.startswith('after_')}} for n in nodes if n['name'] not in retired_names]
    check(not retires, 'worker retirement requires reviewed reconcile.yaml targets', 'APPROVAL_REQUIRED')
    return target_nodes(nodes, changes, worker_floor=worker_floor)


def namespace(site):
    return uuid.uuid5(uuid.NAMESPACE_DNS, "homelab.local/" + site)


def node_identity(installation, cluster, role, ordinal):
    suffix = "cp" if role == "control-plane" else f"w{ordinal}"
    name = f"{cluster}-{suffix}"
    check(len(name) <= 63, "node name exceeds DNS label length")
    key = uuid.uuid5(namespace(installation), name)
    return {"name": name, "uuid": str(key), "mac": "52:54:00:" + ":".join(f"{b:02x}" for b in key.bytes[:3]),
            "cluster": cluster, "role": role}


def validate_networks(payload, names, observed_networks):
    fields(payload, names)
    seen = [(ipaddress.ip_network(cidr, strict=False), "observed LAN/libvirt route") for cidr in observed_networks]
    for name in names:
        pair = fields(payload[name], {"pods", "services"})
        for kind, cidr in pair.items():
            net = ipaddress.IPv4Network(cidr)
            check(net.is_private and 16 <= net.prefixlen <= 24,
                  "each Pod and Service network needs a private non-overlapping /16 to /24")
            check(not any(net.overlaps(other) for other, _ in seen if other.version == 4),
                  f"overlapping network for {name} {kind}", "NETWORK_DRIFT")
            seen.append((net, name))


def network_pools(policy):
    """Normalize candidate IPv4 pools; existing assignments need not lie in them."""
    if "network_pools" not in policy:
        return None
    supplied = fields(policy["network_pools"], {"pods", "services"})
    result = {}
    private = [ipaddress.IPv4Network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    for kind, value in supplied.items():
        fields(value, {"cidr", "prefix_length"})
        check(isinstance(value["cidr"], str), "network pool CIDR must be text")
        try:
            parent = ipaddress.IPv4Network(value["cidr"])
        except ValueError as exc:
            raise Refusal("INVALID_ADMISSION", "invalid IPv4 allocation pool") from exc
        prefix = value["prefix_length"]
        check(any(parent.subnet_of(net) for net in private) and type(prefix) is int
              and max(16, parent.prefixlen) <= prefix <= 24,
              "network pools must be RFC1918 with allocation prefixes /16 to /24")
        result[kind] = (parent, prefix)
    check(not result["pods"][0].overlaps(result["services"][0]), "Pod and Service allocation pools overlap")
    return result


def proposal_networks(policy, existing, layout, observed):
    """Allocate provisional new cluster CIDRs; never guess reserved Tart CIDRs."""
    names = [*layout["debian"], layout["tart"]]
    check(isinstance(existing, dict) and set(existing) <= set(names), "unexpected cluster network identity")
    check(layout["tart"] in existing or lan_topology(policy),
          "existing Tart pod and service CIDRs must be recorded from verified configuration",
          "AMBIGUOUS_STATE")
    if layout["tart"] not in existing:
        list.remove(names, layout["tart"])
    result = copy.deepcopy(existing)
    validate_networks(result, list(result), observed)
    pools = network_pools(policy)
    if set(result) != set(names):
        check(pools is not None, "missing canonical policy.network_pools for new cluster allocation")
    used = [ipaddress.ip_network(cidr, strict=False) for cidr in observed]
    used.extend(ipaddress.IPv4Network(cidr) for pair in result.values() for cidr in pair.values())
    for name in layout["debian"]:
        if name in result:
            continue
        pair = {}
        for kind in ("pods", "services"):
            parent, prefix = pools[kind]
            candidate = next((net for net in parent.subnets(new_prefix=prefix)
                              if not any(other.version == 4 and net.overlaps(other) for other in used)), None)
            check(candidate is not None, "configured network pool has no non-overlapping candidate", "CAPACITY_SHORTFALL")
            pair[kind] = str(candidate)
            used.append(candidate)
        result[name] = pair
    validate_networks(result, names, observed)
    return result


def size_budget(host, pool, foreign, *, provisional=False, policy=None):
    memory = host["memory_mib"]
    available = host["available_memory_mib"]
    cpus = host["vcpus"]
    check(all(type(value) is int and value >= 0 for value in
              (memory, available, cpus, pool["available_bytes"], pool["reserve_bytes"]))
          and memory > 0 and cpus > 0 and available <= memory,
          "invalid observed host or storage capacity", "AMBIGUOUS_STATE")
    limits = resource_policy({} if policy is None else policy)["host_reserve"]
    reserve = max(limits["minimum_memory_mib"], (memory * limits["memory_percent"] + 99) // 100)
    # Physical commitments and currently available RAM are independent bounds.
    # Preview retains its extra headroom; explicit free-memory headroom is
    # applied to both paths, not added to the same preview reserve twice.
    available_reserve = max(limits.get("available_memory_reserve_mib", 0), reserve if provisional else 0)
    available = max(0, available - available_reserve)
    for entry in foreign:
        check(all(type(entry[k]) is int and entry[k] >= 0
                  for k in (*RESOURCES, "allocated_bytes")),
              "invalid observed guest capacity commitment", "AMBIGUOUS_STATE")
    # Existing guests count at provisioned size even when their processes are down.
    reserved_ram = sum(x["memory_mib"] for x in foreign)
    reserved_cpu = sum(x["vcpus"] for x in foreign)
    # Free bytes already exclude allocated blocks. Charge full virtual size while
    # accounting for that used space to avoid sparse-storage overcommit.
    unused_commitment = sum(max(0, x["disk_gib"] * GIB - x["allocated_bytes"]) for x in foreign
                            if x["filesystem"] == pool["filesystem"])
    # Percentage of observed free bytes, not total filesystem size. Preserve
    # the legacy preview-only 20% headroom unless YAML explicitly sets it.
    percent = limits.get("disk_percent", 20 if provisional else 0)
    disk_reserve = max(pool["reserve_bytes"], (pool["available_bytes"] * percent + 99) // 100)
    disk_bytes = max(0, pool["available_bytes"] - unused_commitment - disk_reserve)
    return {"vcpus": max(0, cpus - limits["vcpus"] - reserved_cpu),
            "memory_mib": max(0, min(memory - reserve - reserved_ram, available)),
            "disk_gib": disk_bytes // GIB}, reserve


def layout_names(policy, limits):
    """Validate named single-host planning intent, independently of execution."""
    layout = fields(policy["layout"], {"debian", "tart"})
    names = layout["debian"]
    check(isinstance(names, list), "expected a list of managed cluster identities")
    for name in [*names, layout["tart"]]:
        checked_id(name)
    check(len(set(names)) == len(names) and layout["tart"] not in names,
          "duplicate managed or reserved cluster identity")
    minimum, maximum = limits["clusters"]
    check(minimum <= len(names) + 1 <= maximum,
          "named managed clusters plus the reserved Tart cluster exceed policy bounds")
    return names


def lan_topology(policy):
    """LAN-only plans may select a capacity-fitting subset of managed candidates."""
    return set(policy.get("require", [])) == {"k8s_lan"}


def candidate_names(policy, installation):
    """Derive a bounded candidate namespace for a new review, never rename owned nodes."""
    limits = topology_limits(policy)
    if "layout" in policy:
        return layout_names(policy, limits)
    maximum = min(limits["clusters"][1] - 1,
                  (limits["vms_total"] - 1) // (1 + limits["workers_per_cluster"][0]))
    check(maximum >= max(1, limits["clusters"][0] - 1),
          "VM policy cannot contain minimum cluster topology", "CAPACITY_SHORTFALL")
    return [f"{installation[:32]}-c{i}" for i in range(1, maximum + 1)]


def additive_membership(old, additions, minimum_workers=1):
    """Existing clusters gain workers; each new cluster has a complete minimum shape."""
    previous = {n["cluster"] for n in old.values() if n["role"] == "control-plane"}
    grouped = {}
    for n in additions:
        if n["name"] in old or n["role"] not in {"control-plane", "worker"}:
            return False
        grouped.setdefault(n["cluster"], []).append(n["role"])
    return all((roles.count("control-plane") == 0 if cluster in previous else
                roles.count("control-plane") == 1 and roles.count("worker") >= minimum_workers)
               for cluster, roles in grouped.items())


def deployment_limits(policy):
    """Validate the bounds used by the LAN and site deployment paths."""
    limits = topology_limits(policy)
    clusters, workers, cap = limits["clusters"], limits["workers_per_cluster"], limits["vms_total"]
    minimum = 2 if "ingress_ha" in policy["require"] else 1
    check(clusters[1] > minimum, "cluster limits must allow managed clusters and the reserved Tart cluster")
    if "layout" in policy:
        check(len(layout_names(policy, limits)) >= minimum, "insufficient named managed clusters")
    return workers, cap


def allocate_layout(installation, names, workers, profiles, owned, budget):
    """Pure shared placement core; inputs must be normalized by the caller."""
    by_name = {node["name"]: node for node in owned}
    nodes = [*owned]
    budget = dict(budget)
    additions = []
    names_set = set(names)
    check(len(names_set) == len(names), "duplicate cluster identity")
    check(len(by_name) == len(nodes), "duplicate owned guest name", "OWNERSHIP_PROTECTED")
    check(all(budget[k] >= 0 for k in (*RESOURCES, "slots")),
          "negative remaining allocation budget", "CAPACITY_SHORTFALL")

    # Validate every owned identity, including optional workers that may not
    # be visited after capacity runs out. Do not materialize a cluster-by-limit
    # Cartesian product: policy maxima can be far above available resources.
    for current in nodes:
        cluster, role, name = current["cluster"], current["role"], current["name"]
        check(cluster in names_set and role in profiles,
              "existing owned layout requires separate drain or migration authority", "OWNERSHIP_PROTECTED")
        if role == "control-plane":
            ordinal = 1
        else:
            prefix = cluster + "-w"
            suffix = name[len(prefix):]
            check(name.startswith(prefix) and suffix.isascii() and suffix.isdecimal() and len(name) <= 63,
                  "invalid owned worker identity", "OWNERSHIP_PROTECTED")
            ordinal = int(suffix)
            check(1 <= ordinal <= workers[1],
                  "existing owned layout requires separate drain or migration authority", "OWNERSHIP_PROTECTED")
        candidate = node_identity(installation, cluster, role, ordinal)
        check(all(current[k] == v for k, v in candidate.items()),
              "owned guest identity differs from the planned allocation", "CONFLICT")

    def add(cluster, role, ordinal, required):
        candidate = node_identity(installation, cluster, role, ordinal)
        if candidate["name"] in by_name:
            return True
        cost = {**profiles[role], "slots": 1}
        short = {k: v - budget[k] for k, v in cost.items() if v > budget[k]}
        check(not short or not required, f"minimum layout shortfall for {cluster}: {short}", "CAPACITY_SHORTFALL")
        if short:
            return False
        for k, value in cost.items():
            budget[k] -= value
        additions.append({**candidate, **profiles[role]})
        return True

    for cluster in names:
        add(cluster, "control-plane", 1, True)
        for n in range(1, workers[0] + 1):
            add(cluster, "worker", n, True)
    # Round-robin by worker ordinal, preserving declared cluster order as the
    # tie-break. A uniform worker cost means a shortfall ends optional growth.
    for n in range(workers[0] + 1, workers[1] + 1):
        if not names or not all(add(cluster, "worker", n, False) for cluster in names):
            break
    check(len({n["uuid"] for n in [*nodes, *additions]}) == len(nodes) + len(additions),
          "duplicate owned guest UUID", "CONFLICT")
    check(len({n["mac"] for n in [*nodes, *additions]}) == len(nodes) + len(additions),
          "duplicate owned guest MAC", "CONFLICT")
    return sorted([*nodes, *additions], key=lambda n: n["name"]), additions, budget


def select_layout(installation, names, workers, policy, tested_profiles, owned, budget):
    """Prefer balanced growth using only admissible, independently tested sizes.

    Explicit guest_profiles are binding. An explicitly configured memory step
    permits new workers between their preference and validated baseline.
    Exact role evidence can supply a smaller profile below that baseline.
    A smaller profile never changes existing owned resources.
    """
    preferred = validated_profiles(policy, tested_profiles)
    if "guest_profiles" in policy:
        return allocate_layout(installation, names, workers, preferred, owned, budget)

    choices = {}
    resources = resource_policy(policy)
    for role, baseline in preferred.items():
        choices[role] = [baseline]
        if role == 'worker' and 'memory_increment_mib' in policy.get('resources', {}) and all(
                baseline[key] >= WORKLOAD_BASELINE[role][key] for key in RESOURCES):
            step = resources['memory_increment_mib']
            floor = max(resources['minimum_memory_mib'][role], WORKLOAD_BASELINE[role]['memory_mib'])
            choices[role].extend({**baseline, 'memory_mib': size}
                                 for size in range(baseline['memory_mib'] - step, floor - 1, -step))
        candidate = tested_profiles.get(role)
        if not isinstance(candidate, dict) or set(candidate) != set(RESOURCES):
            continue
        if (not all(type(candidate[k]) is int and candidate[k] <= baseline[k] for k in RESOURCES)
                or not any(candidate[k] < baseline[k] for k in RESOURCES)):
            continue
        try:
            validate_profile_shape({**preferred, role: candidate}, resources)
        except Refusal:
            continue
        choices[role].append(candidate)

    best = None
    best_score = None
    first_shortfall = None
    for cp, worker in product(choices["control-plane"], choices["worker"]):
        profiles = {"control-plane": cp, "worker": worker}
        # Use the same exact compact-profile evidence check as explicit sizing.
        validated_profiles({**policy, "guest_profiles": profiles}, tested_profiles)
        try:
            result = allocate_layout(installation, names, workers, profiles, owned, budget)
        except Refusal as exc:
            if exc.kind != "CAPACITY_SHORTFALL":
                raise
            if first_shortfall is None:
                first_shortfall = exc
            continue
        nodes, additions, remaining = result
        by_cluster = dict.fromkeys(names, 0)
        for node in nodes:
            if node["role"] == "worker":
                by_cluster[node["cluster"]] += 1
        counts = sorted(by_cluster.values())
        # Maximize the least-provisioned cluster first, then total workers.
        # Stable candidate order retains preferred sizing on equal topologies.
        score = (tuple(counts), len(nodes))
        if best_score is None or score > best_score:
            best, best_score = result, score
    if best is None:
        raise first_shortfall
    return best


def select_capacity_layout(installation, names, workers, policy, evidence, owned, budget):
    """Largest complete admitted cluster prefix, retaining every owned cluster.

    The minimum shape is evaluated first. Optional workers only consume the
    residual capacity after the cluster count is selected. Names and CIDRs are
    pre-reviewed candidates, not invented during an effect transaction.
    """
    existing = {n["cluster"] for n in owned}
    check(existing <= set(names), "owned cluster outside reviewed candidates", "OWNERSHIP_PROTECTED")
    required = [name for name in names if name in existing]
    optional = [name for name in names if name not in existing]
    minimum = max(1, topology_limits(policy)["clusters"][0] - 1, len(required))
    check(minimum <= len(names), "minimum cluster topology has no reviewed candidates", "CAPACITY_SHORTFALL")

    def selected(count):
        chosen = existing | set(optional[:count - len(required)])
        return [name for name in names if name in chosen]

    def fits(count):
        return select_layout(installation, selected(count), workers, policy, evidence, owned, budget)

    # select_layout always satisfies every mandatory shape before optional
    # workers; successful selection is therefore a complete-shape trial.
    lo, hi = minimum, min(len(names), len(required) + budget["slots"] // (1 + workers[0]))
    check(lo <= hi, "minimum cluster topology exceeds remaining VM slots", "CAPACITY_SHORTFALL")
    fits(lo)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        try:
            fits(mid)
        except Refusal as exc:
            if exc.kind != "CAPACITY_SHORTFALL":
                raise
            hi = mid - 1
        else:
            lo = mid
    return select_layout(installation, selected(lo), workers, policy, evidence, owned, budget)


def solve(desired, observed, ledger, locks):
    """Plan any explicitly named single-host layout within canonical policy.

    Reserved Tart occupancy is charged globally. This is a pure calculation,
    not authority to execute a topology unsupported by the active adapter.
    """
    policy = desired["policy"]
    limits = topology_limits(policy)
    workers, cap = limits["workers_per_cluster"], limits["vms_total"]
    names = layout_names(policy, limits)
    networks = desired["network"]["clusters"]
    tart = policy["layout"]["tart"]
    validate_networks(networks, [*names, *([tart] if not lan_topology(policy) or tart in networks else [])],
                      observed["external_cidrs"])
    owned = observed["owned"]
    protected = observed["protected"]
    # Guest reservations establish an existing image. Bridge, pool and SSH-key
    # ownership precede guest allocation and must not turn a fresh install into
    # a legacy Debian estate. observed_capacity retains missing guest reservations.
    prior_image = observed.get("guest_image", "debian") if owned else None
    guest_image = guest_image_policy(policy, existing_image=prior_image)
    check(guest_image != "ubuntu" or observed["host"].get("x86_64_v3", True) is True,
          "Ubuntu amd64v3 guest image requires x86-64-v3 host CPU support", "UNSUPPORTED_HARDWARE")
    check(observed["tart_complete"] and observed["libvirt_complete"], "complete inventories required",
          "AMBIGUOUS_STATE")
    used = len(owned) + len(protected) + observed["tart_slots"]
    check(used <= cap, "observed VM inventory exceeds the global ceiling", "CAPACITY_SHORTFALL")
    free, reserve = size_budget(observed["host"], observed["pool"], [*protected, *owned],
                                policy=policy)
    allocator = select_capacity_layout if lan_topology(policy) else select_layout
    nodes, additions, budget = allocator(policy["installation"], names, workers, policy,
                                         observed.get("validated_profiles", {}), owned,
                                         {**free, "slots": cap - used})
    before = {"observed": digest(observed), "ledger": digest(ledger), "locks": digest(locks)}
    result = {"algorithm": ALGORITHM, "inputs": before, "desired": digest(desired),
              "guest_image": guest_image, "occupied": used, "reserve_mib": reserve, "remaining": budget,
              "nodes": nodes,
              "creates": [n["name"] for n in additions]}
    return {**result, "sha256": digest(result)}


def pool_path(config):
    record = fields(config, {"name", "path", "filesystem", "source", "reserve_gib"})
    checked_id(record["name"])
    path, fs = PurePosixPath(record["path"]), PurePosixPath(record["filesystem"])
    for value in (path, fs):
        check(value.is_absolute() and re.fullmatch(r"/[a-zA-Z0-9/_-]+", str(value)) and ".." not in value.parts,
              "storage location must be a literal absolute path on a named non-root filesystem")
    check(path.parent == fs and type(record["reserve_gib"]) is int and record["reserve_gib"] >= 8,
          "pool must be a dedicated child of its admitted mount with at least 8 GiB reserve")
    check(isinstance(record["source"], str) and record["source"].startswith("/dev/"),
          "pin the block filesystem source from findmnt")
    return record


def proposal_pool(network, installation, mounts):
    """Select a supported observed block filesystem, or preserve explicit intent."""
    eligible = [m for m in mounts if isinstance(m.get("mount"), str)
                and m["mount"] != "/" and isinstance(m.get("device"), str)
                and m["device"].startswith("/dev/")
                and m.get("fstype") in {"ext4", "xfs", "btrfs"}
                and "rw" in m.get("options", "").split(",")
                and type(m.get("size_available")) is int]
    if "storage_pool" in network:
        pool = pool_path(copy.deepcopy(network["storage_pool"]))
        check(any(m["mount"] == pool["filesystem"] and m["device"] == pool["source"]
                  and m["size_available"] > pool["reserve_gib"] * GIB for m in eligible),
              "configured storage pool lacks matching writable filesystem capacity", "CAPACITY_SHORTFALL")
        return pool
    for mount in sorted(eligible, key=lambda m: (-m["size_available"], m["mount"], m["device"])):
        if mount["size_available"] <= 8 * GIB:
            continue
        pool = {"name": installation,
                "path": str(PurePosixPath(mount["mount"]) / installation),
                "filesystem": mount["mount"], "source": mount["device"], "reserve_gib": 8}
        try:
            return pool_path(pool)
        except Refusal:
            continue
    raise Refusal("CAPACITY_SHORTFALL", "no supported writable non-root storage mount with reserve")


def parse_sample(node, boot_id, output):
    boot, uptime, memory, pressure = output
    check(boot.strip() == boot_id and bool(boot_id),
          "resource observation is from a different guest boot", "NETWORK_DRIFT")
    values = {}
    for line in memory.splitlines():
        key, _, value = line.partition(":")
        if key in {"MemTotal", "MemAvailable"}:
            parts = value.split()
            check(key not in values and len(parts) == 2 and parts[1] == "kB" and parts[0].isdigit(),
                  "invalid guest memory observation", "AMBIGUOUS_STATE")
            values[key] = int(parts[0])
    check(set(values) == {"MemTotal", "MemAvailable"}, "incomplete guest memory observation", "AMBIGUOUS_STATE")
    total, available = values["MemTotal"], values["MemAvailable"]
    allocated = node["memory_mib"] * 1024
    check(allocated * 3 <= total * 4 and 0 < total <= allocated and 0 <= available <= total,
          "guest memory observation differs from the admitted allocation", "AMBIGUOUS_STATE")
    lines = [line.split()[1:] for line in pressure.splitlines() if line.split()[:1] == ["some"]]
    check(len(lines) == 1, "guest memory PSI is unavailable", "AMBIGUOUS_STATE")
    avg = [value.split("=", 1)[1] for value in lines[0] if value.startswith("avg60=")]
    check(len(avg) == 1, "guest memory PSI avg60 is unavailable", "AMBIGUOUS_STATE")
    psi = float(avg[0])
    up = float(uptime.split()[0])
    check(math.isfinite(psi) and 0 <= psi <= 100 and math.isfinite(up) and up >= 0,
          "invalid guest pressure or uptime", "AMBIGUOUS_STATE")
    return {"uuid": node["uuid"], "boot_id": boot_id, "uptime_s": up,
            "memory_mib": node["memory_mib"], "total_kib": total, "available_kib": available,
            "psi_some_avg60": psi}


def evaluate_memory_growth(policy, nodes, observed, previous, samples, verified_at, now):
    """Pure decision: no creation, resizing, authority or ownership writes."""
    config = resource_policy(policy)
    growth = config["memory_growth"]
    step = config["memory_increment_mib"]
    result = {"status": "NO_PRESSURE", "effect_authorized": False, "changes": []}
    if not growth["enabled"] or policy.get("scale", {}).get("up") != "auto" or "guest_profiles" in policy:
        return {**result, "status": "DISABLED"}, {}
    by_name = {node["name"]: node for node in nodes}
    check(len(by_name) == len(nodes) and set(samples) == set(by_name),
          "resource samples must cover every sealed guest", "AMBIGUOUS_STATE")
    check(not observed.get("missing_owned") and observed["tart_complete"] and observed["libvirt_complete"],
          "complete ownership and capacity observations are required", "OWNERSHIP_PROTECTED")
    reserved = {n["name"]: {k: v for k, v in n.items() if k not in {"filesystem", "allocated_bytes"}}
                for n in observed["owned"]}
    check(reserved == by_name and len(reserved) == len(observed["owned"]),
          "resource growth requires the exact sealed allocation", "OWNERSHIP_PROTECTED")
    free, reserve = size_budget(observed["host"], observed["pool"], observed["protected"] + observed["owned"], policy=policy)
    remaining = free["memory_mib"]
    result.update(available_mib=remaining, reserve_mib=reserve)
    first = {}
    increases = {}
    pressured, ready = [], []
    for name, node in sorted(by_name.items()):
        sample = samples[name]
        check(sample["uuid"] == node["uuid"] and sample["memory_mib"] == node["memory_mib"],
              "resource sample differs from owned guest", "OWNERSHIP_PROTECTED")
        if (sample["available_kib"] * 100 > sample["total_kib"] * growth["available_percent"]
                or sample["psi_some_avg60"] < growth["psi_some_avg60_percent"]):
            continue
        memory, role = node["memory_mib"], node["role"]
        target = max(config["minimum_memory_mib"][role], (memory // step + 1) * step)
        if target > growth["maximum_memory_mib"][role]:
            continue
        increases[name] = target - memory
        pressured.append(name)
        entry = {"observed_at": now.isoformat(), "sample": sample}
        prior = previous.get(name)
        if prior:
            old = prior["sample"]
            elapsed = (now - dt.datetime.fromisoformat(prior["observed_at"])).total_seconds()
            uptime_elapsed = sample["uptime_s"] - old["uptime_s"]
            if (all(sample[k] == old[k] for k in ("uuid", "boot_id", "memory_mib"))
                    and old["available_kib"] * 100 <= old["total_kib"] * growth["available_percent"]
                    and old["psi_some_avg60"] >= growth["psi_some_avg60_percent"]
                    and 0 <= elapsed <= growth["max_sample_gap_seconds"]
                    and 0 <= uptime_elapsed <= growth["max_sample_gap_seconds"]):
                entry = prior
                if min(elapsed, uptime_elapsed) >= growth["sample_interval_seconds"]:
                    ready.append(name)
        first[name] = entry
    result["pressured_guests"] = pressured
    if not pressured:
        return result, first
    if not ready:
        return {**result, "status": "AWAITING_SECOND_SAMPLE"}, first
    verified = dt.datetime.fromisoformat(verified_at)
    check(verified.tzinfo is not None and verified <= now, "invalid memory growth cooldown evidence", "UNRESOLVED_TRANSACTION")
    if now < verified + dt.timedelta(minutes=int(policy["scale"]["cooldown"][:-1])):
        return {**result, "status": "COOLDOWN"}, first
    totals = {node["cluster"]: 0 for node in nodes}
    for node in nodes:
        totals[node["cluster"]] += node["memory_mib"]
    while ready:
        ready = [name for name in ready if increases[name] <= remaining]
        if not ready:
            break
        name = min(ready, key=lambda n: (totals[by_name[n]["cluster"]], by_name[n]["memory_mib"],
                                        -samples[n]["psi_some_avg60"], n))
        list.remove(ready, name)
        node = by_name[name]
        increase = increases[name]
        result["changes"].append({"name": name, "uuid": node["uuid"], "cluster": node["cluster"],
                                  "before_memory_mib": node["memory_mib"], "after_memory_mib": node["memory_mib"] + increase})
        totals[node["cluster"]] += increase
        remaining -= increase
    result.update(status="CANDIDATE_ONLY" if result["changes"] else "NO_CAPACITY", remaining_mib=remaining)
    return result, first


def observed_capacity(owned, estate, pool, owner, tart_slots, debian, lan, domains, network_cidrs, pool_meta):
    others = estate["other_domains"]
    check(set(domains) - {n["uuid"] for n in owned.values()} == set(others),
          "libvirt inventory contains unrecorded or missing domains", "OWNERSHIP_PROTECTED")
    protected = []
    for ident, record in sorted(others.items()):
        observed = domains[ident]
        fields(record, {"scope", "vcpus", "memory_mib", "disk_gib", "filesystem", "allocated_bytes", "identity_sha256"})
        live = {k: v for k, v in observed.items() if k not in {"active", "autostart"}}
        check(digest(live) == record["identity_sha256"] and all(record[k] == observed[k] for k in ("scope", "vcpus", "memory_mib"))
              and type(record["allocated_bytes"]) is int and record["allocated_bytes"] >= 0
              and type(record["disk_gib"]) is int and record["disk_gib"] >= 0,
              "foreign libvirt identity or capacity evidence drifted", "CONFLICT")
        protected.append(record)
    reserved, missing_owned = [], []
    for node in owned.values():
        found = domains.get(node["uuid"])
        if found:
            check(same_node(found, node, pool, owner) and found["scope"] == "system",
                  "owned guest differs from immutable UUID, storage or network definition", "CONFLICT")
        else:
            missing_owned.append(node["name"])
        # Ledger reservations survive a stopped, missing or interrupted VM.
        reserved.append({**node, "filesystem": pool["filesystem"], "allocated_bytes": 0})
    ram = debian["linux"]["memory"]["stdout"]
    avail = re.search(r"^MemAvailable:\s+(\d+) kB$", ram, re.M)
    check(avail is not None and debian["memory_mib"] and debian["cpu_count"],
          "CPU and available memory observations are required", "AMBIGUOUS_STATE")
    kernel_networks = [n["dst"] for n in linux_json(debian, "routes")
                       if n.get("dst") not in {"default", None} and n.get("table", "main") == "main"]
    cpu_isa = debian["linux"].get("cpu_isa", {})
    x86_64_v3 = bool(cpu_isa.get("rc") == 0 and re.search(r"^\s*x86-64-v3\s+\(supported,", cpu_isa.get("stdout", ""), re.M))
    return {"owned": reserved, "missing_owned": sorted(missing_owned),
            "protected": protected, "tart_slots": tart_slots,
            "tart_complete": True, "libvirt_complete": True, "pool": pool_meta,
            "host": {"memory_mib": debian["memory_mib"], "available_memory_mib": int(avail[1]) // 1024,
                     "vcpus": int(debian["cpu_count"]), "x86_64_v3": x86_64_v3},
            "external_cidrs": sorted(set([lan["cidr"], *network_cidrs, *kernel_networks])),
            "validated_profiles": estate.get("profiles", {})}


def sealed_plan(profile, state, ledger, locks, source, machine_id, desired_sha, observed, predecessor=None, retired_names=frozenset()):
    policy = profile["policy"]
    owned, enrolled = (owned_values(ledger, kind) for kind in ("guest", "server-key"))
    path = state / ("expansion-plan.json" if predecessor else "plan.json")
    if path.exists():
        seal = private_json(path)
        binding, plan = seal["binding"], seal["plan"]
        guest_image_policy(policy, existing_image=plan.get("guest_image", "debian"))
        check(digest({k: v for k, v in plan.items() if k != "sha256"}) == plan["sha256"]
              and binding["plan_sha256"] == plan["sha256"] and binding["desired_sha256"] == desired_sha
              and binding["source_sha256"] == source and binding["locks_sha256"] == digest(locks), "sealed plan does not match current source or intent",
              "UNRESOLVED_TRANSACTION")
        check(not ({'expansion_intent_sha256', 'compaction_intent_sha256'} & binding.keys()),
              'historical successor requires its original reconciliation evidence', 'UNRESOLVED_TRANSACTION')
        missing_owned = set(observed.get("missing_owned", []))
        if missing_owned:
            # Ownership is written before creation intent. Resume only the
            # original unfinished creation, never recreate an enrolled VM.
            transaction = state / ("expansion-transaction.json" if predecessor else "transaction.json")
            check(transaction.exists(), "missing owned guest has no original transaction",
                  "UNRESOLVED_TRANSACTION")
            journal = private_json(transaction)
            check(journal["binding"]["plan_sha256"] == plan["sha256"]
                  and journal.get("verified") is not True,
                  "missing owned guest requires its original unfinished transaction",
                  "UNRESOLVED_TRANSACTION")
            sealed = {n["name"]: n for n in plan["nodes"]}
            for name in sorted(missing_owned):
                stage = journal["stages"].get("vm-" + name)
                check(name in sealed and owned.get(name) == sealed[name]
                      and name not in enrolled and (stage is None or stage["state"] == "pending"),
                      "missing owned guest cannot be recreated: " + name, "UNRESOLVED_TRANSACTION")
        attached = [n for n in observed["owned"] if n["name"] not in missing_owned]
        found = {n["name"] for n in attached}
        active_plan_nodes = [n for n in plan["nodes"] if n["name"] not in retired_names]
        missing = [n for n in active_plan_nodes if n["name"] not in found]
        if missing:
            # Charge missing reservations once, as the remaining sealed
            # creation costs, rather than also subtracting them as attached.
            free, _ = size_budget(observed["host"], observed["pool"], observed["protected"] + attached,
                                  policy=policy)
            check(len(active_plan_nodes) + observed["tart_slots"] + len(observed["protected"])
                  <= policy["limits"]["vms_total"]
                  and all(sum(node[r] for node in missing) <= free[r] for r in free),
                  "remaining sealed guests exceed fresh capacity", "CAPACITY_SHORTFALL")
        return binding, plan

    check(owned == (predecessor or {}), "existing guest ownership requires its original sealed plan",
          "UNRESOLVED_TRANSACTION")
    plan = solve(profile, observed, ledger, locks)
    plan["nodes"] = [owned.get(n['name'], n) for n in plan['nodes']]
    plan["source_sha256"] = source
    plan["sha256"] = digest({k: v for k, v in plan.items() if k != "sha256"})
    binding = {"installation": policy["installation"], "debian_machine_id": machine_id,
               "source_sha256": source, "locks_sha256": digest(locks),
               "desired_sha256": desired_sha, "ledger_sha256": digest(ledger), "plan_sha256": plan["sha256"]}
    return binding, plan
