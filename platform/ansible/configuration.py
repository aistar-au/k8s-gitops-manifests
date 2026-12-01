"""Canonical YAML policy normalization, independent of deployment adapters."""
import copy

from admission import check, fields

# Baseline workload sizing is independent of configurable preferences. A lower
# allocation needs exact evidence even when the operator lowers a floor.
WORKLOAD_BASELINE = {"control-plane": {"vcpus": 2, "memory_mib": 4096, "disk_gib": 16},
                     "worker": {"vcpus": 1, "memory_mib": 1024, "disk_gib": 12}}
DEFAULT_PROFILES = copy.deepcopy(WORKLOAD_BASELINE)
MINIMUM_MEMORY = {"control-plane": 2048, "worker": 1024}
MINIMUM_VCPUS = {"control-plane": 2, "worker": 1}
# Positive disk sizing is a representational floor, not workload evidence.
# Retain the legacy evidence-gated compact disk behavior when no floor is set.
MINIMUM_DISK_GIB = {"control-plane": 1, "worker": 1}
MEMORY_INCREMENT_MIB = 512
RESOURCES = ("vcpus", "memory_mib", "disk_gib")
GUEST_IMAGES = ("ubuntu", "debian")


def guest_image_policy(policy, *, existing_image=None):
    """Validate policy.guest_image; new installs default to ubuntu, existing installs stay debian."""
    if "guest_image" in policy:
        value = policy["guest_image"]
        check(isinstance(value, str) and value in GUEST_IMAGES,
              "policy.guest_image must be ubuntu or debian")
        if existing_image is not None:
            check(value == existing_image,
                  "policy.guest_image cannot be changed on an installed estate",
                  "OWNERSHIP_PROTECTED")
        return value
    return existing_image if existing_image is not None else "ubuntu"


def bootstrap_policy():
    """Defaults for a new YAML draft only, not limits on admitted policy."""
    return {"guest_image": "ubuntu",
            "limits": {"clusters": [1, 3], "workers_per_cluster": [2, 2], "vms_total": 9},
            "network_pools": {"pods": {"cidr": "172.16.0.0/12", "prefix_length": 16},
                              "services": {"cidr": "10.0.0.0/8", "prefix_length": 16}},
            "require": ["k8s_lan"],
            "scale": {"up": "auto", "down": "declared-only", "cooldown": "30m"}}


def worker_resource_targets(policy):
    targets = {key: policy["worker_" + key] for key in ("memory_mib", "vcpus", "per_cluster") if "worker_" + key in policy}
    if not targets:
        return targets
    config = resource_policy(policy)
    limits = topology_limits(policy)
    check(policy.get("unattended") is True and policy.get("require") == ["k8s_lan"]
          and "installation" in policy and "expansion" not in policy and not config["compact_workers"]
          and "guest_profiles" not in policy,
          "worker resource growth requires a verified unattended LAN installation without fixed profiles or other memory maintenance")
    if "per_cluster" in targets:
        count = targets["per_cluster"]
        check(type(count) is int and 1 <= count <= limits["workers_per_cluster"][1],
              "worker per_cluster target must be an integer between 1 and the configured worker ceiling")
    if "memory_mib" in targets:
        target = targets["memory_mib"]
        check(config["memory_growth"]["enabled"] and type(target) is int
              and config["minimum_memory_mib"]["worker"] <= target <= config["memory_growth"]["maximum_memory_mib"]["worker"]
              and target % config["memory_increment_mib"] == 0,
              "worker RAM target must fit the admitted memory floor, ceiling and increment")
    if "vcpus" in targets:
        check(type(targets["vcpus"]) is int and targets["vcpus"] >= config["minimum_vcpus"]["worker"],
              "worker vCPU target must be an integer at or above the admitted floor")
    return targets


def topology_limits(policy):
    """Validate arbitrary positive YAML count bounds without rewriting intent.

    Resource feasibility and adapter capability are separate checks. A valid
    policy is not permission to create guests or evidence of live capacity.
    """
    limits = fields(policy.get("limits"), {"clusters", "workers_per_cluster", "vms_total"})
    for key in ("clusters", "workers_per_cluster"):
        bounds = limits[key]
        check(isinstance(bounds, list) and len(bounds) == 2
              and all(type(n) is int for n in bounds) and 1 <= bounds[0] <= bounds[1],
              "invalid positive count bounds: " + key)
    cap = limits["vms_total"]
    check(type(cap) is int and cap >= 1, "global VM ceiling must be a positive integer")
    return copy.deepcopy(limits)


def resource_policy(policy):
    """Normalize optional canonical YAML policy without modifying signed intent."""
    defaults = {"preferred_profiles": DEFAULT_PROFILES,
                "minimum_memory_mib": MINIMUM_MEMORY,
                "minimum_vcpus": MINIMUM_VCPUS,
                "minimum_disk_gib": MINIMUM_DISK_GIB,
                "memory_increment_mib": MEMORY_INCREMENT_MIB,
                "compact_workers": False,
                "host_reserve": {"memory_percent": 0, "minimum_memory_mib": 0, "vcpus": 1}}
    supplied = fields(policy.get("resources", {}), (), {*defaults, "memory_growth"})
    result = copy.deepcopy({**defaults, **supplied})
    check(type(result["compact_workers"]) is bool, "compact worker maintenance consent must be boolean")
    step = result["memory_increment_mib"]
    check(type(step) is int and MEMORY_INCREMENT_MIB <= step <= 4096
          and step % MEMORY_INCREMENT_MIB == 0, "invalid memory increment policy")
    minimum = fields(result["minimum_memory_mib"], MINIMUM_MEMORY)
    for role, floor in MINIMUM_MEMORY.items():
        value = minimum[role]
        check(type(value) is int and floor <= value <= 262144 and value % step == 0,
              "invalid role minimum memory policy")
    for key, supported in (("minimum_vcpus", MINIMUM_VCPUS),
                           ("minimum_disk_gib", MINIMUM_DISK_GIB)):
        floors = fields(result[key], supported)
        check(all(type(floors[role]) is int and supported[role] <= floors[role] <= 262144
                  for role in supported), "invalid role resource floor: " + key)
    reserve = fields(result["host_reserve"], defaults["host_reserve"],
                     {"disk_percent", "available_memory_reserve_mib"})
    percent = reserve["memory_percent"]
    minimum_mib = reserve["minimum_memory_mib"]
    check(type(percent) is int and type(minimum_mib) is int
          and ((percent == minimum_mib == 0) or (15 <= percent <= 99 and 2048 <= minimum_mib <= 262144))
          and type(reserve["vcpus"]) is int and 1 <= reserve["vcpus"] <= 262144,
          "host memory reserve requires both explicit zero values or the supported minimums")
    if "disk_percent" in reserve:
        check(type(reserve["disk_percent"]) is int and 0 <= reserve["disk_percent"] <= 99,
              "invalid host disk reserve percentage")
    if "available_memory_reserve_mib" in reserve:
        check(type(reserve["available_memory_reserve_mib"]) is int
              and reserve["available_memory_reserve_mib"] >= 0,
              "invalid available memory reserve")
    validate_profile_shape(result["preferred_profiles"], result)
    growth_defaults = {"enabled": True,
                       "maximum_memory_mib": {role: min(262144 // step * step, p["memory_mib"] * 2)
                                              for role, p in result["preferred_profiles"].items()},
                       "available_percent": 10, "psi_some_avg60_percent": 1,
                       "sample_interval_seconds": 300, "max_sample_gap_seconds": 3600}
    growth = {**growth_defaults, **fields(result.get("memory_growth", {}), (), growth_defaults)}
    check(type(growth["enabled"]) is bool, "memory growth enabled must be boolean")
    maxima = fields(growth["maximum_memory_mib"], DEFAULT_PROFILES)
    check(all(type(maxima[role]) is int and result["preferred_profiles"][role]["memory_mib"] <= maxima[role] <= 262144
              and maxima[role] % step == 0 for role in DEFAULT_PROFILES), "invalid memory growth role ceiling")
    for key, low, high in (("available_percent", 1, 100), ("psi_some_avg60_percent", 1, 100),
                           ("sample_interval_seconds", 60, 3600), ("max_sample_gap_seconds", 60, 86400)):
        check(type(growth[key]) is int and low <= growth[key] <= high, "invalid memory growth threshold: " + key)
    check(growth["max_sample_gap_seconds"] >= growth["sample_interval_seconds"], "memory growth sample gap is too short")
    result["memory_growth"] = growth
    return result


def validate_profile_shape(requested, resources):
    fields(requested, DEFAULT_PROFILES)
    for role, baseline in DEFAULT_PROFILES.items():
        actual = fields(requested[role], baseline)
        check(all(type(actual[k]) is int and 0 < actual[k] <= 262144 for k in RESOURCES),
              "guest resource profile must use positive bounded integers")
        check(actual["vcpus"] >= resources["minimum_vcpus"][role]
              and actual["disk_gib"] >= resources["minimum_disk_gib"][role]
              and actual["memory_mib"] >= resources["minimum_memory_mib"][role]
              and actual["memory_mib"] % resources["memory_increment_mib"] == 0,
              "guest sizing is below the role minimum or violates memory increments",
              "CAPACITY_SHORTFALL")


def validated_profiles(policy, tested_profiles):
    resources = resource_policy(policy)
    requested = policy.get("guest_profiles", resources["preferred_profiles"])
    validate_profile_shape(requested, resources)
    for role, baseline in WORKLOAD_BASELINE.items():
        actual = requested[role]
        # Lowering a YAML preference is not workload validation.
        below = any(actual[k] < baseline[k] for k in RESOURCES)
        check(not below or tested_profiles.get(role) == actual,
              "a compact profile requires separately verified workload evidence",
              "CAPACITY_SHORTFALL")
    return requested
