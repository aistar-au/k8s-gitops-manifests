#!/usr/bin/env python3
"""Profile loading, generated physical inventory and discovery observations."""
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import socket
import stat
import struct
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
HOME = Path.home()
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,47}\Z")
PROFILE_NAME = os.environ.get("HOMELAB_PROFILE", "")
if PROFILE_NAME and not ID.fullmatch(PROFILE_NAME):
    raise ValueError("invalid HOMELAB_PROFILE name")
CONFIG_ROOT = HOME / ".config/homelab"
STATE_ROOT = HOME / ".local/state/homelab"
CONFIG = CONFIG_ROOT / "profiles" / PROFILE_NAME if PROFILE_NAME else CONFIG_ROOT
PROFILE = CONFIG / "homelab.yaml"
CONTROLLER_IDENTITY = CONFIG / "controller-ed25519"
STATE = (STATE_ROOT / "profiles" / PROFILE_NAME if PROFILE_NAME else STATE_ROOT) / "discovery"
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}\Z")
FQDN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
USER = re.compile(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,63}\Z")
GIB = 1024 ** 3
DISCOVERY_LAUNCHER = "ansible-launcher"

class UniqueLoader(yaml.SafeLoader):
    pass

def unique_mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise ValueError("duplicate or non-string YAML mapping key")
        result[key] = loader.construct_object(value_node)
    return result

UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)

def require(test, message):
    if not test:
        raise ValueError(message)

def check_private_dir(path):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077,
            "directory must be owner-only: " + str(path))

def tilde_path(path):
    p = Path(path)
    try:
        rel = p.relative_to(HOME)
        return "~" if str(rel) == "." else f"~/{rel.as_posix()}"
    except ValueError:
        return str(p)

def profile_workspace():
    parents = [CONFIG_ROOT, CONFIG.parent, CONFIG, STATE.parent.parent, STATE.parent] if PROFILE_NAME else []
    command = "ansible-playbook -i inventory.ini deploy.yml"
    return {"config": str(CONFIG), "profile": str(PROFILE), "tilde_profile": tilde_path(PROFILE),
            "discovery": str(STATE / "discovery.json"), "tilde_discovery": tilde_path(STATE / "discovery.json"),
            "directories": [str(p) for p in parents],
            "command": f"HOMELAB_PROFILE={PROFILE_NAME} {command}" if PROFILE_NAME else command}

def trusted_file(value, secret=False):
    require(isinstance(value, str) and value, "missing SSH identity/pin reference")
    p = Path(value).expanduser()
    require(p.is_absolute() and not p.is_symlink(), "SSH reference must be an absolute regular file")
    p = p.resolve(strict=True)
    require(not any(c in str(p) for c in (chr(10), chr(13), "%", chr(34), chr(92), chr(36), "{", "}")),
            "SSH reference contains a non-literal path component")
    require(not p.is_relative_to(ROOT), "SSH identity/pin must be outside checkout")
    s = p.stat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o022,
            "unsafe SSH identity/pin ownership or permissions")
    if secret:
        require(not s.st_mode & 0o077, "private SSH identity must be owner-only")
    return str(p)

def local_id():
    name = platform.node().rstrip(".").lower()
    return name if FQDN.fullmatch(name) or (ID.fullmatch(name) and name not in ("localhost", "all", "ungrouped")) else "local-host"

def default_profile():
    from configuration import MEMORY_INCREMENT_MIB, MINIMUM_MEMORY, bootstrap_policy
    policy = bootstrap_policy()
    policy["limits"]["clusters"] = [2, 3]
    policy["resources"] = {"minimum_memory_mib": dict(MINIMUM_MEMORY), "memory_increment_mib": MEMORY_INCREMENT_MIB}
    return {"schema_version": 2,
            "policy": policy,
            "hosts": [{"id": DISCOVERY_LAUNCHER, "address": "self", "roles": ["vm"], "authorize": "REPLACE_ME", "wipe": []}],
            "network": {"calico_mode": "bgp", "api_fqdns": {}, "guest_login": "d", "public_domain": None},
            "domains": [],
            "refs": {}}

def load_profile(*, include_site=False):
    if PROFILE_NAME:
        for directory in (CONFIG_ROOT, CONFIG.parent, CONFIG):
            if directory.exists() or directory.is_symlink():
                check_private_dir(directory)
    if not PROFILE.exists() and not PROFILE.is_symlink():
        return default_profile(), True
    s = PROFILE.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077,
            "canonical profile must be owner-only regular file")
    data = yaml.load(PROFILE.read_text(encoding="utf-8"), Loader=UniqueLoader)
    require(data is not None, f"set hosts[].address in {PROFILE} before running enrolled discovery")
    require(isinstance(data, dict) and data.get("schema_version") == 2, "canonical schema_version: 2 required")
    policy, network = data.get("policy"), data.get("network")
    if isinstance(policy, dict):
        require(not {"worker_memory_mib", "worker_vcpus", "worker_per_cluster"} & policy.keys(),
                "set worker resource and count targets in reconcile.yaml")
        reconcile = PROFILE.with_name("reconcile.yaml")
        if reconcile.exists() or reconcile.is_symlink():
            require("installation" in policy, "reconcile.yaml requires an installed profile")
            mode = reconcile.lstat()
            require(stat.S_ISREG(mode.st_mode) and mode.st_uid == os.getuid() and not mode.st_mode & 0o077,
                    "reconcile.yaml must be an owner-only regular file")
            try:
                changes = yaml.load(reconcile.read_text(encoding="utf-8"), Loader=UniqueLoader)
            except yaml.YAMLError as exc:
                mark = exc.problem_mark
                raise ValueError(f"Invalid reconcile.yaml at line {mark.line + 1}, column {mark.column + 1}"
                                 if mark else "Invalid reconcile.yaml") from exc
            require(isinstance(changes, dict) and set(changes) == {"schema_version", "workers"}
                    and type(changes["schema_version"]) is int and changes["schema_version"] == 1
                    and isinstance(changes["workers"], dict) and changes["workers"]
                    and set(changes["workers"]) <= {"memory_mib", "vcpus", "per_cluster"},
                    "reconcile.yaml requires schema_version: 1 and worker per_cluster, memory_mib or vcpus")
            policy.update({"worker_" + key: value for key, value in changes["workers"].items()})
    if isinstance(policy, dict) and isinstance(network, dict) and policy.get("unattended") is True and "api_dns" in network:
        # The fill-in proposal derives names only before its first signed installation.
        if "layout" not in policy and "installation" not in policy:
            hosts = data.get("hosts")
            require(isinstance(hosts, list) and len(hosts) == 2 and all(
                    isinstance(h, dict) and isinstance(h.get("id"), str) and FQDN.fullmatch(h["id"]) for h in hosts),
                    "fill in the launcher and Debian management FQDNs in the reviewed YAML")
            local = [h["id"].split(".", 1)[0] for h in hosts if h.get("address") == "self"]
            remote = [h["id"].split(".", 1)[0] for h in hosts if h.get("address") == h["id"]]
            require(len(local) == len(remote) == 1,
                    "use self for the launcher and the Debian FQDN for Debian SSH")
            from admission import Refusal
            from configuration import topology_limits
            try:
                limit = topology_limits(policy)["clusters"][1] - 1
            except Refusal as exc:
                raise ValueError(str(exc)) from exc
            require(1 <= limit <= policy["limits"]["vms_total"] - 1, "cluster candidates exceed the VM ceiling")
            labels = [chr(ord("a") + i) if i < 26 else str(i + 1) for i in range(limit)]
            policy["layout"] = {"debian": [remote[0] + "-" + label for label in labels], "tart": local[0] + "-tart"}
            provider, = [h['id'] for h in hosts if h.get('address') == h['id']]
            network.setdefault('node_domain', provider)
    if not include_site:
        data.pop("site", None)
    return data, False

def controller_name():
    observed = local_id()
    try:
        profile, _ = load_profile()
        local, = [host["id"] for host in profile["hosts"] if host["address"] == "self"]
        if isinstance(local, str) and FQDN.fullmatch(local):
            return local
        if (isinstance(local, str) and ID.fullmatch(local) and local not in ("localhost", "all", "ungrouped")
                and any(host["address"] != "self" and host["id"] == observed for host in profile["hosts"])):
            return local
    except (KeyError, TypeError, ValueError, OSError, yaml.YAMLError):
        # The play reports invalid profiles under the existing lease.
        pass
    return DISCOVERY_LAUNCHER

def make_inventory(profile, first, reports):
    hosts = profile.get("hosts")
    require(isinstance(hosts, list) and 1 <= len(hosts) <= 64, "invalid hosts list")
    output = {}
    local_count = 0
    for host in hosts:
        require(isinstance(host, dict), "invalid host entry")
        name, address = host.get("id"), host.get("address")
        require(isinstance(name, str) and (ID.fullmatch(name) or FQDN.fullmatch(name)) and name not in ("localhost", "all", "ungrouped")
                and name not in output, "duplicate or invalid host ID")
        require(isinstance(host.get("roles"), list) and isinstance(host.get("wipe"), list),
                "roles and wipe must be lists")
        consent = host.get("authorize")
        require(first or (isinstance(consent, list) and "discover" in consent),
                "preview requires explicit authorize: [discover] (may retain other existing scopes)")
        transport = host.get("transport", {})
        require(isinstance(transport, dict), "invalid transport mapping")
        if address == "self":
            local_count += 1
            require(local_count == 1 and transport.get("type", "local") == "local", "only one local host")
            output[name] = {"ansible_connection": "local", "ansible_python_interpreter": sys.executable}
        else:
            require(isinstance(address, str) and HOST.fullmatch(address) and not address.endswith(".")
                    and address.lower() not in {"localhost", "replace-me"},
                    f"set hosts[].address for {name} in {PROFILE} to its enrolled IPv4 address or DNS name")
            # IPv6 is not implemented in this IPv4 LAN preview.
            require(transport.get("type") == "ssh", "remote host requires transport.type: ssh")
            user = transport.get("user", "d")
            require(isinstance(user, str) and USER.fullmatch(user) and user != "root", "invalid non-root SSH user")
            identity = trusted_file(transport.get("identity_file", str(CONTROLLER_IDENTITY)), secret=True)
            pins = trusted_file(transport.get("known_hosts_file", str(HOME / ".ssh/known_hosts")))
            ssh_constraints = []
            if "source_address" in transport:
                from admission import ipv4
                ssh_constraints += ["-o", "BindAddress=" + str(ipv4(transport["source_address"]))]
            if "host_key_alias" in transport:
                alias = transport["host_key_alias"]
                require(isinstance(alias, str) and HOST.fullmatch(alias), "invalid SSH host key alias")
                ssh_constraints += ["-o", "HostKeyAlias=" + alias]
            bootstrap = profile.get('network', {}).get('bootstrap_resolver')
            endpoint = management_ipv4(address, resolver=bootstrap) if bootstrap and FQDN.fullmatch(address) else address
            output[name] = {"ansible_connection": "ssh", "ansible_host": endpoint, "ansible_user": user,
                            "ansible_python_interpreter": "/usr/bin/python3",
                            "ansible_ssh_private_key_file": identity,
                            "ansible_ssh_common_args": shlex.join(["-o", "IdentitiesOnly=yes",
                                "-o", 'UserKnownHostsFile="' + pins + '"', "-o", "GlobalKnownHostsFile=/dev/null",
                                "-o", "UpdateHostKeys=no"] + ssh_constraints)}
    endpoints = [data["ansible_host"] for data in output.values() if data["ansible_connection"] == "ssh"]
    variables = {"report_directory": str(reports)}
    if machine := profile.get("policy", {}).get("apt_bootstrap"):
        variables["apt_bootstrap_machine_id"] = machine
    if len(endpoints) == 1:
        try:
            variables["verifier_target_ipv4"] = str(ipaddress.IPv4Address(endpoints[0]))
        except ipaddress.AddressValueError:
            pass
    return {"all": {"hosts": output, "vars": variables}}

def read_records(raw):
    return {r["item"]["name"]: {"rc": r.get("rc"), "argv": r.get("cmd", []), "stdout": r.get("stdout", ""),
                                "stderr": r.get("stderr", ""), "msg": r.get("msg", "")}
            for r in raw if not r.get("skipped") and isinstance(r.get("item"), dict)}

def normalize(raw):
    f = raw["facts"]
    return {"id": raw["id"], "os": f.get("ansible_system"), "distribution": f.get("ansible_distribution"),
            "distribution_major_version": f.get("ansible_distribution_major_version"),
            "architecture": f.get("ansible_architecture"), "machine_id": f.get("ansible_machine_id"),
            "cpu_count": f.get("ansible_processor_vcpus"), "memory_mib": f.get("ansible_memtotal_mb"),
            "mounts": f.get("ansible_mounts", []), "default_ipv4": f.get("ansible_default_ipv4", {}),
            "interfaces": f.get("ansible_interfaces", []), "kvm": raw.get("kvm", {}),
            "linux": read_records(raw.get("linux", [])), "mac": read_records(raw.get("mac", [])),
            **{k: raw[k] for k in ("package_plan", "apt_probe") if k in raw}}

def capacity_limits(profile):
    policy = profile.get("policy")
    require(isinstance(policy, dict) and isinstance(policy.get("limits"), dict), "expected policy.limits mapping")
    from admission import Refusal
    from placement import deployment_limits
    try:
        return deployment_limits(policy)
    except Refusal as exc:
        raise ValueError(str(exc)) from exc

def declared_host_observations(profile, observations):
    """Bind the local controller and remote VM provider by declared identity."""
    from admission import check

    hosts = profile.get("hosts")
    check(isinstance(hosts, list) and len(hosts) == 2 and all(
        isinstance(host, dict) and isinstance(host.get("id"), str) and host["id"]
        and isinstance(host.get("address"), str) and host["address"]
        and isinstance(host.get("roles"), list) and "vm" in host["roles"] for host in hosts),
        "declare one local controller and one remote VM provider", "AMBIGUOUS_STATE")
    ids = [host["id"] for host in hosts]
    controllers = [host for host in hosts if host["address"] == "self"]
    providers = [host for host in hosts if host["address"] != "self"]
    check(len(set(ids)) == 2 and len(controllers) == len(providers) == 1,
          "controller and VM provider must have distinct declared identities", "AMBIGUOUS_STATE")
    check(isinstance(observations, (list, tuple)) and len(observations) == 2 and all(
        isinstance(host, dict) and isinstance(host.get("id"), str) for host in observations)
        and {host["id"] for host in observations} == set(ids),
        "observations must contain each declared host exactly once", "AMBIGUOUS_STATE")
    observed = {host["id"]: host for host in observations}
    controller, provider = observed[controllers[0]["id"]], observed[providers[0]["id"]]
    check((controller.get("os"), controller.get("architecture")) in {
        ("Darwin", "arm64"), ("Linux", "x86_64"), ("Linux", "amd64"),
        ("Linux", "aarch64"), ("Linux", "arm64")},
        "declared controller OS or architecture is unsupported", "UNSUPPORTED_HARDWARE")
    check(provider.get("distribution") == "Debian" and provider.get("distribution_major_version") == "13"
          and provider.get("architecture") in {"x86_64", "amd64"},
          "declared VM provider must be Debian 13 amd64", "UNSUPPORTED_HARDWARE")
    return controller, provider

def preview(profile, observations):
    """Provisional clean-host capacity only, never an admitted allocator or effect plan."""
    from admission import Refusal
    from placement import candidate_names, lan_topology, proposal_pool, select_capacity_layout, select_layout, size_budget

    workers, cap = capacity_limits(profile)
    try:
        controller, h = declared_host_observations(profile, observations)
    except Refusal as exc:
        return {"status": "NOT_TESTED", "refusal_class": exc.kind, "reason": str(exc)}
    reads = h["linux"]
    for name in ("domains_system", "domains_session"):
        r = reads.get(name, {})
        if r.get("rc") == 0 and r.get("stdout", "").strip():
            return {"status": "NOT_TESTED", "reason": "existing guests require authoritative ownership ledger", "host_id": h["id"]}
    inventory_complete = all(reads.get(n, {}).get("rc") == 0 for n in ("domains_system", "domains_session"))
    if not h["kvm"].get("ischr"):
        return {"status": "UNSUPPORTED", "reason": "KVM device unavailable"}
    from configuration import guest_image_policy
    try:
        preview_guest = guest_image_policy(profile["policy"])
    except Refusal as exc:
        return {"status": "NOT_TESTED", "refusal_class": exc.kind, "reason": str(exc), "host_id": h["id"]}
    if preview_guest == "ubuntu":
        cpu_isa = reads.get("cpu_isa", {})
        if cpu_isa.get("rc") != 0 or not re.search(r"^\s*x86-64-v3\s+\(supported,", cpu_isa.get("stdout", ""), re.M):
            return {"status": "UNSUPPORTED", "refusal_class": "UNSUPPORTED_HARDWARE",
                    "reason": "Ubuntu amd64v3 guest image requires x86-64-v3 host CPU support", "host_id": h["id"]}
    inventory = controller["mac"].get("tart_inventory") or controller["linux"].get("tart_inventory", {})
    try:
        guests = json.loads(inventory.get("stdout", ""))
    except ValueError:
        guests = None
    if (inventory.get("rc") != 0 or not isinstance(guests, list)
            or not all(isinstance(g, dict) and g.get("Source") == "local" and g.get("Name") for g in guests)):
        return {"status": "UNRESOLVED", "reason": "Tart local inventory unavailable"}
    total, cpu = h["memory_mib"], h["cpu_count"]
    if type(total) is not int or type(cpu) is not int or min(total, cpu) <= 0:
        return {"status": "NOT_TESTED", "reason": "CPU/RAM facts unavailable"}
    mem = reads.get("memory", {})
    available = re.search(r"^MemAvailable:\s+(\d+)\s+kB$", mem.get("stdout", ""), re.M)
    if mem.get("rc") != 0 or not available:
        return {"status": "UNRESOLVED", "reason": "current available RAM missing"}
    try:
        selected = proposal_pool(profile.get("network", {}), "preview", h["mounts"])
    except Refusal as exc:
        return {"status": "NOT_TESTED", "refusal_class": exc.kind, "reason": str(exc), "host_id": h["id"]}
    mount = next(m for m in h["mounts"] if m["mount"] == selected["filesystem"]
                 and m["device"] == selected["source"])
    disk_bytes = mount["size_available"]
    pool = {"filesystem": mount["mount"], "available_bytes": disk_bytes,
            "reserve_bytes": selected["reserve_gib"] * GIB}
    host = {"memory_mib": total, "available_memory_mib": int(available.group(1)) // 1024,
            "vcpus": cpu}
    try:
        free, reserve = size_budget(host, pool, [], provisional=not profile["policy"].get("unattended", False),
                                    policy=profile["policy"])
    except Refusal as exc:
        return {"status": "NOT_TESTED", "refusal_class": exc.kind, "reason": str(exc), "host_id": h["id"]}
    budget = {**free, "slots": cap - len(guests)}
    # Temporary labels only; no provisional identity is returned or enrolled.
    try:
        policy = profile["policy"]
        names = candidate_names(policy, "preview") if lan_topology(policy) or 'layout' in policy else ["preview-one", "preview-two"]
        allocator = select_capacity_layout if lan_topology(policy) else select_layout
        nodes, _, remaining = allocator("preview", names, workers, policy, {}, [], budget)
        selected_names = {n["cluster"] for n in nodes}
        names = [name for name in names if name in selected_names]
    except Refusal as exc:
        return {"status": "NOT_TESTED", "refusal_class": exc.kind,
                "reason": str(exc), "host_id": h["id"],
                "host_reserve_mib": reserve, "candidate_disk_gib": free["disk_gib"]}
    return {"status": "NOT_TESTED", "reason": "provisional clean-host layout only",
            "host_id": h["id"], "host_reserve_mib": reserve, "candidate_storage_mount": mount["mount"],
            "observed_tart_slots": len(guests), "local_inventory_reads_complete": inventory_complete, "global_ledger_verified": False,
            "dhcp_provider_verified": False, "effect_authorized": False,
            "clusters": [{"ordinal": i+1, "nodes": [
                {key: n[key] for key in ("role", "vcpus", "memory_mib", "disk_gib")}
                for n in nodes if n["cluster"] == name]} for i, name in enumerate(names)],
            "remaining_candidate_budget": remaining}


def enrollment_dns_names(profile):
    names = {value.lower() for host in profile["hosts"] for value in (host["id"], host["address"])
             if FQDN.fullmatch(value.lower())}
    policy, network = profile["policy"], profile.get("network", {})
    if network.get("api_dns") is not None:
        names.add(network["api_dns"]["host"])
        if resolver_fqdn := network["api_dns"].get("resolver_fqdn"):
            names.add(resolver_fqdn)
    else:
        clusters = {*policy.get("layout", {}).get("debian", []), *policy.get("expansion", {})}
        names.update(fqdn for cluster, fqdn in network.get("api_fqdns", {}).items() if cluster in clusters)
    return sorted(names)

def internal_zone(network):
    if (zone := network.get("public_domain")) is None:
        return None
    require(isinstance(zone, str) and FQDN.fullmatch(zone) and not zone.endswith((".internal", ".local")),
            "network.public_domain must be a lowercase public domain")
    return zone.split(".", 1)[0] + ".internal"

def _dns_name(pkt, off):
    """Read a bounded DNS name, preserving label boundaries through compression."""
    seen, labels, end, size = set(), [], None, 1
    while True:
        require(0 <= off < len(pkt) and off not in seen, "invalid DNS name")
        seen.add(off)
        length = pkt[off]
        if length == 0:
            return tuple(labels), end if end is not None else off + 1
        if (length & 0xC0) == 0xC0:
            require(off + 1 < len(pkt), "truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | pkt[off + 1]
            require(pointer < off, "invalid DNS compression pointer")
            if end is None:
                end = off + 2
            off = pointer
            continue
        require(length < 64 and off + 1 + length <= len(pkt), "invalid DNS label")
        size += length + 1
        require(size <= 255, "DNS name exceeds wire limit")
        labels.append(pkt[off + 1:off + 1 + length].lower())
        off += 1 + length


def _dns_header(resp, txid, question):
    require(len(resp) >= 12, "short DNS response")
    rxid, flags, questions, answers, authorities, additional = struct.unpack("!HHHHHH", resp[:12])
    require(rxid == txid and flags & 0x8000 and not flags & 0x7800 and questions == 1,
            "DNS response header differs from query")
    name, off = _dns_name(resp, 12)
    require(name == question and off + 4 <= len(resp) and resp[off:off + 4] == struct.pack("!HH", 1, 1),
            "DNS response question differs from query")
    return flags, answers, authorities + additional, off + 4


def _dns_recv_exact(sock, count):
    chunks = []
    while count:
        chunk = sock.recv(count)
        if not chunk:
            raise OSError("short DNS TCP frame")
        chunks.append(chunk)
        count -= len(chunk)
    return b"".join(chunks)


def _dns_query_a(host, resolver):
    txid = int.from_bytes(os.urandom(2), "big")
    question = tuple(host.rstrip(".").lower().encode("ascii").split(b"."))
    require(all(0 < len(label) < 64 for label in question), "invalid DNS query name")
    qname = b"".join(bytes([len(label)]) + label for label in question) + b"\x00"
    require(len(qname) <= 255, "DNS query name exceeds wire limit")
    query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    endpoint = (str(ipaddress.IPv4Address(resolver)), 53)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        sock.sendto(query, endpoint)
        resp, peer = sock.recvfrom(65535)
    require(peer == endpoint, "DNS response came from a different resolver")
    flags, answers, other, off = _dns_header(resp, txid, question)
    if flags & 0x0200:
        with socket.create_connection(endpoint, timeout=2.0) as tcp:
            tcp.sendall(struct.pack("!H", len(query)) + query)
            (rlen,) = struct.unpack("!H", _dns_recv_exact(tcp, 2))
            resp = _dns_recv_exact(tcp, rlen)
        flags, answers, other, off = _dns_header(resp, txid, question)
        require(not flags & 0x0200, "truncated DNS TCP response")
    if flags & 0x000F:
        return set()
    addresses, aliases = {}, {}
    for index in range(answers + other):
        owner, off = _dns_name(resp, off)
        require(off + 10 <= len(resp), "truncated DNS record")
        rtype, rclass, _, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        require(off + rdlen <= len(resp), "truncated DNS record data")
        if index < answers and rclass == 1:
            if rtype == 1:
                require(rdlen == 4, "invalid DNS IPv4 record")
                addresses.setdefault(owner, set()).add(socket.inet_ntoa(resp[off:off + rdlen]))
            elif rtype == 5:
                target, end = _dns_name(resp, off)
                require(end == off + rdlen, "invalid DNS CNAME record")
                aliases.setdefault(owner, set()).add(target)
        off += rdlen
    require(off == len(resp), "unexpected trailing DNS response data")
    owner, seen = question, set()
    while owner in aliases:
        require(owner not in seen and len(aliases[owner]) == 1 and owner not in addresses,
                "cyclic or ambiguous DNS CNAME chain")
        seen.add(owner)
        owner = next(iter(aliases[owner]))
    return addresses.get(owner, set())


def management_ipv4(host, *, resolver=None):
    from admission import Refusal, ipv4

    try:
        if resolver is None:
            addresses = {str(ipv4(row[4][0])) for row in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)}
        else:
            addresses = {str(ipv4(addr)) for addr in _dns_query_a(host, resolver)}
    except (OSError, ValueError) as exc:
        raise Refusal("NETWORK_DRIFT", f"Management FQDN {host} has no usable IPv4 address") from exc
    if len(addresses) != 1:
        raise Refusal("NETWORK_DRIFT", f"Management FQDN {host} must resolve to one IPv4 address")
    return next(iter(addresses))

def domain_api_fqdns(profile):
    """Derive optional extra Kubernetes API SAN FQDNs per cluster from domains[] entries with api_san: true."""
    from admission import validate_domains
    entries = validate_domains(profile)
    clusters = profile.get("policy", {}).get("layout", {}).get("debian", [])
    extra = {}
    for entry in entries:
        if not entry.get("api_san"):
            continue
        scoped = entry.get("clusters", clusters)
        for cluster in clusters:
            if cluster in scoped:
                extra.setdefault(cluster, []).append({"key": entry["key"], "fqdn": f"api.{cluster}.{entry['name']}"})
    return extra


def api_dns_authority(profile, reports):
    from admission import fields, ipv4

    network, policy = profile.get("network", {}), profile["policy"]
    if "api_dns" not in network:
        return None
    config = fields(network["api_dns"], {"host", "transport"}, {"become_password_file", "fallback_resolvers", "resolver_fqdn"})
    host = config["host"]
    resolver_fqdn = config.get("resolver_fqdn", host)
    physical = {h[k] for h in profile["hosts"] for k in ("id", "address")}
    clusters = policy.get("layout", {}).get("debian", [])
    debian, = [h["id"] for h in profile["hosts"] if h["address"] != "self"]
    require(isinstance(host, str) and FQDN.fullmatch(host) and host not in physical,
            "set network.api_dns.host to the distinct enrolled R4 FQDN")
    require(isinstance(resolver_fqdn, str) and FQDN.fullmatch(resolver_fqdn) and resolver_fqdn not in physical,
            "set network.api_dns.resolver_fqdn to an enrolled LAN DNS FQDN (for example dns.internal)")
    require(all(FQDN.fullmatch(h["id"]) for h in profile["hosts"]) and "expansion" not in policy and not network.get("api_fqdns"),
            "R4-managed API DNS requires enrolled management FQDNs and derives the API names")
    require(isinstance(clusters, list) and clusters and all(isinstance(c, str) and ID.fullmatch(c) for c in clusters)
            and len(set(clusters)) == len(clusters), "policy.layout.debian requires unique lowercase DNS labels")
    names = {cluster: f"api.{cluster}.{debian}" for cluster in clusters}
    require(all(FQDN.fullmatch(fqdn) and fqdn not in physical | {host} for fqdn in names.values()),
            "derived API name is invalid or conflicts with an enrolled host")
    transport = fields(config["transport"], {"type"},
                       {"user", "identity_file", "known_hosts_file", "source_address", "host_key_alias", "host_key_alias_fqdn"}).copy()
    bootstrap = network.get('bootstrap_resolver')
    resolver = management_ipv4(resolver_fqdn, resolver=bootstrap) if bootstrap else management_ipv4(resolver_fqdn)
    if "source_address" not in transport:
        controller, = (h["id"] for h in profile["hosts"] if h["address"] == "self")
        transport = {**transport, "source_address": management_ipv4(controller, resolver=resolver)}
    resolvers = network.get("debian_resolvers")
    require(resolvers is None or (isinstance(resolvers, list) and resolvers), "invalid Debian resolver list")
    resolver = str(ipv4(resolvers[0])) if resolvers else resolver
    if (pin_name := transport.pop("host_key_alias_fqdn", None)) is not None:
        require(isinstance(pin_name, str) and FQDN.fullmatch(pin_name) and "host_key_alias" not in transport,
                "set one R4 SSH pin alias using its DNS name")
        transport["host_key_alias"] = management_ipv4(pin_name, resolver=resolver)
    configured_resolvers = None
    if "fallback_resolvers" in config:
        fallbacks = config["fallback_resolvers"]
        require(resolvers is None and isinstance(fallbacks, list) and 1 <= len(fallbacks) <= 2,
                "set one or two R4 fallback resolvers without a separate Debian resolver list")
        configured_resolvers = [resolver, *(str(ipv4(value)) for value in fallbacks)]
        require(len(configured_resolvers) == len(set(configured_resolvers)), "Debian resolvers must be distinct")
    if "lan" in network and not resolvers:
        reviewed = network["lan"].get("target_resolvers", [None])
        require(reviewed == configured_resolvers if configured_resolvers else reviewed[:1] == [resolver],
                "the R4 DNS configuration differs from the reviewed networkd resolver list")
    targets = make_inventory({"hosts": [{"id": host, "address": resolver, "roles": [], "wipe": [],
                              "authorize": ["discover"], "transport": transport}], "policy": {}}, False, reports)
    extra_names = domain_api_fqdns(profile)
    result = {"host": host, "targets": targets["all"]["hosts"], "resolver": resolver, "names": names,
              "extra_names": extra_names, "debian_resolvers": configured_resolvers}
    domain_zones = {entry["name"] for entry in profile.get("domains", [])
                    if entry.get("api_san") or entry.get("lan_dns")}
    private_zone = internal_zone(network)
    base_zones = {name.split(".", 1)[1] for name in [host, resolver_fqdn, *(entry["id"] for entry in profile["hosts"])]}
    if private_zone:
        base_zones.add(private_zone.split(".", 1)[1])
    zones = sorted(base_zones | domain_zones)
    require(not any(zone in {"local", "cluster.local", "in-addr.arpa", "ip6.arpa"}
                    or zone.endswith(".cluster.local") for zone in zones),
            "management zones must be separate from Kubernetes and multicast DNS")
    result["coredns_zones"] = zones
    if "become_password_file" in config:
        require("installation" in policy and resolvers, "new R4 enrollment uses a pre-authorized SSH key and unattended sudo")
        result["become_password_file"] = trusted_file(config["become_password_file"], secret=True)
    return result

def launch_profile(work, profile, first=False, *, activated=False):
    from admission import STATE_ROOT, load_intent, source_digest

    require(isinstance(profile.get('policy'), dict), 'expected policy mapping')
    require(profile.get('network', {}).get('calico_mode', 'bgp') == 'bgp',
            'greenfield enrollment requires native Calico BGP from the checked-in manifests')
    login = profile.get('network', {}).get('guest_login', 'operator')
    require(login in ('d', 'operator'), "network.guest_login must name d or operator")
    sudo = profile.get('network', {}).get('guest_sudo', False)
    require(type(sudo) is bool and (not sudo or login == 'd'), "network.guest_sudo requires the reviewed d login")
    hosts = profile.get('hosts')
    require(first or (isinstance(hosts, list) and any(isinstance(h, dict) and h.get('address') != 'self' for h in hosts)),
            f'enroll a Debian host under hosts[].address in {PROFILE}')
    installed = 'installation' in profile['policy']
    if installed:
        load_intent(profile)
    else:
        from admission import validate_domains
        validate_domains(profile)
        capacity_limits(profile)
    observations = work / ('activated-observations' if activated else 'observations')
    inventory = make_inventory(profile, first, observations)['all']
    api_dns = api_dns_authority(profile, observations)
    path = STATE / 'discovery.json'
    if installed:
        path = STATE_ROOT / 'installations' / profile['policy']['installation'] / 'report.json'
    return {'installed': installed, 'first': first, 'hosts': inventory['hosts'], 'profile': profile,
            'source': source_digest(), 'report_path': str(path), 'tilde_report_path': tilde_path(path),
            'variables': inventory['vars'],
            'dns_names': [] if first else enrollment_dns_names(profile),
            'api_dns': api_dns, 'internal_zone': internal_zone(profile.get('network', {})),
            'controller_identity': tilde_path(CONTROLLER_IDENTITY),
            'group': 'homelab_activated' if activated else 'homelab_physical'}


def discovery_report(work, launch):
    from admission import private_json
    from networkd import preflight

    profile = private_json(work / 'profile.json')
    require(load_profile() == (profile, launch['first']), 'reviewed profile changed')
    observations = [normalize(private_json(path)) for path in sorted((work / 'observations').glob('*.json'))]
    missing = sorted(set(launch['hosts']) - {h['id'] for h in observations})
    first = launch['first']
    complete = not first and not missing
    plan = preview(profile, observations) if not missing else {'status': 'NOT_TESTED', 'reason': 'discovery failed'}
    managed_dns = launch.get('api_dns')
    result = {'report_version': 2, 'status': 'PASS' if complete else 'NOT_TESTED', 'exit': 0 if complete else 10,
              'scope': 'authenticated read-only Ansible discovery preview', 'infrastructure_modified': False,
              'ansible_exit': 2 if missing else 0, 'observations': observations, 'missing_host_ids': missing,
              'ansible_core': json.loads((ROOT / 'kvm/toolchain.lock.json').read_bytes())['ansible_core']['version'],
              'plan_preview': plan, 'deployment_status': 'NOT_TESTED',
              'reason': 'discovery profile lacks a reviewed installation and effect receipts',
              'internal_zone': launch.get('internal_zone'),
              'networkd_preflight': preflight(profile, observations, (managed_dns or {}).get('debian_resolvers')
                                              or profile.get('network', {}).get('debian_resolvers'),
                                              (managed_dns or {}).get('resolver'))}
    if missing:
        result['refusal_class'] = 'AMBIGUOUS_STATE'
    elif first:
        result.update(status='PENDING_APPROVAL', refusal_class='APPROVAL_REQUIRED',
                      reason='review the discovery proposal and admit the deployment scope')
    elif profile["policy"].get("unattended") and result["networkd_preflight"]["status"] != "PASS":
        preflight_result = result["networkd_preflight"]
        result.update(status="UNRESOLVED", exit=10,
                      refusal_class=preflight_result.get("refusal_class", "AMBIGUOUS_STATE"),
                      reason=preflight_result.get("reason", "unattended enrollment requires a verified network handoff"))
    return result


def review_discovery(work, result):
    from admission import Refusal, private_json
    from operator_review import admit_review, observe_packages, prepare_review

    profile = private_json(work / 'profile.json')
    try:
        approval = admit_review(profile, observations=result['observations'])
    except Refusal as exc:
        result.update(status=exc.status, exit=10, refusal_class=exc.kind, reason=str(exc))
    else:
        if approval:
            return launch_profile(work, approval['profile'], activated=True), None, approval
        try:
            packages = observe_packages(profile, result)
            review = prepare_review(profile, result, packages)
            result['operator_review'] = {'status': 'PASS' if packages else 'NOT_TESTED', 'path': review['path']}
            if profile["policy"].get("unattended") and not packages:
                result.update(status="UNRESOLVED", exit=10, refusal_class="AMBIGUOUS_STATE",
                              reason="unattended enrollment requires the authenticated Debian package closure")
            return None, review, None
        except Refusal as exc:
            result['operator_review'] = {'status': exc.status, 'refusal_class': exc.kind, 'reason': str(exc)}
            if profile["policy"].get("unattended"):
                result.update(status=exc.status, exit=10, refusal_class=exc.kind, reason=str(exc))
    return None, None, None
