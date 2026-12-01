"""Normalize libvirt records and validate LAN observations."""
import ipaddress
import json
import re
import xml.etree.ElementTree as ET

from admission import Refusal, check, fields, ipv4, sha
from discover import GIB

OWNER_NS = "urn:homelab:automation:1"
ET.register_namespace("homelab", OWNER_NS)
MAC = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\Z")
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")


def linux_json(host, name):
    command = host["linux"].get(name, {})
    check(command.get("rc") == 0, f"Debian {name} observation unavailable", "AMBIGUOUS_STATE")
    return json.loads(command["stdout"])


def domain(doc):
    root = ET.fromstring(doc)
    owner = root.find("metadata/{" + OWNER_NS + "}cluster")
    memory = root.find("memory")
    mib = {"KiB": int(memory.text) / 1024, "MiB": int(memory.text)}[memory.get("unit", "KiB")]
    interfaces = []
    for iface in root.findall("devices/interface"):
        mac = iface.find("mac")
        source = iface.find("source")
        bridge = source.get("bridge") if source is not None and iface.get("type") == "bridge" else None
        interfaces.append({"mac": mac.get("address") if mac is not None else None, "bridge": bridge})
    disks = []
    for disk in root.findall("devices/disk"):
        source = disk.find("source")
        if source is not None:
            disks.append((disk.get("device"), tuple(sorted((k, v) for k, v in source.attrib.items() if k != "index"))))
    return {"uuid": root.findtext("uuid"), "name": root.findtext("name"), "type": root.get("type"),
            "interfaces": interfaces, "disks": disks, "owner": owner.get("config") if owner is not None else None,
            "cluster": owner.get("id") if owner is not None else None, "vcpus": int(root.findtext("vcpu")),
            "memory_mib": int(mib)}


def same_node(observed, node, pool, owner):
    if isinstance(observed, str):
        observed = domain(observed)
    directory = pool["path"] + "/" + node["name"]
    return (all(observed[k] == node[k] for k in ("uuid", "name", "cluster", "vcpus", "memory_mib"))
            and observed["type"] == "kvm" and observed["owner"] == owner
            and observed["interfaces"] == [{"mac": node["mac"], "bridge": "br-lan"}]
            and observed["disks"] == [("disk", (("file", directory + "/disk.qcow2"),)),
                                      ("cdrom", (("file", directory + "/seed.iso"),))])


def pool_definition(document):
    xml = ET.fromstring(document)
    return {"uuid": xml.findtext("uuid"), "path": xml.findtext("target/path"),
            "name": xml.findtext("name"), "type": xml.get("type")}


def libvirt_records(result):
    check(set(result) == {"system", "session"}, "libvirt inventory scope unavailable", "AMBIGUOUS_STATE")
    domains, cidrs, pools = {}, [], []
    for scope, data in result.items():
        parsed_active = {d["uuid"]: d for d in map(domain, data["active"])}
        for observed in map(domain, data["domains"]):
            key = observed["uuid"]
            check(key and key not in domains, "conflicting libvirt domain UUIDs", "CONFLICT")
            active = parsed_active.get(key)
            check(active is None or active == observed, "running and persistent domain definitions differ", "CONFLICT")
            domains[key] = {**observed, "scope": scope, "active": active is not None,
                            "autostart": key in data["autostart"]}
        check(set(parsed_active) <= domains.keys(), "missing persistent active domain definition", "AMBIGUOUS_STATE")
        for doc in data["networks"]:
            for nic in ET.fromstring(doc).findall("ip"):
                address = nic.get("address")
                if address and ":" not in address:
                    prefix = nic.get("prefix") or nic.get("netmask") or "32"
                    cidrs.append(str(ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)))
        for doc in data["pools"]:
            pool = pool_definition(doc)
            key = pool["uuid"]
            active = key in data["active_pools"]
            pool.update(scope=scope, active=active, autostart=key in data["automatic_pools"],
                        volumes=data["volumes"].get(key))
            check(not active or pool["volumes"] is not None, "pool volume query unavailable", "AMBIGUOUS_STATE")
            pools.append(pool)
    return domains, pools, cidrs


def verify_pool(expected, pools, live):
    # A matching name or storage target alone conveys no ownership.
    matches = [p for p in pools if p["name"] == expected["name"] or p["path"] == expected["path"]
               or p["uuid"] == expected["uuid"]]
    if not matches:
        return False
    check(len(matches) == 1, "ambiguous libvirt pool references", "CONFLICT")
    pool = matches[0]
    check(all(pool[k] == expected[k] for k in ("name", "path", "uuid"))
          and pool["scope"] == "system" and pool["type"] == "dir", "storage pool identity conflict", "OWNERSHIP_PROTECTED")
    return bool(not live or (pool["active"] and pool["autostart"]))


def observed_pool(expected, actual):
    filesystems = actual["mount"]["filesystems"]
    check(len(filesystems) == 1, "admitted storage mount has multiple filesystem observations", "CONFLICT")
    mount = filesystems[0]
    check(mount["target"] == expected["filesystem"] and mount["source"] == expected["source"]
          and mount["fstype"] in {"ext4", "xfs", "btrfs"} and "rw" in mount["options"].split(",")
          and not actual["path_symlink"], "storage mount, type or source differs from consent", "CONFLICT")
    return {"filesystem": expected["filesystem"], "available_bytes": int(mount["avail"]),
            "reserve_bytes": expected["reserve_gib"] * GIB}


def lan_spec(record):
    lan = fields(record, {"cidr", "verifier", "verifier_interface", "uplink", "mac", "nm_uuid", "dhcp_cidr",
                          "static", "gateway", "server", "resolvers", "metric"}, {"target_resolvers", "physical_mac", "additional_interfaces"})
    network = ipaddress.IPv4Network(lan["cidr"])
    for field in ("verifier_interface", "uplink"):
        check(re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", lan[field]), "invalid physical interface name")
    check(MAC.fullmatch(lan["mac"]) and UUID.fullmatch(lan["nm_uuid"]), "invalid LAN hardware or manager identity")
    check('physical_mac' not in lan or MAC.fullmatch(lan['physical_mac']), 'invalid permanent uplink MAC')
    additional = lan.get('additional_interfaces', {})
    check(isinstance(additional, dict) and len(additional) <= 63 and lan['uplink'] not in additional,
          'invalid additional physical NIC inventory')
    for name, nic in additional.items():
        check(re.fullmatch(r'[a-zA-Z0-9_-]{1,15}', name) and MAC.fullmatch(nic['mac'])
              and MAC.fullmatch(nic['physical_mac']), 'invalid physical NIC identity')
        check(nic['dhcp'] is None or nic['dhcp'] in nic['addresses'], 'DHCP address is absent from the NIC observation')
        for address in nic['addresses']:
            ipaddress.IPv4Interface(address)
        check(nic['nm_uuid'] is None or UUID.fullmatch(nic['nm_uuid']), 'invalid predecessor NIC connection')
        for route in nic['routes']:
            check(route.keys() <= {'Destination', 'Gateway', 'Metric', 'PreferredSource', 'Table'}
                  and 'Destination' in route, 'unsupported physical NIC route')
            ipaddress.IPv4Network(route['Destination'], strict=False)
            for field in ('Gateway', 'PreferredSource'):
                if field in route:
                    ipv4(route[field])
            check('Metric' not in route or type(route['Metric']) is int and 0 <= route['Metric'] < 2**32,
                  'invalid physical NIC route metric')
            check('Table' not in route or route['Table'] == 'main' or
                  type(route['Table']) is int and 0 < route['Table'] < 2**32, 'invalid physical NIC route table')
    for field in ("verifier", "gateway", "server"):
        check(ipv4(lan[field]) in network, "LAN endpoint outside the admitted on-link prefix")
    check(isinstance(lan["static"], list) and isinstance(lan["resolvers"], list)
          and 0 < len(lan["resolvers"]) <= 3 and type(lan["metric"]) is int and 0 <= lan["metric"] < 65536,
          "invalid LAN route or resolver bounds")
    addresses = [ipaddress.IPv4Interface(addr) for addr in [lan["dhcp_cidr"], *lan["static"]]]
    check(all(addr.network == network for addr in addresses) and len(set(addresses)) == len(addresses),
          "host addresses must be distinct on the admitted physical LAN")
    for resolver in lan["resolvers"]:
        ipv4(resolver)
    if "target_resolvers" in lan:
        ordered = lan["target_resolvers"]
        check(isinstance(ordered, list) and 1 <= len(ordered) <= 3, "expected an ordered Debian resolver list")
        endpoints = [ipv4(resolver) for resolver in ordered]
        excluded = {network.network_address, network.broadcast_address, *(address.ip for address in addresses)}
        check(len(set(endpoints)) == len(endpoints) and endpoints[0] in network and endpoints[0] not in excluded,
              "the primary resolver must be a separate on-link host and the resolver addresses must be distinct")
    return lan


def bridge_matches(o, lan, bridged):
    from networkd import additional_interfaces_match
    if not additional_interfaces_match(lan, o):
        return False
    links = {link["ifname"]: link for link in o["links"]}
    addresses = {link["ifname"]: link["addr_info"] for link in o["addresses"]}
    uplink = lan["uplink"]
    if uplink not in links or "LOWER_UP" not in links[uplink].get("flags", []):
        return False
    layer3 = "br-lan" if bridged else uplink
    if layer3 not in links or layer3 not in addresses or links[layer3]["address"] != lan["mac"]:
        return False
    found = {f"{a['local']}/{a['prefixlen']}" for a in addresses[layer3] if a["family"] == "inet"}
    expected = {lan["dhcp_cidr"], *lan["static"]}
    routes = [r for r in o["routes"] if r.get("table", "main") == "main" and r["dst"] == "default"]
    resolvers = [line.split()[1] for line in o["resolver"].splitlines() if line.startswith("nameserver ")]
    expected_resolvers = lan.get("target_resolvers", lan["resolvers"]) if bridged else lan["resolvers"]
    if found != expected or resolvers != expected_resolvers or len(routes) != 1:
        return False
    route = routes[0]
    if route.get("gateway") != lan["gateway"] or route.get("dev") != layer3 or route.get("metric", 0) != lan["metric"]:
        return False
    if bridged:
        lease = dict(re.findall(r"^(ADDRESS|SERVER_ADDRESS|ROUTER)=(.*)$", o.get("networkd_lease", ""), re.M))
        return (o["networkd"] and bool(o["networkd_bridge"])
                and lease == {"ADDRESS": lan["dhcp_cidr"].split("/")[0],
                              "SERVER_ADDRESS": lan["server"], "ROUTER": lan["gateway"]}
                and (o['networkmanager_unmanaged'] if 'networkmanager_unmanaged' in o else
                     re.search(r"^GENERAL.STATE:10(?:\s|$)", o["nm"], re.M) is not None)
                and links[uplink].get("master") == "br-lan"
                and not any(a["family"] == "inet" for a in addresses[uplink]))
    if o["networkd"] or "br-lan" in links or links[uplink].get("master"):
        return False
    nm = o["nm"].lower()
    mac_id = "01:" + lan["mac"]
    return (f"general.con-uuid:{lan['nm_uuid']}" in nm
            and f"dhcp_client_identifier = {mac_id}" in nm
            and f"dhcp_server_identifier = {lan['server']}" in nm
            and f"ip_address = {lan['dhcp_cidr'].split('/')[0]}" in nm
            and all(a["scope"] == "link" for a in addresses[uplink] if a["family"] == "inet6"))


def direct_lan(ip, lan, route, local):
    address = ipv4(ip)
    check(address in ipaddress.IPv4Network(lan["cidr"]) and ip != lan["verifier"],
          "destination is outside this physical verifier's LAN", "NETWORK_DRIFT")
    if route.lstrip().startswith("["):
        rows = json.loads(route)
        addrs = [a["local"] for iface in json.loads(local) for a in iface.get("addr_info", []) if a.get("family") == "inet"]
        check(len(rows) == 1 and rows[0].get("dev") == lan["verifier_interface"]
              and "gateway" not in rows[0] and lan["verifier"] in addrs,
              "launcher does not have an independent on-link route to the enrolled endpoint", "NETWORK_DRIFT")
        return
    check(local.strip() == lan["verifier"]
          and re.search(r"^\s*interface:\s*" + re.escape(lan["verifier_interface"]) + r"\s*$", route, re.M)
          and "GATEWAY" not in route,
          "launcher does not have an independent on-link route to the enrolled endpoint", "NETWORK_DRIFT")


def guest_lease(o, node, binding, lan):
    lease = dict(line.split("=", 1) for line in o["leases"] if "=" in line and not line.startswith("#"))
    addresses = [a["local"] for a in o["interface"]["addr_info"] if a["family"] == "inet" and a.get("dynamic")]
    check(o["instance"] == node["uuid"] and o["name"] == node["name"] and o["interface"]["address"] == node["mac"],
          "SSH server did not return the owned guest identity", "CONFLICT")
    check(addresses == [binding["address"]] and lease.get("ADDRESS") == binding["address"]
          and lease.get("SERVER_ADDRESS") == lan["server"]
          and any(r.get("dst") == "default" and r.get("gateway") == lan["gateway"] for r in o["routes"]),
          "guest DHCP address or provider identity changed", "NETWORK_DRIFT")
    return {"address": binding["address"], "mac": node["mac"], "boot_id": o["boot_id"],
            "provider": lease["SERVER_ADDRESS"]}


def memory_layout(doc):
    """Read exact memory quantities; never truncate fractional MiB."""
    try:
        root = ET.fromstring(doc)
    except ET.ParseError as exc:
        raise Refusal("AMBIGUOUS_STATE", "invalid libvirt memory XML") from exc
    check(root.tag == "domain", "expected libvirt domain XML", "AMBIGUOUS_STATE")

    def quantity(tag, default=None):
        elements = root.findall(tag)
        if not elements and default is not None:
            return default
        check(len(elements) == 1, "missing or duplicate libvirt " + tag, "AMBIGUOUS_STATE")
        element = elements[0]
        value = (element.text or "").strip()
        factors = {"KiB": 1, "MiB": 1024}
        unit = element.get("unit", "KiB")
        check(value.isascii() and value.isdecimal() and unit in factors,
              "unsupported libvirt memory quantity", "AMBIGUOUS_STATE")
        kib = int(value) * factors[unit]
        check(kib > 0 and kib % 1024 == 0,
              "libvirt memory must be an exact positive MiB quantity", "AMBIGUOUS_STATE")
        return kib // 1024

    memory = quantity("memory")
    current = quantity("currentMemory", memory)
    check(current <= memory, "current guest memory exceeds configured memory", "CONFLICT")
    return {"memory_mib": memory, "current_memory_mib": current,
            "unsupported_layout": any(root.find(path) is not None for path in
                                      ("maxMemory", "devices/memory", "cpu/numa", "memoryBacking"))}


def definition_fingerprints(doc, *, vcpu=False):
    """Fingerprint persistent XML, masking only the admitted resource quantities."""
    root = ET.fromstring(doc, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True)))
    full = sha(ET.canonicalize(xml_data=doc, with_comments=True).encode())
    # Compare the same persistent XML after removing only the two permitted
    # resource fields. Never substitute a regenerated domain template.
    for tag in ("memory", "currentMemory"):
        for element in root.findall(tag):
            ET.Element.remove(root, element)
    if vcpu:
        sockets = root.findall("vcpu")
        check(len(sockets) == 1 and len(sockets[0]) == 0 and "current" not in sockets[0].attrib
              and all(root.find(path) is None for path in ("vcpus", "cpu/topology", "cpu/numa")),
              "vCPU growth requires a simple fixed CPU layout", "UNSUPPORTED_HARDWARE")
        sockets[0].text = "__HOMELAB_VCPUS__"
    identity = sha(ET.canonicalize(xml_data=ET.tostring(root, encoding="unicode"),
                                   with_comments=True).encode())
    return {"definition_sha256": full, "non_memory_definition_sha256": identity}


def observed_state(resize, persistent, live):
    """Classify only exact signed before/after memory and non-memory identity."""
    before, after = resize["before_memory_mib"], resize["after_memory_mib"]
    from configuration import MINIMUM_MEMORY
    before_cpu, after_cpu = resize.get("before_vcpus"), resize.get("after_vcpus")
    cpu_change = "after_vcpus" in resize
    check(not cpu_change or (type(before_cpu) is int and type(after_cpu) is int
          and 0 < before_cpu < after_cpu and after >= before and resize["role"] == "worker"),
          "unsupported worker vCPU intent", "APPROVAL_REQUIRED")
    check(type(before) is int and type(after) is int and before > 0
          and (cpu_change or after > before or (resize["role"] == "worker" and MINIMUM_MEMORY["worker"] <= after < before))
          and resize["mode"] == "serial-cold-restart", "unsupported resize intent", "APPROVAL_REQUIRED")
    layout = memory_layout(persistent)
    fingerprints = definition_fingerprints(persistent, vcpu=cpu_change)
    identity = domain(persistent)
    check(not layout["unsupported_layout"]
          and fingerprints["non_memory_definition_sha256"] == resize["non_memory_definition_sha256"]
          and all(identity[k] == resize[k] for k in ("uuid", "name", "cluster")),
          "persistent resize identity changed", "OWNERSHIP_PROTECTED")
    geometry = (layout["memory_mib"], layout["current_memory_mib"], identity["vcpus"] if cpu_change else None)
    if geometry == (before, before, before_cpu):
        check(fingerprints["definition_sha256"] == resize["definition_sha256"],
              "original resize definition changed", "OWNERSHIP_PROTECTED")
        state = "BEFORE"
    elif geometry == (after, after, after_cpu):
        state = "TARGET"
    elif not cpu_change and geometry == (after, before, None):
        state = "MAX_ONLY"
    else:
        check(False, "unexpected resize memory geometry", "CONFLICT")
    if live is None:
        return state + "_STOPPED"
    live_layout = memory_layout(live)
    check(state != "MAX_ONLY" and not live_layout["unsupported_layout"]
          and live_layout == layout and domain(live) == identity,
          "running resize definition differs from persistent allocation", "CONFLICT")
    return state + "_RUNNING"


def memory_definition_parts(persistent, resize):
    """Normalize existing XML into immutable segments for the guest role's Jinja template."""
    check(observed_state(resize, persistent, None) in {"BEFORE_STOPPED", "MAX_ONLY_STOPPED"},
          "memory rendering requires the admitted persistent definition", "OWNERSHIP_PROTECTED")
    root = ET.fromstring(persistent, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True)))
    marker = "__HOMELAB_MEMORY_KIB__"
    check(marker not in persistent, "ambiguous memory template marker", "OWNERSHIP_PROTECTED")
    for tag in ("memory", "currentMemory"):
        targets = root.findall(tag)
        check(len(targets) == 1 and len(targets[0]) == 0,
              "resize requires explicit simple memory fields", "UNSUPPORTED_HARDWARE")
        targets[0].text = marker
        targets[0].set("unit", "KiB")
    if "after_vcpus" in resize:
        root.find("vcpu").text = str(resize["after_vcpus"])
    parts = ET.tostring(root, encoding="unicode").split(marker)
    check(len(parts) == 3, "unexpected memory template geometry")
    candidate = str(resize["after_memory_mib"] * 1024).join(parts)
    check(observed_state(resize, candidate, None) == "TARGET_STOPPED",
          "rendered XML changed non-memory identity or target geometry", "OWNERSHIP_PROTECTED")
    return parts
