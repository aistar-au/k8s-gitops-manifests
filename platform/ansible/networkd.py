"""Read-only networkd handoff planning from authenticated host observations."""
import ipaddress
import re

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from admission import Refusal, check, digest
from discover import ROOT, declared_host_observations
from estate import bridge_matches, direct_lan, lan_spec, linux_json


def bridge_timing(_=None):
    """Allow the rollback deadline, its bounded job and reconnect margin to elapse."""
    rollback, recovery, margin = 180, 120, 60
    return {'rollback': rollback, 'recovery': recovery, 'reconnect': rollback + recovery + margin}


def output(records, name):
    record = records.get(name, {})
    check(record.get("rc") == 0, f"required {name} observation unavailable", "AMBIGUOUS_STATE")
    return record["stdout"]


def nm_values(text, uplink):
    for device in text.split("\n\n"):
        if f"GENERAL.DEVICE:{uplink}" in device.splitlines():
            metadata = dict(line.split(":", 1) for line in device.splitlines() if ":" in line)
            options = dict(option.split(" = ", 1) for name, option in metadata.items()
                           if name.startswith("DHCP4.OPTION[") and " = " in option)
            return metadata, options
    raise Refusal("AMBIGUOUS_STATE", "NetworkManager's uplink ownership observation is unavailable")


def render(lan):
    root = ROOT / "ansible/roles/bridge_apply/templates"
    template = Environment(loader=FileSystemLoader(root), undefined=StrictUndefined, keep_trailing_newline=True)
    output_names = {"bridge.netdev": "00-homelab-bridge.netdev", "bridge.network": "00-homelab-bridge.network",
                    "uplink.network": "00-homelab-uplink.network", "ifupdown2.interfaces": "emergency.interfaces"}
    return {name: template.get_template(file + ".j2").render(stage={"lan": lan})
            for file, name in output_names.items()}


def network_files(lan):
    """The owned paths are shared by installation, live observation and rollback."""
    lan_spec(lan)
    files = {'/etc/systemd/network/' + name: content for name, content in render(lan).items()
             if name != 'emergency.interfaces'}
    physical = lan.get('physical_mac', lan['mac'])
    hardware = list(dict.fromkeys([physical, lan['mac'], *[nic['physical_mac'] for nic in lan.get('additional_interfaces', {}).values()]]))
    files['/etc/NetworkManager/conf.d/90-homelab-uplink.conf'] = (
        '# Managed by native Ansible bridge ownership.\n[keyfile]\n'
        'unmanaged-devices+=' + ';'.join('mac:' + mac for mac in hardware) + ';interface-name:br-lan\n')
    rules = '# Managed by native Ansible bridge ownership.\n'
    nics = {lan['uplink']: {'mac': lan['mac'], 'physical_mac': physical}, **lan.get('additional_interfaces', {})}
    for name, nic in nics.items():
        for address in dict.fromkeys([nic['mac'], nic['physical_mac']]):
            rules += ('SUBSYSTEM=="net", ACTION=="add|change", KERNEL=="' + name + '", '
                      'ATTR{address}=="' + address + '", ENV{ID_NET_MANAGED_BY}:="io.systemd.Network"\n')
    rules += ('SUBSYSTEM=="net", ACTION=="add|change", KERNEL=="br-lan", '
              'ATTR{address}=="' + lan['mac'] + '", ENV{ID_NET_MANAGED_BY}:="io.systemd.Network"\n')
    files['/etc/udev/rules.d/90-homelab-network.rules'] = rules
    for name, nic in lan.get('additional_interfaces', {}).items():
        text = ('[Match]\nName=' + name + '\nPermanentMACAddress=' + nic['physical_mac'] +
                '\n\n[Link]\nMACAddress=' + nic['mac'] + '\nRequiredForOnline=no\n' +
                ('ActivationPolicy=manual\n' if not nic['addresses'] else '') +
                '\n[Network]\nDHCP=' + ('ipv4' if nic['dhcp'] else 'no') +
                '\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=no\n')
        text += ''.join('Address=' + address + '\n' for address in nic['addresses'] if address != nic['dhcp'])
        if nic['dhcp']:
            text += ('\n[DHCPv4]\nClientIdentifier=mac\nUseDNS=no\nUseNTP=no\nUseHostname=no\n'
                     'UseRoutes=no\nUseGateway=no\n')
        for route in nic['routes']:
            text += '\n[Route]\n' + ''.join(key + '=' + str(value) + '\n' for key, value in route.items())
        files['/etc/systemd/network/00-homelab-nic-' + name + '.network'] = text
    return files


def networkmanager_released(lan, observed):
    if not observed.get('networkmanager_active'):
        return True
    for name in [lan['uplink'], 'br-lan', *lan.get('additional_interfaces', {})]:
        try:
            state, _ = nm_values(observed.get('nm_all', ''), name)
        except Refusal:
            return False
        if not re.match(r'^10(?:\s|$)', state.get('GENERAL.STATE', '')):
            return False
    return True


def ifupdown_release(text, names):
    """Keep unrelated interfaces and manual stanzas; remove only owned automatic activation."""
    check(all(re.fullmatch(r'[a-zA-Z0-9_-]{1,15}', name) for name in names), 'invalid owned NIC name')
    result = []
    for line in text.splitlines(keepends=True):
        match = re.match(r'^(\s*)(auto|allow-[a-zA-Z0-9_-]+)[ \t]+([^#\r\n]*)(.*)$', line.rstrip('\r\n'))
        if match:
            before = match[3].split()
            remaining = [name for name in before if name.split(':', 1)[0] not in names]
            if remaining != before:
                if remaining:
                    result.append(match[1] + match[2] + ' ' + ' '.join(remaining) +
                                  (' ' + match[4] if match[4] else '') + '\n')
                elif match[4]:
                    result.append(match[1] + match[4] + '\n')
                continue
        result.append(line)
    return ''.join(result)


def physical_handover(lan, observed):
    """Derive every physical NIC's retained L3 intent before disabling its predecessor."""
    links = {link['ifname']: link for link in observed['links']}
    locations = observed['physical_links']
    names = [name for name in links if any(name + ' -> ' in line and '/devices/virtual/' not in line
             for line in locations.splitlines())]
    check(lan['uplink'] in names, 'the management uplink is not an observed physical NIC', 'NETWORK_DRIFT')
    extra = {}
    previous = {**observed.get('retained_lan', {}).get('additional_interfaces', {}), **lan.get('additional_interfaces', {})}
    addresses = {link['ifname']: link.get('addr_info', []) for link in observed['addresses']}
    for name in names:
        if name == lan['uplink']:
            continue
        link = links[name]
        check(not link.get('master'), 'an additional physical NIC has a separately owned controller', 'OWNERSHIP_PROTECTED')
        fields, dhcp = nm_values(observed.get('nm_all', ''), name) if observed.get('nm_all') else ({}, {})
        if name in previous and (not observed.get('nm_all') or re.match(r'^10(?:\s|$)', fields.get('GENERAL.STATE', ''))):
            check(link['address'] in {previous[name]['mac'], previous[name]['physical_mac']},
                  'a retained physical NIC identity changed', 'NETWORK_DRIFT')
            extra[name] = previous[name]
            continue
        check(not any(a['family'] == 'inet6' and a.get('scope') == 'global' for a in addresses.get(name, [])),
              'global IPv6 on an additional physical NIC requires its supported native handover', 'NETWORK_DRIFT')
        ipv4s = [str(ipaddress.IPv4Interface(a['local'] + '/' + str(a['prefixlen'])))
                 for a in addresses.get(name, []) if a['family'] == 'inet']
        check(fields.get('GENERAL.TYPE', 'ethernet') == 'ethernet' or not ipv4s,
              'an active wireless physical NIC requires its native association adapter', 'NETWORK_DRIFT')
        leased = next((a for a in ipv4s if a.split('/')[0] == dhcp.get('ip_address')), None)
        check(not leased or dhcp.get('dhcp_client_identifier', '').lower() == '01:' + link['address'],
              'an additional DHCP NIC has an unsupported client identity', 'NETWORK_DRIFT')
        routes = []
        for row in observed['routes']:
            if row.get('dev') != name or row.get('protocol') == 'kernel':
                continue
            check(row.get('type', 'unicast') == 'unicast', 'unsupported physical NIC route type', 'NETWORK_DRIFT')
            route = {'Destination': '0.0.0.0/0' if row['dst'] == 'default' else row['dst']}
            for source, target in (('gateway', 'Gateway'), ('metric', 'Metric'), ('prefsrc', 'PreferredSource'), ('table', 'Table')):
                if source in row:
                    route[target] = row[source]
            routes.append(route)
        extra[name] = {'mac': link['address'], 'physical_mac': link.get('permaddr', link['address']),
                       'addresses': ipv4s, 'dhcp': leased, 'routes': routes,
                       'nm_uuid': fields.get('GENERAL.CON-UUID') if ipv4s else None}
    return lan_spec({**lan, 'additional_interfaces': extra})


def additional_interfaces_match(lan, observed):
    """Retained NIC intent must also match current kernel addresses and routes."""
    links = {link['ifname']: link for link in observed['links']}
    addresses = {link['ifname']: link.get('addr_info', []) for link in observed['addresses']}
    for name, nic in lan.get('additional_interfaces', {}).items():
        if name not in links or links[name].get('master') or links[name]['address'] != nic['mac']:
            return False
        found = {a['local'] + '/' + str(a['prefixlen']) for a in addresses.get(name, []) if a['family'] == 'inet'}
        if found != set(nic['addresses']):
            return False
        actual = []
        for row in observed['routes']:
            if row.get('dev') != name or row.get('protocol') == 'kernel':
                continue
            route = {'Destination': '0.0.0.0/0' if row['dst'] == 'default' else row['dst']}
            for source, target in (('gateway', 'Gateway'), ('metric', 'Metric'), ('prefsrc', 'PreferredSource'), ('table', 'Table')):
                if source in row:
                    route[target] = row[source]
            actual.append(route)
        normalize = lambda route: {**route, 'Metric': route.get('Metric', 0), 'Table': route.get('Table', 'main')}
        if {digest(normalize(r)) for r in actual} != {digest(normalize(r)) for r in nic['routes']}:
            return False
    return True


def candidate(debian, mac, target_resolvers=None, primary_resolver=None):
    routes = linux_json(debian, "routes")
    defaults = [r for r in routes if r.get("table", "main") == "main" and r["dst"] == "default"
                and "." in r.get("gateway", "")]
    check(len(defaults) == 1, "select a single observed IPv4 default route", "NETWORK_DRIFT")
    route = defaults[0]
    uplink = route["dev"]
    location = output(debian["linux"], "physical_links")
    check(any(f"{uplink} -> " in line and "/devices/virtual/" not in line for line in location.splitlines()),
          "default route is not on a verified standalone physical Ethernet", "NETWORK_DRIFT")
    links = linux_json(debian, "links")
    addresses = linux_json(debian, "addresses")
    link = next((r for r in links if r["ifname"] == uplink), None)
    interface = next((r for r in addresses if r["ifname"] == uplink), None)
    check(link is not None and interface is not None and link.get("link_type") == "ether",
          "wired uplink addresses or MAC are unavailable", "AMBIGUOUS_STATE")
    live_ipv4 = [ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}") for a in interface["addr_info"]
                 if a["family"] == "inet"]
    nm = output(debian["linux"], "nm_dhcp")
    fields, dhcp = nm_values(nm, uplink)
    leased = [a for a in live_ipv4 if str(a.ip) == dhcp.get("ip_address")]
    check(len(leased) == 1 and fields.get("GENERAL.CON-UUID") and dhcp.get("dhcp_server_identifier"),
          "the uplink DHCP or connection identity is unresolved", "NETWORK_DRIFT")
    dynamic = leased[0]
    resolver = output(debian["linux"], "resolver")
    current_resolvers = re.findall(r"^nameserver\s+(\S+)", resolver, re.M)
    if target_resolvers is None and primary_resolver:
        target_resolvers = list(dict.fromkeys([primary_resolver, *current_resolvers]))[:3]
    managers = output(debian["linux"], "managers")
    if mac["os"] == "Darwin":
        mac_route = output(mac["mac"], "debian_lan_route")
        peer = re.search(r"^\s*interface:\s*([a-zA-Z0-9_-]+)\s*$", mac_route, re.M)
        check(peer is not None, "launcher route to Debian has no observed interface", "NETWORK_DRIFT")
        peer_if = peer[1]
        mac_network = output(mac["mac"], "links")
        raw_interface = re.search(r"^" + re.escape(peer_if) + r":.*(?:\n[ \t].*)*", mac_network, re.M)
        check(raw_interface is not None, "launcher route interface is not in the local inventory", "NETWORK_DRIFT")
        verifier = [a for a in re.findall(r"^\s+inet (\S+) ", raw_interface[0], re.M)
                    if ipaddress.IPv4Address(a) in dynamic.network]
        check(len(verifier) == 1, "launcher must have one IPv4 address on this wired LAN", "NETWORK_DRIFT")
        target = next(iter(mac["mac"]["debian_lan_route"]["argv"][-1:]), "")
        local_probe = verifier[0]
        check(output(mac["mac"], "debian_lan_dhcp_server").strip() == dhcp["dhcp_server_identifier"]
              and output(mac["mac"], "debian_lan_dhcp_router").split() == [route["gateway"]],
              "the launcher and Debian uplink must use the same DHCP server and router", "NETWORK_DRIFT")
    else:
        import json
        mac_route = output(mac["linux"], "debian_lan_route")
        route_rows = json.loads(mac_route)
        check(len(route_rows) == 1 and route_rows[0].get("dev") and "gateway" not in route_rows[0],
              "Linux launcher must have a direct on-link route to Debian", "NETWORK_DRIFT")
        peer_if = route_rows[0]["dev"]
        local_addrs = [iface for iface in linux_json(mac, "addresses") if iface.get("ifname") == peer_if]
        verifier = [a["local"] for iface in local_addrs for a in iface.get("addr_info", [])
                    if a.get("family") == "inet" and ipaddress.IPv4Address(a["local"]) in dynamic.network]
        check(len(verifier) == 1, "Linux launcher must have one IPv4 address on this wired LAN", "NETWORK_DRIFT")
        target = next(iter(mac["linux"]["debian_lan_route"]["argv"][-1:]), "")
        local_probe = json.dumps(local_addrs)
    lan = lan_spec({
        "cidr": str(dynamic.network), "uplink": uplink, "mac": link["address"], "verifier": verifier[0],
        "physical_mac": link.get('permaddr', link['address']),
        "verifier_interface": peer_if, "nm_uuid": fields["GENERAL.CON-UUID"],
        "dhcp_cidr": str(dynamic), "static": sorted(str(a) for a in live_ipv4 if a != dynamic),
        "gateway": route["gateway"], "server": dhcp["dhcp_server_identifier"], "metric": route.get("metric", 0),
        "resolvers": current_resolvers,
        **({"target_resolvers": target_resolvers} if target_resolvers is not None else {}),
    })
    check(target in {str(a.ip) for a in live_ipv4}, "launcher route target is not an observed host address", "NETWORK_DRIFT")
    direct_lan(target, lan, mac_route, local_probe)
    observed = {"links": links, "addresses": addresses, "routes": routes, "resolver": resolver, "nm": nm,
                "networkd": "Id=systemd-networkd.service\nActiveState=active" in managers}
    check("Id=NetworkManager.service\nActiveState=active" in managers and bridge_matches(observed, lan, False),
          "observed host addresses, DHCP client ID or managers do not match the standalone handoff", "NETWORK_DRIFT")
    lan = physical_handover(lan, {**observed, 'physical_links': location, 'nm_all': nm})
    configs = render(lan)
    return {"lan": lan, "files": configs, "sha256": digest({"lan": lan, "files": configs})}


def preflight(profile, observations, target_resolvers=None, primary_resolver=None):
    try:
        controller, provider = declared_host_observations(profile, observations)
        prepared = candidate(provider, controller, target_resolvers, primary_resolver)
    except Refusal as exc:
        return {"status": exc.status, "reason": str(exc), "refusal_class": exc.kind}
    except (ValueError, TypeError, KeyError):
        return {"status": "UNRESOLVED", "reason": "networkd handoff facts have an unsupported shape"}
    libvirt = provider["linux"]
    inventory = all(libvirt.get(name, {}).get("rc") == 0 for name in ("domains_system", "domains_session"))
    return {"status": "PASS", "candidate": prepared, "apply_status": "PENDING_APPROVAL",
            "blockers": ["signed bridge scope and host-local rollback"] +
                        ([] if inventory else ["authoritative system and session libvirt inventory"])}
