"""Read-only compilation of enrolled FQDN observations into the canonical intent."""
import copy
import ipaddress
import json
from pathlib import Path
import re
import shlex

from admission import Refusal, check
from discover import FQDN, management_ipv4, trusted_file


def fqdn_names(value):
    names = value.split(',') if isinstance(value, str) else value
    check(isinstance(names, list) and 2 <= len(names) <= 64, 'enroll physical host FQDNs')
    names = [name.strip().lower() for name in names]
    check(all(FQDN.fullmatch(name) for name in names) and len(set(names)) == len(names),
          'physical FQDNs must be unique lowercase DNS names')
    return names


def resolver_candidates(records):
    addresses = []
    for text in records:
        for address in re.findall(r'(?m)^\s*(?:nameserver\s+|nameserver\[\d+\]\s*:\s*)([0-9.]+)', text):
            parsed = ipaddress.IPv4Address(address)
            if not (parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast):
                addresses.append(str(parsed))
    return list(dict.fromkeys(addresses))


def fqdn_endpoint(name, resolvers):
    check(FQDN.fullmatch(name), 'invalid management FQDN')
    answers = set()
    for resolver in resolvers:
        try:
            answers.add(management_ipv4(name, resolver=resolver))
        except (OSError, ValueError, Refusal):
            continue
    if not answers:
        answers.add(management_ipv4(name))
    check(len(answers) == 1, 'management DNS candidates disagree for ' + name, 'NETWORK_DRIFT')
    return answers.pop()


def enrolled_transport(text, fqdn):
    """Consume native ssh -G output; never execute an SSH configuration helper."""
    fields = {}
    for line in text.splitlines():
        key, _, value = line.partition(' ')
        fields.setdefault(key, []).append(value)
    check(fields.get('proxycommand', ['none']) == ['none'] and fields.get('proxyjump', ['none']) == ['none'],
          'physical enrollment requires direct SSH without a proxy')
    user = fields.get('user', [''])[0]
    check(re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]{0,63}', user) and user != 'root',
          'enrolled SSH user must be non-root')
    identities = [str(Path(p).expanduser()) for p in fields.get('identityfile', [])
                  if Path(p).expanduser().is_file()]
    check(len(identities) == 1, 'enrollment must select one existing SSH identity for ' + fqdn)
    identity = trusted_file(identities[0], secret=True)
    pin_paths = [str(Path(p).expanduser()) for line in fields.get('userknownhostsfile', [])
                 for p in shlex.split(line) if Path(p).expanduser().is_file()]
    check(len(pin_paths) == 1, 'enrollment must select one existing known-hosts file for ' + fqdn)
    pins = trusted_file(pin_paths[0])
    alias = fields.get('hostkeyalias', [fqdn])[0]
    check(FQDN.fullmatch(alias), 'enrolled host-key alias must be an FQDN')
    return {'type': 'ssh', 'user': user, 'identity_file': identity,
            'known_hosts_file': pins, 'host_key_alias': alias}


def fqdn_profile(records, local_addresses, policy):
    """Capabilities choose adapters; the named inventory and trust checks delimit enrollment."""
    records = copy.deepcopy(records)
    check(len({r['fqdn'] for r in records}) == len(records), 'duplicate physical observation')
    local = [r for r in records if r['address'] in local_addresses]
    check(len(local) == 1, 'exactly one enrolled FQDN must identify the controller', 'AMBIGUOUS_STATE')
    remote = [r for r in records if r not in local]
    for record in remote:
        interfaces = json.loads(record['facts'].splitlines()[-1])
        check(record['address'] in {a['local'] for link in interfaces for a in link.get('addr_info', [])
                                   if a.get('family') == 'inet'},
              'DNS endpoint is absent from the authenticated host interfaces', 'NETWORK_DRIFT')
    providers = [r for r in remote if 'OS=debian' in r['facts'].splitlines()
                 and 'VERSION=13' in r['facts'].splitlines() and 'ARCH=x86_64' in r['facts'].splitlines()]
    resolvers = [r for r in remote if 'DNS_ACTIVE=yes' in r['facts'].splitlines()]
    check(len(providers) == len(resolvers) == 1 and providers[0] != resolvers[0],
          'require one Debian amd64 provider and one distinct enrolled R4 DNS service', 'AMBIGUOUS_STATE')
    host, router = providers[0], resolvers[0]
    machine = re.findall(r'(?m)^MACHINE_ID=([a-f0-9]{32})$', host['facts'])
    check(len(machine) == 1, 'provider machine identity is unavailable')
    result = copy.deepcopy(policy)
    result['policy']['apt_bootstrap'] = machine[0]
    result['hosts'] = [
        {'id': local[0]['fqdn'], 'address': 'self', 'roles': ['vm', 'verifier'],
         'authorize': ['discover', 'verify-lan'], 'wipe': []},
        {'id': host['fqdn'], 'address': host['fqdn'], 'roles': ['vm'],
         'authorize': ['discover', 'prerequisites', 'bridge', 'pool', 'vm', 'guest-ssh', 'lan-dns', 'kubernetes'],
         'wipe': [], 'transport': host['transport']},
    ]
    result['network']['api_dns'] = {'host': router['fqdn'], 'transport': router['transport'],
                                    'resolver_fqdn': router['fqdn']}
    result['network']['bootstrap_resolver'] = router['address']
    return result
