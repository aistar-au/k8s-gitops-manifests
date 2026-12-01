"""Read-only resolver rendering and persistent-owner validation."""
import ipaddress
import json
import re

from admission import check, sha


def resolver_configuration(servers, search=None):
    check(isinstance(servers, list) and 1 <= len(servers) <= 3 and len(set(servers)) == len(servers),
          'resolver endpoints must be a distinct bounded list')
    for value in servers:
        address = ipaddress.IPv4Address(value)
        check(not (address.is_loopback or address.is_unspecified or address.is_multicast),
              'resolver endpoint must identify a reachable DNS service')
    search = search or []
    check(isinstance(search, list) and len(search) <= 6 and len(set(search)) == len(search),
          'resolver search domains must be a distinct bounded list')
    for value in search:
        check(isinstance(value, str) and len(value) <= 253 and all(
              re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in value.split('.')),
              'invalid resolver search domain')
    return ('# Managed by homelab debian_resolver\n' + ''.join('nameserver ' + s + '\n' for s in servers)
            + ('search ' + ' '.join(search) + '\n' if search else ''))


def resolver_owner_matches(metadata, content, machine, servers, desired):
    if not (metadata.get('isreg') and metadata.get('uid') == 0 and metadata.get('mode') == '0600'):
        return False
    try:
        owner = json.loads(content)
    except (ValueError, TypeError):
        return False
    return owner == {'owner': 'debian_resolver', 'machine_id': machine,
                     'servers': servers, 'sha256': sha(desired.encode())}
