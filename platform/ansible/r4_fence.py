"""Read-only planning for R4's existing scoped DNS permission boundary."""
import re

from admission import SHA, MACHINE_ID, check, digest, fields, source_digest


PREFIX = '# HOMELAB-DNS-WRITER '


def r4_record_binding(authority, node_domain, owned, lease, plan, targets, delegates, name, inputs):
    """Bind DNS publication to one owned guest and its sealed observed lease."""
    fields(inputs, {'cluster', 'fqdn', 'address', 'resolver'}, {'node'})
    cluster = inputs['cluster']
    candidates = [node for node in owned if node['cluster'] == cluster and
                  (node['name'] == inputs['node'] if 'node' in inputs else node['role'] == 'control-plane')]
    check(len(candidates) == 1, 'DNS publication requires one owned guest', 'APPROVAL_REQUIRED')
    owner, = candidates
    records = set()
    if authority and cluster in authority['names']:
        records.add(('api-dns-' + cluster, authority['names'][cluster]))
        records.update((f"api-dns-{cluster}-{item['key']}", item['fqdn'])
                       for item in authority.get('extra_names', {}).get(cluster, ()))
    if 'node' in inputs:
        records = {('node-dns-' + owner['name'], owner['name'] + '.' + node_domain)} if node_domain else set()
    check(authority and targets == authority['targets'] and not delegates
          and (name, inputs['fqdn']) in records and inputs['resolver'] == authority['resolver']
          and lease['plan_sha256'] == plan
          and lease['leases'].get(owner['mac'], {}).get('address') == inputs['address'],
          'DNS stage differs from the enrolled R4 endpoint, owned FQDN or sealed lease', 'APPROVAL_REQUIRED')


def r4_fence(ticket, observed):
    rows = [line.split('=', 1) for line in observed.splitlines() if '=' in line]
    facts = dict(rows)
    check(len(rows) == len(facts) and set(facts) == {'UID', 'HOME', 'MACHINE', 'BOOT', 'AUTHORITY'},
          'R4 target authority observations are incomplete', 'AMBIGUOUS_STATE')
    check(facts['UID'].isdigit() and int(facts['UID']) > 0 and re.fullmatch(r'/[a-zA-Z0-9_./-]+', facts['HOME'])
          and '..' not in facts['HOME'].split('/') and MACHINE_ID.fullmatch(facts['MACHINE'])
          and re.fullmatch(r'[a-f0-9-]{36}', facts['BOOT']), 'invalid R4 identity or private state location')
    check(ticket['role'] == 'r4_api_dns' and ticket['source'] == source_digest()
          and SHA.fullmatch(ticket['identity']['receipt_sha256']), 'R4 scope or source differs from admission')
    operation = digest({'nonce': ticket['identity']['nonce'], 'stage': ticket['stage'],
                        'role': ticket['role'], 'inputs': ticket['inputs'], 'targets': ticket['targets']})
    previous = facts['AUTHORITY']
    epoch, pending = 0, False
    if previous != '-':
        check(previous.startswith(PREFIX), 'unrecognized R4 writer authority', 'UNRESOLVED_TRANSACTION')
        tokens = previous[len(PREFIX):].split()
        check(len(tokens) == 8 and tokens[0] == facts['UID'] and tokens[1].isdigit()
              and all(SHA.fullmatch(value) for value in tokens[2:5]) and tokens[5] == facts['MACHINE']
              and re.fullmatch(r'[a-f0-9-]{36}', tokens[6]) and tokens[7] in {'pending', 'done'},
              'R4 writer identity or authority record changed', 'UNRESOLVED_TRANSACTION')
        epoch, pending = int(tokens[1]), tokens[7] == 'pending'
        check(not pending or tokens[2] == operation,
              'R4 has a different unfinished DNS operation', 'UNRESOLVED_TRANSACTION')
    line = PREFIX + ' '.join([facts['UID'], str(epoch + 1), operation, ticket['source'],
                             ticket['identity']['receipt_sha256'], facts['MACHINE'], facts['BOOT'], 'pending'])
    return {**facts, 'previous': previous, 'line': line, 'committed': line[:-len('pending')] + 'done',
            'epoch': epoch + 1, 'operation': operation, 'pending': pending,
            'directory': facts['HOME'] + '/.local/state/homelab/dns'}
