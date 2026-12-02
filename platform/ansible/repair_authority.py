"""Read-only planning of successor stages; Ansible publishes and signs the documents."""
import datetime as dt
from pathlib import Path
import secrets

from admission import EFFECT_ROLES, Journal, check, digest, private_json, receipt, sha
from lease import LOCK

REPAIR_ROLES = frozenset({'host_packages', 'libvirt_services', 'kvm_pool', 'kvm_guest',
                         'guest_enrollment', 'guest_runtime', 'r4_api_dns', 'control_plane', 'workers',
                         'bridge_apply', 'bridge_commit'})


def historical_phase(state, filename, profile):
    """Locate the signed receipt by its recorded hash; never rewrite a predecessor."""
    state = Path(state)
    path = state / filename
    data = private_json(path)
    candidates = set(state.glob('*.json'))
    candidates.update(Path(p).expanduser() for p in profile['refs'].values() if isinstance(p, str))
    matches = [p for p in candidates if p.is_file() and sha(p.read_bytes()) == data['receipt_sha256']]
    check(matches, 'historical phase receipt is unavailable', 'UNRESOLVED_TRANSACTION')
    reference = sorted(matches)[0]
    auth, checksum = receipt(str(reference), data['binding'], [], historical=True)
    check(auth['nonce'] == data['nonce'] and checksum == data['receipt_sha256'], 'historical receipt changed')
    return {'path': str(path), 'binding': data['binding'], 'nonce': data['nonce'],
            'receipt': str(reference), 'receipt_sha256': checksum}


def prepare_repair(run, role, name, inputs, phase, observation, *, documents):
    from operational_authority import directory, in_scope, signing_inputs
    from stage_authority import journal_stage, phase_journal

    work, state, profile, _, ledger, _, host, _, _ = run
    check(role in REPAIR_ROLES and EFFECT_ROLES[role] in host['authorize'],
          'stage has no enrolled repair authority', 'APPROVAL_REQUIRED')
    check(isinstance(observation, dict) and type(observation.get('needs_apply')) is bool,
          'repair requires a current live observation', 'AMBIGUOUS_STATE')
    original = phase_journal(phase, [EFFECT_ROLES[role]], historical=True)
    check(journal_stage(phase, name).get('state') == 'done',
          'repair cannot replace an unfinished predecessor stage', 'UNRESOLVED_TRANSACTION')
    origin = digest({'phase': original.identity, 'stage': name, 'role': role})
    parent, parent_data = Path(phase['path']), original.data
    existing = {}
    for path in state.glob('repair-*.journal.json'):
        data = private_json(path)
        binding = data.get('binding', {})
        if binding.get('repair_origin') == origin:
            check(binding.get('kind') == 'repair-stage-v1', 'unexpected repair journal', 'UNRESOLVED_TRANSACTION')
            existing[str(path)] = data
    seen = set()
    latest = phase
    while True:
        children = [(path, data) for path, data in existing.items()
                    if data['binding'].get('predecessor') == str(parent)]
        check(len(children) <= 1, 'repair history forks', 'UNRESOLVED_TRANSACTION')
        if not children:
            break
        path, data = children[0]
        check(path not in seen and data['binding'].get('predecessor_sha256') == digest(parent_data),
              'repair predecessor changed', 'UNRESOLVED_TRANSACTION')
        seen.add(path)
        request = str(Path(path).with_name(str.replace(Path(path).name, '.journal.json', '.request.json')))
        auth, checksum = receipt(request, data['binding'], [EFFECT_ROLES[role]], historical=True)
        check(data['nonce'] == auth['nonce'] and data['receipt_sha256'] == checksum,
              'repair signature differs from journal', 'APPROVAL_REQUIRED')
        current = {'path': path, 'binding': data['binding'], 'nonce': auth['nonce'],
                   'receipt': request, 'receipt_sha256': checksum}
        latest = current
        if data['stages'].get(name, {}).get('state') == 'pending':
            check(data['binding']['inputs_sha256'] == digest(inputs),
                  'resume the exact pending repair inputs', 'UNRESOLVED_TRANSACTION')
            return {'phase': current}
        check(data['stages'].get(name, {}).get('state') == 'done',
              'repair has no terminal stage evidence', 'UNRESOLVED_TRANSACTION')
        parent, parent_data = Path(path), data
    check(len(seen) == len(existing), 'unlinked repair history', 'UNRESOLVED_TRANSACTION')
    if not observation['needs_apply']:
        return {'phase': latest}
    binding = {'kind': 'repair-stage-v1', 'installation': profile['policy']['installation'],
               'debian_machine_id': phase['binding']['debian_machine_id'],
               'source_sha256': private_json(work / 'source.json'), 'profile_sha256': digest(profile),
               'locks_sha256': phase['binding']['locks_sha256'], 'ledger_sha256': digest(ledger),
               'plan_sha256': digest({'role': role, 'stage': name, 'inputs': inputs}),
               'inputs_sha256': digest(inputs), 'observation_sha256': digest(observation),
               'repair_origin': origin, 'predecessor': str(parent), 'predecessor_sha256': digest(parent_data),
               'role': role, 'stage': name}
    key = digest(binding)
    request_path, journal_path = (state / f'repair-{key}.{suffix}.json' for suffix in ('request', 'journal'))
    if request_path.exists():
        document = private_json(request_path)
    else:
        effects = [EFFECT_ROLES[role]]
        if role == 'libvirt_services' and inputs.get('allow_quiesce') and inputs.get('owned_guests'):
            effects.append('vm')
        document = {**binding, 'effects': sorted(set(effects)), 'nonce': secrets.token_hex(16),
                    'expires': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)).isoformat()}
    grant_root = directory(binding['installation'])
    grant = private_json(grant_root / 'grant.json')
    check(in_scope(request_path, document, grant),
          'repair exceeds enrolled source, host or effect delegation', 'APPROVAL_REQUIRED')
    if not request_path.with_suffix('.json.sig').exists():
        documents[str(request_path)] = document
        return {'signing': signing_inputs(request_path, grant_root)}
    auth, checksum = receipt(str(request_path), binding, document['effects'])
    journal = Journal(journal_path, binding, auth, checksum, LOCK)
    return {'phase': {'path': str(journal_path), 'binding': binding, 'nonce': auth['nonce'],
                      'receipt': str(request_path), 'receipt_sha256': checksum}}


def repair_in_scope(path, document, grant):
    from admission import SHA, STATE_ROOT, load_intent, read_ledger, source_digest
    from discover import load_profile

    profile, first = load_profile()
    scope = grant['scope']
    state = STATE_ROOT / 'installations' / scope['installation']
    role = document.get('role')
    if (first or role not in REPAIR_ROLES or not profile['policy'].get('unattended')
            or digest(profile) != scope['profile_sha256']
            or document.get('profile_sha256') != scope['profile_sha256']
            or document.get('installation') != scope['installation']
            or document.get('debian_machine_id') != scope['debian_machine_id']
            or document.get('source_sha256') != source_digest()
            or document.get('ledger_sha256') != digest(read_ledger(state / 'ownership.json'))
            or not set(document.get('effects', [])) <= set(grant['effects'])
            or EFFECT_ROLES[role] not in document.get('effects', [])):
        return False
    _, host = load_intent(profile)
    if not set(document['effects']) <= set(host['authorize']):
        return False
    binding = {k: v for k, v in document.items() if k not in {'nonce', 'expires', 'effects'}}
    if path != state / f'repair-{digest(binding)}.request.json':
        return False
    parent = Path(document['predecessor'])
    if parent.parent != state or not parent.name.endswith('.json'):
        return False
    previous = private_json(parent)
    if digest(previous) != document.get('predecessor_sha256') or previous['stages'].get(document['stage'], {}).get('state') != 'done':
        return False
    predecessor = previous['binding']
    if predecessor.get('debian_machine_id') != scope['debian_machine_id'] or predecessor.get('installation') != scope['installation']:
        return False
    historical_phase(state, parent.name, profile)
    return all(SHA.fullmatch(str(document.get(k, ''))) for k in (
        'inputs_sha256', 'plan_sha256', 'observation_sha256', 'repair_origin', 'locks_sha256'))
