"""Journal and inventory handoff for a role selected by the playbook."""
import json
import os
import re
from pathlib import Path

from ansible.plugins.action import ActionBase

from admission import (EFFECT_ROLES, READ_ROLES, STATE_ROOT, Journal, Refusal, append_event, check,
                       checked_id, digest, expiry, fields, ipv4, load_intent, owned_values, private_json, read_ledger,
                       receipt, serial_position, sha, stage_name)
from lease import LOCK, verify_active_lease

ENROLLMENT_PREDECESSOR = 'bb1bb809a52df5e72d5d334b467b9ce52a16229543de801aeecdb286062028ca'
ENROLLMENT_PREDECESSOR_FILES = {
    'ansible/admission.py': 'ae64bab05d7d42117748ceeb0ac3d883ce2e92dcd62d541530e7f3439c03db27',
    'ansible/stage_authority.py': '4561a9c2cb4e0cf2bed0c9e507787d9eb1f34048bf503c6c2e286e062664e334',
    'ansible/action_plugins/homelab_stage.py': '30cccbc2cf030c971a7157d69af2aedc306517579322c3c9ff33afcf05530810',
    'ansible/discover.py': '6cc6ae4ef460d193fed9278480a61f51cf235c363306d2a539d551813b819bde',
    'ansible/guest.yaml': '1c0fe42e19f6eae306b5f1fa4dcc6210d40ab5724012d874fefd9cc049315b5d',
    'ansible/guests.yaml': '95dd32f7b5acb5f7e7ae9da851148b59d9132e2852c464179550a259b5757f7c',
    'ansible/runtime.yaml': '0140d08a46aa749fec24aafaa8e1d0f8eaa938e567e5dd2dae25220783dfb275',
    'ansible/templates/discovery_proposal.yaml.j2': '9eed396801c5790c3af9bb0bcac304bc5346a43b35f655a80d6eeff855946bfa',
    'ansible/roles/guest_enrollment/tasks/main.yml': 'cad50c2a0d0ed9b724a7aa558f9adfab816421773422dc878f90aa1cfe366bca',
    'ansible/roles/kvm_guest/tasks/define.yml': 'ab7388389db9bcd124ea63d3b77a4edf7528ac5033d8ec1ca70751c4925eee9a',
    'ansible/roles/kvm_guest/templates/user-data.j2': '0e6e31b2aa1af38efdbeb2b83af7625fe6317ccde91e0279eb449b139b59ca82',
}
ENROLLMENT_REPAIR_FILES_SHA256 = '3f91588845c147b9c692f8b17965f3818aa189fdb236041d05462893bcd0f7d7'
ENROLLMENT_RESUME_ROLES = {'guest_enrollment', 'guest_runtime', 'r4_api_dns', 'control_plane',
                           'workers', 'kubernetes_probe', 'package_plan'}


def enrollment_resume(state, original):
    """Recognize the reviewed NoCloud account correction on a sealed LAN installation."""
    from admission import ROOT, source_digest

    if original != ENROLLMENT_PREDECESSOR:
        return False
    journal = private_json(state / 'transaction.json')
    if journal.get('verified') is True or journal['binding']['source_sha256'] != original:
        return False
    seal = private_json(state / 'plan.json')
    plan = seal['plan']
    nodes = {node['name']: node for node in plan['nodes']}
    stages = journal['stages']
    ledger = read_ledger(state / 'ownership.json')
    leases = private_json(state / 'guest-dhcp-current.json')
    return (seal['binding']['source_sha256'] == original
            and journal['binding']['plan_sha256'] == seal['binding']['plan_sha256'] == plan['sha256']
            and digest({k: v for k, v in plan.items() if k != 'sha256'}) == plan['sha256']
            and bool(nodes) and owned_values(ledger, 'guest') == nodes
            and set(owned_values(ledger, 'server-key')) == set(nodes)
            and all(stages.get('vm-' + name, {}).get('state') == 'done' for name in nodes)
            and any('guest-enrollment-' + name in stages for name in nodes)
            and all(private_json(state / filename)['stages'][stage]['state'] == 'done'
                    for filename, stage in [('prerequisites.json', 'host-packages'), ('prerequisites.json', 'libvirt-services'),
                                            ('bridge-transaction.json', 'bridge')])
            and leases['plan_sha256'] == plan['sha256'] and leases['source_sha256'] == original
            and all(leases['leases'].get(n['mac'], {}).get('name') == n['name'] for n in nodes.values())
            and digest({path: sha((ROOT / path).read_bytes()) for path in ENROLLMENT_PREDECESSOR_FILES
                        if path != 'ansible/stage_authority.py'}) == ENROLLMENT_REPAIR_FILES_SHA256
            and source_digest(previous_files=ENROLLMENT_PREDECESSOR_FILES) == original)


ALLOWED_TAGS = {'all', 'discover', 'prerequisites', 'host', 'bridge', 'vms', 'k8s', 'reconcile', 'site', 'verify'}
FORBIDDEN_ENV = ('ANSIBLE_ROLES_PATH', 'ANSIBLE_ACTION_PLUGINS', 'ANSIBLE_FILTER_PLUGINS', 'ANSIBLE_CALLBACK_PLUGINS')


def report_file(work, state):
    """Use the per-run report; historical fixtures may supply only their durable report."""
    candidate = Path(work) / 'report.json'
    return candidate if candidate.is_file() else Path(state) / 'report.json'


def native_invocation():
    from ansible import context

    args = context.CLIARGS
    overrides = args.get('extra_vars')
    tags = set(args.get('tags') or ('all',))
    skip_tags = set(args.get('skip_tags') or ())
    return (args.get('step') is False and 'start_at_task' in args and args['start_at_task'] is None
            and isinstance(overrides, (list, tuple)) and not overrides
            and not skip_tags and bool(tags) and tags <= ALLOWED_TAGS
            and not any(os.environ.get(k) for k in FORBIDDEN_ENV))


def greenfield_bootstrap(machine, host_id):
    from admission import source_digest
    from discover import load_profile

    work, _ = verify_active_lease()
    profile = private_json(work / 'profile.json')
    _, host = load_intent(profile)
    state = STATE_ROOT / 'installations' / profile['policy']['installation']
    return (load_profile() == (profile, False) and source_digest() == private_json(work / 'source.json')
            and host['id'] == host_id and 'prerequisites' in host['authorize']
            and profile['policy']['apt_bootstrap'] == machine and not read_ledger(state / 'ownership.json')
            and not any(os.path.lexists(state / name) for name in ('plan.json', 'transaction.json', 'prerequisites.json')))


def phase_journal(phase, effects, historical=False):
    auth, checksum = receipt(phase['receipt'], phase['binding'], effects, historical=historical)
    check(auth['nonce'] == phase['nonce'] and checksum == phase['receipt_sha256'],
          'signed phase changed', 'APPROVAL_REQUIRED')
    return Journal(Path(phase['path']), phase['binding'], auth, checksum, LOCK)


def journal_stage(phase, name):
    path = Path(phase['path'])
    return private_json(path)['stages'].get(name, {}) if path.exists() else {}


def stage_call(ticket):
    return {'role': ticket['role'], 'inputs_sha256': digest(ticket['inputs']),
            'inventory_sha256': digest([ticket['targets'], ticket['endpoints']])}


def base_profile(profile):
    return {**profile, 'policy': {k: v for k, v in profile['policy'].items()
                                  if k not in {'expansion', 'expansion_worker_memory_mib'}},
            'refs': {k: v for k, v in profile['refs'].items() if not k.startswith('expansion_')}}


def verification_source(state, profile, source, compact):
    prefix = 'expansion-' if 'expansion' in profile['policy'] else ''
    path = state / (prefix + 'transaction.json')
    if not path.exists():
        return source
    journal = private_json(path)
    original = journal['binding']['source_sha256']
    if original == source:
        return source
    check(profile['policy']['require'] == ['k8s_lan'],
          f"Installation {profile['policy']['installation']} uses a site-enabled profile signed for source "
          f"{original[:12]}. Keep that profile with its signed checkout and review a separate greenfield installation.",
          'UNRESOLVED_TRANSACTION')
    if (not compact and profile.get('network', {}).get('guest_login') == 'd' and 'expansion' not in profile['policy']
            and not profile['policy'].get('resources', {}).get('compact_workers')
            and journal['binding'].get('envelope_scope', {}).get('profile_sha256') == digest(profile)
            and enrollment_resume(state, original)):
        return original
    check(journal.get('verified') is True and all(e['state'] == 'done' for e in journal['stages'].values())
          and (state / (prefix + 'plan.json')).is_file()
          and not compact and not (profile['policy'].get('unattended')
                                   and profile['policy'].get('resources', {}).get('compact_workers'))
          and 'installation_envelope' in profile['refs']
          and journal['binding'].get('envelope_scope', {}).get('profile_sha256') == digest(profile),
          'changed source can only verify an unchanged, completed LAN installation', 'UNRESOLVED_TRANSACTION')
    return original


class AuthorityAction(ActionBase):
    """Validate the launch seal and call the action's statically bound authority check."""

    plans_publication = False

    def run(self, tmp=None, task_vars=None):
        from discover import load_profile
        from admission import source_digest

        report = None
        try:
            work, owner_pid = verify_active_lease()
            profile = private_json(work / 'profile.json')
            state = STATE_ROOT / 'installations' / checked_id(profile['policy']['installation'])
            report = report_file(work, state)
            source = source_digest()
            check(private_json(work / 'source.json') == source, 'execution source changed', 'CONFLICT')
            check(load_profile() == (profile, False), 'reviewed profile changed', 'APPROVAL_REQUIRED')
            mac, host = load_intent(profile)
            worker_targets = {k: profile['policy'].pop(k) for k in ('worker_memory_mib', 'worker_vcpus', 'worker_per_cluster') if k in profile['policy']}
            ledger = read_ledger(state / 'ownership.json')
            # The separate resize receipt does not change the existing installation envelope.
            compact = profile['refs'].pop('compaction_receipt', None)
            if 'expansion' not in profile['policy']:
                check(not os.path.lexists(state / 'expansion-transaction.json'),
                      'resume with the signed expansion in the canonical YAML', 'UNRESOLVED_TRANSACTION')
            source = verification_source(state, profile, source, compact or worker_targets)
            args = json.loads(json.dumps(self._task.args))
            documents = {}
            if self.plans_publication:
                args['documents'] = documents
            data = self.apply((work, state, profile, source, ledger, mac, host, owner_pid, compact), **args)
            return {'changed': False, 'data': data, 'documents': documents}
        except (Refusal, ValueError, KeyError, TypeError, OSError, AttributeError, IndexError, StopIteration) as exc:
            reason = str(exc) if isinstance(exc, Refusal) else f'convergence input unavailable ({type(exc).__name__})'
            documents = getattr(exc, 'documents', {}).copy()
            if report:
                documents[str(report)] = {**private_json(report), 'status': getattr(exc, 'status', 'UNRESOLVED'),
                                          'exit': 10, 'reason': reason,
                                          'refusal_class': getattr(exc, 'kind', 'AMBIGUOUS_STATE')}
            return {'failed': True, 'msg': reason, 'documents': documents}


def observe_installation(run, historical_locks=None):
    work, state, profile, source, ledger, mac, host, _, compact = run
    import re
    from discover import ROOT, normalize
    from admission import signed_input
    from package_plan import package_bundle
    from libvirt_units import OVERRIDES, SOCKETS, UNITS

    launch = private_json(work / 'inventory.json')['all']
    facts = {v['id']: v for p in Path(launch['vars']['report_directory']).glob('*.json') if (v := normalize(private_json(p)))}
    inventory = launch['hosts']
    check(facts.keys() == inventory.keys(), 'physical observations are incomplete', 'AMBIGUOUS_STATE')
    local, debian = facts[mac['id']], facts[host['id']]
    supported_controllers = {('Darwin', 'arm64'), ('Linux', 'x86_64'), ('Linux', 'amd64'),
                             ('Linux', 'aarch64'), ('Linux', 'arm64')}
    check((local['os'], local['architecture']) in supported_controllers and
          (debian['distribution'], debian['distribution_major_version'], debian['architecture']) == ('Debian', '13', 'x86_64')
          and re.fullmatch('[a-f0-9]{32}', debian['machine_id'] or '') and debian['kvm'].get('ischr'),
          'unsupported physical host pair', 'UNSUPPORTED_HARDWARE')
    from configuration import guest_image_policy
    prior_plan = private_json(state / 'plan.json')['plan'] if (state / 'plan.json').is_file() else None
    # A bridge or management-key record alone is a completed prerequisite, not
    # evidence of installed guests. Preserve legacy guest/deployment protection.
    prior_image = (prior_plan.get('guest_image', 'debian') if prior_plan is not None
                   else ('debian' if (owned_values(ledger, 'guest') or (state / 'transaction.json').is_file()) else None))
    guest_image = guest_image_policy(profile['policy'], existing_image=prior_image)
    if guest_image == 'ubuntu':
        cpu_isa = debian['linux'].get('cpu_isa', {})
        check(cpu_isa.get('rc') == 0 and re.search(r'^\s*x86-64-v3\s+\(supported,', cpu_isa.get('stdout', ''), re.M) is not None,
              'Ubuntu amd64v3 guest image requires x86-64-v3 host CPU support', 'UNSUPPORTED_HARDWARE')
    check(not any(os.path.lexists(state / (name + '-activation.json')) for name in ('memory', 'elastic', 'worker-compaction'))
          and not (owned_values(ledger, 'worker-compaction') or owned_values(ledger, 'memory-revision')),
          'historical allocation needs its original reconciliation evidence', 'UNRESOLVED_TRANSACTION')
    from configuration import worker_resource_targets
    worker_targets = worker_resource_targets(private_json(work / 'profile.json')['policy'])
    if worker_targets:
        journal = state / 'transaction.json'
        check(compact is None and journal.is_file() and private_json(journal).get('verified') is True,
              'worker resource growth requires a verified base deployment and its enrolled signing grant', 'APPROVAL_REQUIRED')
        marker = state / 'compaction-request.json'
        if os.path.lexists(marker):
            request = private_json(marker)
            check(all(request.get('worker_' + key) == worker_targets.get(key) for key in ('memory_mib', 'vcpus', 'per_cluster')),
                  'resume with the exact worker targets in the existing signed request', 'UNRESOLVED_TRANSACTION')
        compact = str(marker)
    if compact is None and profile['policy'].get('unattended') and profile['policy'].get('resources', {}).get('compact_workers'):
        compact = str(state / 'compaction-request.json')
    recorded = owned_values(ledger, 'compaction')
    check(compact or (not os.path.lexists(state / 'compaction.json') or recorded),
          'unfinished compaction needs its original receipt', 'UNRESOLVED_TRANSACTION')
    execution_source = private_json(work / 'source.json')
    verification_only = source != execution_source and not enrollment_resume(state, source)
    expansion = profile['policy'].get('expansion')
    expansion_estate = profile['refs'].get('expansion_estate')
    checkpoint = profile['refs'].get('expansion_checkpoint')
    checkpoint_signers = profile['refs'].get('expansion_checkpoint_signers')
    if expansion is not None:
        check(isinstance(expansion, dict) and expansion and profile['policy']['require'] == ['k8s_lan']
              and 'installation_envelope' in profile['refs'] and compact is None
              and not os.path.lexists(state / 'compaction.json') and (state / 'transaction.json').is_file(),
              'expansion requires a completed LAN installation with no memory maintenance', 'UNRESOLVED_TRANSACTION')
        check(host['id'] in owned_values(ledger, 'bridge'),
              'expansion requires the existing owned bridge', 'OWNERSHIP_PROTECTED')
        profile = base_profile(profile)
        source = verification_source(state, profile, source, None)
    names = {name: f'kvm/{name}.lock.json' for name in ('toolchain', 'releases')}
    locks = {name: json.loads((ROOT / path).read_bytes()) for name, path in names.items()}
    if source != execution_source:
        expected = private_json(state / 'transaction.json')['binding']['locks_sha256']
        if digest(locks) != expected:
            check(historical_locks is not None and digest(historical_locks) == expected,
                  'the exact signed lock files are unavailable in local Git history', 'UNRESOLVED_TRANSACTION')
            locks = historical_locks
    manifest_path = next(iter(locks['releases']['calico'].values()))['calico']['repo_path']
    if 'debian_packages' in profile['refs']:
        packages, checksum = signed_input(profile['refs']['debian_packages'], 'homelab-packages')
    else:
        cached = state / 'host-packages.json'
        packages = {'host': private_json(cached)} if os.path.lexists(cached) else None
        checksum = digest(packages)
    return {'profile': profile, 'guest_image': guest_image, 'compaction_receipt': compact, 'host': host,
            'automatic_compaction': compact is not None and run[-1] is None, 'mac': mac, 'debian_facts': debian, 'mac_facts': local,
            'inventory': inventory, 'locks': locks, 'state': str(state), 'source': source, 'uid': os.getuid(),
            'verification_only': verification_only, 'execution_source': execution_source,
            'expansion': expansion, 'expansion_estate': expansion_estate, 'calico_manifest_path': manifest_path,
            'expansion_checkpoint': checkpoint, 'expansion_checkpoint_signers': checkpoint_signers,
            'packages': package_bundle(packages, locks['toolchain'], guest_image=guest_image) if packages is not None else None, 'package_sha256': checksum,
            'ledger_sha256': digest(ledger), 'owned_guests': list(owned_values(ledger, 'guest').values()),
            'libvirt': {'units': list(UNITS), 'sockets': list(SOCKETS), 'override_paths': list(OVERRIDES)}}


def prepare_installation(run, machine_id, locks, host_packages, *, documents):
    from install_envelope import (bind_site, completed_bridge_continuation, envelope_request,
                                  envelope_target, preallocation_bridge_ledger)
    from operational_authority import directory, enabled, in_scope, prepare_bootstrap, signing_inputs

    work, state, profile, source, ledger, _, _, _, _ = run
    reference = profile['refs'].get('installation_envelope')
    if source != private_json(work / 'source.json'):
        return None
    if 'expansion' in profile['policy']:
        request, scope, _, _, _, document = expansion_grant(run, machine_id, locks, host_packages, documents=documents)
        if not profile['policy'].get('unattended') or os.path.lexists(request.with_suffix('.json.sig')):
            return None
        base = directory(scope['installation'])
        check((base / 'signing-key').is_file() and (base / 'allowed-signers').is_file()
              and (base / 'grant.json').is_file() and in_scope(request, document, private_json(base / 'grant.json')),
              'the enrolled authority does not cover this YAML expansion', 'APPROVAL_REQUIRED')
        return signing_inputs(request, base)
    if not reference or not enabled(profile['policy']['installation'], profile):
        return None
    request = Path(reference).expanduser()
    expected = bind_site(envelope_request(profile, machine_id, source, locks, host_packages), profile)
    request, scope = envelope_target(state, request, expected['scope'])
    if os.path.lexists(request.with_suffix(request.suffix + '.sig')):
        return None
    if 'continuation' in scope:
        base = directory(scope['installation'])
        later = ['transaction.json', 'plan.json', 'compaction.json', 'expansion-plan.json', 'expansion-transaction.json']
        if completed_bridge_continuation(scope['continuation']):
            prefix = preallocation_bridge_ledger(state, scope, profile=profile)
            check(ledger == prefix and not any(os.path.lexists(state / n) for n in later),
                  'resume from the signed source recorded in installation-lineage.json', 'UNRESOLVED_TRANSACTION')
        else:
            if not isinstance(scope['continuation'], dict) or 'bridge' not in scope['continuation']:
                later.append('bridge-transaction.json')
            check(not ledger and not any(os.path.lexists(state / n) for n in later),
                  'resume from the signed source recorded in installation-lineage.json', 'UNRESOLVED_TRANSACTION')
        original = private_json(Path(reference).expanduser())
        candidate = {**expected, 'scope': scope, 'expires': original['expires']}
        create_request = not os.path.lexists(request)
        document = candidate if create_request else private_json(request)
        check(in_scope(request, document, private_json(base / 'grant.json'))
              and document['scope'] == scope and (base / 'signing-key').is_file(),
              'the enrolled grant does not cover this pending call', 'APPROVAL_REQUIRED')
        signing = signing_inputs(request, base)
        if create_request:
            signing['request_content'] = json.dumps(candidate, indent=2, sort_keys=True) + '\n'
        return signing
    check(request == state / 'installation-envelope-request.json',
          'unattended envelope must use the installation request path', 'APPROVAL_REQUIRED')
    return prepare_bootstrap(request, expected, profile, state, create_request=not os.path.lexists(request))


def site_checkpoint(state, profile, ledger):
    prefix = 'expansion-' if 'expansion' in profile['policy'] else ''
    seal, lan = (private_json(state / (prefix + n)) for n in ('plan.json', 'transaction.json'))
    check(profile['policy']['require'] == ['k8s_lan'] and lan.get('verified') is True
          and all(entry['state'] == 'done' for entry in lan['stages'].values())
          and lan['binding']['plan_sha256'] == seal['plan']['sha256'],
          'site deployment requires a verified LAN plan and repeat', 'UNRESOLVED_TRANSACTION')
    return seal['plan'], {'installation': profile['policy']['installation'], 'plan_sha256': seal['plan']['sha256'],
                          'ledger_sha256': digest(ledger), 'lan_checkpoint_sha256': digest(lan)}


def site_paths(state):
    names = ['site', 'site-recovery', 'site-vrrp-recovery']
    while (state / (names[-1] + '-transaction.json')).exists():
        names.append(f'site-vrrp-recovery-{len(names) - 1}')
    return [(state / (name + '-receipt.json'), state / (name + '-transaction.json')) for name in names]


def site_predecessor(path):
    previous = private_json(path)
    prefix = 'application-routes-' if path.name == 'site-transaction.json' else 'vrrp-'
    pending = [(name, entry.get('call', {}).get('role')) for name, entry in previous['stages'].items()
               if entry['state'] != 'done']
    check(not previous.get('verified') and len(pending) == 1 and pending[0][1] == 'site_apply'
          and pending[0][0].startswith(prefix)
          and previous['stages'][pending[0][0]]['state'] == 'pending',
          'site recovery requires one pending ' + prefix.rstrip('-') + ' stage', 'UNRESOLVED_TRANSACTION')
    return previous


def admit_phase(run, name, binding, needed, host_packages, plan=None, *, bridge_state=None, documents):
    work, state, profile, source, ledger, _, host, _, _ = run
    from install_envelope import (completed_bridge_continuation, continuation_checkpoints,
                                  envelope_target, extend_binding, preallocation_bridge_ledger, review_scope)

    if name == 'site':
        import datetime as dt
        import secrets
        from discover import load_profile
        from operational_authority import directory, in_scope, signing_inputs, site_review_digest

        site = load_profile(include_site=True)[0]['site']
        review = site.pop('review_sha256', None)
        site.pop('debian_resolver', None)
        site.pop('debian_operator_keys', None)
        production = site.get('production', {})
        restore = 'vrid' in production
        fields(binding, {'site_sha256', 'origins_sha256'} | ({'vip'} if restore else set()))
        check(binding['site_sha256'] == digest(site), 'site revision changed', 'APPROVAL_REQUIRED')
        effects = ['ingress', 'storage', 'tls']
        plan, checkpoints = site_checkpoint(state, profile, ledger)
        check(private_json(state / 'report.json').get('acceptance') == ['K8S_LAN_LIVE_PASS'],
              'site deployment requires a verified LAN plan and repeat', 'UNRESOLVED_TRANSACTION')
        if restore:
            vip = fields(binding['vip'], {'address', 'vrid', 'preferred'})
            ipv4(vip['address'])
            check(production.get('dhcp_excluded') is True and type(vip['vrid']) is int
                  and 1 <= vip['vrid'] <= 255 and vip['vrid'] == production['vrid']
                  and vip['preferred'] in {node['cluster'] for node in plan['nodes']},
                  'VIP recovery requires exact DHCP exclusion, VRRP identity and an owned cluster', 'APPROVAL_REQUIRED')
        binding.update(checkpoints, source_sha256=private_json(work / 'source.json'))
        paths = site_paths(state)
        paths[0] = (Path(site['receipt']).expanduser(), paths[0][1])
        position = max((i for i, (_, journal_path) in enumerate(paths) if journal_path.exists()), default=0)
        path = paths[position][1]
        observation_only = False
        if path.exists():
            current = private_json(path)
            stages = current['stages']
            observation_only = (current.get('verified') is True or (restore
                and {f"vrrp-{node['cluster']}" for node in plan['nodes']} <= stages.keys()
                and all(entry['state'] == 'done' for entry in stages.values())))
            if observation_only:
                binding['source_sha256'] = current['binding']['source_sha256']
            elif current['binding']['source_sha256'] != binding['source_sha256']:
                position += 1
        check(position < len(paths), 'site recovery requires an admitted predecessor', 'UNRESOLVED_TRANSACTION')
        reference, path = paths[position]
        retained = None
        if position:
            previous_ref, previous_path = paths[position - 1]
            previous = site_predecessor(previous_path)
            old = previous['binding']
            auth, checksum = receipt(str(previous_ref), old, effects, historical=True)
            check(site_review_digest({**old, 'effects': effects}) == site_review_digest({**binding, 'effects': effects})
                  and previous['nonce'] == auth['nonce'] and previous['receipt_sha256'] == checksum,
                  'pending site receipt or reviewed inputs changed', 'APPROVAL_REQUIRED')
            binding['site_predecessor_sha256'] = digest(previous)
            retained = {stage: data for stage, data in previous['stages'].items() if data['state'] == 'done'}
        if not os.path.lexists(reference.with_suffix(reference.suffix + '.sig')):
            check(not path.exists(), 'resume with the original site receipt', 'UNRESOLVED_TRANSACTION')
            request = {**binding, 'effects': effects}
            request_path = str(state / 'site-request.json')
            if review != site_review_digest(request):
                raise Refusal('APPROVAL_REQUIRED', f'review the site request in {request_path}',
                              documents={request_path: request})
            documents[request_path] = request
            base = directory(binding['installation'])
            check(all((base / name).is_file() for name in ('grant.json', 'signing-key', 'allowed-signers'))
                  and in_scope(reference, request, private_json(base / 'grant.json')),
                  'site receipt exceeds the enrolled installation and approved request', 'APPROVAL_REQUIRED')
            if not os.path.lexists(reference):
                unsigned = {**request, 'nonce': secrets.token_hex(16),
                            'expires': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).isoformat()}
                documents[str(reference)] = unsigned
            else:
                unsigned = private_json(reference)
            check({k: v for k, v in unsigned.items() if k not in ('expires', 'nonce')} == request
                  and expiry(unsigned['expires']) > dt.datetime.now(dt.timezone.utc),
                  'unsigned site receipt differs from the approved request or expired', 'APPROVAL_REQUIRED')
            return {'signing': signing_inputs(reference, base)}
        auth, checksum = receipt(str(reference), binding, effects, historical=observation_only)
        check(auth['effects'] == effects, 'site grant must be limited to media, ingress and recovered TLS', 'APPROVAL_REQUIRED')
        journal = Journal(path, binding, auth, checksum, LOCK)
        if retained is not None:
            check(not path.exists() or all(journal.data['stages'].get(k) == v for k, v in retained.items()),
                  'site recovery journal differs from the predecessor', 'UNRESOLVED_TRANSACTION')
            if not path.exists():
                documents[str(path)] = {**journal.identity, 'stages': retained}
        return {'path': str(path), 'binding': binding, 'receipt': str(reference), 'nonce': auth['nonce'],
                'receipt_sha256': checksum, 'site_revision': True}

    if 'expansion' in profile['policy']:
        if name == 'deployment':
            return admit_expansion(run, binding, host_packages, plan, documents=documents)
        profile = base_profile(profile)
        source = binding['source_sha256']

    reference = profile['refs'].get(name + '_receipt')
    scope = None
    original_ref = None
    if not reference and 'installation_envelope' in profile['refs']:
        reference = profile['refs']['installation_envelope']
        scope = review_scope(profile, binding['debian_machine_id'], source, binding['locks'], host_packages)
        original_ref = Path(reference).expanduser()
        reference, scope = envelope_target(state, original_ref, scope)
    binding.pop('locks')
    if scope:
        binding = extend_binding(binding, scope, name)
    filename = {'prerequisites': 'prerequisites.json', 'bridge': 'bridge-transaction.json', 'deployment': 'transaction.json'}[name]
    path = state / filename
    continuation = bool(scope and 'continuation' in scope)
    completed_bridge = bool(continuation and completed_bridge_continuation(scope['continuation']))
    resume_bridge = bool(continuation and isinstance(scope.get('continuation'), dict)
                         and 'bridge' in scope['continuation'] and not completed_bridge)
    check(not (completed_bridge and name == 'bridge'),
          'completed owned bridge cannot re-open a bridge transaction', 'OWNERSHIP_PROTECTED')
    if (continuation and name == 'prerequisites') or (resume_bridge and name == 'bridge'):
        path = state / f'{Path(filename).stem}-{source[:12]}.json'
    check(reference and set(needed) <= set(host['authorize']), 'reviewed scope or receipt is missing', 'APPROVAL_REQUIRED')
    reference = str(Path(reference).expanduser())
    historical = path.exists() and private_json(path).get('verified') is True
    check(historical or source == private_json(work / 'source.json') or enrollment_resume(state, source),
          'changed source requires a verified phase', 'UNRESOLVED_TRANSACTION')
    if name == 'deployment' and 'bridge' not in needed and 'lan' in profile.get('network', {}) and (
            not path.exists() or (completed_bridge and not historical)):
        from estate import bridge_matches, lan_spec
        lan = lan_spec(profile['network']['lan'])
        check(isinstance(bridge_state, dict) and bridge_matches(bridge_state, lan, True),
              'retained bridge must be read back and verified before guest deployment', 'NETWORK_DRIFT')
    auth, checksum = receipt(reference, binding, needed, historical=historical)
    phase = {'path': str(path), 'binding': binding, 'receipt': reference, 'nonce': auth['nonce'], 'receipt_sha256': checksum}
    journal = Journal(path, binding, auth, checksum, LOCK)
    if scope:
        anchor = state / 'installation-lineage.json'
        value = {'scope': scope, 'nonce': auth['envelope_nonce'], 'sha256': checksum}
        lineage = private_json(anchor) if anchor.exists() or continuation else None
        if continuation:
            info = continuation_checkpoints(state, original_ref, source)
            prior, bridge = info['packages'], info['bridge']
            previous = {'scope': prior['binding']['envelope_scope'], 'nonce': info['pred_envelope']['nonce'],
                        'sha256': prior['receipt_sha256']}
            if lineage == previous:
                later = ['transaction.json', 'plan.json', 'compaction.json', 'expansion-plan.json', 'expansion-transaction.json']
                if completed_bridge:
                    prefix = preallocation_bridge_ledger(state, scope, profile=profile)
                    check(name == 'prerequisites' and ledger == prefix
                          and not any(os.path.lexists(state / n) for n in later),
                          'resume from the signed source recorded in installation-lineage.json', 'UNRESOLVED_TRANSACTION')
                    prior_binding = {**prior['binding'], 'source_sha256': source, 'envelope_scope': scope}
                    check(prior_binding == binding, 'completed prerequisite plan changed', 'APPROVAL_REQUIRED')
                else:
                    if not resume_bridge:
                        later.append('bridge-transaction.json')
                    check(name == 'prerequisites' and not ledger and not any(os.path.lexists(state / n) for n in later),
                          'resume from the signed source recorded in installation-lineage.json', 'UNRESOLVED_TRANSACTION')
                seed = {**journal.identity, 'stages': prior['stages']}
                check(not path.exists() or journal.data == seed, 'replacement journal differs', 'UNRESOLVED_TRANSACTION')
                if not path.exists():
                    documents[str(path)] = seed
                documents[str(anchor)] = lineage = value
            check(lineage == value, 'installation lineage differs', 'UNRESOLVED_TRANSACTION')
            if completed_bridge:
                prefix = preallocation_bridge_ledger(state, scope, profile=profile)
                check(digest(prefix) == scope['continuation']['ledger_sha256'],
                      'completed-bridge ownership prefix changed', 'OWNERSHIP_PROTECTED')
                if name == 'prerequisites':
                    seed = {**journal.identity, 'stages': prior['stages']}
                    check(not path.exists() or (
                        journal.data.get('stages') == prior['stages']
                        and all(journal.data.get(k) == v for k, v in journal.identity.items())),
                        'replacement journal differs', 'UNRESOLVED_TRANSACTION')
                    if not path.exists():
                        documents[str(path)] = seed
            if resume_bridge and name == 'bridge':
                prior_binding = {**bridge['binding'], 'source_sha256': source, 'envelope_scope': scope}
                check(prior_binding == binding, 'pending bridge plan changed', 'UNRESOLVED_TRANSACTION')
                if not path.exists():
                    check(not ledger, 'recovery requires the pending bridge to be unowned', 'OWNERSHIP_PROTECTED')
                    documents[str(path)] = {**journal.identity, 'stages': bridge['stages']}
                phase['host_nonce'] = bridge['nonce']
            if name != 'prerequisites':
                progress = private_json(state / f'prerequisites-{source[:12]}.json')['stages']
                check(progress.get('host-packages', {}).get('state') == 'done'
                      and progress.get('libvirt-services', {}).get('state') == 'done',
                      'pending libvirt recovery blocks subsequent phases', 'UNRESOLVED_TRANSACTION')
        if lineage is not None:
            check(lineage == value, 'installation lineage differs', 'UNRESOLVED_TRANSACTION')
        else:
            check(not ledger, 'new envelope requires an empty ledger', 'OWNERSHIP_PROTECTED')
            documents[str(anchor)] = value
    return phase


def expansion_grant(run, machine_id, locks, host_packages, *, documents):
    from install_envelope import envelope_request
    work, state, profile, source, ledger, mac, host, pid, compact = run
    seal, original = (private_json(state / n) for n in ('plan.json', 'transaction.json'))
    base = seal['binding']
    previous = (work, state, base_profile(profile), base['source_sha256'], ledger, mac, host, pid, compact)
    predecessor = admit_phase(previous, 'deployment', {**base, 'locks': locks}, ['pool', 'vm', 'kubernetes'],
                              host_packages, documents=documents)
    check(original.get('verified') is True and all(e['state'] == 'done' for e in original['stages'].values())
          and seal['plan']['sha256'] == base['plan_sha256'] == digest({k: v for k, v in seal['plan'].items() if k != 'sha256'}),
          'expansion requires the authenticated completed predecessor', 'UNRESOLVED_TRANSACTION')
    request = state / 'expansion-request.json'
    effects = ['guest-ssh', 'kubernetes', 'vm']
    check(set(effects) <= set(host['authorize']), 'expansion exceeds host consent', 'APPROVAL_REQUIRED')
    expected = envelope_request(profile, machine_id, source, locks, host_packages)
    scope = expected['scope']
    scope['base_checkpoint_sha256'] = digest([seal, original])
    scope['ledger_anchor_sha256'] = (private_json(request)['scope']['ledger_anchor_sha256'] if request.exists() else digest(ledger))
    count = len(profile['policy']['expansion'])
    scope['request_limits']['clusters'] = [n + count for n in scope['request_limits']['clusters']]
    if request.exists():
        document = private_json(request)
    else:
        check(source == private_json(work / 'source.json'),
              'verification requires the original signed expansion receipt', 'APPROVAL_REQUIRED')
        document = {**expected, 'effects': effects}
        documents[str(request)] = document
    check(any(digest(ledger[:i]) == scope['ledger_anchor_sha256'] for i in range(len(ledger) + 1)),
          'expansion grant does not match an ownership ledger prefix', 'CONFLICT')
    return request, scope, effects, predecessor, original['stages'], document


def admit_expansion(run, binding, host_packages, plan, *, documents):
    from install_envelope import extend_binding
    _, state, profile, source, ledger, _, _, _, _ = run
    locks = binding.pop('locks')
    request, scope, effects, predecessor, retained, _ = expansion_grant(run, binding['debian_machine_id'], locks,
                                                                       host_packages, documents=documents)
    if not request.with_suffix('.json.sig').exists():
        raise Refusal('APPROVAL_REQUIRED', f'approve the bounded expansion grant at {request}',
                      documents={str(request): documents[str(request)]} if str(request) in documents else {})
    seal_path = state / 'expansion-plan.json'
    successor = {'binding': binding, 'plan': plan}
    check((not seal_path.exists() or private_json(seal_path) == successor)
          and source == binding['source_sha256'] and binding['plan_sha256'] == plan['sha256']
          == digest({k: v for k, v in plan.items() if k != 'sha256'}),
          'expansion requires the exact sealed successor', 'UNRESOLVED_TRANSACTION')
    binding = extend_binding(binding, scope, 'deployment')
    allowed = {}
    new_clusters = profile['policy']['expansion']
    for node in successor['plan']['nodes']:
        cluster, name = node['cluster'], node['name']
        if cluster not in new_clusters:
            continue
        allowed.update({'vm-' + name: 'kvm_guest', 'guest-enrollment-' + name: 'guest_enrollment',
                        'runtime-' + name: 'guest_runtime', 'reboot-' + name: 'guest_reboot'})
        if node['role'] == 'worker':
            allowed['join-' + name] = 'workers'
        else:
            allowed.update({'kubeadm-' + cluster: 'control_plane', 'witness-' + cluster: 'kubernetes_probe'})
    path = state / 'expansion-transaction.json'
    auth, checksum = receipt(str(request), binding, effects, historical=path.exists() and private_json(path).get('verified') is True)
    check(auth['effects'] == effects, 'expansion grant has broader effects than requested', 'APPROVAL_REQUIRED')
    journal = Journal(path, binding, auth, checksum, LOCK)
    if not path.exists():
        check(binding['ledger_sha256'] == digest(ledger), 'expansion ledger changed before admission', 'CONFLICT')
        if not seal_path.exists():
            documents[str(seal_path)] = successor
        documents[str(path)] = {**journal.identity, 'stages': retained}
    else:
        check(all(journal.data['stages'].get(k) == v for k, v in retained.items())
              and journal.data['stages'].keys() <= retained.keys() | allowed.keys(),
              'expansion journal differs from its predecessor or adds unapproved stages', 'UNRESOLVED_TRANSACTION')
    return {'path': str(path), 'binding': binding, 'receipt': str(request), 'nonce': auth['nonce'],
            'receipt_sha256': checksum, 'predecessor': predecessor, 'allowed': allowed}


def seal_allocation(run, facts, estate, domain_state, pool, owner, pool_state, lan, locks, desired):
    _, state, profile, source, ledger, _, _, _, _ = run
    from estate import libvirt_records, observed_pool
    from placement import observed_capacity, sealed_plan, size_budget
    slots = len(estate['tart']) + len(estate.get('unmanaged_slots', []))
    domains, _, cidrs = libvirt_records(domain_state)
    owners = owned_values(ledger, 'guest')
    retired_names = set()
    for record in owned_values(ledger, 'compaction').values():
        journal = phase_journal(record['phase'], ['vm'], historical=True)
        check(journal.path == state / 'compaction.json'
              and journal.data['binding']['source_sha256'] == source
              and journal.data['binding']['debian_machine_id'] == facts['machine_id']
              and journal.data['binding']['base_plan_sha256'] == private_json(state / 'plan.json')['plan']['sha256']
              and record['journal_sha256'] == digest(journal.data)
              and serial_position(journal.data['binding'], journal.data['stages']) is None,
              'compact ownership evidence changed', 'OWNERSHIP_PROTECTED')
        for retired in journal.data['binding'].get('retire', ()):
            retired_names.add(retired['name'])
            owners.pop(retired['name'], None)
        for resize in journal.data['binding']['resize']:
            owner_node = owners[resize['name']]
            owners[resize['name']] = {**owner_node, 'memory_mib': resize['after_memory_mib'],
                                      'vcpus': resize.get('after_vcpus', owner_node['vcpus'])}
    observed = observed_capacity(owners, estate, pool, owner, slots, facts, lan,
                                 domains, cidrs, observed_pool(pool, pool_state))
    expansion = profile['policy'].get('expansion')
    worker_memory = profile['policy'].get('expansion_worker_memory_mib')
    predecessor = None
    path = state / 'plan.json'
    if expansion is not None:
        from admission import fields
        from placement import additive_membership

        base = private_json(path)
        # New members inherit the sealed estate's image, including legacy Debian.
        observed = {**observed, 'guest_image': base['plan'].get('guest_image', 'debian')}
        predecessor = {n['name']: n for n in base['plan']['nodes']}
        check(not set(observed['missing_owned']).intersection(predecessor),
              'every original guest must still be present', 'OWNERSHIP_PROTECTED')
        policy = base_profile(profile)['policy']
        layout, limits = policy['layout'], policy['limits']
        networks = profile['network']['clusters']
        check(set(expansion).isdisjoint(networks) and all(fields(v, {'pods', 'services'}) for v in expansion.values()),
              'expansion requires new cluster names and exact CIDRs')
        check(set(n['cluster'] for n in predecessor.values()) == set(layout['debian']),
              'the base candidate list contains an undeployed cluster', 'UNRESOLVED_TRANSACTION')
        policy['layout'] = {**layout, 'debian': [*layout['debian'], *expansion]}
        policy['limits'] = {**limits, 'clusters': [bound + len(expansion) for bound in limits['clusters']]}
        if worker_memory is not None:
            from configuration import resource_policy
            profiles = policy.get('guest_profiles', resource_policy(policy)['preferred_profiles'])
            policy['guest_profiles'] = {**profiles, 'worker': {**profiles['worker'], 'memory_mib': worker_memory}}
        profile = {**profile, 'policy': policy, 'network': {**profile['network'], 'clusters': networks | expansion}}
        desired = digest([desired, expansion] if worker_memory is None else [desired, expansion, worker_memory])
        path = state / 'expansion-plan.json'
    binding, plan = sealed_plan(profile, state, ledger, locks, source, facts['machine_id'], desired, observed, predecessor, retired_names=retired_names)
    if predecessor is not None:
        by_name = {n['name']: n for n in plan['nodes']}
        retained = {name: by_name[name] for name in predecessor if name in by_name}
        additions = [n for n in plan['nodes'] if n['name'] not in predecessor]
        check(all(by_name.get(name) == node for name, node in owners.items()),
              'owned guest differs from its sealed successor', 'OWNERSHIP_PROTECTED')
        check(retained == predecessor and {n['cluster'] for n in additions} == expansion.keys()
              and additive_membership(predecessor, additions, limits['workers_per_cluster'][0]),
              'expansion must preserve original guests and fit every new complete cluster', 'CAPACITY_SHORTFALL')
        check(worker_memory is None or all(n['memory_mib'] == worker_memory for n in additions if n['role'] == 'worker'),
              'new worker allocation differs from the reviewed memory', 'OWNERSHIP_PROTECTED')
    free, reserve = size_budget(observed['host'], observed['pool'], observed['protected'] + observed['owned'],
                               policy=profile['policy'])
    result = {'binding': binding, 'plan': plan, 'nodes': [owners.get(n['name'], n) for n in plan['nodes'] if n['name'] not in retired_names],
              'capacity': {'host': observed['host'], 'reserve_mib': reserve, 'remaining': free}}
    if predecessor is not None:
        result['base'] = base['binding']
    result['publish_plan'] = predecessor is None and not path.exists()
    return result


def signed_record(run, path, kind, phase=None):
    from admission import signed_input
    check(kind in {'site', 'estate', 'lan'}, 'unexpected evidence namespace')
    if kind == 'site' and phase:
        pin = phase['binding'].get('envelope_scope', {}).get('site_sha256')
        path = Path(path).expanduser()
        if pin and not path.with_name(path.name + '.sig').exists():
            phase_journal(phase, [], historical=True)
            value = private_json(path)
            check(digest(value) == pin, 'site input differs from signed envelope', 'APPROVAL_REQUIRED')
            return value
    return signed_input(str(path), 'homelab-' + kind)[0]


def record_owner(run, kind, key=None, value=None, *, documents=None):
    work, state, _, source, ledger, _, _, _, _ = run
    values = owned_values(ledger, kind)
    if key is not None:
        if kind == 'compaction':
            journal = phase_journal(value, ['vm'], historical=key in values)
            check(journal.path == state / 'compaction.json' and key == journal.data['binding']['memory_intent_sha256']
                  and serial_position(journal.data['binding'], journal.data['stages']) is None,
                  'compaction has unfinished worker evidence', 'UNRESOLVED_TRANSACTION')
            value = {'phase': value, 'journal_sha256': digest(journal.data)}
        check(key not in values or values[key] == value, 'ownership evidence changed', 'OWNERSHIP_PROTECTED')
        if key not in values:
            check(source == private_json(work / 'source.json') or (kind == 'api-endpoint' and enrollment_resume(state, source)),
                  'verification cannot claim ownership', 'OWNERSHIP_PROTECTED')
            append_event(ledger, {'type': kind, 'key': key, 'value': value})
            documents[str(state / 'ownership.json')] = ledger
    return values


def admit_stage(run, role, targets, stage_inputs, delegates, name, phase, repeat, *, documents):
    work, state, profile, source, ledger, _, host, pid, _ = run
    effect = EFFECT_ROLES.get(role)
    if effect and phase and phase.get('site_revision'):
        vip = phase['binding'].get('vip')
        site_role = (role in {'storage_replica', 'tls_restore', 'site_images'}
                     or (role == 'site_apply' and stage_inputs['stack'] in (('media', 'vrrp') if vip else ('media',)))
                     or (role == 'gateway_forwarding' and vip and stage_inputs['vip'] == vip['address']))
        check(Path(phase['path']) in {path for _, path in site_paths(state)} and site_role,
              'site revision permits only media, ingress, recovered TLS and the signed VIP', 'APPROVAL_REQUIRED')
        source = phase['binding']['source_sha256']
    else:
        check(not effect or effect in host['authorize'], 'role effect exceeds reviewed YAML', 'APPROVAL_REQUIRED')
    check(not (repeat and effect and journal_stage(phase, name).get('state') != 'done'),
          'no progress: verification would execute ' + str(name), 'UNRESOLVED_TRANSACTION')
    check(targets and targets.keys().isdisjoint(delegates), 'invalid role endpoints')
    if role == 'r4_api_dns':
        from discover import api_dns_authority
        from r4_fence import r4_record_binding
        r4_record_binding(api_dns_authority(profile, work), profile['network'].get('node_domain', ''),
                          owned_values(ledger, 'guest').values(), private_json(state / 'guest-dhcp-current.json'),
                          phase['binding']['plan_sha256'], targets, delegates, name, stage_inputs)
    check((effect and phase and name) or (role in READ_ROLES and phase is None), 'unexpected stage scope')
    if effect and journal_stage(phase, name).get('state') == 'done':
        predecessor = phase.get('predecessor')
        scope = predecessor if predecessor and journal_stage(predecessor, name).get('state') == 'done' else phase
        phase_journal(scope, [effect], historical=True)
        return None
    if effect and phase['binding'].get('kind') == 'repair-stage-v1':
        binding = phase['binding']
        check(binding['role'] == role and binding['stage'] == name and binding['inputs_sha256'] == digest(stage_inputs)
              and binding['ledger_sha256'] == digest(ledger) and binding['profile_sha256'] == digest(profile),
              'repair inputs, ownership or profile changed', 'APPROVAL_REQUIRED')
        source = binding['source_sha256']
    if effect and 'allowed' in phase:
        check(phase['allowed'].get(name) == role, 'stage is outside the signed expansion', 'APPROVAL_REQUIRED')
    execution_source = private_json(work / 'source.json')
    resuming_guest = source != execution_source and role in ENROLLMENT_RESUME_ROLES and enrollment_resume(state, source)
    check(source == execution_source or resuming_guest or not (effect or role == 'dhcp_observe'),
          'changed source cannot open a stage with effects', 'UNRESOLVED_TRANSACTION')
    ticket = {'role': role, 'source': source, 'inputs': stage_inputs,
              'targets': sorted(targets), 'endpoints': targets | delegates}
    if resuming_guest:
        ticket['execution_source'] = execution_source
    if effect:
        cursor = phase_journal(phase, [effect])
        ticket.update(stage=name, journal=str(cursor.path), identity=cursor.identity, receipt=phase['receipt'],
                      lock=str(cursor.lock), lock_pid=pid)
        cursor.start(name, stage_call(ticket))
        documents[str(cursor.path)] = cursor.data
        if role in {'kvm_pool', 'kvm_guest'}:
            value = stage_inputs if role == 'kvm_pool' else stage_inputs['node']
            record_owner(run, 'pool' if role == 'kvm_pool' else 'guest', value['name'], value, documents=documents)
        current_report = report_file(work, state)
        report = private_json(current_report)
        documents[str(current_report)] = {**report, 'effects': report['effects'] + [name],
                                                'reason': 'effect is pending: ' + name,
                                                'refusal_class': 'UNRESOLVED_TRANSACTION'}
    return ticket


def complete_stage(run, ticket, results, phase=None, *, documents):
    _, state, _, _, _, _, host, _, _ = run
    from estate import domain, pool_definition, same_node
    check(results.keys() == set(ticket['targets']) and all(isinstance(v, dict) for v in results.values()),
          'stage did not return evidence from its exact target set', 'AMBIGUOUS_STATE')
    role, inputs = ticket['role'], ticket['inputs']
    if role in EFFECT_ROLES and (role != 'bridge_apply' or ticket['identity']['binding'].get('kind') == 'repair-stage-v1') and (role != 'vrrp_eligibility' or inputs['enabled']):
        journal = phase_journal(phase, [EFFECT_ROLES[role]])
        name = ticket['stage']
        check(ticket['identity'] == journal.identity and journal.data['stages'][name]['call'] == stage_call(ticket),
              'evidence differs from pending call', 'UNRESOLVED_TRANSACTION')
        proof = digest(results)
        if role == 'r4_api_dns':
            check(list(results.values()) == [{key: inputs[key] for key in ('fqdn', 'address')}],
                  'R4 did not return the admitted API record', 'NETWORK_DRIFT')
        if role == 'kvm_worker_retire':
            from admission import retire_stage_name

            check(serial_position(journal.data['binding'], journal.data['stages']) == (inputs['retire'], name)
                  and name == retire_stage_name(inputs['retire'])
                  and inputs['machine_id'] == journal.data['binding']['debian_machine_id'],
                  'worker retirement is not the next signed target', 'APPROVAL_REQUIRED')
            observed, = results.values()
            check(observed.get('uuid') == inputs['retire']['uuid']
                  and observed.get('node_absent') is True
                  and observed.get('domain_absent') is True
                  and observed.get('dir_absent') is True,
                  'retired worker read-back is incomplete', 'UNRESOLVED_TRANSACTION')
        if role == 'kvm_memory_step':
            from admission import authorize_resize

            authorize_resize(journal.data['binding'], journal.data['stages'], name, inputs)
            observed, = results.values()
            check(observed['memory']['memory_mib'] == inputs['resize']['after_memory_mib']
                  and observed['memory']['uuid'] == inputs['resize']['uuid']
                  and observed['memory']['boot_id'] == observed['guest']['boot_id']
                  and ('after_vcpus' not in inputs['resize'] or observed.get('vcpus') == inputs['resize']['after_vcpus'])
                  and observed['pods_sha256'], 'missing compact worker read-back', 'UNRESOLVED_TRANSACTION')
        if role == 'kvm_pool':
            identity = pool_definition(results[host['id']]['pool_xml'])
            check(identity == {key: inputs[key] for key in ('name', 'path', 'uuid')} | {'type': 'dir'},
                  'defined pool conflicts with plan', 'CONFLICT')
        if role == 'kvm_guest':
            node, record = inputs['node'], results[host['id']]
            check(same_node(domain(record['domain']), node, {'path': inputs['pool_path']}, inputs['owner_sha256']),
                  'defined guest differs from its sealed allocation', 'CONFLICT')
            key = key_line(record['server_key'])
            check(all(n == node['name'] or v != key for n, v in record_owner(run, 'server-key').items()),
                  'guest server key was reused', 'CONFLICT')
            record_owner(run, 'server-key', node['name'], key, documents=documents)
            proof = digest({'node': node, 'server_key': key})
        if role == 'control_plane':
            import yaml
            cluster = name.removeprefix('kubeadm-')
            api = record_owner(run, 'api-endpoint')[cluster]
            record, = results.values()
            text = record['kubeconfig']
            cfg = yaml.safe_load(text)
            check(len(cfg['clusters']) == len(cfg['contexts']) == len(cfg['users']) == 1, 'unexpected verifier subjects')
            server = cfg['clusters'][0]['cluster']
            check(set(server) == {'server', 'certificate-authority-data'} and server['server'] == 'https://' + api + ':6443'
                  and set(cfg['users'][0]['user']) == {'client-key-data', 'client-certificate-data'}, 'unexpected verifier scope')
            documents[str(state / (cluster + '.kubeconfig'))] = text
            proof = digest({'api': api, 'client': sha(text.encode())})
        journal.complete(name, proof)
        documents[str(journal.path)] = journal.data
    return results


def record_drill(run, phase, cluster, evidence=None, *, documents):
    proof, hold = ('vrrp-drill-' + kind + '-' + cluster for kind in ('proof', 'hold'))
    if evidence is None:
        done = journal_stage(phase, 'vrrp-drill-restore-' + cluster).get('state') == 'done'
        check(not done or journal_stage(phase, proof).get('state') == 'done', 'prior drill lacks failover evidence', 'UNRESOLVED_TRANSACTION')
        return {'restored': done, 'started': journal_stage(phase, hold).get('state') is not None}
    journal = phase_journal(phase, ['vip-drill'])
    if journal.status(hold) != 'done':
        journal.complete(hold, digest(evidence))
    if journal.status(proof) != 'done':
        journal.start(proof)
        journal.complete(proof, digest(evidence))
    documents[str(journal.path)] = journal.data


def verify_checkpoint(run, fields=None, phases=None, repeat=False, final=False):
    work, state, _, _, ledger, _, _, _, _ = run
    import datetime as dt
    current_report = report_file(work, state)
    report = private_json(current_report)
    documents = {}
    if fields:
        report.update(fields)
    if phases is not None:
        effects = report['effects']
        check(not (repeat and effects), 'no progress: verification repeated effects', 'UNRESOLVED_TRANSACTION')
        if effects:
            report.update(initial_effects=report.get('initial_effects', []) + effects, effects=[])
        else:
            for phase in phases:
                path = Path(phase['path'])
                journal = private_json(path)
                check(all(e['state'] == 'done' for e in journal['stages'].values()), 'unfinished effect remains', 'UNRESOLVED_TRANSACTION')
                if not journal.get('verified'):
                    documents[str(path)] = {**journal, 'verified': True, 'verified_at': dt.datetime.now(dt.timezone.utc).isoformat()}
            if final:
                report.update(status='PASS', exit=0, zero_effect_repeat=True, ledger_sha256=digest(ledger))
                report.pop('refusal_class', None)
                report.pop('reason', None)
    documents[str(current_report)] = report
    if final and report.get('status') == 'PASS':
        documents[str(state / 'report.json')] = report
    return {'repeat': bool(phases is not None and effects), 'documents': documents}


def admit_compaction(run, machine_id, locks, desired, host_packages, estate, facts=None, *, documents):
    from configuration import resource_policy, worker_resource_targets
    from placement import compact_targets, worker_growth_changes, worker_retire_changes

    work, state, profile, source, ledger, mac, host, _, reference = run
    policy = resource_policy(profile['policy'])
    growth = worker_resource_targets(private_json(work / 'profile.json')['policy'])
    check((policy['compact_workers'] or growth) and 'vm' in host['authorize'] and 'verify-lan' in mac['authorize'],
          'worker memory reconciliation needs declared maintenance and independent verification', 'APPROVAL_REQUIRED')
    check('per_cluster' not in growth or 'kubernetes' in host['authorize'],
          'worker count reduction requires kubernetes and vm effect consent', 'APPROVAL_REQUIRED')
    automatic = reference is None
    path = state / 'compaction.json'
    completed = owned_values(ledger, 'compaction')
    if automatic and completed:
        reference = next(iter(completed.values()))['phase']['receipt']
    reference = Path(reference).expanduser() if reference else state / 'compaction-request.json'
    from estate import definition_fingerprints, domain
    from operational_authority import directory, enabled, in_scope, signing_inputs

    if automatic and not (state / 'transaction.json').exists():
        return None
    seal, base = (private_json(state / name) for name in ('plan.json', 'transaction.json'))
    original, plan = seal['binding'], seal['plan']
    if automatic and not base.get('verified'):
        return None
    check(original['desired_sha256'] == desired and plan['sha256'] == original['plan_sha256']
          == digest({k: v for k, v in plan.items() if k != 'sha256'})
          and base.get('verified') is True and all(r['state'] == 'done' for r in base['stages'].values()),
          'compaction requires a verified deployment on the original sealed plan', 'OWNERSHIP_PROTECTED')
    predecessor = admit_phase(run, 'deployment', {**original, 'locks': locks}, ['vm', 'kubernetes'], host_packages,
                              documents=documents)
    old_ledger = ledger[:next((i for i, row in enumerate(ledger) if row['event']['type'] == 'compaction'), len(ledger))]
    expected = {'installation': profile['policy']['installation'], 'debian_machine_id': machine_id,
                'source_sha256': source, 'locks_sha256': digest(locks), 'profile_sha256': digest(profile),
                'ledger_sha256': digest(old_ledger), 'base_plan_sha256': plan['sha256'],
                'base_checkpoint_sha256': digest({'plan': seal, 'transaction': base})}
    floor = policy['minimum_memory_mib']['worker']
    expected.update({'worker_' + key: value for key, value in growth.items()})
    if automatic and not os.path.lexists(reference):
        import datetime as dt
        import secrets

        definitions = {domain(doc)['uuid']: doc for doc in estate['system']['domains']}
        retire = worker_retire_changes(plan['nodes'], growth) if growth else []
        changes = list(worker_growth_changes(plan['nodes'], growth).values()) if growth else [
            {**{k: n[k] for k in ('name', 'uuid', 'cluster')}, 'before_memory_mib': n['memory_mib'], 'after_memory_mib': floor}
            for n in plan['nodes'] if n['role'] == 'worker' and n['memory_mib'] > floor]
        resize = [{**change, **definition_fingerprints(definitions[change['uuid']], vcpu='after_vcpus' in change),
                   'role': 'worker', 'mode': 'serial-cold-restart',
                   'control_plane_api_outage': False, 'guest_stop_start_required': True, 'workload_disruption_possible': True}
                  for change in changes]
        if not resize and not retire:
            return None
        targets = compact_targets(plan['nodes'], resize, floor, growth=growth, retires=retire)
        intent = {**expected, 'target_allocation_sha256': digest(targets), 'resize': resize,
                  **({'retire': retire} if retire else {})}
        effects = ['vm', 'kubernetes'] if retire else ['vm']
        receipt_body = {**intent, 'memory_intent_sha256': digest(intent), 'effects': effects,
                        'nonce': secrets.token_hex(16),
                        'expires': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)).isoformat()}
        documents[str(reference)] = receipt_body
    else:
        check(reference.exists(), 'worker compaction needs a reviewed signed receipt', 'APPROVAL_REQUIRED')
        receipt_body = private_json(reference)
    binding = {k: v for k, v in receipt_body.items() if k not in ('nonce', 'effects', 'expires')}
    key = binding['memory_intent_sha256']
    check(not completed or set(completed) == {key}, 'a different compact checkpoint already owns this allocation',
          'OWNERSHIP_PROTECTED')
    retire = binding.get('retire', [])
    expected_effects = ['vm', 'kubernetes'] if retire else ['vm']
    check(all(original[k] == expected[k] for k in ('installation', 'source_sha256', 'debian_machine_id', 'locks_sha256'))
          and all(binding.get(k) == v for k, v in expected.items()) and receipt_body['effects'] == expected_effects
          and owned_values(old_ledger, 'guest') == {n['name']: n for n in plan['nodes']},
          'compaction receipt differs from the verified owned estate', 'OWNERSHIP_PROTECTED')
    resize = binding['resize']
    targets = compact_targets(plan['nodes'], resize, floor, growth=growth, retires=retire)
    if growth and not completed:
        import re
        from estate import libvirt_records

        domains, _, _ = libvirt_records(estate)
        freed_ram = sum(domains[r['uuid']]['memory_mib'] for r in retire if r['uuid'] in domains)
        freed_cpu = sum(domains[r['uuid']]['vcpus'] for r in retire if r['uuid'] in domains)
        delta = max(0, sum(max(0, r['after_memory_mib'] - domains[r['uuid']]['memory_mib']) for r in resize) - freed_ram)
        total = facts['memory_mib']
        limits = policy['host_reserve']
        reserve = max(limits['minimum_memory_mib'], (total * limits['memory_percent'] + 99) // 100)
        available = re.search(r'^MemAvailable:\s+(\d+) kB$', facts['linux']['memory']['stdout'], re.M)
        check(available and (delta == 0 or
              (delta + sum(d['memory_mib'] for d in domains.values()) <= total - reserve
               and delta <= int(available[1]) // 1024 - limits.get('available_memory_reserve_mib', 0))),
              'insufficient observed Debian RAM for the requested worker growth and host reserve', 'CAPACITY_SHORTFALL')
        cpu_delta = max(0, sum(max(0, r['after_vcpus'] - domains[r['uuid']]['vcpus']) for r in resize if 'after_vcpus' in r) - freed_cpu)
        check(cpu_delta == 0 or cpu_delta + sum(d['vcpus'] for d in domains.values()) <= facts['cpu_count'] - limits['vcpus'],
              'insufficient observed Debian CPU capacity for the requested worker growth and host reserve', 'CAPACITY_SHORTFALL')
    intent = {**expected, 'target_allocation_sha256': digest(targets), 'resize': resize,
              **({'retire': retire} if retire else {})}
    check(binding == {**intent, 'memory_intent_sha256': digest(intent)},
          'compaction receipt differs from its canonical memory intent', 'APPROVAL_REQUIRED')
    if automatic and not os.path.lexists(reference.with_suffix('.json.sig')):
        installation = expected['installation']
        grant = directory(installation)
        check(not path.exists() and enabled(installation, profile)
              and in_scope(reference, receipt_body, private_json(grant / 'grant.json')),
              'worker compaction exceeds the enrolled automation grant', 'APPROVAL_REQUIRED')
        return {'signing': signing_inputs(reference, grant)}
    auth, checksum = receipt(str(reference), binding, expected_effects, historical=bool(completed))
    journal = Journal(path, binding, auth, checksum, LOCK)
    serial_position(binding, journal.data['stages'])
    phase = {'path': str(path), 'binding': binding, 'receipt': str(reference), 'nonce': auth['nonce'], 'receipt_sha256': checksum}
    return {'phase': phase, 'base_phase': predecessor, 'seal': seal, 'target_nodes': targets,
            'completed': bool(completed)}


def compact_nodes(nodes, phase, target=None):
    from admission import retire_stage_name
    retired = {r['name'] for r in phase['binding'].get('retire', ())
               if r['name'] == target or journal_stage(phase, retire_stage_name(r)).get('state') == 'done'}
    resources = {r['name']: {k.removeprefix('after_'): v for k, v in r.items() if k.startswith('after_')}
                 for r in phase['binding']['resize']
                 if r['name'] == target or journal_stage(phase, stage_name(r)).get('state') == 'done'}
    return [{**n, **resources.get(n['name'], {})} for n in nodes if n['name'] not in retired]


def verify_compact_estate(estate, nodes, pool, owner, resize=None):
    from estate import domain, libvirt_records, observed_state, same_node

    domains, pools, _ = libvirt_records(estate)
    check(all(n['uuid'] in domains and domains[n['uuid']]['scope'] == 'system'
              and domains[n['uuid']]['active'] and domains[n['uuid']]['autostart']
              and same_node(domains[n['uuid']], n, pool, owner) for n in nodes),
          'compaction requires the original running owned domains', 'OWNERSHIP_PROTECTED')
    if resize:
        persistent, live = (next(doc for doc in estate['system'][k] if domain(doc)['uuid'] == resize['uuid'])
                            for k in ('domains', 'active'))
        check(observed_state(resize, persistent, live) == 'TARGET_RUNNING',
              'compact worker read-back differs from the signed geometry', 'OWNERSHIP_PROTECTED')


def key_line(value):
    import re
    words = value.strip().split()
    check(len(words) >= 2 and words[0] == 'ssh-ed25519' and re.fullmatch(r'AAAA[A-Za-z0-9+/]{50,100}={0,2}', words[1]),
          'expected an Ed25519 public key')
    return ' '.join(words[:2])


def operator_access(phase, public_keys):
    from admission import reject_approval_keys
    from discover import load_profile

    journal = phase_journal(phase, ['guest-ssh'], historical=True)
    check(journal.data.get('verified') is True and public_keys == load_profile(include_site=True)[0]['site']['debian_operator_keys'],
          'guest operator access requires the verified installation and reviewed keys', 'APPROVAL_REQUIRED')
    import re
    for cluster, item in public_keys.items():
        checked_id(cluster)
        fields(item, {'public_key', 'identity_file'})
        identity = item['identity_file']
        check(isinstance(identity, str) and re.fullmatch(r'(?:~/|/)[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', identity)
              and not {'.', '..'}.intersection(identity.split('/')),
              'operator identity must be an absolute or home-relative file')
    keys = [key_line(item['public_key']) for item in public_keys.values()]
    check(len(set(keys)) == len(keys), 'operator keys must be separate per cluster', 'APPROVAL_REQUIRED')
    reject_approval_keys(phase['binding']['installation'], *keys)
    return {cluster: {**item, 'public_key': key_line(item['public_key'])} for cluster, item in public_keys.items()}
