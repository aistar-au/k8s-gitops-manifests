"""Read-only planning for enrolled physical prerequisite bootstrap receipts."""
import datetime as dt
import json
from pathlib import Path
import secrets

from admission import CONFIG, STATE_ROOT, check, digest, expiry, private_json, sha, source_digest, trusted_file, verify_sshsig
from lease import verify_active_lease


def bootstrap_request(profile, target, machine, role, inputs, endpoints, needs_apply):
    verify_active_lease()
    check(profile['policy'].get('unattended') is True and role in {'debian_resolver', 'apt_bootstrap'},
          'bootstrap requires enrolled unattended prerequisite authority')
    hosts = [h for h in profile['hosts'] if h['id'] == target and 'prerequisites' in h['authorize']]
    check(len(hosts) == 1 and hosts[0]['address'] != 'self', 'bootstrap target is not enrolled')
    enrollment = digest({'hosts': profile['hosts'], 'dns': profile['network'].get('api_dns')})
    root = STATE_ROOT / 'bootstrap' / enrollment
    key = CONFIG / 'bootstrap-authority' / enrollment / 'signing-key'
    base = {'kind': 'fqdn-bootstrap-v1', 'profile_sha256': digest(profile), 'debian_machine_id': machine,
            'source_sha256': source_digest(), 'role': role, 'target': target, 'inputs_sha256': digest(inputs)}
    branch = root / digest(base)
    previous = sorted(branch.glob('request-*.json')) if branch.exists() else []
    current = previous[-1] if previous else None
    document = private_json(current) if current else None
    if current and current.with_suffix('.done').exists() and not needs_apply:
        return {'dispatch': False}
    now = dt.datetime.now(dt.timezone.utc)
    pending = current and not current.with_suffix('.done').exists()
    if not pending or expiry(document['expires']) <= now:
        sequence = len(previous)
        current = branch / f'request-{sequence:08d}.json'
        document = {**base, 'nonce': document['nonce'] if pending else secrets.token_hex(16),
                    'effects': ['prerequisites'], 'expires': (now + dt.timedelta(days=2)).isoformat(),
                    'predecessor_sha256': digest(document) if document else None}
    check(all(document.get(k) == v for k, v in base.items()), 'bootstrap inputs changed')
    blob = json.dumps(document, sort_keys=True, indent=4) + '\n'
    signature_path = current.with_suffix('.json.sig')
    ready = current.is_file() and signature_path.is_file() and key.with_suffix('.pub').is_file()
    authority = None
    if ready:
        blob = current.read_text()
        public = trusted_file(str(key.with_suffix('.pub')))
        signers = 'homelab-bootstrap ' + Path(public).read_text().strip() + '\n'
        signature = signature_path.read_text()
        check(verify_sshsig(blob.encode(), signature, signers, 'homelab-bootstrap', 'homelab-deploy'),
              'bootstrap signature differs from enrolled custody')
        authority = {'document': blob, 'signature': signature, 'signers': signers, 'principal': 'homelab-bootstrap'}
    binding = {k: v for k, v in document.items() if k not in {'effects', 'nonce', 'expires'}}
    ticket = {'role': role, 'stage': 'bootstrap-' + role, 'source': source_digest(), 'inputs': inputs,
              'targets': [target], 'endpoints': endpoints, 'receipt': str(current),
              'identity': {'binding': binding, 'nonce': document['nonce'], 'receipt_sha256': sha(blob.encode())}}
    return {'dispatch': True, 'ready': ready, 'key': str(key), 'request': str(current), 'document': blob,
            'ticket': ticket, 'authority': authority, 'completed': str(current.with_suffix('.done'))}
