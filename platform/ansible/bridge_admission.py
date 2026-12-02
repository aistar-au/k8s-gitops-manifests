"""Read-only admission for the separately owned native bridge recovery service."""
import json
import os
from pathlib import Path
import stat

from admission import check, source_digest, verify_sshsig
from estate import lan_spec
from networkd import network_files


def bridge_admission(path, command):
    path = Path(path)
    st = path.lstat()
    check(st.st_uid == 0 and stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600,
          'bridge authority requires root custody')
    data = json.loads(path.read_bytes())
    ticket, authority = data['ticket'], data['authority']
    check(command in {'apply', 'deadline', 'boot', 'recover', 'commit', 'emergency'}, 'unclassified bridge operation')
    check(ticket['role'] == 'bridge_apply' and ticket['source'] == source_digest()
          and data['directory'] == '/var/lib/homelab/bridge'
          and path == Path(data['directory']) / 'authority.json', 'bridge source or directory changed')
    from admission import sha
    check(sha(authority['document'].encode()) == ticket['identity']['receipt_sha256']
          and verify_sshsig(authority['document'].encode(), authority['signature'], authority['signers'],
                            authority['principal'], 'homelab-deploy'), 'bridge receipt signature rejected')
    document = json.loads(authority['document'])
    binding = ticket['identity']['binding']
    check(document.get('scope') == binding['envelope_scope'] if 'envelope_scope' in binding else
          all(document.get(k) == v for k, v in binding.items()), 'bridge authority binding differs')
    check('bridge' in document['effects'] and ticket['inputs']['transaction'] == data['transaction'],
          'bridge receipt does not cover the persistent recovery service')
    lan_spec(ticket['inputs']['lan'])
    check(data['files'] == network_files(ticket['inputs']['lan']), 'bridge files differ from signed NIC inputs')
    check(Path('/etc/machine-id').read_text().strip() == data['machine_id'], 'bridge machine identity changed')
    check('/homelab-bridge-' in Path('/proc/self/cgroup').read_text(), 'bridge action is outside its registered service')
    check(os.geteuid() == 0, 'bridge recovery requires root custody')
    if command == 'apply':
        epoch, operation = Path('/var/lib/homelab/writer/authority').read_text().split()
        check(epoch == str(data['epoch']) and operation == data['operation']
              and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == data['boot_id'],
              'stale bridge dispatch epoch or boot', 'UNRESOLVED_TRANSACTION')
    if command == 'commit':
        from target_job import validate_target
        confirmation = validate_target(os.environ['HOMELAB_BRIDGE_CONFIRM'], {'bridge_commit'},
                                       unit='homelab-bridge-commit.service')
        check(confirmation['ticket']['inputs']['transaction'] == data['transaction'],
              'bridge confirmation belongs to a different transaction')
    return data
