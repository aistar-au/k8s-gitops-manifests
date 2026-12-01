"""Read-only target execution admission and controller-to-target path projection."""
import datetime as dt
import json
import os
from pathlib import Path
import stat

from admission import EFFECT_ROLES, check, digest, expiry, sha, source_digest, verify_sshsig


def target_projection(value, mapping):
    if isinstance(value, dict):
        return {key: target_projection(item, mapping) for key, item in value.items()}
    if isinstance(value, list):
        return [target_projection(item, mapping) for item in value]
    return mapping.get(value, value) if isinstance(value, str) else value


def target_files(value, verify_local=True):
    files = {}
    if isinstance(value, dict):
        if {'path', 'sha256'} <= value.keys() and (not verify_local or Path(value['path']).is_file()):
            if verify_local:
                check(sha(Path(value['path']).read_bytes()) == value['sha256'],
                      'target transfer source differs from the admitted artifact', 'CONFLICT')
            files[value['path']] = value['sha256']
        for item in value.values():
            files.update(target_files(item, verify_local))
    elif isinstance(value, list):
        for item in value:
            files.update(target_files(item, verify_local))
    return files


def target_authority(ticket):
    from admission import CONFIG, receipt
    from operational_authority import directory

    path = Path(ticket['receipt'])
    blob, signature = path.read_text(), path.with_suffix(path.suffix + '.sig').read_text()
    authority, checksum = receipt(str(path), ticket['identity']['binding'], [EFFECT_ROLES[ticket['role']]])
    check(checksum == ticket['identity']['receipt_sha256'] and authority['nonce'] == ticket['identity']['nonce'],
          'target authority differs from the admitted stage', 'APPROVAL_REQUIRED')
    installation = ticket['identity']['binding']['installation']
    candidates = ((CONFIG / 'approval-signers', 'homelab-operator'),
                  (directory(installation) / 'allowed-signers', 'homelab-automation'))
    for anchor, principal in candidates:
        if anchor.is_file() and verify_sshsig(blob.encode(), signature, anchor.read_text(), principal, 'homelab-deploy'):
            return {'document': blob, 'signature': signature, 'signers': anchor.read_text(), 'principal': principal}
    check(False, 'no enrolled target verification anchor', 'APPROVAL_REQUIRED')


def validate_target(path, expected=None, unit='homelab-effect.service'):
    path = Path(path)
    st = path.lstat()
    check(st.st_uid == 0 and stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600,
          'target job is not protected by root custody', 'APPROVAL_REQUIRED')
    job = json.loads(path.read_bytes())
    ticket = job['ticket']
    authority = job['authority']
    binding = ticket['identity']['binding']
    delegated_worker = (ticket['role'] == 'workers' and job.get('tasks_from') in {'token_create', 'token_revoke'}
                        and job['target'] == ticket['inputs'].get('control_plane')
                        and job['target'] in ticket['endpoints'])
    check(ticket['role'] in EFFECT_ROLES and ticket['source'] == source_digest()
          and (job['target'] in ticket['targets'] or delegated_worker) and (expected is None or ticket['role'] in expected),
          'target source, role or endpoint differs from the admitted call', 'APPROVAL_REQUIRED')
    check(job.get('tasks_from', 'main') == 'main' or delegated_worker,
          'unclassified target task entrypoint', 'APPROVAL_REQUIRED')
    check(sha(authority['document'].encode()) == ticket['identity']['receipt_sha256']
          and verify_sshsig(authority['document'].encode(), authority['signature'], authority['signers'],
                            authority['principal'], 'homelab-deploy'),
          'target receipt signature rejected', 'APPROVAL_REQUIRED')
    document = json.loads(authority['document'])
    if binding.get('kind') == 'fqdn-bootstrap-v1':
        check(ticket['role'] in {'debian_resolver', 'apt_bootstrap'}
              and binding['role'] == ticket['role'] and binding['target'] == job['target']
              and binding['debian_machine_id'] == job['machine_id']
              and binding['source_sha256'] == ticket['source']
              and binding['inputs_sha256'] == digest(ticket['inputs'])
              and authority['principal'] == 'homelab-bootstrap', 'bootstrap role exceeded physical enrollment')
    check(expiry(document['expires']) > dt.datetime.now(dt.timezone.utc)
          and EFFECT_ROLES[ticket['role']] in document['effects'], 'target receipt expired or out of scope', 'APPROVAL_REQUIRED')
    if 'envelope_scope' in binding:
        check(document['scope'] == binding['envelope_scope'], 'target envelope differs from signed intent')
        nonce = digest({'nonce': document['nonce'], 'phase': binding['phase'],
                        'plan': binding['plan_sha256'], 'ledger': binding['ledger_sha256']})[:32]
    else:
        check(all(document.get(k) == v for k, v in binding.items()), 'target receipt binding differs')
        nonce = document['nonce']
    check(nonce == ticket['identity']['nonce'] and job['inputs_sha256'] == digest(ticket['inputs']),
          'target operation identity differs from the receipt')
    check(job['operation'] == digest({'nonce': nonce, 'stage': ticket['stage'], 'role': ticket['role'],
          'inputs': digest(ticket['inputs']), 'target': job['target'], 'step': job.get('tasks_from', 'main')}),
          'target operation digest differs from its signed call')
    root = Path(job['root'])
    check(root == Path('/var/lib/homelab/writer') and
          path == root / 'jobs' / job['operation'] / str(job['epoch']) / 'job.json',
          'target job escaped the writer authority directory')
    check(('/' + unit) in Path('/proc/self/cgroup').read_text(),
          'target execution is outside the registered systemd effect', 'UNRESOLVED_TRANSACTION')
    epoch, operation = (root / 'authority').read_text().split()
    check(epoch == str(job['epoch']) and operation == job['operation'],
          'stale target epoch or operation', 'UNRESOLVED_TRANSACTION')
    check(Path('/etc/machine-id').read_text().strip() == job['machine_id'], 'target machine identity changed')
    check(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == job['boot_id'], 'stale target boot')
    for original, destination in job['path_map'].items():
        check(destination.startswith(str(path.parent / 'artifacts') + '/'), 'target artifact path escaped its operation')
        expected_hash = target_files(ticket['inputs'], verify_local=False).get(original)
        check(expected_hash and sha(Path(destination).read_bytes()) == expected_hash,
              'target artifact differs from the admitted file', 'CONFLICT')
    return job


def target_job_active():
    value = os.environ.get('HOMELAB_TARGET_JOB')
    return validate_target(value) if value else None
