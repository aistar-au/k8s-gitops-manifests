"""Read-only inventory, dependency and source-coverage checks for the public export."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

import jinja2
import yaml

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT.parent


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def documents(path):
    return list(yaml.safe_load_all(path.read_text()))


def kind(docs):
    if len(docs) == 1 and isinstance(docs[0], list) and all(isinstance(x, dict) for x in docs[0]):
        if any('hosts' in x or 'import_playbook' in x or 'ansible.builtin.import_playbook' in x for x in docs[0]):
            return 'playbooks'
        return 'task_files'
    return 'data_files'


def mappings(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from mappings(item)
    elif isinstance(value, list):
        for item in value:
            yield from mappings(item)


def verify():
    coverage = json.loads((ROOT / 'source-coverage.json').read_text())
    files = coverage['files']
    source_names = [x['source'] for x in files]
    require(len(source_names) == len(set(source_names)), 'duplicate source mapping')
    for prefix, expected in (('ansible/', 173), ('tests/', 64)):
        actual = [x for x in files if x['source'].startswith(prefix) and x['source'].endswith(('.yaml', '.yml', '.yaml.j2', '.yml.j2'))]
        require(len(actual) == expected, f'incomplete source YAML inventory for {prefix}: {len(actual)} != {expected}')
        require(all(x.get('path') for x in actual), f'unmapped nonprivate YAML in {prefix}')
    mapped = {x['path']: x for x in files if x.get('path')}
    added = {x['path']: x for x in coverage['added_files']}
    require(not (set(mapped) & set(added)), 'source and new-file inventories overlap')
    admitted = mapped | added
    paths = [p for p in ROOT.rglob('*') if p.is_file() and not p.is_symlink() and '__pycache__' not in p.parts]
    observed = {str(p.relative_to(ROOT)) for p in paths if p.name != 'source-coverage.json'}
    require(observed == set(admitted), f'unaccounted export files: {sorted(observed ^ set(admitted))}')
    for rel, row in admitted.items():
        path = ROOT / rel
        require(path.is_file(), f'missing export: {rel}')
        require(hashlib.sha256(path.read_bytes()).hexdigest() == row['sha256'], f'export digest differs from coverage: {rel}')

    shared = {
        'kvm/releases.lock.json': KIT / 'kvm/releases.lock.json',
        'kvm/toolchain.lock.json': KIT / 'kvm/toolchain.lock.json',
        'k8s-yaml-manifest-init/manifests/upstream': KIT / 'k8s-yaml-manifest-init/manifests/upstream',
    }
    for rel, target in shared.items():
        path = ROOT / rel
        require(path.is_symlink() and path.resolve() == target.resolve() and target.exists(), f'broken shared dependency: {rel}')
    observed_links = {str(p.relative_to(ROOT)): str(p.readlink()) for p in ROOT.rglob('*') if p.is_symlink()}
    require(observed_links == coverage['symlinks'], 'unaccounted dependency link')
    for relative in observed_links:
        destination = (ROOT / relative).resolve()
        require(destination.is_relative_to(KIT.resolve()) and destination.exists(), f'escaping or broken dependency link: {relative}')

    inventory = {'playbooks': [], 'task_files': [], 'data_files': [], 'templates': [], 'python': [], 'dynamic_includes': []}
    for path in sorted(paths):
        rel = str(path.relative_to(ROOT))
        if path.suffix == '.py':
            ast.parse(path.read_bytes(), filename=rel)
            inventory['python'].append(rel)
        if path.suffix in {'.j2', '.template'}:
            jinja2.Environment(extensions=['jinja2.ext.do']).parse(path.read_text())
            inventory['templates'].append(rel)
        if path.suffix not in {'.yaml', '.yml'}:
            continue
        docs = documents(path)
        inventory[kind(docs)].append(rel)
        for node in mappings(docs):
            for module in ('include_tasks', 'import_tasks', 'import_playbook'):
                value = node.get('ansible.builtin.' + module, node.get(module))
                if isinstance(value, dict):
                    value = value.get('file')
                if not isinstance(value, str):
                    continue
                if '{{' in value or '{%' in value:
                    inventory['dynamic_includes'].append({'path': rel, 'expression': value})
                    continue
                candidate = path.parent / value
                require(candidate.is_file(), f'missing static {module}: {rel} -> {value}')
            for module in ('include_role', 'import_role'):
                value = node.get('ansible.builtin.' + module, node.get(module))
                if not isinstance(value, dict):
                    continue
                role = value.get('name', '')
                task = value.get('tasks_from', 'main')
                if '{{' in role or '{{' in task:
                    continue
                candidate = ROOT / 'ansible/roles' / role / 'tasks' / task
                require(any(Path(str(candidate) + suffix).is_file() for suffix in ('', '.yml', '.yaml')),
                        f'missing static role task: {rel} -> {role}/{task}')

    require(not (ROOT / 'keys/cloud-vm-key.pub').exists(), 'an enrolled SSH key was exported')
    policy = yaml.safe_load((ROOT / 'ansible/policy/zero_touch.yaml').read_text())
    require(policy['policy']['require'] == ['k8s_lan'], 'default selects retired site capabilities')
    for rel in coverage['retired_effect_entrypoints']:
        task = documents(ROOT / rel)[0][0]
        require('RETIRED_GATEWAY' in task['ansible.builtin.fail']['msg'], f'retired effect is runnable: {rel}')
    first_acme = documents(ROOT / 'tests/prod-certs.yaml')[0][0]['tasks'][0]
    require('PUBLIC_FIXTURE_ONLY' in first_acme['ansible.builtin.fail']['msg'], 'live ACME fixture is enabled')
    return inventory


def check_docs():
    for path in ROOT.rglob('*.md'):
        for target in re.findall(r'\]\(([^)\s]+)\)', path.read_text()):
            if target.startswith(('https://', 'http://', '#', 'mailto:')):
                continue
            target = target.split('#', 1)[0]
            require((path.parent / target).exists(), f'broken public documentation link: {path.name} -> {target}')


if __name__ == '__main__':
    try:
        result = verify()
        check_docs()
        if '--inventory' in sys.argv:
            print(json.dumps(result, sort_keys=True))
        else:
            print('PASS: 165 source Ansible YAML + 8 YAML templates + 64 source test YAML accounted; dependency, digest, syntax and public documentation checks passed')
            print(json.dumps({key: len(value) for key, value in result.items()}, sort_keys=True))
    except (AssertionError, ValueError, KeyError, OSError, yaml.YAMLError, jinja2.TemplateSyntaxError) as exc:
        sys.exit('Public export refused: ' + str(exc))
