#!/usr/bin/env python3
"""Read-only release census, YAML parser and public-manifest policy checks.

This program emits JSON/schema records on stdout. The caller owns all files and
processes. Runtime and hardware coverage are reported separately from parsing.
"""
from __future__ import annotations

import argparse
import collections
import copy
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys

import yaml


class Invalid(ValueError):
    pass


class UniqueLoader(yaml.CSafeLoader):
    """Reject duplicate literal keys, retaining explicit YAML merge overrides."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == 'tag:yaml.org,2002:merge':
                continue
            key = self.construct_object(key_node, deep=deep)
            try:
                if key in seen:
                    raise Invalid(f'duplicate YAML key {key!r} at line {key_node.start_mark.line + 1}')
                seen.add(key)
            except TypeError as error:
                raise Invalid('non-scalar YAML mapping key') from error
        return super().construct_mapping(node, deep=deep)


# GitHub Actions uses YAML 1.2, where "on" is a string rather than a boolean.
UniqueLoader.yaml_implicit_resolvers = {
    key: [(tag, exp) for tag, exp in values if tag != 'tag:yaml.org,2002:bool']
    for key, values in UniqueLoader.yaml_implicit_resolvers.items()
}
UniqueLoader.add_implicit_resolver('tag:yaml.org,2002:bool', re.compile(r'^(?:true|false|True|False|TRUE|FALSE)$'), list('tTfF'))
UniqueLoader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))


YAML_SUFFIX = re.compile(r'\.ya?ml(?:\.in|\.j2|\.example|\.gz)?$')
PRIVATE_PATTERNS = [
    re.compile(r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,}\b'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{50,}\b'),
    re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
]


def yaml_docs(text):
    return [doc for doc in yaml.load_all(text, Loader=UniqueLoader) if doc is not None]


def paths(root):
    return sorted(p for p in root.rglob('*') if p.is_file() and '.git' not in p.relative_to(root).parts
                  and '__pycache__' not in p.parts and (YAML_SUFFIX.search(p.name)
                  or p.name in {'user-data.j2', 'network-config.j2', 'meta-data.template',
                                'network-config.template', 'user-data.template'}))


def category(path):
    if path.endswith(('.j2', '.in', '.template')):
        return 'ansible-template'
    if path.startswith('.github/workflows/'):
        return 'github-workflow'
    if path.startswith('.github/actions/'):
        return 'github-action'
    if path.startswith('platform/tests/fixtures/legacy-site/'):
        return 'retired-regression-data'
    if path.startswith('platform/'):
        return 'ansible-source-or-fixture'
    if path.startswith('k8s-yaml-manifest-init/manifests/upstream/'):
        return 'upstream-kustomization' if path.endswith('/kustomization.yaml') else 'upstream-kubernetes'
    if path.startswith('kubernetes/'):
        if path.endswith('/kustomization.yaml'):
            return 'kustomization'
        if path.endswith(('source-map.yaml', 'k3s-config.example.yaml')):
            return 'configuration'
        return 'kubernetes-resource'
    if path.startswith('tests/'):
        return 'test-fixture'
    if path.startswith('release/'):
        return 'release-policy'
    raise Invalid(f'Unclassified YAML: {path}')


def expected_checks(kind):
    checks = ['publication-scan']
    if kind == 'ansible-template':
        return checks + ['template-syntax', 'ansible-public-syntax']
    checks += ['yaml-parse']
    if kind in {'github-workflow', 'github-action'}:
        checks += ['actionlint']
    if kind in {'kustomization', 'upstream-kustomization'}:
        checks += ['local-dependencies', 'kustomize-render', 'kubernetes-schema']
    if kind in {'kubernetes-resource', 'upstream-kubernetes'}:
        checks += ['kubernetes-schema']
    if kind == 'ansible-source-or-fixture':
        checks += ['ansible-public-syntax']
    if kind == 'retired-regression-data':
        checks += ['legacy-effect-refusal']
    return checks


def census(root):
    files = []
    for path in paths(root):
        relative = path.relative_to(root).as_posix()
        kind = category(relative)
        checks = expected_checks(kind)
        if kind == 'upstream-kubernetes':
            data = gzip.decompress(path.read_bytes()) if relative.endswith('.gz') else path.read_bytes()
            if any(isinstance(doc, dict) and doc.get('kind') == 'CustomResourceDefinition' for doc in yaml_docs(data)):
                checks += ['crd-api-admission']
        files.append({'path': relative, 'category': kind, 'checks': checks})
    return {'schema_version': 1, 'files': files}


def publication_errors(text):
    return ['credential-shaped literal'] if any(pattern.search(text) for pattern in PRIVATE_PATTERNS) else []


def resource_errors(doc):
    errors = []
    if not isinstance(doc, dict):
        return errors
    if doc.get('kind') == 'Secret' and (doc.get('data') or doc.get('stringData')):
        errors.append('checked-in Secret payload; use an external Secret reference')
    if doc.get('kind') in {'Ingress', 'IngressClass', 'HelmRelease'}:
        errors.append(f'unsupported active resource kind {doc["kind"]}')
    if 'keepalived' in json.dumps(doc).lower() or 'nginx/nginx-ingress' in json.dumps(doc):
        errors.append('retired gateway component in active Kubernetes resources')
    return errors


def check_local_dependencies(root, path, doc):
    errors = []
    if not isinstance(doc, dict) or doc.get('kind') not in ('Kustomization', 'Component'):
        return errors
    if not doc.get('apiVersion', '').startswith('kustomize.config.k8s.io/'):
        return errors
    references = list(doc.get('resources', [])) + list(doc.get('components', []))
    references += [p['path'] for p in doc.get('patches', []) if isinstance(p, dict) and 'path' in p]
    references += [p for p in doc.get('patchesStrategicMerge', []) if isinstance(p, str)]
    for reference in references:
        if not isinstance(reference, str) or re.search(r'://|git@|\?ref=', reference):
            errors.append(f'remote or invalid Kustomize dependency: {reference!r}')
            continue
        target = (path.parent / reference).resolve()
        if not target.is_relative_to(root.resolve()) or not target.exists():
            errors.append(f'missing or escaping Kustomize dependency: {reference}')
    if doc.get('helmCharts'):
        errors.append('Helm chart expansion is outside the manifest-only source contract')
    return errors


def check_source_scope(root):
    """Check the reviewed input census without requiring private source access."""
    errors = []
    try:
        scope = json.loads((root / 'release/source-scope.json').read_text())
        version = json.loads((root / 'release/version.json').read_text())
        rows = scope['files']
        if scope['source_revision'] != version['source_revision']:
            errors.append('source scope and version identify different input revisions')
        if scope['source_yaml_count'] != 328 or len(rows) != 328:
            errors.append('incomplete reviewed source census: expected 328 YAML-like inputs')
        groups = collections.Counter(row['source'].split('/')[0] for row in rows)
        if groups != {'.github': 9, 'ansible': 175, 'clusters': 42, 'configs': 1,
                      'deploy.yml': 1, 'domains': 7, 'k8s-cluster-prep': 3,
                      'k8s-yaml-manifest-init': 26, 'tests': 64}:
            errors.append('source census group counts differ from the reviewed input tree')
        for key in ['source_id', 'source']:
            if len({row[key] for row in rows}) != len(rows):
                errors.append(f'duplicate {key} in source census')
        counts = collections.Counter(row['disposition'] for row in rows)
        if counts != scope['counts_by_disposition']:
            errors.append('source disposition counts differ from the file records')
        for row in rows:
            if not re.fullmatch(r'[0-9a-f]{40}', row['source_blob_sha1']):
                errors.append(f'invalid source blob identifier: {row["source_id"]}')
            if not row['public_targets'] and row['disposition'] != 'consumer-only-workflow':
                errors.append(f'unmapped source: {row["source_id"]}')
            for target in row['public_targets'] + row.get('regression_targets', []):
                path = (root / target).resolve()
                if not path.is_relative_to(root.resolve()) or not path.exists():
                    errors.append(f'missing or escaping public source target: {target}')
        if version['live_estate_acceptance'] is not False:
            errors.append('portable release metadata must not claim live estate acceptance')
    except (OSError, KeyError, TypeError, ValueError) as error:
        errors.append(f'invalid or missing release source census: {error}')
    return errors


def validate(root):
    errors = check_source_scope(root)
    actual = census(root)
    inventory = root / 'release/yaml-inventory.json'
    if not inventory.is_file():
        errors.append('missing release/yaml-inventory.json; emit and review the complete census')
    else:
        declared = json.loads(inventory.read_text())
        if declared != actual:
            want = {x['path']: x for x in declared.get('files', [])}
            have = {x['path']: x for x in actual['files']}
            errors.append('YAML coverage inventory mismatch: ' + json.dumps({
                'unlisted': sorted(have.keys() - want.keys()), 'stale': sorted(want.keys() - have.keys()),
                'classification_changed': sorted(k for k in have.keys() & want.keys() if have[k] != want[k])}))
    for entry in actual['files']:
        relative = entry['path']; path = root / relative
        data = gzip.decompress(path.read_bytes()) if relative.endswith('.gz') else path.read_bytes()
        try:
            text = data.decode('utf-8')
            if entry['category'] == 'ansible-template':
                from jinja2 import Environment
                Environment().parse(text)
                continue
            docs = yaml_docs(text)
            if not docs:
                raise Invalid('empty YAML file')
            if entry['category'] == 'github-workflow':
                if len(docs) != 1 or not isinstance(docs[0], dict) or not {'on', 'jobs'} <= docs[0].keys():
                    raise Invalid('invalid workflow document')
            for doc in docs:
                if entry['category'] == 'kubernetes-resource':
                    errors += [f'{relative}: {e}' for e in resource_errors(doc)]
                if entry['category'] in {'kustomization', 'upstream-kustomization'} or relative.startswith('tests/kubernetes/'):
                    errors += [f'{relative}: {e}' for e in check_local_dependencies(root, path, doc)]
        except (UnicodeError, yaml.YAMLError, ValueError, TypeError) as error:
            errors.append(f'{relative}: {error}')
    # Scan text outside YAML too; actual private data is separately reviewed before publication.
    for path in root.rglob('*'):
        if not path.is_file() or '.git' in path.relative_to(root).parts or '__pycache__' in path.parts:
            continue
        try:
            text = path.read_text()
        except UnicodeError:
            continue
        errors += [f'{path.relative_to(root)}: {e}' for e in publication_errors(text)]
    return {'passed': not errors, 'yaml_files': len(actual['files']),
            'categories': dict(sorted(collections.Counter(e['category'] for e in actual['files']).items())),
            'errors': errors}


def schemas(root):
    upstream = root / 'k8s-yaml-manifest-init/manifests/upstream'
    result = {}
    for path in sorted(upstream.rglob('*')):
        if not path.is_file() or not YAML_SUFFIX.search(path.name):
            continue
        data = gzip.decompress(path.read_bytes()) if path.name.endswith('.gz') else path.read_bytes()
        for doc in yaml_docs(data):
            if not isinstance(doc, dict) or doc.get('kind') != 'CustomResourceDefinition':
                continue
            spec = doc['spec']
            for version in spec['versions']:
                if not version.get('served'):
                    continue
                name = spec['group'] + '/' + spec['names']['kind'].lower() + '_' + version['name'] + '.json'
                if name in result:
                    raise Invalid('duplicate served CRD schema: ' + name)
                schema = copy.deepcopy(version['schema']['openAPIV3Schema'])
                def strictify(node):
                    if isinstance(node, dict):
                        if isinstance(node.get('properties'), dict) and not node.get('x-kubernetes-preserve-unknown-fields'):
                            node.setdefault('additionalProperties', False)
                        for value in node.values(): strictify(value)
                    elif isinstance(node, list):
                        for value in node: strictify(value)
                strictify(schema)
                result[name] = schema
    if not result:
        raise Invalid('no served CRD schemas found')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--emit-inventory', action='store_true')
    group.add_argument('--schema-records', action='store_true')
    group.add_argument('--list-roots', action='store_true')
    args = parser.parse_args()
    root = args.root.resolve()
    if args.emit_inventory:
        print(json.dumps(census(root), indent=2)); return 0
    if args.schema_records:
        for path, schema in sorted(schemas(root).items()):
            print(path, json.dumps(schema, separators=(',', ':')), sep='\t')
        return 0
    if args.list_roots:
        for path in paths(root):
            relative = path.relative_to(root).as_posix()
            if path.name == 'kustomization.yaml' and relative.startswith(('kubernetes/', 'tests/kubernetes/', 'k8s-yaml-manifest-init/manifests/upstream/')):
                if yaml.safe_load(path.read_bytes()).get('kind') != 'Component':
                    print(path.parent.relative_to(root).as_posix())
        return 0
    result = validate(root)
    print(json.dumps(result, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
