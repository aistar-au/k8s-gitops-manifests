"""Inspect repository Python without executing it, creating files or launching tools."""
import ast
from pathlib import Path
import re
import sys

import yaml

WRITERS = frozenset({'rename', 'mkdir', 'makedirs', 'unlink', 'rmdir', 'removedirs', 'remove',
    'write_text', 'write_bytes', 'touch', 'chmod', 'chown', 'lchown', 'symlink', 'link',
    'symlink_to', 'hardlink_to', 'fdopen', 'system', 'popen', 'rmtree', 'copy2', 'copyfile',
    'copytree', 'move', 'mkdtemp', 'mkstemp', 'NamedTemporaryFile', 'TemporaryDirectory',
    'Popen', 'truncate', 'ftruncate', 'fchmod', 'fchown', 'replace', 'renameat', 'unlinkat'})
FLAGS = frozenset({'O_WRONLY', 'O_RDWR', 'O_CREAT', 'O_TRUNC', 'O_APPEND'})


def violations(source, label):
    tree = ast.parse(source, filename=label)
    errors = []
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
                if alias.name.split('.')[0] in {'subprocess', 'ctypes', 'multiprocessing'}:
                    errors.append((node.lineno, 'process or native execution import'))
        if isinstance(node, ast.ImportFrom):
            if (node.module or '').split('.')[0] in {'subprocess', 'ctypes', 'multiprocessing'}:
                errors.append((node.lineno, 'process or native execution import'))
            for alias in node.names:
                aliases[alias.asname or alias.name] = (node.module or '') + '.' + alias.name
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ''
        resolved = aliases.get(name, name)
        receiver = ast.unparse(func.value) if isinstance(func, ast.Attribute) else ''
        module = aliases.get(receiver.split('.')[0], receiver.split('.')[0])
        if name in {'exec', 'eval', '__import__'} or resolved.startswith(('os.exec', 'os.spawn', 'os.posix_spawn', 'os.fork')):
            errors.append((node.lineno, 'dynamic or process execution'))
        pure_method = ast.unparse(func) in {'str.replace', 'bytes.replace', 'dt.datetime.replace',
                                           'list.remove', 'set.remove', 'ET.Element.remove'}
        if (name in WRITERS or resolved.split('.')[-1] in WRITERS) and not pure_method:
            errors.append((node.lineno, 'filesystem mutation: ' + name))
        if module == 'shutil' and name in {'copy', 'copy2', 'copyfile', 'copytree', 'move', 'rmtree'}:
            errors.append((node.lineno, 'filesystem mutation: shutil.' + name))
        if name in {'write', 'writelines'} and receiver not in {'sys.stdout', 'sys.stderr', 'sys.stdout.buffer', 'sys.stderr.buffer'}:
            errors.append((node.lineno, 'output outside standard streams'))
        if name == 'open' and module != 'os':
            offset = 0 if isinstance(func, ast.Attribute) and module not in {'tarfile', 'io', 'builtins'} else 1
            mode = node.args[offset] if len(node.args) > offset else ast.Constant('r')
            mode = next((kw.value for kw in node.keywords if kw.arg == 'mode'), mode)
            if not isinstance(mode, ast.Constant) or not isinstance(mode.value, str) or any(c in mode.value for c in 'wax+'):
                errors.append((node.lineno, 'non-read-only file mode'))
        if name == 'open' and module == 'os':
            if len(node.args) < 2 or any(isinstance(n, ast.Attribute) and n.attr in FLAGS for n in ast.walk(node.args[1])):
                errors.append((node.lineno, 'non-read-only file descriptor'))
        if name in {'getattr', 'setattr'} and (len(node.args) < 2 or not isinstance(node.args[1], ast.Constant)
                or node.args[1].value in WRITERS or node.args[1].value in {'open', 'exec', 'eval', 'import_module'}):
            errors.append((node.lineno, 'dynamic filesystem call'))
    return [f'{label}:{line}: {reason}' for line, reason in errors]


def embedded(value, label):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == 'argv' and isinstance(item, list) and '-c' in item:
                position = item.index('-c') + 1
                if position < len(item) and isinstance(item[position], str) and any('python' in str(x) for x in item[:position]):
                    yield label, item[position]
            elif key == 'run' and isinstance(item, str):
                for i, match in enumerate(re.finditer(r"<<['\"]?PY['\"]?\s*\n(.*?)\nPY\b", item, re.S)):
                    yield f'{label}:heredoc-{i}', match[1]
            yield from embedded(item, label)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from embedded(item, f'{label}:{i}')


def inspect(root):
    errors = []
    for directory in ('ansible', 'tests', 'kvm', 'k8s-cluster-prep', 'k8s-yaml-manifest-init', '.github', 'ci'):
        for path in sorted((root / directory).rglob('*')):
            if not path.is_file() or '__pycache__' in path.parts:
                continue
            label = str(path.relative_to(root))
            if path.suffix == '.py':
                errors.extend(violations(path.read_text(), label))
            elif path.suffix in {'.yaml', '.yml'}:
                for doc in yaml.safe_load_all(path.read_text()):
                    for location, source in embedded(doc, label):
                        errors.extend(violations(source, location))
    return errors


if __name__ == '__main__':
    problems = inspect(Path(__file__).resolve().parents[1])
    if problems:
        sys.exit('\n'.join(problems))
    print('PASS: repository and embedded Python are read-only and launch no subprocesses')
