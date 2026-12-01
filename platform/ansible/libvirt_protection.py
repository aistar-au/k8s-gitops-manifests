"""Read-only content, numeric ownership and ACL observations for migration."""
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import sys
import xml.etree.ElementTree as ET

from admission import check


def domain_paths(definitions):
    paths = set()
    for xml in definitions:
        root = ET.fromstring(xml)
        check(root.tag == 'domain', 'expected a persistent domain definition')
        for source in root.findall('devices/disk/source'):
            check(not set(source.attrib) - {'file', 'dev', 'index', 'startupPolicy'},
                  'migration requires an observable local disk source', 'OWNERSHIP_PROTECTED')
            paths.update(source.attrib[key] for key in ('file', 'dev') if key in source.attrib)
        if (nvram := root.findtext('os/nvram')):
            paths.add(nvram.strip())
    check(all(Path(path).is_absolute() and '..' not in Path(path).parts
              and not any(ord(char) < 32 for char in path) for path in paths), 'invalid protected disk path')
    return sorted(paths)


def backing_paths(chains):
    result = set()
    for chain in chains:
        rows = json.loads(chain)
        check(isinstance(rows, list) and rows, 'missing image backing-chain observation')
        for row in rows:
            filename = row['filename']
            check(Path(filename).is_absolute() and '..' not in Path(filename).parts,
                  'image backing chain lacks canonical paths', 'AMBIGUOUS_STATE')
            result.add(filename)
    return sorted(result)


def _metadata(path):
    value = path.lstat()
    record = {'uid': value.st_uid, 'gid': value.st_gid, 'mode': stat.S_IMODE(value.st_mode),
              'type': stat.S_IFMT(value.st_mode),
              'xattrs': {key: base64.b64encode(os.getxattr(path, key, follow_symlinks=False)).decode('ascii')
                         for key in sorted(os.listxattr(path, follow_symlinks=False))}}
    if stat.S_ISREG(value.st_mode):
        with path.open('rb') as stream:
            record.update(size=value.st_size, sha256=hashlib.file_digest(stream, 'sha256').hexdigest())
    elif stat.S_ISLNK(value.st_mode):
        record['target'] = os.readlink(path)
    elif stat.S_ISBLK(value.st_mode):
        record['device'] = [os.major(value.st_rdev), os.minor(value.st_rdev)]
    else:
        check(stat.S_ISDIR(value.st_mode), 'unsupported protected filesystem object', 'AMBIGUOUS_STATE')
    return record


def capture(paths, mutation_paths, accounts):
    check(sys.platform == 'linux', 'migration ACL observations require the native Linux target')
    destinations = {str(Path(path).resolve()) for path in mutation_paths}
    records = {}
    for name in sorted(set(paths)):
        path = Path(name)
        check(path.is_absolute() and '..' not in path.parts, 'invalid migration preservation path')
        target = path.resolve(strict=True)
        check(str(target) not in destinations, 'source payload overlaps a protected resource', 'OWNERSHIP_PROTECTED')
        for observed in {path, target, *path.parents, *target.parents}:
            if str(observed) not in records:
                records[str(observed)] = _metadata(observed)
    identities = {}
    for name in accounts:
        account = pwd.getpwnam(name)
        identities[name] = {'uid': account.pw_uid, 'gid': account.pw_gid}
    return {'files': records, 'accounts': identities}


if __name__ == '__main__':
    request = json.loads(sys.stdin.read())
    print(json.dumps(capture(request['paths'], request['mutation_paths'], request['accounts']), sort_keys=True))
