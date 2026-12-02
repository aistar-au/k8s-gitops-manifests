"""Read-only validation of a closed Debian archive transport."""
import hashlib
from pathlib import Path
import re
import tarfile

from admission import check


def package_archive(path, lock):
    expected = {name + '.deb': pin['sha256'] for name, pin in lock['packages'].items()}
    check(all(re.fullmatch(r'[a-z0-9][a-z0-9+.-]*\.deb', name) for name in expected),
          'invalid package archive member')
    with tarfile.open(Path(path), mode='r:gz') as archive:
        members = archive.getmembers()
        names = [m.name.removeprefix('./') for m in members]
        check(len(set(names)) == len(names) and set(names) == set(expected),
              'package bundle contains an unexpected, duplicate or missing member')
        for member, name in zip(members, names):
            check(member.isfile() and not member.issym() and member.size > 0,
                  'package bundle contains a non-regular member')
            stream = archive.extractfile(member)
            observed = hashlib.file_digest(stream, 'sha256').hexdigest()
            check(observed == expected[name], 'package bundle member differs from the signed snapshot closure')
    return True
