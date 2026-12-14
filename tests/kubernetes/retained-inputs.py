"""Substitute only disposable fixture values into the combined overlay on stdin."""
import sys

values = {
    'CLUSTER_SUFFIX': 'debian-lab.debian.internal',
    'APPLICATION_WORKER': 'debian-lab-w1.debian.internal',
    'LAN_CIDR': '10.20.0.0/20',
    'retained_server': 'nfs.example.invalid',
    'retained_address': '192.0.2.20',
    'retained_writer_pv': 'ci-writer',
    'retained_reader_pv': 'ci-reader',
    'transmission_image': 'example.invalid/transmission:fixture',
}
text = sys.stdin.read()
for name, value in values.items():
    token = '${' + name + '}'
    if token not in text:
        raise ValueError('missing input ' + name)
    text = text.replace(token, value)
if '${' in text:
    raise ValueError('unresolved retained component input')
sys.stdout.write(text)
