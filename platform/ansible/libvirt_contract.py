"""Read-only source-build and migration planning for the locked libvirt ABI."""
import posixpath
import re
import xml.etree.ElementTree as ET

from admission import SHA, check, digest


DAEMONS = ('virtqemud', 'virtnetworkd', 'virtstoraged', 'virtsecretd',
           'virtnodedevd', 'virtnwfilterd', 'virtproxyd', 'virtlogd', 'virtlockd')
LEGACY_UNITS = tuple('libvirtd' + suffix for suffix in
                     ('.service', '.socket', '-ro.socket', '-admin.socket', '-tcp.socket', '-tls.socket'))
CONFLICTING_PACKAGES = frozenset({
    'libvirt-clients', 'libvirt-daemon', 'libvirt-daemon-system', 'libvirt-daemon-system-systemd',
    'libvirt-daemon-common', 'libvirt-daemon-driver-qemu', 'libvirt-daemon-driver-network',
    'libvirt-daemon-driver-storage', 'libvirt-daemon-config-network', 'libvirt-daemon-config-nwfilter',
    'libvirt-daemon-lock', 'libvirt-daemon-log', 'libvirt0',
})


def libvirt_autostarts(stats, definitions, owned, allow_quiesce):
    """Admit temporary autostart suspension only for the exact recorded guests."""
    check(len(stats) == len(definitions), 'incomplete autostart inventory', 'AMBIGUOUS_STATE')
    owners = {node['uuid']: node for node in owned}
    links = []
    for record, xml in zip(stats, definitions):
        root = ET.fromstring(xml)
        uuid, name = root.findtext('uuid'), root.findtext('name')
        metadata, path = record['stat'], record['item']['path']
        target = metadata.get('lnk_target', '')
        check(root.tag == 'domain' and uuid in owners and owners[uuid]['name'] == name
              and allow_quiesce and re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,95}', name or '')
              and path == '/etc/libvirt/qemu/autostart/' + name + '.xml'
              and metadata.get('islnk') and metadata.get('uid') == 0
              and posixpath.normpath(posixpath.join(posixpath.dirname(path), target)) == '/etc/libvirt/qemu/' + name + '.xml',
              'autostart guest lacks exact ownership and lifecycle authority', 'OWNERSHIP_PROTECTED')
        links.append({'path': path, 'target': target, 'uuid': uuid, 'name': name,
                      'uid': str(metadata['uid']), 'gid': str(metadata['gid'])})
    return links


def libvirt_source_contract(locks):
    pin = locks['libvirt']
    check(pin['version'] == '12.9.0' and pin['daemons'] == list(DAEMONS),
          'unsupported modular libvirt source contract')
    check(pin['url'] == 'https://download.libvirt.org/libvirt-' + pin['version'] + '.tar.xz'
          and pin['signing_key_url'] == 'https://download.libvirt.org/gpg_key.asc'
          and all(SHA.fullmatch(pin[key]) for key in ('sha256', 'signing_key_sha256', 'signature_sha256')),
          'libvirt source, key and signature must have locked identities')
    prefix = '/opt/homelab/libvirt/' + pin['version']
    enabled = ('driver_libvirtd', 'driver_qemu', 'driver_remote', 'driver_network', 'driver_storage',
               'driver_secret', 'driver_nodedev', 'driver_nwfilter', 'driver_test', 'apparmor',
               'secdriver_apparmor', 'apparmor_profiles', 'selinux', 'secdriver_selinux', 'storage_dir', 'tests')
    disabled = ('driver_interface', 'driver_lxc', 'driver_bhyve', 'driver_ch', 'driver_libxl',
                'driver_esx', 'driver_hyperv', 'driver_openvz', 'driver_vbox', 'driver_vmware', 'driver_vz',
                'storage_disk', 'storage_fs', 'storage_gluster', 'storage_iscsi', 'storage_iscsi_direct',
                'storage_lvm', 'storage_mpath', 'storage_rbd', 'storage_scsi', 'storage_vstorage', 'storage_zfs',
                'polkit', 'sasl', 'libssh', 'libssh2', 'docs', 'nls')
    options = ['--prefix=' + prefix, '--libdir=lib', '--libexecdir=libexec', '--sysconfdir=/etc',
               '--localstatedir=/var', '-Drunstatedir=/run', '-Dunitdir=/etc/systemd/system',
               '-Dsystem=false', '-Dbuildtype=release', '-Drpath=enabled', '-Dlibvirtd=disabled',
               '-Dremote_default_mode=direct', '-Dqemu_user=libvirt-qemu', '-Dqemu_group=libvirt-qemu',
               '-Dqemu_datadir=']
    options += ['-D' + name + '=enabled' for name in enabled]
    options += ['-D' + name + '=disabled' for name in disabled]
    result = {'pin': pin, 'prefix': prefix, 'meson_options': options, 'daemons': list(DAEMONS),
              'sockets': [d + '.socket' for d in DAEMONS], 'legacy_units': list(LEGACY_UNITS)}
    return {**result, 'sha256': digest(result)}


def host_package_roots(locks):
    """Keep old signed locks readable; source locks exclude the package libvirt backend."""
    roots = dict(locks['debian_kvm']['host'])
    roots = {name: version for name, version in roots.items() if name not in CONFLICTING_PACKAGES}
    roots.update(locks['build_packages'])
    roots['apparmor'] = locks['build_packages']['libapparmor-dev']
    return roots


def libvirt_removal_plan(rows, simulation):
    """Return exact installed conflicts only after checking the complete APT removal set."""
    installed = {}
    for line in rows:
        match = re.fullmatch(r'ii  ([a-z0-9.+-]+)(?::(?:amd64|all))? (\S+)', line)
        if match and match[1] in CONFLICTING_PACKAGES:
            installed[match[1]] = match[2]
    removed = []
    for line in simulation:
        check(not line.startswith(('Inst ', 'Purg ')),
              'libvirt removal would install, replace or purge packages', 'CONFLICT')
        if line.startswith('Remv '):
            match = re.fullmatch(r'Remv ([a-z0-9.+-]+)(?::amd64)?(?: \[([^]]+)\])?(?: .*)?', line)
            check(match is not None and match[1] in installed,
                  'libvirt removal includes a protected reverse dependency', 'OWNERSHIP_PROTECTED')
            removed.append(match[1])
    check(set(removed) == set(installed) and len(removed) == len(set(removed)),
          'libvirt removal simulation does not match installed conflicts', 'CONFLICT')
    return {'packages': installed, 'remove': sorted(installed)}


def libvirt_payload(records, staging):
    """Validate staged payload destinations without permitting state or identity replacement."""
    staging = staging.rstrip('/')
    check(staging.startswith('/') and staging != '', 'invalid staging directory')
    result = {}
    for record in records:
        path = record['path']
        check(path.startswith(staging + '/') and '..' not in path.split('/'), 'payload escaped staging')
        target = '/' + path[len(staging) + 1:]
        # Optional integrations for other drivers and the global SSH client are
        # outside this local QEMU deployment; existing site definitions stay intact.
        if target in {'/etc/libvirt/qemu/networks/default.xml', '/etc/libvirt/qemu/networks/autostart/default.xml',
                      '/etc/ssh/ssh_config.d/30-libvirt-ssh-proxy.conf',
                      '/etc/apparmor.d/usr.sbin.virtxend', '/etc/apparmor.d/libvirt/TEMPLATE.lxc',
                      '/etc/apparmor.d/abstractions/libvirt-lxc', '/etc/logrotate.d/libvirtd.libxl',
                      '/etc/logrotate.d/libvirtd.lxc', '/etc/logrotate.d/libvirtd.qemu'}:
            continue
        check(posixpath.normpath(target) == target and (target.startswith((
            '/opt/homelab/libvirt/12.9.0/', '/etc/libvirt/', '/etc/apparmor.d/', '/etc/systemd/system/'))
            or target in {'/etc/logrotate.d/' + daemon for daemon in DAEMONS})
            and not target.startswith(('/etc/libvirt/qemu/', '/etc/libvirt/secrets/', '/etc/libvirt/storage/')),
            'source payload would replace protected definitions or an unrelated path: ' + target, 'OWNERSHIP_PROTECTED')
        if record.get('islnk'):
            link = record.get('lnk_target', '')
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(target), link))
            check(resolved.startswith('/opt/homelab/libvirt/12.9.0/'),
                  'payload link escaped the versioned source prefix', 'OWNERSHIP_PROTECTED')
            result[target] = {'link': link}
        else:
            check(record.get('isreg') and SHA.fullmatch(record.get('checksum', '')),
                  'payload must contain authenticated regular files', 'CONFLICT')
            result[target] = {'sha256': record['checksum'], 'mode': record['mode']}
    check(result and '/opt/homelab/libvirt/12.9.0/bin/virsh' in result,
          'incomplete libvirt payload', 'CONFLICT')
    return result
