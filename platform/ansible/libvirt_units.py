"""Local socket units supplied by the selected Debian libvirt package set."""
DAEMONS = ("libvirtd", "virtlogd", "virtlockd")
SOCKETS = ("libvirtd.socket", "libvirtd-ro.socket", "libvirtd-admin.socket",
           "virtlogd.socket", "virtlogd-admin.socket", "virtlockd.socket", "virtlockd-admin.socket")
SERVICES = tuple(name + ".service" for name in DAEMONS)
UNITS = SOCKETS + SERVICES
SYSTEMD = "/etc/systemd/system/"
OVERRIDES = tuple(SYSTEMD + unit for unit in UNITS) + tuple(
    SYSTEMD + "sockets.target.wants/" + unit for unit in SOCKETS) + tuple(
    SYSTEMD + "multi-user.target.wants/" + unit for unit in SERVICES)
