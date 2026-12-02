"""Read-only OS flock controller lease verification inherited by forked workers."""
import fcntl
import os
from pathlib import Path
import stat

from admission import Refusal, STATE_ROOT, check, lock_file

LOCK = STATE_ROOT / "reconcile.lock.d"
ALLOWED_ANSIBLE_ENV = frozenset({
    "ANSIBLE_CONFIG",
    "ANSIBLE_HOME",
    "ANSIBLE_LOCAL_TEMP",
    "ANSIBLE_LOG_PATH",
    "ANSIBLE_FORCE_COLOR",
    "ANSIBLE_NOCOLOR",
    "ANSIBLE_COLLECTIONS_PATH",
})
ALLOWED_TAGS = frozenset({
    "all",
    "discover",
    "prerequisites",
    "host",
    "bridge",
    "vms",
    "k8s",
    "reconcile",
    "site",
    "verify",
})
_LEASE = None
_WORK = None
_REFUSAL = None


def try_acquire_readonly_flock(require_exists=False):
    """Open an existing Ansible-created lock file read-only and acquire non-blocking flock."""
    global _LEASE, _REFUSAL
    if _LEASE is not None:
        return True
    pid_path = LOCK / "pid"
    if not pid_path.exists() and not pid_path.is_symlink():
        if require_exists:
            _REFUSAL = "controller lock file is missing"
        return False
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(pid_path), flags)
        os.set_inheritable(fd, True)
        try:
            lock_file(fd, pid_path)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            os.close(fd)
            raise
        _LEASE = (os.getpid(), fd)
        _REFUSAL = None
        return True
    except (BlockingIOError, OSError, Refusal):
        _REFUSAL = "reconciliation lock is held or unsafe"
        return False


def bind_workspace(work_path):
    """Record the Ansible-created private workspace directory after read-only stat check."""
    global _WORK
    path = Path(work_path)
    st = path.lstat()
    check(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
          "controller workspace must be an owner-only 0700 directory", "UNRESOLVED_TRANSACTION")
    _WORK = path


def lease_status():
    return {
        "acquired": _LEASE is not None and _REFUSAL is None,
        "workspace_bound": _WORK is not None,
        "owner_pid": _LEASE[0] if _LEASE is not None else None,
        "reason": _REFUSAL or "reconciliation lock is held or unsafe",
        "activation_path": str(STATE_ROOT / "activation-result.json"),
    }


def verify_active_lease(expected_pid=None):
    """Verify inside a worker or action plugin that the inherited read-only OS lease is active."""
    check(_LEASE is not None and _WORK is not None, "missing native controller writer lease", "UNRESOLVED_TRANSACTION")
    owner, fd = _LEASE
    pid = owner if expected_pid is None else int(expected_pid)
    lock_file(fd, LOCK / "pid")
    check(pid == owner and pid > 1, "controller lock owner differs", "UNRESOLVED_TRANSACTION")
    try:
        os.kill(pid, 0)
    except OSError as exc:
        raise Refusal("UNRESOLVED_TRANSACTION", "controller process is no longer running") from exc
    st = _WORK.lstat()
    check(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
          "controller workspace is unsafe", "UNRESOLVED_TRANSACTION")
    return _WORK, owner
