"""Read-only callback that acquires and holds the OS flock across deploy.yml workers."""
import os
from pathlib import Path
import re
import sys

from ansible import context
from ansible.plugins.callback import CallbackBase

ANSIBLE_DIR = Path(__file__).resolve().parents[1]
ROOT = ANSIBLE_DIR.parent
if str(ANSIBLE_DIR) not in sys.path:
    sys.path.insert(0, str(ANSIBLE_DIR))

from lease import ALLOWED_ANSIBLE_ENV, ALLOWED_TAGS


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "homelab_lease"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self):
        super().__init__()
        self._active = False

    def v2_playbook_on_start(self, playbook):
        play_file = Path(playbook._file_name).resolve()
        if play_file != (ROOT / "deploy.yml").resolve():
            return
        args = context.CLIARGS
        if any(args.get(flag) for flag in ("syntax", "listtasks", "listtags", "listhosts")):
            return
        self._verify_invocation(args)
        self._active = True
        from lease import try_acquire_readonly_flock
        try_acquire_readonly_flock(require_exists=False)

    def v2_playbook_on_task_start(self, task, is_conditional):
        if not self._active:
            return
        if getattr(task, "_role", None) is not None:
            from lease import lease_status
            status = lease_status()
            if not (status["acquired"] and status["workspace_bound"]):
                self._refuse("UNRESOLVED_TRANSACTION: controller OS lease and private workspace must be bound before running any role.")

    def v2_runner_on_ok(self, result):
        if not self._active:
            return
        task_vars = getattr(result._task, "vars", None) or {}
        hook = task_vars.get("_homelab_lease_hook")
        name = result._task.get_name()
        if hook == "acquire" or name == "Ensure controller lock file exists":
            from lease import try_acquire_readonly_flock
            try_acquire_readonly_flock(require_exists=True)
        elif hook == "bind_workspace" or name == "Create private observation workspace":
            from lease import bind_workspace
            bind_workspace(result._result["path"])

    def _refuse(self, message):
        sys.stdout.write(message + "\n")
        sys.stdout.flush()
        sys.stderr.write(message + "\n")
        sys.stderr.flush()
        raise SystemExit(2)

    def _verify_invocation(self, args):
        if os.getuid() == 0:
            self._refuse("INVALID_ADMISSION: run as the operator, without sudo.")
        profile = os.environ.get("HOMELAB_PROFILE", "")
        if profile and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", profile):
            self._refuse("INVALID_ADMISSION: HOMELAB_PROFILE must be 1-48 lowercase letters, digits or hyphens.")
        if Path.cwd().resolve() != ROOT.resolve():
            self._refuse("INVALID_ADMISSION: run 'ansible-playbook -i inventory.ini deploy.yml' from the repository root.")
        inventories = args.get("inventory") or ()
        if [Path(p).resolve() for p in inventories] != [(ROOT / "inventory.ini").resolve()]:
            self._refuse("INVALID_ADMISSION: pass '-i inventory.ini' from the repository root.")
        overrides = args.get("extra_vars")
        if (args.get("check") or args.get("step") or args.get("start_at_task") is not None
                or args.get("subset") is not None or bool(args.get("skip_tags"))
                or not isinstance(overrides, (list, tuple)) or bool(overrides)):
            self._refuse("INVALID_ADMISSION: --check, --step, --start-at-task, --limit, --skip-tags and --extra-vars are refused.")
        tags = set(args.get("tags") or ("all",))
        if not tags or not tags <= ALLOWED_TAGS:
            allowed = ", ".join(sorted(ALLOWED_TAGS - {"all"}))
            self._refuse(f"INVALID_ADMISSION: unsupported --tags {sorted(tags)}; supported sections: {allowed}.")
        bad_env = sorted(k for k in os.environ if k.startswith("ANSIBLE_") and k not in ALLOWED_ANSIBLE_ENV)
        if bad_env:
            self._refuse("INVALID_ADMISSION: unsupported Ansible environment overrides: " + ", ".join(bad_env))
        cfg = os.environ.get("ANSIBLE_CONFIG")
        if cfg and Path(cfg).resolve() != (ROOT / "ansible.cfg").resolve():
            self._refuse("INVALID_ADMISSION: ANSIBLE_CONFIG must point to the repository root ansible.cfg.")
