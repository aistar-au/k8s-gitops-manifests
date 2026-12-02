"""Plan enrollment-scoped bootstrap; all publication and signing remain Ansible tasks."""
import sys
from pathlib import Path
from ansible.plugins.action import ActionBase
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap_authority import bootstrap_request


class ActionModule(ActionBase):
    TRANSFERS_FILES = False

    def run(self, tmp=None, task_vars=None):
        try:
            return {'changed': False, 'data': bootstrap_request(**self._task.args)}
        except Exception as exc:
            return {'failed': True, 'msg': 'Physical bootstrap admission refused: ' + str(exc)}
