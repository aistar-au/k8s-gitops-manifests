"""Read-only native bridge recovery admission."""
import os
import sys
from pathlib import Path
from ansible.plugins.action import ActionBase
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bridge_admission import bridge_admission


class ActionModule(ActionBase):
    TRANSFERS_FILES = False

    def run(self, tmp=None, task_vars=None):
        try:
            return {'changed': False, 'data': bridge_admission(os.environ['HOMELAB_BRIDGE_JOB'],
                    task_vars['bridge_command'])}
        except Exception:
            return {'failed': True, 'msg': 'The bridge operation requires its authenticated native authority.'}
