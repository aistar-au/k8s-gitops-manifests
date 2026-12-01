import sys
from pathlib import Path
from ansible.plugins.action import ActionBase
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from target_job import target_job_active


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        try:
            job = target_job_active()
            if job is None:
                raise ValueError('missing target execution context')
            return {'changed': False, 'job': job}
        except Exception as exc:
            return {'failed': True, 'msg': 'Target admission refused: ' + str(exc)}
