import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_authority import AuthorityAction, admit_stage
from admission import EFFECT_ROLES
from target_job import target_authority


class ActionModule(AuthorityAction):
    plans_publication = True
    apply = staticmethod(admit_stage)

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        ticket = result.get('data')
        if not result.get('failed') and ticket and ticket['role'] in EFFECT_ROLES:
            try:
                result['authority'] = target_authority(ticket)
            except Exception:
                return {'failed': True, 'msg': 'The admitted stage has no authenticated target authority.'}
        return result
