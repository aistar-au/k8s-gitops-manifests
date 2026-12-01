import json
import sys
from pathlib import Path

from ansible.plugins.action import ActionBase

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from discover import discovery_report, review_discovery
from lease import verify_active_lease


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        work, _ = verify_active_lease()
        report = self._task.args.get('report')
        if report is None:
            return {'changed': False, 'report': discovery_report(work, self._task.args['launch'])}
        report = json.loads(json.dumps(report))
        activation, review, approval = review_discovery(work, report)
        return {'changed': False, 'data': activation, 'review': review, 'approval': approval, 'report': report}
