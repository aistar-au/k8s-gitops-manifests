import os
import sys
from pathlib import Path

import yaml
from ansible.plugins.action import ActionBase

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admission import Refusal
from discover import launch_profile, load_profile, profile_workspace
from lease import verify_active_lease


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        work, _ = verify_active_lease()
        workspace = profile_workspace()
        try:
            if os.getuid() == 0:
                raise ValueError('run as the operator, without sudo')
            profile, first = load_profile(include_site=True)
            site = profile.pop('site', None)
            policy = profile.get('policy', {})
            if site is not None and (not isinstance(site, dict) or 'installation' not in policy
                                     or policy.get('require') != ['k8s_lan']):
                raise ValueError('the separate site revision requires a LAN-only installation')
            return {'changed': False, 'work': str(work), 'workspace': workspace,
                    'data': {**launch_profile(work, profile, first), 'site': site}}
        except (Refusal, ValueError, OSError, yaml.YAMLError) as exc:
            reason = str(exc) if type(exc) in (ValueError, Refusal) else type(exc).__name__
            if (mark := getattr(exc, 'problem_mark', None)) is not None:
                reason = f"Invalid YAML at {workspace['profile']}, line {mark.line + 1}, column {mark.column + 1}"
            return {'changed': False, 'work': str(work), 'workspace': workspace,
                    'refusal': {'report_version': 2, 'status': 'UNRESOLVED', 'exit': 10,
                                'refusal_class': getattr(exc, 'kind', 'INVALID_ADMISSION'), 'reason': reason,
                                'infrastructure_modified': False}}
