import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_authority import AuthorityAction, observe_installation


class ActionModule(AuthorityAction):
    apply = staticmethod(observe_installation)
