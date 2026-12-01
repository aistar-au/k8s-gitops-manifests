import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_authority import AuthorityAction, seal_allocation


class ActionModule(AuthorityAction):
    apply = staticmethod(seal_allocation)
