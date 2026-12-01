import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_authority import AuthorityAction, record_drill


class ActionModule(AuthorityAction):
    plans_publication = True
    apply = staticmethod(record_drill)
