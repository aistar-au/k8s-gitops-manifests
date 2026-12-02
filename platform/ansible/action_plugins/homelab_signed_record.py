import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_authority import AuthorityAction, signed_record


class ActionModule(AuthorityAction):
    apply = staticmethod(signed_record)
