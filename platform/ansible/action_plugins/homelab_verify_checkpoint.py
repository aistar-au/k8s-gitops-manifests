import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_authority import AuthorityAction, verify_checkpoint


class ActionModule(AuthorityAction):
    apply = staticmethod(verify_checkpoint)
