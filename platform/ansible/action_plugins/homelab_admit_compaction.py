import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_authority import AuthorityAction, admit_compaction


class ActionModule(AuthorityAction):
    plans_publication = True
    apply = staticmethod(admit_compaction)
