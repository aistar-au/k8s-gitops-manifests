from stage_authority import AuthorityAction
from repair_authority import prepare_repair


class ActionModule(AuthorityAction):
    plans_publication = True
    apply = staticmethod(prepare_repair)
