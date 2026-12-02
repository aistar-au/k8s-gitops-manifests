"""Controller action that opens a scoped stage inside the running transaction."""
import sys
from pathlib import Path

from ansible.constants import MAGIC_VARIABLE_MAPPING
from ansible.plugins.action import ActionBase

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admission import EFFECT_ROLES, Refusal, authorize_resize, check, private_json, receipt, reject_approval_keys, source_digest
from estate import memory_definition_parts, observed_state
from lease import LOCK, verify_active_lease
from stage_authority import ENROLLMENT_RESUME_ROLES, enrollment_resume, stage_call


class ActionModule(ActionBase):
    TRANSFERS_FILES = False

    def run(self, tmp=None, task_vars=None):
        try:
            check(not self._play_context.check_mode, 'effect roles do not admit check mode')
            stage = self._templar.template(task_vars['stage'])
            from target_job import target_job_active, target_projection
            if (local := target_job_active()) is not None:
                ticket = local['ticket']
                check(stage == target_projection(ticket['inputs'], local['path_map']),
                      'target role inputs differ from the admitted projection')
                expected = self._task.args.get('expected_roles')
                check(expected is None or ticket['role'] in expected, 'unexpected target role')
                return {'changed': False, 'role': ticket['role'], 'inputs': stage, 'execution_scope': 'target'}
            ticket = self._templar.template(task_vars['stage_ticket'])['data']
            target = self._templar.template(task_vars['stage_target'])
            check(target in task_vars.get('ansible_delegated_vars', {}), "role was not delegated to its target")
            transport = set().union(*MAGIC_VARIABLE_MAPPING.values(), {
                'ansible_python_interpreter', 'ansible_host_key_checking', 'ansible_sshpass_prompt'})
            aliases = ('ansible_ssh_', 'ansible_scp_', 'ansible_sftp_', 'ansible_local_', 'ansible_sudo_',
                       'ansible_private_key', 'ansible_control_path')
            for name, endpoint in ticket['endpoints'].items():
                current = task_vars['hostvars'][name]
                check({k: current[k] for k in current if k in transport or k.startswith(aliases)} == endpoint,
                      "unexpected role transport")
            check(stage == ticket['inputs'], "role inputs differ from admitted inputs")
            check(ticket.get("execution_source", ticket["source"]) == source_digest(), "unexpected execution source")
            role = ticket["role"]
            expected = self._task.args.get("expected_roles")
            check(expected is None or role in expected, "receipt is for a different Ansible role")
            check(role in EFFECT_ROLES, "role has no effect authority")
            check(Path(ticket["lock"]) == LOCK, "unexpected controller lock path")
            verify_active_lease(ticket["lock_pid"])
            path = Path(ticket["journal"])
            if "execution_source" in ticket:
                check(role in ENROLLMENT_RESUME_ROLES and path.name == "transaction.json"
                      and enrollment_resume(path.parent, ticket["source"]), "source is outside the reviewed enrollment repair")
            journal = private_json(path)
            check(all(journal[k] == v for k, v in ticket["identity"].items())
                  and journal["stages"][ticket["stage"]]["state"] == "pending",
                  "no matching durable effect intent")
            check(journal["stages"][ticket["stage"]]["call"] == stage_call(ticket), "effect arguments differ from planned stage")
            authority, receipt_digest = receipt(ticket["receipt"], journal["binding"], [EFFECT_ROLES[role]])
            check(receipt_digest == journal["receipt_sha256"] and authority["nonce"] == journal["nonce"],
                  "receipt identity differs from journal")
            binding = journal["binding"]
            check(binding.get("source_sha256") == ticket["source"], "receipt binds a different executable source")
            if role in {"guest_enrollment", "kvm_guest"}:
                data = ticket["inputs"]
                keys = [data["operator_key"]] + ([data["management_key"]] if role == "kvm_guest" else [])
                reject_approval_keys(binding["installation"], *keys)
            check(("memory_intent_sha256" in binding) == (role in {"kvm_memory_step", "kvm_worker_retire"}),
                  "memory receipts and generic effect roles cannot be interchanged")
            if role == "kvm_memory_step":
                check(set(authority["effects"]) <= {"vm", "kubernetes"} and "vm" in authority["effects"]
                      and len(ticket["targets"]) == 1,
                      "memory operation requires one target and exact effect scope")
                authorize_resize(binding, journal["stages"], ticket["stage"], ticket["inputs"])
            if role == "kvm_worker_retire":
                from admission import retire_stage_name, serial_position
                check(authority["effects"] == ["vm", "kubernetes"] and len(ticket["targets"]) == 1
                      and serial_position(binding, journal["stages"]) == (ticket["inputs"]["retire"], ticket["stage"])
                      and ticket["stage"] == retire_stage_name(ticket["inputs"]["retire"])
                      and ticket["inputs"]["machine_id"] == binding["debian_machine_id"],
                      "worker retirement is not the next signed target")
            check(target in ticket["targets"], "unexpected role endpoint")
            result = {"changed": False, "role": role, "inputs": ticket["inputs"], 'execution_scope': 'controller'}
            if role == "kvm_memory_step" and self._task.args.get("observe") is True:
                persistent = task_vars["resize_definition"]["stdout"]
                live = task_vars["resize_running"]["stdout"] if task_vars["resize_power"]["stdout"] == "running" else None
                resize = ticket["inputs"]["resize"]
                state = observed_state(resize, persistent, live)
                check(state in {"BEFORE_RUNNING", "BEFORE_STOPPED", "TARGET_STOPPED", "TARGET_RUNNING"},
                      "unsupported observed resize state")
                result["observed_state"] = state
                if state.startswith("BEFORE_"):
                    result["memory_parts"] = memory_definition_parts(persistent, resize)
            return result
        except Exception as exc:
            reason = str(exc) if isinstance(exc, (Refusal, TypeError, KeyError)) else type(exc).__name__
            return {"failed": True, "msg": "Ansible stage requires a matching controller transaction and inventory: " + reason}
