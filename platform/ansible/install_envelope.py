"""Bind a non-destructive installation review to dynamically observed plans."""
import datetime as dt
from pathlib import Path
import secrets

from admission import SHA, check, digest, load_intent, private_json, read_ledger

def review_scope(profile, machine_id, source, locks, host_packages):
    policy = profile["policy"]
    return {
        "installation": policy["installation"], "debian_machine_id": machine_id,
        "source_sha256": source, "locks_sha256": digest(locks), "profile_sha256": digest(profile),
        "host_packages_sha256": digest(host_packages),
        "ledger_anchor_sha256": digest([]),
        "request_limits": dict(policy["limits"]),
        **({"guest_image": policy["guest_image"]} if "guest_image" in policy else {}),
    }


def bind_site(request, profile):
    if site := profile.get("refs", {}).get("site"):
        path = Path(site).expanduser()
        if path.exists():
            request["scope"]["site_sha256"] = digest(private_json(path))
    return request


def extend_binding(binding, scope, phase):
    check(phase in {"prerequisites", "bridge", "deployment"}, "invalid installation phase")
    mismatches = [key for key in ("installation", "debian_machine_id", "source_sha256", "locks_sha256")
                  if binding.get(key) != scope.get(key) or key not in binding or key not in scope]
    check(not mismatches, "observations do not match the reviewed installation: " + ", ".join(mismatches),
          "APPROVAL_REQUIRED")
    return {**binding, "envelope_scope": scope, "phase": phase}


def completed_bridge_continuation(continuation):
    return isinstance(continuation, dict) and "ledger_sha256" in continuation


def envelope_path_for(state, scope, initial_source):
    source = scope.get("source_sha256", "")
    check(isinstance(source, str) and SHA.fullmatch(source),
          "invalid envelope source", "UNRESOLVED_TRANSACTION")
    if "continuation" not in scope and source == initial_source:
        return state / "installation-envelope-request.json"
    check("continuation" in scope and source != initial_source,
          "invalid continuation envelope scope", "UNRESOLVED_TRANSACTION")
    return state / f"installation-envelope-{source[:12]}.json"


def prerequisites_path_for(state, scope, initial_source):
    source = scope["source_sha256"]
    return state / ("prerequisites.json" if "continuation" not in scope and source == initial_source
                    else f"prerequisites-{source[:12]}.json")


def _lineage_contains_source(state, active_scope, candidate_source, initial_source):
    if active_scope.get("source_sha256") == candidate_source:
        return True
    seen = set()
    cursor = active_scope
    while isinstance(cursor.get("continuation"), dict) and "predecessor" in cursor["continuation"]:
        anc = cursor["continuation"]["predecessor"]
        if not isinstance(anc, str) or not SHA.fullmatch(anc) or anc in seen or len(seen) >= 16:
            return False
        if anc == candidate_source:
            return True
        seen.add(anc)
        anc_path = state / ("installation-envelope-request.json" if anc == initial_source
                            else f"installation-envelope-{anc[:12]}.json")
        if not anc_path.exists():
            return False
        cursor = private_json(anc_path).get("scope", {})
    return False


def preallocation_bridge_ledger(state, scope, *, initial_source=None, profile=None):
    ledger = read_ledger(state / "ownership.json")
    lineage_path = state / "installation-lineage.json"
    plan_path = state / "plan.json"
    if initial_source is None:
        req_path = state / "installation-envelope-request.json"
        initial_source = private_json(req_path)["scope"]["source_sha256"] if req_path.exists() else ""
    active_scope = private_json(lineage_path).get("scope", {}) if lineage_path.exists() else {}
    admitted_on_lineage = bool(active_scope) and _lineage_contains_source(
        state, active_scope, scope["source_sha256"], initial_source)
    if admitted_on_lineage and plan_path.is_file():
        seal = private_json(plan_path)
        binding = seal.get("binding", {})
        tx_path = state / "transaction.json"
        tx_ok = (not tx_path.is_file()
                 or private_json(tx_path).get("binding", {}).get("envelope_scope") == active_scope)
        check(all(binding.get(k) == active_scope.get(k)
                  for k in ("installation", "debian_machine_id", "source_sha256", "locks_sha256"))
              and tx_ok
              and len(ledger) >= 1
              and binding.get("ledger_sha256") == digest(ledger[:1]),
              "existing guest plan was not sealed under the admitted continuation", "UNRESOLVED_TRANSACTION")
        prefix = ledger[:1]
    else:
        later = ("plan.json", "transaction.json", "compaction.json",
                 "expansion-plan.json", "expansion-transaction.json",
                 "guest-dhcp-current.json", "guest-dhcp-expansion.json")
        check(not any((state / name).exists() or (state / name).is_symlink() for name in later),
              "completed-bridge continuation is only permitted before guest allocation", "UNRESOLVED_TRANSACTION")
        check(len(ledger) == 1,
              "completed-bridge continuation requires the single pre-allocation bridge ownership record",
              "OWNERSHIP_PROTECTED")
        prefix = ledger
    event = prefix[0]["event"]
    check(isinstance(event, dict) and set(event) == {"type", "key", "value"}
          and event["type"] == "bridge"
          and isinstance(event["value"], dict)
          and set(event["value"]) == {"machine_id", "configuration_sha256"}
          and event["value"]["machine_id"] == scope["debian_machine_id"]
          and SHA.fullmatch(str(event["value"]["configuration_sha256"])),
          "pre-allocation ledger contains unexpected or mismatched ownership", "OWNERSHIP_PROTECTED")
    if profile is not None:
        from estate import lan_spec
        _, host = load_intent(profile)
        lan = lan_spec(profile["network"]["lan"])
        bridge_id = {"machine_id": scope["debian_machine_id"], "configuration_sha256": digest(lan)}
        check(event == {"type": "bridge", "key": host["id"], "value": bridge_id},
              "bridge ownership record differs from the reviewed host and LAN configuration", "OWNERSHIP_PROTECTED")
    return prefix


def resolve_bridge_journal(state, pred_scope, initial_source):
    seen = set()
    cursor = pred_scope
    expected_bridge_digest = None
    while completed_bridge_continuation(cursor.get("continuation")):
        cont = cursor["continuation"]
        check(set(cont) == {"predecessor", "prerequisites", "bridge", "ledger_sha256"},
              "invalid completed-bridge continuation", "UNRESOLVED_TRANSACTION")
        if expected_bridge_digest is None:
            expected_bridge_digest = cont["bridge"]
        else:
            check(cont["bridge"] == expected_bridge_digest,
                  "chained bridge continuation digest mismatch", "UNRESOLVED_TRANSACTION")
        anc = cont["predecessor"]
        check(isinstance(anc, str) and SHA.fullmatch(anc) and anc not in seen,
              "invalid continuation predecessor", "UNRESOLVED_TRANSACTION")
        seen.add(anc)
        check(len(seen) <= 16, "continuation chain exceeds bound", "UNRESOLVED_TRANSACTION")
        anc_path = state / ("installation-envelope-request.json" if anc == initial_source
                            else f"installation-envelope-{anc[:12]}.json")
        check(anc_path.exists(), "missing ancestor installation envelope", "UNRESOLVED_TRANSACTION")
        cursor = private_json(anc_path)["scope"]
        check(cursor.get("source_sha256") == anc, "ancestor envelope source mismatch", "UNRESOLVED_TRANSACTION")
    bridge_env_path = envelope_path_for(state, cursor, initial_source)
    bsrc = cursor["source_sha256"]
    is_pending_bridge_resume = (isinstance(cursor.get("continuation"), dict)
                                and not completed_bridge_continuation(cursor.get("continuation")))
    bridge_path = state / (f"bridge-transaction-{bsrc[:12]}.json"
                           if is_pending_bridge_resume else "bridge-transaction.json")
    if not bridge_path.exists():
        check(expected_bridge_digest is None, "missing completed bridge journal", "UNRESOLVED_TRANSACTION")
        return None, None, None
    bridge = private_json(bridge_path)
    check(bridge.get("binding", {}).get("source_sha256") == bsrc
          and bridge.get("binding", {}).get("envelope_scope") == cursor,
          "bridge journal does not match its predecessor envelope", "UNRESOLVED_TRANSACTION")
    if expected_bridge_digest is not None:
        check(digest(bridge) == expected_bridge_digest,
              "historical bridge journal changed", "UNRESOLVED_TRANSACTION")
    return bridge_path, bridge_env_path, bridge


def continuation_checkpoints(state, original, source):
    initial_scope = private_json(original)["scope"]
    initial_source = initial_scope["source_sha256"]
    check((state / "prerequisites.json").exists(),
          "source changed before an admitted prerequisite checkpoint", "APPROVAL_REQUIRED")
    target_path = state / f"installation-envelope-{source[:12]}.json"
    pred_source = None
    if target_path.exists():
        existing = private_json(target_path).get("scope", {}).get("continuation")
        if isinstance(existing, str):
            pred_source = initial_source
        elif isinstance(existing, dict):
            if "predecessor" in existing:
                pred_source = existing["predecessor"]
            else:
                pred_source = private_json(state / "bridge-transaction.json")["binding"]["source_sha256"]
    if pred_source is None:
        lineage_path = state / "installation-lineage.json"
        pred_source = (private_json(lineage_path)["scope"]["source_sha256"]
                       if lineage_path.exists() else initial_source)
    check(isinstance(pred_source, str) and SHA.fullmatch(pred_source) and pred_source != source,
          "invalid continuation predecessor source", "UNRESOLVED_TRANSACTION")
    pred_env_path = state / ("installation-envelope-request.json" if pred_source == initial_source
                             else f"installation-envelope-{pred_source[:12]}.json")
    check(pred_env_path.exists(), "missing predecessor installation envelope", "UNRESOLVED_TRANSACTION")
    pred_envelope = private_json(pred_env_path)
    pred_scope = pred_envelope["scope"]
    check(pred_scope.get("source_sha256") == pred_source,
          "predecessor installation envelope source mismatch", "UNRESOLVED_TRANSACTION")
    packages_path = prerequisites_path_for(state, pred_scope, initial_source)
    check(packages_path.exists(), "missing predecessor prerequisite journal", "UNRESOLVED_TRANSACTION")
    packages = private_json(packages_path)
    bridge_path, bridge_env_path, bridge = resolve_bridge_journal(state, pred_scope, initial_source)
    return {
        "initial_scope": initial_scope,
        "initial_source": initial_source,
        "pred_source": pred_source,
        "pred_envelope_path": pred_env_path,
        "pred_envelope": pred_envelope,
        "pred_scope": pred_scope,
        "packages_path": packages_path,
        "packages": packages,
        "bridge_path": bridge_path,
        "bridge_envelope_path": bridge_env_path,
        "bridge": bridge,
    }


def bridge_checkpoints(state, source=None):
    original = state / "installation-envelope-request.json"
    if source is not None and original.exists():
        info = continuation_checkpoints(state, original, source)
        check(info["bridge"] is not None, "missing bridge transaction journal", "UNRESOLVED_TRANSACTION")
        return info["packages"], info["bridge"]
    bridge = private_json(state / "bridge-transaction.json")
    pred_source = bridge["binding"]["source_sha256"]
    check(isinstance(pred_source, str) and SHA.fullmatch(pred_source),
          "invalid pending bridge source", "UNRESOLVED_TRANSACTION")
    initial_source = private_json(original)["scope"]["source_sha256"] if original.exists() else None
    prereq_path = state / ("prerequisites.json" if pred_source == initial_source
                           else f"prerequisites-{pred_source[:12]}.json")
    return private_json(prereq_path), bridge


def envelope_target(state, original, scope):
    if original.exists():
        prior = private_json(original)["scope"]
        if "site_sha256" in prior:
            scope = {**scope, "site_sha256": prior["site_sha256"]}
        source = scope["source_sha256"]
        if source != prior["source_sha256"]:
            info = continuation_checkpoints(state, original, source)
            packages, bridge = info["packages"], info["bridge"]
            if bridge is None:
                if info["pred_source"] == prior["source_sha256"]:
                    continuation = digest(packages)
                else:
                    continuation = {"predecessor": info["pred_source"], "prerequisites": digest(packages)}
            else:
                stages = bridge.get("stages", {})
                check(set(stages) == {"bridge"}, "unexpected bridge transaction stages", "UNRESOLVED_TRANSACTION")
                bstate = stages["bridge"].get("state")
                if bstate == "pending":
                    continuation = {"prerequisites": digest(packages), "bridge": digest(bridge)}
                    if not isinstance(info["pred_scope"].get("continuation"), str):
                        continuation["predecessor"] = info["pred_source"]
                elif bstate == "done":
                    prefix = preallocation_bridge_ledger(state, scope, initial_source=prior["source_sha256"])
                    continuation = {
                        "predecessor": info["pred_source"],
                        "prerequisites": digest(packages),
                        "bridge": digest(bridge),
                        "ledger_sha256": digest(prefix),
                    }
                else:
                    check(False, "unsupported bridge transaction state", "UNRESOLVED_TRANSACTION")
            return state / f"installation-envelope-{source[:12]}.json", {**scope, "continuation": continuation}
    return original, scope


def envelope_request(profile, machine_id, source, locks, host_packages):
    host, = [entry for entry in profile["hosts"] if entry["address"] != "self"]
    return {"kind": "install-envelope-v1", "scope": review_scope(profile, machine_id, source, locks, host_packages),
            "effects": sorted(set(host["authorize"]) - {"discover", "verify-lan"}), "nonce": secrets.token_hex(16),
            "expires": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)).isoformat()}


def prerequisite_binding(profile, machine_id, source, locks, packages):
    host, = [h for h in profile["hosts"] if h["address"] != "self"]
    return {"installation": profile["policy"]["installation"], "debian_machine_id": machine_id,
            "source_sha256": source, "locks_sha256": digest(locks),
            "desired_sha256": digest({"endpoint": host["address"], "host_id": host["id"],
                                      "transport": host["transport"], "packages": packages,
                                      **({"prevent_sleep": host["prevent_sleep"]} if "prevent_sleep" in host else {})}),
            "ledger_sha256": digest([]),
            "plan_sha256": digest({"prerequisites": packages, "host": host["id"]})}
