"""Initial owner delegation and verification of installation-scoped signatures.

The owner explicitly opts in outside the checkout. An existing operator receipt or explicit initial owner delegation
remains the anchor; automation has a different key and principal and
cannot sign provider, recovery, estate or destructive evidence.
"""
import datetime as dt
import json
from pathlib import Path

import admission as adm
from discover import check_private_dir, trusted_file


def enabled(installation, profile):
    policy = profile.get("policy", {})
    return policy.get("unattended") is True and policy.get("installation", installation) == installation


def directory(installation):
    return adm.CONFIG / "operational-authority" / adm.checked_id(installation)


def request_installation(document):
    return adm.checked_id(document.get("scope", document)["installation"])


def site_review_digest(document):
    return adm.digest({k: v for k, v in document.items()
                       if k not in {'source_sha256', 'site_predecessor_sha256', 'nonce', 'expires'}})


def site_in_scope(path, root, document, scope):
    from discover import load_profile
    from stage_authority import base_profile, site_checkpoint, site_paths, site_predecessor

    profile, _ = load_profile(include_site=True)
    site = profile.pop('site', {})
    review = site.pop('review_sha256', None)
    site.pop('debian_resolver', None)
    site.pop('debian_operator_keys', None)
    installation = scope['installation']
    paths = site_paths(root)
    position = next((i for i, (reference, _) in enumerate(paths) if path == reference), None)
    if not (position is not None and bool(position) == ('site_predecessor_sha256' in document)
            and enabled(installation, profile)
            and adm.digest(base_profile(profile)) == scope['profile_sha256']
            and Path(site.get('receipt', '')).expanduser().resolve() == paths[0][0]
            and review == site_review_digest(document) and document['site_sha256'] == adm.digest(site)
            and document['effects'] == ['ingress', 'storage', 'tls']):
        return False
    if position:
        previous = site_predecessor(paths[position - 1][1])
        if document['site_predecessor_sha256'] != adm.digest(previous) or review != site_review_digest(
                {**previous['binding'], 'effects': document['effects']}):
            return False
    if document['source_sha256'] != adm.source_digest():
        if adm.private_json(paths[position][1])['binding'] != {
                k: v for k, v in document.items() if k not in {'nonce', 'expires', 'effects'}}:
            return False
    _, checkpoints = site_checkpoint(root, profile, adm.read_ledger(root / 'ownership.json'))
    anchor = adm.private_json(root / 'transaction.json')['binding']['envelope_scope']
    return (all(document[k] == v for k, v in checkpoints.items())
            and all(anchor[k] == scope[k] for k in ('installation', 'debian_machine_id', 'profile_sha256',
                                                    'locks_sha256', 'host_packages_sha256', 'request_limits')))


def expansion_in_scope(root, document, scope):
    from discover import load_profile
    from stage_authority import base_profile

    profile, first = load_profile()
    policy = profile['policy']
    if (first or policy.get('unattended') is not True or policy['require'] != ['k8s_lan']
            or len(policy.get('expansion', {})) != 1 or adm.digest(base_profile(profile)) != scope['profile_sha256']):
        return False
    seal, journal = (adm.private_json(root / name) for name in ('plan.json', 'transaction.json'))
    target = document['scope']
    source = adm.source_digest()
    completed = root / 'expansion-transaction.json'
    if completed.exists():
        checkpoint = adm.private_json(completed)
        if checkpoint.get('verified') is True and checkpoint['binding']['envelope_scope'] == target:
            source = checkpoint['binding']['source_sha256']
    limits = scope['request_limits']
    expected = {**scope, 'source_sha256': source, 'profile_sha256': adm.digest(profile),
                'base_checkpoint_sha256': adm.digest([seal, journal]),
                'ledger_anchor_sha256': target['ledger_anchor_sha256'],
                'request_limits': {**limits, 'clusters': [n + 1 for n in limits['clusters']]}}
    ledger = adm.read_ledger(root / 'ownership.json')
    old_nodes = {node['name']: node for node in seal['plan']['nodes']}
    return (document['effects'] == ['guest-ssh', 'kubernetes', 'vm'] and target == expected
            and journal.get('verified') is True and all(e['state'] == 'done' for e in journal['stages'].values())
            and all(journal['binding']['envelope_scope'][k] == scope[k] for k in (
                'installation', 'debian_machine_id', 'profile_sha256', 'locks_sha256', 'host_packages_sha256', 'request_limits'))
            and any(adm.digest(ledger[:i]) == target['ledger_anchor_sha256']
                    and adm.owned_values(ledger[:i], 'guest') == old_nodes for i in range(len(ledger) + 1)))


def in_scope(path, document, grant):
    """Restrict automation signatures to the enrolled installation and exact intent."""
    scope = grant["scope"]
    installation = scope["installation"]
    root = (adm.STATE_ROOT / "installations" / installation).resolve()
    path = Path(path).resolve()
    if document.get('kind') == 'repair-stage-v1':
        from repair_authority import repair_in_scope
        return repair_in_scope(path, document, grant)
    if 'site_sha256' in document:
        return site_in_scope(path, root, document, scope)
    if (not set(document.get("effects", [])) <= set(grant["effects"])
            or not document.get("effects")):
        return False
    if document.get("kind") == "install-envelope-v1":
        if path == root / 'expansion-request.json':
            return expansion_in_scope(root, document, scope)
        target = document["scope"]
        if "continuation" in target:
            from discover import load_profile
            from install_envelope import (completed_bridge_continuation, continuation_checkpoints,
                                          preallocation_bridge_ledger)
            from stage_authority import base_profile

            source = target.get("source_sha256", "")
            if (not isinstance(source, str) or not adm.SHA.fullmatch(source)
                    or source == scope["source_sha256"]
                    or path != root / f"installation-envelope-{source[:12]}.json"
                    or document.get("effects") != grant["effects"]):
                return False
            profile, first = load_profile()
            if first or not enabled(installation, profile):
                return False
            clean_profile = base_profile(profile)
            clean_profile = {
                **clean_profile,
                "policy": {k: v for k, v in clean_profile["policy"].items()
                           if k not in {"worker_memory_mib", "worker_vcpus", "worker_per_cluster"}},
                "refs": {k: v for k, v in clean_profile["refs"].items() if k != "compaction_receipt"},
            }
            if adm.digest(clean_profile) != scope["profile_sha256"]:
                return False
            initial_path = root / "installation-envelope-request.json"
            if not initial_path.is_file():
                return False
            initial_bytes = initial_path.read_bytes()
            initial_doc = adm.unique_json(initial_bytes)
            if (adm.sha(initial_bytes) != grant.get("anchor_sha256")
                    or adm.digest(initial_doc) != grant.get("initial_request_sha256")
                    or initial_doc.get("scope") != scope):
                return False
            info = continuation_checkpoints(root, initial_path, source)
            packages, bridge = info["packages"], info["bridge"]
            pred_scope = info["pred_scope"]
            pred_env_path = str(info["pred_envelope_path"])
            if packages.get("binding", {}).get("envelope_scope") != pred_scope:
                return False
            if completed_bridge_continuation(target["continuation"]):
                if bridge is None:
                    return False
                prefix = preallocation_bridge_ledger(
                    root, target, initial_source=scope["source_sha256"], profile=clean_profile)
                expected_cont = {
                    "predecessor": info["pred_source"],
                    "prerequisites": adm.digest(packages),
                    "bridge": adm.digest(bridge),
                    "ledger_sha256": adm.digest(prefix),
                }
                mac, _ = adm.load_intent(clean_profile)
                if (target != {**scope, "source_sha256": source, "continuation": expected_cont}
                        or set(packages.get("stages", ())) != {"host-packages", "libvirt-services"}
                        or packages.get("verified")
                        or not all(packages["stages"][k].get("state") == "done"
                                   and adm.SHA.fullmatch(str(packages["stages"][k].get("evidence", "")))
                                   for k in ("host-packages", "libvirt-services"))
                        or packages["binding"].get("installation") != scope["installation"]
                        or packages["binding"].get("debian_machine_id") != scope["debian_machine_id"]
                        or packages["binding"].get("locks_sha256") != scope["locks_sha256"]
                        or packages["binding"].get("ledger_sha256") != adm.digest([])
                        or set(bridge.get("stages", ())) != {"bridge"}
                        or bridge.get("verified")
                        or bridge["stages"]["bridge"].get("state") != "done"
                        or not adm.SHA.fullmatch(str(bridge["stages"]["bridge"].get("evidence", "")))
                        or bridge["binding"].get("installation") != scope["installation"]
                        or bridge["binding"].get("debian_machine_id") != scope["debian_machine_id"]
                        or bridge["binding"].get("locks_sha256") != scope["locks_sha256"]
                        or bridge["binding"].get("ledger_sha256") != adm.digest([])
                        or bridge["binding"].get("desired_sha256") != adm.digest(
                            {"bridge": prefix[0]["event"]["value"], "verifier": mac["id"]})):
                    return False
                for env_path, journal, effect in (
                        (pred_env_path, packages, "prerequisites"),
                        (str(info["bridge_envelope_path"]), bridge, "bridge")):
                    authority, checksum = adm.receipt(env_path, journal["binding"], [effect], historical=True)
                    if (journal["receipt_sha256"] != checksum or journal["nonce"] != authority["nonce"]
                            or document["effects"] != authority["effects"]
                            or adm.expiry(document["expires"]) > adm.expiry(authority["expires"])):
                        return False
                return True
            if isinstance(target["continuation"], dict) and "bridge" in target["continuation"]:
                if bridge is None:
                    return False
                expected_cont = {"prerequisites": adm.digest(packages), "bridge": adm.digest(bridge)}
                if not isinstance(pred_scope.get("continuation"), str):
                    expected_cont["predecessor"] = info["pred_source"]
                if (target != {**scope, "source_sha256": source, "continuation": expected_cont}
                        or {k: v["state"] for k, v in packages["stages"].items()} != {
                            "host-packages": "done", "libvirt-services": "done"}
                        or packages.get("verified")
                        or set(bridge["stages"]) != {"bridge"} or bridge["stages"]["bridge"]["state"] != "pending"
                        or bridge["stages"]["bridge"]["call"]["role"] != "bridge_apply" or bridge.get("verified")):
                    return False
                for env_path, journal, effect in (
                        (pred_env_path, packages, "prerequisites"),
                        (str(info["bridge_envelope_path"]), bridge, "bridge")):
                    authority, checksum = adm.receipt(env_path, journal["binding"], [effect], historical=True)
                    if (journal["receipt_sha256"] != checksum or journal["nonce"] != authority["nonce"]
                            or document["effects"] != authority["effects"]
                            or adm.expiry(document["expires"]) > adm.expiry(authority["expires"])):
                        return False
                return True
            if bridge is not None:
                return False
            expected_cont = (adm.digest(packages) if info["pred_source"] == scope["source_sha256"]
                             else {"predecessor": info["pred_source"], "prerequisites": adm.digest(packages)})
            stages = packages["stages"]
            if (target != {**scope, "source_sha256": source, "continuation": expected_cont}
                    or set(stages) != {"host-packages", "libvirt-services"} or packages.get("verified")
                    or stages["host-packages"]["state"] != "done"
                    or stages["libvirt-services"]["state"] != "pending"
                    or stages["libvirt-services"]["call"]["role"] != "libvirt_services"):
                return False
            authority, checksum = adm.receipt(pred_env_path, packages["binding"], ["prerequisites"], historical=True)
            return (packages["receipt_sha256"] == checksum
                    and (info["pred_source"] != scope["source_sha256"] or checksum == grant["anchor_sha256"])
                    and packages["nonce"] == authority["nonce"]
                    and document["effects"] == grant["effects"] == authority["effects"]
                    and adm.expiry(document["expires"]) <= adm.expiry(authority["expires"]))
        return (path == root / "installation-envelope-request.json"
                and grant.get("initial_request_sha256") == adm.digest(document)
                and target == scope and document["effects"] == grant["effects"]
                and "continuation" not in target and target["ledger_anchor_sha256"] == adm.digest([]))
    if 'memory_intent_sha256' in document:
        from discover import load_profile
        from configuration import resource_policy, worker_resource_targets
        from placement import compact_targets

        profile, first = load_profile()
        profile['refs'].pop('compaction_receipt', None)
        growth = worker_resource_targets(profile['policy'])
        for key in growth:
            profile['policy'].pop('worker_' + key)
        binding = {k: v for k, v in document.items() if k not in ('memory_intent_sha256', 'effects', 'nonce', 'expires')}
        seal, journal = (adm.private_json(root / name) for name in ('plan.json', 'transaction.json'))
        policy = resource_policy(profile['policy'])
        retires = document.get('retire', [])
        targets = compact_targets(seal['plan']['nodes'], document['resize'], policy['minimum_memory_mib']['worker'],
                                  growth=growth, retires=retires)
        expected_effects = ['vm', 'kubernetes'] if retires else ['vm']
        anchor = journal['binding'].get('envelope_scope', scope)
        return (path == root / 'compaction-request.json' and document['effects'] == expected_effects
                and not first and (policy['compact_workers'] or growth)
                and all(document.get('worker_' + key) == growth.get(key) for key in ('memory_mib', 'vcpus', 'per_cluster'))
                and document['target_allocation_sha256'] == adm.digest(targets)
                and adm.digest(profile) == scope['profile_sha256']
                and document['source_sha256'] == seal['binding']['source_sha256'] == journal['binding']['source_sha256'] == adm.source_digest()
                and all(document[k] == scope[k] for k in ('installation', 'debian_machine_id',
                                                           'locks_sha256', 'profile_sha256'))
                and all(anchor[k] == scope[k] for k in ('installation', 'debian_machine_id', 'profile_sha256',
                                                        'locks_sha256', 'host_packages_sha256', 'request_limits'))
                and journal.get('verified') is True and document['base_plan_sha256'] == seal['plan']['sha256']
                and document['base_checkpoint_sha256'] == adm.digest({'plan': seal, 'transaction': journal})
                and document['memory_intent_sha256'] == adm.digest(binding))
    return False


def verify(path, blob, signature):
    """Separate, installation-scoped trust; never used for evidence namespaces."""
    try:
        document = adm.unique_json(blob)
        installation = request_installation(document)
        base = directory(installation)
        grant = adm.private_json(base / "grant.json")
        if not in_scope(path, document, grant):
            return False
        signer = trusted_file(str(base / "allowed-signers"))
        revoked = adm.CONFIG / "revoked-signers"
        revoked_text = (Path(trusted_file(str(revoked))).read_text(encoding="utf-8")
                        if revoked.exists() or revoked.is_symlink() else "")
        return adm.verify_sshsig(
            blob,
            Path(signature).read_text(encoding="utf-8"),
            Path(signer).read_text(encoding="utf-8"),
            "homelab-automation",
            "homelab-deploy",
            revoked_text=revoked_text,
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError, adm.Refusal):
        return False


def prepare_bootstrap(request, expected, profile, state, *, create_request=False):
    """First installation only, under controller lock and explicit owner consent.

    The caller has validated the canonical profile, authenticated fresh host
    facts and generated the exact candidate. Never invent an external receipt.
    """
    installation = expected["scope"]["installation"]
    if not enabled(installation, profile):
        return False
    state = Path(state)
    request = Path(request)
    adm.check(state == adm.STATE_ROOT / "installations" / installation
              and request == state / "installation-envelope-request.json",
              "bootstrap authority path differs from installation", "APPROVAL_REQUIRED")
    adm.check(not adm.read_ledger(state / "ownership.json") and not any(
        p.exists() or p.is_symlink() for p in (
            state / "installation-lineage.json", state / "transaction.json",
            state / "plan.json", state / "prerequisites.json", state / "bridge-transaction.json",
            state / "elastic-activation.json", state / "memory-activation.json")),
        "bootstrap cannot authorize an existing estate", "OWNERSHIP_PROTECTED")
    body = json.dumps(expected, indent=2, sort_keys=True) + "\n" if create_request else None
    document = expected if create_request else adm.private_json(request)
    adm.fields(document, {"kind", "scope", "effects", "nonce", "expires"})
    adm.check(document["kind"] == expected["kind"] == "install-envelope-v1"
              and document["scope"] == expected["scope"] and document["effects"] == expected["effects"]
              and document["scope"]["ledger_anchor_sha256"] == adm.digest([])
              and adm.expiry(document["expires"]) > dt.datetime.now(dt.timezone.utc),
              "bootstrap request differs from current admitted intent", "APPROVAL_REQUIRED")
    base = directory(installation)
    for directory_path in (base.parent, base):
        if directory_path.exists() or directory_path.is_symlink():
            check_private_dir(directory_path)
    anchor = base / "grant.json"
    grant = {"scope": document["scope"], "effects": document["effects"],
             "anchor_sha256": adm.sha(body.encode() if create_request else request.read_bytes()),
             "initial_request_sha256": adm.digest(document)}
    signing = signing_inputs(request, base)
    if create_request:
        signing["request_content"] = body
    if not anchor.exists() and not anchor.is_symlink():
        adm.check(not any(p.exists() or p.is_symlink() for p in (base / "allowed-signers", base / "signing-key")),
                  "bootstrap key exists without its owner delegation", "APPROVAL_REQUIRED")
        signing.update(grant_path=str(anchor), grant=grant)
    else:
        adm.check(adm.private_json(anchor) == grant,
                  "bootstrap grant differs from the original request", "APPROVAL_REQUIRED")
    adm.check(in_scope(request, document, grant),
              "bootstrap grant differs from the original request", "APPROVAL_REQUIRED")
    return signing


def signing_inputs(request, base):
    key, allowed = base / 'signing-key', base / 'allowed-signers'
    for path in (key, allowed):
        if path.exists() or path.is_symlink():
            trusted_file(str(path), secret=path == key)
    return {'operational_key': str(key), 'operational_allowed': str(allowed), 'operational_request': str(request)}
