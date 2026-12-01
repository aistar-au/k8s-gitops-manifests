"""Site intent, signed operator input and durable controller state."""
import base64
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import struct
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from discover import CONFIG, FQDN, HOME, ID, ROOT, STATE_ROOT, trusted_file
SHA = re.compile(r"[a-f0-9]{64}\Z")
MACHINE_ID = re.compile(r"[a-f0-9]{32}\Z")
CAPABILITIES = {"k8s_lan", "ingress_ha", "storage_replica_ro", "public_tls", "apps", "gitops"}
EFFECTS = {"prerequisites", "bridge", "pool", "vm", "kubernetes", "lan-dns", "storage", "tls", "ingress", "gitops", "vip-drill", "guest-ssh"}


EFFECT_ROLES = {
    "debian_resolver": "prerequisites", "apt_bootstrap": "prerequisites",
    "host_packages": "prerequisites", "libvirt_services": "prerequisites",
    "bridge_apply": "bridge", "bridge_commit": "bridge",
    "guest_identity": "guest-ssh", "guest_enrollment": "guest-ssh", "kvm_pool": "pool", "kvm_guest": "vm", "guest_reboot": "vm",
    "kvm_memory_step": "vm", "kvm_worker_retire": "vm",
    "guest_runtime": "kubernetes", "control_plane": "kubernetes", "workers": "kubernetes",
    "kubernetes_probe": "kubernetes", "r4_api_dns": "lan-dns", "storage_replica": "storage",
    "site_apply": "ingress", "site_images": "ingress", "gateway_forwarding": "ingress",
    "tls_restore": "tls", "flux_apply": "gitops", "vrrp_eligibility": "vip-drill",
}
READ_ROLES = {"host_audit", "package_plan", "libvirt_inventory", "libvirt_observe", "bridge_observe", "pool_observe", "r4_dns_observe",
              "guest_observe", "guest_package_inventory", "dhcp_observe", "cluster_observe", "site_observe", "vip_probe",
              "gateway_observe",
              "local_probe"}


class Refusal(Exception):
    def __init__(self, kind, reason, status="UNRESOLVED", *, documents=None):
        super().__init__(reason)
        self.kind = kind
        self.status = status
        self.documents = documents or {}


def check(test, reason, kind="INVALID_ADMISSION"):
    if not test:
        raise Refusal(kind, reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def checked_id(value):
    check(isinstance(value, str) and ID.fullmatch(value), "invalid installation, cluster or resource ID")
    return value


def fields(value, required, optional=()):
    check(isinstance(value, dict) and set(required) <= value.keys() <= set(required) | set(optional),
          "missing or unsupported fields in deployment intent or signed evidence")
    return value


def list_of_ids(value):
    check(isinstance(value, list) and all(isinstance(n, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", n) for n in value)
          and len(value) == len(set(value)), "expected distinct IDs")
    return value


def ipv4(value):
    address = ipaddress.IPv4Address(value)
    check(str(address) == value and not (address.is_multicast or address.is_unspecified or address.is_loopback
                                         or address.is_link_local or address.is_reserved),
          "expected a usable IPv4 address")
    return address


SOURCE_PATHS = ("deploy.yml", "inventory.ini", "ansible.cfg", "ansible", "kvm/toolchain.lock.json",
                "kvm/releases.lock.json", "kvm/templates",
                "keys/ubuntu-cloudimg-keyring.gpg", "keys/ubuntu-archive-keyring.gpg",
                "k8s-cluster-prep/templates/meta-data.template",
                "k8s-yaml-manifest-init/manifests/upstream")


def source_digest(root=ROOT, *, previous_files=None):
    files = []
    for relative in SOURCE_PATHS:
        path = root / relative
        files.extend(sorted(path.rglob("*")) if path.is_dir() else [path])
    entries = {str(p.relative_to(root)): sha(p.read_bytes()) for p in files
               if p.is_file() and "__pycache__" not in p.parts and p.name != "README.md"}
    return digest(entries | previous_files) if previous_files else digest(entries)


def private_json(path):
    path = Path(path).expanduser()
    s = path.lstat()
    check(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o600,
          "expected an owner-only regular state file")
    return json.loads(path.read_bytes())


def unique_json(blob):
    def pairs(items):
        values = dict(items)
        check(len(values) == len(items), "duplicate keys in signed JSON")
        return values
    return json.loads(blob, object_pairs_hook=pairs)


def _read_ssh_string(buf, off):
    if off + 4 > len(buf):
        raise ValueError("truncated SSH wire string")
    (length,) = struct.unpack(">I", buf[off:off + 4])
    off += 4
    if off + length > len(buf):
        raise ValueError("truncated SSH wire payload")
    return buf[off:off + length], off + length


def _sshsig_pattern_match(value, patterns):
    """OpenSSH pattern lists: a negated match vetoes all positive matches."""
    accepted = False
    for pattern in patterns.split(","):
        negative = pattern.startswith("!")
        pattern = pattern[1:] if negative else pattern
        if not pattern or len(pattern.encode("utf-8")) >= 1023:
            return False
        expression = str.replace(str.replace(re.escape(pattern), r"\*", ".*"), r"\?", ".")
        if re.fullmatch(expression, value):
            if negative:
                return False
            accepted = True
    return accepted


def _sshsig_timestamp(value):
    if not re.fullmatch(r"(?:[0-9]{8}|[0-9]{12}|[0-9]{14})(?:Z|UTC)?", value, re.IGNORECASE):
        raise ValueError("unsupported allowed-signers timestamp")
    digits = re.sub(r"(?:Z|UTC)$", "", value, flags=re.IGNORECASE)
    timestamp = dt.datetime.strptime(digits, {8: "%Y%m%d", 12: "%Y%m%d%H%M", 14: "%Y%m%d%H%M%S"}[len(digits)])
    if timestamp.year < 1970:
        raise ValueError("allowed-signers validity must not predate 1970")
    if digits != value:
        timestamp = dt.datetime.replace(timestamp, tzinfo=dt.timezone.utc)
    seconds = int(timestamp.timestamp())
    if seconds <= 0:
        raise ValueError("allowed-signers validity must be after the epoch")
    return seconds


def _sshsig_allowed_key(line, expected_principal, expected_ns, now):
    """Accept supported plain Ed25519 keys without dropping signer restrictions.

    Certificates/CA keys and unknown or malformed options fail closed. Quoted
    namespace lists retain their commas; times follow ssh-keygen local/UTC rules.
    """
    fields = line.split(None, 1)
    if len(fields) != 2 or not _sshsig_pattern_match(expected_principal, fields[0]):
        return None
    record = re.fullmatch(
        r'(?:(?P<options>(?:[^\s"]|"[^"]*")+)\s+)?ssh-ed25519\s+'
        r'(?P<key>[A-Za-z0-9+/]+={0,2})(?:\s+.*)?', fields[1])
    if record is None:
        return None
    options = record.group("options") or ""
    parsed = {}
    offset = 0
    while offset < len(options):
        option = re.match(r'([A-Za-z][A-Za-z-]*)="([^"\\]*)"(?:,|$)', options[offset:])
        if option is None or option.group(1).lower() not in {"namespaces", "valid-after", "valid-before"}:
            return None
        name = option.group(1).lower()
        if name in parsed or option.group(0).endswith(",") and offset + option.end() == len(options):
            return None
        parsed[name] = option.group(2)
        offset += option.end()
    if "namespaces" in parsed and not _sshsig_pattern_match(expected_ns, parsed["namespaces"]):
        return None
    try:
        after = _sshsig_timestamp(parsed["valid-after"]) if "valid-after" in parsed else None
        before = _sshsig_timestamp(parsed["valid-before"]) if "valid-before" in parsed else None
        if after is not None and before is not None and before <= after:
            return None
        if after is not None and now < after:
            return None
        if before is not None and now > before:
            return None
        key = serialization.load_ssh_public_key(f'ssh-ed25519 {record.group("key")}'.encode("ascii"))
    except (ValueError, OverflowError, UnsupportedAlgorithm):
        return None
    return key.public_bytes_raw() if isinstance(key, Ed25519PublicKey) else None


def verify_sshsig(blob, sig_text, allowed_signers_text, expected_principal, expected_ns, revoked_text=""):
    """Read-only Ed25519 SSHSIG verification; malformed/unsupported input refuses."""
    try:
        return _verify_sshsig(blob, sig_text, allowed_signers_text, expected_principal, expected_ns, revoked_text)
    except (ValueError, UnicodeError, TypeError, OverflowError, struct.error, UnsupportedAlgorithm):
        return False


def _verify_sshsig(blob, sig_text, allowed_signers_text, expected_principal, expected_ns, revoked_text):
    if not expected_ns:
        return False
    lines = [line.strip() for line in sig_text.strip().splitlines() if line.strip()]
    if len(lines) < 3 or lines[0] != "-----BEGIN SSH SIGNATURE-----" or lines[-1] != "-----END SSH SIGNATURE-----":
        return False
    raw = base64.b64decode("".join(lines[1:-1]), validate=True)
    if len(raw) < 10 or raw[:6] != b"SSHSIG" or struct.unpack(">I", raw[6:10])[0] != 1:
        return False
    pubkey_blob, off = _read_ssh_string(raw, 10)
    ns_bytes, off = _read_ssh_string(raw, off)
    reserved, off = _read_ssh_string(raw, off)
    hash_alg_bytes, off = _read_ssh_string(raw, off)
    sig_blob, off = _read_ssh_string(raw, off)
    if off != len(raw) or ns_bytes.decode("ascii") != expected_ns:
        return False
    hash_alg = hash_alg_bytes.decode("ascii")
    if hash_alg not in ("sha512", "sha256"):
        return False
    ktype, pk_off = _read_ssh_string(pubkey_blob, 0)
    ed_raw, pk_off = _read_ssh_string(pubkey_blob, pk_off)
    if ktype != b"ssh-ed25519" or pk_off != len(pubkey_blob) or len(ed_raw) != 32:
        return False
    if revoked_text:
        for rline in revoked_text.splitlines():
            rline = rline.strip()
            if not rline or rline.startswith("#"):
                continue
            rk = serialization.load_ssh_public_key(rline.encode("utf-8"))
            if isinstance(rk, Ed25519PublicKey) and rk.public_bytes_raw() == ed_raw:
                return False
    matched_key = False
    now = int(dt.datetime.now(dt.timezone.utc).timestamp())
    for aline in allowed_signers_text.splitlines():
        aline = aline.strip()
        if not aline or aline.startswith("#"):
            continue
        if _sshsig_allowed_key(aline, expected_principal, expected_ns, now) == ed_raw:
            matched_key = True
            break
    if not matched_key:
        return False
    s_type, s_off = _read_ssh_string(sig_blob, 0)
    s_raw, s_off = _read_ssh_string(sig_blob, s_off)
    if s_type != b"ssh-ed25519" or s_off != len(sig_blob) or len(s_raw) != 64:
        return False
    msg_digest = hashlib.sha512(blob).digest() if hash_alg == "sha512" else hashlib.sha256(blob).digest()
    pack_s = lambda b: struct.pack(">I", len(b)) + b
    signed_payload = b"SSHSIG" + pack_s(ns_bytes) + pack_s(reserved) + pack_s(hash_alg_bytes) + pack_s(msg_digest)
    try:
        Ed25519PublicKey.from_public_bytes(ed_raw).verify(s_raw, signed_payload)
    except InvalidSignature:
        return False
    return True


def signed_input(path, namespace):
    """External evidence requires its operator anchor; deployment may be delegated."""
    try:
        data = Path(trusted_file(path, secret=True))
        signature = trusted_file(str(data) + ".sig")
        anchor = CONFIG / "approval-signers"
        signer = (trusted_file(str(anchor)) if anchor.exists() or anchor.is_symlink()
                  or namespace != "homelab-deploy" else None)
    except (OSError, ValueError) as exc:
        raise Refusal("APPROVAL_REQUIRED", "missing trusted signer, signed input or detached signature",
                      "PENDING_APPROVAL") from exc
    blob = data.read_bytes()
    document = unique_json(blob)
    verified = False
    if signer is not None:
        revoked = CONFIG / "revoked-signers"
        revoked_text = (Path(trusted_file(str(revoked))).read_text(encoding="utf-8")
                        if revoked.exists() or revoked.is_symlink() else "")
        try:
            verified = verify_sshsig(
                blob,
                Path(signature).read_text(encoding="utf-8"),
                Path(signer).read_text(encoding="utf-8"),
                "homelab-operator",
                namespace,
                revoked_text=revoked_text,
            )
        except (OSError, ValueError, UnicodeDecodeError):
            verified = False
    if namespace == "homelab-deploy" and (not verified or "continuation" in document.get("scope", {})):
        from operational_authority import verify
        verified = verify(data, blob, signature)
    check(verified, "signature rejected by the operator or deployment trust anchor", "APPROVAL_REQUIRED")
    return document, sha(blob)


def expiry(value):
    timestamp = dt.datetime.fromisoformat(value)
    check(timestamp.utcoffset() == dt.timedelta(0), "authorization expiry must use UTC")
    return timestamp


def receipt(path, binding, needed, *, historical=False):
    value, signature_digest = signed_input(path, "homelab-deploy")
    envelope = binding.get("envelope_scope")
    if envelope is None:
        fields(value, {*binding, "nonce", "expires", "effects"})
        check(all(value[k] == v for k, v in binding.items()),
              "receipt does not bind this source, intent, ledger and plan", "APPROVAL_REQUIRED")
    else:
        fields(value, {"kind", "scope", "nonce", "expires", "effects"})
        check(value["kind"] == "install-envelope-v1" and value["scope"] == envelope,
              "installation authority does not match the reviewed host, profile, packages or limits", "APPROVAL_REQUIRED")
    check(historical or expiry(value["expires"]) > dt.datetime.now(dt.timezone.utc), "receipt expired", "APPROVAL_REQUIRED")
    check(isinstance(value["nonce"], str) and re.fullmatch(r"[a-f0-9]{32}", value["nonce"]),
          "receipt nonce must be 128 bits")
    effects = list_of_ids(value["effects"])
    check(set(needed) <= set(effects) <= EFFECTS, "receipt effect scope does not match the required stages",
          "APPROVAL_REQUIRED")
    if envelope is not None:
        phase_effects = {"prerequisites": {"prerequisites"}, "bridge": {"bridge"},
                         "deployment": EFFECTS - {"prerequisites"}}
        check(set(needed) <= phase_effects[binding["phase"]], "effect is outside this bound phase", "APPROVAL_REQUIRED")
        # Each exact plan gets a different replay identity, even under one signed envelope.
        value = {**value, "envelope_nonce": value["nonce"],
                 "nonce": digest({"nonce": value["nonce"], "phase": binding["phase"],
                                  "plan": binding["plan_sha256"], "ledger": binding["ledger_sha256"]})[:32]}
    return value, signature_digest


def validate_domains(profile):
    """Validate optional keyed public domains (0-32 entries) for TLS, routing, rotation and cluster SANs."""
    entries = profile.get("domains", [])
    check(isinstance(entries, list) and len(entries) <= 32, "domains must be a list of at most 32 entries")
    layout = profile.get("policy", {}).get("layout", {})
    known_clusters = {*layout.get("debian", []), *([layout["tart"]] if "tart" in layout else []),
                      *([layout["r4"]] if "r4" in layout else []),
                      *profile.get("policy", {}).get("expansion", {})}
    seen_keys, seen_names = set(), set()
    primary_names = []
    allowed_roles = {"primary", "secondary", "canary", "standby", "ops", "cluster"}
    for entry in entries:
        fields(entry, {"key", "name"}, {"role", "clusters", "wildcard", "api_san", "lan_dns", "distribution", "kind", "tls"})
        key = checked_id(entry["key"])
        name = entry["name"]
        check(isinstance(name, str) and FQDN.fullmatch(name) and not name.endswith((".internal", ".local")),
              "each domain name must be a lowercase public FQDN")
        check(key not in seen_keys and name not in seen_names, "duplicate domain key or DNS zone")
        seen_keys.add(key)
        seen_names.add(name)
        role = entry.get("role", "secondary")
        check(isinstance(role, str) and role in allowed_roles, "unsupported domain role: " + str(role))
        if role == "primary":
            primary_names.append(name)
        for flag in ("wildcard", "api_san", "lan_dns"):
            if flag in entry:
                check(type(entry[flag]) is bool, f"domain {flag} must be boolean")
        if "distribution" in entry:
            check(entry["distribution"] in {"kubeadm", "k3s"}, "domain distribution must be kubeadm or k3s")
        if "clusters" in entry:
            clusters = list_of_ids(entry["clusters"])
            check(bool(clusters) and (not known_clusters or set(clusters) <= known_clusters),
                  "domain clusters must reference configured cluster IDs")
    check(len(primary_names) <= 1, "at most one domain entry may declare role: primary")
    pub = profile.get("network", {}).get("public_domain")
    if primary_names and pub is not None:
        check(primary_names[0] == pub, "primary domain entry must match network.public_domain")
    return entries


def load_intent(profile):
    fields(profile, {"schema_version", "policy", "hosts", "refs"}, {"network", "domains"})
    validate_domains(profile)
    policy = fields(profile["policy"], {"installation", "limits", "require", "scale"},
                    {"guest_image", "layout", "distributions", "guest_profiles", "profile_evidence", "libvirt", "resources", "network_pools", "unattended", "service_vip", "service_dns", "apt_bootstrap", "expansion", "expansion_worker_memory_mib", "worker_memory_mib", "worker_vcpus", "worker_per_cluster"})
    if "guest_image" in policy:
        from configuration import guest_image_policy
        guest_image_policy(policy)
    if "distributions" in policy:
        dists = fields(policy["distributions"], (), {"debian", "tart", "r4"})
        check(dists.get("debian", "kubeadm") == "kubeadm" and dists.get("tart", "kubeadm") == "kubeadm"
              and dists.get("r4", "k3s") == "k3s",
              "supported provider distributions are kubeadm for Debian/Tart and k3s for R4")
    check(type(policy.get("unattended", False)) is bool, "unattended authority must be boolean")
    if "apt_bootstrap" in policy:
        check(policy.get("unattended") is True and isinstance(policy["apt_bootstrap"], str)
              and MACHINE_ID.fullmatch(policy["apt_bootstrap"]), "APT bootstrap requires unattended consent and an exact Debian machine ID")
    if "expansion" in policy:
        check(isinstance(policy['expansion'], dict) and bool(policy['expansion']), 'expected named expansion clusters')
    if "expansion_worker_memory_mib" in policy:
        check('expansion' in policy and type(policy['expansion_worker_memory_mib']) is int,
              'expansion worker memory requires a named expansion and integer MiB')
    if {"worker_memory_mib", "worker_vcpus", "worker_per_cluster"} & policy.keys():
        from configuration import worker_resource_targets
        worker_resource_targets(policy)
    if "service_dns" in policy:
        check(isinstance(policy["service_dns"], str), "service DNS resolver must be an IPv4 address")
        address = ipaddress.IPv4Address(policy["service_dns"])
        check(not (address.is_unspecified or address.is_multicast or address.is_loopback),
              "service DNS resolver must be a reachable unicast address")
    if "service_vip" in policy:
        vip = fields(policy["service_vip"], {"address", "vrid", "preferred"})
        ipaddress.IPv4Address(vip["address"])
        check(type(vip["vrid"]) is int and 1 <= vip["vrid"] <= 255
              and vip["preferred"] in policy.get("layout", {}).get("debian", []),
              "service VIP must name an exact address, VRID and owned preferred cluster")
    checked_id(policy["installation"])
    from configuration import resource_policy, topology_limits
    from placement import network_pools
    topology_limits(policy)
    resource_policy(policy)
    network_pools(policy)
    network = profile.get("network", {})
    if 'bootstrap_resolver' in network:
        ipv4(network['bootstrap_resolver'])
    if "debian_resolvers" in network:
        from estate import lan_spec
        reviewed_lan = network.get("lan")
        check(isinstance(reviewed_lan, dict) and reviewed_lan.get("target_resolvers") == network["debian_resolvers"],
              "Debian resolvers must match the reviewed networkd target")
        lan_spec(reviewed_lan)
    if "api_fqdns" in profile.get("network", {}):
        api_fqdns = profile["network"]["api_fqdns"]
        layout = policy.get("layout", {})
        cluster_ids = {*layout.get("debian", []), layout.get("tart"), *policy.get("expansion", {})}
        check(isinstance(api_fqdns, dict)
              and all(cluster in cluster_ids and isinstance(name, str) and FQDN.fullmatch(name)
                      for cluster, name in api_fqdns.items())
              and len(set(api_fqdns.values())) == len(api_fqdns),
              "Kubernetes API FQDNs must be distinct names keyed by configured cluster")
    if "libvirt" in policy:
        libvirt = fields(policy["libvirt"], {"backend"}, {"retained_units"})
        check(libvirt["backend"] in {'source', 'package'},
              "libvirt backend must identify source intent or a historical package installation")
        from libvirt_units import OVERRIDES
        units = libvirt.get("retained_units", {})
        check(isinstance(units, dict) and units.keys() <= set(OVERRIDES), "unrecognized libvirt unit override")
        for entry in units.values():
            check(isinstance(entry, dict) and (set(entry) == {"sha256"} and isinstance(entry["sha256"], str)
                  and SHA.fullmatch(entry["sha256"]) or set(entry) == {"link"} and isinstance(entry["link"], str)),
                  "invalid libvirt unit override identity")
    scale = fields(policy["scale"], {"up", "down", "cooldown"})
    check(scale["up"] == "auto" and scale["down"] == "declared-only"
          and isinstance(scale["cooldown"], str) and re.fullmatch(r"[0-9]{1,5}m", scale["cooldown"]),
          "expected bounded elastic growth and declared-only reduction")
    required = list_of_ids(policy["require"])
    check("k8s_lan" in required and set(required) <= CAPABILITIES, "unsupported capability selection")
    check(len(profile["hosts"]) == 2, "this deployment admits one physical Mac and one Debian host")
    for entry in profile["hosts"]:
        fields(entry, {"id", "address", "roles", "authorize", "wipe"}, {"transport", "failure_domain", "environment", "prevent_sleep"})
        check(entry.get("environment") in {None, "development", "production", "mixed"}, "invalid host environment")
        roles = list_of_ids(entry["roles"])
        check("vm" in roles and set(roles) <= {"vm", "verifier", "storage-peer"},
              "hosts require VM roles and explicitly declared optional roles")
        consent = set(list_of_ids(entry["authorize"]))
        check("discover" in consent and consent <= EFFECTS | {"discover", "verify-lan"} and entry["wipe"] == [],
              "install scope requires explicit discovery consent and empty wipe lists")
        if "prevent_sleep" in entry:
            check(type(entry["prevent_sleep"]) is bool and entry["address"] != "self" and "prerequisites" in consent,
                  "prevent_sleep requires a Debian host and host prerequisite consent")
    mac = [entry for entry in profile["hosts"] if entry["address"] == "self"]
    debian = [entry for entry in profile["hosts"] if entry["address"] != "self"]
    check(len(mac) == len(debian) == 1, "the Mac must be the single local controller")
    transport = fields(debian[0].get("transport"), {"type"},
                       {"user", "identity_file", "known_hosts_file", "source_address", "host_key_alias"})
    if "source_address" in transport:
        ipv4(transport["source_address"])
    refs = fields(profile["refs"], (), {"prerequisites_receipt", "bridge_receipt", "deployment_receipt", "installation_envelope", "debian_packages",
                                         "estate", "lan", "meraki", "guest_identity", "site", "compaction_receipt", "expansion_estate",
                                         "expansion_checkpoint", "expansion_checkpoint_signers"})
    checkpoint_refs = {'expansion_checkpoint', 'expansion_checkpoint_signers'} & refs.keys()
    check(not checkpoint_refs or (len(checkpoint_refs) == 2 and 'expansion_estate' not in refs),
          'expansion checkpoint requires both private references and exclusive sizing evidence')
    check(not (checkpoint_refs or 'expansion_estate' in refs) or 'expansion' in policy,
          'expansion evidence requires expansion intent')
    for value in refs.values():
        check(isinstance(value, str) and value and Path(value).expanduser().is_absolute(),
              "expected an absolute private reference path")
    return mac[0], debian[0]


def read_ledger(path):
    try:
        ledger = private_json(path)
    except FileNotFoundError:
        return []
    check(isinstance(ledger, list), "unrecognized ownership ledger", "OWNERSHIP_PROTECTED")
    previous = None
    for event in ledger:
        fields(event, {"previous", "event", "sha256"})
        check(event["previous"] == previous and digest({"previous": previous, "event": event["event"]})
              == event["sha256"], "ownership ledger chain is inconsistent", "OWNERSHIP_PROTECTED")
        previous = event["sha256"]
    return ledger


def owned_values(ledger, kind):
    return {row['event']['key']: row['event']['value'] for row in ledger if row['event']['type'] == kind}


def append_event(ledger, event):
    previous = ledger[-1]["sha256"] if ledger else None
    record = {"previous": previous, "event": event}
    ledger.append({**record, "sha256": digest(record)})


def lock_file(fd, path):
    directory = path.parent.lstat()
    owner = os.fstat(fd)
    check(path.parent == STATE_ROOT / 'reconcile.lock.d'
          and stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.getuid()
          and stat.S_IMODE(directory.st_mode) == 0o700
          and stat.S_ISREG(owner.st_mode) and owner.st_uid == os.getuid()
          and stat.S_IMODE(owner.st_mode) == 0o600 and os.path.samestat(owner, path.lstat())
          and list(path.parent.iterdir()) == [path],
          'reconciliation lock is unsafe or belongs to an earlier run', 'UNRESOLVED_TRANSACTION')


def acquire_lock(fd):
    lock_file(fd, STATE_ROOT / 'reconcile.lock.d/pid')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise Refusal('UNRESOLVED_TRANSACTION', 'another reconciliation owns the controller lock') from exc


def reject_approval_keys(installation, *keys):
    signers = [CONFIG / 'approval-signers', CONFIG / 'operational-authority' / checked_id(installation) / 'allowed-signers']
    approved = set()
    for path in signers:
        if path.exists() or path.is_symlink():
            approved.update(re.findall(r'\bssh-ed25519[ \t]+(AAAA[A-Za-z0-9+/=]+)',
                                       Path(trusted_file(str(path))).read_text()))
    check(all(len(words := key.split()) >= 2 and words[0] == 'ssh-ed25519' and words[1] not in approved for key in keys),
          'approval-signing key cannot be enrolled for guest access', 'APPROVAL_REQUIRED')


class Journal:
    def __init__(self, path, binding, authority, receipt_digest, lock):
        self.path = path
        self.lock = lock
        self.identity = {"binding": binding, "nonce": authority["nonce"], "receipt_sha256": receipt_digest}
        try:
            self.data = private_json(path)
        except FileNotFoundError:
            self.data = {**self.identity, "stages": {}}
        check(all(self.data.get(k) == v for k, v in self.identity.items()),
              "transaction exists with different plan, source or nonce", "UNRESOLVED_TRANSACTION")

    def status(self, stage):
        return self.data["stages"].get(stage, {}).get("state")

    def start(self, stage, call=None):
        previous = self.data["stages"].get(stage)
        if previous:
            check(previous["state"] == "pending", "completed stage requested an effect", "UNRESOLVED_TRANSACTION")
            old = previous["call"]
            commit = stage == "bridge" and old and call and old["role"] == "bridge_apply" and call["role"] == "bridge_commit"
            check(old == call or commit, "pending stage inputs differ from its journal", "UNRESOLVED_TRANSACTION")
        self.data["stages"][stage] = {"state": "pending", "call": call}

    def complete(self, stage, evidence):
        check(self.status(stage) == "pending", "completion requires pending stage", "UNRESOLVED_TRANSACTION")
        self.data["stages"][stage] = {"state": "done", "evidence": evidence}


def stage_name(resize):
    return "memory-" + resize["uuid"] + "-resize"


def retire_stage_name(retire):
    return "retire-" + retire["uuid"]


def serial_position(binding, stages, *, historical=False):
    """Only the next signed guest may be reconciled; old journals are read-only."""
    targets = binding.get("resize", [])
    retires = binding.get("retire", [])
    key = binding.get("memory_intent_sha256", "")
    check(isinstance(key, str) and len(key) == 64 and all(c in "0123456789abcdef" for c in key)
          and isinstance(targets, list) and isinstance(retires, list) and (targets or retires)
          and len({r["uuid"] for r in [*retires, *targets]}) == len(retires) + len(targets),
          "memory operation requires an exact signed resource intent", "APPROVAL_REQUIRED")
    ordered = [(r, retire_stage_name(r)) for r in retires] + [(r, stage_name(r)) for r in targets]
    names = [name for _, name in ordered]
    if historical and not retires:
        legacy = {"memory-" + r["uuid"] + "-" + op for r in targets
                  for op in ("shutdown", "setmaxmem", "setmem", "start")}
        if set(stages) == legacy and all(s.get("state") == "done" for s in stages.values()):
            return None
    check(set(stages) <= set(names), "unexpected memory transaction stages", "UNRESOLVED_TRANSACTION")
    for i, (item, name) in enumerate(ordered):
        status = stages.get(name, {}).get("state")
        if status != "done":
            check(status in (None, "pending") and not any(n in stages for n in names[i+1:]),
                  "memory transaction is not a serial prefix", "UNRESOLVED_TRANSACTION")
            return item, name
    return None


def authorize_resize(binding, stages, name, inputs):
    check(set(inputs) == {"resize", "machine_id"} and serial_position(binding, stages) == (inputs["resize"], name)
          and inputs["machine_id"] == binding["debian_machine_id"] and stages.get(name, {}).get("state") == "pending",
          "memory operation is not the next signed guest", "APPROVAL_REQUIRED")
