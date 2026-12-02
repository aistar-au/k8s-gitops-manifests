"""Pure transforms shared by the allocator and playbook."""
import datetime as dt
import json
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import re
import ssl
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admission import (EFFECT_ROLES, digest, expiry, load_intent, private_json, retire_stage_name, sha, source_digest,
                       stage_name, trusted_file, validate_domains)
from configuration import guest_image_policy, worker_resource_targets
from discover import domain_api_fqdns, make_inventory
from fqdn_inputs import enrolled_transport, fqdn_endpoint, fqdn_names, fqdn_profile, resolver_candidates
from estate import (bridge_matches, direct_lan, domain, guest_lease, lan_spec, libvirt_records, memory_layout,
                    pool_definition, same_node, verify_pool)
from install_envelope import prerequisite_binding
from lease import lease_status
from libvirt_contract import host_package_roots, libvirt_autostarts, libvirt_payload, libvirt_removal_plan, libvirt_source_contract
from libvirt_protection import backing_paths, domain_paths
from networkd import bridge_timing, ifupdown_release, network_files, networkmanager_released, physical_handover, render
from package_plan import package_bundle, package_plan
from package_archive import package_archive
from placement import compact_targets, namespace, node_identity, parse_sample, pool_path, solve
from stage_authority import (compact_nodes, greenfield_bootstrap, journal_stage, key_line, native_invocation,
                             operator_access, stage_call, verify_compact_estate)
from target_job import target_authority, target_files, target_projection
from repair_authority import historical_phase
from resolver import resolver_configuration, resolver_owner_matches
from r4_fence import r4_fence


def certificate(response):
    match = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', response, re.S)
    return sha(ssl.PEM_cert_to_DER_cert(match[0])) if match else None


def plain(function):
    def invoke(*args, **kwargs):
        args, kwargs = json.loads(json.dumps([args, kwargs]))
        return function(*args, **kwargs)
    return invoke


class FilterModule:
    def filters(self):
        funcs = (digest, private_json, trusted_file, bridge_matches, direct_lan, guest_lease, lan_spec,
                 domain, libvirt_records, memory_layout, pool_definition, same_node, verify_pool, prerequisite_binding,
                 render, network_files, networkmanager_released, ifupdown_release, physical_handover, bridge_timing,
                 package_bundle, package_plan, pool_path, journal_stage, key_line, certificate,
                 compact_nodes, verify_compact_estate, stage_call, stage_name, retire_stage_name, parse_sample, solve,
                 greenfield_bootstrap, operator_access, validate_domains, load_intent, worker_resource_targets,
                 guest_image_policy, compact_targets, node_identity, domain_api_fqdns,
                 host_package_roots, libvirt_autostarts, libvirt_payload, libvirt_removal_plan, libvirt_source_contract, backing_paths, domain_paths,
                 enrolled_transport, fqdn_endpoint, fqdn_names, fqdn_profile, resolver_candidates)
        funcs += (target_authority, target_files, target_projection, make_inventory, historical_phase, package_archive,
                  resolver_configuration, resolver_owner_matches, r4_fence)
        return {**{'homelab_' + f.__name__: plain(f) for f in funcs},
                'homelab_effect_roles': lambda _: sorted(EFFECT_ROLES),
                'homelab_source_digest': lambda root: source_digest(Path(root)),
                'homelab_native_invocation': lambda _: native_invocation(),
                'homelab_lease_status': lambda _: lease_status(),
                'homelab_in_lan': usable_address,
                'homelab_pool_uuid': lambda value: str(uuid.uuid5(namespace(value), 'volume-pool')),
                'homelab_fresh': lambda value: expiry(value['valid_until']) > dt.datetime.now(dt.timezone.utc) >= expiry(value['observed_at'])}


def usable_address(value, cidr):
    address, network = IPv4Address(value), IPv4Network(cidr)
    return address in network and address not in (network.network_address, network.broadcast_address)
