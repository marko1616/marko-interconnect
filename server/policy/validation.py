"""Policy validation."""
from ..countries import valid_target
from ..validation import require, validate_rules
from .constants import MATCHERS
from .constants import PLATFORMS
from .constants import PROXY_TYPES
import re


def validate_chains(chains):
    require(isinstance(chains, dict) and len(chains) <= 32, 'proxy_chains_object')
    for name, chain in chains.items():
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,48}', name), 'proxy_chain_name')
        require(isinstance(chain, dict) and set(chain) == {'hops'}, 'proxy_chain_fields')
        hops = chain['hops']
        require(isinstance(hops, list) and 1 <= len(hops) <= 8, 'proxy_chain_hops')
        for hop in hops:
            require(isinstance(hop, dict) and hop.get('type') in PROXY_TYPES, 'proxy_chain_hop_type')
            require(not {'tag', 'detour', 'domain_resolver', 'bind_interface', 'routing_mark',
                         'netns', 'inet4_bind_address', 'inet6_bind_address', 'network_strategy',
                         'fallback_network_type', 'fallback_delay'} & set(hop), 'proxy_chain_hop_override')
            require(isinstance(hop.get('server'), str) and bool(hop['server']) and
                    not any(c.isspace() for c in hop['server']), 'proxy_chain_server')
            require(type(hop.get('server_port')) is int and 1 <= hop['server_port'] <= 65535,
                    'proxy_chain_port')
    return chains


def validate_policy(settings, enabled):
    chains = validate_chains(settings.get('proxy_chains', {}))
    rules = settings.get('application_rules', [])
    require(isinstance(rules, list) and len(rules) <= 256, 'application_rules_list')
    platform = settings.get('platform')
    require(platform is None or platform in PLATFORMS, 'application_platform')
    require(not rules or platform in PLATFORMS, 'application_platform_required')
    ids, identities = set(), set()
    for rule in rules:
        require(isinstance(rule, dict), 'application_rule_object')
        matchers = set(rule) & set(MATCHERS)
        require(len(matchers) == 1 and set(rule) == {'id', 'route', 'force_proxy_chain'} | matchers,
                'application_rule_fields')
        ident = rule['id']
        require(isinstance(ident, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', ident)
                and ident not in ids, 'application_rule_id')
        ids.add(ident)
        matcher = next(iter(matchers))
        require((matcher == 'package_name') == (platform == 'android'), 'application_matcher_platform')
        values = rule[matcher]
        require(isinstance(values, list) and 1 <= len(values) <= 128, 'application_matcher_list')
        for value in values:
            require(isinstance(value, str) and 0 < len(value) <= 1024 and value == value.strip()
                    and not any(ord(c) < 32 for c in value), 'application_matcher_value')
            if matcher == 'package_name':
                require(bool(re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+', value)),
                        'application_package_name')
            elif matcher == 'process_name':
                require(not any(c in value for c in '/\\*?'), 'application_process_name')
            else:
                require((platform == 'linux' and value.startswith('/')) or
                        (platform == 'windows' and bool(re.match(r'^[A-Za-z]:\\', value))),
                        'application_process_path')
            identity = (matcher, value.casefold() if platform == 'windows' else value)
            require(identity not in identities, 'application_identity_conflict')
            identities.add(identity)
        target = rule['route']
        require(isinstance(target, str), 'application_route')
        require(target in ('direct', 'reject') or (target == 'proxy' and 'proxy' in enabled) or
                (target == 'sg' and 'singapore' in enabled) or
                (valid_target(target) and 'proxy' in enabled) or
                (target.startswith('chain:') and target[6:] in chains), 'application_route')
        require(type(rule['force_proxy_chain']) is bool, 'application_force_boolean')
        require(not rule['force_proxy_chain'] or target.startswith('chain:'), 'application_force_requires_chain')
        require(target == 'reject' or 'dns' in enabled, 'application_dns_required')
    destinations = settings.get('destination_rules', [])
    require(isinstance(destinations, list) and len(destinations) <= 256, 'destination_rules_list')
    for rule in destinations:
        require(isinstance(rule, dict) and set(rule) == {'match', 'route'}, 'destination_rule_fields')
        validate_rules(rule['match'])
        require(any(rule['match'].values()), 'destination_empty_match')
        target = rule['route']
        require(target in ('direct', 'reject') or (target == 'proxy' and 'proxy' in enabled) or
                (target == 'sg' and 'singapore' in enabled) or
                (valid_target(target) and 'proxy' in enabled), 'destination_route')
        require(target == 'reject' or 'dns' in enabled, 'destination_dns_required')
    return rules
