"""Application policy compiler. No OS firewall or executable-identity claims."""
import copy
import hashlib
import json
import re


class Invalid(ValueError):
    """Static, safe-to-publish error code."""


def require(ok, code):
    if not ok:
        raise Invalid(code)


MATCHERS = ('package_name', 'process_name', 'process_path')
PLATFORMS = ('android', 'linux', 'windows')
PREFIX = 'dispatcher-'
PROXY_TYPES = {'socks', 'http', 'shadowsocks', 'vmess', 'vless', 'trojan',
               'hysteria', 'hysteria2', 'tuic', 'anytls'}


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
                (target.startswith('chain:') and target[6:] in chains), 'application_route')
        require(type(rule['force_proxy_chain']) is bool, 'application_force_boolean')
        require(not rule['force_proxy_chain'] or target.startswith('chain:'), 'application_force_requires_chain')
        require(target == 'reject' or 'dns' in enabled, 'application_dns_required')
    return rules


def ordered_rules(settings):
    # Mandatory constraints cannot be bypassed by a weaker rule earlier in the list.
    return sorted(settings.get('application_rules', []), key=lambda r: not r['force_proxy_chain'])


def match(rule):
    return {k: copy.deepcopy(rule[k]) for k in MATCHERS if k in rule}


def chain_tag(name, index):
    return f'{PREFIX}chain-{name}-{index}'


def dns_tag(target):
    return PREFIX + 'dns-' + target.replace(':', '-')


def route_tag(rule, chains):
    target = rule['route']
    return chain_tag(target[6:], len(chains[target[6:]]['hops']) - 1) if target.startswith('chain:') else target


def compile_chains(settings):
    """Hops are listed in physical traversal order: local -> entry -> exit."""
    outbounds, servers = [], []
    chains = settings.get('proxy_chains', {})
    used = sorted({r['route'][6:] for r in settings.get('application_rules', [])
                   if r['route'].startswith('chain:')})
    for name in used:
        for i, original in enumerate(chains[name]['hops']):
            node = copy.deepcopy(original)
            node['tag'] = chain_tag(name, i)
            node['domain_resolver'] = 'bootstrap'
            if i:
                previous = chain_tag(name, i - 1)
                node['detour'] = previous
                resolver = PREFIX + f'hop-dns-{name}-{i}'
                node['domain_resolver'] = resolver
                servers.append({'type': 'https', 'tag': resolver, 'server': '1.1.1.1',
                                'path': '/dns-query', 'detour': previous})
            outbounds.append(node)
    return outbounds, servers


def install_policy(profile, settings):
    rules = ordered_rules(settings)
    if not rules:
        return profile
    chains = settings.get('proxy_chains', {})
    outbounds, servers = compile_chains(settings)
    require(not any(n['tag'].startswith(PREFIX) for n in profile['outbounds']), 'reserved_outbound_tag')
    profile['outbounds'].extend(outbounds)
    profile['dns']['servers'].extend(servers)
    dns_rules, route_rules, seen = [], [], set()
    for rule in rules:
        selector = match(rule)
        if rule['route'] == 'reject':
            route_rules.append(dict(selector, action='reject'))
            dns_rules.append(dict(selector, action='reject'))
            continue
        target = route_tag(rule, chains)
        resolver = dns_tag(rule['route'])
        if resolver not in seen:
            profile['dns']['servers'].append({'type': 'https', 'tag': resolver,
                'server': '1.1.1.1', 'path': '/dns-query', 'detour': target})
            seen.add(resolver)
        dns_rules.append(dict(selector, action='route', server=resolver))
        route_rules.extend([dict(selector, action='resolve', server=resolver),
                            dict(selector, action='route', outbound=target)])
    # Hosts are local authoritative overrides; application DNS precedes public destination rules.
    offset = 1 if profile['dns']['rules'] and 'dns-hosts' == profile['dns']['rules'][0].get('server') else 0
    profile['dns']['rules'][offset:offset] = dns_rules
    original = profile['route']['rules']
    # Do not route captured port-53 traffic to the application's original ISP resolver.
    prefix = [r for r in original if r.get('action') in ('sniff', 'hijack-dns') or r.get('server') == 'dns-hosts']
    rest = [r for r in original if r not in prefix]
    profile['route']['rules'] = prefix + route_rules + rest
    profile['route']['find_process'] = settings['platform'] in ('linux', 'windows')
    return profile


def policy_document(settings):
    rules = ordered_rules(settings)
    used = sorted({r['route'][6:] for r in rules if r['route'].startswith('chain:')})
    return {'version': 1, 'platform': settings.get('platform'),
            'enforcement_scope': 'sing-box-routing', 'host_kill_switch': False,
            'match_semantics': 'exact; forced rules first; then first match; values are OR',
            'application_rules': copy.deepcopy(rules),
            'proxy_chains': {n: {'hop_count': len(settings['proxy_chains'][n]['hops'])} for n in used}}


def decision(settings, query):
    require(set(query) <= {'key', *MATCHERS}, 'invalid_query_parameter')
    supplied = {k: v for k, v in query.items() if k in MATCHERS}
    require(supplied and all(len(v) == 1 and 0 < len(v[0]) <= 1024 for v in supplied.values()),
            'application_query')
    # Evaluation uses precisely the same ordering and exact case as emitted core rules.
    for rule in ordered_rules(settings):
        if any(k in supplied and supplied[k][0] in rule[k] for k in MATCHERS if k in rule):
            return {'matched': True, 'rule_id': rule['id'], 'route': rule['route'],
                    'force_proxy_chain': rule['force_proxy_chain'],
                    'enforcement_scope': 'sing-box-routing', 'host_kill_switch': False}
    return {'matched': False, 'route': 'default', 'force_proxy_chain': False,
            'enforcement_scope': 'sing-box-routing', 'host_kill_switch': False}


def revision(profile, policy):
    payload = json.dumps({'profile': profile, 'policy': policy}, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()
