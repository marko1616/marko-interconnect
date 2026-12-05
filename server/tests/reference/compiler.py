"""Policy compiler."""
from server.countries import target_tag
from server.validation import require
from server.policy.constants import PREFIX
from .rules import match
from .rules import ordered_rules
import copy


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
        target = target_tag(route_tag(rule, chains), settings)
        require(target in {n['tag'] for n in profile['outbounds']}, 'policy_target_unavailable')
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
    profile['route']['find_process'] = settings.get('platform') in ('linux', 'windows')
    return profile
