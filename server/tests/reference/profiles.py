"""Dispatcher profiles responsibilities."""
from server.constants import CONFIG_PATHS, GEOIP_CN_URL, GEOSITE_CN_URL, GEOSITE_FOREIGN_URL, OVERLAY
from server.countries import classify, country_tag
from server.contracts import Invalid
from server.tests.reference.compiler import install_policy
from server.probes import bootstrap_dns
from server.settings import features
from server.storage import encode
from server.validation import require, validate_dns_hosts, validate_public_base_url
from server.tests.reference.wireguard import build_endpoint
import copy
import hashlib
import ipaddress
import re
import urllib.request


def rule_items(rules):
    # Separate source rules make domain/IP alternatives OR, never AND.
    return [{key: values} for key, values in rules.items() if values]


def proxy_options(query):
    """Validate subscription URL options without ever reflecting supplied values."""
    require(set(query) <= {'key', 'port', 'user', 'password', 'listen'}, 'invalid_query_parameter')
    require(all(len(values) == 1 for values in query.values()), 'duplicate_query_parameter')
    port = query.get('port', ['10808'])[0]
    require(bool(re.fullmatch(r'[0-9]{1,5}', port)) and 1 <= int(port) <= 65535, 'invalid_proxy_port')
    listen = query.get('listen', ['127.0.0.1'])[0]
    try:
        ipaddress.ip_address(listen)
    except ValueError:
        raise Invalid('invalid_proxy_listen') from None
    user, password = query.get('user', [''])[0], query.get('password', [''])[0]
    require(bool(user) == bool(password), 'proxy_credentials_pair_required')
    require(len(user) <= 128 and len(password) <= 256 and
            not any(ord(c) < 33 or ord(c) == 127 for c in user + password), 'invalid_proxy_credentials')
    inbound = {'type': 'mixed', 'tag': 'mixed-in', 'listen': listen, 'listen_port': int(port)}
    if user:
        inbound['users'] = [{'username': user, 'password': password}]
    return inbound


def remote_set(tag, url):
    return {'type': 'remote', 'tag': tag, 'format': 'binary', 'url': url,
            'http_client': {'detour': 'proxy'}, 'update_interval': '7d'}


def foreign_rule_url(host, key, public_base_url=None):
    """Use the configured public base, falling back to the subscription host."""
    if public_base_url is not None:
        return validate_public_base_url(public_base_url) + '/api/rules/geoip-foreign.srs?' + urllib.parse.urlencode({'key': key})
    require(isinstance(host, str) and len(host) <= 253 and
            not any(c in host for c in '/?#@\\\r\n\t '), 'invalid_request_host')
    try:
        parsed = urllib.parse.urlsplit('//' + host)
        require(parsed.hostname and parsed.netloc == host and
                (parsed.port is None or 1 <= parsed.port <= 65535), 'invalid_request_host')
    except ValueError:
        raise Invalid('invalid_request_host') from None
    scheme = 'http' if parsed.hostname in ('localhost', '127.0.0.1', '::1') else 'https'
    return f'{scheme}://{host}/api/rules/geoip-foreign.srs?' + urllib.parse.urlencode({'key': key})


def variant_profile(base, mode, full, inbound, foreign_url=None):
    """full=None preserves the client's independently composed ingress and WG.

    Boolean full is the legacy URL adapter. It may remove WG/TUN, never add a
    capability absent from the compiled base. DNS and proxy remain optional.
    """
    require(mode in ('global', 'blacklist', 'whitelist'), 'invalid_mode')
    if full is True:
        require(bool(base.get('endpoints')), 'wireguard_not_configured')
    p = copy.deepcopy(base)
    has_proxy = any(o['tag'] == 'proxy' and o['type'] == 'selector' for o in p['outbounds'])
    require(mode == 'global' or has_proxy, 'mode_requires_proxy')
    dns_enabled = any(r.get('action') == 'hijack-dns' for r in base['route']['rules'])
    if full is False:
        p.pop('endpoints', None)
        p['inbounds'] = []
    if inbound is not None:
        p['inbounds'].append(inbound)
    sets = p['route']['rule_set']
    if mode != 'global':
        sets.extend([remote_set('geoip-cn', GEOIP_CN_URL), remote_set('geosite-cn', GEOSITE_CN_URL)])
    if mode == 'whitelist':
        sets.append(remote_set('geosite-foreign', GEOSITE_FOREIGN_URL))
        require(foreign_url, 'foreign_rule_url_required')
        sets.append(remote_set('geoip-foreign', foreign_url))
    tags = {item['tag'] for item in sets}
    policy = []
    if p.get('endpoints'):
        policy.append({'ip_cidr': [OVERLAY], 'action': 'route', 'outbound': 'wg-ipv6'})
    if 'force-direct' in tags:
        policy.append({'rule_set': ['force-direct'], 'action': 'route', 'outbound': 'direct'})
    if mode in ('blacklist', 'whitelist'):
        policy.append({'rule_set': ['geoip-cn', 'geosite-cn'], 'action': 'route', 'outbound': 'direct'})
    if 'singapore' in tags:
        policy.append({'rule_set': ['singapore'], 'action': 'route', 'outbound': 'sg'})
    if mode == 'whitelist':
        policy.append({'rule_set': ['geoip-foreign', 'geosite-foreign'], 'action': 'route', 'outbound': 'proxy'})
    p['route']['final'] = 'proxy' if has_proxy and mode != 'whitelist' else 'direct'
    dns_actions = [{'protocol': 'dns', 'action': 'hijack-dns'}] if dns_enabled else []
    p['route']['rules'] = [{'action': 'sniff', 'sniffer': ['http', 'tls', 'quic', 'dns']}] + hosts_resolve_rules(p['dns']) + copy.deepcopy(policy) + dns_actions + [{'action': 'resolve'}] + policy
    if dns_enabled and mode == 'blacklist':
        p['dns']['rules'].insert(len(hosts_resolve_rules(p['dns'])), {'rule_set': ['geosite-cn'], 'action': 'route', 'server': 'bootstrap'})
    if dns_enabled and mode == 'whitelist':
        p['dns']['rules'].append({'rule_set': ['geosite-foreign'], 'action': 'route', 'server': 'dns-proxy'})
        p['dns']['final'] = 'bootstrap'
    return p


def hosts_resolve_rules(dns):
    # Resolve proxy domain requests before a terminating domain-based route.
    for server in dns['servers']:
        if server['tag'] == 'dns-hosts':
            return [{'domain': list(server['predefined']), 'action': 'resolve',
                     'server': 'dns-hosts'}]
    return []


def build_profile(s, chosen):
    enabled = features(s)
    all_nodes = chosen.get('all', chosen['hk'] + chosen['sg'])
    nodes = copy.deepcopy(all_nodes if 'proxy' in enabled else chosen['sg'] if 'singapore' in enabled else [])
    outbounds = [{'type': 'direct', 'tag': 'direct', 'domain_resolver': 'bootstrap'}] + nodes
    for tag, kind, values in [('proxy', 'proxy', nodes), ('sg', 'singapore', chosen['sg'])]:
        if kind not in enabled:
            continue
        tags = list(dict.fromkeys(n['tag'] for n in values))
        require(tags, 'singapore_unavailable' if tag == 'sg' else 'proxy_unavailable')
        default = chosen['hk'][0]['tag'] if tag == 'proxy' and chosen['hk'] else tags[0]
        outbounds.append({'type': 'selector', 'tag': tag, 'outbounds': tags, 'default': default})
    if 'proxy' in enabled:
        countries = chosen.get('countries')
        if countries is None:
            countries = {}
            for node in nodes:
                countries.setdefault(classify(node['tag']), []).append(node)
        for code, members in sorted(countries.items()):
            tags = [n['tag'] for n in members]
            if tags:
                outbounds.append({'type': 'selector', 'tag': country_tag(code, s),
                                  'outbounds': tags, 'default': tags[0]})
        proxy = next(n for n in outbounds if n['tag'] == 'proxy')
        proxy['outbounds'].extend(n['tag'] for n in outbounds
                                  if n['type'] == 'selector' and (n['tag'].startswith('country-') or n['tag'] == 'ukn'))
    sets, policy = [], []
    w = s.get('wireguard') if 'wireguard' in enabled else None
    if w is not None:
        policy.append({'ip_cidr': [OVERLAY], 'action': 'route', 'outbound': 'wg-ipv6'})
    for kind, name, tag in [('direct', 'direct', 'force-direct'), ('singapore', 'singapore', 'singapore')]:
        if kind in enabled and (kind == 'direct' or rule_items(s[name])):
            sets.append({'type': 'inline', 'tag': tag, 'rules': rule_items(s[name])})
            policy.append({'rule_set': [tag], 'action': 'route', 'outbound': 'direct' if kind == 'direct' else 'sg'})
    hosts = validate_dns_hosts(s.get('dns_hosts', {})) if 'dns' in enabled else {}
    servers = ([{'type': 'hosts', 'tag': 'dns-hosts', 'predefined': hosts}] if hosts else [])
    dns_rules = ([{'domain': list(hosts), 'action': 'route', 'server': 'dns-hosts'}] if hosts else [])
    servers.append(bootstrap_dns('direct'))
    if 'dns' in enabled:
        for kind, target in [('proxy', 'dns-proxy'), ('singapore', 'dns-sg')]:
            if kind in enabled:
                servers.append({'type': 'https', 'tag': target, 'server': '1.1.1.1',
                                'path': '/dns-query', 'detour': 'proxy' if kind == 'proxy' else 'sg'})
        for name, target in [('direct', 'bootstrap'), ('singapore', 'dns-sg')]:
            if name in enabled:
                for key in ('domain', 'domain_suffix', 'domain_regex'):
                    if s[name].get(key):
                        dns_rules.append({key: s[name][key], 'action': 'route', 'server': target})
    dns = {'servers': servers, 'rules': dns_rules,
           'final': 'dns-proxy' if {'dns', 'proxy'} <= enabled else 'bootstrap'}
    ingress = s.get('ingress', 'both' if w is not None else 'mixed')
    tun = {'type': 'tun', 'tag': 'tun-in', 'address': ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
           'auto_route': True, 'strict_route': True, 'stack': 'mixed'}
    if w is not None and w.get('system', False):
        # Native services use wg0's connected overlay route, not the capture TUN.
        tun['route_exclude_address'] = [OVERLAY]
    return {
        'log': {'level': 'warn'}, 'dns': dns,
        'inbounds': [tun] if ingress in ('tun', 'both') else [],
        'endpoints': [build_endpoint(w)] if w is not None else [],
        'outbounds': outbounds,
        'route': {'auto_detect_interface': True, 'default_domain_resolver': 'bootstrap',
                  'rule_set': sets, 'final': 'proxy' if 'proxy' in enabled else 'direct',
                  'rules': [{'action': 'sniff', 'sniffer': ['http', 'tls', 'quic', 'dns']}] +
                           hosts_resolve_rules(dns) + copy.deepcopy(policy) +
                           ([{'protocol': 'dns', 'action': 'hijack-dns'}] if 'dns' in enabled else []) +
                           [{'action': 'resolve'}] + policy}
    }


def client_variant(base, settings, inbound=None, foreign_url=None):
    ingress = settings.get('ingress', 'both' if settings.get('wireguard') else 'mixed')
    return install_policy(variant_profile(base, settings.get('mode', 'global'), None,
                           (inbound or proxy_options({})) if ingress != 'tun' else None, foreign_url), settings)


def validate_profile_variants(profile, settings, checker):
    checker(profile)
    example = 'https://example.invalid/api/rules/geoip-foreign.srs'
    checker(client_variant(profile, settings, foreign_url=example))
    for mode, full in set(CONFIG_PATHS.values()):
        if (full and not profile.get('endpoints')) or (mode != 'global' and 'proxy' not in features(settings)):
            continue
        checker(install_policy(variant_profile(profile, mode, full, proxy_options({}), example), settings))


def client_contract(settings):
    fields = ('features', 'mode', 'ingress', 'wireguard', 'direct', 'singapore', 'dns_hosts', 'platform', 'application_rules', 'proxy_chains', 'country_selectors', 'destination_rules')
    return hashlib.sha256(encode({k: settings.get(k) for k in fields})).hexdigest()
