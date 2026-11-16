"""Dispatcher subscriptions responsibilities."""
from .constants import LOG, RENAME_TOKEN
from .contracts import Invalid
from .validation import require
import copy
import hashlib
import json
import re
import urllib.request


def validate_rename_rules(rules):
    require(isinstance(rules, list) and len(rules) <= 100, 'rename_rules')
    for rule in rules:
        require(isinstance(rule, dict) and {'pattern', 'replacement'} <= set(rule) <=
                {'pattern', 'replacement', 'capture_defaults'}, 'rename_rule')
        pattern, replacement = rule['pattern'], rule['replacement']
        require(isinstance(pattern, str) and 0 < len(pattern) <= 1024, 'rename_pattern')
        try:
            compiled = re.compile(pattern)
        except re.error:
            raise Invalid('rename_pattern') from None
        defaults = rule.get('capture_defaults', {})
        require(isinstance(defaults, dict), 'rename_capture_defaults')
        for group, value in defaults.items():
            require(isinstance(group, str) and re.fullmatch(r'[1-9][0-9]?', group)
                    and int(group) <= compiled.groups, 'rename_capture_defaults')
            require(isinstance(value, str) and len(value) <= 512
                    and not any(ord(c) < 32 or ord(c) == 127 for c in value), 'rename_capture_defaults')
        require(isinstance(replacement, str) and 0 < len(replacement) <= 512
                and not any(ord(c) < 32 or ord(c) == 127 for c in replacement), 'rename_replacement')
        require('$' not in RENAME_TOKEN.sub('', replacement), 'rename_replacement')
        for token in RENAME_TOKEN.findall(replacement):
            require(not token.isdigit() or int(token) <= compiled.groups, 'rename_capture')


def subscription_sources(s):
    """Normalize new named sources; a legacy single URL remains supported."""
    if 'subscriptions' not in s:
        sources = [{'url': s.get('subscription_url'),
                    'user_agent': s.get('subscription_user_agent'), 'fetch_method': 'urllib',
                    'rename_rules': s.get('rename_rules', [])}]
    else:
        require('subscription_url' not in s, 'subscription_source_conflict')
        sources = s['subscriptions']
        require(isinstance(sources, list) and len(sources) <= 32, 'subscriptions_list')
    result = []
    for index, entry in enumerate(sources, 1):
        require(isinstance(entry, dict) and {'url'} <= set(entry) <=
                {'url', 'name', 'user_agent', 'fetch_method', 'rename_rules', 'update_policy',
                 'interval_seconds'}, 'subscription_source')
        url = entry['url']
        require(isinstance(url, str) and 0 < len(url) <= 16000, 'subscription_https_required')
        try:
            u = urllib.parse.urlsplit(url)
            valid = (u.scheme == 'https' and bool(u.hostname) and u.username is None
                     and u.password is None and not u.fragment and u.port != 0
                     and not any(c.isspace() or ord(c) < 32 for c in url))
        except ValueError:
            valid = False
        require(valid, 'subscription_https_required')
        agent = entry.get('user_agent', s.get('subscription_user_agent', ''))
        require(isinstance(agent, str) and len(agent) <= 512
                and not any(ord(c) < 32 or ord(c) == 127 for c in agent), 'user_agent')
        method = entry.get('fetch_method', 'curl')
        require(method in ('curl', 'urllib'), 'subscription_fetch_method')
        policy = entry.get('update_policy', 'poll')
        require(policy in ('poll', 'startup'), 'subscription_update_policy')
        interval = entry.get('interval_seconds', s.get('refresh_seconds', 300))
        require(type(interval) is int and 30 <= interval <= 86400, 'subscription_interval')
        require(policy != 'startup' or 'interval_seconds' not in entry, 'startup_interval_conflict')
        name = entry.get('name', f'source-{index}')
        require(isinstance(name, str) and bool(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name)), 'subscription_source_name')
        rules = entry.get('rename_rules', [])
        validate_rename_rules(rules)
        result.append({'subscription_url': url, 'subscription_user_agent': agent,
                       'subscription_fetch_method': method, 'name': name, 'rename_rules': rules,
                       'update_policy': policy, 'interval_seconds': interval})
    require(len({v['name'] for v in result}) == len(result), 'subscription_source_name')
    return result


def rename_node(name, rules, counters):
    """First matching rule; $index counts per expanded template/type across sources."""
    for rule in rules:
        match = re.search(rule['pattern'], name)
        if match is None:
            continue
        def capture(index):
            return match.group(index) or rule.get('capture_defaults', {}).get(str(index), '')
        display_type = capture(2) if match.re.groups >= 2 else ''
        def expand(token):
            value = token.group(1)
            if value == 'index':
                return '$index'
            return '$' if value == '$' else capture(int(value))
        template = RENAME_TOKEN.sub(expand, rule['replacement'])
        key = (template, display_type)
        counters[key] = counters.get(key, 0) + 1
        # Replace only actual $index tokens, not literal $$index text.
        def render(token):
            if token.group(1) == 'index':
                return f'{counters[key]:03d}'
            return expand(token)
        rendered = RENAME_TOKEN.sub(render, rule['replacement'])
        require(0 < len(rendered) <= 512 and not any(ord(c) < 32 or ord(c) == 127 for c in rendered),
                'renamed_node_tag')
        return rendered, display_type
    return name, ''


def node_identity(node):
    payload = {k: v for k, v in node.items() if k != 'tag'}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def collect_subscriptions(s, fetcher, converter, loader=None):
    nodes, metadata, reports, seen, tags = [], {}, [], set(), set()
    for index, source in enumerate(subscription_sources(s), 1):
        stage = 'fetch'
        try:
            if loader is None:
                data = fetcher(source)
                stage = 'convert'
                converted = converter(data)
                report = {'source': source['name'], 'status': 'ok', 'nodes': len(converted)}
            else:
                converted, report = loader(source)
        except Exception as exc:
            LOG.warning('subscription source=%d stage=%s failed class=%s', index, stage, type(exc).__name__)
            reports.append({'source': source['name'], 'status': 'failed', 'stage': stage})
            continue
        reports.append(report)
        for raw in converted:
            node = copy.deepcopy(raw)
            original = node['tag']
            identity = (node_identity(node), original)
            if identity in seen:
                continue
            seen.add(identity)
            tag, suffix = original, 1
            while tag in tags:
                suffix += 1
                tag = f'{original} [source-{index}-{suffix}]'
            tags.add(tag)
            node['tag'] = tag
            nodes.append(node)
            metadata[tag] = {'original': original, 'rename_rules': source['rename_rules'],
                             'source': source['name']}
    if s['manual_nodes']:
        extra = converter(('\n'.join(s['manual_nodes']) + '\n').encode())
        require(len(extra) == len(s['manual_nodes']), 'manual_node_rejected')
        merged = merge_nodes(nodes, extra)
        for node, raw in zip(merged[len(nodes):], extra):
            # Manual names use the CURRENT shared rule even when the feed is cached.
            metadata[node['tag']] = {'original': raw['tag']}
        nodes = merged
    require(nodes or s.get('own_hy2') is not None, 'all_subscriptions_failed')
    return nodes, metadata, reports


def merge_nodes(nodes, extra):
    """Append manual nodes, keeping tags unique so region matching stays unambiguous."""
    seen = {n['tag'] for n in nodes}
    merged = list(nodes)
    for index, node in enumerate(extra, 1):
        candidate = copy.deepcopy(node)
        base, suffix = candidate['tag'], index
        while candidate['tag'] in seen:
            candidate['tag'] = f"{base} -m{suffix}"
            suffix += 1
        seen.add(candidate['tag'])
        merged.append(candidate)
    return merged
