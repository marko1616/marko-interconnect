"""Dispatcher selection responsibilities."""
from server.countries import classify, reserved_tags
from server.constants import LOG
from server.nodes import node_fingerprint, node_log_tag
from server.redaction import scrub
import json
from server.probes import bootstrap_dns, check_profile, probe, probe_cachefly
from server.settings import features
from server.subscriptions import rename_node
from server.validation import require
from concurrent.futures import ThreadPoolExecutor
import copy
import re


def select(nodes, s, measure=probe, checker=check_profile, measure_download=None, metadata=None):
    """Verify every candidate; the default selector is not truncated by top_k."""
    if measure_download is None:
        measure_download = probe_cachefly if measure is probe else measure
    metadata = metadata or {}
    groups = {'hk': [], 'sg': [], 'other': []}
    patterns = {g: re.compile(s[g + '_pattern']) for g in ('hk', 'sg')}
    labels, counters, used, region_of = {}, {}, {'direct', 'proxy', 'sg', 'hk-own-hy2', 'wg-ipv6'}, {}
    used |= reserved_tags()
    countries = {}
    for node in nodes:
        meta = metadata.get(node['tag'], {})
        original = meta.get('original', node['tag'])
        regions = [g for g, pattern in patterns.items() if pattern.search(original)]
        country = classify(original) if len(regions) <= 1 else 'ukn'
        group = country.lower() if country in ('HK', 'SG') else 'other'
        n = copy.deepcopy(node)
        n['tag'] = f'{group}-{len(groups[group]) + 1:03d}'
        # None is the independent manual/direct-call scope; source names are strings.
        source_counters = counters.setdefault(meta.get('source'), {})
        name, kind = rename_node(original, meta.get('rename_rules', s.get('rename_rules', [])),
                                 source_counters)
        base, suffix = name, 1
        while name in used:
            suffix += 1
            name = f'{base} [{suffix}]'
        require(0 < len(name) <= 512 and not any(ord(c) < 32 or ord(c) == 127 for c in name),
                'renamed_node_tag')
        used.add(name)
        countries[n['tag']] = country
        labels[n['tag']] = (name, kind)
        region_of[n['tag']] = group
        groups[group].append(n)
        LOG.debug('candidate result=included region=%s tag=%s endpoint=%s port=%s protocol=%s',
                  group, node_log_tag(n), node_endpoint(n), n.get('server_port'), n.get('type'))
    require(groups['sg'] or 'singapore' not in features(s), 'singapore_unavailable')
    candidates = groups['hk'] + groups['sg'] + groups['other']
    require(len(candidates) <= s['max_candidates'], 'candidate_limit')
    own = (dict(copy.deepcopy(s['own_hy2']), type='hysteria2', tag='hk-own-hy2')
           if s['own_hy2'] is not None else None)
    checker({'dns': {'servers': [bootstrap_dns()]}, 'outbounds': candidates + ([own] if own else []),
             'route': {'default_domain_resolver': 'bootstrap'}})

    def measured(fn, node):
        try:
            return fn(node, s)
        except Exception as exc:
            LOG.warning('probe failed node_id=%s class=%s', node_fingerprint(node), type(exc).__name__)
            return None

    with ThreadPoolExecutor(max_workers=s['probe_workers']) as pool:
        google = list(pool.map(lambda n: measured(measure, n), candidates))
        google_times = dict(zip([n['tag'] for n in candidates], google))
        google_ok = [n for n in candidates if google_times[n['tag']] is not None]
        downloads = list(pool.map(lambda n: measured(measure_download, n), google_ok))
    download_times = dict(zip([n['tag'] for n in google_ok], downloads))
    verified = []
    for node in candidates:
        tag = node['tag']
        LOG.debug('google tag=%s result=%s ms=%s', node_log_tag(node),
                  'ok' if google_times[tag] is not None else 'failed', google_times[tag])
        if google_times[tag] is None:
            reason = 'google_failed'
        elif download_times.get(tag) is None:
            reason = 'cachefly_failed'
        else:
            score = .6 * google_times[tag] + .4 * download_times[tag]
            verified.append((score, tag, node))
            reason = 'selected'
            LOG.debug('cachefly tag=%s result=ok ms=%s score_ms=%.3f',
                      node_log_tag(node), download_times[tag], score)
        region = region_of[tag]
        LOG.debug('decision region=%s tag=%s result=%s', region, node_log_tag(node), reason)
    verified.sort(key=lambda item: (item[0], item[1]))
    healthy = [n for _, _, n in verified]
    chosen = {'all': healthy, 'hk': [], 'sg': []}
    counts = {}
    for group, values in groups.items():
        tags = {n['tag'] for n in values}
        good = [n for n in healthy if n['tag'] in tags]
        if group in ('hk', 'sg'):
            chosen[group] = good[:s['top_k']]
        counts[group] = {'tested': len(values), 'healthy': len(good),
                         'retained': len(chosen[group]) if group in chosen else len(good)}
        (LOG.info if good else LOG.warning)('region %s: tested=%d verified=%d default_retained=%d',
                                           group, len(values), len(good), len(good))
    # SG routing is never replaced by another country, even if default remains usable.
    require(chosen['sg'] or 'singapore' not in features(s), 'singapore_unavailable')
    fallback = not chosen['hk']
    own_google = measured(measure, own) if own else None
    own_download = measured(measure_download, own) if own_google is not None else None
    own_healthy = own_download is not None
    LOG.debug('decision region=hk tag=%s result=%s google_ms=%s cachefly_ms=%s',
              node_log_tag(own) if own else 'disabled', 'selected' if own_healthy else 'failed', own_google, own_download)
    if own_healthy:
        chosen['all'] = healthy + [own]
        chosen['hk'].append(own)
    # Keep subscription-region counts disjoint from the independently probed own node.
    counts['own_hy2'] = {'tested': int(own is not None), 'healthy': int(own_healthy), 'retained': int(own_healthy)}
    counts['all'] = {'tested': len(candidates) + int(own is not None), 'healthy': len(chosen['all']),
                     'retained': len(chosen['all'])}
    require(chosen['all'] or 'proxy' not in features(s), 'proxy_unavailable')
    labels['hk-own-hy2'] = ('hk-own-hy2', '自建')
    # Region classification and probing use the original names; rename once after
    # selection, sharing the same node objects between selectors (no extra fields).
    kinds = {}
    chosen['countries'] = {}
    countries['hk-own-hy2'] = 'HK'
    for node in chosen['all']:
        chosen['countries'].setdefault(countries[node['tag']], []).append(node)
        name, kind = labels[node['tag']]
        node['tag'] = name
        kinds[kind or '未分类'] = kinds.get(kind or '未分类', 0) + 1
    return chosen, {'counts': counts, 'hk_fallback': fallback and own_healthy,
                    'own_hy2_healthy': own_healthy, 'display_types': kinds}

def node_endpoint(node):
    """One escaped, credential-free endpoint for local diagnostics."""
    return json.dumps(scrub(str(node.get('server', ''))), ensure_ascii=True)

