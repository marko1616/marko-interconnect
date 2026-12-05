"""Policy queries."""
from server.validation import require
from server.policy.constants import MATCHERS
from .rules import ordered_rules
import copy
import hashlib
import json


def policy_document(settings):
    rules = [r for r in ordered_rules(settings) if 'id' in r]
    used = sorted({r['route'][6:] for r in rules if r['route'].startswith('chain:')})
    return {'version': 1, 'platform': settings.get('platform'),
            'enforcement_scope': 'sing-box-routing', 'host_kill_switch': False,
            'match_semantics': 'exact; forced rules first; then first match; values are OR',
            'application_rules': copy.deepcopy(rules),
            'destination_rules': copy.deepcopy(settings.get('destination_rules', [])),
            'country_selectors': copy.deepcopy(settings.get('country_selectors', {'format': 'alpha3'})),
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
