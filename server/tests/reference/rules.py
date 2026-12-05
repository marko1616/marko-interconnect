"""Policy rules."""
from server.policy.constants import MATCHERS
import copy


def ordered_rules(settings):
    # Mandatory constraints cannot be bypassed by a weaker rule earlier in the list.
    rules = sorted(settings.get('application_rules', []), key=lambda r: not r['force_proxy_chain'])
    # Destination fields are alternatives (OR), not a conjunction.
    for rule in settings.get('destination_rules', []):
        rules.extend({key: values, 'route': rule['route']} for key, values in rule['match'].items() if values)
    return rules


def match(rule):
    return {k: copy.deepcopy(rule[k]) for k in (*MATCHERS, 'domain', 'domain_suffix', 'domain_regex', 'ip_cidr') if k in rule}
