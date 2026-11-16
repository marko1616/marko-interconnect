"""Policy rules."""
from .constants import MATCHERS
import copy


def ordered_rules(settings):
    # Mandatory constraints cannot be bypassed by a weaker rule earlier in the list.
    return sorted(settings.get('application_rules', []), key=lambda r: not r['force_proxy_chain'])


def match(rule):
    return {k: copy.deepcopy(rule[k]) for k in MATCHERS if k in rule}
