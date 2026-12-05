"""Offline country identity and selector naming; never infer from an IP or city."""
import json
import re
from pathlib import Path
from .validation import require

ROWS = json.loads((Path(__file__).parent / 'data/countries.json').read_text())
BY_CODE = {r[k].upper(): r for r in ROWS for k in ('alpha_2', 'alpha_3', 'numeric')}
# Subscription colloquialisms, including names visible in the supplied screenshot.
ALIASES = {
    'HK': ['香港'], 'MO': ['澳门', '澳門'], 'TW': ['台湾', '台灣'],
    'US': ['美国', '美國'], 'GB': ['英国', '英國', 'UK'], 'KR': ['韩国', '韓國'],
    'KP': ['朝鲜'], 'RU': ['俄罗斯'], 'VN': ['越南'], 'LA': ['老挝'],
    'IR': ['伊朗'], 'SY': ['叙利亚'], 'BO': ['玻利维亚'], 'VE': ['委内瑞拉'],
    'TZ': ['坦桑尼亚'], 'MD': ['摩尔多瓦'], 'CZ': ['捷克'], 'BN': ['文莱'],
    'ID': ['印尼'], 'AE': ['阿联酋'], 'BA': ['波黑共和国', '波黑'],
    'PF': ['法属波利尼西亚'], 'GF': ['法属圭亚那'],
    'RE': ['法属留尼汪'], 'CG': ['刚果（布）', '刚果(布)'],
    'CD': ['刚果（金）', '刚果(金)'], 'MK': ['北马其顿'], 'TR': ['土耳其'],
}
_PATTERNS = []
for row in ROWS:
    names = set(row['names'] + ALIASES.get(row['alpha_2'], []))
    names.update([row['alpha_2'], row['alpha_3']])
    names.add(''.join(chr(127397 + ord(c)) for c in row['alpha_2']))
    for name in names:
        # ASCII words/codes must be separate tokens, never AU in AWS or IN in login.
        escaped = re.escape(name)
        pattern = r'(?<![A-Za-z0-9])' + escaped + r'(?![A-Za-z0-9])' if name.isascii() else escaped
        _PATTERNS.append((re.compile(pattern, re.I), row['alpha_2']))


def classify(name):
    numeric = re.findall(r'(?i)(?:ISO|GB/T|GB)[: -]([0-9]{3})(?![0-9])', name)
    hits = [(m.start(), m.end(), code) for p, code in _PATTERNS for m in p.finditer(name)]
    # Longest containing name wins: Guinea inside Equatorial Guinea is not a conflict.
    codes = {c for a, b, c in hits if not any(x <= a and b <= y and (x < a or b < y)
                                                for x, y, _ in hits)}
    codes.update(BY_CODE[n]['alpha_2'] for n in numeric if n in BY_CODE)
    return next(iter(codes)) if len(codes) == 1 else 'ukn'


def options(settings):
    value = settings.get('country_selectors', {'format': 'alpha3'})
    require(isinstance(value, dict) and set(value) == {'format'} and
            value['format'] in ('alpha2', 'alpha3', 'numeric'), 'country_selector_options')
    return value


def country_tag(code, settings):
    if code == 'ukn':
        return 'ukn'
    key = {'alpha2': 'alpha_2', 'alpha3': 'alpha_3', 'numeric': 'numeric'}[options(settings)['format']]
    return 'country-' + BY_CODE[code.upper()][key]


def valid_target(target):
    return isinstance(target, str) and target.startswith('country:') and (
        target[8:] == 'ukn' or target[8:].upper() in BY_CODE)


def target_tag(target, settings):
    return country_tag(target[8:], settings) if valid_target(target) else target


def reserved_tags():
    return {'ukn'} | {'country-' + r[k] for r in ROWS for k in ('alpha_2', 'alpha_3', 'numeric')}
