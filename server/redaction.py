"""Dispatcher redaction responsibilities."""
from .constants import SECRETS


def walk(value):
    if isinstance(value, dict):
        for v in value.values():
            yield from walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v)
    else:
        yield value


def register_secrets(settings):
    """Remember values that must never appear in a log line."""
    if not isinstance(settings, dict):
        return
    values = [settings.get('subscription_url'), settings.get('api_key')]
    for source in settings.get('subscriptions', []):
        if isinstance(source, dict):
            values.append(source.get('url'))
    for device in settings.get('devices', []):
        if isinstance(device, dict):
            values.append(device.get('api_key'))
            wg = device.get('wireguard')
            if isinstance(wg, dict):
                values.append(wg.get('private_key'))
    if isinstance(settings.get('shared'), dict):
        register_secrets(settings['shared'])
    hy2 = settings.get('own_hy2')
    if isinstance(hy2, dict):
        values.append(hy2.get('password'))
    for entry in settings.get('manual_nodes') or []:
        if isinstance(entry, str) and '://' in entry:
            rest = entry.split('://', 1)[1]
            if '@' in rest:
                values.append(rest.split('@', 1)[0])
    for value in walk(settings.get('proxy_chains', {})):
        if isinstance(value, str) and len(value) >= 4:
            SECRETS.add(value)
    for value in values:
        if isinstance(value, str) and len(value) >= 8:
            SECRETS.add(value)


def scrub(text, settings=None):
    """Redact the subscription URL, keys and credentials before logging."""
    text = str(text)
    values = set(SECRETS)
    if isinstance(settings, dict):
        values.update(v for v in (settings.get('subscription_url'), settings.get('api_key')) if v)
    for value in values:
        text = text.replace(str(value), '<redacted>')
    return text
