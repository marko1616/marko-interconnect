"""Standalone IPython export: %run /path/to/export_redacted_settings.py

Run with the repository as cwd. No network, server imports, original-file writes,
credential hashes, or reverse mapping. Output is design-only, not deployable.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

LIMIT = 8 * 1024 * 1024


class ExportError(Exception):
    """Fixed reason codes only: never reflect input values or OS exception text."""


def enum(*values):
    return ('enum', frozenset(values))


def number(lo, hi):
    return ('number', lo, hi)


RULES = dict(domain='list:domain', domain_suffix='list:domain',
             domain_regex='list:pattern', ip_cidr='list:ip')
NODE_TYPES = enum('socks', 'http', 'shadowsocks', 'vmess', 'vless', 'trojan',
                  'hysteria', 'hysteria2', 'tuic', 'anytls')
SCHEMAS = {
    'root': dict(shared='object:shared', devices='list:device', services='map:service',
                 public_base_url='url'),
    'shared': dict(subscription_url='url', subscription_user_agent='text',
        subscriptions='list:source', rename_rules='list:rename',
        top_k=number(1, 50), refresh_seconds=number(30, 86400),
        probe_timeout_seconds=number(2, 30), probe_workers=number(1, 8),
        max_candidates=number(2, 5000), probe_interval_seconds=number(30, 86400),
        hk_pattern='pattern', sg_pattern='pattern', direct='object:rules',
        singapore='object:rules', dns_hosts='hosts', own_hy2='object:node',
        manual_nodes='list:uri', proxy_chains='map:chain',
        country_selectors='object:country'),
    'device': dict(id='ref:device', api_key='secret', services='list:ref:service',
        mode=enum('global', 'blacklist', 'whitelist'), ingress=enum('mixed', 'tun', 'both'),
        platform=enum('linux', 'windows', 'android'), wireguard='object:wireguard',
        application_rules='list:app', destination_rules='list:destination'),
    'service': dict(type=enum('proxy', 'singapore', 'dns', 'direct', 'wireguard'),
                    rules='object:rules', hosts='hosts'),
    'source': dict(name='ref:source', url='url', user_agent='text',
        fetch_method=enum('curl', 'urllib'), update_policy=enum('poll', 'startup'),
        interval_seconds=number(30, 86400), rename_rules='list:rename'),
    'rename': dict(pattern='pattern', replacement='text', capture_defaults='opaque'),
    'country': dict(format=enum('alpha2', 'alpha3', 'numeric')),
    'rules': RULES,
    'destination': dict(match='object:rules', route='route'),
    'app': dict(id='ref:rule', package_name='list:app_identity',
        process_name='list:app_identity', process_path='list:app_identity',
        route='route', force_proxy_chain='bool'),
    'chain': dict(hops='list:node'),
    'wireguard': dict(address='ip', private_key='secret', peer_public_key='secret',
        endpoint='endpoint', port=number(1, 65535), mtu=number(1280, 1420),
        system='bool', name='ref:interface'),
    'node': dict(type=NODE_TYPES, tag='ref:node', server='endpoint',
        server_port=number(1, 65535), password='secret', username='secret',
        uuid='secret', token='secret', method='text', tls='object:tls',
        transport='object:transport', version=enum('4', '4a', '5'),
        alter_id=number(0, 65535), flow='text', network=enum('tcp', 'udp'),
        udp_over_tcp='bool'),
    'tls': dict(enabled='bool', server_name='domain', insecure='bool',
        alpn='list:text', certificate='secret', certificate_path='text',
        key='secret', key_path='text', utls='object:utls', reality='object:reality'),
    'utls': dict(enabled='bool', fingerprint='text'),
    'reality': dict(enabled='bool', public_key='secret', short_id='secret'),
    'transport': dict(type=enum('http', 'ws', 'quic', 'grpc', 'httpupgrade'),
        path='text', host='list:domain', headers='opaque', service_name='text'),
}


class Redactor:
    def __init__(self):
        self.aliases = {}
        self.counts = {}

    def alias(self, kind, value):
        # Sequential labels, not hashes: low-entropy originals cannot be guessed
        # by hashing a dictionary. The in-memory reverse mapping is never saved.
        identity = (kind, json.dumps(value, sort_keys=True, ensure_ascii=True))
        if identity not in self.aliases:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.aliases[identity] = f'{kind.upper()}_{self.counts[kind]:04d}'
        return self.aliases[identity]

    def opaque(self, value):
        if isinstance(value, dict):
            return {self.alias('unknown_field', k): self.opaque(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.opaque(v) for v in value]
        if value is None:
            return None
        return self.alias('hidden', value)

    def object(self, value, context):
        if not isinstance(value, dict):
            return self.opaque(value)
        schema = SCHEMAS[context]
        return {k if k in schema else self.alias('unknown_field', k):
                self.value(v, schema[k]) if k in schema else self.opaque(v)
                for k, v in value.items()}

    def value(self, value, spec):
        if value is None:
            return None
        if isinstance(spec, tuple):
            if spec[0] == 'enum' and isinstance(value, str) and value in spec[1]:
                return value
            if spec[0] == 'number' and type(value) is int and spec[1] <= value <= spec[2]:
                return value
            return self.opaque(value)
        if spec in SCHEMAS:
            return self.object(value, spec)
        if spec == 'bool':
            return value if type(value) is bool else self.opaque(value)
        if spec.startswith('object:'):
            return self.object(value, spec[7:])
        if spec.startswith('list:'):
            return [self.value(v, spec[5:]) for v in value] if isinstance(value, list) else self.opaque(value)
        if spec.startswith('map:'):
            kind = spec[4:]
            return {self.alias(kind, k): self.object(v, kind) for k, v in value.items()} if isinstance(value, dict) else self.opaque(value)
        if spec == 'hosts':
            return {self.value(k, 'domain'): self.value(v, 'list:ip') for k, v in value.items()} if isinstance(value, dict) else self.opaque(value)
        if spec == 'opaque' or not isinstance(value, str):
            return self.opaque(value)
        if value == '':
            return ''
        if spec.startswith('ref:'):
            return self.alias(spec[4:], value)
        if spec == 'route':
            if value in ('direct', 'reject', 'proxy', 'sg'):
                return value
            if re.fullmatch(r'country:(?:[A-Za-z]{2,3}|[0-9]{3})', value):
                return value
            if value.startswith('chain:'):
                return 'chain:' + self.alias('chain', value[6:])
            return self.alias('route', value)
        if spec == 'domain':
            # Preserve exact/suffix relations without retaining even the real TLD.
            if re.fullmatch(r'[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?', value):
                return '.'.join(self.alias('label', p.lower()).lower()
                                for p in value.rstrip('.').split('.')) + '.invalid'
            return self.alias('domain', value).lower() + '.invalid'
        if spec in ('ip', 'endpoint'):
            try:
                address = ipaddress.ip_interface(value)
                return dict(redacted=self.alias('ip', str(address)), family=address.version,
                            prefixlen=address.network.prefixlen)
            except ValueError:
                return self.value(value, 'domain') if spec == 'endpoint' else self.alias('ip', value)
        if spec == 'uri':
            scheme = value.split('://', 1)[0].lower()
            allowed = {'vmess', 'vless', 'trojan', 'hysteria2', 'hysteria', 'tuic', 'anytls', 'ss', 'socks', 'http'}
            return dict(scheme=scheme if scheme in allowed else 'unknown',
                        redacted=self.alias('uri', value))
        return self.alias(spec, value)


def redact(root):
    if not isinstance(root, dict) or not isinstance(root.get('shared'), dict) or not isinstance(root.get('devices'), list):
        raise ExportError('unsupported_root_shape')
    redactor = Redactor()
    clean = redactor.object(root, 'root')
    return {'_export': {'version': 1, 'purpose': 'design-review-only', 'deployable': False,
        'notes': ['No original free-text values, secret hashes or reverse map are exported.',
                  'Known enums, bounded numeric options, booleans, list order and reference equality remain.',
                  'ASCII domain exact/suffix relations remain after label replacement; casing/trailing dots normalize.',
                  'Regex semantics, IP subnet containment and process-path relations are not preserved.',
                  'Topology, counts, protocols and country targets remain visible. Review before sharing.'],
        'aliases': redactor.counts}, 'settings': clean}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ExportError('duplicate_json_key')
        result[key] = value
    return result


def reject_constant(_value):
    raise ExportError('non_finite_json')


def export_settings(source='private-config/settings.json', output=None):
    source = Path(source).expanduser().absolute()
    output = Path(output).expanduser().absolute() if output is not None else source.with_name('settings.redacted.json')
    # Do not resolve away symlinks; do not follow them even for the input.
    if any(p.is_symlink() for p in (source, *source.parents, output, *output.parents)):
        raise ExportError('symlink_not_allowed')
    if source == output:
        raise ExportError('source_is_output')
    descriptor = os.open(source, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT:
            raise ExportError('regular_bounded_source_required')
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ExportError('source_too_large')
    root = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    payload = (json.dumps(redact(root), ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode()
    # Exclusive create protects originals, existing exports, hardlinks and symlinks.
    # Source is already closed and the whole sanitized payload is ready before writing.
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description='Export a design-only anonymized settings copy; never overwrite.')
    parser.add_argument('--source', default='private-config/settings.json')
    parser.add_argument('--output')
    args = parser.parse_args(argv)
    try:
        export_settings(args.source, args.output)
    except ExportError as error:
        print('Export stopped: ' + str(error))
        return 1
    except FileExistsError:
        print('Export stopped: output already exists; choose a different --output filename.')
        return 1
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        print('Export stopped: invalid JSON or filesystem failure; no input details printed.')
        return 1
    print('Export complete: settings.redacted.json beside source (or the chosen --output).')
    print('Review it, then share ONLY that file. It is NOT a deployable configuration.')
    return 0


if __name__ == '__main__':
    # IPython %run handles this normally; no traceback includes configuration values.
    raise SystemExit(main())
