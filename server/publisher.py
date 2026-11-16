"""Dispatcher publisher responsibilities."""
from .constants import BOOTSTRAP_DOH, LIMIT, LOG, SNAPSHOT_VERSION
from .contracts import Invalid, Fetcher, Converter, Probe, ProfileChecker
from .nodes import node_fingerprint
from .probes import bootstrap_dns, check_profile, probe, probe_cachefly
from .profiles import build_profile, client_contract, validate_profile_variants
from .redaction import scrub
from .selection import select
from .settings import device_settings, features, load_settings
from .storage import atomic_write, encode
from .subscriptions import collect_subscriptions, node_identity, subscription_sources
from .transport import convert, fetch
from .validation import require
from pathlib import Path
import copy
import hashlib
import json
import os
import re
import threading
import time


class Publisher:
    def __init__(self, settings, snapshot, fetcher: Fetcher=fetch, converter: Converter=convert, measure: Probe=probe,
                 checker: ProfileChecker=check_profile, clock=time.monotonic, measure_download=None):
        self.settings, self.snapshot = Path(settings), Path(snapshot)
        self.fetcher, self.converter, self.measure, self.checker = fetcher, converter, measure, checker
        self.lock = threading.Lock()
        self.data = None
        self.error = None
        self.stage = 'startup'
        self.updated = None
        self.summary = None
        self.clock = clock
        self.measure_download = measure_download
        self.source_cache_path = self.snapshot.with_name(self.snapshot.name + '.sources.json')
        self._source_cache = None
        self._source_attempts = {}
        self._startup_closed = False
        self._source_errors = set()
        self.source_status = []
        self.profile_contracts = {}
        self.refresh_lock = threading.Lock()
        self._probe_cache = {}
        self._probe_lock = threading.Lock()

    def cached_probe(self, target, fn, node, settings, force=False):
        # Use full endpoint/credential/transport identity, never a renamed tag.
        key = (target, node_identity(node), settings['probe_timeout_seconds'], BOOTSTRAP_DOH)
        interval = settings.get('probe_interval_seconds', settings['refresh_seconds'])
        with self._probe_lock:
            cached = self._probe_cache.get(key)
        if not force and cached is not None and self.clock() - cached[0] < interval:
            return cached[1]  # Negative results have the same bounded retry interval.
        try:
            result = fn(node, settings)
        except Exception as exc:
            LOG.warning('probe failed node_id=%s class=%s', node_fingerprint(node), type(exc).__name__)
            result = None
        with self._probe_lock:
            self._probe_cache[key] = (self.clock(), result)
        return result

    def load_source_cache(self):
        if self._source_cache is not None:
            return
        self._source_cache = {}
        try:
            path = self.source_cache_path
            st = path.stat()
            require(st.st_uid == os.getuid() and st.st_mode & 0o077 == 0 and st.st_size <= 64 * LIMIT,
                    'source_cache_permissions')
            data = json.loads(path.read_bytes())
            require(data.get('version') == 1 and isinstance(data.get('sources'), dict), 'source_cache_version')
            for key, entry in data['sources'].items():
                require(re.fullmatch(r'[a-f0-9]{64}', key) and set(entry) == {'nodes', 'fetched_at'}, 'source_cache_entry')
                require(isinstance(entry['nodes'], list) and entry['nodes'] and
                        type(entry['fetched_at']) is int, 'source_cache_entry')
                self.check_source_nodes(entry['nodes'])
            self._source_cache = data['sources']
        except FileNotFoundError:
            pass
        except Exception:
            LOG.warning('source cache rejected; a successful fetch is required')

    def check_source_nodes(self, nodes):
        require(isinstance(nodes, list) and nodes and len(nodes) <= 5000, 'subscription_empty_or_large')
        require(all(isinstance(n, dict) and isinstance(n.get('tag'), str) and n.get('tag')
                    and isinstance(n.get('type'), str) and n.get('type') not in ('selector', 'urltest', 'direct', 'block', 'dns')
                    for n in nodes), 'subscription_nodes')
        self.checker({'dns': {'servers': [bootstrap_dns()]}, 'outbounds': nodes,
                      'route': {'default_domain_resolver': 'bootstrap'}})

    @staticmethod
    def source_key(source):
        # Names and credentials bind a cache entry. Presentation and scheduling
        # changes must not force a closed startup feed to be fetched again.
        fields = ('name', 'subscription_url', 'subscription_user_agent', 'subscription_fetch_method')
        return hashlib.sha256(encode({k: source[k] for k in fields})).hexdigest()

    def source_nodes(self, source, force=False):
        self.load_source_cache()
        key = self.source_key(source)
        policy = source['update_policy']
        attempt = self._source_attempts.get(key)
        due = ((policy == 'startup' and not self._startup_closed and attempt is None) or
               (policy == 'poll' and (attempt is None or force or
                self.clock() - attempt >= source['interval_seconds'])))
        cached = self._source_cache.get(key)
        status = 'cached' if cached else 'pending_restart'
        if due:
            self._source_attempts[key] = self.clock()  # Failed attempts are rate-limited too.
            try:
                converted = self.converter(self.fetcher(source))
                self.check_source_nodes(converted)
                entry = {'nodes': converted, 'fetched_at': int(time.time())}
                updated = dict(self._source_cache, **{key: entry})
                atomic_write(self.source_cache_path, encode({'version': 1, 'sources': updated}))
                self._source_cache, cached = updated, entry
                self._source_errors.discard(key)
                status = 'ok'
            except Exception as exc:
                self._source_errors.add(key)
                LOG.warning('source refresh failed source=%s class=%s cached=%s',
                            source['name'], type(exc).__name__, cached is not None)
        if key in self._source_errors:
            status = 'stale' if cached else 'failed'
        report = {'source': source['name'], 'status': status, 'update_policy': policy,
                  'nodes': len(cached['nodes']) if cached else 0,
                  'fetched_at': cached['fetched_at'] if cached else None}
        self.source_status.append(report)
        require(cached is not None, 'source_unavailable')
        return copy.deepcopy(cached['nodes']), report

    def restore(self):
        try:
            s = load_settings(self.settings)
            obj = json.loads(self.snapshot.read_bytes())
            require(obj.get('version') == SNAPSHOT_VERSION, 'snapshot_version_changed')
            require(obj['fingerprint'] == hashlib.sha256(encode(s)).hexdigest(), 'snapshot_settings_changed')
            devices = device_settings(s)
            require(set(obj['profiles']) == set(devices), 'snapshot_devices_changed')
            for ident, profile in obj['profiles'].items():
                validate_profile_variants(profile, devices[ident], self.checker)
            self.profile_contracts = {ident: client_contract(st) for ident, st in devices.items()}
            with self.lock:
                self.data, self.updated, self.summary = {k: encode(v) for k, v in obj['profiles'].items()}, obj['updated'], obj['summary']
                self.source_status = copy.deepcopy(self.summary.get('sources', []))
                self.stage = 'restored'
                self.error = 'subscription_refresh_degraded' if any(r['status'] in ('failed', 'stale', 'pending_restart') for r in self.source_status) else None
        except Exception:
            pass  # Never serve an unvalidated or mismatched snapshot.

    def refresh(self, force_fetch=True, force_probe=True):
        # Startup-at-most-once also holds under concurrent refresh callers.
        with self.refresh_lock:
            try:
                return self._refresh(force_fetch, force_probe)
            finally:
                self._startup_closed = True

    def _refresh(self, force_fetch, force_probe):
        stage = 'settings'
        s = None
        try:
            s = load_settings(self.settings)
            devices = device_settings(s)
            shared = s['shared']
            stage = 'subscriptions'
            self.source_status = []
            needed = set().union(*(features(st) for st in devices.values()))
            selection_settings = dict(next(iter(devices.values())), features=sorted(needed))
            if needed & {'proxy', 'singapore'}:
                self.load_source_cache()
                active_keys = {self.source_key(src) for src in subscription_sources(shared)}
                self._source_cache = {k: v for k, v in self._source_cache.items() if k in active_keys}
                nodes, metadata, sources = collect_subscriptions(shared, self.fetcher, self.converter,
                    loader=lambda source: self.source_nodes(source, force_fetch))
                # Preserve the publication if every polling source failed; a startup
                # source's successful cache remains a usable catalog across restarts.
                require(not sources or any(r['status'] in ('ok', 'cached') or r.get('update_policy') == 'startup'
                            for r in sources), 'all_subscriptions_failed')
                identities = {node_identity(n) for n in nodes}
                if shared['own_hy2'] is not None:
                    identities.add(node_identity(dict(shared['own_hy2'], type='hysteria2')))
                with self._probe_lock:
                    self._probe_cache = {k: v for k, v in self._probe_cache.items() if k[1] in identities}
                stage = 'select'
                chosen, summary = select(nodes, selection_settings,
                    lambda n, st: self.cached_probe('google', self.measure, n, st, force_probe), self.checker,
                    measure_download=lambda n, st: self.cached_probe('cachefly', self.measure_download or
                        (probe_cachefly if self.measure is probe else self.measure), n, st, force_probe),
                    metadata=metadata)
            else:
                chosen = {'all': [], 'hk': [], 'sg': []}
                summary = {'counts': {g: {'tested': 0, 'healthy': 0, 'retained': 0}
                                      for g in ('hk', 'sg', 'other', 'own_hy2', 'all')},
                           'hk_fallback': False, 'own_hy2_healthy': False, 'display_types': {}}
                sources = []
            summary['sources'] = sources
            summary['probe_interval_seconds'] = shared.get('probe_interval_seconds', shared['refresh_seconds'])
            stage = 'check'
            profiles = {ident: build_profile(settings, chosen) for ident, settings in devices.items()}
            for ident, profile in profiles.items():
                validate_profile_variants(profile, devices[ident], self.checker)
            stage = 'publish'
            updated = int(time.time())
            snapshot = {'version': SNAPSHOT_VERSION, 'fingerprint': hashlib.sha256(encode(s)).hexdigest(), 'profiles': profiles,
                        'updated': updated, 'summary': summary}
            atomic_write(self.snapshot, encode(snapshot))
            with self.lock:
                self.data, self.updated, self.summary = {k: encode(v) for k, v in profiles.items()}, updated, summary
                self.profile_contracts = {ident: client_contract(st) for ident, st in devices.items()}
                self.error = 'subscription_refresh_degraded' if any(r['status'] in ('failed', 'stale', 'pending_restart') for r in self.source_status) else None
                self.stage = 'ready'
            counts = summary['counts']
            LOG.info('published hk_retained=%s hk_tested=%s sg_retained=%s sg_tested=%s fallback=%s own_hy2_healthy=%s',
                     counts['hk']['retained'], counts['hk']['tested'],
                     counts['sg']['retained'], counts['sg']['tested'], summary['hk_fallback'], summary['own_hy2_healthy'])
            return True
        except Exception as exc:
            code = str(exc) if isinstance(exc, Invalid) else 'operation_failed'
            detail = '' if isinstance(exc, Invalid) else ' | ' + type(exc).__name__ + ': ' + scrub(str(exc), s)
            LOG.error('refresh failed stage=%s error=%s%s', stage, code, detail)
            with self.lock:
                # Only the static code is exposed through the API.
                self.error = code
                self.stage = stage
            return False

    def status(self):
        with self.lock:
            return {'ready': self.data is not None, 'stale': self.error is not None,
                    'last_success': self.updated, 'stage': self.stage, 'error': self.error,
                    'selection': self.summary, 'sources': copy.deepcopy(self.source_status)}

    def loop(self, stop):
        while not stop.is_set():
            self.refresh(force_fetch=False, force_probe=False)
            try:
                shared = load_settings(self.settings)['shared']
                interval = min([shared.get('probe_interval_seconds', shared['refresh_seconds'])] +
                               [src['interval_seconds'] for src in subscription_sources(shared)
                                if src['update_policy'] == 'poll'])
            except Exception:
                interval = 30
            stop.wait(interval)
