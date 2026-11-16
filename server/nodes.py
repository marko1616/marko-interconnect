"""Dispatcher nodes responsibilities."""
from .redaction import scrub
import hashlib
import json


def node_endpoint(node):
    """One escaped, credential-free endpoint for local diagnostics."""
    return json.dumps(scrub(str(node.get('server', ''))), ensure_ascii=True)


def node_fingerprint(node):
    """Stable short ID for a converted outbound; omit its mutable display tag."""
    payload = {key: value for key, value in node.items() if key != 'tag'}
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'),
                           ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(canonical).hexdigest()[:12]


def node_log_tag(node):
    """Keep the client-facing tag unchanged; annotate only its log representation."""
    return f"{node['tag']}@{node_fingerprint(node)}"
