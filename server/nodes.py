"""Dispatcher nodes responsibilities."""

import hashlib
import json


def node_fingerprint(node):
    """Stable short ID for a converted outbound; omit its mutable display tag."""
    return node_identity(node)[:12]


def node_identity(node):
    payload = {k: v for k, v in node.items() if k != "tag"}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def node_log_tag(node):
    """Keep the client-facing tag unchanged; annotate only its log representation."""
    return f"{node['tag']}@{node_fingerprint(node)}"
