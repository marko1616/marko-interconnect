"""Stable client revision encoding shared with the Rust bundle contract."""
import hashlib
import json


def revision(profile, policy):
    payload = json.dumps({'profile': profile, 'policy': policy}, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()
