"""Sample subscriptions, naming rules and synthetic catalog snapshots."""

import json
import time

from server.catalog import CatalogService
from server.tests.fixtures import ROOT
from server.tests.fixtures.config import nodes, settings


def multi_settings():
    s = settings()
    s.pop('subscription_url')
    s.pop('subscription_user_agent')
    s['subscriptions'] = [
        {'name': 'first', 'url': 'https://first.example.invalid/private-token'},
        {'name': 'second', 'url': 'https://second.example.invalid/private-token'}]
    return s


def documented_rules():
    example = json.loads((ROOT / 'docs/subscriptions.example.json').read_text())
    return tuple(source['rename_rules'] for source in example['subscriptions'])


def catalog(model, values=None):
    return CatalogService(
        lambda *_: 1, lambda *_: 1, lambda _: None, time.monotonic
    ).build(model, (nodes() if values is None else values, {}, {}, []))
