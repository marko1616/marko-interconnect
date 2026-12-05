"""Frozen v1 endpoint oracle; excluded from the runtime image."""
import ipaddress
from server.constants import OVERLAY

def build_endpoint(w):
    system = w.get('system', False)
    address = ipaddress.ip_interface(w['address'])
    if system:
        # A /32 permits local bind but supplies no on-link return route to peers.
        address = ipaddress.ip_interface(f'{address.ip}/{ipaddress.ip_network(OVERLAY).prefixlen}')
    endpoint = {
        'type': 'wireguard', 'tag': 'wg-ipv6', 'system': system,
        'address': [str(address)], 'private_key': w['private_key'], 'mtu': w['mtu'],
        'domain_resolver': {'server': 'bootstrap', 'strategy': 'ipv6_only'},
        'peers': [{'address': w['endpoint'], 'port': w['port'],
                   'public_key': w['peer_public_key'], 'allowed_ips': [OVERLAY],
                   'persistent_keepalive_interval': 25}],
    }
    if system:
        endpoint['name'] = w.get('name', 'wg0')
    return endpoint
