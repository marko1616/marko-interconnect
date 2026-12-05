"""Legacy WireGuard input validation."""
from .constants import OVERLAY
from .validation import domain, require
import base64
import ipaddress
import re


def validate_wireguard(w, platform):
    required = {'address', 'private_key', 'peer_public_key', 'endpoint', 'port', 'mtu'}
    require(isinstance(w, dict) and required <= set(w) <= required | {'system', 'name'},
            'wireguard_fields')
    system = w.get('system', False)
    require(type(system) is bool, 'wireguard_system_boolean')
    require(not system or platform in ('linux', 'windows'), 'wireguard_system_platform')
    require('name' not in w or system, 'wireguard_name_requires_system')
    if system:
        name = w.get('name', 'wg0')
        require(isinstance(name, str) and bool(re.fullmatch(r'[A-Za-z0-9_-]{1,15}', name))
                and name.casefold() not in ('lo', 'tun0'), 'wireguard_interface_name')
    address = ipaddress.ip_interface(w['address'])
    overlay = ipaddress.ip_network(OVERLAY)
    require(address.version == 4 and address.ip in overlay and address.network.prefixlen == 32,
            'wireguard_address_must_be_host_32')
    require(not system or address.ip not in (overlay.network_address, overlay.broadcast_address),
            'wireguard_system_host_address')
    # Keep the device identity canonical; only the OS interface gets a subnet mask.
    w['address'] = str(address)
    for key in ('private_key', 'peer_public_key'):
        require(len(base64.b64decode(w[key], validate=True)) == 32, 'wireguard_key')
    try:
        endpoint = ipaddress.ip_address(w['endpoint'])
    except ValueError:
        domain(w['endpoint'])
    else:
        require(endpoint.version == 6 and endpoint.is_global, 'wireguard_public_ipv6_required')
    require(type(w['port']) is int and 1 <= w['port'] <= 65535, 'wireguard_port')
    require(type(w['mtu']) is int and 1280 <= w['mtu'] <= 1420, 'wireguard_mtu')
