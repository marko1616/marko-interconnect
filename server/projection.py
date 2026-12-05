"""Validated request options only; no routing compilation."""

import re
import ipaddress
import urllib.parse
from .contracts import Invalid
from .validation import require, validate_public_base_url


def proxy_options(query):
    """Validate subscription URL options without ever reflecting supplied values."""
    require(
        set(query) <= {"key", "port", "user", "password", "listen"},
        "invalid_query_parameter",
    )
    require(
        all(len(values) == 1 for values in query.values()), "duplicate_query_parameter"
    )
    port = query.get("port", ["10808"])[0]
    require(
        bool(re.fullmatch(r"[0-9]{1,5}", port)) and 1 <= int(port) <= 65535,
        "invalid_proxy_port",
    )
    listen = query.get("listen", ["127.0.0.1"])[0]
    try:
        ipaddress.ip_address(listen)
    except ValueError:
        raise Invalid("invalid_proxy_listen") from None
    user, password = query.get("user", [""])[0], query.get("password", [""])[0]
    require(bool(user) == bool(password), "proxy_credentials_pair_required")
    require(
        len(user) <= 128
        and len(password) <= 256
        and not any(ord(c) < 33 or ord(c) == 127 for c in user + password),
        "invalid_proxy_credentials",
    )
    inbound = {
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen,
        "listen_port": int(port),
    }
    if user:
        inbound["users"] = [{"username": user, "password": password}]
    return inbound


def foreign_rule_url(host, key, public_base_url=None):
    """Use the configured public base, falling back to the subscription host."""
    if public_base_url is not None:
        return (
            validate_public_base_url(public_base_url)
            + "/api/rules/geoip-foreign.srs?"
            + urllib.parse.urlencode({"key": key})
        )
    require(
        isinstance(host, str)
        and len(host) <= 253
        and not any(c in host for c in "/?#@\\\r\n\t "),
        "invalid_request_host",
    )
    try:
        parsed = urllib.parse.urlsplit("//" + host)
        require(
            parsed.hostname
            and parsed.netloc == host
            and (parsed.port is None or 1 <= parsed.port <= 65535),
            "invalid_request_host",
        )
    except ValueError:
        raise Invalid("invalid_request_host") from None
    scheme = "http" if parsed.hostname in ("localhost", "127.0.0.1", "::1") else "https"
    return f"{scheme}://{host}/api/rules/geoip-foreign.srs?" + urllib.parse.urlencode(
        {"key": key}
    )
