"""Dispatcher validation responsibilities."""
from .contracts import Invalid
import ipaddress
import re
import urllib.request


def require(ok, code):
    if not ok:
        raise Invalid(code)


def is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def domain(value):
    require(isinstance(value, str) and len(value) <= 253, "invalid_domain")
    require(bool(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value)), "invalid_domain")
    require(all(0 < len(x) <= 63 and not x.startswith('-') and not x.endswith('-') for x in value.split('.')), "invalid_domain")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return
    raise Invalid("domain_is_ip")


def validate_dns_hosts(hosts):
    """Validate private exact-name A/AAAA overrides without echoing values."""
    require(isinstance(hosts, dict) and len(hosts) <= 10000, 'dns_hosts_object')
    result = {}
    for name, values in hosts.items():
        require(isinstance(name, str), 'dns_hosts_domain')
        name = name.removesuffix('.').lower()
        try:
            domain(name)
        except Invalid:
            raise Invalid('dns_hosts_domain') from None
        require(name not in result, 'dns_hosts_duplicate')
        require(isinstance(values, list) and 1 <= len(values) <= 64, 'dns_hosts_addresses')
        addresses = []
        for value in values:
            require(isinstance(value, str) and '%' not in value, 'dns_hosts_ip')
            try:
                address = str(ipaddress.ip_address(value))
            except ValueError:
                raise Invalid('dns_hosts_ip') from None
            if address not in addresses:
                addresses.append(address)
        result[name] = addresses
    return result


def validate_rules(rules):
    required = {'ip_cidr', 'domain', 'domain_suffix'}
    require(isinstance(rules, dict) and required <= set(rules) <= required | {'domain_regex'}, 'rule_fields')
    for field, values in rules.items():
        require(isinstance(values, list) and len(values) <= 10000, 'rule_list')
        for v in values:
            if field == 'ip_cidr':
                ipaddress.ip_network(v, strict=False)
            elif field == 'domain_regex':
                require(isinstance(v, str) and 0 < len(v) <= 1024, 'invalid_domain_regex')
                try:
                    re.compile(v)
                except re.error:
                    raise Invalid('invalid_domain_regex') from None
            else:
                domain(v)


def validate_public_base_url(url):
    require(isinstance(url, str) and len(url) <= 512 and not any(c in url for c in '\\ ?#\r\n\t'),
            'invalid_public_base_url')
    try:
        parsed = urllib.parse.urlsplit(url)
        require(parsed.scheme == 'https' and parsed.hostname and parsed.port != 0 and
                parsed.username is None and parsed.password is None and
                not parsed.query and not parsed.fragment and
                re.fullmatch(r'(?:/[A-Za-z0-9._~-]+)*/?', parsed.path) and
                all(segment not in ('.', '..') for segment in parsed.path.split('/')),
                'invalid_public_base_url')
    except ValueError:
        raise Invalid('invalid_public_base_url') from None
    return url.rstrip('/')
