"""Dispatcher constants responsibilities."""
from pathlib import Path
import logging
import os
import re


CORE = os.environ.get("SING_BOX", "/usr/local/bin/sing-box")


CONVERTER = os.environ.get("SING_BOX_SUB", "/usr/local/bin/sing-box-sub")


PROBE_URL = "https://www.google.com/generate_204"


CACHEFLY_URL = "https://cachefly.cachefly.net/1mb.test"


CACHEFLY_BYTES = 131072


CACHEFLY_SHA256 = "fa43239bcee7b97ca62f007cc68487560a39e19f74f3dde7486db3f98df8e471"


BOOTSTRAP_DOH = os.environ.get('SINGBOX_BOOTSTRAP_DOH', 'https://223.5.5.5/dns-query')


OVERLAY = "10.77.0.0/24"


CONFIG_PATHS = {f'/api/config-{mode}-{scope}': (mode, scope == 'full')
                for mode in ('global', 'blacklist', 'whitelist')
                for scope in ('full', 'proxyonly')}


GEOIP_CN_URL = 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs'


GEOSITE_CN_URL = 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs'


GEOSITE_FOREIGN_URL = 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs'


FOREIGN_RULE_PATH = Path(__file__).resolve().parent / 'data/geoip-foreign.srs'


LIMIT = 8 * 1024 * 1024


LOG = logging.getLogger('marko-interconnect-dispatcher')


LOG_LEVELS = {'DEBUG': logging.DEBUG, 'INFO': logging.INFO,
              'WARNING': logging.WARNING, 'ERROR': logging.ERROR}


SECRETS = set()


SETTINGS_PATH = os.environ.get('SINGBOX_SETTINGS', '/config/settings.json')


SNAPSHOT_PATH = os.environ.get('SINGBOX_SNAPSHOT', '/state/snapshot.json')


SNAPSHOT_VERSION = 4


MANUAL_SCHEMES = ("vmess://", "vless://", "trojan://", "hysteria2://", "hysteria://",
                  "tuic://", "anytls://", "ss://", "socks://", "http://")


CATALOG_OPTIONS = {'subscriptions', 'rename_rules', 'probe_interval_seconds'}


RENAME_TOKEN = re.compile(r'\$(index|[1-9][0-9]?(?![0-9])|\$)')
