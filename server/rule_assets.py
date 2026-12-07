"""Background-only cache for pinned-core expansion of public rule assets."""

import hashlib
import json
from pathlib import Path
import tempfile
import time
import urllib.request

from .configuration import REMOTE_SETS
from .constants import CORE, FOREIGN_RULE_PATH, LIMIT, LOG
from .contracts import Invalid
from .storage import atomic_write
from .transport import checked
from .v1_projection import MATCH_FIELDS
from .validation import require

MAX_AGE = 7 * 86400


def decode_rules(raw):
    doc = json.loads(raw)
    require(doc.get("version") in (1, 2, 3, 4, 5), "v1_srs_version")
    rules = doc.get("rules")
    require(isinstance(rules, list) and rules, "v1_srs_empty")
    atoms = []
    for rule in rules:
        require(isinstance(rule, dict) and set(rule) <= MATCH_FIELDS, "v1_srs_match")
        fields = {k: v for k, v in rule.items() if k != "invert"}
        require(
            fields
            and all(
                isinstance(v, list) and v and all(isinstance(s, str) and s for s in v)
                for v in fields.values()
            ),
            "v1_srs_field",
        )
        require(type(rule.get("invert", False)) is bool, "v1_srs_invert")
        # The supported default-rule keys are all in sing-box's destination
        # address OR group. Inversion negates that group, not each alternative.
        require(
            set(fields)
            <= {"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"},
            "v1_srs_match",
        )
        if rule.get("invert"):
            require(len(fields) == 1, "v1_srs_complex_invert")
            atoms.append(rule)
        else:
            atoms.extend({k: v} for k, v in fields.items())
    return atoms


def fetch_public(url):
    with urllib.request.urlopen(url, timeout=15) as response:
        require(response.url.startswith("https://"), "v1_srs_redirect")
        return response.read(LIMIT + 1)


class RuleAssets:
    def __init__(self, directory, fetcher=fetch_public, core=CORE):
        self.directory = Path(directory)
        self.fetcher = fetcher
        self.core = core
        self.memo = {}

    def read(self, name):
        require(name in REMOTE_SETS, "v1_srs_unknown")
        self.directory.mkdir(mode=0o700, exist_ok=True)
        url = REMOTE_SETS[name]
        if not url:
            raw = FOREIGN_RULE_PATH.read_bytes()
            checksum = hashlib.sha256(raw).hexdigest()
            path = self.directory / f"{name}-{checksum}.json"
            key = path
        else:
            path = self.directory / f"{name}.json"
            key = path
        previous = self.memo.get(key)
        now = time.monotonic()
        if previous and now < previous[0]:
            return previous[1]
        stale = None
        if path.is_file():
            try:
                require(path.stat().st_size <= LIMIT, "v1_srs_output_size")
                stale = decode_rules(path.read_bytes())
                remaining = MAX_AGE - (time.time() - path.stat().st_mtime)
                if not url or remaining > 0:
                    self.memo[key] = (
                        now + (MAX_AGE if not url else min(MAX_AGE, remaining)),
                        stale,
                    )
                    return stale
            except (Invalid, OSError, ValueError, AttributeError):
                pass
        try:
            if url:
                raw = self.fetcher(url)
            require(0 < len(raw) <= LIMIT, "v1_srs_input_size")
            with tempfile.TemporaryDirectory(dir=self.directory) as tmp:
                source, output = Path(tmp) / "rule.srs", Path(tmp) / "rule.json"
                source.write_bytes(raw)
                checked(
                    [self.core, "rule-set", "decompile", "-o", str(output), str(source)]
                )
                require(output.stat().st_size <= LIMIT, "v1_srs_output_size")
                decoded = output.read_bytes()
                rules = decode_rules(decoded)
            atomic_write(path, decoded)
            self.memo[key] = (now + MAX_AGE, rules)
            return rules
        except Exception:
            if stale is None:
                raise Invalid("v1_srs_unavailable") from None
            LOG.warning("v1 public rule refresh failed; using cached %s", name)
            self.memo[key] = (now + 300, stale)
            return stale
