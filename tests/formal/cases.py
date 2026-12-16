"""Synthetic sources, projection and lossless adapters for the tested alphabet."""

import json
import random
from types import SimpleNamespace

from server.configuration import bind_devices
from server.model import ConfigModel
from server.v1_projection import project_forward

FIELDS = dict(
    domain="domains",
    domain_suffix="suffixes",
    ip_cidr="ips",
    process_name="names",
    process_path="paths",
)
DNS = dict(
    hosts={},
    bootstrap=dict(server="192.0.2.1", path="/dns-query"),
    upstream=dict(server="192.0.2.2", path="/dns-query"),
)
DOMAINS = ["a.example", "web.example", "wrongexample", "x.test"]
IPS = ["203.0.113.9", "192.0.2.99", "198.51.100.7"]
PROCS = ["app.exe", "browser.exe"]


def atom(a):
    if (
        set(a) - FIELDS.keys() - {"invert"}
        or a.get("domain_regex")
        or a.get("domain_keyword")
    ):
        raise ValueError("unsupported predicate")
    return dict(
        {v: a.get(k, []) for k, v in FIELDS.items()}, invert=a.get("invert", False)
    )


def action(x):
    if x in ("direct", "reject"):
        return x
    if set(x) == {"group"}:
        return x["group"]
    raise ValueError(f"unsupported action {x}")


def member(x):
    if set(x) == {"node"}:
        return x["node"]
    if set(x) == {"group"}:
        return "@" + x["group"]
    raise ValueError(f"unsupported member {x}")


def table(d):
    return [[k, member(v)] for k, v in d.items()]


def target(k):
    return {"kind": k} if k in ("direct", "reject") else {"kind": "selector", "name": k}


def matcher(r):
    options = dict(
        domain=DOMAINS,
        domain_suffix=["example", "test", "a.example"],
        process_name=PROCS,
        process_path=["C:\\bin\\" + p for p in PROCS],
        ip_cidr=[x + "/32" for x in IPS],
    )
    a = {
        k: [r.choice(options[k])] for k in r.sample(list(options), r.choice([1, 1, 2]))
    }
    return dict(a, invert=r.choice([False, False, True]))


def fixture(r, size, fallback):
    # Independently retain the pre-binding source. Declaration order != reference order.
    ids = [f"{i:064x}" for i in range(1, r.randint(3, 6))]
    labels = [f"n{i}" for i in range(len(ids))]
    names = [f"g{i}" for i in range(size)]
    native = [
        dict(type="socks", tag=k, server="192.0.2.50", server_port=1080) for k in labels
    ]
    groups = []
    tags = dict(zip(labels, ids))
    for i, k in enumerate(names):
        pool = labels + names[:i]
        items = r.sample(
            pool, len(pool) if i == size - 1 else r.randint(1, min(4, len(pool)))
        )
        default = r.choice(items)
        native.append(dict(type="selector", tag=k, outbounds=items, default=default))
        groups.append(
            dict(key=k, members=[tags[t] for t in items], point=tags[default], rank=i)
        )
        tags[k] = "@" + k
    refs = [f"r{i}" for i in range(r.randint(2, 10))]
    r.shuffle(refs)
    rules = {}
    rows = []
    split = r.randrange(len(refs) + 1)
    for j, key in enumerate(refs):
        # A reserved nonmatching row exposes the full graph also for Direct/Reject policies.
        if j == len(refs) - 1:
            atoms, dest = [{"domain": ["unused.invalid"]}], names[-1]
        else:
            atoms = [matcher(r) for _ in range(r.randint(1, 3))]
            dest = r.choice(["direct", "reject", *names])
        rule = dict(match={"any": atoms}, route=target(dest))
        if r.getrandbits(1):
            rule["dns"] = "bootstrap"
        if j < split:
            rule["strength"] = "mandatory"
        rules[key] = rule
        rows.append(
            dict(
                key=key,
                atoms=list(map(atom, atoms)),
                action=dest,
                dns=rule.get("dns", "follow-route"),
                mandatory=j < split,
            )
        )
    root = dict(
        devices=dict(
            test=dict(policy="policy", platform="windows", ingress={}, attachments={})
        ),
        dns=DNS,
        targets={},
        routing=dict(
            rules=dict(sorted(rules.items())),
            policies=dict(policy=dict(rules=refs, final=target(fallback))),
        ),
    )
    model = ConfigModel("fixture", json.dumps(root).encode(), b"{}", "fixture")
    (plan,) = bind_devices(model)
    catalog = SimpleNamespace(
        document=lambda: {
            "nodes": [
                dict(display_name=k, id=v, country="ZZ", origin="test")
                for k, v in zip(labels, ids)
            ]
        }
    )
    artifact = SimpleNamespace(profile=json.dumps({"outbounds": native}))
    policy, dial = project_forward(plan, catalog, artifact, {})
    if policy["device_id"] != "test" or policy["profile_key"] != "canonical":
        raise ValueError("wrong binding")
    if set(policy["groups"]) != set(names) or set(policy["nodes"]) != set(ids):
        raise ValueError("missing or extra group/node")
    for group in groups:
        got = policy["groups"][group["key"]]
        if (
            list(map(member, got["members"])) != group["members"]
            or member(got["default"]) != group["point"]
        ):
            raise ValueError("projection changed selector graph")
    return (
        dict(
            policy=policy,
            dial=dial,
            strength={
                row["id"]: row["strength"] == "mandatory"
                for row in plan.document()["policy"]["rules"]
            },
        ),
        dict(rows=rows, refs=refs, fallback=fallback),
        dict(nodes=ids, groups=groups),
    )


def generate(seed, index):
    r = random.Random(f"{seed}:{index}")
    size = r.randint(2, 10)
    old, old_source, _ = fixture(r, r.randint(2, 10), "direct")
    new, new_source, diagram = fixture(
        r, size, r.choice(["reject", "g0", f"g{size - 1}"])
    )
    manual = {
        k: r.choice(v["members"])
        for k, v in old["policy"]["groups"].items()
        if r.randrange(4)
    }
    process = r.choice([None, *PROCS])
    ip = r.choice([None, None, *IPS])
    case = dict(
        id=f"{seed}:{index}",
        old=old,
        new=new,
        manual=manual,
        process=process,
        path="C:\\bin\\" + process if process and r.getrandbits(1) else None,
        ip=ip,
        domain=None if ip else r.choice(DOMAINS),
        port=r.randint(1, 65535),
    )
    case["replace"] = old["dial"] != new["dial"] or bool(r.getrandbits(1))
    return case, dict(oldSource=old_source, newSource=new_source, diagram=diagram)


def body(rule):
    atoms = []
    for a in rule["match"]["any"]:
        if a.get("domain_regex") or a.get("domain_keyword"):
            raise ValueError("unsupported matcher")
        atoms.append(
            atom(
                {
                    k: v
                    for k, v in a.items()
                    if k not in ("domain_regex", "domain_keyword")
                }
            )
        )
    return dict(atoms=atoms, action=action(rule["action"]), dns=rule["dns"])


def snapshot(wire, strength, raw):
    # v1 erases strength and Rust erases keys. Check every remaining field against
    # the published document before carrying the source/plan metadata through.
    if len(raw["rules"]) != len(wire["rules"]) or action(raw["final"]) != action(
        wire["final"]
    ):
        raise ValueError("unrecognized snapshot shape/final")
    rows = []
    for actual, given in zip(raw["rules"], wire["rules"], strict=True):
        if body(actual) != body(given):
            raise ValueError("Rust snapshot differs from delivery")
        rows.append(
            dict(key=given["id"], mandatory=strength[given["id"]], **body(actual))
        )
    return dict(rows=rows, fallback=action(raw["final"]))


def event(data):
    fields = {
        "commit": {"slot", "resolve"},
        "dns": {"source", "via", "name", "qtype", "endpoint"},
        "dial": {"source", "via", "ip", "port"},
    }
    if set(data) != fields[data["kind"]] | {"kind"}:
        raise ValueError("incomplete event")
    return (
        dict(
            source=None,
            slot=0,
            resolve=False,
            via="",
            name="",
            qtype=0,
            endpoint="",
            ip="",
            port=0,
        )
        | data
    )


def adapt(case, source, observed):
    def delivered(which, raw):
        return snapshot(case[which]["policy"], case[which]["strength"], raw)

    before = delivered("old", observed["before"])
    after = delivered("new", observed["after"])

    def read(x):
        if x["value"] == observed["before"]:
            doc = before
        elif x["value"] == observed["after"]:
            doc = after
        else:
            raise ValueError("torn/unknown snapshot")
        return dict(lo=x["lo"], hi=x["hi"], snapshot=doc)

    w, a, b, z = observed["history"]
    return dict(
        **source,
        before=before,
        after=after,
        manual=table(case["manual"]),
        selected=table(observed["selected"]),
        answers=list(map(list, observed["answers"].items())),
        race=dict(**w, left=read(a), right=read(b), post=read(z)),
        **{k: case[k] for k in ("process", "path", "domain", "ip", "port")},
        trace=list(map(event, observed["trace"])),
        hits=observed["hits"],
        route=observed["route"],
    )


def chains(seed, index):
    """Isomorphic pairs, same defaults and leaf, opposite lexicographic order."""
    r = random.Random(f"chain:{seed}:{index}")
    n = (31, 32, 33, r.randint(34, 49))[index % 4]
    node = f"{r.getrandbits(256):064x}"
    names = sorted(r.sample(range(10000), n))
    for direction in ("tail-first", "head-first"):
        groups = {}
        rows = []
        edge = {"node": node}
        for i, label in enumerate(names):
            key = f"k{label:04}"
            rows.append(
                dict(key=key, point=member(edge), members=[member(edge)], rank=i)
            )
            groups[key] = dict(default=edge, members=[edge])
            edge = dict(group=key)
        doc = dict(
            format_version=1,
            device_id="test",
            profile_key="canonical",
            groups=groups,
            nodes={node: {"display_name": "N"}},
            rules=[],
            dns=DNS
            | dict(
                fake_ip=dict(ipv4_pool="198.18.0.0/15", ipv6_pool="fd00:198:18::/48"),
                **{k: DNS[k] | {"type": "https"} for k in ("bootstrap", "upstream")},
            ),
        )
        doc["final"] = edge
        yield (
            dict(id=f"{seed}:{index}:{n}:{direction}", chain=doc),
            dict(chain=dict(groups=rows, nodes=[node]), root=key),
        )
        names.reverse()
