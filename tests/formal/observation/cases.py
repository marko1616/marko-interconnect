"""Generate the stimuli and independent input cuts before running Rust; no product checkout writes."""

import json
import random
from pathlib import Path

REPLY = "203.0.113.9"  # fixed by the repository's test DoH transport
FAKE = "198.18.0.1"
LABELS = "cdn-ab cdn-ba ech tls http tun-name tun-path invalid-tag explicit hosts reclass fake-hit fake-lost fake-reused fake-reclass ipv6".split()


def dumps(v):
    return json.dumps(v, separators=(",", ":"), sort_keys=True)


def save(file, rows):
    with file.open("x") as f:
        for v in rows:
            print(dumps(v), file=f)


def load(file):
    return [json.loads(line) for line in file.read_text().splitlines()]


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def generate(seed, n):
    k = n % len(LABELS)
    r = random.Random(f"{seed}/{n // len(LABELS)}")
    a, b = [f"{p}{r.randrange(100000)}.test" for p in ("alpha", "beta")]
    h = f"198.51.100.{r.randrange(1, 190)}"
    name = f"app{r.randrange(100)}.exe"
    path = "C:\\Apps\\" + name
    named = k in (8, 9, 10)
    fake = k in (11, 12, 13, 14)
    target = a if named else FAKE if fake else "2001:db8::7" if k == 15 else REPLY
    protocol = {2: "ech", 3: "tls", 4: "http", 6: "http", 15: "tls"}.get(k, "none")
    history = [a, b] if k == 0 else [b, a] if k == 1 else []
    old = b if k in (12, 13) else None
    current = a if k in (11, 13, 14) else None
    tun = k in (5, 6, 7) or k in (2, 8, 10, 11, 13, 14, 15) and r.choice([True, False])
    tag = None
    if k == 7:
        tag = "unsafe/invalid"
    elif k == 5:
        tag = name
    elif k == 6 or (tun and k != 2):
        tag = name + "\0" + path
    hosts = {a: [h, "198.51.100.240"]} if k in (3, 4, 6, 9, 11, 13, 15) else {}
    classify = k in (10, 14)
    stim = dict(
        id=f"{seed}:{n}:{LABELS[k]}",
        target=target,
        named=named,
        classify=classify,
        history=history,
        hosts=hosts,
        front=a,
        protocol=protocol,
        tag=tag,
        old=old,
        current=current,
    )
    sources = []
    for second in [False, True] if classify else [False]:

        def fact(v):
            return dict(flow=n, before=True, value=v)

        proc = (
            None
            if not tag or k == 7
            else dict(flow=n, before=True, name=name, path=path if k != 5 else None)
        )
        reply = dict(flow=n, before=second, value=REPLY) if k in (8, 10, 14) else None
        x = dict(
            flow=n,
            tun=tun,
            named=named,
            target=target,
            inPool=fake,
            mapped=current,
            oldFake=old,
            history=history,
            sniff=fact(a) if protocol in ("http", "tls") else None,
            proc=proc,
            hosts=[[key, ip] for key, ips in hosts.items() for ip in ips],
            second=second,
            reply=reply,
        )
        sources.append(x)
    return stim, sources


def prepare(d, seed, count):
    require(
        16 <= count <= 4096 and count % 16 == 0,
        "count must be 16..4096 in blocks of 16",
    )
    stimuli, inputs = zip(*(generate(seed, n) for n in range(count)))
    save(d / "stimuli.jsonl", stimuli)
    save(
        d / "inputs.jsonl",
        [dict(id=s["id"], cuts=xs) for s, xs in zip(stimuli, inputs, strict=True)],
    )


def rows(d, filename="rust.jsonl"):
    raw = load(d / filename)
    stimuli = load(d / "stimuli.jsonl")
    require(
        len(raw) > 0 and len(set(t["id"] for t in raw)) == len(raw),
        "empty or duplicate Rust answers",
    )
    for s, u, v in zip(stimuli, load(d / "inputs.jsonl"), raw, strict=True):
        name = s["id"]
        require(
            set(v) == {"id", "trace", "stop", "dial", "prep"},
            name + ": incomplete Rust row",
        )
        require(name == u["id"] == v["id"], "case order mismatch")
        trace = v["trace"]
        cuts = u["cuts"]
        require(isinstance(v["stop"], bool) and isinstance(trace, list), name)
        expected = [[t, s[t], FAKE] for t in ("old", "current") if s[t]] + [
            ["history", h, REPLY] for h in s["history"]
        ]
        require(v["prep"] == expected, name + ": wrong preparatory answers")
        if v["stop"]:
            require(
                not trace and v["dial"] is None and len(cuts) == 1,
                name + ": invalid stop",
            )
            yield name, cuts[0], None
            continue
        kinds = ["context", "commit"]
        if cuts[0]["reply"] is not None:
            kinds += ["dns"]
        if len(cuts) == 2:
            kinds += ["context", "commit"]
        require(
            [e["kind"] for e in trace] == kinds and isinstance(v["dial"], str),
            name + ": missing/extra event",
        )
        if "dns" in kinds:
            require(
                trace[2]["name"] == (s["current"] or s["target"])
                and trace[2]["qtype"] == 1,
                name + ": unrelated lookup",
            )
        for i, (x, e) in enumerate(
            zip(cuts, [e for e in trace if e["kind"] == "context"], strict=True)
        ):
            require(
                set(e) == {"process", "path", "domain", "ip", "kind"},
                name + ": incomplete observation",
            )
            # Preserve the same eventual business plan for both cuts. Never use it as input evidence.
            yield (
                name + f"/{i}",
                x,
                dict(
                    process=e["process"],
                    path=e["path"],
                    domain=e["domain"],
                    ip=e["ip"],
                    dial=v["dial"],
                ),
            )


def tests(d):
    out = []

    def add(tag, accept, x, y):
        out.append(dict(id=ident + "#" + tag, kind=tag, accept=accept, x=x, y=y))

    for ident, x, y in rows(d):
        add("rust", True, x, y)
        if y is None:
            add(
                "resurrect",
                False,
                x,
                dict(process=None, path=None, domain=x["oldFake"], ip=None, dial=None),
            )
            continue
        add("false-stop", False, x, None)
        add("no-plan", True, x, y | {"dial": None})
        for k, alt in [
            ("process", "alien.exe"),
            ("path", "C:\\other\\alien.exe"),
            (
                "domain",
                x["history"][-1] if x["history"] else x["oldFake"] or "invented.test",
            ),
            ("ip", REPLY if x["reply"] else "192.0.2.33"),
        ]:
            val = alt if y[k] is None or k == "domain" and x["oldFake"] else None
            add("change-" + k, False, x, y | {k: val})
        if y["ip"] is not None:
            add("dial-rewrite", False, x, y | {"dial": "192.0.2.199"})
        if len(x["hosts"]) > 1 and y["ip"] == x["hosts"][0][1]:
            other = x["hosts"][1][1]
            add("not-first-host", False, x, y | {"ip": other, "dial": other})
        # Fixed independent input with decoy evidence; good and bad candidates for the same cut.
        if not x["named"] and not x["inPool"] and x["sniff"] is None:
            for tag, owner, before in [
                ("foreign", x["flow"] + 10000, True),
                ("late", x["flow"], False),
            ]:
                sx = x | {"sniff": dict(flow=owner, before=before, value="decoy.test")}
                add(tag + "-ignored", True, sx, y)
                add(tag + "-used", False, sx, y | {"domain": "decoy.test"})
        if x["proc"] is None:
            px = x | {
                "proc": dict(
                    flow=x["flow"] + 1 if x["tun"] else x["flow"],
                    before=True,
                    name="decoy.exe",
                    path=None,
                )
            }
            add("process-ignored", True, px, y)
            add("process-used", False, px, y | {"process": "decoy.exe"})
    require(len({v["id"] for v in out}) == len(out), "duplicate cut")
    save(d / "cases.jsonl", out)
    print(
        "Rust cuts:",
        sum(v["kind"] == "rust" for v in out),
        "legal alternatives:",
        sum(v["accept"] and v["kind"] != "rust" for v in out),
        "negative controls:",
        sum(not v["accept"] for v in out),
    )


def instrument(root):
    require(
        not (root / ".git").exists() and (root / ".lab-export").is_file(),
        "need a disposable test export",
    )
    src = root / "client/src/v1"
    policy = src / "policy.rs"
    marker = "pub fn decide(&self, context: Context<'_>, interface_available: bool) -> Decision {"
    s = policy.read_text()
    require(
        s.count(marker) == 1 and "formal::f2_context(" not in s,
        "expected a single fresh Policy::decide entry point",
    )
    policy.write_text(
        s.replace(
            marker, marker + "\n        #[cfg(test)] formal::f2_context(&context);"
        )
    )
    with (src / "policy/formal.rs").open("a") as f:
        f.write("\n" + Path(__file__).with_name("Probe.rs").read_text())
