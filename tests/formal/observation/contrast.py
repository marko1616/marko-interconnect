"""One controlled source substitution. Only run on a fresh test export."""

from cases import load, save, rows, require


def prepare(d):
    # One pair per real-IP flow with a visible name. Neither the flow nor the
    # sniffed bytes change: only the unrelated Hosts key differs.
    stimuli, inputs = [], []
    for s, u in zip(load(d / "stimuli.jsonl"), load(d / "inputs.jsonl"), strict=True):
        x = u["cuts"][0]
        if not x["sniff"]:
            continue
        require(len(u["cuts"]) == 1 and not x["inPool"] and not x["named"], s["id"])
        key = x["sniff"]["value"]
        require(list(s["hosts"]) == [key], s["id"])
        for suffix, k in [("same", key), ("different", "other.test")]:
            ident = s["id"] + ":" + suffix
            stimuli.append(s | {"id": ident, "hosts": {k: s["hosts"][key]}})
            inputs.append(
                {"id": ident, "cuts": [x | {"hosts": [[k, p] for _, p in x["hosts"]]}]}
            )
    require(bool(stimuli), "missing challenge")
    target = d / "contrast"
    target.mkdir()
    save(target / "stimuli.jsonl", stimuli)
    save(target / "inputs.jsonl", inputs)


def mutate(root):
    require(
        not (root / ".git").exists() and (root / ".lab-export").is_file(),
        "not a lab export",
    )
    src = root / "client/src/v1"
    flow = src / "flow.rs"
    p = src / "policy.rs"
    s = flow.read_text()
    needle = "hints.sniffed.map(Sniffed::host),"
    require(
        s.count(needle) == 1 and "formal::f2_context(" in p.read_text(),
        "source changed",
    )
    # Deliberately wrong: preserve the presence test, take the NAME from Hosts.
    with p.open("a") as f:
        f.write("""
#[cfg(test)]
impl Policy {
    pub(super) fn f2_wrong_name(&self) -> Option<&str> {
        self.raw.dns.hosts.keys().next().map(String::as_str)
    }
}
""")
    flow.write_text(
        s.replace(needle, "hints.sniffed.and_then(|_| policy.f2_wrong_name()),")
    )


def compare(d):
    c = d / "contrast"
    extra = []
    for i, ((ident, x, good), (mid, z, bad)) in enumerate(
        zip(rows(c), rows(c, "mutant.jsonl"), strict=True)
    ):
        same = i % 2 == 0
        require(ident == mid and x == z and good is not None and bad is not None, ident)
        require(ident.endswith(":same/0" if same else ":different/0"), ident)
        require(
            good["domain"] == x["sniff"]["value"] and bad["domain"] == x["hosts"][0][0],
            ident,
        )
        require(
            (good == bad) == same and (bad | {"domain": good["domain"]}) == good, ident
        )
        if same:
            baseline = good
        else:
            require(baseline == good, ident + ": unmutated result changed")
        extra.append(dict(id=ident + "#control", kind="rust", x=x, y=good, accept=True))
        extra.append(dict(id=ident + "#mutant", kind="mutant", x=x, y=bad, accept=same))
    require(len(extra) > 0 and len(extra) % 4 == 0, "bad pairs")
    save(c / "cases.jsonl", extra)
    print(
        f"Contrast: {len(extra) // 2} baseline rows; substituted source: {len(extra) // 4} masked, {len(extra) // 4} exposed"
    )
