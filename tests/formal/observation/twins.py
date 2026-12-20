"""2+2 fixture: worker identity is fixed before execution, never assigned by completion order."""

import random
from cases import require, load, save


def prepare(root):
    directory = root / "twins"
    directory.mkdir()
    stimuli = []
    for i in range(16):
        r = random.Random(f"1616/pair/{i}")
        target = f"198.51.100.{r.randrange(1, 221)}"
        lanes = [
            dict(
                id=f"pair:{i}:{side}",
                target=target,
                named=False,
                front=f"{side}{r.randrange(100000)}.test",
                tag=None,
                history=[],
                protocol=("tls", "http")[(i + lane) % 2],
                hosts={},
                classify=False,
                old=None,
                current=None,
            )
            for lane, side in enumerate(("a", "b"))
        ]
        stimuli.append({"lanes": lanes})
    save(directory / "stimuli.jsonl", stimuli)


def normalize(root):
    d = root / "twins"
    out = []

    def view(s, v):
        require(
            set(v) == {"id", "trace", "prep", "stop", "dial"} and v["id"] == s["id"],
            s["id"],
        )
        require(
            v["stop"] is False and v["prep"] == [] and isinstance(v["dial"], str),
            s["id"],
        )
        ctx, end = v["trace"]
        require(ctx["kind"] == "context" and end["kind"] == "commit", s["id"])
        require(set(ctx) == {"kind", "process", "path", "domain", "ip"}, s["id"])
        return {k: val for k, val in ctx.items() if k != "kind"} | {"dial": v["dial"]}

    for plan, actual in zip(
        load(d / "stimuli.jsonl"), load(d / "rust.jsonl"), strict=True
    ):
        a, b = plan["lanes"]
        av, bv = actual
        require(
            a["target"] == b["target"] and a["front"] != b["front"], "invalid fixture"
        )
        out.append(
            dict(
                id=a["id"] + "/" + b["id"],
                ip=a["target"],
                a=a["front"],
                b=b["front"],
                first=view(a, av),
                second=view(b, bv),
            )
        )
    require(len(out) == 16, "incomplete 2+2 set")
    save(d / "pairs.jsonl", out)
