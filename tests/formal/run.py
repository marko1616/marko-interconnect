"""Generate inputs and check observed terms. No expected Rust execution transcript."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORMAL = "tests/formal"
sys.path.insert(0, str(ROOT))
from tests.formal.cases import adapt, chains, generate  # noqa: E402


def call(*args, **kw):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, **kw)


def compile_lean(tmp):
    env = dict(os.environ, LEAN_PATH=str(tmp))
    lean = os.environ.get("LEAN", "lean")
    imports = []
    for folder, names in [
        ("docs/modules", "Configuration Routing Rules Execution Selectors"),
        (FORMAL, "Contracts Inputs Verify"),
    ]:
        for name in names.split():
            call(
                lean,
                "-DwarningAsError=true",
                "-R",
                folder,
                "-o",
                tmp / f"{name}.olean",
                f"{folder}/{name}.lean",
                env=env,
            )
            if folder == FORMAL:
                imports.append(f"import {name}\n")
    audit = tmp / "Audit.lean"
    audit.write_text(
        "".join(imports) + (ROOT / "scripts/CheckIRM.lean").read_text(encoding="utf8"),
        encoding="utf8",
    )
    call(lean, "-DwarningAsError=true", audit, env=env)
    return env


def check(path, env):
    return call(
        os.environ.get("LEAN", "lean"),
        "-DwarningAsError=true",
        "-R",
        FORMAL,
        "--run",
        f"{FORMAL}/Main.lean",
        path.resolve(),
        env=env,
        stdout=subprocess.PIPE,
    ).stdout.splitlines()


def controls(x):
    """Corrupt the candidate only, not the independent source. Require the right failure."""
    y = deepcopy(x)
    y["after"]["rows"].reverse()
    yield "CFG-A1:", y
    y = deepcopy(x)
    y["race"]["post"]["snapshot"] = y["before"]
    yield "CFG-A2:", y
    # Both reads overlap the write. New followed by old is impossible in one order
    # although each read seen separately would be defensible.
    y = deepcopy(x)
    y["race"] = dict(
        lo=2,
        hi=7,
        left=dict(lo=3, hi=4, snapshot=y["after"]),
        right=dict(lo=5, hi=6, snapshot=y["before"]),
        post=dict(lo=8, hi=9, snapshot=y["after"]),
    )
    yield "CFG-A2:", y
    y = deepcopy(x)
    y["hits"][0] = not y["hits"][0]
    yield "RR:", y
    y = deepcopy(x)
    t = y["trace"][0]
    t["slot"] = (t["slot"] + 1) % (len(y["hits"]) + 1)
    yield "RT:", y
    y = deepcopy(x)
    a = y["answers"][0]
    a[1] = next(n for n in y["diagram"]["nodes"] if n != a[1])
    yield "F1: local equation", y
    y = deepcopy(x)
    y["selected"] = [row for row in y["selected"] if row[0] != "g0"]
    if len(y["selected"]) == len(x["selected"]):
        y["selected"].append(["g0", y["diagram"]["groups"][0]["point"]])
    yield "F1: replay", y
    y = deepcopy(x)
    y["route"] = "reject" if y["route"] != "reject" else "direct"
    yield "EX:", y
    for j, event in enumerate(x["trace"]):
        if event["kind"] == "commit":
            continue
        y = deepcopy(x)
        y["trace"].insert(0, y["trace"].pop(j))
        yield "EX: issue before commit", y
        y = deepcopy(x)
        y["trace"][j]["endpoint" if event["kind"] == "dns" else "ip"] = "192.0.2.200"
        yield "EX: unlicensed issue", y
        if event["source"] is not None:
            y = deepcopy(x)
            y["trace"][j]["source"] = (event["source"] + 1) % (len(x["hits"]) + 1)
            yield "EX: unlicensed issue", y


def dump(file, data):
    print(json.dumps(data, separators=(",", ":")), file=file)


def run(args, tmp):
    env = compile_lean(tmp)
    if args.replay:
        results = check(args.replay, env)
        for index, verdict in enumerate(results):
            if verdict != "ok":
                raise SystemExit(f"line {index + 1}: {verdict}")
        print("revalidated:", len(results))
        return
    folder = args.save.resolve() if args.save else tmp
    if args.save:
        folder.mkdir(parents=True, exist_ok=False)
    inputs, outputs, samples = (
        folder / (k + ".jsonl") for k in ("inputs", "outputs", "samples")
    )
    indices = range(args.start, args.start + args.count)
    if args.depth:
        scenarios = [pair for i in indices for pair in chains(args.seed, i)]
    else:
        scenarios = [generate(args.seed, i) for i in indices]
    with inputs.open("x") as f:
        for case, _ in scenarios:
            dump(f, case)
    print(f"seed={args.seed}, start={args.start}, count={args.count}", flush=True)
    call(
        "cargo",
        "test",
        "--locked",
        "--manifest-path",
        "client/Cargo.toml",
        "--lib",
        "v1::policy::formal::observe",
        "--",
        "--ignored",
        "--exact",
        env=dict(os.environ, IRM_INPUT=str(inputs), IRM_OUTPUT=str(outputs)),
    )
    negative = tmp / "controls.jsonl"
    expected = []
    stats = Counter()
    with outputs.open() as out, samples.open("x") as f, negative.open("x") as neg:
        for (case, source), line in zip(scenarios, out, strict=True):
            if args.depth:
                dump(f, source | json.loads(line))
                continue
            try:
                x = adapt(case, source, json.loads(line))
            except Exception as e:
                raise RuntimeError(f"case {case['id']}: adapter failure") from e
            dump(f, x)
            stats["replace" if case["replace"] else "refresh"] += 1
            stats["rules"] += len(x["hits"])
            stats["groups"] += len(x["answers"])
            stats["multi_hit"] += sum(x["hits"]) > 1
            stats["final"] += not any(x["hits"])
            stats["dropped"] += len(x["manual"]) - len(x["selected"])
            stats["retained"] += len(x["selected"])
            r = x["race"]
            stats[
                "read_pair_"
                + "".join(
                    "B" if r[k]["snapshot"] == x["after"] else "A"
                    for k in ("left", "right")
                )
            ] += 1
            stats["overlap"] += any(
                v["lo"] < r["hi"] and v["hi"] > r["lo"] for v in (r["left"], r["right"])
            )
            for event in x["trace"]:
                stats[event["kind"]] += 1
                stats["reclassification"] += event["resolve"]
            if len(expected) < 100:
                for label, bad in controls(x):
                    expected.append((case["id"], label))
                    dump(neg, bad)
    if args.depth:
        failures = [
            (case["id"], v)
            for (case, _), v in zip(scenarios, check(samples, env), strict=True)
            if v != "ok"
        ]
        for key, v in failures:
            print(key, v)
        print(f"chains={len(scenarios)}, failures={len(failures)}")
        if failures:
            raise SystemExit(1)
        return
    for (case, _), result in zip(scenarios, check(samples, env), strict=True):
        if result != "ok":
            raise SystemExit(
                f"{case['id']}: {result}; rerun --seed {args.seed} --start {case['id'].split(':')[1]} --count 1 --save NEW_DIR"
            )
    for (key, label), result in zip(expected, check(negative, env), strict=True):
        if not result.startswith(label):
            raise SystemExit(f"{key}: control {label} returned {result}")
    print(f"conforming={len(scenarios)}, rejected controls={len(expected)}")
    print(json.dumps(stats, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=1616)
    parser.add_argument("--count", type=int, default=128)
    parser.add_argument("--start", type=int, default=0)
    files = parser.add_mutually_exclusive_group()
    files.add_argument(
        "--save",
        type=Path,
        help="write inputs, Rust observations and adapted samples to a new directory",
    )
    parser.add_argument(
        "--depth",
        action="store_true",
        help="check Windows 32-group implementation guardrail across isomorphic chain orders",
    )
    files.add_argument(
        "--replay",
        type=Path,
        help="recheck captured samples.jsonl without rescheduling",
    )
    args = parser.parse_args()
    if args.replay and args.depth:
        parser.error("--replay infers the sample type; omit --depth")
    if args.count < 1 or args.start < 0:
        parser.error("count must be positive and start nonnegative")
    with tempfile.TemporaryDirectory() as temp:
        run(args, Path(temp).resolve())
