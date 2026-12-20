"""Check F2 against the current source, never a historical checkout or saved answers."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import cases
import contrast
import twins

ROOT = Path(__file__).resolve().parents[3]
SUITE = "tests/formal/observation"
sys.path.insert(0, str(ROOT))
from tests.formal.compiler import compile_lean  # noqa: E402


def export_client(product):
    # Include working changes, not build outputs, local state or a .git directory.
    for name in (
        "Cargo.toml",
        "Cargo.lock",
        "src",
        "tests/fixtures",
        "windows-selector-pipe/Cargo.toml",
        "windows-selector-pipe/src",
    ):
        src = ROOT / "client" / name
        dest = product / "client" / name
        if src.is_dir():
            shutil.copytree(src, dest)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
    (product / ".lab-export").touch()


def live(tmp):
    batch = tmp / "batch"
    batch.mkdir()
    cases.prepare(batch, 1616, 128)
    twins.prepare(batch)
    contrast.prepare(batch)

    product = tmp / "product"
    export_client(product)
    # No shared target: injected observers and the intentional mutant must never
    # be picked up by another test or a release build.
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "target"))
    regression = "v1::flow::tests::only_this_flows_sniffed_name_affects_routing_not_the_dial_target"
    observer = "v1::policy::formal::f2_probe"

    def test(name, directory=None, *, mutant=False):
        args = ["cargo", "test", "--locked", "--lib", name, "--", "--exact"]
        extra = {}
        if directory:
            args.append("--ignored")
            extra = dict(
                F2_STIMULI=str(directory / "stimuli.jsonl"),
                F2_OUTPUT=str(directory / ("mutant.jsonl" if mutant else "rust.jsonl")),
            )
        print("+", *args, flush=True)
        result = subprocess.run(
            args,
            env=env | extra,
            cwd=product / "client",
            stdout=subprocess.PIPE,
            text=True,
        )
        output = result.stdout
        if mutant and name == regression:
            if (
                result.returncode == 101
                and f"test {name} ... FAILED" in output
                and "left: Direct" in output
                and "right: Node(" in output
            ):
                print("Existing flow regression caught the intentional mutation.")
                return
        elif result.returncode == 0 and f"test {name} ... ok" in output:
            return
        raise RuntimeError(f"Missing or unexpected test result for {name}:\n{output}")

    test(regression)
    test("v1::sniff::tls::tests::ech_missing_sni_and_ip_literals_yield_no_hint")
    cases.instrument(product)
    for directory in (batch, batch / "contrast", batch / "twins"):
        test(observer, directory)
    contrast.mutate(product)
    test(observer, batch / "contrast", mutant=True)
    test(regression, mutant=True)
    twins.normalize(batch)
    cases.tests(batch)
    contrast.compare(batch)
    return batch


def main():
    print(f"F2 live source: {ROOT / 'client'}", flush=True)
    with tempfile.TemporaryDirectory(prefix="irm1-observation-") as directory:
        tmp = Path(directory).resolve()
        env = compile_lean(tmp, SUITE, ("Examples", "Verify"))
        batch = live(tmp)
        verify = [
            os.environ.get("LEAN", "lean"),
            "-DwarningAsError=true",
            "-R",
            SUITE,
            "--run",
            f"{SUITE}/Verify.lean",
        ]
        for args, expected in [
            (
                [batch / "cases.jsonl"],
                "OBS: Rust=144, accepted extra=312, rejected controls=1000",
            ),
            (
                [batch / "contrast/cases.jsonl"],
                "OBS: Rust=64, accepted extra=32, rejected controls=32",
            ),
            (["twins", batch / "twins/pairs.jsonl"], "2+2: 16 pairs, 32 Rust contexts"),
        ]:
            result = subprocess.run(
                verify + args,
                env=env,
                cwd=ROOT,
                check=True,
                text=True,
                stdout=subprocess.PIPE,
            )
            print(result.stdout, end="")
            cases.require(
                expected in result.stdout,
                f"Incomplete verification: expected {expected}",
            )
    print("PASS F2 (live)")


if __name__ == "__main__":
    main()
