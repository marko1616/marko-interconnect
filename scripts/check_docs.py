"""Check repository-local Markdown destinations and headings without network I/O."""

from pathlib import Path
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
SKIP = {
    ".git",
    ".venv",
    "target",
    "dist",
    "runtime",
    "state",
    "private-config",
    "node_modules",
}


def sources(path):
    for child in path.iterdir():
        if child.name in SKIP or child.is_symlink():
            continue
        if child.is_dir():
            yield from sources(child)
        elif child.suffix == ".md":
            yield child


def check(root):
    errors, docs, refs = [], 0, 0
    for source in sources(root):
        docs += 1
        fence = False
        for n, text in enumerate(source.read_text(encoding="utf8").splitlines(), 1):
            if text.lstrip().startswith(chr(96) * 3):
                fence = not fence
            if fence:
                continue
            for raw in re.findall(r"\[[^\]]*\]\(([^) ]+)\)", text):
                if raw.startswith(("https://", "http://", "mailto:")):
                    continue
                refs += 1
                path, _, frag = unquote(raw).partition("#")
                dest = (source.parent / path).resolve() if path else source
                if not dest.is_relative_to(root) or not dest.exists():
                    valid = False
                elif not frag:
                    valid = True
                elif not dest.is_file():
                    valid = False
                else:
                    lines = dest.read_text(encoding="utf8").splitlines()
                    m = re.fullmatch(r"L(\d+)(?:-L?(\d+))?", frag)
                    if m:
                        start, end = int(m[1]), int(m[2] or m[1])
                        valid = (
                            1 <= start <= end <= len(lines) and lines[start - 1].strip()
                        )
                    else:
                        valid = any(
                            re.sub(r"[^\w -]", "", s.lstrip("# "))
                            .lower()
                            .replace(" ", "-")
                            == frag
                            for s in lines
                            if s.startswith("#")
                        )
                if not valid:
                    errors.append(f"{source.relative_to(root)}:{n}: {raw}")
    print(f"Documents: {docs}, local references: {refs}, errors: {len(errors)}")
    for message in errors:
        print(message, file=sys.stderr)
    return int(bool(errors) or not docs or not refs)


if __name__ == "__main__":
    raise SystemExit(check(ROOT))
