#!/usr/bin/env python3
"""Project manager entrypoint; implementation is in management/."""
try:
    from management.ui import main
except ModuleNotFoundError as exc:
    if exc.name not in {"jsonschema", "rich", "typer", "questionary"}:
        raise
    raise SystemExit("Missing CLI dependencies. Run: bash start.sh") from None

if __name__ == "__main__":
    raise SystemExit(main())
