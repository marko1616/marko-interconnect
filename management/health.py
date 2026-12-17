"""The local Compose port is not the public client endpoint."""

import json
import time
import urllib.request


def read_health():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open("http://127.0.0.1:8787/healthz", timeout=3) as response:
        return json.load(response)


def report(wait=0):
    deadline = time.monotonic() + wait
    while True:
        try:
            data = read_health()
            if data.get("ready") is True and not data.get("stale"):
                print("Ready · a validated profile is available.")
                code = 0
            elif data.get("ready") is True:
                print(
                    "Stale · using the last good publication. Run bash start.sh diagnose."
                )
                code = 2
            else:
                print("Pending · no usable publication. Retry bash start.sh status.")
                code = 1
            print(
                "Stage:",
                data["stage"],
                "Last success:",
                data.get("last_success"),
                "Error:",
                data.get("error"),
            )
            for entry in data.get("sources", []):
                print(
                    f"  {entry['source']}: {entry['status']} ({entry['nodes']} nodes)"
                )
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            print(
                "Publisher not responding on 127.0.0.1:8787. Check bash start.sh logs."
            )
            code = 1
        if code != 1 or time.monotonic() >= deadline:
            return code
        time.sleep(3)
