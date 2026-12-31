# Server tests

For automatic tools and fixtures use [the engineering entrypoint](../../docs/engineering.md): `bash start.sh verify`. For focused runs, use `bash start.sh --help` then `source "$(python3 -c 'from scripts.bootstrap import VENV; print(VENV)')/bin/activate"` from the repository root (resolves the project Nix venv or the usual `.venv/interconn`). Keep `-t .` so discovery imports the two suites
under distinct package names, even when their test filenames match.

```sh
# In-process tests only; no sing-box, converter or listeners needed.
python3 -m unittest discover -s server/tests/unit -t .

# Pipeline, persistence, HTTP, loopback and real executable checks.
python3 -m unittest discover -s server/tests/integration -t .

# Both suites in one run.
python3 -m unittest discover -s server/tests -t .
```

For integration tests use a Linux environment with curl, OpenSSL, sing-box
1.14.12 and sing-box-sub. If the last two are not in `/usr/local/bin`, set
`SING_BOX` and `SING_BOX_SUB` to the respective executable paths. The HTTP rule download test needs
`server/data/geoip-foreign.srs` (a generated file excluded from Git). On a
fresh checkout, build it once from the pinned GeoIP database before running
the integration or combined suite:

```sh
bash start.sh fetch-assets
```

Put reusable builders and test doubles in [fixtures](fixtures/). Do not import
a test module to obtain a helper. Supply synthetic inputs, measurements and
loopback peers; run the real catalog, device binding and compiler. Check the
observable result independently, not the output of a second compiler.

The [Rust/Lean contract checks](../../tests/formal/README.md) span the server
and client. Run them separately; Python discovery does not launch Cargo or Lean.
