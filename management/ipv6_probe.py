"""Self-contained worker sent to the publisher image over the local Docker CLI.

Never emit endpoints, exceptions, connection objects or core output. No host mounts.
"""
import concurrent.futures
import json
import logging
import os
import socket
import sys


def route():
    # UDP connect only asks Linux for a route. No datagrams are sent.
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            return sock.connect_ex(("2606:4700:4700::1111", 443))
    except OSError as exc:
        return exc.errno or -1


def dial(address):
    ip, port = address
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            sock.connect((ip, port))
        return "OK"
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        return "errno%d" % (exc.errno or -1)


def reachability(addresses):
    with concurrent.futures.ThreadPoolExecutor(2) as jobs:
        return {"route": route(), "tcp": list(jobs.map(dial, addresses))}


def tunnels(nodes, timeout):
    sys.path.insert(0, "/app")
    from server.probes import probe, probe_cachefly

    def test(node):
        policy = {"probe_timeout_seconds": timeout}
        if probe(node, policy) is None:
            return "google-failed"
        return "OK" if probe_cachefly(node, policy) is not None else "cachefly-failed"

    with concurrent.futures.ThreadPoolExecutor(2) as jobs:
        return list(jobs.map(test, nodes))


if __name__ == "__main__":
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    try:
        request = json.load(sys.stdin)
        if "nodes" in request:
            result = tunnels(request["nodes"], request["timeout"])
        else:
            result = reachability(request["addresses"])
        print(json.dumps(result))
    except Exception:
        sys.exit(1)
