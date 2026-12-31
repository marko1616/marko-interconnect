"""Opt-in publisher networking. The CLI itself never needs root privileges."""
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

from server.configuration import native_connection, resolve
from server.settings import decode, load_model, read_private
from server.storage import atomic_write
from .docker import _child_environment, docker_commands
from .ipv6_probe import reachability

SWITCH = "INTERCONN_IPV6"
WORKER = Path(__file__).with_name("ipv6_probe.py")
UP = ["up", "-d", "--no-deps", "--force-recreate", "--no-build", "--pull", "never", "config"]


class NetworkError(Exception):
    """Only safe, operator-facing diagnostics. Never include Docker stderr."""


def check(ok, why):
    if not ok:
        raise NetworkError(why)


def command(argv, root, label, *, payload=None, timeout=30):
    try:
        reply = subprocess.run(
            argv, cwd=root, env=_child_environment(), timeout=timeout,
            input=None if payload is None else json.dumps(payload).encode(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except subprocess.TimeoutExpired:
        raise NetworkError(f"{label} timed out. Inspect service state before retrying.") from None
    except OSError:
        raise NetworkError(f"Could not run {label}. Check installation and permissions.") from None
    if reply.returncode:
        hints = {
            b"address pool": "address pool exhausted or overlapping",
            b"ip6tables": "check the Docker IPv6 firewall rules",
            b"forwarding": "verify IPv6 forwarding and upstream router advertisements",
            b"permission denied": "check local Docker permissions",
            b"unknown flag": "check the installed Docker Compose plugin options",
            b"no such image": "the local image is missing",
            b"no such container": "the container changed; run ipv6 check again",
        }
        hint = next((msg for token, msg in hints.items() if token in reply.stderr.lower()),
                    "check local Docker and publisher status")
        raise NetworkError(f"{label} failed (exit {reply.returncode}): {hint}.")
    return reply.stdout.decode().strip()


def verify_nm_ra(root, row):
    """Only trust the active NM profile on this exact RA default, never a daemon name."""
    dev = row["dev"]
    check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}", dev),
          "Cannot identify the RA uplink safely. Check the network interface.")

    def get(field, *args):
        # Query just the required, non-secret properties. No saved profile dump.
        try:
            return command(["env", "LC_ALL=C", "nmcli", "--colors", "no", "--escape", "no",
                            "--get-values", field, *args], root, "NetworkManager RA inspection",
                           timeout=6)
        except NetworkError:
            raise NetworkError(f"Unable to query NetworkManager ({field}) on {dev}. "
                               "Check nmcli and the active uplink; no RA override.") from None

    device = ("device", "show", dev)
    state = get("GENERAL.STATE", *device)
    check(state in ("100", "100 (connected)"),
          f"NetworkManager does not report an active managed connection on {dev}.")
    uuid = get("GENERAL.CON-UUID", *device)
    check(re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", uuid),
          f"Cannot identify the active NetworkManager profile on {dev}.")
    profile = ("connection", "show", "uuid", uuid)
    check(get("ipv6.method", *profile) == "auto"
          and get("ipv6.ignore-auto-routes", *profile) in ("no", "false", "0"),
          f"NetworkManager on {dev} is not accepting automatic IPv6 routes.")
    gateway, _, scope = get("IP6.GATEWAY", *device).partition("%")
    try:
        matches = (not scope or scope == dev) and (
            ipaddress.IPv6Address(gateway) == ipaddress.IPv6Address(row.get("gateway", "")))
    except ValueError:
        matches = False
    check(matches and get("GENERAL.CON-UUID", *device) == uuid,
          f"NetworkManager gateway or active connection differs from the RA uplink on {dev}. "
          "Check the current IPv6 default route.")
    return dev


def require_safe_uplink(root, say):
    def ip(*args):
        return json.loads(command(["ip", "-j", "-6", *args], root, "iproute2 IPv6 inspection"))

    def flag(device, name):
        check(device not in ("", ".", "..") and "/" not in device, "Invalid network interface.")
        return int((Path("/proc/sys/net/ipv6/conf") / device / name).read_text())

    routes = [item for item in ip("route", "show", "table", "all", "default")
              if item.get("dst") in ("::/0", "default") and item.get("dev")
              and item.get("type", "unicast") == "unicast"]
    check(routes, "No IPv6 default route found. Check the host uplink or policy routing first.")
    forward = flag("all", "forwarding")
    say(f"Host: IPv6 forwarding={forward}; default routes={len(routes)}")
    for row in routes:
        dev = row["dev"]
        accept = flag(dev, "accept_ra")
        ra = row.get("protocol") in ("ra", 9, "9")
        # accept_ra=0 disables only the kernel RA client. NetworkManager can
        # learn the default itself; a kernel-dependent accept_ra=1 is distinct.
        if not forward and accept == 0 and ra:
            verified = verify_nm_ra(root, row)
            say(f"{verified}: NetworkManager IPv6 auto, RA gateway matches (accept_ra=0).")
            continue
        dynamic = ra or "expires" in row
        if not forward and accept == 1 and not dynamic:
            dynamic = any(
                a.get("dynamic") or a.get("temporary")
                or a.get("valid_life_time", 4294967295) not in (4294967295, "forever")
                for link in ip("addr", "show", "dev", dev)
                for a in link.get("addr_info", []) if a.get("scope") == "global"
            )
        check(forward or accept == 2 or not dynamic,
              f"Dynamic IPv6 uplink (accept_ra={accept}): enabling forwarding may lose the "
              "default route. Verify RA handling and an independent SSH path first.")
    return forward


def edit_switch(raw, enabled):
    """Keep unrelated settings and comments byte-for-byte; unset means original bridge."""
    lines = raw.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines)
               if re.match(rb"^\s*(?:export\s+)?INTERCONN_IPV6(?:\s*=|\s*$)", line)]
    check(len(matches) <= 1, "Duplicate INTERCONN_IPV6 entries in .env; resolve them first.")
    ending = b"\r\n" if raw.endswith(b"\r\n") else b"\n"
    new_line = b"INTERCONN_IPV6=true" + ending
    if matches:
        i = matches[0]
        check(lines[i].rstrip(b"\r\n") in (b"INTERCONN_IPV6=true", b"INTERCONN_IPV6=false"),
              "Custom INTERCONN_IPV6 expression in .env; no automatic edit.")
        lines[i] = new_line if enabled else b""
    elif enabled:
        if raw and not raw.endswith(b"\n"):
            lines.append(ending)
        lines.append(new_line)
    return b"".join(lines)


@dataclass(frozen=True)
class Target:
    region: str
    version: int
    protocol: str
    key: str = field(repr=False)
    address: tuple = field(repr=False)

    @property
    def label(self):
        return f"{self.region} {self.protocol} IPv{self.version}"


def targets(doc):
    """Use the publisher's configured literals, not a second DNS answer."""
    result = []
    for key, item in doc.get("catalog", {}).get("static_nodes", {}).items():
        node = item["connection"]
        if node["type"] not in ("vless", "hysteria2"):
            continue
        try:
            ip = ipaddress.ip_address(node["server"])
        except ValueError:
            continue
        if not ip.is_global or ip.is_multicast:
            continue
        country = item["country"]
        check(re.fullmatch("[A-Z]{2,3}", country), "Unexpected static node region.")
        result.append(Target(country, ip.version, node["type"], key, (str(ip), node["server_port"])))
    return result


def check_tunnels(group, results, say):
    check(len(group) == len(results) and all(r in ("OK", "google-failed", "cachefly-failed")
                                             for r in results), "Unexpected probe result.")
    required = {n.region for n in group if n.version == 4}
    passed = set()
    count = 0
    for item, result in zip(group, results):
        say(f"  {item.label}: {result}")
        if result == "OK":
            if item.version == 6:
                count += 1
            else:
                passed.add(item.region)
    check(required <= passed, "Missing working IPv4 fallback for " + ", ".join(sorted(required - passed))
          + ". Keeping current network.")
    check(count, "No IPv6 tunnel passed Google and CacheFly. Check IPv6 forwarding, NAT, upstream and MTU.")
    say(f"Validated IPv6 tunnels: {count}/{sum(n.version == 6 for n in group)}.")


@dataclass(frozen=True)
class Plan:
    name: str
    enabled: bool
    project: str


@dataclass(frozen=True)
class Running:
    cid: str
    image: str
    networks: tuple
    dual: bool


class PublisherNetwork:
    def __init__(self, root, say, confirm):
        check(sys.platform.startswith("linux"), "Run this command on the Linux publisher host.")
        check(os.getuid() != 0, "Run as the project owner, not root. Docker may request sudo.")
        check(not any(k in os.environ for k in (SWITCH, "COMPOSE_ENV_FILES", "COMPOSE_DISABLE_ENV_FILE")),
              "Unset shell overrides for INTERCONN_IPV6 and Compose env files first.")
        self.root, self.say, self.confirm = root, say, confirm
        self.env = root / ".env"
        self.settings = root / "runtime/settings.json"
        self.docker, self.compose, _ = docker_commands(root, local_only=True)

    def engine(self, label, *args, **kw):
        return command([*self.docker, *args], self.root, label, **kw)

    def project(self, label, *args, **kw):
        return command([*self.compose, *args], self.root, label, **kw)

    def plan(self):
        cfg = json.loads(self.project("Compose validation", "config", "--format", "json"))
        svc = cfg["services"]["config"]
        net = cfg["networks"]["default"]
        ports = svc["ports"]
        check(set(svc["networks"]) == {"default"} and len(ports) == 1
              and ports[0].get("host_ip") == "127.0.0.1"
              and str(ports[0]["published"]) == str(ports[0]["target"]) == "8787",
              "Unexpected network or published port; expected 127.0.0.1:8787.")
        enabled = net.get("enable_ipv6", False)
        names = [cfg["name"] + "_default" + suffix for suffix in
                 (("_ipv6_true",) if enabled else ("", "_ipv6_false"))]
        check(net["name"] in names, "Compose network does not match the project switch.")
        return Plan(net["name"], enabled, cfg["name"])

    def current(self):
        cid = self.project("Find publisher", "ps", "-q", "config")
        if not cid:
            return None
        check(re.fullmatch("[0-9a-f]{12,64}", cid), "Expected one running config container.")
        fmt = ('{{index .Config.Labels "com.docker.compose.project.working_dir"}}\n'
               '{{.Image}}\n{{json .NetworkSettings.Ports}}\n{{json .NetworkSettings.Networks}}')
        info = self.engine("Inspect publisher", "inspect", "--type", "container", "--format", fmt, cid)
        directory, image, ports, network = info.splitlines()
        check(directory == str(self.root) and re.fullmatch("sha256:[0-9a-f]{64}", image),
              "Container directory or image mismatch. Check the selected Compose project.")
        check(json.loads(ports).get("8787/tcp") == [{"HostIp": "127.0.0.1", "HostPort": "8787"}],
              "Expected the running API only on 127.0.0.1:8787.")
        links = json.loads(network)
        dual = any(n.get("IPAddress") and n.get("GlobalIPv6Address") and n.get("IPv6Gateway")
                   for n in links.values())
        return Running(cid, image, tuple(links), dual)

    def image(self, current):
        tag = self.project("Resolve publisher image", "config", "--images")
        check(tag and not tag.startswith("-") and not re.search(r"\s", tag),
              "Expected a single local publisher image.")
        image = self.engine("Resolve local image", "image", "inspect", "--format", "{{.Id}}", tag)
        check(re.fullmatch("sha256:[0-9a-f]{64}", image) and (not current or current.image == image),
              "Local image differs from the running image. Resolve this before switching.")
        return image

    def compare(self, current, group):
        addresses = list(dict.fromkeys(n.address for n in group))
        host = reachability(addresses)
        data = self.engine("Check config routes", "exec", "-i", current.cid, "python3",
                           "-I", "-B", "-c", WORKER.read_text(), payload={"addresses": addresses},
                           timeout=30 + 4 * len(addresses))
        live = json.loads(data)
        for label, result in (("Host", host), ("config", live)):
            code = int(result["route"])
            status = "OK" if code == 0 else f"errno={code}"
            self.say(f"{label} IPv6 route: {status}")
        for addr, a, b in zip(addresses, host["tcp"], live["tcp"], strict=True):
            check(all(re.fullmatch("OK|timeout|errno-?[0-9]+", x) for x in (a, b)),
                  "Unexpected TCP result.")
            item = next(n for n in group if n.address == addr)
            self.say(f"  {item.region} IPv{item.version} TCP/{int(addr[1])}: host={a} config={b}")
        self.say("A route or TCP connection alone does not prove tunnel health.")
        return host["route"], live["route"]

    def preflight(self, group, model, image):
        version = self.engine("Check Engine version", "version", "--format", "{{.Server.Version}}")
        check(int(version.split(".")[0]) >= 27,
              "Automatic IPv6 subnet allocation requires Docker Engine 27+ for this project.")
        before = require_safe_uplink(self.root, self.say)
        check(any(n.version == 6 for n in group),
              "No public IPv6 literal VLESS or Hysteria2 static target to validate. No switch.")

        self.say(f"Temporary dual-stack bridge: test {len(group)} static outbounds via the running "
                 "image, two at a time. Local stdin only, no mounts, pulls or subscriptions.")
        self.say("Docker may change forwarding/firewall policy even after bridge removal. "
                 "Keep an independent SSH connection available.")
        if not self.confirm("Run the temporary bridge test?"):
            return False
        # A connection may have changed while the operator reviewed the prompt.
        check(require_safe_uplink(self.root, lambda _: None) == before,
              "IPv6 forwarding changed during confirmation. Check the uplink again.")
        doc = model.document()
        nodes = []
        credentials = model.credentials()
        for item in group:
            raw = doc["catalog"]["static_nodes"][item.key]["connection"]
            nodes.append(dict(native_connection(resolve(raw, credentials)), tag="candidate"))
        seconds = min(15, doc["catalog"]["health"]["timeout_seconds"])
        name = "interconn-test-" + secrets.token_hex(8)
        network = self.engine("Create temporary bridge", "network", "create", "--driver",
                              "bridge", "--ipv6", name)
        check(re.fullmatch("[0-9a-f]{64}", network), f"Check temporary bridge {name} manually.")
        try:
            require_safe_uplink(self.root, self.say)
            result = self.engine(
                "Publisher tunnel probes", "run", "--rm", "-i", "--pull=never", "--read-only",
                "--network", network, "--user", f"{os.getuid()}:{os.getgid()}",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=96",
                "--memory=320m", "--log-driver=none", "--ulimit", "core=0",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777,size=64m",
                "--entrypoint", "python3", image, "-I", "-B", "-c", WORKER.read_text(),
                payload={"nodes": nodes, "timeout": seconds},
                timeout=30 + ((len(nodes) + 1) // 2) * (seconds + 10) * 2,
            )
            check_tunnels(group, json.loads(result), self.say)
        finally:
            self.engine(f"Remove temporary bridge {name}", "network", "rm", network)
            if require_safe_uplink(self.root, self.say) != before:
                self.say("Docker changed IPv6 forwarding. Verify host routing and SSH.")
        return True

    def apply(self, enabled, original, current, image, stamp):
        """Recheck after user input. Never blindly retry a possibly successful up."""
        if enabled:
            require_safe_uplink(self.root, lambda _: None)
        check(self.current() == current and self.image(current) == image and self.plan() == original,
              "Publisher changed during review. Check again.")
        check(self.stamp() == stamp, "Runtime or Compose inputs changed. Check again.")
        old = read_private(self.env)
        new = edit_switch(old, enabled)
        check(self.stamp() == stamp, "Publisher files changed. Check again.")
        if old != new:
            atomic_write(self.env, new)
        try:
            planned = self.plan()
            check(planned.enabled == enabled and planned.project == original.project
                  and self.image(current) == image, "Compose did not accept the expected switch and image.")
        except BaseException:
            if old != new and read_private(self.env) == new:
                atomic_write(self.env, old)
            raise
        recovery = "disable" if enabled else "check"
        try:
            self.project("Recreate config", *UP, timeout=120)
            live = self.current()
            check(live and live.image == image and live.networks == (planned.name,)
                  and live.dual == enabled, "Container network or image does not match the plan.")
            if enabled:
                _, code = self.compare(live, [])
                check(code == 0, "The actual publisher still has no IPv6 route.")
        except BaseException:
            self.say(f"Switch not confirmed. Inspect bash start.sh status; run bash start.sh ipv6 {recovery}.")
            raise
        self.say("Network attachment verified. Run bash start.sh status after refresh; "
                 "wait for Ready before refreshing clients.")

    def stamp(self):
        return tuple((s.st_dev, s.st_ino, s.st_ctime_ns, s.st_size)
                     for s in (path.lstat() for path in (self.env, self.settings, self.root / "compose.yml")))

    def run(self, action):
        check(action in ("check", "enable", "disable"), "Select check, enable or disable.")
        plan, current = self.plan(), self.current()
        desired = "dual-stack" if plan.enabled else "original"
        active = ("dual-stack" if current.dual else "IPv4 only") if current else "stopped"
        self.say(f"Publisher: configured={desired}, running={active}")
        if not current and action != "disable":
            raise NetworkError("Start the publisher first: bash start.sh up.")
        if action == "check":
            # No need to load or resolve secrets for a route comparison.
            group = targets(decode(read_private(self.settings))) if self.settings.is_file() else []
            host, live = self.compare(current, group)
            if host:
                self.say("Host route unavailable. Check the host uplink first.")
            elif live:
                self.say("Host has a route but config does not. Use bash start.sh ipv6 enable.")
            return 2 if live else 0

        enabled = action == "enable"
        if (current and current.networks == (plan.name,) and plan.enabled == current.dual == enabled):
            self.say("Already on the requested network; no changes.")
            return 0
        check(sys.stdin.isatty() and sys.stdout.isatty(), "Run the switch in an interactive terminal.")
        check(self.env.is_file() and self.settings.is_file(), "Missing runtime files. Run bash start.sh render.")
        stamp = self.stamp()
        model = load_model(self.settings)
        image = self.image(current)
        if enabled:
            group = targets(model.document())
            host, _ = self.compare(current, group)
            check(host == 0, "The host itself has no IPv6 route. Check its uplink first.")
            if not self.preflight(group, model, image):
                self.say("Cancelled before bridge creation.")
                return 1
        mode = "dual-stack" if enabled else "original"
        self.say(f"Use the {mode} network in {self.root} (.env: INTERCONN_IPV6). "
                 "Recreate only config with the local image; brief API outage at 127.0.0.1:8787. "
                 "No build, pull, Docker restart or local proxy change.")
        if not self.confirm("Recreate config now?" if current else "Start the stopped config service now?"):
            self.say("No project switch or service recreation.")
            return 1
        self.apply(enabled, plan, current, image, stamp)
        return 0
