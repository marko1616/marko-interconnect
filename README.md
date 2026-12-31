# marko-interconnect

English | [中文](README_zh.md)

**Interconn** is a personal proxy profile publisher and portable Windows desktop client built around **sing-box 1.14.12**. Use [marko1616/marko-interconnect](https://github.com/marko1616/marko-interconnect) for new checkouts. Older local folders may still be named `singbox-config-service`.

- **Config Publisher (`server/` + `cli.py`)**: Runs on Linux via Docker Compose behind your HTTPS reverse proxy. Pulls one or more HTTPS node subscriptions, probes node health, and serves per-device profiles for Android (SFA) and Windows.
- **Windows Portable Client (`client/` + `client/interconn-iced-ui/`)**: Green, zero-install desktop app (`interconn-client.exe`) with a GPU-accelerated `iced` UI. Stores everything inside its own `data/` folder, runs a local HTTP/SOCKS5 proxy (`127.0.0.1:10808`) alongside optional TUN system capture (Wintun + per-connection process names), and runs WireGuard independently on the same Wintun adapter as capture.

## Repository Layout

```text
start.sh / cli.py            Isolated CLI & interactive menu
scripts/                     Build, check documentation, audit proofs and verify ZIPs
tests/formal/                Seeded Rust observations checked by Lean
management/                  Docker runner, private settings rendering, release packaging
server/                      Python profile publisher (python -m server)
client/                      Rust forwarder, broker, launcher & Windows helpers
  capture/                   Go Wintun packet capture + Windows process lookup
  interconn-iced-ui/         Native GPU-accelerated desktop GUI (iced)
docs/                        User & technical guides
```

## Quick Start

### 1. Server (Docker Compose)

Use a Linux x86-64 host with Git, Python 3.11+ with venv, Docker Compose v2, an HTTPS subscription and your own domain. [Point HTTPS at the host’s 127.0.0.1:8787](docs/server-v2.md). Keep keys out of logs. From a new folder:

```bash
git clone https://github.com/marko1616/marko-interconnect.git && cd marko-interconnect && bash start.sh setup
```

Already in the repository? Just run `bash start.sh setup`. Paste your domain, then your HTTPS subscription (hidden). Confirm the v2 settings and separately confirm the Docker build/start. No JSON or manual keys. Existing settings are reused. Wait for **Ready**. If pending, run `bash start.sh status`; for stale data run `bash start.sh diagnose`.

For IPv6 node checks, choose **Publisher IPv6 (check / enable / disable)** in
the local menu or run `bash start.sh ipv6 check`. See
[dual-stack preflight and recovery](docs/server-v2.md#ipv6-node-probes).

In a private terminal, choose **Pair → windows**, confirm and copy the entire `interconn://` line. To repeat, run `bash start.sh pair`. For Android, choose **phone** and paste the resulting URL into SFA as a remote profile. Both are reusable credentials: keep them out of chat, logs and screenshots.

### 2. Windows Portable Client

1. Download `interconn-client-windows-x64.zip` from an approved GitHub Release. If there is no release, use **Actions → Interconn → successful run → Artifacts → windows-x64** and unpack the outer archive first. [Build locally or run the workflow](docs/engineering.md) if needed.
2. Extract the entire client ZIP and double-click **`interconn-client.exe`**. Paste the link into **Server URL or Connection String**, leave **Device Token** blank and confirm the uplink.
3. Click **Connect & Verify → Start Interconn**. Keep System Capture off for the first [connection check](docs/windows-desktop.md).
   - **Local HTTP / SOCKS5 Proxy**: runs on `127.0.0.1:10808` (no auth by default on loopback; LAN sharing requires auth).
   - **TUN System Capture**: optional toggle (requires UAC), runs simultaneously with the local proxy and shows process names for captured TCP & UDP connections.
   - **WireGuard Intranet**: starts and stops independently from Forward. WireGuard and system capture use one `Interconn-…` adapter, not a separate `wg0`. The proxy alone needs no adapter.

## Documentation

- [Engineering acceptance, CI and release steps](docs/engineering.md) — `bash start.sh verify` runs all host checks; `bash scripts/engineering.sh` also builds and checks the package.

- [IRM-1 routing contracts and Lean proofs](docs/modules/README.md) · [Windows implementation, DNS privacy and known gaps](client/docs/irm1.md) (Chinese).
  - Check all IRM-1 proof modules with Lean 4.19.0 and audit their axiom dependencies: `bash start.sh check-lean --audit`.

- [Windows Portable Client Guide](docs/windows-desktop.md) — setup, proxy + TUN, live connections, logs, and recovery (also shipped in the ZIP as `START-HERE.md`).
- [Server Configuration (v2)](docs/server-v2.md) — subscriptions, rename rules, country & custom selectors, routing policies, DNS, and WireGuard networks.
- [Profile API Reference (`/v1/profiles`)](docs/v1-profiles.md) — Windows v1 policy/dial/WireGuard endpoints and Android SFA URLs.
- [Architecture & Engineering Contracts](docs/architecture.md) — module boundaries, Rust type contracts, and test commands.
- [Contract Boundaries & Underspecified Behavior](docs/modules/Boundaries.md) — when Direct is still allowed, why the same exit can hide different DNS traces, and what is already forbidden.
- [Interconn V4 TODO](docs/todo-v4.md) — Windows acceptance, product decisions and remaining IRM-1 work.
