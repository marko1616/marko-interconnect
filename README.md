# marko-interconnect

English | [中文](README_zh.md)

**Interconn** is a personal proxy profile publisher and portable Windows desktop client built around **sing-box 1.14.2**. The repository path remains `singbox-config-service`.

- **Config Publisher (`server/` + `cli.py`)**: Runs on Linux via Docker Compose behind your HTTPS reverse proxy. Pulls one or more HTTPS node subscriptions, probes node health, and serves per-device profiles for Android (SFA) and Windows.
- **Windows Portable Client (`client/` + `client/interconn-iced-ui/`)**: Green, zero-install desktop app (`interconn-client.exe`) with a GPU-accelerated `iced` UI. Stores everything inside its own `data/` folder, runs a local HTTP/SOCKS5 proxy (`127.0.0.1:10808`) alongside optional TUN system capture (Wintun + per-connection process names), and manages an independent WireGuard intranet interface.

## Repository Layout

```text
cli.py                       Project CLI & interactive menu
management/                  Docker runner, private settings rendering, release packaging
server/                      Python profile publisher (python -m server)
client/                      Rust forwarder, broker, launcher & Windows helpers
  capture/                   Go Wintun packet capture + Windows process lookup
  interconn-iced-ui/         Native GPU-accelerated desktop GUI (iced)
docs/                        User & technical guides
```

## Quick Start

### 1. Server (Docker Compose)

The server listens on `127.0.0.1:8787` and expects an existing HTTPS reverse proxy forwarding requests to it.

```bash
# Install CLI dependencies into a virtualenv, then launch the interactive menu
python3 cli.py
```

Or run steps directly:

```bash
python3 cli.py init      # Create private-config/settings.json (git-ignored)
# Edit private-config/settings.json and secrets locally
python3 cli.py render    # Validate settings and render runtime config
python3 cli.py build     # Build the Docker image (pinned sing-box 1.14.2)
python3 cli.py up        # Start the publisher
```

Verify readiness by checking `/healthz` for `"ready": true`. Never commit `private-config/` or log URLs containing API keys at the reverse proxy.

### 2. Windows Portable Client

1. Extract the Windows x64 release ZIP to any folder and double-click **`interconn-client.exe`**.
2. Paste your `interconn://` connection string (or HTTPS API base URL + device token) and select your uplink network adapter.
3. Click **Start**:
   - **Local HTTP / SOCKS5 Proxy**: runs on `127.0.0.1:10808` (no auth by default on loopback; LAN sharing requires auth).
   - **TUN System Capture**: optional toggle (requires UAC), runs simultaneously with the local proxy and shows process names for captured TCP & UDP connections.
   - **WireGuard Intranet**: starts and stops independently from Forward.

## Documentation

- [IRM-1 routing contracts and Lean proofs](docs/modules/README.md) · [Windows implementation, DNS privacy and known gaps](client/docs/irm1.md) (Chinese).
  - Check the four IRM-1 proof modules with Lean 4.19.0 and audit their axiom dependencies: `python3 cli.py check-lean --audit`.

- [Windows Portable Client Guide](docs/windows-desktop.md) — setup, proxy + TUN, live connections, logs, and recovery (also shipped in the ZIP as `START-HERE.md`).
- [Server Configuration (v2)](docs/server-v2.md) — subscriptions, rename rules, country & custom selectors, routing policies, DNS, and WireGuard networks.
- [Profile API Reference (`/v1/profiles`)](docs/v1-profiles.md) — Windows v1 policy/dial/WireGuard endpoints and Android SFA URLs.
- [Architecture & Engineering Contracts](docs/architecture.md) — module boundaries, Rust type contracts, and test commands.
- [Known Undefined Behavior (UB)](docs/undefined-behavior.md) — archived out-of-scope edge cases and routing workarounds.
- [Interconn V4 TODO](docs/todo-v4.md) — Windows acceptance, product decisions and remaining IRM-1 work.
- [Deferred Features & TODO Archive](docs/todo.md) — scoped items intentionally deferred for later work.
