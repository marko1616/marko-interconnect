# Deferred Features & TODO Archive

**Active work:** [Interconn V4 TODO](todo-v4.md). This archive preserves deferred decisions.

This document tracks features that were considered, scoped, and intentionally deferred rather than dropped silently.

## TODO-001: Windows Service Mode `AutoStart` for WireGuard (`MarkoV1WireGuard`)

- **Status**: Deferred (Archived per user decision on 2026-12-14)
- **Affected Layers**: `client/src/v1/desktop/installer.rs`, `client/src/v1/desktop/native.rs`, `client/interconn-iced-ui/`
- **Current Behavior**:
  - All three Windows Service Mode services (`MarkoManager`, `MarkoV1Forward`, `MarkoV1WireGuard`) remain registered with `ServiceStartType::OnDemand`.
  - Portable mode remains the default user-owned runtime and does not install or mutate Windows services.

### Motivation & Deferred Scope

In Windows Service Mode, making `MarkoV1WireGuard` start automatically at boot (`ServiceStartType::AutoStart`, optionally Delayed Auto-Start) would allow the `wg0` intranet overlay (`10.77.0.x`) to come up before interactive desktop login so remote SSH/RDP access to the Windows host works immediately after a reboot.

### Design Notes for When Reopened

1. **Opt-in only**: Keep `OnDemand` as the default; enable `AutoStart` only when Windows Service Mode is installed, WireGuard is configured for the device, and the user explicitly toggles boot auto-start.
2. **Boot-time uplink readiness**: Early in Windows boot, the selected physical NIC or Hyper-V bridge may not have DHCP/RA routes yet. `service_run(wg = true)` must perform bounded backoff retries against `Binding::from_helper` (and offline cached WG projection if the publisher is temporarily unreachable) instead of failing out permanently on the first probe.
3. **SCM dependency / delayed start**: Prefer `DelayedAutoStart` (or `Tcpip` / `Nsi` service dependencies) so Wintun and IP Helper APIs are initialized before `marko-capture.exe --wg` runs.
4. **Live Windows verification required**: Must be verified across a real Windows reboot (before desktop login, after login, and with NIC initially disconnected then reconnected).
