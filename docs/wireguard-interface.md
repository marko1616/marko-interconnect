# Windows services bound to the WireGuard IP

The only supported engine is **sing-box 1.14.2**. The Rust client supervises that
engine; it is not a Mihomo/Xray backend abstraction. Protocol support inside
sing-box is separate from supporting multiple engines.

## Enable a separate wg0

In `private-config/settings.json`, edit the **existing Windows device**:

- Set its device-level `platform` to `"windows"`.
- In its existing `wireguard` object add `"system": true` and `"name": "wg0"`.
- Preserve the device's real `address`, keys, endpoint, port, MTU and service list.
  Its address remains a unique host identity such as `10.77.0.2/32` in this input.
  The example IP is not a new allocation: use the address already assigned to
  this device and allowed for its public key on the remote peer.

These are additions to the existing object, not a replacement settings file:

```json
{
  "platform": "windows",
  "wireguard": {
    "system": true,
    "name": "wg0"
  }
}
```

Use the existing project manager to render settings and rebuild/restart the
publisher with this source update. Refresh and apply the device's composed
`/api/config` or client bundle, not a `proxyonly` URL. Run the Windows client/core
with administrator privileges. No Rust client rebuild is required for this
server-side configuration change; it already accepts verified sing-box profiles.

When sing-box starts, the expected adapters are independent:

| Adapter | Purpose | Address |
| --- | --- | --- |
| `tun0` (when TUN ingress is selected) | General traffic capture | Existing `172.19.0.1/30` and IPv6 address |
| `wg0` | WireGuard overlay, including local services | This device's WG IP, generated with `/24` |

Set the application's **listen/bind address to that host's `10.77.0.x`**, with its
service port. Do not enter `10.77.0.0/24`, `wg0`, or the endpoint tag `wg-ipv6` into
an IP-address field. Avoid `0.0.0.0` if the service should listen only on WG.
Start the service after `wg0` exists; after a core restart, verify its listener
again because the adapter/IP is tied to sing-box's lifetime.

## Why /24 is generated from a /32 identity

The endpoint uses `system: true`, `name: wg0`, and the assigned host IP with the
overlay prefix (`10.77.0.0/24`). This creates an OS-visible TUN/Wintun interface
backed by userspace WireGuard, **not a separate kernel WireGuard service**.
On Windows, keeping `/32` would expose the local IP but not provide an on-link
return route to the other overlay peers. The generated `/24` supplies that
connected prefix; the input identity remains `/32` for validation and uniqueness.
`allowed_ips` remains the existing overlay; no Internet default route is added.

When ordinary TUN ingress is enabled, its `route_exclude_address` excludes the
overlay so peer traffic follows the `wg0` route. Decrypted packets addressed
within the overlay go to the OS rather than sing-box's internal gVisor routing.
No additional inbound-to-direct sing-box rule is needed for local services.
This also means those native service connections are subject to the OS firewall,
**not the dispatcher's per-application proxy rules**. The Windows backend enables
IP forwarding on its interface; transit behavior is also subject to host routing
and firewall policy. This change adds no hub/transit-routing configuration and
does not configure the remote peer firewall.

## Compatibility and validation

- Opt-in: omitting `system` keeps the old internal WireGuard mode and `/32`.
  Explicit `system: false` also restores that mode; remove `name` when disabling.
- `system: true` requires explicit `platform: windows` or `platform: linux`.
  Android and unspecified platforms keep the existing behavior and reject this
  opt-in instead of shipping an unusable second-interface configuration.
- Name defaults to `wg0`. Custom names allow 1–15 ASCII letters, digits, `_`, `-`;
  `lo` and `tun0` are reserved. Names cannot already exist on the client host.
- Overlay network/broadcast addresses (`.0`, `.255`) are rejected in system mode.
- The generated endpoint works with mixed-only, TUN-only or combined ingress.
  Legacy full variants retain it; legacy proxyonly variants omit it entirely.
- Changing `system` or `name` changes the client contract/cache identity.
- Windows TUN `strict_route` restricts native outbound DNS queries to remote port
  53 on other interfaces, including WG. This is not a blanket ban on an inbound
  DNS listener; applications querying a WG DNS server need separate consideration.

## Windows acceptance (not yet performed here)

Read-only checks in PowerShell after applying the new profile:

```powershell
Get-NetIPAddress -InterfaceAlias wg0 -AddressFamily IPv4
Get-NetRoute -InterfaceAlias wg0 -AddressFamily IPv4
Get-NetTCPConnection -State Listen
```

Confirm the assigned WG host IP with prefix 24, an on-link `10.77.0.0/24` route
on wg0, and the service listener on that exact host IP/port. Then access the
service from another real WG peer, verifying both request and reply. For a UDP
service inspect its UDP listener and test its actual protocol instead.

Windows Firewall may require a scoped inbound rule for the service's program or
port and expected WG peer addresses; do not disable the firewall globally. Keep
the service's own authentication. Existing interfaces/subnets named wg0 or
covering this overlay must be resolved before activation.

Also check core restart/reconnect recovery and ordinary proxy traffic with tun0
still enabled. Failure to create wg0, failed handshake, no route, no listener and
firewall rejection are distinct failures. A successful `sing-box check` proves
none of these runtime conditions. Our build environment has neither Windows nor
TUN/network-administration privileges, so actual Windows adapter creation and
remote peer-to-service traffic remain unverified. No live host changes are made.

## Upstream evidence

- [WireGuard endpoint fields](https://sing-box.sagernet.org/configuration/endpoint/wireguard/)
- [1.14.2 system device and platform route options](https://github.com/SagerNet/sing-box/blob/v1.14.2/transport/wireguard/device_system.go)
- [1.14.2 system-stack packet dispatch](https://github.com/SagerNet/sing-box/blob/v1.14.2/transport/wireguard/device_system_stack.go)
- [Pinned Windows TUN lifecycle](https://github.com/SagerNet/sing-tun/blob/ddaa4ca25e3b/tun_windows.go)
- [Pinned Windows address prefix setup](https://github.com/SagerNet/sing-tun/blob/ddaa4ca25e3b/internal/winipcfg/luid.go)

The upstream system-device comment explicitly calls Windows untested; source
inspection and configuration checks are not a substitute for the acceptance above.
