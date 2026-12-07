# Windows production egress binding and route capture

This is the current operating guide. It supersedes the unimplemented-capture
status in the 18e452f milestone. The historical identity-prerequisite record is
retained, but its kill-switch/service-SID prerequisites are NOT current requirements.
No WFP filters, global direct blocks, executable identity allowlists or kill switch
are installed by this implementation.

## What runs

- `marko-interconnect-dispatcher-client.exe`: two independent SCM modes plus
  `v1-setup`, an interactive register/start/stop/status menu. Creation is manual
  start, LocalSystem, and requires explicit CREATE confirmation. It never replaces
  existing services. Start/stop require separate confirmations.
- `marko-selector-gui.exe`: existing authenticated local selector GUI (the exact
  shipped GUI filename is listed in MANIFEST/SHA256SUMS).
- `marko-capture.exe`: production Wintun packet/routing worker, owned only by forward.
  Its fixed PowerShell commands use Windows NetAdapter/NetTCPIP cmdlets and never
  run at build time. Operator parameters travel as JSON, not interpolated code.
- External runtime dependencies: Windows 10/11 AMD64, elevated operator, Windows
  PowerShell 5.1 with NetAdapter/NetTCPIP, sing-box **1.14.2 Windows AMD64**, and
  the AMD64 `wintun.dll` next to `marko-capture.exe` (and available to sing-box WG
  per its distribution). Use the official signed Wintun 0.14.1 archive:
  https://www.wintun.net/builds/wintun-0.14.1.zip
  Official ZIP SHA-256: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.
  The complete ZIP bundles both dependencies; component-only builds do not. No driver was installed during development.

## Human operating path

1. Build with the CLI menu **Build complete Windows x64 package (ZIP)** or
   `python3 cli.py windows-release`. Extract **all** of `dist/marko-windows-x64.zip`
   to a stable local folder. The complete ZIP needs no separate core or DLL download. Do not move EXEs after registering services.
2. In Windows Network Connections, identify the actual Ethernet/Wi-Fi adapter name.
   In Notepad, save an uplink JSON (UTF-8 without BOM), for example:

   ```json
   {"interface":"Ethernet","helper":"C:\\Marko\\marko-capture.exe"}
   ```

   This is a requested interface, **not proof**. Both services independently invoke
   the native read-only probe: physical/up adapter, preferred family address and
   non-dead physical default gateway. Unknown IPv6 is not captured. Neither family
   available rejects activation. GUID/index/name/family changes end that activation;
   temporary address churn with the same confirmed family does not require restart.
3. Prepare the original policy/dial/WG projections and ingress-password file;
   alternatively use the existing HTTPS profile/expected-device/token-file mode.
   Keep credentials in local files with appropriate Windows permissions; do not
   paste tokens into command arguments. WG projection is read only by WG.
4. Right-click `Setup.cmd` in the extracted folder and choose **Run as administrator**.
   This opens the interactive setup; it does not automatically register or start services.
   Alternatively create a shortcut to the client EXE in Explorer. In Properties, append
   `v1-setup` after the quoted executable target. Choose Advanced → Run as
   administrator. Open it to use the interactive menu (not a pasted shell script).
   First create the WG service with its own WG projection and uplink settings.
   Creation does not start it. Start it separately using the same menu or Services.
5. Choose **1 Create forward service**. First choose **1 Wintun TUN route capture**
   or **2 Explicit proxy only**, then independently choose **1 HTTPS API** or
   **2 Local JSON files**. Only TUN asks for physical uplink settings. HTTPS is
   a configuration source, not a traffic mode. Enter the port, password file
   and operator SID (see `whoami /user`); review the displayed mode, source and
   port before typing CREATE. Start forward only after the bound WG is running
   if policy has private networks. Run the GUI as the configured operator.
6. Stop **MarkoV1Forward** in the menu or Windows Services. It closes its capture
   worker and core, not **MarkoV1WireGuard**. Stop WG only as a separate operator
   action. Existing explicit-proxy clients retain the previous usage contract.
7. On failure, inspect Windows Event Viewer → Windows Logs → Application, sources
   `MarkoV1Forward` / `MarkoV1WireGuard`. Event 1 contains the startup/runtime reason
   (a message-catalog warning may appear; read the event data). Inspect service
   state again: a Start request is not evidence that startup succeeded.

## Routing and ownership

Forward binds all core outer dialers and bootstrap DNS to the observed physical
interface. In takeover mode even Rust direct TCP, UDP and direct/bootstrap DoH
travel through an authenticated **bound direct core outbound**, not an unbound
Rust socket. Core/node failure returns an error, not a second direct transport.
API retrieval occurs before capture; refresh remains disabled during capture,
so its independent HTTPS resolver cannot re-enter capture.

WG itself binds its endpoint outer UDP, direct outbound and bootstrap DoH before
starting its own core. Its peer domain and `ipv6_only` setting are preserved.
Upstream's wireguard-go endpoint resolver callback performs later re-resolution
through this same bound DNS transport. Forward never rewrites WG files, restarts
WG or changes its endpoint. A bounded local status pipe (SCM PID checked) reports
only egress metadata and allowed prefixes, not credentials. Missing bound status,
non-running WG, or unequal private-prefix coverage rejects capture. If a WG service
exists and is running, it is checked even if forward policy has no private prefix.
An unbound legacy WG startup is rejected while the forward topology reservation
exists. No service SID or per-instance outbound authorization is involved.

Capture creates a unique adapter using **WintunCreateAdapter only**; it never opens
an existing adapter. Addresses are 172.31.255.1/30 and fd7a:6d61:726b:ffff::1/126;
collisions reject startup. The actual route plan covers confirmed address families,
subtracting WG private networks, loopback, link-local and multicast. Managed
public addresses occur in exactly one generated prefix. More-specific existing
routes remain OS routing decisions; this is not a universal traffic enforcement
claim. The adapter's DNS addresses (.2 / ::2) are intercepted at the packet port
and sent to the existing managed UDP resolver. Other interfaces' DNS is unchanged.
Windows resolver choice and TCP DNS fallback remain platform acceptance items;
there is no new raw TCP DNS listener.

Addresses, DNS and routes are configured only on this new adapter, in ActiveStore.
Partial install failure, normal stop and observed core/helper failure unwind by
closing the live create handle. No Delete-NetRoute, historical route replay,
flush-all operation, persisted WFP policy or ownership-by-route-key is used.
Physical uplink / WG topology is rechecked every ~3 seconds plus bounded native
probe time; this is not instantaneous link-failover detection. Sockets remain
bound during that interval. This is NOT a promise of machine-wide outage on fault.

## Failure and recovery in plain language

| Situation | Current action | Affected scope / next step |
|---|---|---|
| No physical gateway or unknown IPv6 | Refuse unavailable family (both missing: refuse start) | Restore the physical connection; restart the affected service explicitly |
| Uplink GUID/index/family changes | Service exits; forward closes its own adapter | WG and forward independently require operator restart with new settings; no silent interface switch |
| WG not ready / private prefix mismatch | Forward refuses capture or stops its own activation | Check WG status and matching original projections; forward never starts/reconfigures WG |
| Existing Marko adapter / address collision | Refuse new route install | Stop forward. In Device Manager/Network Connections identify the stale **MarkoForward** adapter; only after verifying it is this client's abandoned adapter, remove that adapter interactively. Do not delete WG or generic routes |
| Failed core / helper / partial route install | Fail the forward service and close owned resources | Ordinary connectivity is not deliberately blocked. Fix cause and explicitly restart |
| Crash leaves an adapter behind | Do not adopt or delete it from history | Same explicit stale-adapter review; automatic orphan recovery is **not implemented** |
| DDNS temporarily fails | Upstream WG resolver retry behavior; no OS-DNS/unbound fallback added | Existing endpoint may remain usable; recovery is owned by WG, not forward |
| API/profile changes during capture | No hot refresh in capture mode | Stop/restart forward to take a new snapshot; WG remains independent |

## Evidence and limits

Host tests use the original producer sample for parsing/start, plus explicitly
modified loopback fixtures for application traffic. The bound-core test uses
Linux `lo` only as a test interface; it is not a Linux client product or a Windows
physical-interface test. It passes HTTPS acquisition → real core → TCP/UDP/DoH →
selection → failed refresh preserves old core → stop. A real WG test uses bound
loopback DoH, changes peer IP from 127.0.0.1 to 127.0.0.2, injects SERVFAIL and
recovers, then completes encrypted TCP ping/pong with a second real core. This
host fixture uses IPv4-only peers and system:false; production preserves the
original system:true/ipv6_only. Real IPv6 DDNS/system-interface behavior is untested.

Controlled tests cover physical-observation loss/change/recovery, private/loopback
exclusion, one route match per managed destination, partial-install owned rollback,
helper EOF/failure, packet TCP/UDP, and managed DNS through the packet stack.
Windows AMD64 service, GUI and capture helper are actually linked.

**Not Windows-tested:** SCM creation/start/stop, event logging, status-pipe ACL,
PowerShell route/DNS effects, Wintun ring/driver cleanup after abnormal termination,
Windows interface-bound sockets, IPv6 DDNS, or existing WG SSH continuity across
forward stop/start. No Windows runtime claim is made from linkage or host tests.
**Still not implemented:** automatic orphan cleanup, live uplink handover, capture
hot-refresh, raw TCP DNS listener, full GUI/profile/setup dashboard, and any global
kill switch (explicitly out of scope). Existing successful core replacement in
explicit-proxy mode can interrupt old TCP/UDP connections.

### Native bind preflight nuance

The pinned sing library skips binding for loopback/multicast destinations; those
are also excluded from capture, so this is not a recursive fallback. Its Windows
wildcard UDP path tries IPv4 and IPv6 socket options but ignores the bind6 error.
The new native probe explicitly tests those same options on disposable UDP
sockets and requires bind6 success before reporting IPv6 available. It sends no
packet. Subsequent OS/interface changes are still runtime events, not a permanent
proof; rechecks end the activation when the observation changes. Host negative
binding tests therefore use this container's own assigned non-loopback address,
not a loopback address that upstream deliberately exempts. No remote test target
is used. IPv6 loopback payload tests are transport evidence, not proof of Windows
IPv6 interface binding. Raw ICMP forwarding is not implemented.

To change registered launch arguments, stop the specific service first, then use
setup menu 7 to remove only that stopped registration after DELETE confirmation.
Recreate it using the menu. Removal never deletes files, adapters or routes and
never targets the other service. Native status-pipe replies have a bounded wait;
a stalled WG reporter cannot hold forward shutdown indefinitely.

### Reproducibility notes

The first bound-refresh test fed an unbound fixture back into a bound policy and
correctly got a dial-identity mismatch; the host fixture now applies the same
binding to both snapshots. A loopback-only negative bind test was invalid because
upstream explicitly exempts loopback; it was replaced by the local assigned-IP
trap described above. The first WG payload fixture used a loopback **inner**
destination and gVisor dropped it as martian; the passing fixture uses a synthetic
192.0.2.9 inner destination, rewritten by the test peer to its local echo server,
with every other destination rejected. No product exception was added for tests.
A full-suite attempt omitted the legacy SING_BOX environment variable; the full
repeat supplied it and passed. These earlier attempts are not counted as passes.
