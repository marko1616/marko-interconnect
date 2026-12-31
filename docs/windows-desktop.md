# interconn-client (Windows x64 Portable)

## Extract and Launch

1. Get `interconn-client-windows-x64.zip` from the approved release. For an Actions download, unpack `windows-x64.zip` first. Extract the entire client ZIP into a new writable folder.
2. Double-click **`interconn-client.exe`**.

Portable mode is the default: no CLI flags, installer, or Windows services are required.
- Binaries live in `bin/` (`interconn-iced-ui.exe`, `marko-interconnect-dispatcher-client.exe`, `marko-capture.exe`, `sing-box.exe`, `libcronet.dll`, `wintun.dll`).
- All runtime state, preferences, encrypted credentials, and logs stay inside `data/` next to `interconn-client.exe`.
- Do not separate `interconn-client.exe` from `bin/`, and do not move the folder while the client is running.

## First-Time Setup

1. On startup, the client verifies component integrity and scans local network adapters and routes (read-only).
2. On the publisher run `bash start.sh pair`, choose **windows**, and confirm in a private terminal. Paste the entire `interconn://` line into **Server URL or Connection String**. Leave **Device Token** blank. The alternative is an HTTPS base URL and a separate device token.
3. Check **Network Uplink**. Use the adapter that reaches the Internet (Wi-Fi, Ethernet or an uplink bridge). Click **Connect & Verify**. If no profiles are ready, check `bash start.sh status` on the publisher and retry.
4. Keep a ready profile selected (for example `global-proxyonly` on a new publisher). Leave **System Capture** off. Click **Start Interconn**. For a default local-only setup, open PowerShell and paste:

```powershell
curl.exe --fail --show-error --proxy http://127.0.0.1:10808 https://example.com/
```

Look for **Example Domain** and the connection in the client. This sends a real HTTPS request through the selected policy. If it fails, check that Forward is running, the displayed port matches, and the publisher is ready. Click **Stop** when done. If you changed the port or enabled authentication, use those settings instead of the default example.

## Upgrade and go back

Stop Forward and WireGuard, exit the application and keep the old folder intact. Extract the new ZIP beside it. On the same PC and Windows account, copy the closed client's `data/` folder to the new directory if you want to retain settings. Never mix the two `bin/` folders. Launch only the new copy and repeat the check above. If it fails, stop and exit it before reopening the original executable in the old directory. Keep both copies private.

## Local Proxy, TUN Capture, and WireGuard

The local proxy, system capture and WireGuard have separate controls. The last two share a single Windows network adapter.

- **Local HTTP / SOCKS5 Proxy (always on while Forward runs)**
  - HTTP/1.0 and 1.1: plain HTTP uses an absolute URL, HTTPS uses CONNECT. Each new request on a reused HTTP connection is authenticated and routed separately. WebSocket upgrades, streamed bodies and chunked uploads are supported. Do not send proxy credentials as origin credentials.
  - Default listen address: `127.0.0.1:10808` with no authentication on loopback.
  - Configurable Listen IP, Port (`0` = auto), Username (`interconn`), and Password in **Settings**.
  - **Allow LAN sharing (non-loopback)** is off by default and requires proxy authentication. LAN sharing does not enable UDP ASSOCIATE for remote clients (reply 0x02).
  - **SOCKS5 UDP**: keep the TCP control connection open and use the returned relay address, not the proxy port. Send unfragmented datagrams from one local endpoint. Multiple targets can share the association. Only matching replies are delivered.
  - Use **Copy Proxy URL** to copy active `http://` and `socks5://` endpoints.
- **TUN System Capture (optional, requires UAC)**
  - When **OFF**: use the local HTTP/SOCKS5 listener for Forward. WireGuard still routes configured intranet addresses when running.
  - **Portable: turn off TUN and click Apply Settings.** When only disabling capture (optionally also changing reload timers/route), the running mixed proxy, current selection and core stay in place. No new profile request or adapter scan is needed for this change. Existing connections through TUN itself can end. Changing profile, uplink, password or listener at the same time still uses the normal reconfiguration path.
  - Look for `capture.disabled` with `forward_preserved=true` in the broker log. When Windows retains a verified inactive row, `adapter.parked` in the Guardian log means the healthy proxy continues on its current PID. A later request needing a new adapter may replace the worker and interrupt connections (`adapter.renew`). A release warning still needs attention; do not delete an adapter by name.
  - When **ON**: system traffic is captured through an instance-owned Wintun adapter (`Interconn-<nonce>`) while the local HTTP/SOCKS5 proxy stays active at the same time.
  - Voice and streaming: ordinary TUN UDP stays active with traffic in either direction. For a smoke check, listen without transmitting for over a minute and then speak again. Compare with local SOCKS5 UDP with capture off if your app supports it.
  - **TUN active** means the portable runtime reports a live capture and a running capture phase. A local proxy alone does **not** intercept other applications. A persistent warning across pages means TUN is connecting, failed, blocked, or unconfirmed. Non-proxied apps may go direct. A service without capture telemetry cannot confirm TUN. A green proxy-only status means TUN is deliberately off.
  - Check **Logs** on failure. After automatic retries stop, use **Restart TUN** for a capture failure. If adapter release is unconfirmed, stop Forward and WireGuard and use **Settings → Recover**. A Down row alone is not proof of release. If two checks agree on the exact inactive interface with no PnP device, IP interfaces, addresses, DNS or routes, the runtime can switch to a fresh identity without deleting the row. Otherwise, if still blocked, exit and restart Windows. If Windows retains four such rows, restart Windows before creating more. Never delete an adapter by name.
  - Stopping capture requests withdrawal of its general routes and DNS. This is not a system-wide kill switch.
- **WireGuard Intranet (independent, requires UAC)**
  - The first of WireGuard or capture creates a single `Interconn-<nonce>` Wintun adapter. Starting the other reuses it. WireGuard alone still needs this adapter for the Windows intranet address and inbound traffic. Neither running means no adapter is required. `wg0` remains a profile name; portable mode no longer creates a second adapter under that name.
  - `marko-capture.exe --shared` runs wireguard-go. Private IP packets enter the tunnel before general capture. Peer and uplink changes normally apply in place; DDNS refresh uses the pinned uplink. If the private prefixes change, stop Forward, reload WireGuard, then restart Forward with the matching profile.
  - Stop Forward to keep WireGuard and its existing sessions, subject to peer reachability. Stop WireGuard to withdraw private access: the mixed proxy rejects new private requests; capture does not forward reserved private packets to the general proxy. Existing connections using a removed local address may need to reconnect.
  - The last stop or confirmed Windows sign-out closes the adapter. Cancelling shutdown leaves it running. A forced shutdown may leave a stale device. On upgrade, exit the old client first. An existing `wg0` (even Down) is not a portable startup blocker by name. No migration or deletion by alias. If another interface actually uses the same WireGuard address or private route, check the indicated interface and stop the conflicting connection in its owning client or change the network configuration. Use Stop All for this session or Recover for verified leftovers. Neither invokes manual Debug actions.
  - A shared helper crash affects **both** roles. The Guardian checks the confirmed role set even while the window is hidden. Losing the WG supervisor triggers a coordinated rebuild; a capture retry alone is not full recovery. Check both statuses. Connections can drop and traffic can go direct while rebuilding.
- **Start with Latest Config** requires the publisher. **Start with Cached Config** revalidates the saved profile locally instead of waiting for the API. The dashboard prefers the cache when present and shows its age. On first setup, after upgrading from unscoped caches or when the device/profile changes, use Latest once. A missing, unreadable or invalid cache is an error, not permission to switch sources. Network probes and uplink/adapter checks still run.
  - Windows protects the local cache with DPAPI. Forward uses the normalized publisher, device and profile; WireGuard has a separate device-wide entry. If enabled but not already running, WG needs a valid entry too. A live WG is not restarted just to start Forward. An offline start cannot learn about server-side changes or revocations. Keep the entire data folder private.
  - **Reload via Current Config** requests fresh documents via the running policy and its selected outbound, including in proxy-only mode. It does not force a proxy if policy says Direct. **Direct Reload** uses Forward’s bound direct outbound on the selected uplink, bypassing TUN and FakeIP. Neither command changes your automatic preferences. Both require Forward. In portable mode they also request a separate refresh for a running WG; with only WG running, **Reload WG** uses its configured route. Separate Windows services cannot share a Forward snapshot: explicit route buttons refresh Forward only; WG needs its own system/uplink route.
  - Under **Settings → Automatic Reload Route**, choose Current, Current → Direct, Uplink, or legacy System. The optional direct retry applies only to a failed node connection, never a policy Reject, WG-only destination, certificate failure or HTTP response. System means Windows routing, not necessarily the current config.
  - Automatic interval defaults to 60 seconds; choose 10–86400 or 0 to disable timers, retries and the after-cache-start check. Retry 0 uses the regular interval. **Reload after cached start** runs in the background after readiness. Editing these preferences alone applies live in portable mode. New UI profiles default to Current with a background check; existing preferences are preserved.
  - A requested reload is not confirmation of activation. Rule updates apply in place; dial changes stage and verify a replacement before swapping. Failure keeps the active configuration. Changed private prefixes with TUN require a Forward restart instead of silently changing routes.

### Check the shared adapter and plain HTTP proxy

With WireGuard running, check a known internal HTTP URL, then repeat through the mixed proxy with TUN off and on. In PowerShell, substitute your actual port and a URL served by your own peer. For example, in the default loopback mode:

```powershell
Get-NetAdapter -IncludeHidden | Where-Object Name -Like 'Interconn-*'
curl.exe --noproxy "*" --max-time 10 -o NUL -w "%{http_code}" http://10.77.0.1:8123/map/0
curl.exe --noproxy "no-bypass.invalid" --proxy http://127.0.0.1:10808 --max-time 10 -o NUL -w "%{http_code}" http://10.77.0.1:8123/map/0
```

Expect the same application response and one active adapter. A proxy 407 requires credentials. A proxy 403 for this private address calls for checking WG status, allowed prefixes and the selected profile. If both paths fail, check the peer, server listener and firewall. Stop Forward and check direct access again; stop WireGuard last to check adapter removal. To test the inverse order, keep Forward running and stop WireGuard: a new private proxy request must not reach the peer.

## Dashboard, Proxies, Traffic, Logs, and Settings

- **Dashboard**: start/stop Forward and WireGuard, choose a one-shot refresh route, inspect current profile revision and refresh status (including offline cache fallback), switch profile, toggle TUN, monitor live throughput, and jump to active selectors.
- **Proxies**: browse selector groups, choose **Reload via Current Config** or **Direct Reload**, and switch nodes live (verified by read-back from Forward; node lists refresh automatically after hot-reload). A group marked **Unreferenced** is still selectable. Its selection cannot change traffic until a rule or Final references it (possibly through another group). This is not a traffic counter: all possible subgroup choices count, even inactive ones. Manual choices carry across live reloads in the same Forward run when the direct member remains available, not across restarts. The selector response has a 1 MiB pipe limit, with 4 KiB reserved for the broker envelope.
- **DNS privacy**: Forward never guesses a real IP's name from past DNS replies. To block a lookup, supply the hostname to the proxy or match a known TUN process and put a reject rule before any rule that might resolve it. Check the fallback for missing names or processes. Process rules cannot undo DNS queries the application already sent. Routing via a proxy does not disable DNS.
- **Traffic & Connections**: live throughput graph and connection list covering HTTP, SOCKS5, TUN TCP (`tun`), and TUN UDP (`tun/udp`). Captured TUN connections resolve and display the Windows process name (or `null` if unavailable / non-TUN). Click any row to copy the full connection details; filter by host, route, inbound, or process name.
- **Logs**: live searchable log stream with level filters (`Error` / `Warn` / `Info` / `Debug` / `Trace`). Click any line to copy it.
- **Settings**:
  - Uplink adapter, profile, TUN toggle, **Automatic Reload Route**, **Auto-Refresh Interval** (`0` = manual only, or `10-86400` seconds with quick presets), and local HTTP/SOCKS5 proxy options.
  - **Graphics Renderer**: `Auto`, `DirectX 12`, or `Vulkan` via `wgpu` (restart to apply; active GPU/backend is shown underneath and logged at startup, with automatic DX12 WARP fallback when no hardware GPU is present).
  - **Monospace Font**: JetBrains Mono (built-in), Terminess Nerd, or Cascadia Mono.
  - **Debug → Inspect Processes & Adapters** (portable): inspection is read-only. Prefer stopping the owning VPN first. For a stuck engine or tunnel, choose **Force Kill** or **Force Remove** beside one target. This can affect other clients, even while connected. Check the path and PID or the device instance and GUID, read the warning banner, then check the Windows administrator prompt (default No). Cancel if unsure.
    - **At your own risk:** remote access may disconnect, traffic may go direct, unsaved data may be lost and a reboot or reinstall may be needed. No undo. Do not rely on the tunnel being changed. A service or supervisor can restart it.
    - Force Kill supports identifiable sing-box.exe, marko-capture.exe and wireguard.exe processes. Force Remove requests a single verified Wintun/WireGuard software device uninstall, not a driver package purge. An interface row without an identifiable device has no removal button. Windows may reject the request or keep a row after uninstall. Inspect again to see changes; the app never reboots the computer for you.
  - **Debug — TUN Capture**: adjusts the automatic restart budget (default 3 retries per 10 minutes; `0` disables auto-retry) for the current session.
  - **Clear Saved Credentials**: stops this instance and removes only `data/session.json`; preferences remain intact.
  - **Windows Service Mode (Opt-In)**: stays off by default and completely isolated from portable folders.

## Logs and Diagnostics

- **Info**: follow `operation.begin` to `operation.ok` or `operation.failed` by ID within a broker run. Worker flags and `tun_requested` describe intent/liveness, **not** proof of capture. Check `capture.launch.ready`, `forward.ingress.ready` and subsequent stop/retry events. For a failed Apply, look for the rollback result.
- **Debug**: inspect per-attempt API timings, response size, uplink checks, core startup and refresh trigger. `GET /v1/…` is the logical endpoint without the deployment prefix. `route=system` uses OS routing; `route=uplink` uses the bound direct outbound. An HTTP 200 means a download completed, not that its document was accepted. TLS failures occur before a usable HTTP response. Check local time and the chain actually served before changing credentials.
- API failures and interrupted downloads include a classified cause. The request events exclude the configured base URL, bearer, headers and bodies. Only interrupted response reads follow the existing three-attempt policy. The GUI merges events by UTC timestamp, including delayed broker batches. Filters normally change visibility only; portable DNS Trace below is the exception. The latest 500 entries are retained in the live view; use the disk logs for earlier evidence.

- `data/logs/guardian.jsonl`: early startup errors, worker PID and exit code, Job drain, Recover and automatic restart outcomes.
- `data/logs/broker.jsonl`: structured rolling JSONL log from the portable broker (~8 MiB per file, up to 9 backups).
- `data/logs/interconn-client.jsonl`: GUI lifecycle and renderer startup logs.
- `data/logs/proc/`: bounded stderr archives of the 20 most recent child exits (with credentials redacted).
- **Portable DNS Trace**: select Logs → Trace before reproducing. The saved level is sent to the broker at the next control/status request (normally 1–2 s). Changing back to Debug or lower verbosity stops new DNS detail when received; pausing or clearing the view doesn't stop collection or erase existing disk logs. The installed service is not controlled by this preference.
- Filter `data/logs/broker.jsonl` and its rotations on `level=TRACE`, `fields.component=dns`. Within a run, join `query.start`, `query.result`, and `query.answers` by `id`, not the reusable DNS `txid`. Times are Unix milliseconds; `elapsed_us` is resolver time. Origins: managed UDP, proxy, internal resolve or probe. The result includes source, route class, DNS mode, selected server and exit class (not evidence of an actual dial), cache hit/miss (leader)/joined/bypass/full, DoH pool use, HTTP status when available, and DNS rcode or failure stage/kind. Managed failures generate SERVFAIL; rejected local replies use rcode 5. A/AAAA addresses on the answer chain are shown as `IP@remaining-TTL-seconds`, up to 64 per answer in numbered parts; `omitted` counts the rest. FakeIP allocations are synthetic, not CDN endpoints. `fakeip.restore` and `hosts.resolve` show local mappings.
- Only valid queries handled by Interconn are traced, not OS/app cache hits, external encrypted DNS or literal-IP connections. DNS does not prove which IP an application used. The mirror and disk queues are bounded; a trace can be incomplete. Trace includes names and IPs in plaintext. The general diagnostics export excludes these DNS Trace rows; use the broker file and review before sharing. No raw packet, DoH path, node identifier or authorization header is included in these events.
- Use **Export Diagnostics** in Logs or Settings to gather redacted diagnostic info. Debug/Trace logs may contain destination hostnames or IPs—review before sharing.

## Crash Recovery

The broker records owned PIDs, creation times, executable paths, and the owned Wintun adapter name in `data/runtime-state.json` while holding `data/runtime.lock`.

- If a running Broker or a confirmed role exits unexpectedly, the session Guardian reaps its Job, checks the adapter and attempts one online rebuild of the confirmed roles and manual selections. If verification or startup fails, inspect the log and use **Recover**. Three unexpected replacements are allowed per rolling minute. Stop All cancels restoration; a partial stop revokes only that role. If a restore itself fails, it is not retried indefinitely.
- On a new GUI launch, a matching abandoned receipt triggers cleanup; a still-live owner, identity conflict or missing permission requires attention. A rescan never initiates cleanup. New receipts bind the random name to the requested Wintun device GUID. Old installations use the existing product and device checks.
- **Recover** refuses to stop an active portable session. Choose **Stop All** first. It cleans only processes and adapters verified to belong to this folder and preserves `data/preferences.json`, `data/draft.json`, and `data/session.json`.
- If a leftover is visible but device inspection fails, use **Settings → Recover**. Windows may request administrator approval for a second inspection. A missing ordinary-user match alone does not authorize removal. Without a previously pinned ID this retry is diagnostic only. A still-unverified adapter stays blocked; see Details and the **recover.pre_uac** and **recover.post_uac** events in `data/logs/guardian.jsonl`. If necessary exit and restart Windows; do not delete a device by name.
- If another window or broker is actively using the same folder, close that running session instead of deleting `data/runtime.lock`.

### Portable supervision and recovery contract

The authenticated GUI control endpoint belongs to a session Guardian outside the worker Job.
It does not install a service, driver or firewall. Successful job assignment precedes worker
admission. Only the Guardian owns the non-inheritable kill-on-close handle.

| State | Evidence / action | Next |
|---|---|---|
| Starting | Verify payload and GUI user; worker waits for admission until assigned | Serving or explicit startup failure |
| Serving | Retain acknowledged roles, never the last raw command or password | Exit, Stop or Reap |
| Reap | Consume old Job, terminate descendants and observe zero active processes | Reconcile or report failure |
| Reconcile | Reacquire folder lock, compare generation, wait for release and verify owned device | Restore or report failure |
| Restore | New nonce, saved user session, original roles only; no replay of install or configuration requests | Serving or explicit failure |
| Stop | Cancel the relevant intent before forwarding; no automatic restart on shutdown | Remaining roles or Exit |

A crash during rebuild is not a committed runtime. No retry scheduler, backoff or circuit
breaker is added here. A complete supervisor failure leaves next-launch recovery to the GUI.
During cleanup Windows may use its normal routes. Do not infer system-wide blocking or
preservation of existing connections from automatic restart.
