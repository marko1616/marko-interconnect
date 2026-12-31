# interconn-client (Windows x64 Portable)

## Extract and Launch

1. Get `interconn-client-windows-x64.zip` from the approved release. For an Actions download, unpack `windows-x64.zip` first. Extract the entire client ZIP into a new writable folder.
2. Double-click **`interconn-client.exe`**.

Portable mode is the default: no CLI flags, installer, or Windows services are required.
- Binaries live in `bin/` (`interconn-iced-ui.exe`, `marko-interconnect-dispatcher-client.exe`, `marko-capture.exe`, `sing-box.exe`, `libcronet.dll`, `wintun.dll`).
- All runtime state, preferences, encrypted credentials, and logs stay inside `data/` next to `interconn-client.exe`.
- Do not separate `interconn-client.exe` from `bin/`, and do not move the folder while the client is running.

## Appearance and reloads

English is the default. Choose **English** or **简体中文** in the sidebar or under **Settings → Runtime & theme → Language**. The choice is stored independently in `data/appearance.json`. The retired Boolean language flag is ignored. English headings and metrics use Saira. This software uses HarmonyOS Sans Fonts (Copyright 2021 Huawei Device Co., Ltd.). The original SC faces are embedded for offline use: Black 900 for page headings, Bold 700 for key actions, Medium 500 for controls and Regular 400 for body text. Device names, user-supplied labels and raw diagnostics retain their original text.

Settings separates **Network & reload**, **Local proxy**, **Runtime & theme** and **Debug & recovery** (Alt+1 through Alt+4). Switching tabs does not apply or discard a draft. In Windows service mode the portable debug tools are hidden; service recovery stays in Runtime & theme.

In Overview, hover over **Network settings** to see the uplink, automatic refresh interval and route. Hover over the active revision for the full refresh route and timestamp. Live traffic shows the current session in 1-minute, 5-minute or 1-hour windows. Hover over a curve to read both rates. Connections uses the same time range. The first three selector groups are shortcuts; All proxies shows every group.

Choose **Endfield** (default) or **Original** at bottom left. Each has light and dark modes. Retired presets fall back to Endfield. Under **Settings → Runtime & theme**, Export saves a new JSON file in `data/themes`. To customize Endfield, edit a copy and save it as `data/themes/endfield.theme.json` (UTF-8, up to 64 KiB), then Rescan. Older custom exports may also be copied to that name. Invalid overrides leave the built-in theme usable. Reset removes local tweaks, not the file. Appearance is separate from credentials and network preferences.

The native renderer reads the `interconn.theme/1` light/dark palettes, rail and surface colors, status accents, navigation selection and bar, chart colors and line weights, heading and metric sizes, spacing, radii and contour/grid parameters. The native `motion` settings use `short`, `reveal` and `pulse` timing. Choose **Settings → Runtime & theme → Reduce motion** to limit animation without hiding reload results. The chart and background patterns are drawn as vectors. Themes cannot execute CSS or install fonts.

A moving reload indicator means the client is waiting for a result, not that a particular percentage is complete. In portable mode, refresh includes a running WireGuard tunnel. In service mode, selecting a download path targets Forward only. **Not applicable** means no tunnel is assigned; **Unavailable** means the configured service or adapter is blocked. Neither indicates a stopped tunnel that needs starting.

The reload path picker never performs a reload. Only a fresh matching manual result settles a pending role. After 60 s a missing result is unconfirmed; a matching late result may still arrive. See Details and Activity logs before retrying. In service mode, update previously installed workers to the same revision before relying on manual receipts. Earlier workers without manual receipts cannot confirm success. If a folder is in use, return to the original window (Windows can deny focus; use Alt+Tab) or exit it and check again. Do not remove lock files.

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
  - Check **Activity logs** on failure. After automatic retries stop, use **Restart TUN** for a capture failure. If adapter release is unconfirmed, stop Forward and WireGuard and use **Settings → Recover**. A Down row alone is not proof of release. If two checks agree on the exact inactive interface with no PnP device, IP interfaces, addresses, DNS or routes, the runtime can switch to a fresh identity without deleting the row. Otherwise, if still blocked, exit and restart Windows. If Windows retains four such rows, restart Windows before creating more. Never delete an adapter by name.
  - Stopping capture requests withdrawal of its general routes and DNS. This is not a system-wide kill switch.
- **WireGuard Intranet (independent, requires UAC)**
  - The first of WireGuard or capture creates a single `Interconn-<nonce>` Wintun adapter. Starting the other reuses it. WireGuard alone still needs this adapter for the Windows intranet address and inbound traffic. Neither running means no adapter is required. `wg0` remains a profile name; portable mode no longer creates a second adapter under that name.
  - `marko-capture.exe --shared` runs wireguard-go. Private IP packets enter the tunnel before general capture. Peer and uplink changes normally apply in place; DDNS refresh uses the pinned uplink. If the private prefixes change, stop Forward, reload WireGuard, then restart Forward with the matching profile.
  - Stop Forward to keep WireGuard and its existing sessions, subject to peer reachability. Stop WireGuard to withdraw private access: the mixed proxy rejects new private requests; capture does not forward reserved private packets to the general proxy. Existing connections using a removed local address may need to reconnect.
  - The last stop or confirmed Windows sign-out closes the adapter. Cancelling shutdown leaves it running. A forced shutdown may leave a stale device. On upgrade, exit the old client first. An existing `wg0` (even Down) is not a portable startup blocker by name. No migration or deletion by alias. If another interface actually uses the same WireGuard address or private route, check the indicated interface and stop the conflicting connection in its owning client or change the network configuration. Use Stop All for this session or Recover for verified leftovers. Neither invokes manual Debug actions.
  - A shared helper crash affects **both** roles. The Guardian checks the confirmed role set even while the window is hidden. Losing the WG supervisor triggers a coordinated rebuild; a capture retry alone is not full recovery. Check both statuses. Connections can drop and traffic can go direct while rebuilding.
- In **Overview → Forward**, choose **Source** and press **Start**. With a matching cache, **Cached** is selected by default; **Latest** fetches from the publisher. Without a match, only **Latest** is available. When a different profile is pending, the previous cache age is hidden; an explicit Cached choice is checked against the new profile at start. Selecting a source alone does not connect or edit preferences. Press Esc or click outside to dismiss the menu. The source choice resets when Forward is running or the profile changes.
  - If a tunnel is configured, starting Forward also starts WireGuard first if needed. Use **Start** on the WireGuard card to start just the tunnel. **Stop** on each card targets that component; **Stop all** targets both. On first setup, after upgrading from unscoped caches or when the device/profile changes, use Latest once. A missing, unreadable or invalid cache is an error, not permission to switch sources. Network probes and uplink/adapter checks still run.
  - Windows protects the local cache with DPAPI. Forward uses the normalized publisher, device and profile; WireGuard has a separate device-wide entry. If enabled but not already running, WG needs a valid entry too. A live WG is not restarted just to start Forward. An offline start cannot learn about server-side changes or revocations. Keep the entire data folder private.
  - Choose **Via current rules** and press **Reload config** to request fresh documents via the running policy and its selected outbound, including in proxy-only mode. It does not force a proxy if policy says Direct. **Direct uplink** uses Forward’s bound direct outbound on the selected uplink, bypassing TUN and FakeIP. Neither command changes your automatic preferences. Both require Forward. In portable mode they also request a separate refresh for a running WG; with only WG running, **Reload WG** uses its configured route. Separate Windows services cannot share a Forward snapshot: explicit reload routes refresh Forward only; WG needs its own system/uplink route.
  - Under **Settings → Network & reload**, choose Current, Current → Direct, Uplink, or legacy System. The optional direct retry applies only to a failed node connection, never a policy Reject, WG-only destination, certificate failure or HTTP response. System means Windows routing, not necessarily the current config.
  - Automatic interval defaults to 60 seconds; choose 10–86400 or 0 to disable timers, retries and the after-cache-start check. Retry 0 uses the regular interval. **Check after a cached start** runs in the background after readiness. Editing these preferences alone applies live in portable mode. New UI profiles default to Current with a background check; existing preferences are preserved.
  - A requested reload is not confirmation of activation. Rule updates apply in place; dial changes stage and verify a replacement before swapping. Failure keeps the active configuration. Changed private prefixes with TUN require a Forward restart instead of silently changing routes.

### Check the shared adapter and plain HTTP proxy

With WireGuard running, check a known internal HTTP URL, then repeat through the mixed proxy with TUN off and on. In PowerShell, substitute your actual port and a URL served by your own peer. For example, in the default loopback mode:

```powershell
Get-NetAdapter -IncludeHidden | Where-Object Name -Like 'Interconn-*'
curl.exe --noproxy "*" --max-time 10 -o NUL -w "%{http_code}" http://10.77.0.1:8123/map/0
curl.exe --noproxy "no-bypass.invalid" --proxy http://127.0.0.1:10808 --max-time 10 -o NUL -w "%{http_code}" http://10.77.0.1:8123/map/0
```

Expect the same application response and one active adapter. A proxy 407 requires credentials. A proxy 403 for this private address calls for checking WG status, allowed prefixes and the selected profile. If both paths fail, check the peer, server listener and firewall. Stop Forward and check direct access again; stop WireGuard last to check adapter removal. To test the inverse order, keep Forward running and stop WireGuard: a new private proxy request must not reach the peer.

## Desktop pages

- **Overview**: start/stop Forward and WireGuard, choose a one-shot refresh route, inspect current profile revision and refresh status (including offline cache fallback), switch profile, toggle TUN, monitor live throughput, and jump to active selectors.
- **Proxies**: browse selector groups, choose **Via current rules** or **Direct uplink** in the header, and switch nodes live (verified by read-back from Forward; node lists refresh automatically after hot-reload). A group marked **Unreferenced** is still selectable. Its selection cannot change traffic until a rule or Final references it (possibly through another group). This is not a traffic counter: all possible subgroup choices count, even inactive ones. Manual choices carry across live reloads in the same Forward run when the direct member remains available, not across restarts. The selector response has a 1 MiB pipe limit, with 4 KiB reserved for the broker envelope.
- **DNS privacy**: Forward never guesses a real IP's name from past DNS replies. To block a lookup, supply the hostname to the proxy or match a known TUN process and put a reject rule before any rule that might resolve it. Check the fallback for missing names or processes. Process rules cannot undo DNS queries the application already sent. Routing via a proxy does not disable DNS.
- **Connections**: live throughput graph and connection list covering HTTP, SOCKS5, TUN TCP (`tun`), and TUN UDP (`tun/udp`). Captured TUN connections resolve and display the Windows process name (or `null` if unavailable / non-TUN). Click any row to copy the full connection details; filter by host, route, inbound, or process name.
- **Activity logs**: live searchable log stream with level filters (`Error` / `Warn` / `Info` / `Debug` / `Trace`). Click any line to copy it.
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

## Activity logs and diagnostics

- **Info**: follow `operation.begin` to `operation.ok` or `operation.failed` by ID within a broker run. Worker flags and `tun_requested` describe intent/liveness, **not** proof of capture. Check `capture.launch.ready`, `forward.ingress.ready` and subsequent stop/retry events. For a failed Apply, look for the rollback result.
- **Debug**: inspect per-attempt API timings, response size, uplink checks, core startup and refresh trigger. `GET /v1/…` is the logical endpoint without the deployment prefix. `route=system` uses OS routing; `route=uplink` uses the bound direct outbound. An HTTP 200 means a download completed, not that its document was accepted. TLS failures occur before a usable HTTP response. Check local time and the chain actually served before changing credentials.
- API failures and interrupted downloads include a classified cause. The request events exclude the configured base URL, bearer, headers and bodies. Only interrupted response reads follow the existing three-attempt policy. The GUI merges events by UTC timestamp, including delayed broker batches. Filters normally change visibility only; portable DNS Trace below is the exception. The latest 500 entries are retained in the live view; use the disk logs for earlier evidence.

- `data/logs/guardian.jsonl`: early startup errors, worker PID and exit code, Job drain, Recover and automatic restart outcomes.
- `data/logs/broker.jsonl`: structured rolling JSONL log from the portable broker (~8 MiB per file, up to 9 backups).
- `data/logs/interconn-client.jsonl`: GUI lifecycle and renderer startup logs.
- `data/logs/proc/`: bounded stderr archives of the 20 most recent child exits (with credentials redacted).
- **Portable DNS Trace**: select Activity logs → Trace before reproducing. The saved level is sent to the broker at the next control/status request (normally 1–2 s). Changing back to Debug or lower verbosity stops new DNS detail when received; pausing or clearing the view doesn't stop collection or erase existing disk logs. The installed service is not controlled by this preference.
- Filter `data/logs/broker.jsonl` and its rotations on `level=TRACE`, `fields.component=dns`. Within a run, join `query.start`, `query.result`, and `query.answers` by `id`, not the reusable DNS `txid`. Times are Unix milliseconds; `elapsed_us` is resolver time. Origins: managed UDP, proxy, internal resolve or probe. The result includes source, route class, DNS mode, selected server and exit class (not evidence of an actual dial), cache hit/miss (leader)/joined/bypass/full, DoH pool use, HTTP status when available, and DNS rcode or failure stage/kind. Managed failures generate SERVFAIL; rejected local replies use rcode 5. A/AAAA addresses on the answer chain are shown as `IP@remaining-TTL-seconds`, up to 64 per answer in numbered parts; `omitted` counts the rest. FakeIP allocations are synthetic, not CDN endpoints. `fakeip.restore` and `hosts.resolve` show local mappings.
- Only valid queries handled by Interconn are traced, not OS/app cache hits, external encrypted DNS or literal-IP connections. DNS does not prove which IP an application used. The mirror and disk queues are bounded; a trace can be incomplete. Trace includes names and IPs in plaintext. The general diagnostics export excludes these DNS Trace rows; use the broker file and review before sharing. No raw packet, DoH path, node identifier or authorization header is included in these events.
- Use **Export Diagnostics** in Activity logs or Settings to gather redacted diagnostic info. Debug/Trace logs may contain destination hostnames or IPs—review before sharing.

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

## Saira font license

```text
Copyright 2020 The Saira Project Authors (https://github.com/Omnibus-Type/Saira)


This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
https://scripts.sil.org/OFL


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```

## HarmonyOS Sans Fonts

This software uses HarmonyOS Sans Fonts. The four original Simplified Chinese faces are embedded unmodified. [Huawei distribution](https://developer.huawei.com/images/download/general/HarmonyOS-Sans.zip).

```text
License Notice
Copyright 2021 Huawei Device Co., Ltd.
HarmonyOS Sans Fonts Software is licensed under HarmonyOS Sans Fonts License Agreement.

--------------------------------------------------------------------------------
HarmonyOS Sans Fonts License Agreement

THIS HARMONYOS SANS FONTS LICENSE AGREEMENT ("AGREEMENT") IS A LEGAL AGREEMENT BETWEEN YOU (EITHER A SINGLE INDIVIDUAL, OR SINGLE LEGAL ENTITY) AND HUAWEI DEVICE CO., LTD.( "LICENSOR")FOR THE USE OF THE HARMONYOS SANS FONTS ACCOMPANYING THIS AGREEMENT.BY DOWNLOADING,COPYING OR OTHERWISE USING HARMONYOS SANS FONTS YOU INDICATE THAT YOU AGREE TO BE BOUND BY ALL OF THE TERMS OF THIS AGREEMENT. IF YOU DO NOT AGREE TO THE TERMS OF THIS AGREEMENT, YOU MAY NOT DOWNLOAD, COPY OR OTHERWISE USE THE HARMONYOS SANS FONTS, AND YOU SHALL PROMPTLY DESTROY AND DELETE ALL THE HARMONYOS SANS FONTS.

1.Definition
"HarmonyOS Sans Fonts" shall mean the collection of fonts software components provided by Licensor under this Agreement and clearly marked as "HarmonyOS¬ Sans".

"YOU" shall mean an individual or legal entity exercising permissions granted by this Agreement.

2.GRANT OF LICENSE

Subject to the terms and conditions of this Agreement, Licensor hereby grant YOU a non-transferable, non-exclusive, royalty-free, revocable, worldwide copyright license to use,copy, merge, embed, bundle, redistribute and/or sell unmodified copies of HarmonyOS Sans Fonts with any software except for fonts software，subject to the  following conditions:
1)YOU shall make a prominent notice in the software to state that HarmonyOS Sans Fonts are used.
2)YOU may not make any modifications to HarmonyOS Sans Fonts or any of their individual components.
3)Neither HarmonyOS Sans Fonts nor any of their individual components may be redistributed or sold in a stand-alone base. This limitation does not apply to any work created by using HarmonyOS Sans Fonts. You can freely distribute or sell your work, such as materials, logos, application software etc. created by using HarmonyOS Sans Fonts.
4)YOU shall retain the copyright notice and this Agreement in any copies of HarmonyOS Sans Fonts.

3.Termination
This Agreement will be automatically terminated if YOU breach any of this Agreement.

4.NO WARRANTY
YOU AGREE THAT THE HARMONYOS SANS FONTS ARE PROVIDED BY LICENSOR ON AN "AS IS" BASIS. LICENSOR MAKES NO WARRANTY, EXPRESSED OR IMPLIED OR STATUTORY, WITH RESPECT TO ANY OF THE HARMONYOS SANS FONTS, INCLUDING WITHOUT LIMITATION, ANY IMPLIED WARRANTIES OF MERCHANTABILITY, SATISFACTORY QUALITY, FITNESS FOR A PARTICULAR PURPOSE OR NON-INFRINGEMENT.

5.NO LIABILITY

IN NO EVENT SHALL LICENSOR BE LIABLE FOR ANY DIRECT OR INDIRECT, SPECIAL, INCIDENTAL OR CONSEQUENTIAL DAMAGES (INCLUDING WITHOUT LIMITATION, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) ARISING IN ANY WAY OUT OF THE USE OF OR INABILITY TO USE HARMONYOS SANS FONTS, WHETHER UNDER THEORY OF CONTRACT, TORT (INCLUDING NEGLIGENCE), STRICT LIABILITY OR OTHER LEGAL THEORY, EVEN IF LICENSOR HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

YOU EXPRESSLY ASSUME ALL LIABILITIES AND RISKS FOR USE OF HARMONYOS SANS FONTS. SHOULD THE HARMONYOS SANS FONTS PROVE DEFECTIVE, YOU ASSUME THE ENTIRE COST OF ALL NECESSARY SERVICING, REPAIR OR CORRECTION.
```
