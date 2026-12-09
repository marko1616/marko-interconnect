# interconn-client (Windows x64 Portable)

## Extract and Launch
Extract the complete ZIP archive and double-click **interconn-client.exe**.
Portable mode is the default: no CLI flags, Windows service installation, manual paths, SIDs, or local secrets are required.
The application roots itself at the directory containing `interconn-client.exe`, independent of the current working directory.
Components live in `bin/`; preferences, drafts, encrypted session data, and runtime recovery state live in `data/`.
Do not move `interconn-client.exe` without `bin/`, and do not move the folder while it is running.
Requires Windows AMD64 with .NET Framework 4.8 installed (WinForms/WMI/DPAPI).

The window is a build-time compiled WinForms executable (`bin/interconn-client-ui.exe`); no runtime PowerShell `-Command`, `Add-Type`, or downloaded compiler is used to launch the GUI, run native inventory preflight, or perform identity/DPAPI queries.
Opt-in Windows Service installation and TUN capture route scripts still invoke fixed Windows PowerShell 5.1 scripts.

## Preflight and Uplink Selection
Startup verifies embedded component hashes and runs a read-only native adapter/address/route snapshot before accepting server credentials.
Paste an `interconn://` (or legacy `marko://`) connection string, or an HTTPS API base URL and device token (shared by Forward and WireGuard).
An uplink is auto-selected only when it is the single automatically verified candidate with usable address and default route; otherwise choose one uplink explicitly.
Selecting an uplink does not modify network settings until you start or apply.

Adapter association uses `MSFT_NetAdapter` GUID, `ComponentID`, and `LowerLayerInterfaceIndices` (never MAC-only or display-name guessing).
External Windows adapter display names are shown verbatim and are never rewritten.
Known connected host vNICs (such as `vEthernet (Bridge)`) with usable IPv4/IPv6 default routes may be manually selected when lower stack members are not reported; pre-start connectivity probing is still required.
IPv4 and IPv6 socket binding (`IP_UNICAST_IF` network byte order, `IPV6_UNICAST_IF` host byte order) are checked independently per address family.

## Mixed HTTP/SOCKS5 Listener and TUN Capture
HTTP/SOCKS5 mixed proxying and TUN system capture are configured independently:
- **HTTP / SOCKS5 Mixed Listener** runs whenever Forward is running, regardless of whether TUN capture is enabled or disabled.
  - Configurable **Listen IP** (default `127.0.0.1` loopback), **Port** (default `10808`; `0` = auto-assign, or `1-65535`), **Username** (default `interconn`; legacy saved sessions preserve `marko`), and **Password** (auto-generated when left blank on setup; kept when left blank on update; never written to logs or `preferences.json`).
  - New portable settings use loopback without authentication. For an existing setup select **Local defaults**, then **Apply Settings**. In a browser proxy profile enter host `127.0.0.1` and port `10808` separately.
  - **Allow LAN sharing (non-loopback)** is off by default and requires explicit opt-in plus proxy authentication.
  - Click **Copy Proxy URL** to copy active `socks5://` and `http://` URLs to the clipboard.
- **Enable TUN System Capture (requires UAC)** is an independent opt-in layer:
  - When **OFF**: apps must configure a proxy pointing at the HTTP/SOCKS5 mixed listener.
  - When **ON**: system traffic is captured through an instance-owned Wintun adapter (`Interconn-<nonce>`) while the HTTP/SOCKS5 mixed listener remains active simultaneously.

The status header displays actual live runtime state for Mixed HTTP/SOCKS5 (running/stopped, bind address:port, Auth, LAN), TUN Capture, and WireGuard.
There is no kill switch; stopping restores normal routing.

## Crash Recovery and Safe Restart
Only the broker holding `data/runtime.lock` writes `data/runtime-state.json`. It records owned PIDs, process creation times, executable paths, and the exact capture adapter name when known. It writes and clears under the GUI parent's same-user token; a clean shutdown clears only its own run ID. Elevated probes never write or delete this receipt.
- If the GUI, broker, core, or capture process crashes or is killed, the next startup detects the unclean exit automatically (without depending on any dead control pipe) and highlights **Recover**.
- Clicking **Recover** shows the exact verified owned items to clean, what will be preserved (`data/preferences.json`, `data/draft.json`, `data/session.json`), and whether the instance is ready to start/retry.
- Recovery verifies `root_dir`, process PID + creation time + executable path under this folder, and exact owned capture adapter name before signaling anything. Another portable folder copy, Windows services, and unrelated WireGuard tunnels, adapters, or routes are never modified.
- Repeating **Recover** on a clean folder is a safe no-op. If another broker holds the lock, close that session rather than deleting the lock or running recovery against live traffic. The UI checks again with bounded backoff.
- A full Wintun send ring drops packets instead of stopping capture. Managed DNS releases its slot after one transaction and has a separate budget from other UDP.
- In portable mode, if TUN stops, the mixed listener and WireGuard stay running. The broker waits briefly before restarting only capture; it defaults to at most three automatic attempts in ten minutes. Once exhausted, it waits for **Restart TUN**. **Settings → Debug — TUN Capture** changes the current broker's retry limit (0–10, 0 disables automatic retries). Manual restart starts a fresh retry budget. There is no added TCP idle timeout.

## Portability and Legacy `data/` Compatibility
- Existing `data/draft.json`, `data/preferences.json`, and `data/session.json` created by previous portable builds remain compatible: old `mode: "capture" | "proxy"` maps to the TUN capture toggle with default loopback mixed listener settings, and legacy saved sessions preserve their existing proxy credentials.
- `data/session.json` is encrypted with `CurrentUser` DPAPI and checked against local `MachineGuid`; copying to another machine or Windows user preserves preferences and prompts only for device credentials and uplink selection.
- **Clear Credentials** stops this portable instance and removes only this folder's `data/session.json`; preferences remain intact and Windows services are untouched.
- **Service Mode (Opt-In)** remains explicitly opt-in and isolated from portable folders.

## Verification Scope
Host-side automated suites verify shared Rust/Go/C# models, crash/recovery ownership planning, mixed listener auth/LAN rules, legacy `data/` compatibility, pipe policy/lifecycle, and Windows AMD64 PE cross-linking.
Real Windows runtime behaviors (WinForms UI, NPFS/UAC/MIC, WMI adapter stack, DPAPI, Wintun/route teardown, and Authenticode signing) are not executed in the Linux build container.

Portable diagnostics: Forward and WireGuard independently check the bound uplink on
background threads every five minutes at every log threshold, including Off.
After startup a diagnostic result cannot stop or reroute traffic. Success is DEBUG,
failure ERROR. Info is the default; TRACE includes per-flow capture events.
The lock-owning portable broker writes structured `data/logs/broker.jsonl` even
without status polling. It keeps the current file and nine numbered backups,
rotating at about 8 MiB without splitting JSON records. It reports disk queue
loss separately from the 64-event status mirror; the UI reports mirror sequence
gaps. Per-flow TRACE is excluded from the broker disk journal.
On child exit, `data/logs/proc` keeps the most recent 20 bounded stderr archives
with run ID, PID, elapsed time, exit status, redacted head/tail and first fatal
line when recognized. Archives are best effort if the broker itself is killed.
The GUI diagnostic banner shows a short reason; **Details** shows and copies the
full bounded diagnostic. GUI-local logs have a separate retention policy.
Debug/Trace and child stderr can include destinations and other sensitive
operational data even after configured credentials are redacted. Review before
sharing. Files are not a lossless packet audit.
