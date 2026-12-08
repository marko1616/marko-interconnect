# Preflight wait candidate

Baseline: af3954cacd9d6b4997faf732876d4be8c39e635a (last delivered and first Windows report).
User observation: "網路預檢卡了好一會兒了". No Windows trace or process inventory is available;
root cause on that machine remains unknown. Confirmed defects in source: unbounded GUI wait
for HasExited and BOTH streams EOF; unbounded native topology/root subprocess output;
4 per-interface CIM queries plus another address scan. Go had a 30s process context but
no pipe-drain WaitDelay. The GUI previously had no progress, timeout or cancel path.

Production flow: timer -> worker waits for JSON stdin -> assign read-only Job Object ->
release stdin -> manifest hashing -> manager/native topology -> root/status -> reply ->
bounded stdout drain -> render. Each task owns its process, monotonic clock and (only for
ordinary preflight) kill-on-close Job. Ready/failed/timed-out/cancelled release owned handles;
cleanup must not erase a chained status job. Elevated installs/control are not killed:
300s UI deadline reports unknown outcome and clears replay, no assertion of rollback.
Preflight whole UI budget 90s; native topology 40s; topology PowerShell 30s + 2s drain;
root/sid 15s; post-exit GUI and native drain 2s. Cancellation does not stop existing services.
Job assignment occurs while worker is waiting on stdin, before spawning descendants.
No jobs for services or provider hosts; no global process-name killing. Cannot assign job:
refuse scan with error, do not silently run uncontained.

Microsoft contract: https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects
(CreateProcess descendants inherit association; kill-on-close terminates associated jobs;
WMI-created provider processes are not claimed as owned). Windows 8+ nested job support.

Verification:
- PowerShell production WaitState and lifecycle functions: running, ready, deadline,
  EOF grace expiry, cancel/retry controls, mutation cancel excluded, chained job retained.
- Actual host child processes + async stdout + production polling: normal, hung process,
  exited parent retaining pipe in descendant, retry after failure. Rust collector repeats
  real normal/failed/hung/inherited-pipe/retry paths. Not a Windows process-tree test.
- Actual embedded C# compiles; P/Invoke is not run on host. WinForms not run on host.
- Production collector mocked APIs: external Hyper-V management adapter over physical
  WLAN accepted, tun0 excluded, internal switch rejected, permission denial/recovery;
  exactly one address and one route inventory per scan.
- GUI existing nested-node and independent WG models pass. No data-plane logic changed.
- Host Rust ordinary suite: 31 unit + 1 type-contract + 3 integration passed; 9 explicitly
  opt-in real-core tests skipped, previous af3954c real-core evidence retained, not rerun.
- Go packages pass. Candidate cross-build must produce actual AMD64 GUI/service/capture.

Not verified: actual affected Windows root cause, WinForms timer responsiveness, kernel32
Job assignment/cleanup, provider cold-start timing, real Hyper-V cmdlet snapshots, SCM/ACL.
No deployment, service registration, route/bridge change or user CLI request.

## JSON boundary follow-up (47d61d0 Windows report)

Report: first scan immediately shows `expected value at line 1 column 1`, while the
header remains `啟動唯讀背景工作 · 0/90 秒`. A generic serde message alone does not
identify which JSON producer failed. No actual user payload/credential was inspected.

Confirmed reproduction with a BOM-enabled .NET UTF8 StreamWriter around MemoryStream:
old BaseStream.Write('{}') + writer.Close() produces EF-BB-BF-7B-7D with AutoFlush=true,
and 7B-7D-EF-BB-BF with AutoFlush=false. This is a real .NET stream reproduction,
not evidence that the affected Windows process selected that exact encoding.
Production now sets UTF-8 without BOM before spawn (Framework Console.InputEncoding,
StandardInputEncoding where available) and sends/finishes through ONE StreamWriter.
There is no raw BaseStream/StreamWriter mixed ownership. The Rust object decoder accepts
one leading UTF-8 BOM, rejects trailing BOM, empty/malformed/UTF-16/non-object data, and
reports a fixed boundary name, encoding category, byte length, error category/line/column.
It never includes payload bytes, token, or serde's value-bearing diagnostic text.
PowerShell system/helper output remains explicitly UTF-8; topology stdout and manager
responses now have distinct boundary labels. GUI response parse errors are also labelled.

Running -> failed now clears the header and untrusted preflight state immediately,
disables progression, retains retry and error; successful retry goes to ready. This is
exercised through the actual timer callback with mock controls, not only extracted
presentation functions. Tests cover BOM/no-BOM and both AutoFlush modes, Unicode payload,
quick worker rejection, malformed reply and successful retry; Rust checks safe errors
without echoing a synthetic token. Prior timeout/EOF and topology mocks still pass.
Windows PS 5.1/WinForms process startup and the exact reported JSON boundary remain
unverified until the candidate runs there. No user log collection or CLI required.

## Elevated bridge feedback candidate after 5dad542

Scope: source/non-image tests only; supervisor owns VM/RDP and screenshots. No RDP
connection or VM changes from this worktree. Baseline 5dad542 is retained.

Reproduced source defect: with a hidden adapter whose MacAddress is null, the old
collector invokes .Replace() on null while enumerating Get-NetAdapter -IncludeHidden.
The outer Hyper-V catch aborts association, leaving a valid synthetic External switch /
ManagementOS bridge unassociated. Colon-separated MACs also were not normalized. The new
collector validates and normalizes both MAC strings, ignores missing/zero/invalid MACs,
and still requires a unique host adapter, matching External switch and physical members.
This synthetic reproduction does NOT establish the affected host has a null MAC adapter.

Acceptance and per-interface rejection now share topology.Evaluate. Reports include
ifIndex/name and missing L3, identity, External/ManagementOS membership or physical-carrier
proof. Windows socket binding failures retain each family error. Collector includes
actual admin-token result (unknown on query failure), Hyper-V unavailable/queried/failed,
query counts and per-association reason/indices. No MAC, credential or token contents.
GUI displays completed elevation results and rejection reasons; no repeated elevation
suggestion when elevated or module unavailable. Failed preflight does not immediately
replace its detail with broker status. No broad acceptance of virtual interfaces/tun0.

Non-image tests: old/new same mocked inventory reproduces null-MAC failure and repair;
colon MAC, missing MAC, WLAN with no IP + host bridge with IPv4/IPv6 + tun0 IPv6 default,
wrong switch, denied query/recovery, per-interface rejection, actual GUI report function,
prior JSON timer success/failure tests. Windows cross-link is necessary but not native
Hyper-V validation. Supervisor must distinguish VM vNIC from host Hyper-V/WLAN bridge.
