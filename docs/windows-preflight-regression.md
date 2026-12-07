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
