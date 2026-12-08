# Startup audit hold: b963071

Supervisor evidence (not independently observed here): ZIP hash matches; Explorer
launch fails before the GUI with `Access is denied. (os error 5)`; same-minute Defender
1116 reports `Trojan:Win32/ClickFix.DAD!MTB`, resource is non-interactive PowerShell
command line. No raw event XML, DetectionID, correlated process tree or exact blocking
phase was supplied. Do not label the detection a false positive or infer maliciousness
solely from the family label. No upload or Windows execution in this audit.

## Artifact provenance and static observations

ZIP SHA256: 9d2179085aa9f1a7634b1d94fa89b187b2e31860c0e5b00f4cc24f1e5da03266
Marko.exe: 3864576 bytes, SHA256
5f6cc885a01bdf8ec838d0040acb2493a84e96983ce30d6cc95d45a01aaae7b5.
Source b9630713ee2e7bb9b1f9fb38aa9aca899179fe6d signature verified.
All ZIP members' hashes match SHA256SUMS. The full 22043-byte gui.ps1 embedded at file
offset 2737666 matches committed source byte-for-byte; SHA256
94ba2c20557e9eb9ca3a584eb44db52cf67bb6a164596d2a804499e25128f84f.
Core/libcronet and Wintun payload bytes match the downloaded archives pinned by
management/windows_release.py (sing-box 1.14.2 and Wintun 0.14.1). This verifies the
build inputs, not an independent full vendor supply-chain or malware analysis.

Marko.exe is AMD64 PE32+, GUI subsystem 2, entry RVA 2378096, no certificate table
(no Authenticode; detached OpenPGP is not Authenticode). Sections .text/.rdata/.data/
.pdata/.tls/.reloc, no RWX section; entropy ~6.31/.text, ~6.12/.rdata, ordinary layout.
This is not a proof of absence of malicious logic. Imports include CreateProcessW,
GetSystemDirectoryW, ShellExecuteExW and MessageBoxW, consistent with traced source
launch/elevation/dialog paths; imports alone do not prove execution. Exact embedded
source match and source-to-command construction are corroborating static signals.
No full machine-code disassembly or dynamic Defender replay was performed.

## Earliest launch chain and error propagation

Marko main -> desktop::entry -> current_exe -> system_directory ->
CreateProcess of system-directory WindowsPowerShell/v1.0/powershell.exe with
-NoLogo -NoProfile -STA -NonInteractive -Command and literal include_str!(gui.ps1).
GUI script loads WinForms/Drawing and compiles C# Job Object/progress helpers with
Add-Type BEFORE creating the form. Form.Shown later begins preflight. HTTPS credentials,
configuration download, capture helper and service installation are not prerequisites
for this initial window. TLS is therefore not an explanation for this pre-window fault.

Before this audit, several launch operations shared bare map_err(error), so error 5
alone cannot identify whether path lookup or child creation failed. Source now labels
self-path, system-directory, UI-child creation, wait and abnormal exit distinctly,
without logging the script/arguments or credentials. This is diagnostic source work,
not a claim that the blocked launch has been repaired.

GUI startup contains no download-and-execute, EncodedCommand, execution-policy bypass,
AMSI patch or Defender exclusion instruction. Explicit user install/recovery paths later
invoke UAC and protected installation/SCM operations; these are not startup side effects.
The runtime PowerShell/Add-Type UI architecture is still a large dynamic execution
surface and cannot be declared safe or necessary merely because it is ours.
Do NOT experiment with rewritten/encoded/file-based equivalents to evade detection.
A production removal requires compiled UI and compiled native read-only topology code,
not merely replacing -Command with a temporary script. That refactor is NOT implemented
by this audit. Candidate delivery remains on hold; no new runtime ZIP is offered.

## Independent host bridge evidence

Supervisor text (not VM acceptance): elevated=yes, HyperV=queried, one External switch,
two ManagementOS adapters; same-MAC host candidates 22 and 12, physical member 6.
22 has L3 defaults, 12 does not. 26 is Default Switch with no External physical match;
55 tun0 has no verified membership. This explains the reported current rejection code,
not the full physical graph. A regression preserves ambiguity even when just one same-MAC
candidate has usable routes. Route eligibility is not structural identity. Needed proof:
native host vNIC interface/device GUID mapped to the ManagementOS virtual port, plus
bridge port membership/ownership where a Windows bridge duplicates MACs. No names,
hard-coded indices or sole-default-route heuristic may resolve the pair.

## Verification of this audit increment

Selected worktree: windows-rust-0d5307; prior delivered/runtime baseline
b9630713ee2e7bb9b1f9fb38aa9aca899179fe6d, retaining 5dad542 JSON-boundary and
47d61d0 bounded-worker changes. workspace-local master was separately read at
3904ad16b225045bd04510697291fb0900da8fb9; that older branch is not the Windows baseline.
Existing untracked windows-selector-pipe Cargo.lock/target are preserved and excluded.

- `client/tests/audit_windows_zip.py` reproduces pinned ZIP/SHA256SUMS/embedded GUI
  bytes/PE/import/upstream-archive comparison without executing any PE. Pass explicit
  --zip, --sha256, --source and --output from the audited artifact identifiers above;
  run from the project root with PYTHONPATH=. The source Git object and downloaded
  pinned vendor archives are required; the audit does not fetch replacements.
- Eight existing Rust desktop tests passed, including actual host child hang/retained
  pipe and protocol control validation. Six PowerShell regression scripts passed on
  host PowerShell 7: model GUI feedback/state/recovery, JSON boundary/quick failure,
  bounded worker lifecycle and topology inventory. This is not Windows PowerShell 5.1
  or a Defender execution test. Installer model was rerun with its required fresh
  TestRoot after an initial invocation without that mandatory argument was rejected.
- Topology Go tests passed. Added synthetic host 6/22/12/26/55 graph reproduces the
  ambiguity and verifies route usability never establishes association. The production
  collector currently joins by normalized MAC and non-HardwareInterface, not interface
  GUID; that is the precise path by which both 22 and 12 enter the same candidate list.
  A stable ManagementOS port -> adapter GUID/bridge membership join is NOT implemented
  or proven by this regression. No permissive association fallback was added.
- Stage-labeled GUI source actually cross-linked as AMD64 PE32+, 3866624 bytes,
  SHA256 bb5b2704d6aa6d7967cc6c69db7b412ea4bb3b9c1748125ccb561f7e28dac2d5.
  It still contains the same runtime UI architecture and is NOT a release candidate,
  Defender remediation, or a request to rerun the VM. No runtime ZIP was generated.
- Independent backend preparation is documented in windows-vm-fixture.md. Real local
  sing-box API/forward/WG smoke and actual Rust fixture parsing passed; no Windows GUI,
  TLS, IPv6, DDNS, installation or route acceptance is inferred from those tests.

The unresolved first-window blocker is not TLS: the source launches a large dynamic
PowerShell/Add-Type UI before showing a window, while the exact Defender blocking
operation has not been independently correlated. No suspicious source or substituted
payload was found in the scoped comparison, but that is not clearance of the detection.
Replacing the dynamic UI/read-only topology collector with audited compiled equivalents
remains implementation work, not merely a target-platform test. Keep the runtime delivery
on hold; do not change protection settings, re-encode scripts, or move the same command
into a temporary file as a substitute for that architectural work.
