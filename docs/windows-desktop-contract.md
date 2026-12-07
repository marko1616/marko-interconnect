# Desktop control boundary

Baseline cda2b767a83b01b84c9a1580badb0c0108bc0efc, preserving the signed data plane.
Gemini design session 56733c21-c30b-4699-a9e3-b7d1649b761d, revised AC-8..11 supersede daily UAC in AC-3/7.

States: unconfigured -> topology checked -> credential/API checked -> elevated install -> installed.
Installed -> closed daily request -> freshly validated preferences -> worker start/stop.
A separate small MarkoManager SCM control service remains available while both data workers are stopped. It owns no tunnel, packets or WG child. Forward and WG remain independent SCM processes. Only the manager's protected configuration and a closed pipe command set authorize daily changes. No caller-supplied executable, URL, path, command or SID enters this protocol. Service stop-forward cannot call stop-WG. Changed shared uplink explicitly stops forward before WG, then restarts previously running workers.

Credentials are validated HTTPS inputs, not debug printable. VerifiedPreferences is opaque, not deserializable; every persisted DTO is revalidated. Raw topology records are observations, not proof of route ownership. A valid external switch requires ManagementOS association to exactly one host adapter and physical members; adapter names alone never confer eligibility. Unknown associations reject that candidate, not silently choose tun0.

Installation stages verified bytes in an ACL-protected system directory; SCM never executes the unpack folder. DPAPI encrypted secrets and administrator-only ACLs protect stored credentials. No kill switch, service-SID egress ACL or global WFP block is installed.

## Baseline evidence

Team B worktree advanced by fast-forward from 2cb9fdb73949840851428c4400c28a7aaed1243f
through c2de6f56b7f69005a42053214cb2c03bd1e76355 (server/client integration),
0350b2beff8530697b00b121873b28ec810dec9b, f7d9ebd9877a80f5e112bfb4b0314b767d4af7b3,
cc50d79c27c176cb00e8d8bcbc52fc40a8025181 (complete runtime ZIP) to
cda2b767a83b01b84c9a1580badb0c0108bc0efc (traffic/source separation).
The latter was checked in the clean sharp-crayfish-11e9c0 worktree, against the
setup-menu delivery manifest and signed commit. The preexisting standalone pipe
Cargo.lock/target test artifacts remain untracked and excluded, not deleted.
No old server output, DNS/UDP plane, or independent WG lifecycle is reverted.

## Acceptance map and honest boundaries

- AC-1/8/11: GUI starts preflight before credentials; one URL/token input preview uses
  the production HTTPS Source for directory and WG, same Bearer credential. Automatic
  local password/SID/paths/port; two-button simple path. Shared API starts both workers.
- AC-2: GUI embeds payload hashes; elevated preflight executes verified bytes staged
  in the protected private directory, never a checked-then-reopened writable payload.
  Installation and daily IPC have distinct trust boundaries. Immutable bin manifest,
  DPAPI plus ACL private store, original-user pending-file ACL at creation, no secret
  command lines. Elevation result goes only to fixed protected public receipts.
- AC-3/4/10: persistent control broker is available with both data workers stopped.
  Query/start/stop only SCM grants; closed profile/mode/candidate pipe; selectors use
  old actual policy protocol with readback. Forward-only stop never stops WG. Explicit
  common-uplink change sequences both workers; candidate failure restores previous prefs.
- AC-5/9: actual collector follows ManagementOS adapter -> External Switch -> physical
  member and confirms both address-family sockets. Host regression invokes that actual
  collector with mocked native APIs for WLAN/vEthernet/tun0 and rejects internal switch,
  missing/down/incorrect physical member and duplicate interface IDs. This is not a
  Windows permission/Hyper-V classification test. Traditional MAC Bridge association
  is not inferred; no unverified virtual interface is made an eligible uplink.
- AC-6/7: bounded sanitized child diagnostics, same-window retry/status/repair and
  allowlisted diagnostic ZIP. Native errors are retained, not only SCM 1066/1.
  Install journal restores files/config/SCM ACL/start state on failure; an interrupted
  install has explicit elevated Restore. Changed foreign registrations abort recovery
  BEFORE any stop/delete; unknown adapter/route cleanup is deliberately not implemented.

Verification layers: host real TLS/source/core TCP+UDP/DoH/WG data plane; shared Rust
controller lifecycle with a fake native backend; actual PowerShell collector/journal
with native calls mocked and filesystem scoped to a new test directory; PowerShell
parser; real AMD64 cross linking. None of those proves native Windows UAC, ACL,
SCM, WinForms event rendering, Hyper-V read permissions, Wintun or WG SSH continuity.
No kill switch is installed or claimed. Current GUI diagnostics intentionally omit raw
configuration, node credentials and arbitrary log export; explicit proxy credentials
are available only by the operator's separate copy action, never the status payload.

First-run denied Hyper-V reads have a same-window, explicitly elevated read-only
preflight (separate from install consent). It stages hash-verified capture bytes in
the protected private directory, never registers/starts workers or changes routes.
The collector regression includes denied query then successful association recovery.
After installation, ordinary GUI preflight starts only the on-demand control broker
when needed and uses its authenticated topology command, not another UAC prompt.
Actual consent dialogs and native permission recovery remain Windows-unverified.
