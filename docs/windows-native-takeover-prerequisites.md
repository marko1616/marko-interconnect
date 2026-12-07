# Native takeover prerequisite decision (no runtime change)

Inspected client source: signed 18e452f19e07f6f609e9567eb1694693e79d2918,
clean openclaw/windows-rust-0d5307. Latest accepted cumulative archive is still
18e452f; live upstream main remains 769a1a9beb41c5952791a7c764869465a6fc0295.
No DNS/UDP milestone, build, deployment, or package acceptance is repeated here.

## Smallest unresolved deployment contract

The current command-line service contract accepts any absolute sing-box path
for each service. It does not require separate service identities, verify a
service SID in child tokens, or require paths that ordinary users cannot replace.
Consequently a necessary forward/WG outer socket and an unrelated instance using
the same executable and account can have equal APP_ID/USER_ID, address family,
interface and transport fields at ALE_AUTH_CONNECT. These filters cannot express
"this service child PID, but not another instance" as a standard condition. An
APP_ID-only, SYSTEM or destination-only exception would relax the requested rule.

The minimum decision is whether future installation may REQUIRE separately
provisioned forward/WG service SID isolation plus protected executable paths and
configuration. Runtime code must verify effective child-token identity and path
protection; naming a service/SID in JSON is not proof. This changes installation
prerequisites for WG, though not its independent runtime lifecycle. Existing WG
processes must not be reconfigured/restarted online by the forward service.
The alternative with unchanged/unisolated identities remains explicit proxy;
it cannot truthfully be called safe system takeover. This is not a request for a
Windows machine, deployment permission, or approval to broaden exceptions.

## Native contract findings and alternatives

- Microsoft layer condition table exposes ALE_APP_ID and ALE_USER_ID at IPv4/IPv6
  ALE_AUTH_CONNECT; no child PID condition is listed. FwpmGetAppIdFromFileName0 is
  filename-derived, not a unique process identity. SERVICE_SID_INFO describes SCM
  adding service SIDs to process tokens; it is an installation/security prerequisite,
  not something achieved by choosing a different display service name.
- Protected, distinct executable paths alone distinguish programs, not permitted
  service instances. A signed kernel callout can introduce richer per-process/flow
  attribution but is deferred by the original design. A separate network compartment
  would be a larger interface/routing topology change; not a drop-in WFP exception.
- MIB_IPFORWARD_ROW2 has no application owner/generation field. DeleteIpForwardEntry2
  identifies a row by interface, prefix and next hop, not a compare-and-delete owner
  receipt. A saved key/metric/readback or private mutex cannot distinguish an ABA
  replacement by another route writer. Protocol NETMGMT is shared by management APIs.
- The existing sing-tun New path can open an existing same-name adapter. That cannot
  establish ownership. WintunCreateAdapter returns a newly-created adapter handle;
  WintunCloseAdapter removes an adapter only for the create path. A feasible narrower
  design is a fresh exclusively managed adapter per activation, retaining its create
  handle, never adopting/flush-cleaning historical interfaces/routes. Crash records
  that cannot prove ownership must block recovery and require explicit conflict
  resolution. Safe refusal after a conflict is allowed, but not called activation.
  Thus route recovery is an implementation gap with a viable conservative path,
  not an excuse to require another Windows-only diagnostic milestone.

## Correction: do not invent a kernel WG blocker

Pinned upstream sing-box af6e64c3b69e6132ebaee0e1a3d24e93903f6709 uses wireguard-go
and a userspace StdNetBind or ClientBind. system:true creates a system TUN interface;
it does not select the WireGuardNT kernel transport. The raw upstream endpoint.go
and device_system.go were fetched at the exact commit and matched the local source
archive byte-for-byte. Real Windows BFE attribution is still untested, but "unknown
kernel WG owner" is not the correct source-level reason to stop this implementation.

## References read

- https://learn.microsoft.com/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
- https://learn.microsoft.com/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0
- https://learn.microsoft.com/windows/win32/api/winsvc/ns-winsvc-service_sid_info
- https://learn.microsoft.com/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2
- https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-deleteipforwardentry2
- https://learn.microsoft.com/windows/win32/fwp/ale-re-authorization
- https://git.zx2c4.com/wintun/about/#reference
- https://github.com/SagerNet/sing-box/blob/af6e64c3b69e6132ebaee0e1a3d24e93903f6709/transport/wireguard/endpoint.go
- https://github.com/SagerNet/sing-box/blob/af6e64c3b69e6132ebaee0e1a3d24e93903f6709/transport/wireguard/device_system.go

This record is documentation only. No new helper, route installer, firewall filter,
SCM registration, native test claim or replacement cumulative binary is delivered.
