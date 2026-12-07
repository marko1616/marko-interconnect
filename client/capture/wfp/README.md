# Windows IPv4 WFP guard primitive
This standalone helper is intentionally not invoked by SCM or the capture helper.
It does not create routes. Its managed scope is a single explicit, canonical,
non-default IPv4 prefix, and its rule blocks matching ALE connect operations
on interfaces other than the supplied TUN LUID. The caller has to verify that
LUID, disjoint WG and outer endpoint ranges, and actual WFP classification
before any production integration. No IPv6, established-flow, DNS, packet
layer, or boot-time guarantee is implied.

The stable sublayer and filter keys identify this application schema, not
arbitrary existing objects. Readback requires the exact marker and expected
policy fields; any partial state or conflict denies both commands. Creation
and deletion each run within one non-dynamic WFP transaction. Removal checks
both objects before mutating either and aborts if sublayer deletion fails.
Exact readback does not protect against an administrator deliberately
counterfeiting the schema or independently changing the machine policy.

Host tests exercise the decision table only. Windows BFE transaction,
condition support, filter precedence and matching, persistence, stale TUN LUID
recovery, and rollback have not been exercised on Windows.

Installation is refused before opening BFE: the current generator does not
cover IPv6 and cannot distinguish a physical-interface IPv4 direct connect
from WG or forward transport with the same visible fields. The packet shell
does not configure routes or establish a trusted LUID/binding. Inspect and
exact-schema removal remain available for earlier objects; no route cleanup is
performed. The executable offline matrix models the predicate, not BFE traffic,
filter precedence, or presence of interface metadata. A NO_MATCH is not proof
of OS-level permission or bypass.

## Dual-stack candidate boundary

Microsoft's [layer condition table](https://learn.microsoft.com/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)
lists ALE_APP_ID, ALE_USER_ID, IP_LOCAL_INTERFACE, local/remote address and
transport tuple on both ALE_AUTH_CONNECT layers. Process ID is not listed
as a filter condition. [FwpmGetAppIdFromFileName0](https://learn.microsoft.com/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)
derives the identifier from a filename, not a service instance. Next-hop
interface conditions also exist; they are not evidence that a given
classified connection carries the expected interface value.

The offline planner emits a block-on-non-TUN candidate for each family.
It must not be installed alone: a direct connection from the allowed
image and a required forward connection from that image can have the
same ALE application identity, user, family, transport tuple and
physical interface. Starting the same sing-box executable from a second
SCM service does not give it a different application ID. The present
configuration does not enforce distinct image paths, service-token
identities or independently verified interface bindings. Kernel-originated
traffic must not be classified as an allowed service solely by process
absence, SYSTEM, or the physical interface. Whether such traffic reaches
the selected ALE layer with useful metadata remains unverified.

Minimum options: enforce distinct, administrator-protected executable
paths or a demonstrably distinct token identity for the two userspace
services; bind each outer socket to the appropriate physical interface;
validate what BFE actually observes. If a WG transport is kernel-originated,
it needs separate attribution at a suitable layer or a narrowly pinned
and independently verified transport design. An address-only allowlist
cannot distinguish direct use of that same destination. No allow rules
are generated, and production installation remains disabled.

The offline identity contract rejects incomplete inventory, missing App ID,
shared image identity and unresolved path aliases. It also compares volume
and file identity, so distinct spellings or even distinct App IDs are not
enough to approve a hard-link alias. Offline observations are synthetic;
there is no command-line or configuration flag that provides trusted
evidence. A Windows collector would need to prove the final path, protect
the executable and parent path from unprivileged writes/replacement, and
resolve reparse points and aliases using held handles. A distinct path only
identifies a program and cannot grant privilege to one specific process
using that image. BFE socket attribution and kernel WG attribution remain
untested; the installer is still disabled.

`identity_windows.c` provides the read-only AMD64 evidence diagnostic.
It queries normalized path and volume/file ID from held handles, reads
the file owner/DACL, and asks for the filename-derived App ID. An absent
or NULL DACL is a rejection, not evidence of protection. The diagnostic
cannot certify effective access to every ancestor or completeness of
the instance inventory. These facts remain unknown; the diagnostic
does not authorize an exception or open a filtering engine.
