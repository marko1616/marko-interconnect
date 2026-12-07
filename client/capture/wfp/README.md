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
