# Windows portable lifetime (implementation only)

No changes to service protocols or the shared policy model. The experiment runner is not a production dependency. A worker's random adapter identity is immutable: it pins the receipt, Guardian and the compiled WG outbound. Never edit it in place. A role lease is tied to a process generation, not a PID.

| State or event | Next state / obligation |
| --- | --- |
| Vacant + first owner | Spawn and attach under the slot lock. First RPC failure drains the child and probes. |
| One + other / duplicate | Both on confirmation / reject duplicates. Failed attach cannot authorize the other role. |
| Both + partial stop | Detach only that role. Failed detach invalidates both. |
| Any owner + process death / last detach | Revoke WG epoch, drain child, then probe while still serialized. Old leases cannot reap or detach successors. |
| Two absent samples | Vacant. |
| Down-only shadow, same GUID, alias, index, LUID twice, no PnP or IP resources | Detached: never spawn in this worker again. No uninstall. Retire worker and start a new generation under Guardian; recheck old rows before attach. |
| Live, unknown, unstable, conflicting or incomplete evidence | Pending blocks reuse. Explicit Stop retries the observation. Recover keeps ownership checks for actual PnP devices. |
| Unexpected shared engine exit | Guardian drains the old job and restores only committed roles, with a bounded restart budget. No replay of arbitrary commands. |
| Stop during recovery / shutdown | Revoke intent before crossing the pipe; discard old channel and uncommitted replies. Shutdown cannot restore. |
| Restore failure, identity change, loss of parent | No claim of recovery. Reconcile job and retain unresolved evidence. |
| Manual Recover while roles active or state uncertain | Never tear down a live runtime. Stop roles explicitly first. |

Windows evidence is temporal, not an atomic OS guarantee. Filtered rows are still reported separately and logged, never authority for removal. The helper rechecks before creation and capture; a colliding or revived device can block again. Native validation: exercise both detach orders, repeated Stop, cold launch with leftovers, active traffic for three minutes, shared helper loss, stop during recovery, parent exit and restart without an external VPN. Cross-compiling is not native validation.
