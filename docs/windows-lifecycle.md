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

## Coexistence with other Windows clients

| Input / transition | Portable decision |
| --- | --- |
| Start, restore or retry with a foreign `wg0` (up or down), or a process with a familiar filename | No ownership inferred. The WG profile name is a logical port / Interconn reservation only. Do not open, migrate, wait for or uninstall that Windows interface. |
| First role → shared adapter | Check the worker's random alias and requested GUID, capture collisions and unresolved product inventory. Create a new ring; never adopt another client's interface. |
| WG init / reconfigure, or adding private capture routes | Before changing IP state, reject duplicate overlay IPs and equal private route destinations on other non-down interfaces, regardless of alias. Ignore our own LUID. An incomplete native query fails the request. This is not a general routing-policy or continuous conflict monitor. |
| Debug → Inspect | Read-only. A filename or PID is not ownership. Only supported engine snapshots and verified NET software devices can be selected. |
| Manual selection → warning → UAC | One target. Refresh or navigation cancels a pending selection. Consume the report on submission. No retry action or broker command. |
| Elevated manual action → final confirmation → check → apply | Match an opaque observation fingerprint, not a caller-supplied PID or alias. Show the exact target again (default No; approval older than two minutes is ignored). Re-enumerate and compare again. Recheck creation time and image on the termination handle or instance, service, devnode, GUID and interface state on the device set used for uninstall. A foreign, UP or disconnected target is allowed here only. |
| Stop / Recover | Stop via the owned job or use recovery receipts with creation time and image rechecked on the same process handle. Never target a profile alias. Dedicated service networking is separate. |

Native regression: close another VPN leaving a Down wg0, then start WG first, and repeat with Forward first. Check the shared Interconn identity, both stop orders, restart and Recover. Confirm the foreign device and other copies of sing-box are not targeted. Repeat with an unrelated active wg0 and with a real address or equal-prefix conflict on a test machine.

Manual Debug does not set role intent, classify ownership or change startup and Recover. A supervisor can restart a terminated engine. Process completion requires a signaled handle; device completion requires the instance to disappear from the NET inventory. Pending, reboot requested, canceled, stale and lookup failures are not success. Windows does not provide an atomic compare-and-uninstall: a concurrent device change in the final call or recreation with identical observable identity remains possible.

Manual acceptance (isolated local Windows test machine, disposable VPN only): compare Inspect with Device Manager, cancel at the banner, at UAC and in the final dialog. Refresh between selection and submission. Replace a test engine and rename a test tunnel during confirmation: stale requests must do nothing. Check both up/down targets, confirm one at a time, and verify unrelated engines, physical adapters and driver packages remain intact. Test a leftover interface with no PnP device, then start normally without invoking manual maintenance.
