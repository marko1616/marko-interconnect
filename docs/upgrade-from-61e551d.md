# Upgrade from GitHub main 61e551d4

This is the cumulative upgrade from
`61e551d4fab0a952132faecdc2b214723429a91a`, whose parent is
`eed75a89a01736f6f2e1d4b2558b54c63ac68c52`. It includes application routing,
authenticated proxy-chain bundles, the typed Rust client, the server/management
module split, and the optional WireGuard system interface. Do **not** apply the
older v2-to-wg0 patch on top of this cumulative patch.

## Preserve existing configuration

Existing `private-config/settings.json` remains the source of truth. Its schema
is still accepted; the checked-in placeholder template has not changed. Do not
copy the template over your private file. Keep `runtime/`, `state/`, `.env`, keys,
subscriptions, per-source rename rules and all other devices. No new keys or IP
addresses are allocated by this upgrade.

Only an explicitly selected Windows device needs these additions:

```json
{
  "platform": "windows",
  "wireguard": {"system": true, "name": "wg0"}
}
```

Merge those fields into its existing objects. The existing input WG host identity
stays unchanged, normally `10.77.0.x/32`; only the generated interface uses `/24`.
Do not enable `system` on Android or add empty application rules/proxy chains as
part of this migration. The rename-isolation change is already in your baseline;
do not reapply a migration that copies shared rename rules into subscriptions.

## Run the migration in IPython

First apply the cumulative source patch. Open IPython in the patched repository
root, on the machine holding the publisher's private configuration (not merely
the Windows consumer). Run:

```ipython
%run scripts/migrate_wg0.py
```

The script shows eligible device identities, asks for the **exact existing device
ID**, previews the three fields and asks before writing. A machine's Windows
hostname is not necessarily its configured device ID. It never prints the full
configuration, API keys, subscription URLs or WireGuard key material.

It validates the complete proposed document before any write, preserves all
other JSON values, creates an adjacent private backup containing the exact
original bytes, and replaces the original atomically. Repeating an already
completed migration is a no-op. Close editors and stop other configuration
writers during migration: the source is rechecked before replacement, but a
portable file operation cannot lock out non-cooperating writers. Keep the backup
private; it contains the same credentials as the original.

Missing WG settings, conflicting non-Windows platform/interface names, invalid
JSON/configuration or unsafe files fail without silently repairing unrelated
settings. On Windows, keep the containing directory's ACL restricted; POSIX
permission modes are enforced only on POSIX. The script does not edit generated
`runtime/settings.json`, `.env`, cached snapshots, OS routes or firewalls, and
does not render, rebuild or restart services.

## Ordered upgrade and activation

1. Preserve the old source/image and private configuration. Review and apply the
   cumulative patch to a clean `61e551d4` checkout using your Git client's patch
   action. Include all new `server/`, `management/`, `client/` and `scripts/`
   files if committing the result. Keep the patch's LF line endings.
2. Run the IPython migration above on the publisher configuration, choosing only
   the Windows device that should expose its existing WG IP.
3. Refresh the existing CLI virtual environment from `requirements-menu.txt`;
   the manager now also uses Typer and Click. The migration itself needs no
   third-party Python dependencies. Docker management uses `docker compose`.
4. In the existing `cli.py` manager choose **Render private runtime settings**,
   **Build service image**, then **Start service**. Render rewrites the generated
   `.env` with UID/GID as before; preserve any hand-maintained overrides first.
   Check **Show service status** and **Show service logs** for a successful new
   publication. Compose service name `config` and private/runtime/state paths
   have not changed. Custom launchers using `service.py` must use `python -m server`.
5. Snapshot format changes from version 3 to 4. Old snapshots are retained but
   not accepted as new-format publications. Initial refresh must succeed before
   new profiles are available. Do not relabel or delete snapshots to force
   acceptance. Existing consumers can retain their previously applied profiles
   while the publisher is upgraded; do not stop them prematurely.
6. Refresh and apply the Windows device's full/composed configuration, not a
   `proxyonly` profile. The Rust client is optional for this WG change: existing
   sing-box consumers can apply the new JSON. If adopting the new Rust client,
   build it using the manager's existing client-build action; this patch ships
   source, not executable binaries. Run sing-box 1.14.2 as administrator.
7. Verify `wg0` owns the assigned WG IP and on-link `10.77.0.0/24` route, then
   start the service bound to that **host IP**, not `wg0` or the CIDR. Test actual
   access from another WG peer, return traffic, normal `tun0` proxy operation,
   and recovery after a core restart. See [Windows acceptance](wireguard-interface.md).

## Rollback and verification boundaries

To disable only the interface, remove `wireguard.name`, set `wireguard.system`
to `false`, render and refresh the Windows profile. To return to old source,
restore the original private file from the migration's backup and the old
source/image together; old code rejects the new fields. A new-format cache is
not an old-format cache, so recovery may also require a fresh successful publish
or the matching preserved pre-upgrade snapshot. Never run two publishers against
the same state directory during recovery.

This delivery does not push to GitHub, deploy the publisher or change any live
Windows machine. Configuration checks and synthetic/loopback tests do not prove
Windows adapter creation, native routes, firewall policy or remote WG service
reachability. Those are explicitly separate real-host acceptance steps.
