# Windows profile projections (v1)

The legacy `/api/config-*` and other existing API paths are unchanged. Use
HTTPS via the existing reverse proxy and the device's bearer key (no query
arguments). Responses are private and carry `Cache-Control: no-store`.
The same device key authorizes both forward and WireGuard projections; they
are operationally separate, not separate credentials.

- `GET /v1/profiles` lists the six named profiles with status `ready`,
  `pending` or `not_configured`. This implementation projects Windows
  forward profiles first; the device directory also works for other devices.
- `GET /v1/profiles/policy/{profile}` serves ordered rule atoms, nested selector
  references, node metadata, private prefixes, and DNS inputs. The consumer
  scans the same rule list twice: a missing real IP does not match CIDR;
  after a pass-one miss it can resolve via the final target and rescan.
  DNS can use bootstrap or follow the resolved rule target.
- `GET /v1/profiles/sing-box/{profile}` serves native DNS and forward outbounds
  only. Each node outbound is tagged with the policy node ID. The consumer
  adds its own local SOCKS inbound and routing. Validate node coverage after
  fetching both halves, since a refresh can happen between requests.
- `GET /v1/profiles/sing-box/wireguard` serves the authenticated device's
  independent system interfaces, or `{"configured": false}` for a device
  without a system attachment. It is validated before catalog acquisition.
  A system-mode endpoint only exports its attached private prefixes; it
  does not depend on forward outbounds or subscription availability.

Unknown paths return 404, a known but unconfigured forward variant returns
409, and a configured projection without an accepted candidate returns 503.
User-space private attachments, multi-hop chains and disabled policy DNS are
not projected into forward v1; they do not disable the legacy compiler.

SRS expansion runs in the publisher using the pinned core. Public assets use
the server network/proxy, not the device profile's legacy download detour.
Remote decoded assets are refreshed after seven days; refresh failure retains
the previous validated decode and retries after five minutes. With no cached
decode, the affected v1 variant stays pending (or retains its last accepted
pair for the same configuration); legacy publication remains available.
Unsupported rule-set operators are rejected rather than silently dropped.

Native bootstrap DNS in both sing-box projections uses a direct connection
without an explicit outbound detour. The separate `direct` outbound stays
available for client routing and still uses `bootstrap` to resolve names.
