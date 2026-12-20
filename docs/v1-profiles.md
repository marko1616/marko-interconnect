# Profile API Reference

All profile endpoints are served over HTTPS through your reverse proxy, carry `Cache-Control: no-store`, and authenticate per device.

## Windows Client Projections (`/v1/profiles`)

Authenticate using the device's Bearer token in the `Authorization: Bearer <key>` header (no query string tokens). The same device key authorizes both Forward and WireGuard projections.

| Endpoint | Purpose |
| --- | --- |
| `GET /v1/profiles` | Lists the device's available profiles and current status (`ready`, `pending`, `not_configured`). |
| `GET /v1/profiles/policy/{profile}` | Returns ordered routing rules, nested selector groups, node metadata, private prefixes, and DNS settings. |
| `GET /v1/profiles/sing-box/{profile}` | Returns the companion `sing-box` outbound & native DNS config (each node outbound tagged by policy node ID; the client attaches its own local inbound). |
| `GET /v1/profiles/sing-box/wireguard` | Returns the device's standalone WireGuard settings in `sing_box_config`, or `{"configured": false}` if absent. This endpoint is independent of Forward subscriptions. |

### Preselection (Windows Forward)

The optional policy object `preselection` contains additional `groups` (same member/default format) and `nodes` (ID → display name only). Group and node keys must not shadow their respective top-level keys. The extension can reference the main graph, never the reverse. Neither a rule nor Final may point into this extension. The dial tag set still matches only top-level nodes plus direct. Older Windows clients ignore the extension; update both server and client to preselect a dormant group.

Configured selector names, memberships and candidate IDs/display names are visible to authenticated Windows profiles even when no rule uses them. Treat names as shared metadata; do not put secrets there. No extra connection objects or credentials are included. Legacy native profiles are unchanged.

### Status Codes

- `200 OK`: Ready projection returned.
- `400 Bad Request`: A v1 path carries a query string; use the header instead.
- `401 Unauthorized`: Missing or invalid Bearer token. A `403` may come from the reverse proxy, not this [handler](../server/http_api.py).
- `404 Not Found`: Unknown path or profile name.
- `409 Conflict`: Known profile variant that is not configured for this device.
- `503 Service Unavailable`: Configured profile does not yet have a validated candidate.

### Client Fetch Notes

- Because a server refresh can occur between requests, fetch `/policy/{profile}` and `/sing-box/{profile}` as a pair and verify that every dial outbound tag exists in the policy node list (retry on skew).
- Remote SRS rule-sets are decoded and cached server-side using the pinned `sing-box` binary (refreshed every 7 days; on refresh failure the last validated decode is retained and retried after 5 minutes).
- Both projections specify direct bootstrap DNS. The WireGuard endpoint keeps the [sing-box payload format](../server/v1_projection.py#L44), but Windows does not start a second `sing-box.exe`. Rust [validates the envelope](../client/src/v1/projection.rs#L286) and [translates the interface, peers and resolver](../client/src/v1/wg.rs#L61) for the native `wireguard-go` engine in `marko-capture.exe --shared` (portable client). The profile name is logical; the shared adapter is allocated by the broker. The legacy service still uses `--wg`.

## Android (SFA) & Legacy Config Endpoints

- `GET /api/config?key=<CLIENT_KEY>` serves the device's primary composed profile.
- `GET /api/config-{global|blacklist|whitelist}-{full|proxyonly}?key=<CLIENT_KEY>` serves explicit legacy variants when enabled on the device (returns `409` if omitted).
- `GET /healthz` reports publisher readiness (`"ready": true`) and per-source freshness.
