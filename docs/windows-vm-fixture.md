# Supervisor-only isolated backend fixture

This is backend preparation, NOT Windows ZIP/GUI E2E acceptance. It does not start
RDP, inspect screenshots, install services, create host TUN devices, alter routes,
change Defender, or change certificate trust. Production credentials are never inputs.

## Private state and local commands

Use the existing sing-box 1.14.2 binary as `CORE`. Choose a new task-owned `STATE`
directory outside Git. Commands print no credentials:

```
python3 client/tests/vm_fixture.py prepare --state "$STATE" --core "$CORE"
python3 client/tests/vm_fixture_smoke.py --state "$STATE" --core "$CORE"
python3 client/tests/vm_fixture.py run --state "$STATE" --core "$CORE"
```

Prepare creates fresh device authentication, fresh node authentication, and TWO fresh
WireGuard keypairs. Directory/file modes are 0700/0600. `connection.txt` is a private
marko:// credential for an operator, not a report or delivery asset. `private.json`,
`dial.json`, `wireguard.json`, `peer.json` and logs must never be committed, printed,
attached to chat or included in release packages. Old failed test states are not reused.

Defaults are loopback-only: HTTP API 127.0.0.1:28440; SOCKS nodes 28441/28442;
WG UDP 28443 bound to Linux `lo`; marker TCP 28450..28452 and UDP 28460..28461.
The smoke runner also uses 28470 temporarily and stops its owned processes. The WG
socket may display a wildcard address in OS socket tables; its explicit interface
binding, not that printed address, restricts packets to lo. No external accessibility
is claimed. Check port conflicts before running. Ctrl-C shuts down the foreground
fixture and its owned core; keep its terminal/process handle for cleanup.

## Probes and isolated routing

All six profile keys expose this SAME synthetic policy, not six real policy variants.
The nested proxy selection resolves to VM-HK or VM-SG. Both SOCKS nodes accept only:

- 203.0.113.81:18080 TCP -> HTTP body VM-HK or VM-SG.
- 203.0.113.81:18081 UDP -> VM-HK:payload or VM-SG:payload.
- Other destinations are rejected, not passed to the internet.

The independent WG peer accepts only 10.254.203.6:18080 TCP -> HTTP body VM-WG.
VM tunnel address is 10.254.203.2/32; peer is 10.254.203.1/32; allowed private range
is 10.254.203.0/29. The server uses userspace WG (no OS interface). A previous /29
endpoint-address version refused probes in the local prefix; /32 endpoint addresses
were verified with a real encrypted two-core exchange. The Windows projection uses
system:true/name wg0 as required by the client. Never activate it on a VM that already
owns/conflicts with that interface or private range without the supervisor's recovery
plan. No production WG identity is reused.

Policy hosts map forward.vm.invalid and private.vm.invalid to these numeric probes.
The DoH addresses are explicit placeholders; this fixture does NOT validate production
DoH, DDNS or IPv6. The loopback smoke verifies authenticated API shapes, unauthenticated
403, actual core TCP/UDP markers, encrypted WG marker, unlisted-destination rejection,
and API 503 followed by recovery. It does not run the Windows GUI/client or use TLS.
`touch "$STATE/fail-api"` injects 503; removing that task-owned marker restores API.

## TLS boundary and later VM use

Production GUI ureq/rustls uses compiled webpki roots, not the Windows certificate
store; there is no production custom-CA option. Importing a self-signed root would
not establish trust for this client and is NOT requested. Do not disable verification.
The default marko:// https://localhost URL is a placeholder and is NOT a usable VM
login endpoint. Current backend smoke uses authenticated loopback HTTP only.

A later authorized VM run needs a VM-reachable endpoint with a certificate chaining
to the production root set and a matching HTTPS hostname. No public endpoint, trust
change, formal service, or existing production key is provisioned here. For a private
trusted terminator, keep the HTTP API on loopback and set `--api-base` at prepare.
Alternatively `run --cert <authorized-cert> --key <private-key>` exposes TLS using
those explicit files; self-signed smoke still does not prove released GUI E2E.

When authorized, prepare with `--advertise <backend-IP> --listen <backend-IP>
--interface <backend-egress-interface> --api-base https://<trusted-host>:<port>`
generates a NEW isolated instance. Without --cert, the HTTP API remains loopback;
SOCKS listens at --listen and WG is bound to --interface. Do not reuse the default lo
binding or loopback advertised addresses for a remote VM. Choose only test interfaces,
verify subnet/port/RDP recovery requirements, and keep the generated credentials private.
