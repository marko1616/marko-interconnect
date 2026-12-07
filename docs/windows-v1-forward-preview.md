# Windows v1 explicit proxy preview

This is a foreground TCP SOCKS5 CONNECT preview, not the Windows MVP or a
system-wide traffic filter. Run it as a normal desktop user, not as SYSTEM.
The Windows binary retains the legacy client commands. New entry points:

- `v1-validate DEVICE PROFILE POLICY_JSON DIAL_JSON` checks the projection pair.
- `v1-serve DEVICE PROFILE POLICY_JSON DIAL_JSON SING_BOX_EXE LISTEN_PORT`
  starts the loopback-only SOCKS5 listener. Use an absolute, trusted sing-box
  1.14.2 path and trusted input files. The listener has no authentication
  and is usable by local processes. Ctrl+C stops the foreground runtime.

Raw JSON -> validated Pair -> per-instance Dial configuration and credentials
-> sing-box check -> child + authenticated SOCKS readiness -> accept.
For new TCP flows, policy/selection is resolved before connecting. A selected
node requires authenticated core CONNECT; a rejected/missing mapping or core
failure never becomes direct. The child guard owns shutdown on ordinary exit;
forced termination does not guarantee child cleanup. The localhost core port
handoff is not an isolation boundary against a malicious local user. This is
not intended for systems on which mutually untrusted users share loopback.

Explicit IP/hosts and matched proxy domains can be forwarded. Decisions which
require an actual second-pass DoH query, private interface routing, or direct
domain lookup are rejected by the preview rather than using the system DNS.
The policy engine exposes the two-pass decision and rule-level DoH choice,
but the foreground forwarder does not yet perform those queries.

HTTPS projection fetching is available in the library, not wired to a
refreshing Windows service. WG configuration is parsed separately; the
forward process does not change WG.
Not implemented: GUI/IPC, hot refresh/rollback, authenticated
mixed ingress, TUN/WFP, UDP/QUIC, managed DNS/FakeIP, process/sniffed identities,
or physical interface binding. No system-wide fail-closed claim is made.

Host tests exercise synthetic policies and a real TCP relay with a local
SOCKS test peer; the opt-in publisher test consumes the original four
synthetic HTTP bodies, and can check assembled config via sing-box stdin.
The Windows PE must still be exercised on Windows.

## SCM preview

The binary additionally supports these SCM image argument tails:

- `v1-forward-service DEVICE PROFILE POLICY_JSON DIAL_JSON SING_BOX_EXE LISTEN_PORT PASSWORD_FILE`
  for **MarkoV1Forward**. The loopback SOCKS5 listener requires username
  `marko` and the 48 lowercase hex characters in PASSWORD_FILE. Credentials
  are not put in the command line.
- `v1-wireguard-service WG_JSON SING_BOX_EXE` for **MarkoV1WireGuard**.
  Its independent child is configured exclusively from the WG projection.
  `configured:false` exits cleanly without spawning anything.

SCM registration, account choice, automatic start policy, recovery policy and
ACL provisioning are not performed by this preview. Use service-specific
accounts and restrict configuration, executable and password files to
trusted writers before registration. Absolute path checking is not ACL
verification. Do not register either service against mutable user directories.
The forward listener reports Running only after core SOCKS authentication.
WG Running reports a surviving child process, not an established tunnel.
A normal SCM stop terminates only the corresponding service's core. Forced
termination, race-free core port ownership and Windows WG platform support
still need separate implementation or validation.
