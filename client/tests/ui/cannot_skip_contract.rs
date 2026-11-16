use marko_interconnect_dispatcher_client::contracts::*;
fn bad(raw: Bundle<Received>) { let _ = CanonicalJsonSha256::canonicalize(raw); }
