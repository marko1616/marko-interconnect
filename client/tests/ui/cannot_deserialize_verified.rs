use marko_interconnect_dispatcher_client::contracts::*;
fn bad(data: &[u8]) { let _: Bundle<Verified> = serde_json::from_slice(data).unwrap(); }
