use marko_interconnect_dispatcher_client::contracts::*;
fn bad(store: &LockedStore<'_>, core: &CheckedCore, raw: Bundle<Received>) { let _ = store.stage(core, raw); }
