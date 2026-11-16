use marko_interconnect_dispatcher_client::contracts::*;
fn bad(pending: Revision<'_, Pending>) { let _ = pending.confirm(); }
