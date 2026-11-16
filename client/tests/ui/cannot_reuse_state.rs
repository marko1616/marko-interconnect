use marko_interconnect_dispatcher_client::contracts::*;
fn bad(staged: Revision<'_, Staged>) { let _ = staged.arm(); let _ = staged.arm(); }
