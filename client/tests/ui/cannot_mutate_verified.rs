use marko_interconnect_dispatcher_client::contracts::*;
fn bad(mut b: Bundle<Verified>) { b.document.revision.clear(); }
