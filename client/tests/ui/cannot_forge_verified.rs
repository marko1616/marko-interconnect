use marko_interconnect_dispatcher_client::contracts::*;
fn bad(document: BundleDocument) { let _ = Bundle::<Verified> { document, state: std::marker::PhantomData }; }
