use marko_interconnect_dispatcher_client::contracts::*;
fn bad(settings: &Settings, core: &CheckedCore, bundle: Bundle<Verified>) -> Result<()> {
    let store = LockedStore::acquire(settings)?;
    let staged = store.stage(core, bundle)?;
    drop(store);
    let _ = staged.arm();
    Ok(())
}
