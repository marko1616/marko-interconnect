use marko_interconnect_dispatcher_client::contracts::*;
fn bad(settings: &Settings, bundle: Bundle<Verified>) -> Result<()> {
    let store = LockedStore::acquire(settings)?;
    let core = CheckedCore::inspect(settings)?;
    let staged = store.stage(&core, bundle)?;
    drop(core);
    let _ = staged.arm();
    Ok(())
}
