use marko_interconnect_dispatcher_client::contracts::*;
fn allowed(settings: &Settings, core: &CheckedCore, raw: Bundle<Received>) -> Result<()> {
    let store = LockedStore::acquire(settings)?;
    let verified = raw.verify(settings)?;
    let active = store.stage(core, verified)?.arm()?.start()?.confirm()?;
    active.stop();
    Ok(())
}
