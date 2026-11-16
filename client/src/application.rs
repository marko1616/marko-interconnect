//! Orchestration over opaque contracts; no filesystem/process constructors here.
use crate::contracts::*;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

pub fn fetch(settings: &Settings) -> Result<Bundle<Verified>> {
    HttpSource::new(settings)?.fetch()?.verify(settings)
}
pub fn sync(settings: &Settings) -> Result<SelectedRevision> {
    let store = LockedStore::acquire(settings)?;
    let core = CheckedCore::inspect(settings)?;
    store.stage(&core, fetch(settings)?)?.select_without_start()
}
pub fn run(settings: &Settings) -> Result<()> {
    let store = LockedStore::acquire(settings)?;
    let core = CheckedCore::inspect(settings)?;
    let running = Arc::new(AtomicBool::new(true));
    let flag = running.clone();
    ctrlc::set_handler(move || flag.store(false, Ordering::SeqCst))
        .map_err(|_| "signal_handler_failed")?;
    let bundle = match fetch(settings) {
        Ok(bundle) => bundle,
        Err(ClientError::AuthenticationRevoked) => return Err(ClientError::AuthenticationRevoked),
        Err(error) => {
            eprintln!("{error}; attempting last validated configuration (stale)");
            store.offline_candidate()?
        }
    };
    let mut active = store.stage(&core, bundle)?.arm()?.start()?.confirm()?;
    eprintln!(
        "running revision {}; host_kill_switch=false",
        active.revision()
    );
    let mut poll = Instant::now();
    while running.load(Ordering::SeqCst) {
        active.ensure_alive()?;
        if poll.elapsed() >= Duration::from_secs(settings.poll_seconds()) {
            poll = Instant::now();
            match fetch(settings) {
                Err(ClientError::AuthenticationRevoked) => {
                    return Err(ClientError::AuthenticationRevoked)
                }
                Err(error) => eprintln!("{error}; keeping current configuration (stale)"),
                Ok(next) if next.revision() == active.revision() => (),
                Ok(next) => match store.stage(&core, next) {
                    Err(error) => {
                        eprintln!("{error}; update rejected; keeping current configuration")
                    }
                    Ok(staged) => {
                        let pending = staged.arm()?;
                        active.stop();
                        // Disk pending evidence precedes stopping the old core. Failure
                        // cannot silently revive an older/weaker policy on restart.
                        active = pending.start()?.confirm()?;
                        eprintln!("running revision {}", active.revision());
                    }
                },
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}
