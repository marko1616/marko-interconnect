//! CLI presentation and dispatch; all lifecycle operations use contracts.
use crate::{application, contracts::*};
use clap::Parser;
use serde_json::json;

fn execute(args: Args) -> Result<()> {
    if matches!(args.action, Action::Init) {
        Settings::initialize(&args.settings)?;
        println!("Template created. Set server/device_id/core path; save the device token in key_file (0600 on Linux, private user ACL on Windows).");
        return Ok(());
    }
    let settings = Settings::load(&args.settings)?;
    match args.action {
        Action::Sync => println!(
            "{} (validated, not started)",
            application::sync(&settings)?.revision()
        ),
        Action::Run => application::run(&settings)?,
        Action::Status => {
            let status = settings.status()?;
            println!(
                "{}",
                json!({"revision":status.revision,"device_id":status.device_id,
                "state":"last_selected","running":"unknown","host_kill_switch":false,
                "activation_pending":status.activation_pending})
            );
        }
        Action::Explain {
            package_name,
            process_name,
            process_path,
        } => {
            let identity = [
                ("package_name", package_name),
                ("process_name", process_name),
                ("process_path", process_path),
            ]
            .into_iter()
            .filter_map(|(k, v)| v.map(|value| (k.to_owned(), value)))
            .collect::<Vec<_>>();
            println!("{}", HttpSource::new(&settings)?.explain(&identity)?);
        }
        Action::Init => unreachable!(),
    }
    Ok(())
}
pub fn main() -> i32 {
    match execute(Args::parse()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("dispatcher: {error}");
            1
        }
    }
}
