#![cfg_attr(windows, windows_subsystem = "windows")]
#![forbid(unsafe_code)]
#[cfg(not(windows))]
fn main() {}
#[cfg(windows)]
fn main() {
    const MANIFEST: &str = match option_env!("MARKO_PAYLOAD_MANIFEST") {
        Some(s) => s,
        None => "{}",
    };
    if let Err(e) = marko_interconnect_dispatcher_client::v1::desktop::entry(MANIFEST) {
        match std::env::args().nth(1).as_deref() {
            Some("--ui-task" | "--service-ui-task") => {
                let _ = serde_json::to_writer(
                    std::io::stdout(),
                    &serde_json::json!({"ok":false,"error":e}),
                );
            }
            Some("--install") => {}
            _ => {
                marko_windows_selector_pipe::dialog(&e, false);
            }
        }
        std::process::exit(1)
    }
}
