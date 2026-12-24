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
        let code = match std::env::args().nth(1).as_deref() {
            Some("--ui-task" | "--service-ui-task") => {
                let _ = serde_json::to_writer(
                    std::io::stdout(),
                    &serde_json::json!({"ok":false,"error":e}),
                );
                1
            }
            Some("--portable-broker" | "--portable-worker" | "--portable-probe" | "--portable-recover" | "--portable-kill") => {
                // Never block on a modal dialog: exit promptly with a structured stage code
                // and sanitized stderr so the parent GUI observes failure without timing out.
                let single = e.replace(['\r', '\n'], " ");
                eprintln!("{single}");
                marko_interconnect_dispatcher_client::v1::desktop::PortableBrokerStage::exit_code_for_error(&e)
            }
            Some("--install") => 1,
            _ => {
                marko_windows_selector_pipe::dialog(&e, false);
                1
            }
        };
        std::process::exit(code)
    }
}
