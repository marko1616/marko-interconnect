use clap::{Parser, Subcommand};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const LIMIT: u64 = 8 * 1024 * 1024;
const CORE_VERSION: &str = "1.14.2";
type Result<T> = std::result::Result<T, String>;

#[derive(Parser)]
#[command(
    version,
    about = "marko-interconnect-dispatcher Linux/Windows client (sing-box routing, not a host kill switch)"
)]
struct Args {
    #[arg(long, default_value = "dispatcher-client.json")]
    settings: PathBuf,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Create a settings template without overwriting any existing file.
    Init,
    /// Fetch, validate with sing-box, and atomically select a configuration.
    Sync,
    /// Synchronize periodically and supervise sing-box in the foreground.
    Run,
    /// Show the last downloaded revision (not a claim of active enforcement).
    Status,
    /// Ask the authenticated server which application policy matches.
    Explain {
        #[arg(long)]
        package_name: Option<String>,
        #[arg(long)]
        process_name: Option<String>,
        #[arg(long)]
        process_path: Option<String>,
    },
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    server: String,
    device_id: String,
    key_file: PathBuf,
    sing_box: PathBuf,
    state_dir: PathBuf,
    #[serde(default = "default_poll")]
    poll_seconds: u64,
}
fn default_poll() -> u64 {
    60
}

#[derive(Deserialize, Serialize, Clone)]
struct Bundle {
    version: u32,
    device_id: String,
    revision: String,
    policy: Value,
    profile: Value,
}

fn private_file(path: &Path, create: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(create).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|_| "private_file_unavailable".into())
}
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|_| "file_unavailable")?;
    let mut data = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| "file_read_failed")?;
    if data.len() as u64 > LIMIT {
        return Err("file_too_large".into());
    }
    Ok(data)
}
fn load_settings(path: &Path) -> Result<Settings> {
    let mut s: Settings =
        serde_json::from_slice(&read_bounded(path)?).map_err(|_| "invalid_settings")?;
    let url = url::Url::parse(&s.server).map_err(|_| "invalid_server")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("server_requires_https_without_credentials_query_or_fragment".into());
    }
    if !(10..=86400).contains(&s.poll_seconds) || s.device_id.is_empty() {
        return Err("invalid_poll_or_device".into());
    }
    let base = path.parent().unwrap_or(Path::new("."));
    for p in [&mut s.key_file, &mut s.state_dir, &mut s.sing_box] {
        if p.is_relative() {
            *p = base.join(&*p);
        }
    }
    // Never execute a PATH-selected core; the local operator chooses an explicit executable.
    if s.sing_box.is_relative() {
        s.sing_box = std::env::current_dir()
            .map_err(|_| "cwd_unavailable")?
            .join(&s.sing_box);
    }
    Ok(s)
}
fn key(s: &Settings) -> Result<String> {
    let meta = fs::symlink_metadata(&s.key_file).map_err(|_| "key_file_unavailable")?;
    if !meta.is_file() || meta.len() > 256 {
        return Err("invalid_key_file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("key_file_requires_0600".into());
        }
    }
    let token = String::from_utf8(read_bounded(&s.key_file)?).map_err(|_| "invalid_key")?;
    let token = token.trim();
    if !(32..=128).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid_key".into());
    }
    Ok(token.into())
}
fn endpoint(s: &Settings, route: &str) -> String {
    format!("{}/api/{}", s.server.trim_end_matches('/'), route)
}
fn get_json(s: &Settings, url: &str) -> Result<Value> {
    // No redirects, no environment proxy inheritance and no URL-embedded token.
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(30))
        .build();
    let response = agent
        .get(url)
        .set("Authorization", &format!("Bearer {}", key(s)?))
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(401 | 403, _) => "authentication_revoked".to_string(),
            ureq::Error::Status(code, _) => format!("server_http_{code}"),
            _ => "transport_failed".into(),
        })?;
    if response.status() != 200 {
        return Err("unexpected_http_status".into());
    }
    let mut data = Vec::new();
    response
        .into_reader()
        .take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| "response_read_failed")?;
    if data.len() as u64 > LIMIT {
        return Err("response_too_large".into());
    }
    serde_json::from_slice(&data).map_err(|_| "invalid_response_json".into())
}
fn verify_bundle(bundle: &Bundle, s: &Settings) -> Result<()> {
    let platform = if cfg!(windows) { "windows" } else { "linux" };
    if bundle.version != 1
        || bundle.device_id != s.device_id
        || bundle.policy["version"] != 1
        || bundle.policy["platform"] != platform
        || bundle.policy["enforcement_scope"] != "sing-box-routing"
        || bundle.policy["host_kill_switch"] != false
        || !bundle.profile.is_object()
        || !bundle.policy["application_rules"].is_array()
    {
        return Err("bundle_contract_mismatch".into());
    }
    let canonical =
        serde_json::to_vec(&json!({"profile": bundle.profile, "policy": bundle.policy}))
            .map_err(|_| "bundle_encoding_failed")?;
    let hash = format!("{:x}", Sha256::digest(canonical));
    if bundle.revision != hash {
        return Err("bundle_revision_mismatch".into());
    }
    Ok(())
}
fn private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|_| "state_directory_failed")?;
    }
    #[cfg(windows)]
    fs::create_dir_all(path).map_err(|_| "state_directory_failed")?;
    let meta = fs::symlink_metadata(path).map_err(|_| "state_directory_failed")?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("unsafe_state_directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("state_directory_requires_0700".into());
        }
    }
    Ok(())
}
fn lock_state(s: &Settings) -> Result<File> {
    private_dir(&s.state_dir)?;
    let path = s.state_dir.join("client.lock");
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if path.is_symlink() {
        return Err("unsafe_lock_file".into());
    }
    let f = opts.open(path).map_err(|_| "lock_open_failed")?;
    f.try_lock_exclusive()
        .map_err(|_| "another_client_is_running")?;
    Ok(f)
}
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing_parent")?)
        .map_err(|_| "state_write_failed")?;
    file.write_all(data).map_err(|_| "state_write_failed")?;
    file.as_file().sync_all().map_err(|_| "state_sync_failed")?;
    file.persist(path).map_err(|_| "state_replace_failed")?;
    #[cfg(unix)]
    File::open(path.parent().unwrap())
        .and_then(|f| f.sync_all())
        .map_err(|_| "state_sync_failed")?;
    Ok(())
}
fn wait_timeout(child: &mut Child, timeout: Duration) -> Result<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|_| "core_wait_failed")? {
            return Ok(status);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err("core_check_timeout".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}
fn check_core(s: &Settings, profile: &Path) -> Result<()> {
    let mut child = Command::new(&s.sing_box)
        .args(["check", "-c"])
        .arg(profile)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "core_unavailable")?;
    if !wait_timeout(&mut child, Duration::from_secs(30))?.success() {
        return Err("core_rejected_profile".into());
    }
    Ok(())
}
fn check_version(s: &Settings) -> Result<()> {
    let mut child = Command::new(&s.sing_box)
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "core_unavailable")?;
    if !wait_timeout(&mut child, Duration::from_secs(5))?.success() {
        return Err("core_version_failed".into());
    }
    let mut output = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(4096)
        .read_to_string(&mut output)
        .map_err(|_| "core_version_failed")?;
    if output.lines().next() != Some(&format!("sing-box version {CORE_VERSION}")) {
        return Err(format!("sing_box_{CORE_VERSION}_required"));
    }
    Ok(())
}
fn stage(s: &Settings, bundle: &Bundle) -> Result<PathBuf> {
    verify_bundle(bundle, s)?;
    let dir = s.state_dir.join(&bundle.revision);
    private_dir(&dir)?;
    let path = dir.join("config.json");
    // A failed check never changes the active pointer. Only validated bytes are selected.
    let data = serde_json::to_vec_pretty(&bundle.profile).map_err(|_| "profile_encoding_failed")?;
    let mut candidate =
        tempfile::NamedTempFile::new_in(&dir).map_err(|_| "candidate_write_failed")?;
    candidate
        .write_all(&data)
        .map_err(|_| "candidate_write_failed")?;
    check_core(s, candidate.path())?;
    write_atomic(&path, &data)?;
    write_atomic(
        &dir.join("bundle.json"),
        &serde_json::to_vec(bundle).map_err(|_| "bundle_encoding_failed")?,
    )?;
    Ok(path)
}
fn fetch_bundle(s: &Settings) -> Result<Bundle> {
    let value = get_json(s, &endpoint(s, "client-bundle"))?;
    let bundle = serde_json::from_value(value).map_err(|_| "invalid_bundle")?;
    verify_bundle(&bundle, s)?;
    Ok(bundle)
}
fn pending(s: &Settings, bundle: &Bundle) -> Result<()> {
    write_atomic(
        &s.state_dir.join("pending.json"),
        &serde_json::to_vec(bundle).map_err(|_| "bundle_encoding_failed")?,
    )
}
fn select(s: &Settings, bundle: &Bundle) -> Result<()> {
    write_atomic(
        &s.state_dir.join("current.json"),
        &serde_json::to_vec(bundle).map_err(|_| "bundle_encoding_failed")?,
    )?;
    match fs::remove_file(s.state_dir.join("pending.json")) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("pending_state_clear_failed".into()),
    }
}
fn read_cached(s: &Settings, name: &str) -> Result<Bundle> {
    let b = serde_json::from_slice(&read_bounded(&s.state_dir.join(name))?)
        .map_err(|_| "invalid_cached_bundle")?;
    verify_bundle(&b, s)?;
    Ok(b)
}
fn current(s: &Settings) -> Result<Bundle> {
    read_cached(s, "current.json")
}
fn offline_candidate(s: &Settings) -> Result<Bundle> {
    // Interrupted/failed activation must not revive an older, weaker policy.
    if s.state_dir.join("pending.json").exists() {
        read_cached(s, "pending.json")
    } else {
        current(s)
    }
}
struct Core(Child);
impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn start(s: &Settings, path: &Path) -> Result<Core> {
    let mut core = Core(
        Command::new(&s.sing_box)
            .args(["run", "-c"])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "core_start_failed")?,
    );
    thread::sleep(Duration::from_millis(500));
    if core.0.try_wait().map_err(|_| "core_wait_failed")?.is_some() {
        return Err("core_exited_during_start".into());
    }
    Ok(core)
}
fn run(s: &Settings) -> Result<()> {
    let _lock = lock_state(s)?;
    check_version(s)?;
    let running = Arc::new(AtomicBool::new(true));
    let flag = running.clone();
    ctrlc::set_handler(move || flag.store(false, Ordering::SeqCst))
        .map_err(|_| "signal_handler_failed")?;
    let mut bundle = match fetch_bundle(s) {
        Ok(b) => b,
        Err(e) if e == "authentication_revoked" => return Err(e),
        Err(e) => {
            eprintln!("{e}; attempting last validated configuration (stale)");
            offline_candidate(s)?
        }
    };
    let path = stage(s, &bundle)?;
    pending(s, &bundle)?;
    let mut core = start(s, &path)?;
    select(s, &bundle)?;
    eprintln!(
        "running revision {}; host_kill_switch=false",
        bundle.revision
    );
    let mut poll = Instant::now();
    while running.load(Ordering::SeqCst) {
        if core.0.try_wait().map_err(|_| "core_wait_failed")?.is_some() {
            return Err("core_exited; OS isolation is not provided".into());
        }
        if poll.elapsed() >= Duration::from_secs(s.poll_seconds) {
            poll = Instant::now();
            match fetch_bundle(s) {
                Err(e) if e == "authentication_revoked" => return Err(e),
                Err(e) => eprintln!("{e}; keeping current configuration (stale)"),
                Ok(next) if next.revision == bundle.revision => {}
                Ok(next) => match stage(s, &next) {
                    Err(e) => eprintln!("{e}; update rejected; keeping current configuration"),
                    Ok(path) => {
                        pending(s, &next)?;
                        drop(core);
                        // Do not roll back to a weaker policy if the new core fails to start.
                        core = start(s, &path)?;
                        select(s, &next)?;
                        bundle = next;
                        eprintln!("running revision {}", bundle.revision);
                    }
                },
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}
fn execute(args: Args) -> Result<()> {
    if matches!(args.action, Action::Init) {
        let s = Settings {
            server: "https://dispatcher.example.invalid".into(),
            device_id: "desktop".into(),
            key_file: "client.key".into(),
            sing_box: if cfg!(windows) {
                "sing-box.exe"
            } else {
                "sing-box"
            }
            .into(),
            state_dir: "client-state".into(),
            poll_seconds: 60,
        };
        private_file(&args.settings, true)?
            .write_all(&serde_json::to_vec_pretty(&s).unwrap())
            .map_err(|_| "settings_write_failed")?;
        println!("Template created. Set server/device_id/core path; save the device token in key_file (0600 on Linux, private user ACL on Windows).");
        return Ok(());
    }
    let s = load_settings(&args.settings)?;
    match args.action {
        Action::Sync => {
            let _lock = lock_state(&s)?;
            check_version(&s)?;
            let b = fetch_bundle(&s)?;
            stage(&s, &b)?;
            select(&s, &b)?;
            println!("{} (validated, not started)", b.revision);
        }
        Action::Run => run(&s)?,
        Action::Status => {
            let b = current(&s)?;
            println!(
                "{}",
                json!({"revision": b.revision, "device_id": b.device_id,
                "state": "last_selected", "running": "unknown", "host_kill_switch": false,
                "activation_pending": s.state_dir.join("pending.json").exists()})
            );
        }
        Action::Explain {
            package_name,
            process_name,
            process_path,
        } => {
            let mut url =
                url::Url::parse(&endpoint(&s, "policy/resolve")).map_err(|_| "invalid_server")?;
            if package_name.is_none() && process_name.is_none() && process_path.is_none() {
                return Err("application_identity_required".into());
            }
            for (name, value) in [
                ("package_name", package_name),
                ("process_name", process_name),
                ("process_path", process_path),
            ] {
                if let Some(v) = value {
                    url.query_pairs_mut().append_pair(name, &v);
                }
            }
            println!("{}", get_json(&s, url.as_str())?);
        }
        Action::Init => unreachable!(),
    }
    Ok(())
}
fn main() {
    if let Err(e) = execute(Args::parse()) {
        eprintln!("dispatcher: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn settings(dir: &Path) -> Settings {
        Settings {
            server: "https://example.invalid/prefix".into(),
            device_id: "desktop".into(),
            key_file: dir.join("key"),
            sing_box: dir.join("core"),
            state_dir: dir.join("state"),
            poll_seconds: 60,
        }
    }
    fn bundle() -> Bundle {
        let policy = json!({"version":1,"platform":if cfg!(windows) {"windows"} else {"linux"},
            "enforcement_scope":"sing-box-routing","host_kill_switch":false,"application_rules":[]});
        let profile = json!({"route":{"final":"direct"},"outbounds":[]});
        let rev = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&json!({"profile":profile,"policy":policy})).unwrap()
            )
        );
        Bundle {
            version: 1,
            device_id: "desktop".into(),
            revision: rev,
            profile,
            policy,
        }
    }
    #[test]
    fn bundle_integrity_device_and_platform() {
        let s = settings(Path::new("."));
        let mut b = bundle();
        assert!(verify_bundle(&b, &s).is_ok());
        b.profile["route"]["final"] = json!("proxy");
        assert!(verify_bundle(&b, &s).is_err());
        b = bundle();
        b.device_id = "other".into();
        assert!(verify_bundle(&b, &s).is_err());
        b = bundle();
        b.policy["host_kill_switch"] = json!(true);
        assert!(verify_bundle(&b, &s).is_err());
        b = bundle();
        b.policy["platform"] = json!("android");
        assert!(verify_bundle(&b, &s).is_err());
    }
    #[test]
    fn atomic_selection_and_lock() {
        let temp = tempfile::tempdir().unwrap();
        let s = settings(temp.path());
        let lock = lock_state(&s).unwrap();
        assert!(lock_state(&s).is_err());
        let b = bundle();
        select(&s, &b).unwrap();
        assert_eq!(current(&s).unwrap().revision, b.revision);
        write_atomic(&s.state_dir.join("current.json"), b"broken").unwrap();
        assert!(current(&s).is_err());
        drop(lock);
        assert!(lock_state(&s).is_ok());
    }
    #[test]
    fn prefix_preserved() {
        assert_eq!(
            endpoint(&settings(Path::new(".")), "client-bundle"),
            "https://example.invalid/prefix/api/client-bundle"
        );
    }
    #[test]
    fn key_is_file_not_argv() {
        let temp = tempfile::tempdir().unwrap();
        let s = settings(temp.path());
        private_file(&s.key_file, true)
            .unwrap()
            .write_all(b"abcdefghijklmnopqrstuvwxyz1234567890\n")
            .unwrap();
        assert_eq!(key(&s).unwrap(), "abcdefghijklmnopqrstuvwxyz1234567890");
        fs::write(&s.key_file, b"bad\nkey").unwrap();
        assert!(key(&s).is_err());
    }
    #[test]
    fn http_contract_no_redirect_or_secret_in_url() {
        use std::net::TcpListener;
        let temp = tempfile::tempdir().unwrap();
        let mut s = settings(temp.path());
        private_file(&s.key_file, true)
            .unwrap()
            .write_all(b"abcdefghijklmnopqrstuvwxyz1234567890")
            .unwrap();
        for (status, body, expected) in [
            (200, "{\"ok\":true}", "ok"),
            (401, "{}", "authentication_revoked"),
            (302, "{}", "unexpected_http_status"),
            (200, "broken", "invalid_response_json"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            s.server = format!("http://{}/prefix", listener.local_addr().unwrap());
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut input = Vec::new();
                let mut byte = [0u8];
                while !input.ends_with(b"\r\n\r\n") {
                    socket.read_exact(&mut byte).unwrap();
                    input.push(byte[0]);
                }
                let input = String::from_utf8(input).unwrap();
                assert!(input.starts_with("GET /prefix/api/policy HTTP/1.1"));
                assert!(
                    input.contains("Authorization: Bearer abcdefghijklmnopqrstuvwxyz1234567890")
                );
                assert!(!input
                    .lines()
                    .next()
                    .unwrap()
                    .contains("abcdefghijklmnopqrstuvwxyz"));
                write!(socket,"HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nLocation: https://example.invalid/steal\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
            });
            let result = get_json(&s, &endpoint(&s, "policy"));
            if expected == "ok" {
                assert_eq!(result.unwrap()["ok"], true);
            } else {
                assert_eq!(result.unwrap_err(), expected);
            }
            server.join().unwrap();
        }
    }
    #[cfg(unix)]
    #[test]
    fn failed_core_check_preserves_last_selected_revision() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let s = settings(temp.path());
        private_dir(&s.state_dir).unwrap();
        let old = bundle();
        select(&s, &old).unwrap();
        fs::write(&s.sing_box, b"#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&s.sing_box, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(stage(&s, &old).unwrap_err(), "core_rejected_profile");
        assert_eq!(current(&s).unwrap().revision, old.revision);
    }
    #[test]
    fn server_settings_reject_http_and_embedded_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let mut s = settings(temp.path());
        let path = temp.path().join("settings.json");
        for url in [
            "http://example.invalid",
            "https://user:pass@example.invalid",
            "https://example.invalid?key=secret",
        ] {
            s.server = url.into();
            fs::write(&path, serde_json::to_vec(&s).unwrap()).unwrap();
            assert!(load_settings(&path).is_err());
        }
        s.server = "https://example.invalid/prefix".into();
        fs::write(&path, serde_json::to_vec(&s).unwrap()).unwrap();
        assert!(load_settings(&path).is_ok());
    }
    #[test]
    #[ignore = "requires pinned SING_BOX executable; run explicitly for integration acceptance"]
    fn real_core_stage_supervise_and_stop() {
        use std::net::{TcpListener, TcpStream};
        let temp = tempfile::tempdir().unwrap();
        let mut s = settings(temp.path());
        s.sing_box = std::env::var_os("SING_BOX")
            .expect("SING_BOX must point to 1.14.2")
            .into();
        check_version(&s).unwrap();
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let mut b = bundle();
        b.profile = json!({"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":port}],
            "outbounds":[{"type":"direct","tag":"direct"}], "route":{"final":"direct"}});
        b.revision = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&json!({"profile":b.profile,"policy":b.policy})).unwrap()
            )
        );
        let _lock = lock_state(&s).unwrap();
        let path = stage(&s, &b).unwrap();
        let child = start(&s, &path).unwrap();
        select(&s, &b).unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
        drop(child);
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        b.profile["inbounds"][0]["type"] = json!("unsupported-protocol");
        b.revision = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&json!({"profile":b.profile,"policy":b.policy})).unwrap()
            )
        );
        assert!(stage(&s, &b).is_err());
        assert_ne!(current(&s).unwrap().revision, b.revision);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn python_publisher_bundle_is_accepted_byte_for_byte() {
        let mut s = settings(Path::new("."));
        s.device_id = "phone".into();
        let b: Bundle =
            serde_json::from_slice(include_bytes!("../tests/fixtures/linux-bundle.json")).unwrap();
        verify_bundle(&b, &s).unwrap();
    }
    #[test]
    fn interrupted_activation_never_silently_restores_older_policy() {
        let temp = tempfile::tempdir().unwrap();
        let s = settings(temp.path());
        let _lock = lock_state(&s).unwrap();
        let old = bundle();
        select(&s, &old).unwrap();
        let mut next = old.clone();
        next.profile["log"] = json!({"level":"error"});
        next.revision = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&json!({"profile":next.profile,"policy":next.policy})).unwrap()
            )
        );
        pending(&s, &next).unwrap();
        assert_eq!(offline_candidate(&s).unwrap().revision, next.revision);
        assert_eq!(current(&s).unwrap().revision, old.revision);
        select(&s, &next).unwrap();
        assert!(!s.state_dir.join("pending.json").exists());
        assert_eq!(offline_candidate(&s).unwrap().revision, next.revision);
    }
}
