use super::super::*;
use super::files::{private_file, write_atomic};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    thread,
};

fn settings(dir: &Path) -> Settings {
    Settings {
        document: SettingsDocument {
            server: "https://example.invalid/prefix".into(),
            device_id: "desktop".into(),
            key_file: dir.join("key"),
            sing_box: dir.join("core"),
            state_dir: dir.join("state"),
            poll_seconds: 60,
        },
    }
}
fn hash(document: &mut BundleDocument) {
    document.revision = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&json!({"profile":document.profile,"policy":document.policy}))
                .unwrap()
        )
    );
}
fn bundle() -> BundleDocument {
    let mut document = BundleDocument {
        version: 1,
        device_id: "desktop".into(),
        revision: String::new(),
        policy: json!({"version":1,"platform":if cfg!(windows) {"windows"} else {"linux"},
            "enforcement_scope":"sing-box-routing","host_kill_switch":false,"application_rules":[]}),
        profile: json!({"route":{"final":"direct"},"outbounds":[]}),
    };
    hash(&mut document);
    document
}
fn verified(s: &Settings, doc: BundleDocument) -> Bundle<Verified> {
    Bundle::from_document(doc).verify(s).unwrap()
}
#[cfg(unix)]
fn fake_core(s: &Settings, check_ok: bool) -> CheckedCore {
    let dir = s.document.sing_box.parent().unwrap();
    let mut fake = settings(dir);
    fake.document.sing_box = dir.join(if check_ok { "accept" } else { "reject" });
    std::os::unix::fs::symlink(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake-core.sh"),
        &fake.document.sing_box,
    )
    .unwrap();
    CheckedCore::inspect(&fake).unwrap()
}
#[test]
fn bundle_integrity_device_platform_and_scope() {
    let s = settings(Path::new("."));
    assert!(Bundle::from_document(bundle()).verify(&s).is_ok());
    for case in 0..6 {
        let mut b = bundle();
        match case {
            0 => b.profile["route"]["final"] = json!("proxy"),
            1 => b.device_id = "other".into(),
            2 => b.policy["host_kill_switch"] = json!(true),
            3 => b.policy["platform"] = json!("android"),
            4 => b.version = 2,
            _ => b.policy["enforcement_scope"] = json!("host"),
        }
        assert!(Bundle::from_document(b).verify(&s).is_err());
    }
}
#[test]
fn exclusive_lock_and_corrupt_cache() {
    let temp = tempfile::tempdir().unwrap();
    let s = settings(temp.path());
    let store = LockedStore::acquire(&s).unwrap();
    assert!(LockedStore::acquire(&s).is_err());
    write_atomic(&s.state_dir().join("current.json"), b"broken").unwrap();
    assert!(store.current().is_err());
    // A simultaneous fork can retain this description until its child execs.
    #[cfg(unix)]
    let _inherited = store._lock.try_clone().unwrap();
    drop(store);
    assert!(LockedStore::acquire(&s).is_ok());
}
#[test]
fn key_is_private_file_and_prefix_is_preserved() {
    let temp = tempfile::tempdir().unwrap();
    let s = settings(temp.path());
    private_file(&s.document.key_file, true)
        .unwrap()
        .write_all(b"abcdefghijklmnopqrstuvwxyz1234567890\n")
        .unwrap();
    assert_eq!(
        Credential::load(&s).unwrap().token,
        "abcdefghijklmnopqrstuvwxyz1234567890"
    );
    assert_eq!(
        HttpSource::new(&s).unwrap().endpoint("client-bundle"),
        "https://example.invalid/prefix/api/client-bundle"
    );
    fs::write(&s.document.key_file, b"bad\nkey").unwrap();
    assert!(Credential::load(&s).is_err());
}
#[test]
fn http_contract_no_redirect_or_secret_in_url() {
    use std::net::TcpListener;
    let temp = tempfile::tempdir().unwrap();
    let mut s = settings(temp.path());
    private_file(&s.document.key_file, true)
        .unwrap()
        .write_all(b"abcdefghijklmnopqrstuvwxyz1234567890")
        .unwrap();
    for (status, body, expected) in [
        (200, "{\"ok\":true}", "ok"),
        (401, "{}", "authentication_revoked"),
        (403, "{}", "authentication_revoked"),
        (302, "{}", "unexpected_http_status"),
        (200, "broken", "invalid_response_json"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // Only this internal unit fixture can bypass the public HTTPS constructor.
        s.document.server = format!("http://{}/prefix", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = Vec::new();
            let mut byte = [0u8];
            while !input.ends_with(b"\r\n\r\n") {
                socket.read_exact(&mut byte).unwrap();
                input.push(byte[0]);
            }
            let input = String::from_utf8(input).unwrap();
            assert!(input.starts_with("GET /prefix/api/policy/resolve?process_name=curl HTTP/1.1"));
            assert!(input.contains("Authorization: Bearer abcdefghijklmnopqrstuvwxyz1234567890"));
            assert!(!input
                .lines()
                .next()
                .unwrap()
                .contains("abcdefghijklmnopqrstuvwxyz"));
            write!(socket,"HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nLocation: https://example.invalid/steal\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
        });
        let result = HttpSource::new(&s)
            .unwrap()
            .explain(&[("process_name".into(), "curl".into())]);
        if expected == "ok" {
            assert_eq!(result.unwrap()["ok"], true);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.to_string(), expected);
            if status == 401 || status == 403 {
                assert_eq!(error, ClientError::AuthenticationRevoked);
            }
        }
        server.join().unwrap();
    }
}
#[test]
fn settings_validate_transport_and_poll_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let mut s = settings(temp.path());
    let path = temp.path().join("settings.json");
    for url in [
        "http://example.invalid",
        "https://user:pass@example.invalid",
        "https://example.invalid?key=secret",
    ] {
        s.document.server = url.into();
        fs::write(&path, serde_json::to_vec(&s.document).unwrap()).unwrap();
        assert!(Settings::load(&path).is_err());
    }
    s.document.server = "https://example.invalid/prefix".into();
    fs::write(&path, serde_json::to_vec(&s.document).unwrap()).unwrap();
    assert!(Settings::load(&path).is_ok());
    s.document.poll_seconds = 0;
    fs::write(&path, serde_json::to_vec(&s.document).unwrap()).unwrap();
    assert!(Settings::load(&path).is_err());
    let mut raw = serde_json::to_value(&s.document).unwrap();
    raw.as_object_mut().unwrap().remove("poll_seconds");
    fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    assert_eq!(Settings::load(&path).unwrap().poll_seconds(), 60);
}
#[test]
fn initialize_does_not_overwrite_settings() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("settings.json");
    Settings::initialize(&path).unwrap();
    let bytes = fs::read(&path).unwrap();
    assert!(Settings::initialize(&path).is_err());
    assert_eq!(fs::read(path).unwrap(), bytes);
}
#[test]
#[cfg(target_os = "linux")]
fn python_publisher_bundle_is_accepted_byte_for_byte() {
    let mut s = settings(Path::new("."));
    s.document.device_id = "phone".into();
    Bundle::decode(include_bytes!("../../tests/fixtures/linux-bundle.json"))
        .unwrap()
        .verify(&s)
        .unwrap();
}
#[test]
#[cfg(unix)]
fn failed_core_check_preserves_selected_revision() {
    let temp = tempfile::tempdir().unwrap();
    let s = settings(temp.path());
    let store = LockedStore::acquire(&s).unwrap();
    let accepted = fake_core(&s, true);
    let b = bundle();
    store
        .stage(&accepted, verified(&s, b.clone()))
        .unwrap()
        .select_without_start()
        .unwrap();
    let rejected = fake_core(&s, false);
    assert!(store.stage(&rejected, verified(&s, b.clone())).is_err());
    assert_eq!(store.current().unwrap().revision(), b.revision);
    assert_eq!(s.status().unwrap().revision, b.revision); // status stays readable while writer owns lock
}
#[test]
#[cfg(unix)]
fn interrupted_or_failed_activation_never_restores_old_policy() {
    let temp = tempfile::tempdir().unwrap();
    let s = settings(temp.path());
    let store = LockedStore::acquire(&s).unwrap();
    let core = fake_core(&s, true);
    let old = bundle();
    store
        .stage(&core, verified(&s, old.clone()))
        .unwrap()
        .select_without_start()
        .unwrap();
    let mut next = old.clone();
    next.profile["log"] = json!({"level":"error"});
    hash(&mut next);
    let pending = store
        .stage(&core, verified(&s, next.clone()))
        .unwrap()
        .arm()
        .unwrap();
    assert_eq!(store.offline_candidate().unwrap().revision(), next.revision);
    assert_eq!(store.current().unwrap().revision(), old.revision);
    assert!(pending.start().is_err());
    assert!(store.activation_pending());
    assert_eq!(store.offline_candidate().unwrap().revision(), next.revision);
    store
        .stage(&core, verified(&s, next.clone()))
        .unwrap()
        .select_without_start()
        .unwrap();
    assert!(!store.activation_pending());
    assert_eq!(store.current().unwrap().revision(), next.revision);
}
#[test]
#[cfg(unix)]
fn verified_bundle_cannot_cross_device_store() {
    let temp = tempfile::tempdir().unwrap();
    let s = settings(temp.path());
    let mut other = settings(temp.path());
    other.document.device_id = "other".into();
    let store = LockedStore::acquire(&other).unwrap();
    let core = fake_core(&other, true);
    assert!(store.stage(&core, verified(&s, bundle())).is_err());
}
#[test]
#[ignore = "requires pinned SING_BOX; run explicitly for integration acceptance"]
fn real_core_stage_activate_supervise_stop() {
    use std::net::{TcpListener, TcpStream};
    let temp = tempfile::tempdir().unwrap();
    let mut s = settings(temp.path());
    s.document.sing_box = std::env::var_os("SING_BOX")
        .expect("SING_BOX 1.14.12")
        .into();
    let core = CheckedCore::inspect(&s).unwrap();
    let store = LockedStore::acquire(&s).unwrap();
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let mut b = bundle();
    b.profile = json!({"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":port}],
        "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}});
    hash(&mut b);
    let mut active = store
        .stage(&core, verified(&s, b.clone()))
        .unwrap()
        .arm()
        .unwrap()
        .start()
        .unwrap()
        .confirm()
        .unwrap();
    active.ensure_alive().unwrap();
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
    assert_eq!(store.current().unwrap().revision(), b.revision);
    active.stop();
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    b.profile["inbounds"][0]["type"] = json!("unsupported-protocol");
    hash(&mut b);
    assert!(store.stage(&core, verified(&s, b.clone())).is_err());
    assert_ne!(store.current().unwrap().revision(), b.revision);
}
