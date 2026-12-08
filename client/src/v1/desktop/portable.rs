//! Default user-owned portable runtime. No SCM, ProgramData or registry mutation.
use super::*;
use fs2::FileExt;
use std::sync::{mpsc, Mutex};

fn home() -> Result<PathBuf, String> {
    Ok(std::env::current_exe()
        .map_err(error)?
        .parent()
        .ok_or("missing executable directory")?
        .to_owned())
}
fn payload(name: &str) -> Result<PathBuf, String> {
    Ok(home()?.join("bin").join(name))
}
fn user_crypto(bytes: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
    B64.decode(native_query(
        json!({"op":if encrypt{"protect-user"}else{"unprotect-user"},"data":B64.encode(bytes)}),
    )?)
    .map_err(error)
}
fn source(i: &Installation) -> Result<Source, String> {
    Source::new(
        &i.base,
        String::from_utf8(user_crypto(&i.token, false)?).map_err(error)?,
    )
    .map_err(error)
}
fn load_local() -> Result<Option<(Installation, String)>, String> {
    let p = home()?.join("data/session.json");
    if !p.exists() {
        return Ok(None);
    }
    let raw: Value = serde_json::from_slice(&std::fs::read(p).map_err(error)?).map_err(error)?;
    let bytes = B64
        .decode(
            raw["credential"]
                .as_str()
                .ok_or("missing portable credential")?,
        )
        .map_err(error)?;
    let data = user_crypto(&bytes, false).map_err(|_| {
        "此憑證只綁定原 Windows 使用者／電腦；保留偏好，請重新輸入設備憑證".to_string()
    })?;
    let v: Value = serde_json::from_slice(&data).map_err(error)?;
    if v["machine_id"].as_str() != Some(native_query(json!({"op":"machine"}))?.trim()) {
        return Err("本包來自另一部電腦；保留偏好，請重新輸入此設備憑證與選擇出口".into());
    }
    let i: Installation = serde_json::from_value(v["installation"].clone()).map_err(error)?;
    Source::new(&i.base, "validate-only".into()).map_err(error)?;
    if !crate::v1::transport::PROFILES.contains(&i.preferences.profile.as_str()) {
        return Err("invalid saved portable profile".into());
    }
    Ok(Some((
        i,
        v["uplink_guid"].as_str().unwrap_or("").to_owned(),
    )))
}
pub(super) fn inventory(manifest: &str) -> Result<Value, String> {
    eprintln!("MARKO_STAGE:校驗相對目錄元件（未讀憑證）");
    verify_payload(manifest)?;
    eprintln!("MARKO_STAGE:原生網卡／地址／路由快照（子工作上限30秒）");
    let t = topology(&payload("marko-capture.exe")?)?;
    eprintln!("MARKO_STAGE:核對本機密文狀態（不輸出內容）");
    let (loaded, warning) = match load_local() {
        Ok(Some(_)) => (true, String::new()),
        Ok(None) => (false, String::new()),
        Err(e) => (false, e),
    };
    let pref = std::fs::read(home()?.join("data/preferences.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or(json!({}));
    Ok(
        json!({"topology":t,"port":super::super::free_port().map_err(error)?,"installed":loaded,"active_capture":false,"update_available":false,"portable":true,"saved_preferences":pref,"credential_warning":warning}),
    )
}
fn verify_payload(manifest: &str) -> Result<Vec<std::fs::File>, String> {
    use std::os::windows::fs::OpenOptionsExt;
    let files: std::collections::BTreeMap<String, String> =
        serde_json::from_str(manifest).map_err(error)?;
    let required = [
        CLIENT,
        "marko-capture.exe",
        "Marko.Native.exe",
        "sing-box.exe",
        "libcronet.dll",
        "wintun.dll",
    ];
    if files.len() != required.len() {
        return Err("需要完整便攜 ZIP 元件清單".into());
    }
    let mut guards = Vec::new();
    for n in required {
        let h = files.get(n).ok_or("missing embedded payload")?;
        let path = payload(n)?;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .map_err(error)?;
        let mut b = Vec::new();
        f.read_to_end(&mut b).map_err(error)?;
        if format!("{:x}", Sha256::digest(b)) != *h {
            return Err(format!("便攜元件雜湊不符：{n}；未執行"));
        }
        guards.push(f);
    }
    Ok(guards)
}
struct Owned {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Result<(), String>>>,
}
impl Owned {
    fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
    fn stop(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().map_err(|_| "owned runtime panic".to_string())??;
        }
        Ok(())
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
fn spawn(
    run: impl FnOnce(Arc<AtomicBool>, mpsc::Sender<Result<(), String>>) -> Result<(), String>
        + Send
        + 'static,
) -> Result<Owned, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let (tx, rx) = mpsc::channel();
    let mut owned = Owned {
        stop,
        thread: Some(thread::spawn(move || {
            let result = run(signal, tx.clone());
            if let Err(e) = &result {
                let _ = tx.send(Err(e.clone()));
            }
            result
        })),
    };
    match rx.recv_timeout(Duration::from_secs(90)) {
        Ok(Ok(())) => Ok(owned),
        Ok(Err(e)) => {
            let _ = owned.stop();
            Err(format!("{e}\n{}", crate::v1::diagnostics::path_snapshot()))
        }
        Err(_) => {
            let _ = owned.stop();
            Err("便攜核心未在期限內就緒".into())
        }
    }
}
struct Broker {
    installation: Option<Installation>,
    guid: String,
    nonce: String,
    sid: String,
    forward: Option<Owned>,
    wg: Option<Owned>,
    wg_receipt: Arc<Mutex<Option<Vec<u8>>>>,
    storage: Option<Value>,
}
impl Broker {
    fn stop_forward(&mut self) -> Result<(), String> {
        if let Some(mut x) = self.forward.take() {
            x.stop()?
        }
        Ok(())
    }
    fn stop_wg(&mut self) -> Result<(), String> {
        if let Some(mut x) = self.wg.take() {
            x.stop()?
        }
        *self.wg_receipt.lock().map_err(error)? = None;
        Ok(())
    }
    fn stop_all(&mut self) -> Result<(), String> {
        self.stop_forward()?;
        self.stop_wg()
    }
    fn i(&self) -> Result<&Installation, String> {
        self.installation
            .as_ref()
            .ok_or("尚未輸入此電腦可用的設備憑證".into())
    }
    fn bound(&self) -> Result<crate::v1::egress::Binding, String> {
        let i = self.i()?;
        let t = topology(&payload("marko-capture.exe")?)?;
        let c = t["candidates"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["name"] == i.preferences.uplink))
            .ok_or("所選出口已不可用；請在本窗重新單選出口")?;
        if c["guid"].as_str() != Some(self.guid.as_str()) {
            return Err("網卡身份已變更；保留偏好，請重新選出口並套用".into());
        }
        crate::v1::egress::Binding::from_helper(
            payload("marko-capture.exe")?,
            &i.preferences.uplink,
        )
        .map_err(error)
    }
    fn require_admin(&self) -> Result<(), String> {
        if native_query(json!({"op":"admin"}))?.trim() != "true" {
            return Err("此操作需要一次明確 UAC 授權；未安裝服務或改路由".into());
        }
        Ok(())
    }
    fn start_wg(&mut self) -> Result<(), String> {
        if self.wg.as_ref().is_some_and(Owned::running) {
            return Ok(());
        }
        self.stop_wg()?;
        let i = self.i()?;
        if !i.wg {
            return Ok(());
        }
        self.require_admin()?;
        let source = source(i)?;
        if source.catalog().map_err(error)?.device_id != i.device {
            return Err("API device mismatch".into());
        }
        let WireGuard::Configured(c) = source.wireguard().map_err(error)? else {
            return Ok(());
        };
        let mut config = c.config().clone();
        let b = self.bound()?;
        crate::v1::egress::check_wg_families(&config, b.name(), b.families())?;
        let pair = source
            .ready_pair(&i.device, &i.preferences.profile)
            .map_err(error)?
            .with_egress_families(b.name(), b.families())
            .map_err(error)?;
        crate::v1::path_probe::before_change(&pair, &payload("sing-box.exe")?)?;
        crate::v1::egress::bind_config(&mut config, b.name()).map_err(error)?;
        let t = topology(&payload("marko-capture.exe")?)?;
        for ep in config["endpoints"]
            .as_array()
            .ok_or("WG endpoints missing")?
        {
            if t["adapters"]
                .as_array()
                .is_some_and(|a| a.iter().any(|a| a["name"] == ep["name"]))
            {
                return Err("已存在同名 WG 介面；便攜版不接管或重配其他實例".into());
            }
        }
        let receipt = b.wg_status(&config).map_err(error)?;
        let shared = self.wg_receipt.clone();
        let exe = payload("sing-box.exe")?;
        self.wg = Some(spawn(move |stop, ready| {
            struct Clear(Arc<Mutex<Option<Vec<u8>>>>);
            impl Drop for Clear {
                fn drop(&mut self) {
                    if let Ok(mut r) = self.0.lock() {
                        *r = None;
                    }
                }
            }
            let _clear = Clear(shared.clone());
            crate::v1::service::wg_process_owned(
                &exe,
                &config,
                Some(b),
                stop,
                || {
                    *shared.lock().map_err(|_| "WG receipt unavailable")? = Some(receipt);
                    ready.send(Ok(())).map_err(|_| "UI left")
                },
                false,
            )
            .map_err(error)
        })?);
        Ok(())
    }
    fn start_forward(&mut self) -> Result<(), String> {
        if self.forward.as_ref().is_some_and(Owned::running) {
            return Ok(());
        }
        self.stop_forward()?;
        let port = self.i()?.port;
        let available = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
            .and_then(|_tcp| std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)))
            .is_ok();
        if !available {
            self.installation.as_mut().unwrap().port = super::super::free_port().map_err(error)?;
            self.persist()?;
        }
        let i = self.i()?;
        if i.preferences.mode == Mode::Capture {
            self.require_admin()?
        }
        let source = source(i)?;
        let b = self.bound()?;
        let pair = source
            .ready_pair(&i.device, &i.preferences.profile)
            .map_err(error)?
            .with_egress_families(b.name(), b.families())
            .map_err(error)?;
        let device = i.device.clone();
        let profile = i.preferences.profile.clone();
        let capture = i.preferences.mode == Mode::Capture;
        let port = std::num::NonZeroU16::new(i.port).ok_or("invalid portable port")?;
        let auth = crate::v1::forward::IngressAuth::parse(&user_crypto(&i.password, false)?)
            .map_err(error)?;
        let nonce = self.nonce.clone();
        let sid = self.sid.clone();
        let helper = payload("marko-capture.exe")?;
        let exe = payload("sing-box.exe")?;
        let b = b.for_portable(self.wg_receipt.clone());
        self.forward = Some(spawn(move |stop, ready| {
            let pipe =
                marko_windows_selector_pipe::Pipe::portable(&sid, &nonce, true).map_err(error)?;
            crate::v1::forward::supervise_bound(
                pair,
                &exe,
                port,
                Some(auth),
                Some(pipe),
                if capture {
                    Some(helper.as_path())
                } else {
                    None
                },
                Some((source, device, profile)),
                stop,
                || ready.send(Ok(())).map_err(|_| "UI left"),
                if capture { Some(b) } else { None },
            )
            .map_err(error)
        })?);
        Ok(())
    }
    fn start(&mut self) -> Result<(), String> {
        self.start_wg()?;
        self.start_forward()
    }
    fn persist(&mut self) -> Result<(), String> {
        let i = self.i()?;
        let bytes = user_crypto(
            &serde_json::to_vec(&json!({"installation":i,"uplink_guid":self.guid,"machine_id":native_query(json!({"op":"machine"}))?.trim()}))
                .map_err(error)?,
            true,
        )?;
        self.storage = Some(
            json!({"credential":B64.encode(bytes),"preferences":{"profile":i.preferences.profile,"mode":i.preferences.mode,"base":i.base}}),
        );
        Ok(())
    }
    fn selected_uplink(
        pref: &Preferences,
    ) -> Result<(String, crate::v1::egress::UplinkFamilies), String> {
        let t = topology(&payload("marko-capture.exe")?)?;
        VerifiedPreferences::validate(pref.clone(), &candidates(&t)).map_err(error)?;
        let c = t["candidates"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["name"] == pref.uplink))
            .ok_or("所選出口目前不在可用清單中；請重新檢查或更換出口")?;
        let guid = c["guid"]
            .as_str()
            .map(str::to_owned)
            .ok_or("missing selected interface GUID")?;
        let families = crate::v1::egress::UplinkFamilies::new(
            c["ipv4"].as_bool().unwrap_or(false),
            c["ipv6"].as_bool().unwrap_or(false),
        )
        .map_err(error)?;
        Ok((guid, families))
    }
    fn install(&mut self, p: Value) -> Result<Value, String> {
        let c = Credentials::parse(
            p["base"].as_str().unwrap_or(""),
            p["token"].as_str().unwrap_or(""),
        )?;
        let s = c.source().map_err(error)?;
        let dir = s.catalog().map_err(error)?;
        let pref: Preferences = serde_json::from_value(p["preferences"].clone()).map_err(error)?;
        let (guid, families) = Self::selected_uplink(&pref)?;
        let pair = s
            .ready_pair(&dir.device_id, &pref.profile)
            .map_err(error)?
            .with_egress_families(&pref.uplink, families)
            .map_err(error)?;
        crate::v1::path_probe::before_change(&pair, &payload("sing-box.exe")?)?;
        let wg_cfg = s.wireguard().map_err(error)?;
        if let WireGuard::Configured(ref w) = wg_cfg {
            crate::v1::egress::check_wg_families(w.config(), &pref.uplink, families)?;
        }
        let wg = matches!(wg_cfg, WireGuard::Configured(_));
        if wg || pref.mode == Mode::Capture {
            self.require_admin()?
        }
        let mut random = [0u8; 24];
        getrandom::getrandom(&mut random).map_err(error)?;
        let password = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let i = Installation {
            base: c.base,
            device: dir.device_id,
            operator_sid: self.sid.clone(),
            token: user_crypto(c.token.as_bytes(), true)?,
            password: user_crypto(password.as_bytes(), true)?,
            wg,
            port: super::super::free_port().map_err(error)?,
            preferences: pref,
        };
        let was_f = self.forward.as_ref().is_some_and(Owned::running);
        let was_w = self.wg.as_ref().is_some_and(Owned::running);
        self.stop_all()?;
        let old = self.installation.replace(i);
        let old_guid = std::mem::replace(&mut self.guid, guid);
        let result = self.start().and_then(|_| self.persist());
        if let Err(e) = result {
            let cleanup = self.stop_all();
            self.installation = old;
            self.guid = old_guid;
            let restore = (|| {
                cleanup?;
                if was_w {
                    self.start_wg()?;
                }
                if was_f {
                    self.start_forward()?;
                }
                Ok::<_, String>(())
            })();
            return Err(match restore {
                Ok(()) => format!("新設定啟動失敗；已恢復先前狀態：{e}"),
                Err(r) => format!("新設定啟動失敗：{e}；保留舊偏好但恢復失敗：{r}"),
            });
        }
        Ok(json!("便攜執行已就緒；未安裝服務"))
    }
    fn control(&mut self, raw: Value) -> Result<Value, String> {
        let req = super::super::parse_request(&serde_json::to_vec(&raw).map_err(error)?)
            .map_err(error)?;
        match req {
            Request::Status => {
                let i = self.i()?;
                Ok(
                    json!({"forward":if self.forward.as_ref().is_some_and(Owned::running){"Running"}else{"Stopped"},"wg":if self.wg.as_ref().is_some_and(Owned::running){"Running"}else{"Stopped"},"wg_configured":i.wg,"device":i.device,"preferences":i.preferences,"port":i.port,"portable":true,"path_probe":crate::v1::diagnostics::path_snapshot(),"forward_error":if self.forward.as_ref().is_some_and(|x|!x.running()){crate::v1::diagnostics::snapshot()}else{String::new()}}),
                )
            }
            Request::Topology => topology(&payload("marko-capture.exe")?),
            Request::Start => {
                self.start()?;
                Ok(json!("便攜執行已啟動"))
            }
            Request::StartWg => {
                self.start_wg()?;
                Ok(json!("獨立便攜 WG 已啟動"))
            }
            Request::StopForward => {
                self.stop_forward()?;
                Ok(json!("正向已停止；本實例 WG 未停止"))
            }
            Request::StopWg | Request::StopAll => {
                self.stop_all()?;
                Ok(json!("本實例已停止；未操作常駐服務或其他資料夾"))
            }
            Request::Configure { preferences } => {
                let (guid, families) = Self::selected_uplink(&preferences)?;
                let i = self.i()?;
                let pair = source(i)?
                    .ready_pair(&i.device, &preferences.profile)
                    .map_err(error)?
                    .with_egress_families(&preferences.uplink, families)
                    .map_err(error)?;
                crate::v1::path_probe::before_change(&pair, &payload("sing-box.exe")?)?;
                if preferences.mode == Mode::Capture {
                    self.require_admin()?
                }
                let old = i.preferences.clone();
                let old_guid = self.guid.clone();
                let was_f = self.forward.as_ref().is_some_and(Owned::running);
                let was_w = self.wg.as_ref().is_some_and(Owned::running);
                let changed = old.uplink != preferences.uplink || old_guid != guid;
                self.stop_forward()?;
                if changed {
                    self.stop_wg()?
                }
                self.installation.as_mut().unwrap().preferences = preferences;
                self.guid = guid;
                let result = (|| {
                    if changed && was_w {
                        self.start_wg()?
                    }
                    if was_f {
                        self.start_forward()?
                    }
                    self.persist()?;
                    Ok::<_, String>(())
                })();
                if let Err(e) = result {
                    self.stop_forward()?;
                    if changed {
                        self.stop_wg()?
                    }
                    self.installation.as_mut().unwrap().preferences = old;
                    self.guid = old_guid;
                    let restored = (|| {
                        if changed && was_w {
                            self.start_wg()?;
                        }
                        if was_f {
                            self.start_forward()?;
                        }
                        Ok::<_, String>(())
                    })();
                    return Err(format!(
                        "候選失敗：{e}；已恢復舊偏好，重啟結果：{restored:?}"
                    ));
                }
                Ok(json!("所選單一出口及偏好已套用"))
            }
            Request::ProxyAccess => {
                let i = self.i()?;
                let password =
                    String::from_utf8(user_crypto(&i.password, false)?).map_err(error)?;
                Ok(
                    json!({"socks":format!("socks5://marko:{password}@127.0.0.1:{}",i.port),"http":format!("http://marko:{password}@127.0.0.1:{}",i.port)}),
                )
            }
            Request::Nodes | Request::Select { .. } => {
                if !self.forward.as_ref().is_some_and(Owned::running) {
                    return Err("正向未運行".into());
                }
                let exchange = |b: &[u8]| {
                    marko_windows_selector_pipe::exchange_portable(
                        &self.nonce,
                        true,
                        b,
                        std::process::id(),
                    )
                    .map_err(error)
                };
                if let Request::Select { group, member } = req {
                    if exchange(
                        &serde_json::to_vec(&json!({"op":"select","group":group,"member":member}))
                            .map_err(error)?,
                    )? != b"ok"
                    {
                        return Err("節點選擇被拒絕".into());
                    }
                    let v: Value =
                        serde_json::from_slice(&exchange(br#"{"op":"view"}"#)?).map_err(error)?;
                    if v["groups"][&group]["selected"]
                        != serde_json::to_value(member).map_err(error)?
                    {
                        return Err("讀回不一致，未報成功".into());
                    }
                    Ok(v)
                } else {
                    serde_json::from_slice(&exchange(br#"{"op":"view"}"#)?).map_err(error)
                }
            }
        }
    }
}
impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.stop_all();
    }
}
pub(super) fn broker(nonce: &str, sid: &str, parent: u32, manifest: &str) -> Result<(), String> {
    use super::super::PortableBrokerStage as Stage;
    let _payload = verify_payload(manifest).map_err(|e| Stage::PayloadVerify.format_error(e))?;
    let current_sid = native_query(json!({"op":"sid"}))
        .map_err(|e| Stage::SidMismatch.format_error(format!("無法查詢目前 Windows 使用者 SID：{e}")))?;
    if current_sid.trim() != sid {
        return Err(Stage::SidMismatch.format_error(
            "臨時提升必須使用同一 Windows 使用者；未啟動網路工作或保存憑證",
        ));
    }
    let watch = marko_windows_selector_pipe::ProcessWatch::open(parent)
        .map_err(|e| Stage::ParentWatch.format_error(e))?;
    // Created by ordinary GUI first. Elevated runtime only reads/locks, never follows it for writes.
    let lock = std::fs::File::open(home()?.join("data/runtime.lock"))
        .map_err(|e| Stage::RuntimeLock.format_error(e))?;
    lock.try_lock_exclusive().map_err(|e| {
        Stage::RuntimeLock.format_error(format!("此資料夾已由另一個便攜視窗使用（{e}）"))
    })?;
    let mut pipe = marko_windows_selector_pipe::Pipe::portable_detailed(sid, nonce, false)
        .map_err(|e| Stage::PipeCreate.format_error(e))?;
    let initial = load_local().ok().flatten();
    let (installation, guid) = initial
        .map(|(i, g)| (Some(i), g))
        .unwrap_or((None, String::new()));
    let mut b = Broker {
        installation,
        guid,
        nonce: nonce.into(),
        sid: sid.into(),
        forward: None,
        wg: None,
        wg_receipt: Arc::new(Mutex::new(None)),
        storage: None,
    };
    let mut shutdown = false;
    while watch.alive() && !shutdown {
        pipe.poll_detailed(|raw| {
            let result = (|| {
                let v = super::super::json_boundary::object(raw, "portable IPC")?;
                let action = v["action"].as_str().ok_or("missing portable action")?;
                match action {
                    "control" => b.control(v["payload"].clone()),
                    "install" => b.install(v["payload"].clone()),
                    "forget" => {
                        b.stop_all()?;
                        b.installation = None;
                        b.guid.clear();
                        b.storage = None;
                        Ok(json!("stopped and forgotten; preferences retained"))
                    }
                    "shutdown" => {
                        b.stop_all()?;
                        shutdown = true;
                        Ok(json!("stopped"))
                    }
                    _ => Err("unsupported portable action".into()),
                }
            })();
            let storage = b.storage.take();
            serde_json::to_vec(&match result {
                Ok(v) => json!({"ok":true,"value":v,"storage":storage}),
                Err(e) => json!({"ok":false,"error":e,"storage":storage}),
            })
            .unwrap_or_default()
        })
        .map_err(|e| Stage::PipePoll.format_error(e))?;
        thread::sleep(Duration::from_millis(20));
    }
    b.stop_all()
}

pub(super) fn probe_broker(
    nonce: &str,
    sid: &str,
    parent: u32,
    manifest: &str,
) -> Result<(), String> {
    use super::super::PortableBrokerStage as Stage;
    let _payload = verify_payload(manifest).map_err(|e| Stage::PayloadVerify.format_error(e))?;
    let watch = marko_windows_selector_pipe::ProcessWatch::open(parent)
        .map_err(|e| Stage::ParentWatch.format_error(e))?;
    let mut pipe = marko_windows_selector_pipe::Pipe::portable_detailed(sid, nonce, false)
        .map_err(|e| Stage::PipeCreate.format_error(e))?;
    let mut done = false;
    while watch.alive() && !done {
        pipe.poll_detailed(|raw| {
            let r =
                super::super::json_boundary::object(raw, "portable probe").and_then(|v| {
                    match v["action"].as_str() {
                        Some("preflight") => {
                            done = true;
                            inventory(manifest)
                        }
                        Some("shutdown") => {
                            done = true;
                            Ok(json!("stopped"))
                        }
                        _ => Err("read-only probe operation required".into()),
                    }
                });
            serde_json::to_vec(&match r {
                Ok(v) => json!({"ok":true,"value":v}),
                Err(e) => json!({"ok":false,"error":e}),
            })
            .unwrap_or_default()
        })
        .map_err(|e| Stage::PipePoll.format_error(e))?;
        // One-shot read-only elevated query: even cancellation cannot leave an idle broker.
        thread::sleep(if done {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(20)
        });
    }
    Ok(())
}
