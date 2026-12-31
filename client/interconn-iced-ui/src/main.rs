#![cfg_attr(windows, windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod dashboard;
mod source_menu;
mod i18n;
mod settings;
mod motion;
mod telemetry;
mod skins;
mod receipts;
mod shell;
mod art;
mod backend;
mod chart;
mod forward_state;
use model::ForwardState;
mod model;
mod overlay_scrollable;
mod theme;

use backend::{BackendReply, SharedBroker};
use chart::{update_chart_scale, ThroughputChart};
use iced::font::Weight;
use iced::widget::{
    button, canvas, checkbox, column, container, horizontal_space, lazy, pick_list, row, stack,
    text_input, Column, Row, Space,
};
use overlay_scrollable::{self as scrollable, scrollable};
use iced::{Alignment, Color, Element, Length, Padding, Size, Subscription, Task, Theme};
use model::{
    format_bytes, format_duration_ms, format_interval_short, format_rate, now_epoch_ms,
    parse_candidates, validate_mixed_inputs, validate_refresh_interval_input, DebugInspectReport, ManualTarget,
    cache_age, Launch, Reload, DraftMixed, DraftSettings, LogEntry, LogLevel, NavPage, RefreshRouteChoice, RefreshState,
    RendererChoice, SelectorNodes, TrafficFilter, TrafficSnapshot, UplinkCandidate,
    DEFAULT_REFRESH_INTERVAL_SECS,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use theme::{font_ui, ui_text as text, BannerKind, MonoFontChoice, Palette};

const MAX_LOGS_RETAINED: usize = 500;
const ALL_PROFILES: [&str; 6] = [
    "global-full",
    "global-proxyonly",
    "blacklist-full",
    "blacklist-proxyonly",
    "whitelist-full",
    "whitelist-proxyonly",
];

#[derive(Debug, Clone)]
enum ConfirmAction {
    Manual(ManualTarget),
    StopWg,
    Recover,
    ClearCredentials,
    SwitchToServiceMode,
}

#[derive(Debug, Clone)]
enum Message {
    Navigate(NavPage),
    SettingsTab(settings::Tab),
    Language(i18n::Language),
    AdjustTheme(skins::Adjust),SaveLook,
    PickSkin(skins::Choice), RescanThemes, ExportTheme, ThemeFolder,
    CheckLock, FocusOther, FoldReceipt, ReceiptDetails, CopyReceipt, RouteOnce(Reload),
    ToggleDark,
    ReduceMotion(bool),
    ChartRange(telemetry::Range),
    MonoFontSelected(MonoFontChoice),
    RendererChoiceSelected(RendererChoice),
    // Onboarding & credentials
    ApiChanged(String),
    TokenChanged(String),
    ToggleShowToken,
    AdoptLegacyToggled(bool),
    ConnectClicked,
    ChangeCredentialsClicked,
    CancelCredentialsEdit,
    // Primary runtime controls
    ChooseSource(Launch),
    StartSelected(Launch),
    StartPrimary(Launch),
    StopForwardKeepWg,
    StopAll,
    ToggleWg,
    ConfirmProceed,
    ConfirmCancel,
    // Routing & preferences
    ProfileSelected(String),
    UplinkSelected(UplinkCandidate),
    TunToggled(bool),
    RefreshRouteSelected(RefreshRouteChoice),
    RefreshIntervalChanged(String),
    RefreshIntervalPreset(u64),
    ReloadConfig(Reload),
    RefreshRetryChanged(String),
    RefreshAfterCached(bool),
    ListenIpChanged(String),
    ListenPortChanged(String),
    AllowLanToggled(bool),
    AuthReqToggled(bool),
    ProxyUserChanged(String),
    ProxyPassChanged(String),
    ResetLocalDefaults,
    ApplySettings,
    DiscardSettings,
    CopyProxyUrl,
    // Proxies
    SelectProxyGroup(String),
    OpenProxyGroup(String),
    SelectProxyMember(String, Value),
    ProxySearchChanged(String),
    // Traffic
    TrafficSearchChanged(String),
    TrafficFilterChanged(TrafficFilter),
    // Logs
    LogSearchChanged(String),
    LogLevelChanged(LogLevel),
    ToggleLogPause,
    ClearLogs,
    CopyAllLogs,
    CopySingleLog(String),
    CopyConnection(String),
    // Diagnostics & Maintenance
    RescanUplinks,
    ElevatedCheck,
    RecoverClicked,
    RetryLast,
    VerifyFiles,
    ExportDiagnostics,
    ClearCredentialsClicked,
    ToggleServiceMode(bool),
    DismissBanner,
    ToggleDetails,
    ToggleForwardDetails,
    CopyDetails,
    RestartCapture,
    SetCaptureRetries(u8),
    DebugInspectClicked,
    ManualClicked(ManualTarget),
    ManualProceed(ManualTarget),
    DebugOpenAndInspect,
    ViewportChanged(ListKind, f32, f32),
    // Async backend results & lifecycle
    TaskFinished {
        kind: String,
        action: String,
        result: Result<BackendReply, String>,
    },
    PollTick,
    CloseRequested(iced::window::Id),
    ShutdownDone(iced::window::Id),
}

const LOG_ROW: f32 = 26.0;
/// Dashboard and Traffic share one chart height so the same samples look the same.
const CONNECTION_ROW: f32 = 28.0;
const PROXY_CARD_HEIGHT: f32 = 72.0;
const PROXY_ROW_GAP: f32 = 10.0;
const PROXY_ROW: f32 = PROXY_CARD_HEIGHT + PROXY_ROW_GAP;
/// Quantize virtualized list windows to fixed chunks so scrolling within a chunk
/// reuses cached rows without invalidating layout or text shaping every pixel.
const LIST_CHUNK: usize = 16;
const RETRY_OPTIONS: [u8; 11] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
const REFRESH_INTERVAL_PRESETS: [(u64, &str); 6] = [
    (0, "Off"),
    (30, "30s"),
    (60, "60s"),
    (300, "5m"),
    (900, "15m"),
    (3600, "1h"),
];
const TRAFFIC_LIST: &str = "traffic-virtual-list";
const LOG_LIST: &str = "log-virtual-list";
const PROXY_LIST: &str = "proxy-virtual-list";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListKind {
    Logs,
    Traffic,
    Proxies,
}

#[derive(Clone, Copy, Default)]
struct ListViewport { y: f32, height: f32 }
impl ListViewport {
    fn range(self, count: usize, row: f32) -> std::ops::Range<usize> {
        if count == 0 {
            return 0..0;
        }
        let height = if self.height > 0.0 { self.height } else { 640.0 };
        let y = self.y.max(0.0).min((count as f32 * row - height).max(0.0));
        let first = (y / row).floor() as usize;
        let end = ((y + height) / row).ceil() as usize;
        let start_chunk = (first / LIST_CHUNK).saturating_sub(1);
        let end_chunk = (end / LIST_CHUNK) + 2;
        (start_chunk * LIST_CHUNK).min(count)..(end_chunk * LIST_CHUNK).min(count)
    }
}

fn truncate_display(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

struct InterconnApp {
    settings_tab:settings::Tab,
    skins:skins::Library,
    once:Reload,
    tunnel:model::Tunnel,
    receipt:Option<model::Receipt>,
    lock_hint:Option<String>,
    startup_collision:bool,
    exe: PathBuf,
    broker: SharedBroker,
    dark_mode: bool,
    mono_font: MonoFontChoice,
    renderer_choice: RendererChoice,
    boot_renderer_choice: RendererChoice,
    renderer_logged: bool,
    page: NavPage,

    // Connection & installation state
    service_mode: bool,
    installed: bool,
    connected_preview: bool,
    editing_credentials: bool,
    adopt_legacy: bool,
    device_name: String,
    wg_configured: bool,
    forward_running: bool,
    wg_running: bool,
    forward_state: ForwardState,
    discard_status: bool,
    mixed_running: bool,
    active_listen_addr: String,
    active_port: u16,
    active_allow_lan: bool,
    active_auth_req: bool,
    capture_adapter: String,

    // Preflight & topology
    preflight_json: Value,
    candidates: Vec<UplinkCandidate>,
    warnings: Vec<String>,
    rejected_notes: Vec<String>,
    elevated_probe_done: bool,
    recovery_needed: bool,
    recovery_json: Value,
    preflight_summary: String,

    // Credentials inputs (never persisted in draft.json)
    api_input: String,
    token_input: String,
    show_token: bool,

    // Preferences (live vs dirty)
    available_profiles: Vec<String>,
    selected_profile: String,
    selected_uplink: Option<UplinkCandidate>,
    tun_capture: bool,
    refresh_route: RefreshRouteChoice,
    refresh_interval: String,
    refresh_retry: String,
    refresh_after_cached: bool,
    cache_saved_ms: Option<u64>,
    launch_choice: Option<Launch>,
    reported_profile: String,
    forward_refresh: Option<RefreshState>,
    wg_refresh: Option<RefreshState>,
    last_refresh_revision: String,
    listen_addr: String,
    listen_port: String,
    allow_lan: bool,
    auth_required: bool,
    proxy_user: String,
    proxy_pass: String,
    dirty: bool,
    resume_after_configure: Option<Launch>,

    // Nodes / Proxies
    nodes: Option<SelectorNodes>,
    selected_group: String,
    proxy_search: String,

    // Traffic & Connections
    traffic: TrafficSnapshot,
    history: telemetry::History,
    last_traffic_sample: Option<(Instant, u64, u64)>,
    current_down_rate: f64,
    current_up_rate: f64,
    traffic_search: String,
    traffic_filter: TrafficFilter,

    // Logs
    logs: VecDeque<LogEntry>,
    log_level: LogLevel,
    log_search: String,
    log_paused: bool,
    last_log_seq: u64,
    log_pid: u64,
    error_count: usize,
    last_path_probe: String,

    // Busy, banners & retry
    busy_label: Option<String>,
    banner: Option<(BannerKind, String, String)>,
    pending_confirm: Option<(ConfirmAction, String, String)>,
    last_action: Option<(String, Value, String)>,
    closing: bool,
    switching_mode: bool,
    status_started: Option<Instant>,
    status_failure: Option<(Instant, String)>,
    lock_notice: Option<String>,
    next_poll: Option<Instant>,
    lock_failures: u32,
    capture_phase: String,
    capture_retries: u8,
    capture_attempts: u64,
    details_open: bool,
    forward_details_open: bool,
    forward_detail: String,
    log_viewport: ListViewport,
    log_rows: Vec<usize>,
    traffic_rows: Vec<(usize, String)>,
    traffic_viewport: ListViewport,
    proxy_viewport: ListViewport,
    status_samples: u64,
    list_update_us: u128,
    debug_report: Option<DebugInspectReport>,
}

impl InterconnApp {
    fn boot(exe: PathBuf) -> (Self, Task<Message>) {
        let (skins,dark_mode)=skins::Library::for_ui(&exe);
        let draft = backend::load_draft(&exe);
        let saved_level = LogLevel::parse(&backend::load_view_log_level(&exe));
        let saved_renderer = RendererChoice::from_key(&draft.renderer);
        let saved_refresh_route = RefreshRouteChoice::from_key(&draft.refresh_route);

        let broker = Arc::new(backend::BrokerSlot::default());
        broker.set_dns_trace(saved_level == LogLevel::Trace);
        let mut app = Self {
            exe: exe.clone(),
            broker,
            settings_tab:settings::Tab::default(),
            skins,dark_mode,once:Reload::Current,tunnel:model::Tunnel::Unknown,receipt:None,lock_hint:None,startup_collision:false,
            mono_font: MonoFontChoice::from_key(&draft.mono_font),
            renderer_choice: saved_renderer,
            boot_renderer_choice: saved_renderer,
            renderer_logged: false,
            page: NavPage::Dashboard,
            debug_report: None,

            service_mode: false,
            installed: false,
            connected_preview: false,
            editing_credentials: false,
            adopt_legacy: false,
            device_name: String::new(),
            wg_configured: false,
            forward_running: false,
            wg_running: false,
            forward_state: ForwardState::Checking,
            discard_status: false,
            mixed_running: false,
            active_listen_addr: draft.mixed.listen_addr.clone(),
            active_port: draft.mixed.port,
            active_allow_lan: draft.mixed.allow_lan,
            active_auth_req: draft.mixed.auth_required,
            capture_adapter: String::new(),

            preflight_json: Value::Null,
            candidates: Vec::new(),
            warnings: Vec::new(),
            rejected_notes: Vec::new(),
            elevated_probe_done: false,
            recovery_needed: false,
            recovery_json: Value::Null,
            preflight_summary: "Scanning local network adapters and routes...".into(),

            api_input: draft.base.clone(),
            token_input: String::new(),
            show_token: false,

            available_profiles: ALL_PROFILES.iter().map(|s| (*s).to_owned()).collect(),
            selected_profile: if draft.profile.is_empty() {
                "blacklist-full".into()
            } else {
                draft.profile.clone()
            },
            selected_uplink: None,
            tun_capture: draft.tun_capture,
            refresh_route: saved_refresh_route,
            refresh_interval: draft.refresh_interval_secs.to_string(),
            refresh_retry: draft.refresh_retry_secs.to_string(),
            refresh_after_cached: draft.refresh_after_cached_start,
            cache_saved_ms: None,
            launch_choice: None,
            reported_profile: String::new(),
            forward_refresh: None,
            wg_refresh: None,
            last_refresh_revision: String::new(),
            listen_addr: draft.mixed.listen_addr.clone(),
            listen_port: draft.mixed.port.to_string(),
            allow_lan: draft.mixed.allow_lan,
            auth_required: draft.mixed.auth_required,
            proxy_user: draft.mixed.username.clone(),
            proxy_pass: String::new(),
            dirty: false,
            resume_after_configure: None,

            nodes: None,
            selected_group: String::new(),
            proxy_search: String::new(),

            traffic: TrafficSnapshot::default(),
            history: telemetry::History::default(),
            last_traffic_sample: None,
            current_down_rate: 0.0,
            current_up_rate: 0.0,
            traffic_search: String::new(),
            traffic_filter: TrafficFilter::All,

            logs: VecDeque::with_capacity(MAX_LOGS_RETAINED),
            log_level: saved_level,
            log_search: String::new(),
            log_paused: false,
            last_log_seq: 0,
            log_pid: 0,
            error_count: 0,
            last_path_probe: String::new(),

            busy_label: Some("Running network & topology preflight...".into()),
            banner: None,
            pending_confirm: None,
            last_action: None,
            closing: false,
            switching_mode: false,
            status_started: None,
            status_failure: None,
            lock_notice: None,
            next_poll: None,
            lock_failures: 0,
            capture_phase: String::new(),
            capture_retries: 3,
            capture_attempts: 0,
            details_open: false,
            forward_details_open: false,
            forward_detail: String::new(),
            log_viewport: ListViewport::default(),
            log_rows: Vec::new(),
            traffic_rows: Vec::new(),
            traffic_viewport: ListViewport::default(),
            proxy_viewport: ListViewport::default(),
            status_samples: 0,
            list_update_us: 0,
        };

        app.push_local_log(LogLevel::Info, "gui", "app.start", "Interconn iced UI started");
        let task = app.spawn_oneshot("preflight", json!({"startup":true}), "preflight");
        (app, task)
    }

    fn palette(&self) -> Palette {
        self.skins.palette(self.dark_mode)

    }

    fn push_local_log(&mut self, level: LogLevel, component: &str, event: &str, msg: impl Into<String>) {
        let message = msg.into();
        let ms = now_epoch_ms();
        backend::append_jsonl_log(&self.exe, level.label(), component, event, &message);
        if level == LogLevel::Error {
            self.error_count += 1;
        }
        LogEntry::append(&mut self.logs, LogEntry::new(ms, level, component.into(), event.into(), message), MAX_LOGS_RETAINED);
        self.refresh_log_rows();
    }

    fn persist_draft(&self) {
        let port = self.listen_port.trim().parse::<u16>().unwrap_or(10808);
        let refresh_interval_secs = validate_refresh_interval_input(&self.refresh_interval)
            .unwrap_or(DEFAULT_REFRESH_INTERVAL_SECS);
        let d = DraftSettings {
            base: self.api_input.clone(),
            profile: self.selected_profile.clone(),
            mode: if self.tun_capture { "capture" } else { "proxy" }.into(),
            tun_capture: self.tun_capture,
            mono_font: self.mono_font.key().to_owned(),
            renderer: self.renderer_choice.key().to_owned(),
            refresh_route: self.refresh_route.key().to_owned(),
            refresh_interval_secs,
            refresh_retry_secs: validate_refresh_interval_input(
                if self.refresh_retry.trim().is_empty() {
                    "0"
                } else {
                    &self.refresh_retry
                },
            )
            .unwrap_or(0),
            refresh_after_cached_start: self.refresh_after_cached,
            mixed: DraftMixed {
                listen_addr: self.listen_addr.clone(),
                port,
                allow_lan: self.allow_lan,
                username: self.proxy_user.clone(),
                auth_required: self.auth_required,
            },
        };
        let _ = backend::save_draft(&self.exe, &d);
    }

    fn build_preferences_json(&self) -> Result<Value, String> {
        let uplink = self
            .selected_uplink
            .as_ref()
            .ok_or_else(|| "Select a verified uplink adapter first.".to_owned())?;
        if self.selected_profile.trim().is_empty() {
            return Err("Select a routing profile first.".into());
        }
        let refresh_interval_secs = validate_refresh_interval_input(&self.refresh_interval)?;
        let (addr, port, user) = validate_mixed_inputs(
            &self.listen_addr,
            &self.listen_port,
            self.allow_lan,
            self.auth_required,
            &self.proxy_user,
            &self.proxy_pass,
        )?;
        Ok(json!({
            "profile": self.selected_profile,
            "mode": if self.tun_capture { "capture" } else { "proxy" },
            "tun_capture": self.tun_capture,
            "uplink": uplink.name,
            "refresh_route": self.refresh_route.key(),
            "refresh_interval_secs": refresh_interval_secs,
            "refresh_retry_secs": validate_refresh_interval_input(if self.refresh_retry.trim().is_empty() { "0" } else { &self.refresh_retry })
                .map_err(|_| "Retry interval must be 0 or 10–86400 seconds")?,
            "refresh_after_cached_start": self.refresh_after_cached,
            "mixed": {
                "listen_addr": addr,
                "port": port,
                "allow_lan": self.allow_lan,
                "username": user,
                "auth_required": self.auth_required,
            }
        }))
    }

    fn spawn_oneshot(&mut self, action: &str, payload: Value, kind: &str) -> Task<Message> {
        let exe = self.exe.clone();
        let action_s = action.to_owned();
        let action_ret = model::action_label(action, &payload);
        let kind_s = kind.to_owned();
        let service_mode = self.service_mode;
        if action == "debug-force" {
            self.last_action = None;
        } else if kind != "status" && kind != "nodes" {
            self.last_action = Some((action_s.clone(), payload.clone(), kind_s.clone()));
        }
        Task::perform(
            run_blocking(move || {
                backend::run_oneshot(&exe, &action_s, &payload, service_mode)
            }),
            move |join_res| {
                let result = match join_res {
                    Ok(r) => r,
                    Err(e) => Err(format!("Worker thread error: {e}")),
                };
                Message::TaskFinished {
                    kind: kind_s.clone(),
                    action: action_ret.clone(),
                    result,
                }
            },
        )
    }

    fn invalidate_forward(&mut self) {
        // Single-flight status requests made before a mutation cannot certify its result.
        self.discard_status = self.status_started.is_some();
        self.forward_state = ForwardState::Checking;
        self.receipt=None;
    }

    fn start_recover(&mut self) -> Task<Message> {
        self.invalidate_forward();
        let slot = Arc::clone(&self.broker);
        self.busy_label = Some("Running crash & leftover recovery...".into());
        self.last_action = Some(("recover".into(), json!({}), "recover".into()));
        if self.service_mode {
            self.spawn_oneshot("recover", json!({}), "recover")
        } else {
            let exe = self.exe.clone();
            slot.suspend(true);
            Task::perform(
                run_blocking(move || {
                    let result = backend::prepare_recovery(slot.clone())
                        .and_then(|_| backend::run_oneshot(&exe, "recover", &json!({}), false));
                    slot.suspend(false);
                    result
                }),
                |res| Message::TaskFinished {
                    kind: "recover".into(),
                    action: "recover".into(),
                    result: res.map_err(|e| e.to_string()).and_then(|r| r),
                },
            )
        }
    }

    fn start_debug_inspect(&mut self) -> Task<Message> {
        if self.busy_label.is_some() || self.service_mode {
            return Task::none();
        }
        self.debug_report = None;
        if matches!(self.pending_confirm, Some((ConfirmAction::Manual(_), _, _))) {
            self.pending_confirm = None;
        }
        let broker_pid = backend::active_broker_pid(&self.broker);
        self.busy_label = Some("Inspecting runtime processes and adapters...".into());
        self.spawn_oneshot(
            "debug-inspect",
            json!({"broker_pid": broker_pid}),
            "debug-inspect",
        )
    }

    fn spawn_elevated_probe(&mut self) -> Task<Message> {
        let exe = self.exe.clone();
        self.busy_label = Some("Running elevated topology check (UAC)...".into());
        self.last_action = Some(("preflight_admin".into(), json!({}), "preflight".into()));
        Task::perform(
            run_blocking(move || backend::execute_elevated_probe(exe)),
            |join_res| {
                let result = match join_res {
                    Ok(r) => r,
                    Err(e) => Err(format!("Worker thread error: {e}")),
                };
                Message::TaskFinished {
                    kind: "preflight".into(),
                    action: "preflight_admin".into(),
                    result,
                }
            },
        )
    }

    fn spawn_portable_or_service(
        &mut self,
        action: &str,
        payload: Value,
        kind: &str,
        elevate: bool,
    ) -> Task<Message> {
        if matches!(kind, "changed" | "install" | "capture-debug") {
            self.invalidate_forward();
        }
        if kind == "status" {
            if self.status_started.is_some() || self.switching_mode || self.closing ||
                self.next_poll.is_some_and(|t| Instant::now() < t)
            {
                return Task::none();
            }
            self.status_started = Some(Instant::now());
        }
        if self.service_mode {
            return self.spawn_oneshot(action, payload, kind);
        }
        let broker = Arc::clone(&self.broker);
        let exe = self.exe.clone();
        let action_s = action.to_owned();
        let action_ret = model::action_label(action, &payload);
        let kind_s = kind.to_owned();
        if kind != "status" && kind != "nodes" {
            self.last_action = Some((action_s.clone(), payload.clone(), kind_s.clone()));
        }
        Task::perform(
            run_blocking(move || {
                backend::execute_portable(broker, exe, action_s, payload, elevate)
            }),
            move |join_res| {
                let result = match join_res {
                    Ok(r) => r,
                    Err(e) => Err(format!("Broker task panicked: {e}")),
                };
                Message::TaskFinished {
                    kind: kind_s.clone(),
                    action: action_ret.clone(),
                    result,
                }
            },
        )
    }

    fn needs_elevation_for(&self, action: &str, op: &str, tun: bool) -> bool {
        let starts = matches!(action, "install")
            || matches!(
                op,
                "start" | "start_latest" | "start_cached" | "start_wg" | "configure"
            );
        starts && (self.wg_configured || op == "start_wg" || tun)
    }

    fn title(&self) -> String {
        let mode = if self.service_mode { self.tr("Windows Service","Windows 服务") } else { self.tr("Portable","便携模式") };
        if self.installed {
            format!("Interconn — {} — {mode}", self.forward_label(self.palette()).0)
        } else {
            format!("Interconn — {mode}")
        }
    }

    fn theme(&self) -> Theme {
        self.palette().iced_theme()
    }

    fn subscription(&self) -> Subscription<Message> {
        let close = Subscription::batch([iced::window::close_requests().map(Message::CloseRequested), self.settings_shortcuts()]);
        if (self.installed || self.lock_notice.is_some()) && !self.closing {
            let interval = if self.forward_running {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(2)
            };
            let poll = iced::time::every(interval).map(|_| Message::PollTick);
            Subscription::batch([close, poll])
        } else {
            close
        }
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        if !self.renderer_logged {
            if let Some((backend, adapter)) = ACTIVE_RENDERER.get() {
                self.renderer_logged = true;
                let msg = format!(
                    "backend={backend} adapter={adapter} configured={}",
                    self.boot_renderer_choice.key()
                );
                LogEntry::append(&mut self.logs, LogEntry::new(
                    now_epoch_ms(), LogLevel::Info, "gui".into(), "renderer.active".into(), msg,
                ), MAX_LOGS_RETAINED);
                self.refresh_log_rows();
            }
        }
        match msg {
            Message::Navigate(p) => {
                if matches!(self.pending_confirm, Some((ConfirmAction::Manual(_), _, _))) {
                    self.pending_confirm = None;
                }
                self.page = p;
                if p == NavPage::Settings {return self.open_settings_tab(settings::Tab::Network);}
                if p == NavPage::Logs {
                    self.error_count = 0;
                }
                Task::none()
            }
            Message::CheckLock => {self.next_poll=None;self.lock_hint=Some(self.tr("Checking…","正在检查…").into());self.update(Message::PollTick)}
            Message::FocusOther => {
                #[cfg(windows)]
                let focused=marko_windows_selector_pipe::switch_to_peer();
                #[cfg(not(windows))]
                let focused=false;
                self.lock_hint=if focused{None}else{Some(self.tr("Use Alt+Tab to find the original window or check folder permissions.","请按 Alt+Tab 切回原窗口，或检查目录权限。").into())};
                Task::none()
            }
            Message::SettingsTab(tab) => self.open_settings_tab(tab),
            Message::Language(language) => {
                self.skins.set_language(language);
                self.save_appearance();
                Task::none()
            }
            Message::AdjustTheme(v)=>{
                if let Err(reason)=self.skins.adjust(v){self.banner=Some((BannerKind::Warning,"Theme".into(),reason))}
                else if matches!(v,skins::Adjust::Tint(_)|skins::Adjust::Reset){self.save_appearance()}
                Task::none()
            }
            Message::SaveLook=>{self.save_appearance();Task::none()}
            Message::PickSkin(c)=>{self.skins.selected=c;self.save_appearance();Task::none()}
            Message::ThemeFolder=>{
                #[cfg(windows)]
                if let Err(e)=marko_windows_selector_pipe::system_directory().and_then(|mut dir|{
                    if !dir.pop(){return Err(std::io::Error::other("Invalid Windows system directory"))}
                    std::process::Command::new(dir.join("explorer.exe")).arg(skins::folder(&self.exe)).spawn()
                }){
                    self.banner=Some((BannerKind::Warning,"Themes".into(),e.to_string()));
                }
                Task::none()
            }
            Message::RescanThemes=>{
                self.skins=skins::Library::for_ui(&self.exe).0;
                self.banner=Some(if self.skins.warning.is_empty(){(BannerKind::Info,"Themes loaded".into(),format!("{} · data/themes",self.skins.choices().len()))}else{(BannerKind::Warning,"Invalid theme skipped".into(),self.skins.warning.clone())});Task::none()
            }
            Message::ExportTheme=>{
                match self.skins.export(&self.exe){
                    Ok(path)=>{self.skins=skins::Library::for_ui(&self.exe).0;self.banner=Some((BannerKind::Success,"Theme exported".into(),path.display().to_string()))}
                    Err(e)=>self.banner=Some((BannerKind::Warning,"Theme".into(),e))
                }Task::none()
            }
            Message::FoldReceipt=>{if let Some(r)=&mut self.receipt{r.collapsed=!r.collapsed;r.expanded=false}Task::none()}
            Message::ReceiptDetails=>{if let Some(r)=&mut self.receipt{r.expanded=!r.expanded}Task::none()}
            Message::CopyReceipt=>if let Some(r)=&self.receipt{iced::clipboard::write(r.localized_detail(self.zh()))}else{Task::none()},
            Message::RouteOnce(value)=>{if !self.reload_busy(){self.once=value} Task::none()}
            Message::ReduceMotion(reduce) => {
                self.skins.reduced = reduce;
                self.save_appearance();
                Task::none()
            }
            Message::ChartRange(range) => {
                self.history.range = range;
                Task::none()
            }
            Message::ToggleDark => {
                self.dark_mode = !self.dark_mode;
                self.save_appearance();
                Task::none()
            }
            Message::MonoFontSelected(choice) => {
                self.mono_font = choice;
                self.persist_draft();
                Task::none()
            }
            Message::RendererChoiceSelected(choice) => {
                self.renderer_choice = choice;
                self.persist_draft();
                self.push_local_log(
                    LogLevel::Info,
                    "gui",
                    "renderer.selected",
                    format!("configured={} (restart required)", choice.key()),
                );
                Task::none()
            }
            Message::ApiChanged(v) => {
                self.api_input = v;
                self.persist_draft();
                Task::none()
            }
            Message::TokenChanged(v) => {
                self.token_input = v;
                Task::none()
            }
            Message::ToggleShowToken => {
                self.show_token = !self.show_token;
                Task::none()
            }
            Message::AdoptLegacyToggled(v) => {
                self.adopt_legacy = v;
                Task::none()
            }
            Message::ConnectClicked => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                if self.api_input.trim().is_empty() {
                    self.banner = Some((
                        BannerKind::Warning,
                        "Missing Server Address".into(),
                        "Paste an interconn:// connection string or HTTPS server base URL.".into(),
                    ));
                    return Task::none();
                }
                self.banner = None;
                self.busy_label = Some("Connecting to server and fetching device catalog...".into());
                self.spawn_oneshot(
                    "connect",
                    json!({ "base": self.api_input.trim(), "token": self.token_input.trim() }),
                    "connect",
                )
            }
            Message::ChangeCredentialsClicked => {
                self.launch_choice = None;
                self.editing_credentials = true;
                self.connected_preview = false;
                self.banner = None;
                self.page = NavPage::Dashboard;
                Task::none()
            }
            Message::CancelCredentialsEdit => {
                self.editing_credentials = false;
                self.token_input.clear();
                Task::none()
            }
            Message::ChooseSource(source) => {
                self.choose_source(source);
                Task::none()
            }
            Message::StartSelected(source) => self.start_selected(source),
            Message::StartPrimary(mode) => {
                if mode == Launch::Cached && (!self.installed || self.connected_preview) {
                    self.banner = Some((
                        BannerKind::Warning,
                        "Setup required".into(),
                        "Finish setup with Latest Config before using the cache.".into(),
                    ));
                    return Task::none();
                }
                if self.busy_label.is_some() {
                    return Task::none();
                }
                self.banner = None;
                if self.installed && !self.connected_preview && !self.dirty {
                    let elev = self.needs_elevation_for("control", mode.op(), self.tun_capture);
                    self.busy_label = Some(match mode {
                        Launch::Cached => "Validating cached configuration and starting…".into(),
                        Launch::Latest => "Fetching latest configuration and starting…".into(),
                    });
                    self.spawn_portable_or_service(
                        "control",
                        json!({"op": mode.op()}),
                        "changed",
                        elev,
                    )
                } else if self.installed && !self.connected_preview && self.dirty {
                    self.resume_after_configure = Some(mode);
                    return self.update(Message::ApplySettings);
                } else {
                    let prefs = match self.build_preferences_json() {
                        Ok(p) => p,
                        Err(e) => {
                            self.banner = Some((BannerKind::Warning, "Invalid Configuration".into(), e));
                            return Task::none();
                        }
                    };
                    let elev = self.needs_elevation_for("install", "", self.tun_capture);
                    self.busy_label = Some(if elev {
                        "Initializing runtime & verifying bridge path (UAC)...".into()
                    } else {
                        "Initializing portable runtime...".into()
                    });
                    let payload = json!({
                        "base": self.api_input.trim(),
                        "token": self.token_input.trim(),
                        "preferences": prefs,
                        "proxy_password": self.proxy_pass.trim(),
                        "adopt_legacy": self.adopt_legacy,
                    });
                    self.spawn_portable_or_service("install", payload, "install", elev)
                }
            }
            Message::StopForwardKeepWg => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                self.busy_label = Some("Stopping Forward (keeping WireGuard running)...".into());
                self.spawn_portable_or_service("control", json!({"op": "stop_forward"}), "changed", false)
            }
            Message::StopAll => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                self.busy_label = Some("Stopping Forward and WireGuard...".into());
                self.spawn_portable_or_service("control", json!({"op": "stop_all"}), "changed", false)
            }
            Message::ToggleWg => {
                if !matches!(self.tunnel,model::Tunnel::Running|model::Tunnel::Stopped){return Task::none();}
                if self.busy_label.is_some() {
                    return Task::none();
                }
                if self.wg_running {
                    if self.forward_running {
                        self.pending_confirm = Some((
                            ConfirmAction::StopWg,
                            "Stop WireGuard Intranet?".into(),
                            if self.service_mode {
                                "Stopping WireGuard will stop Forward first and interrupt active intranet connections."
                            } else {
                                "Active intranet connections will stop. Forward will keep running, but new requests to the private network will be blocked."
                            }.into(),
                        ));
                        Task::none()
                    } else {
                        self.busy_label = Some("Stopping WireGuard...".into());
                        self.spawn_portable_or_service("control", json!({"op": "stop_wg"}), "changed", false)
                    }
                } else {
                    self.busy_label = Some("Starting WireGuard (elevation required)...".into());
                    self.spawn_portable_or_service("control", json!({"op": "start_wg"}), "changed", true)
                }
            }
            Message::ConfirmCancel => {
                self.pending_confirm = None;
                Task::none()
            }
            Message::ConfirmProceed => {
                let Some((action, _, _)) = self.pending_confirm.take() else {
                    return Task::none();
                };
                match action {
                    // Only the target-bound message can authorize manual maintenance.
                    ConfirmAction::Manual(_) => Task::none(),
                    ConfirmAction::StopWg => {
                        self.busy_label = Some(if self.service_mode {
                            "Stopping Forward and WireGuard..."
                        } else {
                            "Stopping WireGuard..."
                        }.into());
                        self.spawn_portable_or_service("control", json!({"op": "stop_wg"}), "changed", false)
                    }
                    ConfirmAction::Recover => self.start_recover(),
                    ConfirmAction::ClearCredentials => {
                        self.busy_label = Some(if self.service_mode {
                            "Removing Windows services and credentials...".into()
                        } else {
                            "Stopping runtime and clearing saved credentials...".into()
                        });
                        if self.service_mode {
                            self.spawn_oneshot("remove", json!({}), "removed")
                        } else {
                            self.spawn_portable_or_service("forget", json!({}), "clear-portable", false)
                        }
                    }
                    ConfirmAction::SwitchToServiceMode => self.switch_to_service(),
                }
            }
            Message::ProfileSelected(p) => {
                if self.selected_profile != p {
                    self.launch_choice = None;
                    self.selected_profile = p;
                    self.dirty = self.installed;
                    self.persist_draft();
                }
                Task::none()
            }
            Message::UplinkSelected(u) => {
                self.selected_uplink = Some(u);
                self.dirty = self.installed;
                Task::none()
            }
            Message::TunToggled(v) => {
                self.tun_capture = v;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::RefreshRouteSelected(choice) => {
                if self.refresh_route != choice {
                    self.refresh_route = choice;
                    self.dirty = self.installed;
                    self.persist_draft();
                }
                Task::none()
            }
            Message::RefreshIntervalChanged(v) => {
                self.refresh_interval = v;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::RefreshIntervalPreset(secs) => {
                let next = secs.to_string();
                if self.refresh_interval != next {
                    self.refresh_interval = next;
                    self.dirty = self.installed;
                    self.persist_draft();
                }
                Task::none()
            }
            Message::RefreshRetryChanged(value) => {
                self.refresh_retry = value;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::RefreshAfterCached(enabled) => {
                self.refresh_after_cached = enabled;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::ReloadConfig(route) => {
                if !self.can_send() || (route==Reload::Legacy)==self.forward_running{return Task::none()}
                self.once=Reload::Current;
                self.receipt=Some(model::Receipt::begin(route,now_epoch_ms(),self.forward_running,self.wg_running&&(!self.forward_running||!self.service_mode)));
                self.banner=None;self.details_open=false;
                self.busy_label=Some("Requesting configuration reload from publisher…".into());

                self.spawn_portable_or_service(
                    "control",
                    json!({"op": route.op()}),
                    "reload",
                    false,
                )
            }
            Message::ListenIpChanged(v) => {
                self.listen_addr = v;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::ListenPortChanged(v) => {
                self.listen_port = v;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::AllowLanToggled(v) => {
                self.allow_lan = v;
                if v {
                    if self.listen_addr.trim().is_empty() || self.listen_addr.trim() == "127.0.0.1" {
                        self.listen_addr = "0.0.0.0".into();
                    }
                    self.auth_required = true;
                } else if self.listen_addr.trim() == "0.0.0.0" {
                    self.listen_addr = "127.0.0.1".into();
                }
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::AuthReqToggled(v) => {
                if self.allow_lan && !v {
                    self.banner = Some((
                        BannerKind::Warning,
                        "Authentication Required".into(),
                        "LAN sharing requires proxy authentication (username & password).".into(),
                    ));
                    return Task::none();
                }
                self.auth_required = v;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::ProxyUserChanged(v) => {
                self.proxy_user = v;
                self.dirty = self.installed;
                self.persist_draft();
                Task::none()
            }
            Message::ProxyPassChanged(v) => {
                self.proxy_pass = v;
                self.dirty = self.installed;
                Task::none()
            }
            Message::ResetLocalDefaults => {
                self.allow_lan = false;
                self.auth_required = false;
                self.listen_addr = "127.0.0.1".into();
                self.listen_port = "10808".into();
                self.proxy_user = "interconn".into();
                self.proxy_pass.clear();
                self.dirty = self.installed;
                self.persist_draft();
                self.banner = Some((
                    BannerKind::Info,
                    "Local Defaults Loaded".into(),
                    "127.0.0.1:10808 (loopback, auth off). Click Apply Settings to activate.".into(),
                ));
                Task::none()
            }
            Message::DiscardSettings => {
                self.launch_choice = None;
                self.dirty = false;
                self.proxy_pass.clear();
                self.spawn_portable_or_service("control", json!({"op": "status"}), "status", false)
            }
            Message::ApplySettings => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                let prefs = match self.build_preferences_json() {
                    Ok(p) => p,
                    Err(e) => {
                        self.resume_after_configure = None;
                        self.banner = Some((BannerKind::Warning, "Invalid Configuration".into(), e));
                        return Task::none();
                    }
                };
                let mut payload = json!({ "op": "configure", "preferences": prefs });
                if let Some(mode) = self.resume_after_configure {
                    payload["start_mode"] = json!(mode.key());
                }
                if !self.proxy_pass.trim().is_empty() {
                    payload["proxy_password"] = json!(self.proxy_pass.trim());
                }
                let elev = self.needs_elevation_for("control", "configure", self.tun_capture);
                self.busy_label = Some("Validating uplink path and applying settings...".into());
                self.banner = None;
                self.spawn_portable_or_service("control", payload, "changed", elev)
            }
            Message::CopyProxyUrl => {
                if self.dirty {
                    self.banner = Some((
                        BannerKind::Warning,
                        "Unapplied Settings".into(),
                        "Apply settings before copying the active proxy URL.".into(),
                    ));
                    return Task::none();
                }
                self.spawn_portable_or_service("control", json!({"op": "proxy_access"}), "proxy", false)
            }
            Message::SelectProxyGroup(g) => {
                self.selected_group = g;
                self.proxy_viewport.y = 0.0;
                scrollable::snap_to(scrollable::Id::new(PROXY_LIST), scrollable::RelativeOffset::START)
            }
            Message::OpenProxyGroup(g) => {
                self.selected_group = g;
                self.page = NavPage::Proxies;
                self.proxy_viewport.y = 0.0;
                scrollable::snap_to(scrollable::Id::new(PROXY_LIST), scrollable::RelativeOffset::START)
            }
            Message::SelectProxyMember(group, member) => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                self.busy_label = Some(format!("Switching node in `{group}`..."));
                self.spawn_portable_or_service(
                    "control",
                    json!({"op": "select", "group": group, "member": member}),
                    "select",
                    false,
                )
            }
            Message::ProxySearchChanged(s) => {
                self.proxy_search = s;
                self.proxy_viewport.y = 0.0;
                scrollable::snap_to(scrollable::Id::new(PROXY_LIST), scrollable::RelativeOffset::START)
            }
            Message::TrafficSearchChanged(s) => {
                self.traffic_search = s;
                self.refresh_traffic_rows();
                self.traffic_viewport.y = 0.0;
                scrollable::snap_to(scrollable::Id::new(TRAFFIC_LIST), scrollable::RelativeOffset::START)
            }
            Message::TrafficFilterChanged(f) => {
                self.traffic_filter = f;
                self.refresh_traffic_rows();
                self.traffic_viewport.y = 0.0;
                scrollable::snap_to(scrollable::Id::new(TRAFFIC_LIST), scrollable::RelativeOffset::START)
            }
            Message::LogSearchChanged(s) => {
                self.log_search = s;
                self.refresh_log_rows();
                self.log_viewport.y = 0.0;
                scrollable::snap_to(scrollable::Id::new(LOG_LIST), scrollable::RelativeOffset::START)
            }
            Message::LogLevelChanged(l) => {
                let changed = (self.log_level == LogLevel::Trace) != (l == LogLevel::Trace);
                self.log_level = l;
                self.broker.set_dns_trace(l == LogLevel::Trace);
                backend::save_view_log_level(&self.exe, l.label());
                self.refresh_log_rows();
                self.log_viewport.y = 0.0;
                let snap = scrollable::snap_to(scrollable::Id::new(LOG_LIST), scrollable::RelativeOffset::START);
                if changed && self.installed && !self.service_mode {
                    Task::batch([snap, self.update(Message::PollTick)])
                } else {
                    snap
                }
            }
            Message::ToggleLogPause => {
                self.log_paused = !self.log_paused;
                Task::none()
            }
            Message::ClearLogs => {
                self.logs.clear();
                self.log_rows.clear();
                self.error_count = 0;
                Task::none()
            }
            Message::CopyAllLogs => {
                let text = self.filtered_logs_text();
                self.banner = Some((
                    BannerKind::Success,
                    "Logs Copied".into(),
                    "Filtered log entries copied to clipboard.".into(),
                ));
                iced::clipboard::write(text)
            }
            Message::CopySingleLog(line) => {
                self.banner = Some((
                    BannerKind::Info,
                    "Log Line Copied".into(),
                    line.chars().take(96).collect(),
                ));
                iced::clipboard::write(line)
            }
            Message::CopyConnection(line) => {
                self.banner = Some((
                    BannerKind::Info,
                    "Connection Copied".into(),
                    line.chars().take(96).collect(),
                ));
                iced::clipboard::write(line)
            }
            Message::RescanUplinks => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                self.busy_label = Some("Scanning local network adapters and routes...".into());
                self.banner = None;
                self.spawn_oneshot("preflight", json!({}), "preflight")
            }
            Message::ElevatedCheck => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                self.banner = None;
                if self.service_mode {
                    self.busy_label = Some("Running elevated service preflight (UAC)...".into());
                    self.spawn_oneshot("preflight_admin", json!({}), "preflight")
                } else {
                    self.spawn_elevated_probe()
                }
            }
            Message::RecoverClicked => {
                let summary = self.recovery_json["summary"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Inspect runtime-state.json for this folder only, stop verified leftover processes or owned capture adapters, and preserve preferences and credentials.");
                self.pending_confirm = Some((
                    ConfirmAction::Recover,
                    if self.service_mode { "Restore service installation?" } else { "Run Folder Recovery?" }.into(),
                    if self.service_mode { "Restore the Windows service installation. Windows may ask for administrator approval.".into() } else {
                        format!("Windows may ask for administrator approval to recheck a leftover adapter. Only verified devices can be removed.\n{summary}")
                    },
                ));
                Task::none()
            }
            Message::RetryLast => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                if let Some((action, payload, kind)) = self.last_action.clone() {
                    if kind=="reload"{let route=match payload["op"].as_str(){Some("reload_direct")=>Reload::Direct,Some("reload_current")=>Reload::Current,_=>Reload::Legacy};return self.update(Message::ReloadConfig(route))}
                    if action == "debug-force" { return Task::none(); }
                    if action == "debug-inspect" { return self.start_debug_inspect(); }
                    if action == "preflight_admin" && !self.service_mode {
                        return self.spawn_elevated_probe();
                    }
                    let op = payload["op"].as_str().unwrap_or("");
                    let elev = self.needs_elevation_for(&action, op, self.tun_capture);
                    if action == "recover" {
                        return self.start_recover();
                    }
                    self.busy_label = Some(format!("Retrying `{action}`..."));
                    if matches!(action.as_str(), "preflight" | "connect") {
                        self.spawn_oneshot(&action, payload, &kind)
                    } else {
                        self.spawn_portable_or_service(&action, payload, &kind, elev)
                    }
                } else {
                    self.update(Message::RescanUplinks)
                }
            }
            Message::VerifyFiles => {
                if self.busy_label.is_some() {
                    return Task::none();
                }
                self.busy_label = Some("Verifying package file integrity...".into());
                if self.service_mode {
                    self.spawn_oneshot("upgrade", json!({}), "install")
                } else {
                    self.spawn_oneshot("preflight", json!({}), "preflight")
                }
            }
            Message::ExportDiagnostics => {
                let payload = json!({
                    "topology": self.preflight_json["topology"],
                    "recovery": self.recovery_json,
                    "log_level": self.log_level.label(),
                    "path_probe": self.last_path_probe,
                    "traffic_totals": {
                        "upload_bytes": self.traffic.upload_bytes,
                        "download_bytes": self.traffic.download_bytes,
                        "active_connections": self.traffic.active_connections,
                        "total_connections": self.traffic.total_connections,
                    },
                    "recent_logs": self.logs.iter()
                        .filter(|e| !(e.level == LogLevel::Trace && e.component == "dns"))
                        .map(LogEntry::formatted_line).collect::<Vec<_>>(),
                    "no_kill_switch": true,
                });
                match backend::export_diagnostics(&self.exe, &payload) {
                    Ok(path) => {
                        let p = path.to_string_lossy().into_owned();
                        self.push_local_log(LogLevel::Info, "gui", "diagnostics.export", format!("Saved {p}"));
                        self.banner = Some((
                            BannerKind::Success,
                            "Diagnostics Exported (Credentials Excluded)".into(),
                            p,
                        ));
                    }
                    Err(e) => {
                        self.banner = Some((BannerKind::Danger, "Export Failed".into(), e));
                    }
                }
                Task::none()
            }
            Message::ClearCredentialsClicked => {
                let body = if self.service_mode {
                    "Remove Interconn Windows services and protected credentials? Other folders are untouched."
                } else {
                    "Stop this portable instance and clear saved credentials in data/session.json? Preferences are preserved."
                };
                self.pending_confirm = Some((
                    ConfirmAction::ClearCredentials,
                    if self.service_mode {
                        "Remove Services & Credentials?".into()
                    } else {
                        "Clear Saved Credentials?".into()
                    },
                    body.into(),
                ));
                Task::none()
            }
            Message::ToggleServiceMode(enable) => {
                if enable == self.service_mode {
                    return Task::none();
                }
                if enable {
                    if self.forward_running || self.wg_running {
                        self.pending_confirm = Some((
                            ConfirmAction::SwitchToServiceMode,
                            "Switch to Windows Service Mode?".into(),
                            "Your active portable session will be stopped cleanly before switching to Windows Service Mode.".into(),
                        ));
                        return Task::none();
                    }
                    return self.switch_to_service();
                } else {
                    self.service_mode = false;
                    self.broker.suspend(false);
                }
                self.installed = false;
                self.connected_preview = false;
                self.editing_credentials = false;
                self.busy_label = Some("Scanning runtime mode...".into());
                self.spawn_oneshot("preflight", json!({}), "preflight")
            }
            Message::DismissBanner => {
                self.banner = None;
                self.details_open = false;
                Task::none()
            }
            Message::ToggleForwardDetails => {
                self.forward_details_open = !self.forward_details_open;
                Task::none()
            }
            Message::ToggleDetails => { self.details_open = !self.details_open; Task::none() }
            Message::CopyDetails => iced::clipboard::write(self.details_text().to_owned()),
            Message::ViewportChanged(kind, y, height) => {
                let target = match kind {
                    ListKind::Logs => &mut self.log_viewport,
                    ListKind::Traffic => &mut self.traffic_viewport,
                    ListKind::Proxies => &mut self.proxy_viewport,
                };
                *target = ListViewport { y, height };
                Task::none()
            }
            Message::RestartCapture => {
                if self.busy_label.is_some() || self.service_mode || !self.forward_running {
                    return Task::none();
                }
                self.busy_label = Some("Requesting TUN restart…".into());
                self.spawn_portable_or_service("control", json!({"op":"restart_capture"}), "capture-debug", false)
            }
            Message::SetCaptureRetries(retries) => {
                if self.busy_label.is_some() || self.service_mode || !self.installed {
                    return Task::none();
                }
                self.busy_label = Some("Updating capture retry limit…".into());
                self.spawn_portable_or_service("control", json!({"op":"set_capture_retries","retries":retries}), "capture-debug", false)
            }
            Message::DebugOpenAndInspect => {
                self.page = NavPage::Settings;
                let scroll = self.open_settings_tab(settings::Tab::Debug);
                Task::batch([scroll, self.start_debug_inspect()])
            }
            Message::DebugInspectClicked => self.start_debug_inspect(),
            Message::ManualClicked(target) => {
                if self.page == NavPage::Settings && self.pending_confirm.is_none()
                    && self.busy_label.is_none() && !self.service_mode && !self.closing
                    && self.debug_report.as_ref().is_some_and(|r| r.contains(&target))
                {
                    let title = format!("{} — at your own risk", target.action.verb());
                    let warning = target.warning();
                    self.pending_confirm = Some((ConfirmAction::Manual(target), title, warning));
                }
                Task::none()
            }
            Message::ManualProceed(target) => {
                if !matches!(&self.pending_confirm, Some((ConfirmAction::Manual(selected), _, _)) if *selected == target) {
                    return Task::none();
                }
                self.pending_confirm = None;
                if self.page != NavPage::Settings || self.busy_label.is_some()
                    || self.service_mode || self.closing || self.switching_mode {
                    return Task::none();
                }
                let Some(payload) = self.debug_report.take().and_then(|r| r.submit(target)) else {
                    return Task::none();
                };
                self.busy_label = Some("Check the target in the administrator dialog…".into());
                self.spawn_oneshot("debug-force", payload, "debug-force")
            }
            Message::PollTick => {
                self.expire_receipt();
                if self.startup_collision{
                    if self.closing||self.busy_label.is_some()||self.next_poll.is_some_and(|t|Instant::now()<t){return Task::none()}
                    self.busy_label=Some("Checking folder".into());
                    return self.spawn_oneshot("preflight",json!({"startup":true}),"preflight");
                }
                if self.status_started.is_some_and(|t| t.elapsed() >= Duration::from_secs(5)) {
                    self.forward_state = ForwardState::Unknown;
                }
                if self.busy_label.is_some() || self.closing {
                    return Task::none();
                }
                self.spawn_portable_or_service("control", json!({"op": "status"}), "status", false)
            }
            Message::CloseRequested(id) => {
                if self.closing {
                    return Task::none();
                }
                self.closing = true;
                self.broker.suspend(true);
                if self.lock_notice.is_none(){self.persist_draft();}
                self.push_local_log(LogLevel::Info, "gui", "app.stop", "Closing Interconn UI");
                if !self.service_mode {
                    let slot = Arc::clone(&self.broker);
                    self.busy_label = Some("Stopping portable runtime and restoring routes...".into());
                    Task::perform(
                        run_blocking(move || backend::shutdown_shared_broker(slot)),
                        move |_| Message::ShutdownDone(id),
                    )
                } else {
                    iced::window::close(id)
                }
            }
            Message::ShutdownDone(id) => iced::window::close(id),
            Message::TaskFinished {
                kind,
                action,
                result,
            } => self.handle_task_finished(kind, action, result),
        }
    }

    fn switch_to_service(&mut self) -> Task<Message> {
        if self.switching_mode || self.closing { return Task::none(); }
        self.switching_mode = true;
        self.broker.suspend(true);
        self.busy_label = Some("Stopping the portable runtime before switching…".into());
        let slot = Arc::clone(&self.broker);
        Task::perform(run_blocking(move || backend::shutdown_shared_broker(slot)), |res| Message::TaskFinished {
            kind: "switch-service".into(), action: "shutdown".into(),
            result: res.map_err(|e| e.to_string()).and_then(|r| r).map(|_| BackendReply {
                ok: true, value: Value::Null, error: String::new(), storage: None
            }),
        })
    }

    fn report_status_failure(&mut self, error: &str) {
        self.clear_throughput();
        let now = Instant::now();
        if self.status_failure.as_ref().is_some_and(|(time, previous)|
            previous == error && now.duration_since(*time) < Duration::from_secs(60)
        ) {
            return;
        }
        self.status_failure = Some((now, error.to_owned()));
        self.push_local_log(LogLevel::Warn, "gui", "status.failed", error);
    }

    fn handle_task_finished(
        &mut self,
        kind: String,
        action: String,
        result: Result<BackendReply, String>,
    ) -> Task<Message> {
        if kind=="reload"&&!matches!(&result,Ok(reply) if reply.ok){self.receipt=None;}
        let status_elapsed = if kind == "status" { self.status_started.take().map(|t| t.elapsed()) } else { None };
        if kind == "status" && std::mem::take(&mut self.discard_status) {
            if self.busy_label.is_none() {
                return self.update(Message::PollTick);
            }
            return Task::none();
        }
        if matches!(kind.as_str(), "status" | "changed" | "install" | "capture-debug" | "recover")
            && !matches!(&result, Ok(reply) if reply.ok) {
            self.forward_state = ForwardState::Unknown;
            if kind == "changed" {
                self.resume_after_configure = None;
            }
        }
        if kind == "switch-service" {
            self.switching_mode = false;
            if result.is_err() { self.broker.suspend(false); }
            if result.is_ok() && !self.closing {
                self.service_mode = true;
                self.receipt=None;
                self.installed = false;
                self.connected_preview = false;
                self.editing_credentials = false;
                self.forward_running = false;
                self.forward_state = ForwardState::Checking;
                self.clear_throughput();
                self.wg_running = false;
                self.lock_notice = None;
                self.next_poll = None;
                self.lock_failures = 0;
                self.busy_label = Some("Scanning Windows Service Mode state…".into());
                return self.spawn_oneshot("preflight", json!({}), "preflight");
            }
        }
        if self.closing || ((self.switching_mode || !self.installed && self.service_mode) && kind == "status") { return Task::none(); }
        if let Err(e) = &result {
            if e.contains("[ExitCode 28]") {
                self.recovery_needed = true;
                self.next_poll = Some(Instant::now() + Duration::from_secs(30));
                self.banner = Some((BannerKind::Warning, "Recovery Required".into(), e.clone()));
                self.busy_label = None;
                return Task::none();
            }
            if backend::is_runtime_lock_error(e) {
                self.lock_failures = self.lock_failures.saturating_add(1);
                self.next_poll = Some(Instant::now() + Duration::from_secs((2u64 << self.lock_failures.min(4)).min(30)));
                if self.lock_notice.is_none() {
                    self.push_local_log(LogLevel::Warn, "gui", "runtime_lock.failed", e.clone());
                }
                self.startup_collision=kind=="preflight";
                self.lock_hint=None;self.receipt=None;
                self.lock_notice = Some(e.clone());
                if kind != "status" && kind != "nodes" { self.busy_label = None; }
                return Task::none();
            }
        } else if (kind=="status" || (kind=="preflight" && self.startup_collision)) && self.lock_notice.take().is_some(){
            self.startup_collision=false;
            self.lock_hint=None;self.details_open=false;
            self.next_poll = None;
            self.lock_failures = 0;
            self.push_local_log(LogLevel::Info, "gui", "runtime_lock.available", "Portable directory is available again");
        }
        let is_bg = matches!(kind.as_str(), "status" | "nodes");
        if !is_bg {
            self.busy_label = None;
        }
        let reply = match result {
            Ok(r) => r,
            Err(e) => {
                if kind == "status" {
                    self.report_status_failure(&e);
                } else {
                    self.push_local_log(LogLevel::Error, "gui", &format!("{kind}.error"), format!("action={action} {e}"));
                }
                if !is_bg {
                    self.banner = Some((
                        BannerKind::Danger,
                        if kind=="reload"{"Reload request failed · not confirmed".into()}else{format!("{} ({action})",self.tr("Operation Failed","操作失败"))},
                        e,
                    ));
                }
                return Task::none();
            }
        };

        if !reply.ok {
            let err = if reply.error.is_empty() {
                format!("Backend `{action}` reported an error")
            } else {
                reply.error.clone()
            };
            if kind == "status" {
                self.report_status_failure(&err);
            } else {
                self.push_local_log(LogLevel::Error, "gui", &format!("{kind}.failed"), format!("action={action} {err}"));
            }
            if err.to_ascii_lowercase().contains("recover") {
                self.recovery_needed = true;
            }
            if !is_bg || !self.forward_running {
                self.banner=Some((BannerKind::Danger,if kind=="reload"{"Reload failed".into()}else{format!("{}: {action}",self.tr("Failed","操作失败"))},err));
            }
            return Task::none();
        }

        let v = reply.value;
        match kind.as_str() {
            "preflight" => {
                self.preflight_json = v.clone();
                self.installed = v["installed"].as_bool().unwrap_or(false);
                self.recovery_json = v["recovery"].clone();
                self.recovery_needed = self.recovery_json["needed"].as_bool().unwrap_or(false);
                if self.recovery_needed {
                    self.forward_state = ForwardState::Unknown;
                }
                let top = &v["topology"];
                self.elevated_probe_done = top["probe"]["elevated"].as_bool().unwrap_or(false);
                self.candidates = parse_candidates(top);
                self.warnings = top["warnings"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                    .unwrap_or_default();
                self.rejected_notes = top["rejected"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|r| {
                                format!(
                                    "{}: {}",
                                    r["name"].as_str().unwrap_or("?"),
                                    r["reason"].as_str().unwrap_or("")
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                // Auto-select single non-manual uplink or preserve previous selection
                if let Some(prev) = self.selected_uplink.as_ref().map(|u| u.name.clone()) {
                    self.selected_uplink = self.candidates.iter().find(|c| c.name == prev).cloned();
                }
                if self.selected_uplink.is_none() {
                    if self.candidates.len() == 1 && !self.candidates[0].manual {
                        self.selected_uplink = Some(self.candidates[0].clone());
                    } else if let Some(saved_up) = v["saved_preferences"]["uplink"].as_str() {
                        self.selected_uplink =
                            self.candidates.iter().find(|c| c.name == saved_up).cloned();
                    }
                }

                let stale_names: Vec<String> = top["stale"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let collision_names: Vec<String> = top["collision"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let stale_or_collision = !v["active_capture"].as_bool().unwrap_or(false)
                    && (!stale_names.is_empty() || !collision_names.is_empty());
                if stale_or_collision {
                    let mut reasons = Vec::new();
                    if !stale_names.is_empty() {
                        reasons.push(format!("stale=[{}]", stale_names.join(", ")));
                    }
                    if !collision_names.is_empty() {
                        reasons.push(format!("collision=[{}]", collision_names.join(", ")));
                    }
                    let detail = reasons.join("; ");
                    self.push_local_log(
                        LogLevel::Warn,
                        "gui",
                        "inventory.tun_blocked",
                        detail.clone(),
                    );
                    self.banner = Some((
                        BannerKind::Warning,
                        "Stale Capture Adapter Detected".into(),
                        format!(
                            "TUN preference preserved. Resolve the adapter conflict ({detail}) or use Recover in Settings before starting TUN."
                        ),
                    ));
                } else if self.recovery_needed {
                    self.banner = Some((
                        BannerKind::Warning,
                        "Leftover Runtime State Detected".into(),
                        self.recovery_json["summary"]
                            .as_str()
                            .unwrap_or("Previous session did not exit cleanly. Run Recover in Settings.")
                            .to_owned(),
                    ));
                }

                self.preflight_summary = if self.candidates.is_empty() {
                    "No usable uplink found. Check network connection or run Elevated Check.".into()
                } else if let Some(ref u) = self.selected_uplink {
                    format!("Ready · Uplink: {}", u.display_label())
                } else {
                    format!(
                        "Found {} usable uplink(s) — select one below.",
                        self.candidates.len()
                    )
                };

                self.push_local_log(
                    LogLevel::Info,
                    "preflight",
                    "topology.ready",
                    format!(
                        "{} usable uplink(s), elevated={}",
                        self.candidates.len(),
                        self.elevated_probe_done
                    ),
                );

                if self.installed && !self.recovery_needed {
                    return self.spawn_portable_or_service(
                        "control",
                        json!({"op": "status"}),
                        "status",
                        false,
                    );
                }
            }
            "connect" => {
                self.connected_preview = true;
                self.device_name = v["device"].as_str().unwrap_or("").to_owned();
                self.wg_configured = v["wg"].as_bool().unwrap_or(false);
                let ready_profiles: Vec<String> = v["profiles"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter(|p| p["status"].as_str() == Some("ready"))
                            .filter_map(|p| p["key"].as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                if ready_profiles.is_empty() {
                    let any_pending = v["profiles"]
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|p| p["status"].as_str() == Some("pending")));
                    self.connected_preview = false;
                    self.banner = Some((
                        BannerKind::Warning,
                        "No Ready Profile".into(),
                        if any_pending {
                            "Server accepted credentials, but profiles are still pending compilation. Retry shortly.".into()
                        } else {
                            "Server accepted credentials, but no Windows v1 profile is configured for this device (check platform=\"windows\" in server settings).".into()
                        },
                    ));
                    return Task::none();
                }
                self.available_profiles = ready_profiles;
                if !self.available_profiles.contains(&self.selected_profile) {
                    if self.available_profiles.iter().any(|p| p == "blacklist-full") {
                        self.selected_profile = "blacklist-full".into();
                    } else {
                        self.selected_profile = self.available_profiles[0].clone();
                    }
                }
                self.banner = Some((
                    BannerKind::Success,
                    format!("{}{}", self.tr("Connected as ", "已连接："), self.device_name),
                    if self.zh() {
                        format!("{} 个可用配置 · WireGuard：{}", self.available_profiles.len(), if self.wg_configured {"已配置（共享令牌）"} else {"不适用"})
                    }else{format!(
                        "{} ready profile(s) · WireGuard: {}",
                        self.available_profiles.len(),
                        if self.wg_configured {
                            "configured (shared token)"
                        } else {
                            "not configured"
                        }
                    )},
                ));
                self.push_local_log(
                    LogLevel::Info,
                    "gui",
                    "connect.ok",
                    format!("Device {} connected (wg={})", self.device_name, self.wg_configured),
                );
            }
            "install" => {
                self.clear_throughput();
                self.installed = true;
                self.connected_preview = false;
                self.editing_credentials = false;
                self.token_input.clear();
                self.proxy_pass.clear();
                self.dirty = false;
                self.recovery_needed = false;
                self.invalidate_forward();
                self.banner = None;
                return self.spawn_portable_or_service(
                    "control",
                    json!({"op": "status"}),
                    "status",
                    false,
                );
            }
            "recover" => {
                let ready = v["ready_to_start"].as_bool().unwrap_or(false);
                self.recovery_needed = !ready;
                if !ready { self.forward_state = ForwardState::Unknown; }
                self.push_local_log(if ready {LogLevel::Info}else{LogLevel::Warn},
                    "gui","recover.result",format!("ready={ready} cleaned={} remaining={} reboot={}",
                        v["cleaned"],v["remaining"],v["need_reboot"]));
                self.banner = Some((
                    if ready {
                        BannerKind::Success
                    } else {
                        BannerKind::Warning
                    },
                    if ready {
                        "Recovery Complete".into()
                    } else {
                        "Partial Recovery".into()
                    },
                    v["summary"].as_str().unwrap_or("Recovery finished.").to_owned(),
                ));
                if ready {
                    self.next_poll = None;
                    self.lock_notice = None;
                    self.lock_failures = 0;
                    return self.update(Message::RescanUplinks);
                }
            }
            "clear-portable" | "removed" => {
                if kind == "clear-portable" {
                    backend::clear_session_file(&self.exe);
                }
                self.installed = false;
                self.connected_preview = false;
                self.editing_credentials = false;
                self.forward_running = false;
                self.forward_state = ForwardState::Checking;
                self.clear_throughput();
                self.wg_running = false;
                self.nodes = None;
                self.token_input.clear();
                self.proxy_pass.clear();
                self.banner = Some((
                    BannerKind::Info,
                    "Credentials Cleared".into(),
                    "Enter a connection string or device token to reconnect.".into(),
                ));
                return self.update(Message::RescanUplinks);
            }
            "status" => {
                if v["auto_restored"]==true {
                    self.push_local_log(LogLevel::Info,"gui","runtime.restored","Session Guardian restored the previous network roles");
                    self.banner = Some((BannerKind::Info, "Runtime restarted".into(), "Existing connections may need to reconnect.".into()));
                }
                if self.status_failure.take().is_some() {
                    self.push_local_log(LogLevel::Info, "gui", "status.recovered", "Status queries are responding again");
                }
                let was_running = self.forward_running;
                let start = Instant::now();
                let prev_rev = self.last_refresh_revision.clone();
                self.apply_status(&v);
                self.list_update_us = start.elapsed().as_micros();
                self.status_samples += 1;
                if self.status_samples % 30 == 0 {
                    self.push_local_log(LogLevel::Debug, "gui", "status.timing", format!(
                        "request_ms={} apply_us={} connections={} retained_logs={}",
                        status_elapsed.map_or(0, |d| d.as_millis()), self.list_update_us,
                        self.traffic.connections.len(), self.logs.len()));
                }
                let rev_changed = !self.last_refresh_revision.is_empty()
                    && self.last_refresh_revision != prev_rev;
                if self.forward_running && (self.nodes.is_none() || !was_running || rev_changed) {
                    return self.spawn_portable_or_service(
                        "control",
                        json!({"op": "nodes"}),
                        "nodes",
                        false,
                    );
                } else if !self.forward_running {
                    self.nodes = None;
                    self.refresh_traffic_rows();
                }
            }
            "reload" => {
                let msg = v
                    .as_str()
                    .unwrap_or("Configuration reload requested")
                    .to_owned();
                self.push_local_log(LogLevel::Info, "refresh", "reload.requested", msg.clone());

                return self.spawn_portable_or_service(
                    "control",
                    json!({"op": "status"}),
                    "status",
                    false,
                );
            }
            "capture-debug" => return self.spawn_portable_or_service("control", json!({"op":"status"}), "status", false),
            "debug-force" => {
                let (level, msg) = match v["result"].as_str() {
                    Some("done") => (BannerKind::Info, "Confirmed process exit or device removal. A VPN may restart it; Windows may retain an interface record."),
                    Some("canceled") => (BannerKind::Info, "Canceled or expired. No action taken."),
                    Some("reboot") => (BannerKind::Warning, "Windows requested a reboot to finish removal. No reboot was scheduled."),
                    Some("pending") => (BannerKind::Warning, "Request sent. Windows has not confirmed removal yet. Check the list before retrying."),
                    _ => (BannerKind::Danger, "Unexpected result. Inspect again before acting."),
                };
                self.banner = Some((level, "Manual Debug".into(), msg.into()));
                self.forward_state = ForwardState::Unknown;
                return self.start_debug_inspect();
            }
            "debug-inspect" => {
                let report = DebugInspectReport::parse(&v);
                let proc_n = report.processes.len();
                let target_n = report.targets.len();
                self.debug_report = Some(report);
                self.push_local_log(
                    LogLevel::Info,
                    "debug",
                    "debug.inspect",
                    format!("processes={proc_n} manual_targets={target_n}"),
                );
            }
            "nodes" | "select" => {
                let parsed = SelectorNodes::parse(&v);
                if !parsed.groups.contains_key(&self.selected_group) {
                    self.selected_group = parsed
                        .ordered()
                        .next()
                        .map(|(id, _)| id.clone())
                        .unwrap_or_default();
                }
                self.nodes = Some(parsed);
                self.refresh_traffic_rows();
                if kind == "select" {
                    self.banner = Some((
                        BannerKind::Success,
                        "Selection Verified".into(),
                        "Selection verified by read-back from Forward.".into(),
                    ));
                    self.push_local_log(LogLevel::Info, "selector", "node.selected", "Verified group selection");
                }
            }
            "proxy" => {
                let socks = v["socks"].as_str().unwrap_or("");
                let http = v["http"].as_str().unwrap_or("");
                let clip = format!("{socks}\r\n{http}");
                let lan_note = if v["allow_lan"].as_bool().unwrap_or(false) {
                    format!(
                        "LAN sharing ON ({}:{})",
                        v["listen_addr"].as_str().unwrap_or("0.0.0.0"),
                        v["port"].as_u64().unwrap_or(0)
                    )
                } else {
                    "Loopback only".into()
                };
                self.banner = Some((
                    BannerKind::Success,
                    "Proxy URLs Copied".into(),
                    format!("HTTP & SOCKS5 URLs copied to clipboard ({lan_note})."),
                ));
                return iced::clipboard::write(clip);
            }
            _ => {
                // changed (start / stop / configure)
                self.proxy_pass.clear();
                self.dirty = false;
                self.nodes = None;
                if let Some(msg) = v.as_str() {
                    self.push_local_log(LogLevel::Info, "gui", &action, msg);
                    if kind != "changed" {
                        self.banner = Some((BannerKind::Info, "Command reply".into(), msg.to_owned()));
                    }
                }
                if let Some(mode) = self.resume_after_configure.take() {
                    let elev = self.needs_elevation_for("control", mode.op(), self.tun_capture);
                    self.busy_label = Some("Starting Forward with updated settings...".into());
                    return self.spawn_portable_or_service(
                        "control",
                        json!({"op": mode.op()}),
                        "changed",
                        elev,
                    );
                }
                return self.spawn_portable_or_service(
                    "control",
                    json!({"op": "status"}),
                    "status",
                    false,
                );
            }
        }
        Task::none()
    }

    fn apply_status(&mut self, v: &Value) {
        self.installed = true;
        self.forward_running = v["forward"].as_str() == Some("Running");
        self.wg_running = v["wg"].as_str() == Some("Running");
        let profile = v["preferences"]["profile"].as_str().unwrap_or_default();
        if self.forward_running || self.reported_profile != profile {
            self.launch_choice = None;
        }
        self.reported_profile = profile.to_owned();
        self.cache_saved_ms = v["cache_saved_ms"].as_u64();
        self.wg_configured = v["wg_configured"].as_bool().unwrap_or(self.wg_configured);
        if let Some(dev) = v["device"].as_str() {
            if !dev.is_empty() {
                self.device_name = dev.to_owned();
            }
        }
        let prefs = &v["preferences"];
        let mixed = &prefs["mixed"];
        let tun_enabled = v["tun_enabled"]
            .as_bool()
            .unwrap_or_else(|| {
                prefs["tun_capture"]
                    .as_bool()
                    .unwrap_or_else(|| prefs["mode"].as_str() == Some("capture"))
            });
        self.forward_state = ForwardState::observe(v);
        self.forward_detail = match self.forward_state {
            ForwardState::CaptureBlocked | ForwardState::ReleasePending =>
                v["adapter_release_error"].as_str().unwrap_or_default().to_owned(),
            ForwardState::CaptureFailed | ForwardState::Attaching =>
                [v["capture_status"]["detail"].as_str(), v["capture_diagnostic"].as_str()]
                    .into_iter().flatten().filter(|s| !s.trim().is_empty()).collect::<Vec<_>>().join("\n"),
            _ => String::new(),
        };
        if self.forward_detail.is_empty() {
            self.forward_details_open = false;
        }
        self.mixed_running = v["mixed_running"].as_bool().unwrap_or(self.forward_running);
        self.capture_adapter = v["capture_adapter"].as_str().unwrap_or("").to_owned();
        self.forward_refresh = RefreshState::parse(&v["refresh"]);
        self.wg_refresh = RefreshState::parse(&v["wg_refresh"]);
        self.track(v);
        if self.tunnel==model::Tunnel::Blocked{
            if let Some(e)=v["wg_status_error"].as_str().filter(|s|!s.is_empty()){
                if self.banner.is_none(){self.banner=Some((BannerKind::Warning,"WireGuard service unavailable".into(),e.to_owned()));}
            }
        }
        if let Some(ref r) = self.forward_refresh {
            if !r.revision.is_empty() {
                self.last_refresh_revision = r.revision.clone();
            }
        }
        let capture = &v["capture_status"];
        self.capture_phase = capture["phase"].as_str().unwrap_or("").to_owned();
        self.capture_retries = capture["retries"].as_u64().unwrap_or(3) as u8;
        self.capture_attempts = capture["attempts"].as_u64().unwrap_or(0);
        let addr = v["listen_addr"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| mixed["listen_addr"].as_str().filter(|s| !s.is_empty()))
            .unwrap_or("127.0.0.1");
        let port = v["port"]
            .as_u64()
            .or_else(|| mixed["port"].as_u64())
            .unwrap_or(10808) as u16;
        let lan = v["allow_lan"]
            .as_bool()
            .or_else(|| mixed["allow_lan"].as_bool())
            .unwrap_or(false);
        let auth = v["auth_required"]
            .as_bool()
            .or_else(|| mixed["auth_required"].as_bool())
            .unwrap_or(false);

        self.active_listen_addr = addr.to_owned();
        self.active_port = port;
        self.active_allow_lan = lan;
        self.active_auth_req = auth;

        if !self.dirty && !self.editing_credentials {
            if let Some(prof) = prefs["profile"].as_str() {
                if !prof.is_empty() {
                    self.selected_profile = prof.to_owned();
                }
            }
            self.tun_capture = tun_enabled;
            self.listen_addr = addr.to_owned();
            let cfg_port = mixed["port"].as_u64().unwrap_or(port as u64);
            self.listen_port = cfg_port.to_string();
            self.allow_lan = lan;
            self.auth_required = auth;
            if let Some(u) = v["username"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| mixed["username"].as_str().filter(|s| !s.is_empty()))
            {
                self.proxy_user = u.to_owned();
            }
            if let Some(up_name) = prefs["uplink"].as_str() {
                if let Some(found) = self.candidates.iter().find(|c| c.name == up_name) {
                    self.selected_uplink = Some(found.clone());
                }
            }
            if let Some(rr) = prefs["refresh_route"].as_str() {
                self.refresh_route = RefreshRouteChoice::from_key(rr);
            }
            self.refresh_retry = prefs["refresh_retry_secs"]
                .as_u64()
                .unwrap_or(0)
                .to_string();
            self.refresh_after_cached = prefs["refresh_after_cached_start"]
                .as_bool()
                .unwrap_or(false);
            if let Some(secs) = prefs["refresh_interval_secs"].as_u64() {
                self.refresh_interval = secs.to_string();
            }
        }

        if let Some(pp) = v["path_probe"].as_str() {
            if !pp.is_empty() {
                self.last_path_probe = pp.to_owned();
            }
        }

        // The first valid snapshot is a baseline, not a zero-rate measurement.
        let snap = TrafficSnapshot::parse(&v["traffic"]);
        if let Some(sample) = snap.as_ref().filter(|_| self.forward_running) {
            let now = Instant::now();
            let counters = (now, sample.upload_bytes, sample.download_bytes);
            if let Some(previous) = self.last_traffic_sample.replace(counters) {
                if let Some((up, down)) = chart::sample_rates(previous, counters) {
                    self.current_up_rate = up;
                    self.current_down_rate = down;
                    self.history.push(now, up, down);
                } else {
                    self.clear_throughput();
                    self.last_traffic_sample = Some(counters);
                }
            }
        } else {
            self.clear_throughput();
        }
        self.traffic = snap.unwrap_or_default();
        self.refresh_traffic_rows();

        // Ingest structured backend log events
        let pid = v["log_pid"].as_u64().unwrap_or(0);
        if pid != 0 && pid != self.log_pid {
            self.log_pid = pid;
            self.last_log_seq = 0;
        }
        if let Some(arr) = v["log_events"].as_array() {
            let mut batch = Vec::with_capacity(arr.len() + 1);
            if let Some(first) = arr.first().and_then(|x| x["seq"].as_u64()) {
                let next = self.last_log_seq.saturating_add(1);
                if first > next && !self.log_paused {
                    batch.push(LogEntry::new(now_epoch_ms(), LogLevel::Warn, "broker".into(),
                        "log.mirror_dropped".into(),
                        format!("{} events fell out of the status mirror (seq {}–{}); see broker.jsonl.", first-next, next, first-1)));
                }
            }
            for item in arr {
                let seq = item["seq"].as_u64().unwrap_or(0);
                if seq <= self.last_log_seq {
                    continue;
                }
                self.last_log_seq = seq;
                let level = LogLevel::parse(item["level"].as_str().unwrap_or("INFO"));
                let component = item["component"].as_str().unwrap_or("core").to_owned();
                let event = item["event"].as_str().unwrap_or("log").to_owned();
                let raw_msg = item["message"].as_str().unwrap_or("");
                let message = LogEntry::clean_message(raw_msg);
                let ms = item["ms"].as_u64().unwrap_or_else(now_epoch_ms);
                if level == LogLevel::Error && self.page != NavPage::Logs {
                    self.error_count += 1;
                }
                if !self.log_paused {
                    batch.push(LogEntry::new(ms, level, component, event, message));
                }
            }
            if !batch.is_empty() {
                for entry in batch {
                    LogEntry::append(&mut self.logs, entry, MAX_LOGS_RETAINED);
                }
                self.refresh_log_rows();
            }
        }

        if !self.forward_running {
            let diagnostic = v["forward_error"].as_str().unwrap_or("");
            let reason = v["forward_reason"].as_str().unwrap_or("");
            if (!diagnostic.trim().is_empty() || !reason.is_empty()) && self.banner.is_none() {
                let summary = if reason.is_empty() { "No exit reason reported; see diagnostics." } else { reason };
                self.banner = Some((BannerKind::Danger, "Forward Runtime Stopped".into(),
                    format!("{summary}\n{diagnostic}")));
            }
        }
    }

    fn clear_throughput(&mut self) {
        self.last_traffic_sample = None;
        self.history.clear();
        self.current_up_rate = 0.0;
        self.current_down_rate = 0.0;
    }

    fn displayed_rate(&self, rate: f64) -> String {
        if self.history.is_empty() || !self.forward_running { "—".into() } else { format_rate(rate) }
    }

    fn refresh_log_rows(&mut self) {
        let q = self.log_search.trim().to_ascii_lowercase();
        self.log_rows = self.logs
            .iter().enumerate()
            .filter(|(_, e)| self.log_level.allows(e.level))
            .filter(|(_, e)| {
                q.is_empty()
                    || e.message.to_ascii_lowercase().contains(&q)
                    || e.component.to_ascii_lowercase().contains(&q)
                    || e.event.to_ascii_lowercase().contains(&q)
            })
            .map(|(index, _)| index)
            .collect();
    }

    fn filtered_logs(&self) -> impl Iterator<Item = &LogEntry> {
        self.log_rows.iter().filter_map(|&index| self.logs.get(index))
    }

    fn refresh_traffic_rows(&mut self) {
        let q = self.traffic_search.trim().to_ascii_lowercase();
        self.traffic_rows = self.traffic.connections.iter().enumerate().filter_map(|(index, c)| {
            let match_filter = match self.traffic_filter {
                TrafficFilter::All => true,
                TrafficFilter::Active => c.state == "active",
                TrafficFilter::Closed => c.state != "active",
            };
            if !match_filter { return None; }
            let route_label = self.nodes.as_ref().map(|n| n.route_display(&c.route))
                .unwrap_or_else(|| c.route.clone());
            let proc_label = c.process.as_deref().unwrap_or("null");
            if !q.is_empty()
                && !c.dest.to_ascii_lowercase().contains(&q)
                && !route_label.to_ascii_lowercase().contains(&q)
                && !proc_label.to_ascii_lowercase().contains(&q)
                && !c.inbound.to_ascii_lowercase().contains(&q)
            {
                return None;
            }
            Some((index, route_label))
        }).collect();
    }

    fn filtered_logs_text(&self) -> String {
        self.filtered_logs()
            .into_iter()
            .map(LogEntry::formatted_line)
            .collect::<Vec<_>>()
            .join("\n")
    }

    // =========================================================================
    // VIEW LAYER — Modern 5-Page Sidebar Architecture (sing-box / COSMIC style)
    // =========================================================================
    fn view(&self) -> Element<'_, Message> {
        theme::with_language(self.zh(), || self.view_localized())
    }

    fn view_localized(&self) -> Element<'_, Message> {
        let p = self.palette();
        if let Some(notice)=&self.lock_notice{return self.conflict(p,notice)}

        let main_content: Element<'_, Message> = if self.page == NavPage::Dashboard && (!self.installed || self.editing_credentials) {
            self.view_onboarding(p)
        } else {
            let body = match self.page {
                NavPage::Dashboard => self.view_dashboard(p),
                NavPage::Proxies => self.view_proxies(p),
                NavPage::Traffic => self.view_traffic(p),
                NavPage::Logs => self.view_logs(p),
                NavPage::Settings => self.view_settings(p),
            };
            let mut root_col = column![]
                .spacing(p.skin.map_or(14.,|s|s.gap))
                .padding(Padding::from([20.,p.skin.map_or(24.,|s|s.gutter)]))

                .width(Length::Fill)
                .height(Length::Fill);
            root_col=root_col.push(self.header(p));
            if let Some(banner) = self.view_dynamic_banners(p) {
                root_col = root_col.push(banner);
            }
            root_col = root_col.push(motion::page(p, self.page, body));
            if self.dirty {
                root_col = root_col.push(self.view_dirty_bar(p));
            }
            container(stack![art::ground(p,false),root_col])
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::canvas_container(p))
                .into()
        };

        let layout = row![
            self.view_sidebar(p),
            container(Space::with_width(1))
                .height(Length::Fill)
                .style(theme::divider_line(p)),
            main_content,
        ]
        .width(Length::Fill)
        .height(Length::Fill);

        layout.into()
    }

    fn view_dynamic_banners(&self, p: Palette) -> Option<Element<'_, Message>> {
        let mut stack = column![].spacing(8);
        let mut any = false;

        if let Some(notice) = self.forward_warning(p) {
            stack = stack.push(notice);
            any = true;
        }

        if let Some(busy) = self.busy_label.as_ref().filter(|_| !self.is_sending()) {
            any = true;
            stack = stack.push(
                container(
                    row![
                        container(Space::new(8, 8)).style(theme::status_dot(p.primary)),
                        text(self.operation_label(busy)).size(13).color(p.text_primary),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding(Padding::from([10, 14]))
                .style(theme::banner_container(p, BannerKind::Info)),
            );
        }

        if let Some((action, title, desc)) = &self.pending_confirm {
            let (title, desc) = self.confirmation_copy(action, title, desc);
            let (confirm_text, proceed) = match action {
                ConfirmAction::Manual(t) => (
                    self.tr(t.action.verb(), Self::manual_verb_zh(t)),
                    Message::ManualProceed(t.clone()),
                ),
                _ => (self.tr("Confirm", "确认"), Message::ConfirmProceed),
            };
            any = true;
            stack = stack.push(
                container(
                    row![
                        column![
                            text(title).size(14).font(font_ui(Weight::Semibold)),
                            text(desc).size(12).color(p.text_secondary),
                        ]
                        .spacing(4)
                        .width(Length::Fill),
                        row![
                            motion::control(p, text(self.tr("Cancel", "取消")).size(12))
                                .padding(Padding::from([7, 12]))
                                .style(theme::secondary_btn(p))
                                .on_press(Message::ConfirmCancel),
                            motion::control(p, text(confirm_text).size(12))
                                .padding(Padding::from([7, 14]))
                                .style(theme::danger_btn(p, true))
                                .on_press(proceed),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding(Padding::from([12, 16]))
                .style(theme::banner_container(p, BannerKind::Warning)),
            );
        }
        if let Some(receipt)=&self.receipt {
            if self.installed&&!self.editing_credentials{
                stack=stack.push(self.receipt_view(p,receipt));any=true;
            }
        }

        if let Some(ref r) = self.forward_refresh {
            if self.forward_running && r.outcome == "restart_required" {
                any = true;
                let mut restart_btn = motion::control(p, text(self.tr("Apply / Restart Forward", "应用并重启 Forward")).size(12))
                    .padding(Padding::from([6, 12]))
                    .primary().style(theme::primary_btn(p));
                if self.busy_label.is_none() {
                    restart_btn = restart_btn.on_press(Message::ApplySettings);
                }
                stack = stack.push(
                    container(
                        row![
                            column![
                                text(self.tr("TUN Routes Require Forward Restart", "需重启 Forward 才能更新 TUN 路由"))
                                    .size(13)
                                    .font(font_ui(Weight::Semibold)),
                                text(if r.detail.is_empty() {
                                    self.tr("Private network prefixes changed while TUN capture is active. Existing TUN routes were kept to avoid silent route drift.", "TUN 接管期间，内网网段发生了变化。为避免流量路径在你不知情时改变，当前仍沿用原有路由。")
                                } else {
                                    &r.detail
                                })
                                .size(12)
                                .color(p.text_secondary),
                            ]
                            .spacing(3)
                            .width(Length::Fill),
                            restart_btn,
                        ]
                        .spacing(12)
                        .align_y(Alignment::Center),
                    )
                    .width(Length::Fill)
                    .padding(Padding::from([10, 14]))
                    .style(theme::banner_container(p, BannerKind::Warning)),
                );
            }
        }
        if let Some(ref r) = self.wg_refresh {
            if self.wg_running && r.outcome == "restart_required" {
                any = true;
                stack = stack.push(
                    container(
                        row![
                            column![
                                text(self.tr("WireGuard Configuration Removed on Server", "服务器已移除 WireGuard 配置"))
                                    .size(13)
                                    .font(font_ui(Weight::Semibold)),
                                text(if r.detail.is_empty() {
                                    self.tr("WireGuard is no longer configured for this device; stop WireGuard to release its private addresses.", "此设备已不再分配 WireGuard 配置。请停止 WireGuard 以释放内网地址。")
                                } else {
                                    &r.detail
                                })
                                .size(12)
                                .color(p.text_secondary),
                            ]
                            .spacing(3)
                            .width(Length::Fill),
                        ]
                        .spacing(12)
                        .align_y(Alignment::Center),
                    )
                    .width(Length::Fill)
                    .padding(Padding::from([10, 14]))
                    .style(theme::banner_container(p, BannerKind::Warning)),
                );
            }
        }
        if let Some((kind, ref title, ref body)) = self.banner {
            any = true;
            let mut actions = row![].spacing(8).align_y(Alignment::Center);
            let summary = summarize(body);
            if matches!(kind, BannerKind::Danger | BannerKind::Warning) {
                if self.last_action.as_ref().is_some_and(|(_,_,kind)|kind!="reload") {
                    actions = actions.push(motion::control(p, text(self.tr("Retry", "重试")).size(12))
                        .padding(Padding::from([5, 10])).style(theme::secondary_btn(p)).on_press(Message::RetryLast));
                }
                actions = actions.push(motion::control(p, text(if self.details_open { self.tr("Hide details", "收起详情") } else { self.tr("Details", "查看详情") }).size(12))
                    .style(theme::secondary_btn(p)).on_press(Message::ToggleDetails));
                let suggest_recover = self.recovery_needed
                    || (!self.service_mode
                        && (summary.contains("already exists")
                            || summary.contains("leftover")
                            || summary.contains("collision")
                            || summary.contains("Recover")));
                if suggest_recover && !self.service_mode {
                    actions = actions.push(
                        motion::control(p, text(self.tr("Debug", "调试")).size(12))
                            .padding(Padding::from([5, 10]))
                            .style(theme::secondary_btn(p))
                            .on_press(Message::DebugOpenAndInspect),
                    );
                }
                if suggest_recover {
                    actions = actions.push(
                        motion::control(p, text(self.tr("Recover", "恢复")).size(12))
                            .padding(Padding::from([5, 10]))
                            .style(theme::danger_btn(p, false))
                            .on_press(Message::RecoverClicked),
                    );
                }
            }
            actions = actions.push(
                motion::control(p, text(self.tr("Dismiss", "关闭")).size(12))
                    .padding(Padding::from([5, 10]))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::DismissBanner),
            );
            stack = stack.push(
                container(
                    row![
                        column![
                            text(i18n::notice(p.zh,title)).size(13).font(font_ui(Weight::Semibold)),
                            text(i18n::notice(p.zh,&summary)).size(12).color(p.text_secondary),
                        ]
                        .spacing(3)
                        .width(Length::Fill),
                        actions,
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding(Padding::from([10, 14]))
                .style(theme::banner_container(p, kind)),
            );
        }

        if self.details_open && self.banner.is_some() {
            stack = stack.push(container(column![
                motion::control(p, text(self.tr("Copy full diagnostic", "复制完整诊断")).size(12)).on_press(Message::CopyDetails),
                scrollable(
                    container(text(self.details_text()).size(12).font(self.mono_font.font()))
                        .padding(Padding { top: 0.0, right: 0.0, bottom: 8.0, left: 0.0 }),
                )
                    .height(Length::Fixed(150.0))
                    .direction(theme::overlay_v_direction())
                    .style(theme::overlay_scrollable(p))
            ].spacing(6)).padding(8).width(Length::Fill).style(theme::card_container(p)));
        }
        any.then(|| stack.into())
    }

    fn operation_label(&self, label: &str) -> String {
        if !self.zh() { return label.to_owned(); }
        match label {
            "Running network & topology preflight..." => "正在检查网络和拓扑…",
            "Running crash & leftover recovery..." => "正在恢复异常退出后残留的运行状态…",
            "Inspecting runtime processes and adapters..." => "正在检查运行中的进程和网卡…",
            "Running elevated topology check (UAC)..." => "正在以管理员权限检查网络拓扑…",
            "Connecting to server and fetching device catalog..." => "正在连接服务器并获取设备配置列表…",
            "Validating cached configuration and starting…" => "正在校验缓存配置并启动…",
            "Fetching latest configuration and starting…" => "正在获取最新配置并启动…",
            "Initializing runtime & verifying bridge path (UAC)..." => "正在以管理员权限初始化并验证桥接路径…",
            "Initializing portable runtime..." => "正在初始化便携模式…",
            "Stopping Forward (keeping WireGuard running)..." => "正在停止 Forward，WireGuard 将继续运行…",
            "Stopping Forward and WireGuard..." => "正在停止 Forward 和 WireGuard…",
            "Stopping WireGuard..." => "正在停止 WireGuard…",
            "Starting WireGuard (elevation required)..." => "正在启动 WireGuard，需要管理员授权…",
            "Removing Windows services and credentials..." => "正在移除 Windows 服务和凭据…",
            "Stopping runtime and clearing saved credentials..." => "正在停止运行并清除已保存的凭据…",
            "Requesting configuration reload from publisher…" => "正在向发布端请求重载配置…",
            "Validating uplink path and applying settings..." => "正在验证上行路径并应用设置…",
            "Scanning local network adapters and routes..." => "正在扫描本机网卡和路由…",
            "Running elevated service preflight (UAC)..." => "正在以管理员权限检查服务…",
            "Verifying package file integrity..." => "正在验证程序文件的完整性…",
            "Scanning runtime mode..." => "正在检查运行模式…",
            "Requesting TUN restart…" => "正在请求重启 TUN…",
            "Updating capture retry limit…" => "正在更新系统接管的重试上限…",
            "Check the target in the administrator dialog…" => "请在管理员对话框中核对操作目标…",
            "Checking folder" => "正在检查目录…",
            "Stopping portable runtime and restoring routes..." => "正在停止便携实例并恢复路由…",
            "Stopping the portable runtime before switching…" => "正在停止便携实例，随后将切换模式…",
            "Scanning Windows Service Mode state…" => "正在检查 Windows 服务模式状态…",
            "Starting Forward with updated settings..." => "正在使用新设置启动 Forward…",
            "No usable uplink found. Check network connection or run Elevated Check." => "未找到可用的上行网卡。请检查网络连接，或运行管理员检查。",
            _ => {
                if let Some(group) = label.strip_prefix("Switching node in `").and_then(|s| s.strip_suffix("`...")) {
                    return format!("正在切换“{group}”中的节点…");
                }
                if let Some(action) = label.strip_prefix("Retrying `").and_then(|s| s.strip_suffix("`...")) {
                    return format!("正在重试：{action}…");
                }
                if let Some(uplink) = label.strip_prefix("Ready · Uplink: ") {
                    return format!("就绪 · 上行网卡：{uplink}");
                }
                if let Some(n) = label.strip_prefix("Found ").and_then(|s| s.strip_suffix(" usable uplink(s) — select one below.")) {
                    return format!("找到 {n} 个可用的上行接口，请在下方选择。");
                }
                label
            }
        }.to_owned()
    }

    fn confirmation_copy(&self, action: &ConfirmAction, title: &str, desc: &str) -> (String, String) {
        if !self.zh() { return (title.to_owned(), desc.to_owned()); }
        match action {
            ConfirmAction::StopWg => (
                "停止 WireGuard 内网连接？".into(),
                if self.service_mode {
                    "系统会先停止 Forward，再停止 WireGuard。现有内网连接将中断。"
                } else {
                    "现有内网连接将中断。Forward 会继续运行，但会阻止新的内网请求。"
                }.into(),
            ),
            ConfirmAction::ClearCredentials if self.service_mode => (
                "移除服务和凭据？".into(),
                "将移除 Interconn 的 Windows 服务和受保护的凭据，不影响其他目录。".into(),
            ),
            ConfirmAction::ClearCredentials => (
                "清除已保存的凭据？".into(),
                "将停止此便携实例，并清除 data/session.json 中保存的凭据。偏好设置会保留。".into(),
            ),
            ConfirmAction::SwitchToServiceMode => (
                "切换到 Windows 服务模式？".into(),
                "系统会先正常停止当前便携实例，再切换到 Windows 服务模式。".into(),
            ),
            ConfirmAction::Recover if self.service_mode => (
                "恢复服务安装？".into(), "恢复 Windows 服务安装状态。Windows 可能要求管理员授权。".into()
            ),
            ConfirmAction::Recover => {
                let prefix = "Windows may ask for administrator approval to recheck a leftover adapter. Only verified devices can be removed.\n";
                let (prompt, summary) = match desc.strip_prefix(prefix) {
                    Some(raw) => ("复查残留网卡时，Windows 可能要求管理员授权。只会移除已核实归属的设备。\n", raw),
                    None => ("", desc),
                };
                let summary = match summary {
                    "Inspect runtime-state.json for this folder only, stop verified leftover processes or owned capture adapters, and preserve preferences and credentials." =>
                        "只检查当前目录的 runtime-state.json，停止已核实的残留进程或接管网卡，保留偏好设置和凭据。",
                    raw => raw,
                };
                ("恢复此目录的运行状态？".into(), format!("{prompt}{summary}"))
            }
            ConfirmAction::Manual(target) => (
                format!("{} · 风险自负", Self::manual_verb_zh(target)),
                format!("{}\n此操作可能影响其他 VPN，导致断网、流量直连、远程访问中断或数据丢失，还可能需要重新安装或重启。操作不可撤销。请先尝试“全部停止”或在所属应用中停止。下一步需要管理员确认。", target.label),
            ),
        }
    }

    fn manual_verb_zh(target: &ManualTarget) -> &'static str {
        match target.action {
            model::ManualAction::Kill => "强制结束",
            model::ManualAction::Remove => "强制移除",
        }
    }

    fn details_text(&self) -> &str {
        self.banner.as_ref().map_or("", |(_, _, body)| body)
    }

    fn view_dirty_bar(&self, p: Palette) -> Element<'_, Message> {
        container(
            row![
                text(self.tr("You have unapplied configuration changes.", "有未应用的设置更改。"))
                    .size(13)
                    .color(p.text_primary),
                horizontal_space(),
                motion::control(p, text(self.tr("Discard", "放弃更改")).size(13))
                    .padding(Padding::from([7, 14]))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::DiscardSettings),
                motion::control(p, text(self.tr("Apply Settings", "应用设置")).size(13))
                    .padding(Padding::from([7, 16]))
                    .primary().style(theme::primary_btn(p))
                    .on_press(Message::ApplySettings),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding(Padding::from([10, 16]))
        .style(theme::banner_container(p, BannerKind::Info))
        .into()
    }

    // -------------------------------------------------------------------------
    // ONBOARDING (Guided 2-Step Happy Path)
    // -------------------------------------------------------------------------
    fn view_onboarding(&self, p: Palette) -> Element<'_, Message> {
        let mut content = column![].spacing(16).max_width(580);

        if let Some(banner) = self.view_dynamic_banners(p) {
            content = content.push(banner);
        }

        let heading = column![
            text(if self.connected_preview {
                self.tr("Ready to Start Interconn", "准备启动 Interconn")
            } else {
                self.tr("Connect to Your Server", "连接到服务器")
            })
            .size(22)
            .font(font_ui(Weight::Bold)),
            text(if self.connected_preview {
                self.tr("Review detected topology and defaults, then launch with one click.", "请确认检测到的网络环境和默认设置，然后启动。")
            } else {
                self.tr("Paste an interconn:// link or enter your server URL and device token (shared by Forward and WireGuard).", "粘贴 interconn:// 链接，或输入服务器地址和设备令牌。Forward 与 WireGuard 共用此令牌。")
            })
            .size(13)
            .color(p.text_secondary),
        ]
        .spacing(4);

        // Silent preflight status chip
        let preflight_row = container(
            row![
                container(Space::new(8, 8)).style(theme::status_dot(
                    if self.candidates.is_empty() {
                        p.warning
                    } else {
                        p.success
                    }
                )),
                text(self.operation_label(&self.preflight_summary))
                    .size(12)
                    .color(p.text_secondary)
                    .width(Length::Fill),
                motion::control(p, text(self.tr("Rescan", "重新扫描")).size(12))
                    .padding(Padding::from([4, 10]))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::RescanUplinks),
                motion::control(p, text(self.tr("Elevated Check", "管理员检查")).size(12))
                    .padding(Padding::from([4, 10]))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::ElevatedCheck),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding(Padding::from([10, 14]))
        .style(theme::card_container(p));

        let step_card: Element<'_, Message> = if !self.connected_preview {
            let mut card_col = column![
                column![
                    text(self.tr("Server URL or Connection String", "服务器地址或连接字符串")).size(13).color(p.text_primary),
                    text_input(self.tr("interconn://... or https://your-server.example", "interconn://… 或 https://your-server.example"), &self.api_input)
                        .on_input(Message::ApiChanged)
                        .padding(10)
                        .style(theme::input_style(p)),
                ]
                .spacing(6),
                column![
                    text(self.tr("Device Token", "设备令牌")).size(13).color(p.text_primary),
                    row![
                        text_input(self.tr("Leave blank when using an interconn:// link", "使用 interconn:// 链接时请留空"), &self.token_input)
                            .secure(!self.show_token)
                            .on_input(Message::TokenChanged)
                            .padding(10)
                            .style(theme::input_style(p))
                            .width(Length::Fill),
                        motion::control(p, text(if self.show_token { self.tr("Hide", "隐藏") } else { self.tr("Show", "显示") }).size(12))
                            .padding(Padding::from([10, 12]))
                            .style(theme::secondary_btn(p))
                            .on_press(Message::ToggleShowToken),
                    ]
                    .spacing(8),
                ]
                .spacing(6),
            ]
            .spacing(14);

            if self.candidates.len() > 1
                || self.candidates.first().is_some_and(|c| c.manual)
            {
                card_col = card_col.push(
                    column![
                        text(self.tr("Network Uplink", "上行网卡")).size(13).color(p.text_primary),
                        pick_list(
                            self.candidates.clone(),
                            self.selected_uplink.clone(),
                            Message::UplinkSelected,
                        )
                        .placeholder(self.tr("Select uplink adapter...", "请选择上行网卡…"))
                        .text_shaping(iced::widget::text::Shaping::Advanced)
                        .width(Length::Fill)
                        .padding(9)
                        .style(theme::pick_style(p)),
                    ]
                    .spacing(6),
                );
            }

            if self.service_mode {
                card_col = card_col.push(
                    checkbox(self.tr("Adopt previously registered Windows services", "接管已注册的 Windows 服务"), self.adopt_legacy).style(theme::check(p))
                    .text_shaping(iced::widget::text::Shaping::Advanced)
                        .on_toggle(Message::AdoptLegacyToggled)
                        .size(16)
                        .text_size(13),
                );
            }

            let mut footer = row![].spacing(10).align_y(Alignment::Center);
            if self.installed {
                footer = footer.push(
                    motion::control(p, text(self.tr("Cancel", "取消")).size(13))
                        .padding(Padding::from([9, 16]))
                        .style(theme::secondary_btn(p))
                        .on_press(Message::CancelCredentialsEdit),
                );
            }
            footer = footer.push(horizontal_space());
            let mut connect_btn = motion::control(p, text(self.tr("Connect & Verify ->", "连接并验证 →")).size(13))
                .padding(Padding::from([10, 20]))
                .primary().style(theme::primary_btn(p));
            if self.busy_label.is_none() && !self.api_input.trim().is_empty() {
                connect_btn = connect_btn.on_press(Message::ConnectClicked);
            }
            footer = footer.push(connect_btn);
            card_col = card_col.push(footer);

            container(card_col)
                .width(Length::Fill)
                .padding(22)
                .style(theme::card_container(p))
                .into()
        } else {
            // Step 2: Clean Ready-to-Start Summary Card
            let summary_card = column![
                row![
                    text(self.tr("Device", "设备")).size(13).color(p.text_secondary).width(Length::Fixed(130.0)),
                    text(&self.device_name).size(13).font(font_ui(Weight::Semibold)),
                ]
                .align_y(Alignment::Center),
                row![
                    text("WireGuard").size(13).color(p.text_secondary).width(Length::Fixed(130.0)),
                    text(if self.wg_configured {
                        self.tr("Configured — starts automatically with shared token", "已配置，将使用共用令牌自动启动")
                    } else {
                        self.tr("Not applicable · no tunnel assigned", "不适用 · 此设备未分配隧道")
                    })
                    .size(13),
                ]
                .align_y(Alignment::Center),
                row![
                    text(self.tr("Profile", "配置方案")).size(13).color(p.text_secondary).width(Length::Fixed(130.0)),
                    pick_list(
                        self.available_profiles.clone(),
                        Some(self.selected_profile.clone()),
                        Message::ProfileSelected,
                    )
                    .text_shaping(iced::widget::text::Shaping::Advanced)
                    .width(Length::Fill)
                    .padding(8)
                    .style(theme::pick_style(p)),
                ]
                .align_y(Alignment::Center),
                row![
                    text(self.tr("Uplink", "上行网卡")).size(13).color(p.text_secondary).width(Length::Fixed(130.0)),
                    pick_list(
                        self.candidates.clone(),
                        self.selected_uplink.clone(),
                        Message::UplinkSelected,
                    )
                    .placeholder(self.tr("Select uplink...", "请选择上行网卡…"))
                    .text_shaping(iced::widget::text::Shaping::Advanced)
                    .width(Length::Fill)
                    .padding(8)
                    .style(theme::pick_style(p)),
                ]
                .align_y(Alignment::Center),
                row![
                    text(self.tr("System Capture", "系统接管")).size(13).color(p.text_secondary).width(Length::Fixed(130.0)),
                    column![
                        checkbox(self.tr("Enable TUN system-wide capture (requires UAC)", "启用 TUN 接管系统流量（需管理员授权）"), self.tun_capture).style(theme::check(p))
                    .text_shaping(iced::widget::text::Shaping::Advanced)
                            .on_toggle(Message::TunToggled)
                            .size(16)
                            .text_size(13),
                        text(self.tr("Local HTTP/SOCKS5 proxy on 127.0.0.1:10808 stays active in both modes.", "无论是否接管，本地 HTTP/SOCKS5 代理均监听 127.0.0.1:10808。"))
                            .size(11)
                            .color(p.text_muted),
                    ]
                    .spacing(3),
                ]
                .align_y(Alignment::Start),
                Space::with_height(6),
                row![
                    motion::control(p, text(self.tr("<- Back", "← 返回")).size(13))
                        .padding(Padding::from([9, 16]))
                        .style(theme::secondary_btn(p))
                        .on_press(Message::ChangeCredentialsClicked),
                    horizontal_space(),
                    {
                        let mut start_btn = motion::control(p, text(self.tr("Start Interconn", "启动 Interconn")).size(14))
                            .padding(Padding::from([10, 24]))
                            .primary().style(theme::primary_btn(p));
                        if self.busy_label.is_none() && self.selected_uplink.is_some() {
                            start_btn = start_btn.on_press(Message::StartPrimary(Launch::Latest));
                        }
                        start_btn
                    }
                ]
                .align_y(Alignment::Center),
            ]
            .spacing(12);

            container(summary_card)
                .width(Length::Fill)
                .padding(22)
                .style(theme::card_container(p))
                .into()
        };

        content = content.push(heading).push(preflight_row).push(step_card);

        if !self.warnings.is_empty() {
            let warn_text = self.warnings.join("\n");
            content = content.push(
                container(text(warn_text).size(12).color(p.text_secondary))
                    .width(Length::Fill)
                    .padding(Padding::from([10, 14]))
                    .style(theme::banner_container(p, BannerKind::Info)),
            );
        }

        container(
            scrollable(
                container(content)
                    .width(Length::Fill)
                    .center_x(Length::Fill)
                    .padding(Padding::from([36, 24])),
            )
            .direction(theme::overlay_v_direction())
            .style(theme::overlay_scrollable(p)),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::canvas_container(p))
        .into()
    }

    // -------------------------------------------------------------------------
    // PAGE 1: DASHBOARD (Clean Happy Path Control Center)
    // -------------------------------------------------------------------------

    fn view_dashboard(&self, p: Palette) -> Element<'_, Message> {
        iced::widget::responsive(move |size| {
            theme::with_language(p.zh, || self.dashboard_body(p, size))
        }).into()
    }

    fn dashboard_body(&self, p: Palette, size: Size) -> Element<'_, Message> {
        let uncertain = matches!(self.forward_state, ForwardState::Unknown | ForwardState::Checking);
        let dual = !uncertain && matches!(self.tunnel, model::Tunnel::Running | model::Tunnel::Stopped);
        let gap = p.skin.map_or(12., |s| s.gap);
        let roles = self.component_cards(p, gap, dual, uncertain, size.width);

        let uplink_short = self
            .selected_uplink
            .as_ref()
            .map(UplinkCandidate::compact_label)
            .unwrap_or_else(|| self.tr("Not selected", "未选择").into());

        let interval = validate_refresh_interval_input(&self.refresh_interval)
            .map(|secs| match secs {
                _ if !self.zh() => format_interval_short(secs),
                0 => "手动".into(),
                n if n % 3600 == 0 => format!("{} 小时", n / 3600),
                n if n % 60 == 0 => format!("{} 分钟", n / 60),
                n => format!("{n} 秒"),
            })
            .unwrap_or_else(|_| self.tr("Invalid interval", "间隔无效").into());
        let show_stop_all = self.forward_running && self.wg_running && !uncertain;
        let proxy = format!("{}:{}", self.active_listen_addr, self.active_port);
        let wide = size.width >= (if show_stop_all { 864. } else { 776. })
            + proxy.len().saturating_sub(16) as f32 * 8.;
        let mut quick = row![
            text(self.tr("Profile", "配置方案")).size(13).font(font_ui(Weight::Medium))
                .color(p.text_secondary),
            pick_list(
                self.available_profiles.clone(),
                Some(self.selected_profile.clone()),
                Message::ProfileSelected,
            )
            .font(theme::latin(Weight::Medium))
            .text_shaping(iced::widget::text::Shaping::Advanced)
            .padding([6, 10])
            .text_size(13)
            .style(theme::pick_style(p)),
        ].spacing(12).align_y(Alignment::Center);
        if wide {
            quick = quick.push(container(Space::new(1, 16)).style(theme::divider_line(p)));
        } else {
            quick = quick.push(horizontal_space());
        }
        quick = quick.push(
            checkbox(self.tr("TUN capture", "TUN 接管"), self.tun_capture)
                .style(theme::check(p))
                .font(font_ui(Weight::Medium))
                .text_shaping(iced::widget::text::Shaping::Advanced)
                .on_toggle(Message::TunToggled)
                .size(16)
                .text_size(13)
        );
        if show_stop_all {
            quick = quick.push(
                motion::control(p, text(self.tr("Stop all", "全部停止")).size(13).font(font_ui(Weight::Medium)))
                    .padding([6, 12])
                    .style(theme::danger_btn(p, false))
                    .on_press_maybe(self.busy_label.is_none().then_some(Message::StopAll)),
            );
        }
        let details = format!(
            "{}: {}\n{}: {}   ·   {}",
            self.tr("Uplink", "上行网卡"),
            uplink_short,
            self.tr("Auto-refresh", "刷新间隔"),
            interval,
            if self.zh() {
                match self.refresh_route {
                    RefreshRouteChoice::Uplink => "上行网卡（绕过 TUN）",
                    RefreshRouteChoice::System => "系统路由（经 TUN）",
                    RefreshRouteChoice::Current => "当前配置",
                    RefreshRouteChoice::CurrentThenDirect => "当前配置 → 直连",
                }
            } else {
                self.refresh_route.short_label()
            }
        );
        let network = iced::widget::tooltip(
            telemetry::link(p, "Network settings", NavPage::Settings),
            text(details).size(13),
            iced::widget::tooltip::Position::Bottom,
        ).style(theme::card_container(p)).gap(4).padding(10).snap_within_viewport(true);
        let mut address = row![
            text(self.tr("Proxy", "代理")).size(13).color(p.text_secondary),
            text(proxy).size(13).font(theme::latin(Weight::Semibold)),
            motion::control(
                p, text(self.tr("Copy URL", "复制地址")).size(12).font(font_ui(Weight::Medium))
                    .wrapping(iced::widget::text::Wrapping::None)
            )
            .padding([5, 10])
            .style(theme::secondary_btn(p))
            .on_press(Message::CopyProxyUrl)
        ].spacing(10).align_y(Alignment::Center);
        if !wide {
            address = address.push(horizontal_space());
        }
        address = address.push(network);
        let mut settings = if wide {
            column![quick.push(horizontal_space()).push(address)]
        } else {
            column![quick, container(Space::new(Length::Fill, 1)).style(theme::divider_line(p)), address]
        }.spacing(9);
        if !dual {
            settings = settings.push(self.tunnel_line(p));
        }
        let quick_card = container(settings)
            .width(Length::Fill)
            .padding([10, if wide { 21 } else { 14 }])
            .style(theme::card_container(p));
        let mut fixed = column![].spacing(gap);
        let mut flow = column![].spacing(gap);
        // Expanded diagnostics may leave too little room for a pinned header.
        if size.height >= 300. {
            fixed = fixed.push(roles);
        } else {
            flow = flow.push(roles);
        }
        flow = flow.push(quick_card).padding(Padding {
            bottom: 16.,
            ..Padding::ZERO
        });
        if self.forward_running && !uncertain {
            flow = flow
                .push(self.traffic_card(p, true))
                .push(self.selectors_card(p));
        } else {
            let hint = if uncertain {
                self.tr("Waiting for Forward status.", "正在确认 Forward 状态。")
            } else if self.tunnel == model::Tunnel::Stopped {
                self.tr("Forward starts WireGuard first. Use the right card for the tunnel alone.", "启动 Forward 时会先启动 WireGuard。只需隧道时，请在右侧启动。")
            } else if self.cache_saved_ms.is_some() {
                self.tr("Choose a source, then start Forward.", "选择启动来源后，点击启动。")
            } else {
                self.tr("Start Forward to see live traffic and active selectors.", "启动 Forward 后可查看实时流量和当前选择组。")
            };
            flow = flow.push(
                row![
                    container(Space::new(5, 5)).style(theme::solid(p.text_secondary)),
                    text(hint).size(13).color(p.text_secondary)
                ].spacing(8).align_y(Alignment::Center)
            );
        }
        fixed.push(
            scrollable(flow)
                .height(Length::Fill)
                .direction(theme::overlay_v_direction())
                .style(theme::overlay_scrollable(p))
        ).height(Length::Fill).into()
    }

    // -------------------------------------------------------------------------
    // PAGE 2: PROXIES (sing-box / Clash Card Grid)
    // -------------------------------------------------------------------------
    fn view_proxies(&self, p: Palette) -> Element<'_, Message> {
        let header = row![
            horizontal_space(),
            text_input(self.tr("Search nodes...", "搜索节点…"), &self.proxy_search)
                .on_input(Message::ProxySearchChanged)
                .padding(8)
                .width(Length::Fixed(240.0))
                .style(theme::input_style(p)),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let Some(ref nodes) = self.nodes else {
            return column![
                header,
                container(
                    text(if self.forward_running {
                        self.tr("Fetching selector groups from Forward...", "正在从 Forward 读取选择组…")
                    } else {
                        self.tr("Forward is stopped. Start Interconn on the Dashboard to manage nodes.", "Forward 已停止。请到概览页启动 Interconn，再管理代理节点。")
                    })
                    .size(13)
                    .color(p.text_secondary),
                )
                .width(Length::Fill)
                .padding(24)
                .style(theme::card_container(p)),
            ]
            .spacing(14)
            .into();
        };

        // Group selector pills
        let mut group_pills = Row::new().spacing(8);
        for (gname, group) in nodes.ordered() {
            let active = *gname == self.selected_group;
            group_pills = group_pills.push(
                motion::control(p, text(if self.zh() && !group.referenced {
                    format!("{gname} · 未引用")
                } else {
                    group.label(gname)
                }).size(13))
                    .padding(Padding::from([6, 14]))
                    .style(theme::filter_pill_btn(p, active))
                    .on_press(Message::SelectProxyGroup(gname.clone())),
            );
        }

        let mut body = column![
            header,
            scrollable(group_pills)
                .direction(theme::overlay_h_direction())
                .style(theme::overlay_scrollable(p))
        ]
            .spacing(12);

        if let Some(group) = nodes.groups.get(&self.selected_group) {
            let current_path = nodes.resolve_label(&group.selected);
            body = body.push(
                container(
                    row![
                        text(if group.referenced {
                            self.tr("Selected Path", "当前路径")
                        } else {
                            self.tr("Preselected · no route uses this group", "已预选 · 暂无路由使用此组")
                        })
                        .size(12)
                        .color(p.text_secondary),
                        text(format!("{} -> {}", self.selected_group, current_path))
                            .size(13)
                            .color(p.primary)
                            .font(font_ui(Weight::Semibold)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding(Padding::from([10, 14]))
                .style(theme::card_container(p)),
            );

            let q = self.proxy_search.trim().to_ascii_lowercase();
            let filtered: Vec<&Value> = group
                .members
                .iter()
                .filter(|m| {
                    if q.is_empty() {
                        return true;
                    }
                    let (t, sub) = nodes.leaf_title(m);
                    t.to_ascii_lowercase().contains(&q)
                        || sub.is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                })
                .collect();

            let row_count = filtered.len().div_ceil(2);
            let range = self.proxy_viewport.range(row_count, PROXY_ROW);
            let mut grid = Column::new().spacing(PROXY_ROW_GAP).width(Length::Fill);
            for row_idx in range.clone() {
                let start = row_idx * 2;
                let end = (start + 2).min(filtered.len());
                let chunk = &filtered[start..end];
                let mut r = Row::new().spacing(10).width(Length::Fill);
                for &m in chunk {
                    let is_selected = *m == group.selected;
                    let (mut title, sub) = nodes.leaf_title(m);
                    if self.zh() && sub.is_some() {
                        if let Some(name) = m["group"].as_str() {
                            title = format!("选择组：{name}");
                        }
                    }
                    let mut card_inner = column![row![
                        text(truncate_display(&title, 34))
                            .size(13)
                            .wrapping(iced::widget::text::Wrapping::None)
                            .font(font_ui(if is_selected {
                                Weight::Semibold
                            } else {
                                Weight::Normal
                            }))
                            .width(Length::Fill),
                        text(if is_selected { self.tr("Active", "已选中") } else { "" })
                            .size(11)
                            .wrapping(iced::widget::text::Wrapping::None)
                            .color(p.primary),
                    ]
                    .align_y(Alignment::Center)]
                    .spacing(4);
                    if let Some(s) = sub {
                        card_inner = card_inner.push(
                            text(truncate_display(&s, 42))
                                .size(11)
                                .wrapping(iced::widget::text::Wrapping::None)
                                .color(p.text_muted),
                        );
                    }
                    let btn = motion::control(p, card_inner)
                        .width(Length::Fill)
                        .height(Length::Fixed(PROXY_CARD_HEIGHT))
                        .padding(14)
                        .style(theme::node_card_btn(p, is_selected))
                        .on_press(Message::SelectProxyMember(
                            self.selected_group.clone(),
                            m.clone(),
                        ));
                    r = r.push(btn);
                }
                if chunk.len() == 1 {
                    r = r.push(Space::with_width(Length::Fill));
                }
                grid = grid.push(r);
            }

            let content = virtual_list(
                range.start as f32 * PROXY_ROW,
                grid.into(),
                (row_count - range.end) as f32 * PROXY_ROW + 14.0,
            );
            body = body.push(
                scrollable(content)
                    .height(Length::Fill)
                    .direction(theme::overlay_v_direction())
                    .style(theme::overlay_scrollable(p))
                    .id(scrollable::Id::new(PROXY_LIST))
                    .on_scroll(|v| {
                        Message::ViewportChanged(
                            ListKind::Proxies,
                            v.absolute_offset().y,
                            v.bounds().height,
                        )
                    }),
            );
        }

        body.height(Length::Fill).into()
    }

    // -------------------------------------------------------------------------
    // PAGE 3: TRAFFIC & CONNECTIONS
    // -------------------------------------------------------------------------
    fn view_traffic(&self, p: Palette) -> Element<'_, Message> {
        let header = row![
            text(format!(
                "{} {} / {} {}   ·   {} {}   /   {} {}",
                self.traffic.active_connections, self.tr("active", "活跃"),
                self.traffic.total_connections, self.tr("total", "总计"),
                format_bytes(self.traffic.download_bytes), self.tr("down", "下载"),
                format_bytes(self.traffic.upload_bytes), self.tr("up", "上传")
            )).size(13).width(Length::Fill),
            text_input(self.tr("Filter host, route, or process...", "筛选目标、路由或进程…"), &self.traffic_search)
                .on_input(Message::TrafficSearchChanged)
                .padding(8)
                .width(Length::Fixed(240.0))
                .style(theme::input_style(p)),
        ]
        .align_y(Alignment::Center);

        let chart_card = self.traffic_card(p, false);

        let filter_row = row![
            motion::control(p, text(self.tr("All", "全部")).size(12))
                .padding(Padding::from([5, 12]))
                .style(theme::filter_pill_btn(p, self.traffic_filter == TrafficFilter::All))
                .on_press(Message::TrafficFilterChanged(TrafficFilter::All)),
            motion::control(p, text(self.tr("Active", "活跃")).size(12))
                .padding(Padding::from([5, 12]))
                .style(theme::filter_pill_btn(p, self.traffic_filter == TrafficFilter::Active))
                .on_press(Message::TrafficFilterChanged(TrafficFilter::Active)),
            motion::control(p, text(self.tr("Closed", "已关闭")).size(12))
                .padding(Padding::from([5, 12]))
                .style(theme::filter_pill_btn(p, self.traffic_filter == TrafficFilter::Closed))
                .on_press(Message::TrafficFilterChanged(TrafficFilter::Closed)),
        ]
        .spacing(8);

        let mut table = Column::new().spacing(4);
        table = table.push(
            row![
                text(self.tr("State", "状态")).size(11).color(p.text_muted).width(Length::Fixed(50.0)),
                text(self.tr("Process", "进程")).size(11).color(p.text_muted).width(Length::FillPortion(2)),
                text(self.tr("Destination", "目标地址")).size(11).color(p.text_muted).width(Length::FillPortion(4)),
                text(self.tr("Route", "路由")).size(11).color(p.text_muted).width(Length::FillPortion(3)),
                text(self.tr("In", "入站")).size(11).color(p.text_muted).width(Length::Fixed(52.0)),
                text(self.tr("Down / Up", "下载 / 上传")).size(11).color(p.text_muted).width(Length::Fixed(116.0)),
                text(self.tr("Time", "时长")).size(11).color(p.text_muted).width(Length::Fixed(50.0)),
            ]
            .spacing(6)
            .padding(Padding::from([4, 8])),
        );
        table = table.push(
            container(Space::with_height(1))
                .width(Length::Fill)
                .style(theme::divider_line(p)),
        );

        let filtered = &self.traffic_rows;
        let range = self.traffic_viewport.range(filtered.len(), CONNECTION_ROW);
        let mono = self.mono_font;
        let dark = self.dark_mode;
        let mut chunks_col = Column::new().width(Length::Fill);
        if filtered.is_empty() {
            chunks_col = chunks_col.push(
                container(
                    text(self.tr("No connections recorded yet. Traffic through HTTP/SOCKS5 or TUN appears here live.", "暂无连接记录。通过 HTTP、SOCKS5 或 TUN 的连接会实时显示在这里。"))
                        .size(12)
                        .color(p.text_muted),
                )
                .padding(16),
            );
        } else {
            for chunk_start in (range.start..range.end).step_by(LIST_CHUNK) {
                let chunk_end = (chunk_start + LIST_CHUNK).min(range.end);
                let items: Vec<_> = filtered[chunk_start..chunk_end]
                    .iter()
                    .map(|(index, route_label)| (&self.traffic.connections[*index], route_label.as_str()))
                    .collect();
                let chunk_view = lazy(
                    (chunk_start, items, mono.key(), (dark, p.zh)),
                    move |(_, entries, _, _)| -> Element<'static, Message> {
                        let font = mono.font();
                        let mut col = Column::new().width(Length::Fill);
                        for (c, route_label) in entries {
                            let st_color = match c.state.as_str() {
                                "active" => p.success,
                                "error" => p.danger,
                                _ => p.text_muted,
                            };
                            let in_color = if c.inbound.starts_with("tun") {
                                p.info_log
                            } else {
                                p.text_secondary
                            };
                            let (proc_display, proc_color, proc_full) = match c.process.as_deref() {
                                Some(name) => (truncate_display(name, 16), p.text_primary, name),
                                None => (crate::i18n::pick(p.zh, "null", "未知").to_owned(), p.text_muted, "null"),
                            };
                            let copy_line = format!(
                                "{} {} process={} dest={} route={} down={} up={} time={}",
                                c.state,
                                c.inbound,
                                proc_full,
                                c.dest,
                                route_label,
                                format_bytes(c.down),
                                format_bytes(c.up),
                                format_duration_ms(c.elapsed_ms),
                            );
                            let state = match (p.zh, c.state.as_str()) {
                                (true, "active") => "活跃",
                                (true, "closed") => "已关闭",
                                (true, "error") => "错误",
                                (_, other) => other,
                            };
                            let shown_route = match (p.zh, c.route.as_str()) {
                                (true, "direct") => "直连",
                                (true, "reject") => "已拦截",
                                _ => *route_label,
                            };
                            let row_view = row![
                                text(state.to_owned())
                                    .size(11)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .color(st_color)
                                    .width(Length::Fixed(50.0)),
                                text(proc_display)
                                    .size(11.5)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .color(proc_color)
                                    .width(Length::FillPortion(2)),
                                text(truncate_display(&c.dest, 34))
                                    .size(11.5)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .font(font)
                                    .width(Length::FillPortion(4)),
                                text(truncate_display(shown_route, 22))
                                    .size(11.5)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .color(p.primary)
                                    .width(Length::FillPortion(3)),
                                text(if p.zh && c.inbound == "proxy" {
                                    "代理".to_owned()
                                } else {
                                    c.inbound.clone()
                                })
                                    .size(11)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .color(in_color)
                                    .width(Length::Fixed(52.0)),
                                text(format!(
                                    "{} / {}",
                                    format_bytes(c.down),
                                    format_bytes(c.up)
                                ))
                                .size(11)
                                .wrapping(iced::widget::text::Wrapping::None)
                                .font(font)
                                .width(Length::Fixed(116.0)),
                                text(format_duration_ms(c.elapsed_ms))
                                    .size(11)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .font(font)
                                    .color(p.text_secondary)
                                    .width(Length::Fixed(50.0)),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center);
                            col = col.push(
                                button(row_view)
                                    .width(Length::Fill)
                                    .height(Length::Fixed(CONNECTION_ROW))
                                    .padding(Padding::from([5, 8]))
                                    .style(theme::log_row_btn(p))
                                    .on_press(Message::CopyConnection(copy_line)),
                            );
                        }
                        col.into()
                    },
                );
                chunks_col = chunks_col.push(chunk_view);
            }
        }
        let rows = virtual_list(
            range.start as f32 * CONNECTION_ROW,
            chunks_col.into(),
            (filtered.len() - range.end) as f32 * CONNECTION_ROW + 10.0,
        );

        let table_card = container(table.push(scrollable(rows).height(Length::Fill)
            .direction(theme::overlay_v_direction())
            .style(theme::overlay_scrollable(p))
            .id(scrollable::Id::new(TRAFFIC_LIST))
            .on_scroll(|v| Message::ViewportChanged(ListKind::Traffic, v.absolute_offset().y, v.bounds().height))))
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(10)
            .style(theme::card_container(p));

        column![header, chart_card, filter_row, table_card]
            .spacing(12)
            .height(Length::Fill)
            .into()
    }

    // -------------------------------------------------------------------------
    // PAGE 4: LOGS (sing-box Style Clean Searchable Colored Log Card)
    // -------------------------------------------------------------------------
    fn view_logs(&self, p: Palette) -> Element<'_, Message> {
        let header = row![
            horizontal_space(),
            motion::control(p, text(if self.log_paused { self.tr("Resume", "继续") } else { self.tr("Pause", "暂停") }).size(12))
                .padding(Padding::from([6, 12]))
                .style(theme::secondary_btn(p))
                .on_press(Message::ToggleLogPause),
            motion::control(p, text(self.tr("Copy", "复制")).size(12))
                .padding(Padding::from([6, 12]))
                .style(theme::secondary_btn(p))
                .on_press(Message::CopyAllLogs),
            motion::control(p, text(self.tr("Clear", "清空")).size(12))
                .padding(Padding::from([6, 12]))
                .style(theme::secondary_btn(p))
                .on_press(Message::ClearLogs),
            motion::control(p, text(self.tr("Export Diagnostics", "导出诊断")).size(12))
                .padding(Padding::from([6, 12]))
                .style(theme::secondary_btn(p))
                .on_press(Message::ExportDiagnostics),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut level_pills = Row::new().spacing(6);
        for lvl in LogLevel::ALL {
            let label = if self.zh() {
                match lvl {
                    LogLevel::Trace => "跟踪",
                    LogLevel::Debug => "调试",
                    LogLevel::Info => "信息",
                    LogLevel::Warn => "警告",
                    LogLevel::Error => "错误",
                    LogLevel::Off => "关闭",
                }
            } else {
                lvl.label()
            };
            level_pills = level_pills.push(
                motion::control(p, text(label).size(12))
                    .padding(Padding::from([5, 11]))
                    .style(theme::filter_pill_btn(p, self.log_level == lvl))
                    .on_press(Message::LogLevelChanged(lvl)),
            );
        }

        let toolbar = row![
            text_input(self.tr("Search logs...", "搜索日志…"), &self.log_search)
                .on_input(Message::LogSearchChanged)
                .padding(8)
                .width(Length::Fill)
                .style(theme::input_style(p)),
            level_pills,
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let filtered = &self.log_rows;
        let range = self.log_viewport.range(filtered.len(), LOG_ROW);
        let mono = self.mono_font;
        let dark = self.dark_mode;
        let mut chunks_col = Column::new().width(Length::Fill);
        if filtered.is_empty() {
            chunks_col = chunks_col.push(
                container(
                    text(self.tr("No log entries match the current level and search filter. (Click any log line to copy it.)", "没有符合当前级别和搜索条件的日志。点击任意日志行即可复制。"))
                        .size(12)
                        .color(p.text_muted),
                )
                .padding(16),
            );
        } else {
            for chunk_start in (range.start..range.end).step_by(LIST_CHUNK) {
                let chunk_end = (chunk_start + LIST_CHUNK).min(range.end);
                let visible: Vec<_> = filtered[chunk_start..chunk_end]
                    .iter()
                    .map(|&index| &self.logs[index])
                    .collect();
                let chunk_view = lazy(
                    (chunk_start, visible, mono.key(), dark),
                    move |(_, entries, _, _)| -> Element<'static, Message> {
                        let font = mono.font();
                        let mut column = Column::new().width(Length::Fill);
                        for entry in entries {
                            let lvl_color = match entry.level {
                                LogLevel::Error => p.danger,
                                LogLevel::Warn => p.warning,
                                LogLevel::Info => p.info_log,
                                LogLevel::Debug => p.primary,
                                LogLevel::Trace | LogLevel::Off => p.text_muted,
                            };
                            let row_view = row![
                                text(entry.time_hms.clone())
                                    .size(11.5)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .font(font)
                                    .color(p.text_muted),
                                text(entry.level_text.clone())
                                    .size(11.5)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .font(font)
                                    .color(lvl_color),
                                text(entry.component_text.clone())
                                    .size(11.5)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .font(font)
                                    .color(p.text_secondary),
                                text(truncate_display(&entry.body_text, 160))
                                    .size(12)
                                    .wrapping(iced::widget::text::Wrapping::None)
                                    .font(font)
                                    .color(p.text_primary)
                                    .width(Length::Fill),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Start);
                            column = column.push(
                                button(row_view)
                                    .width(Length::Fill)
                                    .padding(Padding::from([3, 8]))
                                    .style(theme::log_row_btn(p))
                                    .height(Length::Fixed(LOG_ROW))
                                    .on_press(Message::CopySingleLog(entry.formatted_line())),
                            );
                        }
                        column.into()
                    },
                );
                chunks_col = chunks_col.push(chunk_view);
            }
        }

        let content = virtual_list(
            range.start as f32 * LOG_ROW,
            chunks_col.into(),
            (filtered.len() - range.end) as f32 * LOG_ROW + 10.0,
        );
        let log_card = container(scrollable(content).height(Length::Fill)
            .direction(theme::overlay_v_direction())
            .style(theme::overlay_scrollable(p))
            .id(scrollable::Id::new(LOG_LIST))
            .on_scroll(|v| Message::ViewportChanged(ListKind::Logs, v.absolute_offset().y, v.bounds().height)))
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(10)
            .style(theme::card_container(p));

        let mut logs = column![header, toolbar];
        if self.log_level == LogLevel::Trace && !self.service_mode {
            logs = logs.push(text(self.tr("Trace saves DNS names and IPs to broker.jsonl, even while paused. Switch to Debug to stop.", "跟踪级别会将 DNS 域名和 IP 地址写入 broker.jsonl，暂停显示也会继续记录。切换到调试级别可停止记录。")).size(12).color(p.text_muted));
        }
        logs.push(log_card)
            .spacing(12)
            .height(Length::Fill)
            .into()
    }

}

fn summarize(body: &str) -> String {
    let first = body.lines().find(|line| !line.trim().is_empty()).unwrap_or("No reason reported");
    let mut text = first.trim().chars().take(160).collect::<String>();
    if first.trim().chars().count() > 160 { text.push('…'); }
    text
}

/// Spacer-padded virtual list. `Lazy` reports a `Shrink` width hint, so the
/// column must claim the full width itself or `Fill` rows inside collapse to 0.
fn virtual_list<'a, M: 'a, T: 'a, R: iced::advanced::Renderer + 'a>(
    above: f32,
    body: Element<'a, M, T, R>,
    below: f32,
) -> iced::widget::Column<'a, M, T, R> {
    iced::widget::Column::new()
        .width(Length::Fill)
        .push(Space::with_height(above))
        .push(body)
        .push(Space::with_height(below))
}

#[cfg(test)]
#[test]
fn viewport_bounds_materialized_rows_and_handles_filtered_tail() {
    let viewport = ListViewport { y: 2600.0, height: 520.0 };
    // Row 100..120 falls in chunks 6..7 -> materialized chunks 5..9 (80..144).
    assert_eq!(viewport.range(500, 26.0), 80..144);
    // Small scrolls inside the same chunk keep the exact same materialized window.
    let nudged = ListViewport { y: 2652.0, height: 520.0 };
    assert_eq!(nudged.range(500, 26.0), 80..144);
    assert_eq!(viewport.range(5, 26.0), 0..5);
    assert_eq!(viewport.range(0, 26.0), 0..0);
    assert_eq!(summarize("exit_code=2\nlong trace"), "exit_code=2");
}

// Task construction can run on the GUI thread, outside the Tokio runtime.
async fn run_blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, tokio::task::JoinError> {
    tokio::task::spawn_blocking(work).await
}

fn parse_backend_exe() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--ui" {
        return PathBuf::from(&args[2]);
    }
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let parent = dir.parent().unwrap_or(dir);
            let candidate = parent.join("interconn-client.exe");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("interconn-client.exe")
}

static ACTIVE_RENDERER: OnceLock<(String, String)> = OnceLock::new();
static LOGGER: OnceLock<GuiLogger> = OnceLock::new();

struct GuiLogger {
    exe: PathBuf,
    configured: &'static str,
}

fn parse_wgpu_adapter_info(msg: &str) -> Option<(String, String)> {
    if !msg.contains("AdapterInfo") {
        return None;
    }
    let name_start = msg.find("name: \"")? + "name: \"".len();
    let rest = &msg[name_start..];
    let mut name = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            name.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            break;
        } else {
            name.push(ch);
        }
    }
    let backend_start = msg.find("backend: ")? + "backend: ".len();
    let backend: String = msg[backend_start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if name.is_empty() || backend.is_empty() {
        return None;
    }
    Some((backend, name))
}

impl log::Log for GuiLogger {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        let t = meta.target();
        (meta.level() == log::Level::Info && t == "iced_wgpu::window::compositor")
            || (meta.level() <= log::Level::Warn
                && (t.starts_with("iced_wgpu")
                    || t.starts_with("iced_renderer")
                    || t.starts_with("iced_winit")
                    || t.starts_with("wgpu")))
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let msg = record.args().to_string();
        if record.target() == "iced_wgpu::window::compositor" {
            if let Some((backend, adapter)) = parse_wgpu_adapter_info(&msg) {
                if ACTIVE_RENDERER
                    .set((backend.clone(), adapter.clone()))
                    .is_ok()
                {
                    backend::append_jsonl_log(
                        &self.exe,
                        "Info",
                        "gui",
                        "renderer.active",
                        &format!(
                            "backend={backend} adapter={adapter} configured={}",
                            self.configured
                        ),
                    );
                }
            }
            return;
        }
        let level = match record.level() {
            log::Level::Error => "Error",
            log::Level::Warn => "Warn",
            _ => "Info",
        };
        backend::append_jsonl_log(
            &self.exe,
            level,
            "renderer",
            record.target(),
            &msg,
        );
    }

    fn flush(&self) {}
}

fn main() -> iced::Result {
    let exe = parse_backend_exe();
    let draft = backend::load_draft(&exe);
    let configured_renderer = RendererChoice::from_key(&draft.renderer);
    configured_renderer.apply_env();
    backend::append_jsonl_log(
        &exe,
        "Info",
        "gui",
        "renderer.config",
        &format!(
            "configured={} env_iced_backend={} env_wgpu_backend={}",
            configured_renderer.key(),
            std::env::var("ICED_BACKEND").unwrap_or_else(|_| "unset".into()),
            std::env::var("WGPU_BACKEND").unwrap_or_else(|_| "unset".into()),
        ),
    );
    let logger = LOGGER.get_or_init(|| GuiLogger {
        exe: exe.clone(),
        configured: configured_renderer.key(),
    });
    let _ = log::set_logger(logger);
    log::set_max_level(log::LevelFilter::Info);
    let diagnostic = exe.clone();
    let prior = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Never include panic payloads: they may contain user input.
        if let Some(at) = info.location() {
            backend::append_jsonl_log(&diagnostic,"ERROR","gui","app.panic",&format!("Rust panic at {}:{}:{}; stack: {}",at.file(),at.line(),at.column(),std::backtrace::Backtrace::force_capture()));
        }
        prior(info);
    }));
    let window_settings = iced::window::Settings {
        size: Size::new(1160.0, 780.0),
        min_size: Some(Size::new(860.0, 580.0)),
        exit_on_close_request: false,
        ..Default::default()
    };

    iced::application(InterconnApp::title, InterconnApp::update, InterconnApp::view)
        .subscription(InterconnApp::subscription)
        .theme(InterconnApp::theme)
        .window(window_settings)
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Saira-Regular.ttf")).as_slice())
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Saira-Medium.ttf")).as_slice())
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Saira-SemiBold.ttf")).as_slice())
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Saira-Bold.ttf")).as_slice())
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Saira-SemiExpandedBold.ttf")).as_slice())
        .font(theme::FONT_INTER_REGULAR)
        .font(theme::FONT_INTER_MEDIUM)
        .font(theme::FONT_INTER_SEMIBOLD)
        .font(theme::FONT_INTER_BOLD)
        .font(theme::FONT_JETBRAINS_MONO)
        .antialiasing(true)
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/HarmonyOS_Sans_SC_Regular.ttf")).as_slice())
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/HarmonyOS_Sans_SC_Medium.ttf")).as_slice())
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/HarmonyOS_Sans_SC_Bold.ttf")).as_slice())
        .font(include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/HarmonyOS_Sans_SC_Black.ttf")).as_slice())
        .default_font(font_ui(Weight::Normal))
        .run_with(move || InterconnApp::boot(exe))
}

#[cfg(test)]
#[test]
fn lazy_log_rows_receive_list_width() {
    use iced::advanced::layout::Limits;
    use iced::advanced::widget::Tree;
    type E = Element<'static, (), Theme, ()>;
    let row = || -> E { button(Space::with_height(1.0)).width(Length::Fill).into() };
    for body in [lazy(1u8, move |_| row()).into(), lazy(2u8, |_| -> E { container(Space::with_height(12.0)).width(Length::Fill).into() }).into()] {
        let element: E = virtual_list::<(), Theme, ()>(0.0, body, 0.0).into();
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget().layout(&mut tree, &(), &Limits::new(Size::ZERO, Size::new(800.0, 600.0)));
        assert_eq!(node.size().width, 800.0);
        assert!(node.children()[1].size().width > 0.0, "lazy body collapsed to width 0");
    }
    let element: E = virtual_list::<(), Theme, ()>(0.0, lazy(1u8, move |_| row()).into(), 0.0).into();
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget().layout(&mut tree, &(), &Limits::new(Size::ZERO, Size::new(800.0, 600.0)));
    assert_eq!(node.children()[1].size().width, 800.0);
}

#[cfg(test)]
#[test]
fn overlay_scrollbar_auto_hides_and_reveals_on_scroll_and_edge_hover() {
    use iced::advanced::layout::{Layout, Limits};
    use iced::advanced::renderer::{Quad, Style};
    use iced::advanced::widget::Tree;
    use iced::advanced::{clipboard, mouse, Renderer as _, Shell};
    use iced::{window, Background, Event, Point, Rectangle, Transformation};

    #[derive(Default)]
    struct LayerCounter {
        layers: usize,
    }
    impl iced::advanced::Renderer for LayerCounter {
        fn fill_quad(&mut self, _quad: Quad, _background: impl Into<Background>) {}
        fn clear(&mut self) {
            self.layers = 0;
        }
        fn start_layer(&mut self, _bounds: Rectangle) {
            self.layers += 1;
        }
        fn end_layer(&mut self) {}
        fn start_transformation(&mut self, _transformation: Transformation) {}
        fn end_transformation(&mut self) {}
    }

    let content: iced::Element<'_, (), Theme, LayerCounter> =
        iced::widget::Space::new(Length::Fill, Length::Fixed(1600.0)).into();
    let mut el: iced::Element<'_, (), Theme, LayerCounter> =
        overlay_scrollable::Scrollable::new(content)
            .height(Length::Fill)
            .direction(theme::overlay_v_direction())
            .style(theme::overlay_scrollable(theme::Palette::light()))
            .into();

    let size = Size::new(800.0, 400.0);
    let full = Rectangle::with_size(size);
    let mut renderer = LayerCounter::default();
    let mut tree = Tree::new(el.as_widget());
    let node = el
        .as_widget()
        .layout(&mut tree, &renderer, &Limits::new(Size::ZERO, size));

    let draw_layers = |renderer: &mut LayerCounter,
                       el: &iced::Element<'_, (), Theme, LayerCounter>,
                       tree: &Tree,
                       cursor: mouse::Cursor|
     -> usize {
        renderer.clear();
        el.as_widget().draw(
            tree,
            renderer,
            &Theme::Light,
            &Style {
                text_color: Color::BLACK,
            },
            Layout::new(&node),
            cursor,
            &full,
        );
        renderer.layers
    };

    // Idle overlay scrollbar draws only the content layer (1).
    assert_eq!(
        draw_layers(&mut renderer, &el, &tree, mouse::Cursor::Unavailable),
        1,
        "idle overlay scrollbar should not add a scrollbar layer"
    );

    // Wheel scroll reveals the overlay scrollbar layer (2).
    let mut messages = Vec::new();
    let mut shell = Shell::new(&mut messages);
    let mut null_clip = clipboard::Null;
    let center = Point::new(400.0, 200.0);
    el.as_widget_mut().on_event(
        &mut tree,
        Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Lines { x: 0.0, y: -3.0 },
        }),
        Layout::new(&node),
        mouse::Cursor::Available(center),
        &renderer,
        &mut null_clip,
        &mut shell,
        &full,
    );
    assert_eq!(
        draw_layers(&mut renderer, &el, &tree, mouse::Cursor::Available(center)),
        2,
        "scrolling should reveal the slim overlay scrollbar"
    );

    // Advancing past smooth-scroll + hold + fade hides it back to 1 layer.
    let mut t = Instant::now();
    for _ in 0..80 {
        t += Duration::from_millis(16);
        let mut s = Shell::new(&mut messages);
        el.as_widget_mut().on_event(
            &mut tree,
            Event::Window(window::Event::RedrawRequested(t)),
            Layout::new(&node),
            mouse::Cursor::Available(center),
            &renderer,
            &mut null_clip,
            &mut s,
            &full,
        );
    }
    t += Duration::from_millis(1500);
    let mut s = Shell::new(&mut messages);
    el.as_widget_mut().on_event(
        &mut tree,
        Event::Window(window::Event::RedrawRequested(t)),
        Layout::new(&node),
        mouse::Cursor::Available(center),
        &renderer,
        &mut null_clip,
        &mut s,
        &full,
    );
    assert_eq!(
        draw_layers(&mut renderer, &el, &tree, mouse::Cursor::Available(center)),
        1,
        "overlay scrollbar should auto-hide after inactivity"
    );

    // Hovering the right edge immediately reveals the scrollbar for dragging.
    let edge_pt = Point::new(size.width - 2.0, 200.0);
    assert_eq!(
        draw_layers(&mut renderer, &el, &tree, mouse::Cursor::Available(edge_pt)),
        2,
        "hovering the right edge should reveal the overlay scrollbar"
    );
}

#[cfg(test)]
#[test]
fn traffic_process_column_filters_by_process_and_inbound() {
    let dir = std::env::temp_dir().join("interconn-traffic-proc-test");
    std::fs::create_dir_all(&dir).unwrap();
    let (mut app, _) = InterconnApp::boot(dir.join("probe.exe"));
    app.installed = true;
    app.forward_running = true;
    app.page = NavPage::Traffic;
    app.traffic.connections = vec![
        model::ConnItem {
            id: 1,
            dest: "api.github.com:443".into(),
            route: "hk".into(),
            inbound: "tun".into(),
            process: Some("chrome.exe".into()),
            up: 1024,
            down: 8192,
            elapsed_ms: 420,
            state: "active".into(),
        },
        model::ConnItem {
            id: 2,
            dest: "1.1.1.1:443".into(),
            route: "direct".into(),
            inbound: "tun/udp".into(),
            process: Some("SearchProtocolHost.exe".into()),
            up: 256,
            down: 512,
            elapsed_ms: 150,
            state: "active".into(),
        },
        model::ConnItem {
            id: 3,
            dest: "example.com:443".into(),
            route: "hk".into(),
            inbound: "socks5".into(),
            process: None,
            up: 64,
            down: 128,
            elapsed_ms: 900,
            state: "closed".into(),
        },
    ];

    app.traffic_search = "chrome".into();
    app.refresh_traffic_rows();
    assert_eq!(app.traffic_rows.len(), 1);
    assert_eq!(app.traffic_rows[0].0, 0);

    app.traffic_search = "tun/udp".into();
    app.refresh_traffic_rows();
    assert_eq!(app.traffic_rows.len(), 1);
    assert_eq!(app.traffic_rows[0].0, 1);

    app.traffic_search = "null".into();
    app.refresh_traffic_rows();
    assert_eq!(app.traffic_rows.len(), 1);
    assert_eq!(app.traffic_rows[0].0, 2);

    app.traffic_search.clear();
    app.refresh_traffic_rows();
    assert_eq!(app.traffic_rows.len(), 3);
}

#[cfg(test)]
#[test]
fn parses_iced_wgpu_adapter_info_log() {
    let sample = r#"Selected: AdapterInfo {
    name: "NVIDIA GeForce RTX 3060 Ti",
    vendor: 4318,
    device: 9353,
    device_type: DiscreteGpu,
    driver: "NVIDIA",
    driver_info: "566.36",
    backend: Vulkan,
}"#;
    assert_eq!(
        parse_wgpu_adapter_info(sample),
        Some(("Vulkan".into(), "NVIDIA GeForce RTX 3060 Ti".into()))
    );
    assert_eq!(parse_wgpu_adapter_info("unrelated log"), None);
}

#[cfg(test)]
#[test]
fn manual_debug_requires_current_selection_and_never_queues_retry() {
    // Drop all Tasks without polling them: no process is ever launched.
    let (mut app, _) = InterconnApp::boot(std::env::temp_dir().join("manual-debug-test/probe.exe"));
    app.page = NavPage::Settings;
    app.busy_label = None;
    let report = DebugInspectReport::parse(&json!({"targets":[
        {"kind":"process","label":"sing-box.exe PID 7","token":"a".repeat(64)},
        {"kind":"adapter","label":"wg0 ifIndex 73","token":"b".repeat(64)},
        {"kind":"unknown","label":"bad","token":"a".repeat(64)},
        {"kind":"process","label":"bad","token":" --other"},
    ]}));
    assert_eq!(report.targets.len(), 2);
    let p = report.targets[0].clone();
    let a = report.targets[1].clone();
    assert!(p.warning().contains("PID 7") && a.warning().contains("direct traffic"));
    assert_eq!(report.clone().submit(a.clone()).unwrap(),
        json!({"token":"b".repeat(64),"confirmed":true}));
    let mut ambiguous = report.clone();
    ambiguous.targets.push(p.clone());
    assert!(ambiguous.submit(p.clone()).is_none());

    app.debug_report = Some(report.clone());
    let _ = app.update(Message::ManualClicked(p.clone()));
    assert!(app.pending_confirm.is_some());
    let _ = app.update(Message::ManualProceed(a.clone()));
    assert!(app.pending_confirm.is_some() && app.busy_label.is_none());
    let _ = app.update(Message::ConfirmCancel);
    let _ = app.update(Message::ManualProceed(p.clone()));
    assert!(app.pending_confirm.is_none() && app.busy_label.is_none());
    let _ = app.update(Message::ManualClicked(p.clone()));
    let _ = app.update(Message::DebugInspectClicked);
    assert!(app.pending_confirm.is_none() && app.debug_report.is_none());
    app.busy_label = None;
    app.debug_report = Some(report);
    let _ = app.update(Message::ManualClicked(a.clone()));
    let _ = app.update(Message::ManualProceed(a.clone()));
    assert!(app.busy_label.is_some() && app.last_action.is_none());
    assert!(app.pending_confirm.is_none() && app.debug_report.is_none());
    app.busy_label = None;
    let _ = app.update(Message::ManualProceed(a));
    assert!(app.busy_label.is_none());
}
