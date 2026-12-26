use super::{
    button, column, container, font_ui, row, text, theme, Alignment, Length, Padding, Weight,
};
use super::{BannerKind, Color, Element, ForwardState, InterconnApp, Message, Palette, Value};

impl ForwardState {
    pub(super) fn observe(v: &Value) -> Self {
        use ForwardState::*;
        if v["adapter_release_error"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        {
            return if v["forward"] == "Running" && v["tun_enabled"] == true {
                CaptureBlocked
            } else {
                ReleasePending
            };
        }
        match v["forward"].as_str() {
            Some("Stopped") => return Stopped,
            Some("Running") => (),
            _ => return Unknown,
        }
        let prefs = &v["preferences"];
        let requested = v["tun_enabled"]
            .as_bool()
            .or_else(|| prefs["tun_capture"].as_bool())
            .or_else(|| match prefs["mode"].as_str() {
                Some("proxy") => Some(false),
                Some("capture") => Some(true),
                _ => None,
            });
        let running = v["tun_running"].as_bool();
        let phase = v["capture_status"]["phase"].as_str();
        match (requested, running, phase) {
            (Some(false), Some(true), _) | (Some(false), _, Some("running")) => CaptureUnknown,
            (Some(false), _, _) => ProxyOnly,
            (Some(true), Some(true), Some("running")) => Capturing,
            (Some(true), Some(false), Some("waiting" | "stopped")) => CaptureFailed,
            (Some(true), Some(false), Some("starting" | "idle")) => Attaching,
            _ => CaptureUnknown,
        }
    }

    fn presentation(self, p: Palette) -> (&'static str, Color, Option<(BannerKind, &'static str)>) {
        use ForwardState::*;
        match self {
            Stopped => ("Stopped", p.text_muted, None),
            ProxyOnly => ("Local proxy only · TUN off", p.success, None),
            Capturing => ("TUN active · Local proxy", p.success, None),
            Checking => ("Checking Forward status", p.warning, Some((BannerKind::Warning,
                "Waiting for confirmation. Do not assume traffic is going through TUN."))),
            Unknown => ("Forward status unknown", p.danger, Some((BannerKind::Danger,
                "Cannot confirm traffic routing. Check the runtime in Settings and see Logs."))),
            CaptureUnknown => ("TUN status unknown", p.warning, Some((BannerKind::Warning,
                "Forward is running, but TUN is not confirmed. Traffic may bypass the proxy."))),
            Attaching => ("TUN not active · Connecting", p.warning, Some((BannerKind::Warning,
                "Only the local proxy is running. Traffic may bypass it until TUN connects."))),
            CaptureFailed => ("TUN failed · Local proxy only", p.danger, Some((BannerKind::Danger,
                "Apps not configured for the proxy may connect directly. Check Logs or restart TUN."))),
            CaptureBlocked => ("TUN blocked · Local proxy only", p.danger, Some((BannerKind::Danger,
                "Adapter release not confirmed. Traffic may bypass the proxy. Stop both roles, then use Settings → Recover."))),
            ReleasePending => ("Adapter release not confirmed", p.danger, Some((BannerKind::Danger,
                "Network routes may remain. Stop both roles, then use Settings → Recover before restarting TUN."))),
        }
    }
}

impl InterconnApp {
    pub(super) fn forward_label(&self, p: Palette) -> (&'static str, Color) {
        let (label, color, _) = self.forward_state.presentation(p);
        (label, color)
    }

    /// Not stored in the dismissible notification slot: retries, other actions and
    /// page changes must never hide loss of capture.
    pub(super) fn forward_warning(&self, p: Palette) -> Option<Element<'_, Message>> {
        if !self.installed {
            return None;
        }
        let (title, color, notice) = self.forward_state.presentation(p);
        let (kind, body) = notice?;
        let mut line = row![column![
            text(title)
                .size(15)
                .font(font_ui(Weight::Bold))
                .color(color),
            text(body).size(13).color(p.text_primary),
        ]
        .spacing(3)
        .width(Length::Fill)]
        .align_y(Alignment::Center)
        .spacing(12);
        if self.forward_state == ForwardState::CaptureFailed
            && !self.service_mode
            && self.busy_label.is_none()
            && self.capture_phase == "stopped"
        {
            line = line.push(
                button(text("Restart TUN").size(13))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::RestartCapture),
            );
        }
        let has_detail = matches!(
            self.forward_state,
            ForwardState::CaptureFailed
                | ForwardState::CaptureBlocked
                | ForwardState::ReleasePending
                | ForwardState::Attaching
        ) && !self.forward_detail.is_empty();
        if has_detail {
            line = line.push(
                button(
                    text(if self.forward_details_open {
                        "Hide"
                    } else {
                        "Details"
                    })
                    .size(12),
                )
                .style(theme::secondary_btn(p))
                .on_press(Message::ToggleForwardDetails),
            );
        }
        let mut content = column![line].spacing(6);
        if has_detail && self.forward_details_open {
            content = content.push(
                super::scrollable(
                    text(&self.forward_detail)
                        .size(12)
                        .font(self.mono_font.font()),
                )
                .height(Length::Fixed(92.0)),
            );
        }
        Some(
            container(content)
                .width(Length::Fill)
                .padding(Padding::from([10, 14]))
                .style(theme::banner_container(p, kind))
                .into(),
        )
    }
}

#[test]
fn only_confirmed_capture_can_be_green_for_tun() {
    use serde_json::json;
    use ForwardState::*;
    let mut v = json!({"forward":"Running","preferences":{"tun_capture":true}});
    assert_eq!(ForwardState::observe(&v), CaptureUnknown);
    v["tun_running"] = json!(false);
    for (phase, expected) in [
        ("idle", Attaching),
        ("waiting", CaptureFailed),
        ("starting", Attaching),
        ("stopped", CaptureFailed),
        ("running", CaptureUnknown),
    ] {
        v["capture_status"] = json!({"phase":phase});
        assert_eq!(ForwardState::observe(&v), expected);
    }
    v["tun_running"] = json!(true);
    assert_eq!(ForwardState::observe(&v), Capturing);
    v["capture_status"]["phase"] = json!("waiting");
    assert_eq!(ForwardState::observe(&v), CaptureUnknown);
    v["tun_enabled"] = json!(false);
    v["tun_running"] = json!(false);
    assert_eq!(ForwardState::observe(&v), ProxyOnly);
    v["forward"] = json!("Stopped");
    assert_eq!(ForwardState::observe(&v), Stopped);
    v["adapter_release_error"] = json!("adapter still present");
    assert_eq!(ForwardState::observe(&v), ReleasePending);
    assert_eq!(ForwardState::observe(&json!({})), Unknown);
}

#[test]
fn alert_survives_notifications_pages_stale_status_and_retry() {
    use super::{BackendReply, NavPage};
    use serde_json::json;
    let dir = std::env::temp_dir().join("interconn-forward-notice-test");
    std::fs::create_dir_all(&dir).unwrap();
    let (mut app, _) = InterconnApp::boot(dir.join("probe.exe"));
    let healthy = json!({"forward":"Running","tun_enabled":true,"tun_running":true,
        "capture_status":{"phase":"running"}});
    let mut broken = healthy.clone();
    broken["tun_running"] = json!(false);
    broken["capture_status"]["phase"] = json!("waiting");
    app.banner = Some((BannerKind::Success, "Applied".into(), "other action".into()));
    app.apply_status(&broken);
    let p = app.palette();
    for page in [
        NavPage::Dashboard,
        NavPage::Traffic,
        NavPage::Logs,
        NavPage::Settings,
        NavPage::Proxies,
    ] {
        app.page = page;
        assert!(app.forward_warning(p).is_some());
        assert_eq!(app.forward_label(p).1, p.danger);
        let _ = app.view();
    }
    let _ = app.update(Message::DismissBanner);
    assert!(app.forward_warning(p).is_some());
    assert!(app.title().contains("TUN failed"));
    broken["capture_diagnostic"] = json!("shared adapter name is in use");
    broken["capture_status"]["phase"] = json!("stopped");
    app.apply_status(&broken);
    assert!(app.forward_warning(p).is_some());
    let _ = app.update(Message::ToggleForwardDetails);
    assert!(app.forward_detail.contains("adapter name"));
    let _ = app.view();
    app.status_started = Some(std::time::Instant::now());
    app.busy_label = Some("Restart".into());
    app.invalidate_forward();
    let reply = BackendReply {
        ok: true,
        value: healthy.clone(),
        error: String::new(),
        storage: None,
    };
    let _ = app.handle_task_finished("status".into(), "control".into(), Ok(reply));
    assert_eq!(app.forward_state, ForwardState::Checking);
    app.apply_status(&healthy);
    assert!(app.forward_warning(p).is_none());
    let _ = app.handle_task_finished("status".into(), "control".into(), Err("pipe lost".into()));
    assert_eq!(app.forward_state, ForwardState::Unknown);
    assert!(app.forward_warning(p).is_some());
    broken["adapter_release_error"] = json!("unconfirmed");
    app.apply_status(&broken);
    assert_eq!(app.forward_state, ForwardState::CaptureBlocked);
}
