//! Shared production control sequencing. The native backend alone owns SCM/disk.
use super::{contract::ControlBackend, Preferences, VerifiedPreferences};
pub(super) fn start(b: &mut impl ControlBackend, wg: bool) -> Result<(), String> {
    if wg {
        b.start_wg()?;
        b.wait_wg()?;
    }
    b.start_forward()
}
pub(super) fn stop(b: &mut impl ControlBackend, include_wg: bool) -> Result<(), String> {
    b.stop_forward()?;
    if include_wg {
        b.stop_wg()?
    }
    Ok(())
}
pub(super) fn configure(
    b: &mut impl ControlBackend,
    old: Preferences,
    new: VerifiedPreferences,
    forward_running: bool,
    wg_running: bool,
) -> Result<(), String> {
    // Candidate parsing, topology and API validation must precede construction.
    let shared = old.uplink != new.0.uplink;
    b.stop_forward()?;
    if shared {
        b.stop_wg()?
    }
    let activated: Result<(), String> = (|| {
        b.save(&new.0)?;
        if shared && wg_running {
            b.start_wg()?;
            b.wait_wg()?
        }
        if forward_running {
            b.start_forward()?
        }
        Ok(())
    })();
    if let Err(e) = activated {
        // Never overwrite settings while a possibly active candidate still owns them.
        b.stop_forward()?;
        if shared {
            b.stop_wg()?
        }
        b.save(&old)?;
        let recovered = (|| {
            if shared && wg_running {
                b.start_wg()?;
                b.wait_wg()?
            }
            if forward_running {
                b.start_forward()?
            }
            Ok::<_, String>(())
        })();
        return Err(format!(
            "Candidate configuration failed: {e}; previous settings restored, restart result: {recovered:?}"
        ));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::desktop::Mode;
    #[derive(Default)]
    struct Mock {
        events: Vec<String>,
        fail: Option<&'static str>,
    }
    impl Mock {
        fn step(&mut self, s: &'static str) -> Result<(), String> {
            self.events.push(s.into());
            if self.fail == Some(s) {
                self.fail = None;
                Err(s.into())
            } else {
                Ok(())
            }
        }
    }
    impl ControlBackend for Mock {
        fn start_forward(&mut self) -> Result<(), String> {
            self.step("start-forward")
        }
        fn stop_forward(&mut self) -> Result<(), String> {
            self.step("stop-forward")
        }
        fn start_wg(&mut self) -> Result<(), String> {
            self.step("start-wg")
        }
        fn stop_wg(&mut self) -> Result<(), String> {
            self.step("stop-wg")
        }
        fn wait_wg(&mut self) -> Result<(), String> {
            self.step("wait-wg")
        }
        fn save(&mut self, p: &Preferences) -> Result<(), String> {
            self.events.push(format!("save:{}", p.profile));
            Ok(())
        }
    }
    fn pref(profile: &str) -> Preferences {
        Preferences {
            profile: profile.into(),
            mode: Mode::Capture,
            tun_capture: Some(true),
            uplink: "Bridge".into(),
            mixed: super::super::MixedListenerConfig::default(),
            refresh_route: Default::default(),
            refresh_interval_secs: super::super::DEFAULT_REFRESH_INTERVAL_SECS,
            refresh_retry_secs: 0,
            refresh_after_cached_start: false,
        }
    }
    #[test]
    fn independent_stop_and_dependency_failure() {
        let mut m = Mock::default();
        start(&mut m, true).unwrap();
        stop(&mut m, false).unwrap();
        assert_eq!(
            m.events,
            ["start-wg", "wait-wg", "start-forward", "stop-forward"]
        );
        let mut m = Mock {
            fail: Some("wait-wg"),
            ..Default::default()
        };
        assert!(start(&mut m, true).is_err());
        assert!(!m.events.iter().any(|e| e == "start-forward"));
    }
    #[test]
    fn profile_failure_restores_without_touching_wg() {
        let mut m = Mock {
            fail: Some("start-forward"),
            ..Default::default()
        };
        let new = VerifiedPreferences::validate(pref("global-full"), &["Bridge".into()]).unwrap();
        assert!(configure(&mut m, pref("blacklist-full"), new, true, true).is_err());
        assert_eq!(
            m.events,
            [
                "stop-forward",
                "save:global-full",
                "start-forward",
                "stop-forward",
                "save:blacklist-full",
                "start-forward"
            ]
        );
    }
    #[test]
    fn changed_uplink_orders_both_and_failed_stop_prevents_wg_stop() {
        let mut m = Mock::default();
        let mut p = pref("blacklist-full");
        p.uplink = "Ethernet".into();
        let p = VerifiedPreferences::validate(p, &["Ethernet".into()]).unwrap();
        configure(&mut m, pref("blacklist-full"), p, true, true).unwrap();
        assert_eq!(
            m.events,
            [
                "stop-forward",
                "stop-wg",
                "save:blacklist-full",
                "start-wg",
                "wait-wg",
                "start-forward"
            ]
        );
        let mut m = Mock {
            fail: Some("stop-forward"),
            ..Default::default()
        };
        assert!(stop(&mut m, true).is_err());
        assert_eq!(m.events, ["stop-forward"]);
    }
}
