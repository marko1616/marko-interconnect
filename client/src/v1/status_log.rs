use std::time::{Duration, Instant};

const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// Status requests are sampled independently of the GUI's display level.
#[derive(Default)]
pub(super) struct StatusLog {
    window: Option<Instant>,
    count: u64,
    max_ms: u128,
    failing: bool,
}

impl StatusLog {
    pub(super) fn observe(
        &mut self,
        now: Instant,
        elapsed: Duration,
        ok: bool,
    ) -> Option<(&'static str, &'static str, String)> {
        let elapsed_ms = elapsed.as_millis();
        let start = *self.window.get_or_insert(now);
        let due = now.duration_since(start) >= REPORT_INTERVAL;
        if ok {
            self.count += 1;
            self.max_ms = self.max_ms.max(elapsed_ms);
        }
        let event = match (self.failing, ok, due) {
            (false, false, _) => Some((
                "WARN",
                "status.query_failed",
                format!("elapsed_ms={elapsed_ms}"),
            )),
            (true, false, true) => Some((
                "WARN",
                "status.query_still_failing",
                format!("elapsed_ms={elapsed_ms}"),
            )),
            (true, true, _) => Some((
                "INFO",
                "status.query_recovered",
                format!("elapsed_ms={elapsed_ms}"),
            )),
            (false, true, true) => Some((
                "DEBUG",
                "status.query_summary",
                format!(
                    "successful_queries={} max_elapsed_ms={}",
                    self.count, self.max_ms
                ),
            )),
            _ => None,
        };
        if event.is_some() {
            self.window = Some(now);
            self.count = 0;
            self.max_ms = 0;
        }
        self.failing = !ok;
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_success_failure_reminder_and_recovery() {
        let mut log = StatusLog::default();
        let start = Instant::now();
        let mut poll = |seconds, ms, ok| {
            log.observe(
                start + Duration::from_secs(seconds),
                Duration::from_millis(ms),
                ok,
            )
        };
        assert_eq!(poll(0, 12, true), None);
        assert_eq!(poll(1, 0, true), None);
        let summary = poll(60, 1, true).unwrap();
        assert_eq!(
            (summary.0, summary.1, summary.2.as_str()),
            (
                "DEBUG",
                "status.query_summary",
                "successful_queries=3 max_elapsed_ms=12"
            )
        );
        assert_eq!(poll(61, 0, false).unwrap().1, "status.query_failed");
        assert_eq!(poll(62, 0, false), None);
        assert_eq!(poll(121, 0, false).unwrap().1, "status.query_still_failing");
        assert_eq!(poll(122, 0, true).unwrap().1, "status.query_recovered");
        assert_eq!(poll(123, 0, true), None);
    }
}

/// Fixed labels only. Sampling reads have their own rate-limited reporting.
pub(super) fn operation(action: &str, op: Option<&str>) -> Option<&'static str> {
    const ACTIONS: &[&str] = &[
        "install",
        "shutdown",
        "idle-shutdown",
        "forget",
        "resume-generation",
    ];
    const CONTROLS: &[&str] = &[
        "start",
        "start_wg",
        "stop_all",
        "stop_wg",
        "stop_forward",
        "restart_capture",
        "set_capture_retries",
        "configure",
        "select",
        "reload",
    ];
    if action == "control" {
        let op = op?;
        CONTROLS.iter().copied().find(|s| *s == op)
    } else {
        ACTIONS.iter().copied().find(|s| *s == action)
    }
}

#[test]
fn operation_labels_exclude_polling_secrets_and_unknown_input() {
    assert_eq!(operation("control", Some("start_wg")), Some("start_wg"));
    assert_eq!(operation("install", Some("secret")), Some("install"));
    for op in [
        "status",
        "nodes",
        "proxy_access",
        "Bearer abcd",
        "reload\nsecret",
        "install",
    ] {
        assert_eq!(operation("control", Some(op)), None);
    }
    assert_eq!(operation("secret", Some("start")), None);
}
