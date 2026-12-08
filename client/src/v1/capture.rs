//! Opt-in ring child. No routes or WFP are installed by this supervisor.
use std::{
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr,
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) struct Capture {
    child: Child,
    input: Option<ChildStdin>,
}
impl Capture {
    #[cfg(test)]
    pub(super) fn start(
        exe: &Path,
        port: u16,
        password: &str,
        private: Vec<String>,
    ) -> Result<Self, &'static str> {
        Self::start_bound(exe, port, password, private, "")
    }
    pub(super) fn start_bound(
        exe: &Path,
        port: u16,
        password: &str,
        private: Vec<String>,
        egress: &str,
    ) -> Result<Self, &'static str> {
        let mut cmd = Command::new(exe);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut child = Self {
            child: cmd.spawn().map_err(|_| "capture helper unavailable")?,
            input: None,
        };
        if let Some(stderr) = child.child.stderr.take() {
            super::diagnostics::capture(stderr, vec![password.to_owned()], "capture");
        }
        child.input = child.child.stdin.take();
        let input = child.input.as_mut().ok_or("missing capture input")?;
        serde_json::to_writer(
            &mut *input,
            &serde_json::json!({
                "Ingress": format!("{}:{port}", Ipv4Addr::LOCALHOST),
                "Password": password,
                "Private": private,
                "Egress": egress,
            }),
        )
        .map_err(|_| "capture config write failed")?;
        input
            .write_all(b"\n")
            .map_err(|_| "capture config write failed")?;
        let stdout = child.child.stdout.take().ok_or("missing capture output")?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut line = Vec::new();
            let mut reader = BufReader::new(stdout);
            // The helper has one fixed, bounded readiness response.
            use std::io::Read;
            let ok =
                reader.by_ref().take(7).read_until(b'\n', &mut line).is_ok() && line == b"ready\n";
            let _ = tx.send(ok);
        });
        if rx.recv_timeout(Duration::from_secs(25)) != Ok(true) {
            return Err("capture ring did not become ready");
        }
        child.check()?;
        Ok(child)
    }
    pub(super) fn check(&mut self) -> Result<(), &'static str> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            _ => Err("capture helper exited"),
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(_) => break,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(all(test, unix))]
#[test]
fn startup_failure_and_graceful_eof_both_reap_helper() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let prepare = |name: &str, response: &str| {
        let p = dir.path().join(name);
        fs::write(&p, format!("#!/bin/sh\nread config\nprintf '{response}\\n'\nwhile read line; do :; done\nprintf done > \"$0.done\"\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    };
    let good = prepare("good", "ready");
    let mut c = Capture::start(&good, 1234, "synthetic", vec![]).unwrap();
    c.check().unwrap();
    drop(c);
    assert_eq!(fs::read(dir.path().join("good.done")).unwrap(), b"done");
    let bad = prepare("bad", "wrong");
    assert!(Capture::start(&bad, 1234, "synthetic", vec![]).is_err());
    assert_eq!(fs::read(dir.path().join("bad.done")).unwrap(), b"done");
}
