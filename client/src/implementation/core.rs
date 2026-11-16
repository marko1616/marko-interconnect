use super::super::types::ManagedChild;
use super::super::*;
use std::{
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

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

impl CheckedCore {
    pub fn inspect(s: &Settings) -> Result<Self> {
        let mut child = Command::new(&s.document.sing_box)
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
            return Err(format!("sing_box_{CORE_VERSION}_required").into());
        }
        Ok(Self {
            executable: s.document.sing_box.clone(),
        })
    }
    pub(super) fn check(&self, profile: &Path) -> Result<()> {
        let mut child = Command::new(&self.executable)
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
    pub(super) fn start(&self, path: &Path) -> Result<ManagedChild> {
        let mut core = ManagedChild(
            Command::new(&self.executable)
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
}
impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
