//! Bounded read-only subprocess collection. Never used for installation mutations.
use std::{
    io::Read,
    process::{Child, Output},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(in crate::v1) fn collect(mut child: Child, budget: Duration) -> Result<Output, String> {
    let (tx, rx) = mpsc::channel();
    let stdout = child.stdout.take().ok_or("probe stdout missing")?;
    let stderr = child.stderr.take().ok_or("probe stderr missing")?;
    fn reader<R: Read + Send + 'static>(
        r: R,
        tx: mpsc::Sender<(bool, Result<Vec<u8>, String>)>,
        out: bool,
    ) {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = r
                .take(1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())
                .and_then(|_| {
                    if bytes.len() > 1024 * 1024 {
                        Err("probe output exceeds 1 MiB".into())
                    } else {
                        Ok(bytes)
                    }
                });
            let _ = tx.send((out, result));
        });
    }
    reader(stdout, tx.clone(), true);
    reader(stderr, tx, false);
    let start = Instant::now();
    let mut out = None;
    let mut err = None;
    let mut exited = None;
    loop {
        while let Ok((is_out, result)) = rx.try_recv() {
            match result {
                Ok(b) => {
                    if is_out {
                        out = Some(b)
                    } else {
                        err = Some(b)
                    }
                }
                Err(e) => {
                    let _ = child.kill();
                    thread::spawn(move || {
                        let _ = child.wait();
                    });
                    return Err(e);
                }
            }
        }
        let status = child.try_wait().map_err(|e| e.to_string())?;
        if let Some(status) = status {
            if out.is_some() && err.is_some() {
                return Ok(Output {
                    status,
                    stdout: out.unwrap(),
                    stderr: err.unwrap(),
                });
            }
            exited.get_or_insert_with(Instant::now);
        }
        if start.elapsed() >= budget
            || exited.is_some_and(|t| t.elapsed() >= Duration::from_secs(2))
        {
            let _ = child.kill();
            thread::spawn(move || {
                let _ = child.wait();
            });
            return Err("Read-only preflight timed out or child held its output pipe open; topology was not confirmed. Click Rescan to retry.".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    fn run(cmd: &str, budget: Duration) -> Result<Output, String> {
        collect(
            Command::new("sh")
                .args(["-c", cmd])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
            budget,
        )
    }
    #[test]
    fn real_normal_failure_hang_and_held_pipe() {
        let o = run("printf ok; printf diagnostic >&2", Duration::from_secs(3)).unwrap();
        assert!(o.status.success());
        assert_eq!(o.stdout, b"ok");
        assert_eq!(o.stderr, b"diagnostic");
        assert!(!run("exit 7", Duration::from_secs(1))
            .unwrap()
            .status
            .success());
        let t = Instant::now();
        assert!(run("exec sleep 4", Duration::from_millis(150)).is_err());
        assert!(t.elapsed() < Duration::from_secs(2));
        let t = Instant::now();
        assert!(run("sleep 3 & exit 0", Duration::from_secs(5)).is_err());
        assert!(t.elapsed() < Duration::from_secs(3));
        assert_eq!(
            run("printf retry", Duration::from_secs(1)).unwrap().stdout,
            b"retry"
        );
    }
}
