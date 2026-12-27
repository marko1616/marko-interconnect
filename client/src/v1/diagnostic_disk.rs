//! Single bounded disk queue. Only the portable lock owner starts this writer.
use file_rotate::{compression::Compression, suffix::AppendCount, ContentLimit, FileRotate};
use serde_json::Value;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender},
        Mutex, OnceLock,
    },
    thread,
};

const BROKER_LIMIT: usize = 8 * 1024 * 1024;
const BROKER_BACKUPS: usize = 9;
const CHILD_FILES: usize = 20; // At most 20 * (256 KiB + 1 MiB + metadata).
static LOST: AtomicU64 = AtomicU64::new(0);
enum Record {
    Event(Value),
    Child {
        pid: u32,
        role: &'static str,
        id: u64,
        stderr: String,
        exit: String,
    },
}
fn sender() -> &'static Mutex<Option<SyncSender<Record>>> {
    static S: OnceLock<Mutex<Option<SyncSender<Record>>>> = OnceLock::new();
    S.get_or_init(Default::default)
}
fn enqueue(r: Record) {
    if let Ok(s) = sender().lock() {
        if let Some(s) = s.as_ref() {
            if s.try_send(r).is_err() {
                LOST.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
pub(super) fn event(event: Value) {
    enqueue(Record::Event(event));
}
pub(super) fn child(pid: u32, role: &'static str, id: u64, stderr: String, exit: String) {
    enqueue(Record::Child {
        pid,
        role,
        id,
        stderr,
        exit,
    });
}
pub(super) struct DiskGuard(Option<thread::JoinHandle<()>>);
impl Drop for DiskGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = sender().lock() {
            s.take();
        }
        if let Some(t) = self.0.take() {
            let _ = t.join();
        }
    }
}
pub(super) fn start_disk(
    dir: PathBuf,
    run: &str,
    as_user: impl FnOnce(Box<dyn FnOnce() -> io::Result<()>>) -> io::Result<()> + Send + 'static,
) -> DiskGuard {
    let (tx, rx) = mpsc::sync_channel(256);
    let run = run.to_owned();
    let writer = thread::Builder::new()
        .name("broker-diagnostics".into())
        .spawn(move || {
            let result = as_user(Box::new(move || write_records(&dir, &run, rx)));
            if let Err(e) = result {
                super::diagnostics::memory_event(
                    "ERROR",
                    "broker",
                    "log.disk_error",
                    format!("Disk writer stopped: {e}"),
                );
            }
        });
    match writer {
        Ok(t) => {
            *sender().lock().unwrap() = Some(tx);
            DiskGuard(Some(t))
        }
        Err(e) => {
            super::diagnostics::memory_event(
                "ERROR",
                "broker",
                "log.disk_error",
                format!("Cannot start disk writer: {e}"),
            );
            DiskGuard(None)
        }
    }
}

fn write_records(dir: &Path, run: &str, rx: mpsc::Receiver<Record>) -> io::Result<()> {
    write_bounded(dir, run, rx, BROKER_LIMIT, BROKER_BACKUPS)
}

fn write_bounded(
    dir: &Path,
    run: &str,
    rx: mpsc::Receiver<Record>,
    limit: usize,
    backups: usize,
) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let child_dir = dir.join("proc");
    fs::create_dir_all(&child_dir)?;
    prune(&child_dir, CHILD_FILES)?;
    let mut journal = FileRotate::new(
        dir.join("broker.jsonl"),
        AppendCount::new(backups),
        ContentLimit::BytesSurpassed(limit),
        Compression::None,
        None,
    );
    // Format each tracing event to JSON on this worker; write separately so disk
    // errors can be reported instead of being swallowed by the tracing formatter.
    #[derive(Clone)]
    struct Writer(std::sync::Arc<Mutex<Vec<u8>>>);
    impl Write for Writer {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let out = Writer(Default::default());
    let buffer = out.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || out.clone())
        .finish();
    let dispatch = tracing::Dispatch::new(subscriber);
    let mut write_event = |v: &Value| -> io::Result<()> {
        tracing::dispatcher::with_default(&dispatch, || -> io::Result<()> {
            macro_rules! emit {
                ($level:expr) => {
                    tracing::event!(
                        $level,
                        run_id = run,
                        sequence = v["seq"].as_u64().unwrap_or_default(),
                        timestamp_ms = v["ms"].as_u64().unwrap_or_default(),
                        component = v["component"].as_str().unwrap_or("broker"),
                        event = v["event"].as_str().unwrap_or("unknown"),
                        message = v["message"].as_str().unwrap_or_default()
                    );
                };
            }
            match v["level"].as_str() {
                Some("TRACE") => {
                    emit!(tracing::Level::TRACE);
                }
                Some("DEBUG") => {
                    emit!(tracing::Level::DEBUG);
                }
                Some("WARN") => {
                    emit!(tracing::Level::WARN);
                }
                Some("ERROR") => {
                    emit!(tracing::Level::ERROR);
                }
                _ => {
                    emit!(tracing::Level::INFO);
                }
            }
            let data = std::mem::take(&mut *buffer.lock().unwrap());
            journal.write_all(&data)?;
            journal.flush()
        })
    };
    for record in rx {
        let lost = LOST.swap(0, Ordering::Relaxed);
        if lost > 0 {
            write_event(&super::diagnostics::memory_event(
                "WARN",
                "broker",
                "log.disk_dropped",
                format!("Dropped {lost} records: disk queue full"),
            ))?;
        }
        match record {
            Record::Event(v) => write_event(&v)?,
            Record::Child {
                pid,
                role,
                id,
                stderr,
                exit,
            } => {
                // Prune before writing, so even during insertion there are at most CHILD_FILES.
                let result = (|| -> io::Result<()> {
                    prune(&child_dir, CHILD_FILES - 1)?;
                    let path = child_dir.join(format!("{run}-{role}-{pid}-{id}.log"));
                    let mut f = fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(path)?;
                    writeln!(f, "run={run} role={role} pid={pid} {exit}\n{stderr}")?;
                    f.flush()
                })();
                if let Err(e) = result {
                    write_event(&super::diagnostics::memory_event(
                        "ERROR",
                        "broker",
                        "log.child_disk_error",
                        format!("Could not save {role} PID {pid} stderr: {e}"),
                    ))?;
                }
            }
        }
    }
    Ok(())
}
fn prune(dir: &Path, keep: usize) -> io::Result<()> {
    let mut logs = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let Some((run, _)) = name.to_str().and_then(|n| n.split_once('-')) else {
            continue;
        };
        if e.file_type()?.is_file()
            && name.to_string_lossy().ends_with(".log")
            && run.len() == 32
            && run.bytes().all(|b| b.is_ascii_hexdigit())
        {
            logs.push((e.metadata()?.modified()?, e.path()));
        }
    }
    logs.sort_unstable();
    let to_remove = logs.len().saturating_sub(keep);
    for (_, p) in logs.into_iter().take(to_remove) {
        fs::remove_file(p)?;
    }
    Ok(())
}

#[test]
fn broker_rotates_complete_json_and_limits_child_archives() {
    let temp = tempfile::tempdir().unwrap();
    let (tx, rx) = mpsc::channel();
    for seq in 0..9_000 {
        tx.send(Record::Event(serde_json::json!({
            "seq": seq, "ms": 12, "level": "INFO", "message": "x".repeat(1_000)
        })))
        .unwrap();
    }
    for id in 0..23 {
        tx.send(Record::Child {
            pid: 100,
            role: "capture",
            id,
            stderr: "first line".into(),
            exit: "exit_code=2 (0x00000002)".into(),
        })
        .unwrap();
    }
    drop(tx);
    write_records(temp.path(), "00112233445566778899aabbccddeeff", rx).unwrap();
    let old = temp.path().join("broker.jsonl.1");
    assert!(old.is_file(), "size threshold did not rotate");
    let data = fs::read_to_string(&old).unwrap();
    for line in [data.lines().next().unwrap(), data.lines().last().unwrap()] {
        assert!(
            serde_json::from_str::<Value>(line).is_ok(),
            "rotation split a record"
        );
    }
    let child_dir = temp.path().join("proc");
    assert_eq!(fs::read_dir(&child_dir).unwrap().count(), 20);
    assert!(fs::read_to_string(
        child_dir.join("00112233445566778899aabbccddeeff-capture-100-22.log")
    )
    .unwrap()
    .contains("exit_code=2"));
}

#[test]
fn small_rotation_keeps_json_records_and_last_failure() {
    let temp = tempfile::tempdir().unwrap();
    let (tx, rx) = mpsc::channel();
    for seq in 1..=121 {
        tx.send(Record::Event(serde_json::json!({
            "seq":seq,"ms":1000+seq,"component":"api","event":"probe",
            "level":if seq==121 {"ERROR"} else {"INFO"},
            "message":format!("request {seq}\nsecond line")
        })))
        .unwrap();
    }
    drop(tx);
    write_bounded(temp.path(), "test", rx, 700, 2).unwrap();
    let mut files = 0;
    let mut last_failure = false;
    for entry in fs::read_dir(temp.path()).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        files += 1;
        for line in fs::read_to_string(path).unwrap().lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            let fields = &v["fields"];
            let seq = fields["sequence"].as_u64().unwrap();
            assert_eq!(fields["timestamp_ms"], 1000 + seq);
            assert_eq!(fields["message"], format!("request {seq}\nsecond line"));
            assert_eq!(v["level"], if seq == 121 { "ERROR" } else { "INFO" });
            last_failure |= seq == 121;
        }
    }
    assert_eq!(files, 3);
    assert!(last_failure);
}
