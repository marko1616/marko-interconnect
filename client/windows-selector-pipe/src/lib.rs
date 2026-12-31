#![deny(unsafe_op_in_unsafe_fn)]

//! Single local, bounded message-mode selector pipe. The SCM configuration owns the ACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeOpError {
    pub stage: &'static str,
    pub os_error: Option<i32>,
    pub detail: String,
}

impl std::fmt::Display for PipeOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.os_error {
            Some(code) => write!(f, "{} (Win32 error {code}): {}", self.stage, self.detail),
            None => write!(f, "{}: {}", self.stage, self.detail),
        }
    }
}

impl std::error::Error for PipeOpError {}

/// Exact operator pipe rights: `FILE_READ_DATA` (0x1) | `FILE_WRITE_DATA` (0x2) |
/// `FILE_READ_ATTRIBUTES` (0x80) | `SYNCHRONIZE` (0x100000).
/// Win32 `CreateFileW` unconditionally adds `SYNCHRONIZE | FILE_READ_ATTRIBUTES` before
/// calling `NtCreateFile`; omitting `FILE_READ_ATTRIBUTES` caused `ERROR_ACCESS_DENIED` (5)
/// for non-elevated operator tokens where `BA` is deny-only.
/// Deliberately omits `FILE_APPEND_DATA` / `FILE_CREATE_PIPE_INSTANCE` (0x4),
/// `FILE_WRITE_ATTRIBUTES` (0x100), `READ_CONTROL`, `WRITE_DAC`, `WRITE_OWNER`, and `DELETE`.
pub const OPERATOR_PIPE_ACCESS: u32 = 0x0010_0083;

pub fn operator_pipe_sddl(sid: &str) -> Result<String, &'static str> {
    if !valid_operator_sid(sid) {
        return Err("invalid operator SID");
    }
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x{OPERATOR_PIPE_ACCESS:x};;;{sid})"
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub alive: bool,
    pub create_time: u64,
    pub image: String,
    pub access_denied: bool,
}

#[cfg(windows)]
mod native {
    use super::{
        operator_pipe_sddl, valid_operator_sid, PipeOpError, ProcessIdentity, OPERATOR_PIPE_ACCESS,
    };
    use std::{
        ffi::c_void,
        io,
        ptr::null_mut,
        time::{Duration, Instant},
    };

    type Handle = *mut c_void;
    // One bounded reply, including large selector menus. Requests stay at 4 KiB.
    const REPLY_LIMIT: usize = 1024 * 1024;
    const INVALID: Handle = -1_isize as Handle;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: Handle,
        inherit: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            descriptor: *mut Handle,
            size: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(memory: Handle) -> Handle;
        fn CreateNamedPipeW(
            name: *const u16,
            access: u32,
            mode: u32,
            instances: u32,
            output: u32,
            input: u32,
            timeout: u32,
            security: *mut SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(pipe: Handle, overlapped: Handle) -> i32;
        fn DisconnectNamedPipe(pipe: Handle) -> i32;
        fn ReadFile(
            file: Handle,
            buffer: Handle,
            size: u32,
            count: *mut u32,
            overlapped: Handle,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buffer: *const c_void,
            size: u32,
            count: *mut u32,
            overlapped: Handle,
        ) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: Handle,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn GetNamedPipeServerProcessId(pipe: Handle, pid: *mut u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(attributes: Handle, owner: i32, name: *const u16) -> Handle;
        fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> Handle;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn RegisterEventSourceW(server: *const u16, source: *const u16) -> Handle;
        fn ReportEventW(
            handle: Handle,
            kind: u16,
            category: u16,
            id: u32,
            sid: Handle,
            count: u16,
            size: u32,
            strings: *const *const u16,
            data: Handle,
        ) -> i32;
        fn DeregisterEventSource(handle: Handle) -> i32;
    }
    pub fn service_error(source: &str, message: &str) {
        let text = wide(message);
        let messages = [text.as_ptr()];
        unsafe {
            let h = RegisterEventSourceW(std::ptr::null(), wide(source).as_ptr());
            if !h.is_null() {
                ReportEventW(h, 1, 0, 1, null_mut(), 1, 0, messages.as_ptr(), null_mut());
                DeregisterEventSource(h);
            }
        }
    }
    pub struct TakeoverGuard(Handle);
    impl TakeoverGuard {
        pub fn acquire() -> Result<Self, &'static str> {
            let h =
                unsafe { CreateMutexW(null_mut(), 0, wide(r"Global\MarkoV1Takeover").as_ptr()) };
            if h.is_null() {
                return Err("cannot reserve capture topology");
            }
            if io::Error::last_os_error().raw_os_error() == Some(183) {
                unsafe { CloseHandle(h) };
                return Err("another capture activation exists");
            }
            Ok(Self(h))
        }
    }
    impl Drop for TakeoverGuard {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    pub fn takeover_active() -> Result<bool, &'static str> {
        let h = unsafe { OpenMutexW(0x00100000, 0, wide(r"Global\MarkoV1Takeover").as_ptr()) };
        if !h.is_null() {
            unsafe { CloseHandle(h) };
            return Ok(true);
        }
        if io::Error::last_os_error().raw_os_error() == Some(2) {
            Ok(false)
        } else {
            Err("capture topology state unavailable")
        }
    }
    pub struct InstallationGuard(Handle);
    impl InstallationGuard {
        pub fn acquire() -> Result<Self, &'static str> {
            let h = unsafe {
                CreateMutexW(null_mut(), 0, wide(r"Global\MarkoDesktopInstall").as_ptr())
            };
            if h.is_null() {
                return Err("cannot reserve installation");
            }
            if io::Error::last_os_error().raw_os_error() == Some(183) {
                unsafe { CloseHandle(h) };
                return Err("another installation exists");
            }
            Ok(Self(h))
        }
    }
    impl Drop for InstallationGuard {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    pub fn installation_active() -> Result<bool, &'static str> {
        let h = unsafe { OpenMutexW(0x00100000, 0, wide(r"Global\MarkoDesktopInstall").as_ptr()) };
        if !h.is_null() {
            unsafe { CloseHandle(h) };
            return Ok(true);
        }
        if io::Error::last_os_error().raw_os_error() == Some(2) {
            Ok(false)
        } else {
            Err("installation state unavailable")
        }
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn PeekNamedPipe(
            pipe: Handle,
            buffer: Handle,
            size: u32,
            read: *mut u32,
            available: *mut u32,
            left: *mut u32,
        ) -> i32;
    }
    fn wait_bytes(handle: Handle, required: u32, deadline: Instant) -> io::Result<()> {
        loop {
            let mut available = 0;
            if unsafe {
                PeekNamedPipe(
                    handle,
                    null_mut(),
                    0,
                    null_mut(),
                    &mut available,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if available >= required {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    pub struct Pipe {
        handle: Handle,
        connected: Option<Instant>,
        replied: bool,
    }
    impl Drop for Pipe {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    impl Pipe {
        pub fn new(sid: &str) -> Result<Self, &'static str> {
            let acl = operator_pipe_sddl(sid).map_err(|_| "invalid selector operator SID")?;
            Self::create(r"\\.\pipe\MarkoV1Selector", &acl)
        }
        pub fn manager(sid: &str) -> Result<Self, &'static str> {
            let acl = operator_pipe_sddl(sid)?;
            Self::create(r"\\.\pipe\MarkoManager", &acl)
        }
        pub fn portable(sid: &str, nonce: &str, selector: bool) -> Result<Self, &'static str> {
            Self::portable_detailed(sid, nonce, selector).map_err(|e| match e.stage {
                "validate_portable_pipe_identity" => "invalid portable pipe identity",
                "convert_pipe_sddl" => "selector pipe ACL rejected",
                _ => "cannot create exclusive selector pipe",
            })
        }
        pub fn portable_detailed(
            sid: &str,
            nonce: &str,
            selector: bool,
        ) -> Result<Self, PipeOpError> {
            if !valid_operator_sid(sid)
                || nonce.len() != 32
                || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(PipeOpError {
                    stage: "validate_portable_pipe_identity",
                    os_error: None,
                    detail: "invalid portable pipe identity".into(),
                });
            }
            let acl = operator_pipe_sddl(sid).map_err(|e| PipeOpError {
                stage: "validate_portable_pipe_identity",
                os_error: None,
                detail: e.into(),
            })?;
            let name = format!(
                r"\\.\pipe\InterconnPortable-{}-{}",
                nonce,
                if selector { "selector" } else { "control" }
            );
            Self::create_detailed(&name, &acl)
        }
        pub fn wg_status() -> Result<Self, &'static str> {
            Self::create(r"\\.\pipe\MarkoV1WGStatus", "D:P(A;;GA;;;SY)(A;;GA;;;BA)")
        }
        fn create(name: &str, acl: &str) -> Result<Self, &'static str> {
            Self::create_detailed(name, acl).map_err(|e| match e.stage {
                "convert_pipe_sddl" => "selector pipe ACL rejected",
                _ => "cannot create exclusive selector pipe",
            })
        }
        fn create_detailed(name: &str, acl: &str) -> Result<Self, PipeOpError> {
            // Avoid GENERIC_WRITE / FILE_APPEND_DATA: on pipes that bit grants
            // FILE_CREATE_PIPE_INSTANCE. The operator gets only read/write-data,
            // read-attributes (required by CreateFileW/GetNamedPipeServerProcessId), and synchronize.
            let sddl = wide(acl);
            let mut descriptor = null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                return Err(PipeOpError {
                    stage: "convert_pipe_sddl",
                    os_error: err.raw_os_error(),
                    detail: err.to_string(),
                });
            }
            let mut attributes = SecurityAttributes {
                length: std::mem::size_of::<SecurityAttributes>() as u32,
                descriptor,
                inherit: 0,
            };
            let handle = unsafe {
                // DUPLEX | FIRST_INSTANCE; MESSAGE | READMODE_MESSAGE | NOWAIT | REJECT_REMOTE_CLIENTS
                let result = CreateNamedPipeW(
                    wide(name).as_ptr(),
                    0x0008_0003,
                    0x0f,
                    1,
                    (REPLY_LIMIT + 4) as u32,
                    4096,
                    0,
                    &mut attributes,
                );
                let create_err = if result == INVALID {
                    Some(io::Error::last_os_error())
                } else {
                    None
                };
                LocalFree(descriptor);
                if let Some(err) = create_err {
                    return Err(PipeOpError {
                        stage: "create_named_pipe",
                        os_error: err.raw_os_error(),
                        detail: err.to_string(),
                    });
                }
                result
            };
            Ok(Self {
                handle,
                connected: None,
                replied: false,
            })
        }

        fn disconnect(&mut self) {
            unsafe {
                DisconnectNamedPipe(self.handle);
            }
            self.connected = None;
            self.replied = false;
        }

        pub fn poll(&mut self, decide: impl FnOnce(&[u8]) -> Vec<u8>) -> Result<(), &'static str> {
            self.poll_detailed(decide)
                .map_err(|_| "selector pipe connection failed")
        }

        pub fn poll_detailed(
            &mut self,
            decide: impl FnOnce(&[u8]) -> Vec<u8>,
        ) -> Result<(), PipeOpError> {
            if self.connected.is_none() {
                if unsafe { ConnectNamedPipe(self.handle, null_mut()) } == 0 {
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(535) => (),            // connected before ConnectNamedPipe
                        Some(536) => return Ok(()), // listening
                        Some(109 | 232 | 233) => {
                            // Transient client disconnect before ConnectNamedPipe; recycle instance.
                            self.disconnect();
                            return Ok(());
                        }
                        code => {
                            return Err(PipeOpError {
                                stage: "connect_named_pipe",
                                os_error: code,
                                detail: err.to_string(),
                            });
                        }
                    }
                }
                self.connected = Some(Instant::now());
            }
            if self
                .connected
                .is_some_and(|start| start.elapsed() > Duration::from_secs(2))
            {
                self.disconnect();
                return Ok(());
            }
            let mut buffer = [0_u8; 4096];
            let mut count = 0;
            if unsafe {
                ReadFile(
                    self.handle,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut count,
                    null_mut(),
                )
            } == 0
            {
                if io::Error::last_os_error().raw_os_error() != Some(232) {
                    self.disconnect(); // includes oversized message and broken pipe
                }
                return Ok(());
            }
            if self.replied {
                self.disconnect();
                return Ok(());
            }
            let reply = decide(&buffer[..count as usize]);
            if reply.is_empty() || reply.len() > REPLY_LIMIT {
                self.disconnect();
                return Ok(());
            }
            let mut frame = (reply.len() as u32).to_le_bytes().to_vec();
            frame.extend(reply);
            let mut written = 0;
            if unsafe {
                WriteFile(
                    self.handle,
                    frame.as_ptr().cast(),
                    frame.len() as u32,
                    &mut written,
                    null_mut(),
                )
            } == 0
                || written != frame.len() as u32
            {
                self.disconnect();
            } else {
                self.replied = true;
                self.connected = Some(Instant::now());
            }
            Ok(())
        }
    }
    pub fn exchange(
        request: &[u8],
        running_service_pid: impl FnOnce() -> io::Result<u32>,
    ) -> io::Result<Vec<u8>> {
        exchange_named(r"\\.\pipe\MarkoV1Selector", request, running_service_pid)
    }
    pub fn exchange_wg(
        request: &[u8],
        running_service_pid: impl FnOnce() -> io::Result<u32>,
    ) -> io::Result<Vec<u8>> {
        exchange_named(r"\\.\pipe\MarkoV1WGStatus", request, running_service_pid)
    }
    pub fn exchange_manager(
        request: &[u8],
        pid: impl FnOnce() -> io::Result<u32>,
    ) -> io::Result<Vec<u8>> {
        exchange_named(r"\\.\pipe\MarkoManager", request, pid)
    }
    pub fn exchange_portable(
        nonce: &str,
        selector: bool,
        request: &[u8],
        pid: u32,
    ) -> io::Result<Vec<u8>> {
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        exchange_named(
            &format!(
                r"\\.\pipe\InterconnPortable-{}-{}",
                nonce,
                if selector { "selector" } else { "control" }
            ),
            request,
            || Ok(pid),
        )
    }
    pub fn exchange_portable_wait(
        nonce: &str,
        request: &[u8],
        pid: u32,
        open_wait_ms: u64,
        io_wait_ms: u64,
        is_alive: impl Fn() -> bool,
    ) -> io::Result<Vec<u8>> {
        use std::{
            fs::File,
            io::{Read, Write},
            os::windows::io::FromRawHandle,
        };
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if request.is_empty() || request.len() > 4096 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let name = format!(r"\\.\pipe\InterconnPortable-{nonce}-control");
        let open_deadline = Instant::now() + Duration::from_millis(open_wait_ms);
        let handle = loop {
            if !is_alive() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Portable broker exited before opening control pipe",
                ));
            }
            let handle = unsafe {
                CreateFileW(
                    wide(&name).as_ptr(),
                    OPERATOR_PIPE_ACCESS,
                    0,
                    null_mut(),
                    3,
                    0x0011_0000,
                    null_mut(),
                )
            };
            if handle != INVALID {
                break handle;
            }
            let error = io::Error::last_os_error();
            let raw = error.raw_os_error();
            if matches!(raw, Some(2 | 231)) && Instant::now() < open_deadline {
                std::thread::sleep(Duration::from_millis(40));
                continue;
            }
            return Err(error);
        };
        let mut file = unsafe { File::from_raw_handle(handle) };
        let mut server_pid = 0;
        if unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        super::with_verified_peer(server_pid, || Ok(pid), || {
            if file.write(request)? != request.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let deadline = Instant::now() + Duration::from_millis(io_wait_ms);
            wait_bytes(handle, 4, deadline)?;
            let mut length = [0; 4];
            file.read_exact(&mut length)?;
            let length = u32::from_le_bytes(length) as usize;
            if length == 0 || length > REPLY_LIMIT {
                return Err(io::ErrorKind::InvalidData.into());
            }
            wait_bytes(handle, length as u32, deadline)?;
            let mut reply = vec![0; length];
            file.read_exact(&mut reply)?;
            Ok(reply)
        })
    }
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn GetProcessTimes(
            process: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
    }
    fn norm_win_path(p: &str) -> String {
        let t = p.trim().replace('/', "\\");
        t.strip_prefix(r"\\?\")
            .unwrap_or(&t)
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
    fn query_handle_identity(h: Handle) -> Option<(u64, String)> {
        let mut create = FileTime { low: 0, high: 0 };
        let mut exit = FileTime { low: 0, high: 0 };
        let mut kernel = FileTime { low: 0, high: 0 };
        let mut user = FileTime { low: 0, high: 0 };
        if unsafe { GetProcessTimes(h, &mut create, &mut exit, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let ct = ((create.high as u64) << 32) | (create.low as u64);
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } == 0 {
            return None;
        }
        let image = String::from_utf16_lossy(&buf[..len as usize]);
        Some((ct, image))
    }
    /// Best-effort foreground handoff. Match the full executable path, never the window title.
    pub fn switch_to_peer() -> bool {
        #[link(name = "user32")]
        extern "system" {
            fn GetTopWindow(parent: Handle) -> Handle;
            fn GetWindow(w: Handle, cmd: u32) -> Handle;
            fn GetWindowThreadProcessId(w: Handle, pid: *mut u32) -> u32;
            fn IsWindowVisible(w: Handle) -> i32;
            fn IsIconic(w: Handle) -> i32;
            fn ShowWindowAsync(w: Handle, cmd: i32) -> i32;
            fn SetForegroundWindow(w: Handle) -> i32;
        }
        let own = std::process::id();
        let current = inspect_process(own);
        if current.image.is_empty() {
            return false;
        }
        // SAFETY: user32 owns these borrowed HWNDs. Invalidated handles return failure.
        // The only output pointer refers to a live local u32 for this synchronous call.
        unsafe {
            let mut window = GetTopWindow(null_mut());
            for _ in 0..2048 {
                if window.is_null() {
                    break;
                }
                let mut pid = 0;
                if IsWindowVisible(window) != 0
                    && GetWindowThreadProcessId(window, &mut pid) != 0
                    && pid != own
                    && pid != 0
                {
                    let other = inspect_process(pid);
                    if other.alive
                        && other.create_time != 0
                        && other.create_time < current.create_time
                        && other.image.eq_ignore_ascii_case(&current.image)
                    {
                        if IsIconic(window) != 0 {
                            ShowWindowAsync(window, 9);
                        }
                        return SetForegroundWindow(window) != 0;
                    }
                }
                window = GetWindow(window, 2);
            }
        }
        false
    }

    pub fn inspect_process(pid: u32) -> ProcessIdentity {
        if pid == 0 {
            return ProcessIdentity {
                alive: false,
                create_time: 0,
                image: String::new(),
                access_denied: false,
            };
        }
        // PROCESS_QUERY_LIMITED_INFORMATION (0x1000) | SYNCHRONIZE (0x00100000)
        let h = unsafe { OpenProcess(0x0010_1000, 0, pid) };
        if h.is_null() {
            let denied = io::Error::last_os_error().raw_os_error() == Some(5);
            return ProcessIdentity {
                alive: denied,
                create_time: 0,
                image: String::new(),
                access_denied: denied,
            };
        }
        let alive = unsafe { WaitForSingleObject(h, 0) == 258 };
        let (create_time, image) = if alive {
            query_handle_identity(h).unwrap_or((0, String::new()))
        } else {
            (0, String::new())
        };
        unsafe { CloseHandle(h) };
        // Also check whether we have PROCESS_TERMINATE right without signaling.
        let can_term = if alive {
            let th = unsafe { OpenProcess(0x0000_0001, 0, pid) };
            if !th.is_null() {
                unsafe { CloseHandle(th) };
                true
            } else {
                io::Error::last_os_error().raw_os_error() != Some(5)
            }
        } else {
            true
        };
        ProcessIdentity {
            alive,
            create_time,
            image,
            access_denied: alive && !can_term,
        }
    }
    pub fn terminate_verified_process(
        pid: u32,
        expected_create_time: u64,
        expected_image: &str,
    ) -> io::Result<bool> {
        if pid == 0 || expected_create_time == 0 || expected_image.is_empty() {
            return Ok(false);
        }
        // Open once with QUERY_LIMITED | TERMINATE | SYNCHRONIZE to prevent PID reuse TOCTOU.
        let h = unsafe { OpenProcess(0x0010_1001, 0, pid) };
        if h.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(87) {
                return Ok(false); // already exited
            }
            return Err(err);
        }
        let result = (|| {
            if unsafe { WaitForSingleObject(h, 0) } != 258 {
                return Ok(false); // already exited
            }
            let Some((ct, image)) = query_handle_identity(h) else {
                return Err(io::Error::last_os_error());
            };
            if ct != expected_create_time || norm_win_path(&image) != norm_win_path(expected_image)
            {
                return Ok(false); // PID reused by unrelated process; never terminate
            }
            if unsafe { TerminateProcess(h, 1) } == 0 {
                let err = io::Error::last_os_error();
                if unsafe { WaitForSingleObject(h, 0) } != 258 {
                    return Ok(true);
                }
                return Err(err);
            }
            let _ = unsafe { WaitForSingleObject(h, 5000) };
            Ok(true)
        })();
        unsafe { CloseHandle(h) };
        result
    }
    pub struct ProcessWatch(Handle);
    impl ProcessWatch {
        pub fn open(pid: u32) -> io::Result<Self> {
            let h = unsafe { OpenProcess(0x00100000, 0, pid) };
            if h.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(h))
            }
        }
        pub fn alive(&self) -> bool {
            unsafe { WaitForSingleObject(self.0, 0) == 258 }
        }
    }
    impl Drop for ProcessWatch {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    fn exchange_named(
        name: &str,
        request: &[u8],
        running_service_pid: impl FnOnce() -> io::Result<u32>,
    ) -> io::Result<Vec<u8>> {
        use std::{
            fs::File,
            io::{Read, Write},
            os::windows::io::FromRawHandle,
        };
        if request.is_empty() || request.len() > 4096 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Exact data rights, and prevent an impersonating server from adopting our token.
        let deadline = Instant::now() + Duration::from_secs(2);
        let handle = loop {
            let handle = unsafe {
                CreateFileW(
                    wide(name).as_ptr(),
                    OPERATOR_PIPE_ACCESS,
                    0,
                    null_mut(),
                    3,
                    0x0011_0000,
                    null_mut(),
                )
            };
            if handle != INVALID {
                break handle;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(231) || Instant::now() >= deadline {
                return Err(error);
            }
            std::thread::sleep(Duration::from_millis(30));
        };
        // A single write preserves the request as one pipe message.
        let mut file = unsafe { File::from_raw_handle(handle) };
        let mut server_pid = 0;
        if unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        super::with_verified_peer(server_pid, running_service_pid, || {
            if file.write(request)? != request.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let deadline = Instant::now() + Duration::from_secs(180);
            wait_bytes(handle, 4, deadline)?;
            let mut length = [0; 4];
            file.read_exact(&mut length)?;
            let length = u32::from_le_bytes(length) as usize;
            if length == 0 || length > REPLY_LIMIT {
                return Err(io::ErrorKind::InvalidData.into());
            }
            wait_bytes(handle, length as u32, deadline)?;
            let mut reply = vec![0; length];
            file.read_exact(&mut reply)?;
            Ok(reply)
        })
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    pub fn system_directory() -> io::Result<std::path::PathBuf> {
        let mut b = vec![0u16; 32768];
        let n = unsafe { GetSystemDirectoryW(b.as_mut_ptr(), b.len() as u32) };
        if n == 0 || n as usize >= b.len() {
            return Err(io::Error::last_os_error());
        }
        use std::os::windows::ffi::OsStringExt;
        Ok(std::ffi::OsString::from_wide(&b[..n as usize]).into())
    }
    pub fn create_private_file(path: &std::path::Path, sid: &str) -> io::Result<std::fs::File> {
        use std::os::windows::io::FromRawHandle;
        if !valid_operator_sid(sid) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut sd = null_mut();
        let acl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"));
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                acl.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: sd,
            inherit: 0,
        };
        let h = unsafe {
            CreateFileW(
                wide(&path.to_string_lossy()).as_ptr(),
                0xc0000000,
                5,
                (&mut attrs as *mut SecurityAttributes).cast(),
                1,
                0x100,
                null_mut(),
            )
        };
        unsafe { LocalFree(sd) };
        if h == INVALID {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { std::fs::File::from_raw_handle(h) })
    }
    #[repr(C)]
    struct ShellExecuteInfo {
        size: u32,
        mask: u32,
        window: Handle,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
        instance: Handle,
        idlist: Handle,
        class: *const u16,
        key: Handle,
        hotkey: u32,
        icon: Handle,
        process: Handle,
    }
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
        fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
        fn GetProcessId(h: Handle) -> u32;
    }
    pub struct ElevatedChild {
        handle: Handle,
        pid: u32,
        create_time: u64,
    }
    unsafe impl Send for ElevatedChild {}
    unsafe impl Sync for ElevatedChild {}
    impl ElevatedChild {
        pub fn pid(&self) -> u32 {
            self.pid
        }
        pub fn create_time(&self) -> u64 {
            self.create_time
        }
        pub fn alive(&self) -> bool {
            unsafe { WaitForSingleObject(self.handle, 0) == 258 }
        }
        pub fn exit_code(&self) -> Option<u32> {
            if self.alive() {
                return None;
            }
            let mut code = 1;
            if unsafe { GetExitCodeProcess(self.handle, &mut code) } != 0 {
                Some(code)
            } else {
                None
            }
        }
        pub fn wait_timeout(&self, ms: u32) -> bool {
            unsafe { WaitForSingleObject(self.handle, ms) == 0 }
        }
    }
    impl Drop for ElevatedChild {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.handle) };
        }
    }
    pub fn spawn_elevated(exe: &std::path::Path, parameters: &str) -> io::Result<ElevatedChild> {
        let file = wide(&exe.to_string_lossy());
        let verb = wide("runas");
        let args = wide(parameters);
        let mut i = ShellExecuteInfo {
            size: std::mem::size_of::<ShellExecuteInfo>() as u32,
            mask: 0x40,
            window: null_mut(),
            verb: verb.as_ptr(),
            file: file.as_ptr(),
            parameters: args.as_ptr(),
            directory: std::ptr::null(),
            show: 0,
            instance: null_mut(),
            idlist: null_mut(),
            class: std::ptr::null(),
            key: null_mut(),
            hotkey: 0,
            icon: null_mut(),
            process: null_mut(),
        };
        if unsafe { ShellExecuteExW(&mut i) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if i.process.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "ShellExecuteExW returned no process handle",
            ));
        }
        let pid = unsafe { GetProcessId(i.process) };
        let create_time = query_handle_identity(i.process).map(|(ct, _)| ct).unwrap_or(0);
        Ok(ElevatedChild {
            handle: i.process,
            pid,
            create_time,
        })
    }
    pub fn elevate(exe: &std::path::Path, parameters: &str) -> io::Result<u32> {
        let file = wide(&exe.to_string_lossy());
        let verb = wide("runas");
        let args = wide(parameters);
        let mut i = ShellExecuteInfo {
            size: std::mem::size_of::<ShellExecuteInfo>() as u32,
            mask: 0x40,
            window: null_mut(),
            verb: verb.as_ptr(),
            file: file.as_ptr(),
            parameters: args.as_ptr(),
            directory: std::ptr::null(),
            show: 0,
            instance: null_mut(),
            idlist: null_mut(),
            class: std::ptr::null(),
            key: null_mut(),
            hotkey: 0,
            icon: null_mut(),
            process: null_mut(),
        };
        if unsafe { ShellExecuteExW(&mut i) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let wait = unsafe { WaitForSingleObject(i.process, 240000) };
        let mut code = 1;
        unsafe {
            GetExitCodeProcess(i.process, &mut code);
            CloseHandle(i.process)
        };
        if wait != 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(code)
    }
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(window: Handle, text: *const u16, title: *const u16, style: u32) -> i32;
    }

    pub fn dialog(text: &str, choose: bool) -> i32 {
        // Replace embedded NUL from a displayed label rather than silently truncating.
        let text = wide(&text.replace('\0', "�"));
        unsafe {
            MessageBoxW(
                null_mut(),
                text.as_ptr(),
                wide("interconn-client").as_ptr(),
                if choose { 0x23 } else { 0 },
            )
        }
    }
}
#[cfg(windows)]
pub use native::{
    create_private_file, dialog, elevate, exchange, exchange_manager, exchange_portable,
    exchange_portable_wait, exchange_wg, inspect_process, installation_active, service_error,
    spawn_elevated, switch_to_peer, system_directory, takeover_active, terminate_verified_process,
    ElevatedChild,
    InstallationGuard, Pipe, ProcessWatch, TakeoverGuard,
};

// Allow only explicit local/domain user-shaped SIDs. No SDDL metacharacters,
// predefined broad trustees, or free-form security descriptors.
pub fn valid_operator_sid(sid: &str) -> bool {
    let Some(value) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<_> = value.split('-').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok()
        })
        && parts[3]
            .parse::<u32>()
            .is_ok_and(|rid| rid == 500 || rid >= 1000)
}

#[cfg(test)]
#[test]
fn operator_sid_is_not_an_sddl_fragment() {
    assert!(valid_operator_sid("S-1-5-21-10-20-30-1001"));
    assert!(valid_operator_sid("S-1-5-21-10-20-30-500")); // Built-in Administrator is a user, not a broad group.
    for bad in [
        "WD",
        "AU",
        "S-1-1-0",
        "S-1-5-21-10-20-30-513",
        "S-1-5-21-10-20-30-1001)(A;;GA;;;WD",
    ] {
        assert!(!valid_operator_sid(bad));
    }
}

#[cfg(any(windows, test))]
fn with_verified_peer<T>(
    peer: u32,
    service_pid: impl FnOnce() -> std::io::Result<u32>,
    send: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    if peer == 0 || service_pid()? != peer {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    send()
}

#[cfg(test)]
#[test]
fn peer_verification_precedes_any_write() {
    use std::{cell::Cell, io};
    let sent = Cell::new(0);
    let send = || {
        sent.set(sent.get() + 1);
        Ok(())
    };
    assert!(with_verified_peer(0, || Ok(0), send).is_err());
    assert!(with_verified_peer(81, || Ok(82), send).is_err());
    assert!(with_verified_peer(81, || Err(io::ErrorKind::NotFound.into()), send).is_err());
    assert_eq!(sent.get(), 0);
    assert!(with_verified_peer(81, || Ok(81), send).is_ok());
    assert_eq!(sent.get(), 1);
}

#[cfg(test)]
#[test]
fn operator_pipe_acl_includes_read_attributes_without_pipe_instance_creation() {
    const FILE_READ_DATA: u32 = 0x0000_0001;
    const FILE_WRITE_DATA: u32 = 0x0000_0002;
    const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0000_0004;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const DELETE: u32 = 0x0001_0000;

    // Required by CreateFileW (which adds SYNCHRONIZE | FILE_READ_ATTRIBUTES) + data I/O.
    assert_eq!(
        OPERATOR_PIPE_ACCESS,
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    );
    // Forbidden privilege-escalation or squatting bits must stay clear.
    for forbidden in [
        FILE_CREATE_PIPE_INSTANCE,
        FILE_WRITE_ATTRIBUTES,
        READ_CONTROL,
        WRITE_DAC,
        WRITE_OWNER,
        DELETE,
    ] {
        assert_eq!(OPERATOR_PIPE_ACCESS & forbidden, 0);
    }

    let sddl = operator_pipe_sddl("S-1-5-21-10-20-30-1001").unwrap();
    assert_eq!(
        sddl,
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100083;;;S-1-5-21-10-20-30-1001)"
    );
    assert!(operator_pipe_sddl("WD").is_err());
    assert!(operator_pipe_sddl("S-1-5-21-10-20-30-1001)(A;;GA;;;WD").is_err());

    let err = PipeOpError {
        stage: "create_named_pipe",
        os_error: Some(5),
        detail: "Access is denied.".into(),
    };
    assert_eq!(
        err.to_string(),
        "create_named_pipe (Win32 error 5): Access is denied."
    );
}

pub mod system;

#[cfg(windows)]
mod user_files;
#[cfg(windows)]
pub use user_files::UserFiles;
