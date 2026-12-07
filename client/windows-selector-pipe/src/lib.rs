#![deny(unsafe_op_in_unsafe_fn)]

//! Single local, bounded message-mode selector pipe. The SCM configuration owns the ACL.
#[cfg(windows)]
mod native {
    use super::valid_operator_sid;
    use std::{
        ffi::c_void,
        io,
        ptr::null_mut,
        time::{Duration, Instant},
    };

    type Handle = *mut c_void;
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
            if !valid_operator_sid(sid) {
                return Err("invalid selector operator SID");
            }
            // Avoid GENERIC_WRITE / FILE_APPEND_DATA: on pipes that bit grants
            // FILE_CREATE_PIPE_INSTANCE. The operator gets only read/write-data.
            let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100003;;;{sid})"));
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
                return Err("selector pipe ACL rejected");
            }
            let mut attributes = SecurityAttributes {
                length: std::mem::size_of::<SecurityAttributes>() as u32,
                descriptor,
                inherit: 0,
            };
            let handle = unsafe {
                // DUPLEX | FIRST_INSTANCE; MESSAGE | READMODE_MESSAGE | NOWAIT | REJECT_REMOTE_CLIENTS
                let result = CreateNamedPipeW(
                    wide(r"\\.\pipe\MarkoV1Selector").as_ptr(),
                    0x0008_0003,
                    0x0f,
                    1,
                    65540,
                    4096,
                    0,
                    &mut attributes,
                );
                LocalFree(descriptor);
                result
            };
            if handle == INVALID {
                return Err("cannot create exclusive selector pipe");
            }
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
            if self.connected.is_none() {
                if unsafe { ConnectNamedPipe(self.handle, null_mut()) } == 0 {
                    match io::Error::last_os_error().raw_os_error() {
                        Some(535) => (),            // connected before ConnectNamedPipe
                        Some(536) => return Ok(()), // listening
                        Some(232) => {
                            self.disconnect();
                            return Ok(());
                        }
                        _ => return Err("selector pipe connection failed"),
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
            if reply.is_empty() || reply.len() > 65536 {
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
            }
            Ok(())
        }
    }
    pub fn exchange(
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
                    wide(r"\\.\pipe\MarkoV1Selector").as_ptr(),
                    0x0010_0003,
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
            let mut length = [0; 4];
            file.read_exact(&mut length)?;
            let length = u32::from_le_bytes(length) as usize;
            if length == 0 || length > 65536 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut reply = vec![0; length];
            file.read_exact(&mut reply)?;
            Ok(reply)
        })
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
                wide("Marko — Forward Proxy").as_ptr(),
                if choose { 0x23 } else { 0 },
            )
        }
    }
}
#[cfg(windows)]
pub use native::{dialog, exchange, Pipe};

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
        && parts[3].parse::<u32>().is_ok_and(|rid| rid >= 1000)
}

#[cfg(test)]
#[test]
fn operator_sid_is_not_an_sddl_fragment() {
    assert!(valid_operator_sid("S-1-5-21-10-20-30-1001"));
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
