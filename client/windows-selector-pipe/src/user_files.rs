use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    sync::Arc,
};

type Handle = *mut c_void;
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
}
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn ImpersonateLoggedOnUser(token: Handle) -> i32;
    fn RevertToSelf() -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: Handle,
        len: u32,
        needed: *mut u32,
    ) -> i32;
    fn EqualSid(a: Handle, b: Handle) -> i32;
}

#[derive(Clone)]
pub struct UserFiles(Arc<OwnedHandle>);
impl UserFiles {
    pub fn from_parent(pid: u32) -> io::Result<Self> {
        let process = unsafe { OpenProcess(0x1000, 0, pid) }; // QUERY_LIMITED_INFORMATION
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let token = open_token(process.as_raw_handle(), 0x000a)?;
        let own = open_token(unsafe { GetCurrentProcess() }, 0x0008)?;
        let parent_sid = user_info(&token)?;
        let own_sid = user_info(&own)?;
        // TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is PSID.
        // Keep both buffers live and aligned until EqualSid returns.
        let equal = unsafe { EqualSid(parent_sid[0] as Handle, own_sid[0] as Handle) } != 0;
        if !equal {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "GUI parent belongs to another Windows user",
            ));
        }
        Ok(Self(Arc::new(token)))
    }

    pub fn run<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        if unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }
        let _revert = Revert;
        f()
    }
}

fn open_token(process: Handle, access: u32) -> io::Result<OwnedHandle> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(process, access, &mut token) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(token) })
    }
}
fn user_info(token: &OwnedHandle) -> io::Result<Vec<usize>> {
    let mut data = vec![0usize; 128];
    let mut needed = 0;
    // TOKEN_USER (1) contains a single SID, far below this aligned 1-KiB buffer.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            1,
            data.as_mut_ptr().cast(),
            (data.len() * std::mem::size_of::<usize>()) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(data)
}
