//! Native Windows system queries and security-descriptor helpers.
//! Replaces `NativeSystem.cs` and `system.ps1` without CLR or PowerShell.

/// Validates a non-zero canonical GUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
pub fn normalize_machine_guid(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_matches(|c| c == '{' || c == '}');
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 5 {
        return Err("Unable to read local machine identity; no reusable credential was saved");
    }
    let expected = [8, 4, 4, 4, 12];
    let mut any_nonzero = false;
    for (part, len) in parts.iter().zip(expected) {
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Unable to read local machine identity; no reusable credential was saved");
        }
        if part.bytes().any(|b| b != b'0') {
            any_nonzero = true;
        }
    }
    if !any_nonzero {
        return Err("Unable to read local machine identity; no reusable credential was saved");
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Trusted owners for the protected `ProgramData\MarkoDesktop` tree: SYSTEM or Administrators.
pub fn is_trusted_install_owner(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-32-544")
}

/// Access mask bits that allow modifying files, directories, ACLs, or ownership.
pub const UNTRUSTED_WRITE_RIGHTS: u32 = 0x000D_0156;

#[cfg(windows)]
mod win {
    use super::{is_trusted_install_owner, normalize_machine_guid, UNTRUSTED_WRITE_RIGHTS};
    use crate::{system_directory, valid_operator_sid};
    use std::ffi::{c_void, OsString};
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::{null, null_mut};

    type Handle = *mut c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct SidIdentifierAuthority {
        value: [u8; 6],
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: Handle,
        inherit: i32,
    }

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn LocalFree(mem: Handle) -> Handle;
        fn CreateDirectoryW(path: *const u16, attrs: *const SecurityAttributes) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: Handle,
            len: u32,
            needed: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: Handle, string_sid: *mut *mut u16) -> i32;
        fn AllocateAndInitializeSid(
            authority: *const SidIdentifierAuthority,
            sub_authority_count: u8,
            sa0: u32,
            sa1: u32,
            sa2: u32,
            sa3: u32,
            sa4: u32,
            sa5: u32,
            sa6: u32,
            sa7: u32,
            sid: *mut Handle,
        ) -> i32;
        fn CheckTokenMembership(token: Handle, sid: Handle, is_member: *mut i32) -> i32;
        fn FreeSid(sid: Handle) -> Handle;
        fn RegOpenKeyExW(
            key: usize,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut Handle,
        ) -> i32;
        fn RegQueryValueExW(
            key: Handle,
            value_name: *const u16,
            reserved: *mut u32,
            kind: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegCloseKey(key: Handle) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut Handle,
            size: *mut u32,
        ) -> i32;
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            owner: *mut Handle,
            group: *mut Handle,
            dacl: *mut Handle,
            sacl: *mut Handle,
            sd: *mut Handle,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            sd: Handle,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            acl: Handle,
            info: Handle,
            len: u32,
            class: u32,
        ) -> i32;
        fn GetAce(acl: Handle, index: u32, ace: *mut Handle) -> i32;
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            description: *const u16,
            entropy: *const DataBlob,
            reserved: Handle,
            prompt: Handle,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            description: *mut *mut u16,
            entropy: *const DataBlob,
            reserved: Handle,
            prompt: Handle,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            flags: u32,
            token: Handle,
            path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: Handle);
    }

    struct LocalMem(Handle);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct OwnedSid(Handle);
    impl Drop for OwnedSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeSid(self.0);
                }
            }
        }
    }

    struct RegKey(Handle);
    impl Drop for RegKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn wide_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        OsString::from_wide(slice).to_string_lossy().into_owned()
    }

    unsafe fn sid_to_string(sid: Handle) -> io::Result<String> {
        let mut wide: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalMem(wide.cast());
        Ok(unsafe { wide_ptr_to_string(wide) })
    }

    pub fn current_user_sid() -> io::Result<String> {
        let mut token: Handle = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut buf = vec![0usize; 128];
        let mut needed = 0u32;
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                1, // TokenUser
                buf.as_mut_ptr().cast(),
                (buf.len() * std::mem::size_of::<usize>()) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        unsafe { sid_to_string(buf[0] as Handle) }
    }

    pub fn is_administrator() -> io::Result<bool> {
        let authority = SidIdentifierAuthority {
            value: [0, 0, 0, 0, 0, 5], // SECURITY_NT_AUTHORITY
        };
        let mut sid: Handle = null_mut();
        if unsafe {
            AllocateAndInitializeSid(
                &authority,
                2,
                32,  // SECURITY_BUILTIN_DOMAIN_RID
                544, // DOMAIN_ALIAS_RID_ADMINS
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _guard = OwnedSid(sid);
        let mut member = 0i32;
        if unsafe { CheckTokenMembership(null_mut(), sid, &mut member) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(member != 0)
    }

    pub fn machine_guid() -> io::Result<String> {
        const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
        const KEY_READ: u32 = 0x0002_0019;
        const REG_SZ: u32 = 1;
        let subkey = wide_str(r"SOFTWARE\Microsoft\Cryptography");
        let value_name = wide_str("MachineGuid");
        let mut hkey: Handle = null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let _guard = RegKey(hkey);
        let mut kind = 0u32;
        let mut bytes = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                null_mut(),
                &mut kind,
                null_mut(),
                &mut bytes,
            )
        };
        if rc != 0 || kind != REG_SZ || bytes == 0 || bytes > 512 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Unable to read local machine identity; no reusable credential was saved",
            ));
        }
        let mut buf = vec![0u16; (bytes as usize + 1) / 2];
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                null_mut(),
                &mut kind,
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let text = OsString::from_wide(&buf[..len]).to_string_lossy().into_owned();
        normalize_machine_guid(&text)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
    }

    pub fn dpapi_protect(data: &[u8], local_machine: bool) -> io::Result<Vec<u8>> {
        let input = DataBlob {
            cb_data: u32::try_from(data.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DPAPI payload too large"))?,
            pb_data: data.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: null_mut(),
        };
        let flags = 0x1 | if local_machine { 0x4 } else { 0 };
        if unsafe {
            CryptProtectData(
                &input,
                null(),
                null(),
                null_mut(),
                null_mut(),
                flags,
                &mut output,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalMem(output.pb_data.cast());
        if output.pb_data.is_null() {
            return Ok(Vec::new());
        }
        Ok(unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize) }.to_vec())
    }

    pub fn dpapi_unprotect(data: &[u8], local_machine: bool) -> io::Result<Vec<u8>> {
        let input = DataBlob {
            cb_data: u32::try_from(data.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DPAPI payload too large"))?,
            pb_data: data.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: null_mut(),
        };
        let flags = 0x1 | if local_machine { 0x4 } else { 0 };
        if unsafe {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null_mut(),
                null_mut(),
                flags,
                &mut output,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalMem(output.pb_data.cast());
        if output.pb_data.is_null() {
            return Ok(Vec::new());
        }
        Ok(unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize) }.to_vec())
    }

    pub fn program_data_root() -> io::Result<PathBuf> {
        // FOLDERID_ProgramData = {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}
        const FOLDERID_PROGRAM_DATA: Guid = Guid {
            data1: 0x62AB_5D82,
            data2: 0xFDC1,
            data3: 0x4DC3,
            data4: [0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97],
        };
        let mut wide: *mut u16 = null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_PROGRAM_DATA, 0, null_mut(), &mut wide) };
        if hr != 0 || wide.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("SHGetKnownFolderPath(ProgramData) failed: HRESULT 0x{hr:08x}"),
            ));
        }
        struct CoMem(*mut u16);
        impl Drop for CoMem {
            fn drop(&mut self) {
                unsafe {
                    CoTaskMemFree(self.0.cast());
                }
            }
        }
        let _guard = CoMem(wide);
        let base = unsafe { wide_ptr_to_string(wide) };
        Ok(PathBuf::from(base).join("MarkoDesktop"))
    }

    pub fn verify_protected_dir(path: &Path) -> io::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Reparse point in protected installation",
            ));
        }
        let w = wide_path(path);
        let mut owner: Handle = null_mut();
        let mut dacl: Handle = null_mut();
        let mut sd: Handle = null_mut();
        // SE_FILE_OBJECT = 1, OWNER_SECURITY_INFORMATION (1) | DACL_SECURITY_INFORMATION (4)
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                1,
                1 | 4,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _guard = LocalMem(sd);
        if owner.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Installation directory has an untrusted owner; nothing changed",
            ));
        }
        let owner_sid = unsafe { sid_to_string(owner)? };
        if !is_trusted_install_owner(&owner_sid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Installation directory has an untrusted owner; nothing changed",
            ));
        }
        let mut control = 0u16;
        let mut rev = 0u32;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SE_DACL_PROTECTED = 0x1000
        if (control & 0x1000) == 0 || dacl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Installation ACL is not protected; nothing changed",
            ));
        }
        let mut size_info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut size_info as *mut AclSizeInformation).cast(),
                std::mem::size_of::<AclSizeInformation>() as u32,
                2, // AclSizeInformation
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        for idx in 0..size_info.ace_count {
            let mut ace_ptr: Handle = null_mut();
            if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*(ace_ptr as *const AceHeader) };
            // ACCESS_ALLOWED_ACE_TYPE = 0
            if header.ace_type == 0 {
                let ace = unsafe { &*(ace_ptr as *const AccessAllowedAce) };
                let sid_ptr = (&ace.sid_start as *const u32) as Handle;
                let sid = unsafe { sid_to_string(sid_ptr)? };
                if !is_trusted_install_owner(&sid) && (ace.mask & UNTRUSTED_WRITE_RIGHTS) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Installation directory writable by another principal",
                    ));
                }
            }
        }
        Ok(())
    }

    fn prepare_protected_dir(path: &Path, users_read: bool) -> io::Result<()> {
        if path.exists() {
            return verify_protected_dir(path);
        }
        let sddl = if users_read {
            "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
        } else {
            "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        };
        let mut sd: Handle = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_str(sddl).as_ptr(),
                1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalMem(sd);
        let sa = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: sd,
            inherit: 0,
        };
        if unsafe { CreateDirectoryW(wide_path(path).as_ptr(), &sa) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(183) {
                return Err(err);
            }
        }
        verify_protected_dir(path)
    }

    pub fn prepare_protected_root() -> io::Result<PathBuf> {
        let root = program_data_root()?;
        prepare_protected_dir(&root, true)?;
        prepare_protected_dir(&root.join("private"), false)?;
        prepare_protected_dir(&root.join("public"), true)?;
        prepare_protected_dir(&root.join("bin"), true)?;
        Ok(root)
    }

    pub fn verify_protected_root() -> io::Result<PathBuf> {
        let root = program_data_root()?;
        verify_protected_dir(&root)?;
        verify_protected_dir(&root.join("private"))?;
        verify_protected_dir(&root.join("bin"))?;
        Ok(root)
    }

    pub fn grant_service_operator_acl(sid: &str, services: &[&str]) -> io::Result<()> {
        if !valid_operator_sid(sid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid operator SID",
            ));
        }
        let sc = system_directory()?.join("sc.exe");
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRPWP;;;{sid})");
        for name in services {
            let out = Command::new(&sc)
                .args(["sdset", name, &sddl])
                .creation_flags(0x0800_0000)
                .output()?;
            if !out.status.success() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Cannot grant bounded service control for {name}"),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win::{
    current_user_sid, dpapi_protect, dpapi_unprotect, grant_service_operator_acl,
    is_administrator, machine_guid, prepare_protected_root, program_data_root,
    verify_protected_dir, verify_protected_root,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_guid_rejects_empty_and_zero_guids() {
        assert_eq!(
            normalize_machine_guid("{12345678-9ABC-DEF0-1234-56789ABCDEF0}").unwrap(),
            "12345678-9abc-def0-1234-56789abcdef0"
        );
        assert!(normalize_machine_guid("00000000-0000-0000-0000-000000000000").is_err());
        assert!(normalize_machine_guid("not-a-guid").is_err());
    }

    #[test]
    fn trusted_owner_allows_only_system_and_admins() {
        assert!(is_trusted_install_owner("S-1-5-18"));
        assert!(is_trusted_install_owner("S-1-5-32-544"));
        assert!(!is_trusted_install_owner("S-1-5-32-545"));
        assert!(!is_trusted_install_owner("S-1-5-21-1-2-3-1001"));
    }
}
