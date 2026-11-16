use super::super::*;
use super::files::{private_file, read_bounded};
use std::{fs, io::Write, path::Path};

pub(in crate::contracts) fn default_poll() -> u64 {
    60
}

impl Settings {
    pub fn load(path: &Path) -> Result<Self> {
        let mut s: SettingsDocument =
            serde_json::from_slice(&read_bounded(path)?).map_err(|_| "invalid_settings")?;
        let url = url::Url::parse(&s.server).map_err(|_| "invalid_server")?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("server_requires_https_without_credentials_query_or_fragment".into());
        }
        if !(10..=86400).contains(&s.poll_seconds) || s.device_id.is_empty() {
            return Err("invalid_poll_or_device".into());
        }
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [&mut s.key_file, &mut s.state_dir, &mut s.sing_box] {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        // Never execute a PATH-selected core; the local operator chooses an explicit executable.
        if s.sing_box.is_relative() {
            s.sing_box = std::env::current_dir()
                .map_err(|_| "cwd_unavailable")?
                .join(&s.sing_box);
        }
        Ok(Self { document: s })
    }

    pub fn server(&self) -> &str {
        &self.document.server
    }
    pub fn device_id(&self) -> &str {
        &self.document.device_id
    }
    pub fn state_dir(&self) -> &Path {
        &self.document.state_dir
    }
    pub fn poll_seconds(&self) -> u64 {
        self.document.poll_seconds
    }
    pub fn initialize(path: &Path) -> Result<()> {
        let document = SettingsDocument {
            server: "https://dispatcher.example.invalid".into(),
            device_id: "desktop".into(),
            key_file: "client.key".into(),
            sing_box: if cfg!(windows) {
                "sing-box.exe"
            } else {
                "sing-box"
            }
            .into(),
            state_dir: "client-state".into(),
            poll_seconds: 60,
        };
        private_file(path, true)?
            .write_all(
                &serde_json::to_vec_pretty(&document).map_err(|_| "settings_encoding_failed")?,
            )
            .map_err(|_| "settings_write_failed".into())
    }
}
impl Credential {
    pub(super) fn load(s: &Settings) -> Result<Self> {
        let meta =
            fs::symlink_metadata(&s.document.key_file).map_err(|_| "key_file_unavailable")?;
        if !meta.is_file() || meta.len() > 256 {
            return Err("invalid_key_file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err("key_file_requires_0600".into());
            }
        }
        let token =
            String::from_utf8(read_bounded(&s.document.key_file)?).map_err(|_| "invalid_key")?;
        let token = token.trim();
        if !(32..=128).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("invalid_key".into());
        }
        Ok(Self {
            token: token.into(),
        })
    }
}
