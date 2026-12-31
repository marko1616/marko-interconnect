//! Session-local role commitments, never a replay queue of GUI commands.
mod contract;
mod transitions;
pub(super) use contract::{Budget, Change, Phase};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};
pub(super) use transitions::detached_row;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Roles {
    pub forward: bool,
    pub wg: bool,
    pub tun: bool,
}

impl Roles {
    pub fn proxy_only(self) -> bool {
        self.forward && !self.tun && !self.wg
    }

    pub fn active(self) -> bool {
        self.forward || self.wg
    }

    // Revoke before crossing the process boundary, even if the worker dies
    // after accepting the request but before returning a reply.
    pub fn before(&mut self, request: &Value) {
        match request["action"].as_str() {
            Some("forget" | "shutdown" | "install") => *self = Self::default(),
            Some("control") => match request["payload"]["op"].as_str() {
                Some("stop_all" | "configure") => *self = Self::default(),
                Some("stop_forward") => {
                    self.forward = false;
                    self.tun = false;
                }
                Some("stop_wg") => self.wg = false,
                _ => (),
            },
            _ => (),
        }
    }
}

/// A retired adapter cannot acquire another lease. A healthy mixed proxy
/// does not need one; defer the costly Job handoff to the next user attach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ParkedProxy {
    wg_configured: bool,
}

impl ParkedProxy {
    pub fn needs_fresh_owner(self, request: &super::Request) -> bool {
        use super::Request;
        match request {
            Request::Configure { preferences, .. } => preferences.tun_enabled(),
            Request::StartWg | Request::Start | Request::StartLatest | Request::StartCached => self.wg_configured,
            _ => false,
        }
    }
}

/// Only successful changes to user intent can commit a new restore plan.
/// A status reply about a transient outage must never erase desired roles.
#[derive(Default)]
pub(super) struct Intent {
    pub roles: Roles,
    identity: String,
    choices: serde_json::Map<String, Value>,
}

impl Intent {
    pub fn parked_proxy(&self, response: &Value) -> Option<ParkedProxy> {
        if self.roles.proxy_only()
            && !self.identity.is_empty()
            && response["identity"] == self.identity
            && response["detached"] == true
            && serde_json::from_value::<Roles>(response["roles"].clone()).ok() == Some(self.roles)
        {
            return Some(ParkedProxy {
                wg_configured: response["parked_proxy_wg"].as_bool()?,
            });
        }
        None
    }

    pub fn commit(&mut self, request: &Value, response: &Value) -> Result<(), String> {
        if response["reply"]["ok"] != true {
            return Ok(());
        }
        let action = request["action"].as_str();
        let op = request["payload"]["op"].as_str();
        if action == Some("control") && op == Some("select") {
            let group = request["payload"]["group"]
                .as_str()
                .ok_or("Missing group")?;
            self.choices
                .insert(group.into(), request["payload"]["member"].clone());
        }
        // These commands can only subtract intent. A delayed observation may
        // still show the revoked role, or may already have lost its sibling.
        if matches!(action, Some("forget" | "shutdown"))
            || (action == Some("control")
                && matches!(op, Some("stop_forward" | "stop_wg" | "stop_all")))
        {
            self.roles.before(request);
            if !self.roles.forward {
                self.choices.clear();
            }
            return Ok(());
        }
        if action == Some("install")
            || (action == Some("control")
                && matches!(
                    op,
                    Some("start" | "start_latest" | "start_cached" | "start_wg" | "configure")
                ))
        {
            let mut roles: Roles = serde_json::from_value(response["roles"].clone())
                .map_err(|_| "Invalid role commitment")?;
            if roles.tun && !roles.forward {
                return Err("Invalid TUN commitment".into());
            }
            if action == Some("control") && op == Some("start_wg") {
                roles.forward = self.roles.forward;
                roles.tun = self.roles.tun;
            }
            let identity = response["identity"]
                .as_str()
                .filter(|x| !x.is_empty())
                .ok_or("Missing session identity")?;
            if !roles.forward || action == Some("install") {
                self.choices.clear();
            }
            self.roles = roles;
            self.identity = identity.to_owned();
        }
        Ok(())
    }

    pub fn restore(&self) -> Option<Value> {
        self.roles.active().then(|| {
            serde_json::json!({"action":"resume-generation","roles":self.roles,
            "identity":self.identity,"choices":self.choices})
        })
    }

    pub fn accept_restore(&mut self, response: &Value) -> Result<(), String> {
        if response["reply"]["ok"] != true {
            return Err(response["reply"]["error"]
                .as_str()
                .unwrap_or("Recovery failed")
                .into());
        }
        if serde_json::to_value(self.roles).ok().as_ref() != Some(&response["roles"]) {
            return Err("Recovered roles differ from confirmed intent".into());
        }
        if !self.roles.active()
            || self.identity.is_empty()
            || response["identity"] != self.identity
            || response["detached"] != false
        {
            return Err("Replacement identity or adapter changed".into());
        }
        Ok(())
    }
}

pub(super) fn prior_failure(finished: bool, reason: &str) -> bool {
    finished || reason == "WireGuard engine exited"
}

/// Schema 2 pre-commits the adapter GUID before Wintun creation. Never
/// silently apply a legacy name-only check to an unknown receipt version.
pub(super) fn matches_device(schema: u32, name: &str, id: &str) -> bool {
    schema == 1
        || (schema == 2 && pinned_device(name).is_some_and(|pin| pin.eq_ignore_ascii_case(id)))
}

pub(super) fn pinned_device(name: &str) -> Option<String> {
    let h = name.strip_prefix("Interconn-")?;
    if h.len() != 32 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!(
        r"SWD\WINTUN\{{{}-{}-{}-{}-{}}}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

// Dedicated inherited pipes; bounded frames, no JSON contents in transport errors.
pub(super) fn send(mut w: impl Write, data: &[u8]) -> io::Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(data)?;
    w.flush()
}
pub(super) fn receive(mut r: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    r.read_exact(&mut size)?;
    let n = u32::from_le_bytes(size) as usize;
    if n == 0 || n > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; n];
    r.read_exact(&mut data)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn stops_revoke_before_reply_even_when_worker_dies() {
        for (op, expected) in [
            ("stop_all", (false, false, false)),
            ("stop_wg", (true, false, true)),
            ("stop_forward", (false, true, false)),
            ("configure", (false, false, false)),
            ("status", (true, true, true)),
        ] {
            let mut r = Roles {
                forward: true,
                wg: true,
                tun: true,
            };
            r.before(&json!({"action":"control","payload":{"op":op}}));
            assert_eq!((r.forward, r.wg, r.tun), expected);
            assert_eq!(r.active(), expected.0 || expected.1);
        }
        for action in ["forget", "shutdown", "install"] {
            let mut r = Roles {
                forward: true,
                wg: true,
                tun: false,
            };
            r.before(&json!({"action":action}));
            assert!(!r.active());
        }
    }
    #[test]
    fn committed_intent_is_not_a_replay_buffer() {
        let mut plan = Intent::default();
        let install = json!({"action":"install","payload":{"token":"NEVER-REPLAY"}});
        let ok = json!({"reply":{"ok":true},"identity":"fingerprint","detached":false,"roles":{"wg":true,"forward":true,"tun":true}});
        plan.commit(&install, &json!({"reply":{"ok":false}}))
            .unwrap();
        assert!(plan.restore().is_none());
        plan.commit(&install, &ok).unwrap();
        let pick = json!({"action":"control","payload":{"op":"select","group":"main","member":{"node":"A"}}});
        plan.commit(&pick, &ok).unwrap();
        plan.commit(
            &json!({"action":"control","payload":{"op":"status"}}),
            &json!({"reply":{"ok":true}}),
        )
        .unwrap();
        let replay = plan.restore().unwrap();
        assert_eq!(replay["choices"]["main"]["node"], "A");
        assert!(!replay.to_string().contains("NEVER-REPLAY"));
        plan.accept_restore(&ok).unwrap();
        plan.roles
            .before(&json!({"action":"control","payload":{"op":"stop_wg"}}));
        assert!(plan.accept_restore(&ok).is_err());
        assert_eq!(plan.restore().unwrap()["roles"]["wg"], false);
        plan.roles.before(&json!({"action":"shutdown"}));
        assert!(plan.restore().is_none());
    }

    #[test]
    fn journal_pins_the_device_even_when_an_alias_is_reused() {
        let n = "Interconn-0123456789abcdef0123456789abcdef";
        let id = r"SWD\WINTUN\{01234567-89AB-CDEF-0123-456789ABCDEF}";
        assert!(matches_device(2, n, id));
        assert!(!matches_device(2, n, &id.replace("4567", "5678")));
        assert!(!matches_device(3, n, id));
        assert!(!matches_device(2, "Interconn-bad", id));
    }
    #[test]
    fn framed_io_is_bounded_and_truncation_is_not_success() {
        let mut buf = Vec::new();
        send(&mut buf, b"hello").unwrap();
        assert_eq!(receive(&buf[..], 5).unwrap(), b"hello");
        for end in 0..buf.len() {
            assert!(receive(&buf[..end], 5).is_err())
        }
        assert!(receive(&buf[..], 4).is_err());
        assert!(receive(&[0u8; 4][..], 4).is_err());
    }
}

#[cfg(test)]
mod matrix;
