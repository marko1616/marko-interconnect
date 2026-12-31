use super::{Budget, Change, Intent, Phase, Roles};
use serde_json::Value;
use std::time::{Duration, Instant};

impl Budget {
    pub fn allow(&mut self, change: Change, now: Instant) -> bool {
        if matches!(change, Change::Detached | Change::Interrupted) {
            return true;
        }
        self.failures
            .retain(|x| now.duration_since(*x) < Duration::from_secs(60));
        if self.failures.len() >= 3 {
            return false;
        }
        self.failures.push_back(now);
        true
    }
}

impl Intent {
    pub fn finish(
        &mut self,
        before: Roles,
        request: &Value,
        response: &Value,
    ) -> Result<Phase, String> {
        // An acknowledged rollback to the *same* installation may retain the
        // old commitment. A broken channel cannot authorize this transition.
        if response["reply"]["ok"] == false
            && (request["action"] == "install"
                || (request["action"] == "control" && request["payload"]["op"] == "configure"))
            && response["identity"] == self.identity
            && response["roles"] == serde_json::json!(before)
        {
            self.roles = before;
        }
        self.commit(request, response)?;
        self.observe(response)
    }

    // Only compare acknowledged supervisor roles, not a transient capture retry.
    // Check *after* revocation/commit so a requested stop cannot cause a restart.
    pub fn observe(&self, response: &Value) -> Result<Phase, String> {
        let actual: Roles = serde_json::from_value(response["roles"].clone())
            .map_err(|_| "Invalid role observation")?;
        let detached = response["detached"]
            .as_bool()
            .ok_or("Missing adapter state")?;
        if actual.tun && !actual.forward {
            return Err("TUN without Forward".into());
        }
        if (self.roles.wg && !actual.wg)
            || (self.roles.forward && !actual.forward)
            || (detached && (self.roles.wg || self.roles.tun))
        {
            return Ok(Phase::Replacing(Change::RoleLost));
        }
        if detached && self.parked_proxy(response).is_none() {
            return Ok(Phase::Replacing(Change::Detached));
        }
        Ok(Phase::Serving)
    }

    pub fn interrupt(&mut self, request: &Value) -> Result<Phase, String> {
        let next = match request["action"].as_str() {
            Some("shutdown") => Phase::Closing,
            Some("control")
                if matches!(
                    request["payload"]["op"].as_str(),
                    Some("stop_all" | "stop_forward" | "stop_wg")
                ) =>
            {
                Phase::Replacing(Change::Interrupted)
            }
            _ => return Err("Restoring previous network session; please wait.".into()),
        };
        self.roles.before(request);
        Ok(next)
    }
}

// Detached is *never* authority to uninstall. Only ignore the matching Down
// row in a complete, consistent inventory emitted by the verified helper.
pub(in crate::v1::desktop) fn detached_row(t: &Value, a: &Value) -> bool {
    let Some(name) = a["name"].as_str() else {
        return false;
    };
    let Some(pin) = super::pinned_device(name) else {
        return false;
    };
    a["up"] == false
        && a["guid"].as_str().is_some_and(|guid| {
            pin.rsplit('\\')
                .next()
                .is_some_and(|id| id.eq_ignore_ascii_case(guid))
        })
        && t["collision"].as_array().is_some_and(Vec::is_empty)
        && t["detached"]
            .as_array()
            .is_some_and(|xs| xs.iter().any(|v| v == name))
        && t["stale"]
            .as_array()
            .is_some_and(|xs| !xs.iter().any(|v| v == name))
}
