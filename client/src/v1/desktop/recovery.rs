//! The ordinary process may ask for inspection. Only local, elevated evidence
//! matching the request and independently reloaded journal authorizes removal.
mod contract;
use super::{
    is_owned_capture_adapter_name, norm_path,
    supervision::{matches_device, pinned_device},
    OrphanTarget, RuntimeState,
};
pub(super) use contract::{Inspection, Verified};

impl Inspection {
    pub(super) fn detail(&self) -> String {
        format!(
            "[{}] {} (elevated={}, Wintun candidates={}, exact={})",
            self.stage, self.error, self.elevated, self.wintun_count, self.exact_lookup
        )
    }

    pub(super) fn observed(&self, name: &str) -> Result<&str, String> {
        if self.name != name || !self.ok || self.stage != "verified" || self.instance_id.is_empty()
        {
            return Err(self.detail());
        }
        Ok(&self.instance_id)
    }

    pub(super) fn inconclusive(&self) -> bool {
        !self.ok
            && !self.elevated
            && matches!(
                self.code.as_str(),
                "zero_match"
                    | "name_unreadable"
                    | "description_unreadable"
                    | "pnp_enum_failed"
                    | "devnode_unknown"
            )
    }

    pub(super) fn candidate(
        &self,
        name: &str,
        owned: &str,
        schema: u32,
        manual: bool,
    ) -> Result<OrphanTarget, String> {
        if self.name != name
            || !is_owned_capture_adapter_name(name)
            || (!owned.is_empty() && owned != name)
        {
            return Err("Capture identity or ownership changed; refusing recovery".into());
        }
        let instance_id = match self.observed(name) {
            Ok(id) if matches_device(schema, name, id) => id.to_owned(),
            Ok(_) => {
                return Err(format!(
                    "Device identity changed for {name}; nothing removed"
                ))
            }
            Err(_) if manual && self.inconclusive() && schema == 2 && owned == name => {
                // A predicted ID is only a constraint on a later inspection.
                pinned_device(name).ok_or_else(|| self.detail())?
            }
            Err(reason) => return Err(reason),
        };
        Ok(OrphanTarget {
            name: name.into(),
            instance_id,
            owned_record: owned.into(),
        })
    }

    pub(super) fn verify(
        &self,
        target: &OrphanTarget,
        state: Option<&RuntimeState>,
        root: &str,
        binding: Option<&(u32, String)>,
    ) -> Result<Verified, String> {
        if !self.elevated {
            return Err("Administrator inspection did not receive an elevated token".into());
        }
        let id = self.observed(&target.name)?;
        if !is_owned_capture_adapter_name(&target.name)
            || !id.eq_ignore_ascii_case(&target.instance_id)
        {
            return Err("Device changed after UAC; nothing removed".into());
        }
        let owned = match (state, binding) {
            (Some(st), Some((schema, run)))
                if st.schema == *schema
                    && st.run_id == *run
                    && norm_path(&st.root_dir) == norm_path(root)
                    && !st.clean_exit
                    && matches_device(st.schema, &target.name, id) =>
            {
                st.capture_adapter.as_deref().unwrap_or("")
            }
            (None, None) => "",
            _ => return Err("Runtime receipt changed during elevation; retry Recover".into()),
        };
        if owned != target.owned_record
            || (!owned.is_empty() && owned != target.name)
            || (binding.is_some_and(|(schema, _)| *schema == 2) && owned.is_empty())
        {
            return Err("Capture ownership changed after UAC; nothing removed".into());
        }
        Ok(Verified(OrphanTarget {
            name: target.name.clone(),
            instance_id: id.into(),
            owned_record: owned.into(),
        }))
    }
}

impl Verified {
    pub(super) fn target(&self) -> &OrphanTarget {
        &self.0
    }
}

#[cfg(test)]
mod tests;
