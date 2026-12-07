#![cfg_attr(windows, windows_subsystem = "windows")]
#![forbid(unsafe_code)]

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use marko_windows_selector_pipe::dialog;
    if let Err(message) = gui::run() {
        dialog(message, false);
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod gui {
    use marko_interconnect_dispatcher_client::v1::Member;
    use marko_windows_selector_pipe::{dialog, exchange};
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Deserialize)]
    struct View {
        groups: BTreeMap<String, Group>,
        names: BTreeMap<String, String>,
    }
    #[derive(Deserialize)]
    struct Group {
        selected: Member,
        members: Vec<Member>,
    }
    impl View {
        fn label(&self, member: &Member) -> String {
            match member {
                Member::Group(id) => format!("Group: {id}"),
                Member::Node(id) => self.names.get(id).cloned().unwrap_or_else(|| id.clone()),
            }
        }
        fn path(&self, mut member: Member) -> String {
            let mut labels = Vec::new();
            for _ in 0..32 {
                labels.push(self.label(&member));
                let Member::Group(ref id) = member else { break };
                let Some(group) = self.groups.get(id) else {
                    break;
                };
                member = group.selected.clone();
            }
            labels.join(" → ")
        }
    }
    fn view() -> Result<View, &'static str> {
        let bytes = exchange(br#"{"op":"view"}"#).map_err(|_| {
            "Cannot read selector. Is the forward service running and your account authorized?"
        })?;
        serde_json::from_slice(&bytes)
            .map_err(|_| "The forward service did not return a selector view.")
    }
    pub fn run() -> Result<(), &'static str> {
        loop {
            let current = view()?;
            let mut changed = false;
            'groups: for (id, group) in &current.groups {
                match dialog(&format!("{id}\nCurrent: {}\n\nYes: choose a member · No: next group · Cancel: close",
                    current.path(group.selected.clone())), true) {
                    6 => (),
                    7 => continue,
                    _ => return Ok(()),
                }
                for member in &group.members {
                    match dialog(
                        &format!(
                            "{id}\nChoose: {}\n\nYes: apply · No: next member · Cancel: close",
                            current.path(member.clone())
                        ),
                        true,
                    ) {
                        6 => (),
                        7 => continue,
                        _ => return Ok(()),
                    }
                    let request = serde_json::to_vec(&serde_json::json!({
                        "op":"select","group":id,"member":member
                    }))
                    .map_err(|_| "Cannot encode selection.")?;
                    let ack = exchange(&request)
                        .map_err(|_| "No acknowledgement. Selection could not be confirmed.")?;
                    if ack != b"ok" {
                        return Err("The forward service rejected the selection.");
                    }
                    let after = view()?;
                    if !after.groups.get(id).is_some_and(|g| g.selected == *member) {
                        return Err("The current selection does not match the request.");
                    }
                    dialog(
                        &format!("Selected: {id} → {}", after.path(member.clone())),
                        false,
                    );
                    changed = true;
                    break 'groups;
                }
            }
            if !changed {
                return Ok(());
            }
        }
    }
}
