//! V1 Windows policy consumer. Wire documents never confer dialing authority.
mod policy;
pub use policy::{Action, Context, Decision, Dns, Member, Policy, Route};
mod projection;
pub use projection::{Dial, Pair, WireGuard};
mod transport;
pub use transport::{Catalog, Documents, Entry, Source, Status};
#[cfg(any(windows, test))]
mod forward;
#[cfg(windows)]
pub use forward::serve;
#[cfg(windows)]
mod service;
#[cfg(windows)]
pub use service::{dispatch_service, FORWARD_SERVICE_NAME};

#[cfg(any(windows, test))]
mod selection;

#[cfg(any(windows, all(test, unix)))]
mod capture;

#[cfg(any(windows, test))]
mod dns;
#[cfg(any(windows, test))]
mod dns_wire;
#[cfg(any(windows, test))]
mod sniff;
#[cfg(any(windows, test))]
mod flow;
#[cfg(any(windows, test))]
mod http1;
#[cfg(any(windows, test))]
mod refresh;
#[cfg(any(windows, test))]
mod wg;
#[cfg(any(windows, test))]
mod network;
#[cfg(any(windows, test))]
mod udp;

#[cfg(test)]
mod integration;

mod egress;

#[cfg(windows)]
mod setup;
#[cfg(windows)]
pub use setup::setup;

pub mod desktop;

#[cfg(any(windows, test))]
mod status_log;

#[cfg(any(windows, test))]
mod diagnostics;
#[cfg(any(windows, test))]
mod diagnostic_disk;

#[cfg(any(windows, test))]
mod path_probe;
