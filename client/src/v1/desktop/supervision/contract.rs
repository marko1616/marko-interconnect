//! Only Guardian owns this state. During Restoring only revocation can cross
//! the GUI boundary. A Replacing worker never accepts another request.
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::v1::desktop) enum Change {
    Detached,
    RoleLost,
    Interrupted,
    TransportLost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::v1::desktop) enum Phase {
    Serving,
    Restoring(Instant),
    Replacing(Change),
    Closing,
}

#[derive(Default)]
pub(in crate::v1::desktop) struct Budget {
    pub(super) failures: std::collections::VecDeque<Instant>,
}
