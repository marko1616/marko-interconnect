//! Only this module's parent can mint an authenticated, normalized request.
//! No socket or selection is cached on a client connection.
use super::{Incoming, OnUpgrade, Request, Target, TcpStream, TrafficConn};

pub(super) enum Checked {
    Connect(Target, OnUpgrade),
    Exchange {
        destination: Target,
        request: Request<Incoming>,
        websocket: Option<OnUpgrade>,
    },
}

/// The success response switches protocols exactly once. Until both HTTP
/// dispatchers release their buffers, no tunnel bytes may be consumed as HTTP.
pub(super) enum Tunnel {
    Sniff(OnUpgrade, Target),
    Connected(OnUpgrade, TcpStream, TrafficConn),
    WebSocket(OnUpgrade, OnUpgrade, std::sync::Arc<TrafficConn>),
}
