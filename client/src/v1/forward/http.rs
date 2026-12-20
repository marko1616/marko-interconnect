//! Explicit HTTP/1 proxy. Hyper owns message boundaries, not route selection.
//! One existing Forward worker drives one client, including keep-alive; no
//! system connector, DNS, redirect handling, upstream pool or automatic retry.
mod contract;
use super::{invalid, FlowHints, Host, IngressAuth, Planner, Target, TcpSession, TcpStream, WAIT};
use crate::v1::{
    diagnostics::{self, TrafficConn},
    flow,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use contract::{Checked, Tunnel};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::{
    body::{Bytes, Incoming},
    header::{self, HeaderName, HeaderValue},
    service::service_fn,
    upgrade::{self, OnUpgrade},
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    cell::RefCell,
    convert::Infallible,
    io::{self, Write},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
use tokio::net::TcpStream as AsyncStream;

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type Reply = Response<Body>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const GATEWAY: StatusCode = StatusCode::BAD_GATEWAY;
const AUTH: StatusCode = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
const HEAD_LIMIT: usize = 64 * 1024;

fn empty(status: StatusCode) -> Reply {
    let mut response = Response::new(
        Empty::new()
            .map_err(|never: Infallible| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    if status == AUTH {
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"interconn-client\""),
        );
    }
    if status.is_client_error() || status.is_server_error() {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

fn authorize(headers: &HeaderMap, auth: Option<&IngressAuth>) -> Result<(), StatusCode> {
    let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
    let token = values.next();
    if values.next().is_some() {
        return Err(BAD);
    }
    if let Some(auth) = auth {
        let ok = token
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
            .filter(|(s, _)| s.eq_ignore_ascii_case("basic"))
            .and_then(|(_, v)| STANDARD.decode(v.trim()).ok())
            .is_some_and(|bytes| auth.verify_basic(&bytes));
        if !ok {
            return Err(AUTH);
        }
    }
    Ok(())
}

fn target(uri: &Uri, connect: bool) -> Result<Target, StatusCode> {
    let authority = uri.authority().ok_or(BAD)?;
    let raw = authority.as_str();
    let name = authority.host();
    // Never interpret an invalid explicit port as the default, or userinfo
    // as a different Host. No URL path decoding or normalization is involved.
    let port = match raw.strip_prefix(name) {
        Some("") if !connect => 80,
        Some(tail) => tail
            .strip_prefix(':')
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or(BAD)?,
        None => return Err(BAD),
    };
    let host = if let Some(ip) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Host::Ip(ip.parse::<std::net::Ipv6Addr>().map_err(|_| BAD)?.into())
    } else if let Ok(ip) = name.parse::<std::net::Ipv4Addr>() {
        Host::Ip(ip.into())
    } else {
        let name = crate::v1::sniff::Hostname::parse(name.as_bytes()).ok_or(BAD)?;
        Host::Domain(name.as_str().to_owned())
    };
    Ok(Target { host, port })
}

/// Consume hop headers in *both* directions. Hyper decodes chunked messages;
/// create fresh framing, including for GET bodies. No trailer or connection
/// extension can be used to forward proxy credentials.
fn strip(headers: &mut HeaderMap) -> Result<bool, StatusCode> {
    let mut options = Vec::new();
    let mut upgrade = false;
    for key in ["connection", "proxy-connection"] {
        for field in headers.get_all(key) {
            for token in field
                .to_str()
                .map_err(|_| BAD)?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let name = HeaderName::from_bytes(token.as_bytes()).map_err(|_| BAD)?;
                if name == header::CONTENT_LENGTH
                    || name == header::TRANSFER_ENCODING
                    || name == header::HOST
                {
                    return Err(BAD);
                }
                upgrade |= key == "connection" && name == header::UPGRADE;
                options.push(name);
            }
        }
    }
    let websocket = upgrade
        && headers.get_all(header::UPGRADE).iter().count() == 1
        && headers
            .get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    for name in options {
        headers.remove(name);
    }
    for key in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-authentication-info",
    ] {
        headers.remove(key);
    }
    if let Some(coding) = headers.get(header::TRANSFER_ENCODING) {
        if !coding.as_bytes().eq_ignore_ascii_case(b"chunked")
            || headers.get_all(header::TRANSFER_ENCODING).iter().count() != 1
        {
            return Err(BAD);
        }
        headers.remove(header::CONTENT_LENGTH);
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    if websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    Ok(websocket)
}

fn check(mut req: Request<Incoming>, auth: Option<&IngressAuth>) -> Result<Checked, StatusCode> {
    authorize(req.headers(), auth)?;
    if req.headers().get_all(header::HOST).iter().count() > 1 {
        return Err(BAD);
    }
    let connect = req.method() == Method::CONNECT;
    let destination = target(req.uri(), connect)?;
    if connect {
        if req.uri().scheme().is_some()
            || req.uri().path_and_query().is_some()
            || req.headers().contains_key(header::TRANSFER_ENCODING)
            || req
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v != "0")
        {
            return Err(BAD);
        }
        return Ok(Checked::Connect(destination, upgrade::on(req)));
    }
    if req.uri().scheme_str() != Some("http")
        || (req.version() == Version::HTTP_11 && !req.headers().contains_key(header::HOST))
    {
        return Err(BAD);
    }
    let authority =
        HeaderValue::from_str(req.uri().authority().ok_or(BAD)?.as_str()).map_err(|_| BAD)?;
    let path = req.uri().path_and_query().ok_or(BAD)?;
    let path = if path.as_str().starts_with('?') {
        format!("/{}", path.as_str()).parse().map_err(|_| BAD)?
    } else {
        path.clone()
    };
    // RFC 9112 3.2.2: replace Host, do not route by a conflicting Host header.
    let websocket = strip(req.headers_mut())?.then(|| upgrade::on(&mut req));
    req.headers_mut().insert(header::HOST, authority);
    if let Some(v) = req.headers_mut().remove(header::EXPECT) {
        if !v.as_bytes().eq_ignore_ascii_case(b"100-continue") {
            return Err(StatusCode::EXPECTATION_FAILED);
        }
        // Hyper generates 100 locally when the body is first polled.
    }
    *req.uri_mut() = Uri::builder()
        .path_and_query(path)
        .build()
        .map_err(|_| BAD)?;
    *req.version_mut() = Version::HTTP_11;
    Ok(Checked::Exchange {
        destination,
        request: req,
        websocket,
    })
}

fn body(input: Incoming, traffic: Arc<TrafficConn>, activity: Arc<AtomicU64>, up: bool) -> Body {
    input
        .map_frame(move |frame| {
            if let Some(data) = frame.data_ref() {
                let n = data.len() as u64;
                activity.fetch_add(n, Relaxed);
                if up {
                    traffic.up_counter().fetch_add(n, Relaxed);
                    diagnostics::record_up(n);
                } else {
                    traffic.down_counter().fetch_add(n, Relaxed);
                    diagnostics::record_down(n);
                }
            }
            if frame.is_trailers() {
                hyper::body::Frame::trailers(HeaderMap::new())
            } else {
                frame
            }
        })
        .boxed_unsync()
}

fn nonblocking(socket: TcpStream) -> io::Result<TokioIo<AsyncStream>> {
    socket.set_read_timeout(None)?;
    socket.set_write_timeout(None)?;
    socket.set_nonblocking(true)?;
    AsyncStream::from_std(socket).map(TokioIo::new)
}

async fn take_socket(upgrade: OnUpgrade) -> io::Result<(TcpStream, Bytes)> {
    let parts = upgrade
        .await
        .map_err(|_| invalid())?
        .downcast::<TokioIo<AsyncStream>>()
        .map_err(|_| invalid())?;
    let socket = parts.io.into_inner().into_std()?;
    socket.set_nonblocking(false)?;
    socket.set_write_timeout(Some(WAIT))?;
    Ok((socket, parts.read_buf))
}

impl<P: Planner> TcpSession<'_, P> {
    fn http_open(
        &self,
        dest: Target,
        hints: FlowHints<'_>,
    ) -> io::Result<(TcpStream, TrafficConn)> {
        let (socket, (route, label)) = self.open(dest, hints)?;
        Ok((socket, TrafficConn::start(label, route, "http", None)))
    }

    async fn dispatch(
        &self,
        checked: Checked,
        activity: Arc<AtomicU64>,
    ) -> Result<(Reply, Option<Tunnel>), StatusCode> {
        let restore = |target| self.planner.restore(target).map_err(|_| GATEWAY);
        let open = |target| {
            self.http_open(target, FlowHints::default()).map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    StatusCode::FORBIDDEN
                } else {
                    GATEWAY
                }
            })
        };
        match checked {
            Checked::Connect(destination, client) => {
                let dest = restore(destination)?;
                let tunnel = if flow::sniffable(&dest) {
                    Tunnel::Sniff(client, dest)
                } else {
                    let (socket, traffic) = open(dest)?;
                    Tunnel::Connected(client, socket, traffic)
                };
                let mut reply = empty(StatusCode::OK);
                reply
                    .extensions_mut()
                    .insert(hyper::ext::ReasonPhrase::from_static(
                        b"Connection Established",
                    ));
                Ok((reply, Some(tunnel)))
            }
            Checked::Exchange {
                destination,
                request,
                websocket,
            } => {
                let (socket, traffic) = open(restore(destination)?)?;
                let io = nonblocking(socket).map_err(|_| GATEWAY)?;
                let (mut outbound, conn) = hyper::client::conn::http1::Builder::new()
                    .max_header_size(HEAD_LIMIT)
                    .handshake(io)
                    .await
                    .map_err(|_| GATEWAY)?;
                tokio::spawn(conn.with_upgrades());
                let traffic = Arc::new(traffic);
                let request = request.map(|b| body(b, traffic.clone(), activity.clone(), true));
                let mut response = outbound.send_request(request).await.map_err(|_| GATEWAY)?;
                let switching = response.status() == StatusCode::SWITCHING_PROTOCOLS;
                let upgraded = strip(response.headers_mut()).map_err(|_| GATEWAY)?;
                if switching {
                    let client = websocket.filter(|_| upgraded).ok_or(GATEWAY)?;
                    let remote = upgrade::on(&mut response);
                    let reply = response.map(|_| empty(StatusCode::OK).into_body());
                    return Ok((reply, Some(Tunnel::WebSocket(client, remote, traffic))));
                }
                if upgraded {
                    response.headers_mut().remove(header::UPGRADE);
                    response.headers_mut().remove(header::CONNECTION);
                }
                Ok((response.map(|b| body(b, traffic, activity, false)), None))
            }
        }
    }

    async fn tunnel(&self, tunnel: Tunnel) -> io::Result<()> {
        let (client, buffered, mut remote, traffic) = match tunnel {
            Tunnel::Connected(client, remote, traffic) => {
                let (client, bytes) = take_socket(client).await?;
                (client, bytes, remote, traffic)
            }
            Tunnel::Sniff(client, dest) => {
                let (mut client, bytes) = take_socket(client).await?;
                let (prefix, sniffed) =
                    flow::read_prelude_from(&mut client, flow::SNIFF_WAIT, bytes.to_vec())?;
                let (remote, traffic) = self.http_open(
                    dest,
                    FlowHints {
                        process: None,
                        sniffed: sniffed.as_ref(),
                    },
                )?;
                (client, Bytes::from(prefix), remote, traffic)
            }
            Tunnel::WebSocket(client, remote, traffic) => {
                let (mut client, bytes) = take_socket(client).await?;
                let (remote, response) = take_socket(remote).await?;
                client.write_all(&response)?;
                let n = response.len() as u64;
                traffic.down_counter().fetch_add(n, Relaxed);
                diagnostics::record_down(n);
                let traffic = Arc::try_unwrap(traffic).map_err(|_| invalid())?;
                (client, bytes, remote, traffic)
            }
        };
        remote.write_all(&buffered)?;
        let n = buffered.len() as u64;
        traffic.up_counter().fetch_add(n, Relaxed);
        diagnostics::record_up(n);
        super::relay_cancellable(client, remote, self.stop, Some(traffic))
    }

    pub(super) fn http<G>(
        &self,
        stream: TcpStream,
        auth: Option<&IngressAuth>,
        promote: impl FnOnce() -> io::Result<G>,
    ) -> io::Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let permit = RefCell::new(None);
        let promote = RefCell::new(Some(promote));
        let tunnel = RefCell::new(None);
        let activity = Arc::new(AtomicU64::new(0));
        rt.block_on(async {
            let service = service_fn(|req| async {
                if self.stop.load(Relaxed) { return Ok::<_,Infallible>(empty(StatusCode::SERVICE_UNAVAILABLE)); }
                activity.fetch_add(1, Relaxed);
                let checked = check(req, auth).and_then(|checked| {
                    if let Some(acquire) = promote.borrow_mut().take() {
                        permit.replace(Some(acquire().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?));
                    }
                    Ok(checked)
                });
                let result = match checked {
                    Ok(checked) => self.dispatch(checked, activity.clone()).await,
                    Err(status) => Err(status),
                };
                Ok::<_, Infallible>(match result {
                    Ok((reply, next)) => { tunnel.replace(next); reply }
                    Err(status) => empty(status),
                })
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new()).header_read_timeout(WAIT)
                .auto_date_header(false).max_header_size(HEAD_LIMIT)
                .serve_connection(nonblocking(stream)?, service).with_upgrades();
            tokio::pin!(conn);
            let mut last = std::time::Instant::now();
            loop {
                tokio::select! {
                    result = &mut conn => { result.map_err(|_| invalid())?; break; }
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {
                        if self.stop.load(Relaxed) { return Err(io::ErrorKind::Interrupted.into()); }
                        if activity.swap(0, Relaxed) != 0 { last = std::time::Instant::now(); }
                        if last.elapsed() > Duration::from_secs(300) { return Err(io::ErrorKind::TimedOut.into()); }
                    }
                }
            }
            let next = tunnel.take();
            if let Some(next) = next { self.tunnel(next).await?; }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
