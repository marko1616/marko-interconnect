use super::*;
use crate::v1::{
    dns::DnsRuntime,
    flow::Router,
    forward::{handle, handle_with_dns_cancel, read_n, tests::fixture_private, IngressSource},
    selection::Selection,
    Route,
};
use std::{
    io::Read,
    net::{SocketAddr, TcpListener},
    sync::atomic::AtomicBool,
    thread,
};

fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}
fn accept(l: &TcpListener) -> TcpStream {
    l.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(WAIT)).unwrap();
                return s;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("proxy failed to reach test listener: {e}"),
        }
    }
}
fn pair() -> (TcpStream, TcpStream) {
    let listener = listen();
    let c = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let s = listener.accept().unwrap().0;
    c.set_read_timeout(Some(WAIT)).unwrap();
    (c, s)
}

fn header(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < HEAD_LIMIT);
        bytes.push(read_n::<1>(s).unwrap()[0]);
    }
    String::from_utf8(bytes).unwrap().to_ascii_lowercase()
}

fn connect_through_proxy(dest: SocketAddr) -> (TcpStream, thread::JoinHandle<()>) {
    let (c, s) = pair();
    let handle = thread::spawn(move || {
        let dial = fixture_private(None, false)
            .0
            .prepare_dial(12345.try_into().unwrap())
            .unwrap();
        handle(s, Arc::new(dial), None, move |t| {
            assert_eq!(t.port, dest.port());
            assert_eq!(t.host, Host::Ip(dest.ip()));
            Ok((Route::Direct, t))
        })
        .unwrap();
    });
    (c, handle)
}

#[test]
fn absolute_get_uses_owned_wg_then_live_receipt_is_revoked_on_same_socket() {
    // No live intranet needed: assert both selected core credentials and target
    // by terminating the actual authenticated SOCKS wire protocol on loopback.
    let core = listen();
    let (mut cfg, _) = fixture_private(None, true);
    let live = Arc::new(AtomicBool::new(true));
    let check = live.clone();
    cfg.wg_check = Some(crate::v1::projection::WgCheck {
        network: crate::v1::network::Network::new().unwrap(),
        owns: Arc::new(move |_| check.load(Relaxed)),
    });
    let dial = Arc::new(
        cfg.prepare_dial(core.local_addr().unwrap().port().try_into().unwrap())
            .unwrap(),
    );
    let state = Selection::new(cfg, dial.clone()).unwrap();
    let (mut c, s) = pair();
    let worker = thread::spawn(move || {
        let router = Router {
            selection: Arc::new(state),
            dns: Arc::new(DnsRuntime::new()),
        };
        handle_with_dns_cancel(
            s,
            IngressSource::Mixed,
            None,
            &router,
            || Ok(()),
            &AtomicBool::new(false),
        )
        .unwrap();
    });
    const GET:&[u8]=b"GET http://10.77.0.1:8123/map/0 HTTP/1.1\r\nHost: conflict.invalid\r\nProxy-Authorization: Basic Zm9v\r\nConnection: x-test\r\nX-Test: private\r\nProxy-Connection: Keep-Alive\r\n\r\n";
    c.write_all(GET).unwrap();
    let mut remote = accept(&core);
    remote.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(read_n::<3>(&mut remote).unwrap(), [5, 1, 2]);
    remote.write_all(&[5, 2]).unwrap();
    let (user, password) = dial.credentials("owned-wg").unwrap();
    assert_eq!(read_n::<1>(&mut remote).unwrap(), [1]);
    for field in [user, password] {
        let n = read_n::<1>(&mut remote).unwrap()[0] as usize;
        let mut buf = vec![0; n];
        remote.read_exact(&mut buf).unwrap();
        assert_eq!(buf, field.as_bytes());
    }
    remote.write_all(&[1, 0]).unwrap();
    assert_eq!(
        read_n::<10>(&mut remote).unwrap(),
        [5, 1, 0, 1, 10, 77, 0, 1, 0x1f, 0xbb]
    );
    remote.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let h = header(&mut remote);
    assert!(
        h.starts_with("get /map/0 http/1.1\r\n") && h.contains("\r\nhost: 10.77.0.1:8123\r\n"),
        "{h}"
    );
    assert!(!h.contains("proxy-") && !h.contains("x-test") && !h.contains("conflict"));
    remote.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close, x-hide\r\nX-Hide: secret\r\nProxy-Authenticate: Basic\r\n\r\nmap").unwrap();
    let h = header(&mut c);
    assert!(
        h.starts_with("http/1.1 200") && !h.contains("x-hide") && !h.contains("proxy-"),
        "{h}"
    );
    assert_eq!(&read_n::<3>(&mut c).unwrap(), b"map");
    live.store(false, Relaxed);
    c.write_all(GET).unwrap();
    assert!(header(&mut c).starts_with("http/1.1 403"));
    worker.join().unwrap();
    core.set_nonblocking(true).unwrap();
    assert_eq!(core.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn pipelined_requests_reauthenticate_and_select_new_target() {
    let (mut c, s) = pair();
    let a = listen();
    let b = listen();
    let worker = thread::spawn(move || {
        let dial = fixture_private(None, false)
            .0
            .prepare_dial(1.try_into().unwrap())
            .unwrap();
        let auth = IngressAuth::custom("u", b"password").unwrap();
        handle(s, Arc::new(dial), Some(&auth), |t| Ok((Route::Direct, t))).unwrap();
    });
    for (i, l) in [&a, &b].iter().enumerate() {
        write!(c,"POST http://{}/a%2Fb?x={} HTTP/1.1\r\nHost: ignored\r\nContent-Length: 4\r\nProxy-Authorization: Basic dTpwYXNzd29yZA==\r\nAuthorization: Bearer app\r\n\r\nbody", l.local_addr().unwrap(),i).unwrap();
    }
    write!(
        c,
        "GET http://{}/ HTTP/1.1\r\nHost: ignored\r\n\r\n",
        a.local_addr().unwrap()
    )
    .unwrap();
    for (i, l) in [&a, &b].iter().enumerate() {
        let mut upstream = accept(&l);
        upstream.set_read_timeout(Some(WAIT)).unwrap();
        let h = header(&mut upstream);
        assert!(h.starts_with(&format!("post /a%2fb?x={i} http/1.1\r\n")));
        assert!(!h.contains("proxy-") && h.contains("authorization: bearer app"));
        assert_eq!(&read_n::<4>(&mut upstream).unwrap(), b"body");
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        assert!(header(&mut c).starts_with("http/1.1 200"));
        assert_eq!(&read_n::<2>(&mut c).unwrap(), b"ok");
    }
    assert!(header(&mut c).starts_with("http/1.1 407"));
    worker.join().unwrap();
    a.set_nonblocking(true).unwrap();
    assert!(a.accept().is_err());
}

#[test]
fn chunked_expect_continue_is_streamed_without_proxy_trailers() {
    let l = listen();
    let addr = l.local_addr().unwrap();
    let (mut c, worker) = connect_through_proxy(addr);
    write!(c,"PUT http://{addr}/upload HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nTrailer: Proxy-Authorization\r\nConnection: close\r\n\r\n").unwrap();
    assert!(header(&mut c).starts_with("http/1.1 100"));
    let mut upstream = accept(&l);
    upstream.set_read_timeout(Some(WAIT)).unwrap();
    let h = header(&mut upstream);
    assert!(
        h.contains("transfer-encoding: chunked")
            && !h.contains("expect:")
            && !h.contains("trailer:")
    );
    c.write_all(b"3\r\nabc\r\n").unwrap();
    assert_eq!(&read_n::<8>(&mut upstream).unwrap(), b"3\r\nabc\r\n");
    c.write_all(b"0\r\nProxy-Authorization: private\r\n\r\n")
        .unwrap();
    assert_eq!(&read_n::<5>(&mut upstream).unwrap(), b"0\r\n\r\n");
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
        .unwrap();
    assert!(header(&mut c).starts_with("http/1.1 200"));
    assert_eq!(&read_n::<13>(&mut c).unwrap(), b"3\r\nabc\r\n0\r\n\r\n");
    worker.join().unwrap();
}

#[test]
fn websocket_keeps_both_prefetched_prefixes() {
    let l = listen();
    let addr = l.local_addr().unwrap();
    let (mut c, worker) = connect_through_proxy(addr);
    write!(c,"GET http://{addr}/ws HTTP/1.1\r\nHost: {addr}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nabc").unwrap();
    let mut upstream = accept(&l);
    upstream.set_read_timeout(Some(WAIT)).unwrap();
    assert!(header(&mut upstream).contains("upgrade: websocket"));
    upstream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nxyz").unwrap();
    assert!(header(&mut c).starts_with("http/1.1 101"));
    assert_eq!(&read_n::<3>(&mut c).unwrap(), b"xyz");
    assert_eq!(&read_n::<3>(&mut upstream).unwrap(), b"abc");
    drop(upstream);
    drop(c);
    worker.join().unwrap();
}

#[test]
fn invalid_messages_do_not_reach_planner() {
    for request in [
        "GET http://missing-host/ HTTP/1.1",
        "GET / HTTP/1.1\r\nHost: local",
        "GET https://host/ HTTP/1.1\r\nHost: host",
        "GET http://a:b@host/ HTTP/1.1\r\nHost: host",
        "GET http://host:65536/ HTTP/1.1\r\nHost: host",
        "GET http://host:0/ HTTP/1.1\r\nHost: host",
        "GET http://host/ HTTP/1.1\r\nHost: a\r\nHost: b",
        "GET http://host/ HTTP/1.1\r\nHost: host\r\nProxy-Authorization: A\r\nProxy-Authorization: B",
        "POST http://host/ HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 6",
        "POST http://host/ HTTP/1.1\r\nHost: host\r\nConnection: Content-Length\r\nContent-Length: 3",
        "CONNECT host:80 HTTP/1.1\r\nContent-Length: 1",
    ] {
        let (mut c, s) = pair();
        write!(c, "{request}\r\n\r\n").unwrap();
        let dial = fixture_private(None, false)
            .0
            .prepare_dial(1.try_into().unwrap())
            .unwrap();
        let _ = handle(s, Arc::new(dial), None, move |_| {
            panic!("invalid request planned: {request}")
        });
        assert!(header(&mut c).starts_with("http/1.1 400"), "{request}");
    }
}

#[test]
fn explicit_authority_handles_ipv6_and_query_only() {
    let uri = "http://[fd00::12]:8123/?q=1".parse().unwrap();
    assert_eq!(
        target(&uri, false).unwrap(),
        Target {
            host: Host::Ip("fd00::12".parse().unwrap()),
            port: 8123
        }
    );
    let uri = "http://EXAMPLE.org?x=1".parse().unwrap();
    assert_eq!(
        target(&uri, false).unwrap(),
        Target {
            host: Host::Domain("example.org".into()),
            port: 80
        }
    );
}

#[test]
fn query_only_get_and_head_have_correct_boundaries() {
    let l = listen();
    let addr = l.local_addr().unwrap();
    let (mut c, worker) = connect_through_proxy(addr);
    write!(c,"HEAD http://{addr} HTTP/1.1\r\nHost: {addr}\r\n\r\nGET http://{addr}?x=y HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").unwrap();
    let mut a = accept(&l);
    assert!(header(&mut a).starts_with("head / http/1.1"));
    a.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
        .unwrap();
    assert!(header(&mut c).contains("content-length: 12"));
    let mut b = accept(&l);
    assert!(header(&mut b).starts_with("get /?x=y http/1.1"));
    b.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
    assert!(header(&mut c).starts_with("http/1.1 204"));
    worker.join().unwrap();
}

#[test]
fn connect_prefetch_supplies_only_this_flows_hint() {
    let l = listen();
    let addr = l.local_addr().unwrap();
    let (mut c, s) = pair();
    let worker = thread::spawn(move || {
        let dial = fixture_private(None, false)
            .0
            .prepare_dial(1.try_into().unwrap())
            .unwrap();
        let planner = flow::FnPlanner::new(
            Arc::new(dial),
            |t, hints| {
                assert_eq!(hints.sniffed.unwrap().host(), "inside.test");
                assert!(hints.process.is_none());
                Ok(flow::PlannedRoute::same(Route::Direct, t))
            },
            |_| panic!("no DNS for an IP target"),
        );
        handle_with_dns_cancel(
            s,
            IngressSource::Mixed,
            None,
            &planner,
            || Ok(()),
            &AtomicBool::new(false),
        )
        .unwrap();
    });
    write!(c,"CONNECT {addr} HTTP/1.1\r\nHost: outside.test\r\n\r\nGET / HTTP/1.1\r\nHost: inside.test\r\n\r\n").unwrap();
    assert!(header(&mut c).starts_with("http/1.1 200"));
    let mut peer = accept(&l);
    assert_eq!(
        header(&mut peer),
        "get / http/1.1\r\nhost: inside.test\r\n\r\n"
    );
    drop(peer);
    drop(c);
    worker.join().unwrap();
}
