//! Real loopback payload regression, not Windows SCM/BFE or live-network acceptance.
use super::{
    dns::DnsRuntime,
    dns_wire::{self, Question},
    flow,
    forward::{self, Host, Target},
    selection::Selection,
    udp, *,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
const WAIT: Duration = Duration::from_secs(5);
struct Listener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Listener {
    fn start(f: impl Fn(TcpStream) + Send + Sync + 'static) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let f = Arc::new(f);
        let worker = thread::spawn(move || {
            let mut children = Vec::new();
            while !signal.load(Ordering::Relaxed) {
                match socket.accept() {
                    Ok((s, _)) => {
                        s.set_read_timeout(Some(WAIT)).unwrap();
                        s.set_write_timeout(Some(WAIT)).unwrap();
                        let f = f.clone();
                        children.push(thread::spawn(move || f(s)));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            for child in children {
                child.join().unwrap();
            }
        });
        Self {
            addr,
            stop,
            worker: Some(worker),
        }
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.worker.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}
fn read<const N: usize>(s: &mut impl Read) -> [u8; N] {
    let mut b = [0; N];
    s.read_exact(&mut b).unwrap();
    b
}
fn tls() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    tls_leaf("server.der")
}
fn tls_leaf(leaf: &str) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let root = std::path::PathBuf::from(std::env::var_os("V1_TEST_TLS").unwrap());
    let der = |file| std::fs::read(root.join(file)).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(der("ca.der"))).unwrap();
    (
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ),
        Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(der(leaf))],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der("server-key.der"))),
                )
                .unwrap(),
        ),
    )
}
fn socks_peer(count: Arc<AtomicUsize>) -> Listener {
    Listener::start(move |mut s| {
        let [5, n] = read(&mut s) else { panic!() };
        let mut methods = vec![0; n as usize];
        s.read_exact(&mut methods).unwrap();
        assert!(methods.contains(&0));
        s.write_all(&[5, 0]).unwrap();
        let [5, cmd, 0, kind] = read(&mut s) else {
            panic!()
        };
        let ip = match kind {
            1 => IpAddr::V4(read::<4>(&mut s).into()),
            4 => IpAddr::V6(read::<16>(&mut s).into()),
            _ => panic!("unexpected address type"),
        };
        let port = u16::from_be_bytes(read(&mut s));
        count.fetch_add(1, Ordering::Relaxed);
        if cmd == 1 {
            assert!(ip.is_loopback());
            let out = TcpStream::connect((ip, port)).unwrap();
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            let _ = forward::relay(s, out);
        } else {
            assert_eq!(cmd, 3);
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_read_timeout(Some(WAIT)).unwrap();
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend(udp.local_addr().unwrap().port().to_be_bytes());
            s.write_all(&reply).unwrap();
            let mut packet = vec![0; 65535];
            let (n, from) = udp.recv_from(&mut packet).unwrap();
            let (dest, data) = udp::unpack(&packet[..n]).unwrap();
            assert!(matches!(dest.host,Host::Ip(ip) if ip.is_loopback()));
            let Host::Ip(ip) = dest.host else { panic!() };
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket.send_to(data, (ip, dest.port)).unwrap();
            let mut b = [0; 4096];
            let n = socket.recv(&mut b).unwrap();
            udp.send_to(&udp::packet(&dest, &b[..n]).unwrap(), from)
                .unwrap();
        }
    })
}
fn http_request(stream: &mut impl Read) -> (String, Vec<u8>) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let first = line;
    let mut n = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" {
            break;
        }
        if line.to_ascii_lowercase().starts_with("content-length:") {
            n = line.split_once(':').unwrap().1.trim().parse().unwrap();
        }
        assert!(line.len() < 8192);
    }
    let mut b = vec![0; n];
    reader.read_exact(&mut b).unwrap();
    (first, b)
}
fn response(s: &mut impl Write, kind: &str, body: &[u8]) {
    write!(s,"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
}
fn open_socks(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read::<2>(&mut s), [5, 0]);
    s
}
fn tcp_ping(addr: SocketAddr, domain: &str, port: u16) {
    finish_tcp_ping(open_socks(addr), domain, port);
}
fn finish_tcp_ping(mut s: TcpStream, domain: &str, port: u16) {
    let mut req = vec![5, 1, 0, 3, domain.len() as u8];
    req.extend(domain.bytes());
    req.extend(port.to_be_bytes());
    s.write_all(&req).unwrap();
    assert_eq!(read::<10>(&mut s)[1], 0);
    s.write_all(b"ping").unwrap();
    assert_eq!(&read::<4>(&mut s), b"pong");
}
fn open_udp(addr: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
    let mut s = open_socks(addr);
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let b = read::<10>(&mut s);
    assert_eq!(b[..4], [5, 0, 0, 1]);
    let relay = SocketAddr::new(
        IpAddr::V4([b[4], b[5], b[6], b[7]].into()),
        u16::from_be_bytes([b[8], b[9]]),
    );
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    (s, udp, relay)
}
fn udp_roundtrip(addr: SocketAddr, target: &Target) {
    let (_control, udp, relay) = open_udp(addr);
    udp.send_to(&udp::packet(target, b"ping").unwrap(), relay)
        .unwrap();
    let mut reply = [0; 4096];
    let n = udp.recv(&mut reply).unwrap();
    assert_eq!(udp::unpack(&reply[..n]).unwrap().1, b"pong");
}
#[test]
#[ignore = "requires publisher originals, V1_SING_BOX and local V1_TEST_TLS"]
fn https_dns_udp_selection_refresh_stop_lifecycle() {
    let root = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
    let exe = std::path::PathBuf::from(std::env::var_os("V1_SING_BOX").unwrap());
    let load = |name| std::fs::read(root.join(format!("{name}.json"))).unwrap();
    let raw_policy = load("policy");
    let raw_dial = load("dial");
    let original = Pair::parse(&raw_policy, &raw_dial, "device-1", "blacklist-full").unwrap();
    let (original_core, _, _) = forward::start_core(&original, &exe).unwrap();
    drop(original_core);
    let (trust, server) = tls();
    let doh_count = Arc::new(AtomicUsize::new(0));
    let seen = doh_count.clone();
    let tls_server = server.clone();
    let doh = Listener::start(move |s| {
        let mut tls = rustls::StreamOwned::new(
            rustls::ServerConnection::new(tls_server.clone()).unwrap(),
            s,
        );
        let (first, q) = http_request(&mut tls);
        assert!(first.starts_with("POST /dns-query "));
        seen.fetch_add(1, Ordering::Relaxed);
        let parsed = Question::request(&q).unwrap();
        let body = parsed.response(&q, &["127.0.0.1".parse().unwrap()], 0);
        response(&mut tls, "application/dns-message", &body);
    });
    let hk_count = Arc::new(AtomicUsize::new(0));
    let sg_count = Arc::new(AtomicUsize::new(0));
    let hk = socks_peer(hk_count.clone());
    let sg = socks_peer(sg_count.clone());
    let tcp = Listener::start(|mut s| {
        assert_eq!(&read::<4>(&mut s), b"ping");
        s.write_all(b"pong").unwrap();
    });
    let udp_echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_echo.set_read_timeout(Some(WAIT)).unwrap();
    let echo_addr = udp_echo.local_addr().unwrap();
    let echo = thread::spawn(move || {
        for _ in 0..5 {
            let mut b = [0; 4096];
            let (n, from) = udp_echo.recv_from(&mut b).unwrap();
            assert_eq!(&b[..n], b"ping");
            udp_echo.send_to(b"pong", from).unwrap();
        }
    });
    let mut policy: serde_json::Value = serde_json::from_slice(&raw_policy).unwrap();
    for key in ["bootstrap", "upstream"] {
        policy["dns"][key]["server"] = serde_json::json!("127.0.0.1");
    }
    // Host and forced-bootstrap synthetic cases; original rules and node IDs remain intact.
    policy["dns"]["hosts"]["host.invalid"] = serde_json::json!(["127.0.0.1"]);
    policy["rules"].as_array_mut().unwrap().insert(0,serde_json::json!({"match":{"any":[{"domain":["bootstrap.invalid"]}]},"action":{"group":"proxy"},"dns":"bootstrap"}));
    policy["rules"].as_array_mut().unwrap().insert(0,serde_json::json!({"match":{"any":[{"domain":["selected.invalid"]}]},"action":{"group":"proxy"},"dns":"follow-route"}));
    let mut projection: serde_json::Value = serde_json::from_slice(&raw_dial).unwrap();
    for out in projection["outbounds"].as_array_mut().unwrap() {
        if out["tag"] == "direct" {
            continue;
        }
        let id = out["tag"].as_str().unwrap().to_owned();
        let name = original
            .policy()
            .names()
            .find(|(node, _)| *node == id)
            .unwrap()
            .1;
        let port = if name.contains("新加坡") {
            sg.addr.port()
        } else {
            hk.addr.port()
        };
        *out = serde_json::json!({"tag":id,"type":"socks","server":"127.0.0.1","server_port":port});
    }
    let policy = serde_json::to_vec(&policy).unwrap();
    let projection = serde_json::to_vec(&projection).unwrap();
    let bodies = Arc::new(Mutex::new((load("directory"), policy, projection)));
    let api_bodies = bodies.clone();
    let api = Listener::start(move |s| {
        let mut tls =
            rustls::StreamOwned::new(rustls::ServerConnection::new(server.clone()).unwrap(), s);
        let (first, _) = http_request(&mut tls);
        let b = api_bodies.lock().unwrap();
        let body = if first.starts_with("GET /v1/profiles ") {
            &b.0
        } else if first.contains("/policy/") {
            &b.1
        } else {
            &b.2
        };
        response(&mut tls, "application/json", body);
    });
    let mut source = Source::new(
        &format!("https://localhost:{}", api.addr.port()),
        "local-fixture".into(),
    )
    .unwrap();
    source.test_trust(trust.clone());
    let pair = source.ready_pair("device-1", "blacklist-full").unwrap();
    let pair = if let Ok(name) = std::env::var("V1_TEST_EGRESS") {
        pair.with_egress(&name).unwrap()
    } else {
        pair
    };
    let (core, addr, dial) = forward::start_core(&pair, &exe).unwrap();
    let dial = Arc::new(dial);
    let state = Arc::new(Selection::new(pair, dial.clone()).unwrap());
    let dns = Arc::new(DnsRuntime::for_test(trust, doh.addr.port()));
    let state_copy = state.clone();
    let dns_copy = dns.clone();
    let ingress = Listener::start(move |s| {
        let router = flow::Router {
            selection: state_copy.clone(),
            dns: dns_copy.clone(),
        };
        let _ = forward::handle_with_dns_cancel(
            s,
            forward::IngressSource::Mixed,
            None,
            &router,
            || Ok(()),
            &AtomicBool::new(false),
        );
    });
    // FakeIP query is local; hosts bypass fake map and all resolver I/O.
    let p = state.inspect(Clone::clone).unwrap();
    let q = dns_wire::query("host.invalid", 1).unwrap();
    assert_eq!(
        dns_wire::validate(&q, &dns.answer(&p, &dial, addr, &q).unwrap()).unwrap(),
        vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
    );
    let q = dns_wire::query("unmatched.invalid", 1).unwrap();
    let a = dns.answer(&p, &dial, addr, &q).unwrap();
    let fake = dns_wire::validate(&q, &a).unwrap()[0];
    assert_eq!(doh_count.load(Ordering::Relaxed), 0);
    assert_eq!(
        dns.restore(
            &p,
            Target {
                host: Host::Ip(fake),
                port: 80
            }
        )
        .unwrap()
        .host,
        Host::Domain("unmatched.invalid".into())
    );
    assert!(dns
        .restore(
            &p,
            Target {
                host: Host::Ip("198.18.254.254".parse().unwrap()),
                port: 80
            }
        )
        .is_err());
    // Unmatched domain's DoH goes through selected HK node; fixed rule goes through SG.
    let before_hk = hk_count.load(Ordering::Relaxed);
    tcp_ping(ingress.addr, "unmatched.invalid", tcp.addr.port());
    assert!(hk_count.load(Ordering::Relaxed) > before_hk);
    let before_sg = sg_count.load(Ordering::Relaxed);
    tcp_ping(ingress.addr, "fixed.example.invalid", tcp.addr.port());
    assert!(sg_count.load(Ordering::Relaxed) >= before_sg + 2);
    let udp_target = Target {
        host: Host::Domain("selected.invalid".into()),
        port: echo_addr.port(),
    };
    let before = hk_count.load(Ordering::Relaxed);
    udp_roundtrip(ingress.addr, &udp_target);
    assert!(hk_count.load(Ordering::Relaxed) >= before + 2);
    state
        .dispatch(br#"{"op":"select","group":"proxy","member":{"group":"country-SGP"}}"#)
        .unwrap();
    let before_hk = hk_count.load(Ordering::Relaxed);
    let before_sg = sg_count.load(Ordering::Relaxed);
    tcp_ping(ingress.addr, "unmatched.invalid", tcp.addr.port());
    assert_eq!(hk_count.load(Ordering::Relaxed), before_hk);
    assert!(sg_count.load(Ordering::Relaxed) > before_sg);
    // Explicit bootstrap does not use proxy transport for the DNS query (only application CONNECT does).
    let before = sg_count.load(Ordering::Relaxed);
    tcp_ping(ingress.addr, "bootstrap.invalid", tcp.addr.port());
    assert_eq!(sg_count.load(Ordering::Relaxed), before + 1);
    let before = sg_count.load(Ordering::Relaxed);
    udp_roundtrip(ingress.addr, &udp_target);
    assert!(sg_count.load(Ordering::Relaxed) >= before + 2);
    tcp_ping(ingress.addr, &fake.to_string(), tcp.addr.port());
    let p = state.inspect(Clone::clone).unwrap();
    let q6 = dns_wire::query("selected.invalid", 28).unwrap();
    let fake6 = dns_wire::validate(&q6, &dns.answer(&p, &dial, addr, &q6).unwrap()).unwrap()[0];
    assert!(fake6.is_ipv6());
    assert_eq!(
        dns.restore(
            &p,
            Target {
                host: Host::Ip(fake6),
                port: 80
            }
        )
        .unwrap()
        .host,
        Host::Domain("selected.invalid".into())
    );
    let q65 = dns_wire::query("selected.invalid", 65).unwrap();
    let before = sg_count.load(Ordering::Relaxed);
    assert!(
        dns_wire::validate(&q65, &dns.answer(&p, &dial, addr, &q65).unwrap())
            .unwrap()
            .is_empty()
    );
    assert_eq!(sg_count.load(Ordering::Relaxed), before + 1);
    // Real authenticated core UDP round-trip, direct UDP, and frontend association.
    let target = Target {
        host: Host::Ip(echo_addr.ip()),
        port: echo_addr.port(),
    };
    // The actual fixture routes loopback direct; force selected-node transport for the protocol case only.
    let route = match p.decide(
        Context {
            domain: Some("fixed.example.invalid"),
            ..Context::default()
        },
        false,
    ) {
        Decision::Route { route, .. } => route,
        _ => panic!(),
    };
    assert_eq!(
        udp::exchange((route, target.clone()), &dial, addr, b"ping").unwrap(),
        b"pong"
    );
    assert_eq!(
        udp::exchange((Route::Direct, target.clone()), &dial, addr, b"ping").unwrap(),
        b"pong"
    );
    let (control, socket, relay) = open_udp(ingress.addr);
    socket
        .send_to(&udp::packet(&target, b"ping").unwrap(), relay)
        .unwrap();
    let mut buf = [0; 4096];
    let n = socket.recv(&mut buf).unwrap();
    assert_eq!(udp::unpack(&buf[..n]).unwrap().1, b"pong");
    let dns_dest = Target {
        host: Host::Ip("8.8.8.8".parse().unwrap()),
        port: 53,
    };
    let q = dns_wire::query("host.invalid", 1).unwrap();
    socket
        .send_to(&udp::packet(&dns_dest, &q).unwrap(), relay)
        .unwrap();
    let n = socket.recv(&mut buf).unwrap();
    assert_eq!(
        dns_wire::validate(&q, udp::unpack(&buf[..n]).unwrap().1).unwrap()[0],
        echo_addr.ip()
    );
    drop(control);
    echo.join().unwrap();
    // Exercise the actual forward supervisor (SCM adapter is Windows-only), including
    // its managed UDP bind and stop ownership. Host uses no capture helper or native pipe.
    use super::refresh::{Outcome, RefreshControl, RefreshRoute};
    let original_bodies = bodies.lock().unwrap().clone();
    let mut policy: serde_json::Value = serde_json::from_slice(&original_bodies.1).unwrap();
    policy["dns"]["hosts"]["selected.invalid"] = serde_json::json!(["127.0.0.1"]);
    bodies.lock().unwrap().1 = serde_json::to_vec(&policy).unwrap();
    let reload = RefreshControl::new(RefreshRoute::System, 0, None);
    let refresh = forward::Refresh::new(
        source.duplicate(),
        "device-1".into(),
        "blacklist-full".into(),
        reload.clone(),
    );
    let link = refresh.link.clone();
    let pair = source.ready_pair("device-1", "blacklist-full").unwrap();
    let pair = if let Ok(name) = std::env::var("V1_TEST_EGRESS") {
        pair.with_egress(&name).unwrap()
    } else {
        pair
    };
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let front = reserved.local_addr().unwrap();
    drop(reserved);
    let signal = Arc::new(AtomicBool::new(false));
    let shutdown = signal.clone();
    let executable = exe.clone();
    let (ready, up) = std::sync::mpsc::channel();
    let runtime = thread::spawn(move || {
        forward::supervise(
            pair,
            &executable,
            front.port().try_into().unwrap(),
            None,
            None,
            None,
            Some(refresh),
            shutdown,
            || ready.send(()).map_err(|_| "test ready"),
        )
    });
    up.recv_timeout(WAIT).unwrap();
    tcp_ping(front, "host.invalid", tcp.addr.port());
    let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
    resolver.set_read_timeout(Some(WAIT)).unwrap();
    let q = dns_wire::query("host.invalid", 1).unwrap();
    resolver.send_to(&q, front).unwrap();
    let n = resolver.recv(&mut buf).unwrap();
    assert_eq!(
        dns_wire::validate(&q, &buf[..n]).unwrap()[0],
        echo_addr.ip()
    );

    // Hold one UDP association across a real core swap. Keep the node ID, route
    // and target identical; only the second SOCKS peer can prove the switch.
    let (held, client, relay) = open_udp(front);
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(WAIT)).unwrap();
    let dest = Target {
        host: Host::Domain("selected.invalid".into()),
        port: echo.local_addr().unwrap().port(),
    };
    let check = |expected: IpAddr| {
        let mut b = [0; 4096];
        client
            .send_to(&udp::packet(&dns_dest, &q).unwrap(), relay)
            .unwrap();
        let n = client.recv(&mut b).unwrap();
        let answer = udp::unpack(&b[..n]).unwrap().1;
        assert_eq!(dns_wire::validate(&q, answer).unwrap()[0], expected);
        client
            .send_to(&udp::packet(&dest, b"ping").unwrap(), relay)
            .unwrap();
        let (n, from) = echo.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], b"ping");
        echo.send_to(b"pong", from).unwrap();
        let n = client.recv(&mut b).unwrap();
        assert_eq!(udp::unpack(&b[..n]).unwrap().1, b"pong");
    };
    check([127, 0, 0, 1].into());
    let run = link.read().unwrap().clone().unwrap();
    let first_dial = run.dial().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let next = socks_peer(requests.clone());
    policy["dns"]["hosts"]["host.invalid"] = serde_json::json!(["127.0.0.2"]);
    let mut projection: serde_json::Value = serde_json::from_slice(&original_bodies.2).unwrap();
    for out in projection["outbounds"].as_array_mut().unwrap() {
        if out["tag"] != "direct" {
            out["server_port"] = serde_json::json!(next.addr.port());
        }
    }
    {
        let mut b = bodies.lock().unwrap();
        b.1 = serde_json::to_vec(&policy).unwrap();
        b.2 = serde_json::to_vec(&projection).unwrap();
    }
    // Accepted under A; the SOCKS request will supply its target only under B.
    let pending_tcp = open_socks(front);
    reload.request();
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        let status = reload.snapshot().unwrap();
        if status.outcome == Outcome::Applied {
            break;
        }
        assert!(
            status.outcome == Outcome::Idle && std::time::Instant::now() < deadline,
            "{status:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(Arc::ptr_eq(&run, link.read().unwrap().as_ref().unwrap()));
    assert!(!Arc::ptr_eq(&first_dial, &run.dial().unwrap()));
    let prior = requests.load(Ordering::Relaxed);
    check([127, 0, 0, 2].into());
    assert!(requests.load(Ordering::Relaxed) > prior);
    let prior = requests.load(Ordering::Relaxed);
    finish_tcp_ping(pending_tcp, "selected.invalid", tcp.addr.port());
    assert!(requests.load(Ordering::Relaxed) > prior);
    resolver.send_to(&q, front).unwrap();
    let n = resolver.recv(&mut buf).unwrap();
    assert_eq!(
        dns_wire::validate(&q, &buf[..n]).unwrap()[0],
        IpAddr::from([127, 0, 0, 2])
    );
    drop(held);
    signal.store(true, Ordering::Relaxed);
    runtime.join().unwrap().unwrap();
    assert!(link.read().unwrap().is_none());
    *bodies.lock().unwrap() = original_bodies;
    assert!(TcpStream::connect(front).is_err());
    // Same dial refresh keeps selection. Invalid changed-core candidate leaves old flow operational.
    state
        .refresh({
            let p = source.ready_pair("device-1", "blacklist-full").unwrap();
            if let Ok(name) = std::env::var("V1_TEST_EGRESS") {
                p.with_egress(&name).unwrap()
            } else {
                p
            }
        })
        .unwrap();
    let before = bodies.lock().unwrap().2.clone();
    let mut broken: serde_json::Value = serde_json::from_slice(&before).unwrap();
    broken["dns"]["servers"][0]["type"] = serde_json::json!("invalid-dns-kind");
    bodies.lock().unwrap().2 = serde_json::to_vec(&broken).unwrap();
    let bad = source.ready_pair("device-1", "blacklist-full").unwrap();
    assert!(forward::start_core(&bad, &exe).is_err());
    tcp_ping(ingress.addr, "fixed.example.invalid", tcp.addr.port());
    let denied = flow::plan_resolved(
        &p,
        &dial,
        addr,
        &dns,
        Target {
            host: Host::Ip("10.77.0.1".parse().unwrap()),
            port: echo_addr.port(),
        },
        flow::FlowHints::default(),
    )
    .unwrap();
    assert!(matches!(denied.route, Route::Reject));
    assert!(udp::exchange((denied.route, denied.dial_target), &dial, addr, b"private").is_err());
    let v6 = UdpSocket::bind("[::1]:0").unwrap();
    v6.set_read_timeout(Some(WAIT)).unwrap();
    let v6addr = v6.local_addr().unwrap();
    let v6echo = thread::spawn(move || {
        let mut b = [0; 4];
        let (n, from) = v6.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], b"ping");
        v6.send_to(b"pong", from).unwrap();
    });
    assert_eq!(
        udp::exchange(
            (
                Route::Direct,
                Target {
                    host: Host::Ip(v6addr.ip()),
                    port: v6addr.port()
                }
            ),
            &dial,
            addr,
            b"ping"
        )
        .unwrap(),
        b"pong"
    );
    v6echo.join().unwrap();
    // Failed core never falls back to direct, even with a live loopback destination.
    drop(core);
    let route = match p.decide(
        Context {
            domain: Some("fixed.example.invalid"),
            ..Context::default()
        },
        false,
    ) {
        Decision::Route { route, .. } => route,
        _ => panic!(),
    };
    assert!(udp::exchange((route, target), &dial, addr, b"ping").is_err());
    let q = dns_wire::query("fixed.example.invalid", 65).unwrap();
    assert!(dns.answer(&p, &dial, addr, &q).is_err());
    let old = ingress.addr;
    drop(ingress);
    assert!(TcpStream::connect(old).is_err());
}

#[test]
#[ignore = "requires V1_TEST_TLS and V1_PUBLISHER_FIXTURES"]
fn doh_keepalive_stale_reconnect_close_validation_and_epoch() {
    let root = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
    let mut policy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("policy.json")).unwrap()).unwrap();
    policy["dns"]["bootstrap"]["server"] = serde_json::json!("127.0.0.1");
    policy["dns"]["upstream"]["server"] = serde_json::json!("127.0.0.1");
    policy["dns"]["hosts"]["host.invalid"] = serde_json::json!(["127.0.0.1"]);
    policy["dns"]["bootstrap"]["path"] = serde_json::json!("/dns-query/SECRET-PATH");
    policy["dns"]["upstream"]["path"] = serde_json::json!("/dns-query/SECRET-PATH");
    let pair = Pair::parse(
        &serde_json::to_vec(&policy).unwrap(),
        &std::fs::read(root.join("dial.json")).unwrap(),
        "device-1",
        "blacklist-full",
    )
    .unwrap();
    let dial = pair.prepare_dial(1.try_into().unwrap()).unwrap();
    let (trust, server) = tls();
    let connections = Arc::new(AtomicUsize::new(0));
    let counts = connections.clone();
    let listener = Listener::start(move |s| {
        let index = counts.fetch_add(1, Ordering::SeqCst);
        let mut tls =
            rustls::StreamOwned::new(rustls::ServerConnection::new(server.clone()).unwrap(), s);
        // First connection supports two requests, then goes silently stale.
        for _ in 0..if index == 0 { 2 } else { 1 } {
            let (first, q) = http_request(&mut tls);
            assert!(first.starts_with("POST /dns-query/SECRET-PATH "));
            let mut body =
                Question::request(&q)
                    .unwrap()
                    .response(&q, &["192.0.2.1".parse().unwrap()], 0);
            if index == 2 {
                body[0] ^= 1;
            }
            let connection = if index == 1 { "close" } else { "keep-alive" };
            write!(tls,"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n",body.len()).unwrap();
            tls.write_all(&body).unwrap();
            tls.flush().unwrap();
        }
    });
    let dns = DnsRuntime::for_test(trust, listener.addr.port());
    let ask = |p: &Policy, name| {
        dns.resolve(
            p,
            &dial,
            dial.endpoint(),
            Dns::FollowRoute,
            &Route::Direct,
            name,
        )
    };
    let p = pair.policy();
    assert!(p.doh(Dns::FollowRoute,&Route::Direct).unwrap().0.is_loopback());
    // The fixture suite runs serially: use the actual broker queue and JSON formatter.
    let dir = tempfile::tempdir().unwrap();
    let log = diagnostic_disk::start_disk(dir.path().to_owned(), "dns-fixture", |work| work());
    let local = dns_wire::query("host.invalid", 1).unwrap();
    let quiet = dns.answer(p, &dial, dial.endpoint(), &local).unwrap();
    diagnostics::event("TRACE", "capture", "other.trace", "SECRET-OTHER".into());
    dns::set_trace(true);
    assert_eq!(dns.answer(p, &dial, dial.endpoint(), &local).unwrap(), quiet);
    for (name, count) in [("a.invalid", 1), ("b.invalid", 1), ("c.invalid", 2)] {
        assert_eq!(ask(p, name).unwrap().to_string(), "192.0.2.1");
        assert_eq!(connections.load(Ordering::SeqCst), count);
    }
    assert!(ask(p, "bad.invalid").is_err());
    assert_eq!(
        connections.load(Ordering::SeqCst),
        3,
        "invalid reply must not be replayed"
    );
    ask(p, "bad.invalid").unwrap();
    ask(p, "bad.invalid").unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 4);
    let mut changed = p.clone();
    changed.rotate_dns_epoch();
    ask(&changed, "bad.invalid").unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 5);

    let q = dns_wire::query("fixed.example.invalid", 28).unwrap();
    let state = Selection::new(pair, Arc::new(dial)).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let tx = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    dns.managed(&state, &q, tx, udp.local_addr().unwrap());
    let mut buf = [0; 512];
    let n = udp.recv(&mut buf).unwrap();
    let ip = dns_wire::validate(&q, &buf[..n]).unwrap()[0];
    let (p, dial) = state.acquire().unwrap();
    assert_eq!(dns.restore(&p, Target { host: Host::Ip(ip), port: 443 }).unwrap().host,
               Host::Domain("fixed.example.invalid".into()));
    dns::set_trace(false);
    assert_eq!(dns.answer(&p, &dial, dial.endpoint(), &local).unwrap(), quiet);
    drop(log);
    let rows = std::fs::read_to_string(dir.path().join("broker.jsonl")).unwrap();
    assert!(!rows.contains("SECRET-"));
    let mut starts = std::collections::HashSet::new();
    let mut results = std::collections::HashSet::new();
    for line in rows.lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let fields = &row["fields"];
        if fields["component"] != "dns" { continue; }
        assert_eq!(row["level"], "TRACE");
        assert_eq!(fields["run_id"], "dns-fixture");
        let msg = fields["message"].as_str().unwrap();
        let id = msg.split_whitespace().next().unwrap().to_owned();
        match fields["event"].as_str().unwrap() {
            "query.start" => assert!(starts.insert(id)),
            "query.result" => assert!(results.insert(id)),
            "query.answers" => assert!(starts.contains(&id)),
            "fakeip.restore" => assert!(msg.contains(&ip.to_string())),
            _ => panic!("unexpected DNS event"),
        }
    }
    assert_eq!(starts.len(), 9);
    assert_eq!(starts, results);
    assert_eq!(rows.matches("name=host.invalid ").count(), 2); // start + answer, only while enabled
    for evidence in ["source=hosts", "name=a.invalid type=A", "cache=miss", "cache=hit",
        "upstream=127.0.0.1 via=direct", "pool=new", "pool=reused", "pool=reconnected",
        "http=200 stage=validate error=InvalidData", "ip_ttl=192.0.2.1@30",
        "origin=managed name=fixed.example.invalid type=AAAA", "source=fakeip", "fakeip.restore"] {
        assert!(rows.contains(evidence), "missing {evidence}");
    }
    assert!(rows.contains(&format!("ip_ttl={ip}@30")));
    assert!(diagnostics::events().iter().any(|e| e["event"] == "query.answers"));
}

#[test]
#[ignore = "requires the loopback CA and both leaf certificates"]
fn api_diagnostics_preserve_causes_without_recording_request_or_response_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let log = diagnostic_disk::start_disk(dir.path().to_owned(), "fixture", |work| work());
    for (leaf, expected) in [
        ("expired.der", "TLS certificate expired"),
        ("server.der", "HTTP 503"),
    ] {
        let (trust, server) = tls_leaf(leaf);
        let attempts = Arc::new(AtomicUsize::new(0));
        let seen = attempts.clone();
        let listener = Listener::start(move |s| {
            seen.fetch_add(1, Ordering::Relaxed);
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(server.clone()).unwrap(), s,
            );
            if leaf == "expired.der" {
                assert!(tls.read(&mut [0]).is_err());
                return;
            }
            let _ = http_request(&mut tls);
            tls.write_all(b"HTTP/1.1 503 SECRET-STATUS\r\nX-Test: SECRET-HEADER\r\nContent-Length: 11\r\n\r\nSECRET-BODY").unwrap();
            tls.flush().unwrap();
        });
        let mut source = Source::new(&format!("https://{}/SECRET-PATH", listener.addr), "SECRET-BEARER".into()).unwrap();
        source.test_trust(trust);
        let detail = source.catalog_detail().err().unwrap();
        assert!(detail.contains("GET /v1/profiles route=system") && detail.contains(expected), "{detail}");
        assert!(!detail.contains("SECRET-"));
        drop(listener);
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
    }
    drop(log);
    let rows = std::fs::read_to_string(dir.path().join("broker.jsonl")).unwrap();
    assert!(!rows.contains("SECRET-"));
    let mut failures = Vec::new();
    for line in rows.lines() {
        let event: serde_json::Value = serde_json::from_str(line).unwrap();
        if event["fields"]["event"] == "request.failed" {
            failures.push(event["fields"]["message"].as_str().unwrap().to_owned());
        }
    }
    assert_eq!(failures.len(), 2, "{rows}");
    assert!(failures[0].contains("TLS certificate expired") && failures[0].contains("elapsed_ms="));
    assert!(failures[1].contains("HTTP 503"));
}
