//! Exercise the public Mixed SOCKS negotiation, not a mock UDP dispatcher.
use super::*;
use crate::v1::{
    flow::FnPlanner,
    udp::{self, packet, unpack},
};
use std::{net::UdpSocket, sync::mpsc, thread};

fn socket() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s
}

fn target_of(s: &UdpSocket) -> Target {
    let addr = s.local_addr().unwrap();
    Target {
        host: Host::Ip(addr.ip()),
        port: addr.port(),
    }
}

fn start(
    planner: impl Planner + Clone + Send + Sync + 'static,
    request: &[u8],
    rep: u8,
) -> (TcpStream, SocketAddr, Arc<AtomicBool>, mpsc::Receiver<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    c.set_read_timeout(Some(WAIT)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let token = stop.clone();
    let (done, rx) = mpsc::channel();
    thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let result =
            handle_with_dns_cancel(s, IngressSource::Mixed, None, &planner, || Ok(()), &token);
        assert_eq!(result.is_ok(), rep == 0, "{result:?}");
        let _ = done.send(());
    });
    c.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read_n::<2>(&mut c).unwrap(), [5, 0]);
    c.write_all(request).unwrap();
    let reply = read_n::<10>(&mut c).unwrap();
    assert_eq!(reply[..4], [5, rep, 0, 1]);
    let addr = SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    if rep == 0 {
        assert!(addr.ip().is_loopback() && addr.port() != 0)
    }
    (c, addr, stop, rx)
}

const ANY: &[u8] = &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
fn direct() -> impl Planner + Clone + Send + Sync {
    let dial = tests::fixture_private(None, false)
        .0
        .prepare_dial(1.try_into().unwrap())
        .unwrap();
    FnPlanner::new(
        Arc::new(dial),
        |dest, _| Ok(PlannedRoute::same(Route::Direct, dest)),
        |_| Err(invalid()),
    )
}

#[test]
fn request_rejections_and_idle_stop() {
    for (req, code) in [
        (&[5, 3, 0, 1, 192, 0, 2, 4, 0, 0][..], 2),
        (&[5, 3, 0, 19], 8),
        (&[5, 2, 0, 1], 7),
    ] {
        let (mut c, _, _, done) = start(direct(), req, code);
        done.recv_timeout(WAIT).unwrap();
        assert_eq!(c.read(&mut [0]).unwrap(), 0);
    }
    let (_c, _, stop, done) = start(direct(), ANY, 0);
    stop.store(true, Ordering::Release);
    udp::wake_all();
    done.recv_timeout(Duration::from_secs(1)).unwrap();
}

#[test]
fn one_way_voice_burst_survives_stalled_other_target_and_control_wins() {
    let (started, entered) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let wait = std::sync::Mutex::new(wait);
    let dial = tests::fixture_private(None, false)
        .0
        .prepare_dial(1.try_into().unwrap())
        .unwrap();
    let planner = FnPlanner::new(
        Arc::new(dial),
        |dest, _| Ok(PlannedRoute::same(Route::Direct, dest)),
        move |_| {
            started.send(()).unwrap();
            wait.lock().unwrap().recv_timeout(WAIT).unwrap();
            Ok(b"stale".to_vec())
        },
    );
    let (c, relay, _, done) = start(planner, ANY, 0);
    let app = socket();
    let peer = socket();
    let dst = target_of(&peer);
    let mut buf = [0; 128];
    app.send_to(&packet(&dst, b"subscribe").unwrap(), relay)
        .unwrap();
    let (_, remote) = peer.recv_from(&mut buf).unwrap();
    let dns = Target {
        host: dst.host.clone(),
        port: 53,
    };
    app.send_to(&packet(&dns, b"stalled").unwrap(), relay)
        .unwrap();
    entered.recv_timeout(WAIT).unwrap();
    // Three fairness quanta with no new uplink, including a zero-length UDP packet.
    for i in 0..96u8 {
        peer.send_to(&[i][..usize::from(i != 0)], remote).unwrap();
    }
    for i in 0..96u8 {
        let n = app.recv(&mut buf).unwrap();
        let (origin, data) = unpack(&buf[..n]).unwrap();
        assert_eq!(origin, dst);
        assert_eq!(data, &[i][..usize::from(i != 0)]);
    }
    drop(c);
    done.recv_timeout(Duration::from_secs(1)).unwrap();
    release.send(()).unwrap();
}

#[test]
fn wrong_port_and_fragments_do_not_claim_or_kill_association() {
    let app = socket();
    let other = socket();
    let peer = socket();
    let dst = target_of(&peer);
    let mut request = ANY.to_vec();
    request[8..].copy_from_slice(&app.local_addr().unwrap().port().to_be_bytes());
    let (c, relay, _, done) = start(direct(), &request, 0);
    let mut b = [0; 128];
    for i in 0..2 {
        other
            .send_to(&packet(&dst, b"wrong").unwrap(), relay)
            .unwrap();
        for index in 0..3 {
            let mut bad = packet(&dst, b"bad").unwrap();
            bad[index] = 1;
            app.send_to(&bad, relay).unwrap();
        }
        app.send_to(&packet(&dst, &[i]).unwrap(), relay).unwrap();
        let (n, _) = peer.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], &[i]);
    }
    drop(c);
    done.recv_timeout(WAIT).unwrap();
}

#[test]
fn core_control_eof_retires_only_its_transport_even_with_udp_ready() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let (pair, node) = tests::fixture_private(None, false);
    let dial = pair
        .prepare_dial(listener.local_addr().unwrap().port().try_into().unwrap())
        .unwrap();
    let planner = FnPlanner::new(
        Arc::new(dial),
        move |dest, _| Ok(PlannedRoute::same(Route::Node(node.clone()), dest)),
        |_| Err(invalid()),
    );
    let (c, relay, _, done) = start(planner, ANY, 0);
    let app = socket();
    let core = socket();
    let dst = Target {
        host: Host::Ip("192.0.2.1".parse().unwrap()),
        port: 7777,
    };
    let msg = packet(&dst, b"call").unwrap();
    let mut buf = [0; 128];
    let accept = || {
        let until = Instant::now() + WAIT;
        let mut tcp = loop {
            if let Ok((s, _)) = listener.accept() {
                break s;
            }
            assert!(Instant::now() < until, "new core control not opened");
            thread::sleep(Duration::from_millis(2));
        };
        tcp.set_nonblocking(false).unwrap();
        tcp.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(read_n::<3>(&mut tcp).unwrap(), [5, 1, 2]);
        tcp.write_all(&[5, 2]).unwrap();
        let [1, n] = read_n(&mut tcp).unwrap() else {
            panic!()
        };
        tcp.read_exact(&mut vec![0; n as usize]).unwrap();
        let [n] = read_n(&mut tcp).unwrap();
        tcp.read_exact(&mut vec![0; n as usize]).unwrap();
        tcp.write_all(&[1, 0]).unwrap();
        assert_eq!(read_n::<10>(&mut tcp).unwrap(), ANY);
        let [hi, lo] = core.local_addr().unwrap().port().to_be_bytes();
        tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo]).unwrap();
        tcp
    };
    app.send_to(&msg, relay).unwrap();
    let tcp = accept();
    let (_, remote) = core.recv_from(&mut buf).unwrap();
    let mut fragment = msg.clone();
    fragment[2] = 1;
    core.send_to(&fragment, remote).unwrap();
    core.send_to(
        &packet(
            &Target {
                port: 8,
                ..dst.clone()
            },
            b"other",
        )
        .unwrap(),
        remote,
    )
    .unwrap();
    core.send_to(&msg, remote).unwrap();
    let n = app.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], &msg);
    let more = core.try_clone().unwrap();
    let flood = thread::spawn(move || {
        for _ in 0..512 {
            let _ = more.send_to(&fragment, remote);
        }
    });
    drop(tcp);
    flood.join().unwrap();
    thread::sleep(Duration::from_millis(50));
    app.send_to(&msg, relay).unwrap();
    let _next = accept();
    let (n, _) = core.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], &msg);
    drop(c);
    done.recv_timeout(WAIT).unwrap();
}

// One association, two independent destinations. Never send a second packet
// to the push stream. Neither mapping may expire at the old one-way cutoff.
#[test]
fn stable_one_way_mappings_across_voice_intervals() {
    let (c, relay, _, done) = start(direct(), ANY, 0);
    let app = socket();
    let sink = socket();
    let source = socket();
    let push = target_of(&source);
    let upload = target_of(&sink);
    app.send_to(&packet(&push, b"subscribe").unwrap(), relay)
        .unwrap();
    let mut buf = [0; 128];
    let (_, remote) = source.recv_from(&mut buf).unwrap();
    let mut mapped = None;
    let duration = if std::env::var_os("INTERCONN_UDP_SOAK").is_some() {
        Duration::from_secs(66)
    } else {
        Duration::from_millis(220)
    };
    let until = Instant::now() + duration;
    let mut frame = 0u32;
    while Instant::now() < until {
        let data = frame.to_be_bytes();
        source.send_to(&data, remote).unwrap();
        app.send_to(&packet(&upload, &data).unwrap(), relay)
            .unwrap();
        let n = app.recv(&mut buf).unwrap();
        let (origin, heard) = unpack(&buf[..n]).unwrap();
        assert_eq!(origin, push);
        assert_eq!(heard, data);
        let (n, port) = sink.recv_from(&mut buf).unwrap();
        assert_eq!(*mapped.get_or_insert(port), port);
        assert_eq!(&buf[..n], data);
        frame += 1;
        thread::sleep(Duration::from_millis(20));
    }
    assert!(frame > 0);
    eprintln!("{frame} voice intervals each direction");
    drop(c);
    done.recv_timeout(WAIT).unwrap();
}
