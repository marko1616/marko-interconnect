// Compiled only by cargo test --lib in the disposable test tree.
// Attach to the existing thread-local test sink; never infer Context from the route.
pub(super) fn f2_context(c: &Context<'_>) {
    EVENTS.with_borrow_mut(|e| {
        if let Some(events) = e {
            events.push(
                json!({"kind":"context","process":c.process_name,"path":c.process_path,
            "domain":c.domain,"ip":c.ip.map(|ip| ip.to_string())}),
            );
        }
    });
}

fn f2_pair(hosts: Value, classify: bool, mint: bool) -> Pair {
    let id = "1".repeat(64);
    let rules = if classify {
        json!([{"match":{"any":[{"ip_cidr":["203.0.113.0/24"]}]},
            "action":"direct","dns":"follow-route"}])
    } else {
        json!([])
    };
    let last = if mint {
        json!({"node":id})
    } else {
        json!("direct")
    };
    pair(
        &json!({"policy":{"format_version":1,"device_id":"test","profile_key":"canonical",
        "nodes":{(&id):{"display_name":"N"}},"groups":{},"rules":rules,"final":last,
        "dns":{"hosts":hosts,
        "bootstrap":{"type":"https","server":"192.0.2.1","path":"/dns-query"},
        "upstream":{"type":"https","server":"192.0.2.2","path":"/dns-query"},
        "fake_ip":{"ipv4_pool":"198.18.0.0/15","ipv6_pool":"fd00:198:18::/48"}}},
        "dial":{"format_version":1,"dns":{"servers":[{"tag":"bootstrap","type":"https","server":"192.0.2.1"}]},
        "outbounds":[{"type":"direct","tag":"direct"},
              {"type":"socks","tag":id,"server":"127.0.0.1","server_port":1}]}}),
    )
}

fn f2_observe(s: &Value) -> Value {
    use crate::v1::{
        dns_wire,
        sniff::{self, Progress},
    };
    let pair = f2_pair(s["hosts"].clone(), s["classify"].as_bool().unwrap(), false);
    let dial = pair.prepare_dial(19001.try_into().unwrap()).unwrap();
    let core = dial.endpoint();
    let mint = f2_pair(json!({}), false, true);
    let direct = f2_pair(json!({}), false, false);
    let setup = Capture::begin();
    let mut dns = DnsRuntime::new();
    let mut answers = vec![];
    // For restarted cases deliberately discard the old DnsRuntime, not the application's number.
    for key in ["old", "current"] {
        if let Some(name) = s[key].as_str() {
            let q = dns_wire::query(name, 1).unwrap();
            let a = dns.answer(mint.policy(), &dial, core, &q).unwrap();
            let ips = dns_wire::validate(&q, &a).unwrap();
            assert_eq!(ips.len(), 1);
            assert_eq!(ips[0].to_string(), s["target"].as_str().unwrap());
            answers.push(json!([key, name, ips[0].to_string()]));
            if key == "old" {
                dns = DnsRuntime::new();
            }
        }
    }
    for n in s["history"].as_array().unwrap() {
        let q = dns_wire::query(n.as_str().unwrap(), 1).unwrap();
        dns.cache_direct_answer(direct.policy(), &dial, &q, &[203, 0, 113, 9]);
        let a = dns.answer(direct.policy(), &dial, core, &q).unwrap();
        let ips = dns_wire::validate(&q, &a).unwrap();
        assert_eq!(ips[0].to_string(), "203.0.113.9");
        answers.push(json!(["history", n, ips[0].to_string()]));
    }
    assert!(!setup.finish().iter().any(|e| e["kind"] == "dns"));
    let target = s["target"].as_str().unwrap();
    let host = if s["named"].as_bool().unwrap() {
        Host::Domain(target.to_owned())
    } else {
        Host::Ip(target.parse().unwrap())
    };
    let proc = s["tag"]
        .as_str()
        .and_then(|tag| ProcessName::parse_tun_tag(tag.as_bytes()));
    let name = s["front"].as_str().unwrap();
    let stream = match s["protocol"].as_str().unwrap() {
        "none" => Vec::new(),
        "http" => format!("GET / HTTP/1.1\r\nHost: {name}\r\n\r\n").into_bytes(),
        p @ ("tls" | "ech") => {
            let extra: &[(u16, &[u8])] = if p == "ech" {
                &[(0xfe0d, &[0, 1, 2])]
            } else {
                &[]
            };
            sniff::tests::tls_records(&sniff::tests::client_hello(Some(name), extra), 4096)
        }
        _ => panic!("unexpected protocol"),
    };
    let sniffed = if stream.is_empty() {
        None
    } else {
        match sniff::stream(&stream) {
            Progress::Found(h) => Some(h),
            Progress::NotMatched => None,
            _ => panic!("incomplete synthetic handshake"),
        }
    };
    let sink = Capture::begin();
    let plan = flow::plan_resolved(
        pair.policy(),
        &dial,
        core,
        &dns,
        Target { host, port: 443 },
        FlowHints {
            process: proc.as_ref(),
            sniffed: sniffed.as_ref(),
        },
    );
    let trace = sink.finish();
    let (stop, address) = match plan {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && trace.is_empty() => (true, None),
        Ok(p) => {
            assert!(matches!(p.route, Route::Direct));
            let Host::Ip(ip) = p.dial_target.host else {
                panic!("unresolved plan")
            };
            (false, Some(ip.to_string()))
        }
        _ => panic!("unexpected planner outcome"),
    };
    json!({"id":s["id"],"stop":stop,"dial":address,"trace":trace,"prep":answers})
}

#[test]
#[ignore = "only for the F2 witness suite"]
fn f2_probe() {
    use std::io::{BufRead, Write};
    let f = std::fs::File::open(std::env::var("F2_STIMULI").unwrap()).unwrap();
    let mut out = std::fs::File::create_new(std::env::var("F2_OUTPUT").unwrap()).unwrap();
    for line in io::BufReader::new(f).lines() {
        let s: Value = serde_json::from_str(&line.unwrap()).unwrap();
        // Join only after both workers have been launched. A result stays
        // attached to the worker that produced it, not its completion rank.
        let result = if let Some(pair) = s["lanes"].as_array() {
            assert_eq!(pair.len(), 2);
            assert_eq!(pair[0]["target"], pair[1]["target"]);
            assert_ne!(pair[0]["front"], pair[1]["front"]);
            thread::scope(|scope| {
                let gate = Arc::new(Barrier::new(2));
                let handles: Vec<_> = pair
                    .iter()
                    .map(|input| {
                        let start = gate.clone();
                        scope.spawn(move || {
                            start.wait();
                            f2_observe(input)
                        })
                    })
                    .collect();
                Value::Array(handles.into_iter().map(|h| h.join().unwrap()).collect())
            })
        } else {
            f2_observe(&s)
        };
        writeln!(out, "{result}").unwrap();
    }
}
