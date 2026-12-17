use marko_interconnect_dispatcher_client::v1::{
    Context, Decision, Dns, Member, Pair, Route, WireGuard,
};
use serde_json::{json, Value};
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn fixture() -> (Value, Value) {
    let policy = json!({
        "format_version":1,"device_id":"windows","profile_key":"blacklist-full",
        "nodes":{(A):{"display_name":"香港-家宽"},(B):{"display_name":"新加坡"}},
        "groups":{"residential":{"members":[{"node":A}],"default":{"node":A}},
                  "proxy":{"members":[{"group":"residential"},{"node":B}],"default":{"group":"residential"}}},
        "rules":[{"match":{"any":[{"ip_cidr":["192.0.2.0/24"]}]},"action":"direct","dns":"bootstrap"},
                 {"match":{"any":[{"domain_suffix":["example.org"]}]},"action":{"group":"proxy"},"dns":"follow-route"}],
        "final":{"group":"proxy"},
        "dns":{"hosts":{"private.example":["192.0.2.1"]},"bootstrap":{"type":"https","server":"192.0.2.53","path":"/dns-query"},
               "upstream":{"type":"https","server":"203.0.113.53","path":"/dns-query"},
               "fake_ip":{"ipv4_pool":"198.18.0.0/15","ipv6_pool":"fd00:198:18::/48"}}
    });
    let dial = json!({"format_version":1,"dns":{"servers":[]},"outbounds":[
        {"tag":"direct","type":"direct"},{"tag":A,"type":"hysteria2"},{"tag":B,"type":"hysteria2"}]});
    (policy, dial)
}
fn parse(p: &Value, d: &Value) -> Result<Pair, &'static str> {
    Pair::parse(
        &serde_json::to_vec(p).unwrap(),
        &serde_json::to_vec(d).unwrap(),
        "windows",
        "blacklist-full",
    )
}
#[test]
fn nested_selection_and_two_pass() {
    let (p, d) = fixture();
    let mut pair = parse(&p, &d).unwrap();
    let input = || Context {
        domain: Some("WWW.EXAMPLE.ORG."),
        ..Context::default()
    };
    assert!(
        matches!(pair.policy().decide(input(),false), Decision::Route{route:Route::Node(id),..} if id == A)
    );
    pair.policy_mut()
        .select("proxy", Member::Node(B.into()))
        .unwrap();
    assert!(
        matches!(pair.policy().decide(input(),false), Decision::Route{route:Route::Node(id),..} if id == B)
    );
    assert_eq!(
        pair.policy().decide(
            Context {
                domain: Some("elsewhere.test"),
                ..Context::default()
            },
            false
        ),
        Decision::Resolve {
            route: Route::Node(B.into()),
            dns: Dns::FollowRoute
        }
    );
    assert!(matches!(
        pair.policy().decide(
            Context {
                domain: Some("elsewhere.test"),
                ip: Some("192.0.2.3".parse().unwrap()),
                ..Context::default()
            },
            false
        ),
        Decision::Route {
            route: Route::Direct,
            dns: Dns::Bootstrap,
            ..
        }
    ));
    assert!(matches!(
        pair.policy().decide(
            Context {
                ip: Some("198.18.0.3".parse().unwrap()),
                ..Context::default()
            },
            false
        ),
        Decision::Route {
            route: Route::Reject,
            ..
        }
    ));
    assert_eq!(pair.policy().hosts("PRIVATE.EXAMPLE.").unwrap().len(), 1);
}
#[test]
fn mismatched_pair_or_cycle_rejected_and_dial_has_no_default_escape() {
    let (p, mut d) = fixture();
    let pair = parse(&p, &d).unwrap();
    let dial = pair.prepare_dial(14440.try_into().unwrap()).unwrap();
    assert_eq!(dial.config()["route"]["rules"][2]["action"], "reject");
    assert_ne!(
        dial.credentials(A).unwrap().0,
        dial.credentials(B).unwrap().0
    );
    assert!(dial.credentials("direct").is_none());
    d["outbounds"].as_array_mut().unwrap().pop();
    assert!(parse(&p, &d).is_err());
    let (mut p, d) = fixture();
    p["groups"]["residential"]["members"] = json!([{"group":"proxy"}]);
    p["groups"]["residential"]["default"] = json!({"group":"proxy"});
    assert!(parse(&p, &d).is_err());
}
#[test]
fn independent_wg_has_distinct_absence_and_rejects_forwarding() {
    assert!(matches!(
        WireGuard::parse(br#"{"configured":false}"#).unwrap(),
        WireGuard::NotConfigured
    ));
    let wg = json!({"configured":true,"sing_box_config":{"outbounds":[{"tag":"direct","type":"direct"}],
        "endpoints":[{"type":"wireguard","system":true,"name":"wg0","domain_resolver":{"server":"bootstrap","strategy":"ipv6_only"},
        "peers":[{"address":"wg.example.test"}]}]}});
    let WireGuard::Configured(config) =
        WireGuard::parse(&serde_json::to_vec(&wg).unwrap()).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        config.config()["endpoints"][0]["domain_resolver"]["strategy"],
        "ipv6_only"
    );
    let mut bad = wg;
    bad["sing_box_config"]["inbounds"] = json!([]);
    assert!(WireGuard::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
}

#[test]
#[ignore = "requires V1_PUBLISHER_FIXTURES with actual synthetic HTTP responses"]
fn publisher_http_responses() {
    use marko_interconnect_dispatcher_client::v1::Catalog;
    let root = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
    let read = |name: &str| std::fs::read(root.join(format!("{name}.json"))).unwrap();
    let dir = Catalog::parse(&read("directory")).unwrap();
    assert!(dir.require_ready(&dir.device_id, "blacklist-full").is_ok());
    assert!(dir.require_ready("other-device", "blacklist-full").is_err());
    assert!(dir.require_ready(&dir.device_id, "unknown").is_err());
    let p = read("policy");
    let d = read("dial");
    let body: Value = serde_json::from_slice(&p).unwrap();
    let mut pair = Pair::parse(
        &p,
        &d,
        &dir.device_id,
        body["profile_key"].as_str().unwrap(),
    )
    .unwrap();
    if let Some(exe) = std::env::var_os("V1_SING_BOX") {
        use std::process::{Command, Stdio};
        let dial = pair.prepare_dial(14440.try_into().unwrap()).unwrap();
        let mut child = Command::new(exe)
            .args(["check", "-c", "stdin"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        serde_json::to_writer(child.stdin.take().unwrap(), dial.config()).unwrap();
        assert!(child.wait().unwrap().success());
    }
    let describe = |pair: &Pair, domain: &str| {
        let result = pair.policy().decide(
            Context {
                domain: Some(domain),
                ..Context::default()
            },
            false,
        );
        let (Decision::Resolve {
            route: Route::Node(id),
            dns,
        }
        | Decision::Route {
            route: Route::Node(id),
            dns,
            ..
        }) = result
        else {
            panic!("{result:?}")
        };
        let dial = pair.prepare_dial(14440.try_into().unwrap()).unwrap();
        assert!(dial.credentials(&id).is_some());
        let display = pair.policy().names().find(|(k, _)| *k == id).unwrap().1;
        (display.to_owned(), dns)
    };
    assert_eq!(describe(&pair, "default.example.invalid").0, "香港-家宽");
    pair.policy_mut()
        .select("proxy", Member::Group("country-SGP".into()))
        .unwrap();
    assert_eq!(describe(&pair, "default.example.invalid").0, "新加坡-住宅");
    assert_eq!(
        describe(&pair, "fixed.example.invalid"),
        ("新加坡-住宅".into(), Dns::FollowRoute)
    );
    let WireGuard::Configured(wg) = WireGuard::parse(&read("wireguard")).unwrap() else {
        panic!()
    };
    let endpoint = &wg.config()["endpoints"][0];
    assert_eq!(endpoint["domain_resolver"]["strategy"], "ipv6_only");
    assert!(endpoint["peers"][0]["address"]
        .as_str()
        .unwrap()
        .ends_with(".invalid"));
}

// RR-A / RT: the test uses known input classes, not the implementation's hit list.
// Origins have different (action, DNS) pairs, including two Direct rows.
#[test]
fn irm1_first_match_matrix() {
    let (mut p, dial) = fixture();
    let rows = [
        json!({"match":{"any":[{"process_name":["app.exe"],"domain_suffix":["example.org"]}]},"action":"direct","dns":"bootstrap"}),
        json!({"match":{"any":[{"process_path":["C:\\app.exe"],"invert":true},{"ip_cidr":["192.0.2.0/24"]}]},"action":"direct","dns":"follow-route"}),
        json!({"match":{"any":[{"domain_regex":["^shop[.]example[.]org$"]}]},"action":"reject","dns":"follow-route"}),
    ];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        p["rules"] = Value::Array(order.map(|i| rows[i].clone()).to_vec());
        let pair = parse(&p, &dial).unwrap();
        for case in 0..81 {
            let [n, f, d, a] = [1, 3, 9, 27].map(|k| (case / k) % 3);
            let input = Context {
                process_name: [None, Some("APP.exe"), Some("other.exe")][n],
                process_path: [None, Some(r"C:\App.exe"), Some(r"C:\other.exe")][f],
                domain: [None, Some("SHOP.Example.org."), Some("elsewhere.test")][d],
                ip: [
                    None,
                    Some("192.0.2.1".parse().unwrap()),
                    Some("203.0.113.1".parse().unwrap()),
                ][a],
            };
            let hits = [n == 1 && d == 1, f == 2 || a == 1, d == 1];
            let address = input.ip;
            let expected = match order.into_iter().find(|&i| hits[i]) {
                Some(0) => Decision::Route {
                    route: Route::Direct,
                    dns: Dns::Bootstrap,
                    address,
                },
                Some(1) => Decision::Route {
                    route: Route::Direct,
                    dns: Dns::FollowRoute,
                    address,
                },
                Some(2) => Decision::Route {
                    route: Route::Reject,
                    dns: Dns::FollowRoute,
                    address,
                },
                None if d != 0 && a == 0 => Decision::Resolve {
                    route: Route::Node(A.into()),
                    dns: Dns::FollowRoute,
                },
                None => Decision::Route {
                    route: Route::Node(A.into()),
                    dns: Dns::FollowRoute,
                    address,
                },
                _ => unreachable!(),
            };
            assert_eq!(
                pair.policy().decide(input, false),
                expected,
                "{order:?} case {case}"
            );
        }
    }
}

#[test]
fn selector_depth_guardrail_is_order_independent() {
    for size in [31usize, 32, 33, 40] {
        for tail_first in [false, true] {
            let (mut p, dial) = fixture();
            let key = |i: usize| format!("g{:02}", if tail_first { i } else { size - 1 - i });
            let mut groups = serde_json::Map::new();
            for i in 0..size {
                let member = if i == 0 {
                    json!({"node": A})
                } else {
                    json!({"group": key(i - 1)})
                };
                groups.insert(key(i), json!({"members": [member], "default": member}));
            }
            p["groups"] = Value::Object(groups);
            p["rules"] = json!([]);
            p["final"] = json!({"group": key(size - 1)});
            let parsed = parse(&p, &dial);
            if size <= 32 {
                let pair = parsed.expect("chains up to 32 groups must load in both orders");
                let out = pair.policy().decide(
                    Context {
                        domain: Some("example.test"),
                        ip: None,
                        process_name: None,
                        process_path: None,
                    },
                    false,
                );
                assert_eq!(
                    out,
                    Decision::Route {
                        route: Route::Node(A.into()),
                        dns: Dns::FollowRoute,
                        address: None,
                    },
                    "size={size} tail_first={tail_first}"
                );
            } else {
                assert_eq!(
                    parsed.err(),
                    Some("group depth or cycle"),
                    "size={size} tail_first={tail_first}"
                );
            }
        }
    }

    // Shared deep subgroup (height 20) referenced at depth 12 reaches 33 groups total.
    for prefix in [("a", "z"), ("z", "a")] {
        let (mut p, dial) = fixture();
        let mut groups = serde_json::Map::new();
        for i in 0..=20usize {
            let member = if i == 0 {
                json!({"node": A})
            } else {
                json!({"group": format!("{}_s{:02}", prefix.0, i - 1)})
            };
            groups.insert(
                format!("{}_s{:02}", prefix.0, i),
                json!({"members": [member], "default": member}),
            );
        }
        let shared = format!("{}_s20", prefix.0);
        for i in 0..12usize {
            let member = if i == 0 {
                json!({"group": shared})
            } else {
                json!({"group": format!("{}_p{:02}", prefix.1, i - 1)})
            };
            groups.insert(
                format!("{}_p{:02}", prefix.1, i),
                json!({"members": [member], "default": member}),
            );
        }
        p["groups"] = Value::Object(groups);
        p["rules"] = json!([]);
        p["final"] = json!({"group": format!("{}_p11", prefix.1)});
        assert_eq!(parse(&p, &dial).err(), Some("group depth or cycle"));
    }
}
