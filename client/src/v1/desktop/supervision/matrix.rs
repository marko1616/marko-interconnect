use super::*;
use serde_json::json;
use std::time::{Duration, Instant};

fn roles() -> Vec<Roles> {
    (0..8)
        .filter(|n| n & 4 == 0 || n & 1 != 0)
        .map(|n| Roles {
            forward: n & 1 != 0,
            wg: n & 2 != 0,
            tun: n & 4 != 0,
        })
        .collect()
}
fn plan(r: Roles) -> Intent {
    Intent {
        roles: r,
        identity: "same".into(),
        ..Default::default()
    }
}
fn result(actual: Roles, detached: bool, ok: bool) -> Value {
    json!({"reply":{"ok":ok},"identity":"same","roles":actual,"detached":detached})
}

#[test]
fn stop_and_status_matrix_never_resurrects_roles() {
    let mut n = 0;
    for old in roles() {
        for actual in roles() {
            for op in ["status", "stop_forward", "stop_wg", "stop_all"] {
                let request = json!({"action":"control","payload":{"op":op}});
                let want = Roles {
                    forward: old.forward && !matches!(op, "stop_forward" | "stop_all"),
                    wg: old.wg && !matches!(op, "stop_wg" | "stop_all"),
                    tun: old.tun && !matches!(op, "stop_forward" | "stop_all"),
                };
                for detached in [false, true] {
                    for ok in [false, true] {
                        let mut i = plan(old);
                        i.roles.before(&request);
                        assert_eq!(i.roles, want); // pipe can die here
                        let next = i
                            .finish(old, &request, &result(actual, detached, ok))
                            .unwrap();
                        assert_eq!(i.roles, want);
                        let lost = (want.forward && !actual.forward)
                            || (want.wg && !actual.wg)
                            || (detached && (want.tun || want.wg));
                        assert_eq!(
                            next,
                            if lost {
                                Phase::Replacing(Change::RoleLost)
                            } else if detached {
                                Phase::Replacing(Change::Detached)
                            } else {
                                Phase::Serving
                            }
                        );
                        assert_eq!(i.restore().is_some(), want.active());
                        n += 1;
                    }
                }
            }
        }
    }
    assert_eq!(n, 576);
}

#[test]
fn partial_recovery_and_late_commit_cannot_certify_replacement() {
    for old in roles() {
        for recovered in roles() {
            for detached in [false, true] {
                for ok in [false, true] {
                    let mut response = result(recovered, detached, ok);
                    let valid = old.active() && ok && !detached && old == recovered;
                    assert_eq!(plan(old).accept_restore(&response).is_ok(), valid);
                    response["identity"] = json!("foreign");
                    assert!(plan(old).accept_restore(&response).is_err());
                }
            }
        }
        for op in [
            "stop_all",
            "stop_forward",
            "stop_wg",
            "status",
            "start",
            "configure",
        ] {
            let mut i = plan(old);
            let req = json!({"action":"control","payload":{"op":op}});
            let next = i.interrupt(&req);
            if op.starts_with("stop") {
                assert_eq!(next.unwrap(), Phase::Replacing(Change::Interrupted));
                if old != i.roles {
                    assert!(i.accept_restore(&result(old, false, true)).is_err());
                }
            } else {
                assert!(next.is_err());
                assert_eq!(i.roles, old);
            }
        }
        let mut i = plan(old);
        assert!(i.interrupt(&json!({"action":"idle-shutdown"})).is_err());
        assert_eq!(
            i.interrupt(&json!({"action":"shutdown"})).unwrap(),
            Phase::Closing
        );
        assert!(i.restore().is_none());
    }
}
#[test]
fn shared_loss_preserves_both_and_recovery_is_bounded() {
    let full = Roles {
        forward: true,
        wg: true,
        tun: true,
    };
    let partial = Roles { wg: false, ..full };
    let p = plan(full);
    assert_eq!(
        p.observe(&result(partial, false, true)).unwrap(),
        Phase::Replacing(Change::RoleLost)
    );
    assert_eq!(p.restore().unwrap()["roles"], json!(full));
    assert!(p.observe(&json!({"roles":full})).is_err());
    assert!(p
        .observe(&result(
            Roles {
                forward: false,
                ..full
            },
            false,
            true
        ))
        .is_err());
    let now = Instant::now();
    let mut budget = Budget::default();
    for _ in 0..3 {
        assert!(budget.allow(Change::RoleLost, now));
    }
    assert!(!budget.allow(Change::TransportLost, now));
    assert!(budget.allow(Change::Detached, now));
    assert!(budget.allow(Change::Interrupted, now));
    assert!(budget.allow(Change::TransportLost, now + Duration::from_secs(60)));
    assert!(prior_failure(true, "old"));
    assert!(prior_failure(false, "WireGuard engine exited"));
    assert!(!prior_failure(false, "live cleanup error"));
}
#[test]
fn rollback_needs_unchanged_identity_and_roles() {
    for old in roles() {
        for current in roles() {
            let mut i = plan(old);
            let req = json!({"action":"control","payload":{"op":"configure"}});
            i.roles.before(&req);
            assert!(!i.roles.active());
            i.finish(old, &req, &result(current, false, false)).unwrap();
            assert_eq!(
                i.roles,
                if old == current {
                    old
                } else {
                    Roles::default()
                }
            );
        }
    }
}
#[test]
fn inventory_requires_an_explicit_consistent_proof() {
    let name = "Interconn-919f38739884fadb507db4033f5e5521";
    let t = json!({"stale":[],"collision":[],"detached":[name]});
    let a = json!({"name":name,"guid":"{919F3873-9884-FADB-507D-B4033F5E5521}","up":false});
    assert!(detached_row(&t, &a));
    for key in ["stale", "collision", "detached"] {
        let mut v = t.clone();
        v[key] = Value::Null;
        assert!(!detached_row(&v, &a));
    }
    for key in ["stale", "collision"] {
        let mut v = t.clone();
        v[key] = json!([name]);
        assert!(!detached_row(&v, &a));
    }
    for key in ["up", "name", "guid"] {
        let mut v = a.clone();
        v[key] = json!(true);
        assert!(!detached_row(&t, &v));
    }
}

#[test]
fn configured_tun_off_parks_a_retired_identity_without_retiring_forward() {
    let old = Roles {
        forward: true,
        wg: false,
        tun: true,
    };
    let proxy = Roles { tun: false, ..old };
    let mut intent = plan(old);
    let configure = json!({"action":"control","payload":{"op":"configure"}});
    intent.roles.before(&configure);
    let mut ack = result(proxy, true, true);
    ack["identity"] = json!("proxy-profile");
    ack["parked_proxy_wg"] = json!(false);
    assert_eq!(
        intent.finish(old, &configure, &ack).unwrap(),
        Phase::Serving
    );
    assert_eq!(intent.roles, proxy);
    for _ in 0..4 {
        assert_eq!(intent.observe(&ack).unwrap(), Phase::Serving);
    }
    let parked = intent.parked_proxy(&ack).unwrap();
    let parse = |v: Value| super::super::parse_request(v.to_string().as_bytes()).unwrap();
    for op in [
        "status",
        "reload",
        "reload_current",
        "reload_direct",
        "stop_all",
        "start_latest",
    ] {
        assert!(!parked.needs_fresh_owner(&parse(json!({"op":op}))));
    }
    for tun in [true, false] {
        let op = parse(json!({"op":"configure","preferences":{
            "uplink":"Ethernet","profile":"blacklist-full","tun_capture":tun
        }}));
        assert_eq!(parked.needs_fresh_owner(&op), tun);
    }
    ack["parked_proxy_wg"] = json!(true);
    for op in ["start_wg", "start", "start_cached", "start_latest"] {
        assert!(intent
            .parked_proxy(&ack)
            .unwrap()
            .needs_fresh_owner(&parse(json!({"op":op}))));
    }
    // Neither a real loss nor a foreign, incomplete or incompatible receipt
    // is evidence of a usable proxy-only generation.
    for wanted in [old, Roles { wg: true, ..proxy }] {
        let mut required = plan(wanted);
        required.identity = "proxy-profile".into();
        assert_eq!(
            required.observe(&ack).unwrap(),
            Phase::Replacing(Change::RoleLost)
        );
    }
    let mut lost = ack.clone();
    lost["roles"]["forward"] = json!(false);
    assert_eq!(
        intent.observe(&lost).unwrap(),
        Phase::Replacing(Change::RoleLost)
    );
    for key in ["identity", "parked_proxy_wg"] {
        let mut invalid = ack.clone();
        invalid[key] = Value::Null;
        assert_eq!(
            intent.observe(&invalid).unwrap(),
            Phase::Replacing(Change::Detached)
        );
    }
    assert_eq!(
        intent
            .finish(
                proxy,
                &json!({"action":"control","payload":{"op":"stop_all"}}),
                &result(Roles::default(), true, true)
            )
            .unwrap(),
        Phase::Replacing(Change::Detached)
    );
    assert!(intent.restore().is_none());
}
