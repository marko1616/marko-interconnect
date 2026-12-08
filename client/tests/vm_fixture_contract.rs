use marko_interconnect_dispatcher_client::v1::{
    desktop::Credentials, Context, Decision, Member, Pair, Route, WireGuard,
};

// Reads only a freshly generated private test directory; never prints its contents.
#[test]
#[ignore = "requires V1_VM_FIXTURE created by vm_fixture.py prepare"]
fn generated_fixture_uses_actual_client_contract() {
    let root = std::path::PathBuf::from(std::env::var_os("V1_VM_FIXTURE").expect("fixture path"));
    let read = |name: &str| std::fs::read(root.join(name)).expect("read private fixture");
    let raw = read("policy.json");
    let policy: serde_json::Value = serde_json::from_slice(&raw).expect("policy JSON");
    let device = policy["device_id"].as_str().expect("device field");
    let mut pair = Pair::parse(&raw, &read("dial.json"), device, "blacklist-full")
        .expect("production pair parser");
    let ip = pair.policy().hosts("forward.vm.invalid").expect("hosts")[0];
    let decide = |pair: &Pair| {
        pair.policy().decide(
            Context {
                ip: Some(ip),
                ..Context::default()
            },
            false,
        )
    };
    assert!(
        matches!(decide(&pair), Decision::Route { route: Route::Node(n), .. } if n == "a".repeat(64))
    );
    pair.policy_mut()
        .select("proxy", Member::Group("country-SGP".into()))
        .expect("group switch");
    assert!(
        matches!(decide(&pair), Decision::Route { route: Route::Node(n), .. } if n == "b".repeat(64))
    );
    assert!(matches!(
        pair.policy().decide(
            Context {
                ip: Some("10.254.203.6".parse().unwrap()),
                ..Context::default()
            },
            false
        ),
        Decision::Route {
            route: Route::Reject,
            ..
        }
    ));
    assert!(matches!(
        WireGuard::parse(&read("wireguard.json")).expect("WG parser"),
        WireGuard::Configured(_)
    ));
    let connection = String::from_utf8(read("connection.txt")).expect("UTF8");
    assert!(Credentials::parse(&connection, "").is_ok());
}
