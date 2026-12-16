//! Test-only observations for tests/formal/run.py. No live sockets or credential exports.
use super::*;
use crate::v1::{
    diagnostics::ProcessName,
    dns::DnsRuntime,
    dns_wire::Question,
    flow::{self, FlowHints},
    forward::{self, Host, Target},
    selection::Selection,
    Dial, Pair,
};
use serde_json::{json, Value};
use std::{
    cell::{Cell, RefCell},
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier,
    },
    thread,
};

thread_local! {
    static BRANCH: Cell<Option<usize>> = const { Cell::new(None) };
    static EVENTS: RefCell<Option<Vec<Value>>> = const { RefCell::new(None) };
}

struct Capture;
impl Capture {
    fn begin() -> Self {
        BRANCH.set(None);
        EVENTS.with(|v| assert!(v.replace(Some(Vec::new())).is_none()));
        Self
    }

    fn finish(self) -> Vec<Value> {
        EVENTS.with(|v| v.take().unwrap())
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        EVENTS.with(|v| v.take());
    }
}

pub(super) fn commit(policy: &Policy, chosen: Option<&RawRule>, resolve: bool) {
    EVENTS.with_borrow_mut(|events| {
        if let Some(log) = events {
            let rules = &policy.raw.rules;
            let slot = chosen.map_or(rules.len(), |r| {
                rules.iter().position(|x| std::ptr::eq(r, x)).unwrap()
            });
            BRANCH.set(Some(slot));
            log.push(json!({"kind":"commit","slot":slot,"resolve":resolve}));
        }
    });
}

// Called at the classification site, not inferred from server/channel equality.
pub(in crate::v1) fn fallthrough() {
    BRANCH.set(None);
}

fn path(route: &Route) -> &str {
    match route {
        Route::Direct => "direct",
        Route::Node(id) => id,
        Route::Reject => "reject",
        Route::PrivateNetwork(_) => panic!("outside test language"),
    }
}

pub(in crate::v1) fn dns(
    route: &Route,
    target: &Target,
    uri: &str,
    bytes: &[u8],
) -> Option<io::Result<Vec<u8>>> {
    EVENTS.with_borrow_mut(|events| {
        let log = events.as_mut()?;
        let q = Question::request(bytes).unwrap();
        let Host::Ip(ip) = target.host else {
            panic!("numeric DoH only")
        };
        log.push(
            json!({"kind":"dns","source":BRANCH.get(),"via":path(route),"name":q.name,"qtype":q.kind,
            "endpoint":format!("https://{ip}:{}{uri}",target.port)}),
        );
        Some(Ok(q.response(bytes, &["203.0.113.9".parse().unwrap()], 0)))
    })
}

pub(in crate::v1) fn dial(route: &Route, target: &Target) -> bool {
    EVENTS.with_borrow_mut(|events| {
        let Some(log) = events else { return false };
        if matches!(route, Route::Reject) {
            return false;
        }
        let Host::Ip(ip) = target.host else {
            panic!("unresolved dial")
        };
        log.push(json!({"kind":"dial","source":BRANCH.get(),"via":path(route),"ip":ip.to_string(),"port":target.port}));
        true
    })
}

fn snapshot(p: &Policy) -> Value {
    json!({"rules": p.raw.rules, "final":p.raw.fallback})
}

fn pair(doc: &Value) -> Pair {
    Pair::parse(
        &serde_json::to_vec(&doc["policy"]).unwrap(),
        &serde_json::to_vec(&doc["dial"]).unwrap(),
        "test",
        "canonical",
    )
    .unwrap()
}

// One common clock and one publication domain. Never serialize concurrent calls to log them.
fn history(sel: &Selection, next: Pair, replace: bool) -> (Vec<Value>, Policy, Arc<Dial>) {
    let clock = AtomicUsize::new(2);
    let tick = || clock.fetch_add(1, Ordering::SeqCst);
    let start = Barrier::new(3);
    let read = || {
        let lo = tick();
        let (p, d) = sel.acquire().unwrap();
        let hi = tick();
        (json!({"lo":lo,"hi":hi,"value":snapshot(&p)}), p, d)
    };
    let race = || {
        start.wait();
        read().0
    };
    let dial = Arc::new(next.prepare_dial(19002.try_into().unwrap()).unwrap());
    thread::scope(|s| {
        let a = s.spawn(race);
        let b = s.spawn(race);
        start.wait();
        let lo = tick();
        if replace {
            sel.replace(next, dial).unwrap();
        } else {
            sel.refresh(next).unwrap();
        }
        let hi = tick();
        let (left, right) = (a.join().unwrap(), b.join().unwrap());
        let (post, p, d) = read();
        (vec![json!({"lo":lo,"hi":hi}), left, right, post], p, d)
    })
}

fn run(case: &Value) -> Value {
    if let Some(chain) = case.get("chain") {
        return match Policy::parse(&serde_json::to_vec(chain).unwrap(), "test", "canonical") {
            Ok(p) => json!({"result":path(&p.route(&p.raw.fallback,None,false))}),
            Err("group depth or cycle") => json!({"result":null}),
            Err(e) => panic!("unexpected loader error: {e}"),
        };
    }

    let mut first = pair(&case["old"]);
    let next = pair(&case["new"]);
    let before = snapshot(first.policy());
    let after = snapshot(next.policy());
    let selected: BTreeMap<String, Member> =
        serde_json::from_value(case["manual"].clone()).unwrap();
    for (key, member) in selected {
        first.policy_mut().select(&key, member).unwrap();
    }
    assert_eq!(
        first.policy().selected,
        serde_json::from_value(case["manual"].clone()).unwrap()
    );
    let dial = Arc::new(first.prepare_dial(19001.try_into().unwrap()).unwrap());
    let selection = Selection::new(first, dial).unwrap();
    let (history, p, dial) = history(&selection, next, case["replace"].as_bool().unwrap());
    let answers: BTreeMap<_, _> = p
        .raw
        .groups
        .keys()
        .map(|k| {
            let r = p.route(&Action::Group(k.clone()), None, false);
            (k, path(&r).to_owned())
        })
        .collect();
    let ctx = Context {
        domain: case["domain"].as_str(),
        ip: case["ip"].as_str().map(|ip| ip.parse().unwrap()),
        process_name: case["process"].as_str(),
        process_path: case["path"].as_str(),
    };
    let hits: Vec<_> = p
        .rules
        .iter()
        .map(|row| row.iter().any(|a| a.matches(&ctx, ctx.domain)))
        .collect();
    let process = ctx.process_name.map(|n| {
        let tag = ctx
            .process_path
            .map_or_else(|| n.to_owned(), |v| format!("{n}\0{v}"));
        ProcessName::parse_tun_tag(tag.as_bytes()).unwrap()
    });
    let target = Target {
        host: ctx
            .ip
            .map_or_else(|| Host::Domain(ctx.domain.unwrap().to_owned()), Host::Ip),
        port: case["port"].as_u64().unwrap().try_into().unwrap(),
    };
    let capture = Capture::begin();
    let plan = flow::plan_resolved(
        &p,
        &dial,
        dial.endpoint(),
        &DnsRuntime::new(),
        target,
        FlowHints {
            process: process.as_ref(),
            sniffed: None,
        },
    )
    .unwrap();
    let route = path(&plan.route).to_owned();
    // Mock only at transport entry. A failed attempt still belongs in the trace.
    forward::connect((plan.route, plan.dial_target), &dial, dial.endpoint()).unwrap_err();
    let trace = capture.finish();
    json!({"before":before,"after":after,"history":history,"selected":p.selected,
        "answers":answers,"hits":hits,"trace":trace,"route":route})
}

#[test]
#[ignore = "run with tests/formal/run.py (synthetic inputs only)"]
fn observe() {
    use std::io::{BufRead, Write};
    let input = std::fs::File::open(std::env::var_os("IRM_INPUT").unwrap()).unwrap();
    let mut out = std::fs::File::create_new(std::env::var_os("IRM_OUTPUT").unwrap()).unwrap();
    for line in io::BufReader::new(input).lines() {
        let case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        eprintln!("case {}", case["id"]);
        writeln!(out, "{}", run(&case)).unwrap();
    }
}
