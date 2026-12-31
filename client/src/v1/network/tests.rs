use super::*;
use crate::v1::wg::Uplink;
use std::fs;
use tempfile::{tempdir, TempDir};

const UP: Uplink = Uplink {
    index: 7,
    ipv4: true,
    ipv6: true,
};

fn helper() -> TempDir {
    let d = tempdir().unwrap();
    fs::write(d.path().join("helper"),r#"set -eu
if test "$1" = --verify-release; then
  echo "$2" >> "$0.probes"
  if test -f "$0.pending"; then echo "ifIndex=42 still present" >&2; exit 1; fi
  if test -f "$0.unknown"; then exit 0; fi
  if test -f "$0.shadow"; then echo detached; exit 0; fi
  echo released; exit 0
fi
test "$1" = --shared
case "$2" in Interconn-*) ;; *) exit 20;; esac
while IFS= read -r line; do
  case "$line" in
    *'"fail":true'*) echo '{"ok":false,"error":"test-private-key test-password refused"}'; continue;;
    *'"die":true'*) exit 3;;
    *'"op":"close"'*) op=close;;
    *'"op":"capture-start"'*) op=capture-start;;
    *'"op":"capture-stop"'*) op=capture-stop;;
    *'"op":"init"'*) op=init;;
    *'"op":"reconfigure"'*) op=reconfigure;;
    *'"op":"wg-stop"'*) op=wg-stop;;
    *) exit 5;;
  esac
  echo "$op" >> "$0.events"
  echo '{"ok":true,"result":{"luid":1,"if_index":42,"changed":true}}'
  if test "$op" = close; then exit 0; fi
done"#).unwrap();
    d
}

#[test]
fn either_role_can_come_first_or_leave_first_on_one_process() {
    for wg_first in [true, false] {
        let n = Network::new().unwrap();
        let d = helper();
        let exe = d.path().join("helper");
        let spec = json!({"interface":{"name":"wg0"}});
        let wg = || n.wireguard(&exe, &spec, UP, vec![]).unwrap().0;
        let capture = || n.capture(&exe, json!({})).unwrap();
        assert!(!n.wireguard_ready());
        let (mut w, c) = if wg_first {
            (wg(), capture())
        } else {
            let c = capture();
            assert!(!n.wireguard_ready());
            (wg(), c)
        };
        assert!(n.wireguard_ready());
        assert_eq!(w.pid(), c.pid());
        assert_eq!(w.name(), c.name());
        assert_eq!(w.name(), n.name());
        assert!(w.name().starts_with("Interconn-"));
        assert_ne!(w.name(), spec["interface"]["name"]);
        assert!(n.capture(&exe, json!({})).is_err());
        assert!(n.wireguard(&exe, &json!({}), UP, vec![]).is_err());
        let epoch = n.wg_epoch();
        w.reconfigure(&spec, UP).unwrap();
        assert!(Arc::ptr_eq(&epoch, &n.wg_epoch()));
        let expected = if wg_first {
            drop(c);
            assert!(!w.exited() && n.wireguard_ready());
            let second = capture();
            assert_eq!(second.pid(), w.pid());
            drop(second);
            drop(w);
            "init capture-start reconfigure capture-stop capture-start capture-stop close"
        } else {
            drop(w);
            assert!(!c.exited() && !n.wireguard_ready());
            let second = wg();
            assert!(!Arc::ptr_eq(&epoch, &n.wg_epoch()));
            assert_eq!(second.pid(), c.pid());
            drop(second);
            drop(c);
            "capture-start init reconfigure wg-stop init wg-stop close"
        };
        assert!(!n.wireguard_ready());
        let probes = fs::read_to_string(d.path().join("helper.probes")).unwrap();
        assert_eq!(probes.lines().collect::<Vec<_>>(), [n.name()]);
        assert_eq!(
            fs::read_to_string(d.path().join("helper.events"))
                .unwrap()
                .lines()
                .collect::<Vec<_>>()
                .join(" "),
            expected
        );
    }
}

#[test]
fn failed_attach_preserves_the_existing_owner_and_filters_new_secrets() {
    let n = Network::new().unwrap();
    let d = helper();
    let exe = d.path().join("helper");
    let c = n
        .capture(&exe, json!({"Password":"test-password"}))
        .unwrap();
    let failure = n
        .wireguard(
            &exe,
            &json!({"fail":true,"private_key":"test-private-key"}),
            UP,
            vec![],
        )
        .err()
        .unwrap();
    assert!(
        failure.contains("[redacted] [redacted] refused"),
        "{failure}"
    );
    assert!(!n.wireguard_ready());
    assert!(!c.exited());
    let (w, _) = n.wireguard(&exe, &json!({}), UP, vec![]).unwrap();
    assert_eq!(c.pid(), w.pid());
}

#[test]
fn lost_reply_invalidates_both_roles_and_stale_leases_cannot_reap_a_replacement() {
    let n = Network::new().unwrap();
    let d = helper();
    let exe = d.path().join("helper");
    let c = n.capture(&exe, json!({})).unwrap();
    let (mut w, _) = n.wireguard(&exe, &json!({}), UP, vec![]).unwrap();
    assert!(w.reconfigure(&json!({"die":true}), UP).is_err());
    assert!(!n.wireguard_ready());
    assert!(w.exited() && c.exited());
    let (replacement, _) = n.wireguard(&exe, &json!({}), UP, vec![]).unwrap();
    assert!(c.reap(&exe).unwrap_err().contains("another live owner"));
    assert!(w.reconfigure(&json!({}), UP).is_err());
    drop(w);
    assert!(n.wireguard_ready() && !replacement.exited());
}

#[test]
fn only_final_owner_probes_and_reuse_waits_for_positive_evidence() {
    let d = helper();
    let exe = d.path().join("helper");
    let n = Network::new().unwrap();
    let c = n.capture(&exe, json!({})).unwrap();
    let (w, _) = n.wireguard(&exe, &json!({}), UP, vec![]).unwrap();
    fs::write(exe.with_extension("pending"), "").unwrap();
    drop(c);
    assert!(!exe.with_extension("probes").exists());
    drop(w);
    assert!(n.release_error().unwrap().contains("ifIndex=42"));
    assert!(n.capture(&exe, json!({})).is_err());
    fs::rename(exe.with_extension("pending"), exe.with_extension("unknown")).unwrap();
    assert!(n.wireguard(&exe, &json!({}), UP, vec![]).is_err());
    assert!(n.release_error().is_some());
    assert_eq!(
        fs::read_to_string(exe.with_extension("events"))
            .unwrap()
            .lines()
            .count(),
        4
    );
    fs::remove_file(exe.with_extension("unknown")).unwrap();
    let _new = n.capture(&exe, json!({})).unwrap();
    assert!(n.release_error().is_none());
    assert!(fs::read_to_string(exe.with_extension("probes"))
        .unwrap()
        .lines()
        .all(|s| s == n.name()));
}

#[test]
fn pending_rechecks_and_detached_is_terminal_for_both_roles() {
    for shadow in [false, true] {
        let d = helper();
        let exe = d.path().join("helper");
        let n = Network::new().unwrap();
        let c = n.capture(&exe, json!({})).unwrap();
        assert!(n.capture_alive(c.pid()));
        fs::write(exe.with_extension("pending"), "").unwrap();
        let old = c.pid();
        drop(c);
        assert!(!n.capture_alive(old));
        assert!(n.recheck_pending(&exe).is_err());
        assert!(!n.detached());
        fs::remove_file(exe.with_extension("pending")).unwrap();
        if shadow {
            fs::write(exe.with_extension("shadow"), "").unwrap();
        }
        n.recheck_pending(&exe).unwrap();
        assert_eq!(n.detached(), shadow);
        assert_eq!(n.release_error(), None);
        if shadow {
            fs::remove_file(exe.with_extension("shadow")).unwrap();
            assert!(n.capture(&exe, json!({})).is_err());
            assert!(n.wireguard(&exe, &json!({}), UP, vec![]).is_err());
            assert_eq!(
                fs::read_to_string(exe.with_extension("events")).unwrap(),
                "capture-start\nclose\n"
            );
            let next = Network::new().unwrap();
            assert_ne!(n.name(), next.name());
            assert!(next.capture(&exe, json!({})).is_ok());
        } else {
            assert!(n.capture(&exe, json!({})).is_ok());
        }
    }
}

#[test]
fn a_process_receipt_is_not_a_capture_lease() {
    let n = Network::new().unwrap();
    let d = helper();
    let exe = d.path().join("helper");
    let (w, _) = n.wireguard(&exe, &json!({}), UP, vec![]).unwrap();
    assert!(!n.capture_alive(w.pid()));
    let c = n.capture(&exe, json!({})).unwrap();
    assert!(n.capture_alive(c.pid()));
    assert!(!n.capture_alive(0));
    drop(c);
    assert!(n.wireguard_ready());
    assert!(!n.capture_alive(w.pid()));
    drop(w);
    assert!(!n.wireguard_ready());
}

#[test]
fn retiring_capture_with_wg_keeps_its_pid_and_release_is_checked_only_at_last_drop() {
    let n = Network::new().unwrap();
    let d = helper();
    let exe = d.path().join("helper");
    let c = n.capture(&exe, json!({})).unwrap();
    let (wg, _) = n.wireguard(&exe, &json!({}), UP, vec![]).unwrap();
    let pid = c.pid();
    fs::write(d.path().join("helper.shadow"), "").unwrap();
    drop(c);
    assert!(!n.capture_alive(pid));
    assert!(n.wireguard_ready() && !wg.exited());
    assert_eq!(wg.pid(), pid);
    assert!(!n.detached());
    assert!(!d.path().join("helper.probes").exists());
    drop(wg);
    assert!(n.detached());
    assert!(n.capture(&exe, json!({})).is_err());
    assert!(!n.wireguard_ready());
}
