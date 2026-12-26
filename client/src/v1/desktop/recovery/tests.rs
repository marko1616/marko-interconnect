use super::*;
const NAME: &str = "Interconn-11223344556677889900aabbccddeeff";
const ID: &str = r"SWD\WINTUN\{11223344-5566-7788-9900-AABBCCDDEEFF}";
fn miss() -> Inspection {
    Inspection {
        ok: false,
        elevated: false,
        name: NAME.into(),
        instance_id: String::new(),
        stage: "verify".into(),
        code: "zero_match".into(),
        error: "no match".into(),
        wintun_count: 0,
        exact_lookup: "not_found".into(),
    }
}
#[test]
fn manual_retry_is_pinned_but_a_negative_observation_is_not_authority() {
    let mut p = miss();
    for code in [
        "zero_match",
        "name_unreadable",
        "description_unreadable",
        "devnode_unknown",
        "pnp_enum_failed",
    ] {
        p.code = code.into();
        assert!(p
            .candidate(NAME, NAME, 2, true)
            .unwrap()
            .instance_id
            .eq_ignore_ascii_case(ID));
        assert!(p.candidate(NAME, NAME, 2, false).is_err());
        assert!(p.candidate(NAME, "", 2, true).is_err());
        assert!(p.candidate(NAME, NAME, 1, true).is_err());
    }
    for code in [
        "device_started",
        "adapter_up",
        "ownership_mismatch",
        "ambiguous_match",
        "non_product_device",
        "identity_changed",
        "unknown",
    ] {
        p.code = code.into();
        assert!(p.candidate(NAME, NAME, 2, true).is_err());
    }
    p = miss();
    p.elevated = true;
    assert!(p.candidate(NAME, NAME, 2, true).is_err());
}

#[test]
fn post_uac_requires_fresh_evidence_same_folder_run_and_device() {
    let target = miss().candidate(NAME, NAME, 2, true).unwrap();
    let st = RuntimeState {
        schema: 2,
        root_dir: "X".into(),
        run_id: "ab".repeat(16),
        clean_exit: false,
        broker: None,
        children: vec![],
        capture_adapter: Some(NAME.into()),
    };
    let binding = (2, st.run_id.clone());
    let mut report = miss();
    report.elevated = true;
    let check = |r: &Inspection| r.verify(&target, Some(&st), "X", Some(&binding));
    assert!(check(&report).is_err());
    report.ok = true;
    report.stage = "verified".into();
    report.code.clear();
    report.instance_id = ID.into();
    assert_eq!(check(&report).unwrap().target().instance_id, ID);
    assert!(report.verify(&target, None, "X", Some(&binding)).is_err());
    assert!(report
        .verify(&target, Some(&st), "Y", Some(&binding))
        .is_err());
    assert!(report
        .verify(&target, Some(&st), "X", Some(&(2, "another".into())))
        .is_err());
    report.elevated = false;
    assert!(check(&report).is_err());
    report.elevated = true;
    report.instance_id.push('0');
    assert!(check(&report).is_err());
}
