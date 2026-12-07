//! Compile public API examples as separate crates: no access to trusted constructors.
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn rlib(deps: &Path, name: &str) -> PathBuf {
    let prefix = format!("lib{name}-");
    fs::read_dir(deps)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(&prefix)
                && p.extension().is_some_and(|e| e == "rlib")
        })
        .max_by_key(|p| p.metadata().unwrap().modified().unwrap())
        .expect("built library artifact")
}
#[test]
fn public_contract_allows_valid_flow_and_rejects_illegal_operations() {
    let exe = std::env::current_exe().unwrap();
    let deps = exe.parent().unwrap();
    let library = rlib(deps, "marko_interconnect_dispatcher_client");
    let json = rlib(deps, "serde_json");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ui");
    let output = tempfile::tempdir().unwrap();
    for (case, code, detail) in [
        ("allowed", "", ""),
        ("cannot_forge_desktop_preferences", "E0423", "private"),
        ("raw_cannot_stage", "E0308", "Verified"),
        ("cannot_start_staged", "E0599", "start"),
        ("cannot_confirm_pending", "E0599", "confirm"),
        ("cannot_reuse_state", "E0382", "moved"),
        ("cannot_forge_verified", "E0451", "private"),
        ("cannot_deserialize_verified", "E0277", "Deserialize"),
        ("cannot_drop_lock", "E0505", "borrowed"),
        ("cannot_skip_contract", "E0308", "ContractChecked"),
        ("cannot_replace_algorithm", "E0277", "sealed::Algorithm"),
        ("cannot_mutate_verified", "E0616", "private"),
        ("cannot_clone_evidence", "E0599", "clone"),
        ("cannot_drop_core", "E0505", "borrowed"),
    ] {
        let result = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg(fixtures.join(format!("{case}.rs")))
            .args([
                "--edition=2021",
                "--crate-type=lib",
                "--emit=metadata",
                "--error-format=json",
            ])
            .arg("--out-dir")
            .arg(output.path())
            .arg("--extern")
            .arg(format!(
                "marko_interconnect_dispatcher_client={}",
                library.display()
            ))
            .arg("--extern")
            .arg(format!("serde_json={}", json.display()))
            .arg("-L")
            .arg(format!("dependency={}", deps.display()))
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        if code.is_empty() {
            assert!(result.status.success(), "{case}: {diagnostic}");
        } else {
            assert!(!result.status.success(), "{case} unexpectedly compiled");
            assert!(
                diagnostic.contains(code) && diagnostic.contains(detail),
                "{case}: wrong failure: {diagnostic}"
            );
            assert!(
                !diagnostic.contains("E0432") && !diagnostic.contains("E0463"),
                "{case}: missing import/dependency"
            );
        }
    }
}
