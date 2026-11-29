//! `roadwarriors crd` as a caller runs it.

fn printed(kind: &str) -> String {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_roadwarriors"))
        .args(["crd", kind])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn each_crd_in_deploy_is_what_roadwarriors_crd_prints() {
    for (kind, committed) in [
        ("pool", include_str!("../deploy/pool-crd.yaml")),
        ("group", include_str!("../deploy/group-crd.yaml")),
    ] {
        assert!(
            printed(kind) == committed,
            "deploy/{kind}-crd.yaml differs from `roadwarriors crd {kind}`: write it again as the README says"
        );
    }
}
