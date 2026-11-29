//! `rw` as a caller runs it, on copies of the examples.

use roadwarriors::crd::RoadwarriorPool;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const KEY_C: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";

fn rw(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rw"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "rw {args:?}: {output:?}");
    output
}

fn clients(pool: &Path) -> Vec<String> {
    let pool: RoadwarriorPool =
        sliplib_yaml::from_str(&std::fs::read_to_string(pool).unwrap()).unwrap();
    pool.spec
        .clients
        .into_iter()
        .map(|client| client.name)
        .collect()
}

#[test]
fn a_client_is_added_printed_and_removed_in_the_pools_file() {
    let dir = tempfile::tempdir().unwrap();
    let pool = dir.path().join("pool.yaml");
    let secret = dir.path().join("secret.yaml");
    std::fs::copy("docs/example/pool.yaml", &pool).unwrap();
    std::fs::copy("docs/example/secret.yaml", &secret).unwrap();
    let pool_arg = pool.to_str().unwrap();
    let secret_arg = secret.to_str().unwrap();

    let added = rw(
        &[
            "add",
            "--pool",
            pool_arg,
            "--name",
            "tablet",
            "--allowed-ips",
            "203.0.113.29",
            "--groups",
            "all",
            "--public-key",
            KEY_C,
        ],
        "",
    );
    assert!(added.stdout.is_empty(), "{added:?}");
    assert_eq!(clients(&pool), ["laptop", "phone", "tablet"]);

    // The Secret as `sops -d` hands it over.
    let printed = rw(
        &[
            "config", "--pool", pool_arg, "--secret", "-", "--name", "tablet",
        ],
        &std::fs::read_to_string(&secret).unwrap(),
    );
    let text = String::from_utf8(printed.stdout).unwrap();
    assert!(
        text.starts_with("[Interface]\nPrivateKey = <enter your private key here>\n"),
        "{text}"
    );

    let generated = rw(
        &[
            "add",
            "--pool",
            pool_arg,
            "--name",
            "watch",
            "--allowed-ips",
            "203.0.113.30",
            "--groups",
            "all,office",
            "--secret",
            secret_arg,
            "--qr",
        ],
        "",
    );
    let text = String::from_utf8(generated.stdout).unwrap();
    let (config, qr) = text.split_once("\n\n\n").unwrap();
    assert!(config.contains("Address = 203.0.113.30/32\n"), "{text}");
    assert!(!config.contains("<enter your private key here>"), "{text}");
    assert!(qr.contains('█'), "{text}");

    rw(&["remove", "--pool", pool_arg, "--name", "tablet"], "");
    assert_eq!(clients(&pool), ["laptop", "phone", "watch"]);
}
