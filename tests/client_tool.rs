//! The client tool as a caller runs it, on copies of the examples.

use roadwarriors::crd::RoadwarriorPool;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const KEY_C: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";
const KEY_D: &str = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA=";

fn tool(args: &[&str], stdin: &str) -> Output {
    let output = run(args, stdin);
    assert!(output.status.success(), "slipmesh-rw {args:?}: {output:?}");
    output
}

fn run(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_slipmesh-rw"))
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
    child.wait_with_output().unwrap()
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

    let added = tool(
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
    let printed = tool(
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

    let generated = tool(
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

    // The key off argv, where shell history and the process list would keep it.
    let key = dir.path().join("watch.key");
    let line = config
        .lines()
        .find(|line| line.starts_with("PrivateKey = "))
        .unwrap();
    std::fs::write(&key, line.trim_start_matches("PrivateKey = ")).unwrap();
    let printed = tool(
        &[
            "config",
            "--pool",
            pool_arg,
            "--secret",
            secret_arg,
            "--name",
            "watch",
            "--private-key-file",
            key.to_str().unwrap(),
        ],
        "",
    );
    assert!(
        String::from_utf8(printed.stdout)
            .unwrap()
            .contains(&format!("{line}\n"))
    );
    // Nothing given with a public key would be used.
    let ignored = run(
        &[
            "add",
            "--pool",
            pool_arg,
            "--name",
            "tv",
            "--allowed-ips",
            "203.0.113.31",
            "--groups",
            "all",
            "--public-key",
            KEY_D,
            "--qr",
        ],
        "",
    );
    assert!(!ignored.status.success(), "{ignored:?}");
    assert_eq!(clients(&pool), ["laptop", "phone", "tablet", "watch"]);
    let both = run(
        &[
            "config",
            "--pool",
            pool_arg,
            "--secret",
            "-",
            "--name",
            "watch",
            "--private-key-file",
            "-",
        ],
        "",
    );
    assert!(!both.status.success(), "{both:?}");
    assert!(
        String::from_utf8_lossy(&both.stderr).contains("stdin"),
        "{both:?}"
    );

    tool(&["remove", "--pool", pool_arg, "--name", "tablet"], "");
    assert_eq!(clients(&pool), ["laptop", "phone", "watch"]);
}

#[test]
fn a_pool_secret_is_made_plain_and_obfuscated_and_edited_through_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let pool = dir.path().join("pool.yaml");
    std::fs::copy("docs/example/pool.yaml", &pool).unwrap();
    let pool_arg = pool.to_str().unwrap();
    // A manifest kubectl applies, every key under `data`.
    let keys = |text: &str| -> std::collections::BTreeMap<String, String> {
        assert!(text.starts_with("apiVersion: v1\nkind: Secret\n"), "{text}");
        let secret: k8s_openapi::api::core::v1::Secret = sliplib_yaml::from_str(text).unwrap();
        assert_eq!(secret.metadata.name.as_deref(), Some("north"), "{text}");
        assert!(secret.string_data.is_none(), "{text}");
        secret
            .data
            .unwrap()
            .into_iter()
            .map(|(key, value)| (key, String::from_utf8(value.0).unwrap()))
            .collect()
    };

    let made =
        String::from_utf8(tool(&["secret", "--pool", pool_arg, "--plain"], "").stdout).unwrap();
    let plain = keys(&made);
    assert_eq!(plain.keys().collect::<Vec<_>>(), ["awg.private_key"]);

    let edited = tool(
        &[
            "secret",
            "--pool",
            pool_arg,
            "--set",
            "awg.obfuscation.jc=4",
            "--set",
            "awg.obfuscation.h1=6000-6099",
            "-",
        ],
        &made,
    );
    let edited = String::from_utf8(edited.stdout).unwrap();
    let held = keys(&edited);
    assert_eq!(held["awg.private_key"], plain["awg.private_key"]);
    assert_eq!(
        (
            held["awg.obfuscation.jc"].as_str(),
            held["awg.obfuscation.h1"].as_str()
        ),
        ("4", "6000-6099")
    );

    let secret = dir.path().join("secret.yaml");
    std::fs::write(&secret, &edited).unwrap();
    let printed = tool(
        &[
            "config",
            "--pool",
            pool_arg,
            "--secret",
            secret.to_str().unwrap(),
            "--name",
            "phone",
        ],
        "",
    );
    assert!(
        String::from_utf8(printed.stdout)
            .unwrap()
            .contains("Jc = 4\n")
    );

    let south = run(
        &["secret", "--pool", pool_arg, "-"],
        &edited.replace("name: north", "name: south"),
    );
    assert!(!south.status.success(), "{south:?}");
    assert!(
        String::from_utf8_lossy(&south.stderr).contains("south"),
        "{south:?}"
    );

    let obfuscated = String::from_utf8(tool(&["secret", "--pool", pool_arg], "").stdout).unwrap();
    let held = keys(&obfuscated);
    assert!(held.contains_key("awg.obfuscation.h1"), "{obfuscated}");
    std::fs::write(&secret, &obfuscated).unwrap();
    let printed = tool(
        &[
            "config",
            "--pool",
            pool_arg,
            "--secret",
            secret.to_str().unwrap(),
            "--name",
            "phone",
        ],
        "",
    );
    let jc = format!("Jc = {}\n", held["awg.obfuscation.jc"]);
    assert!(String::from_utf8(printed.stdout).unwrap().contains(&jc));
}

#[test]
fn a_secret_is_not_made_for_a_pool_the_crd_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let pool = dir.path().join("pool.yaml");
    let example = std::fs::read_to_string("docs/example/pool.yaml").unwrap();
    std::fs::write(&pool, example.replace("203.0.113.6/32", "203.0.113.6/28")).unwrap();
    let refused = run(&["secret", "--pool", pool.to_str().unwrap(), "--plain"], "");
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("allowedIPs"),
        "{refused:?}"
    );
}

#[test]
fn the_version_line_names_the_tool() {
    let printed = tool(&["--version"], "");
    assert_eq!(
        String::from_utf8(printed.stdout).unwrap(),
        format!("slipmesh-rw {}\n", env!("CARGO_PKG_VERSION"))
    );
}
