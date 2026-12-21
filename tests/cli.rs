//! End-to-end checks of the `pghbaguard` binary.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pghbaguard"))
}

fn run(args: &[String]) -> Output {
    let output = bin().args(args).output().expect("spawn pghbaguard");
    output
}

fn fixture(relative: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(relative)
        .to_string_lossy()
        .into_owned()
}

fn temp_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "pghbaguard-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn version_help_and_rules() {
    let version = run(&["--version".to_string()]);
    assert!(version.status.success(), "{}", stderr(&version));
    assert!(stdout(&version).contains("0.1.0"));

    let help = run(&["--help".to_string()]);
    assert!(help.status.success());
    let text = stdout(&help);
    assert!(text.contains("check"));
    assert!(text.contains("test"));
    assert!(text.contains("rules"));

    let rules = run(&[
        "rules".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert!(rules.status.success(), "{}", stderr(&rules));
    let json: serde_json::Value = serde_json::from_str(&stdout(&rules)).unwrap();
    assert_eq!(json["rules"].as_array().unwrap().len(), 32);
    assert_eq!(json["rules"][0]["id"], "PGHBA001");
    assert_eq!(json["rules"][31]["severity"], "info");
}

#[test]
fn check_secure_insecure_shadow_and_syntax() {
    let secure = run(&["check".to_string(), fixture("tests/fixtures/secure.conf")]);
    assert_eq!(secure.status.code(), Some(0), "{}", stdout(&secure));
    assert!(stdout(&secure).contains("no findings"));

    let insecure = run(&[
        "check".to_string(),
        fixture("tests/fixtures/insecure.conf"),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(insecure.status.code(), Some(1), "{}", stderr(&insecure));
    let json: serde_json::Value = serde_json::from_str(&stdout(&insecure)).unwrap();
    let ids: Vec<&str> = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["rule_id"].as_str().unwrap())
        .collect();
    for id in [
        "PGHBA017", "PGHBA018", "PGHBA019", "PGHBA020", "PGHBA021", "PGHBA022", "PGHBA023",
        "PGHBA024", "PGHBA025", "PGHBA026", "PGHBA027", "PGHBA028", "PGHBA029", "PGHBA032",
    ] {
        assert!(ids.contains(&id), "missing {id} in {ids:?}");
    }

    let shadow = run(&[
        "check".to_string(),
        fixture("tests/fixtures/shadow.conf"),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(shadow.status.code(), Some(1));
    let shadow_json: serde_json::Value = serde_json::from_str(&stdout(&shadow)).unwrap();
    let shadow_ids: Vec<&str> = shadow_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["rule_id"].as_str().unwrap())
        .collect();
    for id in ["PGHBA013", "PGHBA014", "PGHBA015", "PGHBA016"] {
        assert!(shadow_ids.contains(&id), "missing {id}");
    }

    let syntax = run(&[
        "check".to_string(),
        fixture("tests/fixtures/syntax.conf"),
        "--format".to_string(),
        "github".to_string(),
    ]);
    assert_eq!(syntax.status.code(), Some(1));
    let annotations = stdout(&syntax);
    assert!(annotations.contains("::error "));
    assert!(annotations.contains("title=PGHBA001::"));
    assert!(annotations.contains("title=PGHBA010::"));

    let sarif = run(&[
        "check".to_string(),
        fixture("tests/fixtures/insecure.conf"),
        "--format".to_string(),
        "sarif".to_string(),
        "--fail-on".to_string(),
        "info".to_string(),
    ]);
    assert_eq!(sarif.status.code(), Some(1));
    let sarif_json: serde_json::Value = serde_json::from_str(&stdout(&sarif)).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    assert_eq!(
        sarif_json["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        32
    );
}

#[test]
fn simulates_allow_and_default_deny() {
    let file = fixture("tests/fixtures/secure.conf");
    let allow = run(&[
        "test".to_string(),
        file.clone(),
        "--type".to_string(),
        "hostssl".to_string(),
        "--db".to_string(),
        "app".to_string(),
        "--user".to_string(),
        "app".to_string(),
        "--address".to_string(),
        "10.10.1.5".to_string(),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(allow.status.code(), Some(0), "{}", stderr(&allow));
    let json: serde_json::Value = serde_json::from_str(&stdout(&allow)).unwrap();
    assert_eq!(json["result"], "allow");
    assert_eq!(json["method"], "scram-sha-256");
    assert!(json["rule"]["raw"].as_str().unwrap().contains("hostssl"));
    assert_eq!(json["rule"]["database"], "app");

    let denied = run(&[
        "test".to_string(),
        file,
        "--type".to_string(),
        "host".to_string(),
        "--db".to_string(),
        "app".to_string(),
        "--user".to_string(),
        "app".to_string(),
        "--address".to_string(),
        "8.8.8.8".to_string(),
    ]);
    assert_eq!(denied.status.code(), Some(0));
    assert!(stdout(&denied).contains("result: default-deny"));

    let missing_address = run(&[
        "test".to_string(),
        fixture("tests/fixtures/secure.conf"),
        "--type".to_string(),
        "host".to_string(),
        "--db".to_string(),
        "app".to_string(),
        "--user".to_string(),
        "app".to_string(),
    ]);
    assert_eq!(missing_address.status.code(), Some(2));
    assert!(stderr(&missing_address).contains("--address"));
}

#[test]
fn includes_config_ignore_and_missing_file() {
    let main = fixture("tests/fixtures/includes/main.conf");
    let followed = run(&[
        "test".to_string(),
        main.clone(),
        "--type".to_string(),
        "hostssl".to_string(),
        "--db".to_string(),
        "extra".to_string(),
        "--user".to_string(),
        "extra".to_string(),
        "--address".to_string(),
        "10.2.0.8".to_string(),
    ]);
    assert_eq!(followed.status.code(), Some(0), "{}", stderr(&followed));
    assert!(stdout(&followed).contains("result: allow"));
    assert!(stdout(&followed).contains("extra.conf"));

    let skipped = run(&[
        "test".to_string(),
        main,
        "--no-includes".to_string(),
        "--type".to_string(),
        "hostssl".to_string(),
        "--db".to_string(),
        "extra".to_string(),
        "--user".to_string(),
        "extra".to_string(),
        "--address".to_string(),
        "10.2.0.8".to_string(),
    ]);
    assert!(stdout(&skipped).contains("result: default-deny"));

    let cycle = run(&[
        "check".to_string(),
        fixture("tests/fixtures/includes/cycle_a.conf"),
        "--format".to_string(),
        "json".to_string(),
    ]);
    assert_eq!(cycle.status.code(), Some(1));
    assert!(stdout(&cycle).contains("PGHBA011"));

    let dir = temp_dir();
    let hba = dir.join("pg_hba.conf");
    fs::write(&hba, "local all all trust\n").unwrap();
    let config = dir.join("pghbaguard.toml");
    fs::write(&config, "fail_on = \"error\"\nignore = [\"PGHBA018\"]\n").unwrap();
    let ignored = run(&[
        "check".to_string(),
        hba.to_string_lossy().into_owned(),
        "--config".to_string(),
        config.to_string_lossy().into_owned(),
    ]);
    assert_eq!(ignored.status.code(), Some(0), "{}", stdout(&ignored));
    assert!(stdout(&ignored).contains("no findings"));

    let strict = dir.join("strict.toml");
    fs::write(&strict, "fail_on = \"warning\"\n").unwrap();
    let warned = run(&[
        "check".to_string(),
        hba.to_string_lossy().into_owned(),
        "--config".to_string(),
        strict.to_string_lossy().into_owned(),
    ]);
    assert_eq!(warned.status.code(), Some(1));
    assert!(stdout(&warned).contains("PGHBA018"));

    let missing = run(&["check".to_string(), fixture("tests/fixtures/no-such.conf")]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(stderr(&missing).contains("error:"));
}

#[test]
fn stdin_and_crlf_fail_on_info() {
    let mut child = bin()
        .args(["check", "-", "--format", "human", "--fail-on", "info"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        use std::io::Write;
        stdin.write_all(b"local all all peer").unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("PGHBA031"));
    assert!(text.contains("<stdin>"));
}
