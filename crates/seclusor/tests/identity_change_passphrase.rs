//! End-to-end checks for `seclusor keys age identity change-passphrase`:
//! stdout purity, the `--json` contract, channel usage errors, and help text.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const OLD_PASS: &str = "e2e-old-pass-uniform";
const NEW_PASS: &str = "e2e-new-pass-victor";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_seclusor"))
}

fn write_private(path: &Path, contents: &[u8]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("create private file");
        file.write_all(contents).expect("write private file");
    }
    #[cfg(not(unix))]
    fs::write(path, contents).expect("write private file");
}

/// Generate a passphrase-protected identity through the CLI itself.
fn generate_protected(dir: &Path) -> (PathBuf, String) {
    let path = dir.join("identity.txt");
    let output = bin()
        .args(["keys", "age", "identity", "generate", "--output"])
        .arg(&path)
        .args(["--passphrase-env", "SECLUSOR_E2E_GEN_PASS"])
        .env("SECLUSOR_E2E_GEN_PASS", OLD_PASS)
        .output()
        .expect("run generate");
    assert!(
        output.status.success(),
        "generate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let recipient = String::from_utf8(output.stdout)
        .expect("utf8")
        .trim()
        .to_string();
    (path, recipient)
}

fn assert_no_secret_material(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(!text.contains(OLD_PASS), "old passphrase leaked");
        assert!(!text.contains(NEW_PASS), "new passphrase leaked");
        assert!(!text.contains("AGE-SECRET-KEY-"), "secret key leaked");
    }
}

#[test]
fn json_report_is_pure_stdout_and_matches_schema() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (path, recipient) = generate_protected(dir.path());

    let output = bin()
        .args([
            "keys",
            "age",
            "identity",
            "change-passphrase",
            "--identity-file",
        ])
        .arg(&path)
        .args([
            "--current-passphrase-env",
            "SECLUSOR_E2E_CUR",
            "--new-passphrase-env",
            "SECLUSOR_E2E_NEW",
            "--json",
        ])
        .env("SECLUSOR_E2E_CUR", OLD_PASS)
        .env("SECLUSOR_E2E_NEW", NEW_PASS)
        .output()
        .expect("run change-passphrase");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_no_secret_material(&output);

    let stderr = String::from_utf8(output.stderr.clone()).expect("utf8 stderr");
    assert!(
        stderr.contains("no recipient is revoked"),
        "warning on stderr"
    );

    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../../schemas/seclusor/v1.1.0/identity-change-passphrase.schema.json"
    ))
    .expect("schema json");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be pure JSON");
    let object = report.as_object().expect("object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .expect("required")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    required.sort_unstable();
    assert_eq!(keys, required, "report keys must match the schema exactly");
    assert_eq!(report["recipients"], serde_json::json!([recipient]));
    assert_eq!(report["transition"]["from"], "protected");
    assert_eq!(report["transition"]["to"], "protected");
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["committed"], true);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(path.to_str().unwrap()));
}

#[test]
fn text_mode_prints_only_recipients_and_reads_new_passphrase_from_stdin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (path, recipient) = generate_protected(dir.path());
    let current = dir.path().join("current.pass");
    write_private(&current, format!("{OLD_PASS}\n").as_bytes());

    let mut child = bin()
        .args([
            "keys",
            "age",
            "identity",
            "change-passphrase",
            "--identity-file",
        ])
        .arg(&path)
        .arg("--current-passphrase-file")
        .arg(&current)
        .arg("--new-passphrase-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    writeln!(child.stdin.as_mut().unwrap(), "{NEW_PASS}").expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_no_secret_material(&output);
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8"),
        format!("{recipient}\n")
    );

    // The new passphrase (normalized from the stdin line) opens the file.
    let identities = seclusor_load_with(&path, NEW_PASS);
    assert_eq!(identities, vec![recipient]);
}

/// Load through the library to prove which passphrase opens the file.
fn seclusor_load_with(path: &Path, passphrase: &str) -> Vec<String> {
    seclusor_keyring::load_identity_file_with_passphrase(
        path,
        &secrecy::SecretString::from(passphrase.to_owned()),
    )
    .expect("load with passphrase")
    .iter()
    .map(|identity| identity.to_public().to_string())
    .collect()
}

#[test]
fn two_stdin_channels_are_a_usage_error_before_any_file_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    // The path does not exist: a usage error must come before any file access.
    let missing = dir.path().join("does-not-exist.txt");
    let output = bin()
        .args([
            "keys",
            "age",
            "identity",
            "change-passphrase",
            "--identity-file",
        ])
        .arg(&missing)
        .args(["--current-passphrase-stdin", "--new-passphrase-stdin"])
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2), "clap usage error");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[test]
fn selector_is_required_and_exclusive() {
    let output = bin()
        .args(["keys", "age", "identity", "change-passphrase"])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));

    let recipient = seclusor_crypto::Identity::generate(seclusor_crypto::RecipientKind::Classic)
        .to_public()
        .to_string();
    let output = bin()
        .args([
            "keys",
            "age",
            "identity",
            "change-passphrase",
            "--identity-file",
            "a.txt",
            "--identity-public-key",
            &recipient,
        ])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

#[test]
fn help_shows_warning_and_both_examples() {
    let output = bin()
        .args(["keys", "age", "identity", "change-passphrase", "--help"])
        .output()
        .expect("run help");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).expect("utf8");
    assert!(help.contains("no recipient is revoked"));
    assert!(help.contains("generate a new identity and rekey"));
    assert!(help.contains("# Interactive"));
    assert!(help.contains("--new-passphrase-stdin --json"));
    assert!(!help.contains("--unprotect"));
    assert!(!help.contains("--output"));
}
