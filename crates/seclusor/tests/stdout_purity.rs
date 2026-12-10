use std::fs;
use std::path::Path;
use std::process::Command;

fn write_fixture(path: &Path) {
    let fixture = r#"{
  "schema_version": "v1.0.0",
  "projects": [
    {
      "project_slug": "demo",
      "credentials": {
        "API_KEY": {
          "type": "secret",
          "value": "sk-123",
          "description": "primary API token"
        },
        "EMPTY_DESC": { "type": "secret", "value": "sk-empty" }
      }
    }
  ]
}"#;
    fs::write(path, fixture).expect("write fixture");
}

fn run_seclusor(args: &[&str]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_seclusor");
    Command::new(bin).args(args).output().expect("run seclusor")
}

#[test]
fn list_stdout_only_on_success() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "list",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "API_KEY\nEMPTY_DESC\n"
    );
}

#[test]
fn get_redacted_stdout_only_on_success() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "get",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--key",
        "API_KEY",
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "<redacted>\n"
    );
}

#[test]
fn get_show_description_writes_description_only_to_stdout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "get",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--key",
        "API_KEY",
        "--show-description",
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "primary API token\n"
    );
}

#[test]
fn get_show_description_is_empty_when_unset() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "get",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--key",
        "EMPTY_DESC",
        "--show-description",
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");
    assert_eq!(String::from_utf8(output.stdout).expect("utf8 stdout"), "");
}

#[test]
fn get_rejects_show_description_with_reveal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "get",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--key",
        "API_KEY",
        "--show-description",
        "--reveal",
    ]);
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stdout).expect("utf8 stdout"), "");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("--show-description"));
    assert!(stderr.contains("--reveal"));
}

#[test]
fn list_verbose_writes_tab_separated_descriptions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "list",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--verbose",
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "API_KEY\tprimary API token\nEMPTY_DESC\n"
    );
}

#[test]
fn export_json_stdout_is_valid_json_and_stderr_empty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "export-env",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--format",
        "json",
        "--prefix",
        "APP_",
    ]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    assert_eq!(parsed["APP_API_KEY"], "sk-123");
}

#[test]
fn export_shell_format_requires_allow() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "export-env",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--format",
        "export",
        "--prefix",
        "APP_",
    ]);
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stdout).expect("utf8 stdout"), "");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        stderr.contains("--allow"),
        "stderr should require allow pattern: {stderr}"
    );
}

#[test]
fn export_shell_format_with_allow_writes_export_lines_empty_stderr() {
    // Process capture means stdout is not a TTY, so --force is not required.
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "export-env",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--format",
        "export",
        "--prefix",
        "APP_",
        "--allow",
        "APP_API_KEY",
    ]);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(
        stdout.contains("export APP_API_KEY="),
        "expected shell export line, got {stdout:?}"
    );
    assert!(!stdout.contains("EMPTY_DESC"), "allow filter should apply");
}

#[test]
fn export_shell_format_verbose_summary_on_stderr_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "export-env",
        "--file",
        secrets.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--format",
        "export",
        "--prefix",
        "APP_",
        "--allow",
        "APP_API_KEY",
        "--verbose",
    ]);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("export APP_API_KEY="));
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        stderr.contains("Exported 1 variables from demo"),
        "expected completion summary, got {stderr:?}"
    );
    // Allow patterns may appear under --verbose only; stdout must stay pure.
    assert!(!stdout.contains("Exported"));
}

#[test]
fn missing_file_failure_writes_diagnostics_to_stderr_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing.json");

    let output = run_seclusor(&[
        "secrets",
        "list",
        "--file",
        missing.to_str().expect("utf8 path"),
        "--project",
        "demo",
    ]);
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stdout).expect("utf8 stdout"), "");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        !stderr.trim().is_empty(),
        "stderr should include diagnostics"
    );
}

#[test]
fn invalid_document_failure_writes_diagnostics_to_stderr_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let invalid = dir.path().join("invalid.json");
    fs::write(
        &invalid,
        r#"{"schema_version":"v9.9.9","projects":[{"project_slug":"demo","credentials":{}}]}"#,
    )
    .expect("write invalid fixture");

    let output = run_seclusor(&[
        "secrets",
        "validate",
        "--file",
        invalid.to_str().expect("utf8 path"),
    ]);
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stdout).expect("utf8 stdout"), "");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        !stderr.trim().is_empty(),
        "stderr should include diagnostics"
    );
}

#[test]
fn validate_plaintext_full_is_valid_token_only_on_stdout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = dir.path().join("secrets.json");
    write_fixture(&secrets);

    let output = run_seclusor(&[
        "secrets",
        "validate",
        "--file",
        secrets.to_str().expect("utf8 path"),
    ]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "valid\n"
    );
    assert_eq!(String::from_utf8(output.stderr).expect("utf8 stderr"), "");
}

/// Process-boundary guardrail: structural-only success is machine-distinguishable.
#[test]
fn validate_inline_without_identity_is_structural_only_on_stdout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (inline, _identity) = prepare_inline_encrypted(dir.path());

    let output = run_seclusor(&[
        "secrets",
        "validate",
        "--file",
        inline.to_str().expect("utf8 path"),
    ]);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "structural-only valid\n"
    );
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        stderr.contains("structural-only"),
        "stderr must reinforce structural-only mode, got: {stderr}"
    );
    assert!(
        !stderr.to_ascii_lowercase().contains("authentic"),
        "must not claim authenticity"
    );
    assert!(
        !stderr.to_ascii_lowercase().contains("decryptab"),
        "must not claim decryptability of values"
    );
}

/// Full mode with identity: `valid` token only, empty stderr (stdout purity).
#[test]
fn validate_inline_with_identity_is_full_valid_empty_stderr() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (inline, identity) = prepare_inline_encrypted(dir.path());

    let output = run_seclusor(&[
        "secrets",
        "validate",
        "--file",
        inline.to_str().expect("utf8 path"),
        "--identity-file",
        identity.to_str().expect("utf8 identity"),
    ]);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "valid\n"
    );
    // The only stderr is the classic-recipient drift note.
    assert_eq!(
        String::from_utf8(output.stderr).expect("utf8 stderr"),
        "note: document has classic (X25519) recipient stanzas in 2 encrypted values, \
         not post-quantum; rekey to hybrid (age1pq1...) recipients\n"
    );
}

/// Build an inline-encrypted secrets file via the CLI for process-boundary tests.
fn prepare_inline_encrypted(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let input = dir.join("input.json");
    let inline = dir.join("inline.json");
    let identity = dir.join("identity.txt");
    write_fixture(&input);

    let generated = Command::new(env!("CARGO_BIN_EXE_seclusor"))
        .args([
            "keys",
            "age",
            "identity",
            "generate",
            "--output",
            identity.to_str().expect("utf8 identity"),
        ])
        .output()
        .expect("generate identity");
    assert!(
        generated.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let recipient = String::from_utf8(generated.stdout).expect("utf8 recipient");

    let encrypted = Command::new(env!("CARGO_BIN_EXE_seclusor"))
        .args([
            "secrets",
            "inline",
            "encrypt",
            "--input",
            input.to_str().expect("utf8 input"),
            "--output",
            inline.to_str().expect("utf8 inline"),
            "--recipient",
            recipient.trim(),
        ])
        .output()
        .expect("inline encrypt");
    assert!(
        encrypted.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&encrypted.stderr)
    );

    (inline, identity)
}

#[test]
fn unset_lenient_recovery_keeps_plaintext_off_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let invalid = dir.path().join("invalid.json");
    fs::write(
        &invalid,
        r#"{"schema_version":"v1.0.0","projects":[{"project_slug":"demo","credentials":{"CLOUDFLARE_API_TOKEN":"cfat_secret_token","API_KEY":{"type":"secret","value":"sk-123"}}}]}"#,
    )
    .expect("write invalid fixture");

    let output = run_seclusor(&[
        "secrets",
        "unset",
        "--file",
        invalid.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--key",
        "CLOUDFLARE_API_TOKEN",
    ]);
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert_eq!(stdout, "ok\n");

    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("warning: file contains malformed credentials; using lenient parse"));
    assert!(!stderr.contains("cfat_secret_token"));

    let repaired = fs::read_to_string(&invalid).expect("read repaired file");
    assert!(!repaired.contains("CLOUDFLARE_API_TOKEN"));
    assert!(!repaired.contains("cfat_secret_token"));
}

#[test]
fn unset_lenient_recovery_fails_when_other_malformed_credentials_remain() {
    let dir = tempfile::tempdir().expect("tempdir");
    let invalid = dir.path().join("invalid.json");
    fs::write(
        &invalid,
        r#"{"schema_version":"v1.0.0","projects":[{"project_slug":"demo","credentials":{"BAD_ONE":"cfat_one","BAD_TWO":"cfat_two"}}]}"#,
    )
    .expect("write invalid fixture");

    let output = run_seclusor(&[
        "secrets",
        "unset",
        "--file",
        invalid.to_str().expect("utf8 path"),
        "--project",
        "demo",
        "--key",
        "BAD_ONE",
    ]);
    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stdout).expect("utf8 stdout"), "");

    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("warning: file contains malformed credentials; using lenient parse"));
    assert!(stderr.contains("file was updated, but malformed credentials remain after removing"));
    assert!(!stderr.contains("cfat_one"));
    assert!(!stderr.contains("cfat_two"));

    let repaired = fs::read_to_string(&invalid).expect("read repaired file");
    assert!(!repaired.contains("BAD_ONE"));
    assert!(!repaired.contains("cfat_one"));
    assert!(repaired.contains("BAD_TWO"));
}

#[test]
fn blob_rekey_and_verify_stdout_purity_and_process_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old_id = dir.path().join("old-identity.txt");
    let new_id = dir.path().join("new-identity.txt");
    let plain = dir.path().join("blob.txt");
    let blob = dir.path().join("blob.age");
    let recipients_out = dir.path().join("recipients.txt");

    fs::write(&plain, b"SECRET_BLOB_CONTENT_42").expect("write plain");

    let gen_old = run_seclusor(&[
        "keys",
        "age",
        "identity",
        "generate",
        "--output",
        old_id.to_str().expect("utf8"),
    ]);
    assert!(gen_old.status.success());
    let old_recipient = String::from_utf8(gen_old.stdout)
        .expect("utf8")
        .trim()
        .to_string();

    let gen_new = run_seclusor(&[
        "keys",
        "age",
        "identity",
        "generate",
        "--output",
        new_id.to_str().expect("utf8"),
    ]);
    assert!(gen_new.status.success());
    let new_recipient = String::from_utf8(gen_new.stdout)
        .expect("utf8")
        .trim()
        .to_string();

    let enc = run_seclusor(&[
        "secrets",
        "blob",
        "encrypt",
        "--input",
        plain.to_str().expect("utf8"),
        "--output",
        blob.to_str().expect("utf8"),
        "--recipient",
        &old_recipient,
    ]);
    assert!(enc.status.success());
    assert_eq!(String::from_utf8(enc.stdout).expect("utf8"), "");

    // Verify with old identity: stdout is opening recipient + newline, stderr
    // is only the classic-recipient drift note.
    let verify_old = run_seclusor(&[
        "secrets",
        "blob",
        "verify",
        "--input",
        blob.to_str().expect("utf8"),
        "--identity-file",
        old_id.to_str().expect("utf8"),
    ]);
    assert!(verify_old.status.success());
    assert_eq!(
        String::from_utf8(verify_old.stdout).expect("utf8"),
        format!("{old_recipient}\n")
    );
    assert_eq!(
        String::from_utf8(verify_old.stderr).expect("utf8"),
        "note: blob has 1 classic (X25519) recipient stanza, not post-quantum; \
         rekey to hybrid (age1pq1...) recipients\n"
    );

    // Rekey in place to new_recipient with pre-commit verification via --verify-identity-file.
    let rekey = run_seclusor(&[
        "secrets",
        "blob",
        "rekey",
        "--input",
        blob.to_str().expect("utf8"),
        "--identity-file",
        old_id.to_str().expect("utf8"),
        "--prior-recipient",
        &old_recipient,
        "--recipient",
        &new_recipient,
        "--verify-identity-file",
        new_id.to_str().expect("utf8"),
        "--write-recipients",
        recipients_out.to_str().expect("utf8"),
        "--allow-recipient-mismatch",
    ]);
    assert!(
        rekey.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&rekey.stderr)
    );
    assert_eq!(
        String::from_utf8(rekey.stdout).expect("utf8"),
        format!("{}\n", blob.display())
    );
    let rekey_stderr = String::from_utf8(rekey.stderr).expect("utf8");
    assert!(rekey_stderr.contains("recipient set change accepted:"));
    assert!(rekey_stderr.contains(&format!("+{new_recipient}")));
    assert!(rekey_stderr.contains(&format!("-{old_recipient}")));
    assert!(!rekey_stderr.contains("SECRET_BLOB_CONTENT_42"));
    assert_eq!(
        fs::read_to_string(&recipients_out).expect("read recipients"),
        format!("{new_recipient}\n")
    );

    // Verify with old identity now fails with empty stdout; new identity succeeds.
    let verify_old_after = run_seclusor(&[
        "secrets",
        "blob",
        "verify",
        "--input",
        blob.to_str().expect("utf8"),
        "--identity-file",
        old_id.to_str().expect("utf8"),
    ]);
    assert!(!verify_old_after.status.success());
    assert_eq!(
        String::from_utf8(verify_old_after.stdout).expect("utf8"),
        ""
    );

    let verify_new = run_seclusor(&[
        "secrets",
        "blob",
        "verify",
        "--input",
        blob.to_str().expect("utf8"),
        "--identity-file",
        new_id.to_str().expect("utf8"),
    ]);
    assert!(verify_new.status.success());
    assert_eq!(
        String::from_utf8(verify_new.stdout).expect("utf8"),
        format!("{new_recipient}\n")
    );
    assert_eq!(
        String::from_utf8(verify_new.stderr).expect("utf8"),
        "note: blob has 1 classic (X25519) recipient stanza, not post-quantum; \
         rekey to hybrid (age1pq1...) recipients\n"
    );
}

#[test]
fn blob_rekey_batch_json_stdout_purity_schema_and_single_passphrase_unlock() {
    use std::io::Write as _;
    use std::process::Stdio;

    let dir = tempfile::tempdir().expect("tempdir");
    let old_id = dir.path().join("old-protected-identity.txt");
    let new_id = dir.path().join("new-identity.txt");
    let plain1 = dir.path().join("plain1.txt");
    let plain2 = dir.path().join("plain2.txt");
    let blob1 = dir.path().join("one.age");
    let blob2 = dir.path().join("two.age");
    let state_file = dir.path().join("rekey-state.json");
    let recipients_out = dir.path().join("recipients.txt");

    let pp_str = "batch-single-unlock-passphrase-42";
    fs::write(&plain1, b"SECRET_BATCH_ONE_99").expect("write plain1");
    fs::write(&plain2, b"SECRET_BATCH_TWO_99").expect("write plain2");

    let bin = env!("CARGO_BIN_EXE_seclusor");
    let mut gen_old = Command::new(bin)
        .args([
            "keys",
            "age",
            "identity",
            "generate",
            "--output",
            old_id.to_str().unwrap(),
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn identity generate");
    writeln!(gen_old.stdin.as_mut().unwrap(), "{pp_str}").expect("write passphrase");
    let gen_old_out = gen_old.wait_with_output().expect("wait gen_old");
    assert!(
        gen_old_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&gen_old_out.stderr)
    );
    let old_recipient = String::from_utf8(gen_old_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    let gen_new = run_seclusor(&[
        "keys",
        "age",
        "identity",
        "generate",
        "--output",
        new_id.to_str().unwrap(),
    ]);
    assert!(gen_new.status.success());
    let new_recipient = String::from_utf8(gen_new.stdout)
        .unwrap()
        .trim()
        .to_string();

    for (inp, outp) in [(&plain1, &blob1), (&plain2, &blob2)] {
        let enc = run_seclusor(&[
            "secrets",
            "blob",
            "encrypt",
            "--input",
            inp.to_str().unwrap(),
            "--output",
            outp.to_str().unwrap(),
            "--recipient",
            &old_recipient,
        ]);
        assert!(enc.status.success());
    }
    fs::remove_file(&plain1).unwrap();
    fs::remove_file(&plain2).unwrap();

    // T18 + T19: Run `secrets blob rekey-batch --apply --json` with a single passphrase line on stdin.
    let mut child = Command::new(bin)
        .args([
            "secrets",
            "--allow-recipient-mismatch",
            "blob",
            "rekey-batch",
            blob1.to_str().unwrap(),
            blob2.to_str().unwrap(),
            "--apply",
            "--json",
            "--state",
            state_file.to_str().unwrap(),
            "--write-recipients",
            recipients_out.to_str().unwrap(),
            "--identity-file",
            old_id.to_str().unwrap(),
            "--passphrase-stdin",
            "--recipient",
            &new_recipient,
            "--prior-recipient",
            &old_recipient,
            "--verify-identity-file",
            new_id.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rekey-batch");
    writeln!(child.stdin.as_mut().unwrap(), "{pp_str}").expect("write passphrase once");
    let output = child.wait_with_output().expect("wait rekey-batch");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr_str = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(!stdout_str.contains("SECRET_BATCH_ONE_99"));
    assert!(!stdout_str.contains("SECRET_BATCH_TWO_99"));
    assert!(!stderr_str.contains("SECRET_BATCH_ONE_99"));
    assert!(!stderr_str.contains("SECRET_BATCH_TWO_99"));
    assert!(!stdout_str.contains(pp_str));
    assert!(!stderr_str.contains(pp_str));

    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../../schemas/seclusor/v1.1.0/blob-rekey-batch.schema.json"
    ))
    .expect("schema json");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout_str).expect("stdout must be pure JSON");
    assert_eq!(parsed["version"], 1);
    assert_eq!(parsed["mode"], "apply");
    assert_eq!(parsed["summary"]["selected"], 2);
    assert_eq!(parsed["summary"]["rekeyed"], 2);
    assert_eq!(parsed["summary"]["failed"], 0);
    for req_key in schema["required"].as_array().unwrap() {
        assert!(parsed
            .as_object()
            .unwrap()
            .contains_key(req_key.as_str().unwrap()));
    }
    assert!(state_file.exists());
    assert_eq!(
        fs::read_to_string(&recipients_out).unwrap(),
        format!("{new_recipient}\n")
    );

    // If a resumed `in_progress` journal record fails promotion persistence, OR if
    // `--write-recipients` fails at commit time, `--json` must STILL emit a valid
    // JSON report on stdout before exiting non-zero.
    #[cfg(unix)]
    {
        use sha2::Digest as _;
        use std::os::unix::fs::PermissionsExt;

        // 1. Demote one record in the state journal back to `in_progress` (`displaced_verified: true`),
        // recompute the authentic HMAC-SHA256 `auth_tag`, place the journal inside a `0o500`
        // read-only directory so promotion persistence fails on resume, and assert valid JSON
        // on stdout (`summary.failed == 1`, `summary.already_done == 1`) before non-zero exit.
        let state_ro_dir = dir.path().join("state-ro");
        fs::create_dir(&state_ro_dir).unwrap();
        let ro_state_file = state_ro_dir.join("state.json");
        let raw_journal_str = fs::read_to_string(&state_file).unwrap();
        let demoted_str =
            raw_journal_str.replacen("\"status\": \"rekeyed\"", "\"status\": \"in_progress\"", 1);
        let tag_prefix = "\"auth_tag\": \"";
        let tag_start = demoted_str.find(tag_prefix).unwrap() + tag_prefix.len();
        let canonical_str = format!(
            "{}{}",
            &demoted_str[..tag_start],
            &demoted_str[tag_start + 64..]
        );
        let raw_id = fs::read_to_string(&new_id).unwrap();
        let secret_line = raw_id
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("AGE-SECRET-KEY-"))
            .unwrap();
        let mut key_hasher = sha2::Sha256::new();
        key_hasher.update(b"seclusor.v1.blob-rekey-batch.journal-hmac-key\0");
        key_hasher.update((secret_line.len() as u64).to_le_bytes());
        key_hasher.update(secret_line.as_bytes());
        let auth_key: [u8; 32] = key_hasher.finalize().into();
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= auth_key[i];
            opad[i] ^= auth_key[i];
        }
        let mut inner = sha2::Sha256::new();
        inner.update(ipad);
        inner.update(canonical_str.as_bytes());
        let inner_digest: [u8; 32] = inner.finalize().into();
        let mut outer = sha2::Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        let tag_bytes: [u8; 32] = outer.finalize().into();
        let mut auth_tag_hex = String::with_capacity(64);
        for b in tag_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut auth_tag_hex, "{b:02x}");
        }
        let final_journal_str = format!(
            "{}{}{}",
            &demoted_str[..tag_start],
            auth_tag_hex,
            &demoted_str[tag_start + 64..]
        );
        fs::write(&ro_state_file, final_journal_str.as_bytes()).unwrap();
        fs::set_permissions(&ro_state_file, fs::Permissions::from_mode(0o600)).unwrap();
        let ro_state_lock = fs::File::open(&ro_state_file).unwrap();
        unsafe {
            use std::os::fd::AsRawFd;
            assert_eq!(
                libc::flock(ro_state_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB),
                0
            );
        }
        fs::set_permissions(&state_ro_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let promo_fail_out = run_seclusor(&[
            "secrets",
            "--allow-recipient-mismatch",
            "blob",
            "rekey-batch",
            blob1.to_str().unwrap(),
            blob2.to_str().unwrap(),
            "--apply",
            "--json",
            "--state",
            ro_state_file.to_str().unwrap(),
            "--identity-file",
            new_id.to_str().unwrap(),
            "--recipient",
            &new_recipient,
            "--prior-recipient",
            &old_recipient,
            "--verify-identity-file",
            new_id.to_str().unwrap(),
        ]);
        fs::set_permissions(&state_ro_dir, fs::Permissions::from_mode(0o700)).unwrap();
        drop(ro_state_lock);
        assert!(
            !promo_fail_out.status.success(),
            "resumed in_progress journal promotion failure must exit non-zero"
        );
        let pf_stdout = String::from_utf8(promo_fail_out.stdout).expect("utf8 stdout");
        let pf_parsed: serde_json::Value = serde_json::from_str(&pf_stdout).expect(
            "stdout must still contain valid JSON report when resumed journal promotion fails",
        );
        assert_eq!(pf_parsed["version"], 1);
        assert_eq!(pf_parsed["mode"], "apply");
        assert_eq!(pf_parsed["summary"]["failed"], 1);
        assert_eq!(pf_parsed["summary"]["already_done"], 1);

        // 2. Test `--write-recipients` commit failure after batch processing:
        // lock the recipient file with an exclusive flock during batch execution so
        // `prepare_batch_recipient_refresh` succeeds (read-only open) and
        // `commit_batch_recipient_refresh` fails with ConcurrentModification.
        let locked_rcpt = dir.path().join("locked-recipients.txt");
        fs::write(&locked_rcpt, format!("{old_recipient}\n")).unwrap();
        let lock_holder = fs::File::open(&locked_rcpt).unwrap();
        unsafe {
            use std::os::fd::AsRawFd;
            assert_eq!(
                libc::flock(lock_holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB),
                0
            );
        }

        let refresh_fail_out = run_seclusor(&[
            "secrets",
            "--allow-recipient-mismatch",
            "blob",
            "rekey-batch",
            blob1.to_str().unwrap(),
            blob2.to_str().unwrap(),
            "--apply",
            "--json",
            "--state",
            state_file.to_str().unwrap(),
            "--write-recipients",
            locked_rcpt.to_str().unwrap(),
            "--identity-file",
            new_id.to_str().unwrap(),
            "--recipient",
            &new_recipient,
            "--prior-recipient",
            &old_recipient,
            "--verify-identity-file",
            new_id.to_str().unwrap(),
        ]);
        drop(lock_holder);
        assert!(
            !refresh_fail_out.status.success(),
            "recipient refresh lock contention must exit non-zero"
        );
        let rf_stdout = String::from_utf8(refresh_fail_out.stdout).expect("utf8 stdout");
        let rf_parsed: serde_json::Value = serde_json::from_str(&rf_stdout)
            .expect("stdout must still contain valid JSON report when --write-recipients fails");
        assert_eq!(rf_parsed["version"], 1);
        assert_eq!(rf_parsed["mode"], "apply");
        assert_eq!(rf_parsed["summary"]["already_done"], 2);
    }
}

#[test]
fn blob_rekey_batch_reports_an_oversized_age_header_by_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id = dir.path().join("identity.txt");
    let gen = run_seclusor(&[
        "keys",
        "age",
        "identity",
        "generate",
        "--output",
        id.to_str().unwrap(),
    ]);
    assert!(gen.status.success());
    let recipient = String::from_utf8(gen.stdout).unwrap().trim().to_string();

    let mut data = b"age-encryption.org/v1\n".to_vec();
    for _ in 0..80 {
        data.extend_from_slice(b"-> X25519 AAAA\nAAAA\n");
    }
    data.extend_from_slice(b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
    let blob = dir.path().join("long-header.age");
    fs::write(&blob, &data).expect("write blob");

    let output = run_seclusor(&[
        "secrets",
        "blob",
        "rekey-batch",
        blob.to_str().unwrap(),
        "--json",
        "--identity-file",
        id.to_str().unwrap(),
        "--recipient",
        &recipient,
    ]);
    let stdout_str = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr_str = String::from_utf8(output.stderr).expect("utf8 stderr");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout_str).unwrap_or_else(|_| panic!("stderr={stderr_str}"));
    let entry = &parsed["files"][0];
    assert_eq!(entry["status"], "not-age", "{parsed}");
    assert!(
        entry["error"]
            .as_str()
            .unwrap()
            .contains("age header exceeds the limit of 72 recipient stanzas"),
        "{parsed}"
    );
    assert!(
        stderr_str.contains("age header exceeds the limit"),
        "{stderr_str}"
    );
}
