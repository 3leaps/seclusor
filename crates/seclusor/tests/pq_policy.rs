//! Post-quantum recipient policy at the CLI: the classic-recipient warning,
//! `--require-pq` / `SECLUSOR_REQUIRE_PQ`, `SECLUSOR_PQ_WARNINGS`, drift
//! reports, and `AGE_PQC_*` having no effect.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use seclusor_crypto::{identity_to_string, Identity, RecipientKind};

const TOKEN: &str = "SILENCE_I_KNOW_CLASSIC_IS_NOT_POST_QUANTUM";
const CLASSIC_WARNING: &str = "warning: encrypting to";
const POLICY_ENV: [&str; 5] = [
    "SECLUSOR_REQUIRE_PQ",
    "SECLUSOR_PQ_WARNINGS",
    "SECLUSOR_RECIPIENTS",
    "AGE_PQC_REQUIRED",
    "AGE_PQC_WARNINGS",
];

fn seclusor(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_seclusor"));
    for name in POLICY_ENV {
        cmd.env_remove(name);
    }
    cmd.args(args).envs(env.iter().copied());
    cmd.output().expect("run seclusor")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Write an identity file of `kind`; return its path and recipient string.
fn identity(dir: &Path, name: &str, kind: RecipientKind) -> (PathBuf, String) {
    let identity = Identity::generate(kind);
    let path = dir.join(name);
    let recipient = identity.to_public().to_string();
    let body = format!(
        "# public key: {recipient}\n{}\n",
        identity_to_string(&identity)
    );
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .expect("create identity");
        file.write_all(body.as_bytes()).expect("write identity");
    }
    #[cfg(not(unix))]
    fs::write(&path, body).expect("write identity");
    (path, recipient)
}

fn encrypt_blob(
    dir: &Path,
    name: &str,
    recipients: &[&str],
    extra: &[&str],
    env: &[(&str, &str)],
) -> (PathBuf, Output) {
    let input = dir.join(format!("{name}.txt"));
    fs::write(&input, b"policy-test-payload").expect("write input");
    let output = dir.join(format!("{name}.age"));
    let mut args = vec![
        "secrets",
        "blob",
        "encrypt",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ];
    for recipient in recipients {
        args.extend(["--recipient", recipient]);
    }
    args.extend(extra);
    let out = seclusor(&args, env);
    (output, out)
}

#[test]
fn classic_encryption_warns_once_on_stderr_and_still_writes() {
    let dir = tempfile::tempdir().unwrap();
    let (_, a) = identity(dir.path(), "a.txt", RecipientKind::Classic);
    let (_, b) = identity(dir.path(), "b.txt", RecipientKind::Classic);
    let (output, out) = encrypt_blob(dir.path(), "two", &[&a, &b], &[], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(output.exists());
    let err = stderr(&out);
    assert_eq!(err.matches(CLASSIC_WARNING).count(), 1, "{err}");
    assert!(err.contains("2 classic (X25519) recipients"), "{err}");
    assert!(!stdout(&out).contains("warning"));
}

#[test]
fn hybrid_encryption_does_not_warn_and_satisfies_require_pq() {
    let dir = tempfile::tempdir().unwrap();
    let (_, hybrid) = identity(dir.path(), "h.txt", RecipientKind::Hybrid);
    let (output, out) = encrypt_blob(dir.path(), "hybrid", &[&hybrid], &["--require-pq"], &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(output.exists());
    assert!(!stderr(&out).contains(CLASSIC_WARNING), "{}", stderr(&out));
}

#[test]
fn only_the_exact_token_silences_the_warning() {
    let dir = tempfile::tempdir().unwrap();
    let (_, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let (_, out) = encrypt_blob(
        dir.path(),
        "silenced",
        &[&classic],
        &[],
        &[("SECLUSOR_PQ_WARNINGS", TOKEN)],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains(CLASSIC_WARNING), "{}", stderr(&out));

    for (i, value) in ["", "silence", "1", "SILENCE_I_KNOW_ITS_NOT_SAFE"]
        .iter()
        .enumerate()
    {
        let (output, out) = encrypt_blob(
            dir.path(),
            &format!("not-silenced-{i}"),
            &[&classic],
            &[],
            &[("SECLUSOR_PQ_WARNINGS", value)],
        );
        assert!(out.status.success(), "{value:?}: {}", stderr(&out));
        assert!(output.exists());
        assert!(stderr(&out).contains(CLASSIC_WARNING), "{value:?}");
    }
}

#[test]
fn require_pq_refuses_classic_targets_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let (_, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: [Case; 4] = [
        (&["--require-pq"], &[]),
        (&[], &[("SECLUSOR_REQUIRE_PQ", "1")]),
        // The flag wins over the environment.
        (&["--require-pq"], &[("SECLUSOR_REQUIRE_PQ", "0")]),
        // The token never overrides the requirement.
        (
            &["--require-pq"],
            &[
                ("SECLUSOR_PQ_WARNINGS", TOKEN),
                ("SECLUSOR_REQUIRE_PQ", "1"),
            ],
        ),
    ];
    for (i, (extra, env)) in cases.iter().enumerate() {
        let (output, out) =
            encrypt_blob(dir.path(), &format!("refused-{i}"), &[&classic], extra, env);
        assert!(!out.status.success(), "case {i}");
        assert!(
            stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
            "case {i}: {}",
            stderr(&out)
        );
        assert!(!output.exists(), "case {i}: output written");
        assert!(stdout(&out).is_empty(), "case {i}");
    }
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".seclusor"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn an_unrecognised_require_pq_value_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (_, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    for (i, value) in ["true", "yes", "2"].iter().enumerate() {
        let (output, out) = encrypt_blob(
            dir.path(),
            &format!("bad-{i}"),
            &[&classic],
            &[],
            &[("SECLUSOR_REQUIRE_PQ", value)],
        );
        assert!(!out.status.success(), "{value:?}");
        assert!(
            stderr(&out).contains("SECLUSOR_REQUIRE_PQ must be 1 or 0"),
            "{value:?}"
        );
        assert!(!output.exists());
    }
}

#[test]
fn age_pqc_settings_have_no_effect() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    for (i, env) in [
        &[("AGE_PQC_REQUIRED", "YES")][..],
        &[("AGE_PQC_REQUIRED", "ALLOW_ONLY_DECRYPT")][..],
        &[("AGE_PQC_REQUIRED", "not-a-value")][..],
        &[("AGE_PQC_WARNINGS", "SILENCE_I_KNOW_ITS_NOT_SAFE")][..],
    ]
    .iter()
    .enumerate()
    {
        // Encrypting to a classic recipient still works and still warns.
        let (blob, out) = encrypt_blob(dir.path(), &format!("age-pqc-{i}"), &[&classic], &[], env);
        assert!(out.status.success(), "{env:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(CLASSIC_WARNING), "{env:?}");
        // Decrypting a classic file still works.
        let verify = seclusor(
            &[
                "secrets",
                "blob",
                "verify",
                "--input",
                blob.to_str().unwrap(),
                "--identity-file",
                classic_id.to_str().unwrap(),
            ],
            env,
        );
        assert!(verify.status.success(), "{env:?}: {}", stderr(&verify));
        assert_eq!(stdout(&verify).trim(), classic, "{env:?}");
    }
}

#[test]
fn blob_verify_reports_classic_drift_and_fails_under_require_pq() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let (hybrid_id, hybrid) = identity(dir.path(), "h.txt", RecipientKind::Hybrid);
    let (classic_blob, _) = encrypt_blob(dir.path(), "classic", &[&classic], &[], &[]);
    let (hybrid_blob, _) = encrypt_blob(dir.path(), "hybrid", &[&hybrid], &[], &[]);
    let verify = |blob: &Path, id: &Path, extra: &[&str]| {
        let mut args = vec![
            "secrets",
            "blob",
            "verify",
            "--input",
            blob.to_str().unwrap(),
            "--identity-file",
            id.to_str().unwrap(),
        ];
        args.extend(extra);
        seclusor(&args, &[])
    };

    let out = verify(&classic_blob, &classic_id, &[]);
    assert!(out.status.success());
    assert_eq!(stdout(&out).trim(), classic);
    assert!(
        stderr(&out).contains("note: blob has 1 classic (X25519) recipient stanza"),
        "{}",
        stderr(&out)
    );

    let out = verify(&classic_blob, &classic_id, &["--require-pq"]);
    assert!(!out.status.success());
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains("post-quantum recipients are required"),
        "{}",
        stderr(&out)
    );

    let out = verify(&hybrid_blob, &hybrid_id, &["--require-pq"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out).trim(), hybrid);
    assert!(!stderr(&out).contains("note:"), "{}", stderr(&out));
}

#[test]
fn blob_verify_reports_a_mixed_header() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mixed-recipients");
    let dir = tempfile::tempdir().unwrap();
    let id = dir.path().join("hybrid-identity.txt");
    fs::copy(fixtures.join("hybrid-identity.txt"), &id).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&id, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = seclusor(
        &[
            "secrets",
            "blob",
            "verify",
            "--input",
            fixtures.join("mixed.age").to_str().unwrap(),
            "--identity-file",
            id.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("note: blob has mixed recipients (1 classic, 1 hybrid)"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn rekey_batch_plan_reports_classic_drift_per_file() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let (target_id, target) = identity(dir.path(), "t.txt", RecipientKind::Hybrid);
    let (blob, _) = encrypt_blob(dir.path(), "classic", &[&classic], &[], &[]);
    let out = seclusor(
        &[
            "secrets",
            "blob",
            "rekey-batch",
            blob.to_str().unwrap(),
            "--identity-file",
            classic_id.to_str().unwrap(),
            "--recipient",
            &target,
            "--verify-identity-file",
            target_id.to_str().unwrap(),
            "--prior-recipient",
            &classic,
            "--allow-recipient-mismatch",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.lines().any(|line| line.starts_with("drift ")
            && line.contains("classic.age: 1 classic (X25519) recipient stanza")),
        "{err}"
    );
    // The target set is hybrid: no classic-target warning.
    assert!(!err.contains(CLASSIC_WARNING), "{err}");
}

#[test]
fn a_document_write_warns_once_and_is_refused_under_require_pq() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let doc = dir.path().join("secrets.json");
    let init = seclusor(
        &[
            "secrets",
            "init",
            "--file",
            doc.to_str().unwrap(),
            "--codec",
            "inline",
            "--recipient",
            &classic,
        ],
        &[],
    );
    assert!(init.status.success(), "{}", stderr(&init));
    assert_eq!(
        stderr(&init).matches(CLASSIC_WARNING).count(),
        1,
        "{}",
        stderr(&init)
    );

    let set = |extra: &[&str]| {
        let mut args = vec![
            "secrets",
            "set",
            "--file",
            doc.to_str().unwrap(),
            "--key",
            "API_KEY",
            "--value",
            "not-a-real-secret",
            "--identity-file",
            classic_id.to_str().unwrap(),
        ];
        args.extend(extra);
        seclusor(&args, &[])
    };
    // The target set comes from the document's metadata.
    let out = set(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stderr(&out).matches(CLASSIC_WARNING).count(),
        1,
        "{}",
        stderr(&out)
    );

    let before = fs::read(&doc).unwrap();
    let out = set(&["--require-pq"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read(&doc).unwrap(), before, "document changed");

    let validate = seclusor(
        &[
            "secrets",
            "validate",
            "--file",
            doc.to_str().unwrap(),
            "--identity-file",
            classic_id.to_str().unwrap(),
        ],
        &[],
    );
    assert!(validate.status.success(), "{}", stderr(&validate));
    assert_eq!(stdout(&validate).trim(), "valid");
    assert!(
        stderr(&validate).contains(
            "note: document has classic (X25519) recipient stanzas in 1 encrypted value,"
        ),
        "{}",
        stderr(&validate)
    );
    let validate = seclusor(
        &[
            "secrets",
            "validate",
            "--file",
            doc.to_str().unwrap(),
            "--require-pq",
        ],
        &[],
    );
    assert!(!validate.status.success());
    assert!(stdout(&validate).is_empty());
}

#[test]
fn inline_metadata_targets_are_refused_before_any_identity_is_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let (_, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let doc = dir.path().join("secrets.json");
    let init = seclusor(
        &[
            "secrets",
            "init",
            "--file",
            doc.to_str().unwrap(),
            "--codec",
            "inline",
            "--recipient",
            &classic,
        ],
        &[],
    );
    assert!(init.status.success(), "{}", stderr(&init));
    let missing = dir.path().join("no-such-identity.txt");
    let out = seclusor(
        &[
            "secrets",
            "set",
            "--file",
            doc.to_str().unwrap(),
            "--key",
            "API_KEY",
            "--value",
            "not-a-real-secret",
            "--identity-file",
            missing.to_str().unwrap(),
            "--require-pq",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn an_inline_reference_edit_is_outside_the_policy() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let doc = dir.path().join("secrets.json");
    let init = seclusor(
        &[
            "secrets",
            "init",
            "--file",
            doc.to_str().unwrap(),
            "--codec",
            "inline",
            "--recipient",
            &classic,
        ],
        &[],
    );
    assert!(init.status.success(), "{}", stderr(&init));
    for extra in [&[][..], &["--recipient", classic.as_str()][..]] {
        let mut args = vec![
            "secrets",
            "set",
            "--file",
            doc.to_str().unwrap(),
            "--key",
            "API_URL",
            "--ref",
            "vault://example/api",
            "--identity-file",
            classic_id.to_str().unwrap(),
            "--require-pq",
        ];
        args.extend(extra);
        let out = seclusor(&args, &[]);
        assert!(out.status.success(), "{extra:?}: {}", stderr(&out));
        assert!(!stderr(&out).contains(CLASSIC_WARNING), "{}", stderr(&out));
    }
}

#[test]
fn a_bundle_document_write_is_refused_under_require_pq() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let doc = dir.path().join("secrets.age");
    let init = seclusor(
        &[
            "secrets",
            "init",
            "--file",
            doc.to_str().unwrap(),
            "--codec",
            "bundle",
            "--recipient",
            &classic,
        ],
        &[],
    );
    assert!(init.status.success(), "{}", stderr(&init));
    let before = fs::read(&doc).unwrap();
    // The bundle's recipients are only known once it is decrypted.
    let out = seclusor(
        &[
            "secrets",
            "set",
            "--file",
            doc.to_str().unwrap(),
            "--key",
            "API_KEY",
            "--value",
            "not-a-real-secret",
            "--identity-file",
            classic_id.to_str().unwrap(),
            "--require-pq",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read(&doc).unwrap(), before, "document changed");
}

#[test]
fn blob_rekey_refuses_classic_targets_before_any_identity_is_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let (_, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let (blob, _) = encrypt_blob(dir.path(), "source", &[&classic], &[], &[]);
    let before = fs::read(&blob).unwrap();
    let missing = dir.path().join("no-such-identity.txt");
    let out = seclusor(
        &[
            "secrets",
            "blob",
            "rekey",
            "--input",
            blob.to_str().unwrap(),
            "--identity-file",
            missing.to_str().unwrap(),
            "--recipient",
            &classic,
            "--require-pq",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read(&blob).unwrap(), before);
}

#[test]
fn validate_reports_drift_from_ciphertext_without_recipients_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);

    // Inline document whose recipients metadata has been removed.
    let doc = dir.path().join("secrets.json");
    let init = seclusor(
        &[
            "secrets",
            "init",
            "--file",
            doc.to_str().unwrap(),
            "--codec",
            "inline",
            "--recipient",
            &classic,
        ],
        &[],
    );
    assert!(init.status.success(), "{}", stderr(&init));
    let set = seclusor(
        &[
            "secrets",
            "set",
            "--file",
            doc.to_str().unwrap(),
            "--key",
            "API_KEY",
            "--value",
            "not-a-real-secret",
            "--identity-file",
            classic_id.to_str().unwrap(),
        ],
        &[],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&doc).unwrap()).unwrap();
    assert!(json.as_object_mut().unwrap().remove("recipients").is_some());
    fs::write(&doc, serde_json::to_vec_pretty(&json).unwrap()).unwrap();

    // Bundle document.
    let bundle = dir.path().join("secrets.age");
    let init = seclusor(
        &[
            "secrets",
            "init",
            "--file",
            bundle.to_str().unwrap(),
            "--codec",
            "bundle",
            "--recipient",
            &classic,
        ],
        &[],
    );
    assert!(init.status.success(), "{}", stderr(&init));

    for file in [&doc, &bundle] {
        let validate = |extra: &[&str]| {
            let mut args = vec![
                "secrets",
                "validate",
                "--file",
                file.to_str().unwrap(),
                "--identity-file",
                classic_id.to_str().unwrap(),
            ];
            args.extend(extra);
            seclusor(&args, &[])
        };
        let out = validate(&[]);
        assert!(out.status.success(), "{}: {}", file.display(), stderr(&out));
        assert!(
            stderr(&out).contains(if file == &doc {
                "note: document has classic (X25519) recipient stanzas in 1 encrypted value,"
            } else {
                "note: document has 1 classic (X25519) recipient stanza,"
            }),
            "{}: {}",
            file.display(),
            stderr(&out)
        );
        let out = validate(&["--require-pq"]);
        assert!(!out.status.success(), "{}", file.display());
        assert!(stdout(&out).is_empty());
    }
}

fn base64_standard(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn validate_names_mixed_inline_values() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let doc = dir.path().join("secrets.json");
    let init = seclusor(
        &[
            "secrets",
            "init",
            "--file",
            doc.to_str().unwrap(),
            "--codec",
            "inline",
            "--recipient",
            &classic,
        ],
        &[],
    );
    assert!(init.status.success(), "{}", stderr(&init));
    let set = seclusor(
        &[
            "secrets",
            "set",
            "--file",
            doc.to_str().unwrap(),
            "--key",
            "API_KEY",
            "--value",
            "not-a-real-secret",
            "--identity-file",
            classic_id.to_str().unwrap(),
        ],
        &[],
    );
    assert!(set.status.success(), "{}", stderr(&set));

    // A second value whose ciphertext has classic and hybrid stanzas.
    let mixed = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/mixed-recipients")
            .join("mixed.age"),
    )
    .unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&doc).unwrap()).unwrap();
    let credentials = json["projects"][0]["credentials"].as_object_mut().unwrap();
    let mut credential = credentials["API_KEY"].clone();
    credential["value"] = format!("sec:age:v1:{}", base64_standard(&mixed)).into();
    credentials.insert("OTHER_KEY".into(), credential);
    fs::write(&doc, serde_json::to_vec_pretty(&json).unwrap()).unwrap();

    let out = seclusor(
        &["secrets", "validate", "--file", doc.to_str().unwrap()],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stderr(&out).lines().next(),
        Some(
            "note: document has classic (X25519) recipient stanzas in 2 encrypted values (1 \
             mixed with hybrid), not post-quantum; rekey to hybrid (age1pq1...) recipients"
        ),
        "{}",
        stderr(&out)
    );
}

/// On Windows, a displaced `--write-recipients` entry left by an interrupted
/// run is recovered at the start of `rekey-batch --apply`. A refusal under
/// `--require-pq` comes first and leaves it untouched.
#[cfg(windows)]
#[test]
fn rekey_batch_refuses_before_windows_recipient_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let (blob, _) = encrypt_blob(dir.path(), "source", &[&classic], &[], &[]);
    let write_recipients = dir.path().join("recipients.txt");
    let displaced = dir.path().join(".seclusor-displaced-recipients.txt");
    fs::write(&displaced, format!("{classic}\n")).unwrap();
    let out = seclusor(
        &[
            "secrets",
            "blob",
            "rekey-batch",
            blob.to_str().unwrap(),
            "--apply",
            "--identity-file",
            classic_id.to_str().unwrap(),
            "--recipient",
            &classic,
            "--write-recipients",
            write_recipients.to_str().unwrap(),
            "--require-pq",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        fs::read_to_string(&displaced).unwrap(),
        format!("{classic}\n")
    );
    assert!(!write_recipients.exists());
}

/// The refusal before a Windows recovery covers recipient files and
/// environment variables, including a `--write-recipients` file that only its
/// displaced entry holds.
#[cfg(windows)]
#[test]
fn rekey_batch_refuses_every_target_source_before_windows_recipient_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let (classic_id, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let (blob, _) = encrypt_blob(dir.path(), "source", &[&classic], &[], &[]);
    let other_file = dir.path().join("other-recipients.txt");
    fs::write(&other_file, format!("{classic}\n")).unwrap();
    let write_recipients = dir.path().join("recipients.txt");
    let displaced = dir.path().join(".seclusor-displaced-recipients.txt");
    let other = other_file.to_str().unwrap();
    let written = write_recipients.to_str().unwrap();
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: [Case; 5] = [
        (&["--recipient-file", other], &[]),
        (
            &["--recipient-env-var", "PQ_TEST_RECIPIENTS"],
            &[("PQ_TEST_RECIPIENTS", classic.as_str())],
        ),
        (&["--recipient-file", written], &[]),
        (
            &["--recipient-file", other, "--recipient-file", written],
            &[],
        ),
        (
            &[
                "--recipient-file",
                written,
                "--recipient-env-var",
                "PQ_TEST_RECIPIENTS",
            ],
            &[("PQ_TEST_RECIPIENTS", classic.as_str())],
        ),
    ];
    for (targets, env) in cases {
        fs::write(&displaced, format!("{classic}\n")).unwrap();
        let mut args = vec![
            "secrets",
            "blob",
            "rekey-batch",
            blob.to_str().unwrap(),
            "--apply",
            "--identity-file",
            classic_id.to_str().unwrap(),
            "--write-recipients",
            written,
            "--require-pq",
        ];
        args.extend(targets);
        let out = seclusor(&args, env);
        assert!(!out.status.success(), "{targets:?}");
        assert!(
            stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
            "{targets:?}: {}",
            stderr(&out)
        );
        assert_eq!(
            fs::read_to_string(&displaced).unwrap(),
            format!("{classic}\n"),
            "{targets:?}"
        );
        assert!(!write_recipients.exists(), "{targets:?}");
    }
}

#[test]
fn signing_key_generation_refuses_classic_targets_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let (_, classic) = identity(dir.path(), "c.txt", RecipientKind::Classic);
    let output = dir.path().join("signing.key.age");
    let out = seclusor(
        &[
            "keys",
            "signing",
            "generate",
            "--output",
            output.to_str().unwrap(),
            "--recipient",
            &classic,
            "--require-pq",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("refusing to encrypt to 1 classic (X25519) recipient"),
        "{}",
        stderr(&out)
    );
    assert!(!output.exists());
}
