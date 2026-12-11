pub(crate) mod assets;
pub(crate) mod blob;
pub(crate) mod bundle;
pub(crate) mod convert;
pub(crate) mod docs;
pub(crate) mod encrypted_write;
pub(crate) mod inline;
pub(crate) mod keys;
#[cfg(test)]
mod packaging_matrix;
pub(crate) mod rekey;
pub(crate) mod run;
pub(crate) mod secrets;

use crate::cli::{AssetsSubcommand, SecretsSubcommand};
use crate::error::{CliError, CliResult};

fn reject_recipient_mismatch_override(allow_recipient_mismatch: bool) -> CliResult<()> {
    if allow_recipient_mismatch {
        return Err(CliError::Message(
            "--allow-recipient-mismatch is only valid for `set`, `import-env`, \
             `rekey`, `bundle encrypt`, `blob rekey`, and `blob rekey-batch`"
                .to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn handle_secrets_command(
    command: SecretsSubcommand,
    allow_recipient_mismatch: bool,
) -> CliResult<()> {
    match command {
        SecretsSubcommand::Init(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            secrets::handle_init(args)
        }
        SecretsSubcommand::Set(args) => {
            secrets::handle_set_with_policy(args, allow_recipient_mismatch)
        }
        SecretsSubcommand::Get(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            secrets::handle_get(args)
        }
        SecretsSubcommand::List(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            secrets::handle_list(args)
        }
        SecretsSubcommand::Unset(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            secrets::handle_unset(args)
        }
        SecretsSubcommand::Validate(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            secrets::handle_validate(args)
        }
        SecretsSubcommand::ExportEnv(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            secrets::handle_export_env(args)
        }
        SecretsSubcommand::ImportEnv(args) => {
            secrets::handle_import_env_with_policy(args, allow_recipient_mismatch)
        }
        SecretsSubcommand::Rekey(args) => {
            rekey::handle_rekey_with_policy(args, allow_recipient_mismatch)
        }
        SecretsSubcommand::Run(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            run::handle_run(args)
        }
        SecretsSubcommand::Bundle(args) => {
            bundle::handle_bundle_command_with_policy(args.command, allow_recipient_mismatch)
        }
        SecretsSubcommand::Inline(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            inline::handle_inline_command(args.command)
        }
        SecretsSubcommand::Blob(args) => {
            blob::handle_blob_command_with_policy(args.command, allow_recipient_mismatch)
        }
        SecretsSubcommand::Convert(args) => {
            reject_recipient_mismatch_override(allow_recipient_mismatch)?;
            convert::handle_convert(args)
        }
    }
}

pub(crate) fn handle_assets_command(command: AssetsSubcommand) -> CliResult<()> {
    match command {
        AssetsSubcommand::Sign(args) => assets::handle_asset_sign(args),
        AssetsSubcommand::Verify(args) => assets::handle_asset_verify(args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, TopLevelCommand};
    use crate::test_support::*;
    use clap::Parser;
    use std::path::Path;

    fn path(p: &Path) -> &str {
        p.to_str().expect("utf-8 temp path")
    }

    fn secrets(args: &[&str]) -> CliResult<()> {
        let cli = Cli::try_parse_from(["seclusor", "secrets"].iter().chain(args))
            .expect("parse secrets command");
        let TopLevelCommand::Secrets(command) = cli.command else {
            unreachable!("secrets command")
        };
        handle_secrets_command(command.command, command.allow_recipient_mismatch)
    }

    /// A hybrid identity file in `dir`, and its recipient.
    fn hybrid_identity_file(dir: &Path, name: &str) -> (std::path::PathBuf, String) {
        let file = dir.join(name);
        let generated =
            seclusor_keyring::generate_identity_file(&file, seclusor_crypto::RecipientKind::Hybrid)
                .expect("generate hybrid identity");
        (file, generated.recipient)
    }

    fn identity_from_file(file: &Path) -> seclusor_crypto::Identity {
        seclusor_crypto::load_identity_file(file).expect("load identity")[0].clone()
    }

    fn read_json(file: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(file).expect("read")).expect("json")
    }

    fn bundle_interior(
        file: &Path,
        identity: &seclusor_crypto::Identity,
    ) -> seclusor_core::SecretsFile {
        seclusor_codec::decrypt_bundle_from_file(file, std::slice::from_ref(identity))
            .expect("decrypt bundle")
    }

    #[test]
    fn inline_document_lifecycle_with_hybrid_recipient() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (identity_file, hybrid) = hybrid_identity_file(dir.path(), "pq-identity.txt");
        let file = dir.path().join("secrets.json");

        secrets(&[
            "init",
            "--codec",
            "inline",
            "--file",
            path(&file),
            "--project",
            "demo",
            "--recipient",
            &hybrid,
        ])
        .expect("init inline to hybrid");
        let doc = read_json(&file);
        assert_eq!(doc["schema_version"], "v1.2.0");
        assert_eq!(doc["recipients"], serde_json::json!([hybrid.clone()]));

        secrets(&[
            "set",
            "--file",
            path(&file),
            "--key",
            "API_KEY",
            "--value",
            "pq-value",
            "--identity-file",
            path(&identity_file),
        ])
        .expect("set hybrid value");
        let loaded = crate::io::read_secrets_file(&file).expect("read back");
        assert_eq!(loaded.schema_version, "v1.2.0");
        let decrypted =
            seclusor_codec::decrypt_inline(&loaded, &[identity_from_file(&identity_file)])
                .expect("decrypt");
        assert_eq!(
            decrypted.projects[0].credentials["API_KEY"]
                .value
                .as_deref(),
            Some("pq-value")
        );
        let value = loaded.projects[0].credentials["API_KEY"]
            .value
            .as_deref()
            .expect("value");
        let census = seclusor_crypto::inline_recipient_stanza_census(value).expect("census");
        assert_eq!((census.classic, census.hybrid), (0, 1));
    }

    #[test]
    fn rekey_inline_between_classic_and_hybrid_restamps() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (inline, classic_identity) = write_inline_encrypted_file(dir.path());
        let (pq_identity, hybrid) = hybrid_identity_file(dir.path(), "pq-identity.txt");
        assert_eq!(read_json(&inline)["schema_version"], "v1.1.0");

        secrets(&[
            "--allow-recipient-mismatch",
            "rekey",
            "--file",
            path(&inline),
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&classic_identity),
        ])
        .expect("rekey to hybrid");
        let doc = read_json(&inline);
        assert_eq!(doc["schema_version"], "v1.2.0");
        assert_eq!(doc["recipients"], serde_json::json!([hybrid.clone()]));

        secrets(&[
            "--allow-recipient-mismatch",
            "rekey",
            "--file",
            path(&inline),
            "--recipient",
            &fixture_recipient_string(),
            "--identity-file",
            path(&pq_identity),
        ])
        .expect("rekey back to classic");
        let doc = read_json(&inline);
        assert_eq!(doc["schema_version"], "v1.1.0");
        assert_eq!(
            doc["recipients"],
            serde_json::json!([fixture_recipient_string()])
        );
    }

    #[test]
    fn inline_bundle_and_convert_write_hybrid_documents() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (pq_identity_file, hybrid) = hybrid_identity_file(dir.path(), "pq-identity.txt");
        let pq_identity = identity_from_file(&pq_identity_file);
        let plain = dir.path().join("plain.json");
        write_fixture_secrets(&plain, &fixture_secrets());

        let inline = dir.path().join("inline.json");
        secrets(&[
            "inline",
            "encrypt",
            "--input",
            path(&plain),
            "--output",
            path(&inline),
            "--recipient",
            &hybrid,
        ])
        .expect("inline encrypt to hybrid");
        assert_eq!(read_json(&inline)["schema_version"], "v1.2.0");

        let bundle = dir.path().join("doc.age");
        secrets(&[
            "bundle",
            "encrypt",
            "--input",
            path(&plain),
            "--output",
            path(&bundle),
            "--recipient",
            &hybrid,
        ])
        .expect("bundle encrypt to hybrid");
        assert_eq!(
            bundle_interior(&bundle, &pq_identity).schema_version,
            "v1.2.0"
        );

        // Decrypting a hybrid bundle to plaintext JSON is not stamped v1.2.0.
        let decrypted = dir.path().join("decrypted.json");
        secrets(&[
            "bundle",
            "decrypt",
            "--input",
            path(&bundle),
            "--output",
            path(&decrypted),
            "--identity-file",
            path(&pq_identity_file),
        ])
        .expect("bundle decrypt");
        assert_eq!(read_json(&decrypted)["schema_version"], "v1.0.0");

        // Classic bundle -> hybrid inline.
        let classic_bundle = dir.path().join("classic.age");
        secrets(&[
            "bundle",
            "encrypt",
            "--input",
            path(&plain),
            "--output",
            path(&classic_bundle),
            "--recipient",
            &fixture_recipient_string(),
        ])
        .expect("classic bundle");
        let classic_identity = dir.path().join("classic-identity.txt");
        write_identity_file(&classic_identity, TEST_IDENTITY);
        let converted = dir.path().join("converted.json");
        secrets(&[
            "convert",
            "--input",
            path(&classic_bundle),
            "--output",
            path(&converted),
            "--from",
            "bundle",
            "--to",
            "inline",
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&classic_identity),
        ])
        .expect("convert to hybrid inline");
        assert_eq!(read_json(&converted)["schema_version"], "v1.2.0");
    }

    /// E3: content that fits as a classic inline document is refused when a
    /// rekey to a hybrid recipient would push it over the size limit, the
    /// original is untouched, and the same content converts to a bundle.
    #[test]
    fn inline_rekey_over_size_limit_is_refused_and_bundle_is_the_remedy() {
        const VALUES: usize = 900;
        let dir = tempfile::tempdir().expect("temp dir");
        let classic_identity = dir.path().join("classic-identity.txt");
        write_identity_file(&classic_identity, TEST_IDENTITY);
        let (pq_identity_file, hybrid) = hybrid_identity_file(dir.path(), "pq-identity.txt");

        let mut plain = seclusor_core::SecretsFile::new("app");
        for n in 0..VALUES {
            let project = n / seclusor_core::constants::MAX_CREDENTIALS_PER_PROJECT;
            if project == plain.projects.len() {
                plain.projects.push(seclusor_core::Project {
                    project_slug: format!("app{project}"),
                    description: None,
                    credentials: Default::default(),
                });
            }
            plain.projects[project].credentials.insert(
                format!("SERVICE_TOKEN_{n:04}"),
                seclusor_core::Credential::with_value("secret", &format!("tok_{n:036}")),
            );
        }
        let classic = seclusor_codec::encrypt_inline(&plain, &[fixture_identity().to_public()])
            .expect("classic inline fits");
        let inline = dir.path().join("secrets.json");
        std::fs::write(
            &inline,
            seclusor_codec::serialize_inline_document(&classic).expect("fits"),
        )
        .expect("write inline");
        let before = std::fs::read(&inline).expect("read");

        let err = secrets(&[
            "--allow-recipient-mismatch",
            "rekey",
            "--file",
            path(&inline),
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&classic_identity),
        ])
        .expect_err("hybrid inline rekey exceeds the limit");
        let msg = err.to_string();
        assert!(msg.contains("1 recipient"), "{msg}");
        assert!(msg.contains("--from inline --to bundle"), "{msg}");
        assert_eq!(std::fs::read(&inline).expect("read"), before);
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .expect("dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["classic-identity.txt", "pq-identity.txt", "secrets.json"],
            "no temporary or output file left behind"
        );

        // The same content as plaintext JSON: rekey encrypts every value, and
        // is refused the same way.
        let plaintext = dir.path().join("plain").join("secrets.json");
        std::fs::create_dir(plaintext.parent().expect("parent")).expect("mkdir");
        write_fixture_secrets(&plaintext, &plain);
        let plain_before = std::fs::read(&plaintext).expect("read");
        let err = secrets(&[
            "rekey",
            "--file",
            path(&plaintext),
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&classic_identity),
        ])
        .expect_err("hybrid rekey of plaintext exceeds the limit");
        assert!(
            err.to_string().contains("--from inline --to bundle"),
            "{err}"
        );
        assert_eq!(std::fs::read(&plaintext).expect("read"), plain_before);
        assert_eq!(
            std::fs::read_dir(plaintext.parent().expect("parent"))
                .expect("dir")
                .count(),
            1,
            "no temporary or output file left behind"
        );

        let bundle = dir.path().join("secrets.age");
        secrets(&[
            "convert",
            "--input",
            path(&inline),
            "--output",
            path(&bundle),
            "--from",
            "inline",
            "--to",
            "bundle",
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&classic_identity),
        ])
        .expect("same content converts to a hybrid bundle");
        let interior = bundle_interior(&bundle, &identity_from_file(&pq_identity_file));
        assert_eq!(interior.schema_version, "v1.2.0");
        assert_eq!(interior.projects, plain.projects);

        // Converting back to inline for the same hybrid recipient is refused, and
        // an existing destination is left as it was.
        let back = dir.path().join("back.json");
        std::fs::write(&back, b"existing").expect("write destination");
        let err = secrets(&[
            "convert",
            "--input",
            path(&bundle),
            "--output",
            path(&back),
            "--from",
            "bundle",
            "--to",
            "inline",
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&pq_identity_file),
        ])
        .expect_err("hybrid inline conversion exceeds the limit");
        assert!(
            err.to_string().contains("--from inline --to bundle"),
            "{err}"
        );
        assert_eq!(std::fs::read(&back).expect("read"), b"existing");
    }

    /// The plaintext writer re-derives the version too: a plaintext document
    /// holding no hybrid keys is not left stamped v1.2.0.
    #[test]
    fn plaintext_write_drops_a_stale_v1_2_0_stamp() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("plain.json");
        let mut doc = fixture_secrets();
        doc.schema_version = "v1.2.0".to_string();
        std::fs::write(&file, serde_json::to_vec(&doc).expect("json")).expect("write");
        secrets(&[
            "set",
            "--file",
            path(&file),
            "--key",
            "NEW_KEY",
            "--value",
            "v",
        ])
        .expect("plaintext set");
        assert_eq!(read_json(&file)["schema_version"], "v1.0.0");
    }

    fn assert_values_decrypt(
        file: &Path,
        identity: &seclusor_crypto::Identity,
        expect: &[(&str, &str)],
    ) {
        let loaded = crate::io::read_secrets_file(file).expect("read back");
        assert_eq!(loaded.schema_version, "v1.2.0");
        for credential in loaded.projects[0].credentials.values() {
            let value = credential.value.as_deref().expect("value");
            let census = seclusor_crypto::inline_recipient_stanza_census(value).expect("census");
            assert_eq!((census.classic, census.hybrid), (0, 1));
        }
        let decrypted = seclusor_codec::decrypt_inline(&loaded, std::slice::from_ref(identity))
            .expect("decrypt");
        let got: Vec<_> = decrypted.projects[0]
            .credentials
            .iter()
            .map(|(k, c)| (k.as_str(), c.value.as_deref().expect("value")))
            .collect();
        assert_eq!(got, expect);
    }

    /// Every edit to a hybrid document checks prior values by stanza kind: a
    /// second edit must not be refused, for inline and bundle documents.
    #[test]
    fn hybrid_documents_take_repeated_edits() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (identity_file, hybrid) = hybrid_identity_file(dir.path(), "pq-identity.txt");
        let identity = identity_from_file(&identity_file);
        let dotenv = dir.path().join("import.env");
        std::fs::write(&dotenv, "IMPORTED_ONE=one\nIMPORTED_TWO=two\n").expect("dotenv");

        for codec in ["inline", "bundle"] {
            let file = dir.path().join(format!("secrets-{codec}"));
            secrets(&[
                "init",
                "--codec",
                codec,
                "--file",
                path(&file),
                "--project",
                "demo",
                "--recipient",
                &hybrid,
            ])
            .expect("init to hybrid");
            let edits: [&[&str]; 6] = [
                &["set", "--key", "A", "--value", "a1"],
                &["set", "--key", "B", "--value", "b1"],
                &["set", "--key", "A", "--value", "a2"],
                &["set", "--key", "A", "--description", "first key"],
                &[
                    "import-env",
                    "--prefix",
                    "IMPORTED_",
                    "--dotenv-file",
                    path(&dotenv),
                ],
                &["unset", "--key", "B"],
            ];
            for edit in edits {
                let mut args = edit.to_vec();
                args.extend([
                    "--file",
                    path(&file),
                    "--identity-file",
                    path(&identity_file),
                ]);
                secrets(&args).unwrap_or_else(|err| panic!("{codec} {edit:?}: {err}"));
            }
            let expect = [("A", "a2"), ("ONE", "one"), ("TWO", "two")];
            if codec == "inline" {
                assert_values_decrypt(&file, &identity, &expect);
            } else {
                let interior = bundle_interior(&file, &identity);
                assert_eq!(interior.schema_version, "v1.2.0");
                let got: Vec<_> = interior.projects[0]
                    .credentials
                    .iter()
                    .map(|(k, c)| (k.as_str(), c.value.as_deref().expect("value")))
                    .collect();
                assert_eq!(got, expect);
                assert_eq!(
                    interior.projects[0].credentials["A"].description.as_deref(),
                    Some("first key")
                );
                let census = seclusor_crypto::recipient_stanza_census(
                    &std::fs::read(&file).expect("read bundle"),
                )
                .expect("census");
                assert_eq!((census.classic, census.hybrid), (0, 1));
            }
        }
    }

    /// Prior ciphertext whose stanza kind differs from the recorded recipients
    /// is refused, in both directions, though the stanza count matches.
    #[test]
    fn stanza_kind_mismatch_with_metadata_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (pq_identity_file, hybrid) = hybrid_identity_file(dir.path(), "pq-identity.txt");
        let pq_identity = identity_from_file(&pq_identity_file);
        let classic_identity_file = dir.path().join("classic-identity.txt");
        write_identity_file(&classic_identity_file, TEST_IDENTITY);
        let classic = fixture_identity().to_public();
        let classic_string = fixture_recipient_string();

        let cases = [
            // (metadata, ciphertext recipient, identity file)
            (hybrid.clone(), classic.clone(), &classic_identity_file),
            (
                classic_string.clone(),
                pq_identity.to_public(),
                &pq_identity_file,
            ),
        ];
        for (n, (metadata, encrypted_to, identity_file)) in cases.into_iter().enumerate() {
            // Inline: a value encrypted to the other kind.
            let mut doc = seclusor_core::SecretsFile::new("demo");
            doc.projects[0].credentials.insert(
                "OLD".to_string(),
                seclusor_core::Credential::with_value(
                    "secret",
                    &seclusor_crypto::encrypt_inline_value(
                        b"old",
                        std::slice::from_ref(&encrypted_to),
                    )
                    .expect("encrypt"),
                ),
            );
            doc.establish_recipients(vec![metadata.clone()])
                .expect("establish");
            let inline = dir.path().join(format!("inline-{n}.json"));
            std::fs::write(&inline, serde_json::to_vec_pretty(&doc).expect("json")).expect("write");
            let before = std::fs::read(&inline).expect("read");
            let err = secrets(&[
                "set",
                "--file",
                path(&inline),
                "--key",
                "NEW",
                "--value",
                "v",
                "--identity-file",
                path(identity_file),
            ])
            .expect_err("kind mismatch refused");
            assert!(err.to_string().contains("stanza count mismatch"), "{err}");
            assert_eq!(std::fs::read(&inline).expect("read"), before);

            // Bundle: interior metadata of one kind, bundle encrypted to the other.
            let mut interior = seclusor_core::SecretsFile::new("demo");
            interior.projects[0].credentials.insert(
                "OLD".to_string(),
                seclusor_core::Credential::with_value("secret", "old"),
            );
            interior
                .establish_recipients(vec![metadata])
                .expect("establish");
            let bundle = dir.path().join(format!("bundle-{n}.age"));
            std::fs::write(
                &bundle,
                seclusor_codec::encrypt_bundle(&interior, std::slice::from_ref(&encrypted_to))
                    .expect("bundle"),
            )
            .expect("write");
            let before = std::fs::read(&bundle).expect("read");
            let err = secrets(&[
                "set",
                "--file",
                path(&bundle),
                "--key",
                "NEW",
                "--value",
                "v",
                "--identity-file",
                path(identity_file),
            ])
            .expect_err("kind mismatch refused");
            assert!(err.to_string().contains("stanza count mismatch"), "{err}");
            assert_eq!(std::fs::read(&bundle).expect("read"), before);
        }
    }

    #[test]
    fn mixed_kind_targets_are_refused_before_unlocking() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (_, hybrid) = hybrid_identity_file(dir.path(), "pq-identity.txt");
        let (inline, _) = write_inline_encrypted_file(dir.path());
        let before = std::fs::read(&inline).expect("read inline");
        let identity = dir.path().join("missing-identity.txt");
        let classic = fixture_recipient_string();
        let result = secrets(&[
            "rekey",
            "--file",
            path(&inline),
            "--recipient",
            &classic,
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&identity),
        ]);
        let err = result.expect_err("mixed targets");
        assert!(err.to_string().contains("mix classic and hybrid"), "{err}");
        assert_eq!(std::fs::read(&inline).expect("read inline"), before);
    }
}
