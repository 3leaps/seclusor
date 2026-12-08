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

    fn hybrid_recipient() -> String {
        seclusor_crypto::Identity::generate(seclusor_crypto::RecipientKind::Hybrid)
            .to_public()
            .to_string()
    }

    fn secrets(args: &[&str]) -> CliResult<()> {
        let cli = Cli::try_parse_from(["seclusor", "secrets"].iter().chain(args))
            .expect("parse secrets command");
        let TopLevelCommand::Secrets(command) = cli.command else {
            unreachable!("secrets command")
        };
        handle_secrets_command(command.command, command.allow_recipient_mismatch)
    }

    fn path(p: &Path) -> &str {
        p.to_str().expect("utf-8 temp path")
    }

    /// The refusal names the hybrid key although the identity file does not
    /// exist, so it happened before any identity was read or unlocked.
    fn assert_hybrid_refusal(result: CliResult<()>) {
        let err = result.expect_err("hybrid document target");
        assert!(err.to_string().contains("hybrid post-quantum key"), "{err}");
    }

    /// An inline document whose values are encrypted to the classic fixture key
    /// and whose `recipients` metadata names a hybrid key.
    fn inline_with_hybrid_metadata(dir: &Path) -> std::path::PathBuf {
        let (inline, _) = write_inline_encrypted_file(dir);
        let mut doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&inline).expect("read inline")).expect("json");
        doc["recipients"] = serde_json::json!([hybrid_recipient()]);
        std::fs::write(&inline, serde_json::to_vec(&doc).expect("json")).expect("write inline");
        inline
    }

    #[test]
    fn rekey_refuses_hybrid_targets_before_reading_the_document() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("missing.json");
        let identity = dir.path().join("missing-identity.txt");
        assert_hybrid_refusal(secrets(&[
            "rekey",
            "--file",
            path(&missing),
            "--recipient",
            &hybrid_recipient(),
            "--identity-file",
            path(&identity),
        ]));
        assert!(!missing.exists());
    }

    #[test]
    fn convert_refuses_hybrid_targets_before_unlocking() {
        let dir = tempfile::tempdir().expect("temp dir");
        let input = dir.path().join("corrupt.age");
        std::fs::write(&input, b"not a bundle").expect("write input");
        let output = dir.path().join("out.json");
        let identity = dir.path().join("missing-identity.txt");
        let var = "SECLUSOR_TEST_CONVERT_HYBRID_TARGET";
        std::env::set_var(var, hybrid_recipient());
        let result = secrets(&[
            "convert",
            "--input",
            path(&input),
            "--output",
            path(&output),
            "--from",
            "bundle",
            "--to",
            "inline",
            "--recipient-env-var",
            var,
            "--identity-file",
            path(&identity),
        ]);
        std::env::remove_var(var);
        assert_hybrid_refusal(result);
        assert!(!output.exists());
    }

    #[test]
    fn inline_encrypt_refuses_hybrid_targets() {
        let dir = tempfile::tempdir().expect("temp dir");
        let input = dir.path().join("plain.json");
        write_fixture_secrets(&input, &fixture_secrets());
        let output = dir.path().join("out.json");
        assert_hybrid_refusal(secrets(&[
            "inline",
            "encrypt",
            "--input",
            path(&input),
            "--output",
            path(&output),
            "--recipient",
            &hybrid_recipient(),
        ]));
        assert!(!output.exists());
    }

    #[test]
    fn inline_writes_refuse_hybrid_metadata_before_unlocking() {
        let dir = tempfile::tempdir().expect("temp dir");
        let inline = inline_with_hybrid_metadata(dir.path());
        let before = std::fs::read(&inline).expect("read inline");
        let identity = dir.path().join("missing-identity.txt");
        assert_hybrid_refusal(secrets(&[
            "set",
            "--file",
            path(&inline),
            "--key",
            "NEW_KEY",
            "--value",
            "v",
            "--identity-file",
            path(&identity),
        ]));
        let dotenv = dir.path().join("in.env");
        std::fs::write(&dotenv, "NEW_KEY=v\n").expect("write dotenv");
        assert_hybrid_refusal(secrets(&[
            "import-env",
            "--file",
            path(&inline),
            "--dotenv-file",
            path(&dotenv),
            "--identity-file",
            path(&identity),
        ]));
        assert_eq!(std::fs::read(&inline).expect("read inline"), before);
    }

    #[test]
    fn writes_refuse_explicit_hybrid_targets_before_unlocking() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (inline, _) = write_inline_encrypted_file(dir.path());
        let identity = dir.path().join("missing-identity.txt");
        let hybrid = hybrid_recipient();
        assert_hybrid_refusal(secrets(&[
            "set",
            "--file",
            path(&inline),
            "--key",
            "NEW_KEY",
            "--value",
            "v",
            "--recipient",
            &hybrid,
            "--identity-file",
            path(&identity),
        ]));

        let bundle = dir.path().join("doc.age");
        let plain = dir.path().join("plain.json");
        write_fixture_secrets(&plain, &fixture_secrets());
        secrets(&[
            "bundle",
            "encrypt",
            "--input",
            path(&plain),
            "--output",
            path(&bundle),
            "--recipient",
            &fixture_recipient_string(),
        ])
        .expect("classic bundle");
        let before = std::fs::read(&bundle).expect("read bundle");
        for command in [
            &["set", "--key", "NEW_KEY", "--value", "v"][..],
            &["unset", "--key", "API_KEY"][..],
            &["set", "--key", "API_KEY", "--description", "d"][..],
        ] {
            let mut args = command.to_vec();
            args.extend([
                "--file",
                path(&bundle),
                "--recipient",
                &hybrid,
                "--identity-file",
                path(&identity),
            ]);
            assert_hybrid_refusal(secrets(&args));
        }
        let dotenv = dir.path().join("in.env");
        std::fs::write(&dotenv, "NEW_KEY=v\n").expect("write dotenv");
        for file in [&bundle, &inline] {
            assert_hybrid_refusal(secrets(&[
                "import-env",
                "--file",
                path(file),
                "--dotenv-file",
                path(&dotenv),
                "--recipient",
                &hybrid,
                "--identity-file",
                path(&identity),
            ]));
        }
        assert_eq!(std::fs::read(&bundle).expect("read bundle"), before);

        let out = dir.path().join("hybrid.age");
        assert_hybrid_refusal(secrets(&[
            "bundle",
            "encrypt",
            "--input",
            path(&plain),
            "--output",
            path(&out),
            "--recipient",
            &hybrid,
        ]));
        assert!(!out.exists());
    }
}
