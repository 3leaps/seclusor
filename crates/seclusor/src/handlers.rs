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

use crate::cli::{
    AssetsSubcommand, BundleSubcommand, InlineSubcommand, RecipientArgs, SecretsSubcommand,
};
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

/// Explicit target recipients of a command that encrypts a secrets document.
///
/// Exhaustive on purpose: a new subcommand must say whether it encrypts a
/// document.
fn document_target_args(command: &SecretsSubcommand) -> Option<&RecipientArgs> {
    match command {
        SecretsSubcommand::Init(args) => Some(&args.recipients),
        SecretsSubcommand::Set(args) => Some(&args.recipients),
        SecretsSubcommand::Unset(args) => Some(&args.recipients),
        SecretsSubcommand::ImportEnv(args) => Some(&args.recipients),
        SecretsSubcommand::Rekey(args) => Some(&args.recipients),
        SecretsSubcommand::Convert(args) => Some(&args.recipients),
        SecretsSubcommand::Bundle(args) => match &args.command {
            BundleSubcommand::Encrypt(args) => Some(&args.recipients),
            BundleSubcommand::Decrypt(_) => None,
        },
        SecretsSubcommand::Inline(args) => match &args.command {
            InlineSubcommand::Encrypt(args) => Some(&args.recipients),
            InlineSubcommand::Decrypt(_) => None,
        },
        SecretsSubcommand::Get(_)
        | SecretsSubcommand::List(_)
        | SecretsSubcommand::Validate(_)
        | SecretsSubcommand::ExportEnv(_)
        | SecretsSubcommand::Run(_)
        | SecretsSubcommand::Blob(_) => None,
    }
}

/// Refuse explicit document targets that documents do not support before the
/// command unlocks an identity or decrypts anything.
///
/// Only a mixed-kind set or an unsupported key kind is decided here; any other
/// resolution error is left to the command's own resolution, which reports it
/// in context. The codec and keyring check the final target set again.
fn preflight_document_targets(args: &RecipientArgs) -> CliResult<()> {
    if !encrypted_write::recipient_channels_present(args) {
        return Ok(());
    }
    match crate::resolve::resolve_recipients(args) {
        Ok(recipients) => {
            seclusor_core::validate::ensure_document_target_recipients(
                recipients.iter().map(ToString::to_string),
            )?;
            Ok(())
        }
        Err(err @ CliError::Crypto(seclusor_crypto::CryptoError::MixedRecipientKinds)) => Err(err),
        Err(_) => Ok(()),
    }
}

pub(crate) fn handle_secrets_command(
    command: SecretsSubcommand,
    allow_recipient_mismatch: bool,
) -> CliResult<()> {
    if let Some(args) = document_target_args(&command) {
        preflight_document_targets(args)?;
    }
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
    use crate::cli::*;
    use crate::test_support::*;
    use clap::Parser;

    fn hybrid_recipient() -> String {
        seclusor_crypto::Identity::generate(seclusor_crypto::RecipientKind::Hybrid)
            .to_public()
            .to_string()
    }

    fn targets(recipients: Vec<String>) -> RecipientArgs {
        RecipientArgs {
            recipients,
            recipient_files: vec![],
            recipient_env_var: None,
        }
    }

    #[test]
    fn document_commands_refuse_hybrid_targets_before_reading_anything() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("missing.json");
        // Neither the document nor any identity exists, so a refusal that
        // names the hybrid key happened before either was touched.
        let err = handle_secrets_command(
            SecretsSubcommand::Rekey(RekeyArgs {
                file: missing.clone(),
                output: None,
                write_recipients: None,
                recipients: targets(vec![hybrid_recipient()]),
                identities: IdentityArgs {
                    identity_files: vec![dir.path().join("missing-identity.txt")],
                    ..IdentityArgs::default()
                },
                passphrase: PassphraseArgs::default(),
            }),
            false,
        )
        .expect_err("hybrid rekey target");
        assert!(err.to_string().contains("hybrid post-quantum key"), "{err}");
        assert!(!missing.exists());
    }

    #[test]
    fn preflight_decides_only_kind_errors() {
        let classic = fixture_recipient_string();
        preflight_document_targets(&targets(vec![])).expect("no explicit channels");
        preflight_document_targets(&targets(vec![classic.clone()])).expect("classic");

        let err =
            preflight_document_targets(&targets(vec![hybrid_recipient()])).expect_err("hybrid");
        assert!(err.to_string().contains("hybrid post-quantum key"), "{err}");

        let err = preflight_document_targets(&targets(vec![classic, hybrid_recipient()]))
            .expect_err("mixed");
        assert!(matches!(
            err,
            CliError::Crypto(seclusor_crypto::CryptoError::MixedRecipientKinds)
        ));

        // Other resolution errors are left to the command.
        let dir = tempfile::tempdir().expect("temp dir");
        preflight_document_targets(&RecipientArgs {
            recipients: vec![],
            recipient_files: vec![dir.path().join("missing.txt")],
            recipient_env_var: None,
        })
        .expect("deferred");
    }

    #[test]
    fn only_document_encrypting_commands_are_preflighted() {
        let blob = SecretsSubcommand::Blob(BlobCommand {
            command: BlobSubcommand::Encrypt(BlobEncryptArgs::parse_from([
                "encrypt",
                "--input",
                "in.bin",
                "--output",
                "out.age",
                "--recipient",
                "age1example",
            ])),
        });
        assert!(document_target_args(&blob).is_none());
        let inline = SecretsSubcommand::Inline(InlineCommand {
            command: InlineSubcommand::Encrypt(InlineEncryptArgs::parse_from([
                "encrypt",
                "--input",
                "in.json",
                "--output",
                "out.json",
                "--recipient",
                "age1example",
            ])),
        });
        assert!(document_target_args(&inline).is_some());
    }
}
