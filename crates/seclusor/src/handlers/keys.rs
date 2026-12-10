use std::path::{Path, PathBuf};

use seclusor_keyring::{
    check_identity_file_pathguard, find_identity_path_by_public_key, generate_identity_file,
    generate_identity_file_with_passphrase, identity_file_protection,
    prepare_identity_passphrase_change, IdentityFileProtection, KeyringError,
    MAX_PROTECTED_IDENTITY_FILE_BYTES,
};
use seclusor_sign::{encode_base64url, generate_signing_key_file};
use serde::Serialize;

use crate::atomic_write::atomic_write_private_ciphertext;
use crate::cli::{
    AgeSubcommand, IdentityChangePassphraseArgs, IdentityGenerateArgs, IdentitySubcommand,
    KeysSubcommand, SigningGenerateArgs, SigningSubcommand,
};
use crate::error::{CliError, CliResult};
use crate::handlers::blob::read_private_file_snapshot_for_in_place_rewrite;
use crate::resolve::{
    read_passphrase_channel, resolve_passphrase, resolve_recipients, PassphraseChannel,
    PassphraseLabels,
};

/// Printed on stderr before any mutation and again after a successful commit.
pub(crate) const CHANGE_PASSPHRASE_WARNING: &str =
    "warning: This changes protection on this file only. Existing copies remain usable with \
     their old passphrase and no recipient is revoked. For suspected identity compromise, \
     generate a new identity and rekey affected secrets.";

const CURRENT_PASSPHRASE_LABELS: PassphraseLabels = PassphraseLabels {
    prompt: "Current passphrase: ",
    enter_prompt: "Current passphrase: ",
    confirm_prompt: "Confirm current passphrase: ",
    confirm_failed: "failed to read current passphrase confirmation",
    mismatch: "current passphrases do not match",
    env_label: "current passphrase",
    file_not_utf8: "current passphrase file is not valid UTF-8",
    file_empty: "current passphrase file is empty",
    stdin_empty: "current passphrase from stdin is empty",
};

const NEW_PASSPHRASE_LABELS: PassphraseLabels = PassphraseLabels {
    prompt: "New passphrase: ",
    enter_prompt: "New passphrase: ",
    confirm_prompt: "Confirm new passphrase: ",
    confirm_failed: "failed to read new passphrase confirmation",
    mismatch: "new passphrases do not match",
    env_label: "new passphrase",
    file_not_utf8: "new passphrase file is not valid UTF-8",
    file_empty: "new passphrase file is empty",
    stdin_empty: "new passphrase from stdin is empty",
};

const CURRENT_NO_CONSOLE_MSG: &str =
    "identity file is passphrase-protected but no interactive terminal is available. \
     Provide --current-passphrase-env, --current-passphrase-file, or --current-passphrase-stdin.";

const NEW_NO_CONSOLE_MSG: &str =
    "no interactive terminal available for the new passphrase prompt. \
     Provide --new-passphrase-env, --new-passphrase-file, or --new-passphrase-stdin.";

pub(crate) fn handle_keys_command(command: KeysSubcommand) -> CliResult<()> {
    match command {
        KeysSubcommand::Age(age) => match age.command {
            AgeSubcommand::Identity(identity) => match identity.command {
                IdentitySubcommand::Generate(args) => handle_identity_generate(args),
                IdentitySubcommand::ChangePassphrase(args) => {
                    handle_identity_change_passphrase(args)
                }
            },
        },
        KeysSubcommand::Signing(signing) => match signing.command {
            SigningSubcommand::Generate(args) => handle_signing_generate(args),
        },
    }
}

pub(crate) fn handle_identity_generate(args: IdentityGenerateArgs) -> CliResult<()> {
    let kind = seclusor_crypto::RecipientKind::Classic;
    let passphrase = resolve_passphrase(&args.passphrase, true)?;
    let generated = match passphrase {
        Some(pp) => generate_identity_file_with_passphrase(&args.output, &pp, kind)?,
        None => generate_identity_file(&args.output, kind)?,
    };
    println!("{}", generated.recipient);
    Ok(())
}

#[derive(Debug, Serialize)]
struct PassphraseChangeTransition {
    from: &'static str,
    to: &'static str,
}

/// `--json` report: recipients and the transition only (no paths, no secrets).
#[derive(Debug, Serialize)]
struct PassphraseChangeReport {
    recipients: Vec<String>,
    transition: PassphraseChangeTransition,
    dry_run: bool,
    committed: bool,
}

fn current_passphrase_channel(
    args: &IdentityChangePassphraseArgs,
) -> Option<PassphraseChannel<'_>> {
    if args.current_passphrase_prompt {
        Some(PassphraseChannel::Prompt)
    } else if let Some(var) = &args.current_passphrase_env {
        Some(PassphraseChannel::Env(var))
    } else if let Some(path) = &args.current_passphrase_file {
        Some(PassphraseChannel::File(path))
    } else if args.current_passphrase_stdin {
        Some(PassphraseChannel::Stdin)
    } else {
        None
    }
}

fn new_passphrase_channel(args: &IdentityChangePassphraseArgs) -> PassphraseChannel<'_> {
    if let Some(var) = &args.new_passphrase_env {
        PassphraseChannel::Env(var)
    } else if let Some(path) = &args.new_passphrase_file {
        PassphraseChannel::File(path)
    } else if args.new_passphrase_stdin {
        PassphraseChannel::Stdin
    } else {
        // `--new-passphrase-prompt` or no channel: prompt (twice) on a console.
        PassphraseChannel::Prompt
    }
}

fn resolve_change_passphrase_target(args: &IdentityChangePassphraseArgs) -> CliResult<PathBuf> {
    match (&args.identity_file, &args.identity_public_key) {
        (Some(path), None) => Ok(path.clone()),
        (None, Some(public_key)) => Ok(find_identity_path_by_public_key(public_key)?),
        _ => Err(CliError::Message(
            "exactly one of --identity-file or --identity-public-key is required".to_string(),
        )),
    }
}

/// `keys age identity change-passphrase`: re-protect an identity file in place.
///
/// The keyring prepares and verifies the replacement in memory; this adapter
/// owns preflight, passphrase acquisition, `--dry-run`, and the commit through
/// the shared private-ciphertext writer using the snapshot taken before the
/// transform (compare-and-swap on bytes and file identity).
pub(crate) fn handle_identity_change_passphrase(
    args: IdentityChangePassphraseArgs,
) -> CliResult<()> {
    let _acl_warning_scope = seclusor_crypto::acl::warning_scope();
    let path = resolve_change_passphrase_target(&args)?;

    // Pathguard and access preflight run before any byte of the file is read.
    check_identity_file_pathguard(&path)?;
    seclusor_crypto::assert_identity_file_access(&path)?;
    let snapshot = read_private_file_snapshot_for_in_place_rewrite(
        &path,
        MAX_PROTECTED_IDENTITY_FILE_BYTES as u64,
    )?;
    bind_access_preflight_to_snapshot(&path, &snapshot)?;
    let from = identity_file_protection(&snapshot.bytes);

    let current_channel = current_passphrase_channel(&args);
    if from == IdentityFileProtection::Plaintext && current_channel.is_some() {
        return Err(KeyringError::CurrentPassphraseForPlaintextIdentity.into());
    }

    eprintln!("{CHANGE_PASSPHRASE_WARNING}");

    let current = match from {
        IdentityFileProtection::Plaintext => None,
        IdentityFileProtection::Protected => Some(read_passphrase_channel(
            current_channel.unwrap_or(PassphraseChannel::Prompt),
            &CURRENT_PASSPHRASE_LABELS,
            false,
            CURRENT_NO_CONSOLE_MSG,
        )?),
    };
    let new = read_passphrase_channel(
        new_passphrase_channel(&args),
        &NEW_PASSPHRASE_LABELS,
        true,
        NEW_NO_CONSOLE_MSG,
    )?;

    let prepared =
        prepare_identity_passphrase_change(&snapshot.bytes, &path, current.as_ref(), &new)?;
    drop(current);
    drop(new);

    // The public-key selector must name an identity actually held by the file;
    // the discovery header alone is never trusted.
    if let Some(public_key) = &args.identity_public_key {
        if !prepared.recipients.iter().any(|r| r == public_key) {
            return Err(KeyringError::IdentityPublicKeyMismatch { path }.into());
        }
    }

    let committed = if args.dry_run {
        eprintln!(
            "dry run: passphrase change verified for {}; nothing was written. \
             A later run can still be refused by a concurrent change to the file.",
            path.display()
        );
        false
    } else {
        commit_passphrase_change(&path, prepared.staged().as_bytes(), snapshot)?;
        eprintln!(
            "changed passphrase on {} ({} -> protected)",
            path.display(),
            from.as_str()
        );
        eprintln!("{CHANGE_PASSPHRASE_WARNING}");
        true
    };

    if args.json {
        let report = PassphraseChangeReport {
            recipients: prepared.recipients.clone(),
            transition: PassphraseChangeTransition {
                from: from.as_str(),
                to: IdentityFileProtection::Protected.as_str(),
            },
            dry_run: args.dry_run,
            committed,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for recipient in &prepared.recipients {
            println!("{recipient}");
        }
    }
    Ok(())
}

/// Re-establish the access preflight on the exact file the snapshot was read
/// from, through a descriptor rather than the path.
///
/// The path-based preflight runs before the snapshot open, so a replacement or
/// mode change in between would otherwise go unnoticed. Here a fresh no-follow
/// open must resolve to the snapshot's `(dev, ino)`; its mode must be exactly
/// `0600` and its owner the current user. The commit-time compare-and-swap then
/// re-checks `(dev, ino, mode)` against the same snapshot, so these guarantees
/// hold through the replace. Windows keeps the `identity generate` contract
/// (no mode or owner enforcement).
fn bind_access_preflight_to_snapshot(
    path: &Path,
    snapshot: &crate::atomic_write::PrivateCiphertextPriorSnapshot,
) -> CliResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let (dev, ino, snapshot_mode) = snapshot.identity;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if meta.dev() != dev || meta.ino() != ino {
            return Err(CliError::ConcurrentModification {
                path: path.display().to_string(),
            });
        }
        for mode in [snapshot_mode, meta.mode() & 0o777] {
            if mode != 0o600 {
                return Err(
                    seclusor_crypto::CryptoError::InsecureIdentityFilePermissions { actual: mode }
                        .into(),
                );
            }
        }
        // SAFETY: getuid has no preconditions and cannot fail.
        let current_uid = unsafe { libc::getuid() };
        if meta.uid() != current_uid {
            return Err(
                seclusor_crypto::CryptoError::IdentityFileNotOwnedByCurrentUser {
                    file_uid: meta.uid(),
                    current_uid,
                }
                .into(),
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, snapshot);
    }
    Ok(())
}

/// Commit through the shared private-ciphertext writer and report the
/// three-state outcome: committed (`Ok`), renamed but durability uncertain
/// (`PostCommitFailure`), or not committed (any other error).
fn commit_passphrase_change(
    path: &Path,
    staged: &[u8],
    snapshot: crate::atomic_write::PrivateCiphertextPriorSnapshot,
) -> CliResult<()> {
    atomic_write_private_ciphertext(path, staged, Some(snapshot)).inspect_err(|err| {
        eprintln!("{}", commit_failure_note(err, path));
    })
}

/// The stderr note for a failed commit, by outcome class.
fn commit_failure_note(err: &CliError, path: &Path) -> String {
    match err {
        CliError::PostCommitFailure { .. } => format!(
            "error: the new identity file may already have committed at {}; \
             verify which passphrase opens it before retrying",
            path.display()
        ),
        // The commit could not confirm the target still matches what was read:
        // it may have been changed, replaced, linked or removed, or another
        // writer may hold its lock (the file itself is then unchanged). This
        // command wrote nothing there either way.
        CliError::ConcurrentModification { .. } => format!(
            "error: passphrase change was not committed; {} may have changed or been \
             locked by another writer after it was read, and was not overwritten",
            path.display()
        ),
        _ => format!(
            "error: passphrase change was not committed; this command did not modify {}",
            path.display()
        ),
    }
}

pub(crate) fn handle_signing_generate(args: SigningGenerateArgs) -> CliResult<()> {
    let recipients = resolve_recipients(&args.recipients)?;
    let generated = generate_signing_key_file(&args.output, &recipients)?;
    println!("public_key={}", encode_base64url(&generated.public_key));
    println!(
        "key_fingerprint={}",
        encode_base64url(&generated.key_fingerprint)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use crate::cli::*;

    #[test]
    fn identity_generate_writes_identity_file_outside_repo_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        let output = dir.path().join("identity.txt");

        handle_identity_generate(IdentityGenerateArgs {
            output: output.clone(),
            passphrase: PassphraseArgs::default(),
        })
        .expect("generate identity");

        assert!(output.exists());
        let contents = fs::read_to_string(output).expect("read identity file");
        assert!(contents.contains("AGE-SECRET-KEY-"));
        assert!(contents.contains("# public key:"));
    }

    #[test]
    fn signing_generate_writes_protected_key_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let output = dir.path().join("signing.key.age");
        let identity = seclusor_crypto::Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let recipient = identity.to_public();

        handle_signing_generate(SigningGenerateArgs {
            output: output.clone(),
            recipients: RecipientArgs {
                recipients: vec![recipient.to_string()],
                recipient_files: vec![],
                recipient_env_var: None,
            },
        })
        .expect("generate signing key");

        assert!(output.exists());
        let key = seclusor_sign::load_signing_key_file(&output, &[identity]).expect("load key");
        let public_key = seclusor_crypto::signing_public_key_to_bytes(
            &seclusor_crypto::signing_public_key(&key),
        );
        assert_eq!(public_key.len(), seclusor_crypto::SIGNING_PUBLIC_KEY_LEN);
    }

    // ---- keys age identity change-passphrase ----

    const SECRET_PREFIX: &str = "AGE-SECRET-KEY-";

    fn write_private(path: &Path, contents: &[u8]) {
        #[cfg(unix)]
        {
            use std::io::Write as _;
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

    fn pass_file(dir: &Path, name: &str, value: &str) -> PathBuf {
        let path = dir.join(name);
        write_private(&path, format!("{value}\n").as_bytes());
        path
    }

    fn change_args(identity: &Path) -> IdentityChangePassphraseArgs {
        IdentityChangePassphraseArgs {
            identity_file: Some(identity.to_path_buf()),
            identity_public_key: None,
            current_passphrase_prompt: false,
            current_passphrase_env: None,
            current_passphrase_file: None,
            current_passphrase_stdin: false,
            new_passphrase_prompt: false,
            new_passphrase_env: None,
            new_passphrase_file: None,
            new_passphrase_stdin: false,
            dry_run: false,
            json: false,
        }
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn assert_no_leak(err: &CliError, needles: &[&str]) {
        let rendered = format!("{err} {err:?}");
        for needle in needles {
            assert!(!rendered.contains(needle), "error leaked {needle:?}");
        }
        assert!(!rendered.contains(SECRET_PREFIX), "error leaked secret key");
    }

    /// Plaintext identity in `<dir>/id/identity.txt`; passphrase files live
    /// in `<dir>` so the identity directory listing shows only the target.
    fn plaintext_fixture(dir: &Path) -> (PathBuf, seclusor_crypto::Identity) {
        let id_dir = dir.join("id");
        fs::create_dir(&id_dir).expect("id dir");
        let identity = seclusor_crypto::Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let path = id_dir.join("identity.txt");
        write_private(
            &path,
            format!(
                "# public key: {}\n{}\n",
                identity.to_public(),
                seclusor_crypto::identity_to_string(&identity)
            )
            .as_bytes(),
        );
        (path, identity)
    }

    #[test]
    fn change_passphrase_protected_to_protected_keeps_identity_and_revokes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let id_dir = dir.path().join("id");
        fs::create_dir(&id_dir).expect("id dir");
        let path = id_dir.join("identity.txt");
        let old = secrecy::SecretString::from("old-pass-mike");
        let generated = generate_identity_file_with_passphrase(
            &path,
            &old,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate");
        let retained = fs::read(&path).expect("retain copy");
        let recipient: seclusor_crypto::Recipient = generated.recipient.parse().expect("recipient");
        let ciphertext = seclusor_crypto::encrypt(b"payload", &[recipient]).expect("encrypt");

        let mut args = change_args(&path);
        args.current_passphrase_file = Some(pass_file(dir.path(), "cur", "old-pass-mike"));
        args.new_passphrase_file = Some(pass_file(dir.path(), "new", "new-pass-november"));
        handle_identity_change_passphrase(args).expect("change passphrase");

        assert_eq!(
            dir_names(&id_dir),
            vec!["identity.txt"],
            "no temp or backup left"
        );
        let new = secrecy::SecretString::from("new-pass-november");
        let identities =
            seclusor_keyring::load_identity_file_with_passphrase(&path, &new).expect("new opens");
        assert_eq!(
            seclusor_crypto::decrypt(&ciphertext, &identities).expect("existing ciphertext"),
            b"payload"
        );
        assert!(seclusor_keyring::load_identity_file_with_passphrase(&path, &old).is_err());
        let rewritten = fs::read_to_string(&path).unwrap();
        for needle in [SECRET_PREFIX, "old-pass-mike", "new-pass-november"] {
            assert!(
                !rewritten.contains(needle),
                "rewritten file contains {needle:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // A retained copy of the original still opens with the old passphrase.
        let copy = id_dir.join("retained.txt");
        write_private(&copy, &retained);
        seclusor_keyring::load_identity_file_with_passphrase(&copy, &old)
            .expect("retained copy still opens with the old passphrase");
    }

    #[test]
    fn change_passphrase_plaintext_to_protected_and_dry_run() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, identity) = plaintext_fixture(dir.path());
        let original = fs::read(&path).unwrap();
        let new_file = pass_file(dir.path(), "new", "new-pass-oscar");

        let mut dry = change_args(&path);
        dry.new_passphrase_file = Some(new_file.clone());
        dry.dry_run = true;
        handle_identity_change_passphrase(dry).expect("dry run");
        assert_eq!(fs::read(&path).unwrap(), original, "dry run writes nothing");
        assert_eq!(dir_names(path.parent().unwrap()), vec!["identity.txt"]);

        let mut args = change_args(&path);
        args.new_passphrase_file = Some(new_file);
        handle_identity_change_passphrase(args).expect("plaintext -> protected");

        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("-----BEGIN AGE ENCRYPTED FILE-----"));
        assert!(!contents.contains(SECRET_PREFIX));
        assert_eq!(dir_names(path.parent().unwrap()), vec!["identity.txt"]);
        let loaded = seclusor_keyring::load_identity_file_with_passphrase(
            &path,
            &secrecy::SecretString::from("new-pass-oscar"),
        )
        .expect("protected load");
        assert_eq!(
            loaded[0].to_public().to_string(),
            identity.to_public().to_string()
        );
    }

    #[test]
    fn change_passphrase_refusals_leave_original_byte_identical() {
        let dir = tempfile::tempdir().expect("temp dir");
        let id_dir = dir.path().join("id");
        fs::create_dir(&id_dir).expect("id dir");
        let path = id_dir.join("identity.txt");
        generate_identity_file_with_passphrase(
            &path,
            &secrecy::SecretString::from("right-pass-papa"),
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate");
        let original = fs::read(&path).unwrap();
        let right = pass_file(dir.path(), "right", "right-pass-papa");
        let wrong = pass_file(dir.path(), "wrong", "wrong-pass-quebec");
        let newp = pass_file(dir.path(), "newp", "new-pass-romeo");
        let blank = dir.path().join("blank");
        write_private(&blank, b"\n");

        let cases: Vec<(&str, Option<PathBuf>, Option<PathBuf>)> = vec![
            ("wrong current", Some(wrong.clone()), Some(newp.clone())),
            (
                "new equals current",
                Some(right.clone()),
                Some(right.clone()),
            ),
            ("empty new", Some(right.clone()), Some(blank.clone())),
        ];
        for (label, current, new) in cases {
            let mut args = change_args(&path);
            args.current_passphrase_file = current;
            args.new_passphrase_file = new;
            let err = handle_identity_change_passphrase(args).expect_err(label);
            assert_no_leak(&err, &["right-pass", "wrong-pass", "new-pass"]);
            assert_eq!(
                fs::read(&path).unwrap(),
                original,
                "{label}: original changed"
            );
            assert_eq!(
                dir_names(&id_dir),
                vec!["identity.txt"],
                "{label}: stray file"
            );
        }

        // A plaintext file given a current-passphrase channel is refused.
        let plain_dir = tempfile::tempdir().expect("temp dir");
        let (plain, _) = plaintext_fixture(plain_dir.path());
        let plain_original = fs::read(&plain).unwrap();
        let mut args = change_args(&plain);
        args.current_passphrase_file = Some(right.clone());
        args.new_passphrase_file = Some(newp.clone());
        let err = handle_identity_change_passphrase(args).expect_err("plaintext + current");
        assert!(matches!(
            err,
            CliError::Keyring(KeyringError::CurrentPassphraseForPlaintextIdentity)
        ));
        assert_eq!(fs::read(&plain).unwrap(), plain_original);

        // Oversized input is refused before any passphrase is read.
        let big = id_dir.join("big.txt");
        write_private(&big, &vec![b'#'; MAX_PROTECTED_IDENTITY_FILE_BYTES + 1]);
        let mut args = change_args(&big);
        args.new_passphrase_file = Some(newp.clone());
        handle_identity_change_passphrase(args).expect_err("oversized");
        assert_eq!(
            fs::metadata(&big).unwrap().len() as usize,
            MAX_PROTECTED_IDENTITY_FILE_BYTES + 1
        );
        fs::remove_file(&big).unwrap();

        // Mislabeled header: the comment names a key the file does not hold.
        let other = seclusor_crypto::Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let owned = seclusor_crypto::Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let mislabeled = id_dir.join("mislabeled.txt");
        let mislabeled_bytes = format!(
            "# public key: {}\n{}\n",
            other.to_public(),
            seclusor_crypto::identity_to_string(&owned)
        );
        write_private(&mislabeled, mislabeled_bytes.as_bytes());
        let mut args = change_args(&mislabeled);
        args.new_passphrase_file = Some(newp.clone());
        let err = handle_identity_change_passphrase(args).expect_err("mislabeled");
        assert!(matches!(
            err,
            CliError::Keyring(KeyringError::IdentityPublicKeyMismatch { .. })
        ));
        assert_eq!(fs::read(&mislabeled).unwrap(), mislabeled_bytes.as_bytes());
        fs::remove_file(&mislabeled).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Bad mode.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            let mut args = change_args(&path);
            args.current_passphrase_file = Some(right.clone());
            args.new_passphrase_file = Some(newp.clone());
            handle_identity_change_passphrase(args).expect_err("bad mode");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(fs::read(&path).unwrap(), original);

            // Hardlinked target.
            let link = id_dir.join("hardlink.txt");
            fs::hard_link(&path, &link).unwrap();
            let mut args = change_args(&path);
            args.current_passphrase_file = Some(right.clone());
            args.new_passphrase_file = Some(newp.clone());
            let err = handle_identity_change_passphrase(args).expect_err("hardlink");
            assert!(err.to_string().contains("hardlinked"), "{err}");
            fs::remove_file(&link).unwrap();
            assert_eq!(fs::read(&path).unwrap(), original);

            // Symlinked target.
            let sym = id_dir.join("symlink.txt");
            std::os::unix::fs::symlink(&path, &sym).unwrap();
            let mut args = change_args(&sym);
            args.current_passphrase_file = Some(right.clone());
            args.new_passphrase_file = Some(newp.clone());
            handle_identity_change_passphrase(args).expect_err("symlink");
            fs::remove_file(&sym).unwrap();
            assert_eq!(fs::read(&path).unwrap(), original);
        }
        assert_eq!(dir_names(&id_dir), vec!["identity.txt"]);
    }

    #[test]
    fn change_passphrase_faults_follow_three_state_contract() {
        use crate::atomic_write::{inject_fault, AtomicFault};

        let dir = tempfile::tempdir().expect("temp dir");
        let (path, identity) = plaintext_fixture(dir.path());
        let original = fs::read(&path).unwrap();
        let newp = pass_file(dir.path(), "newp", "new-pass-sierra");

        for fault in [
            AtomicFault::BeforeWrite,
            AtomicFault::AfterWriteBeforeSync,
            AtomicFault::AfterSyncBeforeReplace,
            AtomicFault::ForceCasMismatch,
            AtomicFault::ReplaceFail,
        ] {
            let mut args = change_args(&path);
            args.new_passphrase_file = Some(newp.clone());
            inject_fault(Some(fault));
            let err = handle_identity_change_passphrase(args).expect_err("pre-commit fault");
            inject_fault(None);
            assert!(
                !matches!(err, CliError::PostCommitFailure { .. }),
                "{fault:?} must report not-committed"
            );
            let note = commit_failure_note(&err, &path);
            assert!(note.contains("not committed"), "{fault:?}: {note}");
            if fault == AtomicFault::ForceCasMismatch {
                assert!(
                    matches!(err, CliError::ConcurrentModification { .. }),
                    "{err}"
                );
            }
            assert_no_leak(&err, &["new-pass-sierra"]);
            assert_eq!(
                fs::read(&path).unwrap(),
                original,
                "{fault:?}: original changed"
            );
            assert_eq!(
                dir_names(path.parent().unwrap()),
                vec!["identity.txt"],
                "{fault:?}: temp left behind"
            );
        }

        #[cfg(unix)]
        {
            let mut args = change_args(&path);
            args.new_passphrase_file = Some(newp.clone());
            inject_fault(Some(AtomicFault::DirSyncFail));
            let err = handle_identity_change_passphrase(args).expect_err("post-commit fault");
            inject_fault(None);
            assert!(matches!(err, CliError::PostCommitFailure { .. }), "{err}");
            assert!(commit_failure_note(&err, &path).contains("may already have committed"));
            // Renamed: the protected file is in place and opens with the new passphrase.
            let loaded = seclusor_keyring::load_identity_file_with_passphrase(
                &path,
                &secrecy::SecretString::from("new-pass-sierra"),
            )
            .expect("committed file opens");
            assert_eq!(
                loaded[0].to_public().to_string(),
                identity.to_public().to_string()
            );
        }
        // The post-commit check above is Unix-only (no directory sync fault on Windows).
        #[cfg(not(unix))]
        let _ = &identity;
    }

    #[cfg(unix)]
    #[test]
    fn access_preflight_is_bound_to_the_snapshot_inode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let (path, _) = plaintext_fixture(dir.path());
        let snapshot = read_private_file_snapshot_for_in_place_rewrite(
            &path,
            MAX_PROTECTED_IDENTITY_FILE_BYTES as u64,
        )
        .expect("snapshot");
        bind_access_preflight_to_snapshot(&path, &snapshot).expect("unchanged file binds");

        // Mode change after the path preflight / snapshot is refused.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let err = bind_access_preflight_to_snapshot(&path, &snapshot).expect_err("0400");
        assert!(
            matches!(
                err,
                CliError::Crypto(
                    seclusor_crypto::CryptoError::InsecureIdentityFilePermissions { actual: 0o400 }
                )
            ),
            "{err}"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        // A snapshot taken while the mode was not 0600 is refused even if the
        // mode is restored afterwards.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let loose = read_private_file_snapshot_for_in_place_rewrite(
            &path,
            MAX_PROTECTED_IDENTITY_FILE_BYTES as u64,
        )
        .expect("snapshot");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        bind_access_preflight_to_snapshot(&path, &loose).expect_err("snapshot mode 0640");

        // Replacing the file at the path is refused.
        let staging = dir.path().join("swap.tmp");
        write_private(&staging, b"# replaced\n");
        fs::rename(&staging, &path).unwrap();
        let err = bind_access_preflight_to_snapshot(&path, &snapshot).expect_err("swap");
        assert!(
            matches!(err, CliError::ConcurrentModification { .. }),
            "{err}"
        );
    }

    #[test]
    fn change_passphrase_concurrent_modification_is_refused() {
        // A real concurrent replacement between snapshot and commit: swap the
        // file for different bytes at the same path, then commit the snapshot.
        let dir = tempfile::tempdir().expect("temp dir");
        let (path, _) = plaintext_fixture(dir.path());
        let snapshot = read_private_file_snapshot_for_in_place_rewrite(
            &path,
            MAX_PROTECTED_IDENTITY_FILE_BYTES as u64,
        )
        .expect("snapshot");
        let prepared = prepare_identity_passphrase_change(
            &snapshot.bytes,
            &path,
            None,
            &secrecy::SecretString::from("new-pass-tango"),
        )
        .expect("prepare");

        let other_dir = dir.path().join("other");
        fs::create_dir(&other_dir).expect("other dir");
        let (_, replacement) = plaintext_fixture(&other_dir);
        let swapped = format!(
            "# public key: {}\n{}\n",
            replacement.to_public(),
            seclusor_crypto::identity_to_string(&replacement)
        );
        let staging = dir.path().join("swap.tmp");
        write_private(&staging, swapped.as_bytes());
        fs::rename(&staging, &path).expect("swap");

        let err = commit_passphrase_change(&path, prepared.staged().as_bytes(), snapshot)
            .expect_err("CAS must refuse");
        assert!(
            matches!(err, CliError::ConcurrentModification { .. }),
            "{err}"
        );
        let note = commit_failure_note(&err, &path);
        assert!(note.contains("may have changed"), "{note}");
        assert!(note.contains("was not overwritten"), "{note}");
        assert!(!note.contains("unchanged"), "{note}");
        assert_eq!(fs::read_to_string(&path).unwrap(), swapped);
    }

    #[cfg(unix)]
    #[test]
    fn change_passphrase_lock_contention_note_does_not_claim_a_change() {
        // Another writer holding the exclusive lock also surfaces as
        // ConcurrentModification while the file is byte-identical; the note
        // must not assert that the file changed.
        use std::os::fd::AsRawFd;

        let dir = tempfile::tempdir().expect("temp dir");
        let (path, _) = plaintext_fixture(dir.path());
        let original = fs::read(&path).expect("read original");
        let snapshot = read_private_file_snapshot_for_in_place_rewrite(
            &path,
            MAX_PROTECTED_IDENTITY_FILE_BYTES as u64,
        )
        .expect("snapshot");
        let prepared = prepare_identity_passphrase_change(
            &snapshot.bytes,
            &path,
            None,
            &secrecy::SecretString::from("new-pass-uniform"),
        )
        .expect("prepare");

        let lock_file = fs::File::open(&path).expect("open for lock");
        // SAFETY: `lock_file` is a valid open file descriptor.
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "test must acquire exclusive flock");

        let err = commit_passphrase_change(&path, prepared.staged().as_bytes(), snapshot)
            .expect_err("a held lock must refuse the commit");
        assert!(
            matches!(err, CliError::ConcurrentModification { .. }),
            "{err}"
        );
        let note = commit_failure_note(&err, &path);
        assert!(note.contains("locked by another writer"), "{note}");
        assert!(note.contains("was not overwritten"), "{note}");
        assert!(!note.contains(" changed after"), "{note}");
        assert_eq!(fs::read(&path).expect("read after"), original);
        drop(lock_file);
    }
}
