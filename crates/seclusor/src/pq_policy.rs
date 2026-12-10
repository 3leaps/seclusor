//! Post-quantum recipient policy for the recipients a command encrypts to.
//!
//! Encrypting to a classic (X25519-only) recipient is allowed with one
//! warning on stderr per command. `--require-pq` or `SECLUSOR_REQUIRE_PQ=1`
//! makes it a refusal, checked when the targets are resolved, before anything
//! is written. Decryption is never affected. `AGE_PQC_REQUIRED` and
//! `AGE_PQC_WARNINGS` (settings of the `rage` tool) are not read.

use std::ffi::{OsStr, OsString};
use std::sync::atomic::{AtomicBool, Ordering};

use seclusor_crypto::StanzaCensus;
use seclusor_keyring::{Recipient, RecipientKind};

use crate::error::{CliError, CliResult};

pub(crate) const REQUIRE_PQ_ENV: &str = "SECLUSOR_REQUIRE_PQ";
pub(crate) const PQ_WARNINGS_ENV: &str = "SECLUSOR_PQ_WARNINGS";
/// The one `SECLUSOR_PQ_WARNINGS` value that silences the classic-recipient
/// warning.
pub(crate) const SILENCE_CLASSIC_WARNING: &str = "SILENCE_I_KNOW_CLASSIC_IS_NOT_POST_QUANTUM";

static REQUIRE_PQ_FLAG: AtomicBool = AtomicBool::new(false);
static WARNED: AtomicBool = AtomicBool::new(false);

/// A policy environment variable. In-process unit tests do not read the
/// ambient environment; the CLI tests set it on the spawned binary.
fn policy_env(name: &str) -> Option<OsString> {
    if cfg!(test) {
        None
    } else {
        std::env::var_os(name)
    }
}

/// Record `--require-pq` for this process.
pub(crate) fn set_require_pq_flag(required: bool) {
    REQUIRE_PQ_FLAG.store(required, Ordering::SeqCst);
}

/// Whether post-quantum recipients are required: the flag, else
/// `SECLUSOR_REQUIRE_PQ` (`1` requires, `0` or empty does not, anything else
/// is an error).
pub(crate) fn require_pq() -> CliResult<bool> {
    require_pq_from(
        REQUIRE_PQ_FLAG.load(Ordering::SeqCst),
        policy_env(REQUIRE_PQ_ENV),
    )
}

fn require_pq_from(flag: bool, env: Option<OsString>) -> CliResult<bool> {
    if flag {
        return Ok(true);
    }
    match env.as_deref().map(OsStr::to_str) {
        None | Some(Some("" | "0")) => Ok(false),
        Some(Some("1")) => Ok(true),
        Some(_) => Err(CliError::Message(format!(
            "{REQUIRE_PQ_ENV} must be 1 or 0"
        ))),
    }
}

fn classic_warning_silenced(env: Option<&OsStr>) -> bool {
    env == Some(OsStr::new(SILENCE_CLASSIC_WARNING))
}

/// Apply the policy to the recipients a command is about to encrypt to.
pub(crate) fn check_encryption_targets<'a>(
    recipients: impl IntoIterator<Item = &'a Recipient>,
) -> CliResult<()> {
    check_classic_target_count(classic_count(recipients))
}

/// Refuse classic recipients when post-quantum recipients are required, with
/// no warning: an early check against part of a target set, which
/// [`check_encryption_targets`] checks in full once it is resolved.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn refuse_classic_targets_if_required<'a>(
    recipients: impl IntoIterator<Item = &'a Recipient>,
) -> CliResult<()> {
    let classic = classic_count(recipients);
    if classic > 0 && require_pq()? {
        return Err(classic_refusal(classic));
    }
    Ok(())
}

fn classic_count<'a>(recipients: impl IntoIterator<Item = &'a Recipient>) -> usize {
    recipients
        .into_iter()
        .filter(|recipient| matches!(recipient.kind(), RecipientKind::Classic))
        .count()
}

fn classic_refusal(classic: usize) -> CliError {
    CliError::Message(format!(
        "refusing to encrypt to {classic} classic (X25519) {}: post-quantum recipients are \
         required (--require-pq or {REQUIRE_PQ_ENV}=1); use hybrid (age1pq1...) recipients",
        plural(classic, "recipient", "recipients")
    ))
}

/// [`check_encryption_targets`] for recipients held as strings (document
/// metadata). Strings that do not parse are left to the document checks.
pub(crate) fn check_encryption_target_strings<S: AsRef<str>>(recipients: &[S]) -> CliResult<()> {
    let parsed: Vec<Recipient> = recipients
        .iter()
        .filter_map(|recipient| recipient.as_ref().parse().ok())
        .collect();
    check_encryption_targets(&parsed)
}

fn check_classic_target_count(classic: usize) -> CliResult<()> {
    if classic == 0 {
        return Ok(());
    }
    if require_pq()? {
        return Err(classic_refusal(classic));
    }
    if !classic_warning_silenced(policy_env(PQ_WARNINGS_ENV).as_deref())
        && !WARNED.swap(true, Ordering::SeqCst)
    {
        eprintln!(
            "warning: encrypting to {classic} classic (X25519) {}, which {} not \
             post-quantum; use hybrid (age1pq1...) recipients, or set {REQUIRE_PQ_ENV}=1 \
             to refuse classic recipients",
            plural(classic, "recipient", "recipients"),
            plural(classic, "is", "are"),
        );
    }
    Ok(())
}

/// Describe classic stanzas in an existing file's header, or `None` when it
/// has none.
pub(crate) fn classic_drift(census: StanzaCensus) -> Option<String> {
    match (census.classic, census.hybrid) {
        (0, _) => None,
        (classic, 0) => Some(format!(
            "{classic} classic (X25519) recipient {}, not post-quantum",
            plural(classic, "stanza", "stanzas")
        )),
        (classic, hybrid) => Some(format!(
            "mixed recipients ({classic} classic, {hybrid} hybrid), not post-quantum"
        )),
    }
}

/// Describe inline encrypted values that carry classic stanzas, of which
/// `mixed_values` also carry hybrid stanzas, or `None` when there are none.
pub(crate) fn classic_inline_drift(classic_values: usize, mixed_values: usize) -> Option<String> {
    (classic_values > 0).then(|| {
        let mixed = if mixed_values > 0 {
            format!(" ({mixed_values} mixed with hybrid)")
        } else {
            String::new()
        };
        format!(
            "classic (X25519) recipient stanzas in {classic_values} encrypted {}{mixed}, \
             not post-quantum",
            plural(classic_values, "value", "values")
        )
    })
}

/// Report drift for a file a read-only command checked: a note on stderr, or
/// an error when post-quantum recipients are required.
pub(crate) fn report_drift(subject: &str, drift: Option<String>) -> CliResult<()> {
    let Some(drift) = drift else {
        return Ok(());
    };
    if require_pq()? {
        return Err(CliError::Message(format!(
            "{subject} has {drift}; post-quantum recipients are required \
             (--require-pq or {REQUIRE_PQ_ENV}=1)"
        )));
    }
    eprintln!("note: {subject} has {drift}; rekey to hybrid (age1pq1...) recipients");
    Ok(())
}

/// Describe classic recipients in document metadata, or `None` when there are
/// none.
pub(crate) fn classic_metadata_drift<S: AsRef<str>>(recipients: &[S]) -> Option<String> {
    let parsed: Vec<Recipient> = recipients
        .iter()
        .filter_map(|recipient| recipient.as_ref().parse().ok())
        .collect();
    let classic = parsed
        .iter()
        .filter(|recipient| matches!(recipient.kind(), RecipientKind::Classic))
        .count();
    (classic > 0).then(|| {
        format!(
            "{classic} classic (X25519) {}, not post-quantum",
            plural(classic, "recipient", "recipients")
        )
    })
}

fn plural(count: usize, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 {
        one
    } else {
        many
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_pq_flag_wins_over_the_environment() {
        assert!(require_pq_from(true, None).unwrap());
        assert!(require_pq_from(true, Some("0".into())).unwrap());
        assert!(require_pq_from(true, Some("garbage".into())).unwrap());
    }

    #[test]
    fn require_pq_environment_accepts_only_one_or_zero() {
        assert!(!require_pq_from(false, None).unwrap());
        assert!(!require_pq_from(false, Some("".into())).unwrap());
        assert!(!require_pq_from(false, Some("0".into())).unwrap());
        assert!(require_pq_from(false, Some("1".into())).unwrap());
        for other in ["true", "yes", "YES", " 1", "1 ", "2"] {
            assert!(
                require_pq_from(false, Some(other.into())).is_err(),
                "{other:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn require_pq_environment_refuses_non_unicode() {
        use std::os::unix::ffi::OsStringExt;
        assert!(require_pq_from(false, Some(OsString::from_vec(vec![0x31, 0xff]))).is_err());
    }

    #[test]
    fn only_the_exact_token_silences_the_classic_warning() {
        assert!(classic_warning_silenced(Some(OsStr::new(
            SILENCE_CLASSIC_WARNING
        ))));
        for other in [
            "",
            "silence",
            "SILENCE",
            "1",
            "SILENCE_I_KNOW_ITS_NOT_SAFE",
            "silence_i_know_classic_is_not_post_quantum",
        ] {
            assert!(
                !classic_warning_silenced(Some(OsStr::new(other))),
                "{other:?}"
            );
        }
        assert!(!classic_warning_silenced(None));
    }

    #[test]
    fn drift_describes_classic_and_mixed_headers() {
        let census = |classic, hybrid| StanzaCensus {
            classic,
            hybrid,
            ..StanzaCensus::default()
        };
        assert_eq!(classic_drift(census(0, 3)), None);
        assert_eq!(
            classic_drift(census(1, 0)).as_deref(),
            Some("1 classic (X25519) recipient stanza, not post-quantum")
        );
        assert_eq!(
            classic_drift(census(2, 1)).as_deref(),
            Some("mixed recipients (2 classic, 1 hybrid), not post-quantum")
        );
    }

    #[test]
    fn inline_drift_counts_values_and_names_mixed_ones() {
        assert_eq!(classic_inline_drift(0, 0), None);
        assert_eq!(
            classic_inline_drift(1, 0).as_deref(),
            Some("classic (X25519) recipient stanzas in 1 encrypted value, not post-quantum")
        );
        assert_eq!(
            classic_inline_drift(3, 1).as_deref(),
            Some(
                "classic (X25519) recipient stanzas in 3 encrypted values (1 mixed with \
                 hybrid), not post-quantum"
            )
        );
    }
}
