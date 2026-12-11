use std::collections::{BTreeSet, HashSet};

use crate::constants::*;
use crate::error::SeclusorError;
use crate::model::{Credential, SecretsFile};

const MAX_CREDENTIAL_DESCRIPTION_LEN: usize = 128;
const MAX_DOCSTRING_DESCRIPTION_LEN: usize = 512;

/// Relationship between recorded document recipients and a proposed write set.
///
/// This is a transport-neutral predicate. Callers own policy and diagnostic
/// rendering; an absent recorded set is deliberately not treated as a match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientSetRelation {
    /// The two sets contain the same recipients.
    Match,
    /// The proposed write would add and/or remove recipients.
    Delta {
        /// Recipients present only in the proposed write set.
        added: Vec<String>,
        /// Recipients present only in the recorded document set.
        removed: Vec<String>,
    },
    /// The document has no recorded recipient set to compare.
    Indeterminate,
}

/// Compare recorded document recipients with a proposed write set.
///
/// Comparison uses set semantics and returns deterministic lexicographic
/// deltas. Recipient parsing and policy enforcement remain the caller's
/// responsibility.
pub fn compare_recipient_sets(
    document_recipients: Option<&[String]>,
    proposed_recipients: &[String],
) -> RecipientSetRelation {
    let Some(document_recipients) = document_recipients else {
        return RecipientSetRelation::Indeterminate;
    };

    let document: BTreeSet<&str> = document_recipients.iter().map(String::as_str).collect();
    let proposed: BTreeSet<&str> = proposed_recipients.iter().map(String::as_str).collect();

    let added: Vec<String> = proposed
        .difference(&document)
        .map(|recipient| (*recipient).to_owned())
        .collect();
    let removed: Vec<String> = document
        .difference(&proposed)
        .map(|recipient| (*recipient).to_owned())
        .collect();

    if added.is_empty() && removed.is_empty() {
        RecipientSetRelation::Match
    } else {
        RecipientSetRelation::Delta { added, removed }
    }
}

/// Check if a credential key matches the required pattern `^[A-Z_][A-Z0-9_]*$`.
pub fn is_valid_credential_key(key: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    let bytes = key.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Options for domain validation.
#[derive(Debug, Clone, Copy)]
struct ValidateOpts {
    /// When true and `recipients` is present, refuse direct plaintext credential
    /// values. This is the **JSON-at-rest** policy (inline/plaintext files and
    /// FFI JSON). Decrypted **bundle** working copies always hold plaintext
    /// values inside the outer age envelope — use [`validate_structure`] there.
    recipients_plaintext_policy: bool,
}

/// Full domain validation for secrets as stored or exchanged as **JSON at rest**
/// (inline/plaintext files, CLI plaintext writes, FFI JSON loads).
///
/// Includes the recipients ⇒ no-plaintext-value policy when metadata is present.
pub fn validate(sf: &SecretsFile) -> Vec<SeclusorError> {
    validate_with(
        sf,
        ValidateOpts {
            recipients_plaintext_policy: true,
        },
    )
}

/// Structural validation only (schema, recipients field shape, projects/keys).
///
/// Use for **decrypted bundle working copies** where credential values are
/// intentionally plaintext inside the outer age ciphertext.
pub fn validate_structure(sf: &SecretsFile) -> Vec<SeclusorError> {
    validate_with(
        sf,
        ValidateOpts {
            recipients_plaintext_policy: false,
        },
    )
}

/// Validate and return the first error, if any (JSON-at-rest policy).
pub fn validate_strict(sf: &SecretsFile) -> crate::error::Result<()> {
    first_error(validate(sf))
}

/// Structural-only strict validation (bundle working copies).
pub fn validate_structure_strict(sf: &SecretsFile) -> crate::error::Result<()> {
    first_error(validate_structure(sf))
}

fn first_error(errors: Vec<SeclusorError>) -> crate::error::Result<()> {
    if let Some(err) = errors.into_iter().next() {
        return Err(err);
    }
    Ok(())
}

fn validate_with(sf: &SecretsFile, opts: ValidateOpts) -> Vec<SeclusorError> {
    let mut errors = Vec::new();

    validate_schema_version(sf, &mut errors, opts);
    validate_projects(sf, &mut errors);

    errors
}

/// Normalize optional description input for storage.
///
/// Empty and whitespace-only values normalize to `None`. Non-empty values are trimmed.
pub fn normalize_description(input: Option<&str>) -> Option<String> {
    input
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

/// Validate a single-line credential description.
pub fn validate_credential_description(desc: &str) -> crate::error::Result<()> {
    if desc.chars().count() > MAX_CREDENTIAL_DESCRIPTION_LEN {
        return Err(SeclusorError::Validation(format!(
            "description must not exceed {MAX_CREDENTIAL_DESCRIPTION_LEN} characters"
        )));
    }

    if desc.chars().any(is_disallowed_credential_description_char) {
        return Err(SeclusorError::Validation(
            "description must be single-line and must not contain control characters or non-breaking spaces".to_string(),
        ));
    }

    Ok(())
}

/// Validate a file/project docstring description.
pub fn validate_docstring_description(desc: &str) -> crate::error::Result<()> {
    if desc.chars().count() > MAX_DOCSTRING_DESCRIPTION_LEN {
        return Err(SeclusorError::Validation(format!(
            "description must not exceed {MAX_DOCSTRING_DESCRIPTION_LEN} characters"
        )));
    }

    if desc.chars().any(is_disallowed_docstring_description_char) {
        return Err(SeclusorError::Validation(
            "description must not contain tabs, non-newline control characters, or non-breaking spaces".to_string(),
        ));
    }

    Ok(())
}

fn validate_schema_version(sf: &SecretsFile, errors: &mut Vec<SeclusorError>, opts: ValidateOpts) {
    if sf.schema_version.trim() != sf.schema_version {
        errors.push(SeclusorError::Validation(
            "schema_version must not contain leading/trailing whitespace".to_string(),
        ));
    } else if !is_supported_schema_version(&sf.schema_version) {
        errors.push(SeclusorError::Validation(format!(
            "unsupported schema_version {:?}",
            sf.schema_version
        )));
    }

    // recipients metadata requires schema v1.1.0 or v1.2.0 (rewrite-on-establish
    // invariant).
    if sf.recipients.is_some() && !schema_version_allows_recipients(&sf.schema_version) {
        errors.push(SeclusorError::Validation(format!(
            "recipients metadata requires schema_version \"{SCHEMA_VERSION_V1_1_0}\" or \
             \"{SCHEMA_VERSION_V1_2_0}\""
        )));
    }

    if let Some(recipients) = sf.recipients.as_ref() {
        let allow_hybrid = sf.schema_version == SCHEMA_VERSION_V1_2_0;
        validate_recipients_field(recipients, allow_hybrid, errors);
        // JSON-at-rest only: recipients ⇒ no direct plaintext credential values.
        // Decrypted bundle interiors intentionally hold plaintext values.
        if opts.recipients_plaintext_policy {
            validate_recipients_no_plaintext_values(sf, errors);
        }
    }

    if let Some(description) = sf.description.as_deref() {
        if let Err(err) = validate_docstring_description(description) {
            errors.push(SeclusorError::Validation(format!("description {}", err)));
        }
    }
}

/// When `recipients` is present, every credential `value` must be inline
/// ciphertext (`sec:age:v1:…`) or absent (ref-only). Never include the value body
/// in the error message.
fn validate_recipients_no_plaintext_values(sf: &SecretsFile, errors: &mut Vec<SeclusorError>) {
    for project in &sf.projects {
        for (key, cred) in &project.credentials {
            let Some(value) = cred.value.as_ref() else {
                continue;
            };
            if !value.starts_with(INLINE_CIPHERTEXT_PREFIX) {
                errors.push(SeclusorError::Validation(format!(
                    "project {:?} credential {:?} has a plaintext value while \
                     recipients metadata is present; encrypt values or remove \
                     recipients (document fails closed on read and write)",
                    project.project_slug, key
                )));
            }
        }
    }
}

/// Structural validation for the optional top-level `recipients` array.
///
/// Enforces sorted, unique, bounded, and pattern-matching age public keys of a
/// single kind. Hybrid keys are allowed only when `allow_hybrid` (schema
/// v1.2.0). Cryptographic parseability is enforced at encrypt time by
/// seclusor-crypto.
fn validate_recipients_field(
    recipients: &[String],
    allow_hybrid: bool,
    errors: &mut Vec<SeclusorError>,
) {
    if recipients.len() > MAX_RECIPIENTS {
        errors.push(SeclusorError::Validation(format!(
            "too many recipients ({}), maximum is {}",
            recipients.len(),
            MAX_RECIPIENTS
        )));
        return;
    }

    if recipients.is_empty() {
        errors.push(SeclusorError::Validation(
            "recipients must not be an empty array (omit the field instead)".to_string(),
        ));
        return;
    }

    let mut seen = HashSet::new();
    let mut prev: Option<&str> = None;
    for (index, recipient) in recipients.iter().enumerate() {
        if recipient.trim() != recipient.as_str() {
            errors.push(SeclusorError::Validation(format!(
                "recipients[{index}] must not contain leading/trailing whitespace"
            )));
        }
        if recipient.len() > MAX_RECIPIENT_LEN {
            errors.push(SeclusorError::Validation(format!(
                "recipients[{index}] exceeds maximum length of {MAX_RECIPIENT_LEN} \
                 characters (actual: {})",
                recipient.len()
            )));
        } else if !is_valid_age_recipient_shape(recipient) {
            errors.push(SeclusorError::Validation(format!(
                "recipients[{index}] is not a valid age recipient public key"
            )));
        } else if is_hybrid_recipient_shape(recipient) && !allow_hybrid {
            errors.push(SeclusorError::Validation(format!(
                "recipients[{index}] is a hybrid post-quantum key; recipients metadata \
                 with hybrid keys requires schema_version \"{SCHEMA_VERSION_V1_2_0}\""
            )));
        }
        if !seen.insert(recipient.as_str()) {
            errors.push(SeclusorError::Validation(format!(
                "recipients[{index}] is duplicated; recipients must be unique"
            )));
        }
        if let Some(previous) = prev {
            if recipient.as_str() < previous {
                errors.push(SeclusorError::Validation(
                    "recipients must be sorted in ascending lexicographic order".to_string(),
                ));
                // One ordering error is enough to fail closed.
                break;
            }
        }
        prev = Some(recipient.as_str());
    }
    if let Err(err) = ensure_single_recipient_kind(recipients) {
        errors.push(err);
    }
}

/// Whether a recipient string has the hybrid post-quantum prefix (`age1pq1`).
pub fn is_hybrid_recipient_shape(recipient: &str) -> bool {
    recipient.starts_with("age1pq1")
}

/// Whether any recipient string has the hybrid post-quantum prefix.
pub fn any_hybrid_recipient_shape<I, S>(recipients: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    recipients
        .into_iter()
        .any(|recipient| is_hybrid_recipient_shape(recipient.as_ref()))
}

/// Refuse a recipient list that mixes classic and hybrid keys.
///
/// A document's recipients are all one kind: age cannot encrypt to a mixed set
/// without losing post-quantum protection, so mixed metadata cannot describe
/// any ciphertext seclusor writes.
fn ensure_single_recipient_kind(recipients: &[String]) -> crate::error::Result<()> {
    let hybrid = recipients
        .iter()
        .filter(|recipient| is_hybrid_recipient_shape(recipient))
        .count();
    if hybrid > 0 && hybrid < recipients.len() {
        return Err(SeclusorError::Validation(format!(
            "recipients mix {} classic and {hybrid} hybrid post-quantum keys; a \
             document's recipients must all be one kind",
            recipients.len() - hybrid
        )));
    }
    Ok(())
}

/// Structural shape check for an age X25519 recipient string.
///
/// Implements [`AGE_RECIPIENT_PATTERN`] without a regex crate.
pub fn is_valid_age_recipient_shape(recipient: &str) -> bool {
    // Keep in sync with AGE_RECIPIENT_PATTERN (`^age1[0-9a-z]+$`).
    debug_assert_eq!(AGE_RECIPIENT_PATTERN, "^age1[0-9a-z]+$");
    let Some(rest) = recipient.strip_prefix("age1") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .as_bytes()
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Normalize a recipient list for document metadata: trim, shape-check, sort, dedupe.
///
/// Returns a non-empty, sorted, unique list of a single key kind, or a
/// validation error.
pub fn normalize_recipients(recipients: Vec<String>) -> crate::error::Result<Vec<String>> {
    if recipients.is_empty() {
        return Err(SeclusorError::Validation(
            "recipients must not be empty (omit the field instead)".to_string(),
        ));
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(SeclusorError::Validation(format!(
            "too many recipients ({}), maximum is {}",
            recipients.len(),
            MAX_RECIPIENTS
        )));
    }

    let mut normalized = Vec::with_capacity(recipients.len());
    for (index, raw) in recipients.into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SeclusorError::Validation(format!(
                "recipients[{index}] must not be empty"
            )));
        }
        if trimmed.len() > MAX_RECIPIENT_LEN {
            return Err(SeclusorError::Validation(format!(
                "recipients[{index}] exceeds maximum length of {MAX_RECIPIENT_LEN} \
                 characters (actual: {})",
                trimmed.len()
            )));
        }
        if !is_valid_age_recipient_shape(trimmed) {
            return Err(SeclusorError::Validation(format!(
                "recipients[{index}] is not a valid age recipient public key"
            )));
        }
        normalized.push(trimmed.to_string());
    }

    normalized.sort();
    normalized.dedup();
    if normalized.is_empty() {
        return Err(SeclusorError::Validation(
            "recipients must not be empty after normalization".to_string(),
        ));
    }
    if normalized.len() > MAX_RECIPIENTS {
        return Err(SeclusorError::Validation(format!(
            "too many recipients after dedupe ({}), maximum is {}",
            normalized.len(),
            MAX_RECIPIENTS
        )));
    }
    ensure_single_recipient_kind(&normalized)?;
    Ok(normalized)
}

fn validate_projects(sf: &SecretsFile, errors: &mut Vec<SeclusorError>) {
    if sf.projects.len() > MAX_PROJECTS {
        errors.push(SeclusorError::Validation(format!(
            "too many projects ({}), maximum is {}",
            sf.projects.len(),
            MAX_PROJECTS
        )));
    }

    let mut seen_slugs = HashSet::new();

    for (i, project) in sf.projects.iter().enumerate() {
        if project.project_slug.is_empty() {
            errors.push(SeclusorError::Validation(format!(
                "projects[{}].project_slug is required",
                i
            )));
            continue;
        }

        if project.project_slug.trim() != project.project_slug {
            errors.push(SeclusorError::Validation(format!(
                "projects[{}].project_slug must not contain leading/trailing whitespace",
                i
            )));
        }

        if project.project_slug.len() > MAX_PROJECT_SLUG_LEN {
            errors.push(SeclusorError::Validation(format!(
                "projects[{}].project_slug exceeds maximum length of {}",
                i, MAX_PROJECT_SLUG_LEN
            )));
        }

        if !seen_slugs.insert(&project.project_slug) {
            errors.push(SeclusorError::Validation(format!(
                "duplicate project_slug {:?}",
                project.project_slug
            )));
        }

        if let Some(description) = project.description.as_deref() {
            if let Err(err) = validate_docstring_description(description) {
                errors.push(SeclusorError::Validation(format!(
                    "projects[{}].description {}",
                    i, err
                )));
            }
        }

        if project.credentials.len() > MAX_CREDENTIALS_PER_PROJECT {
            errors.push(SeclusorError::Validation(format!(
                "projects[{}] has too many credentials ({}), maximum is {}",
                i,
                project.credentials.len(),
                MAX_CREDENTIALS_PER_PROJECT
            )));
        }

        for (key, cred) in &project.credentials {
            validate_credential_entry(errors, i, key, cred);
        }
    }
}

fn validate_credential_entry(
    errors: &mut Vec<SeclusorError>,
    project_index: usize,
    key: &str,
    cred: &Credential,
) {
    let ctx = format!("projects[{}].credentials[{:?}]", project_index, key);

    if !is_valid_credential_key(key) {
        errors.push(SeclusorError::Validation(format!(
            "{}: invalid key (must match {})",
            ctx, CREDENTIAL_KEY_PATTERN
        )));
    }

    if key.len() > MAX_CREDENTIAL_KEY_LEN {
        errors.push(SeclusorError::Validation(format!(
            "{}: key exceeds maximum length of {}",
            ctx, MAX_CREDENTIAL_KEY_LEN
        )));
    }

    if cred.credential_type.is_empty() || cred.credential_type.trim().is_empty() {
        errors.push(SeclusorError::Validation(format!(
            "{}.type is required and must not be empty or whitespace",
            ctx
        )));
    }

    if cred.credential_type.len() > MAX_CREDENTIAL_TYPE_LEN {
        errors.push(SeclusorError::Validation(format!(
            "{}.type exceeds maximum length of {}",
            ctx, MAX_CREDENTIAL_TYPE_LEN
        )));
    }

    match (&cred.value, &cred.reference) {
        (Some(_), Some(_)) | (None, None) => {
            errors.push(SeclusorError::Validation(format!(
                "{} must set exactly one of value or ref",
                ctx
            )));
        }
        (Some(v), None) => {
            if v.is_empty() || v.trim().is_empty() {
                errors.push(SeclusorError::Validation(format!(
                    "{}.value must not be empty or whitespace",
                    ctx
                )));
            }
            if v.len() > MAX_CREDENTIAL_VALUE_BYTES {
                errors.push(SeclusorError::Validation(format!(
                    "{}.value exceeds maximum size of {} bytes",
                    ctx, MAX_CREDENTIAL_VALUE_BYTES
                )));
            }
        }
        (None, Some(r)) => {
            if r.is_empty() || r.trim().is_empty() {
                errors.push(SeclusorError::Validation(format!(
                    "{}.ref must not be empty or whitespace",
                    ctx
                )));
            }
            if r.len() > MAX_CREDENTIAL_REF_LEN {
                errors.push(SeclusorError::Validation(format!(
                    "{}.ref exceeds maximum length of {}",
                    ctx, MAX_CREDENTIAL_REF_LEN
                )));
            }
        }
    }

    if let Some(description) = cred.description.as_deref() {
        if let Err(err) = validate_credential_description(description) {
            errors.push(SeclusorError::Validation(format!(
                "{}.description {}",
                ctx, err
            )));
        }
    }
}

fn is_disallowed_credential_description_char(ch: char) -> bool {
    ch == '\u{00A0}' || ch.is_control()
}

fn is_disallowed_docstring_description_char(ch: char) -> bool {
    ch == '\u{00A0}' || (ch.is_control() && ch != '\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Credential, Project, SecretsFile};
    use std::collections::BTreeMap;

    fn valid_file() -> SecretsFile {
        let mut creds = BTreeMap::new();
        creds.insert(
            "API_KEY".to_string(),
            Credential::with_value("secret", "sk-123"),
        );
        SecretsFile {
            schema_version: "v1.0.0".to_string(),
            env_prefix: None,
            description: None,
            recipients: None,
            projects: vec![Project {
                project_slug: "myapp".to_string(),
                description: None,
                credentials: creds,
            }],
        }
    }

    #[test]
    fn normalize_description_trims_and_clears_empty_values() {
        assert_eq!(normalize_description(None), None);
        assert_eq!(normalize_description(Some("")), None);
        assert_eq!(normalize_description(Some("   ")), None);
        assert_eq!(
            normalize_description(Some("  demo token  ")),
            Some("demo token".to_string())
        );
    }

    #[test]
    fn credential_description_validation_rejects_multiline_and_nbsp() {
        let err = validate_credential_description("hello\nworld").unwrap_err();
        assert!(err.to_string().contains("single-line"));

        let err = validate_credential_description("hello\u{00A0}world").unwrap_err();
        assert!(err.to_string().contains("non-breaking spaces"));
    }

    #[test]
    fn description_limits_count_characters_not_bytes() {
        let unicode_credential = "界".repeat(128);
        validate_credential_description(&unicode_credential)
            .expect("128 unicode scalar values should be accepted");
        let err = validate_credential_description(&format!("{unicode_credential}界")).unwrap_err();
        assert!(err.to_string().contains("128 characters"));

        let unicode_doc = "界".repeat(512);
        validate_docstring_description(&unicode_doc)
            .expect("512 unicode scalar values should be accepted");
        let err = validate_docstring_description(&format!("{unicode_doc}界")).unwrap_err();
        assert!(err.to_string().contains("512 characters"));
    }

    #[test]
    fn docstring_description_validation_allows_newlines_but_rejects_tabs() {
        validate_docstring_description("line one\nline two").expect("newline should be allowed");
        let err = validate_docstring_description("line\tone").unwrap_err();
        assert!(err.to_string().contains("tabs"));
    }

    #[test]
    fn valid_file_passes() {
        let errors = validate(&valid_file());
        assert!(errors.is_empty(), "expected no errors, got: {:?}", errors);
    }

    #[test]
    fn valid_credential_keys() {
        assert!(is_valid_credential_key("API_KEY"));
        assert!(is_valid_credential_key("A"));
        assert!(is_valid_credential_key("_PRIVATE"));
        assert!(is_valid_credential_key("DB_URL_2"));
        assert!(is_valid_credential_key("X"));
        assert!(is_valid_credential_key("__"));
    }

    #[test]
    fn invalid_credential_keys() {
        assert!(!is_valid_credential_key(""));
        assert!(!is_valid_credential_key("api_key")); // lowercase
        assert!(!is_valid_credential_key("1KEY")); // starts with digit
        assert!(!is_valid_credential_key("API-KEY")); // hyphen
        assert!(!is_valid_credential_key("API KEY")); // space
        assert!(!is_valid_credential_key("api.key")); // dot
    }

    #[test]
    fn unsupported_schema_version() {
        let mut sf = valid_file();
        sf.schema_version = "v2.0.0".to_string();
        let errors = validate(&sf);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].to_string().contains("unsupported schema_version"));
    }

    #[test]
    fn accepts_v1_1_0_without_recipients() {
        let mut sf = valid_file();
        sf.schema_version = "v1.1.0".to_string();
        assert!(validate(&sf).is_empty());
    }

    #[test]
    fn recipients_require_v1_1_0() {
        let mut sf = valid_file();
        // Empty credentials so plaintext invariant does not fire first.
        sf.projects[0].credentials.clear();
        sf.recipients = Some(vec![
            "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_string(),
        ]);
        let errors = validate(&sf);
        assert!(
            errors
                .iter()
                .any(|e| e.to_string().contains("requires schema_version")),
            "expected schema/recipients coupling error, got {errors:?}"
        );
    }

    #[test]
    fn recipients_must_be_sorted_unique_and_shaped() {
        let mut sf = valid_file();
        sf.schema_version = "v1.1.0".to_string();
        sf.projects[0].credentials.clear();
        sf.recipients = Some(vec![
            "age1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            "age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ]);
        let errors = validate(&sf);
        assert!(
            errors.iter().any(|e| e.to_string().contains("sorted")),
            "expected sort error, got {errors:?}"
        );

        sf.recipients = Some(vec![
            "age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            "age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ]);
        let errors = validate(&sf);
        assert!(errors.iter().any(|e| e.to_string().contains("duplicated")));

        sf.recipients = Some(vec!["not-an-age-key".to_string()]);
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("not a valid age recipient")));
    }

    fn hybrid_key() -> String {
        format!("age1pq1{}", "q".repeat(1952))
    }

    const CLASSIC_KEY: &str = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

    #[test]
    fn hybrid_recipients_require_schema_v1_2_0() {
        let mut sf = valid_file();
        sf.projects[0].credentials.clear();
        sf.recipients = Some(vec![hybrid_key()]);

        sf.schema_version = "v1.1.0".to_string();
        let errors = validate(&sf);
        assert!(
            errors.iter().any(|e| e
                .to_string()
                .contains("recipients[0] is a hybrid post-quantum key")
                && e.to_string().contains("\"v1.2.0\"")),
            "expected hybrid schema error, got {errors:?}"
        );

        sf.schema_version = "v1.2.0".to_string();
        assert!(validate(&sf).is_empty(), "{:?}", validate(&sf));

        sf.schema_version = "v1.0.0".to_string();
        let errors = validate(&sf);
        assert!(
            errors.iter().any(|e| e
                .to_string()
                .contains("recipients metadata requires schema_version")),
            "{errors:?}"
        );
    }

    #[test]
    fn schema_v1_2_0_accepts_classic_metadata_and_no_metadata() {
        let mut sf = valid_file();
        sf.schema_version = "v1.2.0".to_string();
        assert!(validate(&sf).is_empty(), "{:?}", validate(&sf));

        sf.projects[0].credentials.clear();
        sf.recipients = Some(vec![CLASSIC_KEY.to_string()]);
        assert!(validate(&sf).is_empty(), "{:?}", validate(&sf));
    }

    #[test]
    fn mixed_kind_recipients_are_refused() {
        let mixed = vec![CLASSIC_KEY.to_string(), hybrid_key()];

        let err = normalize_recipients(mixed.clone()).expect_err("mixed refused");
        assert!(
            err.to_string()
                .contains("mix 1 classic and 1 hybrid post-quantum keys"),
            "{err}"
        );
        assert!(normalize_recipients(vec![hybrid_key()]).is_ok());

        let mut sf = valid_file();
        sf.schema_version = "v1.2.0".to_string();
        sf.projects[0].credentials.clear();
        sf.recipients = Some(mixed);
        let errors = validate(&sf);
        assert!(
            errors
                .iter()
                .any(|e| e.to_string().contains("must all be one kind")),
            "{errors:?}"
        );
    }

    #[test]
    fn any_hybrid_recipient_shape_detects_the_prefix() {
        assert!(!any_hybrid_recipient_shape([CLASSIC_KEY]));
        assert!(!any_hybrid_recipient_shape(Vec::<String>::new()));
        assert!(any_hybrid_recipient_shape([
            CLASSIC_KEY.to_string(),
            hybrid_key()
        ]));
    }

    #[test]
    fn recipient_length_is_capped() {
        let at_cap = format!("age1{}", "q".repeat(MAX_RECIPIENT_LEN - 4));
        assert!(normalize_recipients(vec![at_cap.clone()]).is_ok());
        let over = format!("{at_cap}q");
        let err = normalize_recipients(vec![over.clone()]).expect_err("over cap");
        assert!(err.to_string().contains("exceeds maximum length"), "{err}");

        let mut sf = valid_file();
        sf.schema_version = "v1.1.0".to_string();
        sf.projects[0].credentials.clear();
        sf.recipients = Some(vec![over]);
        let errors = validate(&sf);
        assert!(
            errors
                .iter()
                .any(|e| e.to_string().contains("exceeds maximum length")),
            "{errors:?}"
        );
    }

    #[test]
    fn recipient_set_relation_is_three_state_and_deterministic() {
        let first = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".to_string();
        let second = "age1q6x6r8cg3x5e5v66wk8jzm4krv3x3p8dtp3vh0wttw6h0g0z6vas4p7fw5".to_string();
        let third = "age1qv3hcm0d3k4jl2q78q0m3qf3srkqykzrd5ufjl8m3v4eqf0dxy6q0g2zh7".to_string();

        assert_eq!(
            compare_recipient_sets(None, std::slice::from_ref(&first)),
            RecipientSetRelation::Indeterminate
        );
        assert_eq!(
            compare_recipient_sets(
                Some(&[first.clone(), second.clone()]),
                &[second.clone(), first.clone(), second.clone()]
            ),
            RecipientSetRelation::Match
        );
        assert_eq!(
            compare_recipient_sets(
                Some(&[second.clone(), first.clone()]),
                &[third.clone(), second.clone()]
            ),
            RecipientSetRelation::Delta {
                added: vec![third],
                removed: vec![first],
            }
        );
    }

    #[test]
    fn recipients_present_refuses_plaintext_credential_values() {
        let mut sf = valid_file();
        sf.schema_version = "v1.1.0".to_string();
        sf.recipients = Some(vec![
            "age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ]);
        // valid_file has plaintext API_KEY value.
        let errors = validate(&sf);
        assert!(
            errors
                .iter()
                .any(|e| e.to_string().contains("plaintext value")
                    && e.to_string().contains("API_KEY")
                    && !e.to_string().contains("sk-123")),
            "expected plaintext+recipients error without value body, got {errors:?}"
        );
        assert!(validate_strict(&sf).is_err());
    }

    #[test]
    fn recipients_present_allows_ciphertext_and_refs() {
        let mut sf = valid_file();
        sf.schema_version = "v1.1.0".to_string();
        sf.recipients = Some(vec![
            "age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ]);
        sf.projects[0].credentials.insert(
            "API_KEY".to_string(),
            Credential::with_value("secret", "sec:age:v1:not-real-but-prefixed"),
        );
        sf.projects[0].credentials.insert(
            "DSN".to_string(),
            Credential::with_ref("dsn", "vault://path"),
        );
        assert!(
            validate(&sf).is_empty(),
            "ciphertext + ref should pass: {:?}",
            validate(&sf)
        );
    }

    #[test]
    fn no_recipients_still_allows_plaintext_values() {
        let sf = valid_file();
        assert!(validate(&sf).is_empty());
    }

    #[test]
    fn structure_validate_allows_recipients_with_plaintext_for_bundle_working_copy() {
        // Decrypted bundle interiors hold plaintext values + recipients.
        let mut sf = valid_file();
        sf.schema_version = "v1.1.0".to_string();
        sf.recipients = Some(vec![
            "age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ]);
        assert!(
            !validate(&sf).is_empty(),
            "JSON-at-rest policy must still refuse"
        );
        assert!(
            validate_structure(&sf).is_empty(),
            "working-copy structure validate must allow: {:?}",
            validate_structure(&sf)
        );
        validate_structure_strict(&sf).expect("working strict ok");
    }

    #[test]
    fn validates_credential_description_field() {
        let mut sf = valid_file();
        sf.projects[0]
            .credentials
            .get_mut("API_KEY")
            .unwrap()
            .description = Some("operator note".to_string());
        assert!(validate(&sf).is_empty());

        sf.projects[0]
            .credentials
            .get_mut("API_KEY")
            .unwrap()
            .description = Some("bad\ttext".to_string());
        let errors = validate(&sf);
        assert_eq!(errors.len(), 1);
        assert!(errors[0]
            .to_string()
            .contains(r#"projects[0].credentials["API_KEY"].description"#));
    }

    #[test]
    fn validates_file_and_project_description_fields() {
        let mut sf = valid_file();
        sf.description = Some("line one\nline two".to_string());
        sf.projects[0].description = Some("project overview\nwith newline".to_string());
        assert!(validate(&sf).is_empty());

        sf.description = Some("bad\tfile description".to_string());
        let errors = validate(&sf);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].to_string().starts_with("description "));

        sf.description = None;
        sf.projects[0].description = Some("bad\tproject description".to_string());
        let errors = validate(&sf);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].to_string().contains("projects[0].description"));
    }

    #[test]
    fn schema_description_constraints_cover_docstrings_and_credentials() {
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/seclusor/v1.0.0/secrets.schema.json"
        ))
        .expect("schema json should parse");

        assert_eq!(schema["properties"]["description"]["maxLength"], 512);
        assert_eq!(
            schema["$defs"]["project"]["properties"]["description"]["maxLength"],
            512
        );
        assert_eq!(
            schema["$defs"]["credential"]["properties"]["description"]["maxLength"],
            128
        );
        assert_eq!(
            schema["$defs"]["credential"]["properties"]["description"]["pattern"],
            "^[^\\u0000-\\u001F\\u007F\\u00A0]*$"
        );
    }

    #[test]
    fn schema_v1_2_0_is_v1_1_0_plus_hybrid_recipients() {
        let v11: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/seclusor/v1.1.0/secrets.schema.json"
        ))
        .expect("v1.1.0 schema");
        let v12: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/seclusor/v1.2.0/secrets.schema.json"
        ))
        .expect("v1.2.0 schema");

        let recipients = &v12["properties"]["recipients"];
        assert_eq!(recipients["maxItems"], MAX_RECIPIENTS);
        assert_eq!(recipients["items"]["maxLength"], MAX_RECIPIENT_LEN);
        assert_eq!(recipients["items"]["pattern"], AGE_RECIPIENT_PATTERN);
        assert_eq!(
            v12["properties"]["schema_version"]["enum"],
            serde_json::json!([SCHEMA_VERSION_V1_2_0])
        );

        // Apart from the version, the recipient item length and the one-kind
        // rule, v1.2.0 is v1.1.0.
        let mut expected = v11.clone();
        expected["$id"] = "seclusor/v1.2.0/secrets".into();
        expected["properties"]["schema_version"]["enum"] = serde_json::json!(["v1.2.0"]);
        let rec = &mut expected["properties"]["recipients"];
        rec["description"] = recipients["description"].clone();
        rec["items"]["maxLength"] = MAX_RECIPIENT_LEN.into();
        rec["oneOf"] = serde_json::json!([
            {"items": {"pattern": "^age1pq1"}},
            {"items": {"not": {"pattern": "^age1pq1"}}}
        ]);
        assert_eq!(v12, expected);
    }

    #[test]
    fn schema_version_whitespace() {
        let mut sf = valid_file();
        sf.schema_version = " v1.0.0".to_string();
        let errors = validate(&sf);
        assert_eq!(errors.len(), 1);
        assert!(errors[0]
            .to_string()
            .contains("leading/trailing whitespace"));
    }

    #[test]
    fn empty_project_slug() {
        let mut sf = valid_file();
        sf.projects[0].project_slug = String::new();
        let errors = validate(&sf);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].to_string().contains("project_slug is required"));
    }

    #[test]
    fn project_slug_whitespace() {
        let mut sf = valid_file();
        sf.projects[0].project_slug = "myapp ".to_string();
        let errors = validate(&sf);
        assert!(!errors.is_empty());
        assert!(errors[0]
            .to_string()
            .contains("leading/trailing whitespace"));
    }

    #[test]
    fn duplicate_project_slugs() {
        let mut sf = valid_file();
        sf.projects.push(Project {
            project_slug: "myapp".to_string(),
            description: None,
            credentials: BTreeMap::new(),
        });
        let errors = validate(&sf);
        assert!(!errors.is_empty());
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("duplicate project_slug")));
    }

    #[test]
    fn too_many_projects() {
        let mut sf = valid_file();
        sf.projects.clear();
        for i in 0..201 {
            sf.projects.push(Project {
                project_slug: format!("proj_{}", i),
                description: None,
                credentials: BTreeMap::new(),
            });
        }
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("too many projects")));
    }

    #[test]
    fn invalid_credential_key_in_file() {
        let mut sf = valid_file();
        sf.projects[0]
            .credentials
            .insert("bad-key".to_string(), Credential::with_value("secret", "v"));
        let errors = validate(&sf);
        assert!(errors.iter().any(|e| e.to_string().contains("invalid key")));
    }

    #[test]
    fn value_ref_both_set() {
        let mut sf = valid_file();
        sf.projects[0].credentials.insert(
            "BOTH".to_string(),
            Credential {
                credential_type: "secret".to_string(),
                value: Some("val".to_string()),
                reference: Some("ref".to_string()),
                description: None,
            },
        );
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("exactly one of value or ref")));
    }

    #[test]
    fn value_ref_neither_set() {
        let mut sf = valid_file();
        sf.projects[0].credentials.insert(
            "NEITHER".to_string(),
            Credential {
                credential_type: "secret".to_string(),
                value: None,
                reference: None,
                description: None,
            },
        );
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("exactly one of value or ref")));
    }

    #[test]
    fn empty_value() {
        let mut sf = valid_file();
        sf.projects[0]
            .credentials
            .insert("EMPTY".to_string(), Credential::with_value("secret", ""));
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("value must not be empty")));
    }

    #[test]
    fn whitespace_only_value() {
        let mut sf = valid_file();
        sf.projects[0]
            .credentials
            .insert("WS".to_string(), Credential::with_value("secret", "   "));
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("value must not be empty")));
    }

    #[test]
    fn empty_credential_type() {
        let mut sf = valid_file();
        sf.projects[0]
            .credentials
            .insert("KEY".to_string(), Credential::with_value("", "val"));
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("type is required")));
    }

    #[test]
    fn ref_empty() {
        let mut sf = valid_file();
        sf.projects[0]
            .credentials
            .insert("EMPTYREF".to_string(), Credential::with_ref("dsn", ""));
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("ref must not be empty")));
    }

    #[test]
    fn validate_strict_returns_first_error() {
        let mut sf = valid_file();
        sf.schema_version = "bad".to_string();
        sf.projects[0].project_slug = String::new();
        let result = validate_strict(&sf);
        assert!(result.is_err());
    }

    #[test]
    fn validate_strict_ok_for_valid() {
        let result = validate_strict(&valid_file());
        assert!(result.is_ok());
    }

    #[test]
    fn credential_value_too_large() {
        let mut sf = valid_file();
        let big_value = "x".repeat(MAX_CREDENTIAL_VALUE_BYTES + 1);
        sf.projects[0].credentials.insert(
            "BIG".to_string(),
            Credential::with_value("secret", &big_value),
        );
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("exceeds maximum size")));
    }

    #[test]
    fn credential_ref_too_long() {
        let mut sf = valid_file();
        let long_ref = "x".repeat(MAX_CREDENTIAL_REF_LEN + 1);
        sf.projects[0].credentials.insert(
            "LONGREF".to_string(),
            Credential::with_ref("dsn", &long_ref),
        );
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("ref exceeds maximum length")));
    }

    #[test]
    fn credential_type_too_long() {
        let mut sf = valid_file();
        let long_type = "x".repeat(MAX_CREDENTIAL_TYPE_LEN + 1);
        sf.projects[0]
            .credentials
            .insert("KEY".to_string(), Credential::with_value(&long_type, "val"));
        let errors = validate(&sf);
        assert!(errors
            .iter()
            .any(|e| e.to_string().contains("type exceeds maximum length")));
    }

    #[test]
    fn project_slug_too_long() {
        let mut sf = valid_file();
        sf.projects[0].project_slug = "x".repeat(MAX_PROJECT_SLUG_LEN + 1);
        let errors = validate(&sf);
        assert!(errors.iter().any(|e| e
            .to_string()
            .contains("project_slug exceeds maximum length")));
    }
}
