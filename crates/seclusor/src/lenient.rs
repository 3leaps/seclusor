use seclusor_core::constants::{SCHEMA_VERSION, SCHEMA_VERSION_V1_1_0, SCHEMA_VERSION_V1_2_0};
use seclusor_core::validate::validate_strict;
use seclusor_core::{Credential, SeclusorError, SecretsFile};

use crate::cli::UnsetArgs;
use crate::error::{CliError, CliResult};
use crate::io::{read_secrets_file, write_json_value_file};

/// Lenient unset using already-read bounded bytes (shares the write-target probe read).
pub(crate) fn handle_unset_lenient_bytes(args: UnsetArgs, bytes: Vec<u8>) -> CliResult<()> {
    eprintln!("warning: file contains malformed credentials; using lenient parse");

    let mut root: serde_json::Value = serde_json::from_slice(&bytes)?;
    remove_credential_lenient(&mut root, args.project.as_deref(), &args.key)?;
    restamp_without_ciphertext(&mut root);
    write_json_value_file(&args.file, &root)?;

    if let Err(err) = read_secrets_file(&args.file) {
        eprintln!(
            "warning: file was updated, but malformed credentials remain after removing {:?}: {}",
            args.key, err
        );
        return Err(CliError::Message(format!(
            "file was updated, but malformed credentials remain after removing {:?}",
            args.key
        )));
    }

    println!("ok");
    Ok(())
}

/// Re-derive the schema version as the strict writer does, for a document
/// that holds no ciphertext (the lenient path only handles those): a `v1.2.0`
/// stamp drops to `v1.1.0` with `recipients`, or `v1.0.0` without, unless the
/// recorded recipients are hybrid. A `recipients` field that is not a list of
/// strings leaves the version as it is.
fn restamp_without_ciphertext(root: &mut serde_json::Value) {
    let Some(object) = root.as_object_mut() else {
        return;
    };
    if object.get("schema_version").and_then(|v| v.as_str()) != Some(SCHEMA_VERSION_V1_2_0) {
        return;
    }
    let version = match object.get("recipients") {
        None | Some(serde_json::Value::Null) => SCHEMA_VERSION,
        Some(serde_json::Value::Array(items)) => {
            let Some(recipients) = items
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            if seclusor_core::validate::any_hybrid_recipient_shape(&recipients) {
                return;
            }
            SCHEMA_VERSION_V1_1_0
        }
        Some(_) => return,
    };
    object.insert(
        "schema_version".to_string(),
        serde_json::Value::String(version.to_string()),
    );
}

/// Decide lenient eligibility from the **same** bounded bytes as the probe (no path reopen).
pub(crate) fn should_use_lenient_unset(
    bytes: &[u8],
    project_slug: Option<&str>,
    key: &str,
    err: &CliError,
) -> bool {
    match err {
        CliError::Json(_) => true,
        CliError::Core(SeclusorError::Validation(_)) => {
            target_credential_requires_lenient_repair(bytes, project_slug, key).unwrap_or(false)
        }
        _ => false,
    }
}

fn target_credential_requires_lenient_repair(
    bytes: &[u8],
    project_slug: Option<&str>,
    key: &str,
) -> CliResult<bool> {
    let root: serde_json::Value = serde_json::from_slice(bytes)?;
    let Some(raw_credential) = target_credential_value(&root, project_slug, key)? else {
        return Ok(false);
    };

    if !raw_credential.is_object() {
        return Ok(true);
    }

    let credential = match serde_json::from_value::<Credential>(raw_credential.clone()) {
        Ok(credential) => credential,
        Err(_) => return Ok(true),
    };

    let mut probe = SecretsFile::new("lenient-unset-probe");
    probe.schema_version = SCHEMA_VERSION.to_string();
    probe.projects[0]
        .credentials
        .insert(key.to_string(), credential);
    Ok(validate_strict(&probe).is_err())
}

fn target_credential_value<'a>(
    root: &'a serde_json::Value,
    project_slug: Option<&str>,
    key: &str,
) -> CliResult<Option<&'a serde_json::Value>> {
    let projects = root
        .get("projects")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            CliError::Message("lenient unset requires a top-level projects array".to_string())
        })?;

    let project_index = resolve_lenient_project_index(projects, project_slug)?;
    let project = &projects[project_index];
    let credentials = project
        .get("credentials")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            CliError::Message(
                "lenient unset requires each project to contain a credentials object".to_string(),
            )
        })?;

    Ok(credentials.get(key))
}

fn remove_credential_lenient(
    root: &mut serde_json::Value,
    project_slug: Option<&str>,
    key: &str,
) -> CliResult<()> {
    let projects = root
        .get_mut("projects")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| {
            CliError::Message("lenient unset requires a top-level projects array".to_string())
        })?;

    let project_index = resolve_lenient_project_index(projects, project_slug)?;
    let project = &mut projects[project_index];
    let credentials = project
        .get_mut("credentials")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| {
            CliError::Message(
                "lenient unset requires each project to contain a credentials object".to_string(),
            )
        })?;

    if credentials.remove(key).is_some() {
        return Ok(());
    }

    let available = available_credential_keys(credentials);
    if available.is_empty() {
        return Err(CliError::Message(format!(
            "credential {key:?} not found; project has no credential keys"
        )));
    }

    Err(CliError::Message(format!(
        "credential {key:?} not found; available keys: {}",
        available.join(", ")
    )))
}

fn resolve_lenient_project_index(
    projects: &[serde_json::Value],
    requested_slug: Option<&str>,
) -> CliResult<usize> {
    if let Some(slug) = requested_slug {
        return projects
            .iter()
            .position(|project| {
                project
                    .get("project_slug")
                    .and_then(serde_json::Value::as_str)
                    == Some(slug)
            })
            .ok_or_else(|| CliError::Core(SeclusorError::ProjectNotFound(slug.to_string())));
    }

    if projects.len() == 1 {
        return Ok(0);
    }

    Err(CliError::Core(SeclusorError::AmbiguousProject(
        projects.len(),
    )))
}

fn available_credential_keys(
    credentials: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    credentials.keys().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::restamp_without_ciphertext;

    fn restamped(json: &str) -> String {
        let mut root: serde_json::Value = serde_json::from_str(json).expect("json");
        restamp_without_ciphertext(&mut root);
        root["schema_version"]
            .as_str()
            .expect("version")
            .to_string()
    }

    #[test]
    fn restamp_without_ciphertext_follows_the_strict_writer() {
        let classic = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        let hybrid = format!("age1pq1{}", "q".repeat(1952));
        assert_eq!(restamped(r#"{"schema_version":"v1.2.0"}"#), "v1.0.0");
        assert_eq!(
            restamped(r#"{"schema_version":"v1.2.0","recipients":null}"#),
            "v1.0.0"
        );
        assert_eq!(
            restamped(&format!(
                r#"{{"schema_version":"v1.2.0","recipients":["{classic}"]}}"#
            )),
            "v1.1.0"
        );
        assert_eq!(
            restamped(&format!(
                r#"{{"schema_version":"v1.2.0","recipients":["{hybrid}"]}}"#
            )),
            "v1.2.0"
        );
        // Unreadable metadata keeps the stricter stamp; other versions are untouched.
        assert_eq!(
            restamped(r#"{"schema_version":"v1.2.0","recipients":[1]}"#),
            "v1.2.0"
        );
        assert_eq!(
            restamped(r#"{"schema_version":"v1.2.0","recipients":"x"}"#),
            "v1.2.0"
        );
        assert_eq!(restamped(r#"{"schema_version":"v1.1.0"}"#), "v1.1.0");
    }
}
