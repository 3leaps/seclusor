/// Baseline schema version for secrets files without recipient metadata.
pub const SCHEMA_VERSION: &str = "v1.0.0";

/// Schema version that may carry optional top-level `recipients` metadata.
pub const SCHEMA_VERSION_V1_1_0: &str = "v1.1.0";

/// Schema version of a document that holds hybrid post-quantum keys, in its
/// `recipients` metadata or as the recipients of its ciphertext.
pub const SCHEMA_VERSION_V1_2_0: &str = "v1.2.0";

/// Every schema version this release reads and writes.
pub const SUPPORTED_SCHEMA_VERSIONS: [&str; 3] =
    [SCHEMA_VERSION, SCHEMA_VERSION_V1_1_0, SCHEMA_VERSION_V1_2_0];

/// Whether `version` is a schema version this release supports.
pub fn is_supported_schema_version(version: &str) -> bool {
    SUPPORTED_SCHEMA_VERSIONS.contains(&version)
}

/// Whether a document of schema `version` may carry `recipients` metadata.
pub fn schema_version_allows_recipients(version: &str) -> bool {
    version == SCHEMA_VERSION_V1_1_0 || version == SCHEMA_VERSION_V1_2_0
}

/// Maximum number of document-level age recipients.
pub const MAX_RECIPIENTS: usize = 64;

/// Maximum length of one recipient string, checked before parsing.
///
/// About twice the length of a hybrid post-quantum recipient (1,959 chars).
pub const MAX_RECIPIENT_LEN: usize = 4096;

/// Age X25519 recipient bech32 prefix pattern used by schema + validation.
///
/// Full cryptographic parseability is enforced by the crypto layer at encrypt
/// time; core validation uses this structural pattern to stay crypto-free.
pub const AGE_RECIPIENT_PATTERN: &str = "^age1[0-9a-z]+$";

/// Prefix for inline-encrypted age ciphertext values.
pub const INLINE_CIPHERTEXT_PREFIX: &str = "sec:age:v1:";

/// Maximum size of a secrets document in bytes (2 MiB).
pub const MAX_SECRETS_DOC_BYTES: usize = 2 * 1024 * 1024;

/// Maximum size of bundle ciphertext in bytes (16 MiB).
pub const MAX_BUNDLE_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum size of bundle plaintext in bytes (16 MiB).
pub const MAX_BUNDLE_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of projects in a secrets file.
pub const MAX_PROJECTS: usize = 200;

/// Maximum number of credentials per project.
pub const MAX_CREDENTIALS_PER_PROJECT: usize = 500;

/// Maximum length of a project slug.
pub const MAX_PROJECT_SLUG_LEN: usize = 128;

/// Maximum length of a credential key.
pub const MAX_CREDENTIAL_KEY_LEN: usize = 128;

/// Maximum length of a credential type string.
pub const MAX_CREDENTIAL_TYPE_LEN: usize = 64;

/// Maximum size of a credential value in bytes (1 MiB).
pub const MAX_CREDENTIAL_VALUE_BYTES: usize = 1024 * 1024;

/// Maximum length of a credential ref string.
pub const MAX_CREDENTIAL_REF_LEN: usize = 2048;

/// Maximum size of inline ciphertext in bytes after decoding (1 MiB).
pub const MAX_INLINE_CIPHERTEXT_BYTES: usize = 1024 * 1024;

/// Maximum size of inline plaintext in bytes (1 MiB).
pub const MAX_INLINE_PLAINTEXT_BYTES: usize = 1024 * 1024;

/// Maximum size of decrypted plaintext in bytes (16 MiB).
pub const MAX_DECRYPT_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;

/// Default credential type when importing from environment.
pub const DEFAULT_CREDENTIAL_TYPE: &str = "secret";

/// Human-readable credential key pattern (for error messages).
pub const CREDENTIAL_KEY_PATTERN: &str = "^[A-Z_][A-Z0-9_]*$";
