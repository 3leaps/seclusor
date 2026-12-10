use thiserror::Error;

/// Result type alias for crypto operations.
pub type Result<T> = std::result::Result<T, CryptoError>;

/// Error type for encryption and decryption operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Recipient list is required for recipient-mode encryption.
    #[error("at least one recipient is required")]
    MissingRecipients,

    /// Identity list is required for recipient-mode decryption.
    #[error("at least one identity is required")]
    MissingIdentities,

    /// A recipient string could not be parsed.
    #[error("invalid recipient at index {index}")]
    InvalidRecipient { index: usize },

    /// A recipient was recognised as a type seclusor does not support.
    #[error("unsupported recipient type at index {index}: {kind}")]
    UnsupportedRecipientType { index: usize, kind: &'static str },

    /// A recipient kind name was not one this build supports.
    #[error("unsupported recipient kind {kind:?}")]
    UnsupportedRecipientKind { kind: String },

    /// An identity string could not be parsed.
    #[error("invalid identity at index {index}")]
    InvalidIdentity { index: usize },

    /// Identity file content was malformed.
    #[error("identity file contains non-identity data on line {line}")]
    InvalidIdentityFileLine { line: usize },

    /// Identity file did not contain any usable identities.
    #[error("identity file contains no identities")]
    EmptyIdentityFile,

    /// Identity file exceeded maximum allowed size.
    #[error("identity file exceeds maximum size of {max} bytes (actual: {actual})")]
    IdentityFileTooLarge { actual: u64, max: u64 },

    /// Identity file permissions are not secure enough.
    #[error("identity file permissions must be 0600 on unix (actual: {actual:o})")]
    InsecureIdentityFilePermissions { actual: u32 },

    /// Identity file is not owned by the current user (Unix).
    #[error(
        "identity file must be owned by the current user (file uid: {file_uid}, current uid: {current_uid})"
    )]
    IdentityFileNotOwnedByCurrentUser { file_uid: u32, current_uid: u32 },

    /// Inline ciphertext value must have the required prefix.
    #[error("inline ciphertext must start with sec:age:v1:")]
    InvalidInlineCiphertextPrefix,

    /// Inline ciphertext value had invalid base64 encoding.
    #[error("inline ciphertext has invalid base64 encoding")]
    InvalidInlineCiphertextEncoding,

    /// A size limit was exceeded.
    #[error("{kind} exceeds maximum size of {max} bytes (actual: {actual})")]
    SizeLimitExceeded {
        kind: &'static str,
        actual: usize,
        max: usize,
    },

    /// More recipients than a file is encrypted to.
    #[error("too many recipients: {actual} (maximum {max})")]
    TooManyRecipients { actual: usize, max: usize },

    /// A recipient set mixed classic and hybrid keys. A file is encrypted
    /// to one kind only.
    #[error("recipients mix classic and hybrid keys; a file is encrypted to one kind only")]
    MixedRecipientKinds,

    /// Encryption failed.
    #[error("encryption failed")]
    EncryptionFailed,

    /// Decryption failed.
    #[error("decryption failed")]
    DecryptionFailed,

    /// Passphrase-encrypted data asks for more scrypt work than seclusor
    /// accepts. Refused before the passphrase is tried.
    #[error(
        "passphrase-encrypted data uses scrypt work factor {required}, above the maximum of \
         {max}; the passphrase was not tried"
    )]
    ScryptWorkFactorTooHigh { required: u8, max: u8 },

    /// An age header exceeded seclusor's parsing limits. Refused before the
    /// header is parsed or any identity or passphrase is tried.
    #[error("age header exceeds the limit of {max} {limit}")]
    HeaderTooLarge { limit: &'static str, max: usize },

    /// Ciphertext was malformed or not an age payload.
    #[error("invalid ciphertext")]
    InvalidCiphertext,

    /// Signing secret-key bytes were malformed.
    #[cfg(feature = "signing")]
    #[error("invalid Ed25519 secret-key bytes")]
    InvalidSecretKeyBytes,

    /// Signing public-key bytes were malformed.
    #[cfg(feature = "signing")]
    #[error("invalid Ed25519 public-key bytes")]
    InvalidPublicKeyBytes,

    /// Signature bytes were malformed.
    #[cfg(feature = "signing")]
    #[error("invalid Ed25519 signature bytes")]
    InvalidSignatureBytes,

    /// Signature verification failed for otherwise well-formed inputs.
    #[cfg(feature = "signing")]
    #[error("signature verification failed")]
    SignatureVerificationFailed,

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
