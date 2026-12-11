//! seclusor-keyring
//!
//! Identity/recipient management. Library consumers (e.g. lanyte-attest) will
//! link this crate directly.

mod error;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use seclusor_core::constants::INLINE_CIPHERTEXT_PREFIX;
use seclusor_core::validate::validate_strict;
use seclusor_core::SecretsFile;
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};

pub use error::{KeyringError, Result};
pub use seclusor_crypto::{Identity, Recipient, RecipientKind};

/// Default environment variable used for recipient discovery.
pub const DEFAULT_RECIPIENTS_ENV_VAR: &str = "SECLUSOR_RECIPIENTS";

/// Maximum bytes read from recipient file/env sources.
pub const MAX_RECIPIENT_SOURCE_BYTES: usize = 1024 * 1024;
const MAX_REPO_ROOT_SEARCH_DEPTH: usize = 32;

/// Maximum size of a passphrase-protected identity file (before decryption).
///
/// Also bounds the header scan that detects a protected file.
pub const MAX_PROTECTED_IDENTITY_FILE_BYTES: usize = 32 * 1024;

/// Maximum header bytes inspected for public-key metadata (no secret decrypt).
pub const MAX_IDENTITY_PUBLIC_METADATA_BYTES: usize = MAX_PROTECTED_IDENTITY_FILE_BYTES;

/// Marker for age-encrypted (passphrase-protected) identity files.
const AGE_ARMOR_BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";

/// Generated age identity material.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedIdentity {
    /// Secret identity string (`AGE-SECRET-KEY-...`).
    pub identity: String,
    /// Public recipient string (`age1...`).
    pub recipient: String,
}

/// Recipient discovery options.
#[derive(Debug, Clone, Default)]
pub struct RecipientDiscoveryOptions {
    /// Optional file containing recipient entries (one per line).
    pub recipient_file: Option<PathBuf>,
    /// Optional environment variable containing recipient entries.
    pub recipient_env_var: Option<String>,
}

/// Generate a new age identity of the given kind and its recipient.
pub fn generate_identity(kind: RecipientKind) -> GeneratedIdentity {
    let identity = Identity::generate(kind);
    let recipient = identity.to_public();
    GeneratedIdentity {
        identity: seclusor_crypto::identity_to_string(&identity),
        recipient: recipient.to_string(),
    }
}

/// Generate a new identity of the given kind and atomically create an
/// identity file.
///
/// File creation fails if the target already exists.
/// On Unix, file mode is restricted to `0600`.
pub fn generate_identity_file(
    path: impl AsRef<Path>,
    kind: RecipientKind,
) -> Result<GeneratedIdentity> {
    let path = path.as_ref();
    enforce_identity_file_pathguard(path)?;
    let generated = generate_identity(kind);
    let mut file = create_new_identity_file(path)?;
    writeln!(file, "# public key: {}", generated.recipient)?;
    writeln!(file, "{}", generated.identity)?;
    file.flush()?;
    Ok(generated)
}

/// Generate a new identity of the given kind and create a
/// passphrase-protected identity file.
///
/// The file contains a public key comment header followed by an age-encrypted
/// block containing the secret key. Same pathguard and permission enforcement
/// as `generate_identity_file`.
pub fn generate_identity_file_with_passphrase(
    path: impl AsRef<Path>,
    passphrase: &SecretString,
    kind: RecipientKind,
) -> Result<GeneratedIdentity> {
    let path = path.as_ref();
    enforce_identity_file_pathguard(path)?;
    let generated = generate_identity(kind);

    let mut inner = Zeroizing::new(String::with_capacity(
        "# public key: \n\n".len() + generated.recipient.len() + generated.identity.len(),
    ));
    inner.push_str("# public key: ");
    inner.push_str(&generated.recipient);
    inner.push('\n');
    inner.push_str(&generated.identity);
    inner.push('\n');
    let contents = format_protected_identity_file(
        std::slice::from_ref(&generated.recipient),
        inner.as_bytes(),
        passphrase,
    )?;
    create_protected_identity_file(path, &contents)?;
    Ok(generated)
}

/// Create a new protected identity file, refusing bytes the loader would refuse.
fn create_protected_identity_file(path: &Path, contents: &[u8]) -> Result<()> {
    ensure_loadable_protected_layout(contents)?;
    let mut file = create_new_identity_file(path)?;
    file.write_all(contents)?;
    file.flush()?;
    Ok(())
}

/// Shared formatter for passphrase-protected identity files.
///
/// Layout: an outer comment header advertising each recipient (`# Public key:`),
/// followed by an ASCII-armored age scrypt block whose plaintext is `inner`.
/// The returned bytes contain only public metadata and ciphertext.
fn format_protected_identity_file(
    recipients: &[String],
    inner: &[u8],
    passphrase: &SecretString,
) -> Result<Vec<u8>> {
    let encryption_failed =
        |_| KeyringError::Crypto(seclusor_crypto::CryptoError::EncryptionFailed);

    let mut out = Vec::new();
    out.extend_from_slice(b"# This is a passphrase-protected seclusor identity file.\n");
    for recipient in recipients {
        out.extend_from_slice(format!("# Public key: {recipient}\n").as_bytes());
    }
    out.extend_from_slice(b"# To use this identity, you will be prompted for a passphrase.\n");

    // Encrypt the inner identity content with passphrase, writing directly
    // to an armored output so the file is ASCII-safe and contains the
    // BEGIN AGE ENCRYPTED FILE marker for detection.
    seclusor_crypto::encrypt_with_passphrase_armored_into(&mut out, inner, passphrase)
        .map_err(encryption_failed)?;
    Ok(out)
}

/// Check whether an identity file is passphrase-protected (age-encrypted).
///
/// The file is protected when its first line that is neither blank nor a `#`
/// comment is the `BEGIN AGE ENCRYPTED FILE` marker, within the first
/// [`MAX_PROTECTED_IDENTITY_FILE_BYTES`]. The scan reads one byte at a time and
/// stops at the first byte of a non-marker body line, so no secret line of a
/// plaintext file is buffered.
pub fn is_passphrase_protected_identity(path: impl AsRef<Path>) -> Result<bool> {
    let mut file = File::open(path.as_ref())?;
    Ok(protected_armor_offset(&mut file)?.is_some())
}

/// Byte offset of the armor marker of a protected identity file, or `None`.
///
/// The single detection rule shared by the path loader, the in-memory
/// classifier, decryption and the staged-file check: skip blank lines and `#`
/// comment lines (leading spaces, tabs and `\r` ignored); the next line counts
/// only if it is exactly the marker apart from surrounding whitespace. The scan
/// covers at most [`MAX_PROTECTED_IDENTITY_FILE_BYTES`] and returns as soon as
/// a body line's bytes diverge from the marker.
fn protected_armor_offset<R: Read>(reader: &mut R) -> std::io::Result<Option<usize>> {
    let mut input = CappedBytes {
        reader,
        consumed: 0,
    };
    loop {
        let first = loop {
            match input.next()? {
                None => return Ok(None),
                Some(b' ' | b'\t' | b'\r') => continue,
                Some(byte) => break byte,
            }
        };
        match first {
            b'\n' => continue,
            b'#' => loop {
                match input.next()? {
                    None => return Ok(None),
                    Some(b'\n') => break,
                    Some(_) => continue,
                }
            },
            _ => {
                let start = input.consumed - 1;
                let marker = AGE_ARMOR_BEGIN.as_bytes();
                if first != marker[0] {
                    return Ok(None);
                }
                for &want in &marker[1..] {
                    if input.next()? != Some(want) {
                        return Ok(None);
                    }
                }
                return loop {
                    match input.next()? {
                        None | Some(b'\n') => break Ok(Some(start)),
                        Some(b' ' | b'\t' | b'\r') => continue,
                        Some(_) => break Ok(None),
                    }
                };
            }
        }
    }
}

/// Unbuffered single-byte reads, capped at [`MAX_PROTECTED_IDENTITY_FILE_BYTES`].
struct CappedBytes<'a, R> {
    reader: &'a mut R,
    consumed: usize,
}

impl<R: Read> CappedBytes<'_, R> {
    fn next(&mut self) -> std::io::Result<Option<u8>> {
        if self.consumed >= MAX_PROTECTED_IDENTITY_FILE_BYTES {
            return Ok(None);
        }
        let mut byte = [0u8; 1];
        loop {
            match self.reader.read(&mut byte) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    self.consumed += 1;
                    return Ok(Some(byte[0]));
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// [`protected_armor_offset`] over bytes already in memory.
fn protected_armor_offset_in(raw: &[u8]) -> Option<usize> {
    let mut reader = raw;
    protected_armor_offset(&mut reader).unwrap_or(None)
}

/// Refuse protected-file bytes that the loader would refuse before decryption.
fn ensure_loadable_protected_layout(staged: &[u8]) -> Result<()> {
    if staged.len() > MAX_PROTECTED_IDENTITY_FILE_BYTES {
        return Err(KeyringError::StagedIdentityTooLarge {
            actual: staged.len(),
            max: MAX_PROTECTED_IDENTITY_FILE_BYTES,
        });
    }
    if protected_armor_offset_in(staged).is_none() {
        return Err(KeyringError::StagedIdentityVerificationFailed);
    }
    Ok(())
}

/// Load identities from a passphrase-protected identity file.
///
/// On Unix, file permissions must be exactly `0600` (same contract as
/// plaintext identity files). Reads through a bounded reader capped at
/// `MAX_PROTECTED_IDENTITY_FILE_BYTES` to prevent resource exhaustion.
pub fn load_identity_file_with_passphrase(
    path: impl AsRef<Path>,
    passphrase: &SecretString,
) -> Result<Vec<Identity>> {
    let path = path.as_ref();

    // Enforce 0600 + owner UID — same contract as plaintext identities
    seclusor_crypto::assert_identity_file_access(path)?;

    // Bounded read to enforce size cap at read time (no TOCTOU gap)
    let max = MAX_PROTECTED_IDENTITY_FILE_BYTES as u64;
    let mut file = File::open(path)?;
    let mut limited = std::io::Read::by_ref(&mut file).take(max + 1);
    let mut raw_bytes = Vec::new();
    limited
        .read_to_end(&mut raw_bytes)
        .map_err(|_| KeyringError::ProtectedIdentityDecryptFailed)?;
    let inner = decrypt_protected_identity_bytes(&raw_bytes, passphrase)?;
    Ok(seclusor_crypto::parse_identity_file_contents(&inner)?)
}

/// Decrypt the armored body of a passphrase-protected identity file held in
/// memory, returning the inner identity file text.
///
/// Shared by the loader and by passphrase-change self-verification so both
/// apply the same size cap, armor extraction and UTF-8 rules.
fn decrypt_protected_identity_bytes(
    raw_bytes: &[u8],
    passphrase: &SecretString,
) -> Result<Zeroizing<String>> {
    if raw_bytes.len() > MAX_PROTECTED_IDENTITY_FILE_BYTES {
        return Err(KeyringError::ProtectedIdentityFileTooLarge {
            actual: raw_bytes.len() as u64,
            max: MAX_PROTECTED_IDENTITY_FILE_BYTES,
        });
    }

    let raw =
        std::str::from_utf8(raw_bytes).map_err(|_| KeyringError::ProtectedIdentityDecryptFailed)?;

    // Extract the age-armored block (skip comment header lines)
    let armor_start =
        protected_armor_offset_in(raw_bytes).ok_or(KeyringError::ProtectedIdentityDecryptFailed)?;
    let armored = &raw[armor_start..];

    // Fixed-size zeroizing buffer: the plaintext is always shorter than the
    // armored ciphertext, so it never grows (no abandoned reallocations).
    let decrypted = seclusor_crypto::decrypt_armored_with_passphrase_bounded(
        armored.as_bytes(),
        passphrase,
        raw_bytes.len(),
    )
    .map_err(|err| match err {
        err @ (seclusor_crypto::CryptoError::ScryptWorkFactorTooHigh { .. }
        | seclusor_crypto::CryptoError::HeaderTooLarge { .. }) => KeyringError::Crypto(err),
        _ => KeyringError::ProtectedIdentityDecryptFailed,
    })?;

    // Validate in place so the only owned copy is itself zeroizing.
    let inner =
        std::str::from_utf8(&decrypted).map_err(|_| KeyringError::ProtectedIdentityNotUtf8)?;
    Ok(Zeroizing::new(inner.to_owned()))
}

/// Load identities from an identity file, autodetecting plaintext vs protected.
///
/// If the file is passphrase-protected and no passphrase is provided, returns
/// `ProtectedIdentityNoPassphrase`. If plaintext, the passphrase is ignored.
///
/// Access preflight (Unix `0600` + owner) runs **before** any format detection
/// or secret-body read so insecure files fail closed without probing contents.
pub fn load_identity_file_auto(
    path: impl AsRef<Path>,
    passphrase: Option<&SecretString>,
) -> Result<Vec<Identity>> {
    let path = path.as_ref();
    let _acl_warning_scope = seclusor_crypto::acl::warning_scope();
    seclusor_crypto::assert_identity_file_access(path)?;
    if is_passphrase_protected_identity(path)? {
        match passphrase {
            Some(pp) => load_identity_file_with_passphrase(path, pp),
            None => Err(KeyringError::ProtectedIdentityNoPassphrase),
        }
    } else {
        Ok(seclusor_crypto::load_identity_file(path)?)
    }
}

/// At-rest protection of an identity file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityFileProtection {
    /// Plaintext `AGE-SECRET-KEY-...` lines.
    Plaintext,
    /// Passphrase-protected (age scrypt, ASCII-armored body).
    Protected,
}

impl IdentityFileProtection {
    /// Stable lowercase label (`plaintext` / `protected`) for machine output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Protected => "protected",
        }
    }
}

/// Classify in-memory identity file bytes as plaintext or passphrase-protected.
///
/// Uses the same detection rule as [`is_passphrase_protected_identity`].
pub fn identity_file_protection(raw: &[u8]) -> IdentityFileProtection {
    if protected_armor_offset_in(raw).is_some() {
        IdentityFileProtection::Protected
    } else {
        IdentityFileProtection::Plaintext
    }
}

/// Passphrase-protected identity file bytes that have already been decrypted in
/// memory with the new passphrase and shown to yield the expected recipients.
///
/// Holds only public header metadata and ciphertext. `Debug` is redacted.
pub struct VerifiedProtectedIdentity {
    bytes: Vec<u8>,
}

impl VerifiedProtectedIdentity {
    /// The staged file contents, ready for an atomic replace.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for VerifiedProtectedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedProtectedIdentity")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Result of [`prepare_identity_passphrase_change`]: nothing has been written.
#[derive(Debug)]
pub struct PreparedPassphraseChange {
    /// Recipients (`age1...`) derived from the identities, in file order.
    pub recipients: Vec<String>,
    /// Protection of the input before the change.
    pub from: IdentityFileProtection,
    staged: VerifiedProtectedIdentity,
}

impl PreparedPassphraseChange {
    /// The verified replacement file contents.
    pub fn staged(&self) -> &VerifiedProtectedIdentity {
        &self.staged
    }
}

/// Prepare a change of the passphrase protecting an identity file, in memory.
///
/// `raw` must be the exact bytes read from the file (the caller keeps them as
/// its compare-and-swap snapshot). `path` is used only for error context; this
/// function performs no I/O.
///
/// Steps, failing closed at each:
/// 1. Size cap, then classify plaintext vs protected.
/// 2. A protected input requires `current`; a plaintext input refuses one.
/// 3. `new` must be non-empty and differ from `current`.
/// 4. Decrypt (protected) or take the plaintext as-is, parse **all**
///    identities, and derive their recipients in file order.
/// 5. Every `# public key:` comment, in the outer header and inside the
///    identity text, must name a derived recipient
///    ([`KeyringError::IdentityPublicKeyMismatch`] otherwise). Comments are
///    never trusted on their own; absent comments are allowed.
/// 6. Re-encrypt the identity text unchanged under `new` with the shared
///    protected-file formatter.
/// 7. Self-lockout check: decrypt the staged bytes with `new` through the
///    loader's own decrypt path and require the exact same recipient list.
///
/// The identity, recipients and comment lines inside the file are preserved.
/// Existing copies of the original file keep working with the old passphrase;
/// this does not revoke anything.
pub fn prepare_identity_passphrase_change(
    raw: &[u8],
    path: &Path,
    current: Option<&SecretString>,
    new: &SecretString,
) -> Result<PreparedPassphraseChange> {
    if raw.len() > MAX_PROTECTED_IDENTITY_FILE_BYTES {
        return Err(KeyringError::ProtectedIdentityFileTooLarge {
            actual: raw.len() as u64,
            max: MAX_PROTECTED_IDENTITY_FILE_BYTES,
        });
    }

    let from = identity_file_protection(raw);
    match (from, current) {
        (IdentityFileProtection::Protected, None) => {
            return Err(KeyringError::ProtectedIdentityNoPassphrase)
        }
        (IdentityFileProtection::Plaintext, Some(_)) => {
            return Err(KeyringError::CurrentPassphraseForPlaintextIdentity)
        }
        _ => {}
    }

    if new.expose_secret().is_empty() {
        return Err(KeyringError::EmptyNewPassphrase);
    }
    if current.is_some_and(|current| current.expose_secret() == new.expose_secret()) {
        return Err(KeyringError::UnchangedPassphrase);
    }

    let mismatch = || KeyringError::IdentityPublicKeyMismatch {
        path: path.to_path_buf(),
    };

    // Inner identity text (zeroizing) plus any outer header to check.
    let (inner, outer_header) = match (from, current) {
        (IdentityFileProtection::Protected, Some(current)) => {
            let inner = decrypt_protected_identity_bytes(raw, current)?;
            (inner, Some(protected_outer_header(raw)?))
        }
        _ => {
            let text = std::str::from_utf8(raw).map_err(|_| KeyringError::IdentityFileNotUtf8)?;
            (Zeroizing::new(text.to_owned()), None)
        }
    };

    let recipients = derive_identity_recipients(&inner)?;
    if !advertised_keys_subset(&inner, &recipients) {
        return Err(mismatch());
    }
    if let Some(outer) = outer_header {
        if !advertised_keys_subset(outer, &recipients) {
            return Err(mismatch());
        }
    }

    let staged = format_protected_identity_file(&recipients, inner.as_bytes(), new)?;
    drop(inner);

    // Self-lockout verification through the loader's own detection, decrypt
    // and parse path. Any failure here means the staged bytes must not be
    // committed.
    ensure_loadable_protected_layout(&staged)?;
    let verified_inner = decrypt_protected_identity_bytes(&staged, new)
        .map_err(|_| KeyringError::StagedIdentityVerificationFailed)?;
    let verified = derive_identity_recipients(&verified_inner)
        .map_err(|_| KeyringError::StagedIdentityVerificationFailed)?;
    let staged_outer = protected_outer_header(&staged)
        .map_err(|_| KeyringError::StagedIdentityVerificationFailed)?;
    if verified != recipients
        || !advertised_keys_subset(&verified_inner, &verified)
        || !advertised_keys_subset(staged_outer, &verified)
    {
        return Err(KeyringError::StagedIdentityVerificationFailed);
    }

    Ok(PreparedPassphraseChange {
        recipients,
        from,
        staged: VerifiedProtectedIdentity { bytes: staged },
    })
}

/// Parse every identity in `text` and derive recipients in file order.
fn derive_identity_recipients(text: &str) -> Result<Vec<String>> {
    Ok(seclusor_crypto::parse_identity_file_contents(text)?
        .iter()
        .map(|identity| identity.to_public().to_string())
        .collect())
}

/// The comment header that precedes the armor block of a protected file.
fn protected_outer_header(raw: &[u8]) -> Result<&str> {
    let armor_start =
        protected_armor_offset_in(raw).ok_or(KeyringError::ProtectedIdentityDecryptFailed)?;
    let raw = std::str::from_utf8(raw).map_err(|_| KeyringError::ProtectedIdentityDecryptFailed)?;
    Ok(&raw[..armor_start])
}

/// Strict, allocation-free classification of one line for header validation.
///
/// `None`: not a public-key comment. `Some(Ok(key))`: a well-formed
/// `# public key: age1...` comment (label case-insensitive) with exactly one
/// token. `Some(Err(()))`: a public-key comment that is malformed (missing
/// value, extra tokens, or not a recipient). Non-label lines, including any
/// secret-key lines, are never copied.
fn strict_public_key_comment(line: &str) -> Option<std::result::Result<String, ()>> {
    const LABEL: &str = "public key:";
    let rest = line.trim().strip_prefix('#')?.trim_start();
    let head = rest.get(..LABEL.len())?;
    if !head.eq_ignore_ascii_case(LABEL) {
        return None;
    }
    let value = rest[LABEL.len()..].trim();
    let mut tokens = value.split_whitespace();
    match (tokens.next(), tokens.next()) {
        (Some(token), None) => Some(
            token
                .parse::<Recipient>()
                .map(|recipient| recipient.to_string())
                .map_err(|_| ()),
        ),
        _ => Some(Err(())),
    }
}

/// True when every `# public key:` comment line in `text` is well formed and
/// names one of `recipients`.
fn advertised_keys_subset(text: &str, recipients: &[String]) -> bool {
    text.lines()
        .all(|line| match strict_public_key_comment(line) {
            None => true,
            Some(Ok(key)) => recipients.contains(&key),
            Some(Err(())) => false,
        })
}

/// Resolve the primary platform seclusor config directory.
///
/// Order:
/// 1. Absolute `$XDG_CONFIG_HOME/seclusor` when set (relative values ignored)
/// 2. macOS: `$HOME/Library/Application Support/seclusor`
/// 3. Other Unix: `$HOME/.config/seclusor`
/// 4. Windows: `%APPDATA%\seclusor` (then `%USERPROFILE%\.config\seclusor`)
///
/// When absolute `XDG_CONFIG_HOME` is set on macOS, it **replaces** Application
/// Support as the primary root (not additive). For discovery, also see
/// [`legacy_seclusor_config_dirs`] which adds the documented `~/.config/seclusor`
/// compatibility root on macOS when XDG is unset.
pub fn seclusor_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = absolute_xdg_config_home() {
        return Some(xdg.join("seclusor"));
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("seclusor"),
        )
    }

    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let appdata = appdata.trim();
            if !appdata.is_empty() {
                return Some(PathBuf::from(appdata).join("seclusor"));
            }
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            let home = home.trim();
            if !home.is_empty() {
                return Some(PathBuf::from(home).join(".config").join("seclusor"));
            }
        }
        None
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(PathBuf::from(home).join(".config").join("seclusor"))
    }

    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Additional bounded config roots kept for operator-doc compatibility.
///
/// On macOS, docs historically used `~/.config/seclusor/` while the platform
/// primary is Application Support. That path is an explicit secondary root
/// only (still non-recursive, still no home walk). Empty on non-macOS.
pub fn legacy_seclusor_config_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut dirs = Vec::new();
        if absolute_xdg_config_home().is_none() {
            if let Some(home) = std::env::var_os("HOME") {
                if !home.is_empty() {
                    dirs.push(PathBuf::from(home).join(".config").join("seclusor"));
                }
            }
        }
        dirs
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Bounded identity-file search roots for public-key lookup.
///
/// For each config root (primary + legacy compatibility):
/// - `<config>/identities/` (dedicated directory; non-recursive; any non-hidden
///   regular file — **symlinks are skipped** via `DirEntry::file_type`)
/// - `<config>/` itself (direct files only; non-recursive; filtered by
///   [`is_config_root_identity_candidate`])
///
/// Does not walk `$HOME`, `$PATH`, or arbitrary environment overrides.
///
/// On macOS, an absolute `XDG_CONFIG_HOME` **replaces** the Application Support
/// primary (it is not additive). Relative `XDG_CONFIG_HOME` is ignored.
pub fn default_identity_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    for cfg in seclusor_config_dir()
        .into_iter()
        .chain(legacy_seclusor_config_dirs())
    {
        for root in [cfg.join("identities"), cfg] {
            if seen.insert(root.clone()) {
                roots.push(root);
            }
        }
    }
    roots
}

/// Parse a public key from identity-file header comments (public metadata only).
///
/// Recognizes comment lines of the form `# public key: age1...` with
/// case-insensitive label matching (`# Public key:` included). Stops at the
/// first non-comment body/armor line when used via incremental readers.
/// Does not decrypt passphrase-protected bodies.
pub fn parse_public_key_from_identity_header(header: &str) -> Option<String> {
    for line in header.lines() {
        match classify_identity_header_line(line) {
            HeaderLine::PublicKey(pk) => return Some(pk),
            HeaderLine::Comment => continue,
            HeaderLine::Body => break,
        }
    }
    None
}

/// Read public-key metadata from an identity file with a bounded header read.
///
/// Reads **comment lines only** (through newline). At the first non-comment
/// body/armor line, stops after the first non-whitespace body byte without
/// buffering the remainder of that line (so secret material is not pulled into
/// memory during discovery). Total header bytes are capped by
/// [`MAX_IDENTITY_PUBLIC_METADATA_BYTES`].
///
/// Returns `Ok(None)` when the header has no recognizable public-key comment.
/// Does not enforce 0600/ownership — those gates run only when loading secrets.
pub fn read_identity_file_public_key(path: impl AsRef<Path>) -> Result<Option<String>> {
    let path = path.as_ref();
    let mut file = File::open(path)?;
    let mut limited =
        std::io::Read::by_ref(&mut file).take(MAX_IDENTITY_PUBLIC_METADATA_BYTES as u64);
    read_identity_public_key_from_reader(&mut limited)
}

/// Public-key metadata scan over an arbitrary reader.
///
/// `pub(crate)` test seam for the no-read-ahead regression (poison readers).
/// Not a consumer API — callers should use [`read_identity_file_public_key`].
///
/// Stops without read-ahead into body lines: once a non-whitespace byte that
/// is not `#` is observed, returns `Ok(None)` (or the key if found earlier)
/// without consuming further bytes from that line.
pub(crate) fn read_identity_public_key_from_reader<R: Read>(
    reader: &mut R,
) -> Result<Option<String>> {
    let mut total = 0usize;
    loop {
        match read_next_header_line(reader, &mut total)? {
            HeaderScan::PublicKey(pk) => return Ok(Some(pk)),
            HeaderScan::Continue => continue,
            HeaderScan::Stop => return Ok(None),
            HeaderScan::Eof => return Ok(None),
        }
    }
}

/// Locate the unique identity file whose header advertises `public_key`.
///
/// `public_key` must parse as an age recipient (`age1...`). Discovery is limited
/// to [`default_identity_search_roots`]. Matching uses public metadata only.
///
/// Errors:
/// - [`KeyringError::InvalidIdentityPublicKey`] — bad encoding
/// - [`KeyringError::IdentityPublicKeyNotFound`] — no match
/// - [`KeyringError::AmbiguousIdentityPublicKey`] — two or more matches
pub fn find_identity_path_by_public_key(public_key: &str) -> Result<PathBuf> {
    let want = normalize_public_key(public_key)?;
    let mut matches = Vec::new();

    for root in default_identity_search_roots() {
        if !root.is_dir() {
            continue;
        }
        let is_identities_dir = root
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "identities");

        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            // Dedicated identities/ dir: any non-hidden regular file.
            // Config root: only compatibility identity filename patterns.
            if !is_identities_dir && !is_config_root_identity_candidate(name) {
                continue;
            }

            match read_identity_file_public_key(&path) {
                Ok(Some(found)) => {
                    if found == want {
                        matches.push(path);
                    }
                }
                Ok(None) => {}
                // Skip unreadable candidates during discovery.
                Err(_) => continue,
            }
        }
    }

    matches.sort();
    match matches.len() {
        0 => Err(KeyringError::IdentityPublicKeyNotFound),
        1 => Ok(matches.remove(0)),
        _ => Err(KeyringError::AmbiguousIdentityPublicKey { paths: matches }),
    }
}

/// Resolve and load the identity file matching `public_key` (narrow load).
///
/// Performs discovery via public metadata, then loads only the matched path
/// through [`load_identity_file_auto`] (access preflight + optional passphrase).
///
/// After load, verifies that at least one loaded identity's derived public key
/// equals the requested key (header comments are untrusted). Mismatch yields
/// [`KeyringError::IdentityPublicKeyMismatch`].
pub fn load_identity_by_public_key(
    public_key: &str,
    passphrase: Option<&SecretString>,
) -> Result<Vec<Identity>> {
    let want = normalize_public_key(public_key)?;
    let path = find_identity_path_by_public_key(&want)?;
    let identities = load_identity_file_auto(&path, passphrase)?;
    let matches = identities
        .iter()
        .any(|identity| identity.to_public().to_string() == want);
    if !matches {
        return Err(KeyringError::IdentityPublicKeyMismatch { path });
    }
    Ok(identities)
}

fn normalize_public_key(public_key: &str) -> Result<String> {
    let trimmed = public_key.trim();
    if trimmed.is_empty() {
        return Err(KeyringError::InvalidIdentityPublicKey);
    }
    let recipient = trimmed
        .parse::<Recipient>()
        .map_err(|_| KeyringError::InvalidIdentityPublicKey)?;
    Ok(recipient.to_string())
}

fn absolute_xdg_config_home() -> Option<PathBuf> {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok()?;
    let xdg = xdg.trim();
    if xdg.is_empty() {
        return None;
    }
    let path = PathBuf::from(xdg);
    // XDG Base Directory Spec: XDG_CONFIG_HOME must be absolute.
    if path.is_absolute() {
        Some(path)
    } else {
        None
    }
}

/// Compatibility filename filter for files living directly under a config root.
///
/// The dedicated `identities/` directory accepts any non-hidden regular file.
/// Config-root scans are narrower to avoid treating every operator file as an
/// identity candidate (ambiguity / exposure / DoS).
///
/// Accepted names (case-insensitive):
/// - `identity`
/// - `identity.txt`
/// - `identity*.txt`
/// - `*.identity`
pub fn is_config_root_identity_candidate(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "identity" || lower == "identity.txt" {
        return true;
    }
    if lower.starts_with("identity") && lower.ends_with(".txt") {
        return true;
    }
    lower.ends_with(".identity")
}

enum HeaderLine {
    PublicKey(String),
    Comment,
    Body,
}

fn classify_identity_header_line(line: &str) -> HeaderLine {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return HeaderLine::Comment;
    }
    if let Some(pk) = public_key_from_comment_line(line) {
        return HeaderLine::PublicKey(pk);
    }
    if trimmed.starts_with('#') {
        return HeaderLine::Comment;
    }
    HeaderLine::Body
}

fn public_key_from_comment_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('#') {
        return None;
    }
    let rest = trimmed[1..].trim_start();
    let lower = rest.to_ascii_lowercase();
    const LABEL: &str = "public key:";
    if !lower.starts_with(LABEL) {
        return None;
    }
    // Slice using the original `rest` length of the label (ASCII-only).
    let value = rest[LABEL.len()..].trim();
    if value.is_empty() || !value.starts_with("age1") {
        return None;
    }
    // Reject if extra tokens / trailing junk after the key (first whitespace).
    let token = value.split_whitespace().next().unwrap_or(value);
    token.parse::<Recipient>().ok().map(|r| r.to_string())
}

enum HeaderScan {
    PublicKey(String),
    Continue,
    /// Hit a body/armor line (or byte budget); do not read further body bytes.
    Stop,
    Eof,
}

/// Read the next header unit from `reader`.
///
/// Blank and comment lines are fully consumed through `\n` (within the remaining
/// byte budget). Body lines are detected from the first non-whitespace byte; if
/// that byte is not `#`, scanning stops **without** reading the rest of the line.
fn read_next_header_line<R: Read>(reader: &mut R, total: &mut usize) -> Result<HeaderScan> {
    if *total >= MAX_IDENTITY_PUBLIC_METADATA_BYTES {
        return Ok(HeaderScan::Stop);
    }

    let mut byte = [0u8; 1];
    // Skip leading ASCII whitespace except newlines (those end a blank line).
    let first = loop {
        if *total >= MAX_IDENTITY_PUBLIC_METADATA_BYTES {
            return Ok(HeaderScan::Stop);
        }
        match reader.read(&mut byte)? {
            0 => return Ok(HeaderScan::Eof),
            _ => {
                *total += 1;
                match byte[0] {
                    b'\n' => return Ok(HeaderScan::Continue), // blank line
                    b'\r' | b' ' | b'\t' => continue,
                    other => break other,
                }
            }
        }
    };

    // Body / armor / secret line: stop without reading any further bytes.
    if first != b'#' {
        return Ok(HeaderScan::Stop);
    }

    // Comment line: accumulate through newline (or budget), then classify.
    let mut line = vec![b'#'];
    loop {
        if *total >= MAX_IDENTITY_PUBLIC_METADATA_BYTES {
            break;
        }
        match reader.read(&mut byte)? {
            0 => break,
            _ => {
                *total += 1;
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
        }
    }

    let text = String::from_utf8_lossy(&line);
    match classify_identity_header_line(text.trim_end_matches(['\n', '\r'])) {
        HeaderLine::PublicKey(pk) => Ok(HeaderScan::PublicKey(pk)),
        HeaderLine::Comment => Ok(HeaderScan::Continue),
        // A '#' line that classify treats as body shouldn't happen; treat as stop.
        HeaderLine::Body => Ok(HeaderScan::Stop),
    }
}

/// Parse recipient entries from file contents.
///
/// Empty lines and comments (`#`) are ignored.
pub fn parse_recipient_file_contents(contents: &str) -> Result<Vec<Recipient>> {
    let mut recipients = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let recipient =
            line.parse::<Recipient>()
                .map_err(|_| KeyringError::InvalidRecipientLine {
                    line: line_number + 1,
                })?;
        recipients.push(recipient);
    }

    if recipients.is_empty() {
        return Err(KeyringError::EmptyRecipientSet);
    }

    Ok(recipients)
}

/// Discover recipients from a file path.
pub fn discover_recipients_from_file(path: impl AsRef<Path>) -> Result<Vec<Recipient>> {
    let contents = read_utf8_file_with_limit(
        path.as_ref(),
        MAX_RECIPIENT_SOURCE_BYTES,
        "recipient file",
        KeyringError::InvalidRecipientFileEncoding,
    )?;
    parse_recipient_file_contents(&contents)
}

/// Discover recipients from an environment variable.
pub fn discover_recipients_from_env_var(env_var: &str) -> Result<Vec<Recipient>> {
    let value = std::env::var(env_var).map_err(|_| KeyringError::RecipientEnvVarMissing {
        env_var: env_var.to_string(),
    })?;

    if value.len() > MAX_RECIPIENT_SOURCE_BYTES {
        return Err(KeyringError::RecipientSourceTooLarge {
            input: "recipient env var",
            actual: value.len(),
            max: MAX_RECIPIENT_SOURCE_BYTES,
        });
    }

    parse_recipients_env_value(&value)
}

/// Discover recipients from configured sources and return a de-duplicated set.
pub fn discover_recipients(opts: &RecipientDiscoveryOptions) -> Result<Vec<Recipient>> {
    if opts.recipient_file.is_none() && opts.recipient_env_var.is_none() {
        return Err(KeyringError::MissingRecipientSources);
    }

    let mut recipients = Vec::new();

    if let Some(path) = &opts.recipient_file {
        recipients.extend(discover_recipients_from_file(path)?);
    }

    if let Some(env_var) = &opts.recipient_env_var {
        recipients.extend(discover_recipients_from_env_var(env_var)?);
    }

    dedupe_recipients(&mut recipients);

    if recipients.is_empty() {
        return Err(KeyringError::EmptyRecipientSet);
    }

    Ok(recipients)
}

/// Rekey bundle ciphertext by decrypting with old identities and encrypting with new recipients.
///
/// The plaintext is carried over byte for byte: a secrets-document interior
/// keeps its `schema_version` and `recipients` metadata. Use the codec's
/// document functions to rewrite a secrets document to a new recipient set.
pub fn rekey_bundle_ciphertext(
    ciphertext: &[u8],
    old_identities: &[Identity],
    new_recipients: &[Recipient],
) -> Result<Vec<u8>> {
    let plaintext = seclusor_crypto::decrypt(ciphertext, old_identities)?;
    Ok(seclusor_crypto::encrypt(&plaintext, new_recipients)?)
}

/// Rekey a single inline ciphertext value (`sec:age:v1:<base64>`).
pub fn rekey_inline_value(
    inline_ciphertext: &str,
    old_identities: &[Identity],
    new_recipients: &[Recipient],
) -> Result<String> {
    let plaintext = seclusor_crypto::decrypt_inline_value(inline_ciphertext, old_identities)?;
    Ok(seclusor_crypto::encrypt_inline_value(
        &plaintext,
        new_recipients,
    )?)
}

/// Rekey all inline ciphertext values in a secrets document.
///
/// Plaintext values and `ref` credentials are preserved as-is. A document that
/// records `recipients` metadata has it replaced by `new_recipients`; a key listed
/// more than once is encrypted to and recorded once. The schema
/// version is re-derived: v1.2.0 when any value is now encrypted to hybrid
/// post-quantum keys (see `SecretsFile::restamp_schema_version`).
pub fn rekey_inline_document(
    secrets: &SecretsFile,
    old_identities: &[Identity],
    new_recipients: &[Recipient],
) -> Result<SecretsFile> {
    validate_strict(secrets)?;
    // Encrypt to the same set that is recorded: one stanza per distinct key.
    let mut deduped = new_recipients.to_vec();
    dedupe_recipients(&mut deduped);
    let new_recipients = deduped.as_slice();

    let mut out = secrets.clone();
    let mut rekeyed_any = false;
    for project in &mut out.projects {
        for (key, credential) in &mut project.credentials {
            match (&credential.value, &credential.reference) {
                (Some(value), None) => {
                    if !value.starts_with(INLINE_CIPHERTEXT_PREFIX) {
                        continue;
                    }

                    let plaintext = seclusor_crypto::decrypt_inline_value(value, old_identities)?;
                    let plaintext = String::from_utf8(plaintext).map_err(|_| {
                        KeyringError::NonUtf8InlineValue {
                            project: project.project_slug.clone(),
                            key: key.clone(),
                        }
                    })?;
                    let rekeyed = seclusor_crypto::encrypt_inline_value(
                        plaintext.as_bytes(),
                        new_recipients,
                    )?;
                    credential.value = Some(rekeyed);
                    rekeyed_any = true;
                }
                (None, Some(_)) => {}
                (Some(_), Some(_)) | (None, None) => {
                    return Err(KeyringError::InvalidCredentialShape {
                        project: project.project_slug.clone(),
                        key: key.clone(),
                    });
                }
            }
        }
    }

    // Recorded `recipients` metadata names who the document is written to. Keeping
    // the old set would let a later ordinary edit re-encrypt to recipients this
    // rekey retired, so it is replaced by the new set (which also stamps it).
    if out.recipients.is_some() {
        out.establish_recipients(
            new_recipients
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        )?;
    }
    let hybrid_targets = new_recipients
        .iter()
        .any(|recipient| matches!(recipient.kind(), seclusor_crypto::RecipientKind::Hybrid));
    out.restamp_schema_version(rekeyed_any && hybrid_targets);
    validate_strict(&out)?;
    Ok(out)
}

fn parse_recipients_env_value(value: &str) -> Result<Vec<Recipient>> {
    let mut recipients = Vec::new();

    for (index, token) in value
        .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
        .filter(|token| !token.is_empty())
        .enumerate()
    {
        let recipient = token
            .parse::<Recipient>()
            .map_err(|_| KeyringError::InvalidRecipientToken { index })?;
        recipients.push(recipient);
    }

    if recipients.is_empty() {
        return Err(KeyringError::EmptyRecipientSet);
    }

    Ok(recipients)
}

fn dedupe_recipients(recipients: &mut Vec<Recipient>) {
    let mut seen = HashSet::new();
    recipients.retain(|recipient| seen.insert(recipient.to_string()));
}

/// Refuse identity-file paths inside a repository working tree.
///
/// The same guard `generate_identity_file*` applies before creating a file;
/// callers rewriting an existing identity file in place run it first.
pub fn check_identity_file_pathguard(path: impl AsRef<Path>) -> Result<()> {
    enforce_identity_file_pathguard(path.as_ref())
}

fn enforce_identity_file_pathguard(path: &Path) -> Result<()> {
    let target = canonicalize_target_path(path)?;

    // Anchor detection to target ancestry so callers running outside the repo
    // cannot bypass pathguard with absolute in-repo paths.
    let target_anchor = target.parent().unwrap_or(target.as_path());
    if let Some(repo_root) = detect_repo_root(target_anchor)? {
        if target.starts_with(&repo_root) {
            return Err(KeyringError::IdentityFilePathBlocked {
                path: target,
                repo_root,
            });
        }
    }

    // Fallback to cwd ancestry for relative paths and boundary-hint workflows.
    let cwd = fs::canonicalize(std::env::current_dir()?)?;
    if let Some(repo_root) = detect_repo_root(&cwd)? {
        if target.starts_with(&repo_root) {
            return Err(KeyringError::IdentityFilePathBlocked {
                path: target,
                repo_root,
            });
        }
    }

    Ok(())
}

fn canonicalize_target_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut probe = absolute.clone();
    let mut suffix = Vec::<OsString>::new();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());

        let Some(parent) = probe.parent() else {
            break;
        };
        probe = parent.to_path_buf();
    }

    let mut canonical = fs::canonicalize(&probe)?;
    for segment in suffix.iter().rev() {
        canonical.push(segment);
    }
    Ok(canonical)
}

fn detect_repo_root(start: &Path) -> Result<Option<PathBuf>> {
    let mut current = start.to_path_buf();
    for _ in 0..=MAX_REPO_ROOT_SEARCH_DEPTH {
        if is_repo_root_marker(&current)? {
            return Ok(Some(current));
        }

        let Some(parent) = current.parent() else {
            break;
        };
        current = parent.to_path_buf();
    }

    Ok(None)
}

fn is_repo_root_marker(dir: &Path) -> Result<bool> {
    if dir.join(".git").exists() {
        return Ok(true);
    }

    if dir.join("schemas").is_dir() && dir.join("config").is_dir() {
        return Ok(true);
    }

    let cargo_toml = dir.join("Cargo.toml");
    if cargo_toml.is_file() {
        let metadata = fs::metadata(&cargo_toml)?;
        if metadata.len() <= 128 * 1024 {
            let contents = fs::read_to_string(cargo_toml)?;
            if contents.contains("[workspace]") {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn create_new_identity_file(path: &Path) -> Result<File> {
    let parent = path
        .parent()
        .filter(|part| !part.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    seclusor_crypto::acl::reject_writable_directory_acl(parent)?;

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path);

    let file = file.map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            KeyringError::IdentityFileAlreadyExists {
                path: path.to_path_buf(),
            }
        } else {
            err.into()
        }
    })?;
    if let Err(err) = seclusor_crypto::acl::prepare_private_file(&file, path) {
        drop(file);
        fs::remove_file(path)?;
        return Err(err.into());
    }
    Ok(file)
}

fn read_utf8_file_with_limit(
    path: &Path,
    max: usize,
    input: &'static str,
    encoding_error: KeyringError,
) -> Result<String> {
    let actual = fs::metadata(path)?.len();
    if actual > max as u64 {
        return Err(KeyringError::RecipientSourceTooLarge {
            input,
            actual: actual as usize,
            max,
        });
    }

    let mut file = File::open(path)?;
    let mut limited = std::io::Read::by_ref(&mut file).take((max as u64) + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;

    if bytes.len() > max {
        return Err(KeyringError::RecipientSourceTooLarge {
            input,
            actual: bytes.len(),
            max,
        });
    }

    String::from_utf8(bytes).map_err(|_| encoding_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use seclusor_core::Credential;
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn env_lock() -> &'static Mutex<()> {
        static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        ENV_LOCK.get_or_init(|| Mutex::new(()))
    }

    fn cwd_lock() -> &'static Mutex<()> {
        static CWD_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        CWD_LOCK.get_or_init(|| Mutex::new(()))
    }

    fn unique_repo_relative_path(prefix: &str) -> PathBuf {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        PathBuf::from(format!("{prefix}-{}-{now}.txt", std::process::id()))
    }

    fn fixture_rekey_document(old_recipient: &Recipient) -> SecretsFile {
        let mut sf = SecretsFile::new("demo");
        sf.projects[0].credentials.insert(
            "PLAIN".to_string(),
            Credential::with_value("secret", "plain-value"),
        );
        sf.projects[0].credentials.insert(
            "REF_ONLY".to_string(),
            Credential::with_ref("ref", "vault://path"),
        );
        let inline = seclusor_crypto::encrypt_inline_value(
            b"encrypted-value",
            std::slice::from_ref(old_recipient),
        )
        .expect("inline encryption");
        sf.projects[0]
            .credentials
            .insert("ENC".to_string(), Credential::with_value("secret", &inline));
        sf
    }

    #[test]
    fn generate_identity_produces_parseable_material() {
        let generated = generate_identity(seclusor_crypto::RecipientKind::Classic);
        assert!(generated.identity.starts_with("AGE-SECRET-KEY-"));
        assert!(generated.recipient.starts_with("age1"));
        let identities =
            seclusor_crypto::parse_identities([generated.identity]).expect("identity should parse");
        let recipients = seclusor_crypto::parse_recipients([generated.recipient])
            .expect("recipient should parse");
        assert_eq!(identities.len(), 1);
        assert_eq!(recipients.len(), 1);
    }

    #[test]
    fn generate_identity_file_writes_expected_content() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");

        let generated = generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic)
            .expect("identity file generation should work");
        let contents = fs::read_to_string(&path).expect("read generated file");

        assert!(contents.contains("# public key: "));
        assert!(contents.contains(&generated.recipient));
        assert!(contents.contains(&generated.identity));
    }

    #[test]
    fn generate_identity_file_rejects_path_under_repo_root() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let path = unique_repo_relative_path("identity-pathguard-test");

        let err = match generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic) {
            Ok(_) => panic!("pathguard must reject repo-root path"),
            Err(err) => err,
        };
        assert!(matches!(err, KeyringError::IdentityFilePathBlocked { .. }));

        // Ensure the test does not leave local artifacts in repo paths.
        assert!(!path.exists());
    }

    #[test]
    fn generate_identity_file_allows_path_outside_repo_root() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        let result = generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic);
        assert!(result.is_ok());
        assert!(path.exists());
    }

    #[test]
    fn generate_identity_file_rejects_repo_target_when_cwd_outside_repo() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let original_cwd = std::env::current_dir().expect("current dir");
        let outside = tempfile::tempdir().expect("temp dir");
        std::env::set_current_dir(outside.path()).expect("set cwd");

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("repo root")
            .to_path_buf();
        let target = repo_root.join(unique_repo_relative_path("identity-pathguard-abs-test"));

        let err = match generate_identity_file(&target, seclusor_crypto::RecipientKind::Classic) {
            Ok(_) => panic!("must reject in-repo target regardless of cwd"),
            Err(err) => err,
        };
        assert!(matches!(err, KeyringError::IdentityFilePathBlocked { .. }));
        assert!(!target.exists());

        std::env::set_current_dir(original_cwd).expect("restore cwd");
    }

    #[test]
    fn generate_identity_file_fails_if_exists() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        fs::write(&path, "already-present\n").expect("create file");

        let err = match generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic) {
            Ok(_) => panic!("must fail for existing file"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            KeyringError::IdentityFileAlreadyExists { .. }
        ));
    }

    #[test]
    #[cfg(unix)]
    fn generate_identity_file_sets_unix_0600_permissions() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic)
            .expect("generation should work");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn generate_identity_file_clears_inherited_acl() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        exacl::setfacl(
            &[dir.path()],
            &[exacl::AclEntry::allow_user(
                "root",
                exacl::Perm::READ,
                exacl::Flag::FILE_INHERIT,
            )],
            None,
        )
        .expect("set inheritable ACL");
        let path = dir.path().join("identity.txt");
        generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic)
            .expect("generation should clear inherited ACL");
        assert!(exacl::getfacl(&path, None).expect("read ACL").is_empty());
    }

    #[test]
    fn parse_recipient_file_contents_handles_comments_and_blank_lines() {
        let recipient = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let contents = format!("# comment\n\n{recipient}\n");
        let recipients = parse_recipient_file_contents(&contents).expect("parse should work");
        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].to_string(), recipient);
    }

    #[test]
    fn parse_recipient_file_contents_reports_line_number() {
        let valid = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let err = parse_recipient_file_contents(&format!("{valid}\nnot-a-recipient"))
            .expect_err("parse should fail");
        assert!(matches!(
            err,
            KeyringError::InvalidRecipientLine { line: 2 }
        ));
    }

    #[test]
    fn discover_recipients_from_file_rejects_oversized_input() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("recipients.txt");
        let file = File::create(&path).expect("create file");
        file.set_len((MAX_RECIPIENT_SOURCE_BYTES as u64) + 1)
            .expect("set len");
        drop(file);

        let err = discover_recipients_from_file(&path).expect_err("must fail");
        assert!(matches!(err, KeyringError::RecipientSourceTooLarge { .. }));
    }

    #[test]
    fn discover_recipients_from_env_var_parses_delimiters() {
        let _guard = env_lock().lock().expect("lock env");
        let env_var = "SECLUSOR_RECIPIENTS_TEST_D4A_PARSE";
        let r1 = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let r2 = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        std::env::set_var(env_var, format!("{r1},{r2}\n{r1}"));

        let recipients = discover_recipients_from_env_var(env_var).expect("env parse should work");
        std::env::remove_var(env_var);

        assert_eq!(recipients.len(), 3);
    }

    #[test]
    fn discover_recipients_combines_sources_and_dedupes() {
        let _guard = env_lock().lock().expect("lock env");
        let env_var = "SECLUSOR_RECIPIENTS_TEST_D4A_DEDUPE";
        let r1 = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let r2 = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let dir = tempfile::tempdir().expect("temp dir");
        let file_path = dir.path().join("recipients.txt");
        fs::write(&file_path, format!("# file list\n{r1}\n")).expect("write file");
        std::env::set_var(env_var, format!("{r1},{r2}"));

        let opts = RecipientDiscoveryOptions {
            recipient_file: Some(file_path),
            recipient_env_var: Some(env_var.to_string()),
        };
        let recipients = discover_recipients(&opts).expect("discover should work");
        std::env::remove_var(env_var);

        assert_eq!(recipients.len(), 2);
    }

    #[test]
    fn discover_recipients_requires_source() {
        let err =
            discover_recipients(&RecipientDiscoveryOptions::default()).expect_err("must fail");
        assert!(matches!(err, KeyringError::MissingRecipientSources));
    }

    #[test]
    fn generate_protected_identity_file_roundtrip() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity-protected.txt");
        let passphrase = SecretString::from("test-passphrase-42");

        let generated = generate_identity_file_with_passphrase(
            &path,
            &passphrase,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("protected generation should work");

        // File contains armor marker
        let contents = fs::read_to_string(&path).expect("read file");
        assert!(contents.contains(AGE_ARMOR_BEGIN));
        // Public key visible in header comment
        assert!(contents.contains(&format!("# Public key: {}", generated.recipient)));
        // Secret key NOT visible in file
        assert!(!contents.contains("AGE-SECRET-KEY-"));

        // Verify size is well under 8 KiB limit
        let size = fs::metadata(&path).expect("metadata").len();
        assert!(
            size < MAX_PROTECTED_IDENTITY_FILE_BYTES as u64,
            "protected identity should be well under {} bytes, was {}",
            MAX_PROTECTED_IDENTITY_FILE_BYTES,
            size
        );

        // Roundtrip: load with correct passphrase
        let identities =
            load_identity_file_with_passphrase(&path, &passphrase).expect("load should work");
        assert_eq!(identities.len(), 1);

        // The loaded identity can decrypt something encrypted to the recipient
        let recipient: Recipient = generated.recipient.parse().expect("parse recipient");
        let ciphertext =
            seclusor_crypto::encrypt(b"test-payload", std::slice::from_ref(&recipient))
                .expect("encrypt");
        let decrypted =
            seclusor_crypto::decrypt(&ciphertext, &identities).expect("decrypt should work");
        assert_eq!(decrypted, b"test-payload");
    }

    #[test]
    fn load_protected_identity_wrong_passphrase() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity-wrong-pp.txt");
        let passphrase = SecretString::from("alpha-green-42");
        let bad = SecretString::from("beta-red-99");

        generate_identity_file_with_passphrase(
            &path,
            &passphrase,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate");

        let err = match load_identity_file_with_passphrase(&path, &bad) {
            Ok(_) => panic!("must fail with incorrect passphrase"),
            Err(e) => e,
        };
        assert!(matches!(err, KeyringError::ProtectedIdentityDecryptFailed));
        // Error message must not contain either passphrase value
        let msg = err.to_string();
        assert!(!msg.contains("alpha-green"));
        assert!(!msg.contains("beta-red"));
    }

    /// Rewrite the scrypt work factor inside a protected identity file's
    /// armor. The header MAC no longer matches, but the work-factor check
    /// runs before any key derivation.
    fn with_protected_work_factor(file: &str, log_n: u8) -> String {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let begin = file.find(AGE_ARMOR_BEGIN).expect("armor begin");
        let (comments, armored) = file.split_at(begin);
        let mut lines = armored.lines();
        let first = lines.next().expect("begin line");
        let body: String = lines
            .by_ref()
            .take_while(|line| !line.starts_with("-----END"))
            .collect();
        let mut binary = STANDARD.decode(body).expect("armor base64");
        let stanza = binary
            .windows(10)
            .position(|w| w == b"-> scrypt ")
            .expect("scrypt stanza");
        let line_end = stanza + binary[stanza..].iter().position(|b| *b == b'\n').unwrap();
        let factor_start = stanza
            + binary[stanza..line_end]
                .iter()
                .rposition(|b| *b == b' ')
                .unwrap()
            + 1;
        binary.splice(factor_start..line_end, log_n.to_string().into_bytes());
        let encoded = STANDARD.encode(&binary);
        let mut out = format!("{comments}{first}\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END AGE ENCRYPTED FILE-----\n");
        out
    }

    #[test]
    fn load_protected_identity_reports_excessive_work_factor() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity-work-factor.txt");
        let passphrase = SecretString::from("alpha-green-42");
        generate_identity_file_with_passphrase(
            &path,
            &passphrase,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate");

        let original = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, with_protected_work_factor(&original, 23)).expect("write");

        let err = match load_identity_file_with_passphrase(&path, &passphrase) {
            Ok(_) => panic!("must refuse an excessive work factor"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                KeyringError::Crypto(seclusor_crypto::CryptoError::ScryptWorkFactorTooHigh {
                    required: 23,
                    max: 22
                })
            ),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("work factor 23"), "{msg}");
        assert!(!msg.contains("wrong passphrase"), "{msg}");
        assert!(!msg.contains("alpha-green"), "{msg}");
    }

    #[test]
    fn is_passphrase_protected_detects_formats() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");

        // Plaintext identity
        let plain_path = dir.path().join("plain.txt");
        generate_identity_file(&plain_path, seclusor_crypto::RecipientKind::Classic)
            .expect("generate plaintext");
        assert!(!is_passphrase_protected_identity(&plain_path).expect("detect plain"));

        // Protected identity
        let prot_path = dir.path().join("protected.txt");
        let passphrase = SecretString::from("detect-test");
        generate_identity_file_with_passphrase(
            &prot_path,
            &passphrase,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate protected");
        assert!(is_passphrase_protected_identity(&prot_path).expect("detect protected"));
    }

    #[test]
    fn load_identity_file_auto_plaintext() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("auto-plain.txt");
        generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic).expect("generate");

        // Plaintext: passphrase ignored
        let ids = load_identity_file_auto(&path, None).expect("load plain without passphrase");
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn load_identity_file_auto_protected_no_passphrase() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("auto-prot-no-pp.txt");
        let passphrase = SecretString::from("auto-test");
        generate_identity_file_with_passphrase(
            &path,
            &passphrase,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate");

        let err = match load_identity_file_auto(&path, None) {
            Ok(_) => panic!("must fail without passphrase"),
            Err(e) => e,
        };
        assert!(
            matches!(err, KeyringError::ProtectedIdentityNoPassphrase),
            "expected ProtectedIdentityNoPassphrase, got: {err}"
        );
    }

    #[test]
    fn load_identity_file_auto_protected_with_passphrase() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("auto-prot-with-pp.txt");
        let passphrase = SecretString::from("auto-test-2");
        generate_identity_file_with_passphrase(
            &path,
            &passphrase,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate");

        let ids = load_identity_file_auto(&path, Some(&passphrase)).expect("load");
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn protected_identity_file_size_limit_enforced() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("oversized.txt");

        // Write a file that exceeds the limit with valid-looking header
        let mut content = String::from("# comment\n");
        content.push_str(AGE_ARMOR_BEGIN);
        content.push('\n');
        while content.len() <= MAX_PROTECTED_IDENTITY_FILE_BYTES {
            content.push_str("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
        }
        fs::write(&path, &content).expect("write oversized");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("set perms");
        }

        let passphrase = SecretString::from("irrelevant");
        let err = match load_identity_file_with_passphrase(&path, &passphrase) {
            Ok(_) => panic!("must reject oversized file"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            KeyringError::ProtectedIdentityFileTooLarge { .. }
        ));
    }

    #[test]
    fn protected_identity_malformed_armor_fails_closed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("malformed.txt");

        // Has the marker but garbage content — must not fall back to plaintext
        let content = format!(
            "# Public key: age1fake\n{}\nnot-valid-age-data\n-----END AGE ENCRYPTED FILE-----\n",
            AGE_ARMOR_BEGIN
        );
        fs::write(&path, &content).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("set perms");
        }

        let passphrase = SecretString::from("any");
        let err = match load_identity_file_with_passphrase(&path, &passphrase) {
            Ok(_) => panic!("must fail on malformed armor"),
            Err(e) => e,
        };
        assert!(matches!(err, KeyringError::ProtectedIdentityDecryptFailed));
    }

    #[test]
    fn rekey_bundle_ciphertext_rotates_recipient_set() {
        let old_identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let old_recipient = old_identity.to_public();
        let new_identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let new_recipient = new_identity.to_public();
        let plaintext = b"bundle secret payload";

        let ciphertext = seclusor_crypto::encrypt(plaintext, std::slice::from_ref(&old_recipient))
            .expect("encrypt");
        let rekeyed = rekey_bundle_ciphertext(
            &ciphertext,
            std::slice::from_ref(&old_identity),
            std::slice::from_ref(&new_recipient),
        )
        .expect("rekey bundle");

        let decrypted_new = seclusor_crypto::decrypt(&rekeyed, std::slice::from_ref(&new_identity))
            .expect("decrypt new");
        assert_eq!(decrypted_new, plaintext);

        let err = seclusor_crypto::decrypt(&rekeyed, std::slice::from_ref(&old_identity))
            .expect_err("old identity should fail after rekey");
        assert!(matches!(
            err,
            seclusor_crypto::CryptoError::DecryptionFailed
        ));
    }

    #[test]
    fn rekey_helpers_refuse_mixed_kind_targets() {
        let old_identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let old_recipient = old_identity.to_public();
        let hybrid = Identity::generate(seclusor_crypto::RecipientKind::Hybrid).to_public();
        let targets = [old_recipient.clone(), hybrid];

        let document = fixture_rekey_document(&old_recipient);
        let err = rekey_inline_document(&document, std::slice::from_ref(&old_identity), &targets)
            .expect_err("document");
        assert!(matches!(err, KeyringError::Crypto(_)), "{err}");
        let inline = document.projects[0].credentials["ENC"]
            .value
            .clone()
            .expect("inline value");
        let err = rekey_inline_value(&inline, std::slice::from_ref(&old_identity), &targets)
            .expect_err("value");
        assert!(matches!(err, KeyringError::Crypto(_)), "{err}");
        let bundle =
            seclusor_crypto::encrypt(b"{}", std::slice::from_ref(&old_recipient)).expect("bundle");
        let err = rekey_bundle_ciphertext(&bundle, std::slice::from_ref(&old_identity), &targets)
            .expect_err("bundle");
        assert!(matches!(err, KeyringError::Crypto(_)), "{err}");
    }

    #[test]
    fn rekey_inline_document_to_hybrid_stamps_schema_and_back() {
        let classic_identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let classic = classic_identity.to_public();
        let hybrid_identity = Identity::generate(seclusor_crypto::RecipientKind::Hybrid);
        let hybrid = hybrid_identity.to_public();
        let document = fixture_rekey_document(&classic);
        assert_eq!(document.schema_version, "v1.0.0");

        let forward = rekey_inline_document(
            &document,
            std::slice::from_ref(&classic_identity),
            std::slice::from_ref(&hybrid),
        )
        .expect("rekey to hybrid");
        assert_eq!(forward.schema_version, "v1.2.0");
        let value = forward.projects[0].credentials["ENC"]
            .value
            .as_deref()
            .expect("value");
        let census = seclusor_crypto::inline_recipient_stanza_census(value).expect("census");
        assert_eq!((census.classic, census.hybrid), (0, 1));

        let back = rekey_inline_document(
            &forward,
            std::slice::from_ref(&hybrid_identity),
            std::slice::from_ref(&classic),
        )
        .expect("rekey back to classic");
        assert_eq!(back.schema_version, "v1.0.0");
    }

    #[test]
    fn rekey_inline_document_replaces_recorded_recipients() {
        let classic_identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let classic = classic_identity.to_public();
        let retired = Identity::generate(seclusor_crypto::RecipientKind::Classic).to_public();
        let hybrid_identity = Identity::generate(seclusor_crypto::RecipientKind::Hybrid);
        let hybrid = hybrid_identity.to_public();
        let mut document = fixture_rekey_document(&classic);
        // Metadata requires every value to be encrypted.
        document.projects[0].credentials.remove("PLAIN");
        document
            .establish_recipients(vec![classic.to_string(), retired.to_string()])
            .expect("establish");
        assert_eq!(document.schema_version, "v1.1.0");

        let forward = rekey_inline_document(
            &document,
            std::slice::from_ref(&classic_identity),
            std::slice::from_ref(&hybrid),
        )
        .expect("rekey to hybrid");
        assert_eq!(forward.recipients, Some(vec![hybrid.to_string()]));
        assert_eq!(forward.schema_version, "v1.2.0");

        let back = rekey_inline_document(
            &forward,
            std::slice::from_ref(&hybrid_identity),
            std::slice::from_ref(&classic),
        )
        .expect("rekey back to classic");
        assert_eq!(back.recipients, Some(vec![classic.to_string()]));
        assert_eq!(back.schema_version, "v1.1.0");

        // A key listed twice is encrypted to and recorded once.
        let twice = rekey_inline_document(
            &back,
            std::slice::from_ref(&classic_identity),
            &[hybrid.clone(), hybrid.clone()],
        )
        .expect("rekey with a repeated key");
        assert_eq!(twice.recipients, Some(vec![hybrid.to_string()]));
        for credential in twice.projects[0].credentials.values() {
            if let Some(value) = credential.value.as_deref() {
                let census =
                    seclusor_crypto::inline_recipient_stanza_census(value).expect("census");
                assert_eq!((census.classic, census.hybrid), (0, 1));
            }
        }

        // A document without metadata does not gain any.
        let bare = fixture_rekey_document(&classic);
        let rekeyed = rekey_inline_document(
            &bare,
            std::slice::from_ref(&classic_identity),
            std::slice::from_ref(&hybrid),
        )
        .expect("rekey bare");
        assert!(rekeyed.recipients.is_none());
    }

    #[test]
    fn rekey_inline_document_rotates_inline_values_only() {
        let old_identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let old_recipient = old_identity.to_public();
        let new_identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let new_recipient = new_identity.to_public();
        let secrets = fixture_rekey_document(&old_recipient);

        let rekeyed = rekey_inline_document(
            &secrets,
            std::slice::from_ref(&old_identity),
            std::slice::from_ref(&new_recipient),
        )
        .expect("rekey inline document");

        let enc_value = rekeyed.projects[0].credentials["ENC"]
            .value
            .as_ref()
            .expect("rekeyed value");
        assert!(enc_value.starts_with(INLINE_CIPHERTEXT_PREFIX));

        let decrypted_new =
            seclusor_crypto::decrypt_inline_value(enc_value, std::slice::from_ref(&new_identity))
                .expect("new identity decrypts");
        assert_eq!(decrypted_new, b"encrypted-value");

        let err =
            seclusor_crypto::decrypt_inline_value(enc_value, std::slice::from_ref(&old_identity))
                .expect_err("old identity should fail");
        assert!(matches!(
            err,
            seclusor_crypto::CryptoError::DecryptionFailed
        ));

        assert_eq!(
            rekeyed.projects[0].credentials["PLAIN"].value.as_deref(),
            Some("plain-value")
        );
        assert_eq!(
            rekeyed.projects[0].credentials["REF_ONLY"]
                .reference
                .as_deref(),
            Some("vault://path")
        );
    }

    #[test]
    fn parse_public_key_comment_is_case_insensitive() {
        let pk = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        assert_eq!(
            parse_public_key_from_identity_header(&format!("# public key: {pk}\n")),
            Some(pk.clone())
        );
        assert_eq!(
            parse_public_key_from_identity_header(&format!("# Public key: {pk}\n")),
            Some(pk.clone())
        );
        assert_eq!(
            parse_public_key_from_identity_header(&format!("# PUBLIC KEY: {pk}\n")),
            Some(pk)
        );
        assert_eq!(
            parse_public_key_from_identity_header("# comment only\nAGE-SECRET-KEY-x\n"),
            None
        );
    }

    #[test]
    fn read_identity_file_public_key_plain_and_protected() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");

        let plain = dir.path().join("plain.txt");
        let gen = generate_identity_file(&plain, seclusor_crypto::RecipientKind::Classic)
            .expect("generate plain");
        assert_eq!(
            read_identity_file_public_key(&plain).expect("read plain"),
            Some(gen.recipient.clone())
        );

        let protected = dir.path().join("protected.txt");
        let pp = SecretString::from("test-passphrase-for-lookup".to_owned());
        let gen2 = generate_identity_file_with_passphrase(
            &protected,
            &pp,
            seclusor_crypto::RecipientKind::Classic,
        )
        .expect("generate pp");
        assert_eq!(
            read_identity_file_public_key(&protected).expect("read protected"),
            Some(gen2.recipient)
        );
        // Metadata path must not require passphrase and must not open secret body.
        assert!(is_passphrase_protected_identity(&protected).expect("detect protected"));
    }

    #[test]
    fn find_identity_path_by_public_key_discovers_config_and_identities_subdir() {
        let _guard = env_lock().lock().expect("lock env");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("XDG_CONFIG_HOME", dir.path());

        let cfg = dir.path().join("seclusor");
        let identities = cfg.join("identities");
        fs::create_dir_all(&identities).expect("mkdir identities");

        let direct = cfg.join("identity.txt");
        let gen_direct = generate_identity_file(&direct, seclusor_crypto::RecipientKind::Classic)
            .expect("direct identity");

        let nested = identities.join("ops.txt");
        let gen_nested = generate_identity_file(&nested, seclusor_crypto::RecipientKind::Classic)
            .expect("nested identity");

        assert_eq!(
            find_identity_path_by_public_key(&gen_direct.recipient).expect("find direct"),
            direct
        );
        assert_eq!(
            find_identity_path_by_public_key(&gen_nested.recipient).expect("find nested"),
            nested
        );

        let loaded =
            load_identity_by_public_key(&gen_direct.recipient, None).expect("load by public key");
        assert_eq!(loaded.len(), 1);

        std::env::remove_var("XDG_CONFIG_HOME");
    }

    #[test]
    fn find_identity_path_by_public_key_ambiguous_and_missing() {
        let _guard = env_lock().lock().expect("lock env");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("XDG_CONFIG_HOME", dir.path());

        let cfg = dir.path().join("seclusor");
        let identities = cfg.join("identities");
        fs::create_dir_all(&identities).expect("mkdir");

        let a = cfg.join("identity.txt");
        let gen = generate_identity_file(&a, seclusor_crypto::RecipientKind::Classic).expect("a");
        // Second file with the same public key comment (duplicate metadata).
        let b = identities.join("copy.txt");
        fs::write(
            &b,
            format!(
                "# public key: {}\n# duplicate metadata only\n",
                gen.recipient
            ),
        )
        .expect("write b");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&b, fs::Permissions::from_mode(0o600)).expect("chmod b");
        }

        let err = find_identity_path_by_public_key(&gen.recipient).expect_err("ambiguous");
        match &err {
            KeyringError::AmbiguousIdentityPublicKey { paths } => {
                assert_eq!(paths.len(), 2);
                let rendered = err.to_string();
                assert!(rendered.contains("ambiguous"));
                assert!(
                    rendered.contains(a.file_name().unwrap().to_str().unwrap())
                        || rendered.contains("identity.txt")
                );
            }
            other => panic!("unexpected error: {other}"),
        }

        let other = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let missing = find_identity_path_by_public_key(&other).expect_err("missing");
        assert!(matches!(missing, KeyringError::IdentityPublicKeyNotFound));

        let bad = find_identity_path_by_public_key("not-an-age-key").expect_err("bad key");
        assert!(matches!(bad, KeyringError::InvalidIdentityPublicKey));

        std::env::remove_var("XDG_CONFIG_HOME");
    }

    #[test]
    fn discovery_does_not_recurse_home_or_nested_dirs() {
        let _guard = env_lock().lock().expect("lock env");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("XDG_CONFIG_HOME", dir.path());

        let cfg = dir.path().join("seclusor");
        let deep = cfg.join("identities").join("nested");
        fs::create_dir_all(&deep).expect("mkdir deep");
        let buried = deep.join("hidden.txt");
        let gen = generate_identity_file(&buried, seclusor_crypto::RecipientKind::Classic)
            .expect("buried");

        // File is under identities/nested/ — non-recursive scan must not find it.
        let err = find_identity_path_by_public_key(&gen.recipient).expect_err("must not recurse");
        assert!(matches!(err, KeyringError::IdentityPublicKeyNotFound));

        std::env::remove_var("XDG_CONFIG_HOME");
    }

    #[test]
    #[cfg(unix)]
    fn load_identity_file_auto_rejects_insecure_permissions() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        generate_identity_file(&path, seclusor_crypto::RecipientKind::Classic).expect("generate");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");

        let err = match load_identity_file_auto(&path, None) {
            Ok(_) => panic!("must fail perms"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            KeyringError::Crypto(
                seclusor_crypto::CryptoError::InsecureIdentityFilePermissions { .. }
            )
        ));
    }

    #[test]
    #[cfg(unix)]
    fn load_identity_file_auto_insecure_protected_fails_before_passphrase_probe() {
        let _guard = cwd_lock().lock().expect("lock cwd");
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("protected.txt");
        let pp = SecretString::from("test-passphrase-for-preflight".to_owned());
        generate_identity_file_with_passphrase(&path, &pp, seclusor_crypto::RecipientKind::Classic)
            .expect("generate protected");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");

        // No passphrase supplied: without preflight-first this would return
        // ProtectedIdentityNoPassphrase after reading the file header.
        let err = match load_identity_file_auto(&path, None) {
            Ok(_) => panic!("must fail perms before passphrase path"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                KeyringError::Crypto(
                    seclusor_crypto::CryptoError::InsecureIdentityFilePermissions { .. }
                )
            ),
            "expected permissions error, got {err}"
        );
        assert!(!matches!(err, KeyringError::ProtectedIdentityNoPassphrase));
    }

    #[test]
    fn public_key_metadata_stops_before_secret_body() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        let real = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let decoy = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        // Body appears before a decoy public-key comment; metadata reader must
        // stop at the body and must not treat the trailing decoy as metadata.
        let contents = format!(
            "# comment\nAGE-SECRET-KEY-1NOTAREALKEY000000000000000000000000000000000000000000000000\n# public key: {decoy}\n# public key: {real}\n"
        );
        fs::write(&path, contents).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }

        assert_eq!(
            read_identity_file_public_key(&path).expect("read metadata"),
            None
        );
        // Header-only parse of a full blob is for unit convenience; production
        // path stops at body, so decoy must not win.
        assert_eq!(
            parse_public_key_from_identity_header(
                "# public key: AGE-WRONG\nAGE-SECRET-KEY-1x\n# public key: decoy\n"
            ),
            None
        );
        let _ = real;
    }

    /// Reader that panics if any byte past `max_allowed` is requested.
    struct BoundedProbeRead {
        data: &'static [u8],
        pos: usize,
        /// Exclusive upper bound on readable positions (first body byte + 1).
        max_allowed: usize,
    }

    impl Read for BoundedProbeRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.pos >= self.max_allowed {
                panic!(
                    "metadata reader requested body bytes after first body byte (pos={}, max_allowed={})",
                    self.pos, self.max_allowed
                );
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn load_identity_by_public_key_rejects_mislabeled_header() {
        let _guard = env_lock().lock().expect("lock env");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("XDG_CONFIG_HOME", dir.path());

        let cfg = dir.path().join("seclusor");
        fs::create_dir_all(cfg.join("identities")).expect("mkdir");
        let path = cfg.join("identity.txt");

        // Real identity A, but header advertises unrelated public key B.
        let real = generate_identity(seclusor_crypto::RecipientKind::Classic);
        let decoy = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        fs::write(&path, format!("# public key: {decoy}\n{}\n", real.identity))
            .expect("write mislabeled");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }

        // Discovery matches on the untrusted header...
        assert_eq!(
            find_identity_path_by_public_key(&decoy).expect("find by decoy comment"),
            path
        );
        // ...but load must fail closed when the body is a different key.
        let err = match load_identity_by_public_key(&decoy, None) {
            Ok(_) => panic!("mislabeled identity must not load"),
            Err(e) => e,
        };
        assert!(
            matches!(err, KeyringError::IdentityPublicKeyMismatch { .. }),
            "unexpected: {err}"
        );
        // Correct key for the body is not advertised, so no-match on discovery.
        let missing = find_identity_path_by_public_key(&real.recipient).expect_err("no comment");
        assert!(matches!(missing, KeyringError::IdentityPublicKeyNotFound));

        std::env::remove_var("XDG_CONFIG_HOME");
    }

    #[test]
    fn metadata_reader_does_not_read_ahead_into_body_line() {
        // Comment then body: only the first body byte ('A') may be read.
        let input: &'static [u8] =
            b"# comment\nAGE-SECRET-KEY-1SHOULD_NOT_BE_FULLY_READ\n# public key: age1decoy\n";
        let body_start = input.iter().position(|&b| b == b'A').expect("body start");
        let mut reader = BoundedProbeRead {
            data: input,
            pos: 0,
            max_allowed: body_start + 1,
        };
        let found = read_identity_public_key_from_reader(&mut reader).expect("scan");
        assert_eq!(found, None);
        assert_eq!(
            reader.pos,
            body_start + 1,
            "must stop immediately after first body byte"
        );
    }

    #[test]
    fn public_key_metadata_finds_key_in_leading_comments_only() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        let pk = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        fs::write(
            &path,
            format!("# Public key: {pk}\nAGE-SECRET-KEY-1NOTAREALKEY000000000000000000000000000000000000000000000000\n"),
        )
        .expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(
            read_identity_file_public_key(&path).expect("read"),
            Some(pk)
        );
    }

    #[test]
    fn config_root_filename_filter_and_relative_xdg_ignored() {
        let _guard = env_lock().lock().expect("lock env");
        let dir = tempfile::tempdir().expect("temp dir");
        // Relative XDG must be ignored (XDG requires absolute paths).
        std::env::set_var("XDG_CONFIG_HOME", "relative-config-home");
        assert!(
            absolute_xdg_config_home().is_none(),
            "relative XDG_CONFIG_HOME must be ignored"
        );
        // Force absolute XDG for the positive filter test next.
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        assert_eq!(
            absolute_xdg_config_home().as_deref(),
            Some(dir.path()),
            "absolute XDG_CONFIG_HOME must be accepted"
        );

        let cfg = dir.path().join("seclusor");
        fs::create_dir_all(&cfg).expect("mkdir");
        let identities = cfg.join("identities");
        fs::create_dir_all(&identities).expect("mkdir identities");

        let pk = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        // Non-candidate name at config root must be ignored.
        let notes = cfg.join("notes.txt");
        fs::write(&notes, format!("# public key: {pk}\n")).expect("write notes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&notes, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let missing = find_identity_path_by_public_key(&pk).expect_err("notes ignored");
        assert!(matches!(missing, KeyringError::IdentityPublicKeyNotFound));

        // Candidate name at config root is accepted.
        let identity = cfg.join("identity.txt");
        fs::write(&identity, format!("# public key: {pk}\n")).expect("write identity");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&identity, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(
            find_identity_path_by_public_key(&pk).expect("find identity.txt"),
            identity
        );

        // identities/ still accepts arbitrary non-hidden names.
        let other_pk = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();
        let nested = identities.join("ops-key");
        fs::write(&nested, format!("# public key: {other_pk}\n")).expect("write nested");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&nested, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(
            find_identity_path_by_public_key(&other_pk).expect("find nested"),
            nested
        );

        assert!(is_config_root_identity_candidate("identity.txt"));
        assert!(is_config_root_identity_candidate("identity-ops.txt"));
        assert!(is_config_root_identity_candidate("team.identity"));
        assert!(!is_config_root_identity_candidate("notes.txt"));
        assert!(!is_config_root_identity_candidate("recipients.txt"));

        std::env::remove_var("XDG_CONFIG_HOME");
    }

    #[test]
    fn ambiguous_paths_are_sorted() {
        let _guard = env_lock().lock().expect("lock env");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("XDG_CONFIG_HOME", dir.path());

        let cfg = dir.path().join("seclusor");
        let identities = cfg.join("identities");
        fs::create_dir_all(&identities).expect("mkdir");
        let pk = Identity::generate(seclusor_crypto::RecipientKind::Classic)
            .to_public()
            .to_string();

        let z = identities.join("z.txt");
        let a = identities.join("a.txt");
        for path in [&z, &a] {
            fs::write(path, format!("# public key: {pk}\n")).expect("write");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
            }
        }

        let err = find_identity_path_by_public_key(&pk).expect_err("ambiguous");
        match err {
            KeyringError::AmbiguousIdentityPublicKey { paths } => {
                assert_eq!(paths, vec![a, z]);
            }
            other => panic!("unexpected: {other}"),
        }

        std::env::remove_var("XDG_CONFIG_HOME");
    }

    // ---- identity passphrase change (in-memory preparation) ----

    fn plaintext_identity_text(identities: &[&Identity]) -> String {
        let mut text = String::from("# created: 2026-01-01T00:00:00Z\n");
        for identity in identities {
            text.push_str(&format!(
                "# public key: {}\n{}\n",
                identity.to_public(),
                seclusor_crypto::identity_to_string(identity)
            ));
        }
        text
    }

    fn protected_identity_bytes(identities: &[&Identity], passphrase: &str) -> Vec<u8> {
        let recipients: Vec<String> = identities
            .iter()
            .map(|identity| identity.to_public().to_string())
            .collect();
        format_protected_identity_file(
            &recipients,
            plaintext_identity_text(identities).as_bytes(),
            &SecretString::from(passphrase),
        )
        .expect("format protected identity")
    }

    fn change_path() -> PathBuf {
        PathBuf::from("identity-change.txt")
    }

    fn change_err(raw: &[u8], current: Option<&str>, new: &str) -> KeyringError {
        let current = current.map(SecretString::from);
        match prepare_identity_passphrase_change(
            raw,
            &change_path(),
            current.as_ref(),
            &SecretString::from(new),
        ) {
            Ok(_) => panic!("passphrase change must be refused"),
            Err(err) => err,
        }
    }

    #[test]
    fn passphrase_change_protected_to_protected_keeps_recipient_and_revokes_nothing() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let original = protected_identity_bytes(&[&identity], "old-pass-alpha");

        let prepared = prepare_identity_passphrase_change(
            &original,
            &change_path(),
            Some(&SecretString::from("old-pass-alpha")),
            &SecretString::from("new-pass-bravo"),
        )
        .expect("protected -> protected");

        assert_eq!(prepared.from, IdentityFileProtection::Protected);
        assert_eq!(prepared.recipients, vec![identity.to_public().to_string()]);
        let staged = prepared.staged().as_bytes();
        let staged_text = std::str::from_utf8(staged).expect("staged is ascii");
        assert!(!staged_text.contains("AGE-SECRET-KEY-"));
        assert!(staged_text.contains(&format!("# Public key: {}", identity.to_public())));

        // New passphrase opens the staged file; it holds the same identity.
        let inner = decrypt_protected_identity_bytes(staged, &SecretString::from("new-pass-bravo"))
            .expect("new passphrase opens staged");
        let reloaded = seclusor_crypto::parse_identity_file_contents(&inner).expect("parse");
        let ciphertext =
            seclusor_crypto::encrypt(b"payload", &[identity.to_public()]).expect("enc");
        assert_eq!(
            seclusor_crypto::decrypt(&ciphertext, &reloaded).expect("existing ciphertext"),
            b"payload"
        );

        // Old passphrase no longer opens the staged file.
        assert!(matches!(
            decrypt_protected_identity_bytes(staged, &SecretString::from("old-pass-alpha")),
            Err(KeyringError::ProtectedIdentityDecryptFailed)
        ));
        // A retained copy of the original still opens with the old passphrase:
        // nothing is revoked.
        decrypt_protected_identity_bytes(&original, &SecretString::from("old-pass-alpha"))
            .expect("old copy still opens");
    }

    #[test]
    fn passphrase_change_plaintext_to_protected_preserves_multi_identity_order() {
        let first = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let second = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let text = plaintext_identity_text(&[&first, &second]);

        let prepared = prepare_identity_passphrase_change(
            text.as_bytes(),
            &change_path(),
            None,
            &SecretString::from("new-pass-charlie"),
        )
        .expect("plaintext -> protected");

        assert_eq!(prepared.from, IdentityFileProtection::Plaintext);
        assert_eq!(
            prepared.recipients,
            vec![
                first.to_public().to_string(),
                second.to_public().to_string()
            ]
        );
        let inner = decrypt_protected_identity_bytes(
            prepared.staged().as_bytes(),
            &SecretString::from("new-pass-charlie"),
        )
        .expect("decrypt staged");
        // The identity text is carried over byte-for-byte, comments included.
        assert_eq!(inner.as_str(), text);
        let outer = protected_outer_header(prepared.staged().as_bytes()).expect("outer");
        let first_at = outer
            .find(&first.to_public().to_string())
            .expect("first key");
        let second_at = outer
            .find(&second.to_public().to_string())
            .expect("second key");
        assert!(first_at < second_at, "outer header keeps file order");
    }

    #[test]
    fn passphrase_change_refuses_bad_channel_combinations_before_crypto() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let plaintext = plaintext_identity_text(&[&identity]);

        assert!(matches!(
            change_err(plaintext.as_bytes(), Some("anything"), "new-pass"),
            KeyringError::CurrentPassphraseForPlaintextIdentity
        ));
        assert!(matches!(
            change_err(plaintext.as_bytes(), None, ""),
            KeyringError::EmptyNewPassphrase
        ));

        // Protected-input refusals use a syntactically protected stub so they
        // cannot reach scrypt work.
        let stub = format!(
            "# Public key: {}\n{AGE_ARMOR_BEGIN}\n",
            identity.to_public()
        );
        assert!(matches!(
            change_err(stub.as_bytes(), None, "new-pass"),
            KeyringError::ProtectedIdentityNoPassphrase
        ));
        assert!(matches!(
            change_err(stub.as_bytes(), Some("same-pass"), "same-pass"),
            KeyringError::UnchangedPassphrase
        ));
        assert!(matches!(
            change_err(stub.as_bytes(), Some("old-pass"), ""),
            KeyringError::EmptyNewPassphrase
        ));

        let oversized = vec![b'#'; MAX_PROTECTED_IDENTITY_FILE_BYTES + 1];
        assert!(matches!(
            change_err(&oversized, None, "new-pass"),
            KeyringError::ProtectedIdentityFileTooLarge { .. }
        ));
        assert!(matches!(
            change_err(&[0xff, 0xfe, b'\n'], None, "new-pass"),
            KeyringError::IdentityFileNotUtf8
        ));
    }

    #[test]
    fn passphrase_change_wrong_current_passphrase_fails_closed_without_leak() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let original = protected_identity_bytes(&[&identity], "right-pass-delta");
        let err = change_err(&original, Some("wrong-pass-echo"), "new-pass-foxtrot");
        assert!(matches!(err, KeyringError::ProtectedIdentityDecryptFailed));
        let msg = format!("{err} {err:?}");
        for needle in ["right-pass", "wrong-pass", "new-pass", "AGE-SECRET-KEY-"] {
            assert!(!msg.contains(needle), "error leaked {needle}");
        }
    }

    #[test]
    fn passphrase_change_refuses_mislabeled_headers() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let other = Identity::generate(seclusor_crypto::RecipientKind::Classic);

        // Plaintext: inner `# public key:` names a key the file does not hold.
        let mislabeled = format!(
            "# public key: {}\n{}\n",
            other.to_public(),
            seclusor_crypto::identity_to_string(&identity)
        );
        assert!(matches!(
            change_err(mislabeled.as_bytes(), None, "new-pass"),
            KeyringError::IdentityPublicKeyMismatch { .. }
        ));
        // A public-key comment that is not a recipient is also a mismatch.
        let garbage = format!(
            "# public key: not-a-key\n{}\n",
            seclusor_crypto::identity_to_string(&identity)
        );
        assert!(matches!(
            change_err(garbage.as_bytes(), None, "new-pass"),
            KeyringError::IdentityPublicKeyMismatch { .. }
        ));

        // Protected: correct inner, wrong outer header.
        let good_inner = plaintext_identity_text(&[&identity]);
        let outer_wrong = format_protected_identity_file(
            &[other.to_public().to_string()],
            good_inner.as_bytes(),
            &SecretString::from("old-pass-golf"),
        )
        .expect("format");
        assert!(matches!(
            change_err(&outer_wrong, Some("old-pass-golf"), "new-pass-hotel"),
            KeyringError::IdentityPublicKeyMismatch { .. }
        ));

        // Protected: correct outer header, wrong inner comment.
        let outer_right = format_protected_identity_file(
            &[identity.to_public().to_string()],
            mislabeled.as_bytes(),
            &SecretString::from("old-pass-india"),
        )
        .expect("format");
        assert!(matches!(
            change_err(&outer_right, Some("old-pass-india"), "new-pass-juliet"),
            KeyringError::IdentityPublicKeyMismatch { .. }
        ));
    }

    #[test]
    fn passphrase_change_header_validation_is_strict() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let other = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let secret = seclusor_crypto::identity_to_string(&identity);
        let held = identity.to_public().to_string();

        // Trailing tokens after a held key are malformed, even when the extra
        // token is another (absent) recipient.
        for junk in ["trailing-junk".to_string(), other.to_public().to_string()] {
            let inner = format!("# public key: {held} {junk}\n{secret}\n");
            assert!(matches!(
                change_err(inner.as_bytes(), None, "new-pass"),
                KeyringError::IdentityPublicKeyMismatch { .. }
            ));
        }
        // An empty value is malformed.
        let empty = format!("# public key:\n{secret}\n");
        assert!(matches!(
            change_err(empty.as_bytes(), None, "new-pass"),
            KeyringError::IdentityPublicKeyMismatch { .. }
        ));

        // Outer header with a trailing token on a protected file.
        let good_inner = plaintext_identity_text(&[&identity]);
        let mut outer_junk = format_protected_identity_file(
            &[],
            good_inner.as_bytes(),
            &SecretString::from("old-pass-mike"),
        )
        .expect("format");
        let mut prefixed = format!("# Public key: {held} extra\n").into_bytes();
        prefixed.append(&mut outer_junk);
        assert!(matches!(
            change_err(&prefixed, Some("old-pass-mike"), "new-pass-november"),
            KeyringError::IdentityPublicKeyMismatch { .. }
        ));

        // Label case and surrounding whitespace stay accepted.
        let upper = format!("#   PUBLIC KEY:   {held}  \n{secret}\n");
        prepare_identity_passphrase_change(
            upper.as_bytes(),
            &change_path(),
            None,
            &SecretString::from("new-pass-oscar"),
        )
        .expect("well-formed uppercase label is accepted");
    }

    #[test]
    fn passphrase_change_refuses_output_over_protected_cap() {
        // Plaintext that fits the input cap but cannot be re-protected under it.
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let mut text = plaintext_identity_text(&[&identity]);
        while text.len() < MAX_PROTECTED_IDENTITY_FILE_BYTES - 64 {
            text.push_str("# padding comment line ............................\n");
        }
        assert!(matches!(
            change_err(text.as_bytes(), None, "new-pass-kilo"),
            KeyringError::StagedIdentityTooLarge { .. }
        ));
    }

    #[test]
    fn prepared_passphrase_change_debug_is_redacted() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let text = plaintext_identity_text(&[&identity]);
        let prepared = prepare_identity_passphrase_change(
            text.as_bytes(),
            &change_path(),
            None,
            &SecretString::from("new-pass-lima"),
        )
        .expect("prepare");
        let debug = format!("{prepared:?}");
        assert!(!debug.contains("AGE-SECRET-KEY-"));
        assert!(!debug.contains("new-pass-lima"));
        assert!(!debug.contains("BEGIN AGE"));
        assert!(debug.contains(&identity.to_public().to_string()));
    }

    // ---- protected identity detection and size cap ----

    fn write_private_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("set perms");
        }
    }

    /// Insert comment lines before the armor marker so the file is `total` bytes.
    fn pad_protected_header(file: &[u8], total: usize) -> Vec<u8> {
        let at = protected_armor_offset_in(file).expect("armor marker");
        let mut need = total - file.len();
        let mut pad = Vec::with_capacity(need);
        while need > 0 {
            let line = need.min(1000);
            if line == 1 {
                pad.push(b'\n');
            } else {
                pad.push(b'#');
                pad.extend(std::iter::repeat_n(b'x', line - 2));
                pad.push(b'\n');
            }
            need -= line;
        }
        let mut out = file[..at].to_vec();
        out.extend_from_slice(&pad);
        out.extend_from_slice(&file[at..]);
        assert_eq!(out.len(), total);
        out
    }

    #[test]
    fn protected_detection_rule_is_shared_by_path_and_memory() {
        let marker = AGE_ARMOR_BEGIN;
        let comment_line = |len: usize| format!("#{}\n", "c".repeat(len - 2));
        let fill = |len: usize| {
            let mut out = String::new();
            let mut left = len;
            while left > 0 {
                let line = left.min(500);
                out.push_str(&if line == 1 {
                    "\n".to_string()
                } else {
                    comment_line(line)
                });
                left -= line;
            }
            out
        };
        let cap = MAX_PROTECTED_IDENTITY_FILE_BYTES;
        let cases: Vec<(&str, String, bool)> = vec![
            ("marker first", format!("{marker}\nAAAA\n"), true),
            (
                "comments, blank and indented lines",
                format!("# a\n\n  # b\n\t\n{marker}\nAAAA\n"),
                true,
            ),
            (
                "crlf line endings",
                format!("# a\r\n{marker}\r\nAAAA\r\n"),
                true,
            ),
            ("trailing spaces", format!("{marker}  \nAAAA\n"), true),
            ("marker at eof", marker.to_string(), true),
            (
                "marker inside a comment",
                format!("# {marker}\nAGE-SECRET-KEY-1QQQQ\n"),
                false,
            ),
            (
                "marker after a body line",
                format!("AGE-SECRET-KEY-1QQQQ\n{marker}\n"),
                false,
            ),
            ("marker with suffix", format!("{marker}x\n"), false),
            ("truncated marker", format!("{}\n", &marker[..20]), false),
            ("empty", String::new(), false),
            (
                "marker ends at the scan cap",
                format!("{}{marker}\n", fill(cap - marker.len())),
                true,
            ),
            (
                "marker crosses the scan cap",
                format!("{}{marker}\n", fill(cap - marker.len() + 1)),
                false,
            ),
        ];

        let dir = tempfile::tempdir().expect("temp dir");
        for (index, (name, bytes, protected)) in cases.iter().enumerate() {
            let expected = if *protected {
                IdentityFileProtection::Protected
            } else {
                IdentityFileProtection::Plaintext
            };
            assert_eq!(
                identity_file_protection(bytes.as_bytes()),
                expected,
                "in-memory: {name}"
            );
            let path = dir.path().join(format!("case-{index}.txt"));
            fs::write(&path, bytes).expect("write case");
            assert_eq!(
                is_passphrase_protected_identity(&path).expect("detect"),
                *protected,
                "path: {name}"
            );
        }
    }

    #[test]
    fn protected_detection_stops_at_first_body_byte() {
        const DATA: &[u8] = b"# public key: age1example\n\nAGE-SECRET-KEY-1QQQQQQQQ\n";
        let first_body = DATA.iter().position(|b| *b == b'A').expect("body");
        let mut reader = BoundedProbeRead {
            data: DATA,
            pos: 0,
            max_allowed: first_body + 1,
        };
        assert_eq!(protected_armor_offset(&mut reader).expect("scan"), None);
    }

    #[test]
    fn generated_identity_files_have_the_requested_kind() {
        let dir = tempfile::tempdir().expect("temp dir");
        let passphrase = SecretString::from("generate-kind-pass");
        for kind in [
            seclusor_crypto::RecipientKind::Classic,
            seclusor_crypto::RecipientKind::Hybrid,
        ] {
            let plain = dir.path().join(format!("plain-{kind:?}.txt"));
            let generated = generate_identity_file(&plain, kind).expect("generate plain");
            let recipient: Recipient = generated.recipient.parse().expect("recipient");
            assert_eq!(recipient.kind(), kind);
            let loaded = load_identity_file_auto(&plain, None).expect("load plain");
            assert_eq!(loaded.len(), 1);
            assert_eq!(loaded[0].kind(), kind);
            assert_eq!(loaded[0].to_public(), recipient);

            let protected = dir.path().join(format!("protected-{kind:?}.txt"));
            let generated = generate_identity_file_with_passphrase(&protected, &passphrase, kind)
                .expect("generate protected");
            let recipient: Recipient = generated.recipient.parse().expect("recipient");
            assert_eq!(recipient.kind(), kind);
            assert!(is_passphrase_protected_identity(&protected).expect("detect"));
            let loaded =
                load_identity_file_auto(&protected, Some(&passphrase)).expect("load protected");
            assert_eq!(loaded.len(), 1);
            assert_eq!(loaded[0].to_public(), recipient);
            assert_eq!(
                read_identity_file_public_key(&protected).expect("metadata"),
                Some(generated.recipient.clone())
            );
        }
    }

    #[test]
    fn protected_file_with_two_hybrid_identities_round_trips() {
        let first = Identity::generate(seclusor_crypto::RecipientKind::Hybrid);
        let second = Identity::generate(seclusor_crypto::RecipientKind::Hybrid);
        let expected = vec![
            first.to_public().to_string(),
            second.to_public().to_string(),
        ];
        let text = plaintext_identity_text(&[&first, &second]);

        // Protect a plaintext file through the passphrase-change path.
        let prepared = prepare_identity_passphrase_change(
            text.as_bytes(),
            &change_path(),
            None,
            &SecretString::from("hybrid-pass-one"),
        )
        .expect("protect two hybrid identities");
        assert_eq!(prepared.recipients, expected);
        let staged = prepared.staged().as_bytes().to_vec();
        let marker_end =
            protected_armor_offset_in(&staged).expect("marker") + AGE_ARMOR_BEGIN.len();
        assert!(marker_end > 4096, "marker ends at {marker_end}");

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("hybrid-protected.txt");
        write_private_file(&path, &staged);
        assert!(is_passphrase_protected_identity(&path).expect("detect"));
        let loaded = load_identity_file_auto(&path, Some(&SecretString::from("hybrid-pass-one")))
            .expect("load");
        let loaded: Vec<String> = loaded.iter().map(|id| id.to_public().to_string()).collect();
        assert_eq!(loaded, expected);
        assert_eq!(
            read_identity_file_public_key(&path).expect("metadata"),
            Some(expected[0].clone())
        );

        // Protected to protected under a new passphrase.
        let changed = prepare_identity_passphrase_change(
            &staged,
            &change_path(),
            Some(&SecretString::from("hybrid-pass-one")),
            &SecretString::from("hybrid-pass-two"),
        )
        .expect("change passphrase");
        assert_eq!(changed.recipients, expected);
        write_private_file(&path, changed.staged().as_bytes());
        let reloaded =
            load_identity_file_with_passphrase(&path, &SecretString::from("hybrid-pass-two"))
                .expect("reload");
        assert_eq!(reloaded.len(), 2);
    }

    #[test]
    fn protected_file_cap_is_enforced_at_its_boundary_before_key_derivation() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let base = protected_identity_bytes(&[&identity], "boundary-pass");
        let passphrase = SecretString::from("boundary-pass");
        let dir = tempfile::tempdir().expect("temp dir");

        let at_cap = dir.path().join("at-cap.txt");
        write_private_file(
            &at_cap,
            &pad_protected_header(&base, MAX_PROTECTED_IDENTITY_FILE_BYTES),
        );
        let loaded = load_identity_file_auto(&at_cap, Some(&passphrase)).expect("load at cap");
        assert_eq!(loaded.len(), 1);

        // One byte over, with a work factor that would be refused if parsed:
        // the size refusal must come first.
        let excessive = with_protected_work_factor(std::str::from_utf8(&base).unwrap(), 23);
        let over = dir.path().join("over-cap.txt");
        write_private_file(
            &over,
            &pad_protected_header(excessive.as_bytes(), MAX_PROTECTED_IDENTITY_FILE_BYTES + 1),
        );
        let err = match load_identity_file_auto(&over, Some(&passphrase)) {
            Ok(_) => panic!("must refuse a file over the cap"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                KeyringError::ProtectedIdentityFileTooLarge { actual, max }
                    if actual == MAX_PROTECTED_IDENTITY_FILE_BYTES as u64 + 1
                        && max == MAX_PROTECTED_IDENTITY_FILE_BYTES
            ),
            "{err:?}"
        );
    }

    #[test]
    fn staged_protected_layout_matches_the_loader() {
        let identity = Identity::generate(seclusor_crypto::RecipientKind::Classic);
        let base = protected_identity_bytes(&[&identity], "layout-pass");
        ensure_loadable_protected_layout(&base).expect("generated layout is loadable");
        ensure_loadable_protected_layout(&pad_protected_header(
            &base,
            MAX_PROTECTED_IDENTITY_FILE_BYTES,
        ))
        .expect("at cap");
        assert!(matches!(
            ensure_loadable_protected_layout(&pad_protected_header(
                &base,
                MAX_PROTECTED_IDENTITY_FILE_BYTES + 1
            )),
            Err(KeyringError::StagedIdentityTooLarge { .. })
        ));
        let mut hidden = b"body line\n".to_vec();
        hidden.extend_from_slice(&base);
        assert!(matches!(
            ensure_loadable_protected_layout(&hidden),
            Err(KeyringError::StagedIdentityVerificationFailed)
        ));

        // Generation writes through the same check and creates nothing on refusal.
        let _guard = cwd_lock().lock().expect("lock cwd");
        let dir = tempfile::tempdir().expect("temp dir");
        let over = dir.path().join("over.txt");
        assert!(matches!(
            create_protected_identity_file(
                &over,
                &pad_protected_header(&base, MAX_PROTECTED_IDENTITY_FILE_BYTES + 1)
            ),
            Err(KeyringError::StagedIdentityTooLarge { .. })
        ));
        assert!(!over.exists());
        let undetectable = dir.path().join("undetectable.txt");
        assert!(matches!(
            create_protected_identity_file(&undetectable, &hidden),
            Err(KeyringError::StagedIdentityVerificationFailed)
        ));
        assert!(!undetectable.exists());
        let good = dir.path().join("good.txt");
        create_protected_identity_file(&good, &base).expect("create");
        assert_eq!(fs::read(&good).expect("read"), base);
    }
}
