//! seclusor-crypto
//!
//! Encryption boundary for seclusor (age wrapper). Library consumers (e.g.
//! lanyte-attest) will link this crate directly.

pub mod acl;
mod classic;
mod error;
mod keys;
#[cfg(feature = "signing")]
mod signing;

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use seclusor_core::constants::{
    INLINE_CIPHERTEXT_PREFIX, MAX_BUNDLE_PLAINTEXT_BYTES, MAX_DECRYPT_PLAINTEXT_BYTES,
    MAX_INLINE_CIPHERTEXT_BYTES, MAX_INLINE_PLAINTEXT_BYTES,
};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;

/// scrypt work factor (`log2 N`) for new passphrase encryption.
///
/// Fixed rather than timed on the local machine, so a file written on one
/// machine opens on any other. Matches the age reference implementation.
const SCRYPT_WORK_FACTOR: u8 = 18;

/// Highest scrypt work factor (`log2 N`) accepted when decrypting.
///
/// Fixed rather than derived from local timing, so machine speed and load
/// never change which files open. Matches the age reference implementation;
/// it bounds the CPU and memory a passphrase-encrypted input can demand.
const SCRYPT_MAX_WORK_FACTOR: u8 = 22;

fn passphrase_encryptor(passphrase: SecretString, work_factor: u8) -> Result<age::Encryptor> {
    let mut recipient = age::scrypt::Recipient::new(passphrase);
    recipient.set_work_factor(work_factor);
    age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
        .map_err(|_| CryptoError::EncryptionFailed)
}

fn passphrase_identity(passphrase: SecretString, max_work_factor: u8) -> age::scrypt::Identity {
    let mut identity = age::scrypt::Identity::new(passphrase);
    identity.set_max_work_factor(max_work_factor);
    identity
}

/// Map an age decryption error on a passphrase path. A work factor above the
/// limit is reported as such; the passphrase was never tried.
fn passphrase_decrypt_error(err: age::DecryptError, max_work_factor: u8) -> CryptoError {
    match err {
        age::DecryptError::ExcessiveWork { required, .. } => CryptoError::ScryptWorkFactorTooHigh {
            required,
            max: max_work_factor,
        },
        _ => CryptoError::DecryptionFailed,
    }
}

pub use error::{CryptoError, Result};
#[cfg(feature = "signing")]
pub use signing::{
    generate_signing_keypair, sign, signature_from_bytes, signature_to_bytes, signing_public_key,
    signing_public_key_from_bytes, signing_public_key_to_bytes, signing_secret_key_from_bytes,
    signing_secret_key_to_bytes, verify, Signature, SigningKeypair, SigningPublicKey,
    SigningSecretKey, SIGNATURE_LEN, SIGNING_PUBLIC_KEY_LEN, SIGNING_SECRET_KEY_LEN,
};

pub use keys::{Identity, Recipient, RecipientKind};

/// Render an identity as plaintext string for identity-file persistence.
pub fn identity_to_string(identity: &Identity) -> String {
    identity.to_secret_string().expose_secret().to_owned()
}

/// Parse recipient strings into recipients.
///
/// Any entry that does not parse, including a recipient type seclusor does not
/// support, is reported as [`CryptoError::InvalidRecipient`] with its index.
/// Use [`Recipient::from_str`](std::str::FromStr::from_str) on a single value
/// to get [`CryptoError::UnsupportedRecipientType`].
pub fn parse_recipients<I, S>(recipients: I) -> Result<Vec<Recipient>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = Vec::new();
    for (index, recipient) in recipients.into_iter().enumerate() {
        let recipient = recipient.as_ref().trim();
        if recipient.is_empty() {
            return Err(CryptoError::InvalidRecipient { index });
        }
        // Every parse failure, including a recognised-but-unsupported type,
        // reports InvalidRecipient so list-parsing callers keep one error shape.
        let parsed_recipient = recipient
            .parse::<Recipient>()
            .map_err(|_| CryptoError::InvalidRecipient { index })?;
        parsed.push(parsed_recipient);
    }

    if parsed.is_empty() {
        return Err(CryptoError::MissingRecipients);
    }

    Ok(parsed)
}

/// Parse identity strings into identities.
pub fn parse_identities<I, S>(identities: I) -> Result<Vec<Identity>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = Vec::new();
    for (index, identity) in identities.into_iter().enumerate() {
        let identity = identity.as_ref().trim();
        if identity.is_empty() {
            return Err(CryptoError::InvalidIdentity { index });
        }
        let parsed_identity = identity
            .parse::<Identity>()
            .map_err(|_| CryptoError::InvalidIdentity { index })?;
        parsed.push(parsed_identity);
    }

    if parsed.is_empty() {
        return Err(CryptoError::MissingIdentities);
    }

    Ok(parsed)
}

/// Parse age identities from file contents.
///
/// Empty lines and comment lines beginning with `#` are ignored.
pub fn parse_identity_file_contents(contents: &str) -> Result<Vec<Identity>> {
    let mut identities = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let identity =
            line.parse::<Identity>()
                .map_err(|_| CryptoError::InvalidIdentityFileLine {
                    line: line_number + 1,
                })?;
        identities.push(identity);
    }

    if identities.is_empty() {
        return Err(CryptoError::EmptyIdentityFile);
    }

    Ok(identities)
}

/// Load and parse age identities from a file.
///
/// On Unix, file permissions must be exactly `0600` and owned by the current user.
pub fn load_identity_file(path: impl AsRef<Path>) -> Result<Vec<Identity>> {
    let path = path.as_ref();
    assert_identity_file_access(path)?;
    let contents = read_identity_file_with_limit(path, MAX_IDENTITY_FILE_BYTES)?;
    parse_identity_file_contents(&contents)
}

/// Encrypt plaintext for one or more recipients.
///
/// At most [`MAX_RECIPIENTS`] distinct recipients; the result always fits the
/// header limits that decryption enforces. A recipient listed more than once
/// gets one stanza, so the header always has one stanza per distinct key (the
/// set that document `recipients` metadata records).
pub fn encrypt(plaintext: &[u8], recipients: &[Recipient]) -> Result<Vec<u8>> {
    let mut seen = std::collections::HashSet::new();
    let distinct: Vec<Recipient> = recipients
        .iter()
        .filter(|recipient| seen.insert(*recipient))
        .cloned()
        .collect();
    let recipients = distinct.as_slice();
    if recipients.is_empty() {
        return Err(CryptoError::MissingRecipients);
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(CryptoError::TooManyRecipients {
            actual: recipients.len(),
            max: MAX_RECIPIENTS,
        });
    }
    ensure_single_recipient_kind(recipients)?;
    ensure_size_limit("plaintext", plaintext.len(), MAX_BUNDLE_PLAINTEXT_BYTES)?;

    let encryptor = age::Encryptor::with_recipients(recipients.iter().map(Recipient::as_age))
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    writer
        .write_all(plaintext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    writer.finish().map_err(|_| CryptoError::EncryptionFailed)?;
    // Never return a file that decryption would refuse.
    ensure_header_within_limits(
        &ciphertext,
        HeaderInput::Binary,
        CryptoError::EncryptionFailed,
    )?;

    Ok(ciphertext)
}

/// Refuse a recipient set that mixes classic and hybrid keys
/// ([`CryptoError::MixedRecipientKinds`]).
///
/// [`encrypt`] applies this before age (which refuses mixed sets too), so the
/// rule holds regardless of the age version. Callers that resolve a target set
/// early can apply it before doing any other work.
pub fn ensure_single_recipient_kind(recipients: &[Recipient]) -> Result<()> {
    let mut kinds = recipients.iter().map(Recipient::kind);
    let first = kinds.next();
    if kinds.any(|kind| Some(kind) != first) {
        return Err(CryptoError::MixedRecipientKinds);
    }
    Ok(())
}

/// Encrypt plaintext for recipients specified as string values.
pub fn encrypt_with_recipient_strings<I, S>(plaintext: &[u8], recipients: I) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let recipients = parse_recipients(recipients)?;
    encrypt(plaintext, &recipients)
}

/// Decrypt ciphertext with one or more identities.
pub fn decrypt(ciphertext: &[u8], identities: &[Identity]) -> Result<Vec<u8>> {
    decrypt_with_limit(ciphertext, identities, MAX_DECRYPT_PLAINTEXT_BYTES)
}

/// Decrypt ciphertext with one or more identities into a preallocated
/// [`Zeroizing`] buffer without intermediate `Vec` growth reallocations.
pub fn decrypt_zeroizing(ciphertext: &[u8], identities: &[Identity]) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_with_limit_zeroizing(ciphertext, identities, MAX_DECRYPT_PLAINTEXT_BYTES)
}

/// Return true when `ciphertext` is a passphrase (scrypt) age file.
///
/// Accepts both binary age files and ASCII-armored age files. Armored input is
/// decoded via [`age::armor::ArmoredReader`] (which also passes through binary
/// age bytes), matching the repository’s other armored-age call sites.
pub fn is_scrypt_ciphertext(ciphertext: &[u8]) -> Result<bool> {
    ensure_header_within_limits(
        ciphertext,
        HeaderInput::ArmoredOrBinary,
        CryptoError::InvalidCiphertext,
    )?;
    let reader = age::armor::ArmoredReader::new(ciphertext);
    let decryptor =
        age::Decryptor::new_buffered(reader).map_err(|_| CryptoError::InvalidCiphertext)?;
    Ok(decryptor.is_scrypt())
}

/// Most recipients [`encrypt`] accepts (the same limit secrets documents and
/// the CLI apply).
pub const MAX_RECIPIENTS: usize = seclusor_core::constants::MAX_RECIPIENTS;

/// Largest age header seclusor parses, in bytes (after removing ASCII armor).
/// A header for 64 hybrid recipients is about 100 KB.
pub const MAX_HEADER_BYTES: usize = 128 * 1024;
/// Most header lines seclusor parses. A header for 64 hybrid recipients has
/// about 130.
pub const MAX_HEADER_LINES: usize = 512;
/// Most recipient stanzas (grease included) seclusor parses: 64 recipients
/// plus room for grease stanzas.
pub const MAX_HEADER_STANZAS: usize = 72;

/// How [`ensure_header_within_limits`] reads its input.
#[derive(Clone, Copy)]
enum HeaderInput {
    /// Binary age only (the caller hands the bytes to age as they are).
    Binary,
    /// ASCII-armored or binary age (the caller decodes with `ArmoredReader`).
    ArmoredOrBinary,
}

/// Most raw input the header check reads: the armored encoding of
/// [`MAX_HEADER_BYTES`] + 1 bytes (begin marker, then 48 bytes per 64-column
/// line with CRLF).
const MAX_HEADER_RAW_BYTES: usize = 36 + (MAX_HEADER_BYTES / 48 + 1) * 66;

/// Refuse an age header larger than seclusor parses, in one linear pass
/// before the header is handed to the age parser.
///
/// Reads at most [`MAX_HEADER_RAW_BYTES`] of raw input, decodes at most
/// [`MAX_HEADER_BYTES`] + 1 bytes from it, and stops at the end of the header.
/// The header ends at a MAC line of exactly `--- ` and 43 base64 characters;
/// a line that starts with `---` but is not such a line is refused as
/// `malformed`, since the age parser would read past it. A header that has not
/// ended within the raw limit is refused. Input that ends before the header
/// does is left to the parser, which reports it.
fn ensure_header_within_limits(
    ciphertext: &[u8],
    input: HeaderInput,
    malformed: CryptoError,
) -> Result<()> {
    const MAC_LINE_PREFIX: &[u8] = b"--- ";
    const ENCODED_MAC_LENGTH: usize = 43;
    let raw_truncated = ciphertext.len() > MAX_HEADER_RAW_BYTES;
    let raw = &ciphertext[..ciphertext.len().min(MAX_HEADER_RAW_BYTES)];
    let mut reader: Box<dyn Read + '_> = match input {
        HeaderInput::Binary => Box::new(raw),
        HeaderInput::ArmoredOrBinary => Box::new(age::armor::ArmoredReader::new(raw)),
    };
    let too_many_bytes = || CryptoError::HeaderTooLarge {
        limit: "bytes",
        max: MAX_HEADER_BYTES,
    };
    let mut header = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut lines = 0usize;
    let mut stanzas = 0usize;
    // Bytes of complete lines accepted so far, and how far past them the
    // search for the next line end has already looked.
    let mut consumed = 0usize;
    let mut searched = 0usize;
    loop {
        while let Some(offset) = header[searched..].iter().position(|&b| b == b'\n') {
            let end = searched + offset;
            let line = &header[consumed..end];
            if end + 1 > MAX_HEADER_BYTES {
                return Err(too_many_bytes());
            }
            lines += 1;
            if lines > MAX_HEADER_LINES {
                return Err(CryptoError::HeaderTooLarge {
                    limit: "lines",
                    max: MAX_HEADER_LINES,
                });
            }
            if line.starts_with(b"---") {
                let mac = line.strip_prefix(MAC_LINE_PREFIX).unwrap_or_default();
                let well_formed = mac.len() == ENCODED_MAC_LENGTH
                    && mac
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
                return if well_formed { Ok(()) } else { Err(malformed) };
            }
            if line.starts_with(b"-> ") {
                stanzas += 1;
                if stanzas > MAX_HEADER_STANZAS {
                    return Err(CryptoError::HeaderTooLarge {
                        limit: "recipient stanzas",
                        max: MAX_HEADER_STANZAS,
                    });
                }
            }
            consumed = end + 1;
            searched = consumed;
        }
        searched = header.len();
        if header.len() > MAX_HEADER_BYTES {
            return Err(too_many_bytes());
        }
        let want = (MAX_HEADER_BYTES + 1 - header.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(n) if n > 0 => header.extend_from_slice(&chunk[..n]),
            // End of input or malformed armor before the header ended. The
            // age parser reads the same prefix, which is within the limits,
            // and reports the error, unless the input goes on past the raw
            // limit.
            _ => {
                return if raw_truncated {
                    Err(too_many_bytes())
                } else {
                    Ok(())
                };
            }
        }
    }
}

/// Recipient stanzas in an age header, counted by kind.
///
/// A census counts kinds; it does not establish which keys a file is
/// encrypted to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StanzaCensus {
    /// Classic X25519 stanzas (`-> X25519`).
    pub classic: usize,
    /// Hybrid ML-KEM-768 + X25519 stanzas (`-> mlkem768x25519`).
    pub hybrid: usize,
    /// Passphrase stanzas (`-> scrypt`).
    pub scrypt: usize,
    /// Any other recipient stanza (tagged, plugin, ssh, unknown).
    pub other: usize,
}

impl StanzaCensus {
    /// The census a file encrypted to exactly `recipients` must have. Like
    /// [`encrypt`], a recipient listed more than once counts once.
    pub fn expected_for(recipients: &[Recipient]) -> Self {
        let mut census = StanzaCensus::default();
        let mut seen = std::collections::HashSet::new();
        for recipient in recipients.iter().filter(|r| seen.insert(*r)) {
            match recipient.kind() {
                RecipientKind::Classic => census.classic += 1,
                RecipientKind::Hybrid => census.hybrid += 1,
            }
        }
        census
    }

    /// Total recipient stanzas of every kind.
    pub fn total(&self) -> usize {
        self.classic + self.hybrid + self.scrypt + self.other
    }
}

impl std::fmt::Display for StanzaCensus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "classic {}, hybrid {}, scrypt {}, other {}",
            self.classic, self.hybrid, self.scrypt, self.other
        )
    }
}

/// Count recipient stanzas by kind in an age ciphertext header.
///
/// Accepts binary and ASCII-armored age files. Age v1 grease stanzas
/// (`-> <tag>-grease ...`) are ignored by every compliant recipient and are
/// not counted. The scan stops at the header MAC line.
///
/// Fails closed with [`CryptoError::InvalidCiphertext`] unless the input
/// starts with an age v1 header that the age parser accepts (version line,
/// stanza grammar and canonical body encoding, and a complete MAC line).
/// Headers over the parsing limits are refused first, as on decrypt. The MAC
/// itself is not verified; that needs a file key.
pub fn recipient_stanza_census(ciphertext: &[u8]) -> Result<StanzaCensus> {
    ensure_header_within_limits(
        ciphertext,
        HeaderInput::ArmoredOrBinary,
        CryptoError::InvalidCiphertext,
    )?;
    // Header grammar is the age parser's: the scan below only counts.
    age::Decryptor::new_buffered(age::armor::ArmoredReader::new(ciphertext))
        .map_err(|_| CryptoError::InvalidCiphertext)?;
    // Normalize armored → binary stream for a single scan path.
    let mut normalized = Vec::new();
    {
        let mut reader = age::armor::ArmoredReader::new(ciphertext);
        reader
            .read_to_end(&mut normalized)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
    }
    // Age v1 headers list recipient stanzas as ASCII lines beginning with "-> TAG ".
    // Scan bytes (payload after --- is binary and not UTF-8).
    const VERSION_LINE: &[u8] = b"age-encryption.org/v1";
    let mut census = StanzaCensus::default();
    let mut lines = normalized.split(|&b| b == b'\n');
    let first = lines.next().unwrap_or_default();
    if first.strip_suffix(b"\r").unwrap_or(first) != VERSION_LINE {
        return Err(CryptoError::InvalidCiphertext);
    }
    let mut ended_with_mac = false;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = line.strip_prefix(b"-> ") {
            let tag = rest.split(|&b| b == b' ').next().unwrap_or(rest);
            let slot = match tag {
                b"X25519" => &mut census.classic,
                b"mlkem768x25519" => &mut census.hybrid,
                b"scrypt" => &mut census.scrypt,
                _ if tag.ends_with(b"-grease") => continue,
                _ => &mut census.other,
            };
            *slot = slot.saturating_add(1);
        }
        // Header ends at the MAC line; stop so payload bytes cannot inflate counts.
        // The limits pre-scan has already refused a malformed MAC line, but it
        // leaves a header that never reaches one to the age parser; here that
        // is refused.
        if line.starts_with(b"---") {
            ended_with_mac = true;
            break;
        }
    }
    if !ended_with_mac {
        return Err(CryptoError::InvalidCiphertext);
    }
    Ok(census)
}

/// Count recipient stanzas by kind in a `sec:age:v1:<base64>` inline value.
pub fn inline_recipient_stanza_census(inline_ciphertext: &str) -> Result<StanzaCensus> {
    let raw = decode_inline_ciphertext(inline_ciphertext)?;
    recipient_stanza_census(&raw)
}

/// Count X25519 recipient stanzas in an age ciphertext header.
///
/// Accepts binary and ASCII-armored age files. Used as a tripwire against
/// document `recipients` metadata (one X25519 stanza per recipient). Does not
/// prove which public keys were used — only the stanza count.
///
/// Scrypt-only files return `0` X25519 stanzas (callers should refuse those
/// via [`is_scrypt_ciphertext`] before treating count as canonical).
pub fn count_x25519_recipient_stanzas(ciphertext: &[u8]) -> Result<usize> {
    Ok(recipient_stanza_census(ciphertext)?.classic)
}

/// Count X25519 stanzas in a `sec:age:v1:<base64>` inline ciphertext value.
pub fn count_inline_x25519_recipient_stanzas(inline_ciphertext: &str) -> Result<usize> {
    let raw = decode_inline_ciphertext(inline_ciphertext)?;
    count_x25519_recipient_stanzas(&raw)
}

/// Decrypt ciphertext with identities specified as string values.
pub fn decrypt_with_identity_strings<I, S>(ciphertext: &[u8], identities: I) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let identities = parse_identities(identities)?;
    decrypt(ciphertext, &identities)
}

/// Encrypt plaintext using a human passphrase (scrypt mode).
pub fn encrypt_with_passphrase(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    ensure_size_limit("plaintext", plaintext.len(), MAX_BUNDLE_PLAINTEXT_BYTES)?;
    let encryptor = passphrase_encryptor(
        SecretString::from(passphrase.to_owned()),
        SCRYPT_WORK_FACTOR,
    )?;

    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    writer
        .write_all(plaintext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    writer.finish().map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(ciphertext)
}

/// Decrypt ciphertext using a human passphrase (scrypt mode).
///
/// Data that asks for an scrypt work factor above the accepted maximum is
/// refused with [`CryptoError::ScryptWorkFactorTooHigh`], and a header over
/// the limits with [`CryptoError::HeaderTooLarge`].
pub fn decrypt_with_passphrase(ciphertext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    decrypt_with_passphrase_max(ciphertext, passphrase, SCRYPT_MAX_WORK_FACTOR)
}

fn decrypt_with_passphrase_max(
    ciphertext: &[u8],
    passphrase: &str,
    max_work_factor: u8,
) -> Result<Vec<u8>> {
    ensure_header_within_limits(
        ciphertext,
        HeaderInput::Binary,
        CryptoError::InvalidCiphertext,
    )?;
    let decryptor =
        age::Decryptor::new_buffered(ciphertext).map_err(|_| CryptoError::InvalidCiphertext)?;
    let passphrase_identity =
        passphrase_identity(SecretString::from(passphrase.to_owned()), max_work_factor);
    let mut reader = decryptor
        .decrypt(std::iter::once(&passphrase_identity as &dyn age::Identity))
        .map_err(|err| passphrase_decrypt_error(err, max_work_factor))?;
    let mut out = read_to_vec_with_limit_zeroizing(
        &mut reader,
        MAX_DECRYPT_PLAINTEXT_BYTES,
        ciphertext.len(),
        "plaintext",
    )?;
    Ok(std::mem::take(&mut *out))
}

/// Append an ASCII-armored passphrase (scrypt) age encryption of `plaintext`
/// to `out`.
///
/// Writes straight into `out`, so a caller can put a text header in front of
/// the armor (protected identity files).
pub fn encrypt_with_passphrase_armored_into(
    out: &mut Vec<u8>,
    plaintext: &[u8],
    passphrase: &SecretString,
) -> Result<()> {
    ensure_size_limit("plaintext", plaintext.len(), MAX_BUNDLE_PLAINTEXT_BYTES)?;
    let encryptor = passphrase_encryptor(
        SecretString::from(passphrase.expose_secret().to_owned()),
        SCRYPT_WORK_FACTOR,
    )?;
    let armor_writer = age::armor::ArmoredWriter::wrap_output(out, age::armor::Format::AsciiArmor)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let mut writer = encryptor
        .wrap_output(armor_writer)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    writer
        .write_all(plaintext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    writer
        .finish()
        .and_then(|armor| armor.finish())
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(())
}

/// Decrypt an ASCII-armored (or binary) passphrase age file into a fixed-size
/// zeroizing buffer of `capacity` bytes.
///
/// The buffer never grows, so no plaintext is left behind in abandoned
/// allocations. Plaintext that fills the buffer is refused
/// (`SizeLimitExceeded`), a work factor above the accepted maximum is
/// refused (`ScryptWorkFactorTooHigh`), and a header over the limits is
/// refused (`HeaderTooLarge`); every other failure is `DecryptionFailed`.
pub fn decrypt_armored_with_passphrase_bounded(
    armored: &[u8],
    passphrase: &SecretString,
    capacity: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_armored_with_passphrase_bounded_max(
        armored,
        passphrase,
        capacity,
        SCRYPT_MAX_WORK_FACTOR,
    )
}

fn decrypt_armored_with_passphrase_bounded_max(
    armored: &[u8],
    passphrase: &SecretString,
    capacity: usize,
    max_work_factor: u8,
) -> Result<Zeroizing<Vec<u8>>> {
    ensure_header_within_limits(
        armored,
        HeaderInput::ArmoredOrBinary,
        CryptoError::DecryptionFailed,
    )?;
    let armored_reader = age::armor::ArmoredReader::new(armored);
    let decryptor =
        age::Decryptor::new_buffered(armored_reader).map_err(|_| CryptoError::DecryptionFailed)?;
    let identity = passphrase_identity(
        SecretString::from(passphrase.expose_secret().to_owned()),
        max_work_factor,
    );
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|err| passphrase_decrypt_error(err, max_work_factor))?;
    let mut buf = Zeroizing::new(vec![0u8; capacity]);
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            return Err(CryptoError::SizeLimitExceeded {
                kind: "passphrase-protected plaintext",
                actual: total,
                max: capacity.saturating_sub(1),
            });
        }
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return Err(CryptoError::DecryptionFailed),
        }
    }
    buf.truncate(total);
    Ok(buf)
}

/// Encrypt a single inline value into `sec:age:v1:<base64>`.
pub fn encrypt_inline_value(plaintext: &[u8], recipients: &[Recipient]) -> Result<String> {
    ensure_size_limit(
        "inline plaintext",
        plaintext.len(),
        MAX_INLINE_PLAINTEXT_BYTES,
    )?;
    let ciphertext = encrypt(plaintext, recipients)?;
    ensure_size_limit(
        "inline ciphertext",
        ciphertext.len(),
        MAX_INLINE_CIPHERTEXT_BYTES,
    )?;
    let encoded = BASE64_STANDARD.encode(ciphertext);
    Ok(format!("{INLINE_CIPHERTEXT_PREFIX}{encoded}"))
}

/// Validate `sec:age:v1:<base64>` encoding without decrypting.
///
/// Checks the prefix, base64 alphabet, encoded-length bound, and decoded
/// ciphertext size bound. Does not attempt age decryption and does not return
/// decoded bytes (callers should not need ciphertext material for structural
/// validation).
pub fn validate_inline_ciphertext_encoding(ciphertext: &str) -> Result<()> {
    let _ = decode_inline_ciphertext(ciphertext)?;
    Ok(())
}

/// Decrypt a `sec:age:v1:<base64>` inline value.
pub fn decrypt_inline_value(ciphertext: &str, identities: &[Identity]) -> Result<Vec<u8>> {
    let raw = decode_inline_ciphertext(ciphertext)?;
    decrypt_with_limit(&raw, identities, MAX_INLINE_PLAINTEXT_BYTES)
}

/// Decrypt a `sec:age:v1:<base64>` inline value using passphrase mode.
pub fn decrypt_inline_value_with_passphrase(ciphertext: &str, passphrase: &str) -> Result<Vec<u8>> {
    let raw = decode_inline_ciphertext(ciphertext)?;
    let plaintext = decrypt_with_passphrase(&raw, passphrase)?;
    ensure_size_limit(
        "inline plaintext",
        plaintext.len(),
        MAX_INLINE_PLAINTEXT_BYTES,
    )?;
    Ok(plaintext)
}

fn decrypt_with_limit(
    ciphertext: &[u8],
    identities: &[Identity],
    max_plaintext: usize,
) -> Result<Vec<u8>> {
    let mut out = decrypt_with_limit_zeroizing(ciphertext, identities, max_plaintext)?;
    Ok(std::mem::take(&mut *out))
}

fn decrypt_with_limit_zeroizing(
    ciphertext: &[u8],
    identities: &[Identity],
    max_plaintext: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if identities.is_empty() {
        return Err(CryptoError::MissingIdentities);
    }

    ensure_header_within_limits(
        ciphertext,
        HeaderInput::ArmoredOrBinary,
        CryptoError::DecryptionFailed,
    )?;
    let armored_reader = age::armor::ArmoredReader::new(ciphertext);
    let decryptor =
        age::Decryptor::new_buffered(armored_reader).map_err(|_| CryptoError::DecryptionFailed)?;
    let mut reader = decryptor
        .decrypt(identities.iter().map(Identity::as_age))
        .map_err(|_| CryptoError::DecryptionFailed)?;

    read_to_vec_with_limit_zeroizing(&mut reader, max_plaintext, ciphertext.len(), "plaintext")
}

fn decode_inline_ciphertext(ciphertext: &str) -> Result<Vec<u8>> {
    if !ciphertext.starts_with(INLINE_CIPHERTEXT_PREFIX) {
        return Err(CryptoError::InvalidInlineCiphertextPrefix);
    }
    let encoded = &ciphertext[INLINE_CIPHERTEXT_PREFIX.len()..];
    let max_encoded_len = max_base64_encoded_len(MAX_INLINE_CIPHERTEXT_BYTES);
    if encoded.len() > max_encoded_len {
        return Err(CryptoError::SizeLimitExceeded {
            kind: "inline ciphertext (base64)",
            actual: encoded.len(),
            max: max_encoded_len,
        });
    }
    let decoded = BASE64_STANDARD
        .decode(encoded)
        .map_err(|_| CryptoError::InvalidInlineCiphertextEncoding)?;
    ensure_size_limit(
        "inline ciphertext",
        decoded.len(),
        MAX_INLINE_CIPHERTEXT_BYTES,
    )?;
    Ok(decoded)
}

fn max_base64_encoded_len(max_decoded_len: usize) -> usize {
    max_decoded_len.div_ceil(3) * 4
}

fn read_to_vec_with_limit_zeroizing<R: Read>(
    reader: &mut R,
    max: usize,
    ciphertext_len_hint: usize,
    kind: &'static str,
) -> Result<Zeroizing<Vec<u8>>> {
    // Age ciphertext is always larger than the plaintext it wraps, so
    // `ciphertext_len_hint.min(max + 1)` preallocates the exact upper bound in
    // one allocation, avoiding intermediate `Vec` growth reallocations and
    // wiping all decrypted bytes if an authentication or size error occurs.
    let cap = ciphertext_len_hint.min(max.saturating_add(1)).max(1);
    let mut out = Zeroizing::new(vec![0u8; cap]);
    let mut total = 0usize;
    while total < out.len() {
        let n = reader.read(&mut out[total..]).map_err(CryptoError::Io)?;
        if n == 0 {
            out.truncate(total);
            return Ok(out);
        }
        total += n;
        if total > max {
            return Err(CryptoError::SizeLimitExceeded {
                kind,
                actual: total,
                max,
            });
        }
    }
    out.truncate(total);

    let mut probe = Zeroizing::new([0u8; 1]);
    let extra = reader.read(&mut probe[..]).map_err(CryptoError::Io)?;
    if extra > 0 {
        return Err(CryptoError::SizeLimitExceeded {
            kind,
            actual: total.saturating_add(extra),
            max,
        });
    }
    Ok(out)
}

fn ensure_size_limit(kind: &'static str, actual: usize, max: usize) -> Result<()> {
    if actual > max {
        return Err(CryptoError::SizeLimitExceeded { kind, actual, max });
    }
    Ok(())
}

/// Check that an identity file has secure permissions (0600 on Unix).
///
/// On macOS, an extended ACL grant to a non-owner emits a warning on the
/// process stderr before any private file bytes are read. This also applies to
/// Rust library and FFI callers. ACL inspection errors refuse the load.
/// On non-Unix platforms this is a no-op.
pub fn assert_secure_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(CryptoError::InsecureIdentityFilePermissions { actual: mode });
        }
    }

    #[cfg(target_os = "macos")]
    {
        let parent = path
            .parent()
            .filter(|part| !part.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        acl::reject_writable_directory_acl(parent)?;
        let has_extended_acl = acl::has_non_owner_file_acl(path).map_err(|err| {
            CryptoError::Io(std::io::Error::new(
                err.kind(),
                format!("unable to inspect private file ACL before reading: {err}"),
            ))
        })?;
        if has_extended_acl && acl::should_emit_warning(path) {
            eprintln!(
                "warning: private file {:?} has an extended ACL grant; inspect with ls -le and remove with chmod -N",
                path
            );
        }
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

/// Check that an identity file is owned by the current user (Unix).
///
/// On non-Unix platforms this is a no-op.
pub fn assert_owned_by_current_user(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let meta = fs::metadata(path)?;
        let file_uid = meta.uid();
        // SAFETY: getuid is always successful and has no memory safety implications.
        let current_uid = unsafe { libc::getuid() };
        if file_uid != current_uid {
            return Err(CryptoError::IdentityFileNotOwnedByCurrentUser {
                file_uid,
                current_uid,
            });
        }
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

/// Preflight for loading an identity file: Unix mode `0600` and owner UID.
///
/// On non-Unix platforms this is a no-op. Call before decrypting or parsing
/// secret material so both explicit paths and keyring discovery share one gate.
pub fn assert_identity_file_access(path: &Path) -> Result<()> {
    assert_secure_permissions(path)?;
    assert_owned_by_current_user(path)?;
    Ok(())
}

fn read_identity_file_with_limit(path: &Path, max: u64) -> Result<String> {
    let actual = fs::metadata(path)?.len();
    if actual > max {
        return Err(CryptoError::IdentityFileTooLarge { actual, max });
    }

    let mut file = std::fs::File::open(path)?;
    let mut limited = std::io::Read::by_ref(&mut file).take(max + 1);
    let mut contents = String::new();
    limited.read_to_string(&mut contents)?;

    if contents.len() as u64 > max {
        return Err(CryptoError::IdentityFileTooLarge {
            actual: contents.len() as u64,
            max,
        });
    }

    Ok(contents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[cfg(feature = "signing")]
    use zeroize::Zeroize;

    const TEST_IDENTITY: &str =
        "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";

    fn parsed_identity() -> Identity {
        parse_identities([TEST_IDENTITY]).expect("test identity must parse")[0].clone()
    }

    fn parsed_recipient() -> Recipient {
        parsed_identity().to_public()
    }

    fn raw_encrypt_with_passphrase(plaintext: &[u8], passphrase: &str) -> Vec<u8> {
        let encryptor =
            age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
        let mut ciphertext = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut ciphertext)
            .expect("raw encryptor should wrap output");
        writer
            .write_all(plaintext)
            .expect("raw encryptor should write plaintext");
        writer.finish().expect("raw encryptor should finalize");
        ciphertext
    }

    /// Produce an ASCII-armored scrypt age file (BEGIN/END AGE ENCRYPTED FILE).
    fn encrypt_scrypt_ascii_armored(plaintext: &[u8], passphrase: &str) -> Vec<u8> {
        let encryptor =
            age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
        let mut armored = Vec::new();
        {
            let armor_writer = age::armor::ArmoredWriter::wrap_output(
                &mut armored,
                age::armor::Format::AsciiArmor,
            )
            .expect("armor wrap");
            let mut writer = encryptor.wrap_output(armor_writer).expect("encryptor wrap");
            writer.write_all(plaintext).expect("write plaintext");
            writer
                .finish()
                .and_then(|a| a.finish())
                .expect("finish armor");
        }
        armored
    }

    #[test]
    fn parse_recipients_reports_unsupported_types_as_invalid_at_their_index() {
        let valid = parsed_recipient().to_string();
        for unsupported in [
            "age1pq1qqqqqqqqqqqqqqqq",
            "age1tag1qqqqqqqqqqqqqqqq",
            "age1yubikey1qqqqqqqqqqqqqq",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA",
        ] {
            let err = parse_recipients([valid.as_str(), unsupported]).expect_err(unsupported);
            assert!(
                matches!(err, CryptoError::InvalidRecipient { index: 1 }),
                "{unsupported}: {err:?}"
            );
        }
    }

    #[test]
    fn recipient_roundtrip_known_vector() {
        let recipient = parsed_recipient();
        let identity = parsed_identity();
        let plaintext = b"test payload";

        let ciphertext = encrypt(plaintext, &[recipient]).expect("encrypt should succeed");
        let decrypted = decrypt(&ciphertext, &[identity]).expect("decrypt should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn passphrase_roundtrip() {
        let plaintext = b"passphrase test payload";
        let passphrase = "correct horse battery staple";

        let ciphertext =
            encrypt_with_passphrase(plaintext, passphrase).expect("encrypt should succeed");
        let decrypted =
            decrypt_with_passphrase(&ciphertext, passphrase).expect("decrypt should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn is_scrypt_ciphertext_detects_binary_scrypt() {
        let ct = encrypt_with_passphrase(b"payload", "test-passphrase-not-a-secret")
            .expect("encrypt scrypt");
        assert!(
            ct.starts_with(b"age-encryption.org/"),
            "fixture must be binary age"
        );
        assert!(is_scrypt_ciphertext(&ct).expect("classify binary scrypt"));
    }

    #[test]
    fn is_scrypt_ciphertext_detects_ascii_armored_scrypt() {
        let ct = encrypt_scrypt_ascii_armored(b"payload", "test-passphrase-not-a-secret");
        let as_str = std::str::from_utf8(&ct).expect("armored is utf8");
        assert!(
            as_str.contains("-----BEGIN AGE ENCRYPTED FILE-----"),
            "fixture must be ASCII-armored"
        );
        assert!(
            !ct.starts_with(b"age-encryption.org/"),
            "armored body must not look like raw binary header at offset 0"
        );
        assert!(
            is_scrypt_ciphertext(&ct).expect("classify armored scrypt"),
            "armored scrypt must be detected (not InvalidCiphertext)"
        );
    }

    #[test]
    fn count_x25519_stanzas_matches_recipient_set() {
        let r1 = parsed_recipient();
        let id2 = Identity::generate(RecipientKind::Classic);
        let r2 = id2.to_public();
        let one = encrypt(b"one", std::slice::from_ref(&r1)).expect("encrypt one");
        assert_eq!(count_x25519_recipient_stanzas(&one).expect("count"), 1);
        let two = encrypt(b"two", &[r1.clone(), r2.clone()]).expect("encrypt two");
        assert_eq!(count_x25519_recipient_stanzas(&two).expect("count"), 2);
        let inline = encrypt_inline_value(b"inline", &[r1, r2]).expect("inline");
        assert_eq!(
            count_inline_x25519_recipient_stanzas(&inline).expect("inline count"),
            2
        );
    }

    #[test]
    fn is_scrypt_ciphertext_false_for_recipient_binary_and_armored() {
        let recipient = parsed_recipient();
        let binary =
            encrypt(b"payload", std::slice::from_ref(&recipient)).expect("encrypt recipient");
        assert!(!is_scrypt_ciphertext(&binary).expect("classify binary X25519"));

        // Re-armor a recipient ciphertext for the negative armored case.
        let mut armored = Vec::new();
        {
            // age does not re-wrap existing binary ciphertext as armor via Encryptor;
            // armor an independent encrypt through ArmoredWriter instead.
            let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient.as_age()))
                .expect("recipients");
            let armor_writer = age::armor::ArmoredWriter::wrap_output(
                &mut armored,
                age::armor::Format::AsciiArmor,
            )
            .expect("armor");
            let mut writer = encryptor.wrap_output(armor_writer).expect("wrap");
            writer.write_all(b"payload").expect("write");
            writer.finish().and_then(|a| a.finish()).expect("finish");
        }
        assert!(std::str::from_utf8(&armored)
            .unwrap()
            .contains("BEGIN AGE ENCRYPTED FILE"));
        assert!(!is_scrypt_ciphertext(&armored).expect("classify armored X25519"));
    }

    #[test]
    fn is_scrypt_ciphertext_rejects_garbage() {
        let err = is_scrypt_ciphertext(b"not-age-at-all").expect_err("garbage");
        assert!(matches!(err, CryptoError::InvalidCiphertext));
        assert!(!err.to_string().contains("not-age-at-all"));
        assert!(!format!("{err:?}").contains("not-age-at-all"));
    }

    #[test]
    fn wrong_identity_fails_without_leaking_plaintext() {
        let recipient = parsed_recipient();
        let wrong_identity = Identity::generate(RecipientKind::Classic);
        let plaintext = b"supersecret-plaintext";

        let ciphertext = encrypt(plaintext, &[recipient]).expect("encrypt should succeed");
        let err = decrypt(&ciphertext, &[wrong_identity]).expect_err("decrypt must fail");
        let msg = err.to_string();

        assert!(matches!(err, CryptoError::DecryptionFailed));
        assert!(!msg.contains("supersecret-plaintext"));
    }

    #[test]
    fn hybrid_recipients_round_trip_binary_and_inline() {
        let identities = [
            Identity::generate(RecipientKind::Hybrid),
            Identity::generate(RecipientKind::Hybrid),
        ];
        let recipients: Vec<Recipient> = identities.iter().map(Identity::to_public).collect();
        let plaintext = b"hybrid payload";

        let ciphertext = encrypt(plaintext, &recipients).expect("encrypt");
        for identity in &identities {
            let out = decrypt(&ciphertext, std::slice::from_ref(identity)).expect("decrypt");
            assert_eq!(out, plaintext);
        }

        let inline = encrypt_inline_value(plaintext, &recipients).expect("inline encrypt");
        let out = decrypt_inline_value(&inline, &identities[1..]).expect("inline decrypt");
        assert_eq!(out, plaintext);

        let classic = Identity::generate(RecipientKind::Classic);
        assert!(matches!(
            decrypt(&ciphertext, &[classic]),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn a_repeated_recipient_gets_one_stanza() {
        for kind in [RecipientKind::Classic, RecipientKind::Hybrid] {
            let identity = Identity::generate(kind);
            let recipient = identity.to_public();
            let repeated = [recipient.clone(), recipient.clone(), recipient];
            let ct = encrypt(b"v", &repeated).expect("encrypt");
            assert_eq!(recipient_stanza_census(&ct).expect("census").total(), 1);
            assert_eq!(
                StanzaCensus::expected_for(&repeated),
                recipient_stanza_census(&ct).expect("census"),
                "the prediction matches what encrypt writes"
            );
            assert_eq!(decrypt(&ct, &[identity]).expect("decrypt"), b"v");
        }
    }

    #[test]
    fn stanza_census_counts_each_kind() {
        let classic: Vec<Recipient> = (0..2)
            .map(|_| Identity::generate(RecipientKind::Classic).to_public())
            .collect();
        let hybrid: Vec<Recipient> = (0..3)
            .map(|_| Identity::generate(RecipientKind::Hybrid).to_public())
            .collect();

        let ct = encrypt(b"x", &classic).expect("classic");
        let census = recipient_stanza_census(&ct).expect("census");
        assert_eq!(census, StanzaCensus::expected_for(&classic));
        assert_eq!((census.classic, census.hybrid, census.total()), (2, 0, 2));

        let ct = encrypt(b"x", &hybrid).expect("hybrid");
        let census = recipient_stanza_census(&ct).expect("census");
        assert_eq!(census, StanzaCensus::expected_for(&hybrid));
        assert_eq!((census.classic, census.hybrid, census.total()), (0, 3, 3));
        assert_eq!(
            recipient_stanza_census(&armor(&ct)).expect("armored census"),
            census
        );

        let inline = encrypt_inline_value(b"x", &hybrid).expect("inline");
        assert_eq!(
            inline_recipient_stanza_census(&inline).expect("inline census"),
            census
        );

        let ct = encrypt_with_passphrase(b"x", "census").expect("scrypt");
        let census = recipient_stanza_census(&ct).expect("census");
        assert_eq!((census.scrypt, census.total()), (1, 1));
    }

    #[test]
    fn stanza_census_skips_grease_and_stops_at_the_mac() {
        let header = b"age-encryption.org/v1\n\
            -> X25519 a\nAAAA\n\
            -> mlkem768x25519 b\nAAAA\n\
            -> zz-grease c\nAAAA\n\
            -> piv-p256 d\nAAAA\n\
            --- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
            -> X25519 payload-bytes-look-like-a-stanza\n";
        let census = recipient_stanza_census(header).expect("census");
        assert_eq!(
            census,
            StanzaCensus {
                classic: 1,
                hybrid: 1,
                scrypt: 0,
                other: 1,
            }
        );
        assert_eq!(census.to_string(), "classic 1, hybrid 1, scrypt 0, other 1");
    }

    #[test]
    fn stanza_census_refuses_input_that_is_not_an_age_header() {
        let mac = "--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let v1 = "age-encryption.org/v1";
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![b'A'; 36],
            vec![0u8; 36],
            // No version line.
            format!("-> X25519 a\nAAAA\n{mac}\n").into_bytes(),
            // Wrong version.
            format!("age-encryption.org/v2\n-> X25519 a\nAAAA\n{mac}\n").into_bytes(),
            // No MAC line, or an unterminated one.
            format!("{v1}\n-> X25519 a\nAAAA\n").into_bytes(),
            format!("{v1}\n-> X25519 a\nAAAA\n---").into_bytes(),
            format!("{v1}\n-> X25519 a\nAAAA\n{mac}").into_bytes(),
            // Malformed MAC lines.
            format!("{v1}\n-> X25519 a\nAAAA\n--- mac\n").into_bytes(),
            format!("{v1}\n-> X25519 a\nAAAA\n---\n").into_bytes(),
            format!("{v1}\n-> X25519 a\nAAAA\n{mac}A\n").into_bytes(),
            format!("{v1}\n-> X25519 a\nAAAA\n{}=\n", &mac[..46]).into_bytes(),
            // A MAC whose last character has non-zero trailing bits.
            format!("{v1}\n-> X25519 a\nAAAA\n--- {}B\n", "A".repeat(42)).into_bytes(),
            // Malformed stanza bodies: NUL, non-base64, non-canonical trailing bits.
            format!("{v1}\n-> mlkem768x25519 x\nA\0AA\n{mac}\n").into_bytes(),
            format!("{v1}\n-> X25519 a\n!!!!\n{mac}\n").into_bytes(),
            format!("{v1}\n-> X25519 a\nAAB\n{mac}\n").into_bytes(),
            // scrypt beside another stanza.
            format!("{v1}\n-> scrypt c2FsdA 18\nAAAA\n-> X25519 a\nAAAA\n{mac}\n").into_bytes(),
            // No recipient stanza at all.
            format!("{v1}\n{mac}\n").into_bytes(),
        ];
        for case in cases {
            assert!(
                matches!(
                    recipient_stanza_census(&case),
                    Err(CryptoError::InvalidCiphertext)
                ),
                "accepted {:?}",
                String::from_utf8_lossy(&case)
            );
        }
    }

    #[test]
    fn mixed_recipient_kinds_are_refused_before_encryption() {
        let classic = Identity::generate(RecipientKind::Classic).to_public();
        let hybrid = Identity::generate(RecipientKind::Hybrid).to_public();
        for set in [
            vec![classic.clone(), hybrid.clone()],
            vec![hybrid.clone(), classic.clone()],
            vec![hybrid.clone(), hybrid.clone(), classic.clone()],
        ] {
            assert!(matches!(
                encrypt(b"payload", &set),
                Err(CryptoError::MixedRecipientKinds)
            ));
            assert!(matches!(
                encrypt_inline_value(b"payload", &set),
                Err(CryptoError::MixedRecipientKinds)
            ));
        }
    }

    #[test]
    fn identity_files_accept_classic_and_hybrid_lines_only() {
        let classic = Identity::generate(RecipientKind::Classic);
        let hybrid = Identity::generate(RecipientKind::Hybrid);
        let contents = format!(
            "# two identities\n{}\n\n{}\n",
            classic.to_secret_string().expose_secret(),
            hybrid.to_secret_string().expose_secret()
        );
        let parsed = parse_identity_file_contents(&contents).expect("parse");
        let kinds: Vec<RecipientKind> = parsed.iter().map(Identity::kind).collect();
        assert_eq!(kinds, [RecipientKind::Classic, RecipientKind::Hybrid]);

        let plugin = format!("{contents}AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQQQQQQQQ\n");
        assert!(matches!(
            parse_identity_file_contents(&plugin),
            Err(CryptoError::InvalidIdentityFileLine { line: 5 })
        ));
    }

    #[test]
    fn wrong_passphrase_fails_without_leaking_passphrase() {
        let plaintext = b"payload";
        let ciphertext =
            encrypt_with_passphrase(plaintext, "good passphrase").expect("encrypt should succeed");
        let err = decrypt_with_passphrase(&ciphertext, "bad passphrase").expect_err("must fail");
        let msg = err.to_string();

        assert!(matches!(err, CryptoError::DecryptionFailed));
        assert!(!msg.contains("bad passphrase"));
    }

    /// The `log2 N` argument of the scrypt stanza in a binary age header.
    fn scrypt_stanza_work_factor(header: &[u8]) -> u8 {
        let text = String::from_utf8_lossy(header);
        let line = text
            .lines()
            .find(|line| line.starts_with("-> scrypt "))
            .expect("scrypt stanza");
        line.rsplit(' ').next().unwrap().parse().expect("log_n")
    }

    /// Rewrite the scrypt stanza's work factor. The header MAC no longer
    /// matches, but the work-factor check runs before any key derivation.
    fn with_scrypt_work_factor(ciphertext: &[u8], log_n: u8) -> Vec<u8> {
        let current = scrypt_stanza_work_factor(ciphertext);
        let text_end = ciphertext
            .windows(4)
            .position(|w| w == b"\n---")
            .expect("header end");
        let header = String::from_utf8(ciphertext[..text_end].to_vec()).expect("utf8 header");
        let rewritten = header.replacen(&format!(" {current}\n"), &format!(" {log_n}\n"), 1);
        assert_ne!(rewritten, header, "stanza rewritten");
        let mut out = rewritten.into_bytes();
        out.extend_from_slice(&ciphertext[text_end..]);
        out
    }

    /// An age file whose header holds `stanzas` stanzas, each with
    /// `body_lines` body lines of `body_len` characters, then a MAC line and
    /// a short payload. The header is well-formed enough to reach the parser.
    fn crafted_header_file(stanzas: usize, body_lines: usize, body_len: usize) -> Vec<u8> {
        let mut out = b"age-encryption.org/v1\n".to_vec();
        for _ in 0..stanzas {
            out.extend_from_slice(b"-> X25519 AAAA\n");
            for _ in 0..body_lines {
                out.extend(std::iter::repeat_n(b'A', body_len));
                out.push(b'\n');
            }
        }
        out.extend_from_slice(WELL_FORMED_MAC_LINE);
        out.extend_from_slice(&[0u8; 32]);
        out
    }

    const WELL_FORMED_MAC_LINE: &[u8] = b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";

    #[test]
    fn malformed_mac_lines_are_refused_before_parsing() {
        let identity = Identity::generate(RecipientKind::Classic);
        assert_eq!(WELL_FORMED_MAC_LINE.len(), 4 + 43 + 1);
        for mac_line in [
            b"--- AAAA\n".as_slice(),
            b"---\n".as_slice(),
            b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n".as_slice(),
            b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n".as_slice(),
        ] {
            // A malformed MAC line followed by stanza lines far over the
            // limits: refused at the MAC line, without reading further.
            let mut file = b"age-encryption.org/v1\n-> X25519 AAAA\nAAAA\n".to_vec();
            file.extend_from_slice(mac_line);
            while file.len() < 4 * MAX_HEADER_BYTES {
                file.extend_from_slice(b"-> X25519 AAAA\nAAAA\n");
            }
            assert!(matches!(
                ensure_header_within_limits(
                    &file,
                    HeaderInput::ArmoredOrBinary,
                    CryptoError::InvalidCiphertext
                ),
                Err(CryptoError::InvalidCiphertext)
            ));
            assert!(matches!(
                decrypt(&file, std::slice::from_ref(&identity)),
                Err(CryptoError::DecryptionFailed)
            ));
            assert!(matches!(
                is_scrypt_ciphertext(&file),
                Err(CryptoError::InvalidCiphertext)
            ));
            assert!(matches!(
                decrypt_with_passphrase(&file, "unused"),
                Err(CryptoError::InvalidCiphertext)
            ));
        }
    }

    #[test]
    fn a_mac_line_ending_past_the_byte_limit_is_refused() {
        let mut file = b"age-encryption.org/v1\n-> X25519 AAAA\n".to_vec();
        let body = MAX_HEADER_BYTES - file.len() - WELL_FORMED_MAC_LINE.len();
        // Header ends exactly at the limit: within it.
        let mut at_limit = file.clone();
        at_limit.extend(std::iter::repeat_n(b'A', body - 1));
        at_limit.push(b'\n');
        at_limit.extend_from_slice(WELL_FORMED_MAC_LINE);
        assert_eq!(at_limit.len(), MAX_HEADER_BYTES);
        assert!(ensure_header_within_limits(
            &at_limit,
            HeaderInput::ArmoredOrBinary,
            CryptoError::DecryptionFailed
        )
        .is_ok());
        // One byte longer: refused.
        file.extend(std::iter::repeat_n(b'A', body));
        file.push(b'\n');
        file.extend_from_slice(WELL_FORMED_MAC_LINE);
        assert_eq!(file.len(), MAX_HEADER_BYTES + 1);
        assert_header_too_large(
            ensure_header_within_limits(
                &file,
                HeaderInput::ArmoredOrBinary,
                CryptoError::DecryptionFailed,
            ),
            "bytes",
        );
    }

    #[test]
    fn encrypt_refuses_more_recipients_than_decryption_accepts() {
        let recipients: Vec<Recipient> = (0..=MAX_RECIPIENTS)
            .map(|_| Identity::generate(RecipientKind::Classic).to_public())
            .collect();
        assert!(matches!(
            encrypt(b"x", &recipients),
            Err(CryptoError::TooManyRecipients { actual, max })
                if actual == MAX_RECIPIENTS + 1 && max == MAX_RECIPIENTS
        ));
        let ct = encrypt(b"x", &recipients[..MAX_RECIPIENTS]).expect("encrypt at the maximum");
        assert!(ensure_header_within_limits(
            &ct,
            HeaderInput::Binary,
            CryptoError::DecryptionFailed
        )
        .is_ok());
    }

    fn assert_header_too_large(result: Result<impl std::fmt::Debug>, want: &str) {
        match result {
            Err(CryptoError::HeaderTooLarge { limit, .. }) => assert_eq!(limit, want),
            other => panic!("expected HeaderTooLarge({want}), got {other:?}"),
        }
    }

    #[test]
    fn oversized_headers_are_refused_before_parsing_on_every_decrypt_path() {
        let identity = Identity::generate(RecipientKind::Classic);
        let cases = [
            // Many short lines within the byte limit.
            (crafted_header_file(1, MAX_HEADER_LINES + 1, 1), "lines"),
            // Too many stanzas within the line and byte limits.
            (
                crafted_header_file(MAX_HEADER_STANZAS + 1, 0, 0),
                "recipient stanzas",
            ),
            // Few long lines over the byte limit.
            (crafted_header_file(1, 2, MAX_HEADER_BYTES / 2 + 1), "bytes"),
        ];
        for (file, want) in &cases {
            for input in [file.clone(), armor(file)] {
                assert_header_too_large(is_scrypt_ciphertext(&input), want);
                assert_header_too_large(decrypt(&input, std::slice::from_ref(&identity)), want);
                assert_header_too_large(
                    decrypt_armored_with_passphrase_bounded(
                        &input,
                        &SecretString::from("unused".to_owned()),
                        input.len(),
                    ),
                    want,
                );
            }
            assert_header_too_large(decrypt_with_passphrase(file, "unused"), want);
        }
    }

    #[test]
    fn headers_at_the_recipient_maximum_are_within_the_limits() {
        let identities: Vec<Identity> = (0..64)
            .map(|_| Identity::generate(RecipientKind::Hybrid))
            .collect();
        let recipients: Vec<Recipient> = identities.iter().map(Identity::to_public).collect();
        let ct = encrypt(b"limit", &recipients).expect("encrypt to 64 hybrid recipients");
        for input in [ct.clone(), armor(&ct)] {
            assert_eq!(
                decrypt(&input, &identities[63..]).expect("decrypt"),
                b"limit"
            );
            assert!(!is_scrypt_ciphertext(&input).expect("classify"));
        }
        // A header exactly at the line limit is still parsed (and then
        // rejected by age as malformed, not by the limit).
        let at_limit = crafted_header_file(1, MAX_HEADER_LINES - 3, 1);
        assert!(!matches!(
            decrypt(&at_limit, std::slice::from_ref(&identities[0])),
            Err(CryptoError::HeaderTooLarge { .. })
        ));
    }

    fn armor(binary: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut writer =
            age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
                .expect("armor");
        writer.write_all(binary).expect("armor write");
        writer.finish().expect("armor finish");
        out
    }

    fn dearmor(armored: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        age::armor::ArmoredReader::new(armored)
            .read_to_end(&mut out)
            .expect("dearmor");
        out
    }

    #[test]
    fn passphrase_encryption_uses_the_fixed_work_factor() {
        // Literal, not the const: the write factor is part of the interop
        // contract with the age reference implementation.
        let binary = encrypt_with_passphrase(b"payload", "fixed factor").expect("encrypt");
        assert_eq!(scrypt_stanza_work_factor(&binary), 18);

        let mut armored = Vec::new();
        encrypt_with_passphrase_armored_into(
            &mut armored,
            b"payload",
            &SecretString::from("fixed factor".to_owned()),
        )
        .expect("encrypt armored");
        assert_eq!(scrypt_stanza_work_factor(&dearmor(&armored)), 18);
    }

    #[test]
    fn work_factor_limit_is_inclusive_and_refuses_before_the_passphrase() {
        let passphrase = "limit check";
        let mut ciphertext = Vec::new();
        let mut writer = passphrase_encryptor(SecretString::from(passphrase.to_owned()), 12)
            .expect("encryptor")
            .wrap_output(&mut ciphertext)
            .expect("wrap");
        writer.write_all(b"payload").expect("write");
        writer.finish().expect("finish");

        assert_eq!(
            decrypt_with_passphrase_max(&ciphertext, passphrase, 12).expect("at the limit"),
            b"payload"
        );
        // Over the limit: refused as excessive work even with a wrong passphrase,
        // because no key derivation is attempted.
        let err = decrypt_with_passphrase_max(&ciphertext, "wrong passphrase", 11)
            .expect_err("over the limit");
        assert!(matches!(
            err,
            CryptoError::ScryptWorkFactorTooHigh {
                required: 12,
                max: 11
            }
        ));
        assert!(!err.to_string().contains("wrong passphrase"));

        let armored = armor(&ciphertext);
        let secret = SecretString::from(passphrase.to_owned());
        let opened = decrypt_armored_with_passphrase_bounded_max(&armored, &secret, 1024, 12)
            .expect("armored at the limit");
        assert_eq!(&opened[..], b"payload");
        assert!(matches!(
            decrypt_armored_with_passphrase_bounded_max(&armored, &secret, 1024, 11),
            Err(CryptoError::ScryptWorkFactorTooHigh {
                required: 12,
                max: 11
            })
        ));
    }

    #[test]
    fn work_factor_above_the_fixed_maximum_is_refused() {
        let passphrase = "fixed maximum";
        let ciphertext = encrypt_with_passphrase(b"payload", passphrase).expect("encrypt");
        let excessive = with_scrypt_work_factor(&ciphertext, 23);
        let err = decrypt_with_passphrase(&excessive, passphrase).expect_err("refused");
        assert!(matches!(
            err,
            CryptoError::ScryptWorkFactorTooHigh {
                required: 23,
                max: 22
            }
        ));

        let secret = SecretString::from(passphrase.to_owned());
        let err = decrypt_armored_with_passphrase_bounded(&armor(&excessive), &secret, 4096)
            .expect_err("armored refused");
        assert!(matches!(err, CryptoError::ScryptWorkFactorTooHigh { .. }));
    }

    #[test]
    fn parse_identity_file_contents_handles_comments_and_blank_lines() {
        let contents = format!("# comment\n\n{TEST_IDENTITY}\n");
        let identities = parse_identity_file_contents(&contents).expect("parse should succeed");
        assert_eq!(identities.len(), 1);
    }

    #[test]
    fn parse_identity_file_contents_reports_line_number() {
        let contents = "not-an-identity";
        let err = match parse_identity_file_contents(contents) {
            Ok(_) => panic!("parse must fail"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            CryptoError::InvalidIdentityFileLine { line: 1 }
        ));
    }

    #[test]
    fn inline_prefix_validation() {
        let identity = parsed_identity();
        let err = decrypt_inline_value("bad-prefix", &[identity]).expect_err("must fail");
        assert!(matches!(err, CryptoError::InvalidInlineCiphertextPrefix));
    }

    #[test]
    fn inline_invalid_base64_validation() {
        let identity = parsed_identity();
        let err = decrypt_inline_value("sec:age:v1:%%%not-base64%%%", &[identity])
            .expect_err("must fail");
        assert!(matches!(err, CryptoError::InvalidInlineCiphertextEncoding));
    }

    #[test]
    fn validate_inline_ciphertext_encoding_rejects_bad_base64_without_identity() {
        let err = validate_inline_ciphertext_encoding("sec:age:v1:%%%not-base64%%%")
            .expect_err("must fail");
        assert!(matches!(err, CryptoError::InvalidInlineCiphertextEncoding));
        assert!(!err.to_string().contains("%%%not-base64%%%"));
    }

    #[test]
    fn validate_inline_ciphertext_encoding_accepts_well_formed() {
        let recipient = parsed_identity().to_public();
        let inline = encrypt_inline_value(b"ok", &[recipient]).expect("encrypt");
        validate_inline_ciphertext_encoding(&inline).expect("shape ok");
    }

    #[test]
    fn validate_inline_ciphertext_encoding_rejects_oversized_base64() {
        let oversized = "A".repeat(max_base64_encoded_len(MAX_INLINE_CIPHERTEXT_BYTES) + 1);
        let inline = format!("{INLINE_CIPHERTEXT_PREFIX}{oversized}");
        let err = validate_inline_ciphertext_encoding(&inline).expect_err("must fail");
        assert!(matches!(
            err,
            CryptoError::SizeLimitExceeded {
                kind: "inline ciphertext (base64)",
                ..
            }
        ));
        assert!(!err.to_string().contains(&oversized[..32]));
    }

    #[test]
    fn inline_encoded_length_prechecked_before_decode() {
        let identity = parsed_identity();
        let oversized = "A".repeat(max_base64_encoded_len(MAX_INLINE_CIPHERTEXT_BYTES) + 1);
        let inline = format!("{INLINE_CIPHERTEXT_PREFIX}{oversized}");

        let err = decrypt_inline_value(&inline, &[identity]).expect_err("must fail");
        assert!(matches!(
            err,
            CryptoError::SizeLimitExceeded {
                kind: "inline ciphertext (base64)",
                ..
            }
        ));
    }

    #[test]
    fn inline_roundtrip() {
        let recipient = parsed_recipient();
        let identity = parsed_identity();
        let plaintext = b"inline-value";

        let inline = encrypt_inline_value(plaintext, &[recipient]).expect("encrypt should succeed");
        assert!(inline.starts_with(INLINE_CIPHERTEXT_PREFIX));

        let decrypted = decrypt_inline_value(&inline, &[identity]).expect("decrypt should succeed");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn inline_plaintext_limit_enforced() {
        let recipient = parsed_recipient();
        let plaintext = vec![b'a'; MAX_INLINE_PLAINTEXT_BYTES + 1];
        let err = encrypt_inline_value(&plaintext, &[recipient]).expect_err("must fail");
        assert!(matches!(err, CryptoError::SizeLimitExceeded { .. }));
    }

    #[test]
    fn inline_ciphertext_limit_enforced_before_decrypt() {
        let too_large = vec![0_u8; MAX_INLINE_CIPHERTEXT_BYTES + 1];
        let encoded = BASE64_STANDARD.encode(too_large);
        let inline = format!("{INLINE_CIPHERTEXT_PREFIX}{encoded}");
        let identity = parsed_identity();
        let err = decrypt_inline_value(&inline, &[identity]).expect_err("must fail");
        assert!(matches!(err, CryptoError::SizeLimitExceeded { .. }));
    }

    #[test]
    fn decrypt_plaintext_limit_enforced() {
        let passphrase = "passphrase";
        let plaintext = vec![b'x'; MAX_DECRYPT_PLAINTEXT_BYTES + 1];
        let ciphertext = raw_encrypt_with_passphrase(&plaintext, passphrase);
        let err = decrypt_with_passphrase(&ciphertext, passphrase).expect_err("must fail");
        assert!(matches!(err, CryptoError::SizeLimitExceeded { .. }));
    }

    #[test]
    #[cfg(unix)]
    fn identity_file_permissions_checked() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        let mut file = std::fs::File::create(&path).expect("create file");
        writeln!(file, "{TEST_IDENTITY}").expect("write identity");
        drop(file);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("set permissions");
        let err = match load_identity_file(&path) {
            Ok(_) => panic!("must fail"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            CryptoError::InsecureIdentityFilePermissions { .. }
        ));
    }

    #[test]
    fn load_identity_file_success() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        let mut file = std::fs::File::create(&path).expect("create file");
        writeln!(file, "{TEST_IDENTITY}").expect("write identity");
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("set permissions");
        }

        let identities = load_identity_file(&path).expect("load should succeed");
        assert_eq!(identities.len(), 1);
    }

    #[test]
    fn load_identity_file_rejects_oversized_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("identity.txt");
        let file = std::fs::File::create(&path).expect("create file");
        file.set_len(MAX_IDENTITY_FILE_BYTES + 1)
            .expect("set file length");
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("set permissions");
        }

        let err = match load_identity_file(&path) {
            Ok(_) => panic!("must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, CryptoError::IdentityFileTooLarge { .. }));
    }

    #[cfg(feature = "signing")]
    #[test]
    fn signing_roundtrip_and_byte_contract() {
        let kp = generate_signing_keypair().expect("generate keypair");
        let message = b"signing payload";

        let sig = sign(kp.secret_key(), message).expect("sign");
        verify(kp.public_key(), message, &sig).expect("verify");

        let secret = signing_secret_key_to_bytes(kp.secret_key());
        let public = signing_public_key_to_bytes(kp.public_key());
        let signature = signature_to_bytes(&sig);
        assert_eq!(secret.len(), SIGNING_SECRET_KEY_LEN);
        assert_eq!(public.len(), SIGNING_PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), SIGNATURE_LEN);
    }

    #[cfg(feature = "signing")]
    #[test]
    fn signing_from_bytes_and_verify_follow_error_contract() {
        let err = signing_secret_key_from_bytes(&[7_u8; SIGNING_SECRET_KEY_LEN - 1])
            .err()
            .expect("bad secret");
        assert!(matches!(err, CryptoError::InvalidSecretKeyBytes));

        let err = match signing_public_key_from_bytes(&[7_u8; SIGNING_PUBLIC_KEY_LEN - 1]) {
            Ok(_) => panic!("bad public must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, CryptoError::InvalidPublicKeyBytes));

        let err = match signing_public_key_from_bytes(&[0x02_u8; SIGNING_PUBLIC_KEY_LEN]) {
            Ok(_) => panic!("malformed public key must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, CryptoError::InvalidPublicKeyBytes));

        let err = match signature_from_bytes(&[7_u8; SIGNATURE_LEN - 1]) {
            Ok(_) => panic!("bad signature must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, CryptoError::InvalidSignatureBytes));

        let kp = generate_signing_keypair().expect("generate");
        let sig = sign(kp.secret_key(), b"message-a").expect("sign");
        let err = verify(kp.public_key(), b"message-b", &sig).expect_err("must fail verify");
        assert!(matches!(err, CryptoError::SignatureVerificationFailed));

        let malformed_signature =
            signature_from_bytes(&[0xff_u8; SIGNATURE_LEN]).expect("64-byte signature parses");
        let err = verify(kp.public_key(), b"message-a", &malformed_signature)
            .expect_err("malformed signature must fail verify");
        assert!(matches!(err, CryptoError::SignatureVerificationFailed));
    }

    #[cfg(feature = "signing")]
    #[test]
    fn signing_key_at_rest_roundtrip() {
        let recipient = parsed_recipient();
        let identity = parsed_identity();
        let message = b"jwt payload bytes";

        let kp = generate_signing_keypair().expect("generate");
        let mut encoded = signing_secret_key_to_bytes(kp.secret_key()).to_vec();
        let ciphertext = encrypt(&encoded, &[recipient]).expect("encrypt signing key");
        encoded.zeroize();
        assert!(encoded.iter().all(|b| *b == 0));

        let mut decrypted = decrypt(&ciphertext, &[identity]).expect("decrypt signing key");
        let secret_key = signing_secret_key_from_bytes(&decrypted).expect("rebuild signing key");
        decrypted.zeroize();
        assert!(decrypted.iter().all(|b| *b == 0));

        let signature = sign(&secret_key, message).expect("sign");
        let public_key = signing_public_key(&secret_key);
        verify(&public_key, message, &signature).expect("verify");
    }
}
