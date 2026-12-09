//! seclusor-owned age recipient and identity types.
//!
//! These types are the only key types in seclusor's public API. The upstream
//! age key types stay private to this crate so callers do not depend on the
//! age version, and so new recipient kinds can be added without another API
//! break.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use secrecy::SecretString;

use seclusor_core::constants::MAX_RECIPIENT_LEN;

use crate::classic::{ClassicIdentity, ClassicRecipient};
use crate::error::CryptoError;

/// The kind of an age recipient or identity.
///
/// `#[non_exhaustive]`: new kinds may be added in a minor release, so a
/// `match` must have a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecipientKind {
    /// Classic X25519 (`age1…` / `AGE-SECRET-KEY-1…`).
    Classic,
    /// Hybrid post-quantum ML-KEM-768 + X25519 (`age1pq1…` /
    /// `AGE-SECRET-KEY-PQ-1…`).
    Hybrid,
}

impl RecipientKind {
    /// Stable lowercase name for reports and flags (`"classic"`, `"hybrid"`).
    pub fn as_str(self) -> &'static str {
        match self {
            RecipientKind::Classic => "classic",
            RecipientKind::Hybrid => "hybrid",
        }
    }
}

impl fmt::Display for RecipientKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RecipientKind {
    type Err = CryptoError;

    /// Parse a kind name as given on a command line or across a binding.
    ///
    /// Only kinds this build supports are accepted.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "classic" => Ok(RecipientKind::Classic),
            "hybrid" => Ok(RecipientKind::Hybrid),
            other => Err(CryptoError::UnsupportedRecipientKind {
                kind: other.chars().take(32).collect(),
            }),
        }
    }
}

#[derive(Clone)]
enum RecipientInner {
    Classic(ClassicRecipient),
    Hybrid(age::pq::Recipient),
}

/// A parsed age recipient (public key).
///
/// Equality, ordering and hashing use the canonical encoding, the same
/// string seclusor writes to recipients files and document metadata.
#[derive(Clone)]
pub struct Recipient {
    inner: RecipientInner,
    encoded: String,
}

impl Recipient {
    /// The kind of this recipient.
    pub fn kind(&self) -> RecipientKind {
        match self.inner {
            RecipientInner::Classic(_) => RecipientKind::Classic,
            RecipientInner::Hybrid(_) => RecipientKind::Hybrid,
        }
    }

    /// The canonical encoding (`age1…` or `age1pq1…`).
    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    pub(crate) fn as_age(&self) -> &dyn age::Recipient {
        match &self.inner {
            RecipientInner::Classic(r) => r.as_age(),
            RecipientInner::Hybrid(r) => r,
        }
    }

    fn from_classic(recipient: ClassicRecipient) -> Self {
        let encoded = recipient.encode();
        Recipient {
            inner: RecipientInner::Classic(recipient),
            encoded,
        }
    }

    fn from_hybrid(recipient: age::pq::Recipient) -> Self {
        let encoded = recipient.to_string();
        Recipient {
            inner: RecipientInner::Hybrid(recipient),
            encoded,
        }
    }
}

impl FromStr for Recipient {
    type Err = CryptoError;

    /// Parse a recipient. The input must already be trimmed.
    ///
    /// Input longer than [`MAX_RECIPIENT_LEN`] is refused before parsing.
    /// Recipient types seclusor does not support are refused with an error
    /// that names the type.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > MAX_RECIPIENT_LEN {
            return Err(CryptoError::SizeLimitExceeded {
                kind: "recipient",
                actual: s.len(),
                max: MAX_RECIPIENT_LEN,
            });
        }
        if let Some(recipient) = ClassicRecipient::parse(s) {
            return Ok(Recipient::from_classic(recipient));
        }
        if let Ok(recipient) = s.parse::<age::pq::Recipient>() {
            return Ok(Recipient::from_hybrid(recipient));
        }
        Err(match unsupported_recipient_type(s) {
            Some(kind) => CryptoError::UnsupportedRecipientType { index: 0, kind },
            None => CryptoError::InvalidRecipient { index: 0 },
        })
    }
}

/// Name a recognisable recipient type that seclusor does not support.
fn unsupported_recipient_type(s: &str) -> Option<&'static str> {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("age1pq1") {
        // A supported prefix that failed to parse: invalid, not unsupported.
        None
    } else if lower.starts_with("age1tagpq1") || lower.starts_with("age1tag1") {
        Some("tagged (age1tag1 / age1tagpq1)")
    } else if lower.starts_with("ssh-") {
        Some("ssh")
    } else if lower.starts_with("age1") && lower[4..].contains('1') {
        // The bech32 data part never contains '1', so a second '1' means a
        // longer human-readable part: an age plugin recipient.
        Some("age plugin")
    } else {
        None
    }
}

impl PartialEq for Recipient {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for Recipient {}

impl Hash for Recipient {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.encoded.hash(state);
    }
}

impl PartialOrd for Recipient {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Recipient {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.encoded.cmp(&other.encoded)
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encoded)
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown: String = self.encoded.chars().take(16).collect();
        write!(f, "Recipient({}, {shown}…)", self.kind())
    }
}

#[derive(Clone)]
enum IdentityInner {
    Classic(ClassicIdentity),
    Hybrid(age::pq::Identity),
}

/// A parsed age identity (secret key).
///
/// `Debug` never prints secret material.
#[derive(Clone)]
pub struct Identity {
    inner: IdentityInner,
}

impl Identity {
    /// Generate a new identity of the given kind.
    pub fn generate(kind: RecipientKind) -> Self {
        match kind {
            RecipientKind::Classic => Identity {
                inner: IdentityInner::Classic(ClassicIdentity::generate()),
            },
            RecipientKind::Hybrid => Identity {
                inner: IdentityInner::Hybrid(age::pq::Identity::generate()),
            },
        }
    }

    /// The kind of this identity.
    pub fn kind(&self) -> RecipientKind {
        match self.inner {
            IdentityInner::Classic(_) => RecipientKind::Classic,
            IdentityInner::Hybrid(_) => RecipientKind::Hybrid,
        }
    }

    /// The recipient (public key) for this identity.
    pub fn to_public(&self) -> Recipient {
        match &self.inner {
            IdentityInner::Classic(identity) => Recipient::from_classic(identity.to_public()),
            IdentityInner::Hybrid(identity) => Recipient::from_hybrid(identity.to_public()),
        }
    }

    /// The secret encoding (`AGE-SECRET-KEY-1…` or `AGE-SECRET-KEY-PQ-1…`),
    /// for writing identity files.
    pub fn to_secret_string(&self) -> SecretString {
        match &self.inner {
            IdentityInner::Classic(identity) => identity.to_secret_string(),
            IdentityInner::Hybrid(identity) => identity.to_string(),
        }
    }

    pub(crate) fn as_age(&self) -> &dyn age::Identity {
        match &self.inner {
            IdentityInner::Classic(identity) => identity.as_age(),
            IdentityInner::Hybrid(identity) => identity,
        }
    }
}

impl FromStr for Identity {
    type Err = CryptoError;

    /// Parse an identity. The input must already be trimmed.
    ///
    /// Only classic and hybrid identities are accepted; plugin identities are
    /// refused.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(identity) = ClassicIdentity::parse(s) {
            return Ok(Identity {
                inner: IdentityInner::Classic(identity),
            });
        }
        s.parse::<age::pq::Identity>()
            .map(|identity| Identity {
                inner: IdentityInner::Hybrid(identity),
            })
            .map_err(|_| CryptoError::InvalidIdentity { index: 0 })
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({}, [redacted])", self.kind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn recipient_round_trips_and_compares_by_encoding() {
        let identity = Identity::generate(RecipientKind::Classic);
        let recipient = identity.to_public();
        assert_eq!(recipient.kind(), RecipientKind::Classic);
        let parsed: Recipient = recipient.as_str().parse().expect("parse");
        assert_eq!(parsed, recipient);
        assert_eq!(parsed.to_string(), recipient.as_str());
        let mut set = std::collections::HashSet::new();
        set.insert(parsed);
        assert!(set.contains(&recipient));
    }

    #[test]
    fn identity_round_trips_through_secret_string() {
        let identity = Identity::generate(RecipientKind::Classic);
        let secret = identity.to_secret_string();
        assert!(secret.expose_secret().starts_with("AGE-SECRET-KEY-1"));
        let parsed: Identity = secret.expose_secret().parse().expect("parse");
        assert_eq!(parsed.to_public(), identity.to_public());
    }

    #[test]
    fn keys_must_use_canonical_bech32_case() {
        // Recipients are lowercase and identities uppercase, as the age
        // reference implementation requires; the other case is refused.
        let identity = Identity::generate(RecipientKind::Classic);
        let recipient = identity.to_public();
        assert!(matches!(
            recipient.as_str().to_ascii_uppercase().parse::<Recipient>(),
            Err(CryptoError::InvalidRecipient { .. })
        ));
        let secret = identity.to_secret_string();
        let lower = zeroize::Zeroizing::new(secret.expose_secret().to_ascii_lowercase());
        assert!(matches!(
            lower.parse::<Identity>(),
            Err(CryptoError::InvalidIdentity { .. })
        ));
    }

    #[test]
    fn debug_never_prints_secret_or_full_key() {
        let identity = Identity::generate(RecipientKind::Classic);
        let secret = identity.to_secret_string();
        let dbg = format!("{identity:?}");
        assert!(!dbg.contains("AGE-SECRET-KEY"), "{dbg}");
        assert!(!dbg.contains(secret.expose_secret()), "{dbg}");
        let recipient = identity.to_public();
        let rdbg = format!("{recipient:?}");
        assert!(!rdbg.contains(recipient.as_str()), "{rdbg}");
    }

    #[test]
    fn unsupported_recipient_types_are_named() {
        let cases = [
            ("age1tag1qqqqqqqqqqqqqqqq", "tagged"),
            ("age1tagpq1qqqqqqqqqqqqqq", "tagged"),
            ("age1yubikey1qqqqqqqqqqqqqq", "plugin"),
            ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA", "ssh"),
        ];
        for (input, expected) in cases {
            let err = input.parse::<Recipient>().expect_err(input);
            match err {
                CryptoError::UnsupportedRecipientType { kind, .. } => {
                    assert!(kind.contains(expected), "{input}: {kind}")
                }
                other => panic!("{input}: unexpected {other:?}"),
            }
        }
        // A supported prefix with a bad encoding is invalid, not unsupported.
        for invalid in ["age1notbech32", "age1pq1qqqqqqqqqqqqqqqq"] {
            assert!(
                matches!(
                    invalid.parse::<Recipient>(),
                    Err(CryptoError::InvalidRecipient { .. })
                ),
                "{invalid}"
            );
        }
    }

    #[test]
    fn hybrid_keys_round_trip() {
        let identity = Identity::generate(RecipientKind::Hybrid);
        assert_eq!(identity.kind(), RecipientKind::Hybrid);
        let recipient = identity.to_public();
        assert_eq!(recipient.kind(), RecipientKind::Hybrid);
        assert!(recipient.as_str().starts_with("age1pq1"));
        assert_eq!(recipient.as_str().len(), 1959);
        let parsed: Recipient = recipient.as_str().parse().expect("parse recipient");
        assert_eq!(parsed, recipient);
        assert_eq!(parsed.kind(), RecipientKind::Hybrid);

        let secret = identity.to_secret_string();
        assert!(secret.expose_secret().starts_with("AGE-SECRET-KEY-PQ-1"));
        let reparsed: Identity = secret.expose_secret().parse().expect("parse identity");
        assert_eq!(reparsed.kind(), RecipientKind::Hybrid);
        assert_eq!(reparsed.to_public(), recipient);

        let dbg = format!("{recipient:?} {identity:?}");
        assert!(dbg.contains("hybrid"), "{dbg}");
        assert!(!dbg.contains(&recipient.as_str()[..40]), "{dbg}");
        assert!(!dbg.contains("AGE-SECRET-KEY"), "{dbg}");
    }

    #[test]
    fn hybrid_keys_must_use_canonical_bech32_case() {
        let identity = Identity::generate(RecipientKind::Hybrid);
        let upper = identity.to_public().as_str().to_ascii_uppercase();
        assert!(matches!(
            upper.parse::<Recipient>(),
            Err(CryptoError::InvalidRecipient { .. })
        ));
        let secret = identity.to_secret_string();
        let lower = zeroize::Zeroizing::new(secret.expose_secret().to_ascii_lowercase());
        assert!(matches!(
            lower.parse::<Identity>(),
            Err(CryptoError::InvalidIdentity { .. })
        ));
    }

    #[test]
    fn recipient_length_is_capped_before_parsing() {
        let at_cap = format!("age1pq1{}", "q".repeat(MAX_RECIPIENT_LEN - 7));
        assert_eq!(at_cap.len(), MAX_RECIPIENT_LEN);
        assert!(matches!(
            at_cap.parse::<Recipient>(),
            Err(CryptoError::InvalidRecipient { .. })
        ));
        let over = format!("{at_cap}q");
        assert!(matches!(
            over.parse::<Recipient>(),
            Err(CryptoError::SizeLimitExceeded {
                kind: "recipient",
                actual,
                max: MAX_RECIPIENT_LEN,
            }) if actual == MAX_RECIPIENT_LEN + 1
        ));
    }

    #[test]
    fn kind_names_parse_and_unknown_kinds_are_refused() {
        assert_eq!(
            "classic".parse::<RecipientKind>().unwrap(),
            RecipientKind::Classic
        );
        assert_eq!(RecipientKind::Classic.to_string(), "classic");
        assert_eq!(
            "hybrid".parse::<RecipientKind>().unwrap(),
            RecipientKind::Hybrid
        );
        assert_eq!(RecipientKind::Hybrid.to_string(), "hybrid");
        for bad in ["", "Classic", "Hybrid", "pq", "tag"] {
            assert!(matches!(
                bad.parse::<RecipientKind>(),
                Err(CryptoError::UnsupportedRecipientKind { .. })
            ));
        }
    }
}
