//! Classic X25519 keys.
//!
//! age deprecates its X25519 types to steer new keys to hybrid post-quantum
//! keys. seclusor keeps classic keys supported for existing files and
//! recipients. This module is the only place that names the X25519 types, and
//! the only place where the deprecation is allowed (`make ci` checks this).
#![allow(deprecated)]

use secrecy::SecretString;

#[derive(Clone)]
pub(crate) struct ClassicRecipient(age::x25519::Recipient);

#[derive(Clone)]
pub(crate) struct ClassicIdentity(age::x25519::Identity);

impl ClassicRecipient {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        s.parse::<age::x25519::Recipient>().ok().map(Self)
    }

    pub(crate) fn encode(&self) -> String {
        self.0.to_string()
    }

    pub(crate) fn as_age(&self) -> &dyn age::Recipient {
        &self.0
    }
}

impl ClassicIdentity {
    pub(crate) fn generate() -> Self {
        Self(age::x25519::Identity::generate())
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        s.parse::<age::x25519::Identity>().ok().map(Self)
    }

    pub(crate) fn to_public(&self) -> ClassicRecipient {
        ClassicRecipient(self.0.to_public())
    }

    pub(crate) fn to_secret_string(&self) -> SecretString {
        self.0.to_string()
    }

    pub(crate) fn as_age(&self) -> &dyn age::Identity {
        &self.0
    }
}
