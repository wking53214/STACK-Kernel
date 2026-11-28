//! The kernel's second opinion on an issuer key: a plug-in it asks on every
//! capability, whether the key is still allowed by a source outside the
//! trust set (a signed registry, say).
//!
//! The trust set is what the operator typed or built. It cannot know that a
//! key was withdrawn after it was built, and a set built by hand never has
//! to match anything. A [`KeyStatusSource`] closes that: with one in place
//! the verifier refuses a capability unless the source also says the key is
//! allowed, so a key the source has revoked, or has never heard of, is
//! refused even when the trust set still holds it.
//!
//! The kernel knows nothing about who runs the source. It only asks:
//! "issuer `I`, key `K`: allowed, revoked, unknown, or can you not say?"
//!
//! # Age
//!
//! An answer of "allowed" carries the time the source's knowledge is from
//! (`as_of_ms`). The VERIFIER, not the source, refuses an answer older than
//! its configured limit, so a source that forgets to expire cannot keep a
//! key alive. An answer from the future is refused too, because a source
//! that could claim a later time could claim it for ever.
//!
//! # What this does not do
//!
//! * It does not fetch anything. The operator feeds the source; a source fed
//!   a frozen copy still says "allowed" until the answer's age passes the
//!   limit, and the clock starts when the source took the copy, not when the
//!   copy was made. Detecting a frozen copy needs a time inside the signed
//!   data, which is the source's job and not the kernel's.
//! * It does not stop an operator who controls the process: the source is
//!   fixed when the verifier is built and the verifier offers no way to
//!   replace or remove it, but an operator can build a verifier with a
//!   source that says yes to everything.

use std::fmt;

use crate::trust::KeyId;

/// The longest answer age a verifier may be configured to accept: one day.
pub const MAX_KEY_STATUS_AGE_MS: u64 = 24 * 60 * 60 * 1000;

/// What a [`KeyStatusSource`] says about one issuer key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// The source lists the key as allowed, from knowledge as of this time
    /// (Unix ms, on the verifier's clock).
    Allowed {
        /// When the source's knowledge is from.
        as_of_ms: u64,
    },
    /// The source says the key was withdrawn.
    Revoked,
    /// The source has no record of the key for this issuer.
    Unknown,
    /// The source cannot answer now (not loaded, unreadable, failed).
    Unavailable,
}

/// Something that can say whether an issuer key is still allowed. It is
/// asked on every capability and again when a run is re-checked, so an
/// answer must be cheap and must not block for long.
pub trait KeyStatusSource: Send + Sync + fmt::Debug {
    /// The status of `key_id` for `issuer_id`.
    fn status(&self, issuer_id: &str, key_id: &KeyId) -> KeyStatus;
}
