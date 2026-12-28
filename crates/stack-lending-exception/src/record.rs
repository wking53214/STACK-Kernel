//! The exception record, its resource, and its canonical arguments.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stack_admission::WorkerKind;
use stack_trident::canonical::to_canonical_bytes;
use stack_trident::{Limits, TridentConfig};

/// The operation name the kernel's policy maps to [`WORKER`].
pub const OPERATION: &str = "fair_lending.exception";

/// Every exception resource starts with this, then the application digest.
pub const RESOURCE_PREFIX: &str = "/fair-lending/exceptions/";

/// The worker the kernel runs for this operation. It writes a fixed byte
/// string. The kernel runs only built-in workers today, so this is a
/// placeholder: the receipt is the product, not the worker's output.
pub const WORKER: WorkerKind = WorkerKind::ReturnBytes;

/// The entry to add to `KernelPolicy.operations`.
#[must_use]
pub fn policy_entry() -> (String, WorkerKind) {
    (OPERATION.to_owned(), WORKER)
}

const MAX_ID_BYTES: usize = 64;
/// The most a `flag_code` may hold. It is the lens's check name and
/// classification joined with a dot, which can pass 64 bytes (the longest
/// pairing the Reg B lens can produce is about 80).
const MAX_FLAG_CODE_BYTES: usize = 96;

/// Why a record could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExceptionError {
    /// A digest field is not 64 lowercase hex characters.
    #[error("{field} must be 64 lowercase hex characters")]
    BadDigest {
        /// The field.
        field: &'static str,
    },
    /// An identifier field is empty, too long, or has a character outside the allowed set.
    #[error("{field} must be 1 to 64 characters from A-Z a-z 0-9 . _ -")]
    BadId {
        /// The field.
        field: &'static str,
    },
    /// The arguments could not be put in canonical form.
    #[error("the arguments could not be canonicalized")]
    Canonical,
}

fn digest(field: &'static str, value: &str) -> Result<String, ExceptionError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(value.to_owned())
    } else {
        Err(ExceptionError::BadDigest { field })
    }
}

fn id(field: &'static str, value: &str, max: usize) -> Result<String, ExceptionError> {
    let ok = !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if ok {
        Ok(value.to_owned())
    } else {
        Err(ExceptionError::BadId { field })
    }
}

/// The limits for canonicalizing the arguments. Only size and depth bounds
/// matter for the digest; the audience name here is a label and does not
/// change the canonical bytes.
fn limits() -> Limits {
    TridentConfig::production("stack-lending-exception").limits()
}

/// One exception: a person asks to override one fair-lending flag on one
/// application. It holds digests and opaque identifiers only. The lender
/// keeps the plaintext reason and the application, and the receipt shows only
/// their digests. The identifier character set excludes spaces and `@`, which
/// discourages names and email addresses but cannot stop an identifier that is
/// itself personal data, so use opaque identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionRecord {
    application_digest: String,
    flag_code: String,
    reason_digest: String,
    requested_by: String,
}

impl ExceptionRecord {
    /// Builds a record, refusing any field that is not in its strict form.
    ///
    /// # Errors
    /// A digest that is not 64 lowercase hex characters, or an identifier
    /// that is empty, over 64 bytes (96 for `flag_code`), or outside `A-Z a-z 0-9 . _ -`.
    pub fn new(
        application_digest: &str,
        flag_code: &str,
        reason_digest: &str,
        requested_by: &str,
    ) -> Result<Self, ExceptionError> {
        Ok(Self {
            application_digest: digest("application_digest", application_digest)?,
            flag_code: id("flag_code", flag_code, MAX_FLAG_CODE_BYTES)?,
            reason_digest: digest("reason_digest", reason_digest)?,
            requested_by: id("requested_by", requested_by, MAX_ID_BYTES)?,
        })
    }

    /// The digest of the application the flag is on.
    #[must_use]
    pub fn application_digest(&self) -> &str {
        &self.application_digest
    }

    /// The flag being overridden.
    #[must_use]
    pub fn flag_code(&self) -> &str {
        &self.flag_code
    }

    /// The digest of the written reason, which the lender keeps.
    #[must_use]
    pub fn reason_digest(&self) -> &str {
        &self.reason_digest
    }

    /// Who asked, as an opaque identifier.
    #[must_use]
    pub fn requested_by(&self) -> &str {
        &self.requested_by
    }

    /// The resource the capability must name: the prefix, then the application digest.
    #[must_use]
    pub fn resource(&self) -> String {
        format!("{RESOURCE_PREFIX}{}", self.application_digest)
    }

    /// The arguments as the kernel receives them: exactly these four fields.
    #[must_use]
    pub fn args(&self) -> Value {
        json!({
            "application_digest": self.application_digest,
            "flag_code": self.flag_code,
            "reason_digest": self.reason_digest,
            "requested_by": self.requested_by,
        })
    }

    /// The arguments in the kernel's canonical form. A capability binds the
    /// SHA-256 of exactly these bytes.
    ///
    /// # Errors
    /// [`ExceptionError::Canonical`] if the arguments cannot be canonicalized.
    pub fn canonical_args(&self) -> Result<Vec<u8>, ExceptionError> {
        to_canonical_bytes(&self.args(), &limits()).map_err(|_| ExceptionError::Canonical)
    }

    /// The SHA-256 of [`Self::canonical_args`]: the argument digest the kernel
    /// records in the receipt.
    ///
    /// # Errors
    /// As [`Self::canonical_args`].
    pub fn args_digest(&self) -> Result<[u8; 32], ExceptionError> {
        Ok(Sha256::digest(self.canonical_args()?).into())
    }
}
