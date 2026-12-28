//! The first lending operation: a fair-lending exception.
//!
//! A lender's system flags a decision, and a person wants to override the
//! flag. The kernel does not apply the override. It authorizes the recording of
//! one exact exception record, under a capability the issuer signs only after
//! enough approvers have signed what will run, and writes a receipt. The
//! lender's own system then checks that receipt and applies the override.
//!
//! Read `docs/lending-first-operation.md` before using this. In short: the
//! worker the kernel runs for this operation is a placeholder, so a receipt
//! proves that this exact record was authorized under an issuer-signed
//! capability, not that the override was applied, and not that the reasons are
//! true. The approvers are recorded by the issuer and SIGNET, not in the
//! receipt.
//!
//! The kernel stays domain-blind. Everything lending-specific lives here.

mod issuance;
mod record;
mod verify;

pub use issuance::{
    issued_from_record, reconcile_issuance, used_from_receipts, IssuanceFinding, IssuedSlip,
    UsedCapability,
};
pub use record::{
    policy_entry, ExceptionError, ExceptionRecord, OPERATION, RESOURCE_PREFIX, WORKER,
};
pub use verify::{verify_exception, Approved, NotApproved};
