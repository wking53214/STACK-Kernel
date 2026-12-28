//! Signs the kernel's receipts through SIGNET.
//!
//! SIGNET is a separate program that holds the signing keys and signs only
//! what each key is for. This crate is the kernel's side of that: it turns a
//! SIGNET client into an [`stack_receipt::ExternalSigner`], so the kernel
//! process never holds the receipt key and a compromised kernel cannot sign
//! on its own.
//!
//! What the operator sets up in SIGNET: a purpose (any valid purpose name)
//! whose registered label is [`RECEIPT_LABEL`], with its current key listed in
//! SIGNET's signed registry. The kernel is given that key's public half, the
//! one it trusts for its receipts (the same key the receipt verifiers are
//! given). SIGNET only signs bytes that start with the label, and the kernel
//! signs `SIGNATURE_DOMAIN || record_hash`, which starts with it.
//!
//! What this crate does not do: it does not read SIGNET's registry, check that
//! SIGNET's key is the one in the registry, or retry. Every returned
//! signature is checked against the public key the kernel was given before a
//! record is written, so a wrong or tampered answer is refused. If SIGNET is
//! down, slow or refuses, the kernel gets no signature and writes no receipt,
//! which means it does not run the work.

mod reconcile;

use stack_receipt::{ExternalSignFailure, ExternalSigner, ReceiptPublicKey};

pub use reconcile::{
    reconcile, reconcile_files, signet_entries, Finding, ReconcileError, Reconciliation,
    SignetEntry,
};

pub use signet_client::Client;

/// The label SIGNET must have registered for the receipt purpose: the domain
/// prefix of every receipt signature. It is printable ASCII ending in a
/// newline, which is what SIGNET requires of a label.
pub const RECEIPT_LABEL: &str = "stack-receipt/signature/1\n";

/// A receipt signer that asks SIGNET, through `client`, for every signature.
///
/// `public` is the receipt public key the kernel trusts. Each signature
/// SIGNET returns is verified against it before a record is written.
#[must_use]
pub fn signet_receipt_signer(client: Client, public: ReceiptPublicKey) -> ExternalSigner {
    ExternalSigner::new(
        public,
        Box::new(move |message| {
            client
                .sign(message)
                .map(|signed| signed.signature)
                .map_err(|_| ExternalSignFailure)
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::RECEIPT_LABEL;

    #[test]
    fn the_label_is_exactly_the_receipt_signature_domain() {
        assert_eq!(RECEIPT_LABEL.as_bytes(), stack_receipt::SIGNATURE_DOMAIN);
    }

    #[test]
    fn the_label_has_the_shape_signet_requires() {
        // Printable ASCII, 2 to 128 characters, ending in exactly one newline.
        assert!((2..=128).contains(&RECEIPT_LABEL.len()));
        assert!(RECEIPT_LABEL.ends_with('\n'));
        assert!(RECEIPT_LABEL[..RECEIPT_LABEL.len() - 1]
            .chars()
            .all(|c| (' '..='~').contains(&c)));
    }
}
