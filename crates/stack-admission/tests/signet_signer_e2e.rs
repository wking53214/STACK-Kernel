//! The kernel with its receipt key in SIGNET: every receipt signature comes
//! from a separate signer process over a Unix socket. The stand-in below speaks
//! SIGNET's real wire format (a 4 byte length, then a small JSON body each
//! way). If SIGNET is absent, refuses, or answers with a signature that does not
//! verify under the kernel's trusted key, the kernel refuses and the worker never
//! runs. Every key is a TEST FIXTURE (tests/common/mod.rs).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use stack_signet_signer::{
    reconcile, reconcile_files, signet_receipt_signer, Client, Finding, SignetEntry, RECEIPT_LABEL,
};

fn kernel_key() -> SigningKey {
    SigningKey::from_bytes(&fixture_bytes32(&format!("receipt {KERNEL}")))
}

fn ok_reply(seq: u64, signature: &[u8; 64]) -> Vec<u8> {
    let mut envelope = b"receipts-1:".to_vec();
    envelope.extend_from_slice(signature);
    format!(
        r#"{{"ok":true,"seq":{seq},"signature":"{}","v":1}}"#,
        hex::encode(envelope)
    )
    .into_bytes()
}

fn refusal() -> Vec<u8> {
    br#"{"code":"busy","ok":false,"reason":"the stand-in refuses","v":1}"#.to_vec()
}

/// A stand-in SIGNET. `answer` gets the bytes the kernel asked to have signed.
/// Returns a stop flag and a handle that yields every byte string it was asked to sign.
fn stand_in(
    socket: &Path,
    answer: impl Fn(&[u8], u64) -> Vec<u8> + Send + 'static,
) -> (Arc<AtomicBool>, JoinHandle<Vec<Vec<u8>>>) {
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut asked = Vec::new();
        while !flag.load(Ordering::SeqCst) {
            let Ok((mut conn, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            };
            conn.set_nonblocking(false).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut len = [0u8; 4];
            if conn.read_exact(&mut len).is_err() {
                continue;
            }
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            if conn.read_exact(&mut body).is_err() {
                continue;
            }
            let text = String::from_utf8(body).unwrap();
            let data_hex = text
                .split("\"data\":\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            let data = hex::decode(data_hex).unwrap();
            let reply = answer(&data, asked.len() as u64 + 1);
            asked.push(data);
            let mut frame = (reply.len() as u32).to_be_bytes().to_vec();
            frame.extend_from_slice(&reply);
            let _ = conn.write_all(&frame);
        }
        asked
    });
    (stop, handle)
}

fn client(socket: &Path) -> Client {
    Client::new(socket, "stack-receipt", None, Duration::from_secs(5)).unwrap()
}

fn request(h: &Harness) -> Vec<u8> {
    let case = all_pass();
    let spec = CapSpec::for_case(&case, "echo", RESOURCE);
    h.envelope(payload_with(&case, &spec.issue(), "echo", RESOURCE))
}

#[test]
fn a_kernel_whose_receipt_key_is_in_signet_admits_runs_and_writes_receipts_that_verify() {
    let tmp = TempDir::new("signet-ok");
    let socket = tmp.path().join("signet.sock");
    let key = kernel_key();
    let (stop, served) = stand_in(&socket, move |data, seq| {
        ok_reply(seq, &key.sign(data).to_bytes())
    });
    let signer = signet_receipt_signer(client(&socket), receipt_public_key(KERNEL));
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();

    let result = h.admission.process(&request(&h));
    assert!(result.is_success(), "{result:?}");
    assert_eq!(h.runs.load(Ordering::SeqCst), 1);

    let exp = stack_receipt::Expectations {
        kernel_id: Some(KERNEL),
        audience: Some(KERNEL),
        ..stack_receipt::Expectations::default()
    };
    let log = stack_receipt::verify_log_bytes(
        &std::fs::read(receipts_path(&h.dir)).unwrap(),
        &receipt_trust(),
        &exp,
    );
    assert!(log.findings.is_empty(), "{}", log.to_json());

    stop.store(true, Ordering::SeqCst);
    let asked = served.join().unwrap();
    assert!(
        asked.len() >= 2,
        "SIGNET signed the write-ahead and the terminal receipt: {} asks",
        asked.len()
    );
    for data in &asked {
        assert!(
            data.starts_with(RECEIPT_LABEL.as_bytes()),
            "every request carries SIGNET's required label"
        );
    }
}

#[test]
fn when_signet_refuses_the_kernel_refuses_and_nothing_runs() {
    let tmp = TempDir::new("signet-refuses");
    let socket = tmp.path().join("signet.sock");
    let (stop, served) = stand_in(&socket, |_, _| refusal());
    let signer = signet_receipt_signer(client(&socket), receipt_public_key(KERNEL));
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();

    let result = h.admission.process(&request(&h));
    assert!(!result.is_success(), "{result:?}");
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
    stop.store(true, Ordering::SeqCst);
    assert!(
        !served.join().unwrap().is_empty(),
        "the kernel did ask SIGNET"
    );
}

#[test]
fn when_signet_answers_with_a_signature_from_another_key_the_kernel_refuses_and_nothing_runs() {
    let tmp = TempDir::new("signet-wrong-key");
    let socket = tmp.path().join("signet.sock");
    let other = SigningKey::from_bytes(&fixture_bytes32("a key the kernel does not trust"));
    let (stop, served) = stand_in(&socket, move |data, seq| {
        ok_reply(seq, &other.sign(data).to_bytes())
    });
    let signer = signet_receipt_signer(client(&socket), receipt_public_key(KERNEL));
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();

    let result = h.admission.process(&request(&h));
    assert!(!result.is_success(), "{result:?}");
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
    stop.store(true, Ordering::SeqCst);
    let _ = served.join().unwrap();
}

#[test]
fn when_signet_is_not_running_the_kernel_refuses_and_nothing_runs() {
    let tmp = TempDir::new("signet-absent");
    let socket = tmp.path().join("no-such-signet.sock");
    let signer = signet_receipt_signer(client(&socket), receipt_public_key(KERNEL));
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();

    let result = h.admission.process(&request(&h));
    assert!(!result.is_success(), "{result:?}");
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
}

// ---- reconciling the kernel's receipts against SIGNET's log ----

/// What SIGNET's log would hold after signing each of `asked`, in order.
fn log_entries(asked: &[Vec<u8>], key: &SigningKey) -> Vec<SignetEntry> {
    asked
        .iter()
        .enumerate()
        .map(|(i, data)| SignetEntry {
            seq: i as u64,
            data_sha256: hex::encode(Sha256::digest(data)),
            signature_sha256: hex::encode(Sha256::digest(key.sign(data).to_bytes())),
        })
        .collect()
}

/// One real run through the stand-in: the kernel's receipts and what SIGNET was asked to sign.
fn one_run(label: &str) -> (Harness, TempDir, Vec<Vec<u8>>) {
    let tmp = TempDir::new(label);
    let socket = tmp.path().join("signet.sock");
    let key = kernel_key();
    let (stop, served) = stand_in(&socket, move |data, seq| {
        ok_reply(seq, &key.sign(data).to_bytes())
    });
    let signer = signet_receipt_signer(client(&socket), receipt_public_key(KERNEL));
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();
    assert!(h.admission.process(&request(&h)).is_success());
    stop.store(true, Ordering::SeqCst);
    let asked = served.join().unwrap();
    (h, tmp, asked)
}

fn receipts_of(h: &Harness) -> Vec<stack_receipt::SignedRecord> {
    stack_receipt::parse_log(&std::fs::read(receipts_path(&h.dir)).unwrap())
        .unwrap()
        .records
}

#[test]
fn the_receipts_and_signets_log_agree_after_a_normal_run() {
    let (h, _tmp, asked) = one_run("rec-clean");
    let receipts = receipts_of(&h);
    let result = reconcile(&receipts, &log_entries(&asked, &kernel_key()));
    assert!(result.is_clean(), "{:?}", result.findings);
    assert_eq!(result.receipts, receipts.len());
    assert_eq!(result.signatures, asked.len());
    assert!(result.receipts >= 2);
}

#[test]
fn a_receipt_with_no_signature_in_signets_log_is_found() {
    let (h, _tmp, asked) = one_run("rec-missing");
    let receipts = receipts_of(&h);
    let mut entries = log_entries(&asked, &kernel_key());
    entries.pop();
    let result = reconcile(&receipts, &entries);
    assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
    assert!(matches!(
        result.findings[0],
        Finding::ReceiptNotInSignetLog { .. }
    ));
}

#[test]
fn a_signature_signet_made_that_no_receipt_accounts_for_is_found() {
    let (h, _tmp, asked) = one_run("rec-extra");
    let receipts = receipts_of(&h);
    let mut entries = log_entries(&asked, &kernel_key());
    let extra = {
        let mut data = RECEIPT_LABEL.as_bytes().to_vec();
        data.extend_from_slice(&[0xEE; 32]);
        data
    };
    entries.extend(
        log_entries(&[extra], &kernel_key())
            .into_iter()
            .map(|mut e| {
                e.seq = 99;
                e
            }),
    );
    let result = reconcile(&receipts, &entries);
    assert_eq!(
        result.findings,
        vec![Finding::SignatureWithoutReceipt { signet_seq: 99 }]
    );
}

#[test]
fn a_signature_that_differs_from_the_one_signet_logged_is_found() {
    let (h, _tmp, asked) = one_run("rec-differs");
    let receipts = receipts_of(&h);
    let mut entries = log_entries(&asked, &kernel_key());
    entries[0].signature_sha256 = hex::encode(Sha256::digest(b"some other signature"));
    let result = reconcile(&receipts, &entries);
    assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
    assert!(matches!(
        result.findings[0],
        Finding::SignatureDiffers { signet_seq: 0, .. }
    ));
}

#[test]
fn a_kernel_that_signed_with_a_key_in_its_own_process_is_found_because_signet_never_signed() {
    // The default harness signs with an in-process fixture key, as a misconfigured kernel would.
    let tmp = TempDir::new("rec-wrong-place");
    let h = Builder::new(tmp.path()).start();
    assert!(h.admission.process(&request(&h)).is_success());
    let receipts = receipts_of(&h);
    let result = reconcile(&receipts, &[]);
    assert_eq!(result.findings.len(), receipts.len());
    assert!(result
        .findings
        .iter()
        .all(|f| matches!(f, Finding::ReceiptNotInSignetLog { .. })));
}

#[test]
fn the_files_route_agrees_with_the_in_memory_one() {
    let (h, tmp, asked) = one_run("rec-files");
    let lines: String = log_entries(&asked, &kernel_key())
        .iter()
        .map(|e| {
            format!(
                "{{\"data_sha256\":\"{}\",\"outcome\":\"signed\",\"purpose\":\"stack-receipt\",\"seq\":{},\"signature_sha256\":\"{}\"}}\n",
                e.data_sha256, e.seq, e.signature_sha256
            )
        })
        .collect();
    let log_path = tmp.path().join("signatures.log");
    std::fs::write(&log_path, lines).unwrap();
    let result = reconcile_files(&receipts_path(&h.dir), &log_path, "stack-receipt").unwrap();
    assert!(result.is_clean(), "{:?}", result.findings);
}
