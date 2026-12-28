//! Retiring a full receipt log: the archive, the handover notes, and every
//! way the archive can be made to lie. These tests use the real file log and
//! fixture keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};

use common::*;
use stack_receipt::rotate::{
    check_archive, retire, size_status, ArchiveError, HandoverNote, WARN_PERCENT,
};
use stack_receipt::{FileReceiptLog, LogError, ReceiptLog, MAX_LOG_BYTES};

const KERNEL: &str = "kernel-1";

fn dirs(name: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "stack-receipt-rotate-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let archive = root.join("archive");
    std::fs::create_dir_all(&archive).unwrap();
    (root.join("receipts.log"), archive)
}

fn keys() -> Vec<stack_receipt::sign::ReceiptPublicKey> {
    vec![fixture_public_key(KERNEL)]
}

/// Fills the live log with the four honest events.
fn fill(path: &Path) -> usize {
    fill_first(path, 4)
}

/// Fills the live log with the first `count` honest events. Signing is
/// deterministic, so two fills of the same length are byte for byte the same
/// file; a real kernel never produces that, because its records carry times
/// and execution ids that differ. Tests that need distinct segments use
/// distinct lengths.
fn fill_first(path: &Path, count: usize) -> usize {
    let mut log = FileReceiptLog::open(path, KERNEL, &keys()).unwrap();
    let chain = sign_chain(honest_events().into_iter().take(count).collect());
    for s in &chain {
        log.append(s).unwrap();
    }
    chain.len()
}

#[test]
fn retiring_archives_the_log_removes_it_and_leaves_a_fresh_one_to_open() {
    let (log, archive) = dirs("basic");
    let n = fill(&log);
    let note = retire(&log, &archive, KERNEL, &keys(), 1_000).unwrap();
    assert_eq!(note.segment, 1);
    assert_eq!(note.records, n as u64);
    assert!(
        !log.exists(),
        "the live log is removed only after the archive is on disk"
    );
    let report = check_archive(&archive, KERNEL, &keys(), Some(&note.note_hash())).unwrap();
    assert_eq!((report.segments, report.records), (1, n as u64));
    // The kernel's next open starts a fresh log that accepts records again.
    assert_eq!(fill(&log), n);
}

#[test]
fn a_second_retirement_chains_to_the_first_note() {
    let (log, archive) = dirs("chain");
    let n = fill(&log) as u64;
    let first = retire(&log, &archive, KERNEL, &keys(), 1).unwrap();
    let m = fill_first(&log, 2) as u64;
    let second = retire(&log, &archive, KERNEL, &keys(), 2).unwrap();
    assert_eq!(second.segment, 2);
    assert_eq!(second.previous_note, first.note_hash());
    let report = check_archive(&archive, KERNEL, &keys(), Some(&second.note_hash())).unwrap();
    assert_eq!((report.segments, report.records), (2, n + m));
}

#[test]
fn it_refuses_while_the_kernel_holds_the_log() {
    let (log, archive) = dirs("locked");
    fill(&log);
    let held = FileReceiptLog::open(&log, KERNEL, &keys()).unwrap();
    let before = std::fs::read(&log).unwrap();
    assert!(matches!(
        retire(&log, &archive, KERNEL, &keys(), 1),
        Err(ArchiveError::Log(LogError::Locked { .. }))
    ));
    drop(held);
    assert_eq!(std::fs::read(&log).unwrap(), before, "nothing was touched");
    assert_eq!(std::fs::read_dir(&archive).unwrap().count(), 0);
}

#[test]
fn it_refuses_an_empty_log_a_wrong_kernel_and_a_wrong_key() {
    let (log, archive) = dirs("refusals");
    drop(FileReceiptLog::open(&log, KERNEL, &keys()).unwrap());
    assert_eq!(
        retire(&log, &archive, KERNEL, &keys(), 1),
        Err(ArchiveError::EmptyLog)
    );
    fill(&log);
    assert!(retire(&log, &archive, "kernel-2", &keys(), 1).is_err());
    assert!(retire(
        &log,
        &archive,
        KERNEL,
        &[fixture_public_key("someone-else")],
        1
    )
    .is_err());
    assert!(log.exists(), "a refusal leaves the live log in place");
}

#[test]
fn a_run_that_stopped_before_removing_the_live_log_finishes_without_a_duplicate() {
    let (log, archive) = dirs("resume");
    fill(&log);
    let live = std::fs::read(&log).unwrap();
    let note = retire(&log, &archive, KERNEL, &keys(), 1).unwrap();
    std::fs::write(&log, &live).unwrap(); // the crash: archive written, live file still there
    let again = retire(&log, &archive, KERNEL, &keys(), 9).unwrap();
    assert_eq!(
        again, note,
        "the same note comes back; retired_at is not rewritten"
    );
    assert!(!log.exists());
    assert_eq!(
        check_archive(&archive, KERNEL, &keys(), None)
            .unwrap()
            .segments,
        1
    );
}

#[test]
fn an_altered_archived_log_or_note_is_caught() {
    let (log, archive) = dirs("tamper");
    fill(&log);
    retire(&log, &archive, KERNEL, &keys(), 1).unwrap();
    let seg = archive.join("segment-000001.log");
    let note = archive.join("segment-000001.note");
    let (seg_bytes, note_text) = (
        std::fs::read(&seg).unwrap(),
        std::fs::read_to_string(&note).unwrap(),
    );

    let mut bad = seg_bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    std::fs::write(&seg, &bad).unwrap();
    assert!(check_archive(&archive, KERNEL, &keys(), None).is_err());
    std::fs::write(&seg, &seg_bytes).unwrap();

    std::fs::write(&note, note_text.replace("segment=1", "segment=2")).unwrap();
    assert!(check_archive(&archive, KERNEL, &keys(), None).is_err());
    std::fs::write(&note, &note_text).unwrap();
    assert!(check_archive(&archive, KERNEL, &keys(), None).is_ok());
}

#[test]
fn a_missing_middle_segment_or_a_swapped_one_is_caught() {
    let (log, archive) = dirs("gaps");
    for t in 1..=3usize {
        fill_first(&log, t);
        retire(&log, &archive, KERNEL, &keys(), t as u64).unwrap();
    }
    let two = (
        archive.join("segment-000002.log"),
        archive.join("segment-000002.note"),
    );
    let three = (
        archive.join("segment-000003.log"),
        archive.join("segment-000003.note"),
    );
    // Swapping two segments' files breaks the note chain and the numbering.
    let (a, b) = (
        std::fs::read(&two.1).unwrap(),
        std::fs::read(&three.1).unwrap(),
    );
    std::fs::write(&two.1, &b).unwrap();
    std::fs::write(&three.1, &a).unwrap();
    assert!(check_archive(&archive, KERNEL, &keys(), None).is_err());
    std::fs::write(&two.1, &a).unwrap();
    std::fs::write(&three.1, &b).unwrap();
    // Removing the middle one leaves a gap.
    std::fs::remove_file(&two.0).unwrap();
    std::fs::remove_file(&two.1).unwrap();
    assert!(check_archive(&archive, KERNEL, &keys(), None).is_err());
}

#[test]
fn removing_the_newest_segment_is_caught_only_with_the_published_hash() {
    let (log, archive) = dirs("newest");
    fill(&log);
    let first = retire(&log, &archive, KERNEL, &keys(), 1).unwrap();
    fill_first(&log, 2);
    let second = retire(&log, &archive, KERNEL, &keys(), 2).unwrap();
    std::fs::remove_file(archive.join("segment-000002.log")).unwrap();
    std::fs::remove_file(archive.join("segment-000002.note")).unwrap();
    // The limitation, stated: the shorter archive still verifies on its own.
    assert!(check_archive(&archive, KERNEL, &keys(), None).is_ok());
    // With the published hash of the newest note it does not.
    assert!(check_archive(&archive, KERNEL, &keys(), Some(&second.note_hash())).is_err());
    assert!(check_archive(&archive, KERNEL, &keys(), Some(&first.note_hash())).is_ok());
}

#[test]
fn a_note_must_be_in_canonical_form() {
    let (log, archive) = dirs("canonical");
    fill(&log);
    let note = retire(&log, &archive, KERNEL, &keys(), 1).unwrap();
    let text = note.render();
    assert_eq!(HandoverNote::parse(&text).unwrap(), note);
    assert!(HandoverNote::parse(&format!("{text}extra=1\n")).is_err());
    assert!(HandoverNote::parse(&text.replace('\n', "\r\n")).is_err());
    assert!(HandoverNote::parse("").is_err());
}

#[test]
fn the_size_warning_starts_at_the_threshold() {
    let (log, _) = dirs("size");
    let f = std::fs::File::create(&log).unwrap();
    let threshold = (MAX_LOG_BYTES * WARN_PERCENT).div_ceil(100);
    f.set_len(threshold - 1).unwrap();
    let s = size_status(&log).unwrap();
    assert!(!s.warn && s.percent == WARN_PERCENT - 1, "{s:?}");
    f.set_len(threshold).unwrap();
    let s = size_status(&log).unwrap();
    assert!(s.warn && s.cap == MAX_LOG_BYTES);
}

#[test]
fn the_command_line_tool_retires_checks_and_reports_size() {
    use std::process::Command;
    let exe = env!("CARGO_BIN_EXE_stack-receipt-archive");
    let (log, archive) = dirs("cli");
    let keyfile = log.parent().unwrap().join("keys.txt");
    let key = fixture_public_key(KERNEL);
    std::fs::write(
        &keyfile,
        format!("# receipt key\n{}\n", hex::encode(key.as_bytes())),
    )
    .unwrap();
    fill(&log);
    let run = |args: &[&str]| Command::new(exe).args(args).output().unwrap();
    let p = |x: &Path| x.to_str().unwrap().to_owned();
    let (l, a, k) = (p(&log), p(&archive), p(&keyfile));

    let status = run(&["status", "--log", &l]);
    assert_eq!(status.status.code(), Some(0));
    let out = run(&[
        "retire",
        "--log",
        &l,
        "--archive",
        &a,
        "--kernel-id",
        KERNEL,
        "--key-file",
        &k,
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let published = text.rsplit(": ").next().unwrap().trim().to_owned();
    assert_eq!(published.len(), 64);
    let ok = run(&[
        "check",
        "--archive",
        &a,
        "--kernel-id",
        KERNEL,
        "--key-file",
        &k,
        "--expect-last-note",
        &published,
    ]);
    assert_eq!(ok.status.code(), Some(0));
    let wrong = "0".repeat(64);
    let bad = run(&[
        "check",
        "--archive",
        &a,
        "--kernel-id",
        KERNEL,
        "--key-file",
        &k,
        "--expect-last-note",
        &wrong,
    ]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(run(&["check", "--archive", &a]).status.code(), Some(2));
    assert_eq!(run(&["nonsense"]).status.code(), Some(2));
}
