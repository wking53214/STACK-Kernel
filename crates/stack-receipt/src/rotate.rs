//! Retiring a full receipt log without losing the thread.
//!
//! A [`FileReceiptLog`] cannot be opened past [`MAX_LOG_BYTES`], and every log
//! file starts from the same blank first page, so a new file has no link to
//! the one before it. This module closes that gap offline, while the kernel
//! is stopped:
//!
//! 1. [`retire`] opens the live log (which takes its lock, so a running kernel
//!    makes it fail, and verifies the chain and every signature), copies the
//!    file into an archive directory as `segment-NNNNNN.log`, checks the copy
//!    byte for byte, writes a handover note `segment-NNNNNN.note`, and only
//!    then removes the live file. The kernel's next open creates a fresh log.
//! 2. The note records the segment number, the record count, the last
//!    sequence, the head hash, the file's length and SHA-256, the previous
//!    note's hash and the time the caller gave. Each note's own hash covers
//!    all of that, so the notes form a chain.
//! 3. [`check_archive`] walks the directory and re-proves every segment and
//!    every link. [`size_status`] says how close a live log is to the cap.
//!
//! # What this proves and what it does not
//!
//! The notes are hash-chained, not signed: the tool holds no signing key, by
//! design, because the receipt key belongs in a separate signer. So the
//! chain shows that no archived segment was altered, removed from the middle,
//! reordered or swapped, but someone who can rewrite the whole directory can
//! rebuild a consistent chain. The defence is the same as for the log head:
//! the operator publishes the last note hash somewhere the writer cannot
//! rewrite, and passes it back to [`check_archive`] as `expected_last_note`.
//! Without that, removing the newest segments cannot be detected.
//!
//! Between the last record of one segment and the first of the next the proof
//! is that the kernel was stopped (the live log's lock was free), which this
//! module cannot show cryptographically. It does not touch the one-time-use
//! store or any other state.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::log::{parse_log, FileReceiptLog, LogError, MAX_LOG_BYTES};
use crate::sign::ReceiptPublicKey;

const NOTE_MAGIC: &str = "stack-receipt/handover/1";
const NOTE_DOMAIN: &[u8] = b"stack-receipt/handover-note/1\n";
/// The previous-note hash recorded in the first note.
const NO_PREVIOUS: [u8; 32] = [0u8; 32];
/// A log at or above this percent of the cap should be retired soon.
pub const WARN_PERCENT: u64 = 70;

/// Why a rotation or an archive check failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveError {
    /// The live log could not be opened or verified (a running kernel holds
    /// its lock; a corrupt log never opens).
    #[error("live log: {0}")]
    Log(#[from] LogError),
    /// The live log holds no records, so there is nothing to retire.
    #[error("the live log holds no records")]
    EmptyLog,
    /// A file operation failed.
    #[error("{what}: {kind}")]
    Io {
        /// The step that failed.
        what: &'static str,
        /// The error kind.
        kind: String,
    },
    /// The archive directory does not exist.
    #[error("the archive directory does not exist")]
    NoArchiveDir,
    /// The archive does not verify.
    #[error("archive: {0}")]
    Archive(String),
    /// A segment file is already there (never overwritten).
    #[error("a segment file already exists")]
    SegmentExists,
}

impl ArchiveError {
    fn io(what: &'static str, e: &io::Error) -> Self {
        Self::Io {
            what,
            kind: e.kind().to_string(),
        }
    }
}

/// One handover note, as written and as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoverNote {
    /// The kernel the segment belongs to.
    pub kernel_id: String,
    /// The segment number, from 1.
    pub segment: u64,
    /// Records in the segment.
    pub records: u64,
    /// Sequence of the segment's last record.
    pub last_sequence: u64,
    /// Chain head hash after the last record.
    pub head_hash: [u8; 32],
    /// Length of the archived file in bytes.
    pub file_len: u64,
    /// SHA-256 of the archived file.
    pub file_sha256: [u8; 32],
    /// Hash of the previous note, or all zero for the first.
    pub previous_note: [u8; 32],
    /// The retirement time the caller supplied, in milliseconds.
    pub retired_at_ms: u64,
}

impl HandoverNote {
    fn body(&self) -> String {
        format!(
            "{NOTE_MAGIC}\nkernel_id={}\nsegment={}\nrecords={}\nlast_sequence={}\nhead_hash={}\nfile_len={}\nfile_sha256={}\nprevious_note={}\nretired_at_ms={}\n",
            self.kernel_id,
            self.segment,
            self.records,
            self.last_sequence,
            hex::encode(self.head_hash),
            self.file_len,
            hex::encode(self.file_sha256),
            hex::encode(self.previous_note),
            self.retired_at_ms
        )
    }

    /// The note's own hash, which the next note records and an operator
    /// publishes.
    pub fn note_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(NOTE_DOMAIN);
        h.update(self.body().as_bytes());
        h.finalize().into()
    }

    /// The text written to the note file: the body and its hash.
    pub fn render(&self) -> String {
        format!(
            "{}note_sha256={}\n",
            self.body(),
            hex::encode(self.note_hash())
        )
    }

    /// Parses a note file and checks its recorded hash.
    ///
    /// # Errors
    /// [`ArchiveError::Archive`] when a line is missing, out of order,
    /// malformed, or the recorded hash does not match the content.
    pub fn parse(text: &str) -> Result<Self, ArchiveError> {
        let bad = |why: &str| ArchiveError::Archive(format!("note: {why}"));
        let mut lines = text.lines();
        if lines.next() != Some(NOTE_MAGIC) {
            return Err(bad("wrong first line"));
        }
        let mut take = |key: &str| -> Result<String, ArchiveError> {
            let line = lines.next().ok_or_else(|| bad("a line is missing"))?;
            let rest = line
                .strip_prefix(key)
                .and_then(|r| r.strip_prefix('='))
                .ok_or_else(|| bad("a line is out of order"))?;
            Ok(rest.to_owned())
        };
        let num = |s: String| s.parse::<u64>().map_err(|_| bad("a number is malformed"));
        let hash = |s: String| -> Result<[u8; 32], ArchiveError> {
            let v = hex::decode(s).map_err(|_| bad("a hash is malformed"))?;
            <[u8; 32]>::try_from(v.as_slice()).map_err(|_| bad("a hash has the wrong length"))
        };
        let note = Self {
            kernel_id: take("kernel_id")?,
            segment: num(take("segment")?)?,
            records: num(take("records")?)?,
            last_sequence: num(take("last_sequence")?)?,
            head_hash: hash(take("head_hash")?)?,
            file_len: num(take("file_len")?)?,
            file_sha256: hash(take("file_sha256")?)?,
            previous_note: hash(take("previous_note")?)?,
            retired_at_ms: num(take("retired_at_ms")?)?,
        };
        let recorded = hash(take("note_sha256")?)?;
        if lines.next().is_some() {
            return Err(bad("extra lines"));
        }
        if recorded != note.note_hash() {
            return Err(bad("its hash does not match its content"));
        }
        if note.render() != text {
            return Err(bad("it is not in canonical form"));
        }
        Ok(note)
    }
}

/// What a clean archive holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReport {
    /// Number of segments.
    pub segments: u64,
    /// Records across all segments.
    pub records: u64,
    /// Hash of the newest note (all zero when the archive is empty). This is
    /// the value to publish.
    pub last_note: [u8; 32],
}

fn segment_names(n: u64) -> (String, String) {
    (
        format!("segment-{n:06}.log"),
        format!("segment-{n:06}.note"),
    )
}

fn sha256_file(path: &Path) -> Result<([u8; 32], u64), ArchiveError> {
    let mut f = File::open(path).map_err(|e| ArchiveError::io("open", &e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| ArchiveError::io("read", &e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        len += n as u64;
    }
    Ok((h.finalize().into(), len))
}

fn sync_dir(dir: &Path) -> Result<(), ArchiveError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| ArchiveError::io("sync directory", &e))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), ArchiveError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                ArchiveError::SegmentExists
            } else {
                ArchiveError::io("create", &e)
            }
        })?;
    f.write_all(bytes)
        .map_err(|e| ArchiveError::io("write", &e))?;
    f.sync_all().map_err(|e| ArchiveError::io("sync", &e))
}

/// Re-proves every segment and every link in `archive_dir`.
///
/// Each note must carry its own correct hash, name this kernel, number its
/// segment as its file name does and record the previous note's hash. Each
/// archived log must match its note's length and SHA-256, verify under
/// `keys`, and end at the note's head, record count and last sequence.
/// Segment numbers must run from 1 without a gap. When `expected_last_note`
/// is given, the newest note's hash must equal it, which is what catches the
/// newest segments being removed.
///
/// # Errors
/// [`ArchiveError`] on the first thing that does not hold.
pub fn check_archive(
    archive_dir: &Path,
    kernel_id: &str,
    keys: &[ReceiptPublicKey],
    expected_last_note: Option<&[u8; 32]>,
) -> Result<ArchiveReport, ArchiveError> {
    if !archive_dir.is_dir() {
        return Err(ArchiveError::NoArchiveDir);
    }
    let mut found: Vec<u64> = Vec::new();
    for entry in fs::read_dir(archive_dir).map_err(|e| ArchiveError::io("read directory", &e))? {
        let name = entry
            .map_err(|e| ArchiveError::io("read directory", &e))?
            .file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(rest) = name.strip_prefix("segment-") else {
            continue;
        };
        let digits = rest
            .strip_suffix(".log")
            .or_else(|| rest.strip_suffix(".note"));
        let Some(digits) = digits else {
            return Err(ArchiveError::Archive(
                "an unexpected segment file name".to_owned(),
            ));
        };
        let n: u64 = digits
            .parse()
            .map_err(|_| ArchiveError::Archive("an unexpected segment file name".to_owned()))?;
        if !found.contains(&n) {
            found.push(n);
        }
    }
    found.sort_unstable();
    let mut previous = NO_PREVIOUS;
    let mut records = 0u64;
    for (i, n) in found.iter().enumerate() {
        let expected = i as u64 + 1;
        if *n != expected {
            return Err(ArchiveError::Archive(format!(
                "segment {expected} is missing"
            )));
        }
        let (log_name, note_name) = segment_names(*n);
        let note_text = fs::read_to_string(archive_dir.join(&note_name)).map_err(|e| {
            ArchiveError::Archive(format!("segment {n}: note unreadable ({})", e.kind()))
        })?;
        let note = HandoverNote::parse(&note_text)?;
        if note.segment != *n {
            return Err(ArchiveError::Archive(format!(
                "segment {n}: the note numbers another segment"
            )));
        }
        if note.kernel_id != kernel_id {
            return Err(ArchiveError::Archive(format!(
                "segment {n}: the note names another kernel"
            )));
        }
        if note.previous_note != previous {
            return Err(ArchiveError::Archive(format!(
                "segment {n}: the chain of notes is broken"
            )));
        }
        let log_path = archive_dir.join(&log_name);
        let (sha, len) = sha256_file(&log_path).map_err(|_| {
            ArchiveError::Archive(format!("segment {n}: the log file is unreadable"))
        })?;
        if len != note.file_len || sha != note.file_sha256 {
            return Err(ArchiveError::Archive(format!(
                "segment {n}: the log file does not match its note"
            )));
        }
        let bytes = fs::read(&log_path).map_err(|e| ArchiveError::io("read", &e))?;
        let parsed = parse_log(&bytes)?;
        if parsed.discarded_tail_bytes > 0 || parsed.adopted_tail {
            return Err(ArchiveError::Archive(format!(
                "segment {n}: the log has an unfinished tail"
            )));
        }
        for r in &parsed.records {
            if r.record().kernel_id != kernel_id || !keys.iter().any(|k| r.verify(k).is_ok()) {
                return Err(ArchiveError::Archive(format!(
                    "segment {n}: a record does not verify"
                )));
            }
        }
        if parsed.records.len() as u64 != note.records
            || parsed.head.sequence != note.last_sequence
            || parsed.head.hash != note.head_hash
        {
            return Err(ArchiveError::Archive(format!(
                "segment {n}: the log does not end where its note says"
            )));
        }
        records += note.records;
        previous = note.note_hash();
    }
    if let Some(want) = expected_last_note {
        if *want != previous {
            return Err(ArchiveError::Archive(
                "the newest note is not the published one (segments may be missing)".to_owned(),
            ));
        }
    }
    Ok(ArchiveReport {
        segments: found.len() as u64,
        records,
        last_note: previous,
    })
}

/// Retires the live log at `log_path` into `archive_dir`.
///
/// The archive must already verify. The live log is opened (so the kernel
/// must be stopped, and the log must be intact), copied, checked, noted, and
/// only then removed. If an earlier run stopped after writing the note but
/// before removing the live file, running again removes it and returns that
/// note instead of archiving the same bytes twice.
///
/// # Errors
/// [`ArchiveError`]; nothing is removed unless the copy and note are on disk.
pub fn retire(
    log_path: &Path,
    archive_dir: &Path,
    kernel_id: &str,
    keys: &[ReceiptPublicKey],
    retired_at_ms: u64,
) -> Result<HandoverNote, ArchiveError> {
    let report = check_archive(archive_dir, kernel_id, keys, None)?;
    let log = FileReceiptLog::open(log_path, kernel_id, keys)?;
    let bytes = fs::read(log_path).map_err(|e| ArchiveError::io("read", &e))?;
    let parsed = parse_log(&bytes)?;
    if parsed.records.is_empty() {
        return Err(ArchiveError::EmptyLog);
    }
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    if report.segments > 0 {
        let (_, last_note_name) = segment_names(report.segments);
        let text = fs::read_to_string(archive_dir.join(last_note_name))
            .map_err(|e| ArchiveError::io("read", &e))?;
        let last = HandoverNote::parse(&text)?;
        if last.file_sha256 == sha && last.file_len == bytes.len() as u64 {
            fs::remove_file(log_path).map_err(|e| ArchiveError::io("remove live log", &e))?;
            drop(log);
            return Ok(last);
        }
    }
    let segment = report.segments + 1;
    let (log_name, note_name) = segment_names(segment);
    let note = HandoverNote {
        kernel_id: kernel_id.to_owned(),
        segment,
        records: parsed.records.len() as u64,
        last_sequence: parsed.head.sequence,
        head_hash: parsed.head.hash,
        file_len: bytes.len() as u64,
        file_sha256: sha,
        previous_note: report.last_note,
        retired_at_ms,
    };
    let copy_path = archive_dir.join(&log_name);
    write_new(&copy_path, &bytes)?;
    let (copy_sha, copy_len) = sha256_file(&copy_path)?;
    if copy_sha != sha || copy_len != bytes.len() as u64 {
        return Err(ArchiveError::Archive(
            "the copy does not match the live log".to_owned(),
        ));
    }
    write_new(&archive_dir.join(&note_name), note.render().as_bytes())?;
    sync_dir(archive_dir)?;
    fs::remove_file(log_path).map_err(|e| ArchiveError::io("remove live log", &e))?;
    drop(log);
    if let Some(parent) = log_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_dir(parent)?;
    }
    Ok(note)
}

/// How full a live log is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeStatus {
    /// Bytes on disk.
    pub len: u64,
    /// The cap, [`MAX_LOG_BYTES`].
    pub cap: u64,
    /// Percent of the cap used, rounded down.
    pub percent: u64,
    /// Whether it is at or past [`WARN_PERCENT`].
    pub warn: bool,
}

/// Reads the size of the live log without opening or locking it.
///
/// # Errors
/// [`ArchiveError::Io`] when the file cannot be read.
pub fn size_status(log_path: impl Into<PathBuf>) -> Result<SizeStatus, ArchiveError> {
    let len = fs::metadata(log_path.into())
        .map_err(|e| ArchiveError::io("stat", &e))?
        .len();
    let percent = len.saturating_mul(100) / MAX_LOG_BYTES;
    Ok(SizeStatus {
        len,
        cap: MAX_LOG_BYTES,
        percent,
        warn: percent >= WARN_PERCENT,
    })
}
