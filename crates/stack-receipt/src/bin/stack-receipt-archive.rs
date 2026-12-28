//! `stack-receipt-archive`: retire a full receipt log, check the archive, and
//! watch the live log's size. Run it with the kernel stopped.
//!
//! ```text
//! stack-receipt-archive status --log receipts.log
//! stack-receipt-archive retire --log receipts.log --archive DIR --kernel-id ID --key-file keys.txt
//! stack-receipt-archive check  --archive DIR --kernel-id ID --key-file keys.txt [--expect-last-note HEX]
//! ```
//!
//! The key file holds the kernel's receipt PUBLIC keys, one 64 character hex
//! key per line, `#` for comments. This tool never holds a signing key.
//!
//! Exit codes: 0 fine; 1 a failure or a finding; 2 bad arguments; 3 `status`
//! only, when the log is at or past the warning size. `retire` and `check`
//! print the newest note's hash; publish it where the kernel's writer cannot
//! rewrite it, and pass it back as `--expect-last-note`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use stack_receipt::rotate::{check_archive, retire, size_status, WARN_PERCENT};
use stack_receipt::sign::ReceiptPublicKey;

const USAGE: &str = "usage: stack-receipt-archive status --log LOG | retire --log LOG --archive DIR --kernel-id ID --key-file KEYS | check --archive DIR --kernel-id ID --key-file KEYS [--expect-last-note HEX]";

#[derive(Default)]
struct Args {
    log: Option<PathBuf>,
    archive: Option<PathBuf>,
    kernel_id: Option<String>,
    key_file: Option<PathBuf>,
    expect: Option<String>,
}

fn parse(rest: &[OsString]) -> Option<Args> {
    let mut a = Args::default();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it.next()?;
        match flag.to_str()? {
            "--log" => a.log = Some(PathBuf::from(value)),
            "--archive" => a.archive = Some(PathBuf::from(value)),
            "--kernel-id" => a.kernel_id = Some(value.to_str()?.to_owned()),
            "--key-file" => a.key_file = Some(PathBuf::from(value)),
            "--expect-last-note" => a.expect = Some(value.to_str()?.to_owned()),
            _ => return None,
        }
    }
    Some(a)
}

fn read_keys(path: &PathBuf) -> Result<Vec<ReceiptPublicKey>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("key file: {}", e.kind()))?;
    let mut keys = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let bytes = hex::decode(line).map_err(|_| "key file: a line is not hex".to_owned())?;
        let arr = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| "key file: a key is not 32 bytes".to_owned())?;
        keys.push(
            ReceiptPublicKey::from_bytes(arr).map_err(|_| "key file: a weak key".to_owned())?,
        );
    }
    if keys.is_empty() {
        return Err("key file: no keys".to_owned());
    }
    Ok(keys)
}

fn hash_arg(s: &str) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(hex::decode(s).ok()?.as_slice()).ok()
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let (Some(cmd), Some(a)) = (cmd.to_str(), parse(rest)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match cmd {
        "status" => {
            let Some(log) = a.log else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            match size_status(log) {
                Ok(s) => {
                    println!(
                        "size {} of {} bytes ({}% of the cap)",
                        s.len, s.cap, s.percent
                    );
                    if s.warn {
                        println!("WARNING: at or past {WARN_PERCENT}%. Schedule a retirement before the log reaches the cap.");
                        ExitCode::from(3)
                    } else {
                        println!("OK");
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        "retire" | "check" => {
            let (Some(archive), Some(kernel_id), Some(key_file)) =
                (a.archive, a.kernel_id, a.key_file)
            else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            let keys = match read_keys(&key_file) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            if cmd == "retire" {
                let Some(log) = a.log else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
                match retire(&log, &archive, &kernel_id, &keys, now) {
                    Ok(n) => {
                        println!(
                            "retired segment {} ({} records, last sequence {})",
                            n.segment, n.records, n.last_sequence
                        );
                        println!(
                            "last note hash (publish this): {}",
                            hex::encode(n.note_hash())
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("REFUSED: {e}");
                        ExitCode::from(1)
                    }
                }
            } else {
                let expect = match a.expect.as_deref().map(hash_arg) {
                    Some(None) => {
                        eprintln!("--expect-last-note must be 64 hex characters");
                        return ExitCode::from(2);
                    }
                    Some(Some(h)) => Some(h),
                    None => None,
                };
                match check_archive(&archive, &kernel_id, &keys, expect.as_ref()) {
                    Ok(r) => {
                        println!("VERIFIED {} segments, {} records", r.segments, r.records);
                        println!(
                            "last note hash (publish this): {}",
                            hex::encode(r.last_note)
                        );
                        if expect.is_none() {
                            println!("note: no published hash was given, so removal of the newest segments is not detected");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("FINDING: {e}");
                        ExitCode::from(1)
                    }
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
