//! `stack-deadline-report`: tells the governance service what happened to a
//! kernel's governed runs. Run it beside the kernel; it only reads the log.
//!
//! ```text
//! stack-deadline-report --log receipts.log --kernel-id ID --key-file keys.txt
//!     (--socket PATH | --port PORT) [--token-file FILE] [--archive DIR] [--every-ms 1000 | --once]
//! ```
//!
//! The key file holds the kernel's receipt PUBLIC keys, one 64 character hex key
//! per line, `#` for comments. The token is the reporter's own source token.
//! `--every-ms` must be well under the service's `ADJUDICATION_DEADLINE_MAX_AGE_S`.
//!
//! Without `--once` it runs until stopped and keeps trying after an error, which
//! it prints. It never skips a record to get past one. With `--once` it sends
//! everything there is: exit 0 when the service has it all, 1 otherwise. 2 is bad
//! arguments.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use stack_governed_deadline::report::{
    Address, ReportError, Reporter, Service, MAX_RUNS_PER_BATCH,
};
use stack_receipt::ReceiptPublicKey;

const USAGE: &str = "usage: stack-deadline-report --log LOG --kernel-id ID --key-file KEYS (--socket PATH | --port PORT) [--token-file FILE] [--archive DIR] [--every-ms N | --once]";

struct Args {
    reporter: Reporter,
    every: Option<Duration>,
}

fn keys(text: &str) -> Option<Vec<ReceiptPublicKey>> {
    let lines = text.lines().map(str::trim);
    let keys: Option<Vec<_>> = lines
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut b = [0u8; 32];
            if l.len() != 64 || !l.is_ascii() {
                return None;
            }
            for (i, out) in b.iter_mut().enumerate() {
                *out = u8::from_str_radix(l.get(2 * i..2 * i + 2)?, 16).ok()?;
            }
            ReceiptPublicKey::from_bytes(b).ok()
        })
        .collect();
    keys.filter(|k| !k.is_empty())
}

fn parse(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let (mut log, mut kernel_id, mut key_file, mut address) = (None, None, None, None);
    let (mut token_file, mut archive, mut every) = (None, None, Some(1000));
    while let Some(flag) = it.next() {
        if flag == "--once" {
            every = None;
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--log" => log = Some(PathBuf::from(v)),
            "--kernel-id" => kernel_id = Some(v),
            "--key-file" => key_file = Some(v),
            #[cfg(unix)]
            "--socket" => address = Some(Address::Unix(v.into())),
            "--port" => address = Some(Address::Loopback(v.parse().map_err(|_| "bad port")?)),
            "--token-file" => token_file = Some(v),
            "--archive" => archive = Some(PathBuf::from(v)),
            "--every-ms" => {
                every = Some(v.parse().ok().filter(|n| *n > 0).ok_or("bad --every-ms")?);
            }
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    let read = |p: String| std::fs::read_to_string(&p).map_err(|e| format!("{p}: {}", e.kind()));
    Ok(Args {
        reporter: Reporter {
            log: log.ok_or("--log is required")?,
            archive,
            kernel_id: kernel_id.ok_or("--kernel-id is required")?,
            keys: keys(&read(key_file.ok_or("--key-file is required")?)?)
                .ok_or("the key file holds no usable key")?,
            service: Service {
                address: address.ok_or("--socket or --port is required")?,
                token: token_file
                    .map(read)
                    .transpose()?
                    .map(|t| t.trim().to_owned()),
                timeout: Duration::from_secs(5),
            },
            max_runs: MAX_RUNS_PER_BATCH,
        },
        every: every.map(Duration::from_millis),
    })
}

fn drain(r: &Reporter) -> Result<(), ReportError> {
    loop {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now_ms = now.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let p = r.report(now_ms)?;
        if p.runs > 0 {
            println!(
                "saved: {} governed runs, up to record {} of file {}",
                p.runs, p.saved.position, p.saved.segment
            );
        }
        if !p.more {
            return Ok(());
        }
    }
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    loop {
        let result = drain(&args.reporter);
        if let Err(e) = &result {
            eprintln!("not reported: {e}");
        }
        match args.every {
            Some(d) => std::thread::sleep(d),
            None => return ExitCode::from(u8::from(result.is_err())),
        }
    }
}
