//! The `stack-deadline-report` program itself: its exit codes, and one full
//! exchange over a Unix socket.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};

use stack_receipt::{FileReceiptLog, ReceiptSigner};

fn program(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_stack-deadline-report"))
        .args(args)
        .output()
        .unwrap()
}

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("deadline-cli-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An empty log for `kernel-a` and its key file.
fn kernel(d: &Dir) -> (String, String) {
    let key = *ReceiptSigner::from_secret_bytes(&[7; 32])
        .unwrap()
        .public_key();
    drop(FileReceiptLog::open(d.file("r.log"), "kernel-a", &[key]).unwrap());
    let hex: String = key.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(d.file("keys"), format!("# the kernel's\n{hex}\n")).unwrap();
    (d.file("r.log"), d.file("keys"))
}

#[test]
fn bad_arguments_are_2_and_an_unreachable_service_is_1() {
    let d = Dir::new("codes");
    let (log, keys) = kernel(&d);
    let all = [
        "--log",
        &log,
        "--kernel-id",
        "kernel-a",
        "--key-file",
        &keys,
        "--port",
        "1",
        "--once",
    ];
    for bad in [&all[2..], &all[..6], &["--log"], &["--nonsense", "x"], &[]] {
        assert_eq!(program(bad).status.code(), Some(2), "{bad:?}");
    }
    let out = program(&all);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not reported: service"));
}

#[test]
fn one_quiet_report_over_a_unix_socket() {
    let d = Dir::new("socket");
    let (log, keys) = kernel(&d);
    let listener = UnixListener::bind(d.file("s")).unwrap();
    std::fs::write(d.file("token"), "tok-1\n").unwrap();
    let service = std::thread::spawn(move || {
        let start = r#"{"segment":1,"position":0,"fingerprint":""}"#;
        let mut seen = Vec::new();
        for reply in [start.to_owned(), format!(r#"{{"saved":{start}}}"#)] {
            let (mut c, _) = listener.accept().unwrap();
            let (mut text, mut buf) = (String::new(), [0u8; 4096]);
            while !text.contains("\r\n\r\n") || (text.starts_with("POST") && !text.ends_with('}')) {
                let n = c.read(&mut buf).unwrap();
                text.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
            seen.push(text);
            write!(c, "HTTP/1.1 200 OK\r\n\r\n{reply}").unwrap();
        }
        seen
    });
    let (socket, token) = (d.file("s"), d.file("token"));
    let out = program(&[
        "--log",
        &log,
        "--kernel-id",
        "kernel-a",
        "--key-file",
        &keys,
        "--socket",
        &socket,
        "--token-file",
        &token,
        "--once",
    ]);
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "{said}");
    let seen = service.join().unwrap();
    assert!(seen[0].starts_with("GET /deadline-events?kernel_id=%6b%65%72"));
    assert!(seen[0].contains("Bearer tok-1"));
    assert!(seen[1].contains(r#""agents":[]"#) && seen[1].contains(r#""origin":"supervisor""#));
}
