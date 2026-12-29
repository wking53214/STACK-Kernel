//! P3-2 Phase 4: `HardPreemptionKernel` and what belongs to it are a demonstration. Its lists have no bound and its
//! traps carry a context id of their own (findings K4 and K5), which is harmless as long as no kernel that enforces
//! anything uses it. This holds the other crates to the one part they may use: `governed_limits`.
use std::path::{Path, PathBuf};

/// The lines of Rust source that name this crate other than as `stack_p3_2::governed_limits`.
fn offences_in_rust(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| {
            l.match_indices("stack_p3_2")
                .any(|(at, name)| !l[at + name.len()..].starts_with("::governed_limits"))
        })
        .collect()
}

/// The lines of a Cargo.toml that take this crate under another name, which would hide its use from the above.
fn offences_in_manifest(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| l.contains("package") && l.contains("stack-p3-2") && !l.contains("description"))
        .collect()
}

fn rust_files(dir: &Path, into: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if ["tests", "examples", "benches"]
            .iter()
            .any(|d| p.ends_with(d))
        {
            continue; // not shipped
        }
        if p.is_dir() {
            rust_files(&p, into);
        } else if p.extension().is_some_and(|x| x == "rs") {
            into.push(p);
        }
    }
}

#[test]
fn no_shipped_code_uses_the_demonstration_kernel() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let (mut found, mut users) = (Vec::new(), 0);
    let root = std::fs::read_to_string(crates.with_file_name("Cargo.toml")).unwrap();
    found.extend(
        offences_in_manifest(&root)
            .iter()
            .map(|l| format!("Cargo.toml: {l}")),
    );
    for e in std::fs::read_dir(crates).unwrap() {
        let dir = e.unwrap().path();
        if !dir.join("Cargo.toml").is_file() || dir.ends_with("stack-p3-2") {
            continue;
        }
        let manifest = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        found.extend(
            offences_in_manifest(&manifest)
                .iter()
                .map(|l| format!("{}: {l}", dir.display())),
        );
        let mut files = Vec::new();
        rust_files(&dir, &mut files);
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            users += usize::from(text.contains("stack_p3_2::governed_limits"));
            found.extend(
                offences_in_rust(&text)
                    .iter()
                    .map(|l| format!("{}: {l}", f.display())),
            );
        }
    }
    assert!(
        found.is_empty(),
        "the demonstration kernel is not for enforcement: {found:#?}"
    );
    assert!(
        users >= 1,
        "the search found not even the one known user, so it is looking in the wrong place"
    );
}

#[test]
fn the_reader_the_kernel_uses_does_not_lean_on_the_demonstration() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/governed_limits.rs");
    let text = std::fs::read_to_string(src).unwrap();
    for name in [
        "crate::",
        "HardPreemption",
        "Flywheel",
        "P32Config",
        "TrapEvent",
    ] {
        assert!(!text.contains(name), "governed_limits.rs names {name}");
    }
}

#[test]
fn the_search_itself_works() {
    for bad in [
        "use stack_p3_2::HardPreemptionKernel;",
        "use stack_p3_2::{governed_limits::GovernedLimits, HardPreemptionKernel};",
        "use stack_p3_2 as p;",
        "use stack_p3_2::*;",
        "extern crate stack_p3_2;",
        "let k: stack_p3_2::governed_limits::X = stack_p3_2::P32Config::default();",
    ] {
        assert_eq!(offences_in_rust(bad), [bad]);
    }
    assert!(
        offences_in_rust("use stack_p3_2::governed_limits::{GovernedLimits, UnixSource};")
            .is_empty()
    );
    for bad in [
        r#"p = { package = "stack-p3-2", path = "../stack-p3-2" }"#,
        "package = 'stack-p3-2'",
    ] {
        assert_eq!(offences_in_manifest(bad), [bad]);
    }
    assert!(offences_in_manifest(r#"stack-p3-2 = { path = "../stack-p3-2" }"#).is_empty());
}
