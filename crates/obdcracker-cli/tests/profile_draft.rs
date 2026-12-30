//! `obdcracker profile draft LOG` end to end. It opens no adapter and writes no audit log.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

const VIN: &str = "WAU2MBFC6EN093415";

// A directory of this test's own, which is also where the commands run.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("obdcracker-draft-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_obdcracker"))
            .env("OBDCRACKER_TEST_PORTS", "")
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const LOG: &str = concat!(
    r#"{"ts_ms":1,"dir":"tx","id":"710","payload":"22 F1 87","link":"sim"}"#,
    "\n",
    r#"{"ts_ms":2,"dir":"rx","id":"77A","payload":"62 F1 87 41 42","link":"sim"}"#,
    "\n",
);

// The reply IDs of the modules a scan's JSON document lists.
fn scanned(out: &Output) -> Vec<u64> {
    assert!(out.status.success(), "{}", stderr(out));
    let document: Value = serde_json::from_str(&stdout(out)).unwrap();
    let mut ids: Vec<u64> = document["result"]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|module| u64::from_str_radix(module["response_id"].as_str().unwrap(), 16).unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

#[test]
fn a_scans_log_drafts_a_profile_that_scans_the_same_modules() {
    let dir = Scratch::new("round-trip");
    // A second session in the same log: the scan's own reads of the VIN are batched with other
    // DIDs, which can't be split without their lengths.
    let vin = dir.run(&["--sim", "a7", "--audit-log", "scan.jsonl", "vin"]);
    assert!(vin.status.success(), "{}", stderr(&vin));
    let first = dir.run(&["--sim", "a7", "--audit-log", "scan.jsonl", "--json", "scan"]);
    let found = scanned(&first);
    assert!(found.len() > 2, "{found:?}");

    let out = dir.run(&["profile", "draft", "scan.jsonl", "--bus-bitrate", "500000"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("name = \"draft\""), "{text}");
    assert!(text.contains("wmi = [\"WAU\"]"), "{text}");
    let shown = format!("{text}\n{}", stderr(&out));
    assert!(!shown.contains(&VIN[3..]), "{shown}");
    dir.file("draft.toml", &text);

    let again = dir.run(&[
        "--sim",
        "a7",
        "--profile",
        "draft.toml",
        "--audit-log",
        "again.jsonl",
        "--json",
        "scan",
    ]);
    assert_eq!(scanned(&again), found);
    assert_eq!(dir.entries(), ["again.jsonl", "draft.toml", "scan.jsonl"]);
}

#[test]
fn the_name_is_the_one_given() {
    let dir = Scratch::new("name");
    dir.file("log.jsonl", LOG);
    let out = dir.run(&[
        "profile",
        "draft",
        "log.jsonl",
        "--name",
        "my \"car\"",
        "--bus-bitrate",
        "250000",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("bitrate = 250000"), "{text}");
    dir.file("draft.toml", &text);
    let dry = dir.run(&["--dry-run", "--profile", "draft.toml", "scan"]);
    assert!(dry.status.success(), "{}", stderr(&dry));
}

#[test]
fn a_draft_uses_no_adapter_flag() {
    let dir = Scratch::new("flags");
    dir.file("log.jsonl", LOG);
    let flags: &[&[&str]] = &[
        &["--sim", "a7"],
        &["--profile", "a7"],
        &["--serial", "/dev/null"],
        &["--tcp", "127.0.0.1:1"],
        &["--gsusb"],
        &["--socketcan", "can0"],
        &["--dry-run"],
        &["--json"],
        &["--audit-log", "x.jsonl"],
        &["--force-low-voltage"],
    ];
    for flags in flags {
        let mut args = flags.to_vec();
        args.extend(["profile", "draft", "log.jsonl", "--bus-bitrate", "500000"]);
        let out = dir.run(&args);
        assert_eq!(out.status.code(), Some(2), "{flags:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{flags:?}");
        assert!(
            stderr(&out).contains(flags[0]),
            "{flags:?}: {}",
            stderr(&out)
        );
    }
    assert_eq!(dir.entries(), ["log.jsonl"]);
}

#[test]
fn a_log_it_cant_draft_from_is_an_error() {
    let dir = Scratch::new("errors");
    dir.file("good.jsonl", LOG);
    dir.file("cut.jsonl", &LOG[..LOG.len() - 10]);
    dir.file("empty.jsonl", "");
    let cases: [(&[&str], &str); 5] = [
        (&["missing.jsonl"], "missing.jsonl"),
        (&["cut.jsonl", "--bus-bitrate", "500000"], "line 2"),
        (&["empty.jsonl", "--bus-bitrate", "500000"], "no request"),
        (&["good.jsonl"], "--bus-bitrate"),
        (&["."], "can't read"),
    ];
    for (rest, says) in cases {
        let mut args = vec!["profile", "draft"];
        args.extend_from_slice(rest);
        let out = dir.run(&args);
        assert_eq!(out.status.code(), Some(1), "{rest:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{rest:?}");
        assert!(stderr(&out).contains(says), "{rest:?}: {}", stderr(&out));
    }
}

#[test]
fn another_bitrate_than_the_cars_is_refused() {
    let dir = Scratch::new("bitrate");
    dir.file("log.jsonl", LOG);
    let out = dir.run(&["profile", "draft", "log.jsonl", "--bus-bitrate", "125000"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("250000 or 500000"),
        "{}",
        stderr(&out)
    );
}
