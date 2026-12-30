//! `obdcracker profile import-obdb FILE` end to end. It opens no adapter and writes no audit log.
//! The signalset is made up: `OBDb`'s own data is CC BY-SA, which this repo doesn't take.

use std::path::PathBuf;
use std::process::{Command, Output};

// A directory of this test's own, which is also where the commands run.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("obdcracker-obdb-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, contents: impl AsRef<[u8]>) {
        std::fs::write(self.0.join(name), contents).unwrap();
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

const SIGNALSET: &str = r#"{"commands":[
    {"hdr":"710","rax":"718","cmd":{"22":"1234"},"freq":1,"din":"03",
     "signals":[{"id":"A","name":"made up","fmt":{"len":16}}]},
    {"hdr":"750","rax":"758","eax":"2A","cmd":{"21":"01"},"freq":1,
     "signals":[{"id":"B","name":"made up","fmt":{"len":8}}]},
    {"hdr":"720","rax":"728","cmd":{"22":"0001"},"freq":1,"filter":{"to":2010},
     "signals":[{"id":"C","name":"made up","fmt":{"len":8}}]}
]}"#;

fn import(file: &str) -> [&str; 7] {
    [
        "profile",
        "import-obdb",
        file,
        "--year",
        "2020",
        "--bus-bitrate",
        "500000",
    ]
}

#[test]
fn an_imported_profile_loads_and_dry_runs_a_scan() {
    let dir = Scratch::new("round-trip");
    dir.file("default.json", SIGNALSET);
    let out = dir.run(&import("default.json"));
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    for says in [
        "# Source file: default.json\n",
        "CC BY-SA 4.0",
        "# its signals need at least 2 bytes\n",
        "request_id = 0x710",
        "extended_address = 0x2A",
        "session = \"extended\"",
    ] {
        assert!(text.contains(says), "{says}: {text}");
    }
    assert!(!text.contains("0x720"), "{text}");
    let notes = stderr(&out);
    for says in [
        "note: ",
        "model year 2020",
        "service-21",
        "modules in the draft: 2",
    ] {
        assert!(notes.contains(says), "{says}: {notes}");
    }
    assert_eq!(dir.entries(), ["default.json"]);

    dir.file("draft.toml", &text);
    let dry = dir.run(&["--dry-run", "--profile", "draft.toml", "scan"]);
    assert!(dry.status.success(), "{}", stderr(&dry));
}

#[test]
fn an_import_uses_no_adapter_flag() {
    let dir = Scratch::new("flags");
    dir.file("default.json", SIGNALSET);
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
        args.extend(import("default.json"));
        let out = dir.run(&args);
        assert_eq!(out.status.code(), Some(2), "{flags:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{flags:?}");
        for says in [flags[0], "profile import-obdb"] {
            assert!(stderr(&out).contains(says), "{flags:?}: {}", stderr(&out));
        }
    }
    assert_eq!(dir.entries(), ["default.json"]);
}

#[test]
fn a_file_it_cant_import_is_an_error() {
    let dir = Scratch::new("errors");
    dir.file("good.json", SIGNALSET);
    dir.file("cut.json", &SIGNALSET[..SIGNALSET.len() - 4]);
    dir.file("empty.json", r#"{"commands":[]}"#);
    let mut long = SIGNALSET.as_bytes().to_vec();
    long.resize((4 << 20) + 1, b' ');
    dir.file("long.json", long);
    for (file, says) in [
        ("missing.json", "missing.json"),
        ("cut.json", "cut.json: not a signalset"),
        ("empty.json", "model year 2020"),
        ("long.json", "over 4 MiB"),
        (".", "can't read"),
    ] {
        let out = dir.run(&import(file));
        assert_eq!(out.status.code(), Some(1), "{file}: {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{file}");
        assert!(stderr(&out).contains(says), "{file}: {}", stderr(&out));
    }
}

#[test]
fn the_year_and_the_bitrate_are_needed() {
    let dir = Scratch::new("usage");
    dir.file("good.json", SIGNALSET);
    let base = ["profile", "import-obdb", "good.json"];
    let cases: [&[&str]; 4] = [
        &["--year", "2020"],
        &["--bus-bitrate", "500000"],
        &["--year", "65536", "--bus-bitrate", "500000"],
        &["--year", "2020", "--bus-bitrate", "125000"],
    ];
    for rest in cases {
        let out = dir.run(&[&base[..], rest].concat());
        assert_eq!(out.status.code(), Some(2), "{rest:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{rest:?}");
    }
}
