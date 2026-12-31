//! The `obdcracker` binary end to end: dry runs, the simulated car, an ELM adapter over TCP, and
//! the audit log.

#[path = "../../obdcracker-transport/tests/support/fake_elm.rs"]
mod fake_elm;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Duration;

use fake_elm::FakeElm;
use obdcracker_safety::{Policy, Protocol, Target};
use obdcracker_sim::SimBus;
use obdcracker_transport::Transport;

// No serial ports are found unless a test lists some, so a test never reaches a real adapter.
fn obdcracker(args: &[&str]) -> Output {
    obdcracker_with_ports("", args)
}

fn obdcracker_with_ports(ports: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_obdcracker"))
        .env("OBDCRACKER_TEST_PORTS", ports)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn version_names_the_build_commit() {
    let out = obdcracker(&["--version"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let line = text.strip_suffix('\n').unwrap();
    let rest = line.strip_prefix("obdcracker ").unwrap();
    let (version, commit) = rest.split_once(" (commit ").unwrap();
    let commit = commit.strip_suffix(')').unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    let numbers: Vec<&str> = version.split('.').collect();
    assert!(numbers.len() == 3 && numbers.iter().all(|n| n.parse::<u32>().is_ok()));
    assert!(
        commit == "unknown"
            || (commit.len() == 40
                && commit
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        "{commit}"
    );
    // What the environment holds when it runs is not what the binary was built with
    let out = Command::new(env!("CARGO_BIN_EXE_obdcracker"))
        .env("OBDCRACKER_COMMIT", "f".repeat(40))
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), text);
}

// Port names the host OS's adapter rule keeps.
fn usb_ports(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|n| {
            if cfg!(windows) {
                format!("COM{n}")
            } else if cfg!(target_os = "macos") {
                format!("/dev/cu.usbserial-{n}")
            } else {
                format!("/dev/ttyUSB{n}")
            }
        })
        .collect()
}

fn temp_log(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("obdcracker-{}-{name}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

#[test]
fn dry_run_prints_the_frame_and_audits_it() {
    let log = temp_log("vin");
    let out = obdcracker(&["--dry-run", "--audit-log", log.to_str().unwrap(), "vin"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("7DF 02 09 02"));

    let audit = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<_> = audit.lines().collect();
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].contains(r#""dir":"tx","id":"7DF","payload":"09 02","link":"dry-run""#),
        "{}",
        lines[0]
    );
}

#[test]
fn audit_log_is_appended_not_replaced() {
    let log = temp_log("append");
    for _ in 0..2 {
        obdcracker(&["--dry-run", "--audit-log", log.to_str().unwrap(), "vin"]);
    }
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 2);
}

#[test]
fn refuses_to_run_without_an_adapter() {
    let log = temp_log("live");
    let out = obdcracker(&["--audit-log", log.to_str().unwrap(), "vin"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    for flag in [
        "--serial",
        "--tcp",
        "--gsusb",
        "--socketcan",
        "--dry-run",
        "--sim",
    ] {
        assert!(stderr.contains(flag), "{stderr}");
    }
    assert!(!log.exists());
}

#[test]
fn sim_vin_prints_each_answer_and_audits_each_frame() {
    // Only the A7's engine answers mode 09 PID 02; its transmission stays silent (#46).
    let log = temp_log("sim");
    let out = obdcracker(&["--sim", "a7", "--audit-log", log.to_str().unwrap(), "vin"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(vin_headlines(&out.stdout), "7E8 WAU2MBFC6EN093415\n");

    let audit = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<_> = audit.lines().collect();
    assert_eq!(lines.len(), 3, "{audit}");
    // The battery is read before the request (the voltage guard).
    assert!(lines[0].contains(r#""dir":"voltage","millivolts":12600"#));
    assert!(lines[1].contains(r#""dir":"tx","id":"7DF","payload":"09 02","link":"sim""#));
    assert!(lines[2].contains(r#""dir":"rx","id":"7E8""#));
}

#[test]
fn unknown_sim_profile_is_refused() {
    let log = temp_log("sim-unknown");
    let out = obdcracker(&[
        "--sim",
        "delorean",
        "--audit-log",
        log.to_str().unwrap(),
        "vin",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("a7"));
    assert!(!log.exists());
}

#[test]
fn sim_and_dry_run_are_exclusive() {
    let out = obdcracker(&["--sim", "a7", "--dry-run", "vin"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
}

#[test]
fn adapter_choices_are_exclusive() {
    for args in [
        &["--serial", "/dev/null", "--tcp", "127.0.0.1:1", "vin"][..],
        &["--serial", "/dev/null", "--sim", "a7", "vin"],
        &["--serial", "/dev/null", "--dry-run", "vin"],
        &["--tcp", "127.0.0.1:1", "--sim", "a7", "vin"],
        &["--tcp", "127.0.0.1:1", "--dry-run", "vin"],
    ] {
        let out = obdcracker(args);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("cannot be used with"),
            "{args:?}"
        );
    }
}

#[test]
fn gsusb_options_need_gsusb_and_exclude_the_other_adapters() {
    for args in [
        &["--listen-only", "vin"][..],
        &["--bitrate", "500000", "vin"],
        &["--gsusb", "--tcp", "127.0.0.1:1", "vin"],
        &["--gsusb", "--sim", "a7", "vin"],
        &["--gsusb", "--dry-run", "vin"],
        &["--gsusb", "--baud", "38400", "vin"],
        &["--gsusb", "--bitrate", "125000", "vin"],
    ] {
        let out = obdcracker(args);
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn a_gsusb_bitrate_that_contradicts_the_profile_is_refused_before_any_usb() {
    let log = temp_log("gsusb-bitrate");
    let out = obdcracker(&[
        "--gsusb",
        "--profile",
        "a7",
        "--bitrate",
        "250000",
        "--audit-log",
        log.to_str().unwrap(),
        "vin",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("contradicts"));
    assert!(!log.exists());
}

#[test]
fn adapter_is_for_elm_adapters_only() {
    for args in [
        &["--gsusb", "adapter"][..],
        &["--socketcan", "can0", "adapter"],
    ] {
        let out = obdcracker(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        // Elsewhere than Linux, --socketcan is refused before the command is looked at.
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("ELM327")
                || (args[0] == "--socketcan" && !cfg!(target_os = "linux")),
            "{args:?}"
        );
    }
}

#[test]
fn socketcan_options_need_an_interface_and_exclude_the_other_adapters() {
    for args in [
        &["--socketcan", "can0", "--tcp", "127.0.0.1:1", "vin"][..],
        &["--socketcan", "can0", "--gsusb", "vin"],
        &["--socketcan", "can0", "--sim", "a7", "vin"],
        &["--socketcan", "can0", "--dry-run", "vin"],
        &["--socketcan", "can0", "--baud", "38400", "vin"],
        &["--socketcan", "can0", "--bitrate", "125000", "vin"],
    ] {
        let out = obdcracker(args);
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

// With nothing after it, --socketcan has no interface. clap must name the missing value, not just
// exit 2: `--socketcan vin` takes `vin` as the interface and fails on the subcommand instead.
#[test]
fn socketcan_with_no_interface_names_the_missing_value() {
    let out = obdcracker(&["--socketcan"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("a value is required for '--socketcan <IFACE>'"),
        "{stderr}"
    );
}

// Elsewhere than Linux the option is refused before the bitrate is looked at.
#[cfg(target_os = "linux")]
#[test]
fn a_socketcan_bitrate_that_contradicts_the_profile_is_refused_before_the_interface_is_read() {
    let log = temp_log("socketcan-bitrate");
    let out = obdcracker(&[
        "--socketcan",
        "can0",
        "--profile",
        "a7",
        "--bitrate",
        "250000",
        "--audit-log",
        log.to_str().unwrap(),
        "vin",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("contradicts"));
    assert!(!log.exists());
}

// Whatever interfaces the machine running the test has, one that does not exist opens nothing: the
// run stops before anything is sent.
#[cfg(target_os = "linux")]
#[test]
fn a_socketcan_interface_that_does_not_exist_stops_before_anything_is_sent() {
    let log = temp_log("socketcan-missing");
    let out = obdcracker(&[
        "--socketcan",
        "nosuchcan9",
        "--audit-log",
        log.to_str().unwrap(),
        "vin",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("using"), "{stderr}");
    assert!(stderr.contains("nosuchcan9"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_socketcan_interface_name_that_could_leave_its_directory_is_refused() {
    let log = temp_log("socketcan-path");
    for name in ["../../etc", "can0/..", "a:b", ".."] {
        let out = obdcracker(&[
            "--socketcan",
            name,
            "--audit-log",
            log.to_str().unwrap(),
            "vin",
        ]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("isn't a network interface name"),
            "{name}: {stderr}"
        );
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn socketcan_says_it_is_for_linux_elsewhere() {
    let out = obdcracker(&["--socketcan", "can0", "vin"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Linux"));
}

// Whatever USB is plugged into the machine running the test, a serial number that no device has
// opens nothing: the run stops before anything is written to a device.
#[test]
fn a_gsusb_serial_that_matches_no_device_stops_before_anything_is_sent() {
    let out = obdcracker(&["--gsusb=no-such-serial-0", "--listen-only", "vin"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("using a gs_usb adapter"), "{stderr}");
    assert!(
        stderr.contains("gs_usb adapter") || stderr.contains("USB devices"),
        "{stderr}"
    );
}

#[test]
fn baud_alone_looks_for_the_adapter() {
    let out = obdcracker(&["--baud", "38400", "vin"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no adapter found"));
    for other in [
        &["--tcp", "127.0.0.1:1"][..],
        &["--sim", "a7"],
        &["--dry-run"],
    ] {
        let out = obdcracker(&[other, &["--baud", "38400", "vin"]].concat());
        assert!(!out.status.success(), "{other:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("cannot be used with"),
            "{other:?}"
        );
    }
}

#[test]
fn ports_lists_serial_ports_without_an_adapter() {
    let out = obdcracker(&["ports"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// Each of these stops before `update` looks anything up, so no test reaches GitHub.
#[test]
fn update_refuses_the_flags_that_pick_an_adapter_or_an_audit_log() {
    let log = temp_log("update-flags");
    for flags in [
        &["--serial", "/dev/obdcracker-no-such-port"][..],
        &["--tcp", "127.0.0.1:1"],
        &["--sim", "a7"],
        &["--profile", "a7"],
        &["--audit-log", log.to_str().unwrap()],
        &["--gsusb", "--listen-only"],
    ] {
        let out = obdcracker(&[flags, &["update"]].concat());
        assert_eq!(out.status.code(), Some(2), "{flags:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("`update` uses no adapter"),
            "{flags:?}: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{flags:?}");
    }
    assert!(!log.exists());
}

#[test]
fn update_refuses_a_version_together_with_main_and_a_bad_version() {
    let out = obdcracker(&["update", "0.2.0", "--main"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
    let out = obdcracker(&["update", "latest"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("isn't a release version"));
}

#[test]
fn update_help_names_its_options() {
    let out = obdcracker(&["update", "--help"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for word in ["[VERSION]", "--main", "--allow-downgrade"] {
        assert!(text.contains(word), "{word}: {text}");
    }
}

#[test]
fn a_missing_serial_port_is_an_error() {
    let log = temp_log("serial-missing");
    let out = obdcracker(&[
        "--serial",
        "/dev/obdcracker-no-such-port",
        "--audit-log",
        log.to_str().unwrap(),
        "vin",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("obdcracker-no-such-port"));
    assert!(!log.exists());
}

// The lines of `vin` that name an ECU and its VIN, without the decoded fields indented under each.
fn vin_headlines(stdout: &[u8]) -> String {
    let mut headlines = String::new();
    for line in String::from_utf8_lossy(stdout).lines() {
        if !line.starts_with(' ') {
            headlines.push_str(line);
            headlines.push('\n');
        }
    }
    headlines
}

// A fake ELM327 on the A7's engine and transmission, served over TCP like a Wi-Fi adapter.
fn wifi_adapter() -> SocketAddr {
    wifi_adapter_with_vins(|_| VIN.to_vec())
}

const VIN: &[u8] = b"\x49\x02\x01WAUZZZ4G1EN000000";
// The A7 in the sim fixture, which the A7 profile fits.
const A7_VIN: &[u8] = b"WAU2MBFC6EN093415";

// What the A7's engine answers the check of the VIN against `--profile` with: `01 00`, then
// `09 02` to its own request ID, as a plain ELM327 is asked.
fn a7_vin_check(header: u32, request: &[u8]) -> Option<Vec<(u32, Vec<u8>)>> {
    match (header, request) {
        (0x7DF, [0x01, 0x00]) => Some(vec![(0x7E8, vec![0x41, 0x00, 0x00, 0x00, 0x00, 0x00])]),
        (0x7E0, [0x09, 0x02]) => {
            let mut reply = vec![0x49, 0x02, 0x01];
            reply.extend(A7_VIN);
            Some(vec![(0x7E8, reply)])
        }
        _ => None,
    }
}

// A plain ELM327 is paced, so `vin` asks `01 00` first, then each ECU by its own request ID. ECU
// `n` (0 or 1) answers on 0x7E8 + n with `vin(n)`.
fn wifi_adapter_with_vins(vin: impl Fn(u32) -> Vec<u8> + Send + 'static) -> SocketAddr {
    wifi_adapter_answering(move |header, request| match (header, request) {
        (0x7DF, [0x01, 0x00]) => (0x7E8..=0x7E9)
            .map(|id| (id, vec![0x41, 0x00, 0x00, 0x00, 0x00, 0x00]))
            .collect(),
        (0x7E0..=0x7E1, [0x09, 0x02]) => vec![(header + 8, vin(header - 0x7E0))],
        _ => Vec::new(),
    })
}

// A fake ELM327 served over TCP, whose bus answers each request with `answer`.
fn wifi_adapter_answering(
    answer: impl FnMut(u32, &[u8]) -> Vec<(u32, Vec<u8>)> + Send + 'static,
) -> SocketAddr {
    wifi_elm(FakeElm::new(Box::new(answer)))
}

// `elm` served over TCP, as set up by the test.
fn wifi_elm(mut elm: FakeElm) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let mut buf = [0; 256];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => elm.write(&buf[..n]),
                Err(_) => {}
            }
            // Frames that reached the adapter since the last pass (a monitor hears them).
            elm.poll();
            let out = elm.read(usize::MAX);
            if !out.is_empty() && stream.write_all(&out).is_err() {
                return;
            }
        }
    });
    addr
}

#[test]
fn tcp_vin_reads_through_an_elm_adapter_and_warns_about_wireless() {
    let log = temp_log("tcp");
    let addr = wifi_adapter().to_string();
    let out = obdcracker(&["--tcp", &addr, "--audit-log", log.to_str().unwrap(), "vin"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        vin_headlines(&out.stdout),
        "7E8 WAUZZZ4G1EN000000\n7E9 WAUZZZ4G1EN000000\n"
    );
    assert!(
        stderr.contains("battery") && stderr.contains("in range"),
        "{stderr}"
    );

    let audit = std::fs::read_to_string(&log).unwrap();
    // The adapter's setup is logged too, before the request.
    let setup = audit
        .lines()
        .take_while(|l| l.contains(r#""dir":"cmd""#))
        .count();
    assert!(
        audit.lines().next().unwrap().contains(r#""cmd":"ATZ""#),
        "{audit}"
    );
    let lines: Vec<_> = audit
        .lines()
        .skip(setup)
        // The battery reading (`ATRV` and its result) before the first request.
        .filter(|l| !l.contains(r#""dir":"cmd""#) && !l.contains(r#""dir":"voltage""#))
        .collect();
    // `01 00` names the ECUs, then each is asked by its own request ID (#242).
    let shape: Vec<_> = lines
        .iter()
        .map(|l| {
            let dir = if l.contains(r#""dir":"tx""#) {
                "tx"
            } else {
                "rx"
            };
            let id = l
                .split(r#""id":""#)
                .nth(1)
                .and_then(|r| r.get(..3))
                .unwrap();
            format!("{dir} {id}")
        })
        .collect();
    assert_eq!(
        shape,
        [
            "tx 7DF", "rx 7E8", "rx 7E9", "tx 7E0", "rx 7E8", "tx 7E1", "rx 7E9"
        ],
        "{audit}"
    );
    assert!(lines[0].contains(r#""payload":"01 00","link":"tcp""#));
    assert!(lines[3].contains(r#""payload":"09 02","link":"tcp""#));
    assert!(lines[5].contains(r#""payload":"09 02","link":"tcp""#));
}

fn vin_over_tcp(vin: impl Fn(u32) -> Vec<u8> + Send + 'static) -> (Output, String) {
    let addr = wifi_adapter_with_vins(vin).to_string();
    let out = obdcracker(&["--tcp", &addr, "vin"]);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out, stderr)
}

#[test]
fn a_refusal_beside_a_good_vin_still_succeeds() {
    // An ECU with no VIN refuses a request of its own, where it stays silent for a broadcast.
    let (out, stderr) = vin_over_tcp(|n| {
        if n == 0 {
            VIN.to_vec()
        } else {
            vec![0x7F, 0x09, 0x31]
        }
    });
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(vin_headlines(&out.stdout), "7E8 WAUZZZ4G1EN000000\n");
    assert!(stderr.contains("7E9 service 0x09 refused"), "{stderr}");
}

#[test]
fn only_refusals_fail() {
    let (out, stderr) = vin_over_tcp(|_| vec![0x7F, 0x09, 0x31]);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert!(stderr.contains("7E8 service 0x09 refused"), "{stderr}");
}

#[test]
fn a_malformed_vin_beside_a_good_one_still_fails() {
    let (out, stderr) = vin_over_tcp(|n| {
        if n == 0 {
            VIN.to_vec()
        } else {
            b"\x49\x02\x01WAUZZZ4G1EN00000!".to_vec()
        }
    });
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(vin_headlines(&out.stdout), "7E8 WAUZZZ4G1EN000000\n");
    assert!(stderr.contains("7E9 reply is malformed"), "{stderr}");
}

#[test]
fn a_refusal_and_a_malformed_vin_fail_together() {
    let (out, stderr) = vin_over_tcp(|n| {
        if n == 0 {
            vec![0x7F, 0x09, 0x31]
        } else {
            b"\x49\x02\x01WAUZZZ4G1EN00000!".to_vec()
        }
    });
    assert_eq!(out.status.code(), Some(1), "{stderr}");
}

#[test]
fn adapter_prints_what_the_adapter_is_and_sends_nothing_on_the_bus() {
    let log = temp_log("tcp-adapter");
    let addr = wifi_adapter().to_string();
    let out = obdcracker(&[
        "--tcp",
        &addr,
        "--audit-log",
        log.to_str().unwrap(),
        "adapter",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(fake_elm::BANNER) && stdout.contains("12.6V"),
        "{stdout}"
    );
    assert!(!log.exists());
}

#[test]
fn adapter_needs_a_real_adapter() {
    let out = obdcracker(&["--sim", "a7", "adapter"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--serial"));
}

#[test]
fn adapter_without_a_flag_and_no_port_found_says_so() {
    let out = obdcracker(&["adapter"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no adapter found"));
}

#[test]
fn many_adapters_found_are_listed_and_none_is_used() {
    let log = temp_log("many");
    let ports = usb_ports(&["98", "99"]);
    let out = obdcracker_with_ports(
        &ports.join(";"),
        &["--audit-log", log.to_str().unwrap(), "vin"],
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("found 2 adapters"), "{stderr}");
    for port in &ports {
        assert!(stderr.contains(port.as_str()), "{stderr}");
    }
    assert!(stderr.contains("--serial"), "{stderr}");
    assert!(!log.exists());
}

#[test]
fn the_one_adapter_found_is_opened_as_if_given_with_serial() {
    let log = temp_log("one");
    let ports = usb_ports(&["98"]);
    let out = obdcracker_with_ports(&ports[0], &["--audit-log", log.to_str().unwrap(), "vin"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let using = format!("using the adapter on {}", ports[0]);
    let cant_open = format!("can't open {}", ports[0]);
    let (a, b) = (stderr.find(&using), stderr.find(&cant_open));
    assert!(a.is_some() && b.is_some() && a < b, "{stderr}");
    assert!(!log.exists());
}

#[test]
#[cfg(not(windows))]
fn a_port_that_cannot_be_an_adapter_is_not_used() {
    let out = obdcracker_with_ports("/dev/ttyS0;/dev/cu.debug-console", &["vin"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no adapter found"));
}

const FINGERPRINT_FRAMES: [&str; 12] = [
    "7DF 02 09 04",
    "7DF 02 09 06",
    "7E0 03 22 F1 87",
    "7E0 03 22 F1 88",
    "7E0 03 22 F1 89",
    "7E0 03 22 F1 91",
    "7E0 03 22 F1 9E",
    "7E1 03 22 F1 87",
    "7E1 03 22 F1 88",
    "7E1 03 22 F1 89",
    "7E1 03 22 F1 91",
    "7E1 03 22 F1 9E",
];

#[test]
fn dry_run_fingerprint_lists_every_frame_in_order() {
    for profile in [None, Some("a7")] {
        let log = temp_log("fingerprint-dry");
        let mut args = vec!["--dry-run", "--audit-log", log.to_str().unwrap()];
        args.extend(profile.map(|p| ["--profile", p]).into_iter().flatten());
        args.push("fingerprint");
        let out = obdcracker(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        // A given profile first has its VIN check planned and skipped.
        let mut expected = String::new();
        if profile.is_some() {
            expected.push_str(
                "7DF 02 09 02\ndry run: the car's VIN wasn't compared with the a7 profile\n",
            );
        }
        expected.push_str(&FINGERPRINT_FRAMES.join("\n"));
        expected.push_str("\ndry run: nothing was sent\n");
        assert_eq!(stdout, expected, "{profile:?}");
        let audit = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            audit.lines().count(),
            12 + usize::from(profile.is_some()),
            "{audit}"
        );
        assert!(
            audit.lines().all(|line| line.contains(r#""dir":"tx""#)),
            "{audit}"
        );
    }
}

#[test]
fn sim_fingerprint_shows_values_and_refusals() {
    let log = temp_log("fingerprint-sim");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "fingerprint",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "7E8 CALID 4G0401N 0016BVAB, (empty), 0000000000000000, NOX00907807 0015, PMS00906261 4010",
        "7E8 CVN   9BF7470D, 00000000, 00000000, 38D3FF82, 0E1FC39E",
        "7E9 CALID 4G0158Q 100821  ",
        "7E8 engine F187 4G0907401N",
        "7E8 engine F188 (service 0x22 refused: request out of range (0x31))",
        "7E8 engine F19E EV_ECM30TDI0114G0907401N",
        "7E9 transmission F188 (service 0x22 refused: request out of range (0x31))",
        "7E9 transmission F189 1008",
        "7E9 transmission F191 0BK927156AM",
        "7E9 transmission F19E EV_TCMAL551211",
    ] {
        assert!(
            stdout.lines().any(|l| l == line),
            "{line:?} missing from:\n{stdout}"
        );
    }
}

#[test]
fn unknown_profile_is_refused() {
    let out = obdcracker(&["--dry-run", "--profile", "delorean", "fingerprint"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("a7"));
}

#[test]
fn tcp_fingerprint_reads_a_multi_frame_part_number() {
    let addr = wifi_adapter_answering(|header, request| match (header, request) {
        (0x7DF, [0x09, 0x04]) => {
            let mut reply = b"\x49\x04\x014G0907401A  0010".to_vec();
            reply.resize(19, 0);
            vec![(0x7E8, reply)]
        }
        (0x7E0, [0x22, 0xF1, 0x87]) => vec![(0x7E8, b"\x62\xF1\x874G0907401A ".to_vec())],
        _ => Vec::new(),
    });
    let log = temp_log("fingerprint-tcp");
    let out = obdcracker(&[
        "--tcp",
        &addr.to_string(),
        "--audit-log",
        log.to_str().unwrap(),
        "fingerprint",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("7E8 CALID 4G0907401A  0010\n7E8 CVN   (no reply)\n"),
        "{stdout}"
    );
    assert!(stdout.contains("7E8 engine F187 4G0907401A\n"), "{stdout}");
    assert!(
        stdout.contains("7E9 transmission F187 (no reply)\n"),
        "{stdout}"
    );
}

#[test]
fn fingerprint_and_scan_show_a_text_did_of_only_padding_as_empty() {
    // The engine answers F187 with spaces and NULs, which the text decoder drops.
    for (command, padding) in [("fingerprint", 0x20), ("scan", 0x00)] {
        let addr = wifi_adapter_answering(move |header, request| match (header, request) {
            (0x7E0, [0x22, 0xF1, 0x87]) => {
                let mut reply = vec![0x62, 0xF1, 0x87];
                reply.extend([padding; 11]);
                vec![(0x7E8, reply)]
            }
            _ => Vec::new(),
        });
        let log = temp_log("did-padding");
        let out = obdcracker(&[
            "--tcp",
            &addr.to_string(),
            "--audit-log",
            log.to_str().unwrap(),
            command,
        ]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.lines().any(|l| l == "7E8 engine F187 (empty)"),
            "{command}: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn fingerprint_fails_when_nothing_answers() {
    let addr = wifi_adapter_answering(|_, _| Vec::new());
    let log = temp_log("fingerprint-silent");
    let out = obdcracker(&[
        "--tcp",
        &addr.to_string(),
        "--audit-log",
        log.to_str().unwrap(),
        "fingerprint",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("nothing answered"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sim_scan_reads_obd_data_and_every_profile_module() {
    let log = temp_log("scan");
    let out = obdcracker(&["--sim", "a7", "--audit-log", log.to_str().unwrap(), "scan"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // What the car printed in #49, apart from mode 09 PID 0B, which the sim can't send.
    for line in [
        "7E8 PID 05 63 °C",
        "7E8 PID 0C 0 rpm",
        "7E8 PID 42 12 V",
        "7E8 PID 8F [03 00 FF FF 00 00 00]",
        "7E8 PID 10 2.36 g/s",
        "7E8 PID 30 237",
        "7E8 PID 3E 31 °C",
        "7E8 PID 5D 0 °",
        "7E8 PID 61 -9 %",
        "7E8 PID 63 580 Nm",
        "7E8 mode 09 PIDs 02, 04, 06, 0A",
        "7E8 ECU name ECM-EngineControl",
        "7E8 stored DTCs (none)",
        // Session 11's `41 01` replies. The A7 fixture has no replies to modes 02, 06, 07 and 0A
        // (the car's are unknown), and a module stays silent on a broadcast it doesn't support.
        "7E8 MIL off, 0 DTCs, compression ignition",
        "7E8 monitor misfire complete (continuous)",
        "7E8 monitor fuel system incomplete (continuous)",
        "7E8 monitor exhaust gas sensor incomplete",
        "7E8 pending DTCs (no reply)",
        "7E8 permanent DTCs (no reply)",
        "7E8 freeze frame (no reply)",
        "7E8 mode 06 monitor IDs (no reply)",
        "7E9 MIL off, 0 DTCs, spark ignition",
        "7E9 monitor components complete (continuous)",
        "7E9 PID 42 11.961 V",
        "7E9 ECU name TCM-TransmisCtrl",
        "7E9 stored DTCs (none)",
        "7E8 engine F197 3.0TDI FSA",
        "7E8 engine F1AA J623",
        "7E8 engine DTC count (service 0x19 refused: subfunction not supported (0x12))",
        // Every A7 DTC is untested, not a fault (#49, #52).
        "7E8 engine DTCs (no faults)",
        "7E9 transmission F191 0BK927156AM",
        "77A gateway F18B [00 00 00]",
        "77A gateway F190 (service 0x22 refused: request out of range (0x31))",
        "77A gateway F197 J533--Gateway",
        "77A gateway DTCs (no faults)",
        "77E instruments DTCs (no faults)",
        "77E instruments F18B [13 11 19]",
        "77E instruments F197 TDieUsaAccNv",
    ] {
        assert!(
            stdout.lines().any(|l| l == line),
            "{line:?} missing from:\n{stdout}"
        );
    }

    // Read services only, never a session change; 0600 reads in the default session, as on the car.
    let audit = std::fs::read_to_string(&log).unwrap();
    for line in audit.lines().filter(|l| l.contains(r#""dir":"tx""#)) {
        assert!(
            [
                r#""payload":"01 "#,
                r#""payload":"02 "#,
                r#""payload":"03""#,
                r#""payload":"06 "#,
                r#""payload":"07""#,
                r#""payload":"09 "#,
                r#""payload":"0A""#,
                r#""payload":"22 "#,
                r#""payload":"19 "#
            ]
            .iter()
            .any(|prefix| line.contains(prefix)),
            "{line}"
        );
    }
    assert!(
        stdout
            .lines()
            .any(|l| l == "7E8 engine 0600 [1A 2A 40 12 05 66 01 05 00 00]"),
        "{stdout}"
    );
}

#[test]
fn dry_run_scan_sends_nothing() {
    let log = temp_log("scan-dry");
    let out = obdcracker(&["--dry-run", "--audit-log", log.to_str().unwrap(), "scan"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dry run: nothing was sent"), "{stdout}");
    // The PID reads depend on the car's answers, so the preview says they're missing.
    assert!(
        stdout.contains("a live scan also sends") && stdout.contains("01 <PID>"),
        "{stdout}"
    );
    for request in ["02 02 00", "02 <PID> 00", "06 00", "06 20"] {
        assert!(
            stdout.contains(request),
            "{request} missing from:\n{stdout}"
        );
    }
}

#[test]
fn dry_run_scan_names_the_module_reads_and_the_dtc_detail_ones() {
    let plain = obdcracker(&["--dry-run", "scan"]);
    let plain = String::from_utf8_lossy(&plain.stdout);
    assert!(plain.contains("19 01 AF and 19 02 AF"), "{plain}");
    assert!(!plain.contains("19 04"), "{plain}");

    let out = obdcracker(&["--dry-run", "scan", "--dtc-detail"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dry run: nothing was sent"), "{stdout}");
    assert!(
        stdout.contains("19 04 <DTC> FF and 19 06 <DTC> FF for each DTC a module lists"),
        "{stdout}"
    );
}

#[test]
fn sim_scan_dtc_detail_prints_what_was_read_under_each_dtc() {
    // The sim's night vision module lists one DTC (#54) and, as the car's did (#349), refuses the
    // snapshot read and answers the other.
    let log = temp_log("scan-dtc-detail");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover",
        "--dtc-detail",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    let dtc = lines
        .iter()
        .position(|l| *l == "791 night vision DTC 001017 failed, confirmed (status 09)")
        .unwrap_or_else(|| panic!("{stdout}"));
    assert_eq!(
        lines[dtc + 1..dtc + 6],
        [
            "791 night vision DTC 001017 snapshots (service 0x19 refused: subfunction not supported \
             (0x12))",
            "791 night vision DTC 001017 extended data: [01 06 FE 02 3B 02 3C 84 00 00 68 98 0A 26 \
             77 76 76 1B 79 75 7B 17] (status 09, failed, confirmed)",
            "791 night vision DTC 001017 extended data 01: priority 6, fault frequency 254",
            "791 night vision DTC 001017 extended data 02: reset counter 59, mileage (km) 146564, \
             unknown [00 00], date 2026-02-12 00:40:38",
            "791 night vision DTC 001017 extended data not split: [77 76 76 1B 79 75 7B 17]",
        ]
    );
    // Each listed DTC is asked for with both reads in turn, to the module that listed it (night
    // vision's request ID is 727).
    let audit = std::fs::read_to_string(&log).unwrap();
    let detail: Vec<(&str, &str)> = audit
        .lines()
        .filter(|l| l.contains(r#""dir":"tx""#))
        .filter_map(|l| {
            let (_, rest) = l.split_once(r#""id":""#)?;
            let (id, rest) = rest.split_once(r#"","payload":""#)?;
            let (payload, _) = rest.split_once('"')?;
            (payload.starts_with("19 04 ") || payload.starts_with("19 06 "))
                .then_some((id, payload))
        })
        .collect();
    for pair in detail.chunks(2) {
        let [(id, snapshots), (same_id, extended)] = pair else {
            panic!("{detail:?}");
        };
        assert_eq!(id, same_id);
        assert_eq!(snapshots.replacen("19 04", "19 06", 1), *extended);
    }
    assert!(detail.contains(&("727", "19 04 00 10 17 FF")), "{detail:?}");
}

#[test]
fn sim_scan_reads_no_dtc_detail_unless_asked() {
    let log = temp_log("scan-no-dtc-detail");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover",
    ]);
    assert!(out.status.success());
    let audit = std::fs::read_to_string(&log).unwrap();
    assert!(!audit.contains(r#""payload":"19 04 "#), "{audit}");
    assert!(!audit.contains(r#""payload":"19 06 "#), "{audit}");
}

#[test]
fn sim_scan_discover_finds_the_modules_that_answer_then_scans_them() {
    let log = temp_log("discover");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The simulated A7 has the 22 modules discovery found on the car in #54, all in the profile.
    for line in [
        "77A found at 710 (profile: gateway), F187 4G0907468AD",
        "77E found at 714 (profile: instruments), F187 4G8920984A",
        "785 found at 71B (profile: head-up display), F187 4G8919604K",
        "7D3 found at 769 (profile: top view), F187 4H0907428B",
        "discovery: 22 of 106 request IDs answered",
        "77A gateway F197 J533--Gateway",
        // As the car sent them in #54, now that #62 and #63 are fixed.
        "77E instruments F19E EV_RBD4K",
        "785 head-up display F19E EV_HUDContiC7",
        "78D rear lid F190 (not set)",
        "791 night vision DTC 001017 failed, confirmed (status 09)",
        "78B sensor cluster DTC format 01, the module counts 0 for mask AF",
        // The car's quirks, as #54's car3.txt shows them.
        "77F airbag DTC count (non-standard reply, ISO 14229 expects 6 bytes: 59 01 00 00)",
        // The list is read whatever the count did.
        "77F airbag DTCs (no faults)",
        "791 night vision F190 (service 0x22 refused: conditions not correct (0x22))",
    ] {
        assert!(
            stdout.lines().any(|l| l == line),
            "{line:?} missing from:\n{stdout}"
        );
    }
    // One 22 F1 87 to each request ID 0x700..=0x769, in order, before the scan; never to a reply
    // ID.
    let audit = std::fs::read_to_string(&log).unwrap();
    let sent: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains(r#""dir":"tx""#))
        .collect();
    for (line, id) in sent.iter().zip(0x700..=0x769) {
        assert!(
            line.contains(&format!(r#""id":"{id:03X}","payload":"22 F1 87""#)),
            "{line}"
        );
    }
    for line in &sent {
        let id = line.split(r#""id":""#).nth(1).unwrap();
        let id = u32::from_str_radix(&id[..3], 16).unwrap();
        assert!(
            !(0x76A..=0x7D3).contains(&id) && !(0x7E8..=0x7EF).contains(&id),
            "{line}"
        );
    }
}

#[test]
fn sim_scan_discover_asks_listed_ids_again_patiently() {
    let log = temp_log("discover-patient");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover",
        "--patient-ids",
        "71D,755,710",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The gateway (710) answered the first pass, so only the other two are asked again.
    assert!(
        stdout.contains("patient recheck, waiting up to 5.0 s each: 0 of 2 request IDs answered"),
        "{stdout}"
    );
    let audit = std::fs::read_to_string(&log).unwrap();
    let reads_of = |id: &str| {
        audit
            .lines()
            .filter(|l| l.contains(&format!(r#""dir":"tx","id":"{id}","payload":"22 F1 87""#)))
            .count()
    };
    assert_eq!(reads_of("71D"), 2, "{audit}");
    assert_eq!(reads_of("755"), 2, "{audit}");
    // Only the first pass's: it answered, so it isn't asked again (the scan batches its reads).
    assert_eq!(reads_of("710"), 1, "{audit}");
}

#[test]
fn sim_scan_discover_wide_doesnt_ask_a_patient_id_twice() {
    let log = temp_log("discover-patient-wide");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover",
        "--wide",
        "--patient-ids",
        "71D",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // 71D answers on 787, a wide-pass request ID, so the recheck would otherwise ask it too.
    assert!(
        stdout.contains("recheck, waiting up to 5.0 s each: 0 of 20 request IDs answered"),
        "{stdout}"
    );
    let audit = std::fs::read_to_string(&log).unwrap();
    let asked = audit
        .lines()
        .filter(|l| l.contains(r#""dir":"tx","id":"71D","payload":"22 F1 87""#))
        .count();
    assert_eq!(asked, 2, "{audit}");
}

#[test]
fn scan_refuses_patient_ids_outside_the_discovery_range_or_malformed() {
    for ids in [
        "7E0", "6FF", "76A", "71", "071D", "+1D", "71G", "71D,71D", "71d,71D", "",
    ] {
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            "a7",
            "scan",
            "--discover",
            "--patient-ids",
            ids,
        ]);
        assert_eq!(out.status.code(), Some(2), "{ids:?}: {out:?}");
        assert!(out.stdout.is_empty(), "nothing sent: {out:?}");
    }
    let out = obdcracker(&[
        "--dry-run",
        "--profile",
        "a7",
        "scan",
        "--patient-ids",
        "71D",
    ]);
    assert_eq!(out.status.code(), Some(2), "needs --discover: {out:?}");
}

#[test]
fn sim_scan_discover_wide_looks_past_the_discovery_range_without_sending_on_a_reply_id() {
    let log = temp_log("discover-wide");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover",
        "--wide",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("discovery: 22 of 106 request IDs answered"),
        "{stdout}"
    );
    // The silent first-pass IDs whose reply IDs the wide pass sends on are asked again first,
    // waiting as long as the transport allows: the sim waits whatever it's asked to (#87).
    assert!(
        stdout.contains("recheck, waiting up to 5.0 s each: 0 of 21 request IDs answered"),
        "{stdout}"
    );
    // The simulated A7 has nothing past 0x769. The wide pass is as patient, for a module such
    // as the MMI that may answer slowly through the gateway.
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("wide discovery, waiting up to 5.0 s each: 0 of ")),
        "{stdout}"
    );
    assert!(
        stdout.contains("77A gateway F197 J533--Gateway"),
        "{stdout}"
    );
    let audit = std::fs::read_to_string(&log).unwrap();
    // The recheck and wide passes: the reads of F187 right after the first pass's 106, before
    // the scan.
    let after: Vec<u32> = audit
        .lines()
        .filter(|l| l.contains(r#""dir":"tx""#))
        .skip(0x6A)
        .take_while(|l| l.contains(r#""payload":"22 F1 87""#))
        .map(|l| {
            let id = l.split(r#""id":""#).nth(1).unwrap();
            u32::from_str_radix(&id[..3], 16).unwrap()
        })
        .collect();
    let (recheck, wide) = after.split_at(after.iter().take_while(|id| **id <= 0x769).count());
    // Each recheck is for a reply ID the wide pass then sends on, and the wide pass sends on
    // no other first-pass reply ID that nothing answered on.
    let mut replies: Vec<u32> = recheck.iter().map(|id| id + 0x6A).collect();
    replies.sort_unstable();
    let mut first_pass_replies: Vec<u32> = wide.iter().copied().filter(|id| *id <= 0x7D3).collect();
    first_pass_replies.sort_unstable();
    assert_eq!(replies, first_pass_replies, "{recheck:X?} then {wide:X?}");
    assert_eq!(recheck.len(), 21, "{recheck:X?}");
    assert_eq!(wide.first(), Some(&0x76A), "{wide:X?}");
    // Up to 0x795, with the MMI's MQB ID among them.
    assert!(wide.contains(&0x773), "{wide:X?}");
    assert!(wide.iter().all(|id| *id <= 0x795), "{wide:X?}");
    // Never on the reply ID of a module that answered (as every module in the profile did), nor
    // on one whose reply would be an OBD-II ID.
    let profile = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../obdcracker-profile/profiles/audi-a7-c7.toml"
    ))
    .unwrap();
    for reply in profile
        .lines()
        .filter_map(|l| l.strip_prefix("response_id = 0x"))
        .map(|id| u32::from_str_radix(id, 16).unwrap())
    {
        assert!(!wide.contains(&reply), "{reply:03X}");
    }
    assert!(
        wide.iter()
            .all(|id| !(0x7DF..=0x7EF).contains(&(id + 0x6A))),
        "{wide:X?}"
    );
}

#[test]
fn scan_wide_needs_discover() {
    let out = obdcracker(&["--dry-run", "--profile", "a7", "scan", "--wide"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--discover"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn scan_discover_needs_a_profile_with_a_discovery_range() {
    let out = obdcracker(&["--dry-run", "scan", "--discover"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--discover needs a profile"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = obdcracker(&["--dry-run", "--profile", "a7", "scan", "--discover"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dry run: nothing was sent"), "{stdout}");
}

#[test]
fn scan_extended_switches_only_the_modules_with_extended_dids() {
    // In the A7 profile only the head-up display has DIDs that need the extended session (0100
    // and 0102, #86), so --extended sends 10 03 to it alone, and a plain scan says it didn't read them.
    let log = temp_log("scan-extended");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--extended",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("extended diagnostic session (10 03)"),
        "{stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "785 head-up display 0100 [00]",
        "785 head-up display 0102 [00]",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line}: {stdout}");
    }
    let audit = std::fs::read_to_string(&log).unwrap();
    let switches: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains(r#""payload":"10 03""#))
        .collect();
    assert_eq!(switches.len(), 1, "{audit}");
    assert!(switches[0].contains(r#""id":"71B""#), "{audit}");

    let out = obdcracker(&["--sim", "a7", "scan"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout
            .lines()
            .any(|l| l == "785 head-up display 0100 (not read: needs the extended session)"),
        "{stdout}"
    );
}

#[test]
fn dry_run_scan_extended_lists_the_session_reads() {
    let out = obdcracker(&["--dry-run", "scan", "--extended"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("with --extended, a live scan also reads"),
        "{stdout}"
    );
}

#[test]
fn sim_patient_sweep_says_how_long_it_may_take() {
    let out = obdcracker(&[
        "--sim",
        "a7",
        "sweep",
        "--module",
        "gateway",
        "--range",
        "00BE-00BF",
        "--extended",
        "--patient",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sweep: 2 reads of gateway (710), up to 1 min"),
        "{stderr}"
    );
}

#[test]
fn sim_sweep_lists_the_dids_a_module_has() {
    let log = temp_log("sweep");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "sweep",
        "--module",
        "head-up display",
        "--range",
        "F180-F18F",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // 4G8919604K and a space, as the car sent it in #54.
    assert!(
        stdout
            .lines()
            .any(|l| l == "785 head-up display F187 [34 47 38 39 31 39 36 30 34 4B 20]"),
        "{stdout}"
    );
    assert!(!stdout.contains("F180"), "{stdout}");
    let listed = stdout
        .lines()
        .filter(|l| l.starts_with("785 head-up display "))
        .count();
    assert!(
        stdout.contains(&format!("sweep: {listed} DIDs answered\n")),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sweep: 16 reads of head-up display (71B)"),
        "{stderr}"
    );
    let audit = std::fs::read_to_string(&log).unwrap();
    let sent: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains(r#""dir":"tx""#))
        .collect();
    assert_eq!(sent.len(), 16);
    assert!(sent.iter().all(|l| l.contains(r#""id":"71B""#)), "{sent:?}");
}

#[test]
fn dry_run_sweep_says_what_a_live_one_reads() {
    let out = obdcracker(&[
        "--dry-run",
        "--profile",
        "a7",
        "sweep",
        "--module",
        "engine",
        "--range",
        "0600-06FF",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("7E0 03 22 06 00"), "{stdout}");
    assert!(
        stdout.contains("a live sweep reads every DID from 22 0600 to 22 06FF"),
        "{stdout}"
    );
}

#[test]
fn sweep_refuses_bad_ranges_modules_and_a_missing_profile() {
    for args in [
        &[
            "--dry-run",
            "--profile",
            "a7",
            "sweep",
            "--module",
            "engine",
            "--range",
            "06FF-0600",
        ][..],
        &[
            "--dry-run",
            "--profile",
            "a7",
            "sweep",
            "--module",
            "engine",
            "--range",
            "+600-0700",
        ],
        &[
            "--dry-run",
            "--profile",
            "a7",
            "sweep",
            "--module",
            "engine",
            "--range",
            "0600",
        ],
        &[
            "--dry-run",
            "--profile",
            "a7",
            "sweep",
            "--module",
            "engine",
            "--range",
            "10000-10001",
        ],
        &[
            "--dry-run",
            "--profile",
            "a7",
            "sweep",
            "--module",
            "radio",
            "--range",
            "0600-0601",
        ],
        &[
            "--dry-run",
            "sweep",
            "--module",
            "engine",
            "--range",
            "0600-0601",
        ],
    ] {
        let out = obdcracker(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stdout).is_empty(), "{args:?}");
    }
}

#[test]
fn sim_dtc_reads_snapshots_then_extended_data() {
    // The car's gateway refused 0016A0's snapshots and had no extended records for it (#349). No
    // reply is recorded for the instruments, so the sim refuses both as not supported. A refusal of
    // the first read doesn't stop the second.
    let unsupported = "(service 0x19 refused: subfunction not supported (0x12))";
    for (module, id, response, snapshots, extended) in [
        (
            "gateway",
            "710",
            "77A",
            "(service 0x19 refused: incorrect message length or invalid format (0x13))",
            ": none (status 01, failed)",
        ),
        (
            "instruments",
            "714",
            "77E",
            unsupported,
            &format!(" {unsupported}"),
        ),
    ] {
        let log = temp_log(&format!("dtc-{module}"));
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "dtc",
            "--module",
            module,
            "--code",
            "0016A0",
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in [
            format!("{response} {module} DTC 0016A0 snapshots {snapshots}"),
            format!("{response} {module} DTC 0016A0 extended data{extended}"),
        ] {
            assert!(stdout.lines().any(|l| l == line), "{line:?} in:\n{stdout}");
        }
        let audit = std::fs::read_to_string(&log).unwrap();
        let sent: Vec<&str> = audit
            .lines()
            .filter(|l| l.contains(r#""dir":"tx""#))
            .collect();
        assert_eq!(sent.len(), 2, "{audit}");
        for (line, payload) in sent.iter().zip(["19 04", "19 06"]) {
            let tx = format!(r#""id":"{id}","payload":"{payload} 00 16 A0 FF""#);
            assert!(line.contains(&tx), "{tx} in {line}");
        }
    }
}

#[test]
fn dry_run_dtc_says_what_a_live_one_reads() {
    let out = obdcracker(&[
        "--dry-run",
        "--profile",
        "a7",
        "dtc",
        "--module",
        "gateway",
        "--code",
        "0016a0",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("710 06 19 04 00 16 A0 FF"), "{stdout}");
    assert!(
        stdout.contains(
            "a live read also sends 19 06 00 16 A0 FF once 19 04 00 16 A0 FF is answered"
        ),
        "{stdout}"
    );
}

#[test]
fn dry_run_dtc_reads_one_record_by_its_number() {
    let out = obdcracker(&[
        "--dry-run",
        "--profile",
        "a7",
        "dtc",
        "--module",
        "gateway",
        "--code",
        "0016A0",
        "--record",
        "01",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("710 06 19 04 00 16 A0 01"), "{stdout}");
    assert!(
        stdout.contains(
            "a live read also sends 19 06 00 16 A0 01 once 19 04 00 16 A0 01 is answered"
        ),
        "{stdout}"
    );
}

#[test]
fn dtc_refuses_a_bad_record_number() {
    for record in ["1", "001", "+1", "0G", "", "FE", "fe"] {
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            "a7",
            "dtc",
            "--module",
            "gateway",
            "--code",
            "0016A0",
            "--record",
            record,
        ]);
        assert_eq!(out.status.code(), Some(2), "{record:?}: {out:?}");
        assert!(out.stdout.is_empty(), "nothing sent: {out:?}");
    }
}

#[test]
fn dtc_refuses_bad_codes_modules_and_a_missing_profile() {
    let dtc = |profile: Option<&str>, module: &str, code: &str| {
        let mut args = vec!["--dry-run"];
        if let Some(profile) = profile {
            args.extend(["--profile", profile]);
        }
        args.extend(["dtc", "--module", module, "--code", code]);
        obdcracker(&args)
    };
    for out in [
        dtc(Some("a7"), "gateway", "16A0"),
        dtc(Some("a7"), "gateway", "0016A00"),
        dtc(Some("a7"), "gateway", "+016A0"),
        dtc(Some("a7"), "gateway", "0016AG"),
        dtc(Some("a7"), "gateway", "000000"),
        dtc(Some("a7"), "gateway", "FFFFFF"),
        dtc(Some("a7"), "gateway", "ffffff"),
        dtc(Some("a7"), "nowhere", "0016A0"),
        dtc(None, "gateway", "0016A0"),
    ] {
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty(), "nothing sent: {out:?}");
    }
}

#[test]
fn sim_scan_discover_29bit_tries_each_vag_29_bit_id_and_goes_back_to_11_bit() {
    // The sim's A7 has no module on 29-bit IDs (none is known yet), so nothing answers there,
    // and the scan's 11-bit reads still do.
    let log = temp_log("scan-29bit");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover-29bit",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("29-bit discovery: 0 of 256 request IDs answered"),
        "{stdout}"
    );
    assert!(
        stdout.contains("77A gateway F197 J533--Gateway"),
        "{stdout}"
    );
    let audit = std::fs::read_to_string(&log).unwrap();
    let sent: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains(r#""dir":"tx""#))
        .collect();
    for (line, id) in sent.iter().zip(0x17FC_0000u32..=0x17FC_00FF) {
        assert!(
            line.contains(&format!(r#""id":"{id:08X}","payload":"22 F1 87""#)),
            "{line}"
        );
    }
    assert!(
        !audit.contains(r#""id":"17FE"#),
        "nothing sent on a reply ID"
    );
}

#[test]
fn dry_run_scan_discover_with_replies_in_the_range_sends_one_read_to_each_candidate() {
    let path = std::env::temp_dir().join(format!("obdcracker-{}-plus8.toml", std::process::id()));
    std::fs::write(
        &path,
        "name = \"Toyota first scan\"\nbitrate = 500000\n\
         [[module]]\nname = \"engine\"\nrequest_id = 0x7E0\nresponse_id = 0x7E8\nprotocol = \"uds\"\n\
         [[module]]\nname = \"transmission\"\nrequest_id = 0x7E1\nresponse_id = 0x7E9\n\
         protocol = \"uds\"\n\
         [discovery]\nfirst_request_id = 0x700\nlast_request_id = 0x7F7\nreply_offset = 0x8\n",
    )
    .unwrap();
    let profile = path.to_str().unwrap();
    let out = obdcracker(&["--dry-run", "--profile", profile, "scan", "--discover"]);
    let refused = obdcracker(&[
        "--dry-run",
        "--profile",
        profile,
        "scan",
        "--discover",
        "--patient-ids",
        "708",
    ]);
    std::fs::remove_file(&path).unwrap();
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{error}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let sent: Vec<(&str, &str)> = stdout
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(id, _)| id.len() == 3 && u32::from_str_radix(id, 16).is_ok_and(|id| id >= 0x700))
        .collect();
    let read = "03 22 F1 87";
    for id in 0x700..=0x7FF {
        let id_text = format!("{id:03X}");
        let frames: Vec<&str> = sent
            .iter()
            .filter(|(to, _)| *to == id_text)
            .map(|(_, frame)| *frame)
            .collect();
        let candidate = id <= 0x7F7 && id & 0x8 == 0 && id != 0x7D7;
        match id {
            // The broadcast, and the two listed modules, which the scan then reads too.
            0x7DF => {}
            0x7E0 | 0x7E1 => assert!(frames[0].starts_with(read), "{id_text}: {frames:?}"),
            _ if candidate => {
                assert_eq!(frames.len(), 1, "{id_text}: {frames:?}");
                assert!(frames[0].starts_with(read), "{id_text}: {frames:?}");
            }
            _ => assert_eq!(frames, Vec::<&str>::new(), "{id_text}"),
        }
    }
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains("708 isn't a request ID that"), "{error}");
}

#[test]
fn dry_run_scan_discover_29bit_lists_the_29_bit_reads() {
    let out = obdcracker(&["--dry-run", "--profile", "a7", "scan", "--discover-29bit"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("17FC0000 03 22 F1 87"), "{stdout}");
    assert!(stdout.contains("17FC00FF 03 22 F1 87"), "{stdout}");
}

#[test]
fn scan_discover_29bit_needs_a_profile() {
    let out = obdcracker(&["--dry-run", "scan", "--discover-29bit"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "", "nothing sent");
}

#[test]
fn sim_scan_discover_tp20_sets_up_a_channel_to_each_profile_address_after_the_scan() {
    // The sim's A7 has no TP2.0 module, so no address answers.
    let log = temp_log("scan-tp20");
    let out = obdcracker(&[
        "--sim",
        "a7",
        "--audit-log",
        log.to_str().unwrap(),
        "scan",
        "--discover-tp20",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("TP2.0 discovery: 0 of 12 addresses answered"),
        "{stdout}"
    );
    let scanned = stdout.find("77A gateway F197 J533--Gateway").unwrap();
    assert!(
        scanned < stdout.find("TP2.0 discovery").unwrap(),
        "{stdout}"
    );
    let audit = std::fs::read_to_string(&log).unwrap();
    let setups: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains(r#""dir":"tx","id":"200""#))
        .collect();
    assert_eq!(setups.len(), 12, "{audit}");
    // The radio, VAG address 56, by its TP2.0 number.
    assert!(
        setups[9].contains(r#""payload":"52 C0 00 10 00 03 01""#),
        "{}",
        setups[9]
    );
}

#[test]
fn dry_run_scan_discover_tp20_lists_the_channel_setups() {
    let out = obdcracker(&["--dry-run", "--profile", "a7", "scan", "--discover-tp20"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("200 31 C0 00 10 00 03 01"), "{stdout}");
    assert!(stdout.contains("200 53 C0 00 10 00 03 01"), "{stdout}");
    assert!(stdout.contains("200 25 C0 00 10 00 03 01"), "{stdout}");
    assert!(stdout.contains("A8 (disconnect)"), "{stdout}");
    assert!(stdout.contains("22 F1 87 and 22 F1 9E"), "{stdout}");
    // Nothing was sent, so nothing could answer.
    assert!(!stdout.contains("addresses answered"), "{stdout}");
    assert!(
        stdout.contains("TP2.0 discovery: dry run, no channel setup was sent"),
        "{stdout}"
    );
}

#[test]
fn scan_discover_tp20_needs_a_profile() {
    let out = obdcracker(&["--dry-run", "scan", "--discover-tp20"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "", "nothing sent");
}

#[test]
fn sim_scan_compares_the_gateways_list_with_the_modules_that_answered() {
    let log = temp_log("scan-gateway-list");
    let out = obdcracker(&["--sim", "a7", "--audit-log", log.to_str().unwrap(), "scan"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let summary = stdout
        .lines()
        .find(|l| l.starts_with("gateway lists "))
        .unwrap_or_else(|| panic!("no gateway list in:\n{stdout}"));
    // The profile's VAG addresses 01, 02, 19, 82, 17, 03, 10, 13, 8B, 3B, 44, 8E, 15, 08, 28, 53, 55, 6C,
    // 6D, 84, 85, 8F, 90 and AC answer; the gateway lists 17 and 03 twice, so each counts for both of its slots.
    // The profile's 12 TP2.0 modules aren't probed without --discover-tp20, so they're not tried.
    assert_eq!(
        summary,
        "gateway lists 73 installed modules: 26 found, 12 not tried, 35 not in profile"
    );
    // The A7 profile has no module for 22 (request 0x71D) or 34 (request 0x755), and 05 is one of its TP2.0
    // modules. Its TP2.0 number 22 is another module, the driver's door.
    for line in [
        "  05 not tried",
        "  22 not in profile (request 0x71D)",
        "  34 not in profile (request 0x755)",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line:?} in:\n{stdout}");
    }
    // The modules the profile gives an address no longer show up as not in profile.
    for address in [
        "03", "10", "13", "3B", "44", "8B", "8E", "08", "15", "28", "53", "55", "6C", "6D", "84",
        "85", "8F", "90", "AC",
    ] {
        let prefix = format!("  {address} not in profile");
        assert!(
            !stdout.lines().any(|l| l.starts_with(&prefix)),
            "{prefix:?} in:\n{stdout}"
        );
    }
    // Two extra reads of the gateway, and nothing but reads.
    let audit = std::fs::read_to_string(&log).unwrap();
    for did in ["22 2A 2A", "22 2A 2C"] {
        let sent = format!(r#""dir":"tx","id":"710","payload":"{did}""#);
        assert_eq!(audit.matches(&sent).count(), 1, "{did}");
    }
}

#[test]
fn dry_run_scan_with_a_profile_names_the_gateway_list_reads() {
    let out = obdcracker(&["--dry-run", "--profile", "a7", "scan"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("a live scan also reads the gateway's installed-module list"),
        "{stdout}"
    );
    assert!(!stdout.contains("gateway lists "), "{stdout}");
}

#[test]
fn sim_scan_with_tp20_discovery_calls_the_listed_addresses_it_tried_silent() {
    let out = obdcracker(&["--sim", "a7", "scan", "--discover-tp20"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The A7 profile tries TP2.0 setups to 12 modules, and the gateway lists every one.
    assert!(
        stdout
            .lines()
            .any(|l| l
                == "gateway lists 73 installed modules: 26 found, 12 silent, 35 not in profile"),
        "{stdout}"
    );
    assert!(stdout.lines().any(|l| l == "  05 silent"), "{stdout}");
}

// What the A7's two TP2.0 modules sent in session 13 (#359): the radio, number 52, on channel 4DB and
// the central electrics, 20, on 518. Both refuse `1A 9B` and F19E, and give their part number.
fn a7_tp20_frames(id: u32, frame: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let part = match (id, frame) {
        (0x200, [0x52, 0xC0, ..]) => {
            return vec![(0x252, vec![0x00, 0xD0, 0x00, 0x03, 0xDB, 0x04, 0x01])];
        }
        (0x200, [0x20, 0xC0, ..]) => {
            return vec![(0x220, vec![0x00, 0xD0, 0x00, 0x03, 0x18, 0x05, 0x01])];
        }
        (0x4DB, _) => b"4G0035082G ",
        (0x518, _) => b"4H0907063CG",
        _ => return Vec::new(),
    };
    let sent = match frame {
        [0xA0, ..] => vec![vec![0xA1, 0x0F, 0x8A, 0xFF, 0x4A, 0xFF]],
        [0x10, 0x00, 0x02, 0x10, 0x89] => vec![vec![0xB1], vec![0x10, 0x00, 0x02, 0x50, 0x89]],
        [0x11, 0x00, 0x02, 0x1A, 0x9B] => {
            vec![vec![0xB2], vec![0x11, 0x00, 0x03, 0x7F, 0x1A, 0x11]]
        }
        [0x12, 0x00, 0x03, 0x22, 0xF1, 0x87] => vec![
            vec![0xB3],
            [&[0x22, 0x00, 0x0E, 0x62, 0xF1, 0x87], &part[..2]].concat(),
            [&[0x23], &part[2..9]].concat(),
            [&[0x14], &part[9..]].concat(),
        ],
        [0x13, 0x00, 0x03, 0x22, 0xF1, 0x9E] => {
            vec![vec![0xB4], vec![0x15, 0x00, 0x03, 0x7F, 0x22, 0x31]]
        }
        [0xA8] => vec![vec![0xA8]],
        _ => Vec::new(),
    };
    sent.into_iter().map(|frame| (0x300, frame)).collect()
}

#[test]
fn a_module_that_answers_on_tp20_is_found_in_the_gateways_list_by_its_vag_address() {
    // The simulated A7 answers on ISO-TP, and the frames above on TP2.0.
    let mut car = SimBus::builtin("a7").unwrap();
    let addr = wifi_adapter_answering(move |id, request| {
        let target = match id {
            0x7DF => Target::ObdFunctional,
            0x700..=0x7FF => Target::Physical(id),
            _ => return a7_tp20_frames(id, request),
        };
        let request = Policy::read_only()
            .approve(Protocol::Uds, target, request)
            .unwrap();
        car.send(&request).unwrap();
        std::iter::from_fn(|| car.recv(Duration::ZERO).ok())
            .map(|reply| (reply.source, reply.payload))
            .collect()
    });
    let log = temp_log("tp20-gateway-list");
    let out = obdcracker(&[
        "--tcp",
        &addr.to_string(),
        "--audit-log",
        log.to_str().unwrap(),
        "--profile",
        "a7",
        "scan",
        "--discover-tp20",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "TP2.0 52 gave channel 4DB (it answers on 300), closed",
        "TP2.0 20 gave channel 518 (it answers on 300), closed",
        "TP2.0 discovery: 2 of 12 addresses answered",
        "TP2.0 52 F187 4G0035082G",
        "TP2.0 20 F187 4H0907063CG",
        // Two more than without them: the radio is 56 in the gateway's list, the electrics 09.
        "gateway lists 73 installed modules: 28 found, 10 silent, 35 not in profile",
        // The list's own 52 and 20 are other modules: the passenger door, whose number 23 didn't
        // answer, and one the profile doesn't have.
        "  52 silent",
        "  20 not in profile",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line:?} in:\n{stdout}");
    }
}

// ---- read-dids and --elm-segmenting ---------------------------------------------------------

mod read_dids {
    use super::*;
    use fake_elm::Module;

    // The A7 profile's transmission: F187 and F191 are 11 bytes, F189 4 and F190 17; F188 isn't
    // listed.
    const KNOWN: &str = "F187,F189,F190,F191";
    const FOUR: [u8; 9] = [0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x90, 0xF1, 0x91];

    fn data(fill: u8, len: usize) -> Vec<u8> {
        vec![fill; len]
    }

    // What the transmission answers `22 F187 F189 F190 F191` with.
    fn four_dids_reply() -> Vec<u8> {
        let mut reply = vec![0x62];
        for (did, len, fill) in [
            (0xF187u16, 11, 0x41),
            (0xF189, 4, 0x01),
            (0xF190, 17, 0x41),
            (0xF191, 11, 0x41),
        ] {
            reply.extend(did.to_be_bytes());
            reply.extend(data(fill, len));
        }
        reply
    }

    // `elm` with a transmission at 7E1/7E9 that answers a read of F187 (what the command sends
    // first) and `request` with `answer`, and an engine that gives the A7's VIN to the check of
    // the VIN against `--profile`.
    fn with_transmission(request: Vec<u8>, answer: Vec<u8>) -> FakeElm {
        let responder = move |header: u32, sent: &[u8]| match (header, sent) {
            (0x7E1, [0x22, 0xF1, 0x87]) => {
                let mut reply = vec![0x62, 0xF1, 0x87];
                reply.extend(data(0x41, 11));
                vec![(0x7E9, reply)]
            }
            (0x7E1, sent) if sent == request => vec![(0x7E9, answer.clone())],
            _ => a7_vin_check(header, sent).unwrap_or_default(),
        };
        FakeElm::new(Box::new(responder)).with_module(Module::new(0x7E1, 0x7E9))
    }

    fn adapter(stn: bool, answer: Vec<u8>) -> SocketAddr {
        let mut elm = with_transmission(FOUR.to_vec(), answer);
        if stn {
            elm.sti = Some("STN1155 v5.6.19".into());
        }
        wifi_elm(elm)
    }

    fn read_dids(addr: SocketAddr, log: &std::path::Path, extra: &[&str], dids: &str) -> Output {
        let addr = addr.to_string();
        let mut args = vec!["--tcp", &addr, "--profile", "a7"];
        args.extend(extra);
        args.extend(["--audit-log", log.to_str().unwrap()]);
        args.extend(["read-dids", "--module", "transmission", "--did", dids]);
        obdcracker(&args)
    }

    // `dir` and the command, payload or setting name of each line of the audit log, without the
    // check of the VIN against the profile (`01 00` and `09 02` and their answers).
    fn audit_story(log: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                let dir = v["dir"].as_str().unwrap();
                let rest = ["cmd", "payload", "name"]
                    .iter()
                    .find_map(|key| v[key].as_str())
                    .unwrap_or("");
                format!("{dir} {rest}")
            })
            .filter(|line| {
                !["tx 01 00", "tx 09 02", "rx 41 00 ", "rx 49 02 "]
                    .iter()
                    .any(|check| line.starts_with(check))
            })
            .collect()
    }

    fn position(story: &[String], line: &str) -> usize {
        story
            .iter()
            .position(|s| s == line)
            .unwrap_or_else(|| panic!("{line} not in {story:?}"))
    }

    fn hex(byte: &str, len: usize) -> String {
        vec![byte; len].join(" ")
    }

    #[test]
    fn a_plain_elm327_sends_the_request_in_frames_after_a_one_did_read() {
        let log = temp_log("read-dids-plain");
        let out = read_dids(adapter(false, four_dids_reply()), &log, &[], KNOWN);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout,
            format!(
                "7E9 transmission F187 {}\n7E9 transmission F189 [{}]\n\
                 7E9 transmission F190 {}\n7E9 transmission F191 {}\n",
                "A".repeat(11),
                hex("01", 4),
                "A".repeat(17),
                "A".repeat(11)
            )
        );
        let story = audit_story(&log);
        // The first request shows the adapter echoes as it reads, which a request in frames needs.
        let warm_up = position(&story, "tx 22 F1 87");
        let request = position(&story, "tx 22 F1 87 F1 89 F1 90 F1 91");
        assert!(warm_up < request, "{story:?}");
        assert_eq!(story.iter().filter(|s| s.starts_with("tx ")).count(), 2);
        let first_frame = position(&story, "tx_frame 10 09 22 F1 87 F1 89 F1");
        let last_frame = position(&story, "tx_frame 21 90 F1 91 00 00 00 00");
        assert!(
            request < first_frame && first_frame < last_frame,
            "{story:?}"
        );
        assert!(story.contains(&"cmd ATCAF0".to_owned()), "{story:?}");
        // Nothing was set: the default is the driver's own.
        assert!(!story.iter().any(|s| s.starts_with("setting")), "{story:?}");
    }

    #[test]
    fn an_stn_sends_it_as_stpx_unless_told_to_use_caf0() {
        let log = temp_log("read-dids-stn");
        let out = read_dids(adapter(true, four_dids_reply()), &log, &[], KNOWN);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let story = audit_story(&log);
        assert!(story.contains(&"tx 22 F1 87 F1 89 F1 90 F1 91".to_owned()));
        assert!(
            !story.iter().any(|s| s.starts_with("tx_frame")),
            "{story:?}"
        );
        assert!(!story.contains(&"cmd ATCAF0".to_owned()), "{story:?}");
        assert!(!story.iter().any(|s| s.starts_with("setting")), "{story:?}");

        for method in ["stpx", "caf0"] {
            let log = temp_log(&format!("read-dids-stn-{method}"));
            let out = read_dids(
                adapter(true, four_dids_reply()),
                &log,
                &["--elm-segmenting", method],
                KNOWN,
            );
            assert!(
                out.status.success(),
                "{method}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let story = audit_story(&log);
            let setting = position(&story, "setting stn-segmenting");
            // Before the first request, whichever it is.
            let first = story.iter().position(|s| s.starts_with("tx ")).unwrap();
            assert!(setting < first, "{method}: {story:?}");
            let framed = story.iter().any(|s| s.starts_with("tx_frame 10 09"));
            assert_eq!(framed, method == "caf0", "{method}: {story:?}");
        }
    }

    #[test]
    fn the_log_records_how_it_was_set() {
        for (method, value) in [("caf0", "caf0"), ("stpx", "stpx")] {
            let log = temp_log("read-dids-setting-value");
            let out = read_dids(
                adapter(true, four_dids_reply()),
                &log,
                &["--elm-segmenting", method],
                KNOWN,
            );
            assert!(out.status.success());
            let audit = std::fs::read_to_string(&log).unwrap();
            let line = format!(r#""dir":"setting","name":"stn-segmenting","value":"{value}""#);
            assert!(
                audit.lines().any(|l| l.contains(&line)),
                "{method}: {audit}"
            );
        }
    }

    #[test]
    fn a_reply_that_doesnt_fit_is_reported_and_fails() {
        // F190 comes before F189, which is not the order asked for.
        let mut swapped = vec![0x62, 0xF1, 0x87];
        swapped.extend(data(0x41, 11));
        swapped.extend([0xF1, 0x90]);
        swapped.extend(data(0x41, 17));
        swapped.extend([0xF1, 0x89]);
        swapped.extend(data(0x41, 4));
        swapped.extend([0xF1, 0x91]);
        swapped.extend(data(0x41, 11));
        // Bytes after the last DID.
        let mut extra = four_dids_reply();
        extra.push(0x00);
        for (what, reply) in [("a DID out of order", swapped), ("extra bytes", extra)] {
            let log = temp_log("read-dids-misfit");
            let out = read_dids(adapter(false, reply), &log, &[], KNOWN);
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert_eq!(out.status.code(), Some(1), "{what}: {stdout}");
            assert!(
                stdout.starts_with(
                    "7E9 transmission F187 F189 F190 F191 (reply is malformed: 62 F1 87"
                ),
                "{what}: {stdout}"
            );
            // Nothing of it is shown as a value.
            assert!(!stdout.contains("F187 ["), "{what}: {stdout}");
        }
    }

    #[test]
    fn a_did_the_module_leaves_out_is_shown_as_such_and_the_read_succeeds() {
        // The A7's transmission answered F188 with nothing, as ISO 14229-1 lets it.
        let mut reply = vec![0x62, 0xF1, 0x87];
        reply.extend(data(0x41, 11));
        reply.extend([0xF1, 0x89]);
        reply.extend(data(0x42, 4));
        reply.extend([0xF1, 0x91]);
        reply.extend(data(0x43, 11));
        let request = vec![0x22, 0xF1, 0x87, 0xF1, 0x88, 0xF1, 0x89, 0xF1, 0x91];
        let addr = wifi_elm(with_transmission(request, reply));
        let log = temp_log("read-dids-left-out");
        let out = read_dids(addr, &log, &[], "F187,F188,F189,F191");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout.lines().collect::<Vec<_>>(),
            [
                format!("7E9 transmission F187 {}", "A".repeat(11)),
                "7E9 transmission F188 (not in the reply)".to_owned(),
                format!("7E9 transmission F189 {}", "B".repeat(4)),
                format!("7E9 transmission F191 {}", "C".repeat(11)),
            ]
        );
    }

    #[test]
    fn the_unsplit_dids_are_named_after_the_ones_the_module_left_out() {
        // F187 is left out, and F188 has no length in the profile: F188, F189 and F191 are
        // what the unsplit bytes hold, not F187.
        let mut reply = vec![0x62, 0xF1, 0x88, 0x01, 0x02, 0xF1, 0x89];
        reply.extend(data(0x42, 4));
        reply.extend([0xF1, 0x91]);
        reply.extend(data(0x43, 11));
        let request = vec![0x22, 0xF1, 0x87, 0xF1, 0x88, 0xF1, 0x89, 0xF1, 0x91];
        let addr = wifi_elm(with_transmission(request, reply));
        let log = temp_log("read-dids-unsplit-left-out");
        let out = read_dids(addr, &log, &[], "F187,F188,F189,F191");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        assert_eq!(lines[0], "7E9 transmission F187 (not in the reply)");
        assert!(
            lines[1].starts_with("7E9 transmission F188 F189 F191 not split"),
            "{stdout}"
        );
        assert!(lines[1].contains("[F1 88 01 02 F1 89 "), "{stdout}");
    }

    #[test]
    fn a_did_the_simulated_car_doesnt_have_is_left_out() {
        let log = temp_log("read-dids-sim-left-out");
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "read-dids",
            "--module",
            "transmission",
            "--did",
            "F187,F1FF,F189",
        ]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 3, "{stdout}");
        assert_eq!(lines[0], "7E9 transmission F187 4G0927158Q");
        assert_eq!(lines[1], "7E9 transmission F1FF (not in the reply)");
        assert_eq!(lines[2], "7E9 transmission F189 1008");
    }

    #[test]
    fn a_did_without_a_profile_length_leaves_the_rest_unsplit() {
        // F188 isn't in the profile: F187 splits, and the rest is shown as the module sent it.
        let mut reply = vec![0x62, 0xF1, 0x87];
        reply.extend(data(0x41, 11));
        reply.extend([0xF1, 0x88, 0x01, 0x02]);
        reply.extend([0xF1, 0x89]);
        reply.extend(data(0x42, 4));
        reply.extend([0xF1, 0x91]);
        reply.extend(data(0x43, 11));
        let request = vec![0x22, 0xF1, 0x87, 0xF1, 0x88, 0xF1, 0x89, 0xF1, 0x91];
        let addr = wifi_elm(with_transmission(request, reply));
        let log = temp_log("read-dids-unsplit");
        let out = read_dids(addr, &log, &[], "F187,F188,F189,F191");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        assert_eq!(
            lines[0],
            format!("7E9 transmission F187 {}", "A".repeat(11))
        );
        assert!(
            lines[1].starts_with("7E9 transmission F188 F189 F191 not split"),
            "{stdout}"
        );
        let rest = format!(
            "[F1 88 01 02 F1 89 {} F1 91 {}]",
            hex("42", 4),
            hex("43", 11)
        );
        assert!(lines[1].ends_with(&rest), "{stdout}");
    }

    #[test]
    fn a_did_is_shown_by_its_format_not_by_whether_its_bytes_print() {
        // F190 must be a VIN, and the profile gives F18B (a date) as hex, so printable bytes in
        // either stay bytes. A placeholder VIN says it isn't set.
        let request = vec![0x22, 0xF1, 0x87, 0xF1, 0x90, 0xF1, 0x8B];
        for (vin, shown) in [
            (data(0x61, 17), format!("[{}]", hex("61", 17))),
            (data(b'-', 17), "(not set)".to_owned()),
            (
                b"WAUZZZ4G6EN123456".to_vec(),
                "WAUZZZ4G6EN123456".to_owned(),
            ),
        ] {
            let mut reply = vec![0x62, 0xF1, 0x87];
            reply.extend(data(0x41, 11));
            reply.extend([0xF1, 0x90]);
            reply.extend(&vin);
            reply.extend([0xF1, 0x8B, 0x32, 0x30, 0x31, 0x34]);
            let addr = wifi_elm(with_transmission(request.clone(), reply));
            let log = temp_log("read-dids-formats");
            let out = read_dids(addr, &log, &[], "F187,F190,F18B");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stderr}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .collect::<Vec<_>>(),
                [
                    format!("7E9 transmission F187 {}", "A".repeat(11)),
                    format!("7E9 transmission F190 {shown}"),
                    "7E9 transmission F18B [32 30 31 34]".to_owned(),
                ]
            );
        }
    }

    #[test]
    fn a_text_did_of_only_padding_is_shown_as_empty() {
        // F187 is all spaces and F189 all NULs: text with nothing in it, not a blank line.
        let request = vec![0x22, 0xF1, 0x87, 0xF1, 0x89];
        let mut reply = vec![0x62, 0xF1, 0x87];
        reply.extend(data(0x20, 11));
        reply.extend([0xF1, 0x89]);
        reply.extend(data(0x00, 4));
        let addr = wifi_elm(with_transmission(request, reply));
        let log = temp_log("read-dids-padding");
        let out = read_dids(addr, &log, &[], "F187,F189");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .collect::<Vec<_>>(),
            [
                "7E9 transmission F187 (empty)",
                "7E9 transmission F189 (empty)"
            ]
        );
    }

    #[test]
    fn text_that_looks_like_a_marker_or_bytes_is_quoted() {
        // F187 holds the printable text "(empty)" and F189 the text "[01]": neither may read as
        // the marker for no value or as bytes, and text that starts with a quote is quoted too, so
        // it can't pass for either.
        let request = vec![0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x91];
        let mut reply = vec![0x62, 0xF1, 0x87];
        reply.extend(b"(empty)    ");
        reply.extend([0xF1, 0x89]);
        reply.extend(b"[01]");
        reply.extend([0xF1, 0x91]);
        reply.extend(b"\"(empty)\"  ");
        let addr = wifi_elm(with_transmission(request, reply));
        let log = temp_log("read-dids-marker-text");
        let out = read_dids(addr, &log, &[], "F187,F189,F191");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .collect::<Vec<_>>(),
            [
                "7E9 transmission F187 \"(empty)\"",
                "7E9 transmission F189 \"[01]\"",
                "7E9 transmission F191 \"\\\"(empty)\\\"\""
            ]
        );
    }

    #[test]
    fn a_refusal_is_shown_by_name_and_fails() {
        let elm = FakeElm::new(Box::new(|header, request| match (header, request) {
            (0x7E1, [0x22, 0xF1, 0x87]) => vec![(0x7E9, vec![0x7F, 0x22, 0x31])],
            _ => a7_vin_check(header, request).unwrap_or_default(),
        }))
        .with_module(Module::new(0x7E1, 0x7E9));
        let log = temp_log("read-dids-refused");
        let out = read_dids(wifi_elm(elm), &log, &[], "F187");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "{stdout}");
        assert_eq!(
            stdout,
            "7E9 transmission F187 (service 0x22 refused: request out of range (0x31))\n"
        );
    }

    #[test]
    fn a_read_of_up_to_three_dids_is_one_request_with_no_warm_up() {
        let log = temp_log("read-dids-one");
        let out = read_dids(adapter(false, four_dids_reply()), &log, &[], "F187");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let story = audit_story(&log);
        assert_eq!(story.iter().filter(|s| s.starts_with("tx ")).count(), 1);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("7E9 transmission F187 {}\n", "A".repeat(11))
        );
    }

    #[test]
    fn a_list_that_cant_be_read_sends_no_warm_up_either() {
        let dids = |count: u16| {
            (0..count)
                .map(|n| format!("F1{n:02X}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        for (what, list, says) in [
            ("22 DIDs", dids(22), "too many"),
            ("a repeat", "F187,F189,F190,F191,F187".to_owned(), "twice"),
        ] {
            let log = temp_log("read-dids-bad-list");
            let out = read_dids(adapter(false, four_dids_reply()), &log, &[], &list);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{what}: {stderr}");
            assert!(stderr.contains(says), "{what}: {stderr}");
            let story = audit_story(&log);
            assert!(
                !story.iter().any(|s| s.starts_with("tx")),
                "{what}: {story:?}"
            );
        }
    }

    // A transmission that answers the request of four DIDs, and the one-DID read before it with
    // `warm_up` (nothing, if that's empty).
    fn answering_the_warm_up_with(warm_up: Vec<u8>) -> SocketAddr {
        let reply = four_dids_reply();
        wifi_elm(
            FakeElm::new(Box::new(move |header, request| match (header, request) {
                (0x7E1, [0x22, 0xF1, 0x87]) if !warm_up.is_empty() => {
                    vec![(0x7E9, warm_up.clone())]
                }
                (0x7E1, request) if request == FOUR => vec![(0x7E9, reply.clone())],
                _ => a7_vin_check(header, request).unwrap_or_default(),
            }))
            .with_module(Module::new(0x7E1, 0x7E9)),
        )
    }

    #[test]
    fn a_warm_up_nobody_answers_stops_before_the_long_request() {
        // Its late answer could be taken for the long request's.
        let log = temp_log("read-dids-silent-warm-up");
        let out = read_dids(answering_the_warm_up_with(Vec::new()), &log, &[], KNOWN);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("wasn't sent"), "{stderr}");
        assert_eq!(out.stdout.len(), 0);
        let story = audit_story(&log);
        assert_eq!(story.iter().filter(|s| s.starts_with("tx ")).count(), 1);
        assert!(
            !story.iter().any(|s| s.starts_with("tx_frame")),
            "{story:?}"
        );
    }

    #[test]
    fn a_refused_warm_up_is_an_answer_and_the_request_goes_on() {
        let log = temp_log("read-dids-refused-warm-up");
        let out = read_dids(
            answering_the_warm_up_with(vec![0x7F, 0x22, 0x31]),
            &log,
            &[],
            KNOWN,
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let story = audit_story(&log);
        assert_eq!(story.iter().filter(|s| s.starts_with("tx ")).count(), 2);
        assert!(
            story.iter().any(|s| s.starts_with("tx_frame 10 09")),
            "{story:?}"
        );
    }

    #[test]
    fn the_simulated_car_gets_a_long_request_with_no_warm_up() {
        let log = temp_log("read-dids-sim-long");
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "read-dids",
            "--module",
            "transmission",
            "--did",
            KNOWN,
        ]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let sent: Vec<String> = audit_story(&log)
            .into_iter()
            .filter(|s| s.starts_with("tx "))
            .collect();
        assert_eq!(sent, ["tx 22 F1 87 F1 89 F1 90 F1 91"], "{sent:?}");
    }

    #[test]
    fn three_dids_on_the_simulated_car_are_one_request() {
        let log = temp_log("read-dids-sim-three");
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "read-dids",
            "--module",
            "transmission",
            "--did",
            "F187,F189,F191",
        ]);
        assert!(out.status.success());
        let sent: Vec<String> = audit_story(&log)
            .into_iter()
            .filter(|s| s.starts_with("tx "))
            .collect();
        assert_eq!(sent, ["tx 22 F1 87 F1 89 F1 91"], "{sent:?}");
    }

    #[test]
    fn the_dry_run_says_when_the_warm_up_is_sent() {
        let run = |dids: &str| {
            let out = obdcracker(&[
                "--dry-run",
                "--profile",
                "a7",
                "read-dids",
                "--module",
                "transmission",
                "--did",
                dids,
            ]);
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let long = run(KNOWN);
        assert!(
            long.contains(
                "through an ELM327 a live read first sends a one-DID read of F187, then the \
                 request once"
            ),
            "{long}"
        );
        assert!(
            long.contains("other adapters send the request once"),
            "{long}"
        );
        let short = run("F187,F189,F191");
        assert!(
            short.contains("a live read sends the request once"),
            "{short}"
        );
        assert!(!short.contains("one-DID read"), "{short}");
    }

    #[test]
    fn the_dry_run_prints_the_frames_and_sends_nothing() {
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            "a7",
            "read-dids",
            "--module",
            "transmission",
            "--did",
            KNOWN,
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        // The request once, as two frames: there is no warm-up read.
        assert_eq!(
            stdout.lines().filter(|l| l.starts_with("7E1 ")).count(),
            2,
            "{stdout}"
        );
        assert!(stdout.contains("7E1 10 09 22 F1 87 F1 89 F1"), "{stdout}");
        assert!(stdout.contains("dry run: nothing was sent"), "{stdout}");
    }

    #[test]
    fn the_simulated_car_answers_a_multi_did_read() {
        let log = temp_log("read-dids-sim");
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "read-dids",
            "--module",
            "transmission",
            "--did",
            "F187,F189,F191",
        ]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let ids: Vec<&str> = stdout
            .lines()
            .map(|l| l.split_whitespace().nth(2).unwrap())
            .collect();
        assert_eq!(ids, ["F187", "F189", "F191"], "{stdout}");
    }

    #[test]
    fn what_cant_be_read_is_refused_before_anything_is_sent() {
        let dids = |count: u16| {
            (0..count)
                .map(|n| format!("F1{n:02X}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let many = dids(22);
        for (list, module, says) in [
            ("", "transmission", "isn't a DID"),
            ("F187,", "transmission", "isn't a DID"),
            ("F18", "transmission", "\"F18\" isn't a DID"),
            ("F18G", "transmission", "\"F18G\" isn't a DID"),
            ("+187", "transmission", "\"+187\" isn't a DID"),
            ("F0187", "transmission", "isn't a DID"),
            ("F187,F189,F187", "transmission", "F187 is named twice"),
            (&many, "transmission", "22 DIDs in one request is too many"),
            ("F187", "boot", "has no module named \"boot\""),
        ] {
            let out = obdcracker(&[
                "--dry-run",
                "--profile",
                "a7",
                "read-dids",
                "--module",
                module,
                "--did",
                list,
            ]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{list:?}: {stderr}");
            assert!(stderr.contains(says), "{list:?}: {stderr}");
            assert!(out.stdout.is_empty(), "{list:?}");
        }
        // The most.
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            "a7",
            "read-dids",
            "--module",
            "transmission",
            "--did",
            &dids(21),
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // No --did, and no profile.
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            "a7",
            "read-dids",
            "--module",
            "engine",
        ]);
        assert_eq!(out.status.code(), Some(2));
        let out = obdcracker(&[
            "--dry-run",
            "read-dids",
            "--module",
            "engine",
            "--did",
            "F187",
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("needs a profile"));
    }

    #[test]
    fn the_segmenting_flag_is_for_elm_adapters_only() {
        let combos: [&[&str]; 6] = [
            &["--gsusb"],
            &["--socketcan", "can0"],
            &["--sim", "a7"],
            &["--dry-run"],
            &["--gsusb", "--listen-only"],
            &["--socketcan", "can0", "--bitrate", "500000"],
        ];
        for adapter in combos {
            let mut args = vec!["--elm-segmenting", "caf0"];
            args.extend(adapter);
            args.push("vin");
            let out = obdcracker(&args);
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("cannot be used with"),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        // Only the two methods.
        let out = obdcracker(&["--elm-segmenting", "caf1", "--tcp", "127.0.0.1:1", "vin"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("stpx"));
    }

    #[test]
    fn the_flag_doesnt_apply_to_commands_that_send_nothing_through_it() {
        // `adapter` sends no request, and `update` uses no adapter.
        let addr = wifi_adapter().to_string();
        let out = obdcracker(&["--tcp", &addr, "--elm-segmenting", "caf0", "adapter"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--elm-segmenting doesn't apply"));
        let out = obdcracker(&["--elm-segmenting", "caf0", "update"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--elm-segmenting"));
    }
}

// ---- --json ---------------------------------------------------------------------------------

mod json {
    use super::*;
    use serde_json::{Value, json};

    // The one document a command printed: stdout is a single line of JSON with the envelope.
    fn document(out: &Output, command: &str) -> Value {
        let stdout = String::from_utf8(out.stdout.clone()).unwrap();
        assert!(stdout.ends_with('\n'), "{stdout}");
        assert_eq!(stdout.lines().count(), 1, "{stdout}");
        let document: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(document["schema"], 3, "{stdout}");
        assert_eq!(document["command"], command, "{stdout}");
        assert_eq!(document["obdcracker"], env!("CARGO_PKG_VERSION"));
        assert_eq!(document.as_object().unwrap().len(), 4, "{stdout}");
        document["result"].clone()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn sim(name: &str, args: &[&str]) -> Output {
        let log = temp_log(name);
        let mut all = vec![
            "--sim",
            "a7",
            "--json",
            "--audit-log",
            log.to_str().unwrap(),
        ];
        all.extend(args);
        obdcracker(&all)
    }

    fn silent_adapter(name: &str, args: &[&str]) -> Output {
        let addr = wifi_adapter_answering(|_, _| Vec::new()).to_string();
        let log = temp_log(name);
        let mut all = vec![
            "--tcp",
            &addr,
            "--json",
            "--audit-log",
            log.to_str().unwrap(),
        ];
        all.extend(args);
        obdcracker(&all)
    }

    #[test]
    fn vin_lists_each_source_and_vin() {
        let out = sim("json-vin", &["vin"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            document(&out, "vin"),
            json!([{
                "source": "7E8",
                "vin": "WAU2MBFC6EN093415",
                "wmi": "WAU",
                "vds": "2MBFC",
                "check_digit": {"found": "6", "computed": "6", "status": "not-required"},
                "year_code": "E",
                "model_years": [1984, 2014],
                "plant": "N",
                "serial": "093415",
                "builtin_profiles": ["a7"]
            }])
        );
        assert_eq!(stderr(&out), "");
    }

    #[test]
    fn vin_says_whether_it_fits_the_given_profile() {
        let out = sim("json-vin-profile", &["--profile", "a7", "vin"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "vin");
        assert_eq!(result[0]["profile"], json!({"name": "a7", "fits": true}));
        // A North American VIN the A7 profile doesn't fit: still exit 0, the VIN was read.
        let addr =
            wifi_adapter_with_vins(|_| b"\x49\x02\x011M8GDM9AXKP042788".to_vec()).to_string();
        let out = obdcracker(&["--tcp", &addr, "--profile", "a7", "--json", "vin"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "vin");
        assert_eq!(result[0]["profile"], json!({"name": "a7", "fits": false}));
        assert_eq!(result[0]["builtin_profiles"], json!([]));
        assert_eq!(result[0]["model_years"], json!([1989, 2019]));
        assert_eq!(
            result[0]["check_digit"],
            json!({"found": "X", "computed": "X", "status": "valid"})
        );
    }

    #[test]
    fn vin_keeps_a_good_vin_and_reports_a_bad_one_on_stderr() {
        let addr = wifi_adapter_with_vins(|n| {
            if n == 0 {
                VIN.to_vec()
            } else {
                b"\x49\x02\x01WAUZZZ4G1EN00000!".to_vec()
            }
        })
        .to_string();
        let out = obdcracker(&["--tcp", &addr, "--json", "vin"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        let result = document(&out, "vin");
        assert_eq!(result.as_array().unwrap().len(), 1);
        assert_eq!(result[0]["source"], "7E8");
        assert_eq!(result[0]["vin"], "WAUZZZ4G1EN000000");
        assert!(
            stderr(&out).contains("7E9 reply is malformed"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn vin_with_only_refusals_prints_an_empty_list_and_fails() {
        let addr = wifi_adapter_with_vins(|_| vec![0x7F, 0x09, 0x31]).to_string();
        let out = obdcracker(&["--tcp", &addr, "--json", "vin"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(document(&out, "vin"), json!([]));
        assert!(
            stderr(&out).contains("7E8 service 0x09 refused"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn vin_with_no_answer_is_an_error_with_no_document() {
        let out = silent_adapter("json-vin-silent", &["vin"]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        assert!(stderr(&out).contains("no ECU answered"), "{}", stderr(&out));
    }

    #[test]
    fn fingerprint_has_every_calid_cvn_and_did() {
        let out = sim("json-fingerprint", &["fingerprint"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "fingerprint");
        let engine = &result["ecus"][0];
        assert_eq!(engine["source"], "7E8");
        assert_eq!(engine["calids"]["value"][0], "4G0401N 0016BVAB");
        // The padding slot is null and keeps its place beside its CVN.
        assert_eq!(engine["calids"]["value"][1], Value::Null);
        assert_eq!(engine["cvns"]["value"][0], "9BF7470D");
        assert_eq!(engine["cvns"]["value"][1], "00000000");
        let modules = result["modules"].as_array().unwrap();
        assert_eq!(modules[1]["name"], "transmission");
        assert_eq!(modules[1]["response_id"], "7E9");
        let dids = modules[1]["dids"].as_array().unwrap();
        assert!(dids.contains(&json!({"did": "F191", "value": {"Text": "0BK927156AM"}})));
        assert!(dids.contains(&json!(
            {"did": "F188", "error": {"Reply": {"Negative": {"sid": "22", "nrc": "31"}}}}
        )));
        assert_eq!(stderr(&out), "");
    }

    #[test]
    fn fingerprint_with_nothing_answering_prints_an_empty_document_and_fails() {
        let out = silent_adapter("json-fingerprint-silent", &["fingerprint"]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(document(&out, "fingerprint")["ecus"], json!([]));
        assert!(
            stderr(&out).contains("nothing answered"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn scan_has_what_the_text_scan_prints_and_the_notes_stay_on_stderr() {
        let out = sim("json-scan", &["scan"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "scan");
        let engine = &result["ecus"][0];
        assert_eq!(engine["source"], "7E8");
        let pids = engine["pids"]["value"].as_array().unwrap();
        assert!(pids.contains(&json!(
            {"pid": "05", "value": {"Quantity": {"value": 63.0, "unit": "Celsius"}}}
        )));
        assert!(pids.contains(&json!({"pid": "8F", "value": {"Raw": "03 00 FF FF 00 00 00"}})));
        assert_eq!(
            engine["supported_info"]["value"],
            json!(["02", "04", "06", "0A"])
        );
        assert_eq!(engine["ecu_name"]["value"], "ECM-EngineControl");
        assert_eq!(engine["stored_dtcs"]["value"], json!([]));
        let module = |name: &str| {
            result["modules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["name"] == name)
                .unwrap_or_else(|| panic!("{name} missing"))
                .clone()
        };
        let transmission = module("transmission");
        assert_eq!(transmission["response_id"], "7E9");
        assert!(transmission["dids"].as_array().unwrap().contains(&json!(
            {"did": "F191", "value": {"Text": "0BK927156AM"}}
        )));
        let gateway = module("gateway");
        let dids = gateway["dids"].as_array().unwrap();
        assert!(dids.contains(&json!(
            {"did": "F190", "error": {"Reply": {"Negative": {"sid": "22", "nrc": "31"}}}}
        )));
        assert!(dids.contains(&json!({"did": "F18B", "value": {"Bytes": "00 00 00"}})));
        assert_eq!(gateway["dtcs"], json!({"value": []}));
        assert_eq!(
            module("engine")["dtc_count"]["error"],
            json!({"Reply": {"Negative": {"sid": "19", "nrc": "12"}}})
        );
        // The line the text scan prints on stdout is a note here.
        assert!(stderr(&out).contains("gateway lists "), "{}", stderr(&out));
    }

    #[test]
    fn scan_with_discovery_and_tp20_writes_its_progress_to_stderr() {
        let out = sim(
            "json-scan-passes",
            &["scan", "--discover", "--discover-29bit", "--discover-tp20"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        // One line, so none of the pass lines got into stdout.
        document(&out, "scan");
        let err = stderr(&out);
        for note in [
            "discovery: ",
            "29-bit discovery: 0 of 256 request IDs answered",
            "TP2.0 discovery: ",
            "gateway lists ",
        ] {
            assert!(err.contains(note), "{note:?} missing from:\n{err}");
        }
    }

    #[test]
    fn scan_with_nothing_answering_prints_an_empty_document_and_fails() {
        let out = silent_adapter("json-scan-silent", &["scan"]);
        assert_eq!(out.status.code(), Some(1));
        let result = document(&out, "scan");
        assert_eq!(result["ecus"], json!([]));
        assert!(
            result["modules"]
                .as_array()
                .unwrap()
                .iter()
                .all(|m| m["answered"] == false)
        );
        assert!(
            stderr(&out).contains("nothing answered"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn sweep_lists_the_dids_found_with_their_bytes() {
        let out = sim(
            "json-sweep",
            &[
                "sweep",
                "--module",
                "head-up display",
                "--range",
                "F180-F18F",
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "sweep");
        assert_eq!(result["module"]["name"], "head-up display");
        assert_eq!(result["module"]["request_id"], "71B");
        assert_eq!(result["module"]["response_id"], "785");
        assert_eq!(result["first"], "F180");
        assert_eq!(result["last"], "F18F");
        let sweep = &result["sweep"];
        assert!(sweep["found"].as_array().unwrap().contains(&json!(
            {"did": "F187", "value": "34 47 38 39 31 39 36 30 34 4B 20"}
        )));
        assert_eq!(sweep["stop"], Value::Null);
        assert_eq!(sweep["out_of_step"], false);
        assert!(
            stderr(&out).contains("sweep: 16 reads of head-up display (71B)"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn a_sweep_stopped_by_the_voltage_guard_still_prints_what_it_found() {
        let out = sim(
            "json-sweep-voltage",
            &[
                "--sim-voltage-drop",
                "60:11.0",
                "sweep",
                "--module",
                "engine",
                "--range",
                "0600-0700",
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        let result = document(&out, "sweep");
        assert_eq!(
            result["sweep"]["stop"],
            json!({"at": "0664", "why": {"LowVoltage": {"after": 100, "millivolts": 11000}}})
        );
        assert!(stderr(&out).contains("to go on:"), "{}", stderr(&out));
    }

    #[test]
    fn read_dids_splits_the_reply() {
        let out = sim(
            "json-read-dids",
            &[
                "read-dids",
                "--module",
                "transmission",
                "--did",
                "F189,F191",
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "read-dids");
        assert_eq!(result["module"]["name"], "transmission");
        assert_eq!(result["dids"], json!(["F189", "F191"]));
        let split = result["read"]["value"]["split"].as_array().unwrap();
        assert_eq!(split.len(), 2, "{result}");
        assert_eq!(split[0]["did"], "F189");
        assert_eq!(result["read"]["value"]["left_out"], json!([]));
        assert_eq!(result["read"]["value"]["unsplit"], "");
    }

    #[test]
    fn read_dids_names_the_dids_the_reply_left_out() {
        let out = sim(
            "json-read-dids-left-out",
            &[
                "read-dids",
                "--module",
                "transmission",
                "--did",
                "F189,F1FF,F191",
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "read-dids");
        let split = result["read"]["value"]["split"].as_array().unwrap();
        assert_eq!(split.len(), 2, "{result}");
        assert_eq!(result["read"]["value"]["left_out"], json!(["F1FF"]));
        assert_eq!(result["read"]["value"]["unsplit"], "");
    }

    #[test]
    fn a_refused_read_is_the_document_too_and_still_fails() {
        let out = sim(
            "json-read-dids-refused",
            &["read-dids", "--module", "gateway", "--did", "F190"],
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(
            document(&out, "read-dids")["read"]["error"],
            json!({"Reply": {"Negative": {"sid": "22", "nrc": "31"}}})
        );
    }

    #[test]
    fn scan_has_each_dtcs_flags_and_with_dtc_detail_what_was_read_for_it() {
        let out = sim(
            "json-scan-dtc-detail",
            &["scan", "--discover", "--dtc-detail"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "scan");
        let modules = result["modules"].as_array().unwrap();
        let night_vision = modules
            .iter()
            .find(|module| module["name"] == "night vision")
            .unwrap();
        // The status says its flags by name too, for a reader that doesn't decode the bits.
        assert_eq!(
            night_vision["dtcs"],
            json!({"value": [{
                "dtc": "001017",
                "status": "09",
                "flags": ["failed", "confirmed"],
            }]})
        );
        let refused = json!({"error": {"Reply": {"Negative": {"sid": "19", "nrc": "12"}}}});
        // The bytes as sent: only the text output splits them.
        let records = "01 06 FE 02 3B 02 3C 84 00 00 68 98 0A 26 77 76 76 1B 79 75 7B 17";
        assert_eq!(
            night_vision["dtc_details"],
            json!([{
                "dtc": "001017",
                "detail": {
                    "snapshots": refused,
                    "extended_data": {"value": {"status": "09", "records": records}},
                    "out_of_step": false,
                },
            }])
        );
        // A module that lists no DTC has an empty list, and one asked for no detail has none.
        let engine = modules.iter().find(|m| m["name"] == "engine").unwrap();
        assert_eq!(engine["dtc_details"], json!([]));
        let out = sim("json-scan-no-dtc-detail", &["scan"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "scan");
        assert!(
            result["modules"]
                .as_array()
                .unwrap()
                .iter()
                .all(|module| module["dtc_details"] == Value::Null)
        );
    }

    #[test]
    fn dtc_has_both_reads() {
        let out = sim(
            "json-dtc",
            &["dtc", "--module", "gateway", "--code", "0016A0"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "dtc");
        assert_eq!(result["module"]["name"], "gateway");
        assert_eq!(result["dtc"], "0016A0");
        assert_eq!(result["record"], "FF");
        let refused = json!({"error": {"Reply": {"Negative": {"sid": "19", "nrc": "13"}}}});
        assert_eq!(result["detail"]["snapshots"], refused);
        let none = json!({"value": {"status": "01", "records": ""}});
        assert_eq!(result["detail"]["extended_data"], none);
        assert_eq!(result["detail"]["out_of_step"], false);
    }

    #[test]
    fn adapter_prints_its_info_and_the_wifi_warning_stays_on_stderr() {
        let addr = wifi_adapter().to_string();
        let log = temp_log("json-adapter");
        let out = obdcracker(&[
            "--tcp",
            &addr,
            "--json",
            "--audit-log",
            log.to_str().unwrap(),
            "adapter",
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "adapter");
        assert_eq!(result["adapter"]["id"], fake_elm::BANNER);
        assert_eq!(result["adapter"]["stn"], Value::Null);
        assert_eq!(result["adapter"]["voltage"], "12.6V");
        assert_eq!(result["link"], "tcp");
        assert!(
            stderr(&out).contains("warning: a Wi-Fi adapter"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn ports_lists_the_serial_ports() {
        let out = obdcracker(&["--json", "ports"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let result = document(&out, "ports");
        assert!(
            result["ports"]
                .as_array()
                .unwrap()
                .iter()
                .all(Value::is_string)
        );
    }

    #[test]
    fn a_low_battery_warning_goes_to_stderr_and_the_document_is_still_alone() {
        let out = sim("json-low-battery", &["--sim-voltage", "11.5", "vin"]);
        assert!(out.status.success(), "{}", stderr(&out));
        document(&out, "vin");
        assert!(
            stderr(&out).contains("warning: the supply voltage is"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn an_error_prints_text_on_stderr_and_no_document() {
        let cases: [&[&str]; 4] = [
            &["--json", "vin"],
            &[
                "--sim",
                "a7",
                "--json",
                "sweep",
                "--module",
                "nope",
                "--range",
                "0600-0601",
            ],
            &[
                "--sim", "a7", "--json", "dtc", "--module", "nope", "--code", "0016A0",
            ],
            &[
                "--sim",
                "a7",
                "--json",
                "read-dids",
                "--module",
                "transmission",
                "--did",
                "F189,F189",
            ],
        ];
        for args in cases {
            let out = obdcracker(args);
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{args:?}");
            assert!(!stderr(&out).is_empty(), "{args:?}");
        }
    }

    #[test]
    fn json_is_refused_with_a_dry_run_and_with_update() {
        let log = temp_log("json-refused");
        let cases: [&[&str]; 5] = [
            &["--json", "--dry-run", "vin"],
            &["--json", "--dry-run", "scan"],
            &["--json", "--dry-run", "update"],
            &["--json", "update"],
            &["--json", "update", "--main"],
        ];
        for args in cases {
            let mut all = vec!["--audit-log", log.to_str().unwrap()];
            all.extend(args);
            let out = obdcracker(&all);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
            assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{args:?}");
            assert!(
                stderr(&out).contains("--json"),
                "{args:?}: {}",
                stderr(&out)
            );
        }
        assert!(!log.exists());
    }

    #[test]
    fn without_the_flag_the_text_is_unchanged() {
        let out = obdcracker(&["--sim", "a7", "vin"]);
        assert_eq!(vin_headlines(&out.stdout), "7E8 WAU2MBFC6EN093415\n");
        assert!(!String::from_utf8_lossy(&out.stdout).starts_with('{'));
    }
}

// `vin` decodes the VIN, and a command that reads the car checks it against `--profile` first.
mod vin_check {
    use super::*;

    const A7_TEXT: &str = "7E8 WAU2MBFC6EN093415\n\
         \x20   manufacturer code: WAU\n\
         \x20   descriptor section: 2MBFC\n\
         \x20   check digit: 6 (correct; not required outside North America)\n\
         \x20   model year: E = 1984 or 2014\n\
         \x20   plant code: N\n\
         \x20   serial: 093415\n\
         \x20   matches profile: a7\n";

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    // A fake ELM327 whose engine and transmission (7E8 and 7E9) answer `09 02` with `vins`, one
    // each, or stay silent for a `None`.
    fn car_with_vins(vins: [Option<&'static [u8]>; 2]) -> SocketAddr {
        wifi_adapter_answering(move |header, request| match (header, request) {
            (0x7DF, [0x01, 0x00]) => (0x7E8..=0x7E9)
                .map(|id| (id, vec![0x41, 0x00, 0x00, 0x00, 0x00, 0x00]))
                .collect(),
            (0x7E0..=0x7E1, [0x09, 0x02]) => vins[usize::try_from(header - 0x7E0).unwrap()]
                .map(|vin| {
                    let mut reply = vec![0x49, 0x02, 0x01];
                    reply.extend(vin);
                    vec![(header + 8, reply)]
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        })
    }

    const TOYOTA: &[u8] = b"4T1BF1FK5EU123456";

    // The payloads of every request in the audit log, in order.
    fn sent(log: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .filter(|line| line.contains(r#""dir":"tx""#))
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                v["payload"].as_str().unwrap().to_owned()
            })
            .collect()
    }

    fn with_car(
        addr: SocketAddr,
        log: &std::path::Path,
        flags: &[&str],
        command: &[&str],
    ) -> Output {
        let addr = addr.to_string();
        let mut args = vec!["--tcp", &addr, "--audit-log", log.to_str().unwrap()];
        args.extend(flags);
        args.extend(command);
        obdcracker(&args)
    }

    // Each command that reads the car, with a module the A7 profile lists.
    fn reading_commands() -> Vec<Vec<&'static str>> {
        vec![
            vec!["fingerprint"],
            vec!["scan"],
            vec!["sweep", "--module", "engine", "--range", "0600-0601"],
            vec!["read-dids", "--module", "engine", "--did", "F190"],
            vec!["dtc", "--module", "engine", "--code", "0016A0"],
            vec!["live", "--pid", "0C", "--duration", "1s"],
        ]
    }

    #[test]
    fn vin_prints_the_decoded_fields_and_the_profile_that_fits() {
        let out = obdcracker(&["--sim", "a7", "vin"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(String::from_utf8_lossy(&out.stdout), A7_TEXT);
    }

    #[test]
    fn vin_shows_a_wrong_check_digit_and_a_vin_no_profile_fits() {
        // A synthetic Audi VIN with a wrong check digit (1, not 9), and a North American one.
        let (out, _) = vin_over_tcp(|_| VIN.to_vec());
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("    check digit: 1 (the rest of the VIN gives 9; not required outside North America)\n"),
            "{text}"
        );
        let addr = car_with_vins([Some(b"1M8GDM9AXKP042788"), None]).to_string();
        let out = obdcracker(&["--tcp", &addr, "--profile", "a7", "vin"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            text,
            "7E8 1M8GDM9AXKP042788\n\
             \x20   manufacturer code: 1M8\n\
             \x20   descriptor section: GDM9A\n\
             \x20   check digit: X (correct)\n\
             \x20   model year: K = 1989 or 2019\n\
             \x20   plant code: P\n\
             \x20   serial: 042788\n\
             \x20   no builtin profile matches\n\
             \x20   does not fit --profile a7\n"
        );
    }

    #[test]
    fn vin_with_a_profile_reads_the_vin_once() {
        let log = temp_log("vin-profile-once");
        let out = with_car(
            car_with_vins([Some(TOYOTA), None]),
            &log,
            &["--profile", "a7"],
            &["vin"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        // The `vin` command is the reading: no check of its own before it. `01 00` names the two
        // ECUs, and each is asked once.
        assert_eq!(sent(&log), ["01 00", "09 02", "09 02"]);
    }

    #[test]
    fn a_car_the_profile_fits_goes_on() {
        let log = temp_log("vin-check-match");
        let out = with_car(
            car_with_vins([Some(A7_VIN), None]),
            &log,
            &["--profile", "a7"],
            &["fingerprint"],
        );
        assert!(!stderr(&out).contains("refused"), "{}", stderr(&out));
        let sent = sent(&log);
        // The check first (`01 00`, then `09 02` to each of the two ECUs), then the fingerprint's
        // own reads.
        assert_eq!(sent[..4], ["01 00", "09 02", "09 02", "01 00"]);
        assert!(sent.contains(&"09 04".to_owned()), "{sent:?}");
        assert_eq!(sent.iter().filter(|p| *p == "09 02").count(), 2, "{sent:?}");
    }

    #[test]
    fn every_command_that_reads_the_car_stops_on_another_cars_vin() {
        for command in reading_commands() {
            let log = temp_log("vin-check-mismatch");
            let out = with_car(
                car_with_vins([Some(TOYOTA), None]),
                &log,
                &["--profile", "a7"],
                &command,
            );
            assert_eq!(out.status.code(), Some(1), "{command:?}: {}", stderr(&out));
            let stderr = stderr(&out);
            assert!(
                stderr.contains("refused: the car's VIN is 4T1BF1FK5EU123456")
                    && stderr.contains("a7 profile (2014 Audi A7 3.0 TDI (C7))")
                    && stderr.contains("--ignore-vin-mismatch"),
                "{command:?}: {stderr}"
            );
            assert!(out.stdout.is_empty(), "{command:?}");
            // Only the VIN check reached the car.
            assert_eq!(sent(&log), ["01 00", "09 02", "09 02"], "{command:?}");
        }
    }

    #[test]
    fn an_unknown_vin_stops_a_command_like_a_mismatch() {
        // Nothing answers, or the only answer is a refusal or malformed.
        let silent = car_with_vins([None, None]);
        let refused = wifi_adapter_answering(|header, request| match (header, request) {
            (0x7DF, [0x01, 0x00]) => vec![(0x7E8, vec![0x41, 0x00, 0, 0, 0, 0])],
            (0x7E0, [0x09, 0x02]) => vec![(0x7E8, vec![0x7F, 0x09, 0x31])],
            _ => Vec::new(),
        });
        let malformed = car_with_vins([Some(b"WAU2MBFC6EN09341!"), None]);
        for (what, addr) in [
            ("silent", silent),
            ("refused", refused),
            ("malformed", malformed),
        ] {
            let log = temp_log("vin-check-unknown");
            let out = with_car(addr, &log, &["--profile", "a7"], &["fingerprint"]);
            assert_eq!(out.status.code(), Some(1), "{what}: {}", stderr(&out));
            assert!(
                stderr(&out).contains("refused: no ECU gave the car's VIN"),
                "{what}: {}",
                stderr(&out)
            );
            assert!(!sent(&log).contains(&"09 04".to_owned()), "{what}");
        }
    }

    #[test]
    fn ecus_with_different_vins_stop_a_command_even_when_both_fit() {
        let log = temp_log("vin-check-conflict");
        let out = with_car(
            car_with_vins([Some(A7_VIN), Some(b"WAU2MBFC6EN093416")]),
            &log,
            &["--profile", "a7"],
            &["fingerprint"],
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(
            stderr(&out).contains(
                "refused: ECUs gave different VINs (WAU2MBFC6EN093415, WAU2MBFC6EN093416)"
            ),
            "{}",
            stderr(&out)
        );
        assert!(!sent(&log).contains(&"09 04".to_owned()));
    }

    #[test]
    fn two_ecus_with_one_vin_go_on() {
        let log = temp_log("vin-check-same");
        let out = with_car(
            car_with_vins([Some(A7_VIN), Some(A7_VIN)]),
            &log,
            &["--profile", "a7"],
            &["fingerprint"],
        );
        assert!(!stderr(&out).contains("refused"), "{}", stderr(&out));
        assert!(sent(&log).contains(&"09 04".to_owned()));
    }

    #[test]
    fn ignoring_the_vin_check_turns_each_stop_into_a_warning() {
        let silent = car_with_vins([None, None]);
        let conflict = car_with_vins([Some(A7_VIN), Some(b"WAU2MBFC6EN093416")]);
        let mismatch = car_with_vins([Some(TOYOTA), None]);
        for (what, addr, says) in [
            ("silent", silent, "no ECU gave the car's VIN"),
            ("conflict", conflict, "ECUs gave different VINs"),
            ("mismatch", mismatch, "the car's VIN is 4T1BF1FK5EU123456"),
        ] {
            let log = temp_log("vin-check-ignored");
            let out = with_car(
                addr,
                &log,
                &["--profile", "a7", "--ignore-vin-mismatch"],
                &["fingerprint"],
            );
            let stderr = stderr(&out);
            assert!(
                stderr.contains(&format!("warning: {says}"))
                    && stderr.contains("going on because of --ignore-vin-mismatch"),
                "{what}: {stderr}"
            );
            assert!(!stderr.contains("refused"), "{what}: {stderr}");
            assert!(sent(&log).contains(&"09 04".to_owned()), "{what}");
        }
    }

    #[test]
    fn the_flag_needs_a_profile() {
        let out = obdcracker(&["--sim", "a7", "--ignore-vin-mismatch", "fingerprint"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr(&out).contains("--profile"), "{}", stderr(&out));
    }

    #[test]
    fn without_a_profile_nothing_extra_is_sent() {
        let log = temp_log("vin-check-none");
        let out = with_car(
            car_with_vins([Some(TOYOTA), None]),
            &log,
            &[],
            &["fingerprint"],
        );
        assert!(!stderr(&out).contains("VIN"), "{}", stderr(&out));
        assert!(!sent(&log).contains(&"09 02".to_owned()));
        // The simulated car has the profile it is simulating, not a --profile to check.
        let log = temp_log("vin-check-sim");
        obdcracker(&[
            "--sim",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "fingerprint",
        ]);
        assert!(!sent(&log).contains(&"09 02".to_owned()));
    }

    #[test]
    fn the_simulated_a7_passes_its_own_profile_with_one_request() {
        let log = temp_log("vin-check-sim-a7");
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--profile",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "fingerprint",
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
        let sent = sent(&log);
        assert_eq!(sent[0], "09 02");
        assert_eq!(sent.iter().filter(|p| *p == "09 02").count(), 1, "{sent:?}");
    }

    #[test]
    fn a_bad_argument_is_refused_before_the_vin_is_read() {
        for command in [
            vec!["dtc", "--module", "nobody", "--code", "0016A0"],
            vec!["sweep", "--module", "nobody", "--range", "0600-0601"],
            vec!["read-dids", "--module", "nobody", "--did", "F190"],
            vec!["scan", "--patient-ids", "71D"],
            vec!["scan", "--discover", "--patient-ids", "7E0"],
            vec!["scan", "--discover", "--patient-ids", "71D,71D"],
        ] {
            let log = temp_log("vin-check-bad-args");
            let out = with_car(
                car_with_vins([Some(TOYOTA), None]),
                &log,
                &["--profile", "a7"],
                &command,
            );
            assert_eq!(out.status.code(), Some(2), "{command:?}: {}", stderr(&out));
            assert!(
                !log.exists() || sent(&log).is_empty(),
                "{command:?}: {:?}",
                sent(&log)
            );
        }
    }

    #[test]
    fn a_dry_run_plans_the_vin_request_and_never_stops() {
        for command in reading_commands() {
            let mut args = vec!["--dry-run", "--profile", "a7"];
            args.extend(&command);
            let out = obdcracker(&args);
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "{command:?}: {stdout}{}",
                stderr(&out)
            );
            assert!(
                stdout.starts_with(
                    "7DF 02 09 02\ndry run: the car's VIN wasn't compared with the a7 profile\n"
                ),
                "{command:?}: {stdout}"
            );
            assert!(!stderr(&out).contains("refused"), "{command:?}");
        }
        // Without a profile there is nothing to plan.
        let out = obdcracker(&["--dry-run", "fingerprint"]);
        assert!(!String::from_utf8_lossy(&out.stdout).contains("09 02"));
    }
}

// ---- live -----------------------------------------------------------------------------------

mod live {
    use super::*;
    use fake_elm::Module;

    fn temp_csv(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("obdcracker-{}-{name}.csv", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    // `live` on the simulated A7 with the audit log and, if `csv` is given, the CSV file, then
    // `args`.
    fn sim(name: &str, csv: Option<&PathBuf>, args: &[&str]) -> (Output, PathBuf) {
        sim_with(name, csv, &[], args)
    }

    // The same with `flags`, which go before the command.
    fn sim_with(
        name: &str,
        csv: Option<&PathBuf>,
        flags: &[&str],
        args: &[&str],
    ) -> (Output, PathBuf) {
        let log = temp_log(name);
        let mut all = vec!["--sim", "a7", "--audit-log", log.to_str().unwrap()];
        all.extend(flags);
        all.push("live");
        all.extend(args);
        if let Some(csv) = csv {
            all.extend(["--csv", csv.to_str().unwrap()]);
        }
        (obdcracker(&all), log)
    }

    // Three polls: at 0, 100 and 200 ms, the next due at 300, past the end. It would take a
    // stall of 150 ms in the right place to lose one.
    const THREE: [&str; 4] = ["--interval", "100ms", "--duration", "250ms"];

    const BOTH_ECUS: &str = "7E8 0C 0 rpm | 7E8 0D 0 km/h | 7E8 05 63 °C | 7E9 0C 0 rpm | \
                             7E9 0D 0 km/h | 7E9 05 63 °C";

    // The milliseconds and the rest of each line, `250 ms | 7E8 0C 0 rpm | ...`.
    fn samples(out: &Output) -> Vec<(u64, String)> {
        stdout(out)
            .lines()
            .map(|line| {
                let (elapsed, rest) = line.split_once(" ms | ").unwrap();
                (elapsed.parse().unwrap(), rest.to_owned())
            })
            .collect()
    }

    #[test]
    fn polls_the_pids_on_the_simulated_car_and_writes_a_line_and_csv_rows_a_sample() {
        let csv = temp_csv("live-pids");
        let mut args = vec!["--pid", "0C,0D,05,0B"];
        args.extend(THREE);
        let (out, log) = sim("live-pids", Some(&csv), &args);
        assert!(out.status.success(), "{}", stderr(&out));
        let found = samples(&out);
        assert_eq!(found.len(), 3, "{}", stdout(&out));
        for (_, values) in &found {
            assert_eq!(values, BOTH_ECUS);
        }
        // Each poll starts an interval after the one before it.
        let times: Vec<u64> = found.iter().map(|(ms, _)| *ms).collect();
        assert!(times[0] < 50, "{times:?}");
        for (index, ms) in times.iter().enumerate() {
            let due = index as u64 * 100;
            assert!((due..due + 50).contains(ms), "{times:?}");
        }
        // The A7 has no intake manifold pressure: said once, not polled and not shown.
        let err = stderr(&out);
        assert_eq!(
            err.matches("note: no ECU lists PID 0B: it is not polled\n")
                .count(),
            1,
            "{err}"
        );
        assert!(err.contains("done: 3 samples"), "{err}");
        let sent: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .filter(|line| line.contains(r#""dir":"tx""#))
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                v["payload"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_eq!(sent.iter().filter(|p| *p == "01 0C 0D 05").count(), 3);
        assert!(sent.iter().all(|p| !p.contains("0B")), "{sent:?}");
        // The CSV has the header and one row for each value, the elapsed time of its sample
        // first.
        let text = std::fs::read_to_string(&csv).unwrap();
        let mut rows = text.lines();
        assert_eq!(rows.next(), Some("elapsed_ms,ecu,pid_or_did,value,unit"));
        let rows: Vec<&str> = rows.collect();
        assert_eq!(rows.len(), 18, "{text}");
        for (index, chunk) in rows.chunks(6).enumerate() {
            let ms = times[index];
            let want = [
                format!("{ms},\"7E8\",\"0C\",0,\"rpm\""),
                format!("{ms},\"7E8\",\"0D\",0,\"km/h\""),
                format!("{ms},\"7E8\",\"05\",63,\"°C\""),
                format!("{ms},\"7E9\",\"0C\",0,\"rpm\""),
                format!("{ms},\"7E9\",\"0D\",0,\"km/h\""),
                format!("{ms},\"7E9\",\"05\",63,\"°C\""),
            ];
            assert_eq!(chunk, want);
        }
    }

    #[test]
    fn polls_dids_with_the_profiles_lengths_and_shows_text_as_text() {
        let csv = temp_csv("live-dids");
        let mut args = vec![
            "--pid",
            "0C",
            "--did",
            "transmission:F187,transmission:F189,engine:F190,transmission:F18B",
        ];
        args.extend(THREE);
        let (out, _) = sim("live-dids", Some(&csv), &args);
        assert!(out.status.success(), "{}", stderr(&out));
        let found = samples(&out);
        assert_eq!(found.len(), 3, "{}", stdout(&out));
        // The module of the first `--did` is read first, each module's DIDs in the order given.
        // F18B isn't in the simulated car, which leaves it out of the reply.
        let want = "7E8 0C 0 rpm | 7E9 0C 0 rpm | 7E9 transmission F187 \"4G0927158Q\" | \
                    7E9 transmission F189 \"1008\" | 7E9 transmission F18B (not in the reply) | \
                    7E8 engine F190 \"WAU2MBFC6EN093415\"";
        for (_, values) in &found {
            assert_eq!(values, want);
        }
        let text = std::fs::read_to_string(&csv).unwrap();
        let rows: Vec<&str> = text.lines().skip(1).collect();
        // Two PIDs and three DIDs: nothing for the DID that wasn't there.
        assert_eq!(rows.len(), 15, "{text}");
        let ms = found[0].0;
        assert_eq!(
            rows[2],
            format!("{ms},\"7E9\",\"F187\",\"\"\"4G0927158Q\"\"\",\"\"")
        );
        assert_eq!(
            rows[3],
            format!("{ms},\"7E9\",\"F189\",\"\"\"1008\"\"\",\"\"")
        );
        assert_eq!(
            rows[4],
            format!("{ms},\"7E8\",\"F190\",\"\"\"WAU2MBFC6EN093415\"\"\",\"\"")
        );
    }

    #[test]
    fn a_run_with_no_end_is_long_and_is_refused_on_a_low_battery() {
        // No --duration, or one over 5 minutes, runs long enough to flatten a battery.
        for duration in [None, Some("301s"), Some("1h")] {
            let mut args = vec!["--pid", "0C"];
            args.extend(duration.iter().flat_map(|d| ["--duration", d]));
            let (out, log) = sim_with("live-low-refused", None, &["--sim-voltage", "11.5"], &args);
            assert_eq!(out.status.code(), Some(1), "{duration:?}: {}", stderr(&out));
            let err = stderr(&out);
            assert!(
                err.contains("refused: the supply voltage is 11.5 V")
                    && err.contains("a live run with no --duration or over 5 minutes")
                    && err.contains("--force-low-voltage"),
                "{err}"
            );
            assert_eq!(stdout(&out), "");
            let audit = std::fs::read_to_string(&log).unwrap();
            assert!(!audit.contains(r#""dir":"tx""#), "{audit}");
        }
        // A short one only gets the warning.
        let (out, _) = sim_with(
            "live-low-short",
            None,
            &["--sim-voltage", "11.5"],
            &["--pid", "0C", "--duration", "300s", "--interval", "1h"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("this command is short, so it goes on"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn a_long_run_stops_when_the_battery_drops_and_keeps_its_rows() {
        let csv = temp_csv("live-drop");
        // The battery drops after 20 requests, which the run's first polls have sent by the time
        // it looks again, after 50 polls.
        let (out, log) = sim_with(
            "live-drop",
            Some(&csv),
            &["--sim-voltage-drop", "20:11.0"],
            &["--pid", "0C", "--interval", "50ms"],
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        let err = stderr(&out);
        assert!(
            err.contains("stopped: the supply voltage fell to 11 V, below 11.8 V")
                && err.contains("--force-low-voltage"),
            "{err}"
        );
        let polls = stdout(&out).lines().count();
        assert_eq!(polls, 50, "{}", stdout(&out));
        let text = std::fs::read_to_string(&csv).unwrap();
        assert_eq!(text.lines().count(), 1 + 2 * polls, "{text}");
        // Read at the start and once more, which the log shows.
        let audit = std::fs::read_to_string(&log).unwrap();
        assert_eq!(audit.matches(r#""dir":"voltage""#).count(), 2, "{audit}");
    }

    #[test]
    fn a_forced_run_goes_on_whatever_the_battery_does() {
        use std::process::Stdio;
        use std::time::Instant;
        let csv = temp_csv("live-forced");
        let log = temp_log("live-forced");
        let mut child = Command::new(env!("CARGO_BIN_EXE_obdcracker"))
            .env("OBDCRACKER_TEST_PORTS", "")
            .args(["--sim", "a7", "--audit-log", log.to_str().unwrap()])
            .args(["--force-low-voltage", "--sim-voltage-drop", "20:11.0"])
            .args(["live", "--pid", "0C", "--interval", "50ms"])
            .args(["--csv", csv.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Past the 50th poll, where an unforced run would have stopped.
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::fs::read_to_string(&csv).map_or(0, |text| text.lines().count()) < 1 + 2 * 60 {
            assert!(Instant::now() < deadline, "stopped early");
            std::thread::sleep(Duration::from_millis(50));
        }
        let still_running = child.try_wait().unwrap().is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(still_running);
    }

    #[test]
    fn a_poll_of_only_dids_sends_no_bitmap_request() {
        let mut args = vec!["--did", "transmission:F187"];
        args.extend(THREE);
        let (out, log) = sim("live-only-dids", None, &args);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(samples(&out).len(), 3);
        let audit = std::fs::read_to_string(&log).unwrap();
        assert!(!audit.contains(r#""payload":"01 00""#), "{audit}");
        assert_eq!(audit.matches(r#""payload":"22 F1 87""#).count(), 3);
    }

    #[test]
    fn nothing_listed_by_any_ecu_is_nothing_to_poll() {
        let (out, _) = sim("live-nothing", None, &["--pid", "0B"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("no ECU lists any of the PIDs 0B, so there is nothing to poll")
        );
        assert_eq!(stdout(&out), "");
    }

    #[test]
    fn the_audit_log_grows_about_270_bytes_a_poll_of_two_ecus() {
        let mut args = vec!["--pid", "0C,0D,05,0B"];
        args.extend(THREE);
        let (out, log) = sim("live-audit-size", None, &args);
        assert!(out.status.success(), "{}", stderr(&out));
        let polls = samples(&out).len();
        assert!(polls >= 2, "{polls}");
        // From the first PID request on, each poll is that request and a reply from each ECU.
        let audit = std::fs::read_to_string(&log).unwrap();
        let first = audit.find(r#""payload":"01 0C 0D 05""#).unwrap();
        let line_start = audit[..first].rfind('\n').map_or(0, |at| at + 1);
        let per_poll = (audit.len() - line_start) / polls;
        assert!((250..=300).contains(&per_poll), "{per_poll} bytes a poll");
        // At 4 Hz, 3600 s an hour.
        assert!(per_poll * 4 * 3600 < 4_500_000);
    }

    #[test]
    fn the_csv_is_appended_to_and_its_header_written_once() {
        let csv = temp_csv("live-append");
        for _ in 0..2 {
            let (out, _) = sim(
                "live-append",
                Some(&csv),
                &["--pid", "0C", "--interval", "50ms", "--duration", "10ms"],
            );
            assert!(out.status.success(), "{}", stderr(&out));
        }
        let text = std::fs::read_to_string(&csv).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // One poll of two ECUs, twice.
        assert_eq!(lines.len(), 5, "{text}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| **l == "elapsed_ms,ecu,pid_or_did,value,unit")
                .count(),
            1
        );
        // A file that stopped mid-row gets its row ended first.
        std::fs::write(
            &csv,
            "elapsed_ms,ecu,pid_or_did,value,unit\n0,\"7E8\",\"0C\"",
        )
        .unwrap();
        let (out, _) = sim(
            "live-append",
            Some(&csv),
            &["--pid", "0C", "--interval", "50ms", "--duration", "10ms"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let text = std::fs::read_to_string(&csv).unwrap();
        assert_eq!(text.lines().count(), 4, "{text}");
        assert!(text.contains("\"0C\"\n"));
    }

    #[test]
    fn a_file_that_isnt_a_live_csv_is_refused_and_left_alone() {
        let csv = temp_csv("live-foreign");
        std::fs::write(&csv, "a,b,c\n1,2,3\n").unwrap();
        let (out, _) = sim("live-foreign", Some(&csv), &["--pid", "0C"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("isn't a live CSV"),
            "{}",
            stderr(&out)
        );
        assert_eq!(std::fs::read_to_string(&csv).unwrap(), "a,b,c\n1,2,3\n");
        assert_eq!(stdout(&out), "");
        // And one that can't be opened.
        let missing = std::env::temp_dir()
            .join("obdcracker-no-such-directory")
            .join("live.csv");
        let (out, _) = sim("live-foreign", Some(&missing), &["--pid", "0C"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(stderr(&out).contains("can't open"), "{}", stderr(&out));
    }

    #[test]
    fn what_a_ctrl_c_leaves_in_the_csv_is_whole_samples() {
        use std::process::Stdio;
        use std::time::Instant;
        let csv = temp_csv("live-kill");
        let log = temp_log("live-kill");
        let mut child = Command::new(env!("CARGO_BIN_EXE_obdcracker"))
            .env("OBDCRACKER_TEST_PORTS", "")
            .args(["--sim", "a7", "--audit-log", log.to_str().unwrap()])
            .args(["live", "--pid", "0C", "--interval", "50ms"])
            .args(["--csv", csv.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Header, then two rows a sample.
        let deadline = Instant::now() + Duration::from_secs(20);
        while std::fs::read_to_string(&csv).map_or(0, |text| text.lines().count()) < 7 {
            assert!(Instant::now() < deadline, "no samples in 20 s");
            std::thread::sleep(Duration::from_millis(20));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let text = std::fs::read_to_string(&csv).unwrap();
        assert!(text.ends_with('\n'), "{text:?}");
        let rows: Vec<&str> = text.lines().skip(1).collect();
        assert_eq!(rows.len() % 2, 0, "{text}");
        assert!(rows.iter().all(|row| row.split(',').count() == 5), "{text}");
    }

    #[test]
    fn a_dry_run_shows_one_poll_and_the_pid_requests() {
        let log = temp_log("live-dry");
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            "a7",
            "--audit-log",
            log.to_str().unwrap(),
            "live",
            "--pid",
            "0C,0D,05,0B,0F,10,11",
            "--did",
            "transmission:F187,transmission:F189",
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
        let text = stdout(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[..6],
            [
                "7DF 02 09 02",
                "dry run: the car's VIN wasn't compared with the a7 profile",
                "7DF 02 01 00",
                "7E1 05 22 F1 87 F1 89",
                // Known PIDs six to a request, in the order given: the broadcast is 7 bytes.
                "7DF 07 01 0C 0D 05 0B 0F 10",
                "7DF 02 01 11",
            ]
        );
        assert!(lines[6].starts_with("dry run: nothing was sent"), "{text}");
        assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    }

    #[test]
    fn a_dry_run_takes_no_csv_file_and_leaves_none() {
        let csv = temp_csv("live-dry-csv");
        let log = temp_log("live-dry-csv");
        let out = obdcracker(&[
            "--dry-run",
            "--audit-log",
            log.to_str().unwrap(),
            "live",
            "--pid",
            "0C",
            "--csv",
            csv.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr(&out).contains("--csv"), "{}", stderr(&out));
        assert!(!csv.exists());
    }

    #[test]
    fn json_is_refused() {
        let out = obdcracker(&["--sim", "a7", "--json", "live", "--pid", "0C"]);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(stdout(&out), "");
        assert!(stderr(&out).contains("--json"), "{}", stderr(&out));
    }

    #[test]
    fn bad_arguments_are_refused_before_anything_is_sent() {
        let cases: [(&[&str], &str); 17] = [
            (&[], "required arguments"),
            (&["--interval", "100ms"], "required arguments"),
            (&["--pid", ""], "isn't a PID"),
            (&["--pid", "0C,"], "isn't a PID"),
            (&["--pid", "C"], "isn't a PID"),
            (&["--pid", "+C"], "isn't a PID"),
            (&["--pid", "0G"], "isn't a PID"),
            (&["--pid", "0C,0c"], "PID 0C is named twice"),
            (&["--pid", "00"], "PID 00 is a supported-PID bitmap"),
            (&["--pid", "0C", "--interval", "49ms"], "below 50 ms"),
            (&["--pid", "0C", "--interval", "2h"], "over 3600 s"),
            (&["--pid", "0C", "--interval", "250"], "isn't a time"),
            (&["--pid", "0C", "--duration", "0s"], "no time"),
            (&["--pid", "0C", "--duration", "1.5s"], "isn't a time"),
            (&["--did", "F187"], "isn't MODULE:DID"),
            (&["--did", "engine:F18"], "isn't a DID"),
            (&["--did", "engine:F187,engine:F187"], "named twice"),
        ];
        for (args, want) in cases {
            let log = temp_log("live-bad");
            let mut all = vec!["--sim", "a7", "--audit-log", log.to_str().unwrap(), "live"];
            all.extend(args);
            let out = obdcracker(&all);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
            assert!(stderr(&out).contains(want), "{args:?}: {}", stderr(&out));
            assert_eq!(stdout(&out), "", "{args:?}");
            // Nothing but the battery check, which the audit log has before anything else.
            let audit = std::fs::read_to_string(&log).unwrap_or_default();
            assert!(!audit.contains(r#""dir":"tx""#), "{args:?}: {audit}");
        }
    }

    #[test]
    fn dids_need_a_profile_that_lists_the_module() {
        let log = temp_log("live-no-profile");
        let out = obdcracker(&[
            "--dry-run",
            "--audit-log",
            log.to_str().unwrap(),
            "live",
            "--did",
            "transmission:F187",
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert!(
            stderr(&out).contains("live needs a profile that lists the module"),
            "{}",
            stderr(&out)
        );
        let (out, _) = sim("live-no-module", None, &["--did", "nope:F187"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(
            stderr(&out).contains("has no module named \"nope\""),
            "{}",
            stderr(&out)
        );
        // 22 DIDs are too many for one request.
        let many: Vec<String> = (0..22).map(|n| format!("engine:F1{n:02X}")).collect();
        let (out, _) = sim("live-many", None, &["--did", &many.join(",")]);
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr(&out).contains("too many"), "{}", stderr(&out));
    }

    // ---- over a plain ELM327 ----------------------------------------------------------------

    const KNOWN: &str = "F187,F189,F190,F191";
    const FOUR: [u8; 9] = [0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x90, 0xF1, 0x91];

    fn four_dids_reply() -> Vec<u8> {
        let mut reply = vec![0x62];
        for (did, len) in [(0xF187u16, 11), (0xF189, 4), (0xF190, 17), (0xF191, 11)] {
            reply.extend(did.to_be_bytes());
            reply.extend(vec![0x41; len]);
        }
        reply
    }

    // A transmission at 7E1/7E9 that answers `22 F187` (what the first poll's warm-up sends) with
    // `warm_up` (nothing if empty) and `FOUR` with the four DIDs' data; an engine that gives the
    // A7's VIN to the check against `--profile`.
    fn transmission(warm_up: Vec<u8>) -> SocketAddr {
        wifi_elm(
            FakeElm::new(Box::new(move |header, request| match (header, request) {
                (0x7E1, [0x22, 0xF1, 0x87]) if !warm_up.is_empty() => {
                    vec![(0x7E9, warm_up.clone())]
                }
                (0x7E1, request) if request == FOUR => vec![(0x7E9, four_dids_reply())],
                _ => a7_vin_check(header, request).unwrap_or_default(),
            }))
            .with_module(Module::new(0x7E1, 0x7E9)),
        )
    }

    fn warm_up_reply() -> Vec<u8> {
        let mut reply = vec![0x62, 0xF1, 0x87];
        reply.extend([0x41; 11]);
        reply
    }

    fn over_tcp(addr: SocketAddr, log: &std::path::Path, args: &[&str]) -> Output {
        let addr = addr.to_string();
        let mut all = vec!["--tcp", &addr, "--profile", "a7"];
        all.extend(["--audit-log", log.to_str().unwrap(), "live"]);
        all.extend(args);
        obdcracker(&all)
    }

    // What each line of the audit log sent, without the check of the VIN against the profile.
    fn sent(log: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|v| v["dir"] == "tx")
            .map(|v| v["payload"].as_str().unwrap().to_owned())
            .filter(|payload| payload != "01 00" && payload != "09 02")
            .collect()
    }

    #[test]
    fn a_plain_elm327_gets_a_one_did_read_before_a_poll_of_only_long_requests() {
        let log = temp_log("live-elm");
        let out = over_tcp(
            transmission(warm_up_reply()),
            &log,
            &[
                "--did",
                &KNOWN
                    .split(',')
                    .map(|d| format!("transmission:{d}"))
                    .collect::<Vec<_>>()
                    .join(","),
                "--interval",
                "50ms",
                "--duration",
                "120ms",
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        // The Wi-Fi warning is printed for every command that uses the adapter.
        assert!(
            stderr(&out).contains("warning: a Wi-Fi adapter"),
            "{}",
            stderr(&out)
        );
        let a = "A".repeat(11);
        let found = stdout(&out);
        assert!(!found.is_empty(), "{}", stderr(&out));
        for line in found.lines() {
            let (_, values) = line.split_once(" ms | ").unwrap();
            assert_eq!(
                values,
                format!(
                    "7E9 transmission F187 \"{a}\" | 7E9 transmission F189 \"AAAA\" | \
                     7E9 transmission F190 \"{}\" | 7E9 transmission F191 \"{a}\"",
                    "A".repeat(17)
                )
            );
        }
        let story = sent(&log);
        let request = "22 F1 87 F1 89 F1 90 F1 91".to_owned();
        assert_eq!(story[0], "22 F1 87", "{story:?}");
        assert_eq!(story.iter().filter(|p| **p == "22 F1 87").count(), 1);
        assert_eq!(
            story.iter().filter(|p| **p == request).count(),
            found.lines().count()
        );
    }

    #[test]
    fn a_warm_up_nobody_answers_stops_the_poll_before_the_long_request() {
        let log = temp_log("live-elm-silent");
        let dids: Vec<String> = KNOWN
            .split(',')
            .map(|d| format!("transmission:{d}"))
            .collect();
        let out = over_tcp(transmission(Vec::new()), &log, &["--did", &dids.join(",")]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(stderr(&out).contains("wasn't sent"), "{}", stderr(&out));
        assert_eq!(stdout(&out), "");
        assert_eq!(sent(&log), ["22 F1 87"]);
    }

    // Engine at 7E8 and a transmission at 7E9 that list PID 0C in their bitmaps.
    fn engine_that_answers(first: usize) -> SocketAddr {
        let mut asked = 0;
        wifi_elm(FakeElm::new(Box::new(move |header, request| {
            match (header, request) {
                (0x7DF, [0x01, 0x00]) => vec![
                    (0x7E8, vec![0x41, 0x00, 0x00, 0x10, 0x00, 0x00]),
                    // Its list is refused.
                    (0x7E9, vec![0x7F, 0x01, 0x12]),
                ],
                // A plain ELM327 asks each ECU that lists the PID by its own request ID.
                (0x7DF | 0x7E0, [0x01, 0x0C]) => {
                    asked += 1;
                    if asked <= first {
                        vec![(0x7E8, vec![0x41, 0x0C, 0x0F, 0xA0])]
                    } else {
                        Vec::new()
                    }
                }
                _ => a7_vin_check(header, request).unwrap_or_default(),
            }
        })))
    }

    #[test]
    fn an_ecu_whose_pid_list_couldnt_be_read_is_said_once_and_the_others_go_on() {
        let log = temp_log("live-elm-bitmap");
        let out = over_tcp(
            engine_that_answers(usize::MAX),
            &log,
            &["--pid", "0C", "--interval", "50ms", "--duration", "120ms"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let err = stderr(&out);
        assert_eq!(
            err.matches("warning: 7E9's list of supported PIDs couldn't be read in full")
                .count(),
            1,
            "{err}"
        );
        for line in stdout(&out).lines() {
            assert!(line.ends_with(" ms | 7E8 0C 1000 rpm"), "{line}");
        }
    }

    #[test]
    fn a_request_nobody_answers_stops_the_run_and_keeps_the_rows_already_written() {
        let log = temp_log("live-elm-out-of-step");
        let csv = temp_csv("live-elm-out-of-step");
        let out = over_tcp(
            engine_that_answers(1),
            &log,
            &[
                "--pid",
                "0C",
                "--interval",
                "50ms",
                "--duration",
                "20s",
                "--csv",
                csv.to_str().unwrap(),
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("stopped: a request went unanswered"),
            "{}",
            stderr(&out)
        );
        // The first sample is shown and written; the second, which can't be trusted, isn't.
        let found = stdout(&out);
        assert_eq!(found.lines().count(), 1, "{found}");
        assert!(
            found.trim_end().ends_with(" ms | 7E8 0C 1000 rpm"),
            "{found}"
        );
        let text = std::fs::read_to_string(&csv).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(
            text.lines()
                .nth(1)
                .unwrap()
                .ends_with(",\"7E8\",\"0C\",1000,\"rpm\"")
        );
    }

    #[test]
    fn a_car_that_answers_nothing_stops_the_run_at_the_first_poll() {
        let log = temp_log("live-elm-silent-car");
        // Only the check of the VIN is answered: the first `01 00` is its, the next the poll's.
        let mut bitmaps = 0;
        let addr = wifi_adapter_answering(move |header, request| {
            if (header, request) == (0x7DF, &[0x01, 0x00][..]) {
                bitmaps += 1;
                if bitmaps > 1 {
                    return Vec::new();
                }
            }
            a7_vin_check(header, request).unwrap_or_default()
        });
        let out = over_tcp(addr, &log, &["--pid", "0C"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("stopped: a request went unanswered"),
            "{}",
            stderr(&out)
        );
        assert_eq!(stdout(&out), "");
    }
}

mod monitor {
    use super::*;

    // An adapter on a bus where other nodes acknowledge, with these frames on it once it
    // monitors.
    fn adapter(stn: bool) -> SocketAddr {
        let ms = Duration::from_millis;
        let mut elm = FakeElm::silent().with_traffic(vec![
            (ms(5), 0x7E8, vec![0x03, 0x41, 0x0C, 0x1A]),
            (ms(10), 0x6F1, vec![0x02, 0x10, 0x03]),
            (ms(15), 0x7E9, vec![0x10, 0x14, 0x62, 0xF1, 0x87]),
        ]);
        elm.two_node_bus = false;
        if stn {
            elm.sti = Some("STN2232 v5.12.4".into());
        }
        wifi_elm(elm)
    }

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn audit(log: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn prints_each_frame_heard_and_logs_them_without_sending_a_request() {
        for stn in [true, false] {
            let log = temp_log(&format!("monitor-{stn}"));
            let addr = adapter(stn).to_string();
            let out = obdcracker(&[
                "--tcp",
                &addr,
                "--audit-log",
                log.to_str().unwrap(),
                "monitor",
                "--filter",
                "7ex",
                "--duration",
                "400ms",
            ]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stderr}");
            let stdout = String::from_utf8(out.stdout).unwrap();
            let lines: Vec<Vec<&str>> = stdout
                .lines()
                .map(|l| l.split_whitespace().collect())
                .collect();
            assert_eq!(lines.len(), 2, "{stdout}");
            assert_eq!(lines[0][1..], ["7E8", "03", "41", "0C", "1A"], "{stdout}");
            assert_eq!(lines[1][1..], ["7E9", "10", "14", "62", "F1", "87"]);
            assert!(lines[0][0].parse::<u64>().unwrap() >= 4, "{stdout}");
            assert!(stderr.contains("heard 2 frame(s)"), "{stderr}");
            assert!(stderr.contains("battery"), "{stderr}");

            let entries = audit(&log);
            let heard: Vec<_> = entries.iter().filter(|e| e["dir"] == "heard").collect();
            assert_eq!(heard.len(), 2);
            assert_eq!(heard[0]["id"], "7E8");
            assert_eq!(heard[0]["payload"], "03 41 0C 1A");
            // Nothing the log calls a request, and the silent setting came first of the
            // monitor's commands.
            assert!(entries.iter().all(|e| e["dir"] != "tx"), "{entries:?}");
            let commands: Vec<_> = entries
                .iter()
                .filter(|e| e["dir"] == "cmd")
                .map(|e| e["cmd"].as_str().unwrap())
                .collect();
            let silent = if stn { "STCMM0" } else { "ATCSM1" };
            let monitor = if stn { "STM" } else { "ATMA" };
            let at = |name: &str| commands.iter().rposition(|c| *c == name).unwrap();
            assert!(commands.iter().position(|c| *c == silent).unwrap() < at("ATCRA7EX"));
            assert!(at("ATCRA7EX") < at(monitor), "{commands:?}");
        }
    }

    #[test]
    fn a_dry_run_names_the_adapter_commands_and_opens_no_adapter() {
        let out = obdcracker(&["--dry-run", "monitor", "--filter", "18DAF1XX"]);
        let stdout = stdout(&out);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(stdout.contains("dry run: nothing was sent"), "{stdout}");
        assert!(stdout.contains("STCMM0, ATSP7"), "{stdout}");
        assert!(stdout.contains("ATCSM1, ATSP7"), "{stdout}");
        assert!(
            stdout.contains("ATCRA18DAF1XX, STM, then X to stop"),
            "{stdout}"
        );
    }

    #[test]
    fn other_backends_and_options_are_refused_before_anything_is_opened() {
        for (args, said) in [
            (vec!["--gsusb", "monitor"], "#42"),
            (vec!["--socketcan", "can0", "monitor"], "#42"),
            (vec!["--sim", "a7", "monitor"], "--sim has none"),
            (vec!["--json", "monitor"], "--json"),
            (
                vec![
                    "--tcp",
                    "127.0.0.1:1",
                    "--elm-segmenting",
                    "caf0",
                    "monitor",
                ],
                "--elm-segmenting",
            ),
        ] {
            let out = obdcracker(&args);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
            assert!(stderr(&out).contains(said), "{args:?}: {}", stderr(&out));
            assert_eq!(stdout(&out), "");
        }
    }

    #[test]
    fn a_bad_filter_or_duration_is_refused_before_anything_is_opened() {
        for (args, said) in [
            (vec!["--filter", "7E"], "isn't a filter"),
            (vec!["--filter", "8XX"], "11-bit"),
            (vec!["--filter", "7XG"], "hex digits"),
            (vec!["--duration", "0s"], "no time"),
            (vec!["--duration", "0"], "isn't a time"),
            (vec!["--duration", "6m"], "over 300 s"),
            (vec!["--duration", "301s"], "over 300 s"),
            (vec!["--duration", "1h"], "over 300 s"),
        ] {
            let mut all = vec!["--tcp", "127.0.0.1:1", "monitor"];
            all.extend(&args);
            let out = obdcracker(&all);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
            assert!(stderr(&out).contains(said), "{args:?}: {}", stderr(&out));
        }
    }

    #[test]
    fn the_longest_duration_and_the_shortest_are_taken() {
        for duration in ["300s", "5m", "1ms"] {
            let out = obdcracker(&["--dry-run", "monitor", "--duration", duration]);
            assert!(out.status.success(), "{duration}: {}", stderr(&out));
        }
    }

    #[test]
    fn an_adapter_that_cannot_be_silent_fails_the_command_with_nothing_heard() {
        // A plain adapter that refuses the silent setting, as a clone without `AT CSM` does.
        let mut elm = FakeElm::silent();
        elm.unsupported.push("ATCSM1".into());
        let addr = wifi_elm(elm).to_string();
        let out = obdcracker(&["--tcp", &addr, "monitor", "--duration", "100ms"]);
        assert!(!out.status.success());
        assert_eq!(stdout(&out), "");
        assert!(stderr(&out).contains("ATCSM1"), "{}", stderr(&out));
    }
}

const A7_PROFILE: &str = include_str!("../../obdcracker-profile/profiles/audi-a7-c7.toml");

fn profile_file(name: &str, contents: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("obdcracker-{}-{name}.toml", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

// A profile of these modules, each a name and its request ID, 8 below its reply ID.
fn profile_of_modules(modules: &[(&str, u32)]) -> String {
    let mut text = "name = \"test car\"\nbitrate = 500000\n".to_owned();
    for (module, request_id) in modules {
        write!(
            text,
            "[[module]]\nname = \"{module}\"\nrequest_id = {request_id:#X}\nresponse_id = {:#X}\n\
             protocol = \"uds\"\n",
            request_id + 8
        )
        .unwrap();
    }
    text
}

// Every command that takes a module address, a DID, a discovery range or a VIN rule from the
// profile, so one that still looks the builtin up by name shows.
const PROFILE_COMMANDS: &[&[&str]] = &[
    &["vin"],
    &["--json", "vin"],
    &["fingerprint"],
    &["scan"],
    &["scan", "--extended"],
    &["scan", "--discover"],
    &["scan", "--discover-29bit"],
    &["scan", "--discover-tp20"],
    &[
        "sweep",
        "--module",
        "head-up display",
        "--range",
        "0600-060F",
    ],
    &[
        "read-dids",
        "--module",
        "transmission",
        "--did",
        "F187,F189",
    ],
    &["dtc", "--module", "gateway", "--code", "0016A0"],
    &["live", "--did", "transmission:F187", "--duration", "1s"],
];

#[test]
fn an_a7_profile_file_does_what_the_builtin_does() {
    let file = profile_file("a7-copy", A7_PROFILE.as_bytes());
    let file = file.to_str().unwrap();
    let log = temp_log("a7-copy");
    for command in PROFILE_COMMANDS {
        // A live run on the sim prints times.
        let adapters: &[&[&str]] = if command[0] == "live" {
            &[&["--dry-run"]]
        } else if command[0] == "--json" {
            &[&["--sim", "a7"]]
        } else {
            &[&["--dry-run"], &["--sim", "a7"]]
        };
        for adapter in adapters {
            let run = |profile: &str| {
                let _ = std::fs::remove_file(&log);
                let mut args = adapter.to_vec();
                args.extend(["--profile", profile, "--audit-log", log.to_str().unwrap()]);
                args.extend(*command);
                let out = obdcracker(&args);
                let text = |bytes: &[u8]| {
                    String::from_utf8_lossy(bytes)
                        // JSON writes a Windows path's backslashes doubled.
                        .replace(&file.replace('\\', "\\\\"), "a7")
                        .replace(file, "a7")
                };
                (out.status.code(), text(&out.stdout), text(&out.stderr))
            };
            let builtin = run("a7");
            assert_eq!(builtin.0, Some(0), "{command:?} {adapter:?}: {}", builtin.2);
            assert_eq!(run(file), builtin, "{command:?} {adapter:?}");
        }
    }
}

#[test]
fn a_profile_file_that_cant_be_loaded_sends_nothing() {
    let log = temp_log("bad-profile");
    let missing = std::env::temp_dir().join("obdcracker-no-such-profile.toml");
    let outside = profile_file(
        "outside-ids",
        profile_of_modules(&[("engine", 0x123)]).as_bytes(),
    );
    for (path, why) in [
        (missing, "can't read"),
        (std::env::temp_dir(), "can't read"),
        (profile_file("latin1", b"name = \"\xE9\"\n"), "can't read"),
        (profile_file("empty", b""), "invalid profile"),
        (profile_file("garbage", b"not toml ["), "invalid profile"),
        (outside, "outside 0x700..=0x7FF"),
    ] {
        for adapter in [&["--dry-run"][..], &["--sim", "a7"]] {
            let mut args = adapter.to_vec();
            args.extend(["--profile", path.to_str().unwrap()]);
            args.extend(["--audit-log", log.to_str().unwrap(), "scan"]);
            let out = obdcracker(&args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{path:?}: {stderr}");
            assert!(stderr.contains(why), "{path:?}: {stderr}");
            assert!(out.stdout.is_empty(), "{path:?}");
            assert!(!log.exists(), "{path:?}");
        }
    }
}

// The owner's Venza, with the VIN check an explicit --profile adds.
#[test]
fn the_sim_venza_scans_as_its_profile() {
    let log = temp_log("venza");
    let run = |command: &str| {
        let mut args = vec!["--sim", "venza", "--profile", "venza", "--audit-log"];
        args.extend([log.to_str().unwrap(), command]);
        let out = obdcracker(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{command}: {stderr}");
        String::from_utf8(out.stdout).unwrap()
    };
    let scan = run("scan");
    for line in [
        "758/A8 module 750/A8 DTC A620A2 confirmed, failed since clear (status 28)",
        "7D8 module 7D0 DTC 95A387 failed since clear (status 20)",
        "7D8 module 7D0 DTC 95DB87 failed since clear (status 20)",
        "758/40 body control F18C 89221488020000000000",
        "7E8 ECU name ECM-EngineControl",
        "7EA ECU name HPCM-HybridPtCtrl",
        "7EB ECU name BECM-B+EnergyCtrl",
        "7ED ECU name BSCM-BrakeSystem",
        "7EE ECU name DMCM-DriveMotorCtrl",
        "7E8 PID 0E 5 °",
        "7E8 PID 44 1.0005798",
        "7E8 PID 4E 272 min",
        "7EA PID 5B 47.843136 %",
        "7EA PID A6 10000 km",
    ] {
        assert!(scan.lines().any(|got| got == line), "{line}:\n{scan}");
    }
    assert!(run("vin").contains("matches profile: venza"));
    let fingerprint = run("fingerprint");
    assert!(
        fingerprint.contains("7ED CALID F152648P1001, F152A4832001"),
        "{fingerprint}"
    );
}

// The owner's Camry, whose engine speaks no UDS: scan and fingerprint read its OBD-II all the same.
#[test]
fn the_sim_camry_scans_as_its_profile() {
    let log = temp_log("camry");
    let run = |command: &[&str]| {
        let mut args = vec!["--sim", "camry", "--profile", "camry", "--audit-log"];
        args.push(log.to_str().unwrap());
        args.extend(command);
        obdcracker(&args)
    };
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();

    let scan = run(&["scan"]);
    assert!(scan.status.success(), "{}", text(&scan.stderr));
    let stdout = text(&scan.stdout);
    for line in [
        "7E8 PID 0C 1167 rpm",
        "7E8 ECU name ECM-EngineControl",
        "7E8 MIL off, 0 DTCs, spark ignition",
        "788 airbag F187 (service 0x22 refused: general reject (0x10))",
        "78C airbag 2 DTCs (service 0x19 refused: general reject (0x10))",
    ] {
        assert!(stdout.lines().any(|got| got == line), "{line}:\n{stdout}");
    }
    let stderr = text(&scan.stderr);
    let skipped = stderr
        .lines()
        .filter(|line| line.ends_with(": it isn't plain UDS, which scan needs"))
        .count();
    assert_eq!(skipped, 13, "{stderr}");

    let vin = run(&["vin"]);
    assert!(
        text(&vin.stdout).contains("matches profile: camry"),
        "{}",
        text(&vin.stderr)
    );

    let fingerprint = run(&["fingerprint"]);
    let stderr = text(&fingerprint.stderr);
    assert!(fingerprint.status.success(), "{stderr}");
    assert_eq!(
        text(&fingerprint.stdout),
        "7E8 CALID 306A3400, 50612400\n7E8 CVN   FCAA4CF9, F812E6B1\n"
    );
    assert!(stderr.contains("engine module isn't plain UDS"), "{stderr}");

    let read = run(&["read-local", "--module", "engine", "--ident", "88"]);
    assert_eq!(read.status.code(), Some(1), "{}", text(&read.stderr));
    assert_eq!(
        text(&read.stdout),
        "7E8 engine 1A 88 (service 0x1A refused: service not supported (0x11))\n"
    );
}

#[test]
fn a_profile_that_is_neither_builtin_nor_a_file_lists_the_builtins() {
    let out = obdcracker(&["--dry-run", "--profile", "delorean", "fingerprint"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("can't read delorean"), "{stderr}");
    assert!(
        stderr.contains("built-in profiles are: a7, venza, camry"),
        "{stderr}"
    );
}

#[test]
fn a_builtin_name_wins_over_a_file_of_that_name() {
    let dir = std::env::temp_dir().join(format!("obdcracker-{}-a7-dir", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a7"), profile_of_modules(&[("engine", 0x7E0)])).unwrap();
    for (profile, transmission_read) in [("a7", true), ("./a7", false)] {
        let out = Command::new(env!("CARGO_BIN_EXE_obdcracker"))
            .current_dir(&dir)
            .args(["--dry-run", "--profile", profile, "fingerprint"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{profile}: {stdout}");
        assert_eq!(
            stdout.contains("7E1 03 22 F1 87"),
            transmission_read,
            "{profile}: {stdout}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_profile_path_need_not_be_utf_8() {
    use std::os::unix::ffi::OsStringExt;

    let mut name = format!("obdcracker-{}-", std::process::id()).into_bytes();
    name.extend(b"\xE9.toml");
    let path = std::env::temp_dir().join(std::ffi::OsString::from_vec(name));
    std::fs::write(&path, A7_PROFILE).unwrap();
    let log = temp_log("non-utf-8-path");
    let out = Command::new(env!("CARGO_BIN_EXE_obdcracker"))
        .args([
            "--dry-run",
            "--audit-log",
            log.to_str().unwrap(),
            "--profile",
        ])
        .arg(&path)
        .arg("fingerprint")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fingerprint_reads_whichever_of_engine_and_transmission_the_profile_has() {
    for (module, request_id, other, read, unread) in [
        (
            "engine",
            0x7E0,
            "transmission",
            "7E8 engine F187",
            "transmission F1",
        ),
        (
            "transmission",
            0x7E1,
            "engine",
            "7E9 transmission F187",
            "engine F1",
        ),
    ] {
        let file = profile_file(
            &format!("{module}-only"),
            profile_of_modules(&[(module, request_id)]).as_bytes(),
        );
        let file = file.to_str().unwrap();
        let log = temp_log(&format!("{module}-only"));
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--profile",
            file,
            "--audit-log",
            log.to_str().unwrap(),
            "fingerprint",
        ]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(stdout.contains(read), "{stdout}");
        assert!(!stdout.contains(unread), "{stdout}");
        assert!(
            stderr.contains(&format!("profile {file} has no {other} module")),
            "{stderr}"
        );
        assert!(
            stderr.contains("doesn't say which VINs it fits"),
            "{stderr}"
        );
        let audit = std::fs::read_to_string(&log).unwrap();
        let other_id = if request_id == 0x7E0 { "7E1" } else { "7E0" };
        assert!(
            !audit.contains(&format!(r#""dir":"tx","id":"{other_id}""#)),
            "{audit}"
        );
    }
}

#[test]
fn fingerprint_refuses_a_profile_with_neither_engine_nor_transmission() {
    let file = profile_file(
        "gateway-only",
        profile_of_modules(&[("gateway", 0x710)]).as_bytes(),
    );
    let out = obdcracker(&[
        "--dry-run",
        "--profile",
        file.to_str().unwrap(),
        "fingerprint",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("has no engine or transmission module"),
        "{stderr}"
    );
    assert_eq!(out.stdout, b"");
}

// The calibration IDs and CVNs are OBD-II, so they are read whatever the modules speak.
#[test]
fn fingerprint_reads_obd_from_a_car_whose_engine_isnt_uds() {
    let engine_only = profile_of_modules(&[("engine", 0x7E0)]);
    let both = profile_of_modules(&[("engine", 0x7E0), ("transmission", 0x7E1)]);
    let kwp = |text: &str| text.replace("\"uds\"", "\"kwp2000\"");
    // The engine comes first, so only its protocol changes.
    let mixed = both.replacen("\"uds\"", "\"kwp2000\"", 1);
    for (name, text, notes, dids_read) in [
        (
            "kwp-engine",
            kwp(&engine_only),
            &[
                "'s engine module isn't plain UDS, so its DIDs aren't read",
                " has no transmission module, so its DIDs aren't read",
            ][..],
            false,
        ),
        (
            "kwp-both",
            kwp(&both),
            &[
                "'s engine module isn't plain UDS, so its DIDs aren't read",
                "'s transmission module isn't plain UDS, so its DIDs aren't read",
            ],
            false,
        ),
        (
            "kwp-engine-uds-transmission",
            mixed,
            &["'s engine module isn't plain UDS, so its DIDs aren't read"][..],
            true,
        ),
    ] {
        let file = profile_file(name, text.as_bytes());
        let file = file.to_str().unwrap();
        let log = temp_log(name);
        let out = obdcracker(&[
            "--sim",
            "a7",
            "--profile",
            file,
            "--audit-log",
            log.to_str().unwrap(),
            "fingerprint",
        ]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{name}: {stderr}");
        assert!(stdout.contains("7E8 CALID "), "{name}: {stdout}");
        assert!(stdout.contains("7E8 CVN "), "{name}: {stdout}");
        assert!(!stdout.contains("engine F1"), "{name}: {stdout}");
        assert_eq!(
            stdout.contains("7E9 transmission F187"),
            dids_read,
            "{name}: {stdout}"
        );
        for note in notes {
            let note = format!("note: profile {file}{note}");
            assert!(stderr.contains(&note), "{name}: {stderr}");
        }
        let audit = std::fs::read_to_string(&log).unwrap();
        assert!(
            !audit.contains(r#""dir":"tx","id":"7E0","payload":"22"#),
            "{name}: {audit}"
        );
        assert_eq!(
            audit.contains(r#""payload":"22 F1 87""#),
            dids_read,
            "{name}: {audit}"
        );
    }
}

// Modules that share 0x750, told apart by their extended address, over an ELM327 on TCP.
mod sub_address {
    use super::*;

    const PROFILE: &str = r#"
name = "body modules"
bitrate = 500000

[[module]]
name = "engine"
request_id = 0x7E0
response_id = 0x7E8
protocol = "uds"

[[module]]
name = "transmission"
request_id = 0x750
response_id = 0x758
protocol = "uds"
extended_address = 0x2A
[[module.did]]
id = 0x0101
name = "first"
decode = "hex"
length = 2
[[module.did]]
id = 0x0102
name = "second"
decode = "hex"
length = 1
[[module.did]]
id = 0x0103
name = "third"
decode = "hex"
length = 2

[[module]]
name = "camera"
request_id = 0x750
response_id = 0x758
protocol = "uds"
extended_address = 0x40
[[module.did]]
id = 0x0101
name = "first"
decode = "hex"
length = 4
[[module.dtc]]
code = "029900"
text = "lens"

[[module]]
name = "park"
request_id = 0x750
response_id = 0x758
protocol = "kwp2000"
extended_address = 0x5F
"#;

    // Without the KWP2000 module, and with a 29-bit range to look in.
    const DISCOVERY_29BIT: &str = "\n[discovery_29bit]\nfirst_request_id = 0x17FC0000\n\
         last_request_id = 0x17FC0001\nreply_offset = 0x20000\n";

    fn profile_file(name: &str, text: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("obdcracker-{}-{name}.toml", std::process::id()));
        std::fs::write(&path, text).unwrap();
        path
    }

    fn did_data(address: u8, did: u16) -> Option<&'static [u8]> {
        match (address, did) {
            (0x2A, 0x0101) => Some(&[0x01, 0x02]),
            (0x2A, 0x0102) => Some(&[0x03]),
            (0x2A, 0x0103) => Some(&[0x04, 0x05]),
            (0x2A, 0xF187) => Some(b"GEAR"),
            (0x40, 0x0101) => Some(&[0x0A, 0x0B, 0x0C, 0x0D]),
            (0x40, 0xF187) => Some(b"CAM"),
            _ => None,
        }
    }

    fn module_answer(address: u8, request: &[u8]) -> Vec<u8> {
        match request {
            [0x22, dids @ ..] => {
                let mut reply = vec![0x62];
                for did in dids.chunks(2) {
                    if let Some(data) = did_data(address, u16::from_be_bytes([did[0], did[1]])) {
                        reply.extend(did);
                        reply.extend(data);
                    }
                }
                if reply.len() == 1 {
                    vec![0x7F, 0x22, 0x31]
                } else {
                    reply
                }
            }
            [0x19, 0x01, _] => vec![0x59, 0x01, 0xFF, 0x01, 0x00, 0x01],
            [0x19, 0x02, _] => vec![0x59, 0x02, 0xFF, 0x02, 0x99, 0x00, 0x2A],
            [0x19, sub @ (0x04 | 0x06), 0x02, 0x99, 0x00, _] => {
                vec![0x59, *sub, 0x02, 0x99, 0x00, 0x2A]
            }
            [sid, ..] => vec![0x7F, *sid, 0x11],
            [] => Vec::new(),
        }
    }

    fn car() -> SocketAddr {
        wifi_adapter_answering(|header, frame| match (header, frame) {
            (0x750, [address @ (0x2A | 0x40), request @ ..]) => {
                vec![(0x758, module_answer(*address, request))]
            }
            _ => Vec::new(),
        })
    }

    // Runs `words` against the car, and gives the output, stdout, stderr and the audit log.
    fn run(name: &str, words: &[&str]) -> (Output, String, String, String) {
        run_against(car(), name, PROFILE, words)
    }

    fn run_against(
        adapter: SocketAddr,
        name: &str,
        profile: &str,
        words: &[&str],
    ) -> (Output, String, String, String) {
        let profile = profile_file(name, profile);
        let log = temp_log(name);
        let addr = adapter.to_string();
        let mut args = vec![
            "--tcp",
            &addr,
            "--profile",
            profile.to_str().unwrap(),
            "--audit-log",
            log.to_str().unwrap(),
        ];
        args.extend(words);
        let out = obdcracker(&args);
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        let audit = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_file(&log);
        let _ = std::fs::remove_file(&profile);
        (out, stdout, stderr, audit)
    }

    fn has(text: &str, lines: &[&str]) {
        for line in lines {
            assert!(
                text.lines().any(|l| l.starts_with(line)),
                "no line starting {line:?} in:\n{text}"
            );
        }
    }

    #[test]
    fn a_scan_names_each_module_behind_one_id_and_its_address() {
        let (out, stdout, stderr, _) = run("sub-scan", &["scan", "--dtc-detail"]);
        assert!(out.status.success(), "{stderr}");
        has(
            &stdout,
            &[
                "758/2A transmission F187 GEAR",
                "758/2A transmission 0101 [01 02]",
                "758/2A transmission 0103 [04 05]",
                "758/40 camera F187 CAM",
                "758/40 camera 0101 [0A 0B 0C 0D]",
                "758/2A transmission DTC format 01",
                "758/40 camera DTC 029900 \"lens\"",
                "758/40 camera DTC 029900 \"lens\" snapshots:",
                "758/2A transmission DTC 029900",
                "758/2A transmission DTC 029900 extended data:",
            ],
        );
        // A plain module's ID is as before.
        has(&stdout, &["7E8 engine F187 (no reply)"]);
        assert!(
            stderr.contains("skipping park: it isn't plain UDS, which scan needs"),
            "{stderr}"
        );
    }

    #[test]
    fn a_scan_document_carries_each_modules_address() {
        let (out, stdout, stderr, _) = run("sub-json", &["--json", "scan"]);
        assert!(out.status.success(), "{stderr}");
        let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let modules: Vec<_> = document["result"]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["name"].clone(), m.get("address").cloned()))
            .collect();
        assert_eq!(
            modules,
            [
                ("engine".into(), None),
                ("transmission".into(), Some("2A".into())),
                ("camera".into(), Some("40".into())),
            ]
        );
        assert_eq!(document["schema"], 3);
    }

    #[test]
    fn each_single_module_command_reads_the_module_named_and_shows_its_address() {
        let (out, stdout, stderr, _) = run("sub-fingerprint", &["fingerprint"]);
        assert!(out.status.success(), "{stderr}");
        has(&stdout, &["758/2A transmission F187 GEAR"]);

        let (out, stdout, stderr, _) = run(
            "sub-dtc",
            &["dtc", "--module", "camera", "--code", "029900"],
        );
        assert!(out.status.success(), "{stderr}");
        has(
            &stdout,
            &[
                "758/40 camera DTC 029900 \"lens\" snapshots:",
                "758/40 camera DTC 029900 \"lens\" extended data:",
            ],
        );

        let (out, stdout, stderr, _) = run(
            "sub-read",
            &["read-dids", "--module", "camera", "--did", "0101"],
        );
        assert!(out.status.success(), "{stderr}");
        assert_eq!(stdout, "758/40 camera 0101 [0A 0B 0C 0D]\n");

        let words = ["sweep", "--module", "camera", "--range", "0100-0102"];
        let (out, stdout, stderr, _) = run("sub-sweep", &words);
        assert!(out.status.success(), "{stderr}");
        has(&stdout, &["758/40 camera 0101 [0A 0B 0C 0D]"]);
        assert!(stderr.contains("reads of camera (750/40),"), "{stderr}");
    }

    // More than two DIDs don't fit one extended frame: an ELM327 refuses the request, and no
    // one-DID read goes first, as that would be sent for nothing.
    #[test]
    fn a_read_of_too_many_dids_is_refused_before_anything_is_sent_to_the_module() {
        for dids in ["0101,0102,0103", "0101,0102,0103,F187"] {
            let words = ["read-dids", "--module", "transmission", "--did", dids];
            let (out, _, stderr, audit) = run("sub-long", &words);
            assert!(!out.status.success(), "{stderr}");
            assert!(stderr.contains("at most 6 bytes"), "{stderr}");
            // The one request refused, and no shorter one before it.
            let sent = audit
                .lines()
                .filter(|line| line.contains("\"dir\":\"tx\",\"id\":\"750\""))
                .count();
            assert_eq!(sent, 1, "{audit}");
        }
    }

    #[test]
    fn live_values_name_each_module_behind_one_id_in_the_table_and_the_csv() {
        let csv = std::env::temp_dir().join(format!("obdcracker-{}-sub.csv", std::process::id()));
        let _ = std::fs::remove_file(&csv);
        let words = [
            "live",
            "--did",
            "transmission:0101",
            "--did",
            "transmission:0102",
            "--did",
            "transmission:0103",
            "--did",
            "camera:0101",
            "--duration",
            "1ms",
            "--csv",
            csv.to_str().unwrap(),
        ];
        let (out, stdout, stderr, _) = run("sub-live", &words);
        assert!(out.status.success(), "{stderr}");
        for value in [
            "758/2A transmission 0101 [01 02]",
            "758/2A transmission 0102 [03]",
            "758/2A transmission 0103 [04 05]",
            "758/40 camera 0101 [0A 0B 0C 0D]",
        ] {
            assert!(stdout.contains(value), "{stdout}");
        }
        let rows = std::fs::read_to_string(&csv).unwrap();
        let _ = std::fs::remove_file(&csv);
        has(
            &rows,
            &[
                "0,\"758/2A\",\"0101\",\"[01 02]\",\"\"",
                "0,\"758/40\",\"0101\",\"[0A 0B 0C 0D]\",\"\"",
            ],
        );
    }

    fn dry_run(name: &str, profile: &str, words: &[&str]) -> (Output, String) {
        let profile = profile_file(name, profile);
        let log = temp_log(name);
        let mut args = vec![
            "--dry-run",
            "--profile",
            profile.to_str().unwrap(),
            "--audit-log",
            log.to_str().unwrap(),
        ];
        args.extend(words);
        let out = obdcracker(&args);
        let _ = std::fs::remove_file(&log);
        let _ = std::fs::remove_file(&profile);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        (out, stdout)
    }

    #[test]
    fn a_dry_run_prints_the_address_byte_first() {
        let cases: [(&[&str], &[&str]); 6] = [
            (
                &["scan"],
                &[
                    "750 2A 03 22 F1 87",
                    "750 2A 05 22 01 01 01 02",
                    "750 40 03 19 02 AF",
                    "and, to each module: 22 reads of its DIDs (up to three to a request, two to a \
                     module with an extended address)",
                ],
            ),
            (&["fingerprint"], &["750 2A 03 22 F1 87"]),
            (
                &["dtc", "--module", "camera", "--code", "029900"],
                &["750 40 06 19 04 02 99 00 FF"],
            ),
            (
                &[
                    "read-dids",
                    "--module",
                    "transmission",
                    "--did",
                    "0101,0102,0103",
                ],
                &[
                    "750 2A 10 07 22 01 01 01 02",
                    "750 2A 21 01 03",
                    "a live read sends the request once; an ELM327 refuses one this long",
                    "the request goes to transmission (750/2A)",
                ],
            ),
            (
                &["sweep", "--module", "camera", "--range", "0101-0101"],
                &["750 40 03 22 01 01"],
            ),
            (
                &[
                    "live",
                    "--did",
                    "transmission:0101",
                    "--did",
                    "transmission:0102",
                    "--did",
                    "transmission:0103",
                ],
                &[
                    "750 2A 05 22 01 01 01 02",
                    "750 2A 03 22 01 03",
                    "a module with an extended address takes two DIDs a request, so its further",
                ],
            ),
        ];
        for (words, lines) in cases {
            let (out, stdout) = dry_run("sub-dry", PROFILE, words);
            assert!(out.status.success(), "{words:?}: {stdout}");
            has(&stdout, lines);
        }
    }

    // The 29-bit pass narrows the policy to the modules already known as well as the ones it
    // finds, so it needs their addresses.
    #[test]
    fn a_29_bit_discovery_keeps_the_known_modules_addresses() {
        let (uds, _) = PROFILE.split_once("[[module]]\nname = \"park\"").unwrap();
        let profile = format!("{uds}{DISCOVERY_29BIT}");
        let (out, stdout) = dry_run("sub-29", &profile, &["scan", "--discover-29bit"]);
        assert!(out.status.success(), "{stdout}");
        has(&stdout, &["750 2A 03 22 F1 87"]);
    }

    // A scan's audit log drafts a profile that finds the same modules again.
    #[test]
    fn a_scans_log_drafts_a_profile_that_scans_the_same_modules() {
        let (_, _, stderr, audit) = run("sub-draft", &["scan"]);
        assert!(!audit.is_empty(), "{stderr}");
        let log = profile_file("sub-draft-log", &audit);
        let out = obdcracker(&["profile", "draft", log.to_str().unwrap()]);
        let _ = std::fs::remove_file(&log);
        let drafted = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let profile = profile_file("sub-drafted", &drafted);
        let log = temp_log("sub-drafted");
        let addr = car().to_string();
        let out = obdcracker(&[
            "--tcp",
            &addr,
            "--profile",
            profile.to_str().unwrap(),
            "--audit-log",
            log.to_str().unwrap(),
            "scan",
        ]);
        let _ = std::fs::remove_file(&log);
        let _ = std::fs::remove_file(&profile);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{drafted}");
        has(
            &stdout,
            &[
                "758/2A module 750/2A F187 GEAR",
                "758/40 module 750/40 F187 CAM",
            ],
        );
    }

    // Nothing listed behind 750: only where to look.
    const LOOK: &str = r#"
name = "unknown body"
bitrate = 500000

[[module]]
name = "engine"
request_id = 0x7E0
response_id = 0x7E8
protocol = "uds"

[discovery_extended]
request_id = 0x750
reply_id = 0x758
first_address = 0x28
last_address = 0x41
"#;

    const PASSES: &str = "\n[discovery]\nfirst_request_id = 0x710\nlast_request_id = 0x713\n\
         reply_offset = 0x6A\n";

    fn table(first: u8, last: u8) -> String {
        format!(
            "\n[discovery_extended]\nrequest_id = 0x750\nreply_id = 0x758\n\
             first_address = {first}\nlast_address = {last}\n"
        )
    }

    fn count(text: &str, start: &str) -> usize {
        text.lines().filter(|line| line.starts_with(start)).count()
    }

    #[test]
    fn discover_extended_finds_and_scans_the_modules_behind_the_id() {
        let (out, stdout, stderr, _) =
            run_against(car(), "ext-alone", LOOK, &["scan", "--discover-extended"]);
        assert!(out.status.success(), "{stderr}");
        has(
            &stdout,
            &[
                "758/2A found at 750/2A (not in profile), F187 GEAR",
                "758/40 found at 750/40 (not in profile), F187 CAM",
                "extended discovery: 2 of 26 addresses answered",
                "758/2A module-750/2A F187 GEAR",
                "758/40 module-750/40 F187 CAM",
            ],
        );
    }

    #[test]
    fn a_listed_module_that_answers_keeps_its_name_and_is_scanned_once() {
        let profile = format!("{PROFILE}{}", table(0x28, 0x41));
        let (out, stdout, stderr, _) = run_against(
            car(),
            "ext-listed",
            &profile,
            &["scan", "--discover-extended"],
        );
        assert!(out.status.success(), "{stderr}");
        has(
            &stdout,
            &[
                "758/2A found at 750/2A (profile: transmission), F187 GEAR",
                "758/40 found at 750/40 (profile: camera), F187 CAM",
            ],
        );
        assert_eq!(count(&stdout, "758/2A transmission F187"), 1, "{stdout}");
        assert_eq!(count(&stdout, "758/40 camera F187"), 1, "{stdout}");
        assert!(!stdout.contains("module-750"), "{stdout}");
    }

    #[test]
    fn a_scan_after_every_pass_reads_all_that_was_found() {
        let profile = format!("{LOOK}{PASSES}{DISCOVERY_29BIT}");
        let adapter = wifi_adapter_answering(|header, frame| {
            let part = |reply| vec![(reply, b"\x62\xF1\x87PART".to_vec())];
            match (header, frame) {
                (0x750, [address @ (0x2A | 0x40), request @ ..]) => {
                    vec![(0x758, module_answer(*address, request))]
                }
                (0x712, [0x22, 0xF1, 0x87]) => part(0x77C),
                (0x17FC_0001, [0x22, 0xF1, 0x87]) => part(0x17FE_0001),
                _ => Vec::new(),
            }
        });
        let (out, stdout, stderr, _) = run_against(
            adapter,
            "ext-passes",
            &profile,
            &[
                "scan",
                "--discover",
                "--discover-29bit",
                "--discover-extended",
            ],
        );
        assert!(out.status.success(), "{stderr}");
        has(
            &stdout,
            &[
                "77C module-712 F187 PART",
                "17FE0001 module-17FC0001 F187 PART",
                "758/2A module-750/2A F187 GEAR",
                "758/40 module-750/40 F187 CAM",
            ],
        );
    }

    #[test]
    fn a_dry_run_of_discover_extended_asks_every_allowed_address_in_order() {
        let asked = |first: u8, last: u8| {
            let profile = format!("name = \"x\"\nbitrate = 500000\n{}", table(first, last));
            let (out, stdout) = dry_run("ext-dry", &profile, &["scan", "--discover-extended"]);
            assert!(out.status.success(), "{stdout}");
            let lines: Vec<String> = stdout
                .lines()
                .filter(|line| line.starts_with("750 ") && line.ends_with("03 22 F1 87"))
                .map(str::to_owned)
                .collect();
            has(
                &stdout,
                &[&format!(
                    "extended discovery: 0 of {} addresses answered",
                    lines.len()
                )],
            );
            lines
        };
        assert_eq!(
            asked(0x0F, 0x20),
            ["750 0F 03 22 F1 87", "750 20 03 22 F1 87"]
        );
        let every: Vec<String> = (0..=0xFF_u8)
            .filter(|a| !(0x01..=0x07).contains(a) && !(0x10..=0x1F).contains(a))
            .map(|a| format!("750 {a:02X} 03 22 F1 87"))
            .collect();
        assert_eq!(asked(0x00, 0xFF), every);
    }

    #[test]
    fn plain_discovery_never_asks_the_tables_ids_without_an_address() {
        let range = "\n[discovery]\nfirst_request_id = 0x700\nlast_request_id = 0x7F7\n\
                     reply_offset = 0x8\n";
        let profile = format!("{LOOK}{range}");
        let (out, stdout) = dry_run(
            "ext-plain",
            &profile,
            &["scan", "--discover", "--discover-tp20"],
        );
        // No TP2.0 list, so nothing is sent.
        assert_eq!(out.status.code(), Some(2), "{stdout}");
        let (out, stdout) = dry_run("ext-plain", &profile, &["scan", "--discover"]);
        assert!(out.status.success(), "{stdout}");
        has(&stdout, &["710 03 22 F1 87", "760 03 22 F1 87"]);
        assert_eq!(count(&stdout, "750 "), 0, "{stdout}");
        assert_eq!(count(&stdout, "758 "), 0, "{stdout}");
    }

    #[test]
    fn discover_extended_needs_a_profile_with_the_table() {
        let out = obdcracker(&["--dry-run", "scan", "--discover-extended"]);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error.contains("--discover-extended needs a profile with a [discovery_extended] table"),
            "{error}"
        );
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            "a7",
            "scan",
            "--discover-extended",
        ]);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error.contains("[discovery_extended]") && error.contains("a7 has none"),
            "{error}"
        );
    }

    #[test]
    fn patient_ids_asks_an_address_again() {
        let mut camera_asked = 0;
        let adapter = wifi_adapter_answering(move |header, frame| match (header, frame) {
            (0x750, [0x40, 0x22, 0xF1, 0x87]) => {
                camera_asked += 1;
                if camera_asked == 1 {
                    Vec::new()
                } else {
                    vec![(0x758, module_answer(0x40, &[0x22, 0xF1, 0x87]))]
                }
            }
            (0x750, [address @ (0x2A | 0x40), request @ ..]) => {
                vec![(0x758, module_answer(*address, request))]
            }
            _ => Vec::new(),
        });
        let (out, stdout, stderr, _) = run_against(
            adapter,
            "ext-patient",
            LOOK,
            &[
                "scan",
                "--discover-extended",
                "--patient-ids",
                "750/2a,750/40",
            ],
        );
        assert!(out.status.success(), "{stderr}");
        has(
            &stdout,
            &[
                "extended discovery: 1 of 26 addresses answered",
                "758/40 found at 750/40 (not in profile), F187 CAM",
                "758/40 module-750/40 F187 CAM",
            ],
        );
        // 2A answered the first pass, so only 40 was asked again.
        let again = stdout
            .lines()
            .find(|line| line.starts_with("extended patient recheck"))
            .unwrap_or_else(|| panic!("{stdout}"));
        assert!(again.ends_with("1 of 1 addresses answered"), "{again}");
    }

    #[test]
    fn patient_ids_refuses_what_no_pass_asks() {
        let profile = format!("{LOOK}{PASSES}");
        let refused = |flags: &[&str], ids: &str, message: &str| {
            let mut words = vec!["scan"];
            words.extend(flags);
            words.extend(["--patient-ids", ids]);
            let (out, stdout) = dry_run("ext-patient-bad", &profile, &words);
            let error = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{flags:?} {ids:?}: {error}");
            assert!(stdout.is_empty(), "nothing sent: {stdout}");
            assert!(error.contains(message), "{flags:?} {ids:?}: {error}");
        };
        let extended: &[&str] = &["--discover-extended"];
        let plain: &[&str] = &["--discover"];
        let both: &[&str] = &["--discover", "--discover-extended"];
        for flags in [extended, plain, both] {
            refused(flags, "750", "give its address too");
        }
        for ids in ["750/01", "750/07", "750/1F", "750/42", "751/2A"] {
            refused(extended, ids, "extended discovery asks");
        }
        refused(extended, "750/2A,750/2a", "750/2A is listed twice");
        for ids in [
            "750/", "750/2", "750/02A", "750/+A", "750/2G", "/2A", "750/2A/1",
        ] {
            refused(extended, ids, "isn't a request ID");
        }
        refused(plain, "750/2A", "needs --discover-extended");
        refused(extended, "712", "712 needs --discover");
        refused(&[], "750/2A", "--discover");
        let (out, stdout) = dry_run(
            "ext-patient-both",
            &profile,
            &[
                "scan",
                "--discover",
                "--discover-extended",
                "--patient-ids",
                "712,750/2A",
            ],
        );
        assert!(out.status.success(), "{stdout}");
        assert_eq!(count(&stdout, "712 03 22 F1 87"), 2, "{stdout}");
        assert_eq!(count(&stdout, "750 2A 03 22 F1 87"), 2, "{stdout}");
    }

    #[test]
    fn a_json_scan_lists_the_modules_discover_extended_found() {
        let (out, stdout, stderr, _) = run_against(
            car(),
            "ext-json",
            LOOK,
            &["--json", "scan", "--discover-extended"],
        );
        assert!(out.status.success(), "{stderr}");
        has(&stderr, &["758/2A found at 750/2A (not in profile)"]);
        let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let modules: Vec<_> = document["result"]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["name"].clone(), m.get("address").cloned()))
            .collect();
        assert_eq!(
            modules,
            [
                ("engine".into(), None),
                ("module-750/2A".into(), Some("2A".into())),
                ("module-750/40".into(), Some("40".into())),
            ]
        );
    }

    #[test]
    fn discover_extended_with_nothing_behind_the_id_finds_nothing() {
        let adapter = wifi_adapter_answering(|_, _| Vec::new());
        let (out, stdout, stderr, _) = run_against(
            adapter,
            "ext-silent",
            LOOK,
            &["scan", "--discover-extended"],
        );
        assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
        has(&stdout, &["extended discovery: 0 of 26 addresses answered"]);
        assert!(stderr.contains("nothing answered"), "{stderr}");
    }

    // Scan doesn't read a `kwp2000` module, so discovery's answer is the only one heard from it.
    #[test]
    fn a_listed_module_only_discover_extended_hears_is_an_answer() {
        let profile = format!(
            "{LOOK}\n[[module]]\nname = \"body\"\nrequest_id = 0x750\nresponse_id = 0x758\n\
             extended_address = 0x2A\nprotocol = \"kwp2000\"\n"
        );
        // Deaf to the first ask, only the patient recheck hears it.
        for (deaf, words) in [
            (0, &["scan", "--discover-extended"][..]),
            (0, &["--json", "scan", "--discover-extended"]),
            (
                1,
                &["scan", "--discover-extended", "--patient-ids", "750/2A"],
            ),
        ] {
            let mut asked = 0;
            let adapter = wifi_adapter_answering(move |header, frame| match (header, frame) {
                (0x750, [0x2A, request @ ..]) => {
                    asked += 1;
                    if asked > deaf {
                        vec![(0x758, module_answer(0x2A, request))]
                    } else {
                        Vec::new()
                    }
                }
                _ => Vec::new(),
            });
            let (out, stdout, stderr, audit) = run_against(adapter, "ext-kwp", &profile, words);
            assert!(out.status.success(), "{words:?}: {stdout}{stderr}");
            has(
                &format!("{stdout}{stderr}"),
                &["758/2A found at 750/2A (profile: body)"],
            );
            assert!(!stderr.contains("nothing answered"), "{words:?}: {stderr}");
            assert!(
                !audit.contains(r#""id":"750","address":"2A","payload":"19 02"#),
                "{words:?}: {audit}"
            );
        }
    }

    #[test]
    fn a_listed_module_only_discover_hears_is_an_answer() {
        let profile = format!(
            "{LOOK}{PASSES}\n[[module]]\nname = \"body\"\nrequest_id = 0x712\n\
             response_id = 0x77C\nprotocol = \"kwp2000\"\n"
        );
        let adapter = wifi_adapter_answering(|header, frame| match (header, frame) {
            (0x712, [0x22, 0xF1, 0x87]) => vec![(0x77C, b"\x62\xF1\x87PART".to_vec())],
            _ => Vec::new(),
        });
        let (out, stdout, stderr, audit) =
            run_against(adapter, "plain-kwp", &profile, &["scan", "--discover"]);
        assert!(out.status.success(), "{stdout}{stderr}");
        has(&stdout, &["77C found at 712 (profile: body), F187 PART"]);
        assert!(!stderr.contains("nothing answered"), "{stderr}");
        assert!(!audit.contains(r#""id":"712","payload":"19 02"#), "{audit}");
    }

    #[test]
    fn a_discovery_runs_log_drafts_the_modules_it_found() {
        let (_, _, stderr, audit) =
            run_against(car(), "ext-draft", LOOK, &["scan", "--discover-extended"]);
        let log = profile_file("ext-draft-log", &audit);
        let out = obdcracker(&["profile", "draft", log.to_str().unwrap()]);
        let _ = std::fs::remove_file(&log);
        assert!(out.status.success(), "{stderr}");
        let drafted = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(count(&drafted, "extended_address = "), 2, "{drafted}");
        let (out, stdout, stderr, _) = run_against(car(), "ext-drafted", &drafted, &["scan"]);
        assert!(out.status.success(), "{stderr}{drafted}");
        has(
            &stdout,
            &[
                "758/2A module 750/2A F187 GEAR",
                "758/40 module 750/40 F187 CAM",
            ],
        );
    }

    #[test]
    fn a_discovery_range_of_only_shared_ids_says_so() {
        let range = |first: u32, last: u32, more: &str| {
            format!(
                "{PROFILE}\n[discovery]\nfirst_request_id = {first}\nlast_request_id = {last}\n\
                 reply_offset = 0x8\n{more}"
            )
        };
        for (profile, words, message) in [
            (
                range(0x750, 0x750, ""),
                &["scan", "--discover"][..],
                "--discover has nothing to ask",
            ),
            // The wide range is 750 alone.
            (
                range(0x748, 0x74F, "wide_last_request_id = 0x750\n"),
                &["scan", "--discover", "--wide"],
                "--wide has nothing to ask",
            ),
        ] {
            let (out, stdout) = dry_run("ext-shared", &profile, words);
            let error = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{words:?}: {error}");
            assert!(stdout.is_empty(), "{stdout}");
            assert!(error.contains(message), "{error}");
            assert!(!error.contains("has none"), "{error}");
        }
    }
}

// ---- read-local -----------------------------------------------------------------------------

mod read_local {
    use super::*;
    use serde_json::{Value, json};

    // KWP2000 modules on normal and extended addressing, a UDS one and a TP2.0 one. The car it
    // fits has the A7's maker code.
    const PROFILE: &str = r#"
name = "kwp car"
bitrate = 500000

[vin]
wmi = ["WAU"]

[[module]]
name = "combination"
request_id = 0x7B0
response_id = 0x7B8
protocol = "kwp2000"

[[module]]
name = "body"
request_id = 0x750
response_id = 0x758
extended_address = 0x2A
protocol = "kwp2000"

[[module]]
name = "airbag"
request_id = 0x780
response_id = 0x788
protocol = "uds"

[[module]]
name = "steering"
request_id = 0x712
response_id = 0x77C
protocol = "tp20"
"#;

    fn profile(name: &str) -> String {
        profile_file(&format!("read-local-{name}"), PROFILE.as_bytes())
            .to_str()
            .unwrap()
            .to_owned()
    }

    // The combination at 7B0 answers `1A 88`, `21 01` and `18 00 FF 00`, refuses `21 02` and is
    // silent to everything else.
    fn adapter() -> SocketAddr {
        wifi_adapter_answering(|header, request| {
            let reply: &[u8] = match (header, request) {
                (0x7B0, [0x1A, 0x88]) => &[0x5A, 0x88, 0x41, 0x42],
                (0x7B0, [0x21, 0x01]) => &[0x61, 0x01, 0x41, 0x20, 0x22],
                (0x7B0, [0x21, 0x02]) => &[0x7F, 0x21, 0x31],
                (0x7B0, [0x18, 0x00, 0xFF, 0x00]) => &[0x58, 0x00],
                // The profile lists no engine at 7E0, so the check of the VIN is broadcast.
                (0x7DF, [0x09, 0x02]) => return vec![(0x7E8, [b"\x49\x02\x01", A7_VIN].concat())],
                _ => return a7_vin_check(header, request).unwrap_or_default(),
            };
            vec![(0x7B8, reply.to_vec())]
        })
    }

    fn run(name: &str, extra: &[&str], args: &[&str]) -> (Output, PathBuf) {
        let addr = adapter().to_string();
        let log = temp_log(&format!("read-local-{name}"));
        let profile = profile(name);
        let mut all = vec!["--tcp", &addr, "--profile", &profile];
        all.extend(["--audit-log", log.to_str().unwrap()]);
        all.extend(extra);
        all.push("read-local");
        all.extend(args);
        (obdcracker(&all), log)
    }

    // The KWP2000 requests the audit log says were sent.
    fn requests(log: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|line| line["dir"] == "tx" && line["id"] == "7B0")
            .map(|line| line["payload"].as_str().unwrap().to_owned())
            .collect()
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    #[test]
    fn each_read_is_printed_with_its_bytes_or_why_there_are_none() {
        let (out, log) = run(
            "text",
            &[],
            &[
                "--module",
                "combination",
                "--dtcs",
                "--local",
                "01,02",
                "--ident",
                "88",
            ],
        );
        assert!(out.status.success(), "{}", text(&out.stderr));
        // Identification first, then local IDs, then DTCs, however the options were given.
        assert_eq!(
            text(&out.stdout),
            "7B8 combination 1A 88 [88 41 42]\n\
             7B8 combination 21 01 [41 20 22] \"A \\\"\"\n\
             7B8 combination 21 02 (service 0x21 refused: request out of range (0x31))\n\
             7B8 combination 18 00 FF 00 [00]\n"
        );
        assert_eq!(requests(&log), ["1A 88", "21 01", "21 02", "18 00 FF 00"]);
    }

    #[test]
    fn two_silent_requests_stop_the_run_and_what_is_left_is_named() {
        let (out, log) = run(
            "silent",
            &[],
            &["--module", "combination", "--local", "07,08,09", "--dtcs"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(requests(&log), ["21 07", "21 08"]);
        assert_eq!(
            text(&out.stdout),
            "7B8 combination 21 07 (no reply)\n7B8 combination 21 08 (no reply)\n"
        );
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(
                "stopped: two requests in a row got no reply; not read: 21 09, 18 00 FF 00"
            ),
            "{stderr}"
        );
        assert!(
            stderr.contains("combination answered nothing: check the ignition and the adapter"),
            "{stderr}"
        );
    }

    #[test]
    fn a_reply_that_may_be_late_says_so() {
        let (out, _) = run(
            "late",
            &[],
            &["--module", "combination", "--ident", "87,88"],
        );
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert_eq!(
            text(&out.stdout),
            "7B8 combination 1A 87 (no reply)\n\
             7B8 combination 1A 88 [88 41 42] (may answer an earlier request)\n"
        );
    }

    #[test]
    fn a_module_that_only_refuses_exits_1() {
        let (out, _) = run(
            "refused",
            &[],
            &["--module", "combination", "--local", "02"],
        );
        assert_eq!(out.status.code(), Some(1));
        let stderr = text(&out.stderr);
        assert!(!stderr.contains("answered nothing"), "{stderr}");
    }

    #[test]
    fn json_holds_each_request_and_what_it_got() {
        let (out, _) = run(
            "json",
            &["--json"],
            &["--module", "combination", "--local", "01,07,08,09"],
        );
        assert!(out.status.success(), "{}", text(&out.stderr));
        let document: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(document["schema"], 3);
        assert_eq!(document["command"], "read-local");
        assert_eq!(
            document["result"],
            json!({
                "module": {"name": "combination", "request_id": "7B0", "response_id": "7B8"},
                "local": {
                    "reads": [
                        {"request": "21 01", "data": {"value": "41 20 22"}, "out_of_step": false},
                        {"request": "21 07", "data": {"error": "NoReply"}, "out_of_step": false},
                        {"request": "21 08", "data": {"error": "NoReply"}, "out_of_step": false},
                    ],
                    "stop": "Silent",
                    "not_read": ["21 09"],
                },
            })
        );
    }

    #[test]
    fn a_car_the_profile_does_not_fit_is_not_read() {
        let addr = wifi_adapter_answering(|header, request| match (header, request) {
            (0x7DF, [0x01, 0x00]) => vec![(0x7E8, vec![0x41, 0x00, 0, 0, 0, 0])],
            (0x7DF, [0x09, 0x02]) => vec![(0x7E8, VIN_OF_ANOTHER_MAKE.to_vec())],
            _ => Vec::new(),
        })
        .to_string();
        let log = temp_log("read-local-vin");
        let profile = profile("vin");
        let out = obdcracker(&[
            "--tcp",
            &addr,
            "--profile",
            &profile,
            "--audit-log",
            log.to_str().unwrap(),
            "read-local",
            "--module",
            "combination",
            "--dtcs",
        ]);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
        assert_eq!(requests(&log), [""; 0]);
    }

    const VIN_OF_ANOTHER_MAKE: &[u8] = b"\x49\x02\x011HGBH41JXMN109186";

    #[test]
    fn a_dry_run_lists_every_frame() {
        let log = temp_log("read-local-dry");
        let profile = profile("dry");
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            &profile,
            "--audit-log",
            log.to_str().unwrap(),
            "read-local",
            "--module",
            "body",
            "--ident",
            "88",
            "--local",
            "01,02,03",
            "--dtcs",
        ]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let stdout = text(&out.stdout);
        // Nothing answers a dry run, yet the frames past the second are listed too.
        for frame in [
            "750 2A 02 1A 88",
            "750 2A 02 21 01",
            "750 2A 02 21 02",
            "750 2A 02 21 03",
            "750 2A 04 18 00 FF 00",
        ] {
            assert!(stdout.contains(frame), "{frame}: {stdout}");
        }
        assert!(stdout.contains("dry run: nothing was sent"), "{stdout}");
        assert!(
            stdout.contains("stops after two in a row get no reply"),
            "{stdout}"
        );
        assert!(!stdout.contains("no reply)"), "{stdout}");
    }

    #[test]
    fn the_simulated_venza_modules_are_asked_on_their_addresses() {
        let log = temp_log("read-local-sim");
        let out = obdcracker(&[
            "--sim",
            "venza",
            "--audit-log",
            log.to_str().unwrap(),
            "read-local",
            "--module",
            "module 750/90",
            "--ident",
            "88",
        ]);
        // The simulated Venza has no answers for it.
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
        assert_eq!(text(&out.stdout), "758/90 module 750/90 1A 88 (no reply)\n");
    }

    #[test]
    fn what_cant_be_read_is_refused_before_anything_is_sent() {
        let profile = profile("bad");
        let many = |count: u8| {
            (0..count)
                .map(|n| format!("{n:02X}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let (most, too_many) = (many(31), many(32));
        for (args, says) in [
            (&[][..], "required"),
            (
                &["--ident", "88", "--ident", "88"],
                "1A 88 is asked for twice",
            ),
            (&["--local", "01,01"], "21 01 is asked for twice"),
            (&["--ident", "8"], "two hex digits"),
            (&["--ident", "188"], "two hex digits"),
            (&["--local", "+1"], "two hex digits"),
            (&["--local", ""], "two hex digits"),
            (&["--local", &too_many, "--dtcs"], "at most 32"),
        ] {
            let mut all = vec!["--dry-run", "--profile", &profile, "read-local"];
            all.extend(["--module", "combination"]);
            all.extend(args);
            let out = obdcracker(&all);
            let stderr = text(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
            assert!(stderr.contains(says), "{args:?}: {stderr}");
            assert!(out.stdout.is_empty(), "{args:?}");
        }
        let out = obdcracker(&[
            "--dry-run",
            "--profile",
            &profile,
            "read-local",
            "--module",
            "combination",
            "--local",
            &most,
            "--dtcs",
        ]);
        assert!(out.status.success(), "{}", text(&out.stderr));
    }

    #[test]
    fn each_command_refuses_the_other_protocols_module_and_names_one_for_it() {
        let profile = profile("protocols");
        let refused = |args: &[&str]| {
            let mut all = vec!["--dry-run", "--profile", &profile];
            all.extend(args);
            let out = obdcracker(&all);
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert!(out.stdout.is_empty(), "{args:?}");
            text(&out.stderr)
        };
        let uds = refused(&["read-local", "--module", "airbag", "--dtcs"]);
        assert!(
            uds.contains("airbag isn't a kwp2000 module, which read-local needs")
                && uds.contains("read-dids"),
            "{uds}"
        );
        let tp20 = refused(&["read-local", "--module", "steering", "--dtcs"]);
        assert!(tp20.contains("scan --discover-tp20"), "{tp20}");
        for args in [
            &["read-dids", "--module", "combination", "--did", "F187"][..],
            &["sweep", "--module", "combination", "--range", "0600-0601"],
            &["dtc", "--module", "combination", "--code", "0016A0"],
            &["live", "--did", "combination:F187", "--duration", "1s"],
        ] {
            let said = refused(args);
            assert!(
                said.contains("combination isn't plain UDS") && said.contains("read-local"),
                "{args:?}: {said}"
            );
        }
        let out = obdcracker(&["--dry-run", "read-local", "--module", "engine", "--dtcs"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(text(&out.stderr).contains("needs a profile"));
    }
}
