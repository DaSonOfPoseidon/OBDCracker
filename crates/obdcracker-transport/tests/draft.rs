//! Drafting a profile from an audit log: each rule for what goes in and what is left out.
#![cfg(feature = "serde")]

use std::fmt::Write as _;

use obdcracker_profile::draft::Draft;
use obdcracker_profile::{Decode, DidDef, DidSession, Module, Profile, ProfileError, Protocol};
use obdcracker_transport::audit_log;
use obdcracker_transport::draft::{self, DraftError, Options};
use obdcracker_transport::hex;
use proptest::prelude::*;

const VIN: &str = "WVWZZZ1KZAW000001";

fn line(fields: &str) -> String {
    format!(r#"{{"ts_ms":1,{fields},"link":"usb-serial"}}"#)
}

// The same line, logged at `ts_ms`.
fn at(ts_ms: u64, line: &str) -> String {
    line.replacen("\"ts_ms\":1,", &format!("\"ts_ms\":{ts_ms},"), 1)
}

fn tx(id: &str, payload: &str) -> String {
    line(&format!(r#""dir":"tx","id":"{id}","payload":"{payload}""#))
}

fn rx(id: &str, payload: &str) -> String {
    line(&format!(r#""dir":"rx","id":"{id}","payload":"{payload}""#))
}

fn cmd(command: &str, answer: &str) -> String {
    line(&format!(
        r#""dir":"cmd","cmd":"{command}","answer":"{answer}""#
    ))
}

// A single DID's read and its positive reply.
fn read(request: &str, reply: &str, did: u16, data: &[u8]) -> [String; 2] {
    let did = hex(&did.to_be_bytes());
    [
        tx(request, &format!("22 {did}")),
        rx(reply, &format!("62 {did} {}", hex(data))),
    ]
}

fn drafted_with(lines: &[String], options: &Options) -> Result<Draft, DraftError> {
    let mut log = String::new();
    for line in lines {
        writeln!(log, "{line}").unwrap();
    }
    draft::from_log(&audit_log::parse(log.as_bytes()).unwrap(), options)
}

fn options(bitrate: Option<u32>) -> Options {
    let mut options = Options::new("car");
    options.bitrate = bitrate;
    options
}

fn drafted(lines: &[String]) -> Draft {
    drafted_with(lines, &options(Some(500_000))).unwrap()
}

fn ids(draft: &Draft) -> Vec<(u32, u32)> {
    draft
        .profile
        .modules
        .iter()
        .map(|m| (m.request_id, m.response_id))
        .collect()
}

fn only_module(draft: &Draft) -> &Module {
    assert_eq!(draft.profile.modules.len(), 1, "{draft:?}");
    &draft.profile.modules[0]
}

fn did(module: &Module, id: u16) -> &DidDef {
    module
        .dids
        .iter()
        .find(|d| d.id == id)
        .unwrap_or_else(|| panic!("no {id:04X} in {module:?}"))
}

fn notes(draft: &Draft) -> String {
    draft.notes.join("\n")
}

#[test]
fn a_reply_counts_only_when_it_answers_the_last_request() {
    let draft = drafted(&[
        // Nothing has been asked yet.
        rx("77A", "62 F1 87 41"),
        tx("714", "22 F1 87"),
        // Another DID's reply, and another service's.
        rx("77E", "62 F1 89 41"),
        rx("77E", "59 02 AF"),
        tx("710", "22 F1 89"),
        rx("77A", "62 F1 89 41"),
        // Late: the last request is now this one.
        rx("77E", "62 F1 87 41"),
        tx("746", "22 06 00"),
    ]);
    assert_eq!(ids(&draft), [(0x710, 0x77A)]);
}

#[test]
fn flow_control_isnt_a_request() {
    let [request, reply] = read("710", "77A", 0xF187, b"ABC");
    let draft = drafted(&[request, tx("710", "30 00 00"), reply]);
    assert_eq!(ids(&draft), [(0x710, 0x77A)]);
    assert_eq!(did(only_module(&draft), 0xF187).length, Some(3));
}

#[test]
fn response_pending_keeps_the_request_open() {
    let draft = drafted(&[
        tx("710", "22 F1 87"),
        rx("77A", "7F 22 78"),
        rx("77A", "7F 22 78"),
        rx("77A", "62 F1 87 41"),
    ]);
    assert_eq!(did(only_module(&draft), 0xF187).length, Some(1));
}

#[test]
fn only_response_pending_is_no_answer() {
    let draft = drafted(&[tx("710", "22 F1 87"), rx("77A", "7F 22 78")]);
    assert_eq!(ids(&draft), []);
    assert!(notes(&draft).contains("710"), "{}", notes(&draft));
}

#[test]
fn modules_that_share_an_id_are_left_out() {
    let pairs: [[(&str, &str); 2]; 3] = [
        // A request ID with two reply IDs.
        [("710", "77A"), ("710", "77B")],
        // A reply ID with two request IDs.
        [("710", "77A"), ("711", "77A")],
        // One module's reply ID is another's request ID.
        [("710", "714"), ("714", "77E")],
    ];
    for [first, second] in pairs {
        let mut lines = Vec::new();
        for (request, reply) in [first, second] {
            lines.extend(read(request, reply, 0xF187, b"A"));
        }
        lines.extend(read("746", "7B0", 0xF187, b"A"));
        let draft = drafted(&lines);
        assert_eq!(ids(&draft), [(0x746, 0x7B0)], "{first:?} {second:?}");
        let notes = notes(&draft);
        for (request, reply) in [first, second] {
            assert!(
                notes.contains(&format!("{request} answered on {reply}")),
                "{notes}"
            );
        }
    }
}

#[test]
fn a_module_on_an_id_no_profile_takes_is_left_out() {
    let mut lines = Vec::new();
    lines.extend(read("123", "12B", 0xF187, b"A"));
    lines.extend(read("710", "6FF", 0xF187, b"A"));
    let draft = drafted(&lines);
    assert_eq!(ids(&draft), []);
    let notes = notes(&draft);
    assert!(notes.contains("6FF"), "{notes}");
}

#[test]
fn the_protocol_follows_what_the_module_answered() {
    let uds = [
        ("22 F1 87", "62 F1 87 41"),
        ("19 02 AF", "59 02 AF"),
        ("22 F1 87", "7F 22 31"),
        ("19 02 AF", "7F 19 22"),
    ];
    for (request, reply) in uds {
        let draft = drafted(&[tx("710", request), rx("77A", reply)]);
        assert_eq!(only_module(&draft).protocol, Protocol::Uds, "{reply}");
        assert!(!draft.header.join("\n").contains("kwp2000"), "{reply}");
    }
    let draft = drafted(&[
        tx("710", "22 F1 87"),
        rx("77A", "7F 22 11"),
        tx("710", "19 02 AF"),
        rx("77A", "7F 19 11"),
    ]);
    assert_eq!(only_module(&draft).protocol, Protocol::Kwp2000);
    let header = draft.header.join("\n");
    assert!(
        header.contains("module 710") && header.contains("unconfirmed"),
        "{header}"
    );
    // One other answer is enough to show UDS.
    let draft = drafted(&[
        tx("710", "22 F1 87"),
        rx("77A", "7F 22 11"),
        tx("710", "19 02 AF"),
        rx("77A", "59 02 AF"),
    ]);
    assert_eq!(only_module(&draft).protocol, Protocol::Uds);
}

// What module 710 is drafted as from these requests and replies, and the header's lines on it.
fn protocol_of(exchanges: &[(&str, &str)]) -> (Protocol, String) {
    let lines: Vec<String> = exchanges
        .iter()
        .flat_map(|&(request, reply)| [tx("710", request), rx("77A", reply)])
        .collect();
    let draft = drafted(&lines);
    let about: Vec<&str> = draft
        .header
        .iter()
        .map(String::as_str)
        .filter(|line| line.starts_with("module 710"))
        .collect();
    (only_module(&draft).protocol, about.join("\n"))
}

#[test]
fn a_module_that_sent_only_general_rejects_is_unconfirmed() {
    let did = ("22 F1 87", "7F 22 10");
    let dtc = ("19 02 AF", "7F 19 10");
    let pending = ("22 F1 87", "7F 22 78");
    for exchanges in [&[did][..], &[dtc], &[did, dtc], &[pending, did]] {
        let (protocol, header) = protocol_of(exchanges);
        assert_eq!(protocol, Protocol::Uds, "{exchanges:?}");
        assert_eq!(
            header,
            "module 710: uds is unconfirmed, it answered only \"general reject\" to UDS reads.",
            "{exchanges:?}"
        );
    }
    // Any other answer shows UDS, before or after.
    for other in [("22 F1 89", "7F 22 31"), ("22 F1 89", "62 F1 89 41")] {
        for exchanges in [[did, other], [other, did]] {
            assert_eq!(
                protocol_of(&exchanges),
                (Protocol::Uds, String::new()),
                "{exchanges:?}"
            );
        }
    }
}

#[test]
fn general_rejects_beside_service_not_supported_leave_kwp2000_unconfirmed() {
    let rejected = ("22 F1 87", "7F 22 10");
    let unsupported = ("19 02 AF", "7F 19 11");
    for exchanges in [[rejected, unsupported], [unsupported, rejected]] {
        let (protocol, header) = protocol_of(&exchanges);
        assert_eq!(protocol, Protocol::Kwp2000, "{exchanges:?}");
        assert_eq!(
            header,
            "module 710: kwp2000 is unconfirmed, it answered only \"service not supported\" and \
             \"general reject\" to UDS reads.",
            "{exchanges:?}"
        );
    }
    let (_, header) = protocol_of(&[unsupported]);
    assert_eq!(
        header,
        "module 710: kwp2000 is unconfirmed, it answered only \"service not supported\" to UDS reads."
    );
}

#[test]
fn a_module_that_answered_only_obd_is_a_note() {
    let draft = drafted(&[
        tx("7DF", "09 02"),
        rx("7EA", &format!("49 02 01 {}", hex(VIN.as_bytes()))),
        tx("7E1", "09 04"),
        rx("7E9", "7F 09 11"),
    ]);
    assert_eq!(ids(&draft), []);
    let notes = notes(&draft);
    assert!(
        notes.contains("7E1") && notes.contains("7E2") && notes.contains("OBD-II"),
        "{notes}"
    );
}

#[test]
fn a_session_answer_alone_makes_no_module() {
    let draft = drafted(&[tx("710", "3E 00"), rx("77A", "7E 00")]);
    assert_eq!(ids(&draft), []);
    assert!(notes(&draft).contains("710"), "{}", notes(&draft));
}

#[test]
fn engine_and_transmission_are_named_and_modules_are_in_order() {
    let mut lines = Vec::new();
    for (request, reply) in [("7E1", "7E9"), ("714", "77E"), ("7E0", "7E8")] {
        lines.extend(read(request, reply, 0xF187, b"A"));
    }
    let draft = drafted(&lines);
    let names: Vec<&str> = draft.profile.modules.iter().map(|m| &*m.name).collect();
    assert_eq!(names, ["module 714", "engine", "transmission"]);
    assert_eq!(draft.profile.name, "car");
    assert_eq!(draft.profile.discovery, None);
}

#[test]
fn a_did_gets_a_length_only_when_every_sample_agrees() {
    let mut lines = Vec::new();
    lines.extend(read("710", "77A", 0x0600, &[1, 2]));
    lines.extend(read("710", "77A", 0x0600, &[3, 4]));
    lines.extend(read("710", "77A", 0x0601, &[1, 2]));
    lines.extend(read("710", "77A", 0x0601, &[1, 2, 3]));
    // Longer than a length can say.
    lines.extend(read("710", "77A", 0x0602, &vec![0; 0x1_0000]));
    // Refused, and a reply with no data.
    lines.push(tx("710", "22 06 03"));
    lines.push(rx("77A", "7F 22 31"));
    lines.push(tx("710", "22 06 04"));
    lines.push(rx("77A", "62 06 04"));
    let draft = drafted(&lines);
    let module = only_module(&draft);
    assert_eq!(did(module, 0x0600).length, Some(2));
    assert_eq!(did(module, 0x0601).length, None);
    assert_eq!(did(module, 0x0602).length, None);
    let listed: Vec<u16> = module.dids.iter().map(|d| d.id).collect();
    assert_eq!(listed, [0x0600, 0x0601, 0x0602]);
}

#[test]
fn a_did_is_text_when_the_standard_says_so_or_every_sample_prints() {
    let mut lines = Vec::new();
    // Text by the standard, though this car has no value set.
    lines.extend(read("710", "77A", 0xF187, &[0, 0]));
    lines.extend(read("710", "77A", 0xF190, &[b'-'; 17]));
    lines.extend(read("710", "77A", 0x0600, b"AB \0"));
    lines.extend(read("710", "77A", 0x0601, b"AB"));
    lines.extend(read("710", "77A", 0x0601, &[0xFF, 0x41]));
    lines.extend(read("710", "77A", 0x0602, &[0, 0]));
    lines.extend(read("710", "77A", 0xF18B, &[0x13, 0x11, 0x19]));
    let draft = drafted(&lines);
    let module = only_module(&draft);
    assert_eq!(did(module, 0xF187).decode, Decode::Text);
    assert_eq!(did(module, 0xF190).decode, Decode::Text);
    assert_eq!(did(module, 0xF190).length, Some(17));
    assert_eq!(did(module, 0x0600).decode, Decode::Text);
    assert_eq!(did(module, 0x0601).decode, Decode::Hex);
    assert_eq!(did(module, 0x0602).decode, Decode::Hex);
    assert_eq!(did(module, 0xF18B).decode, Decode::Hex);
    assert_eq!(did(module, 0xF187).name, "spare part number");
    assert_eq!(did(module, 0xF190).name, "VIN");
    assert_eq!(did(module, 0x0600).name, "DID 0600");
}

#[test]
fn a_multi_did_read_shows_uds_and_no_lengths() {
    let draft = drafted(&[
        tx("710", "22 F1 87 F1 89"),
        rx("77A", "62 F1 87 41 F1 89 42"),
    ]);
    let module = only_module(&draft);
    assert_eq!(module.protocol, Protocol::Uds);
    assert_eq!(module.dids, []);
    let notes = notes(&draft);
    assert!(notes.contains("F187") && notes.contains("F189"), "{notes}");
}

// The DIDs of module 710 drafted from a read of 0600, `between`, then a read of 0601.
fn dids_after(between: &[String]) -> Draft {
    let mut lines = Vec::new();
    lines.extend(read("710", "77A", 0x0600, &[1]));
    lines.extend_from_slice(between);
    lines.extend(read("710", "77A", 0x0601, &[1]));
    drafted(&lines)
}

fn listed(draft: &Draft) -> Vec<u16> {
    let module = only_module(draft);
    assert!(
        module.dids.iter().all(|d| d.session == DidSession::Default),
        "{module:?}"
    );
    module.dids.iter().map(|d| d.id).collect()
}

#[test]
fn a_did_read_in_the_extended_session_is_left_out() {
    let enter = [tx("710", "10 03"), rx("77A", "50 03 00 32 01 F4")];
    let draft = dids_after(&enter);
    assert_eq!(listed(&draft), [0x0600]);
    let notes = notes(&draft);
    assert!(
        notes.contains("0601") && notes.contains("extended"),
        "{notes}"
    );
    assert!(!draft.to_toml().unwrap().contains("session"));

    // Unanswered, the module may still have switched.
    assert_eq!(listed(&dids_after(&enter[..1])), [0x0600]);
}

#[test]
fn a_did_read_back_in_the_default_session_is_listed() {
    let back = [
        tx("710", "10 03"),
        rx("77A", "50 03"),
        tx("710", "10 01"),
        rx("77A", "50 01"),
    ];
    assert_eq!(listed(&dids_after(&back)), [0x0600, 0x0601]);
    // A refused switch never left the default session.
    let refused = [tx("710", "10 03"), rx("77A", "7F 10 22")];
    assert_eq!(listed(&dids_after(&refused)), [0x0600, 0x0601]);
    // Another module's extended session says nothing about this one.
    let other = [tx("714", "10 03"), rx("77E", "50 03")];
    assert_eq!(listed(&dids_after(&other)), [0x0600, 0x0601]);
}

// What is listed when 0x0601 is read `quiet` ms after the last frame of `between`.
fn listed_after_quiet(between: &[String], quiet: u64) -> Vec<u16> {
    let mut lines = read("710", "77A", 0x0600, &[1, 2, 3]).to_vec();
    lines.extend_from_slice(between);
    lines.extend(read("710", "77A", 0x0601, &[1, 2, 3]).map(|line| at(1 + quiet, &line)));
    listed(&drafted(&lines))
}

#[test]
fn only_a_quiet_module_has_left_the_extended_session() {
    let enter = [tx("710", "10 03"), rx("77A", "50 03")];
    assert_eq!(listed_after_quiet(&enter, 10_000), [0x0600]);
    assert_eq!(listed_after_quiet(&enter, 10_001), [0x0600, 0x0601]);
    // Unanswered, it may still have switched.
    assert_eq!(listed_after_quiet(&enter[..1], 10_000), [0x0600]);

    // An adapter reset says nothing about the module.
    let [request, reply] = enter;
    let reset = [request.clone(), reply.clone(), cmd("ATZ", "ELM327 v1.4b")];
    assert_eq!(listed_after_quiet(&reset, 3_000), [0x0600]);

    // Whatever it hears or says keeps it there: its own requests, a broadcast, a late reply.
    for kept in [
        at(9_000, &tx("710", "3E 80")),
        at(9_000, &tx("7DF", "01 00")),
        at(9_000, &rx("77A", "7F 10 78")),
    ] {
        let awake = [request.clone(), reply.clone(), kept];
        assert_eq!(listed_after_quiet(&awake, 15_000), [0x0600], "{awake:?}");
    }
    // Another module's traffic doesn't.
    let other = [
        request.clone(),
        reply.clone(),
        at(9_000, &tx("714", "3E 80")),
    ];
    assert_eq!(listed_after_quiet(&other, 15_000), [0x0600, 0x0601]);
    // A slow reply is to a request the module heard in time, and restarts the count.
    let [slow_request, slow_reply] = read("710", "77A", 0x0602, &[1, 2, 3]);
    let slow = [
        request.clone(),
        reply.clone(),
        at(9_000, &slow_request),
        at(20_500, &cmd("ATDPN", "6")),
        at(21_000, &slow_reply),
    ];
    assert_eq!(listed_after_quiet(&slow, 30_999), [0x0600]);
    assert_eq!(listed_after_quiet(&slow, 31_000), [0x0600, 0x0601]);
    // So does its answer to a broadcast.
    let broadcast = [
        tx("7E0", "10 03"),
        rx("7E8", "50 03"),
        at(1_000, &tx("7DF", "01 00")),
        at(5_000, &rx("7E8", "41 00 00 00 00 01")),
    ];
    for (time, expected) in [(15_000, &[][..]), (15_001, &[0x0601])] {
        let mut lines = broadcast.to_vec();
        lines.extend(read("7E0", "7E8", 0x0601, &[1]).map(|line| at(time, &line)));
        assert_eq!(listed(&drafted(&lines)), expected, "{time}");
    }
    // A clock set back shows no quiet time.
    let ahead = [at(50_000, &request), at(50_000, &reply)];
    assert_eq!(listed_after_quiet(&ahead, 1), [0x0600]);
}

#[test]
fn an_extended_read_changes_nothing_about_a_default_one() {
    let mut lines = Vec::new();
    lines.extend(read("710", "77A", 0x0600, b"AB"));
    lines.push(tx("710", "10 03"));
    lines.push(rx("77A", "50 03"));
    lines.extend(read("710", "77A", 0x0600, &[0, 1, 2]));
    let draft = drafted(&lines);
    let kept = did(only_module(&draft), 0x0600).clone();
    assert_eq!((kept.length, kept.decode), (Some(2), Decode::Text));
    assert!(!notes(&draft).contains("0600"), "{}", notes(&draft));
}

fn assert_no_vin(draft: &Draft) {
    let shown = format!("{}\n{}", draft.to_toml().unwrap(), notes(draft));
    assert!(!shown.contains(VIN), "{shown}");
    assert!(!shown.contains(&VIN[3..]), "{shown}");
    assert!(!shown.contains(&hex(&VIN.as_bytes()[3..])), "{shown}");
}

#[test]
fn the_vin_gives_only_its_manufacturer_code() {
    let from_did = read("710", "77A", 0xF190, VIN.as_bytes()).to_vec();
    let mut from_obd = vec![
        tx("7DF", "09 02"),
        rx("7E8", &format!("49 02 01 {}", hex(VIN.as_bytes()))),
    ];
    from_obd.extend(read("710", "77A", 0xF187, b"A"));
    for lines in [from_did, from_obd] {
        let draft = drafted(&lines);
        let rule = draft.profile.vin.clone().unwrap();
        assert_eq!(rule.wmi, ["WVW"]);
        assert_eq!((rule.vds, rule.years), (None, None));
        let header = draft.header.join("\n");
        assert!(header.contains("WVW**************"), "{header}");
        assert_no_vin(&draft);
    }
}

#[test]
fn two_vins_in_one_log_are_an_error() {
    let mut lines = Vec::new();
    lines.extend(read("710", "77A", 0xF190, VIN.as_bytes()));
    lines.extend(read("714", "77E", 0xF190, VIN.as_bytes()));
    lines.extend(read("746", "7B0", 0xF190, b"WVWZZZ1KZAW000002"));
    let error = drafted_with(&lines, &options(Some(500_000))).unwrap_err();
    assert_eq!(
        error,
        DraftError::TwoVins {
            first_line: 2,
            line: 6
        }
    );
    assert!(!error.to_string().contains("WVW"), "{error}");
}

#[test]
fn a_vin_reply_that_holds_no_vin_gives_no_rule() {
    for data in [&[b'-'; 17][..], &[0xFF; 17], b"not a VIN"] {
        let draft = drafted(&read("710", "77A", 0xF190, data));
        assert_eq!(draft.profile.vin, None, "{data:?}");
        assert!(
            draft.header.iter().any(|line| {
                line == "VIN: no read of the VIN by itself gave one, so there is no [vin] table."
            }),
            "{:?}",
            draft.header
        );
    }
}

#[test]
fn a_malformed_vin_gives_no_length() {
    // As data of the DID it would list F190 with a length no VIN has.
    let mut lines = read("7E0", "7E8", 0xF190, &[0xFF]).to_vec();
    lines.extend(read("7E0", "7E8", 0xF187, b"AB"));
    let draft = drafted(&lines);
    assert_eq!(listed(&draft), [0xF187]);
    assert!(notes(&draft).contains("no valid VIN"), "{}", notes(&draft));

    // One with no data at all is noted too.
    let empty = drafted(&[tx("7E0", "22 F1 90"), rx("7E8", "62 F1 90")]);
    assert_eq!(listed(&empty), [] as [u16; 0]);
    assert!(notes(&empty).contains("no valid VIN"), "{}", notes(&empty));
    assert!(!notes(&empty).contains("no data"), "{}", notes(&empty));

    // Nor does it spoil the length good reads gave. A filler VIN has the real one.
    for data in [VIN.as_bytes(), &[b'-'; 17]] {
        let mut lines = read("7E0", "7E8", 0xF190, data).to_vec();
        lines.extend(read("7E0", "7E8", 0xF190, &[0xFF]));
        assert_eq!(did(only_module(&drafted(&lines)), 0xF190).length, Some(17));
    }
}

#[test]
fn a_standard_text_did_that_isnt_text_gives_no_length() {
    for id in [0xF187, 0xF189, 0xF197] {
        let bad = read("710", "77A", id, &[0x01, 0xFF]);
        let mut lines = read("710", "77A", 0x0600, &[1]).to_vec();
        lines.extend(bad.clone());
        let draft = drafted(&lines);
        assert_eq!(listed(&draft), [0x0600]);
        let notes = notes(&draft);
        assert!(
            notes.contains(&format!("{id:04X}")) && notes.contains("text"),
            "{notes}"
        );

        // A good read lists it, with its own length, whichever comes first.
        let good = read("710", "77A", id, b"4G0  ");
        for lines in [[good.clone(), bad.clone()], [bad.clone(), good.clone()]] {
            let draft = drafted(&lines.concat());
            assert_eq!(did(only_module(&draft), id).length, Some(5));
        }
    }
    // Padding alone is a value that isn't set, of the real length.
    let unset = drafted(&read("710", "77A", 0xF187, &[0; 11]));
    assert_eq!(did(only_module(&unset), 0xF187).length, Some(11));
}

// A read of one DID, answered with no data.
fn empty_read(did: u16) -> [String; 2] {
    let did = hex(&did.to_be_bytes());
    [
        tx("710", &format!("22 {did}")),
        rx("77A", &format!("62 {did}")),
    ]
}

#[test]
fn a_did_answered_with_no_data_is_noted() {
    // One ISO 14229-1 makes text, and one of the manufacturer's.
    for id in [0xF187, 0x0600] {
        let empty = empty_read(id);
        let mut lines = read("710", "77A", 0x0601, &[1]).to_vec();
        lines.extend(empty.clone());
        let draft = drafted(&lines);
        assert_eq!(listed(&draft), [0x0601]);
        assert_eq!(
            draft.notes,
            [format!(
                "module 710: left out DID {id:04X}, answered with no data"
            )]
        );

        // A good read lists it, with its own length, whichever comes first.
        let good = read("710", "77A", id, b"4G0  ");
        for lines in [[good.clone(), empty.clone()], [empty.clone(), good.clone()]] {
            let draft = drafted(&lines.concat());
            assert_eq!(did(only_module(&draft), id).length, Some(5));
            assert_eq!(draft.notes, [] as [&str; 0]);
        }
    }
}

#[test]
fn a_did_answered_with_no_data_gets_one_note() {
    let only_note = |lines: &[[String; 2]], why: &str| {
        let draft = drafted(&lines.concat());
        assert_eq!(listed(&draft), [] as [u16; 0]);
        assert_eq!(
            draft.notes,
            [format!("module 710: left out DID F187, {why}")]
        );
    };
    let empty = empty_read(0xF187);

    let malformed = read("710", "77A", 0xF187, &[0x01, 0xFF]);
    only_note(
        &[empty.clone(), malformed],
        "answered with something other than the text ISO 14229-1 says it holds",
    );

    let enter = [tx("710", "10 03"), rx("77A", "50 03 00 32 01 F4")];
    let good = read("710", "77A", 0xF187, b"4G0");
    only_note(&[empty, enter, good], "read only in the extended session");

    // Asked for with other DIDs too, which alone would be noted.
    let grouped = [
        tx("710", "22 F1 87 06 00"),
        rx("77A", "62 F1 87 41 06 00 41"),
    ];
    let draft = drafted(&[grouped, empty_read(0xF187), empty_read(0x0600)].concat());
    assert_eq!(
        draft.notes,
        ["module 710: left out DIDs 0600, F187, answered with no data"]
    );
}

// A refused read of one DID.
fn refused_read(did: &str) -> [String; 2] {
    [tx("710", &format!("22 {did}")), rx("77A", "7F 22 31")]
}

// An answered read of F187 and 0600 together.
fn grouped_read() -> [String; 2] {
    [
        tx("710", "22 F1 87 06 00"),
        rx("77A", "62 F1 87 41 06 00 41"),
    ]
}

const GROUPED_ONLY: &str = "asked for only with other DIDs, which gives no lengths";

#[test]
fn a_did_refused_alone_isnt_noted_as_asked_for_only_with_others() {
    let notes_of = |lines: &[[String; 2]]| drafted(&lines.concat()).notes;
    let expected = [
        format!("module 710: left out DID F187, {GROUPED_ONLY}"),
        "module 710: left out DID 0600, refused when asked for by itself".to_owned(),
    ];
    let (grouped, refused) = (grouped_read(), refused_read("06 00"));
    assert_eq!(notes_of(&[grouped.clone(), refused.clone()]), expected);
    assert_eq!(notes_of(&[refused.clone(), grouped.clone()]), expected);
    let pending = [tx("710", "22 06 00"), rx("77A", "7F 22 78")];
    let late = [pending[0].clone(), pending[1].clone(), refused[1].clone()];
    assert_eq!(
        drafted(&[grouped.to_vec(), late.to_vec()].concat()).notes,
        expected
    );
}

#[test]
fn a_refused_did_is_noted_only_when_also_asked_for_with_others() {
    let listed_one = read("710", "77A", 0x0601, b"A");
    let alone = drafted(&[listed_one.clone(), refused_read("06 00")].concat());
    assert_eq!(alone.notes, [] as [&str; 0]);

    // A refused read of several refuses none of them in particular.
    let refused_group = [tx("710", "22 F1 87 06 00"), rx("77A", "7F 22 31")];
    let lines = [listed_one.clone(), refused_group.clone()].concat();
    assert_eq!(drafted(&lines).notes, [] as [&str; 0]);
    let lines = [listed_one, refused_group, refused_read("06 00")].concat();
    assert_eq!(drafted(&lines).notes, [] as [&str; 0]);
}

#[test]
fn a_did_also_refused_alone_gets_one_note() {
    let grouped = [
        tx("710", "22 F1 87 06 00"),
        rx("77A", "62 F1 87 41 06 00 41"),
    ];
    let refused = [refused_read("F1 87"), refused_read("06 00")].concat();

    // Read, before or after the refusal, it is listed.
    let good = read("710", "77A", 0x0600, b"A");
    for lines in [
        [refused.clone(), good.to_vec()].concat(),
        [good.to_vec(), refused.clone()].concat(),
    ] {
        let draft = drafted(&[grouped.to_vec(), lines].concat());
        assert_eq!(listed(&draft), [0x0600]);
        assert_eq!(
            draft.notes,
            ["module 710: left out DID F187, refused when asked for by itself"]
        );
    }

    let cases = [
        (empty_read(0xF187).to_vec(), "answered with no data"),
        (
            read("710", "77A", 0xF187, &[0x01, 0xFF]).to_vec(),
            "answered with something other than the text ISO 14229-1 says it holds",
        ),
        (
            [
                [tx("710", "10 03"), rx("77A", "50 03")],
                read("710", "77A", 0xF187, b"A"),
            ]
            .concat(),
            "read only in the extended session",
        ),
    ];
    for (also, why) in cases {
        let lines = [grouped.to_vec(), refused_read("F1 87").to_vec(), also].concat();
        let mut notes = drafted(&lines).notes;
        notes.sort();
        let mut expected = [
            format!("module 710: left out DID F187, {why}"),
            format!("module 710: left out DID 0600, {GROUPED_ONLY}"),
        ];
        expected.sort();
        assert_eq!(notes, expected);
    }
}

// "Busy, repeat request" refuses nothing about the DID.
#[test]
fn a_did_answered_busy_alone_is_noted_as_busy() {
    let busy = [tx("710", "22 06 00"), rx("77A", "7F 22 21")];
    let notes_of = |lines: &[[String; 2]]| drafted(&lines.concat()).notes;
    let expected = [
        format!("module 710: left out DID F187, {GROUPED_ONLY}"),
        "module 710: left out DID 0600, busy when asked for by itself".to_owned(),
    ];
    assert_eq!(notes_of(&[grouped_read(), busy.clone()]), expected);
    assert_eq!(notes_of(&[busy.clone(), grouped_read()]), expected);

    // A refusal or a value, before or after, says more.
    let refused = [
        format!("module 710: left out DID F187, {GROUPED_ONLY}"),
        "module 710: left out DID 0600, refused when asked for by itself".to_owned(),
    ];
    for lines in [
        [grouped_read(), busy.clone(), refused_read("06 00")],
        [grouped_read(), refused_read("06 00"), busy.clone()],
    ] {
        assert_eq!(notes_of(&lines), refused);
    }
    let empty = empty_read(0x0600);
    assert_eq!(
        notes_of(&[grouped_read(), busy.clone(), empty]),
        [
            format!("module 710: left out DID F187, {GROUPED_ONLY}"),
            "module 710: left out DID 0600, answered with no data".to_owned(),
        ]
    );
    let good = read("710", "77A", 0x0600, b"A");
    assert_eq!(
        notes_of(&[grouped_read(), busy.clone(), good]),
        [format!("module 710: left out DID F187, {GROUPED_ONLY}")]
    );
    // Never asked for with others, it gets no note.
    let listed_one = read("710", "77A", 0x0601, b"A");
    assert_eq!(notes_of(&[listed_one, busy]), [] as [&str; 0]);
}

#[test]
fn a_did_never_answered_alone_is_noted_so() {
    let silent = [tx("710", "22 06 00"), tx("710", "3E 00")];
    let pending = [tx("710", "22 06 00"), rx("77A", "7F 22 78")];
    let another_did = [tx("710", "22 06 00"), rx("77A", "62 F1 89 41")];
    let notes_of = |lines: &[[String; 2]]| drafted(&lines.concat()).notes;
    let expected = |why: &str| {
        [
            format!("module 710: left out DID F187, {GROUPED_ONLY}"),
            format!("module 710: left out DID 0600, {why}"),
        ]
    };
    let unanswered = "not answered when asked for by itself";
    for alone in [&silent, &pending, &another_did] {
        for lines in [
            [grouped_read(), alone.clone()],
            [alone.clone(), grouped_read()],
        ] {
            assert_eq!(notes_of(&lines), expected(unanswered), "{lines:?}");
        }
    }

    // Any answer to another try says more.
    let refused = [grouped_read(), silent.clone(), refused_read("06 00")];
    assert_eq!(
        notes_of(&refused),
        expected("refused when asked for by itself")
    );
    let empty = [grouped_read(), empty_read(0x0600), silent.clone()];
    assert_eq!(notes_of(&empty), expected("answered with no data"));
    // Never asked for with others, it gets no note.
    let listed_one = read("710", "77A", 0x0601, b"A");
    assert_eq!(notes_of(&[listed_one, silent]), [] as [&str; 0]);
}

#[test]
fn each_modules_refusals_are_its_own() {
    let other = |request: &str, reply: &str| [tx("714", request), rx("77E", reply)];
    let lines = [
        grouped_read(),
        refused_read("06 00"),
        other("22 F1 87 06 00", "62 F1 87 41 06 00 41"),
        other("22 F1 87", "7F 22 31"),
    ]
    .concat();
    assert_eq!(
        drafted(&lines).notes,
        [
            format!("module 710: left out DID F187, {GROUPED_ONLY}"),
            "module 710: left out DID 0600, refused when asked for by itself".to_owned(),
            format!("module 714: left out DID 0600, {GROUPED_ONLY}"),
            "module 714: left out DID F187, refused when asked for by itself".to_owned(),
        ]
    );
}

#[test]
fn a_vin_read_alone_isnt_noted_as_asked_for_only_with_others() {
    let grouped = [
        tx("710", "22 F1 87 F1 90"),
        rx("77A", "62 F1 87 41 F1 90 41"),
    ];
    let single = |reply: &str| [tx("710", "22 F1 90"), rx("77A", reply)];
    let expected = [
        "a VIN reply that holds no valid VIN was ignored".to_owned(),
        format!("module 710: left out DID F187, {GROUPED_ONLY}"),
    ];
    // Empty, then not a VIN.
    for alone in [single("62 F1 90"), single("62 F1 90 FF")] {
        for lines in [[grouped.clone(), alone.clone()], [alone, grouped.clone()]] {
            assert_eq!(drafted(&lines.concat()).notes, expected, "{lines:?}");
        }
    }
    // Refused too, it still gets the VIN's note alone.
    let refused = single("7F 22 31");
    let lines = [grouped.clone(), single("62 F1 90"), refused.clone()].concat();
    assert_eq!(drafted(&lines).notes, expected);
    // Only refused, it is noted as that.
    assert_eq!(
        drafted(&[grouped.clone(), refused].concat()).notes,
        [
            format!("module 710: left out DID F187, {GROUPED_ONLY}"),
            "module 710: left out DID F190, refused when asked for by itself".to_owned(),
        ]
    );
    // A filler VIN is a good read, of the length it has.
    let filler = read("710", "77A", 0xF190, &[b'-'; 17]);
    let draft = drafted(&[grouped, filler].concat());
    assert_eq!(listed(&draft), [0xF190]);
    assert_eq!(
        draft.notes,
        [format!("module 710: left out DID F187, {GROUPED_ONLY}")]
    );
}

#[test]
fn no_value_reaches_the_draft() {
    let serial = b"SN123456789";
    let mut lines = Vec::new();
    lines.extend(read("710", "77A", 0xF18C, serial));
    lines.extend(read("710", "77A", 0x0600, b"CODING"));
    lines.push(line(r#""dir":"unread","line":"SN123456789""#));
    let draft = drafted(&lines);
    let shown = format!("{}\n{}", draft.to_toml().unwrap(), notes(&draft));
    for value in ["SN123", "CODING", "53 4E", "43 4F"] {
        assert!(!shown.contains(value), "{value}: {shown}");
    }
}

#[test]
fn frames_a_profile_cant_hold_are_noted_and_skipped() {
    let mut lines = vec![
        // 29-bit
        tx("17FC0076", "22 F1 87"),
        rx("17FE0076", "62 F1 87 41"),
        // A TP2.0 channel setup and its reply
        tx("200", "01 C0 00 10 00 03 01"),
        rx("201", "00 D0 00 03 40 07 01"),
    ];
    lines.extend(read("710", "77A", 0xF187, b"A"));
    let draft = drafted(&lines);
    assert_eq!(ids(&draft), [(0x710, 0x77A)]);
    let notes = notes(&draft);
    assert!(
        notes.contains("29-bit") && notes.contains("TP2.0"),
        "{notes}"
    );
}

#[test]
fn the_bitrate_comes_from_the_log_or_the_options() {
    let logged = |command: &str, answer: &str| {
        let mut lines = vec![cmd(command, answer)];
        lines.extend(read("710", "77A", 0xF187, b"A"));
        lines
    };
    for (command, answer) in [("ATSP6", "OK"), ("ATSP7", "ATSP7 / OK")] {
        let draft = drafted_with(&logged(command, answer), &options(None)).unwrap();
        assert_eq!(draft.profile.bitrate, 500_000, "{command}");
    }
    let silent = logged("ATL0", "OK");
    assert_eq!(
        drafted_with(&silent, &options(None)).unwrap_err(),
        DraftError::NoBitrate
    );
    assert_eq!(
        drafted_with(&logged("ATSP6", "?"), &options(None)).unwrap_err(),
        DraftError::NoBitrate
    );
    let draft = drafted_with(&silent, &options(Some(250_000))).unwrap();
    assert_eq!(draft.profile.bitrate, 250_000);
    assert_eq!(
        drafted_with(&logged("ATSP6", "OK"), &options(Some(250_000))).unwrap_err(),
        DraftError::Bitrate {
            log: 500_000,
            given: 250_000
        }
    );
    assert!(matches!(
        drafted_with(&silent, &options(Some(125_000))),
        Err(DraftError::Profile(ProfileError::Bitrate(125_000)))
    ));
}

#[test]
fn a_log_with_no_request_is_an_error() {
    for lines in [
        vec![],
        vec![cmd("ATSP6", "OK")],
        vec![rx("77A", "62 F1 87 41"), tx("710", "30 00 00")],
    ] {
        assert_eq!(
            drafted_with(&lines, &options(Some(500_000))).unwrap_err(),
            DraftError::NoRequests,
            "{lines:?}"
        );
    }
}

#[test]
fn a_name_no_profile_takes_is_an_error() {
    let mut bad = options(Some(500_000));
    bad.name = "two\nlines".to_owned();
    assert!(matches!(
        drafted_with(&read("710", "77A", 0xF187, b"A"), &bad),
        Err(DraftError::Profile(ProfileError::ControlName(_)))
    ));
}

// The A7's recorded identification replies, asked for one at a time, must give the module IDs
// and DID lengths of its hand-written profile.
#[test]
fn the_a7s_recorded_replies_draft_its_modules_and_did_lengths() {
    let a7 = Profile::builtin("a7").unwrap();
    let mut lines = Vec::new();
    for reply in include_str!("../../obdcracker-profile/tests/data/a7-did-replies.txt").lines() {
        if reply.starts_with('#') {
            continue;
        }
        let (id, payload) = reply.split_once(' ').unwrap();
        let reply_id = u32::from_str_radix(id, 16).unwrap();
        let module = a7
            .modules
            .iter()
            .find(|m| m.response_id == reply_id)
            .unwrap();
        lines.push(tx(
            &format!("{:03X}", module.request_id),
            &format!("22 {}", &payload[3..8]),
        ));
        lines.push(rx(id, payload));
    }
    let draft = drafted(&lines);

    let mut expected: Vec<(u32, u32)> = a7
        .modules
        .iter()
        .map(|m| (m.request_id, m.response_id))
        .collect();
    expected.sort_unstable();
    assert_eq!(ids(&draft), expected);
    let lengths = |module: &Module| {
        let mut lengths: Vec<(u16, u16)> = module
            .dids
            .iter()
            .filter_map(|d| Some((d.id, d.length?)))
            .collect();
        lengths.sort_unstable();
        lengths
    };
    for module in &draft.profile.modules {
        let builtin = a7
            .modules
            .iter()
            .find(|m| m.request_id == module.request_id)
            .unwrap();
        assert_eq!(
            lengths(module),
            lengths(builtin),
            "{:03X}",
            module.request_id
        );
    }
}

// Requests and replies over the IDs and payloads that pairing turns on.
fn any_line() -> impl Strategy<Value = String> {
    let id = prop::sample::select(vec![
        "123", "200", "6FF", "700", "710", "714", "77A", "77E", "7DF", "7E0", "7E1", "7E8", "7E9",
        "7FF", "800", "17FC0076",
    ]);
    let payload = prop::sample::select(vec![
        "",
        "09 02",
        "10 01",
        "10 03",
        "19 02 AF",
        "22 F1 87",
        "22 F1 87 F1 89",
        "22 F1 90",
        "30 00 00",
        "3E 00",
        "49 02 01",
        "50 01",
        "50 03",
        "59 02 AF",
        "62 F1 87",
        "62 F1 87 41",
        "62 F1 90 2D",
        "7F 10 22",
        "7F 22 11",
        "7F 22 31",
        "7F 22 78",
    ]);
    // Most lines are plain, so plain and sub-addressed modules meet on the same IDs.
    let address = prop::option::weighted(0.3, prop::sample::select(vec!["2A", "40", "04"]));
    (any::<bool>(), id, address, payload).prop_map(|(sent, id, address, payload)| {
        let dir = if sent { "tx" } else { "rx" };
        match address {
            Some(address) => addressed(dir, id, address, payload),
            None if sent => tx(id, payload),
            None => rx(id, payload),
        }
    })
}

proptest! {
    // Whatever is paired, the draft is a profile that loads: an ID no profile takes, or one used
    // twice, is left out and never fails the whole draft.
    #[test]
    fn any_session_drafts_a_profile_that_loads(lines in prop::collection::vec(any_line(), 1..40)) {
        match drafted_with(&lines, &options(Some(500_000))) {
            Ok(draft) => {
                let text = draft.to_toml().unwrap();
                prop_assert_eq!(Profile::from_toml(&text).unwrap(), draft.profile);
            }
            Err(e) => prop_assert_eq!(e, DraftError::NoRequests),
        }
    }
}

fn addressed(dir: &str, id: &str, address: &str, payload: &str) -> String {
    line(&format!(
        r#""dir":"{dir}","id":"{id}","address":"{address}","payload":"{payload}""#
    ))
}

// A single DID's read of a module behind an extended address, and its positive reply.
fn sub_read(request: &str, reply: &str, address: &str, did: u16, data: &[u8]) -> [String; 2] {
    let did = hex(&did.to_be_bytes());
    [
        addressed("tx", request, address, &format!("22 {did}")),
        addressed("rx", reply, address, &format!("62 {did} {}", hex(data))),
    ]
}

fn modules_of(draft: &Draft) -> Vec<(&str, u32, u32, Option<u8>)> {
    draft
        .profile
        .modules
        .iter()
        .map(|m| {
            let name = m.name.as_str();
            (name, m.request_id, m.response_id, m.extended_address)
        })
        .collect()
}

#[test]
fn a_sub_addressed_module_is_drafted_by_its_address() {
    let mut lines = read("7E0", "7E8", 0xF187, b"A").to_vec();
    lines.extend(sub_read("750", "758", "40", 0x0101, &[1, 2]));
    lines.extend(sub_read("750", "758", "2A", 0x0101, b"AB"));
    lines.extend([
        // A plain reply to an addressed request answers nothing.
        addressed("tx", "710", "40", "22 F1 87"),
        rx("77A", "62 F1 87 41"),
    ]);
    let draft = drafted(&lines);
    assert_eq!(
        modules_of(&draft),
        [
            ("module 750/2A", 0x750, 0x758, Some(0x2A)),
            ("module 750/40", 0x750, 0x758, Some(0x40)),
            ("engine", 0x7E0, 0x7E8, None),
        ],
        "{}",
        notes(&draft)
    );
    let [radar, camera, _] = &draft.profile.modules[..] else {
        panic!("{draft:?}");
    };
    assert_eq!(did(radar, 0x0101).decode, Decode::Text);
    assert_eq!(did(camera, 0x0101).decode, Decode::Hex);
    assert_eq!(did(camera, 0x0101).length, Some(2));
    let text = draft.to_toml().unwrap();
    assert_eq!(Profile::from_toml(&text).unwrap(), draft.profile);
}

#[test]
fn a_sub_addressed_reply_answers_only_its_own_address() {
    let draft = drafted(&[
        addressed("tx", "750", "2A", "22 F1 87"),
        addressed("rx", "758", "40", "62 F1 87 41"),
        rx("758", "62 F1 87 41"),
    ]);
    assert_eq!(modules_of(&draft), [], "{draft:?}");
}

#[test]
fn modules_behind_one_id_keep_their_own_sessions() {
    let mut lines = vec![
        addressed("tx", "750", "2A", "10 03"),
        addressed("rx", "758", "2A", "50 03"),
    ];
    lines.extend(sub_read("750", "758", "2A", 0x0101, &[1]));
    lines.extend(sub_read("750", "758", "40", 0x0102, &[2]));
    let draft = drafted(&lines);
    let [radar, camera] = &draft.profile.modules[..] else {
        panic!("{draft:?}");
    };
    assert!(radar.dids.is_empty(), "{radar:?}");
    assert_eq!(did(camera, 0x0102).length, Some(1));
    assert!(
        notes(&draft).contains("750/2A: left out DID 0101"),
        "{}",
        notes(&draft)
    );
}

// A broadcast's frames don't start with the module's address byte, so it doesn't hear them.
#[test]
fn a_broadcast_keeps_no_sub_addressed_session_open() {
    let mut lines = vec![
        addressed("tx", "750", "2A", "10 03"),
        addressed("rx", "758", "2A", "50 03"),
    ];
    lines.extend((1..=6).map(|n| at(n * 9_000, &tx("7DF", "01 00"))));
    lines.extend(sub_read("750", "758", "2A", 0x0101, &[1]).map(|line| at(60_000, &line)));
    let draft = drafted(&lines);
    assert_eq!(
        did(only_module(&draft), 0x0101).length,
        Some(1),
        "{}",
        notes(&draft)
    );
}

#[test]
fn an_extended_address_the_policy_refuses_is_a_note_not_a_module() {
    for address in ["01", "07", "10", "1F"] {
        let mut lines = sub_read("750", "758", address, 0x0101, &[1]).to_vec();
        lines.extend(sub_read("750", "758", address, 0x0102, &[1]));
        lines.extend(sub_read("750", "758", "2A", 0x0101, &[1]));
        let draft = drafted(&lines);
        assert_eq!(
            modules_of(&draft),
            [("module 750/2A", 0x750, 0x758, Some(0x2A))]
        );
        let refused: Vec<_> = draft
            .notes
            .iter()
            .filter(|note| note.contains(&format!("750/{address}")))
            .collect();
        assert_eq!(refused.len(), 1, "{}", notes(&draft));
        assert!(refused[0].contains("refuses"), "{}", refused[0]);
    }
}

#[test]
fn sub_addressed_modules_that_cant_be_told_apart_are_left_out() {
    let cases: [[(&str, &str, &str); 2]; 4] = [
        // One address and request ID with two reply IDs.
        [("750", "758", "2A"), ("750", "759", "2A")],
        // One address and reply ID with two request IDs.
        [("750", "758", "2A"), ("751", "758", "2A")],
        // One request ID with two reply IDs, at different addresses.
        [("750", "758", "2A"), ("750", "759", "40")],
        // An ID that asks one module and is answered on by another.
        [("750", "758", "2A"), ("758", "760", "40")],
    ];
    for case in cases {
        let lines: Vec<String> = case
            .iter()
            .flat_map(|&(request, reply, address)| sub_read(request, reply, address, 0x0101, b"A"))
            .collect();
        let draft = drafted(&lines);
        assert_eq!(modules_of(&draft), [], "{case:?}");
        assert!(
            notes(&draft).contains("another pairing"),
            "{}",
            notes(&draft)
        );
    }
    let draft = drafted(&sub_read("750", "750", "2A", 0x0101, b"A"));
    assert_eq!(modules_of(&draft), []);
    // Another request ID answered on the same reply ID, at another address, is another module.
    let mut lines = sub_read("750", "758", "2A", 0x0101, b"A").to_vec();
    lines.extend(sub_read("751", "758", "40", 0x0101, b"A"));
    let draft = drafted(&lines);
    assert_eq!(
        modules_of(&draft),
        [
            ("module 750/2A", 0x750, 0x758, Some(0x2A)),
            ("module 751/40", 0x751, 0x758, Some(0x40)),
        ]
    );
}

// The flow control a raw-CAN backend logs for a sub-addressed module's long reply is no request
// of its own.
#[test]
fn a_sub_addressed_flow_control_line_adds_nothing_to_a_draft() {
    let request = addressed("tx", "750", "2A", "22 F1 87");
    let flow_control = addressed("tx", "750", "2A", "30 00 00");
    let reply = addressed("rx", "758", "2A", "62 F1 87 41");
    let with = drafted(&[request.clone(), flow_control, reply.clone()]);
    let without = drafted(&[request, reply]);
    assert_eq!(with, without);
    assert_eq!(ids(&with), [(0x750, 0x758)]);
}

#[test]
fn a_plain_module_on_a_sub_addressed_ones_ids_is_left_out() {
    let request = addressed("tx", "750", "2A", "22 F1 87");
    let reply = addressed("rx", "758", "2A", "62 F1 87 41");
    // The plain pairing shares the request ID, the reply ID, or is only answered from an address.
    for plain in [
        read("750", "758", 0xF187, b"A").to_vec(),
        read("750", "759", 0xF187, b"A").to_vec(),
        read("751", "758", 0xF187, b"A").to_vec(),
        read("758", "760", 0xF187, b"A").to_vec(),
    ] {
        let mut lines = vec![request.clone(), reply.clone()];
        lines.extend(plain);
        let draft = drafted(&lines);
        assert_eq!(ids(&draft), [], "{draft:?}");
        assert!(
            notes(&draft).contains("extended address"),
            "{}",
            notes(&draft)
        );
    }
    // A reply with an address answers no plain request, and its ID is taken.
    let draft = drafted(&[
        tx("750", "22 F1 87"),
        reply.clone(),
        rx("758", "62 F1 87 41"),
    ]);
    assert_eq!(ids(&draft), [], "{draft:?}");
}

#[test]
fn an_unanswered_sub_addressed_request_drafts_no_module() {
    let draft = drafted(&[addressed("tx", "750", "2A", "22 F1 87")]);
    assert_eq!(ids(&draft), []);
}
