//! `obdb::from_obdb_signalset`. Every signalset here is made up: `OBDb`'s own data is CC BY-SA, which
//! this repo doesn't take.

use std::fmt::Write as _;

use obdcracker_profile::draft::Draft;
use obdcracker_profile::obdb::{ObdbError, from_obdb_signalset};
use obdcracker_profile::{Decode, DidSession, Module, Profile, ProfileError, Protocol};
use obdcracker_safety::Policy;
use proptest::prelude::*;

const YEAR: u16 = 2020;

// A command of the given fields, with one made-up 8-bit signal.
fn command(fields: &str) -> String {
    signals(fields, r#"{"id":"A","name":"made up","fmt":{"len":8}}"#)
}

fn signals(fields: &str, signals: &str) -> String {
    format!(r#"{{{fields},"freq":1,"signals":[{signals}]}}"#)
}

// A `22` read of a module on the given IDs.
fn read(hdr: &str, rax: &str, did: &str) -> String {
    command(&format!(
        r#""hdr":"{hdr}","rax":"{rax}","cmd":{{"22":"{did}"}}"#
    ))
}

fn ext(hdr: &str, rax: &str, eax: &str, did: &str) -> String {
    command(&format!(
        r#""hdr":"{hdr}","rax":"{rax}","eax":"{eax}","cmd":{{"22":"{did}"}}"#
    ))
}

fn file(commands: &[String]) -> String {
    format!(r#"{{"commands":[{}]}}"#, commands.join(","))
}

fn import(commands: &[String]) -> Result<Draft, ObdbError> {
    from_obdb_signalset(file(commands).as_bytes(), YEAR, 500_000)
}

// A draft every check of a loaded profile accepts.
fn drafted(commands: &[String]) -> Draft {
    let draft = import(commands).unwrap();
    check(&draft);
    draft
}

fn check(draft: &Draft) {
    let text = draft.to_toml().unwrap();
    assert_eq!(Profile::from_toml(&text).unwrap(), draft.profile, "{text}");
    draft.profile.narrow(Policy::read_only()).unwrap();
}

fn names(draft: &Draft) -> Vec<&str> {
    draft
        .profile
        .modules
        .iter()
        .map(|m| m.name.as_str())
        .collect()
}

fn module<'a>(draft: &'a Draft, name: &str) -> &'a Module {
    draft
        .profile
        .module(name)
        .unwrap_or_else(|| panic!("no {name} in {:?}, notes {:?}", names(draft), draft.notes))
}

fn dids(draft: &Draft, name: &str) -> Vec<u16> {
    module(draft, name).dids.iter().map(|d| d.id).collect()
}

fn noted(draft: &Draft, parts: &[&str]) {
    assert!(
        draft
            .notes
            .iter()
            .any(|note| parts.iter().all(|part| note.contains(part))),
        "no note holds {parts:?}: {:#?}",
        draft.notes
    );
}

fn comment<'a>(draft: &'a Draft, name: &str, did: Option<u16>) -> &'a str {
    draft
        .comments
        .get(&(name.to_owned(), did))
        .map_or("", String::as_str)
}

#[test]
fn the_year_filter() {
    let cases: [(&str, u16, bool); 24] = [
        ("{}", YEAR, true),
        (r#"{"from":2019}"#, YEAR, true),
        (r#"{"from":2020}"#, YEAR, true),
        (r#"{"from":2021}"#, YEAR, false),
        (r#"{"to":2020}"#, YEAR, true),
        (r#"{"to":2019}"#, YEAR, false),
        (r#"{"from":2018,"to":2022}"#, YEAR, true),
        (r#"{"from":2021,"to":2022}"#, YEAR, false),
        (r#"{"from":2020,"to":2020}"#, YEAR, true),
        (r#"{"from":2020,"to":2020}"#, 2019, false),
        // `to` before `from` is a gap: up to `to`, or from `from`.
        (r#"{"to":2018,"from":2022}"#, 2018, true),
        (r#"{"to":2018,"from":2022}"#, 2019, false),
        (r#"{"to":2018,"from":2022}"#, 2021, false),
        (r#"{"to":2018,"from":2022}"#, 2022, true),
        (r#"{"years":[2020]}"#, YEAR, true),
        (r#"{"years":[2019,2021]}"#, YEAR, false),
        (r#"{"years":[]}"#, YEAR, false),
        (r#"{"from":2022,"years":[2020]}"#, YEAR, true),
        (r#"{"from":2020,"years":[2018]}"#, YEAR, true),
        (r#"{"from":0}"#, 0, true),
        (r#"{"to":0}"#, 1, false),
        (r#"{"from":65535}"#, 65535, true),
        (r#"{"to":65534}"#, 65535, false),
        (r#"{"from":-1}"#, 0, true),
    ];
    for (filter, year, included) in cases {
        let commands = [
            read("710", "718", "0001"),
            command(&format!(
                r#""hdr":"710","rax":"718","cmd":{{"22":"0002"}},"filter":{filter}"#
            )),
        ];
        let draft = from_obdb_signalset(file(&commands).as_bytes(), year, 500_000).unwrap();
        let want: &[u16] = if included { &[1, 2] } else { &[1] };
        assert_eq!(dids(&draft, "module 710"), want, "{filter} {year}");
        assert_eq!(
            draft.notes.iter().any(|n| n.contains("model year")),
            !included,
            "{filter} {year}: {:?}",
            draft.notes
        );
    }
}

#[test]
fn no_command_for_the_year_is_an_error() {
    let old = command(r#""hdr":"710","rax":"718","cmd":{"22":"0001"},"filter":{"to":2019}"#);
    for commands in [vec![], vec![old]] {
        assert_eq!(import(&commands), Err(ObdbError::NoCommands { year: YEAR }));
    }
}

fn refused(json: &str) -> String {
    match from_obdb_signalset(json.as_bytes(), YEAR, 500_000) {
        Err(
            e @ (ObdbError::Json(_) | ObdbError::Command { .. } | ObdbError::DiagnosticLevel(_)),
        ) => e.to_string(),
        other => panic!("{json}: {other:?}"),
    }
}

#[test]
fn a_file_with_a_command_it_cant_read_is_refused() {
    let good = read("710", "718", "0001");
    let fields = [
        // A service the importer doesn't know, or not exactly one.
        r#""hdr":"710","cmd":{"2F":"0001"}"#,
        r#""hdr":"710","cmd":{"31":"01"}"#,
        r#""hdr":"710","cmd":{}"#,
        r#""hdr":"710","cmd":{"22":"0001","21":"01"}"#,
        r#""hdr":"710","cmd":["0001",null,null]"#,
        r#""hdr":"710","cmd":{"22":"0001","22":"0002"}"#,
        r#""hdr":"710","cmd":{"22":"001"}"#,
        r#""hdr":"710","cmd":{"22":"00001"}"#,
        r#""hdr":"710","cmd":{"22":"+001"}"#,
        r#""hdr":"710","cmd":{"22":"00G1"}"#,
        r#""hdr":"710","cmd":{"22":1}"#,
        r#""hdr":"710","cmd":{"21":"1"}"#,
        r#""hdr":"710","cmd":{"01":"100"}"#,
        r#""hdr":"71","cmd":{"22":"0001"}"#,
        r#""hdr":"71000","cmd":{"22":"0001"}"#,
        r#""hdr":"+10","cmd":{"22":"0001"}"#,
        r#""hdr":"7 0","cmd":{"22":"0001"}"#,
        r#""hdr":"710","rax":"7","cmd":{"22":"0001"}"#,
        r#""hdr":"710","rax":"123456789","cmd":{"22":"0001"}"#,
        r#""hdr":"710","rax":null,"cmd":{"22":"0001"}"#,
        r#""hdr":"710","eax":"2","cmd":{"22":"0001"}"#,
        r#""hdr":"710","eax":"02A","cmd":{"22":"0001"}"#,
        r#""hdr":"710","pri":"1","cmd":{"22":"0001"}"#,
        r#""hdr":"710","tst":"+1","cmd":{"22":"0001"}"#,
        r#""hdr":"710","tmo":"123","cmd":{"22":"0001"}"#,
        r#""hdr":"710","din":"02","cmd":{"22":"0001"}"#,
        r#""hdr":"710","din":null,"cmd":{"22":"0001"}"#,
        r#""hdr":"710","dout":"40","cmd":{"22":"0001"}"#,
        r#""hdr":"710","dbg":"yes","cmd":{"22":"0001"}"#,
        r#""hdr":"710","fcm1":1,"cmd":{"22":"0001"}"#,
        r#""hdr":"710","proto":"j1850","cmd":{"22":"0001"}"#,
        r#""hdr":"710","proto":{"15765-4-11bit":null},"cmd":{"22":"0001"}"#,
        r#""hdr":"710","proto":{"14230":null},"cmd":{"22":"0001"}"#,
        r#""hdr":"710","proto":null,"cmd":{"22":"0001"}"#,
        r#""hdr":"710","proto":14230,"cmd":{"22":"0001"}"#,
        r#""hdr":"710","baud":"fast","cmd":{"22":"0001"}"#,
        r#""hdr":"710","init":{"lo":25},"cmd":{"22":"0001"}"#,
        r#""hdr":"710","unit":"x","cmd":{"22":"0001"}"#,
        r#""hdr":"710","hdr":"720","cmd":{"22":"0001"}"#,
        r#""hdr":"710","filter":{"until":2020},"cmd":{"22":"0001"}"#,
        r#""hdr":"710","dbgfilter":{"model":1},"cmd":{"22":"0001"}"#,
        r#""hdr":"710","filter":[2020],"cmd":{"22":"0001"}"#,
        r#""hdr":"710","filter":{"from":"2020"},"cmd":{"22":"0001"}"#,
        r#""hdr":"710","filter":{"years":2020},"cmd":{"22":"0001"}"#,
        r#""cmd":{"22":"0001"}"#,
        r#""hdr":"710""#,
    ];
    for fields in fields {
        refused(&file(&[good.clone(), command(fields)]));
    }
    // Refused though the model year's filter would leave it out.
    let filtered = command(r#""hdr":"710","cmd":{"2F":"0001"},"filter":{"to":1990}"#);
    refused(&file(&[good.clone(), filtered]));
    let filtered = command(r#""hdr":"71","cmd":{"22":"0001"},"filter":{"to":1990}"#);
    let message = refused(&file(&[good, filtered]));
    assert!(message.contains("command 2"), "{message}");
    assert!(message.contains("hdr"), "{message}");
}

#[test]
fn a_file_that_isnt_a_signalset_is_refused() {
    let good = read("710", "718", "0001");
    let head = r#""hdr":"710","rax":"718","cmd":{"22":"0001"}"#;
    let bad_signals = [
        r#"{"id":"A","name":"x"}"#,
        r#"{"id":"A","fmt":{"len":8}}"#,
        r#"{"id":"A","name":"x","fmt":{}}"#,
        r#"{"id":"A","name":"x","fmt":{"len":0}}"#,
        r#"{"id":"A","name":"x","fmt":{"len":-8}}"#,
        r#"{"id":"A","name":"x","fmt":{"len":8.5}}"#,
        r#"{"id":"A","name":"x","fmt":{"len":8,"bix":-1}}"#,
        r#"{"id":"A","name":"x","fmt":{"len":18446744073709551615,"bix":1}}"#,
        r#"["A","x",{"len":8}]"#,
        "",
    ];
    for bad in bad_signals {
        refused(&file(&[good.clone(), signals(head, bad)]));
    }
    for freq in ["0", "-1", r#""1""#, "null", "1e999"] {
        refused(&file(&[format!(
            r#"{{{head},"freq":{freq},"signals":[{{"id":"A","name":"x","fmt":{{"len":8}}}}]}}"#
        )]));
    }
    refused(&file(&[format!(
        r#"{{{head},"signals":[{{"id":"A","name":"x","fmt":{{"len":8}}}}]}}"#
    )]));
    for json in [
        "",
        "not json",
        "[]",
        "{}",
        r#"{"commands":{}}"#,
        r#"{"commands":[[]]}"#,
        r"[[],null]",
        r#"{"commands":[],"commands":[]}"#,
        r#"{"commands":[],"comands":[]}"#,
    ] {
        refused(json);
    }
    refused(&format!("{} []", file(std::slice::from_ref(&good))));
    for level in [r#""02""#, r#""40""#, r#""1""#, r#""003""#, "3", "null"] {
        refused(&format!(
            r#"{{"diagnosticLevel":{level},"commands":[{good}]}}"#
        ));
    }
}

#[test]
fn a_refusal_prints_nothing_from_the_file_that_could_reach_a_terminal() {
    let fields = r#""hdr":"710","\u001b[2J\u202e":1,"cmd":{"22":"0001"}"#;
    let message = refused(&file(&[command(fields)]));
    assert!(
        message.chars().all(|c| !c.is_control() && c.is_ascii()),
        "{message:?}"
    );
    let fields = r#""hdr":"\u001b\u202e0","cmd":{"22":"0001"}"#;
    let message = refused(&file(&[command(fields)]));
    assert!(
        message.chars().all(|c| !c.is_control() && c.is_ascii()),
        "{message:?}"
    );
    let fields = r#""hdr":"710","proto":"file-text","cmd":{"22":"0001"}"#;
    let message = refused(&file(&[command(fields)]));
    assert!(!message.contains("file-text"), "{message:?}");
    assert!(message.contains("15765-4-11bit"), "{message:?}");
}

#[test]
fn the_keys_obdb_has_beside_commands_are_read_past() {
    let json = format!(
        r#"{{"notice":"n","ecu":[{{"hdr":"710","type":"abs"}}],"diagnosticLevel":"01",
           "signalGroups":[{{"id":"g"}}],"synthetics":[],"commands":[{}]}}"#,
        command(concat!(
            r#""hdr":"710","rax":"718","cmd":{"22":"0001"},"tmo":"96","fcm1":true,"#,
            r#""dbg":false,"dout":"01","din":"01","proto":"15765-4-11bit""#
        ))
    );
    let draft = from_obdb_signalset(json.as_bytes(), YEAR, 500_000).unwrap();
    assert_eq!(names(&draft), ["module 710"]);
    assert_eq!(draft.notes, Vec::<String>::new());
}

#[test]
fn a_module_is_drafted_for_each_header_and_extended_address() {
    let draft = drafted(&[
        read("7e0", "7E8", "0001"),
        read("7E0", "7e8", "0002"),
        read("7E1", "7E9", "0001"),
        read("710", "718", "0001"),
        ext("750", "758", "2a", "0001"),
        ext("750", "758", "2A", "0002"),
        ext("750", "758", "40", "0001"),
    ]);
    assert_eq!(
        names(&draft),
        [
            "module 710",
            "module 750 2A",
            "module 750 40",
            "engine",
            "transmission"
        ]
    );
    let body = module(&draft, "module 750 2A");
    assert_eq!(
        (body.request_id, body.response_id, body.extended_address),
        (0x750, 0x758, Some(0x2A))
    );
    assert_eq!(dids(&draft, "module 750 2A"), [1, 2]);
    assert_eq!(dids(&draft, "engine"), [1, 2]);
    assert_eq!(draft.profile.bitrate, 500_000);
    assert_eq!(draft.profile.discovery, None);
    assert_eq!(draft.profile.vin, None);
    assert_eq!(draft.notes, Vec::<String>::new());
}

#[test]
fn a_command_without_rax_takes_a_siblings_or_the_obd_reply_id() {
    let no_rax =
        |hdr: &str, did: &str| command(&format!(r#""hdr":"{hdr}","cmd":{{"22":"{did}"}}"#));
    let draft = drafted(&[
        no_rax("710", "0001"),
        read("710", "77A", "0002"),
        no_rax("7E0", "0001"),
        no_rax("7E7", "0001"),
        // A sibling's `rax` wins over +8.
        read("7E2", "7EE", "0001"),
        no_rax("7E2", "0002"),
        no_rax("7DE", "0001"),
        command(r#""hdr":"7E3","eax":"2A","cmd":{"22":"0001"}"#),
    ]);
    let ids: Vec<(u32, u32)> = draft
        .profile
        .modules
        .iter()
        .map(|m| (m.request_id, m.response_id))
        .collect();
    assert_eq!(
        ids,
        [
            (0x710, 0x77A),
            (0x7E0, 0x7E8),
            (0x7E2, 0x7EE),
            (0x7E7, 0x7EF)
        ]
    );
}

#[test]
fn a_module_with_no_known_reply_id_is_left_out() {
    for hdr in ["710", "7DE", "7E8", "7F0"] {
        let draft = drafted(&[command(&format!(r#""hdr":"{hdr}","cmd":{{"22":"0001"}}"#))]);
        assert_eq!(names(&draft), Vec::<&str>::new(), "{hdr}");
        noted(&draft, &[hdr, "rax"]);
        noted(&draft, &["no module"]);
    }
    let draft = drafted(&[
        command(r#""hdr":"7E3","eax":"2A","cmd":{"22":"0001"}"#),
        read("710", "718", "0001"),
    ]);
    assert_eq!(names(&draft), ["module 710"]);
    noted(&draft, &["7E3 2A", "rax"]);
}

#[test]
fn two_reply_ids_for_one_module_leave_it_out() {
    let draft = drafted(&[
        read("710", "718", "0001"),
        read("710", "719", "0002"),
        command(r#""hdr":"710","cmd":{"22":"0003"}"#),
        read("720", "728", "0001"),
    ]);
    assert_eq!(names(&draft), ["module 720"]);
    noted(&draft, &["710", "718", "719"]);
    // Only the commands the year keeps count.
    let old = command(r#""hdr":"710","rax":"719","cmd":{"22":"0002"},"filter":{"to":2010}"#);
    let draft = drafted(&[read("710", "718", "0001"), old]);
    assert_eq!(module(&draft, "module 710").response_id, 0x718);
}

#[test]
fn addresses_a_profile_cant_hold_are_left_out_with_a_note() {
    let cases: [(&str, &[&str]); 16] = [
        (r#""hdr":"DA10","rax":"10""#, &["29-bit", "DA10"]),
        (r#""hdr":"710","rax":"18DAF110""#, &["29-bit", "710"]),
        (r#""hdr":"710","rax":"0718""#, &["29-bit", "710"]),
        (r#""hdr":"710","rax":"718","pri":"18""#, &["29-bit", "710"]),
        (
            r#""hdr":"710","rax":"718","proto":"15765-4-29bit""#,
            &["29-bit", "710"],
        ),
        (
            r#""hdr":"710","rax":"718","proto":"14230""#,
            &["K-line", "710"],
        ),
        (
            r#""hdr":"710","rax":"718","proto":"9141-2""#,
            &["K-line", "710"],
        ),
        (
            r#""hdr":"710","rax":"718","baud":10400"#,
            &["K-line", "710"],
        ),
        (
            r#""hdr":"710","rax":"718","init":{"lo":25,"hi":25}"#,
            &["K-line", "710"],
        ),
        (r#""hdr":"6F0","rax":"6F8""#, &["6F0"]),
        (r#""hdr":"710","rax":"6F8""#, &["710", "6F8"]),
        (r#""hdr":"710","rax":"7DF""#, &["710", "7DF"]),
        (r#""hdr":"7DF","rax":"7E8""#, &["7DF"]),
        (r#""hdr":"800","rax":"808""#, &["800"]),
        (r#""hdr":"758","rax":"758""#, &["758"]),
        (r#""hdr":"7E8","rax":"7E0""#, &["7E8"]),
    ];
    for (fields, note) in cases {
        let draft = drafted(&[
            read("720", "728", "0001"),
            command(&format!(r#"{fields},"cmd":{{"22":"0001"}}"#)),
        ]);
        assert_eq!(names(&draft), ["module 720"], "{fields}");
        noted(&draft, note);
    }
}

#[test]
fn a_tester_address_must_be_the_extended_address() {
    let tst = |fields: &str| command(&format!(r#"{fields},"cmd":{{"22":"0001"}}"#));
    let draft = drafted(&[tst(r#""hdr":"750","rax":"758","eax":"2A","tst":"2a""#)]);
    assert_eq!(names(&draft), ["module 750 2A"]);
    for fields in [
        r#""hdr":"750","rax":"758","eax":"2A","tst":"F1""#,
        r#""hdr":"750","rax":"758","tst":"2A""#,
    ] {
        let draft = drafted(&[tst(fields)]);
        assert_eq!(names(&draft), Vec::<&str>::new(), "{fields}");
        noted(&draft, &["750", "tst"]);
    }
}

#[test]
fn modules_that_cant_share_an_id_are_all_left_out() {
    let spare = read("720", "728", "0001");
    let cases = [
        // One reply ID for two modules.
        [read("710", "718", "0001"), read("711", "718", "0001")],
        // One's request ID is the other's reply ID.
        [read("710", "718", "0001"), read("718", "719", "0001")],
        [
            ext("750", "758", "2A", "0001"),
            ext("758", "759", "40", "0001"),
        ],
        // One request ID answered on two reply IDs: the policy takes one.
        [
            ext("750", "758", "2A", "0001"),
            ext("750", "759", "40", "0001"),
        ],
        // The same sub-address on the shared reply ID.
        [
            ext("750", "758", "2A", "0001"),
            ext("751", "758", "2A", "0001"),
        ],
    ];
    for [a, b] in cases {
        let draft = drafted(&[a.clone(), b.clone(), spare.clone()]);
        assert_eq!(names(&draft), ["module 720"], "{a} {b}");
        noted(&draft, &["left out", "shares"]);
    }
    // Sub-addressed modules with their own bytes may share a reply ID.
    let draft = drafted(&[
        ext("750", "758", "2A", "0001"),
        ext("751", "758", "40", "0001"),
    ]);
    assert_eq!(names(&draft), ["module 750 2A", "module 751 40"]);
}

#[test]
fn a_plain_module_gives_way_to_the_sub_addressed_ones_that_share_its_ids() {
    let draft = drafted(&[
        read("750", "758", "0001"),
        ext("750", "758", "2A", "0001"),
        ext("750", "758", "40", "0001"),
    ]);
    assert_eq!(names(&draft), ["module 750 2A", "module 750 40"]);
    noted(&draft, &["750", "extended address"]);
}

#[test]
fn the_protocol_is_uds_with_any_22_and_kwp2000_with_only_21() {
    let other = |hdr: &str, service: &str, id: &str| {
        command(&format!(
            r#""hdr":"{hdr}","rax":"7{}8","cmd":{{"{service}":"{id}"}}"#,
            &hdr[1..2]
        ))
    };
    let draft = drafted(&[
        other("710", "22", "0001"),
        other("710", "21", "01"),
        other("710", "21", "01"),
        other("710", "21", "02"),
        other("720", "21", "01"),
        other("720", "01", "0C"),
        other("730", "01", "0C"),
        other("730", "01", "0D"),
    ]);
    assert_eq!(names(&draft), ["module 710", "module 720"]);
    assert_eq!(module(&draft, "module 710").protocol, Protocol::Uds);
    assert_eq!(module(&draft, "module 720").protocol, Protocol::Kwp2000);
    assert_eq!(dids(&draft, "module 710"), [1]);
    assert_eq!(dids(&draft, "module 720"), Vec::<u16>::new());
    noted(&draft, &["module 710", "2 service-21"]);
    noted(&draft, &["module 720", "1 service-21"]);
    noted(&draft, &["module 720", "1 service-01"]);
    noted(&draft, &["730", "only", "01"]);
    assert!(
        comment(&draft, "module 720", None).contains("service-21"),
        "{:?}",
        draft.comments
    );
}

#[test]
fn a_did_takes_its_format_from_iso_14229_and_has_no_length() {
    let draft = drafted(&[
        read("710", "718", "1234"),
        read("710", "718", "F187"),
        read("710", "718", "F18B"),
        read("710", "718", "F190"),
    ]);
    let found: Vec<(u16, Decode, Option<u16>, DidSession)> = module(&draft, "module 710")
        .dids
        .iter()
        .map(|d| (d.id, d.decode, d.length, d.session))
        .collect();
    let default = DidSession::Default;
    assert_eq!(
        found,
        [
            (0x1234, Decode::Hex, None, default),
            (0xF187, Decode::Text, None, default),
            (0xF18B, Decode::Hex, None, default),
            (0xF190, Decode::Text, None, default),
        ]
    );
}

#[test]
fn a_dids_name_is_its_first_signals_cleaned_to_one_line() {
    let cases = [
        (r"  Made\tup\r\n  name ", "Made up name"),
        (r"a\u001b[2Jb", "a [2Jb"),
        (r"a\u202eb\u200bc\u2028d", "a b c d"),
        ("", "DID 0001"),
        (r" \u0000\ufeff ", "DID 0001"),
        (r#"my \"name\" \\"#, r#"my "name" \"#),
    ];
    for (name, want) in cases {
        let two = format!(
            r#"{{"id":"A","name":"{name}","fmt":{{"len":8}}}},{{"id":"B","name":"second","fmt":{{"len":8}}}}"#
        );
        let draft = drafted(&[signals(
            r#""hdr":"710","rax":"718","cmd":{"22":"0001"}"#,
            &two,
        )]);
        assert_eq!(module(&draft, "module 710").dids[0].name, want, "{name}");
    }
}

#[test]
fn a_comment_gives_the_size_the_signals_need() {
    let cases = [
        (
            r#"{"id":"A","name":"a","fmt":{"len":1}}"#,
            "at least 1 byte",
        ),
        (
            r#"{"id":"A","name":"a","fmt":{"len":8}}"#,
            "at least 1 byte",
        ),
        (
            r#"{"id":"A","name":"a","fmt":{"len":9}}"#,
            "at least 2 bytes",
        ),
        (
            r#"{"id":"A","name":"a","fmt":{"len":16,"bix":24}},{"id":"B","name":"b","fmt":{"len":8}}"#,
            "at least 5 bytes",
        ),
    ];
    for (signal, want) in cases {
        let draft = drafted(&[signals(
            r#""hdr":"710","rax":"718","cmd":{"22":"0001"}"#,
            signal,
        )]);
        let comment = comment(&draft, "module 710", Some(1));
        assert!(comment.contains(want), "{signal}: {comment}");
        assert!(!comment.contains("unverified"), "{comment}");
        let text = draft.to_toml().unwrap();
        assert!(
            text.contains(&format!("# {comment}\n[[module.did]]\nid = 0x0001\n")),
            "{text}"
        );
    }
}

#[test]
fn debugging_entries_are_kept_and_marked_unverified() {
    let cases = [
        (r#""dbg":true"#, true),
        (r#""dbg":false"#, false),
        (r#""dbgfilter":{"from":2019}"#, true),
        (r#""dbgfilter":{"years":[2020]}"#, true),
        (r#""dbgfilter":{}"#, true),
        (r#""dbgfilter":{"from":2021}"#, false),
        (r#""dbgfilter":{"years":[]}"#, false),
        (r#""dbg":false,"dbgfilter":{"to":2020}"#, true),
        (r#""dbg":true,"dbgfilter":{"to":1999}"#, true),
    ];
    for (fields, unverified) in cases {
        let draft = drafted(&[
            command(&format!(
                r#""hdr":"710","rax":"718","cmd":{{"22":"0001"}},{fields}"#
            )),
            command(&format!(
                r#""hdr":"720","rax":"728","cmd":{{"21":"01"}},{fields}"#
            )),
        ]);
        assert_eq!(dids(&draft, "module 710"), [1]);
        for (name, did) in [("module 710", Some(1)), ("module 720", None)] {
            let comment = comment(&draft, name, did);
            assert_eq!(
                comment.contains("unverified"),
                unverified,
                "{fields}: {comment}"
            );
        }
    }
    // A module none of whose entries is confirmed says so itself.
    let mixed = [
        command(r#""hdr":"710","rax":"718","cmd":{"22":"0001"},"dbg":true"#),
        read("710", "718", "0002"),
    ];
    assert_eq!(comment(&drafted(&mixed), "module 710", None), "");
    let all = [command(
        r#""hdr":"710","rax":"718","cmd":{"22":"0001"},"dbg":true"#,
    )];
    assert!(comment(&drafted(&all), "module 710", None).contains("unverified"));
}

#[test]
fn din_03_and_a_diagnostic_level_03_mean_the_extended_session() {
    let entry = |fields: &str| {
        command(&format!(
            r#""hdr":"710","rax":"718","cmd":{{"22":"0001"}}{fields}"#
        ))
    };
    let cases = [
        ("", "", DidSession::Default),
        ("", r#","din":"03""#, DidSession::Extended),
        ("", r#","din":"01""#, DidSession::Default),
        ("", r#","dout":"03""#, DidSession::Default),
        (r#""diagnosticLevel":"03","#, "", DidSession::Extended),
        (
            r#""diagnosticLevel":"03","#,
            r#","din":"01""#,
            DidSession::Default,
        ),
        (
            r#""diagnosticLevel":"01","#,
            r#","din":"03""#,
            DidSession::Extended,
        ),
    ];
    for (level, din, want) in cases {
        let json = format!(r#"{{{level}"commands":[{}]}}"#, entry(din));
        let draft = from_obdb_signalset(json.as_bytes(), YEAR, 500_000).unwrap();
        check(&draft);
        assert_eq!(
            module(&draft, "module 710").dids[0].session,
            want,
            "{level}{din}"
        );
    }
}

#[test]
fn a_did_listed_twice_is_one_entry() {
    let entry = |name: &str, len: u32, fields: &str| {
        signals(
            &format!(r#""hdr":"710","rax":"718","cmd":{{"22":"0001"}}{fields}"#),
            &format!(r#"{{"id":"A","name":"{name}","fmt":{{"len":{len}}}}}"#),
        )
    };
    let draft = drafted(&[entry("first", 8, ""), entry("second", 32, r#","dbg":true"#)]);
    assert_eq!(dids(&draft, "module 710"), [1]);
    assert_eq!(module(&draft, "module 710").dids[0].name, "first");
    let text = comment(&draft, "module 710", Some(1));
    assert!(
        text.contains("at least 4 bytes") && text.contains("unverified"),
        "{text}"
    );
    assert_eq!(draft.notes, Vec::<String>::new());

    let extended = r#","din":"03""#;
    for commands in [
        [entry("a", 8, extended), entry("b", 8, "")],
        [entry("a", 8, ""), entry("b", 8, extended)],
    ] {
        let draft = drafted(&commands);
        assert_eq!(
            module(&draft, "module 710").dids[0].session,
            DidSession::Default
        );
        noted(&draft, &["module 710", "0001", "default session"]);
    }
    let draft = drafted(&[entry("a", 8, extended), entry("b", 8, extended)]);
    assert_eq!(
        module(&draft, "module 710").dids[0].session,
        DidSession::Extended
    );
}

#[test]
fn a_comment_stays_a_comment_whatever_is_in_it() {
    let mut draft = drafted(&[read("710", "718", "0001")]);
    let nasty = "a\r\nid = 0x0002\u{1b}[2J";
    draft
        .comments
        .insert(("module 710".to_owned(), None), nasty.to_owned());
    draft
        .comments
        .insert(("module 710".to_owned(), Some(1)), nasty.to_owned());
    let text = draft.to_toml().unwrap();
    assert!(
        text.contains("# a\n# id = 0x0002?[2J\n[[module]]\n"),
        "{text}"
    );
    assert!(
        text.contains("# a\n# id = 0x0002?[2J\n[[module.did]]\n"),
        "{text}"
    );
    assert_eq!(Profile::from_toml(&text).unwrap(), draft.profile);
}

#[test]
fn the_header_credits_obdb_and_says_to_review() {
    let draft = drafted(&[read("710", "718", "0001")]);
    let header = draft.header.join("\n");
    for says in [
        "OBDb",
        "CC BY-SA 4.0",
        "https://creativecommons.org/licenses/by-sa/4.0/",
        "model year 2020",
        "Review it before use",
    ] {
        assert!(header.contains(says), "{says}: {header}");
    }
    assert!(
        draft.profile.name.contains("2020"),
        "{}",
        draft.profile.name
    );
}

#[test]
fn a_bitrate_no_profile_takes_is_an_error() {
    let json = file(&[read("710", "718", "0001")]);
    for bitrate in [0, 125_000, 500_001] {
        assert_eq!(
            from_obdb_signalset(json.as_bytes(), YEAR, bitrate),
            Err(ObdbError::Profile(ProfileError::Bitrate(bitrate)))
        );
    }
    let draft = from_obdb_signalset(json.as_bytes(), YEAR, 250_000).unwrap();
    assert_eq!(draft.profile.bitrate, 250_000);
}

fn any_command() -> impl Strategy<Value = String> {
    let id = prop::sample::select(vec![
        "700", "708", "750", "758", "7DF", "7E0", "7E8", "DA10", "6F0",
    ]);
    let rax = prop::option::of(prop::sample::select(vec![
        "700", "708", "750", "758", "7DF", "7E0", "7E8", "18DAF110",
    ]));
    let sub = || prop::option::of(prop::sample::select(vec!["2A", "40"]));
    let service = prop::sample::select(vec![
        ("22", "0001"),
        ("22", "F187"),
        ("21", "01"),
        ("01", "0C"),
    ]);
    let din = prop::option::of(prop::sample::select(vec!["01", "03"]));
    (id, rax, sub(), sub(), service, din, any::<bool>()).prop_map(
        |(hdr, rax, eax, tst, (service, id), din, dbg)| {
            let mut fields = format!(r#""hdr":"{hdr}","cmd":{{"{service}":"{id}"}},"dbg":{dbg}"#);
            for (key, value) in [("rax", rax), ("eax", eax), ("tst", tst), ("din", din)] {
                if let Some(value) = value {
                    write!(fields, r#","{key}":"{value}""#).unwrap();
                }
            }
            command(&fields)
        },
    )
}

proptest! {
    #[test]
    fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(draft) = from_obdb_signalset(&bytes, YEAR, 500_000) {
            check(&draft);
        }
    }

    #[test]
    fn any_mix_of_commands_drafts_a_profile_that_loads(
        commands in prop::collection::vec(any_command(), 1..12),
    ) {
        check(&import(&commands).unwrap());
    }

    #[test]
    fn a_damaged_signalset_is_read_or_refused(
        commands in prop::collection::vec(any_command(), 1..4),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = file(&commands).into_bytes();
        let at = at.index(bytes.len());
        bytes[at] = byte;
        if let Ok(draft) = from_obdb_signalset(&bytes, YEAR, 500_000) {
            check(&draft);
        }
    }
}

#[test]
fn an_extended_address_the_policy_refuses_is_left_out_with_a_note() {
    let spare = read("720", "728", "0001");
    for address in ["01", "07", "10", "1F"] {
        let draft = drafted(&[ext("750", "758", address, "0001"), spare.clone()]);
        assert_eq!(names(&draft), ["module 720"], "{address}");
        noted(&draft, &[&format!("750 {address}"), "refuses"]);
    }
    for address in ["00", "08", "0F", "20"] {
        let draft = drafted(&[ext("750", "758", address, "0001")]);
        assert_eq!(names(&draft), [format!("module 750 {address}")]);
    }
    // The ID is still a shared one: a plain module on it gives way.
    let draft = drafted(&[
        read("750", "758", "0001"),
        ext("750", "758", "05", "0001"),
        spare.clone(),
    ]);
    assert_eq!(names(&draft), ["module 720"]);
    noted(&draft, &["750", "extended address"]);
    // A refused module takes no other down with it.
    let draft = drafted(&[
        ext("750", "759", "05", "0001"),
        ext("750", "758", "2A", "0001"),
    ]);
    assert_eq!(names(&draft), ["module 750 2A"]);
}
