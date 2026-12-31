//! `Draft::to_toml`: what it writes reads back as the same profile, or it is refused.

use obdcracker_profile::draft::Draft;
use obdcracker_profile::{
    Decode, DidDef, DidSession, Discovery, Discovery29, DiscoveryExtended, DiscoveryTp20, DtcDef,
    ExtendedRecord, FieldDecode, GatewayList, Module, Profile, ProfileError, Protocol, RecordField,
    Tp20Module, VinRule,
};
use proptest::prelude::*;

fn draft_of(profile: Profile) -> Draft {
    Draft {
        profile,
        header: Vec::new(),
        notes: Vec::new(),
        comments: std::collections::BTreeMap::new(),
    }
}

fn profile(name: &str, modules: Vec<Module>) -> Profile {
    Profile {
        name: name.to_owned(),
        bitrate: 500_000,
        modules,
        discovery: None,
        discovery_29bit: None,
        discovery_tp20: None,
        discovery_extended: None,
        vin: None,
        gateway_list: None,
        extended_data: Vec::new(),
    }
}

fn module(name: &str, request_id: u32) -> Module {
    Module {
        name: name.to_owned(),
        vag_address: None,
        request_id,
        response_id: request_id + 8,
        protocol: Protocol::Uds,
        extended_address: None,
        dids: Vec::new(),
        dtcs: Vec::new(),
    }
}

fn read_back(draft: &Draft) -> Profile {
    let text = draft.to_toml().unwrap();
    Profile::from_toml(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

#[test]
fn every_field_survives_the_round_trip() {
    let mut engine = module("engine", 0x7E0);
    engine.vag_address = Some(0x01);
    engine.dids = vec![
        DidDef {
            id: 0x0600,
            name: "coding".to_owned(),
            decode: Decode::Hex,
            length: Some(65535),
            session: DidSession::Extended,
        },
        DidDef {
            id: 0xF190,
            name: "VIN".to_owned(),
            decode: Decode::Text,
            length: None,
            session: DidSession::Default,
        },
    ];
    engine.dtcs = vec![DtcDef {
        code: obdcracker_core::uds::UdsDtc::new(0x00_16A0),
        text: "a \"quoted\" \\ text".to_owned(),
    }];
    let mut body = module("body", 0x7A0);
    body.protocol = Protocol::Kwp2000;
    body.extended_address = Some(0x40);
    let mut drive = module("drive", 0x710);
    drive.response_id = 0x77A;
    drive.protocol = Protocol::Tp20;
    let mut gateway = module("gateway", 0x760);
    gateway.response_id = 0x7CA;
    let mut full = profile("full", vec![engine, body, drive, gateway]);
    full.discovery = Some(Discovery {
        first_request_id: 0x700,
        last_request_id: 0x769,
        reply_offset: 0x6A,
        wide_last_request_id: Some(0x795),
    });
    full.discovery_29bit = Some(Discovery29 {
        first_request_id: 0x17FC_0000,
        last_request_id: 0x17FC_00FF,
        reply_offset: 0x2_0000,
    });
    full.discovery_tp20 = Some(DiscoveryTp20 {
        modules: vec![
            Tp20Module {
                number: 0x01,
                vag_address: 0x00,
            },
            Tp20Module {
                number: 0x52,
                vag_address: 0x56,
            },
        ],
    });
    full.discovery_extended = Some(DiscoveryExtended {
        request_id: 0x750,
        reply_id: 0x758,
        first_address: 0x08,
        last_address: 0xFF,
    });
    full.vin = Some(VinRule {
        wmi: vec!["WAU".to_owned(), "1G1".to_owned()],
        vds: Some("??4G?".to_owned()),
        years: Some([2012, 2018]),
    });
    full.gateway_list = Some(GatewayList {
        module: "gateway".to_owned(),
        addresses: 0x2A2A,
        request_ids: Some(0x2A2C),
    });
    let field = |name: &str, length, decode| RecordField {
        name: name.to_owned(),
        length,
        decode,
    };
    full.extended_data = vec![
        ExtendedRecord {
            number: 0x00,
            fields: vec![field("a \"quoted\" \\ name", 4, FieldDecode::Number)],
        },
        ExtendedRecord {
            number: 0xFD,
            fields: vec![
                field("raw", 255, FieldDecode::Hex),
                field("date", 4, FieldDecode::VagTime),
            ],
        },
    ];
    assert_eq!(read_back(&draft_of(full.clone())), full);
}

#[test]
fn the_builtin_profile_survives_the_round_trip() {
    let a7 = Profile::builtin("a7").unwrap();
    assert_eq!(read_back(&draft_of(a7.clone())), a7);
}

#[test]
fn ids_are_written_as_hex() {
    let mut engine = module("engine", 0x7E0);
    engine.dids = vec![DidDef {
        id: 0xF187,
        name: "spare part number".to_owned(),
        decode: Decode::Text,
        length: Some(11),
        session: DidSession::Default,
    }];
    let text = draft_of(profile("car", vec![engine])).to_toml().unwrap();
    for line in [
        "request_id = 0x7E0",
        "response_id = 0x7E8",
        "id = 0xF187",
        "length = 11",
    ] {
        assert!(text.lines().any(|l| l == line), "no {line} in:\n{text}");
    }
    assert!(!text.contains("session"), "{text}");
}

// A header holding line ends or a table must stay a comment.
#[test]
fn a_header_stays_a_comment() {
    let mut draft = draft_of(profile("car", vec![module("engine", 0x7E0)]));
    draft.header = vec![
        "first\nbitrate = 1".to_owned(),
        "second\r\n[vin]".to_owned(),
        "bare\rreturn\u{0}".to_owned(),
    ];
    draft.notes = vec!["never written".to_owned()];
    let text = draft.to_toml().unwrap();
    assert_eq!(read_back(&draft), draft.profile);
    assert!(text.contains("# first\n# bitrate = 1\n"), "{text}");
    assert!(text.contains("# second\n# [vin]\n"), "{text}");
    assert!(text.contains("# bare?return?\n"), "{text}");
    assert!(!text.contains("never written"), "{text}");
}

#[test]
fn an_invalid_profile_is_refused() {
    let invalid = profile(
        "car",
        vec![module("engine", 0x7E0), module("engine", 0x710)],
    );
    assert_eq!(
        draft_of(invalid).to_toml(),
        Err(ProfileError::DuplicateName("engine".to_owned()))
    );
}

// `Profile::from_file` reads no more than this, so a draft over it could never be used.
#[test]
fn a_profile_too_big_to_load_is_refused() {
    let mut engine = module("engine", 0x7E0);
    engine.dids = (0..0xF000)
        .map(|id| DidDef {
            id,
            name: "x".repeat(40),
            decode: Decode::Hex,
            length: None,
            session: DidSession::Default,
        })
        .collect();
    let big = profile("car", vec![engine]);
    assert!(matches!(
        draft_of(big).to_toml(),
        Err(ProfileError::Toml(message)) if message.contains("4 MiB")
    ));
}

// Names over the characters that need escaping in TOML, and those no name may hold.
fn hostile_name() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("\"".to_owned()),
        Just("'".to_owned()),
        Just("\\".to_owned()),
        Just("\"\"\"".to_owned()),
        Just("#".to_owned()),
        Just("]".to_owned()),
        Just("=".to_owned()),
        Just(" ".to_owned()),
        Just("\n".to_owned()),
        Just("\r".to_owned()),
        Just("\t".to_owned()),
        Just("\u{0}".to_owned()),
        Just("\u{7f}".to_owned()),
        Just("\u{85}".to_owned()),
        Just("\u{2028}".to_owned()),
        any::<char>().prop_map(String::from),
    ];
    prop::collection::vec(piece, 0..8).prop_map(|pieces| pieces.concat())
}

fn name_is_valid(name: &str) -> bool {
    !name.trim().is_empty() && name.trim() == name && !name.chars().any(char::is_control)
}

proptest! {
    #[test]
    fn any_name_is_written_so_it_reads_back_or_refused(
        car in hostile_name(),
        ecu in hostile_name(),
        did in hostile_name(),
        dtc in hostile_name(),
    ) {
        let mut engine = module(&ecu, 0x7E0);
        engine.dids = vec![DidDef {
            id: 0x0600,
            name: did.clone(),
            decode: Decode::Hex,
            length: None,
            session: DidSession::Default,
        }];
        engine.dtcs = vec![DtcDef {
            code: obdcracker_core::uds::UdsDtc::new(0x00_16A0),
            text: dtc.clone(),
        }];
        let drafted = draft_of(profile(&car, vec![engine]));
        let valid = [&car, &ecu, &did, &dtc].into_iter().all(|name| name_is_valid(name));
        match drafted.to_toml() {
            Ok(text) => {
                prop_assert!(valid);
                prop_assert_eq!(Profile::from_toml(&text).unwrap(), drafted.profile);
            }
            Err(e) => prop_assert!(!valid, "{e}"),
        }
    }
}
