//! Parsing and validating vehicle profiles, and the built-in ones.

use std::collections::BTreeMap;
use std::path::PathBuf;

use obdcracker_core::isotp::Addressing;
use obdcracker_core::uds::UdsDtc;
use obdcracker_core::vin;
use obdcracker_profile::{
    Decode, DidSession, DiscoveryExtended, Profile, ProfileError, Protocol, Tp20Module,
    builtins_matching, standard_decode,
};
use obdcracker_safety::{ModuleIds, NarrowingError, Policy, Target};
use proptest::prelude::*;

const MINIMAL: &str = r#"
name = "test car"
bitrate = 500000

[[module]]
name = "engine"
vag_address = 0x01
request_id = 0x7E0
response_id = 0x7E8
protocol = "uds"

[[module.did]]
id = 0xF190
name = "VIN"
decode = "text"
"#;

fn with_module(module: &str) -> String {
    format!("name = \"test car\"\nbitrate = 500000\n{module}")
}

#[test]
fn parses_a_minimal_profile() {
    let profile = Profile::from_toml(MINIMAL).unwrap();
    assert_eq!(profile.name, "test car");
    assert_eq!(profile.bitrate, 500_000);
    let [engine] = profile.modules.as_slice() else {
        panic!("one module expected");
    };
    assert_eq!(engine.name, "engine");
    assert_eq!(engine.vag_address, Some(0x01));
    assert_eq!(engine.request_id, 0x7E0);
    assert_eq!(engine.response_id, 0x7E8);
    assert_eq!(engine.protocol, Protocol::Uds);
    assert_eq!(engine.addressing(), Addressing::Normal);
    assert_eq!(engine.dids.len(), 1);
    assert_eq!(engine.dids[0].id, 0xF190);
    assert_eq!(engine.dids[0].decode, Decode::Text);
}

#[test]
fn extended_address_byte_selects_extended_addressing() {
    let toml = with_module(
        "[[module]]\nname = \"body\"\nrequest_id = 0x750\nresponse_id = 0x758\n\
         protocol = \"kwp2000\"\nextended_address = 0x40\n",
    );
    let profile = Profile::from_toml(&toml).unwrap();
    assert_eq!(profile.modules[0].addressing(), Addressing::Extended(0x40));
    assert_eq!(profile.modules[0].protocol, Protocol::Kwp2000);
}

#[test]
fn finds_modules_by_name() {
    let profile = Profile::from_toml(MINIMAL).unwrap();
    assert_eq!(profile.module("engine").unwrap().request_id, 0x7E0);
    assert!(profile.module("gateway").is_none());
}

#[test]
fn rejects_invalid_toml_and_unknown_fields() {
    assert!(matches!(
        Profile::from_toml("name = "),
        Err(ProfileError::Toml(_))
    ));
    // A typo must not silently drop a setting.
    let typo = MINIMAL.replace("response_id", "respons_id");
    assert!(matches!(
        Profile::from_toml(&typo),
        Err(ProfileError::Toml(_))
    ));
}

#[test]
fn rejects_unsupported_bitrates() {
    let toml = MINIMAL.replace("500000", "125000");
    assert_eq!(
        Profile::from_toml(&toml).unwrap_err(),
        ProfileError::Bitrate(125_000)
    );
}

#[test]
fn rejects_ids_outside_the_11_bit_diagnostic_range() {
    for id in ["0x6FF", "0x800", "0x18DA10F1"] {
        let toml = MINIMAL.replace("0x7E0", id);
        assert!(
            matches!(Profile::from_toml(&toml), Err(ProfileError::Id { .. })),
            "{id}"
        );
    }
}

#[test]
fn rejects_the_obd_functional_id() {
    let toml = MINIMAL.replace("0x7E0", "0x7DF");
    assert!(matches!(
        Profile::from_toml(&toml),
        Err(ProfileError::Id { id: 0x7DF, .. })
    ));
}

#[test]
fn rejects_a_module_answering_on_its_own_request_id() {
    let toml = MINIMAL.replace("0x7E8", "0x7E0");
    assert!(matches!(
        Profile::from_toml(&toml),
        Err(ProfileError::DuplicateId(0x7E0))
    ));
}

#[test]
fn rejects_ids_shared_between_modules() {
    let toml = format!(
        "{MINIMAL}\n[[module]]\nname = \"tcu\"\nrequest_id = 0x7E1\nresponse_id = 0x7E8\nprotocol = \"uds\"\n"
    );
    assert_eq!(
        Profile::from_toml(&toml).unwrap_err(),
        ProfileError::DuplicateId(0x7E8)
    );
}

#[test]
fn rejects_duplicate_names_and_vag_addresses() {
    let same_name = format!(
        "{MINIMAL}\n[[module]]\nname = \"engine\"\nrequest_id = 0x7E1\nresponse_id = 0x7E9\nprotocol = \"uds\"\n"
    );
    assert_eq!(
        Profile::from_toml(&same_name).unwrap_err(),
        ProfileError::DuplicateName("engine".into())
    );
    // Names that differ only in case are too easy to mix up.
    let toml = format!(
        "{MINIMAL}\n[[module]]\nname = \"Engine\"\nrequest_id = 0x7E1\nresponse_id = 0x7E9\nprotocol = \"uds\"\n"
    );
    assert_eq!(
        Profile::from_toml(&toml).unwrap_err(),
        ProfileError::DuplicateName("Engine".into())
    );
    let same_address = format!(
        "{MINIMAL}\n[[module]]\nname = \"tcu\"\nvag_address = 0x01\nrequest_id = 0x7E1\nresponse_id = 0x7E9\nprotocol = \"uds\"\n"
    );
    assert_eq!(
        Profile::from_toml(&same_address).unwrap_err(),
        ProfileError::DuplicateVagAddress(0x01)
    );
}

#[test]
fn rejects_duplicate_dids_in_a_module() {
    let toml =
        format!("{MINIMAL}\n[[module.did]]\nid = 0xF190\nname = \"again\"\ndecode = \"text\"\n");
    assert_eq!(
        Profile::from_toml(&toml).unwrap_err(),
        ProfileError::DuplicateDid {
            module: "engine".into(),
            did: 0xF190
        }
    );
}

const TEST_DTC: &str = "\n[[module.dtc]]\ncode = \"0016A0\"\ntext = \"Test fault\"\n";

#[test]
fn a_module_names_its_dtcs() {
    let toml = format!(
        "{MINIMAL}{TEST_DTC}\n[[module.dtc]]\ncode = \"00FFFF\"\ntext = \"Another test fault\"\n"
    );
    let profile = Profile::from_toml(&toml).unwrap();
    let engine = &profile.modules[0];
    assert_eq!(engine.dtcs.len(), 2);
    assert_eq!(engine.dtcs[0].code, UdsDtc::new(0x0000_16A0));
    assert_eq!(engine.dtcs[0].text, "Test fault");
    assert_eq!(
        engine.dtc_text(UdsDtc::new(0x0000_FFFF)),
        Some("Another test fault")
    );
    assert_eq!(engine.dtc_text(UdsDtc::new(0x0000_16A1)), None);
    // A module that lists none has none.
    assert_eq!(
        Profile::from_toml(MINIMAL).unwrap().modules[0].dtcs.len(),
        0
    );
}

#[test]
fn rejects_a_repeated_dtc_in_a_module() {
    let toml = format!("{MINIMAL}{TEST_DTC}{TEST_DTC}");
    assert_eq!(
        Profile::from_toml(&toml).unwrap_err(),
        ProfileError::DuplicateDtc {
            module: "engine".into(),
            dtc: UdsDtc::new(0x0000_16A0)
        }
    );
    // The same code in another module is that module's own fault.
    let two_modules = format!(
        "{MINIMAL}{TEST_DTC}\n[[module]]\nname = \"tcu\"\nrequest_id = 0x7E1\nresponse_id = 0x7E9\n\
         protocol = \"uds\"\n{TEST_DTC}"
    );
    assert!(Profile::from_toml(&two_modules).is_ok());
}

#[test]
fn rejects_a_blank_padded_or_unprintable_dtc_text() {
    for text in [
        "",
        "   ",
        " padded",
        "padded ",
        "two\\nlines",
        "esc\\u001b[2J",
    ] {
        let toml = format!("{MINIMAL}\n[[module.dtc]]\ncode = \"0016A0\"\ntext = \"{text}\"\n");
        assert_eq!(
            Profile::from_toml(&toml).unwrap_err(),
            ProfileError::DtcText {
                module: "engine".into(),
                dtc: UdsDtc::new(0x0000_16A0)
            },
            "{text:?}"
        );
    }
}

#[test]
fn rejects_a_dtc_code_that_isnt_six_upper_case_hex_digits() {
    for code in [
        "16A0", "0016a0", "+016A0", "0x16A0", "10016A0", "1000000", "", "  16A0",
    ] {
        let toml = format!("{MINIMAL}\n[[module.dtc]]\ncode = \"{code}\"\ntext = \"Test fault\"\n");
        assert!(
            matches!(Profile::from_toml(&toml), Err(ProfileError::Toml(_))),
            "{code:?}"
        );
    }
    // A TOML integer isn't a code: 0x16A0 would be read as a number, not as digits.
    let toml = format!("{MINIMAL}\n[[module.dtc]]\ncode = 0x16A0\ntext = \"Test fault\"\n");
    assert!(matches!(
        Profile::from_toml(&toml),
        Err(ProfileError::Toml(_))
    ));
}

#[test]
fn rejects_the_dtc_codes_that_are_no_fault() {
    // 0x000000 is padding and 0xFFFFFF means "every group" (ISO 14229-1).
    for code in [0x00_0000, 0xFF_FFFF] {
        let toml =
            format!("{MINIMAL}\n[[module.dtc]]\ncode = \"{code:06X}\"\ntext = \"Test fault\"\n");
        assert_eq!(
            Profile::from_toml(&toml).unwrap_err(),
            ProfileError::DtcCode {
                module: "engine".into(),
                dtc: UdsDtc::new(code)
            }
        );
    }
}

#[test]
fn a_dtc_entry_takes_no_other_key() {
    // It names a fault and nothing else: no service, no request.
    let toml = format!("{MINIMAL}{TEST_DTC}service = 0x14\n");
    assert!(matches!(
        Profile::from_toml(&toml),
        Err(ProfileError::Toml(_))
    ));
}

#[test]
fn unknown_builtin_is_an_error() {
    assert_eq!(
        Profile::builtin("delorean").unwrap_err(),
        ProfileError::UnknownBuiltin("delorean".into())
    );
}

#[test]
fn every_builtin_profile_parses() {
    for name in Profile::BUILTIN {
        Profile::builtin(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn a7_profile_gives_the_gateway_listed_modules_their_vag_address() {
    // Each pair is the same slot of the gateway's 2A2A and 2A2C tables in car session 6 (#124).
    let a7 = Profile::builtin("a7").unwrap();
    for (name, address, request) in [
        ("brakes", 0x03, 0x713),
        ("acc", 0x13, 0x757),
        ("acc 2", 0x8B, 0x756),
        ("sensor cluster", 0x3B, 0x721),
        ("steering", 0x44, 0x712),
        ("image processing", 0x8E, 0x758),
    ] {
        let module = a7.module(name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(module.vag_address, Some(address), "{name}");
        assert_eq!(module.request_id, request, "{name}");
    }
}

#[test]
fn a7_profile_pins_the_modules_own_claimed_vag_addresses() {
    // Each address is the module's own claim, from the name it gave at that CAN ID; the gateway's
    // 2A2C table has no request ID for these slots (#231). Sources: docs/profiles.md.
    let a7 = Profile::builtin("a7").unwrap();
    for (name, address, request) in [
        ("airbag", 0x15, 0x715),
        ("rear lid", 0x6D, 0x723),
        ("rear climate", 0x28, 0x71A),
        ("top view", 0x6C, 0x769),
        ("night vision", 0x84, 0x727),
        ("camera", 0x85, 0x726),
        ("belt tensioner left", 0x8F, 0x75E),
        ("belt tensioner right", 0x90, 0x75F),
        ("scr", 0xAC, 0x72A),
        ("climate", 0x08, 0x746),
        ("parking brake", 0x53, 0x752),
        ("headlight range", 0x55, 0x754),
        ("parking aid", 0x10, 0x70A),
    ] {
        let module = a7.module(name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(module.vag_address, Some(address), "{name}");
        assert_eq!(module.request_id, request, "{name}");
    }
}

#[test]
fn a7_profile_has_the_expected_uds_modules() {
    let a7 = Profile::builtin("a7").unwrap();
    assert_eq!(a7.bitrate, 500_000);
    for (name, address, request, response) in [
        ("engine", 0x01, 0x7E0, 0x7E8),
        ("transmission", 0x02, 0x7E1, 0x7E9),
        ("gateway", 0x19, 0x710, 0x77A),
        ("instruments", 0x17, 0x714, 0x77E),
    ] {
        let module = a7.module(name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(module.vag_address, Some(address), "{name}");
        assert_eq!(module.request_id, request, "{name}");
        assert_eq!(module.response_id, response, "{name}");
        assert_eq!(module.protocol, Protocol::Uds, "{name}");
        assert_eq!(module.addressing(), Addressing::Normal, "{name}");
    }
    // The head-up display, which `scan --discover` found in #54 (J898, VAG address 0x82).
    let hud = a7.module("head-up display").unwrap();
    assert_eq!(
        (hud.vag_address, hud.request_id, hud.response_id),
        (Some(0x82), 0x71B, 0x785)
    );
    // The 22 modules discovery found in #54, plus the engine and transmission on the OBD-II IDs,
    // which its range doesn't reach.
    assert_eq!(a7.modules.len(), 24);
    // Each reads its coding, except the transmission and the three modules that refused 0600 as
    // out of range in #86.
    let no_coding = ["transmission", "sensor cluster", "scr", "parking brake"];
    for module in &a7.modules {
        assert_eq!(
            module.dids.iter().any(|did| did.id == 0x0600),
            !no_coding.contains(&module.name.as_str()),
            "{}",
            module.name
        );
    }
}

// The head-up display's DIDs that the #86 sweeps of 0000..=0FFF found: 0100 and 0102 answered only
// in the extended session, and 028D was refused for want of security access (`7F 22 33`).
#[test]
fn a7_hud_lists_the_dids_its_sweeps_found() {
    let a7 = Profile::builtin("a7").unwrap();
    let hud = a7.module("head-up display").unwrap();
    let found: Vec<(u16, DidSession)> = hud
        .dids
        .iter()
        .filter(|did| did.id < 0x1000)
        .map(|did| (did.id, did.session))
        .collect();
    let extended = [0x0100, 0x0102];
    let expected: Vec<(u16, DidSession)> = [
        0x0100, 0x0102, 0x0103, 0x0286, 0x028D, 0x0405, 0x0407, 0x0408, 0x040F, 0x0501, 0x0502,
        0x0600, 0x0902,
    ]
    .into_iter()
    .map(|id| {
        let session = if extended.contains(&id) {
            DidSession::Extended
        } else {
            DidSession::Default
        };
        (id, session)
    })
    .collect();
    assert_eq!(found, expected);
    // The refused one has no length: no reply gave it one.
    let refused = hud.dids.iter().find(|did| did.id == 0x028D).unwrap();
    assert_eq!(refused.length, None);
}

// A profile only names where requests go; what may be sent is still the policy's decision.
#[test]
fn a7_modules_are_targets_the_policy_still_checks() {
    let a7 = Profile::builtin("a7").unwrap();
    let policy = Policy::read_only();
    for module in &a7.modules {
        let target = Target::Physical(module.request_id);
        assert!(
            policy
                .approve(
                    obdcracker_safety::Protocol::Uds,
                    target,
                    &[0x22, 0xF1, 0x90]
                )
                .is_ok()
        );
        assert!(
            policy
                .approve(obdcracker_safety::Protocol::Uds, target, &[0x10, 0x02])
                .is_err()
        );
        assert!(
            policy
                .approve(
                    obdcracker_safety::Protocol::Uds,
                    target,
                    &[0x2E, 0xF1, 0x90, 0x00]
                )
                .is_err()
        );
    }
}

#[test]
fn a7_profile_narrows_the_policy_to_its_modules() {
    let a7 = Profile::builtin("a7").unwrap();
    let policy = a7.narrow(Policy::read_only()).unwrap();
    let read = [0x22, 0xF1, 0x87];
    for module in &a7.modules {
        let approved = policy
            .approve(
                obdcracker_safety::Protocol::Uds,
                Target::Physical(module.request_id),
                &read,
            )
            .unwrap();
        assert_eq!(approved.reply_id(), Some(module.response_id));
        assert!(
            policy
                .approve(
                    obdcracker_safety::Protocol::Uds,
                    Target::Physical(module.response_id),
                    &read
                )
                .is_err()
        );
    }
    // In 0x700..=0x7FF, but no A7 module listens there.
    assert!(
        policy
            .approve(
                obdcracker_safety::Protocol::Uds,
                Target::Physical(0x711),
                &read
            )
            .is_err()
    );
    assert!(
        policy
            .approve(
                obdcracker_safety::Protocol::Uds,
                Target::ObdFunctional,
                &[0x09, 0x02]
            )
            .is_ok()
    );
}

#[test]
fn a_hand_built_profile_with_inconsistent_ids_cant_narrow() {
    let mut a7 = Profile::builtin("a7").unwrap();
    // The gateway's request ID is now the instruments' reply ID.
    a7.modules[2].request_id = 0x77E;
    assert!(a7.narrow(Policy::read_only()).is_err());
}

proptest! {
    // Profiles can come from users, so no input may panic the parser.
    #[test]
    fn never_panics_on_arbitrary_text(text in ".{0,512}") {
        let _ = Profile::from_toml(&text);
    }

    #[test]
    fn never_panics_on_mutated_profiles(cut in 0..MINIMAL.len(), insert in ".{0,16}") {
        let mut text = MINIMAL.to_owned();
        if text.is_char_boundary(cut) {
            text.insert_str(cut, &insert);
        }
        let _ = Profile::from_toml(&text);
    }
}

const TOYOTA_BODY: &str = r#"
name = "body modules behind one gateway ID"
bitrate = 500000

[[module]]
name = "body"
request_id = 0x750
response_id = 0x758
protocol = "kwp2000"
extended_address = 0x40

[[module]]
name = "door"
request_id = 0x750
response_id = 0x758
protocol = "kwp2000"
extended_address = 0x90
"#;

#[test]
fn extended_addressing_lets_modules_share_can_ids() {
    let profile = Profile::from_toml(TOYOTA_BODY).unwrap();
    assert_eq!(profile.modules.len(), 2);
}

#[test]
fn rejects_two_modules_with_the_same_id_and_sub_address() {
    let toml = TOYOTA_BODY.replace("0x90", "0x40");
    assert_eq!(
        Profile::from_toml(&toml).unwrap_err(),
        ProfileError::DuplicateId(0x750)
    );
}

#[test]
fn rejects_mixing_normal_and_extended_addressing_on_one_id() {
    let toml = TOYOTA_BODY.replace("extended_address = 0x90\n", "");
    assert_eq!(
        Profile::from_toml(&toml).unwrap_err(),
        ProfileError::DuplicateId(0x750)
    );
}

#[test]
fn rejects_empty_names() {
    assert_eq!(
        Profile::from_toml(&MINIMAL.replace("name = \"engine\"", "name = \"\"")).unwrap_err(),
        ProfileError::EmptyName
    );
    assert_eq!(
        Profile::from_toml(&MINIMAL.replace("name = \"test car\"", "name = \" \"")).unwrap_err(),
        ProfileError::EmptyName
    );
    for blank in ["", "  "] {
        let toml = MINIMAL.replace("name = \"VIN\"", &format!("name = \"{blank}\""));
        assert_eq!(
            Profile::from_toml(&toml).unwrap_err(),
            ProfileError::EmptyName,
            "{blank:?}"
        );
    }
}

#[test]
fn rejects_names_with_surrounding_spaces() {
    // Modules are looked up by exact name, so " engine" could never be found as "engine".
    for (from, to) in [
        ("name = \"engine\"", "name = \" engine\""),
        ("name = \"test car\"", "name = \"test car \""),
        ("name = \"VIN\"", "name = \"VIN\\t\""),
    ] {
        let padded = to.split('"').nth(1).unwrap().replace("\\t", "\t");
        assert_eq!(
            Profile::from_toml(&MINIMAL.replace(from, to)).unwrap_err(),
            ProfileError::PaddedName(padded),
            "{to}"
        );
    }
}

#[test]
fn standard_dids_keep_their_iso_format() {
    // F190 is the VIN and F187 the spare part number: text in ISO 14229-1, whatever a profile says.
    for (did, decode) in [(0xF190, "hex"), (0xF187, "hex"), (0xF19E, "hex")] {
        let toml = MINIMAL.replace(
            "id = 0xF190\nname = \"VIN\"\ndecode = \"text\"",
            &format!("id = {did}\nname = \"x\"\ndecode = \"{decode}\""),
        );
        assert_eq!(
            Profile::from_toml(&toml).unwrap_err(),
            ProfileError::StandardDidFormat {
                module: "engine".into(),
                did
            },
            "0x{did:04X}"
        );
    }
    // Standard DIDs without a fixed format, such as F18B (manufacturing date), can be either.
    for decode in ["hex", "text"] {
        let toml = MINIMAL.replace(
            "id = 0xF190\nname = \"VIN\"\ndecode = \"text\"",
            &format!("id = 0xF18B\nname = \"date\"\ndecode = \"{decode}\""),
        );
        assert!(Profile::from_toml(&toml).is_ok(), "{decode}");
    }
    assert_eq!(standard_decode(0xF190), Some(Decode::Text));
    assert_eq!(standard_decode(0xF18B), None);
    assert_eq!(standard_decode(0x0600), None);
}

#[test]
fn a_did_can_need_the_extended_session() {
    let toml = MINIMAL.replace(
        "decode = \"text\"",
        "decode = \"text\"\nsession = \"extended\"",
    );
    let profile = Profile::from_toml(&toml).unwrap();
    assert_eq!(profile.modules[0].dids[0].session, DidSession::Extended);
    assert_eq!(
        Profile::from_toml(MINIMAL).unwrap().modules[0].dids[0].session,
        DidSession::Default
    );
    // The programming session isn't one a DID can name.
    let toml = MINIMAL.replace(
        "decode = \"text\"",
        "decode = \"text\"\nsession = \"programming\"",
    );
    assert!(matches!(
        Profile::from_toml(&toml),
        Err(ProfileError::Toml(_))
    ));
}

#[test]
fn a_did_can_give_its_length() {
    let toml = MINIMAL.replace("decode = \"text\"", "decode = \"text\"\nlength = 17");
    let profile = Profile::from_toml(&toml).unwrap();
    assert_eq!(profile.modules[0].dids[0].length, Some(17));
    assert_eq!(
        Profile::from_toml(MINIMAL).unwrap().modules[0].dids[0].length,
        None
    );
}

#[test]
fn rejects_a_did_length_of_0() {
    let with_length = |length: u16| {
        MINIMAL.replace(
            "decode = \"text\"",
            &format!("decode = \"text\"\nlength = {length}"),
        )
    };
    assert_eq!(
        Profile::from_toml(&with_length(0)).unwrap_err(),
        ProfileError::DidLength {
            module: "engine".into(),
            did: 0xF190
        }
    );
    // ISO-TP's escaped first frame carries more than 4095 bytes, so any other length is fine.
    for length in [1, 4092, 4093, u16::MAX] {
        assert!(Profile::from_toml(&with_length(length)).is_ok(), "{length}");
    }
}

#[test]
fn a_did_layout_needs_every_length() {
    let toml = format!(
        "{}\n[[module.did]]\nid = 0x0600\nname = \"coding\"\ndecode = \"hex\"\nlength = 10\n\
         [[module.did]]\nid = 0xF1A3\nname = \"hardware version\"\ndecode = \"text\"\n",
        MINIMAL.replace("decode = \"text\"", "decode = \"text\"\nlength = 17")
    );
    let engine = &Profile::from_toml(&toml).unwrap().modules[0];
    assert_eq!(
        engine.did_layout(&[0x0600, 0xF190]),
        Some(vec![(0x0600, 10), (0xF190, 17)])
    );
    assert_eq!(engine.did_layout(&[]), Some(vec![]));
    // F1A3 has no length, and F187 isn't listed at all.
    assert_eq!(engine.did_layout(&[0xF190, 0xF1A3]), None);
    assert_eq!(engine.did_layout(&[0xF187]), None);
}

// MINIMAL's engine (0x7E0/0x7E8) with a gateway at 0x710/0x77A, and a discovery range.
fn with_discovery(first: u32, last: u32, offset: u32) -> String {
    format!(
        "{MINIMAL}\n[[module]]\nname = \"gateway\"\nrequest_id = 0x710\nresponse_id = 0x77A\n\
         protocol = \"uds\"\n\n[discovery]\nfirst_request_id = {first}\nlast_request_id = {last}\n\
         reply_offset = {offset}\n"
    )
}

#[test]
fn a_discovery_range_lists_each_candidate_and_its_reply_id() {
    let profile = Profile::from_toml(&with_discovery(0x70E, 0x710, 0x6A)).unwrap();
    assert_eq!(
        profile.candidates(),
        [
            ModuleIds {
                request: 0x70E,
                reply: 0x778,
                address: None,
            },
            ModuleIds {
                request: 0x70F,
                reply: 0x779,
                address: None,
            },
            // A listed module may be a candidate too, with its own reply ID.
            ModuleIds {
                request: 0x710,
                reply: 0x77A,
                address: None,
            },
        ]
    );
    assert_eq!(Profile::from_toml(MINIMAL).unwrap().candidates(), []);
}

#[test]
fn the_a7_profile_discovers_0x700_to_0x769() {
    let a7 = Profile::builtin("a7").unwrap();
    let candidates = a7.candidates();
    assert_eq!(candidates.len(), 0x6A);
    assert_eq!(candidates[0].request, 0x700);
    assert_eq!(candidates.last().unwrap().request, 0x769);
    assert!(candidates.iter().all(|c| c.reply == c.request + 0x6A));
}

#[test]
fn a_discovery_policy_allows_candidates_but_never_their_reply_ids() {
    let profile = Profile::from_toml(&with_discovery(0x700, 0x769, 0x6A)).unwrap();
    let read = [0x22, 0xF1, 0x87];
    let modules_only = profile.narrow(Policy::read_only()).unwrap();
    let discovery = profile.narrow_for_discovery(Policy::read_only()).unwrap();
    let approved = discovery
        .approve(
            obdcracker_safety::Protocol::Uds,
            Target::Physical(0x74F),
            &read,
        )
        .unwrap();
    assert_eq!(approved.reply_id(), Some(0x7B9));
    // A plain narrowed policy still refuses modules the profile doesn't list.
    assert!(
        modules_only
            .approve(
                obdcracker_safety::Protocol::Uds,
                Target::Physical(0x74F),
                &read
            )
            .is_err()
    );
    for reply in [0x76A, 0x77A, 0x7B9, 0x7D3, 0x7E8] {
        assert!(
            discovery
                .approve(
                    obdcracker_safety::Protocol::Uds,
                    Target::Physical(reply),
                    &read
                )
                .is_err(),
            "{reply:03X}"
        );
    }
}

#[test]
fn rejects_a_discovery_range_that_would_send_on_a_reply_id() {
    for (first, last, offset) in [
        // The gateway's reply ID 0x77A, which no candidate answers on (0x710 isn't in the range).
        (0x711, 0x77A, 0x6A),
        // Replies at +0x10 make 0x710 (a candidate's and the gateway's request) a reply ID.
        (0x700, 0x710, 0x10),
        // Outside the diagnostic IDs, or the broadcast.
        (0x6FF, 0x700, 0x6A),
        (0x6FF, 0x701, 0xE0),
        (0x7DF, 0x7DF, 0x01),
        (0x7DF, 0x7E6, 0x08),
        (0x7A0, 0x7A0, 0x60),
        // Its one ID, or both, would be answered on the broadcast ID or are it.
        (0x7D7, 0x7D7, 0x08),
        (0x7DE, 0x7DF, 0x01),
        // The same, beside one answered on the engine's request ID: nothing is left to ask.
        (0x7D7, 0x7D8, 0x08),
        // Each ID its own reply ID.
        (0x700, 0x707, 0x00),
        // The OBD-II reply IDs.
        (0x7E8, 0x7E8, 0x01),
        // The gateway's request ID with another reply ID.
        (0x710, 0x710, 0x10),
    ] {
        assert!(
            matches!(
                Profile::from_toml(&with_discovery(first, last, offset)),
                Err(ProfileError::Discovery(_))
            ),
            "{first:03X}..={last:03X} +{offset:X}"
        );
    }
    assert_eq!(
        Profile::from_toml(&with_discovery(0x769, 0x700, 0x6A)).unwrap_err(),
        ProfileError::DiscoveryRange
    );
}

// An engine at 0x7E0/0x7E8 and a discovery range: no other listed module.
fn candidates_of(first: u32, last: u32, offset: u32) -> Vec<ModuleIds> {
    let profile = Profile::from_toml(&format!(
        "{MINIMAL}\n[discovery]\nfirst_request_id = {first}\nlast_request_id = {last}\n\
         reply_offset = {offset}\n"
    ))
    .unwrap_or_else(|e| panic!("{first:03X}..={last:03X} +{offset:X}: {e}"));
    profile.narrow_for_discovery(Policy::read_only()).unwrap();
    profile.candidates()
}

fn requests(candidates: &[ModuleIds]) -> Vec<u32> {
    candidates.iter().map(|c| c.request).collect()
}

#[test]
fn a_range_with_replies_inside_it_asks_no_reply_id() {
    // Toyota's modules answer at +8.
    let toyota = candidates_of(0x700, 0x7F7, 0x8);
    assert!(toyota.iter().all(|c| c.reply == c.request + 8));
    let want: Vec<u32> = (0x700..=0x7F7)
        .filter(|id| id & 0x8 == 0 && *id != 0x7D7)
        .collect();
    assert_eq!(want.len(), 127);
    assert_eq!(requests(&toyota), want);

    // The range's first ID says which IDs are requests.
    assert_eq!(
        requests(&candidates_of(0x708, 0x71F, 0x8)),
        (0x708..=0x70F).chain(0x718..=0x71F).collect::<Vec<_>>()
    );
    assert_eq!(
        requests(&candidates_of(0x700, 0x705, 0x1)),
        [0x700, 0x702, 0x704]
    );
    assert_eq!(
        requests(&candidates_of(0x700, 0x70E, 0x7)),
        [0x700, 0x701, 0x702, 0x703, 0x704, 0x705, 0x706, 0x70E]
    );
    // The last ID before the first reply ID, that ID, and one ID alone.
    assert_eq!(candidates_of(0x700, 0x707, 0x8).len(), 8);
    assert_eq!(candidates_of(0x700, 0x708, 0x8).len(), 8);
    assert_eq!(requests(&candidates_of(0x7B0, 0x7B0, 0x8)), [0x7B0]);
}

#[test]
fn a_candidate_answered_on_the_broadcast_id_is_left_out() {
    // 0x7D7 would be answered on 0x7DF, which isn't asked either.
    assert_eq!(
        requests(&candidates_of(0x7D6, 0x7DF, 0x8)),
        [0x7D6, 0x7D9, 0x7DA, 0x7DB, 0x7DC, 0x7DD]
    );
    assert_eq!(requests(&candidates_of(0x774, 0x775, 0x6A)), [0x774]);
}

#[test]
fn a_listed_module_that_answers_as_a_candidate_does_may_be_in_the_range() {
    // The gateway's 0x77A is where the candidate 0x710 answers: the same module.
    let profile = Profile::from_toml(&with_discovery(0x70E, 0x77A, 0x6A)).unwrap();
    assert_eq!(
        requests(&profile.candidates()),
        (0x70E..=0x777)
            .filter(|id| *id != 0x775 && *id != 0x776)
            .collect::<Vec<_>>()
    );
    // 0x700 would be answered on the gateway's request ID, so it isn't asked, and 0x710 is.
    let toml = format!(
        "{MINIMAL}\n[[module]]\nname = \"gateway\"\nrequest_id = 0x710\nresponse_id = 0x720\n\
         protocol = \"uds\"\n\n[discovery]\nfirst_request_id = 0x700\nlast_request_id = 0x710\n\
         reply_offset = 0x10\n"
    );
    let profile = Profile::from_toml(&toml).unwrap();
    assert_eq!(
        requests(&profile.candidates()),
        (0x701..=0x710).collect::<Vec<_>>()
    );
}

#[test]
fn rejects_a_wide_range_after_one_with_replies_inside_it() {
    // The first pass asks 0x700..=0x707 and hears 0x708..=0x70F, so nothing checked 0x710.
    for wide_last in [0x710, 0x717] {
        assert_eq!(
            Profile::from_toml(&with_wide_discovery(0x700, 0x70F, 0x8, wide_last)).unwrap_err(),
            ProfileError::WideDiscoveryRange
        );
    }
    assert!(Profile::from_toml(&with_wide_discovery(0x700, 0x707, 0x8, 0x70F)).is_ok());
    // A listed module's request ID at the range's end, where 0x700 would be answered: no ID is
    // skipped as a reply ID.
    let toml = format!(
        "{}\n[[module]]\nname = \"mmi\"\nrequest_id = 0x76A\nresponse_id = 0x7D4\nprotocol = \"uds\"\n",
        with_wide_discovery(0x700, 0x76A, 0x6A, 0x795)
    );
    assert!(Profile::from_toml(&toml).is_ok());
}

proptest! {
    // Whatever the range, one that loads asks no ID that a candidate or a listed module answers on.
    #[test]
    fn no_range_that_loads_asks_a_reply_id(
        first in 0x6F0u32..=0x800, length in 0u32..=0x110, offset in 0u32..=0x110,
    ) {
        if let Ok(profile) = Profile::from_toml(&with_discovery(first, first + length, offset)) {
            let candidates = profile.candidates();
            let replies: Vec<u32> = candidates
                .iter()
                .map(|c| c.reply)
                .chain(profile.modules.iter().map(|m| m.response_id))
                .chain([0x7DF])
                .collect();
            for candidate in &candidates {
                prop_assert!((first..=first + length).contains(&candidate.request));
                prop_assert_eq!(candidate.reply, candidate.request + offset);
                prop_assert!(!replies.contains(&candidate.request), "{:03X}", candidate.request);
            }
            prop_assert!(profile.narrow_for_discovery(Policy::read_only()).is_ok());
        }
    }
}

#[test]
fn rejects_a_discovery_candidate_that_reverses_a_listed_module() {
    // A module at 0x770 that replies on 0x700, and a candidate 0x700 -> 0x770: the candidate
    // would send on the module's reply ID. `candidates` leaves it out (its reply is the
    // module's request ID), but the range is still wrong and must be refused.
    let toml = format!(
        "{MINIMAL}\n[[module]]\nname = \"reversed\"\nrequest_id = 0x770\nresponse_id = 0x700\n\
         protocol = \"uds\"\n\n[discovery]\nfirst_request_id = 0x700\nlast_request_id = 0x700\n\
         reply_offset = 0x70\n"
    );
    assert!(
        matches!(Profile::from_toml(&toml), Err(ProfileError::Discovery(_))),
        "{:?}",
        Profile::from_toml(&toml)
    );
}

// `with_discovery`, plus a wide range up to `wide_last`.
fn with_wide_discovery(first: u32, last: u32, offset: u32, wide_last: u32) -> String {
    format!(
        "{}wide_last_request_id = {wide_last}\n",
        with_discovery(first, last, offset)
    )
}

#[test]
fn wide_candidates_skip_every_known_request_and_reply_id() {
    // Pass 1 covers 0x700..=0x769, replies 0x76A..=0x7D3; the wide range takes all of those.
    let profile = Profile::from_toml(&with_wide_discovery(0x700, 0x769, 0x6A, 0x7D3)).unwrap();
    // A module pass 1 found that the profile doesn't list.
    let found = [ModuleIds {
        request: 0x705,
        reply: 0x76F,
        address: None,
    }];
    let wide = profile.wide_candidates(&found);
    let requests: Vec<u32> = wide.iter().map(|c| c.request).collect();
    assert_eq!(requests.first(), Some(&0x76A));
    assert!(wide.iter().all(|c| c.reply == c.request + 0x6A), "{wide:?}");
    // Every reply fits an 11-bit ID: 0x795 + 0x6A = 0x7FF.
    assert_eq!(requests.last(), Some(&0x795));
    for skipped in [
        0x76F, // the found module's reply ID
        0x77A, // the gateway's reply ID
        0x7E8, // the engine's reply ID
        0x775, // its reply would be 0x7DF, the OBD-II broadcast
        0x77E, // its reply would be 0x7E8, an OBD-II reply ID
        0x776, // its reply would be 0x7E0, the engine's request ID
    ] {
        assert!(
            !requests.contains(&skipped),
            "{skipped:03X} in {requests:X?}"
        );
    }
    // 0x773 is pass 1's reply ID for 0x709, but nothing answered there.
    assert!(requests.contains(&0x773));
    let narrow = Profile::from_toml(&with_discovery(0x700, 0x769, 0x6A)).unwrap();
    assert_eq!(narrow.wide_candidates(&[]), []);
}

#[test]
fn a_wide_discovery_policy_allows_wide_candidates_and_what_was_found() {
    let profile = Profile::from_toml(&with_wide_discovery(0x700, 0x769, 0x6A, 0x795)).unwrap();
    let read = [0x22, 0xF1, 0x87];
    let found = [ModuleIds {
        request: 0x705,
        reply: 0x76F,
        address: None,
    }];
    let mut extra = found.to_vec();
    extra.extend(profile.wide_candidates(&found));
    let policy = profile.narrow_with(Policy::read_only(), &extra).unwrap();
    let mmi = policy
        .approve(
            obdcracker_safety::Protocol::Uds,
            Target::Physical(0x773),
            &read,
        )
        .unwrap();
    assert_eq!(mmi.reply_id(), Some(0x7DD));
    let module = policy
        .approve(
            obdcracker_safety::Protocol::Uds,
            Target::Physical(0x705),
            &read,
        )
        .unwrap();
    assert_eq!(module.reply_id(), Some(0x76F));
    // Pass 1's other candidates aren't allowed any more, and replies never are.
    for refused in [0x700, 0x76F, 0x77A] {
        assert!(
            policy
                .approve(
                    obdcracker_safety::Protocol::Uds,
                    Target::Physical(refused),
                    &read
                )
                .is_err(),
            "{refused:03X}"
        );
    }
}

#[test]
fn recheck_candidates_are_the_silent_first_pass_ids_whose_reply_the_wide_pass_would_send_on() {
    // Pass 1 covers 0x700..=0x769, replies 0x76A..=0x7D3; the wide pass sends to 0x76A..=0x795.
    let profile = Profile::from_toml(&with_wide_discovery(0x700, 0x769, 0x6A, 0x795)).unwrap();
    let found = [ModuleIds {
        request: 0x705,
        reply: 0x76F,
        address: None,
    }];
    let recheck = profile.recheck_candidates(&found);
    let wide = profile.wide_candidates(&found);
    // Exactly the first-pass candidates whose reply ID a wide candidate sends to.
    let expected: Vec<ModuleIds> = profile
        .candidates()
        .into_iter()
        .filter(|c| wide.iter().any(|w| w.request == c.reply))
        .collect();
    assert_eq!(recheck, expected);
    assert_eq!(recheck.first().map(|c| c.request), Some(0x700));
    // 0x709's reply, 0x773, is where VW's MQB MMI answers.
    assert!(recheck.contains(&ModuleIds {
        request: 0x709,
        reply: 0x773,
        address: None,
    }));
    // The module found answers on 0x76F, so the wide pass skips it and there's nothing to recheck.
    assert!(!recheck.iter().any(|c| c.request == 0x705));
    // The gateway (0x710) answers on 0x77A, which the wide pass skips too.
    assert!(!recheck.iter().any(|c| c.request == 0x710));
    // Replies past 0x795 aren't sent to.
    assert!(recheck.iter().all(|c| c.reply <= 0x795), "{recheck:?}");
    let narrow = Profile::from_toml(&with_discovery(0x700, 0x769, 0x6A)).unwrap();
    assert_eq!(narrow.recheck_candidates(&[]), []);
}

#[test]
fn a_module_listed_in_the_wide_range_keeps_the_first_pass_off_its_request_id() {
    // Once wide discovery finds a module at 0x773, the profile can list it: the first pass then
    // skips 0x709, whose reply ID that is.
    let toml = format!(
        "{}\n[[module]]\nname = \"mmi\"\nrequest_id = 0x773\nresponse_id = 0x7DD\n\
         protocol = \"uds\"\n",
        with_wide_discovery(0x700, 0x769, 0x6A, 0x795)
    );
    let profile = Profile::from_toml(&toml).unwrap();
    let first: Vec<u32> = profile.candidates().iter().map(|c| c.request).collect();
    assert_eq!(first.len(), 0x6A - 1);
    assert!(!first.contains(&0x709));
    let wide = profile.wide_candidates(&[]);
    assert!(wide.contains(&ModuleIds {
        request: 0x773,
        reply: 0x7DD,
        address: None,
    }));
    profile.narrow_for_discovery(Policy::read_only()).unwrap();
}

#[test]
fn rejects_a_wide_range_outside_the_first_passs_reply_ids() {
    for (last, wide_last) in [
        (0x709, 0x709),
        (0x709, 0x700),
        (0x709, 0x800),
        // The first pass listens on 0x76A..=0x773, so 0x70A wasn't checked for a reply.
        (0x709, 0x70A),
        // 0x76A..=0x7D4: one past the first pass's last reply ID, 0x7D3.
        (0x769, 0x7D4),
    ] {
        assert!(
            matches!(
                Profile::from_toml(&with_wide_discovery(0x700, last, 0x6A, wide_last)),
                Err(ProfileError::WideDiscoveryRange)
            ),
            "{last:03X} then up to {wide_last:03X}"
        );
    }
}

#[test]
fn the_a7_profile_looks_wider_only_where_no_known_module_answers() {
    let a7 = Profile::builtin("a7").unwrap();
    let wide = a7.wide_candidates(&[]);
    let requests: Vec<u32> = wide.iter().map(|c| c.request).collect();
    assert_eq!(requests.first(), Some(&0x76A));
    assert_eq!(requests.last(), Some(&0x795));
    // VW's MQB MMI IDs (5F), unconfirmed on the C7.
    assert!(requests.contains(&0x773));
    for module in &a7.modules {
        assert!(!requests.contains(&module.response_id), "{}", module.name);
    }
    a7.narrow_with(Policy::read_only(), &wide).unwrap();
}

// Each A7 DID length is what the car sent, counted from the data, not the whole reply (#62).
// Every length must come from a real reply, and every real reply must have that length.
#[test]
fn a7_did_lengths_match_the_cars_replies() {
    let a7 = Profile::builtin("a7").unwrap();
    let replies: Vec<(u32, Vec<u8>)> = include_str!("data/a7-did-replies.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split(' ');
            let id = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
            let bytes = fields.map(|b| u8::from_str_radix(b, 16).unwrap()).collect();
            (id, bytes)
        })
        .collect();
    for module in &a7.modules {
        for did in &module.dids {
            let Some(length) = did.length else { continue };
            let [high, low] = did.id.to_be_bytes();
            let lengths: Vec<usize> = replies
                .iter()
                .filter(|(id, reply)| *id == module.response_id && reply[..3] == [0x62, high, low])
                .map(|(_, reply)| reply.len() - 3)
                .collect();
            assert!(
                !lengths.is_empty(),
                "{} {:04X}: no reply from the car gives its length",
                module.name,
                did.id
            );
            assert!(
                lengths.iter().all(|&got| got == usize::from(length)),
                "{} {:04X}: profile says {length}, the car sent {lengths:?}",
                module.name,
                did.id
            );
        }
    }
}

fn with_29_bit_discovery(first: u32, last: u32, offset: u32) -> String {
    format!(
        "{MINIMAL}\n[discovery_29bit]\nfirst_request_id = {first}\nlast_request_id = {last}\n\
         reply_offset = {offset}\n"
    )
}

#[test]
fn a_29_bit_discovery_range_lists_each_candidate_and_its_reply_id() {
    let profile =
        Profile::from_toml(&with_29_bit_discovery(0x17FC_0000, 0x17FC_0002, 0x2_0000)).unwrap();
    assert_eq!(
        profile.candidates_29bit(),
        [0x17FC_0000, 0x17FC_0001, 0x17FC_0002].map(|request| ModuleIds {
            request,
            reply: request + 0x2_0000,
            address: None,
        })
    );
    assert_eq!(profile.candidates(), Vec::<ModuleIds>::new());
    let policy = profile
        .narrow_with(Policy::read_only(), &profile.candidates_29bit())
        .unwrap();
    let approved = policy
        .approve(
            obdcracker_safety::Protocol::Uds,
            Target::Physical29(0x17FC_0001),
            &[0x22, 0xF1, 0x87],
        )
        .unwrap();
    assert_eq!(approved.reply_id(), Some(0x17FE_0001));
    assert_eq!(
        Profile::from_toml(MINIMAL).unwrap().candidates_29bit(),
        Vec::<ModuleIds>::new()
    );
}

#[test]
fn rejects_29_bit_discovery_ranges_the_policy_refuses_or_that_are_too_long() {
    for (first, last, offset) in [
        (0x700, 0x710, 0x6A),
        // Past VAG's request range, or onto a request ID.
        (0x17FC_00FF, 0x17FC_0100, 0x2_0000),
        (0x17FC_0000, 0x17FC_0001, 0x1),
    ] {
        assert!(
            matches!(
                Profile::from_toml(&with_29_bit_discovery(first, last, offset)),
                Err(ProfileError::Discovery(_))
            ),
            "{first:X}-{last:X} +{offset:X}"
        );
    }
    assert_eq!(
        Profile::from_toml(&with_29_bit_discovery(0x17FC_0002, 0x17FC_0000, 0x2_0000)).unwrap_err(),
        ProfileError::DiscoveryRange
    );
    // More than 256 IDs, in order: the error says so, not that the range is backwards.
    for (first, last) in [(0x17FC_0000, 0x17FC_0100), (0x18DA_00F1, 0x18DA_FFF1)] {
        let error = Profile::from_toml(&with_29_bit_discovery(first, last, 0x2_0000)).unwrap_err();
        assert_eq!(
            error,
            ProfileError::Discovery29TooLong,
            "{first:X}-{last:X}"
        );
        assert_eq!(
            error.to_string(),
            "discovery_29bit: the range holds more than 256 request IDs"
        );
    }
    assert!(Profile::from_toml(&with_29_bit_discovery(0x17FC_0000, 0x17FC_00FF, 0x2_0000)).is_ok());
}

#[test]
fn the_a7_profile_has_a_29_bit_discovery_range_over_vags_ids() {
    let profile = Profile::builtin("a7").unwrap();
    let candidates = profile.candidates_29bit();
    assert_eq!(candidates.len(), 256);
    assert_eq!(
        candidates[0x5F],
        ModuleIds {
            request: 0x17FC_005F,
            reply: 0x17FE_005F,
            address: None,
        }
    );
}

// Each module is its TP2.0 number and its VAG address.
fn with_tp20_discovery(modules: &[(u8, u8)]) -> String {
    let modules: Vec<String> = modules
        .iter()
        .map(|(number, address)| format!("{{ number = {number}, vag_address = {address} }}"))
        .collect();
    format!(
        "{MINIMAL}\n[discovery_tp20]\nmodules = [{}]\n",
        modules.join(", ")
    )
}

#[test]
fn a_profile_narrows_tp20_channel_setups_to_its_numbers() {
    let profile = Profile::from_toml(&with_tp20_discovery(&[(0x52, 0x56), (0x20, 0x09)])).unwrap();
    assert_eq!(
        profile.tp20_modules(),
        [
            Tp20Module {
                number: 0x52,
                vag_address: 0x56,
            },
            Tp20Module {
                number: 0x20,
                vag_address: 0x09,
            },
        ]
    );
    let narrowed = [
        profile.narrow(Policy::read_only()).unwrap(),
        profile.narrow_for_discovery(Policy::read_only()).unwrap(),
        profile.narrow_with(Policy::read_only(), &[]).unwrap(),
    ];
    for policy in narrowed {
        assert!(policy.approve_tp20_setup(0x52).is_ok());
        // A listed module's VAG address isn't where its setup goes.
        assert!(policy.approve_tp20_setup(0x56).is_err());
    }
    // Without a list, a profile allows no channel setup at all.
    let none = Profile::from_toml(MINIMAL).unwrap();
    assert_eq!(none.tp20_modules(), []);
    assert!(
        none.narrow(Policy::read_only())
            .unwrap()
            .approve_tp20_setup(0x52)
            .is_err()
    );
}

#[test]
fn rejects_tp20_lists_that_are_empty_repeat_or_name_the_tester_or_a_broadcast() {
    for (modules, error) in [
        (&[][..], ProfileError::EmptyTp20Discovery),
        (&[(0x00, 0x56)], ProfileError::Tp20Number(0x00)),
        (
            &[(0x52, 0x56), (0xF0, 0x09)],
            ProfileError::Tp20Number(0xF0),
        ),
        (&[(0xFF, 0x56)], ProfileError::Tp20Number(0xFF)),
        (
            &[(0x52, 0x56), (0x20, 0x09), (0x52, 0x47)],
            ProfileError::Tp20Number(0x52),
        ),
        (
            &[(0x52, 0x56), (0x20, 0x09), (0x53, 0x56)],
            ProfileError::DuplicateVagAddress(0x56),
        ),
    ] {
        assert_eq!(
            Profile::from_toml(&with_tp20_discovery(modules)),
            Err(error),
            "{modules:02X?}"
        );
    }
    assert!(Profile::from_toml(&with_tp20_discovery(&[(0x01, 0x05), (0xEF, 0x09)])).is_ok());
    // One module's number may be another's VAG address.
    assert!(Profile::from_toml(&with_tp20_discovery(&[(0x52, 0x56), (0x23, 0x52)])).is_ok());
}

#[test]
fn a_tp20_module_needs_its_number_and_its_vag_address() {
    for list in [
        "modules = [{ number = 0x52 }]",
        "modules = [{ vag_address = 0x56 }]",
        "modules = [{ number = 0x100, vag_address = 0x56 }]",
        "modules = [{ number = 0x52, vag_address = 0x100 }]",
        "modules = [0x52]",
        // The list of bare addresses this replaced, which held VAG ones (#170).
        "addresses = [0x52]",
    ] {
        assert!(
            matches!(
                Profile::from_toml(&format!("{MINIMAL}\n[discovery_tp20]\n{list}\n")),
                Err(ProfileError::Toml(_))
            ),
            "{list}"
        );
    }
}

#[test]
fn the_a7_profile_lists_the_modules_silent_on_iso_tp_for_tp20() {
    let profile = Profile::builtin("a7").unwrap();
    let listed: Vec<(u8, u8)> = profile
        .tp20_modules()
        .iter()
        .map(|module| (module.vag_address, module.number))
        .collect();
    // The table in #170 but for the MMI, 5F at 4D: its channel may use an ID the policy refuses
    // (#89).
    assert_eq!(
        listed,
        [
            (0x05, 0x31),
            (0x09, 0x20),
            (0x0E, 0x58),
            (0x16, 0x2A),
            (0x36, 0x26),
            (0x42, 0x22),
            (0x46, 0x21),
            (0x47, 0x53),
            (0x52, 0x23),
            (0x56, 0x52),
            (0x62, 0x24),
            (0x72, 0x25),
        ]
    );
    // None is a module the profile reaches on ISO-TP, where the profile knows that module's VAG
    // address. TP2.0 numbers are no part of this: 53 is the sound system's, and the parking
    // brake's VAG address.
    for module in &profile.modules {
        if let Some(address) = module.vag_address {
            assert!(
                !listed.iter().any(|&(listed, _)| listed == address),
                "{address:02X}"
            );
        }
    }
}

fn with_gateway_list(section: &str) -> String {
    format!(
        "{MINIMAL}\n[[module.did]]\nid = 0x2A2A\nname = \"taken\"\ndecode = \"hex\"\n\n\
         [[module]]\nname = \"gateway\"\nvag_address = 0x19\nrequest_id = 0x710\nresponse_id = 0x77A\n\
         protocol = \"uds\"\n\n[gateway_list]\n{section}\n"
    )
}

const OWN_TABLES: &str = "module = \"gateway\"\naddresses = 0x2A2A\nrequest_ids = 0x2A2C";

#[test]
fn a_profile_names_the_gateways_list_tables() {
    let profile = Profile::from_toml(&with_gateway_list(OWN_TABLES)).unwrap();
    let (module, list) = profile.gateway_list_module().unwrap();
    assert_eq!(module.name, "gateway");
    assert_eq!((list.addresses, list.request_ids), (0x2A2A, Some(0x2A2C)));
    // The request ID table is optional, and a profile without the section has no list.
    let no_ids = Profile::from_toml(&with_gateway_list(
        "module = \"gateway\"\naddresses = 0x2A2A",
    ))
    .unwrap();
    assert_eq!(no_ids.gateway_list.unwrap().request_ids, None);
    let none = Profile::from_toml(MINIMAL).unwrap();
    assert!(none.gateway_list_module().is_none());
}

#[test]
fn rejects_a_gateway_list_that_does_not_fit_the_profile() {
    for (section, error) in [
        (
            "module = \"nobody\"\naddresses = 0x2A2A",
            ProfileError::GatewayListModule("nobody".to_owned()),
        ),
        // 2A2A is one of the engine's own DIDs in this fixture.
        (
            "module = \"engine\"\naddresses = 0x2A2A",
            ProfileError::GatewayListDid {
                module: "engine".to_owned(),
                did: 0x2A2A,
            },
        ),
        (
            "module = \"gateway\"\naddresses = 0x2A2A\nrequest_ids = 0x2A2A",
            ProfileError::GatewayListDid {
                module: "gateway".to_owned(),
                did: 0x2A2A,
            },
        ),
    ] {
        assert_eq!(
            Profile::from_toml(&with_gateway_list(section)),
            Err(error),
            "{section}"
        );
    }
    // The address table is required, and unknown fields are errors.
    for section in [
        "module = \"gateway\"",
        "module = \"gateway\"\naddresses = 0x2A2A\nextra = 1",
    ] {
        assert!(matches!(
            Profile::from_toml(&with_gateway_list(section)),
            Err(ProfileError::Toml(_))
        ));
    }
}

#[test]
fn a_gateway_list_needs_a_plain_uds_module() {
    let kwp = "protocol = \"kwp2000\"\n";
    let extended = "protocol = \"uds\"\nextended_address = 0x2A\n";
    for protocol in [kwp, extended] {
        let toml = format!(
            "name = \"car\"\nbitrate = 500000\n\n[[module]]\nname = \"gateway\"\n\
             request_id = 0x710\nresponse_id = 0x77A\n{protocol}\n\
             [gateway_list]\nmodule = \"gateway\"\naddresses = 0x2A2A\n"
        );
        assert_eq!(
            Profile::from_toml(&toml),
            Err(ProfileError::GatewayListModule("gateway".to_owned())),
            "{protocol}"
        );
    }
}

#[test]
fn the_a7_profile_lists_the_gateways_tables() {
    let profile = Profile::builtin("a7").unwrap();
    let (module, list) = profile.gateway_list_module().unwrap();
    assert_eq!((module.vag_address, module.request_id), (Some(0x19), 0x710));
    assert_eq!((list.addresses, list.request_ids), (0x2A2A, Some(0x2A2C)));
}

// The `[vin]` table, which says what cars a profile fits.

const A7_VIN: &str = "WAU2MBFC6EN093415";

fn with_vin(section: &str) -> String {
    format!(
        "name = \"test car\"\nbitrate = 500000\n\n[vin]\n{section}\n\n\
         [[module]]\nname = \"engine\"\nrequest_id = 0x7E0\nresponse_id = 0x7E8\nprotocol = \"uds\"\n"
    )
}

fn vin_profile(section: &str) -> Profile {
    Profile::from_toml(&with_vin(section)).unwrap()
}

fn matches(profile: &Profile, text: &str) -> bool {
    profile.matches_vin(&vin::decode(text).unwrap())
}

#[test]
fn a_profile_may_have_no_vin_table() {
    let profile = Profile::from_toml(MINIMAL).unwrap();
    assert_eq!(profile.vin, None);
    // Without a rule, no VIN is claimed.
    assert!(!matches(&profile, A7_VIN));
}

#[test]
fn parses_the_vin_table() {
    let profile = vin_profile("wmi = [\"WAU\", \"TRU\"]\nvds = \"2MB??\"\nyears = [2012, 2018]");
    let rule = profile.vin.as_ref().unwrap();
    assert_eq!(rule.wmi, ["WAU", "TRU"]);
    assert_eq!(rule.vds.as_deref(), Some("2MB??"));
    assert_eq!(rule.years, Some([2012, 2018]));
    let only_wmi = vin_profile("wmi = [\"WAU\"]");
    let rule = only_wmi.vin.as_ref().unwrap();
    assert_eq!((rule.vds.as_deref(), rule.years), (None, None));
}

#[test]
fn matches_on_the_manufacturer_code() {
    let profile = vin_profile("wmi = [\"TRU\", \"WAU\"]");
    assert!(matches(&profile, A7_VIN));
    assert!(matches(&profile, "TRU2MBFC6EN093415"));
    assert!(!matches(&profile, "WA12MBFC6EN093415"));
    assert!(!matches(&profile, "1D4GP00R55B123456"));
}

#[test]
fn matches_on_the_vehicle_descriptor_with_wildcards() {
    let profile = vin_profile("wmi = [\"WAU\"]\nvds = \"2?BFC\"");
    assert!(matches(&profile, A7_VIN));
    assert!(!matches(&profile, "WAU2MAFC6EN093415"));
    assert!(!matches(&profile, "WAU3MBFC6EN093415"));
    assert!(!matches(&profile, "WAU2MBFD6EN093415"));
    // A pattern of only wildcards fits every descriptor.
    let any = vin_profile("wmi = [\"WAU\"]\nvds = \"?????\"");
    assert!(matches(&any, A7_VIN));
}

#[test]
fn matches_a_year_range_when_any_candidate_is_in_it() {
    // Position 10 'E' is 1984 or 2014.
    let range =
        |first: u16, last: u16| vin_profile(&format!("wmi = [\"WAU\"]\nyears = [{first}, {last}]"));
    assert!(matches(&range(2012, 2018), A7_VIN));
    assert!(matches(&range(2014, 2014), A7_VIN));
    assert!(matches(&range(1984, 1984), A7_VIN));
    assert!(matches(&range(1980, 2039), A7_VIN));
    assert!(!matches(&range(2015, 2018), A7_VIN));
    assert!(!matches(&range(2012, 2013), A7_VIN));
    assert!(!matches(&range(1985, 2013), A7_VIN));
}

#[test]
fn a_year_range_never_matches_a_code_that_is_not_a_year() {
    let profile = vin_profile("wmi = [\"WAU\"]\nyears = [1980, 2039]");
    for code in ["U", "Z", "0"] {
        let text = format!("WAU2MBFC6{code}N093415");
        assert!(!matches(&profile, &text), "{code}");
    }
    // No year rule, no year check.
    let no_years = vin_profile("wmi = [\"WAU\"]");
    assert!(matches(&no_years, "WAU2MBFC6ZN093415"));
}

#[test]
fn a_north_american_vin_matches_either_candidate_year() {
    // Position 10 'K' is 1989 or 2019; position 7 doesn't pick one, whatever it is.
    for text in ["1M8GDM9AXKP042788", "1M8GDMAAXKP042788"] {
        let recent = vin_profile("wmi = [\"1M8\"]\nyears = [2010, 2030]");
        assert!(matches(&recent, text), "{text}");
        let old = vin_profile("wmi = [\"1M8\"]\nyears = [1980, 2009]");
        assert!(matches(&old, text), "{text}");
        let between = vin_profile("wmi = [\"1M8\"]\nyears = [1990, 2018]");
        assert!(!matches(&between, text), "{text}");
    }
}

#[test]
fn rejects_a_vin_table_that_cannot_match_a_vin() {
    let wmi = |wmi: &str| {
        (
            format!("wmi = [\"{wmi}\"]"),
            ProfileError::VinWmi(wmi.to_owned()),
        )
    };
    let vds = |vds: &str| {
        (
            format!("wmi = [\"WAU\"]\nvds = \"{vds}\""),
            ProfileError::VinVds(vds.to_owned()),
        )
    };
    let years = |first: u16, last: u16| {
        (
            format!("wmi = [\"WAU\"]\nyears = [{first}, {last}]"),
            ProfileError::VinYears([first, last]),
        )
    };
    let mut cases = vec![
        ("wmi = []".to_owned(), ProfileError::VinNoWmi),
        (
            "wmi = [\"WAU\", \"WAU\"]".to_owned(),
            ProfileError::VinDuplicateWmi("WAU".to_owned()),
        ),
    ];
    for bad in [
        "", "WA", "WAUX", "wau", "WAI", "WAO", "WAQ", "WA?", "W A", "WA\u{e9}", "WA-",
    ] {
        cases.push(wmi(bad));
    }
    for bad in [
        "",
        "2MBF",
        "2MBFCC",
        "2mbfc",
        "2MBFI",
        "2MBFO",
        "2MBFQ",
        "2MB*C",
        "2MB C",
        "2MB\u{e9}C",
    ] {
        cases.push(vds(bad));
    }
    for (first, last) in [
        (2018, 2012),
        (1979, 2012),
        (2012, 2040),
        (0, 0),
        (2040, 2040),
        (1979, 1979),
        (2013, 2012),
    ] {
        cases.push(years(first, last));
    }
    for (section, error) in cases {
        assert_eq!(
            Profile::from_toml(&with_vin(&section)),
            Err(error),
            "{section}"
        );
    }
}

#[test]
fn accepts_the_limits_of_the_vin_table() {
    for section in [
        "wmi = [\"000\"]",
        "wmi = [\"ZZZ\"]\nvds = \"?????\"\nyears = [1980, 1980]",
        "wmi = [\"WAU\"]\nyears = [2039, 2039]",
        "wmi = [\"WAU\"]\nyears = [1980, 2039]",
    ] {
        assert!(Profile::from_toml(&with_vin(section)).is_ok(), "{section}");
    }
}

#[test]
fn the_vin_table_refuses_missing_wrong_and_unknown_keys() {
    for section in [
        "vds = \"2MBFC\"",
        "wmi = \"WAU\"",
        "wmi = [\"WAU\"]\nyears = [2012]",
        "wmi = [\"WAU\"]\nyears = [2012, 2014, 2018]",
        "wmi = [\"WAU\"]\nyears = \"2012\"",
        "wmi = [\"WAU\"]\nyear = [2012, 2018]",
        "wmi = [\"WAU\"]\nmodel = \"A7\"",
    ] {
        assert!(
            matches!(
                Profile::from_toml(&with_vin(section)),
                Err(ProfileError::Toml(_))
            ),
            "{section}"
        );
    }
}

#[test]
fn a_hand_built_vin_rule_is_checked_by_validate() {
    let mut profile = vin_profile("wmi = [\"WAU\"]");
    profile.vin.as_mut().unwrap().wmi.clear();
    assert_eq!(profile.validate(), Err(ProfileError::VinNoWmi));
}

#[test]
fn a_hand_built_vds_of_the_wrong_length_never_matches() {
    let mut profile = vin_profile("wmi = [\"WAU\"]\nvds = \"2MBFC\"");
    assert!(matches(&profile, A7_VIN));
    for vds in ["2MB", "2MBFCC", ""] {
        profile.vin.as_mut().unwrap().vds = Some(vds.to_owned());
        assert!(!matches(&profile, A7_VIN), "{vds:?}");
    }
}

#[test]
fn a_vin_rule_does_not_touch_the_policy() {
    let module = "[[module]]\nname = \"engine\"\nrequest_id = 0x7E0\nresponse_id = 0x7E8\nprotocol = \"uds\"\n";
    let with = vin_profile("wmi = [\"WAU\"]");
    let without = Profile::from_toml(&with_module(module)).unwrap();
    let narrowed = |profile: &Profile| profile.narrow(Policy::read_only()).unwrap();
    let verdict = |profile: &Profile, id: u32| {
        narrowed(profile)
            .approve(
                obdcracker_safety::Protocol::Uds,
                Target::Physical(id),
                &[0x09, 0x02],
            )
            .map(|approved| approved.reply_id())
            .ok()
    };
    for id in [0x7E0, 0x7E8, 0x7E1, 0x711] {
        assert_eq!(verdict(&with, id), verdict(&without, id), "{id:X}");
    }
    assert_eq!(verdict(&with, 0x7E0), Some(Some(0x7E8)));
}

// What the docs warn about: the unlisted OBD-II ECUs can't be asked one at a time, so a long OBD-II read
// is broadcast even where the adapter paces its replies.
#[test]
fn the_venza_profile_gives_its_obd_only_ecus_no_request_of_their_own() {
    let venza = Profile::builtin("venza").unwrap();
    let policy = venza.narrow(Policy::read_only()).unwrap();
    let approve = |target| policy.approve(obdcracker_safety::Protocol::Uds, target, &[0x09, 0x04]);
    assert!(approve(Target::ObdFunctional).is_ok());
    for id in [0x7E0, 0x7E2, 0x7E3, 0x7E5, 0x7E6] {
        assert!(approve(Target::Physical(id)).is_err(), "{id:X}");
    }
}

// Requests and their replies.
type Exchanges = Vec<(Vec<u8>, Vec<u8>)>;

// Each Toyota built-in with the replies its car sent.
const TOYOTA_REPLIES: [(&str, &str); 2] = [
    ("venza", include_str!("data/venza-replies.txt")),
    ("camry", include_str!("data/camry-replies.txt")),
];

// A car's recorded replies to UDS requests, by the reply ID and address byte they came from.
fn module_replies(recorded: &str) -> BTreeMap<(u32, Option<u8>), Exchanges> {
    let bytes = |text: &str| -> Vec<u8> {
        text.split(' ')
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect()
    };
    let mut modules: BTreeMap<_, Exchanges> = BTreeMap::new();
    for line in recorded
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (source, exchange) = line.split_once(' ').unwrap();
        let (request, reply) = exchange.split_once(" > ").unwrap();
        let (request, reply) = (bytes(request), bytes(reply));
        if !matches!(request[0], 0x19 | 0x22) {
            continue;
        }
        let (id, address) = source
            .split_once('/')
            .map_or((source, None), |(id, address)| (id, Some(address)));
        let key = (
            u32::from_str_radix(id, 16).unwrap(),
            address.map(|a| u8::from_str_radix(a, 16).unwrap()),
        );
        modules.entry(key).or_default().push((request, reply));
    }
    modules
}

// Every module a car answered for is in its profile and no other, and a module is kwp2000 exactly
// when it refused every read as an unsupported service.
#[test]
fn the_toyota_modules_match_the_cars_replies() {
    for (name, recorded) in TOYOTA_REPLIES {
        let profile = Profile::builtin(name).unwrap();
        let replies = module_replies(recorded);
        let listed: Vec<(u32, Option<u8>)> = profile
            .modules
            .iter()
            .map(|module| (module.response_id, module.extended_address))
            .collect();
        let mut sorted = listed.clone();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            replies.keys().copied().collect::<Vec<_>>(),
            "{name}"
        );
        for (module, key) in profile.modules.iter().zip(listed) {
            // All, not any: the Venza's 7F1 refuses only the DTC reads that way.
            let refuses_all = replies[&key]
                .iter()
                .all(|(request, reply)| reply[..] == [0x7F, request[0], 0x11]);
            let protocol = if refuses_all {
                Protocol::Kwp2000
            } else {
                Protocol::Uds
            };
            assert_eq!(module.protocol, protocol, "{name} {}", module.name);
        }
    }
}

// A profile lists the DIDs its car answered, each with the length it sent, and no others.
#[test]
fn the_toyota_dids_match_the_cars_replies() {
    for (name, recorded) in TOYOTA_REPLIES {
        let profile = Profile::builtin(name).unwrap();
        let replies = module_replies(recorded);
        for module in &profile.modules {
            let answered: BTreeMap<u16, usize> = replies
                [&(module.response_id, module.extended_address)]
                .iter()
                .filter(|(_, reply)| reply[0] == 0x62)
                .map(|(_, reply)| (u16::from_be_bytes([reply[1], reply[2]]), reply.len() - 3))
                .collect();
            let listed: BTreeMap<u16, usize> = module
                .dids
                .iter()
                .map(|did| (did.id, usize::from(did.length.unwrap())))
                .collect();
            assert_eq!(listed, answered, "{name} {}", module.name);
        }
    }
}

#[test]
fn the_a7_profile_fits_the_sim_cars_vin_and_not_others() {
    let a7 = Profile::builtin("a7").unwrap();
    assert!(matches(&a7, A7_VIN));
    // A 2014 Toyota Camry, and a North American Chrysler.
    assert!(!matches(&a7, "4T1BF1FK5EU123456"));
    assert!(!matches(&a7, "1D4GP00R55B123456"));
    // An Audi code with a year code from before and after the A7's years (1997 or 2027, and
    // 2020 or 1990).
    assert!(!matches(&a7, "WAU2MBFC6VN093415"));
    assert!(!matches(&a7, "WAU2MBFC6LN093415"));
}

#[test]
fn the_a7_profile_vin_rule_matches_the_sim_fixture() {
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../obdcracker-sim/fixtures/a7.toml"
    ))
    .unwrap();
    assert!(
        fixture.contains(&format!("vin = \"{A7_VIN}\"")),
        "the sim fixture's VIN moved"
    );
}

#[test]
fn lists_the_builtin_profiles_that_fit_a_vin() {
    assert_eq!(builtins_matching(&vin::decode(A7_VIN).unwrap()), ["a7"]);
    let none: [&str; 0] = [];
    assert_eq!(
        builtins_matching(&vin::decode("1D4GP00R55B123456").unwrap()),
        none
    );
}

// Made up: the Venza's WMI, descriptor section, model year and plant, a zero serial and the check digit that makes.
const VENZA_VIN: &str = "JTEAAAAH0RJ000000";

#[test]
fn the_venza_profile_fits_its_placeholder_vin_and_not_others() {
    assert!(vin::decode(VENZA_VIN).unwrap().check_digit().matches());
    let venza = Profile::builtin("venza").unwrap();
    assert!(matches(&venza, VENZA_VIN));
    // Model years 2021 and 2024, then 2020 and 2025.
    assert!(matches(&venza, "JTEAAAAH0MJ000000"));
    assert!(!matches(&venza, "JTEAAAAH0LJ000000"));
    assert!(!matches(&venza, "JTEAAAAH0SJ000000"));
    // Another Toyota SUV behind the same manufacturer code, the A7 and a Camry.
    assert!(!matches(&venza, "JTEAAAAJ0RJ000000"));
    assert!(!matches(&venza, A7_VIN));
    assert!(!matches(&venza, "4T1BF1FK5EU123456"));
    assert_eq!(
        builtins_matching(&vin::decode(VENZA_VIN).unwrap()),
        ["venza"]
    );
}

// Made up as VENZA_VIN is, from the Camry's WMI, descriptor section, model year and plant.
const CAMRY_VIN: &str = "4T1BF1FK7EU000000";

#[test]
fn the_camry_profile_fits_its_placeholder_vin_and_not_others() {
    assert!(vin::decode(CAMRY_VIN).unwrap().check_digit().matches());
    let camry = Profile::builtin("camry").unwrap();
    assert!(matches(&camry, CAMRY_VIN));
    // Model years 2012 and 2014, then 2011 and 2015, the facelift.
    assert!(matches(&camry, "4T1BF1FK0CU000000"));
    assert!(!matches(&camry, "4T1BF1FK2BU000000"));
    assert!(!matches(&camry, "4T1BF1FK5FU000000"));
    // Another Toyota behind the same manufacturer code, the A7 and the Venza.
    assert!(!matches(&camry, "4T1BD1FKXEU000000"));
    assert!(!matches(&camry, A7_VIN));
    assert!(!matches(&camry, VENZA_VIN));
    assert_eq!(
        builtins_matching(&vin::decode(CAMRY_VIN).unwrap()),
        ["camry"]
    );
}

#[test]
fn the_camry_profile_lists_every_module_the_session_found() {
    let camry = Profile::builtin("camry").unwrap();
    assert_eq!(camry.modules.len(), 15);
    let behind_750: Vec<u8> = camry
        .modules
        .iter()
        .filter(|module| module.request_id == 0x750)
        .map(|module| module.extended_address.unwrap())
        .collect();
    assert_eq!(behind_750, [0x2A, 0x40, 0x90, 0xAD]);
    let policy = camry.narrow(Policy::read_only()).unwrap();
    let approve =
        |target, payload: &[u8]| policy.approve(obdcracker_safety::Protocol::Uds, target, payload);
    let read = [0x22, 0xF1, 0x8C];
    assert!(approve(Target::physical_extended(0x750, 0x40), &read).is_ok());
    assert!(approve(Target::physical_extended(0x750, 0x41), &read).is_err());
    assert!(approve(Target::Physical(0x750), &read).is_err());
    // The engine is listed as kwp2000 and still has a request ID of its own for OBD-II.
    assert!(approve(Target::Physical(0x7E0), &[0x09, 0x04]).is_ok());
}

#[test]
fn no_vin_fits_two_builtin_profiles() {
    let rules: Vec<_> = Profile::BUILTIN
        .iter()
        .map(|name| Profile::builtin(name).unwrap().vin.unwrap())
        .collect();
    let mut seen = std::collections::HashSet::new();
    for wmi in rules.iter().flat_map(|rule| &rule.wmi) {
        assert!(seen.insert(wmi), "{wmi} is in two builtin profiles");
    }
}

#[test]
fn the_venza_profile_lists_every_module_the_session_found() {
    let venza = Profile::builtin("venza").unwrap();
    assert_eq!(venza.modules.len(), 45);
    let behind_750: Vec<u8> = venza
        .modules
        .iter()
        .filter(|module| module.request_id == 0x750)
        .map(|module| module.extended_address.unwrap())
        .collect();
    assert_eq!(behind_750.len(), 30);
    // The narrowed policy reaches 0x750 only with a listed address byte.
    let policy = venza.narrow(Policy::read_only()).unwrap();
    let read = [0x22, 0xF1, 0x8C];
    let approve = |target| policy.approve(obdcracker_safety::Protocol::Uds, target, &read);
    assert!(approve(Target::physical_extended(0x750, 0x40)).is_ok());
    assert!(approve(Target::physical_extended(0x750, 0x41)).is_ok());
    assert!(approve(Target::physical_extended(0x750, 0x43)).is_err());
    assert!(approve(Target::Physical(0x750)).is_err());
}

#[test]
fn every_builtin_profile_declares_the_vins_it_fits() {
    for name in Profile::BUILTIN {
        assert!(Profile::builtin(name).unwrap().vin.is_some(), "{name}");
    }
}

fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("obdcracker-{}-{name}.toml", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

fn assert_unreadable(path: &std::path::Path) -> String {
    let refused = Profile::from_file(path).unwrap_err();
    assert!(
        refused.to_string().contains(path.to_str().unwrap()),
        "{refused}"
    );
    let ProfileError::Read { path: named, error } = refused else {
        panic!("a read error expected, not {refused:?}");
    };
    assert_eq!(named, path);
    error
}

#[test]
fn a_file_loads_as_its_text_does() {
    let path = temp_file("minimal", MINIMAL.as_bytes());
    assert_eq!(Profile::from_file(&path), Profile::from_toml(MINIMAL));
}

#[test]
fn a_file_with_a_byte_order_mark_loads() {
    let path = temp_file("bom", format!("\u{feff}{MINIMAL}").as_bytes());
    assert_eq!(Profile::from_file(&path), Profile::from_toml(MINIMAL));
}

#[test]
fn a_file_is_validated_as_its_text_is() {
    for (name, text) in [
        ("empty", ""),
        ("not-toml", "not toml ["),
        ("bitrate", "name = \"test car\"\nbitrate = 1\n"),
    ] {
        let path = temp_file(name, text.as_bytes());
        let refused = Profile::from_file(&path).unwrap_err();
        assert_eq!(refused, Profile::from_toml(text).unwrap_err(), "{name}");
    }
}

#[test]
fn a_missing_file_a_directory_and_bytes_that_arent_text_are_refused() {
    assert_unreadable(&std::env::temp_dir().join("obdcracker-no-such-profile.toml"));
    assert_unreadable(&std::env::temp_dir());
    assert_unreadable(&temp_file("latin1", b"name = \"\xE9\"\nbitrate = 500000\n"));
}

#[test]
fn a_file_over_the_size_limit_is_refused() {
    let limit = usize::try_from(Profile::MAX_FILE_BYTES).unwrap();
    assert_eq!(limit, 4 * 1024 * 1024);
    let padded = |length: usize| {
        let mut text = format!("{MINIMAL}#");
        text.push_str(&"x".repeat(length - text.len()));
        text
    };
    let at_limit = temp_file("at-limit", padded(limit).as_bytes());
    assert_eq!(Profile::from_file(&at_limit), Profile::from_toml(MINIMAL));
    // A two-byte character across the limit must not turn the reason into "not UTF-8".
    let past = temp_file("past-limit", format!("{}é", padded(limit)).as_bytes());
    assert!(assert_unreadable(&past).contains("4 MiB"));
    let by_one = temp_file("one-past-limit", padded(limit + 1).as_bytes());
    assert!(assert_unreadable(&by_one).contains("4 MiB"));
}

#[test]
fn a_name_with_a_control_character_is_refused() {
    let module = "[[module]]\nname = \"engine\"\nrequest_id = 0x7E0\nresponse_id = 0x7E8\n\
                  protocol = \"uds\"\n";
    for text in [
        "name = \"car\\u001b[2J\"\nbitrate = 500000\n".to_owned(),
        with_module(&module.replace("engine", "eng\\nine")),
        with_module(&format!(
            "{module}[[module.did]]\nid = 0x0600\nname = \"a\\u0007b\"\ndecode = \"hex\"\n"
        )),
    ] {
        let refused = Profile::from_toml(&text).unwrap_err();
        assert!(
            matches!(refused, ProfileError::ControlName(_)),
            "{refused:?}"
        );
        assert!(!refused.to_string().contains(char::is_control), "{refused}");
    }
}

#[test]
fn an_error_never_prints_a_control_character() {
    let gateway = format!("{MINIMAL}[gateway_list]\nmodule = \"gate\\u001bway\"\naddresses = 1\n");
    // A raw escape byte isn't TOML, and the parser's message quotes the line it is on.
    for text in [gateway.as_str(), "name = \"\x1b[2J\"\n"] {
        let message = Profile::from_toml(text).unwrap_err().to_string();
        assert!(
            !message
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "{message:?}"
        );
    }
}

#[test]
fn a_toml_error_quotes_tabs_and_windows_line_ends_as_written() {
    let text = "name = \"test car\"\r\n\tbitrate = x\r\n";
    let message = Profile::from_toml(text).unwrap_err().to_string();
    assert!(message.contains("\tbitrate = x\n"), "{message:?}");
}

// Two modules behind one Toyota ID (the extended addresses are opendbc's), and a plain engine.
const SUB_ADDRESSED: &str = r#"
name = "modules behind one ID"
bitrate = 500000

[[module]]
name = "radar"
request_id = 0x750
response_id = 0x758
protocol = "uds"
extended_address = 0x0F

[[module]]
name = "camera"
request_id = 0x750
response_id = 0x758
protocol = "uds"
extended_address = 0x6D

[[module]]
name = "engine"
request_id = 0x7E0
response_id = 0x7E8
protocol = "uds"
"#;

fn sub_addressed_discovering(first: u32, last: u32, offset: u32) -> Profile {
    let toml = format!(
        "{SUB_ADDRESSED}\n[discovery]\nfirst_request_id = {first}\nlast_request_id = {last}\n\
         reply_offset = {offset}\n"
    );
    Profile::from_toml(&toml)
        .unwrap_or_else(|e| panic!("{first:03X}..={last:03X} +{offset:X}: {e}"))
}

fn approves(policy: &Policy, target: Target) -> bool {
    policy
        .approve(
            obdcracker_safety::Protocol::Uds,
            target,
            &[0x22, 0xF1, 0x87],
        )
        .is_ok()
}

#[test]
fn a_profile_narrows_to_each_modules_sub_address() {
    let profile = Profile::from_toml(SUB_ADDRESSED).unwrap();
    for policy in [
        profile.narrow(Policy::read_only()).unwrap(),
        profile.narrow_for_discovery(Policy::read_only()).unwrap(),
    ] {
        for address in [0x0F, 0x6D] {
            assert!(approves(&policy, Target::physical_extended(0x750, address)));
        }
        for target in [
            Target::Physical(0x750),
            Target::physical_extended(0x750, 0x2A),
            Target::physical_extended(0x7E0, 0x0F),
        ] {
            assert!(!approves(&policy, target), "{target:?}");
        }
        assert!(approves(&policy, Target::Physical(0x7E0)));
    }
}

#[test]
fn a_profile_refuses_a_sub_address_the_policy_refuses() {
    for address in [0x01, 0x05, 0x07, 0x10, 0x1F] {
        let toml = SUB_ADDRESSED.replace("0x6D", &format!("0x{address:02X}"));
        let error = Profile::from_toml(&toml).unwrap_err();
        assert_eq!(
            error,
            ProfileError::ExtendedAddress {
                module: "camera".into(),
                address,
            }
        );
        assert!(error.to_string().contains("camera"), "{error}");
    }
    // SUB_ADDRESSED's radar already loads at 0x0F.
    for address in [0x00, 0x08, 0x20, 0xFF] {
        let toml = SUB_ADDRESSED.replace("0x6D", &format!("0x{address:02X}"));
        assert!(Profile::from_toml(&toml).is_ok(), "{address:02X}");
    }
    let mut hand_built = Profile::from_toml(SUB_ADDRESSED).unwrap();
    hand_built.modules[0].extended_address = Some(0x04);
    assert!(hand_built.narrow(Policy::read_only()).is_err());
    assert!(matches!(
        hand_built.validate(),
        Err(ProfileError::ExtendedAddress { address: 0x04, .. })
    ));
}

#[test]
fn a_discovery_range_passes_over_sub_addressed_ids() {
    let profile = sub_addressed_discovering(0x700, 0x7F7, 0x8);
    let want: Vec<u32> = (0x700..=0x7F7)
        .filter(|id| id & 0x8 == 0 && ![0x750, 0x7D7].contains(id))
        .collect();
    assert_eq!(requests(&profile.candidates()), want);
    let policy = profile.narrow_for_discovery(Policy::read_only()).unwrap();
    assert!(approves(&policy, Target::physical_extended(0x750, 0x0F)));
    for target in [Target::Physical(0x750), Target::Physical(0x758)] {
        assert!(!approves(&policy, target), "{target:?}");
    }
}

#[test]
fn no_candidate_is_asked_on_or_answers_on_a_sub_addressed_id() {
    // A range that starts on the shared reply ID.
    assert_eq!(
        requests(&sub_addressed_discovering(0x758, 0x767, 0x8).candidates()),
        (0x759..=0x760).collect::<Vec<_>>()
    );
    // 0x740 and 0x748 would be answered on 0x750 and 0x758.
    assert_eq!(
        requests(&sub_addressed_discovering(0x740, 0x75F, 0x10).candidates()),
        (0x741..=0x747).chain(0x749..=0x74F).collect::<Vec<_>>()
    );
    // Nothing to ask is no error.
    assert_eq!(
        sub_addressed_discovering(0x750, 0x750, 0x8).candidates(),
        []
    );
}

#[test]
fn the_wide_pass_passes_over_sub_addressed_ids() {
    let toml = format!(
        "{SUB_ADDRESSED}\n[discovery]\nfirst_request_id = 0x700\nlast_request_id = 0x73F\n\
         reply_offset = 0x40\nwide_last_request_id = 0x77F\n"
    );
    let profile = Profile::from_toml(&toml).unwrap();
    let skipping = |range: std::ops::RangeInclusive<u32>, skipped: [u32; 2]| {
        range.filter(|id| !skipped.contains(id)).collect::<Vec<_>>()
    };
    assert_eq!(
        requests(&profile.candidates()),
        skipping(0x700..=0x73F, [0x710, 0x718])
    );
    assert_eq!(
        requests(&profile.wide_candidates(&[])),
        skipping(0x740..=0x77F, [0x750, 0x758])
    );
}

fn extended_table(request: u32, reply: u32, first: u32, last: u32) -> String {
    format!(
        "\n[discovery_extended]\nrequest_id = {request:#X}\nreply_id = {reply:#X}\n\
         first_address = {first:#X}\nlast_address = {last:#X}\n"
    )
}

fn looking_behind(modules: &str, table: &str) -> Result<Profile, ProfileError> {
    Profile::from_toml(&format!("{modules}{table}"))
}

fn addresses(candidates: &[ModuleIds]) -> Vec<u8> {
    candidates
        .iter()
        .map(|candidate| {
            assert_eq!((candidate.request, candidate.reply), (0x750, 0x758));
            candidate.address.unwrap()
        })
        .collect()
}

// Every address a module on the same ID with normal addressing would act on.
const REFUSED_ADDRESSES: [u8; 23] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

#[test]
fn an_extended_discovery_table_lists_one_candidate_for_each_address_the_policy_allows() {
    let asked = |first: u8, last: u8| -> Vec<u8> {
        (first..=last)
            .filter(|address| !REFUSED_ADDRESSES.contains(address))
            .collect()
    };
    for (first, last, count) in [
        (0x00, 0xFF, 233),
        (0x08, 0xFF, 232),
        (0x08, 0x08, 1),
        (0x0F, 0x20, 2),
        (0xFF, 0xFF, 1),
        (0x00, 0x07, 1),
    ] {
        let table = extended_table(0x750, 0x758, first.into(), last.into());
        let profile = looking_behind(MINIMAL, &table).unwrap();
        let candidates = profile.candidates_extended();
        assert_eq!(addresses(&candidates), asked(first, last));
        assert_eq!(candidates.len(), count, "{first:02X}-{last:02X}");
    }
    assert_eq!(
        Profile::from_toml(MINIMAL).unwrap().candidates_extended(),
        []
    );
}

#[test]
fn only_narrowing_with_the_candidates_allows_them() {
    let table = extended_table(0x750, 0x758, 0x08, 0xFF);
    let profile = looking_behind(SUB_ADDRESSED, &table).unwrap();
    let unlisted = Target::physical_extended(0x750, 0x2A);
    for policy in [
        profile.narrow(Policy::read_only()).unwrap(),
        profile.narrow_for_discovery(Policy::read_only()).unwrap(),
    ] {
        assert!(!approves(&policy, unlisted));
    }
    let policy = profile
        .narrow_with(Policy::read_only(), &profile.candidates_extended())
        .unwrap();
    for address in [0x0F, 0x2A, 0x6D, 0xFF] {
        assert!(approves(&policy, Target::physical_extended(0x750, address)));
    }
    for target in [
        Target::Physical(0x750),
        Target::Physical(0x758),
        Target::physical_extended(0x750, 0x07),
        Target::physical_extended(0x750, 0x10),
    ] {
        assert!(!approves(&policy, target), "{target:?}");
    }
}

#[test]
fn rejects_an_extended_discovery_table_with_no_address_to_ask() {
    let error = looking_behind(MINIMAL, &extended_table(0x750, 0x758, 0x30, 0x2F)).unwrap_err();
    assert_eq!(error, ProfileError::ExtendedDiscoveryRange);
    for (first, last) in [(0x01, 0x07), (0x10, 0x1F)] {
        let error =
            looking_behind(MINIMAL, &extended_table(0x750, 0x758, first, last)).unwrap_err();
        assert_eq!(
            error,
            ProfileError::ExtendedDiscoveryEmpty,
            "{first:X}-{last:X}"
        );
    }
    let too_big = extended_table(0x750, 0x758, 0x08, 0x100);
    for table in [
        too_big.as_str(),
        "\n[discovery_extended]\nrequest_id = 0x750\nreply_id = 0x758\nfirst_address = 8\n",
        "\n[discovery_extended]\nrequest_id = 0x750\nfirst_address = 8\nlast_address = 9\n",
        "\n[discovery_extended]\nreply_id = 0x758\nfirst_address = 8\nlast_address = 9\n",
        "\n[discovery_extended]\nrequest_id = 0x750\nreply_id = 0x758\nlast_address = 9\n",
        "\n[discovery_extended]\nrequest_id = 0x750\nreply_id = 0x758\nfirst_address = 8\n\
         last_address = 9\naddresses = [8]\n",
    ] {
        assert!(
            matches!(looking_behind(MINIMAL, table), Err(ProfileError::Toml(_))),
            "{table}"
        );
    }
}

#[test]
fn rejects_an_extended_discovery_pair_the_policy_refuses() {
    for (request, reply, refusal) in [
        (0x7DF, 0x758, NarrowingError::Request(0x7DF)),
        (0x750, 0x7DF, NarrowingError::Reply(0x7DF)),
        (0x7E9, 0x758, NarrowingError::Request(0x7E9)),
        (0x800, 0x758, NarrowingError::Request(0x800)),
        (
            0x18DA_10F1,
            0x758,
            NarrowingError::AddressOn29Bit(0x18DA_10F1),
        ),
        (0x750, 0x800, NarrowingError::Reply(0x800)),
        (0x750, 0x750, NarrowingError::RequestIsReply(0x750)),
    ] {
        let error =
            looking_behind(MINIMAL, &extended_table(request, reply, 0x08, 0x09)).unwrap_err();
        assert_eq!(
            error,
            ProfileError::ExtendedDiscovery(refusal),
            "{request:X}/{reply:X}"
        );
    }
    // An OBD-II pair is one the policy accepts, as for a listed module with an address.
    let table = extended_table(0x7E1, 0x7E9, 0x08, 0x09);
    assert!(looking_behind(SUB_ADDRESSED, &table).is_ok());
}

#[test]
fn rejects_an_extended_discovery_id_a_module_uses_another_way() {
    let listed = |request: u32, reply: u32, address: Option<u8>| {
        let address = address.map_or_else(String::new, |a| format!("extended_address = {a}\n"));
        with_module(&format!(
            "[[module]]\nname = \"body\"\nrequest_id = {request}\nresponse_id = {reply}\n\
             protocol = \"uds\"\n{address}"
        ))
    };
    let table = extended_table(0x750, 0x758, 0x08, 0x09);
    for (request, reply, address, id) in [
        (0x750, 0x759, None, 0x750),
        (0x751, 0x750, None, 0x750),
        (0x758, 0x760, None, 0x758),
        (0x751, 0x758, None, 0x758),
        (0x758, 0x760, Some(0x40), 0x758),
        (0x751, 0x750, Some(0x40), 0x750),
    ] {
        let error = looking_behind(&listed(request, reply, address), &table).unwrap_err();
        assert_eq!(
            error,
            ProfileError::ExtendedDiscoveryId(id),
            "{request:X}/{reply:X} {address:?}"
        );
    }
    // Behind the same pair, in the same roles, it is one more module there.
    assert!(looking_behind(&listed(0x750, 0x758, Some(0x40)), &table).is_ok());
    // With another reply ID the policy couldn't tell which to listen on.
    assert_eq!(
        looking_behind(&listed(0x750, 0x759, Some(0x40)), &table).unwrap_err(),
        ProfileError::ExtendedDiscovery(NarrowingError::AmbiguousReply(0x750))
    );
}

#[test]
fn a_hand_built_extended_discovery_table_is_checked_too() {
    let table = extended_table(0x750, 0x758, 0x08, 0x09);
    let mut profile = looking_behind(MINIMAL, &table).unwrap();
    profile.discovery_extended = Some(DiscoveryExtended {
        request_id: 0x7E0,
        reply_id: 0x7E8,
        first_address: 0x08,
        last_address: 0x09,
    });
    assert_eq!(
        profile.validate(),
        Err(ProfileError::ExtendedDiscoveryId(0x7E0))
    );
}

#[test]
fn a_discovery_range_passes_over_the_extended_discovery_ids() {
    let range = "\n[discovery]\nfirst_request_id = 0x700\nlast_request_id = 0x7F7\n\
                 reply_offset = 0x8\n";
    let without = looking_behind(MINIMAL, range).unwrap();
    let table = extended_table(0x750, 0x758, 0x08, 0xFF);
    let with = looking_behind(MINIMAL, &format!("{range}{table}")).unwrap();
    let mut want = requests(&without.candidates());
    assert!(want.contains(&0x750));
    // 0x758 is answered on by 0x750 while 0x750 is asked plain, so it was never asked.
    want.retain(|&id| id != 0x750);
    assert_eq!(requests(&with.candidates()), want);

    // A wide pass passes over them too.
    let wide = "\n[discovery]\nfirst_request_id = 0x700\nlast_request_id = 0x73F\n\
                reply_offset = 0x40\nwide_last_request_id = 0x77F\n";
    let profile = looking_behind(MINIMAL, &format!("{wide}{table}")).unwrap();
    assert_eq!(
        requests(&profile.wide_candidates(&[])),
        (0x740..=0x77F)
            .filter(|id| ![0x750, 0x758].contains(id))
            .collect::<Vec<_>>()
    );
}
