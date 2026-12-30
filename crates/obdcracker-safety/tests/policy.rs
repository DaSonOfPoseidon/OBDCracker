//! The safety policy: allowlist cases and properties that must hold for any input.

use obdcracker_core::isotp::{Addressing, FlowControl, FlowStatus, Frame, Segmenter, Step};
use obdcracker_safety::{
    ModuleIds, NarrowingError, OpenTp20Channel, Policy, Protocol, Rejection, Target, Tier,
};
use proptest::prelude::*;

const ENGINE: Target = Target::Physical(0x7E0);

// Kept separate from the crate's own tables, so a change to the allowlist has to change this too.
const READ_SERVICES: [u8; 11] = [
    0x01, 0x02, 0x03, 0x06, 0x07, 0x09, 0x0A, 0x10, 0x19, 0x22, 0x3E,
];
const FLASH_SERVICES: [u8; 7] = [0x11, 0x31, 0x34, 0x35, 0x36, 0x37, 0x3D];
// KWP2000 (ISO 14230-3): ReadStatusOfDTC, ReadDTCByStatus, ReadEcuIdentification,
// ReadDataByLocalIdentifier, ReadDataByCommonIdentifier (one ID), TesterPresent.
const KWP2000_READ_SERVICES: [u8; 6] = [0x17, 0x18, 0x1A, 0x21, 0x22, 0x3E];
// Every read each protocol approves, one example of each form, for the cross-protocol check.
const UDS_READS: &[&[u8]] = &[
    &[0x01, 0x0C],
    &[0x01, 0x0C, 0x0D, 0x05, 0x0F, 0x10, 0x11],
    &[0x02, 0x0C, 0x00],
    &[0x03],
    &[0x06, 0x01],
    &[0x07],
    &[0x09, 0x02],
    &[0x0A],
    &[0x10, 0x01],
    &[0x10, 0x03],
    &[0x10, 0x81],
    &[0x10, 0x83],
    &[0x19, 0x02, 0xAF],
    &[0x19, 0x04, 0x00, 0x16, 0xA0, 0xFF],
    &[0x19, 0x0A],
    &[0x22, 0xF1, 0x87],
    &[0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x91],
    &[0x3E, 0x00],
    &[0x3E, 0x80],
];
const KWP2000_READS: &[&[u8]] = &[
    &[0x17, 0xFF, 0x00],
    &[0x17, 0xFF],
    &[0x18, 0x02, 0xFF, 0x00],
    &[0x18, 0x02],
    &[0x1A, 0x9B],
    &[0x21, 0x01],
    &[0x22, 0xF1, 0x87],
    &[0x3E],
    &[0x3E, 0x01],
    &[0x3E, 0x02],
];
// Reads only a VW TP2.0 channel carries: VAG's diagnostic session (the standard leaves 0x80.. to the
// manufacturer), which plain KWP2000 doesn't allow.
const TP20_ONLY_READS: &[&[u8]] = &[&[0x10, 0x89]];
// ECUReset, the routines by local ID and by address, RequestDownload/Upload, TransferData,
// RequestTransferExit, WriteMemoryByAddress.
const KWP2000_FLASH_SERVICES: [u8; 12] = [
    0x11, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3D,
];
// ISO 15765-4: the IDs emissions ECUs answer on (0x7E8..=0x7EF), and the request IDs they listen on.
const OBD_RESPONSE_IDS: [u32; 8] = [0x7E8, 0x7E9, 0x7EA, 0x7EB, 0x7EC, 0x7ED, 0x7EE, 0x7EF];
const OBD_REQUEST_IDS: [u32; 8] = [0x7E0, 0x7E1, 0x7E2, 0x7E3, 0x7E4, 0x7E5, 0x7E6, 0x7E7];

fn approve(target: Target, payload: &[u8]) -> Result<Tier, Rejection> {
    Policy::read_only()
        .approve(Protocol::Uds, target, payload)
        .map(|approved| approved.tier())
}

fn approve_kwp2000(target: Target, payload: &[u8]) -> Result<Tier, Rejection> {
    Policy::read_only()
        .approve(Protocol::Kwp2000, target, payload)
        .map(|approved| approved.tier())
}

const fn ids(request: u32, reply: u32) -> ModuleIds {
    ModuleIds {
        request,
        reply,
        address: None,
    }
}

const fn sub(request: u32, reply: u32, address: u8) -> ModuleIds {
    ModuleIds {
        request,
        reply,
        address: Some(address),
    }
}

// Toyota's body modules share 0x750/0x758, told apart by the extended address; the addresses are
// opendbc's.
fn behind(address: u8) -> Target {
    Target::physical_extended(0x750, address)
}

fn toyota() -> Policy {
    Policy::read_only()
        .narrowed_to(&[
            sub(0x750, 0x758, 0x2A),
            sub(0x750, 0x758, 0x6D),
            ids(0x7E0, 0x7E8),
        ])
        .unwrap()
}

// A plain module and a sub-addressed one, each with a policy that allows it.
fn plain_and_sub_addressed() -> [(Policy, Target); 2] {
    [(Policy::read_only(), ENGINE), (toyota(), behind(0x2A))]
}

#[test]
fn approves_obd_reads_on_the_functional_address() {
    for payload in [
        &[0x01, 0x0C][..],
        &[0x02, 0x0C, 0x00],
        &[0x03],
        &[0x06, 0x01],
        &[0x07],
        &[0x09, 0x02],
        &[0x0A],
    ] {
        assert_eq!(approve(Target::ObdFunctional, payload), Ok(Tier::Read));
    }
}

#[test]
fn approves_uds_reads_on_a_physical_address() {
    for payload in [
        &[0x22, 0xF1, 0x90][..], // ReadDataByIdentifier: VIN
        &[0x22, 0xF1, 0x87, 0xF1, 0x89],
        &[0x19, 0x02, 0xFF], // ReadDTCInformation by status mask
        &[0x3E, 0x00],       // TesterPresent
        &[0x3E, 0x80],       // TesterPresent, suppress response
        &[0x10, 0x01],       // DefaultSession
        &[0x10, 0x03],       // ExtendedSession
        &[0x10, 0x83],       // ExtendedSession, suppress response
    ] {
        assert_eq!(approve(ENGINE, payload), Ok(Tier::Read), "{payload:02X?}");
    }
}

#[test]
fn approved_request_carries_its_payload_and_target_unchanged() {
    let approved = Policy::read_only()
        .approve(Protocol::Uds, ENGINE, &[0x22, 0xF1, 0x90])
        .unwrap();
    assert_eq!(approved.payload(), &[0x22, 0xF1, 0x90]);
    assert_eq!(approved.target(), ENGINE);
}

#[test]
fn targets_map_to_their_can_ids() {
    assert_eq!(Target::ObdFunctional.can_id(), 0x7DF);
    assert_eq!(ENGINE.can_id(), 0x7E0);
}

#[test]
fn locks_clear_dtc_and_coding_in_read_only() {
    for (payload, tier) in [
        (&[0x04][..], Tier::ClearDtc),
        (&[0x14, 0xFF, 0xFF, 0xFF], Tier::ClearDtc),
        (&[0x2E, 0xF1, 0x98, 0x00], Tier::Coding),
        (&[0x27, 0x03], Tier::Coding),
    ] {
        for (policy, target) in plain_and_sub_addressed() {
            assert_eq!(
                policy.approve(Protocol::Uds, target, payload),
                Err(Rejection::Locked(tier)),
                "{target:?}"
            );
        }
    }
    for &(payload, tier) in KWP2000_LOCKED {
        for (policy, target) in plain_and_sub_addressed() {
            assert_eq!(
                policy.approve(Protocol::Kwp2000, target, payload),
                Err(Rejection::Locked(tier)),
                "{payload:02X?} to {target:?}"
            );
        }
    }
}

// KWP2000 clear-DTC and coding requests: ClearDiagnosticInformation's group is optional and any
// width (ISO 14230-3).
const KWP2000_LOCKED: &[(&[u8], Tier)] = &[
    (&[0x14, 0xFF, 0x00], Tier::ClearDtc),
    (&[0x14], Tier::ClearDtc),
    (&[0x14, 0xFF], Tier::ClearDtc),
    (&[0x2E, 0xF1], Tier::Coding),
    (&[0x3B, 0x01], Tier::Coding),
    (&[0x10, 0x87], Tier::Coding),
    (&[0x27, 0x01], Tier::Coding),
    (&[0x2E, 0xF1, 0x98, 0x00], Tier::Coding),
    (&[0x3B, 0x01, 0x00], Tier::Coding),
];

#[test]
fn approves_kwp2000_reads_on_a_physical_address() {
    for payload in [
        &[0x1A, 0x9B][..],   // ReadEcuIdentification: VAG's identification
        &[0x21, 0x01],       // ReadDataByLocalIdentifier
        &[0x22, 0xF1, 0x87], // ReadDataByCommonIdentifier: one ID
        &[0x22, 0xF1, 0x9E],
        &[0x18, 0x02, 0xFF, 0x00], // ReadDTCByStatus: stored DTCs, all groups
        &[0x18, 0x02, 0xFF, 0xFF, 0x00], // the widths are the manufacturer's
        &[0x17, 0xFF, 0x00],       // ReadStatusOfDTC
        &[0x17, 0xFF],
        &[0x3E],       // TesterPresent
        &[0x3E, 0x01], // TesterPresent, response required
    ] {
        assert_eq!(
            approve_kwp2000(ENGINE, payload),
            Ok(Tier::Read),
            "{payload:02X?}"
        );
    }
    let approved = Policy::read_only()
        .approve(Protocol::Kwp2000, ENGINE, &[0x1A, 0x9B])
        .unwrap();
    assert_eq!(approved.protocol(), Protocol::Kwp2000);
    assert_eq!(approved.payload(), &[0x1A, 0x9B]);
}

#[test]
fn kwp2000_parameters_are_read_unmasked() {
    // KWP2000 has no suppress-positive-response bit (#32): 10 85 is its programming session,
    // not UDS's reserved 05, and 10 83 isn't an extended session.
    for (payload, want) in [
        (&[0x10, 0x85][..], Err(Rejection::Banned)), // programming
        (&[0x10, 0x86], Err(Rejection::Banned)),     // development
        (&[0x10, 0x87], Err(Rejection::Locked(Tier::Coding))), // adjustment
        // What a session value means is up to the manufacturer, so none is a read.
        (&[0x10, 0x81], Err(Rejection::NotAllowed)),
        (&[0x10, 0x01], Err(Rejection::NotAllowed)),
        (&[0x10, 0x02], Err(Rejection::NotAllowed)),
        (&[0x10, 0x03], Err(Rejection::NotAllowed)),
        (&[0x10, 0x83], Err(Rejection::NotAllowed)),
        (&[0x10, 0x82], Err(Rejection::NotAllowed)), // periodic transmissions
        (&[0x10, 0x89], Err(Rejection::NotAllowed)),
        (&[0x10, 0xC0], Err(Rejection::NotAllowed)),
        (&[0x3E, 0x80], Err(Rejection::NotAllowed)),
    ] {
        assert_eq!(approve_kwp2000(ENGINE, payload), want, "{payload:02X?}");
    }
    // The same bytes in UDS, where bit 7 suppresses the reply.
    assert_eq!(approve(ENGINE, &[0x10, 0x83]), Ok(Tier::Read));
    assert_eq!(approve(ENGINE, &[0x3E, 0x80]), Ok(Tier::Read));
    for sub in 0..=0xFF {
        assert_eq!(
            approve_kwp2000(ENGINE, &[0x11, sub]),
            Err(Rejection::Banned),
            "{sub:02X}"
        );
    }
}

#[test]
fn rejects_kwp2000_services_that_drive_the_car_or_arent_reads() {
    for payload in [
        &[0x30, 0x01, 0x07, 0x00][..],   // InputOutputControlByLocalIdentifier
        &[0x2F, 0x00, 0x01, 0x03],       // InputOutputControlByCommonIdentifier
        &[0x23, 0x12, 0x00, 0x10, 0x10], // ReadMemoryByAddress
        &[0x28, 0x01],                   // DisableNormalMessageTransmission
        &[0x85, 0x02],                   // ControlDTCSetting
        &[0x83, 0x00],                   // AccessTimingParameters
        &[0x20],                         // StopDiagnosticSession
        &[0x19, 0x02, 0xAF],             // a UDS read is no KWP2000 read
        &[0x09, 0x02],                   // OBD-II modes aren't KWP2000
        &[0x01, 0x00],
    ] {
        assert_eq!(
            approve_kwp2000(ENGINE, payload),
            Err(Rejection::NotAllowed),
            "{payload:02X?}"
        );
    }
}

#[test]
fn rejects_malformed_kwp2000_reads() {
    for payload in [
        &[][..],
        &[0x1A],             // no identification option
        &[0x1A, 0x9B, 0x00], // trailing byte
        &[0x21],             // no local ID
        &[0x21, 0x01, 0x02],
        &[0x22],                         // no common ID
        &[0x22, 0xF1],                   // half an ID
        &[0x22, 0xF1, 0x87, 0x00],       // a third byte
        &[0x22, 0xF1, 0x87, 0xF1, 0x9E], // two IDs: one read asks for one
        &[0x18],                         // no status or group
        &[0x17],                         // no group
        &[0x3E, 0x03],                   // unknown responseRequired
        &[0x3E, 0x01, 0x00],
        &[0x10], // no session
        &[0x10, 0x87, 0x00],
    ] {
        for (policy, target) in plain_and_sub_addressed() {
            assert!(
                policy.approve(Protocol::Kwp2000, target, payload).is_err(),
                "{payload:02X?} to {target:?}"
            );
        }
    }
}

#[test]
fn every_read_in_one_protocol_is_at_most_a_read_in_the_other() {
    // A module doesn't know which protocol the tester meant.
    for (reads, from, to) in [
        (UDS_READS, Protocol::Uds, Protocol::Kwp2000),
        (KWP2000_READS, Protocol::Kwp2000, Protocol::Uds),
    ] {
        for payload in reads {
            assert_eq!(
                Policy::read_only()
                    .approve(from, ENGINE, payload)
                    .map(|a| a.tier()),
                Ok(Tier::Read),
                "{payload:02X?} as {from:?}"
            );
            let other = Policy::read_only()
                .approve(to, ENGINE, payload)
                .map(|a| a.tier());
            assert!(
                matches!(other, Ok(Tier::Read) | Err(Rejection::NotAllowed)),
                "{payload:02X?} as {to:?}: {other:?}"
            );
        }
    }
}

#[test]
fn kwp2000_follows_the_same_target_rules() {
    assert_eq!(
        approve_kwp2000(Target::ObdFunctional, &[0x1A, 0x9B]),
        Err(Rejection::WrongTarget)
    );
    for id in OBD_RESPONSE_IDS.into_iter().chain([0x6FF, 0x7DF, 0x800]) {
        assert_eq!(
            approve_kwp2000(Target::Physical(id), &[0x1A, 0x9B]),
            Err(Rejection::WrongTarget),
            "{id:X}"
        );
        assert_eq!(
            approve_kwp2000(Target::physical_extended(id, 0x2A), &[0x1A, 0x9B]),
            Err(Rejection::WrongTarget),
            "{id:X}"
        );
    }
}

#[test]
fn bans_programming_session_and_every_flash_service() {
    for (policy, target) in plain_and_sub_addressed() {
        for payload in [
            &[0x10, 0x02][..],
            &[0x10, 0x82],
            &[0x34, 0x00, 0x44, 0, 0, 0, 0, 0, 0, 1, 0],
        ] {
            assert_eq!(
                policy.approve(Protocol::Uds, target, payload),
                Err(Rejection::Banned),
                "{payload:02X?} to {target:?}"
            );
        }
    }
}

#[test]
fn rejects_services_that_silence_or_drive_the_car() {
    for payload in [
        &[0x28, 0x03, 0x01][..],         // CommunicationControl: disable rx and tx
        &[0x85, 0x02],                   // ControlDTCSetting off
        &[0x2F, 0x00, 0x01, 0x03, 0x01], // IO control
        &[0x08, 0x01],                   // OBD mode 08: control on-board component
        &[0x23, 0x12, 0x00, 0x10],       // ReadMemoryByAddress
    ] {
        for (policy, target) in plain_and_sub_addressed() {
            assert_eq!(
                policy.approve(Protocol::Uds, target, payload),
                Err(Rejection::NotAllowed),
                "{payload:02X?} to {target:?}"
            );
        }
    }
}

#[test]
fn rejects_malformed_reads() {
    for payload in [
        &[][..],
        &[0x22],                         // no DID
        &[0x22, 0xF1],                   // half a DID
        &[0x01],                         // mode 01 with no PID
        &[0x01, 1, 2, 3, 4, 5, 6, 7],    // more than six PIDs
        &[0x02],                         // mode 02 with no PID or frame
        &[0x02, 0x0C],                   // mode 02 with no frame number
        &[0x02, 0x0C, 0x00, 0x0D, 0x00], // mode 02 takes one PID and frame
        &[0x03, 0x00],                   // mode 03 takes no data
        &[0x06],                         // mode 06 with no MID
        &[0x06, 0x01, 0x02],             // mode 06 takes one MID
        &[0x07, 0x00],                   // mode 07 takes no data
        &[0x09],                         // mode 09 with no PID
        &[0x0A, 0x00],                   // mode 0A takes no data
        &[0x10, 0x03, 0x00],             // trailing byte
        &[0x3E, 0x01],                   // unknown subfunction
        &[0x10, 0x60],                   // unknown session
        &[0x19],                         // no subfunction
    ] {
        for (policy, target) in plain_and_sub_addressed() {
            assert!(
                policy.approve(Protocol::Uds, target, payload).is_err(),
                "{payload:02X?} to {target:?}"
            );
        }
    }
}

// SID and the number of data bytes each OBD-II mode takes.
const OBD_MODE_SHAPES: [(u8, usize); 4] = [(0x02, 2), (0x06, 1), (0x07, 0), (0x0A, 0)];

#[test]
fn obd_modes_02_06_07_and_0a_are_reads_of_exactly_their_shape() {
    for (sid, len) in OBD_MODE_SHAPES {
        for data_len in 0..=len + 2 {
            let mut payload = vec![sid];
            payload.resize(1 + data_len, 0x01);
            let broadcast = (Policy::read_only(), Target::ObdFunctional);
            for (policy, target) in plain_and_sub_addressed().into_iter().chain([broadcast]) {
                let result = policy
                    .approve(Protocol::Uds, target, &payload)
                    .map(|approved| approved.tier());
                if data_len == len {
                    assert_eq!(result, Ok(Tier::Read), "{payload:02X?} to {target:?}");
                } else {
                    assert_eq!(
                        result,
                        Err(Rejection::NotAllowed),
                        "{payload:02X?} to {target:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn obd_modes_02_06_07_and_0a_are_not_kwp2000_services() {
    for (sid, len) in OBD_MODE_SHAPES {
        let mut payload = vec![sid];
        payload.resize(1 + len, 0x01);
        assert_eq!(
            approve_kwp2000(ENGINE, &payload),
            Err(Rejection::NotAllowed),
            "{payload:02X?}"
        );
    }
}

#[test]
fn rejects_uds_on_the_functional_address() {
    assert_eq!(
        approve(Target::ObdFunctional, &[0x22, 0xF1, 0x90]),
        Err(Rejection::WrongTarget)
    );
}

#[test]
fn rejects_physical_ids_outside_the_diagnostic_range() {
    for id in [0x000, 0x123, 0x6FF, 0x7DF, 0x800, 0x1FFF_FFFF] {
        assert_eq!(
            approve(Target::Physical(id), &[0x22, 0xF1, 0x90]),
            Err(Rejection::WrongTarget),
            "{id:X}"
        );
    }
}

#[test]
fn rejects_the_ids_ecus_answer_on() {
    for id in OBD_RESPONSE_IDS {
        for payload in [&[0x22, 0xF1, 0x90][..], &[0x09, 0x02], &[0x3E, 0x00]] {
            assert_eq!(
                approve(Target::Physical(id), payload),
                Err(Rejection::WrongTarget),
                "{id:X}"
            );
        }
    }
}

#[test]
fn approves_reads_on_every_obd_request_id() {
    for id in OBD_REQUEST_IDS {
        assert_eq!(
            approve(Target::Physical(id), &[0x22, 0xF1, 0x90]),
            Ok(Tier::Read),
            "{id:X}"
        );
    }
}

#[test]
fn rejections_work_with_the_question_mark_operator() {
    fn send_flash() -> Result<(), Box<dyn std::error::Error>> {
        Policy::read_only().approve(Protocol::Uds, ENGINE, &[0x10, 0x02])?;
        Ok(())
    }
    assert_eq!(
        send_flash().unwrap_err().to_string(),
        "refused: flash-tier requests are banned"
    );
}

#[test]
fn rejections_say_why() {
    for (rejection, text) in [
        (
            Rejection::Locked(Tier::Coding),
            "refused: the coding tier is locked",
        ),
        (
            Rejection::Locked(Tier::ClearDtc),
            "refused: the clear-DTC tier is locked",
        ),
        (
            Rejection::NotAllowed,
            "refused: not on the allowlist, or malformed",
        ),
        (
            Rejection::WrongTarget,
            "refused: wrong target for this request",
        ),
    ] {
        assert_eq!(rejection.to_string(), text);
    }
}

fn any_target() -> impl Strategy<Value = Target> {
    prop_oneof![
        Just(Target::ObdFunctional),
        any::<u32>().prop_map(Target::Physical),
        (0x700u32..=0x7FF).prop_map(Target::Physical),
        prop::sample::select(&OBD_RESPONSE_IDS[..]).prop_map(Target::Physical),
        any::<u32>().prop_map(Target::Physical29),
        (0x17FC_0000u32..=0x17FE_00FF).prop_map(Target::Physical29),
        (0x18DA_0000u32..=0x18DB_FFFF).prop_map(Target::Physical29),
        (any::<u32>(), any::<u8>()).prop_map(|(id, a)| Target::physical_extended(id, a)),
        (0x700u32..=0x7FF, any::<u8>()).prop_map(|(id, a)| Target::physical_extended(id, a)),
    ]
}

proptest! {
    #[test]
    fn only_read_services_are_ever_approved(target in any_target(), payload in prop::collection::vec(any::<u8>(), 0..16)) {
        if let Ok(approved) = Policy::read_only().approve(Protocol::Uds, target, &payload) {
            prop_assert_eq!(approved.tier(), Tier::Read);
            prop_assert_eq!(approved.protocol(), Protocol::Uds);
            prop_assert!(READ_SERVICES.contains(&payload[0]));
            prop_assert_eq!(approved.payload(), &payload[..]);
            prop_assert!(!OBD_RESPONSE_IDS.contains(&approved.target().can_id()));
        }
    }

    #[test]
    fn flash_services_are_banned_everywhere(target in any_target(), sid in prop::sample::select(&FLASH_SERVICES[..]), rest in prop::collection::vec(any::<u8>(), 0..16)) {
        let mut payload = vec![sid];
        payload.extend(rest);
        let result = Policy::read_only().approve(Protocol::Uds, target, &payload);
        prop_assert_eq!(result.map(|a| a.tier()), Err(Rejection::Banned));
    }

    #[test]
    fn only_kwp2000_reads_are_ever_approved(target in any_target(), payload in prop::collection::vec(any::<u8>(), 0..16)) {
        if let Ok(approved) = Policy::read_only().approve(Protocol::Kwp2000, target, &payload) {
            prop_assert_eq!(approved.tier(), Tier::Read);
            prop_assert_eq!(approved.protocol(), Protocol::Kwp2000);
            prop_assert!(KWP2000_READ_SERVICES.contains(&payload[0]));
            prop_assert_eq!(approved.payload(), &payload[..]);
            prop_assert!(!OBD_RESPONSE_IDS.contains(&approved.target().can_id()));
        }
    }

    #[test]
    fn kwp2000_flash_services_are_banned_everywhere(target in any_target(), sid in prop::sample::select(&KWP2000_FLASH_SERVICES[..]), rest in prop::collection::vec(any::<u8>(), 0..16)) {
        let mut payload = vec![sid];
        payload.extend(rest);
        let result = Policy::read_only().approve(Protocol::Kwp2000, target, &payload);
        prop_assert_eq!(result.map(|a| a.tier()), Err(Rejection::Banned));
    }

    #[test]
    fn kwp2000_programming_and_development_sessions_are_banned_everywhere(target in any_target(), session in prop::sample::select(&[0x85u8, 0x86][..])) {
        let result = Policy::read_only().approve(Protocol::Kwp2000, target, &[0x10, session]);
        prop_assert_eq!(result.map(|a| a.tier()), Err(Rejection::Banned));
    }

    #[test]
    fn a_read_in_one_protocol_is_never_locked_or_banned_in_the_other(
        sid in prop::sample::select([&READ_SERVICES[..], &KWP2000_READ_SERVICES[..]].concat()),
        data in prop::collection::vec(any::<u8>(), 0..8),
    ) {
        let mut payload = vec![sid];
        payload.extend(data);
        for (from, to) in [(Protocol::Uds, Protocol::Kwp2000), (Protocol::Kwp2000, Protocol::Uds)] {
            if Policy::read_only().approve(from, ENGINE, &payload).is_ok() {
                let other = Policy::read_only().approve(to, ENGINE, &payload);
                prop_assert!(
                    matches!(other.map(|a| a.tier()), Ok(Tier::Read) | Err(Rejection::NotAllowed)),
                    "{:02X?} as {:?}", payload, to
                );
            }
        }
    }

    #[test]
    fn programming_session_is_banned_everywhere(target in any_target(), suppress in any::<bool>()) {
        let sub = if suppress { 0x82 } else { 0x02 };
        let result = Policy::read_only().approve(Protocol::Uds, target, &[0x10, sub]);
        prop_assert_eq!(result.map(|a| a.tier()), Err(Rejection::Banned));
    }
}

const A7: [ModuleIds; 4] = [
    ids(0x7E0, 0x7E8),
    ids(0x7E1, 0x7E9),
    ids(0x710, 0x77A),
    ids(0x714, 0x77E),
];

fn a7() -> Policy {
    Policy::read_only().narrowed_to(&A7).unwrap()
}

#[test]
fn a_narrowed_policy_accepts_only_its_modules_request_ids() {
    let read = [0x22, 0xF1, 0x87];
    for module in A7 {
        let approved = a7()
            .approve(Protocol::Uds, Target::Physical(module.request), &read)
            .unwrap();
        assert_eq!(approved.reply_id(), Some(module.reply));
        // A request on a reply ID would look like that module's answer to everyone listening.
        assert_eq!(
            a7().approve(Protocol::Uds, Target::Physical(module.reply), &read),
            Err(Rejection::WrongTarget)
        );
    }
    for id in [0x700, 0x711, 0x7E2, 0x7A0] {
        assert_eq!(
            a7().approve(Protocol::Uds, Target::Physical(id), &read),
            Err(Rejection::WrongTarget),
            "{id:03X}"
        );
    }
    let vin = a7()
        .approve(Protocol::Uds, Target::ObdFunctional, &[0x09, 0x02])
        .unwrap();
    assert_eq!(vin.reply_id(), None);
}

#[test]
fn reply_ids_are_known_for_obd_ids_or_from_a_profile() {
    let read = [0x22, 0xF1, 0x87];
    // ISO 15765-4: an OBD-II ECU answers on its request ID + 8.
    for (request, reply) in OBD_REQUEST_IDS.iter().zip(OBD_RESPONSE_IDS) {
        let approved = Policy::read_only()
            .approve(Protocol::Uds, Target::Physical(*request), &read)
            .unwrap();
        assert_eq!(approved.reply_id(), Some(reply));
    }
    let approved = Policy::read_only()
        .approve(Protocol::Uds, Target::Physical(0x710), &read)
        .unwrap();
    assert_eq!(approved.reply_id(), None);
}

#[test]
fn narrowing_refuses_inconsistent_modules() {
    for (modules, error) in [
        (vec![ids(0x7E8, 0x7F0)], NarrowingError::Request(0x7E8)),
        (vec![ids(0x6FF, 0x769)], NarrowingError::Request(0x6FF)),
        (vec![ids(0x7DF, 0x7E7)], NarrowingError::Request(0x7DF)),
        (vec![ids(0x710, 0x800)], NarrowingError::Reply(0x800)),
        (vec![ids(0x710, 0x7DF)], NarrowingError::Reply(0x7DF)),
        (
            vec![ids(0x710, 0x77A), ids(0x77A, 0x7E4)],
            NarrowingError::RequestIsReply(0x77A),
        ),
        (
            vec![ids(0x710, 0x710)],
            NarrowingError::RequestIsReply(0x710),
        ),
        (
            vec![ids(0x710, 0x77A), ids(0x710, 0x77B)],
            NarrowingError::AmbiguousReply(0x710),
        ),
    ] {
        assert_eq!(
            Policy::read_only().narrowed_to(&modules).err(),
            Some(error),
            "{modules:?}"
        );
    }
    // A module listed twice is one target.
    let shared = [ids(0x750, 0x758), ids(0x750, 0x758)];
    assert!(Policy::read_only().narrowed_to(&shared).is_ok());
    assert!(
        NarrowingError::RequestIsReply(0x77A)
            .to_string()
            .contains("77A")
    );
}

fn any_id() -> impl Strategy<Value = u32> {
    prop_oneof![
        0x6F0u32..=0x80F,
        0x17FB_FF00u32..=0x17FE_01FF,
        0x18DA_F000u32..=0x18DA_F2FF,
        (0u32..=0xFF).prop_map(|ta| 0x18DA_00F1 | (ta << 8)),
    ]
}

fn any_modules() -> impl Strategy<Value = Vec<ModuleIds>> {
    prop::collection::vec(
        (any_id(), any_id(), prop::option::of(any::<u8>())).prop_map(
            |(request, reply, address)| ModuleIds {
                request,
                reply,
                address,
            },
        ),
        0..6,
    )
}

proptest! {
    #[test]
    fn narrowing_never_widens_the_policy(
        modules in any_modules(),
        target in any_target(),
        protocol in prop::sample::select(&[Protocol::Uds, Protocol::Kwp2000][..]),
        payload in prop::collection::vec(any::<u8>(), 0..8),
    ) {
        let Ok(narrowed) = Policy::read_only().narrowed_to(&modules) else {
            return Ok(());
        };
        if let Ok(approved) = narrowed.approve(protocol, target, &payload) {
            prop_assert!(Policy::read_only().approve(protocol, target, &payload).is_ok());
            if target != Target::ObdFunctional {
                let id = target.can_id();
                let address = target.extended_address();
                prop_assert!(modules.iter().any(|m| m.request == id && m.address == address));
                prop_assert!(!modules.iter().any(|m| m.reply == id));
            }
            prop_assert_eq!(approved.payload(), &payload[..]);
        }
    }
}

// VAG's 29-bit diagnostic IDs: requests on 0x17FC00xx, replies on 0x17FE00xx.
const VAG29_REQUEST: u32 = 0x17FC_0076;
const VAG29_REPLY: u32 = 0x17FE_0076;

#[test]
fn approves_reads_on_29_bit_physical_ids() {
    for id in [
        VAG29_REQUEST,
        0x17FC_0000,
        0x17FC_00FF,
        // ISO 15765-4 normal fixed addressing: 0x18DA, the module, the tester (F1).
        0x18DA_10F1,
        0x18DA_00F1,
        0x18DA_FFF1,
    ] {
        assert_eq!(
            approve(Target::Physical29(id), &[0x22, 0xF1, 0x87]),
            Ok(Tier::Read),
            "{id:08X}"
        );
        assert_eq!(
            approve_kwp2000(Target::Physical29(id), &[0x1A, 0x9B]),
            Ok(Tier::Read),
            "{id:08X}"
        );
    }
    assert_eq!(Target::Physical29(VAG29_REQUEST).can_id(), VAG29_REQUEST);
    assert!(Target::Physical29(VAG29_REQUEST).is_29_bit());
    assert!(!ENGINE.is_29_bit());
    assert!(!Target::ObdFunctional.is_29_bit());
}

#[test]
fn rejects_29_bit_ids_outside_the_diagnostic_ranges_and_reply_ids() {
    for id in [
        VAG29_REPLY, // VAG's reply IDs
        0x17FE_0000,
        0x17FC_0100, // past VAG's request range
        0x17FB_FFFF,
        0x18DA_F110, // ISO replies: to the tester
        0x18DA_F1F1, // the tester to itself
        0x18DA_10F2, // another tester's
        0x18DB_33F1, // the 29-bit OBD-II broadcast
        0x1FFF_FFFF,
        0x2000_0000, // more than 29 bits
        0x0000_07E0, // an 11-bit ID can't be sent as 29-bit
        0x0000_0710,
        0,
    ] {
        assert_eq!(
            approve(Target::Physical29(id), &[0x22, 0xF1, 0x87]),
            Err(Rejection::WrongTarget),
            "{id:08X}"
        );
    }
    assert_eq!(
        approve(Target::Physical(VAG29_REQUEST), &[0x22, 0xF1, 0x87]),
        Err(Rejection::WrongTarget)
    );
    assert_eq!(
        approve(Target::Physical29(0x18DA_10F1), &[0x09, 0x02]),
        Ok(Tier::Read)
    );
}

#[test]
fn iso_29_bit_reply_ids_are_known_and_vag_ones_come_from_a_profile() {
    let read = [0x22, 0xF1, 0x87];
    let approved = Policy::read_only()
        .approve(Protocol::Uds, Target::Physical29(0x18DA_10F1), &read)
        .unwrap();
    assert_eq!(approved.reply_id(), Some(0x18DA_F110));
    let approved = Policy::read_only()
        .approve(Protocol::Uds, Target::Physical29(VAG29_REQUEST), &read)
        .unwrap();
    assert_eq!(approved.reply_id(), None);
    let narrowed = Policy::read_only()
        .narrowed_to(&[ids(VAG29_REQUEST, VAG29_REPLY)])
        .unwrap();
    let approved = narrowed
        .approve(Protocol::Uds, Target::Physical29(VAG29_REQUEST), &read)
        .unwrap();
    assert_eq!(approved.reply_id(), Some(VAG29_REPLY));
    for target in [
        Target::Physical(0x710),
        Target::Physical(VAG29_REQUEST),
        behind(0x2A),
    ] {
        assert_eq!(
            narrowed.approve(Protocol::Uds, target, &read),
            Err(Rejection::WrongTarget)
        );
    }
}

#[test]
fn narrowing_refuses_29_bit_pairs_of_mixed_width_or_on_the_wrong_ranges() {
    for (modules, error) in [
        (
            vec![ids(VAG29_REPLY, VAG29_REQUEST)],
            NarrowingError::Request(VAG29_REPLY),
        ),
        (
            vec![ids(VAG29_REQUEST, 0x77A)],
            NarrowingError::Reply(0x77A),
        ),
        (
            vec![ids(0x710, VAG29_REPLY)],
            NarrowingError::Reply(VAG29_REPLY),
        ),
        (
            vec![ids(VAG29_REQUEST, 0x17FC_0077)],
            NarrowingError::Reply(0x17FC_0077),
        ),
        (
            vec![ids(VAG29_REQUEST, 0x18DB_33F1)],
            NarrowingError::Reply(0x18DB_33F1),
        ),
        (
            vec![ids(VAG29_REQUEST, 0x2000_0000)],
            NarrowingError::Reply(0x2000_0000),
        ),
    ] {
        assert_eq!(
            Policy::read_only().narrowed_to(&modules).err(),
            Some(error),
            "{modules:X?}"
        );
    }
    assert!(
        Policy::read_only()
            .narrowed_to(&[
                ids(VAG29_REQUEST, VAG29_REPLY),
                ids(0x18DA_10F1, 0x18DA_F110),
                ids(0x710, 0x77A)
            ])
            .is_ok()
    );
}

#[test]
fn a_tp20_channel_setup_is_built_by_the_policy_for_one_address() {
    let approved = Policy::read_only().approve_tp20_setup(0x5F).unwrap();
    assert_eq!(approved.protocol(), Protocol::Tp20Channel);
    assert_eq!(approved.target(), Target::Tp20Setup(0x5F));
    assert_eq!(approved.target().can_id(), 0x200);
    assert_eq!(
        approved.payload(),
        [0x5F, 0xC0, 0x00, 0x10, 0x00, 0x03, 0x01]
    );
    assert_eq!(approved.reply_id(), Some(0x25F));
    assert_eq!(approved.tier(), Tier::Read);
    // The tester's own address, and the broadcast addresses, which no one module answers alone.
    for address in [0x00, 0xF0, 0xFF] {
        assert_eq!(
            Policy::read_only().approve_tp20_setup(address),
            Err(Rejection::WrongTarget),
            "{address:02X}"
        );
    }
    assert!(Policy::read_only().approve_tp20_setup(0xEF).is_ok());
}

// A module's positive answer to a channel setup, giving these IDs: the tester's receive ID, then
// the one it sends on.
fn channel_reply(receive: u16, send: u16) -> [u8; 7] {
    let [receive_low, receive_high] = receive.to_le_bytes();
    let [send_low, send_high] = send.to_le_bytes();
    [
        0x00,
        0xD0,
        receive_low,
        receive_high,
        send_low,
        send_high,
        0x01,
    ]
}

// The channel the module at 0x5F opens with these IDs, as `policy` sees it.
fn opened(policy: &Policy, receive: u16, send: u16) -> Result<OpenTp20Channel, Rejection> {
    let setup = policy.approve_tp20_setup(0x5F).unwrap();
    policy.tp20_channel(&setup, 0x25F, &channel_reply(receive, send))
}

#[test]
fn a_tp20_disconnect_goes_only_on_a_channel_a_module_opened() {
    let policy = Policy::read_only();
    let channel = opened(&policy, 0x300, 0x740).unwrap();
    assert_eq!((channel.send_id(), channel.receive_id()), (0x740, 0x300));
    let approved = policy.approve_tp20_disconnect(&channel).unwrap();
    assert_eq!(approved.protocol(), Protocol::Tp20Channel);
    assert_eq!(approved.target(), Target::Tp20Channel(0x740));
    assert_eq!(approved.target().can_id(), 0x740);
    assert_eq!(approved.payload(), [0xA8]);
    assert_eq!(approved.reply_id(), Some(0x300));
    // Only from an approved setup's answer, from the ID that setup is answered on.
    let setup = policy.approve_tp20_setup(0x5F).unwrap();
    let reply = channel_reply(0x300, 0x740);
    assert_eq!(
        policy.tp20_channel(&setup, 0x260, &reply),
        Err(Rejection::WrongTarget)
    );
    let read = policy
        .approve(Protocol::Uds, ENGINE, &[0x22, 0xF1, 0x90])
        .unwrap();
    assert_eq!(
        policy.tp20_channel(&read, 0x25F, &reply),
        Err(Rejection::NotAllowed)
    );
    let disconnect = policy.approve_tp20_disconnect(&channel).unwrap();
    assert_eq!(
        policy.tp20_channel(&disconnect, 0x300, &reply),
        Err(Rejection::NotAllowed)
    );
    for reply in [
        &[0x00, 0xD6, 0x00, 0x03, 0x40, 0x07, 0x01][..],
        &[0x00, 0xD0, 0x00, 0x03, 0x40, 0x07],
        &[0x00, 0xD0, 0x00, 0x13, 0x40, 0x07, 0x01],
    ] {
        assert_eq!(
            policy.tp20_channel(&setup, 0x25F, reply),
            Err(Rejection::NotAllowed),
            "{reply:02X?}"
        );
    }
}

#[test]
fn a_tp20_disconnect_never_goes_to_ids_a_channel_shouldnt_have() {
    // A reply that doesn't answer on the 0x300 the setup asked for opens no channel.
    for (receive, send) in [(0x301, 0x740), (0x740, 0x300)] {
        let policy = Policy::read_only();
        assert_eq!(
            opened(&policy, receive, send).err(),
            Some(Rejection::NotAllowed),
            "{receive:X} {send:X}"
        );
    }
    for (receive, send) in [
        // Below 0x300: the car's own frames, the most urgent first, and the setup range.
        (0x300, 0x000),
        (0x300, 0x1FF),
        (0x300, 0x7DF),
        (0x300, 0x7E0),
        (0x300, 0x7EF),
    ] {
        let policy = Policy::read_only();
        let rejected = opened(&policy, receive, send)
            .and_then(|channel| policy.approve_tp20_disconnect(&channel));
        assert_eq!(
            rejected,
            Err(Rejection::WrongTarget),
            "{receive:X} {send:X}"
        );
    }
    // A narrowed policy refuses a channel on a module's own IDs: A8 there would reach it.
    for send in [0x710, 0x77A] {
        let policy = a7();
        let rejected = opened(&policy, 0x300, send)
            .and_then(|channel| policy.approve_tp20_disconnect(&channel));
        assert_eq!(rejected, Err(Rejection::WrongTarget), "{send:X}");
    }
    let policy = a7();
    assert!(
        policy
            .approve_tp20_disconnect(&opened(&policy, 0x300, 0x740).unwrap())
            .is_ok()
    );
    let policy = Policy::read_only();
    for send in [0x301, 0x7DE, 0x7F0, 0x7FF] {
        assert!(
            policy
                .approve_tp20_disconnect(&opened(&policy, 0x300, send).unwrap())
                .is_ok(),
            "{send:X}"
        );
    }
}

#[test]
fn tp20_channel_frames_are_never_approved_from_caller_bytes() {
    for target in [
        Target::Tp20Setup(0x5F),
        Target::Tp20Channel(0x740),
        ENGINE,
        behind(0x2A),
    ] {
        for payload in [
            &[0x5F, 0xC0, 0x00, 0x10, 0x00, 0x03, 0x01][..],
            &[0xA8],
            &[0x1A, 0x9B],
        ] {
            assert_eq!(
                Policy::read_only().approve(Protocol::Tp20Channel, target, payload),
                Err(Rejection::NotAllowed),
                "{target:?} {payload:02X?}"
            );
        }
    }
    for protocol in [Protocol::Uds, Protocol::Kwp2000] {
        for target in [Target::Tp20Setup(0x5F), Target::Tp20Channel(0x740)] {
            assert_eq!(
                Policy::read_only().approve(protocol, target, &[0x1A, 0x9B]),
                Err(Rejection::WrongTarget),
                "{protocol:?} {target:?}"
            );
        }
    }
}

#[test]
fn a_policy_narrowed_to_tp20_addresses_sets_up_channels_only_there() {
    let narrowed = Policy::read_only().narrowed_to_tp20(&[0x5F, 0x09]);
    assert!(narrowed.approve_tp20_setup(0x5F).is_ok());
    assert_eq!(
        narrowed.approve_tp20_setup(0x01),
        Err(Rejection::WrongTarget)
    );
    let again = narrowed.narrowed_to_tp20(&[0x09, 0x01]);
    assert!(again.approve_tp20_setup(0x09).is_ok());
    assert_eq!(again.approve_tp20_setup(0x5F), Err(Rejection::WrongTarget));
    assert_eq!(again.approve_tp20_setup(0x01), Err(Rejection::WrongTarget));
    // Narrowing to CAN modules leaves the addresses as they were, and the other way round.
    assert!(a7().approve_tp20_setup(0x5F).is_ok());
    let both = a7().narrowed_to_tp20(&[0x5F]);
    assert_eq!(
        both.approve(Protocol::Uds, Target::Physical(0x7A0), &[0x22, 0xF1, 0x87]),
        Err(Rejection::WrongTarget)
    );
}

#[test]
fn kwp2000_reads_go_on_an_open_tp20_channel_as_one_data_frame() {
    let policy = Policy::read_only();
    let channel = opened(&policy, 0x300, 0x740).unwrap();
    let approved = policy
        .approve_tp20_request(&channel, 0x3, &[0x1A, 0x9B])
        .unwrap();
    assert_eq!(approved.protocol(), Protocol::Tp20Channel);
    assert_eq!(approved.target(), Target::Tp20Channel(0x740));
    assert_eq!(approved.payload(), [0x13, 0x00, 0x02, 0x1A, 0x9B]);
    assert_eq!(approved.tier(), Tier::Read);
    assert_eq!(approved.reply_id(), Some(0x300));
    for read in KWP2000_READS {
        assert_eq!(
            policy
                .approve_tp20_request(&channel, 0x0, read)
                .map(|approved| approved.tier()),
            Ok(Tier::Read),
            "{read:02X?}"
        );
    }
    for read in TP20_ONLY_READS {
        assert_eq!(
            policy
                .approve_tp20_request(&channel, 0x0, read)
                .map(|approved| (approved.tier(), approved.payload().to_vec())),
            Ok((Tier::Read, [&[0x10, 0x00, 0x02][..], read].concat())),
            "{read:02X?}"
        );
        // Plain KWP2000, which any make may speak, still refuses it.
        assert_eq!(
            Policy::read_only().approve(Protocol::Kwp2000, ENGINE, read),
            Err(Rejection::NotAllowed),
            "{read:02X?}"
        );
    }
    // Five bytes fit one frame; six don't, and the sequence number is 4 bits.
    let five = [0x18, 0x02, 0xFF, 0xFF, 0x00];
    assert!(policy.approve_tp20_request(&channel, 0xF, &five).is_ok());
    for (sequence, request) in [
        (0x0, &[0x18, 0x02, 0xFF, 0xFF, 0x00, 0x00][..]),
        (0x10, &[0x1A, 0x9B]),
        (0x0, &[]),
    ] {
        assert_eq!(
            policy.approve_tp20_request(&channel, sequence, request),
            Err(Rejection::NotAllowed),
            "{sequence:X} {request:02X?}"
        );
    }
}

#[test]
fn a_tp20_channel_carries_only_what_the_kwp2000_policy_allows() {
    let policy = Policy::read_only();
    let channel = opened(&policy, 0x300, 0x740).unwrap();
    for &(request, tier) in KWP2000_LOCKED {
        // Only those that fit one frame can be tried at all.
        if request.len() <= 5 {
            assert_eq!(
                policy.approve_tp20_request(&channel, 0, request),
                Err(Rejection::Locked(tier)),
                "{request:02X?}"
            );
        }
    }
    for sid in KWP2000_FLASH_SERVICES {
        assert_eq!(
            policy.approve_tp20_request(&channel, 0, &[sid, 0x01]),
            Err(Rejection::Banned),
            "{sid:02X}"
        );
    }
    for session in [0x85, 0x86] {
        assert_eq!(
            policy.approve_tp20_request(&channel, 0, &[0x10, session]),
            Err(Rejection::Banned),
            "{session:02X}"
        );
    }
    // VAG's `10 89` is exactly those two bytes: another session value, or anything after it,
    // isn't it.
    for request in [
        &[0x10, 0x89, 0x00][..],
        &[0x10, 0x89, 0x89],
        &[0x10],
        &[0x10, 0x81],
        &[0x10, 0x88],
        &[0x10, 0x8A],
        &[0x10, 0xC0],
    ] {
        assert_eq!(
            policy.approve_tp20_request(&channel, 0, request),
            Err(Rejection::NotAllowed),
            "{request:02X?}"
        );
    }
    // UDS-only reads aren't KWP2000 reads.
    assert_eq!(
        policy.approve_tp20_request(&channel, 0, &[0x19, 0x02, 0xAF]),
        Err(Rejection::NotAllowed)
    );
    // One common ID per read: none, half of one, a third byte, or two IDs.
    for request in [
        &[0x22][..],
        &[0x22, 0xF1],
        &[0x22, 0xF1, 0x87, 0x00],
        &[0x22, 0xF1, 0x87, 0xF1],
    ] {
        assert_eq!(
            policy.approve_tp20_request(&channel, 0, request),
            Err(Rejection::NotAllowed),
            "{request:02X?}"
        );
    }
}

#[test]
fn tp20_channel_control_frames_are_built_by_the_policy() {
    let policy = Policy::read_only();
    let channel = opened(&policy, 0x300, 0x740).unwrap();
    let frames = [
        (
            policy.approve_tp20_parameters(&channel).unwrap(),
            vec![0xA0, 0x0F, 0x8A, 0xFF, 0x32, 0xFF],
        ),
        (
            policy.approve_tp20_keep_alive(&channel).unwrap(),
            vec![0xA3],
        ),
        (policy.approve_tp20_ack(&channel, 0x0).unwrap(), vec![0xB0]),
        (policy.approve_tp20_ack(&channel, 0xF).unwrap(), vec![0xBF]),
    ];
    for (approved, payload) in frames {
        assert_eq!(approved.protocol(), Protocol::Tp20Channel);
        assert_eq!(approved.target(), Target::Tp20Channel(0x740));
        assert_eq!(approved.payload(), payload);
        assert_eq!(approved.tier(), Tier::Read);
        assert_eq!(approved.reply_id(), Some(0x300));
    }
    assert_eq!(
        policy.approve_tp20_ack(&channel, 0x10),
        Err(Rejection::NotAllowed)
    );
}

#[test]
fn every_tp20_channel_frame_needs_ids_a_channel_may_have() {
    // The disconnect's rules hold for every frame on a channel.
    let checks = |policy: &Policy, channel: &OpenTp20Channel| {
        [
            policy.approve_tp20_disconnect(channel),
            policy.approve_tp20_parameters(channel),
            policy.approve_tp20_keep_alive(channel),
            policy.approve_tp20_ack(channel, 0),
            policy.approve_tp20_request(channel, 0, &[0x1A, 0x9B]),
        ]
    };
    for send in [0x000, 0x1FF, 0x7DF, 0x7E0, 0x7EF] {
        let policy = Policy::read_only();
        let channel = opened(&policy, 0x300, send).unwrap();
        for result in checks(&policy, &channel) {
            assert_eq!(result.err(), Some(Rejection::WrongTarget), "{send:X}");
        }
    }
    for send in [0x710, 0x77A] {
        let policy = a7();
        let channel = opened(&policy, 0x300, send).unwrap();
        for result in checks(&policy, &channel) {
            assert_eq!(result.err(), Some(Rejection::WrongTarget), "{send:X}");
        }
    }
}

proptest! {
    #[test]
    fn tp20_channel_requests_are_kwp2000_approvals(sequence in 0u8..16, request in prop::collection::vec(any::<u8>(), 0..8)) {
        // On a channel, a request passes only if KWP2000 would pass it, with the same tier.
        let policy = Policy::read_only();
        let channel = opened(&policy, 0x300, 0x740).unwrap();
        let on_channel = policy.approve_tp20_request(&channel, sequence, &request);
        match policy.approve(Protocol::Kwp2000, ENGINE, &request) {
            // The one request a channel allows and plain KWP2000 doesn't.
            Err(Rejection::NotAllowed) if request == [0x10, 0x89] => {
                prop_assert_eq!(on_channel.map(|approved| approved.tier()), Ok(Tier::Read));
            }
            Ok(direct) if request.len() <= 5 => {
                prop_assert_eq!(on_channel.map(|approved| approved.tier()), Ok(direct.tier()));
            }
            Ok(_) => prop_assert_eq!(on_channel.err(), Some(Rejection::NotAllowed)),
            Err(rejection) => prop_assert_eq!(on_channel.err(), Some(rejection)),
        }
    }

    #[test]
    fn tp20_narrowing_never_widens(addresses in prop::collection::vec(any::<u8>(), 0..6), address in any::<u8>()) {
        let narrowed = Policy::read_only().narrowed_to_tp20(&addresses);
        if narrowed.approve_tp20_setup(address).is_ok() {
            prop_assert!(Policy::read_only().approve_tp20_setup(address).is_ok());
            prop_assert!(addresses.contains(&address));
        }
    }
}

#[test]
fn a_common_id_read_goes_only_to_modules_the_policy_allows() {
    // On a TP2.0 channel the module is the one the setup was approved for.
    let narrowed = Policy::read_only().narrowed_to_tp20(&[0x5F]);
    let setup = narrowed.approve_tp20_setup(0x5F).unwrap();
    let channel = narrowed
        .tp20_channel(&setup, 0x25F, &channel_reply(0x300, 0x740))
        .unwrap();
    assert_eq!(
        narrowed
            .approve_tp20_request(&channel, 0, &[0x22, 0xF1, 0x87])
            .map(|approved| (approved.tier(), approved.payload().to_vec())),
        Ok((Tier::Read, vec![0x10, 0x00, 0x03, 0x22, 0xF1, 0x87]))
    );
    assert_eq!(
        narrowed.approve_tp20_setup(0x52),
        Err(Rejection::WrongTarget)
    );
    // And a KWP2000 read on a CAN ID is bound by the profile's modules like any other request.
    assert_eq!(
        a7().approve(
            Protocol::Kwp2000,
            Target::Physical(0x7E0),
            &[0x22, 0xF1, 0x87]
        )
        .map(|approved| approved.tier()),
        Ok(Tier::Read)
    );
    assert_eq!(
        a7().approve(
            Protocol::Kwp2000,
            Target::Physical(0x7A0),
            &[0x22, 0xF1, 0x87]
        )
        .map(|approved| approved.tier()),
        Err(Rejection::WrongTarget)
    );
}

#[test]
fn a_sub_addressed_target_keeps_its_id_and_address() {
    let approved = toyota()
        .approve(Protocol::Uds, behind(0x2A), &[0x22, 0xF1, 0x87])
        .unwrap();
    assert_eq!(approved.target(), behind(0x2A));
    assert_eq!(approved.target().can_id(), 0x750);
    assert_eq!(approved.target().extended_address(), Some(0x2A));
    assert!(!approved.target().is_29_bit());
    assert_eq!(approved.reply_id(), Some(0x758));
    for target in [
        Target::ObdFunctional,
        ENGINE,
        Target::Physical29(VAG29_REQUEST),
        Target::Tp20Setup(0x5F),
        Target::Tp20Channel(0x740),
    ] {
        assert_eq!(target.extended_address(), None, "{target:?}");
    }
}

#[test]
fn a_policy_narrowed_to_one_sub_address_approves_only_it() {
    let read = [0x22, 0xF1, 0x87];
    let policy = Policy::read_only()
        .narrowed_to(&[sub(0x750, 0x758, 0x2A)])
        .unwrap();
    assert!(policy.approve(Protocol::Uds, behind(0x2A), &read).is_ok());
    for target in [
        behind(0x40),
        behind(0x00),
        Target::Physical(0x750),
        Target::Physical29(0x750),
        Target::physical_extended(0x751, 0x2A),
        Target::physical_extended(0x758, 0x2A),
        Target::Physical(0x758),
    ] {
        assert_eq!(
            policy.approve(Protocol::Uds, target, &read),
            Err(Rejection::WrongTarget),
            "{target:?}"
        );
    }
    // A plain module's policy approves no address on its ID.
    let plain = Policy::read_only()
        .narrowed_to(&[ids(0x750, 0x758)])
        .unwrap();
    assert!(
        plain
            .approve(Protocol::Uds, Target::Physical(0x750), &read)
            .is_ok()
    );
    for address in [0x00, 0x2A, 0xFF] {
        assert_eq!(
            plain.approve(Protocol::Uds, behind(address), &read),
            Err(Rejection::WrongTarget),
            "{address:02X}"
        );
    }
}

#[test]
fn a_sub_addressed_target_needs_a_policy_that_lists_it() {
    let empty = Policy::read_only().narrowed_to(&[]).unwrap();
    for policy in [Policy::read_only(), empty] {
        for target in [behind(0x2A), Target::physical_extended(0x7E0, 0x2A)] {
            assert_eq!(
                policy.approve(Protocol::Uds, target, &[0x22, 0xF1, 0x87]),
                Err(Rejection::WrongTarget),
                "{target:?}"
            );
            assert_eq!(
                policy.approve(Protocol::Kwp2000, target, &[0x1A, 0x9B]),
                Err(Rejection::WrongTarget),
                "{target:?}"
            );
        }
    }
}

#[test]
fn a_sub_addressed_module_follows_its_protocols_allowlist() {
    let approved = toyota()
        .approve(Protocol::Kwp2000, behind(0x6D), &[0x1A, 0x9B])
        .unwrap();
    assert_eq!(approved.protocol(), Protocol::Kwp2000);
    for (protocol, payload) in [
        (Protocol::Kwp2000, &[0x19, 0x02, 0xAF][..]),
        (Protocol::Kwp2000, &[0x10, 0x89]),
        (Protocol::Uds, &[0x1A, 0x9B]),
    ] {
        assert_eq!(
            toyota().approve(protocol, behind(0x6D), payload),
            Err(Rejection::NotAllowed),
            "{protocol:?} {payload:02X?}"
        );
    }
    assert_eq!(
        toyota()
            .approve(Protocol::Uds, behind(0x6D), &[0x09, 0x02])
            .map(|a| a.tier()),
        Ok(Tier::Read)
    );
}

#[test]
fn narrowing_refuses_an_address_a_normal_addressed_module_would_act_on() {
    // The reads below cover every read service.
    for sid in READ_SERVICES {
        assert!(UDS_READS.iter().any(|read| read[0] == sid), "{sid:02X}");
    }
    for sid in KWP2000_READ_SERVICES {
        assert!(KWP2000_READS.iter().any(|read| read[0] == sid), "{sid:02X}");
    }
    for address in (0x01..=0x07).chain(0x10..=0x1F) {
        // Whatever else is wrong with the module's IDs.
        for module in [sub(0x750, 0x758, address), sub(0x7E8, 0x7F0, address)] {
            assert_eq!(
                Policy::read_only().narrowed_to(&[module]).err(),
                Some(NarrowingError::Address(address)),
                "{module:X?}"
            );
        }
        for (protocol, reads) in [
            (Protocol::Uds, UDS_READS),
            (Protocol::Kwp2000, KWP2000_READS),
        ] {
            for payload in reads {
                for policy in [Policy::read_only(), toyota()] {
                    assert_eq!(
                        policy.approve(protocol, behind(address), payload),
                        Err(Rejection::WrongTarget),
                        "{address:02X} {payload:02X?}"
                    );
                }
            }
        }
    }
    // Both sides of each refused range, and the known Toyota addresses.
    for address in [
        0x00, 0x08, 0x0F, 0x20, 0x2A, 0x2C, 0x40, 0x5F, 0x6D, 0xC7, 0xFF,
    ] {
        assert!(
            Policy::read_only()
                .narrowed_to(&[sub(0x750, 0x758, address)])
                .is_ok(),
            "{address:02X}"
        );
    }
}

// The policy's rule, checked against the codec instead of its own list of addresses.
#[test]
fn no_approved_frame_to_a_sub_address_starts_a_request_with_normal_addressing() {
    let mut allowed = 0;
    for address in 0..=0xFF {
        let Ok(policy) = Policy::read_only().narrowed_to(&[sub(0x750, 0x758, address)]) else {
            continue;
        };
        allowed += 1;
        for (protocol, reads) in [
            (Protocol::Uds, UDS_READS),
            (Protocol::Kwp2000, KWP2000_READS),
        ] {
            for payload in reads {
                let approved = policy.approve(protocol, behind(address), payload).unwrap();
                let own = Addressing::Extended(approved.target().extended_address().unwrap());
                let mut segmenter = Segmenter::new(approved.payload(), own).unwrap();
                loop {
                    match segmenter.step() {
                        Step::Send(frame) => {
                            // The adapter pads every frame to 8 bytes.
                            let mut padded = [0; 8];
                            padded[..frame.as_bytes().len()].copy_from_slice(frame.as_bytes());
                            let heard = Frame::parse(&padded, Addressing::Normal);
                            assert!(
                                !matches!(heard, Ok(Frame::Single(_) | Frame::First { .. })),
                                "{padded:02X?} is {heard:?}"
                            );
                        }
                        Step::WaitForFlowControl => segmenter
                            .flow_control(FlowControl {
                                status: FlowStatus::ContinueToSend,
                                block_size: 0,
                                st_min: std::time::Duration::ZERO,
                            })
                            .unwrap(),
                        Step::Done => break,
                        Step::Aborted => panic!("aborted"),
                    }
                }
            }
        }
    }
    // Every address but 01 to 07 and 10 to 1F.
    assert_eq!(allowed, 233);
}

#[test]
fn narrowing_a_sub_address_keeps_the_rules_of_its_ids() {
    for request in [0x700, 0x7E0, 0x7FF] {
        assert!(
            Policy::read_only()
                .narrowed_to(&[sub(request, 0x758, 0x2A)])
                .is_ok(),
            "{request:03X}"
        );
    }
    for (modules, error) in [
        (
            vec![sub(0x6FF, 0x758, 0x2A)],
            NarrowingError::Request(0x6FF),
        ),
        (
            vec![sub(0x7DF, 0x758, 0x2A)],
            NarrowingError::Request(0x7DF),
        ),
        (
            vec![sub(0x7E8, 0x758, 0x2A)],
            NarrowingError::Request(0x7E8),
        ),
        (
            vec![sub(0x800, 0x758, 0x2A)],
            NarrowingError::Request(0x800),
        ),
        (vec![sub(0x750, 0x7DF, 0x2A)], NarrowingError::Reply(0x7DF)),
        (
            vec![sub(VAG29_REQUEST, VAG29_REPLY, 0x2A)],
            NarrowingError::AddressOn29Bit(VAG29_REQUEST),
        ),
        (
            vec![sub(0x18DA_10F1, 0x18DA_F110, 0x2A)],
            NarrowingError::AddressOn29Bit(0x18DA_10F1),
        ),
        (
            vec![ids(0x750, 0x758), sub(0x750, 0x758, 0x2A)],
            NarrowingError::MixedAddressing(0x750),
        ),
        (
            vec![sub(0x750, 0x758, 0x2A), ids(0x750, 0x758)],
            NarrowingError::MixedAddressing(0x750),
        ),
        (
            vec![sub(0x750, 0x758, 0x2A), sub(0x750, 0x759, 0x40)],
            NarrowingError::AmbiguousReply(0x750),
        ),
        (
            vec![sub(0x750, 0x758, 0x2A), sub(0x758, 0x760, 0x40)],
            NarrowingError::RequestIsReply(0x758),
        ),
    ] {
        assert_eq!(
            Policy::read_only().narrowed_to(&modules).err(),
            Some(error),
            "{modules:X?}"
        );
    }
    let twice = [sub(0x750, 0x758, 0x2A), sub(0x750, 0x758, 0x2A)];
    assert!(Policy::read_only().narrowed_to(&twice).is_ok());
    for (error, part) in [
        (NarrowingError::Address(0x05), "05"),
        (NarrowingError::AddressOn29Bit(VAG29_REQUEST), "17FC0076"),
        (NarrowingError::MixedAddressing(0x750), "750"),
    ] {
        assert!(error.to_string().contains(part), "{error}");
    }
}

#[test]
fn narrowing_again_narrows_the_sub_addresses() {
    let read = [0x22, 0xF1, 0x87];
    let again = toyota()
        .narrowed_to(&[sub(0x750, 0x758, 0x6D), sub(0x750, 0x758, 0x40)])
        .unwrap();
    assert!(again.approve(Protocol::Uds, behind(0x6D), &read).is_ok());
    for target in [behind(0x2A), behind(0x40), ENGINE, Target::Physical(0x750)] {
        assert_eq!(
            again.approve(Protocol::Uds, target, &read),
            Err(Rejection::WrongTarget),
            "{target:?}"
        );
    }
    // Listing the ID as a plain module can't bring back what an earlier list didn't have.
    let plain = toyota().narrowed_to(&[ids(0x750, 0x758)]).unwrap();
    let none = toyota().narrowed_to(&[]).unwrap();
    for policy in [plain, none] {
        for target in [behind(0x2A), Target::Physical(0x750)] {
            assert_eq!(
                policy.approve(Protocol::Uds, target, &read),
                Err(Rejection::WrongTarget),
                "{target:?}"
            );
        }
    }
}

#[test]
fn a_tp20_channel_stays_off_a_sub_addressed_modules_ids() {
    for send in [0x750, 0x758] {
        let policy = toyota();
        let rejected = opened(&policy, 0x300, send)
            .and_then(|channel| policy.approve_tp20_disconnect(&channel));
        assert_eq!(rejected, Err(Rejection::WrongTarget), "{send:X}");
    }
}

fn shared_modules() -> impl Strategy<Value = Vec<ModuleIds>> {
    let address = prop::option::of(prop::sample::select(&[0x00u8, 0x08, 0x0F, 0x2A, 0x6D][..]));
    prop::collection::vec(
        (prop::sample::select(&[0x750u32, 0x751, 0x7E0][..]), address).prop_map(
            |(request, address)| ModuleIds {
                request,
                reply: request + 8,
                address,
            },
        ),
        0..4,
    )
}

proptest! {
    #[test]
    fn a_sub_address_is_approved_only_where_it_is_listed(
        modules in shared_modules(),
        id in prop::sample::select(&[0x750u32, 0x751, 0x758, 0x7E0][..]),
        address in prop::sample::select(&[0x00u8, 0x05, 0x08, 0x2A, 0x40, 0x6D][..]),
        protocol in prop::sample::select(&[Protocol::Uds, Protocol::Kwp2000][..]),
        sid in prop::sample::select(
            [&READ_SERVICES[..], &KWP2000_READ_SERVICES, &FLASH_SERVICES, &KWP2000_FLASH_SERVICES, &[0x04, 0x14, 0x27, 0x2E, 0x3B]].concat()
        ),
        data in prop::collection::vec(any::<u8>(), 0..8),
    ) {
        let Ok(narrowed) = Policy::read_only().narrowed_to(&modules) else {
            return Ok(());
        };
        let mut payload = vec![sid];
        payload.extend(data);
        let target = Target::physical_extended(id, address);
        if let Ok(approved) = narrowed.approve(protocol, target, &payload) {
            prop_assert_eq!(approved.tier(), Tier::Read);
            let listed = modules
                .iter()
                .find(|m| m.request == id && m.address == Some(address));
            prop_assert_eq!(listed.map(|m| m.reply), approved.reply_id());
            prop_assert!(listed.is_some());
            let (reads, flash) = match protocol {
                Protocol::Kwp2000 => (&KWP2000_READ_SERVICES[..], &KWP2000_FLASH_SERVICES[..]),
                _ => (&READ_SERVICES[..], &FLASH_SERVICES[..]),
            };
            prop_assert!(reads.contains(&sid) && !flash.contains(&sid));
        }
        if narrowed.approve(protocol, Target::Physical(id), &payload).is_ok() {
            prop_assert!(modules.iter().any(|m| m.request == id && m.address.is_none()));
        }
    }
}
