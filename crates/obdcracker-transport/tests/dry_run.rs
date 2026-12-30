//! The dry-run backend.

use std::time::Duration;

use obdcracker_safety::{ModuleIds, Policy, Protocol, Target};
use obdcracker_transport::{DryRun, Error, Transport};

#[test]
fn writes_the_can_frame_instead_of_sending_it() {
    let vin = Policy::read_only()
        .approve(Protocol::Uds, Target::ObdFunctional, &[0x09, 0x02])
        .unwrap();
    let mut dry = DryRun::new(Vec::new());
    dry.send(&vin).unwrap();
    assert_eq!(dry.recv(Duration::from_millis(10)), Err(Error::Timeout));
    assert_eq!(
        String::from_utf8(dry.into_inner()).unwrap(),
        "7DF 02 09 02\n"
    );
}

#[test]
fn prints_first_and_consecutive_frames_of_a_long_request() {
    // Four DIDs need two frames. With no ECU to send flow control, the dry run assumes
    // continue-to-send.
    let long = Policy::read_only()
        .approve(
            Protocol::Uds,
            Target::Physical(0x7E0),
            &[0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x90, 0xF1, 0x91],
        )
        .unwrap();
    let mut dry = DryRun::new(Vec::new());
    dry.send(&long).unwrap();
    assert_eq!(
        String::from_utf8(dry.into_inner()).unwrap(),
        "7E0 10 09 22 F1 87 F1 89 F1\n7E0 21 90 F1 91\n"
    );
}

#[test]
fn writes_a_tp20_channel_frame_as_it_is() {
    // TP2.0 channel frames have no ISO-TP length byte.
    let policy = Policy::read_only();
    let mut dry = DryRun::new(Vec::new());
    let setup = policy.approve_tp20_setup(0x5F).unwrap();
    dry.send(&setup).unwrap();
    let channel = policy
        .tp20_channel(&setup, 0x25F, &[0x00, 0xD0, 0x00, 0x03, 0x40, 0x07, 0x01])
        .unwrap();
    dry.send(&policy.approve_tp20_disconnect(&channel).unwrap())
        .unwrap();
    assert_eq!(
        String::from_utf8(dry.into_inner()).unwrap(),
        "200 5F C0 00 10 00 03 01\n740 A8\n"
    );
}

#[test]
fn shows_the_broadcast_path_because_it_has_no_adapter_to_judge() {
    assert!(!DryRun::new(Vec::new()).broadcasts_can_overflow());
}

#[test]
fn prints_a_sub_addressed_request_with_the_address_byte_first() {
    let policy = Policy::read_only()
        .narrowed_to(&[ModuleIds {
            request: 0x750,
            reply: 0x758,
            address: Some(0x2A),
        }])
        .unwrap();
    let mut dry = DryRun::new(Vec::new());
    // Six bytes fit one frame behind the address byte; seven don't.
    for payload in [
        &[0x22, 0xF1, 0x87][..],
        &[0x19, 0x04, 0x00, 0x16, 0xA0, 0xFF],
        &[0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x90],
    ] {
        let request = policy
            .approve(
                Protocol::Uds,
                Target::physical_extended(0x750, 0x2A),
                payload,
            )
            .unwrap();
        dry.send(&request).unwrap();
    }
    assert_eq!(
        String::from_utf8(dry.into_inner()).unwrap(),
        "750 2A 03 22 F1 87\n750 2A 06 19 04 00 16 A0 FF\n\
         750 2A 10 07 22 F1 87 F1 89\n750 2A 21 F1 90\n"
    );
}
