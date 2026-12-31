//! Simulated KWP2000 modules on ISO-TP, and `read_local` reading them.

use std::time::Duration;

use obdcracker_core::response::{Error as ReplyError, NegativeResponse, Nrc};
use obdcracker_core::{obd, uds};
use obdcracker_profile::Profile;
use obdcracker_safety::{Policy, Protocol, Target};
use obdcracker_sim::{FixtureError, SimBus};
use obdcracker_transport::fingerprint::{ReadError, UdsModule};
use obdcracker_transport::read_local::{Kwp2000Read, LocalStop, read_local};
use obdcracker_transport::{Error, Timing, Transport};

use Kwp2000Read::{Dtcs, Identification, Local};

const PROFILE: &str = r#"
name = "x"
bitrate = 500000

[[module]]
name = "engine"
request_id = 0x7E0
response_id = 0x7E8
protocol = "kwp2000"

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
"#;

const FIXTURE: &str = r#"
[[ecu]]
module = "engine"
[ecu.obd]
vin = "JTNB11HK0J3000000"
dtcs = []

[[ecu]]
module = "combination"
[[ecu.raw]]
request = "1A 88"
# A manufacturer may answer with another first byte than the option.
reply = "5A 01 41 42"
[[ecu.raw]]
request = "21 01"
reply = "61 01 0A 0B 0C 0D 0E 0F 10 11 12 13"
pending = 1
[[ecu.raw]]
request = "18 00 FF 00"
reply = "58 00"

[[ecu]]
module = "body"
refuses_with = 0x10
[[ecu.raw]]
request = "21 02"
reply = "61 02 55"

[[ecu]]
module = "airbag"
refuses_with = 0x10
"#;

fn profile() -> Profile {
    Profile::from_toml(PROFILE).unwrap()
}

fn car() -> SimBus {
    SimBus::new(&profile(), FIXTURE).unwrap()
}

fn module(name: &str) -> UdsModule {
    let profile = profile();
    let module = profile.module(name).unwrap();
    UdsModule {
        name: module.name.clone(),
        request_id: module.request_id,
        response_id: module.response_id,
        address: module.extended_address,
    }
}

fn policy() -> Policy {
    profile().narrow(Policy::read_only()).unwrap()
}

// The replies to `payload` sent as `protocol` to `target`.
fn ask(bus: &mut SimBus, protocol: Protocol, target: Target, payload: &[u8]) -> Vec<Vec<u8>> {
    let request = policy().approve(protocol, target, payload).unwrap();
    bus.send(&request).unwrap();
    let mut replies = Vec::new();
    loop {
        match bus.recv(Duration::from_millis(50)) {
            Ok(reply) => replies.push(reply.payload),
            Err(Error::Timeout) => return replies,
            Err(e) => panic!("{e}"),
        }
    }
}

fn refusal(sid: u8, nrc: Nrc) -> ReadError {
    ReadError::Reply(ReplyError::Negative(NegativeResponse { sid, nrc }))
}

#[test]
fn read_local_reads_a_simulated_module() {
    let mut bus = car();
    let found = read_local(
        &mut bus,
        &policy(),
        &module("combination"),
        &[Identification(0x88), Local(0x01), Local(0x02), Dtcs],
        Timing::default(),
    )
    .unwrap();
    let data: Vec<_> = found.reads.iter().map(|read| read.data.clone()).collect();
    assert_eq!(
        data,
        [
            Ok(vec![0x01, 0x41, 0x42]),
            Ok((0x0A..=0x13).collect()),
            Err(refusal(0x21, Nrc::ServiceNotSupported)),
            Ok(vec![0x00]),
        ]
    );
    assert_eq!(found.stop, None);
}

#[test]
fn read_local_reads_a_simulated_module_behind_a_shared_id() {
    let mut bus = car();
    let found = read_local(
        &mut bus,
        &policy(),
        &module("body"),
        &[Identification(0x88), Local(0x02)],
        Timing::default(),
    )
    .unwrap();
    assert_eq!(found.reads[0].data, Err(refusal(0x1A, Nrc::GeneralReject)));
    assert_eq!(found.reads[1].data, Ok(vec![0x55]));
}

#[test]
fn a_module_the_fixture_leaves_out_is_silent() {
    let mut bus = SimBus::new(&profile(), "").unwrap();
    let found = read_local(
        &mut bus,
        &policy(),
        &module("combination"),
        &[Local(1), Local(2), Local(3)],
        Timing::default(),
    )
    .unwrap();
    assert_eq!(found.stop, Some(LocalStop::Silent));
    assert_eq!(bus.sent().len(), 2);
}

#[test]
fn a_kwp2000_module_refuses_uds_with_its_code() {
    let mut bus = car();
    let combination = Target::Physical(0x7B0);
    for payload in [
        &uds::read_did(0xF187)[..],
        &[0x19, 0x02, 0xAF],
        &[0x10, 0x03],
        &[0x3E, 0x00],
    ] {
        assert_eq!(
            ask(&mut bus, Protocol::Uds, combination, payload),
            [[0x7F, payload[0], 0x11]],
            "{payload:02X?}"
        );
    }
    let body = Target::physical_extended(0x750, 0x2A);
    assert_eq!(
        ask(&mut bus, Protocol::Uds, body, &uds::read_did(0xF187)),
        [[0x7F, 0x22, 0x10]]
    );
}

#[test]
fn a_uds_module_can_refuse_everything_with_one_code() {
    let mut bus = car();
    for payload in [
        &uds::read_did(0xF187)[..],
        &[0x19, 0x02, 0xAF],
        &[0x10, 0x03],
        &[0x3E, 0x00],
        &[0x01, 0x00],
    ] {
        assert_eq!(
            ask(&mut bus, Protocol::Uds, Target::Physical(0x780), payload),
            [[0x7F, payload[0], 0x10]],
            "{payload:02X?}"
        );
    }
}

#[test]
fn a_kwp2000_module_can_answer_obd() {
    let mut bus = car();
    let vin = obd::vehicle_info(0x02);
    let replies = ask(&mut bus, Protocol::Uds, Target::ObdFunctional, &vin);
    assert_eq!(obd::decode_vin(&replies[0]).unwrap(), "JTNB11HK0J3000000");
    // A broadcast it doesn't support is met with silence, not a refusal.
    let answer = ask(&mut bus, Protocol::Uds, Target::ObdFunctional, &[0x07]);
    assert_eq!(answer, [[0u8; 0]; 0]);
}

#[test]
fn a_kwp2000_fixture_takes_no_uds_data() {
    let kwp = |rest: &str| format!("[[ecu]]\nmodule = \"combination\"\n{rest}");
    let uds = |rest: &str| format!("[[ecu]]\nmodule = \"airbag\"\n{rest}");
    let mut bad = Vec::new();
    for data in [
        "[[ecu.did]]\nid = 0xF187\ntext = \"A\"\n",
        "[[ecu.dtc]]\ncode = 0x010100\nstatus = 0x08\n",
        "dtc_format = 0\n",
        "status_availability = 0xFF\n",
        "dtc_reports = [1]\n",
        "dtc_pending = 0\n",
    ] {
        bad.push(kwp(data));
        // A UDS module that refuses everything has no use for them either.
        bad.push(uds(&format!("refuses_with = 0x10\n{data}")));
    }
    for rest in [
        // 0x00 isn't an NRC, and 0x78 (response-pending) isn't a refusal.
        "refuses_with = 0x00\n",
        "refuses_with = 0x78\n",
        // A raw reply answers its request as KWP2000 reads it.
        "[[ecu.raw]]\nrequest = \"21 01\"\nreply = \"61 02 00\"\n",
        "[[ecu.raw]]\nrequest = \"21 01\"\nreply = \"62 01 00\"\n",
        "[[ecu.raw]]\nrequest = \"1A 88\"\nreply = \"7F 21 11\"\n",
        "[[ecu.raw]]\nrequest = \"10 89\"\nreply = \"50 89\"\n",
    ] {
        bad.push(kwp(rest));
    }
    for fixture in bad {
        assert!(
            matches!(
                SimBus::new(&profile(), &fixture),
                Err(FixtureError::Value(_))
            ),
            "{fixture}"
        );
    }
}
