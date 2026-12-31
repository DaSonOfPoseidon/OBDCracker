//! The library's reads of two modules that share 0x750, told apart by their extended address.

use obdcracker_core::response::{Error as ReplyError, NegativeResponse, Nrc};
use obdcracker_core::uds::{DiagnosticSession, UdsDtc};
use obdcracker_profile::Profile;
use obdcracker_safety::{Approved, Policy, Target};
use obdcracker_sim::SimBus;
use obdcracker_transport::Timing;
use obdcracker_transport::discover::discover;
use obdcracker_transport::dtc::read_dtc_detail;
use obdcracker_transport::fingerprint::{DidValue, ReadError, UdsModule, fingerprint};
use obdcracker_transport::live::{DidPoll, Poller};
use obdcracker_transport::read_dids::{DidsData, read_dids};
use obdcracker_transport::scan::{DidFormat, ExtraDid, ScanModule, ScanOptions, scan_with};
use obdcracker_transport::sweep::{SweepOptions, sweep_dids};

const RADAR: u8 = 0x2A;
const CAMERA: u8 = 0x40;

const PROFILE: &str = r#"
name = "body modules"
bitrate = 500000

[[module]]
name = "radar"
request_id = 0x750
response_id = 0x758
protocol = "uds"
extended_address = 0x2A
[[module.did]]
id = 0x0101
name = "d0x0101"
decode = "hex"
length = 2
[[module.did]]
id = 0x0102
name = "d0x0102"
decode = "hex"
length = 1
[[module.did]]
id = 0x0103
name = "d0x0103"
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
name = "d0x0101"
decode = "hex"
length = 4
[[module.did]]
id = 0x0103
name = "d0x0103"
decode = "hex"
length = 2

[[module]]
name = "engine"
request_id = 0x7E0
response_id = 0x7E8
protocol = "uds"
"#;

const RADAR_ECU: &str = r#"
[[ecu]]
module = "radar"
[[ecu.did]]
id = 0x0101
hex = "01 02"
[[ecu.did]]
id = 0x0102
hex = "03"
[[ecu.did]]
id = 0x0103
hex = "04 05"
[[ecu.did]]
id = 0xF187
text = "RADAR PART"
[[ecu.dtc]]
code = 0x029900
status = 0x08
"#;

const CAMERA_ECU: &str = r#"
[[ecu]]
module = "camera"
[[ecu.did]]
id = 0x0101
hex = "0A 0B 0C 0D"
[[ecu.did]]
id = 0x0103
hex = "0E 0F"
[[ecu.did]]
id = 0xF187
text = "CAM"
[[ecu.dtc]]
code = 0x029900
status = 0x09
"#;

const ENGINE_ECU: &str = r#"
[[ecu]]
module = "engine"
[[ecu.did]]
id = 0xF187
text = "ENGINE"
"#;

fn car(ecus: &[&str]) -> (SimBus, Policy) {
    let profile = Profile::from_toml(PROFILE).unwrap();
    let policy = profile.narrow(Policy::read_only()).unwrap();
    (SimBus::new(&profile, &ecus.concat()).unwrap(), policy)
}

fn full_car() -> (SimBus, Policy) {
    car(&[RADAR_ECU, CAMERA_ECU, ENGINE_ECU])
}

fn module(name: &str, address: u8) -> UdsModule {
    UdsModule {
        name: name.to_owned(),
        request_id: 0x750,
        response_id: 0x758,
        address: Some(address),
    }
}

fn radar() -> UdsModule {
    module("radar", RADAR)
}

fn camera() -> UdsModule {
    module("camera", CAMERA)
}

// Each request sent to a module: its target and bytes.
fn asked(bus: &SimBus) -> Vec<(Target, Vec<u8>)> {
    bus.sent()
        .iter()
        .filter(|request| request.target() != Target::ObdFunctional)
        .map(|request| (request.target(), request.payload().to_vec()))
        .collect()
}

fn to(bus: &SimBus, address: u8) -> Vec<Vec<u8>> {
    asked(bus)
        .into_iter()
        .filter(|(target, _)| *target == Target::physical_extended(0x750, address))
        .map(|(_, payload)| payload)
        .collect()
}

// Every request on 0x750 carries one of the two addresses and fits one extended frame.
fn check_sent(sent: &[Approved]) {
    for request in sent.iter().filter(|r| r.target().can_id() == 0x750) {
        assert!(
            matches!(request.target().extended_address(), Some(RADAR | CAMERA)),
            "{:?}",
            request.target()
        );
        assert!(request.payload().len() <= 6, "{:02X?}", request.payload());
    }
}

fn hex(did: u16, length: Option<u16>) -> ExtraDid {
    ExtraDid {
        id: did,
        format: DidFormat::Hex,
        length,
        session: DiagnosticSession::Default,
    }
}

fn scanned(module: UdsModule, extra_dids: Vec<ExtraDid>) -> ScanModule {
    ScanModule { module, extra_dids }
}

fn value(dids: &[(u16, Result<DidValue, ReadError>)], did: u16) -> &Result<DidValue, ReadError> {
    &dids.iter().find(|(id, _)| *id == did).unwrap().1
}

#[test]
fn a_module_targets_its_extended_address_only_if_it_has_one() {
    assert_eq!(radar().target(), Target::physical_extended(0x750, RADAR));
    assert_eq!(UdsModule::obd_engine().target(), Target::Physical(0x7E0));
}

#[test]
fn a_scan_reads_each_module_behind_one_id() {
    let (mut bus, policy) = full_car();
    let modules = [
        scanned(
            radar(),
            vec![
                hex(0x0101, Some(2)),
                hex(0x0102, Some(1)),
                hex(0x0103, Some(2)),
            ],
        ),
        scanned(camera(), vec![hex(0x0101, Some(4)), hex(0x0103, Some(2))]),
        scanned(UdsModule::obd_engine(), Vec::new()),
    ];
    let mut options = ScanOptions::default();
    options.dtc_detail = true;
    let found = scan_with(&mut bus, &policy, &modules, Timing::default(), &options).unwrap();

    let [radar, camera, engine] = found.modules.as_slice() else {
        panic!("{:?}", found.modules)
    };
    assert_eq!(
        [radar.address, camera.address, engine.address],
        [Some(RADAR), Some(CAMERA), None]
    );
    let bytes = |data: &[u8]| Ok(DidValue::Bytes(data.to_vec()));
    assert_eq!(value(&radar.dids, 0x0101), &bytes(&[1, 2]));
    assert_eq!(value(&camera.dids, 0x0101), &bytes(&[10, 11, 12, 13]));
    assert_eq!(value(&radar.dids, 0x0103), &bytes(&[4, 5]));
    assert_eq!(value(&camera.dids, 0x0103), &bytes(&[14, 15]));
    assert_eq!(
        value(&radar.dids, 0xF187),
        &Ok(DidValue::Text("RADAR PART".into()))
    );
    assert_eq!(
        value(&camera.dids, 0xF187),
        &Ok(DidValue::Text("CAM".into()))
    );
    for (module, status) in [(radar, 0x08), (camera, 0x09)] {
        let dtcs = module.dtcs.as_ref().unwrap();
        assert_eq!(dtcs.len(), 1, "{}", module.name);
        assert_eq!(dtcs[0].status.0, status, "{}", module.name);
        assert_eq!(module.dtc_details.as_ref().unwrap().len(), 1);
    }
    check_sent(bus.sent());
    // Three DIDs with a length make one request of two and one of one, not one of three.
    let batches: Vec<_> = to(&bus, RADAR)
        .into_iter()
        .filter(|payload| payload[0] == 0x22 && payload.len() > 3)
        .collect();
    assert_eq!(batches, [vec![0x22, 0x01, 0x01, 0x01, 0x02]]);
    // The plain module still gets plain requests.
    assert!(
        asked(&bus)
            .iter()
            .any(|(target, _)| *target == Target::Physical(0x7E0))
    );
}

#[test]
fn a_silent_module_behind_one_id_takes_nothing_from_the_one_that_answers() {
    let (mut bus, policy) = car(&[RADAR_ECU]);
    let modules = [scanned(radar(), Vec::new()), scanned(camera(), Vec::new())];
    let found = scan_with(
        &mut bus,
        &policy,
        &modules,
        Timing::default(),
        &ScanOptions::default(),
    )
    .unwrap();
    assert!(found.modules[0].answered);
    assert!(!found.modules[1].answered);
    assert_eq!(found.modules[1].dtcs, Err(ReadError::NoReply));
    assert_eq!(to(&bus, CAMERA).first(), Some(&vec![0x22, 0xF1, 0x87]));
    check_sent(bus.sent());
}

#[test]
fn a_fingerprint_names_each_module_behind_one_id() {
    let (mut bus, policy) = full_car();
    let found = fingerprint(&mut bus, &policy, &[radar(), camera()], Timing::default()).unwrap();
    let read: Vec<_> = found
        .modules
        .iter()
        .map(|m| (m.address, value(&m.dids, 0xF187).clone()))
        .collect();
    assert_eq!(
        read,
        [
            (Some(RADAR), Ok(DidValue::Text("RADAR PART".into()))),
            (Some(CAMERA), Ok(DidValue::Text("CAM".into()))),
        ]
    );
    check_sent(bus.sent());
}

#[test]
fn dtc_detail_read_dids_and_sweep_ask_the_one_module() {
    let (mut bus, policy) = full_car();
    let detail = read_dtc_detail(
        &mut bus,
        &policy,
        &camera(),
        UdsDtc::new(0x02_9900),
        0xFF,
        Timing::default(),
    )
    .unwrap();
    assert_eq!(detail.snapshots.unwrap().status.0, 0x09);

    let read = read_dids(
        &mut bus,
        &policy,
        &camera(),
        &[0x0101, 0x0103],
        |did| (did == 0x0101).then_some(4),
        Timing::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        read.split,
        [(0x0101, vec![10, 11, 12, 13]), (0x0103, vec![14, 15])]
    );

    let swept = sweep_dids(
        &mut bus,
        &policy,
        &camera(),
        0x0100..=0x0103,
        Timing::default(),
        &SweepOptions::default(),
    )
    .unwrap();
    assert_eq!(
        swept.found,
        [
            (0x0101, Ok(vec![10, 11, 12, 13])),
            (0x0103, Ok(vec![14, 15])),
        ]
    );
    assert_eq!(to(&bus, RADAR), Vec::<Vec<u8>>::new());
    check_sent(bus.sent());
}

fn poll_of(module: UdsModule, dids: &[(u16, Option<usize>)]) -> DidPoll {
    DidPoll {
        module,
        dids: dids.to_vec(),
    }
}

fn data(split: &[(u16, &[u8])], left_out: &[u16]) -> DidsData {
    DidsData {
        split: split
            .iter()
            .map(|&(did, data)| (did, data.to_vec()))
            .collect(),
        left_out: left_out.to_vec(),
        unsplit: Vec::new(),
    }
}

#[test]
fn a_poll_of_modules_behind_one_id_asks_at_most_two_dids_a_request() {
    let (mut bus, policy) = full_car();
    let polls = vec![
        poll_of(
            radar(),
            &[(0x0101, Some(2)), (0x0102, Some(1)), (0x0103, Some(2))],
        ),
        // A DID with no length ends its request, so every value is still split off.
        poll_of(camera(), &[(0x0101, None), (0x0103, None)]),
    ];
    let mut poller = Poller::new(&policy, &[], polls).unwrap();
    let sample = poller.poll(&mut bus, Timing::default()).unwrap();
    assert_eq!(
        sample.dids[0].result,
        Ok(data(
            &[(0x0101, &[1, 2]), (0x0102, &[3]), (0x0103, &[4, 5])],
            &[]
        ))
    );
    assert_eq!(
        sample.dids[1].result,
        Ok(data(
            &[(0x0101, &[10, 11, 12, 13]), (0x0103, &[14, 15])],
            &[]
        ))
    );
    assert_eq!(
        to(&bus, RADAR),
        [vec![0x22, 0x01, 0x01, 0x01, 0x02], vec![0x22, 0x01, 0x03]]
    );
    assert_eq!(
        to(&bus, CAMERA),
        [vec![0x22, 0x01, 0x01], vec![0x22, 0x01, 0x03]]
    );
    assert!(!sample.out_of_step);
    check_sent(bus.sent());
}

#[test]
fn a_polled_part_the_module_supports_none_of_is_left_out() {
    let (mut bus, policy) = full_car();
    // The camera has neither of the first two, so it refuses that request.
    let polls = vec![poll_of(
        camera(),
        &[(0x0200, Some(1)), (0x0201, Some(1)), (0x0103, Some(2))],
    )];
    let mut poller = Poller::new(&policy, &[], polls).unwrap();
    let sample = poller.poll(&mut bus, Timing::default()).unwrap();
    assert_eq!(
        sample.dids[0].result,
        Ok(data(&[(0x0103, &[14, 15])], &[0x0200, 0x0201]))
    );

    // Refusing every part is refusing the list.
    let polls = vec![poll_of(
        camera(),
        &[(0x0200, Some(1)), (0x0201, Some(1)), (0x0202, Some(1))],
    )];
    let mut poller = Poller::new(&policy, &[], polls).unwrap();
    let sample = poller.poll(&mut bus, Timing::default()).unwrap();
    assert_eq!(
        sample.dids[0].result,
        Err(ReadError::Reply(ReplyError::Negative(NegativeResponse {
            sid: 0x22,
            nrc: Nrc::RequestOutOfRange,
        })))
    );
}

#[test]
fn a_polled_part_that_goes_unanswered_ends_the_modules_requests() {
    let (mut bus, policy) = car(&[RADAR_ECU]);
    let polls = vec![poll_of(
        camera(),
        &[(0x0101, Some(4)), (0x0102, Some(1)), (0x0103, Some(2))],
    )];
    let mut poller = Poller::new(&policy, &[], polls).unwrap();
    let sample = poller.poll(&mut bus, Timing::default()).unwrap();
    assert_eq!(sample.dids[0].result, Err(ReadError::NoReply));
    assert!(sample.out_of_step);
    assert_eq!(to(&bus, CAMERA), [vec![0x22, 0x01, 0x01, 0x01, 0x02]]);
}

#[test]
fn a_poll_tells_modules_apart_by_address_as_well_as_id() {
    let (_, policy) = full_car();
    let dids: &[(u16, Option<usize>)] = &[(0x0101, None)];
    Poller::new(
        &policy,
        &[],
        vec![poll_of(radar(), dids), poll_of(camera(), dids)],
    )
    .unwrap();
    for other in [module("radar", CAMERA), module("camera", RADAR)] {
        let polls = vec![poll_of(radar(), dids), poll_of(other, dids)];
        assert!(Poller::new(&policy, &[], polls).is_err());
    }
}

// What discovery behind 750 asks: a profile with no module, only the table.
const LOOK_BEHIND_750: &str = r#"
name = "unknown car"
bitrate = 500000

[discovery_extended]
request_id = 0x750
reply_id = 0x758
first_address = 0x00
last_address = 0xFF
"#;

#[test]
fn discovery_finds_the_modules_behind_one_id_and_asks_no_refused_address() {
    let (mut bus, _) = full_car();
    let looking = Profile::from_toml(LOOK_BEHIND_750).unwrap();
    let candidates = looking.candidates_extended();
    let policy = looking
        .narrow_with(Policy::read_only(), &candidates)
        .unwrap();
    let found = discover(&mut bus, &policy, &candidates, Timing::default()).unwrap();
    assert_eq!(
        found
            .iter()
            .map(|module| (module.request_id, module.address, &module.part_number))
            .collect::<Vec<_>>(),
        [
            (0x750, Some(RADAR), &Ok(DidValue::Text("RADAR PART".into()))),
            (0x750, Some(CAMERA), &Ok(DidValue::Text("CAM".into()))),
        ]
    );
    let addresses: Vec<u8> = bus
        .sent()
        .iter()
        .map(|request| {
            assert_eq!(request.payload(), [0x22, 0xF1, 0x87]);
            assert_eq!(request.target().can_id(), 0x750);
            // Never a plain frame, which every module on the ID would read.
            request.target().extended_address().unwrap()
        })
        .collect();
    let allowed: Vec<u8> = (0..=0xFF)
        .filter(|address| !(0x01..=0x07).contains(address) && !(0x10..=0x1F).contains(address))
        .collect();
    assert_eq!(addresses, allowed);
}
