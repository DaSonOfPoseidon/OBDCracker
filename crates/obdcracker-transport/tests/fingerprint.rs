//! Reading a car's fingerprint: what's sent, in what order, and how missing values are reported.

use std::collections::VecDeque;
use std::time::Duration;

use obdcracker_core::obd::Cvn;
use obdcracker_core::response::{Error as ReplyError, NegativeResponse, Nrc};
use obdcracker_profile::Profile;
use obdcracker_safety::{Approved, Policy, Rejection};
use obdcracker_transport::fingerprint::{
    Calibration, DidValue, FingerprintError, IDENTIFICATION_DIDS, ReadError, UdsModule, VinCheck,
    check_vin, fingerprint, read_vin,
};
use obdcracker_transport::{Error, Response, Timing, Transport, hex};

type Answer = Box<dyn FnMut(u32, &[u8]) -> Vec<Response>>;

struct Car {
    answer: Answer,
    replies: VecDeque<Response>,
    sent: Vec<String>,
    fail_after: Option<usize>,
}

impl Car {
    fn new(answer: impl FnMut(u32, &[u8]) -> Vec<Response> + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            replies: VecDeque::new(),
            sent: Vec::new(),
            fail_after: None,
        }
    }
}

impl Transport for Car {
    fn send(&mut self, request: &Approved) -> Result<(), Error> {
        if self.fail_after == Some(self.sent.len()) {
            return Err(Error::Adapter("unplugged".to_owned()));
        }
        let id = request.target().can_id();
        self.sent
            .push(format!("{id:03X} {}", hex(request.payload())));
        self.replies.extend((self.answer)(id, request.payload()));
        Ok(())
    }

    fn recv(&mut self, _timeout: Duration) -> Result<Response, Error> {
        self.replies.pop_front().ok_or(Error::Timeout)
    }
}

fn reply(source: u32, payload: &[u8]) -> Response {
    Response::new(source, payload.to_vec())
}

const TIMING: Timing = Timing {
    p2: Duration::from_millis(5),
    p2_star: Duration::from_millis(50),
    max_pending: 20,
};

fn undecodable(error: ReplyError, reply: &[u8]) -> ReadError {
    ReadError::Undecodable {
        error,
        reply: reply.to_vec(),
    }
}

fn calid(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.resize(16, 0);
    bytes
}

// The engine (7E8) answers everything; the transmission (7E9) answers mode 09 PID 04 only, and
// refuses every DID but F187.
fn a7(id: u32, request: &[u8]) -> Vec<Response> {
    match (id, request) {
        (0x7DF, [0x09, 0x04]) => {
            let mut engine = vec![0x49, 0x04, 0x01];
            engine.extend(calid("4G0907401A  0010"));
            let mut tcu = vec![0x49, 0x04, 0x01];
            tcu.extend(calid("4G0927158   1100"));
            vec![reply(0x7E8, &engine), reply(0x7E9, &tcu)]
        }
        (0x7DF, [0x09, 0x06]) => vec![reply(0x7E8, &[0x49, 0x06, 0x01, 0x1A, 0x2B, 0x3C, 0x4D])],
        (0x7E0, [0x22, high, low]) => {
            let mut payload = vec![0x62, *high, *low];
            payload.extend(b"4G0907401A ");
            vec![reply(0x7E8, &payload)]
        }
        (0x7E1, [0x22, 0xF1, 0x87]) => vec![reply(0x7E9, b"\x62\xF1\x874G0927158  ")],
        (0x7E1, [0x22, ..]) => vec![reply(0x7E9, &[0x7F, 0x22, 0x31])],
        _ => Vec::new(),
    }
}

fn modules() -> [UdsModule; 2] {
    [UdsModule::obd_engine(), UdsModule::obd_transmission()]
}

#[test]
fn reads_calibrations_then_each_modules_dids() {
    let mut car = Car::new(a7);
    let got = fingerprint(&mut car, &Policy::read_only(), &modules(), TIMING).unwrap();

    let mut expected = vec!["7DF 09 04".to_owned(), "7DF 09 06".to_owned()];
    for id in ["7E0", "7E1"] {
        for did in IDENTIFICATION_DIDS {
            expected.push(format!("{id} 22 {:02X} {:02X}", did >> 8, did & 0xFF));
        }
    }
    assert_eq!(car.sent, expected);

    assert_eq!(
        got.ecus,
        [
            Calibration {
                source: 0x7E8,
                calids: Ok(vec![Some("4G0907401A  0010".to_owned())]),
                cvns: Ok(vec![Cvn([0x1A, 0x2B, 0x3C, 0x4D])]),
            },
            Calibration {
                source: 0x7E9,
                calids: Ok(vec![Some("4G0927158   1100".to_owned())]),
                cvns: Err(ReadError::NoReply),
            },
        ]
    );

    let [engine, tcu] = &got.modules[..] else {
        panic!("{:?}", got.modules);
    };
    assert_eq!(
        (engine.name.as_str(), engine.response_id),
        ("engine", 0x7E8)
    );
    for (did, value) in &engine.dids {
        assert_eq!(value, &Ok(DidValue::Text("4G0907401A".into())), "{did:04X}");
    }
    assert_eq!(
        tcu.dids[0],
        (0xF187, Ok(DidValue::Text("4G0927158".into())))
    );
    let refused = Err(ReadError::Reply(ReplyError::Negative(NegativeResponse {
        sid: 0x22,
        nrc: Nrc::RequestOutOfRange,
    })));
    for (did, value) in &tcu.dids[1..] {
        assert_eq!(value, &refused, "{did:04X}");
    }
}

#[test]
fn a_silent_module_and_a_silent_car_lose_only_their_values() {
    let mut car = Car::new(|_, _| Vec::new());
    let got = fingerprint(&mut car, &Policy::read_only(), &modules(), TIMING).unwrap();
    assert_eq!(got.ecus, []);
    for module in &got.modules {
        assert_eq!(module.dids.len(), IDENTIFICATION_DIDS.len());
        assert!(
            module
                .dids
                .iter()
                .all(|(_, v)| *v == Err(ReadError::NoReply))
        );
    }
    assert_eq!(car.sent.len(), 2 + 2 * IDENTIFICATION_DIDS.len());
}

#[test]
fn a_bad_reply_is_reported_not_trusted() {
    // A CALID with a control character, and DIDs echoed with no data
    let mut calids = vec![0x49, 0x04, 0x01];
    calids.extend(calid("4G0907401\x1B  0010"));
    let sent = calids.clone();
    let mut car = Car::new(move |id, request| match (id, request) {
        (0x7DF, [0x09, 0x04]) => vec![reply(0x7E8, &sent)],
        (0x7E0, [0x22, high, low]) => vec![reply(0x7E8, &[0x62, *high, *low])],
        _ => Vec::new(),
    });
    let got = fingerprint(
        &mut car,
        &Policy::read_only(),
        &[UdsModule::obd_engine()],
        TIMING,
    )
    .unwrap();
    // Each with the bytes that couldn't be decoded.
    assert_eq!(
        got.ecus[0].calids,
        Err(undecodable(ReplyError::Malformed, &calids))
    );
    assert!(got.modules[0].dids.iter().all(|(did, v)| {
        let [high, low] = did.to_be_bytes();
        *v == Err(undecodable(ReplyError::TooShort, &[0x62, high, low]))
    }));
}

#[test]
fn a_did_that_isnt_text_keeps_its_bytes() {
    // Some modules answer F188 or F19E with binary data: it's kept, shown as hex, not dropped.
    let mut car = Car::new(|id, request| match (id, request) {
        (0x7E0, [0x22, high, low]) => vec![reply(0x7E8, &[0x62, *high, *low, b'4', 0x1B, 0xFF])],
        _ => Vec::new(),
    });
    let got = fingerprint(
        &mut car,
        &Policy::read_only(),
        &[UdsModule::obd_engine()],
        TIMING,
    )
    .unwrap();
    for (did, value) in &got.modules[0].dids {
        assert_eq!(
            value,
            &Ok(DidValue::Bytes(vec![b'4', 0x1B, 0xFF])),
            "{did:04X}"
        );
        assert_eq!(value.as_ref().unwrap().to_string(), "34 1B FF");
    }
    assert_eq!(
        DidValue::Text("4G0907401A".into()).to_string(),
        "4G0907401A"
    );
}

#[test]
fn a_refused_request_stops_it_before_anything_is_sent() {
    // 0x7E8 is a reply ID, which the policy refuses as a target (#26).
    let wrong = UdsModule {
        name: "backwards".to_owned(),
        request_id: 0x7E8,
        response_id: 0x7E0,
        address: None,
    };
    let mut car = Car::new(a7);
    let err = fingerprint(
        &mut car,
        &Policy::read_only(),
        &[UdsModule::obd_engine(), wrong],
        TIMING,
    )
    .unwrap_err();
    assert_eq!(err, FingerprintError::Rejected(Rejection::WrongTarget));
    assert_eq!(car.sent, Vec::<String>::new());
}

#[test]
fn an_adapter_error_stops_it() {
    for fail_after in [0, 1, 2, 6] {
        let mut car = Car::new(a7);
        car.fail_after = Some(fail_after);
        assert_eq!(
            fingerprint(&mut car, &Policy::read_only(), &modules(), TIMING),
            Err(FingerprintError::Transport(Error::Adapter(
                "unplugged".to_owned()
            ))),
            "after {fail_after}"
        );
        assert_eq!(car.sent.len(), fail_after);
    }
}

#[test]
fn cvns_that_dont_pair_with_the_calids_are_an_error() {
    // Two calibration IDs but one CVN: J1979 gives one CVN per calibration ID.
    let mut car = Car::new(|id, request| match (id, request) {
        (0x7DF, [0x09, 0x04]) => {
            let mut payload = vec![0x49, 0x04, 0x02];
            payload.extend(calid("4G0907401A  0010"));
            payload.extend(calid("4G0907401B  0020"));
            vec![reply(0x7E8, &payload)]
        }
        (0x7DF, [0x09, 0x06]) => vec![reply(0x7E8, &[0x49, 0x06, 0x01, 0x1A, 0x2B, 0x3C, 0x4D])],
        _ => Vec::new(),
    });
    let got = fingerprint(&mut car, &Policy::read_only(), &[], TIMING).unwrap();
    assert_eq!(got.ecus[0].calids.as_ref().map(Vec::len), Ok(2));
    assert_eq!(
        got.ecus[0].cvns,
        Err(ReadError::CountMismatch { calids: 2, cvns: 1 })
    );
}

#[test]
fn cvns_are_checked_against_the_declared_count_even_when_a_calid_is_bad() {
    // Two well-framed calibration IDs, one with a control character, and only one CVN.
    let mut calids = vec![0x49, 0x04, 0x02];
    calids.extend(calid("4G0907401A  0010"));
    calids.extend(calid("4G0907401\x1B  0020"));
    let sent = calids.clone();
    let mut car = Car::new(move |id, request| match (id, request) {
        (0x7DF, [0x09, 0x04]) => vec![reply(0x7E8, &sent)],
        (0x7DF, [0x09, 0x06]) => vec![reply(0x7E8, &[0x49, 0x06, 0x01, 0x1A, 0x2B, 0x3C, 0x4D])],
        _ => Vec::new(),
    });
    let got = fingerprint(&mut car, &Policy::read_only(), &[], TIMING).unwrap();
    assert_eq!(
        got.ecus[0].calids,
        Err(undecodable(ReplyError::Malformed, &calids))
    );
    assert_eq!(
        got.ecus[0].cvns,
        Err(ReadError::CountMismatch { calids: 2, cvns: 1 })
    );
}

// The mode 09 replies the 2014 A7 3.0 TDI sent in the first real-car session (#46).
fn a7_calibrations(id: u32, request: &[u8]) -> Vec<Response> {
    match (id, request) {
        (0x7DF, [0x09, 0x04]) => vec![
            reply(
                0x7E9,
                &hex_bytes("49 04 01 34 47 30 31 35 38 51 20 31 30 30 38 32 31 20 20"),
            ),
            reply(
                0x7E8,
                &hex_bytes(
                    "49 04 05 34 47 30 34 30 31 4E 20 30 30 31 36 42 56 41 42 00 00 00 00 00 00 \
                     00 00 00 00 00 00 00 00 00 00 30 30 30 30 30 30 30 30 30 30 30 30 30 30 30 \
                     30 4E 4F 58 30 30 39 30 37 38 30 37 20 30 30 31 35 50 4D 53 30 30 39 30 36 \
                     32 36 31 20 34 30 31 30",
                ),
            ),
        ],
        (0x7DF, [0x09, 0x06]) => vec![
            reply(0x7E9, &hex_bytes("49 06 01 E4 76 49 64")),
            reply(
                0x7E8,
                &hex_bytes("49 06 05 9B F7 47 0D 00 00 00 00 00 00 00 00 38 D3 FF 82 0E 1F C3 9E"),
            ),
        ],
        _ => Vec::new(),
    }
}

fn hex_bytes(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn an_empty_calibration_slot_doesnt_hide_the_others() {
    let mut car = Car::new(a7_calibrations);
    let got = fingerprint(&mut car, &Policy::read_only(), &[], TIMING).unwrap();
    let some = |text: &str| Some(text.to_owned());
    assert_eq!(
        got.ecus,
        [
            Calibration {
                source: 0x7E8,
                calids: Ok(vec![
                    some("4G0401N 0016BVAB"),
                    None,
                    some("0000000000000000"),
                    some("NOX00907807 0015"),
                    some("PMS00906261 4010"),
                ]),
                cvns: Ok(vec![
                    Cvn([0x9B, 0xF7, 0x47, 0x0D]),
                    Cvn([0; 4]),
                    Cvn([0; 4]),
                    Cvn([0x38, 0xD3, 0xFF, 0x82]),
                    Cvn([0x0E, 0x1F, 0xC3, 0x9E]),
                ]),
            },
            Calibration {
                source: 0x7E9,
                calids: Ok(vec![some("4G0158Q 100821  ")]),
                cvns: Ok(vec![Cvn([0xE4, 0x76, 0x49, 0x64])]),
            },
        ]
    );
}

#[test]
fn a_transport_that_cant_overflow_gets_one_functional_vin_request() {
    let engine = reply(0x7E8, b"\x49\x02\x01WAUZZZ4G1EN000000");
    let tcu = reply(0x7E9, &[0x7F, 0x09, 0x31]);
    let answers = [engine.clone(), tcu.clone()];
    let mut car = Car::new(move |id, request| match (id, request) {
        (0x7DF, [0x09, 0x02]) => answers.to_vec(),
        _ => Vec::new(),
    });
    let got = read_vin(&mut car, &Policy::read_only(), TIMING).unwrap();
    // No `01 00` and no physical request: exactly the one broadcast.
    assert_eq!(car.sent, ["7DF 09 02"]);
    assert_eq!(got, [engine, tcu]);
}

#[test]
fn a_vin_read_that_nothing_answers_is_empty() {
    let mut car = Car::new(|_, _| Vec::new());
    assert_eq!(read_vin(&mut car, &Policy::read_only(), TIMING), Ok(vec![]));
    assert_eq!(car.sent, ["7DF 09 02"]);
}

#[test]
fn a_vin_read_reports_an_adapter_failure() {
    let mut car = Car::new(|_, _| Vec::new());
    car.fail_after = Some(0);
    assert_eq!(
        read_vin(&mut car, &Policy::read_only(), TIMING),
        Err(FingerprintError::Transport(Error::Adapter(
            "unplugged".to_owned()
        )))
    );
}

// The check of the car's VIN against a profile's `[vin]` table.

const A7_VIN: &[u8] = b"WAU2MBFC6EN093415";
const OTHER_VIN: &[u8] = b"WAU2MBFC6EN093416";

fn vin_reply(source: u32, vin: &[u8]) -> Response {
    let mut payload = vec![0x49, 0x02, 0x01];
    payload.extend_from_slice(vin);
    reply(source, &payload)
}

fn a7_profile() -> Profile {
    Profile::builtin("a7").unwrap()
}

// A car whose ECUs answer the one broadcast `09 02` with these replies.
fn car_answering(replies: Vec<Response>) -> Car {
    Car::new(move |id, request| match (id, request) {
        (0x7DF, [0x09, 0x02]) => replies.clone(),
        _ => Vec::new(),
    })
}

fn check(car: &mut Car, profile: &Profile) -> VinCheck {
    check_vin(car, &Policy::read_only(), TIMING, profile).unwrap()
}

#[test]
fn a_vin_the_profile_fits_is_a_match() {
    let mut car = car_answering(vec![vin_reply(0x7E8, A7_VIN)]);
    let got = check(&mut car, &a7_profile());
    assert_eq!(
        got,
        VinCheck::Match {
            vin: "WAU2MBFC6EN093415".to_owned()
        }
    );
    assert!(got.passes());
    assert_eq!(car.sent, ["7DF 09 02"]);
}

#[test]
fn a_vin_the_profile_does_not_fit_is_a_mismatch() {
    let mut car = car_answering(vec![vin_reply(0x7E8, b"4T1BF1FK5EU123456")]);
    let got = check(&mut car, &a7_profile());
    assert_eq!(
        got,
        VinCheck::Mismatch {
            vin: "4T1BF1FK5EU123456".to_owned()
        }
    );
    assert!(!got.passes());
}

#[test]
fn a_profile_without_a_vin_table_passes_without_asking() {
    let mut profile = a7_profile();
    profile.vin = None;
    let mut car = car_answering(vec![vin_reply(0x7E8, b"4T1BF1FK5EU123456")]);
    let got = check(&mut car, &profile);
    assert_eq!(got, VinCheck::ProfileHasNoVin);
    assert!(got.passes());
    // Nothing to compare with, so nothing is sent.
    assert_eq!(car.sent.len(), 0);
}

#[test]
fn no_answer_is_no_vin_and_does_not_pass() {
    let mut car = car_answering(Vec::new());
    let got = check(&mut car, &a7_profile());
    assert_eq!(got, VinCheck::NoVin);
    assert!(!got.passes());
}

#[test]
fn a_refusal_or_a_malformed_reply_is_no_vin() {
    for payload in [
        &[0x7F, 0x09, 0x12][..],
        &[0x49, 0x02, 0x01],
        b"\x49\x02\x01WAU2MBFC6EN09341",
        b"\x49\x02\x01wau2mbfc6en093415",
        b"\x49\x02\x01-----------------",
        b"\x49\x02\x02WAU2MBFC6EN093415",
        b"\x49\x04\x01WAU2MBFC6EN093415",
        &[0x41, 0x00, 0xBE, 0x1F, 0xA8, 0x13],
    ] {
        let mut car = car_answering(vec![reply(0x7E8, payload)]);
        let got = check(&mut car, &a7_profile());
        assert_eq!(got, VinCheck::NoVin, "{}", hex(payload));
        assert!(!got.passes());
    }
}

#[test]
fn a_refusing_ecu_does_not_hide_the_ecu_that_has_the_vin() {
    let mut car = car_answering(vec![
        reply(0x7E9, &[0x7F, 0x09, 0x31]),
        vin_reply(0x7E8, A7_VIN),
    ]);
    assert!(matches!(
        check(&mut car, &a7_profile()),
        VinCheck::Match { .. }
    ));
}

#[test]
fn two_ecus_with_the_same_vin_are_one_vin() {
    let mut car = car_answering(vec![vin_reply(0x7E8, A7_VIN), vin_reply(0x7E9, A7_VIN)]);
    assert!(matches!(
        check(&mut car, &a7_profile()),
        VinCheck::Match { .. }
    ));
}

#[test]
fn two_ecus_with_different_vins_conflict_even_when_both_fit() {
    let mut car = car_answering(vec![
        vin_reply(0x7E8, A7_VIN),
        vin_reply(0x7E9, OTHER_VIN),
        vin_reply(0x7EA, A7_VIN),
    ]);
    let got = check(&mut car, &a7_profile());
    assert_eq!(
        got,
        VinCheck::Conflicting {
            vins: vec![
                "WAU2MBFC6EN093415".to_owned(),
                "WAU2MBFC6EN093416".to_owned()
            ]
        }
    );
    assert!(!got.passes());
}

#[test]
fn a_vin_check_reports_an_adapter_failure() {
    let mut car = car_answering(Vec::new());
    car.fail_after = Some(0);
    assert_eq!(
        check_vin(&mut car, &Policy::read_only(), TIMING, &a7_profile()),
        Err(FingerprintError::Transport(Error::Adapter(
            "unplugged".to_owned()
        )))
    );
}

#[test]
fn did_data_is_text_when_it_is_printable_and_bytes_when_it_is_not() {
    // The A7 transmission's F187, with its trailing space.
    let session = [
        0x34, 0x47, 0x30, 0x39, 0x30, 0x37, 0x34, 0x30, 0x31, 0x4E, 0x20,
    ];
    assert_eq!(
        DidValue::from_data(&session),
        DidValue::Text("4G0907401N".into())
    );
    assert_eq!(
        DidValue::from_data(&[0x20, 0x13, 0x11]),
        DidValue::Bytes(vec![0x20, 0x13, 0x11])
    );
    // One byte, and nothing but padding (an unset value is empty text, as in `scan`).
    assert_eq!(DidValue::from_data(b"A"), DidValue::Text("A".into()));
    assert_eq!(
        DidValue::from_data(&[0x20, 0x00]),
        DidValue::Text(String::new())
    );
    assert_eq!(DidValue::from_data(&[0x80]), DidValue::Bytes(vec![0x80]));
}

#[test]
fn a_dids_format_decides_how_its_data_is_shown() {
    use obdcracker_transport::scan::DidFormat;

    // A VIN is checked as one, whatever is printable: a placeholder is not set, anything else
    // that isn't a VIN is bytes.
    assert_eq!(
        DidValue::from_data_as(0xF190, DidFormat::Text, b"WAUZZZ4G6EN123456"),
        DidValue::Text("WAUZZZ4G6EN123456".into())
    );
    assert_eq!(
        DidValue::from_data_as(0xF190, DidFormat::Text, &[b'-'; 17]),
        DidValue::NotSet
    );
    assert_eq!(
        DidValue::from_data_as(0xF190, DidFormat::Text, b"abc"),
        DidValue::Bytes(b"abc".to_vec())
    );
    // Hex is bytes even when printable, as for a profile's coding value.
    assert_eq!(
        DidValue::from_data_as(0xF18B, DidFormat::Hex, b"2014"),
        DidValue::Bytes(b"2014".to_vec())
    );
    assert_eq!(
        DidValue::from_data_as(0xF187, DidFormat::Text, b"4G0907401N "),
        DidValue::Text("4G0907401N".into())
    );

    // ISO 14229-1 text DIDs stay text whatever a profile says; the other scan DIDs are text
    // unless the profile says hex; a DID scan doesn't read and the profile doesn't list is bytes.
    assert_eq!(DidFormat::of(0xF187, Some(DidFormat::Hex)), DidFormat::Text);
    assert_eq!(DidFormat::of(0xF18B, Some(DidFormat::Hex)), DidFormat::Hex);
    assert_eq!(DidFormat::of(0xF18B, None), DidFormat::Text);
    assert_eq!(DidFormat::of(0x1234, None), DidFormat::Hex);
    assert_eq!(
        DidFormat::of(0x1234, Some(DidFormat::Text)),
        DidFormat::Text
    );
}
