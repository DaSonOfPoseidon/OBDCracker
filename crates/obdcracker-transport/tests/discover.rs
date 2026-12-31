//! Looking for modules a profile doesn't list: what's sent, and what counts as found.

use std::collections::VecDeque;
use std::time::Duration;

use obdcracker_core::response::{Error as ReplyError, NegativeResponse, Nrc};
use obdcracker_safety::{Approved, ModuleIds, Policy, Rejection};
use obdcracker_transport::discover::{Found, discover, discover_patiently};
use obdcracker_transport::fingerprint::{DidValue, FingerprintError, ReadError, id_label};
use obdcracker_transport::{Error, Response, Timing, Transport, hex};

type Answer = Box<dyn FnMut(u32, &[u8]) -> Vec<Response>>;

struct Car {
    answer: Answer,
    replies: VecDeque<Response>,
    sent: Vec<String>,
    fail_after: Option<usize>,
    // The shortest timeout each receive was given.
    shortest_wait: Option<Duration>,
    // Fail when asked to be patient, as an adapter refusing a setting part-way would.
    refuse_patience: bool,
}

impl Car {
    fn new(answer: impl FnMut(u32, &[u8]) -> Vec<Response> + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            replies: VecDeque::new(),
            sent: Vec::new(),
            fail_after: None,
            shortest_wait: None,
            refuse_patience: false,
        }
    }
}

impl Transport for Car {
    fn send(&mut self, request: &Approved) -> Result<(), Error> {
        if self.fail_after == Some(self.sent.len()) {
            return Err(Error::Adapter("unplugged".to_owned()));
        }
        let id = request.target().can_id();
        let to = id_label(id, request.target().extended_address());
        self.sent.push(format!("{to} {}", hex(request.payload())));
        self.replies.extend((self.answer)(id, request.payload()));
        Ok(())
    }

    fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
        self.shortest_wait = Some(self.shortest_wait.map_or(timeout, |w| w.min(timeout)));
        self.replies.pop_front().ok_or(Error::Timeout)
    }

    // Waits as long as it's asked to, but no more than 2 s, like an adapter with a ceiling.
    fn patient(&mut self, wait: Option<Duration>) -> Result<Option<Duration>, Error> {
        self.sent.push(format!("patient {wait:?}"));
        if self.refuse_patience && wait.is_some() {
            return Err(Error::Adapter("STPTO refused".to_owned()));
        }
        Ok(wait.map(|wait| wait.min(Duration::from_secs(2))))
    }
}

const TIMING: Timing = Timing {
    p2: Duration::from_millis(5),
    p2_star: Duration::from_millis(5),
    max_pending: 2,
};

fn reply(source: u32, payload: &[u8]) -> Response {
    Response::new(source, payload.to_vec())
}

// 0x70E..=0x712, replies at +0x6A.
fn candidates() -> Vec<ModuleIds> {
    (0x70E..=0x712)
        .map(|request| ModuleIds {
            request,
            reply: request + 0x6A,
            address: None,
        })
        .collect()
}

fn policy() -> Policy {
    Policy::read_only().narrowed_to(&candidates()).unwrap()
}

// The gateway (0x710) answers with its part number, the steering (0x712) refuses F187, and
// another ID's module (0x7B9) talks out of turn.
fn car(id: u32, request: &[u8]) -> Vec<Response> {
    match (id, request) {
        (0x710, [0x22, 0xF1, 0x87]) => vec![reply(0x77A, b"\x62\xF1\x874G0907468AD")],
        (0x712, [0x22, 0xF1, 0x87]) => vec![reply(0x77C, &[0x7F, 0x22, 0x31])],
        (0x70F, _) => vec![reply(0x7B9, b"\x62\xF1\x874G0907561 ")],
        _ => Vec::new(),
    }
}

#[test]
fn reads_the_part_number_of_each_candidate_and_lists_those_that_answer() {
    let mut car = Car::new(car);
    let found = discover(&mut car, &policy(), &candidates(), TIMING).unwrap();
    assert_eq!(
        car.sent,
        [
            "70E 22 F1 87",
            "70F 22 F1 87",
            "710 22 F1 87",
            "711 22 F1 87",
            "712 22 F1 87"
        ]
    );
    assert_eq!(
        found,
        [
            Found {
                request_id: 0x710,
                response_id: 0x77A,
                address: None,
                part_number: Ok(DidValue::Text("4G0907468AD".into())),
            },
            // A refusal still means a module is there.
            Found {
                request_id: 0x712,
                response_id: 0x77C,
                address: None,
                part_number: Err(ReadError::Reply(ReplyError::Negative(NegativeResponse {
                    sid: 0x22,
                    nrc: Nrc::RequestOutOfRange,
                }))),
            },
        ]
    );
}

#[test]
fn every_request_is_approved_before_any_is_sent() {
    // The bare read-only policy doesn't know any candidate's reply ID, and a policy narrowed to
    // other modules refuses the candidates outright.
    let other = Policy::read_only()
        .narrowed_to(&[ModuleIds {
            request: 0x714,
            reply: 0x77E,
            address: None,
        }])
        .unwrap();
    for (policy, rejection) in [
        (Policy::read_only(), Rejection::WrongTarget),
        (other, Rejection::WrongTarget),
    ] {
        let mut car = Car::new(car);
        assert_eq!(
            discover(&mut car, &policy, &candidates(), TIMING),
            Err(FingerprintError::Rejected(rejection))
        );
        assert_eq!(car.sent, Vec::<String>::new());
    }
}

#[test]
fn a_candidate_whose_reply_id_the_policy_disagrees_with_is_refused() {
    let mut wrong = candidates();
    wrong[2].reply = 0x7A0;
    let mut car = Car::new(car);
    assert_eq!(
        discover(&mut car, &policy(), &wrong, TIMING),
        Err(FingerprintError::Rejected(Rejection::WrongTarget))
    );
    assert_eq!(car.sent, Vec::<String>::new());
}

#[test]
fn an_adapter_failure_stops_discovery() {
    let mut car = Car::new(car);
    car.fail_after = Some(3);
    assert!(matches!(
        discover(&mut car, &policy(), &candidates(), TIMING),
        Err(FingerprintError::Transport(Error::Adapter(_)))
    ));
    assert_eq!(car.sent.len(), 3);
}

#[test]
fn nothing_answering_finds_nothing() {
    let mut car = Car::new(|_, _| Vec::new());
    assert_eq!(
        discover(&mut car, &policy(), &candidates(), TIMING).unwrap(),
        []
    );
    assert_eq!(car.sent.len(), 5);
}

#[test]
fn a_patient_pass_waits_longer_and_always_ends_patience() {
    let candidates = [
        ModuleIds {
            request: 0x709,
            reply: 0x773,
            address: None,
        },
        ModuleIds {
            request: 0x70A,
            reply: 0x774,
            address: None,
        },
    ];
    let policy = Policy::read_only().narrowed_to(&candidates).unwrap();
    let mut car = Car::new(|id, _| match id {
        0x70A => vec![reply(0x774, &[0x62, 0xF1, 0x87, b'X'])],
        _ => Vec::new(),
    });
    let wait = Duration::from_secs(5);
    let (found, waited) = discover_patiently(&mut car, &policy, &candidates, TIMING, wait).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].request_id, 0x70A);
    // The transport's own ceiling, not what was asked for.
    assert_eq!(waited, Duration::from_secs(2));
    assert_eq!(
        car.sent,
        [
            "patient Some(5s)",
            "709 22 F1 87",
            "70A 22 F1 87",
            "patient None"
        ]
    );
    // Each receive gets what's left of a P2 as long as the transport waits.
    assert!(
        car.shortest_wait > waited.checked_sub(Duration::from_millis(100)),
        "{:?}",
        car.shortest_wait
    );
    // An adapter failure still ends patience, and is what's reported.
    let mut car = Car::new(|_, _| Vec::new());
    car.fail_after = Some(2);
    let error = discover_patiently(&mut car, &policy, &candidates, TIMING, wait).unwrap_err();
    assert!(
        matches!(error, FingerprintError::Transport(Error::Adapter(_))),
        "{error:?}"
    );
    assert_eq!(car.sent.last().map(String::as_str), Some("patient None"));
    // So does a failure to become patient, which may have changed part of the adapter's
    // timing already (adaptive timing off, then STPTO refused). Nothing is sent on the bus.
    let mut car = Car::new(|_, _| Vec::new());
    car.refuse_patience = true;
    let error = discover_patiently(&mut car, &policy, &candidates, TIMING, wait).unwrap_err();
    assert!(
        matches!(&error, FingerprintError::Transport(Error::Adapter(e)) if e == "STPTO refused"),
        "{error:?}"
    );
    assert_eq!(car.sent, ["patient Some(5s)", "patient None"]);
}

fn behind_750(addresses: &[u8]) -> Vec<ModuleIds> {
    addresses
        .iter()
        .map(|&address| ModuleIds {
            request: 0x750,
            reply: 0x758,
            address: Some(address),
        })
        .collect()
}

// A reply on 758 whose frames started with `address`.
fn from_address(address: u8, payload: &[u8]) -> Response {
    reply(0x758, payload).with_address(Some(address))
}

fn part(address: u8) -> Response {
    from_address(address, b"\x62\xF1\x87PART")
}

fn found_behind_750(address: u8, part_number: Result<DidValue, ReadError>) -> Found {
    Found {
        request_id: 0x750,
        response_id: 0x758,
        address: Some(address),
        part_number,
    }
}

// The address isn't passed to `Car`'s answers, so they are given in the order asked.
fn in_turn(mut answers: Vec<Vec<Response>>) -> Car {
    answers.reverse();
    Car::new(move |_, _| answers.pop().unwrap_or_default())
}

#[test]
fn each_address_is_asked_and_found_with_it() {
    let candidates = behind_750(&[0x0F, 0x2A, 0x40, 0x5F, 0x6D]);
    let policy = Policy::read_only().narrowed_to(&candidates).unwrap();
    let mut car = in_turn(vec![
        vec![part(0x0F)],
        vec![from_address(0x2A, &[0x7F, 0x22, 0x78]), part(0x2A)],
        Vec::new(),
        // A KWP2000 module refuses `22`, which still says it is there.
        vec![from_address(0x5F, &[0x7F, 0x22, 0x11])],
        Vec::new(),
    ]);
    let found = discover(&mut car, &policy, &candidates, TIMING).unwrap();
    assert_eq!(
        car.sent,
        [
            "750/0F 22 F1 87",
            "750/2A 22 F1 87",
            "750/40 22 F1 87",
            "750/5F 22 F1 87",
            "750/6D 22 F1 87"
        ]
    );
    let text = || Ok(DidValue::Text("PART".into()));
    assert_eq!(
        found,
        [
            found_behind_750(0x0F, text()),
            found_behind_750(0x2A, text()),
            found_behind_750(
                0x5F,
                Err(ReadError::Reply(ReplyError::Negative(NegativeResponse {
                    sid: 0x22,
                    nrc: Nrc::ServiceNotSupported,
                })))
            ),
        ]
    );
}

#[test]
fn a_reply_from_another_address_isnt_the_candidates() {
    let candidates = behind_750(&[0x0F, 0x2A]);
    let policy = Policy::read_only().narrowed_to(&candidates).unwrap();
    // 0F answers late, while 2A is being asked; then a plain frame on the reply ID.
    let mut car = in_turn(vec![
        Vec::new(),
        vec![part(0x0F), reply(0x758, b"\x62\xF1\x87PART")],
    ]);
    assert_eq!(
        discover(&mut car, &policy, &candidates, TIMING).unwrap(),
        []
    );
    assert_eq!(car.sent.len(), 2);
}

#[test]
fn a_sub_addressed_candidate_needs_a_policy_that_lists_it() {
    let candidates = behind_750(&[0x0F, 0x2A]);
    let another = Policy::read_only()
        .narrowed_to(&behind_750(&[0x0F]))
        .unwrap();
    let plain = Policy::read_only()
        .narrowed_to(&[ModuleIds {
            request: 0x750,
            reply: 0x758,
            address: None,
        }])
        .unwrap();
    for policy in [Policy::read_only(), another, plain] {
        let mut car = Car::new(|_, _| Vec::new());
        assert_eq!(
            discover(&mut car, &policy, &candidates, TIMING),
            Err(FingerprintError::Rejected(Rejection::WrongTarget))
        );
        assert_eq!(car.sent, Vec::<String>::new());
    }
}
