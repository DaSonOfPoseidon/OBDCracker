//! KWP2000 reads of one module on ISO-TP: what is sent, the bounds on the list, when a run stops,
//! and replies that are checked, never trusted.

use std::collections::VecDeque;
use std::time::Duration;

use obdcracker_core::response::{Error as ReplyError, NegativeResponse, Nrc};
use obdcracker_safety::{Approved, ModuleIds, Policy, Protocol, Rejection};
use obdcracker_transport::fingerprint::{ReadError, UdsModule};
use obdcracker_transport::read_local::{
    Kwp2000Read, LocalRead, LocalReads, LocalStop, MAX_READS, ReadLocalError, check_reads,
    read_local,
};
use obdcracker_transport::{Error, Response, Timing, Transport, hex};
use proptest::prelude::*;

use Kwp2000Read::{Dtcs, Identification, Local};

// What a module says to a request: its replies, or `None` for an adapter failure.
type Answer = Box<dyn FnMut(&[u8]) -> Option<Vec<Response>>>;

struct Car {
    answer: Answer,
    replies: VecDeque<Response>,
    sent: Vec<Approved>,
}

impl Car {
    fn new(answer: impl FnMut(&[u8]) -> Option<Vec<Response>> + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            replies: VecDeque::new(),
            sent: Vec::new(),
        }
    }

    // The engine at 0x7B0, which gives the replies of `script` to the requests in turn.
    fn saying(script: &[&[&[u8]]]) -> Self {
        let mut script: VecDeque<Vec<Response>> = script
            .iter()
            .map(|replies| replies.iter().map(|reply| from_module(reply)).collect())
            .collect();
        Self::new(move |_| Some(script.pop_front().unwrap_or_default()))
    }

    fn requests(&self) -> Vec<String> {
        self.sent
            .iter()
            .map(|request| hex(request.payload()))
            .collect()
    }
}

impl Transport for Car {
    fn send(&mut self, request: &Approved) -> Result<(), Error> {
        self.sent.push(request.clone());
        let Some(replies) = (self.answer)(request.payload()) else {
            return Err(Error::Adapter("the adapter said CAN ERROR".to_owned()));
        };
        self.replies.extend(replies);
        Ok(())
    }

    fn recv(&mut self, _timeout: Duration) -> Result<Response, Error> {
        self.replies.pop_front().ok_or(Error::Timeout)
    }
}

const TIMING: Timing = Timing {
    p2: Duration::from_millis(20),
    p2_star: Duration::from_millis(20),
    max_pending: 2,
};

fn from_module(payload: &[u8]) -> Response {
    Response::new(0x7B8, payload.to_vec())
}

fn module(address: Option<u8>) -> UdsModule {
    let (request_id, response_id) = address.map_or((0x7B0, 0x7B8), |_| (0x750, 0x758));
    UdsModule {
        name: "body".into(),
        request_id,
        response_id,
        address,
    }
}

fn policy() -> Policy {
    let ids = |request, reply, address| ModuleIds {
        request,
        reply,
        address,
    };
    Policy::read_only()
        .narrowed_to(&[
            ids(0x7B0, 0x7B8, None),
            ids(0x750, 0x758, Some(0x2A)),
            ids(0x750, 0x758, Some(0x40)),
        ])
        .unwrap()
}

fn run(car: &mut Car, reads: &[Kwp2000Read]) -> LocalReads {
    read_local(car, &policy(), &module(None), reads, TIMING).unwrap()
}

// The data or error of each read sent, in order.
fn outcomes(found: &LocalReads) -> Vec<Result<Vec<u8>, ReadError>> {
    found.reads.iter().map(|read| read.data.clone()).collect()
}

fn refusal(sid: u8, nrc: Nrc) -> ReadError {
    ReadError::Reply(ReplyError::Negative(NegativeResponse { sid, nrc }))
}

fn undecodable(error: ReplyError, reply: &[u8]) -> ReadError {
    ReadError::Undecodable {
        error,
        reply: reply.to_vec(),
    }
}

#[test]
fn each_read_is_one_kwp2000_request_in_order() {
    let mut car = Car::saying(&[
        &[&[0x5A, 0x88, 0x31, 0x32]],
        &[&[0x61, 0x01, 0xAA, 0xBB]],
        &[&[0x58, 0x01, 0x01, 0x23, 0x60]],
    ]);
    let found = run(&mut car, &[Identification(0x88), Local(0x01), Dtcs]);
    assert_eq!(car.requests(), ["1A 88", "21 01", "18 00 FF 00"]);
    for request in &car.sent {
        assert_eq!(request.protocol(), Protocol::Kwp2000);
        assert_eq!(request.target().can_id(), 0x7B0);
        assert_eq!(request.target().extended_address(), None);
        assert_eq!(request.reply_id(), Some(0x7B8));
    }
    // `1A`'s record is whole: ISO 14230-3 leaves its echo to the manufacturer.
    assert_eq!(
        outcomes(&found),
        [
            Ok(vec![0x88, 0x31, 0x32]),
            Ok(vec![0xAA, 0xBB]),
            Ok(vec![0x01, 0x01, 0x23, 0x60])
        ]
    );
    assert_eq!(
        found.reads.iter().map(|r| r.request).collect::<Vec<_>>(),
        [Identification(0x88), Local(0x01), Dtcs]
    );
    assert_eq!((found.stop.as_ref(), found.not_read.len()), (None, 0));
    assert!(found.anything_read());
    assert!(!found.out_of_step());
    assert!(found.reads.iter().all(|read| !read.out_of_step));
}

#[test]
fn a_module_behind_a_shared_id_is_asked_and_heard_by_its_address() {
    let mut car = Car::new(|_| {
        Some(vec![
            // Another module's answer on the same ID, then this one's.
            Response::new(0x758, vec![0x61, 0x01, 0xEE]).with_address(Some(0x40)),
            Response::new(0x758, vec![0x61, 0x01, 0xAA]).with_address(Some(0x2A)),
        ])
    });
    let found = read_local(
        &mut car,
        &policy(),
        &module(Some(0x2A)),
        &[Local(0x01)],
        TIMING,
    )
    .unwrap();
    assert_eq!(outcomes(&found), [Ok(vec![0xAA])]);
    assert_eq!(car.sent[0].target().can_id(), 0x750);
    assert_eq!(car.sent[0].target().extended_address(), Some(0x2A));
}

#[test]
fn replies_that_are_not_this_modules_or_this_requests_are_no_answer() {
    let other_address = Response::new(0x758, vec![0x61, 0x01, 0xAA]).with_address(Some(0x40));
    let other_id = Response::new(0x759, vec![0x61, 0x01, 0xAA]).with_address(Some(0x2A));
    // A late reply to `21 02`, a UDS-looking one, a refusal of another service and a short one.
    let late = [
        &[0x61, 0x02, 0xAA][..],
        &[0x62, 0x01, 0xAA],
        &[0x7F, 0x1A, 0x11],
        &[0x7F, 0x21],
        &[],
    ]
    .map(|payload| Response::new(0x758, payload.to_vec()).with_address(Some(0x2A)));
    for reply in late.into_iter().chain([other_address, other_id]) {
        let said = reply.clone();
        let mut car = Car::new(move |_| Some(vec![said.clone()]));
        let found = read_local(
            &mut car,
            &policy(),
            &module(Some(0x2A)),
            &[Local(0x01)],
            TIMING,
        )
        .unwrap();
        assert_eq!(outcomes(&found), [Err(ReadError::NoReply)], "{reply:?}");
        assert!(found.out_of_step());
        assert!(!found.anything_read());
    }
}

#[test]
fn a_refusal_is_named_and_the_run_goes_on() {
    let mut car = Car::saying(&[
        &[&[0x7F, 0x1A, 0x12]],
        &[&[0x7F, 0x21, 0x11]],
        &[&[0x58, 0x00]],
    ]);
    let found = run(&mut car, &[Identification(0x9B), Local(0x01), Dtcs]);
    assert_eq!(
        outcomes(&found),
        [
            Err(refusal(0x1A, Nrc::SubFunctionNotSupported)),
            Err(refusal(0x21, Nrc::ServiceNotSupported)),
            Ok(vec![0x00])
        ]
    );
    assert_eq!(found.stop, None);
    assert!(!found.out_of_step());
}

#[test]
fn response_pending_is_waited_through() {
    let mut car = Car::saying(&[&[&[0x7F, 0x1A, 0x78], &[0x5A, 0x88, 0x41]]]);
    let found = run(&mut car, &[Identification(0x88)]);
    assert_eq!(outcomes(&found), [Ok(vec![0x88, 0x41])]);
}

#[test]
fn a_module_that_only_says_busy_is_waited_for_only_so_long() {
    let pending: &[u8] = &[0x7F, 0x21, 0x78];
    let mut car = Car::saying(&[
        &[pending, pending, pending, pending],
        &[&[0x61, 0x02, 0x07]],
        &[pending],
    ]);
    let found = run(&mut car, &[Local(0x01), Local(0x02), Local(0x03)]);
    assert_eq!(
        outcomes(&found),
        [
            Err(ReadError::StillPending),
            Ok(vec![0x07]),
            Err(ReadError::StillPending)
        ]
    );
    // The echo of `21 02` says which request it answers.
    assert!(!found.reads[1].out_of_step);
    assert!(found.out_of_step());
}

#[test]
fn a_reply_too_short_for_its_format_is_kept_with_the_reason() {
    for (read, reply) in [
        (Identification(0x88), &[0x5A][..]),
        (Local(0x01), &[0x61, 0x01]),
        (Dtcs, &[0x58]),
    ] {
        let mut car = Car::saying(&[&[reply]]);
        let found = run(&mut car, &[read]);
        assert_eq!(
            outcomes(&found),
            [Err(undecodable(ReplyError::TooShort, reply))],
            "{read}"
        );
        assert!(!found.anything_read());
    }
    // `61` alone echoes no local ID, so it answers nothing.
    let mut car = Car::saying(&[&[&[0x61]]]);
    let found = run(&mut car, &[Local(0x01)]);
    assert_eq!(outcomes(&found), [Err(ReadError::NoReply)]);
}

#[test]
fn two_silent_requests_in_a_row_stop_the_run() {
    let reads = [Identification(0x88), Local(1), Local(2), Local(3), Dtcs];
    let mut car = Car::saying(&[]);
    let found = run(&mut car, &reads);
    assert_eq!(car.requests(), ["1A 88", "21 01"]);
    assert_eq!(
        outcomes(&found),
        [Err(ReadError::NoReply), Err(ReadError::NoReply)]
    );
    assert_eq!(found.stop, Some(LocalStop::Silent));
    assert_eq!(found.not_read, [Local(2), Local(3), Dtcs]);
}

#[test]
fn an_answer_of_any_kind_breaks_a_silence() {
    let reads = [Local(1), Local(2), Local(3), Local(4), Local(5), Local(6)];
    let mut car = Car::saying(&[
        &[],
        &[&[0x61, 0x02, 0x00]],
        &[],
        &[&[0x7F, 0x21, 0x31]],
        &[],
        &[&[0x7F, 0x21, 0x78]],
    ]);
    let found = run(&mut car, &reads);
    assert_eq!(car.sent.len(), 6);
    assert_eq!((found.stop, found.not_read.len()), (None, 0));
}

#[test]
fn a_silence_at_the_end_of_the_list_leaves_nothing_unread() {
    let mut car = Car::saying(&[]);
    let found = run(&mut car, &[Local(1), Local(2)]);
    assert_eq!((found.stop, found.not_read.len()), (None, 0));
    assert_eq!(car.sent.len(), 2);
}

#[test]
fn a_busy_module_is_asked_nothing_more() {
    let mut car = Car::saying(&[&[&[0x7F, 0x21, 0x21]]]);
    let found = run(&mut car, &[Local(1), Local(2), Dtcs]);
    assert_eq!(car.requests(), ["21 01"]);
    assert_eq!(
        outcomes(&found),
        [Err(refusal(0x21, Nrc::BusyRepeatRequest))]
    );
    assert_eq!(found.stop, Some(LocalStop::Busy));
    assert_eq!(found.not_read, [Local(2), Dtcs]);
}

#[test]
fn an_adapter_failure_keeps_what_was_read() {
    let mut car = Car::new(|request| {
        (request != [0x21, 0x02]).then(|| vec![from_module(&[0x61, request[1], 0x05])])
    });
    let found = run(&mut car, &[Local(1), Local(2), Local(3)]);
    assert_eq!(car.requests(), ["21 01", "21 02"]);
    assert_eq!(outcomes(&found), [Ok(vec![0x05])]);
    assert_eq!(
        found.stop,
        Some(LocalStop::Adapter(Error::Adapter(
            "the adapter said CAN ERROR".into()
        )))
    );
    assert_eq!(found.not_read, [Local(2), Local(3)]);
    assert!(found.out_of_step());
    assert!(found.anything_read());
}

// `1A` and `18` echo nothing this can rely on, and a refusal names only the service: once one of
// a service went unanswered, such a reply may be its late answer.
#[test]
fn a_reply_that_may_answer_an_earlier_request_says_so() {
    let mut car = Car::saying(&[
        &[],
        &[&[0x5A, 0x88, 0x01]],
        &[],
        // Its local ID says which request it answers.
        &[&[0x61, 0x02, 0x01]],
        &[&[0x7F, 0x21, 0x31]],
        &[&[0x61, 0x04]],
        &[&[0x7F, 0x1A, 0x31]],
        // Nothing of `18` went unanswered.
        &[&[0x58, 0x00]],
    ]);
    let found = run(
        &mut car,
        &[
            Identification(0x87),
            Identification(0x88),
            Local(1),
            Local(2),
            Local(3),
            Local(4),
            Identification(0x89),
            Dtcs,
        ],
    );
    assert_eq!(
        found
            .reads
            .iter()
            .map(|r| r.out_of_step)
            .collect::<Vec<_>>(),
        [false, true, false, false, true, false, true, false]
    );
    assert!(found.out_of_step());
}

#[test]
fn a_still_pending_request_leaves_later_replies_in_doubt() {
    let mut car = Car::saying(&[&[&[0x7F, 0x1A, 0x78]], &[&[0x5A, 0x88, 0x01]]]);
    let found = run(&mut car, &[Identification(0x87), Identification(0x88)]);
    assert_eq!(found.reads[0].data, Err(ReadError::StillPending));
    assert!(found.reads[1].out_of_step);
}

#[test]
fn a_bad_list_sends_nothing() {
    let many: Vec<Kwp2000Read> = (0..=u8::try_from(MAX_READS).unwrap()).map(Local).collect();
    assert_eq!(MAX_READS, 32);
    for (reads, error) in [
        (&[][..], ReadLocalError::NoReads),
        (&many, ReadLocalError::TooMany(33)),
        (
            &[Identification(0x88), Identification(0x88)],
            ReadLocalError::Duplicate(Identification(0x88)),
        ),
        (
            &[Local(1), Dtcs, Local(1)],
            ReadLocalError::Duplicate(Local(1)),
        ),
        (&[Dtcs, Dtcs], ReadLocalError::Duplicate(Dtcs)),
    ] {
        assert_eq!(check_reads(reads), Err(error.clone()));
        let mut car = Car::saying(&[]);
        let found = read_local(&mut car, &policy(), &module(None), reads, TIMING);
        assert_eq!(found, Err(error));
        assert_eq!(car.requests(), [""; 0]);
    }
    assert_eq!(check_reads(&many[..32]), Ok(()));
    // The same number as an option and as a local ID is two reads.
    assert_eq!(check_reads(&[Identification(1), Local(1)]), Ok(()));
}

#[test]
fn a_module_the_policy_does_not_list_is_not_asked() {
    let mut unlisted = module(None);
    unlisted.request_id = 0x7C0;
    let mut car = Car::saying(&[]);
    let found = read_local(&mut car, &policy(), &unlisted, &[Local(1)], TIMING);
    assert_eq!(found, Err(ReadLocalError::Rejected(Rejection::WrongTarget)));
    assert_eq!(car.requests(), [""; 0]);
}

#[test]
fn the_errors_say_what_was_wrong() {
    for (error, text) in [
        (ReadLocalError::NoReads, "nothing to read".to_owned()),
        (
            ReadLocalError::TooMany(33),
            "33 reads in one run is too many: at most 32".to_owned(),
        ),
        (
            ReadLocalError::Duplicate(Local(1)),
            "21 01 is asked for twice".to_owned(),
        ),
        (
            ReadLocalError::Rejected(Rejection::WrongTarget),
            format!("safety policy {}", Rejection::WrongTarget),
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn a_read_is_the_request_it_sends_and_nothing_else() {
    for read in [
        Identification(0x00),
        Identification(0xFF),
        Local(0x9B),
        Dtcs,
    ] {
        let request = read.request();
        assert_eq!(Kwp2000Read::from_request(&request), Some(read));
        assert_eq!(read.to_string(), hex(&request));
    }
    for bytes in [
        &[][..],
        &[0x1A],
        &[0x1A, 0x88, 0x01],
        &[0x21],
        &[0x21, 0x01, 0x01],
        &[0x22, 0x01],
        &[0x18, 0x00, 0xFF],
        &[0x18, 0x00, 0xFF, 0x00, 0x00],
        &[0x18, 0x01, 0xFF, 0x00],
    ] {
        assert_eq!(Kwp2000Read::from_request(bytes), None, "{bytes:02X?}");
    }
}

fn any_read() -> impl Strategy<Value = Kwp2000Read> {
    prop_oneof![
        any::<u8>().prop_map(Identification),
        any::<u8>().prop_map(Local),
        Just(Dtcs),
    ]
}

proptest! {
    // Whatever a module says, the run ends, and data comes only from a reply to that request.
    #[test]
    fn data_only_comes_from_a_positive_reply(
        read in any_read(),
        reply in prop::collection::vec(any::<u8>(), 0..12),
    ) {
        let said = reply.clone();
        let mut car = Car::new(move |_| Some(vec![from_module(&said)]));
        let found = run(&mut car, &[read]);
        let LocalRead { data, .. } = &found.reads[0];
        if let Ok(data) = data {
            let request = read.request();
            prop_assert_eq!(reply[0], request[0] + 0x40);
            prop_assert!(!data.is_empty());
            prop_assert!(reply.ends_with(data));
            let echoed = usize::from(matches!(read, Local(_)));
            prop_assert_eq!(reply.len(), 1 + echoed + data.len());
        }
    }
}
