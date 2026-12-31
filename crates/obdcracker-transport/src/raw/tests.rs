use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

use obdcracker_safety::{Policy, Protocol, Target};
use proptest::prelude::*;

use super::port::{CanPort, Filter, PortEvent, RxFrame, TxFrame};
use super::{Limits, RawCan};
use crate::{Error, Expect, LinkEvent, Response, Timing, Transport, exchange};

pub(in crate::raw) mod timing;
pub(in crate::raw) mod tp20;

type Responder = Box<dyn FnMut(&TxFrame) -> Vec<PortEvent>>;

#[derive(Default)]
struct Fake {
    inbox: VecDeque<PortEvent>,
    log: Vec<Logged>,
    responder: Option<Responder>,
    // Fail the write with this index (counting from 0), as an unconfirmed frame.
    fail_write: Option<usize>,
    // Hand this frame over for ever.
    flood: Option<RxFrame>,
    // Start the flood after the first frame is written.
    flood_after_write: Option<RxFrame>,
    // Every write must find this set: the caller has to have said it was about to send.
    announced: Option<Rc<Cell<bool>>>,
    // Reads fail, rather than time out, once the inbox is empty.
    fail_read: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum Logged {
    Filters(Vec<Filter>),
    Write(TxFrame, Instant),
}

impl std::fmt::Debug for Fake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fake")
    }
}

impl Fake {
    fn answering(responder: impl FnMut(&TxFrame) -> Vec<PortEvent> + 'static) -> Self {
        Self {
            responder: Some(Box::new(responder)),
            ..Self::default()
        }
    }

    fn written(&self) -> Vec<TxFrame> {
        self.log
            .iter()
            .filter_map(|entry| match entry {
                Logged::Write(frame, _) => Some(*frame),
                Logged::Filters(_) => None,
            })
            .collect()
    }

    fn filters(&self) -> Vec<Vec<Filter>> {
        self.log
            .iter()
            .filter_map(|entry| match entry {
                Logged::Filters(filters) => Some(filters.clone()),
                Logged::Write(..) => None,
            })
            .collect()
    }
}

impl CanPort for Fake {
    fn set_filters(&mut self, filters: &[Filter]) -> Result<(), Error> {
        self.log.push(Logged::Filters(filters.to_vec()));
        Ok(())
    }

    fn write(&mut self, frame: &TxFrame) -> Result<(), Error> {
        if let Some(announced) = &self.announced {
            assert!(announced.get(), "written before it was announced");
        }
        let index = self.written().len();
        if self.fail_write == Some(index) {
            return Err(Error::Adapter("no TX confirmation".to_owned()));
        }
        self.log.push(Logged::Write(*frame, Instant::now()));
        if let Some(flood) = self.flood_after_write.take() {
            self.flood = Some(flood);
        }
        if let Some(responder) = self.responder.as_mut() {
            self.inbox.extend(responder(frame));
        }
        Ok(())
    }

    fn read(&mut self, _timeout: Duration) -> Result<PortEvent, Error> {
        if let Some(event) = self.inbox.pop_front() {
            return Ok(event);
        }
        if self.fail_read {
            return Err(Error::Adapter("the port failed".to_owned()));
        }
        match &self.flood {
            Some(frame) => Ok(PortEvent::Frame(frame.clone())),
            None => Err(Error::Timeout),
        }
    }
}

fn rx(id: u32, extended: bool, data: &[u8]) -> RxFrame {
    RxFrame {
        id,
        extended,
        data: data.to_vec(),
        time: None,
    }
}

fn frame(id: u32, data: &[u8]) -> PortEvent {
    PortEvent::Frame(rx(id, false, data))
}

fn frame29(id: u32, data: &[u8]) -> PortEvent {
    PortEvent::Frame(rx(id, true, data))
}

fn approve(target: Target, payload: &[u8]) -> obdcracker_safety::Approved {
    Policy::read_only()
        .approve(Protocol::Uds, target, payload)
        .unwrap()
}

fn read_did(target: Target) -> obdcracker_safety::Approved {
    approve(target, &[0x22, 0xF1, 0x87])
}

// A request of `len` bytes that the read-only policy approves: `19` takes any length.
fn long_request(target: Target, len: usize) -> obdcracker_safety::Approved {
    let mut payload = vec![0x19];
    payload.extend((1..len).map(|i| u8::try_from(i % 251).unwrap()));
    approve(target, &payload)
}

fn flow_control(status: u8, block_size: u8, st_min: u8) -> Vec<u8> {
    vec![0x30 | status, block_size, st_min]
}

// The frames a module sends for `payload`, split after the first frame.
fn first_and_consecutive(payload: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let len = payload.len();
    let mut first = vec![
        0x10 | u8::try_from(len >> 8).unwrap(),
        u8::try_from(len & 0xFF).unwrap(),
    ];
    first.extend(&payload[..6]);
    let consecutive = payload[6..]
        .chunks(7)
        .enumerate()
        .map(|(i, chunk)| {
            let mut data = vec![0x20 | u8::try_from((i + 1) & 0x0F).unwrap()];
            data.extend(chunk);
            data.resize(8, 0);
            data
        })
        .collect();
    (first, consecutive)
}

// An ECU that hears requests on `request_ids`, answers on `response_id`, and wants its flow
// control on `physical`.
struct Ecu {
    response_id: u32,
    extended: bool,
    request_ids: Vec<u32>,
    physical: u32,
    reply: Vec<u8>,
}

impl Ecu {
    fn obd(request: u32, reply: &[u8]) -> Self {
        Self {
            response_id: request + 8,
            extended: false,
            request_ids: vec![0x7DF, request],
            physical: request,
            reply: reply.to_vec(),
        }
    }

    fn answer(&self, sent: &TxFrame) -> Vec<PortEvent> {
        let out = |id, extended, data: &[u8]| PortEvent::Frame(rx(id, extended, data));
        if sent.id == self.physical && sent.extended == self.extended && sent.data[0] == 0x30 {
            return first_and_consecutive(&self.reply)
                .1
                .iter()
                .map(|data| out(self.response_id, self.extended, data))
                .collect();
        }
        if !self.request_ids.contains(&sent.id) || sent.data[0] >> 4 != 0 {
            return Vec::new();
        }
        if self.reply.len() <= 7 {
            let mut data = vec![u8::try_from(self.reply.len()).unwrap()];
            data.extend(&self.reply);
            return vec![out(self.response_id, self.extended, &data)];
        }
        vec![out(
            self.response_id,
            self.extended,
            &first_and_consecutive(&self.reply).0,
        )]
    }
}

fn ecus(list: Vec<Ecu>) -> Fake {
    Fake::answering(move |sent| list.iter().flat_map(|ecu| ecu.answer(sent)).collect())
}

fn raw(fake: Fake) -> RawCan<Fake> {
    RawCan::new(fake).with_limits(Limits {
        flow_control: Duration::from_millis(60),
        max_waits: 3,
    })
}

const SHORT: Duration = Duration::from_millis(20);

fn payload_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

// Frames a module sends to answer a long request: flow control that lets everything through.
fn module_flow_control(reply: u32, st_min: u8) -> Fake {
    Fake::answering(move |sent| {
        if sent.data[0] >> 4 == 1 {
            vec![frame(reply, &flow_control(0, 0, st_min))]
        } else {
            Vec::new()
        }
    })
}

// ---- #42 requirement 1: DLC 8

#[test]
fn every_frame_written_has_eight_bytes_padded() {
    let mut can = raw(module_flow_control(0x7E8, 0));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap();
    let written = can.port.written();
    assert_eq!(
        written[0].data,
        [3, 0x22, 0xF1, 0x87, 0xAA, 0xAA, 0xAA, 0xAA]
    );
    // first frame, three consecutive frames, the last one short
    assert_eq!(written.len(), 1 + 1 + 3);
    assert_eq!(
        written[4].data,
        [0x23, 20, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]
    );
}

#[test]
fn flow_control_written_is_padded_to_eight_bytes() {
    let ecu = Ecu::obd(0x7E0, &payload_of(20));
    let mut can = raw(ecus(vec![ecu]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.recv(SHORT).unwrap();
    let written = can.port.written();
    assert_eq!(written[1].id, 0x7E0);
    assert_eq!(written[1].data, [0x30, 0, 0, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]);
}

// ---- #42 requirement 2: one frame in flight, in order

#[test]
fn consecutive_frames_go_out_in_order_with_wrapping_sequence_numbers() {
    let mut can = raw(module_flow_control(0x7E8, 0));
    can.send(&long_request(Target::Physical(0x7E0), 200))
        .unwrap();
    let written = can.port.written();
    let sequence: Vec<u8> = written[1..].iter().map(|f| f.data[0]).collect();
    let expected: Vec<u8> = (1..)
        .take(sequence.len())
        .map(|n| 0x20 | (n & 0x0F))
        .collect();
    assert_eq!(sequence, expected);
    assert!(written[1..].len() > 16, "must wrap past sequence number 15");
}

#[test]
fn an_unconfirmed_frame_stops_the_transfer() {
    for failing in [0, 1, 3] {
        let mut fake = module_flow_control(0x7E8, 0);
        fake.fail_write = Some(failing);
        let mut can = raw(fake);
        let result = can.send(&long_request(Target::Physical(0x7E0), 100));
        assert_eq!(result, Err(Error::Adapter("no TX confirmation".to_owned())));
        assert_eq!(can.port.written().len(), failing);
    }
}

#[test]
fn a_failed_send_leaves_no_window_to_take_replies() {
    let mut fake = module_flow_control(0x7E8, 0);
    fake.fail_write = Some(2);
    let mut can = raw(fake);
    can.send(&long_request(Target::Physical(0x7E0), 100))
        .unwrap_err();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

// ---- #42 requirement 3: filters and overrun

#[test]
fn filters_come_from_the_approved_target_and_are_set_before_any_frame() {
    let cases = [
        (
            read_did(Target::Physical(0x7E0)),
            Filter {
                id: 0x7E8,
                mask: 0x7FF,
                extended: false,
            },
        ),
        (
            approve(Target::ObdFunctional, &[0x01, 0x00]),
            Filter {
                id: 0x7E8,
                mask: 0x7F8,
                extended: false,
            },
        ),
        (
            read_did(Target::Physical29(0x18DA_10F1)),
            Filter {
                id: 0x18DA_F110,
                mask: 0x1FFF_FFFF,
                extended: true,
            },
        ),
        (
            read_did(Target::Physical(0x710)),
            Filter {
                id: 0x700,
                mask: 0x700,
                extended: false,
            },
        ),
    ];
    for (request, filter) in cases {
        let mut can = raw(Fake::default());
        can.send(&request).unwrap();
        assert_eq!(can.port.filters(), vec![vec![filter]]);
        assert!(matches!(can.port.log[0], Logged::Filters(_)));
    }
}

#[test]
fn filters_are_set_again_only_when_they_change() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.send(&read_did(Target::Physical(0x7E1))).unwrap();
    assert_eq!(can.port.filters().len(), 2);
}

#[test]
fn a_receive_overrun_is_an_adapter_error_and_drops_the_partial_reply() {
    let ecu = Ecu::obd(0x7E0, &payload_of(20));
    let mut can = raw(ecus(vec![ecu]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port.inbox.push_back(PortEvent::Overrun);
    match can.recv(SHORT) {
        Err(Error::Adapter(message)) => assert!(message.contains("overrun"), "{message}"),
        other => panic!("{other:?}"),
    }
    // Not latched: the bus is fine, only that reply is lost.
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
}

// ---- #42 requirement 4: bus state

#[test]
fn bus_off_error_passive_and_error_frames_are_errors_and_latch() {
    for event in [
        PortEvent::BusOff,
        PortEvent::ErrorPassive,
        PortEvent::ErrorFrame,
    ] {
        let mut can = raw(Fake::default());
        can.send(&read_did(Target::Physical(0x7E0))).unwrap();
        let written = can.port.written().len();
        can.port.inbox.push_back(event.clone());
        let error = can.recv(SHORT).unwrap_err();
        assert!(matches!(error, Error::Adapter(_)), "{event:?}");
        assert_eq!(
            can.send(&read_did(Target::Physical(0x7E0))),
            Err(error.clone())
        );
        assert_eq!(can.recv(SHORT), Err(error));
        assert_eq!(can.port.written().len(), written, "{event:?}");
    }
}

#[test]
fn a_bus_fault_while_waiting_for_flow_control_latches_and_sends_no_more() {
    let fake = Fake::answering(|sent| {
        if sent.data[0] >> 4 == 1 {
            vec![PortEvent::BusOff]
        } else {
            Vec::new()
        }
    });
    let mut can = raw(fake);
    let request = long_request(Target::Physical(0x7E0), 21);
    can.send(&request).unwrap_err();
    assert_eq!(can.port.written().len(), 1);
    can.send(&request).unwrap_err();
    assert_eq!(can.port.written().len(), 1);
}

#[test]
fn a_bus_fault_stops_flow_control_a_reply_needed() {
    let mut can = raw(ecus(vec![Ecu::obd(0x7E0, &payload_of(20))]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let first = can.port.inbox.pop_front().unwrap();
    can.port.inbox.push_front(PortEvent::ErrorFrame);
    can.port.inbox.push_back(first);
    can.recv(SHORT).unwrap_err();
    assert_eq!(can.port.written().len(), 1);
}

// ---- #42 requirement 7: flow control goes to the responder's physical ID

#[test]
fn flow_control_after_a_broadcast_goes_to_the_responders_physical_id() {
    let list = vec![Ecu::obd(0x7E1, &payload_of(20))];
    let mut can = raw(ecus(list));
    can.send(&approve(Target::ObdFunctional, &[0x09, 0x02]))
        .unwrap();
    let reply = can.recv(SHORT).unwrap();
    assert_eq!((reply.source, reply.payload), (0x7E9, payload_of(20)));
    let flow: Vec<u32> = can
        .port
        .written()
        .iter()
        .filter(|f| f.data[0] == 0x30)
        .map(|f| f.id)
        .collect();
    assert_eq!(flow, vec![0x7E1]);
}

#[test]
fn two_responders_to_a_broadcast_each_get_their_own_flow_control() {
    let list = vec![
        Ecu::obd(0x7E0, &payload_of(20)),
        Ecu::obd(0x7E1, &payload_of(30)),
    ];
    let mut can = raw(ecus(list));
    can.send(&approve(Target::ObdFunctional, &[0x09, 0x02]))
        .unwrap();
    let mut replies = [can.recv(SHORT).unwrap(), can.recv(SHORT).unwrap()];
    replies.sort_by_key(|r| r.source);
    assert_eq!(replies[0].payload, payload_of(20));
    assert_eq!(replies[1].payload, payload_of(30));
    let mut flow: Vec<u32> = can
        .port
        .written()
        .iter()
        .filter(|f| f.data[0] == 0x30)
        .map(|f| f.id)
        .collect();
    flow.sort_unstable();
    assert_eq!(flow, vec![0x7E0, 0x7E1]);
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

// ---- the echo check stays the caller's

#[test]
fn exchange_drops_a_stray_single_frame_that_does_not_echo_the_request() {
    // A physical request with no known reply ID takes a single frame from any 0x7xx source.
    let fake = Fake::answering(|sent| {
        if sent.data[0] >> 4 == 0 {
            vec![
                frame(0x7F3, &[4, 0x62, 0xF1, 0x90, 0x41]),
                frame(0x7F3, &[4, 0x62, 0xF1, 0x87, 0x42]),
            ]
        } else {
            Vec::new()
        }
    });
    let mut can = raw(fake);
    let replies = exchange(
        &mut can,
        &read_did(Target::Physical(0x710)),
        Expect::Module(0x7F3),
        Timing::default(),
    )
    .unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].payload, vec![0x62, 0xF1, 0x87, 0x42]);
}

// ---- recv, flow control logging and bus time

#[test]
fn before_send_sees_each_flow_control_before_the_port_does() {
    let mut can = raw(ecus(vec![Ecu::obd(0x7E0, &payload_of(20))]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let before = can.port.written().len();
    let announced = Rc::new(Cell::new(false));
    can.port.announced = Some(Rc::clone(&announced));
    let mut seen = Vec::new();
    can.recv_logged(SHORT, &mut |token| {
        seen.push((token.destination_id(), token.data().to_vec()));
        announced.set(true);
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, vec![(0x7E0, vec![0x30, 0, 0])]);
    assert_eq!(can.port.written().len(), before + 1);
}

#[test]
fn a_refused_before_send_writes_nothing_and_returns_its_error() {
    let mut can = raw(ecus(vec![Ecu::obd(0x7E0, &payload_of(20))]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let before = can.port.written().len();
    let refusal = Error::Adapter("audit log full".to_owned());
    let result = can.recv_logged(SHORT, &mut |_| Err(refusal.clone()));
    assert_eq!(result, Err(refusal));
    assert_eq!(can.port.written().len(), before);
}

#[test]
fn the_reply_carries_the_bus_time_of_its_last_frame() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let earlier = Instant::now();
    let last = earlier + Duration::from_millis(3);
    let (first, rest) = first_and_consecutive(&payload_of(20));
    let mut frames = vec![first];
    frames.extend(rest);
    for (i, data) in frames.iter().enumerate() {
        let mut frame = rx(0x7E8, false, data);
        frame.time = Some(if i + 1 == frames.len() { last } else { earlier });
        can.port.inbox.push_back(PortEvent::Frame(frame));
    }
    assert_eq!(can.recv(SHORT).unwrap().bus_time, Some(last));
}

#[test]
fn a_reply_with_no_port_time_has_no_bus_time() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    assert_eq!(can.recv(SHORT).unwrap().bus_time, None);
}

// ---- edge cases

#[test]
fn no_flow_control_ends_the_send_without_more_frames() {
    let mut can = raw(Fake::default());
    let result = can.send(&long_request(Target::Physical(0x7E0), 21));
    assert!(matches!(result, Err(Error::Adapter(m)) if m.contains("no flow control")));
    assert_eq!(can.port.written().len(), 1);
}

#[test]
fn too_many_wait_flow_controls_end_the_send() {
    let mut fake = Fake::answering(|sent| {
        if sent.data[0] >> 4 == 1 {
            (0..10)
                .map(|_| frame(0x7E8, &flow_control(1, 0, 0)))
                .collect()
        } else {
            Vec::new()
        }
    });
    fake.fail_write = None;
    let mut can = raw(fake);
    let result = can.send(&long_request(Target::Physical(0x7E0), 21));
    assert!(matches!(result, Err(Error::Adapter(m)) if m.contains("kept asking to wait")));
    assert_eq!(can.port.written().len(), 1);
}

#[test]
fn a_few_wait_flow_controls_are_waited_through() {
    let mut can = raw(Fake::answering(|sent| {
        if sent.data[0] >> 4 == 1 {
            vec![
                frame(0x7E8, &flow_control(1, 0, 0)),
                frame(0x7E8, &flow_control(1, 0, 0)),
                frame(0x7E8, &flow_control(0, 0, 0)),
            ]
        } else {
            Vec::new()
        }
    }));
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap();
    assert_eq!(can.port.written().len(), 4);
}

#[test]
fn an_overflow_flow_control_aborts_the_send() {
    let mut can = raw(Fake::answering(|sent| {
        if sent.data[0] >> 4 == 1 {
            vec![frame(0x7E8, &flow_control(2, 0, 0))]
        } else {
            Vec::new()
        }
    }));
    let result = can.send(&long_request(Target::Physical(0x7E0), 100));
    assert!(matches!(result, Err(Error::Adapter(m)) if m.contains("too long")));
    assert_eq!(can.port.written().len(), 1);
}

#[test]
fn a_block_size_makes_the_sender_wait_for_the_next_flow_control() {
    let mut can = raw(Fake::answering(|sent| {
        let (kind, low) = (sent.data[0] >> 4, sent.data[0] & 0x0F);
        if kind == 1 || (kind == 2 && low % 2 == 0) {
            vec![frame(0x7E8, &flow_control(0, 2, 0))]
        } else {
            Vec::new()
        }
    }));
    // First frame, then 6 consecutive frames in blocks of 2.
    can.send(&long_request(Target::Physical(0x7E0), 48))
        .unwrap();
    assert_eq!(can.port.written().len(), 7);
    // Without the second and third flow control, the sender would have stopped after frame 3.
    let mut stuck = raw(Fake::answering(|sent| {
        if sent.data[0] >> 4 == 1 {
            vec![frame(0x7E8, &flow_control(0, 2, 0))]
        } else {
            Vec::new()
        }
    }));
    assert!(
        stuck
            .send(&long_request(Target::Physical(0x7E0), 48))
            .is_err()
    );
    assert_eq!(stuck.port.written().len(), 3);
}

#[test]
fn frames_from_an_unexpected_id_are_ignored() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E9, &[3, 0x62, 0xF1, 0x87]));
    can.port
        .inbox
        .push_back(frame(0x123, &[3, 0x62, 0xF1, 0x87]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    let reply = can.recv(SHORT).unwrap();
    assert_eq!(reply.source, 0x7E8);
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn a_frame_of_the_other_id_width_is_ignored() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame29(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    can.send(&read_did(Target::Physical29(0x18DA_10F1)))
        .unwrap();
    can.port
        .inbox
        .push_back(frame(0x18DA_F110 & 0x7FF, &[3, 0x62, 0xF1, 0x87]));
    can.port
        .inbox
        .push_back(frame29(0x18DA_F110, &[3, 0x62, 0xF1, 0x87]));
    assert_eq!(can.recv(SHORT).unwrap().source, 0x18DA_F110);
}

#[test]
fn a_29_bit_transfer_uses_29_bit_ids_both_ways() {
    let ecu = Ecu {
        response_id: 0x18DA_F110,
        extended: true,
        request_ids: vec![0x18DA_10F1],
        physical: 0x18DA_10F1,
        reply: payload_of(20),
    };
    let mut can = raw(ecus(vec![ecu]));
    can.send(&read_did(Target::Physical29(0x18DA_10F1)))
        .unwrap();
    assert_eq!(can.recv(SHORT).unwrap().payload, payload_of(20));
    for written in can.port.written() {
        assert_eq!((written.id, written.extended), (0x18DA_10F1, true));
    }
}

#[test]
fn a_wrong_sequence_number_drops_the_reply_and_is_noted() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x23, 6, 7, 8, 9, 10, 11, 12]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x22, 13, 14, 15, 16, 17, 18, 19]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    let events = can.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LinkEvent::Status { line, .. } if line.contains("7E8"))),
        "{events:?}"
    );
}

#[test]
fn an_empty_single_frame_is_not_a_reply() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0, 0, 0, 0, 0, 0, 0, 0]));
    can.port.inbox.push_back(frame(0x7E8, &[]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn the_longest_short_request_and_one_byte_more_both_go_out() {
    // 4095 bytes use the 12-bit length; 4096 the 32-bit escape. `0x19` takes any length.
    for len in [4095, 4096] {
        let mut can = raw(module_flow_control(0x7E8, 0));
        let mut payload = vec![0x19];
        payload.extend(payload_of(len - 1));
        can.send(&approve(Target::Physical(0x7E0), &payload))
            .unwrap();
        let written = can.port.written();
        let mut sent: Vec<u8> = Vec::new();
        let (first_bytes, header) = if len == 4095 { (6, 2) } else { (2, 6) };
        sent.extend(&written[0].data[header..header + first_bytes]);
        for frame in &written[1..] {
            sent.extend(&frame.data[1..]);
        }
        sent.truncate(len);
        assert_eq!(sent, payload, "{len}");
    }
}

#[test]
fn a_reply_of_4095_bytes_is_taken() {
    let mut can = raw(ecus(vec![Ecu::obd(0x7E0, &payload_of(4095))]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    assert_eq!(
        can.recv(Duration::from_secs(1)).unwrap().payload.len(),
        4095
    );
}

#[test]
fn a_reply_longer_than_4095_bytes_gets_no_flow_control() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    // 4096 bytes announced with the 32-bit length escape.
    can.port.inbox.push_back(frame(
        0x7E8,
        &[0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x62, 0x00],
    ));
    let written = can.port.written().len();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    assert_eq!(can.port.written().len(), written);
}

#[test]
fn a_multi_frame_reply_with_no_known_reply_id_gets_no_flow_control_and_is_noted() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x710))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x718, &[0x10, 20, 0x62, 0xF1, 0x87, 1, 2, 3]));
    let written = can.port.written().len();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    assert_eq!(can.port.written().len(), written);
    let events = can.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LinkEvent::Status { line, .. }
            if line.contains("718") && line.contains("reply ID"))),
        "{events:?}"
    );
}

#[test]
fn a_stray_first_frame_does_not_turn_the_final_timeout_into_an_error() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x710))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x718, &[0x10, 20, 0x62, 0xF1, 0x90, 1, 2, 3]));
    can.port
        .inbox
        .push_back(frame(0x718, &[4, 0x62, 0xF1, 0x87, 0x42]));
    assert_eq!(
        can.recv(SHORT).unwrap().payload,
        vec![0x62, 0xF1, 0x87, 0x42]
    );
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn a_multi_frame_request_with_no_known_reply_id_is_refused_before_any_frame() {
    let mut can = raw(Fake::default());
    let result = can.send(&long_request(Target::Physical(0x710), 21));
    assert!(matches!(result, Err(Error::Adapter(_))));
    assert_eq!(can.port.log.len(), 0);
}

#[test]
fn stale_frames_from_the_last_request_are_not_taken_as_the_next_reply() {
    let mut can = raw(Fake::default());
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x90]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    let events = can.take_events();
    assert!(matches!(&events[..], [LinkEvent::Unread { line, .. }] if line.contains("62 F1 90")));
}

#[test]
fn a_bus_fault_among_stale_frames_latches_before_any_frame_is_sent() {
    let mut can = raw(Fake::default());
    can.port.inbox.push_back(PortEvent::BusOff);
    can.send(&read_did(Target::Physical(0x7E0))).unwrap_err();
    assert_eq!(can.port.written().len(), 0);
}

#[test]
fn a_flood_of_foreign_frames_cannot_hold_recv_past_its_timeout() {
    let mut can = raw(Fake {
        flood_after_write: Some(rx(0x123, false, &[1, 2, 3])),
        ..Fake::default()
    });
    let start = Instant::now();
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_flood_while_waiting_for_flow_control_cannot_hold_send_past_its_limit() {
    let mut can = raw(Fake {
        flood_after_write: Some(rx(0x123, false, &[1, 2, 3])),
        ..Fake::default()
    });
    let start = Instant::now();
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_zero_timeout_polls_once() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    assert!(can.recv(Duration::ZERO).is_ok());
    assert_eq!(can.recv(Duration::ZERO), Err(Error::Timeout));
}

#[test]
fn events_kept_between_calls_are_bounded() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    for _ in 0..200 {
        can.port
            .inbox
            .push_back(frame(0x7E8, &[0x21, 1, 2, 3, 4, 5, 6, 7]));
    }
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    let events = can.take_events();
    assert!(events.len() <= 65, "{}", events.len());
    assert!(matches!(events.last(), Some(LinkEvent::Lost(n)) if *n > 0));
}

proptest! {
    // Whatever arrives, recv ends, never panics, and writes only flow control to the module that
    // sent the first frame.
    #[test]
    fn any_received_frames_are_handled(
        frames in proptest::collection::vec(
            (prop_oneof![Just(0x7E8u32), Just(0x7E9), Just(0x123), Just(0x18DA_F110)], any::<bool>(),
             proptest::collection::vec(any::<u8>(), 0..=10)),
            0..40,
        ),
        broadcast in any::<bool>(),
    ) {
        let mut can = raw(Fake::default());
        let target = if broadcast { Target::ObdFunctional } else { Target::Physical(0x7E0) };
        let request = if broadcast { approve(target, &[0x09, 0x02]) } else { read_did(target) };
        can.send(&request).unwrap();
        let before = can.port.written().len();
        for (id, extended, data) in frames {
            can.port.inbox.push_back(PortEvent::Frame(rx(id, extended, &data)));
        }
        while !can.port.inbox.is_empty() {
            let _ = can.recv(Duration::ZERO);
        }
        for written in &can.port.written()[before..] {
            prop_assert_eq!(written.data, [0x30, 0, 0, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]);
            prop_assert!(!written.extended);
            prop_assert!(written.id == 0x7E0 || (broadcast && written.id == 0x7E1));
        }
        prop_assert_eq!(can.port.inbox.len(), 0);
    }
}

fn answers_early_then_allows() -> Fake {
    Fake::answering(|sent| {
        if sent.data[0] >> 4 == 1 {
            vec![
                frame(0x7E8, &[3, 0x7F, 0x19, 0x31]),
                frame(0x7E8, &flow_control(0, 0, 0)),
            ]
        } else {
            Vec::new()
        }
    })
}

#[test]
fn a_module_answering_during_the_request_is_heard() {
    let mut can = raw(answers_early_then_allows());
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap();
    assert_eq!(can.recv(SHORT).unwrap().payload, vec![0x7F, 0x19, 0x31]);
}

#[test]
fn a_reply_from_the_last_request_is_not_the_next_ones() {
    let mut can = raw(answers_early_then_allows());
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap();
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn a_drain_that_hits_its_limit_fails_the_send_instead_of_trusting_the_queue() {
    let mut can = raw(Fake::default());
    for _ in 0..256 {
        can.port.inbox.push_back(frame(0x123, &[1, 2, 3]));
    }
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    let result = can.send(&read_did(Target::Physical(0x7E0)));
    assert!(matches!(result, Err(Error::Adapter(m)) if m.contains("stale")));
    assert_eq!(can.port.log.len(), 0);
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn a_queue_of_exactly_the_limit_is_drained() {
    let mut can = raw(Fake::default());
    for _ in 0..255 {
        can.port.inbox.push_back(frame(0x123, &[1, 2, 3]));
    }
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn a_failed_send_leaves_no_early_answer_to_consume() {
    // The module answers early, then never sends flow control.
    let mut can = raw(Fake::answering(|sent| {
        if sent.data[0] >> 4 == 1 {
            vec![frame(0x7E8, &[3, 0x7F, 0x19, 0x31])]
        } else {
            Vec::new()
        }
    }));
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap_err();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    let events = can.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LinkEvent::Unread { line, .. } if line.contains("7F 19 31"))),
        "{events:?}"
    );
}

#[test]
fn an_unfinished_reply_is_reported_when_settled() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x21, 6, 7, 8, 9, 10, 11, 12]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    can.settle().unwrap();
    let lines: Vec<String> = can
        .take_events()
        .into_iter()
        .filter_map(|e| match e {
            LinkEvent::Unread { line, .. } => Some(line),
            _ => None,
        })
        .collect();
    assert_eq!(
        lines,
        vec!["7E8 10 14 00 01 02 03 04 05", "7E8 21 06 07 08 09 0A 0B 0C"]
    );
    // Reported once.
    can.settle().unwrap();
    assert_eq!(can.take_events().len(), 0);
}

#[test]
fn an_unfinished_reply_is_reported_when_the_next_request_starts() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let events = can.take_events();
    assert!(
        events.iter().any(
            |e| matches!(e, LinkEvent::Unread { line, .. } if line == "7E8 10 14 00 01 02 03 04 05")
        ),
        "{events:?}"
    );
}

#[test]
fn a_finished_reply_is_not_reported_as_unread() {
    let mut can = raw(ecus(vec![Ecu::obd(0x7E0, &payload_of(20))]));
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.recv(SHORT).unwrap();
    can.settle().unwrap();
    assert_eq!(can.take_events().len(), 0);
}

#[test]
fn a_reply_nobody_took_is_reported_when_settled() {
    let mut can = raw(answers_early_then_allows());
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap();
    can.settle().unwrap();
    let events = can.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LinkEvent::Unread { line, .. } if line.contains("7F 19 31"))),
        "{events:?}"
    );
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn unfinished_frames_kept_for_the_log_are_bounded() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 0xFF, 0, 1, 2, 3, 4, 5]));
    for i in 0..300u32 {
        can.port.inbox.push_back(frame(
            0x7E8,
            &[
                0x20 | (u8::try_from(i % 15).unwrap() + 1),
                1,
                2,
                3,
                4,
                5,
                6,
                7,
            ],
        ));
    }
    assert_eq!(can.recv(Duration::from_millis(50)), Err(Error::Timeout));
    can.settle().unwrap();
    let events = can.take_events();
    assert!(events.len() <= 65, "{}", events.len());
    assert!(matches!(events.last(), Some(LinkEvent::Lost(n)) if *n > 0));
}

#[test]
fn a_bus_fault_past_the_stale_limit_still_latches() {
    let mut can = raw(Fake::default());
    for _ in 0..256 {
        can.port.inbox.push_back(frame(0x123, &[1, 2, 3]));
    }
    can.port.inbox.push_back(PortEvent::BusOff);
    let request = read_did(Target::Physical(0x7E0));
    let Error::Adapter(first) = can.send(&request).unwrap_err() else {
        panic!("not an adapter error");
    };
    assert!(first.contains("bus-off"), "{first}");
    let Error::Adapter(second) = can.send(&request).unwrap_err() else {
        panic!("not an adapter error");
    };
    assert_eq!(first, second);
    assert_eq!(can.port.log.len(), 0);
}

#[test]
fn a_single_frame_after_a_first_frame_keeps_the_abandoned_bytes_for_the_log() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    assert_eq!(can.recv(SHORT).unwrap().payload, vec![0x62, 0xF1, 0x87]);
    let events = can.take_events();
    assert!(
        events.iter().any(
            |e| matches!(e, LinkEvent::Unread { line, .. } if line == "7E8 10 14 00 01 02 03 04 05")
        ),
        "{events:?}"
    );
}

#[test]
fn a_failed_flow_control_write_ends_the_transfer() {
    // The request is write 0; the flow control is write 1.
    let mut can = raw(Fake {
        fail_write: Some(1),
        ..Fake::default()
    });
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let (first, rest) = first_and_consecutive(&payload_of(20));
    can.port.inbox.push_back(frame(0x7E8, &first));
    can.recv(SHORT).unwrap_err();
    // The module got the flow control after all and sends the rest.
    for data in rest {
        can.port.inbox.push_back(frame(0x7E8, &data));
    }
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn a_refused_before_send_ends_the_transfer() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let (first, rest) = first_and_consecutive(&payload_of(20));
    can.port.inbox.push_back(frame(0x7E8, &first));
    can.recv_logged(SHORT, &mut |_| Err(Error::Adapter("log full".to_owned())))
        .unwrap_err();
    for data in rest {
        can.port.inbox.push_back(frame(0x7E8, &data));
    }
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

fn unread_lines(can: &mut RawCan<Fake>) -> Vec<String> {
    can.take_events()
        .into_iter()
        .filter_map(|e| match e {
            LinkEvent::Unread { line, .. } => Some(line),
            _ => None,
        })
        .collect()
}

#[test]
fn a_bad_transfer_then_a_single_frame_keeps_every_abandoned_frame_for_the_log() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    // The wrong sequence number ends the transfer.
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x23, 6, 7, 8, 9, 10, 11, 12]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    assert_eq!(can.recv(SHORT).unwrap().payload, vec![0x62, 0xF1, 0x87]);
    can.settle().unwrap();
    assert_eq!(
        unread_lines(&mut can),
        vec!["7E8 10 14 00 01 02 03 04 05", "7E8 23 06 07 08 09 0A 0B 0C"]
    );
}

#[test]
fn an_empty_frame_ends_the_transfer_and_is_kept_for_the_log() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    can.port.inbox.push_back(frame(0x7E8, &[]));
    // The receiver is idle now, so the rest of the transfer can't complete it.
    for data in first_and_consecutive(&payload_of(20)).1 {
        can.port.inbox.push_back(frame(0x7E8, &data));
    }
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    can.settle().unwrap();
    let lines = unread_lines(&mut can);
    assert_eq!(lines[0], "7E8 10 14 00 01 02 03 04 05");
    assert_eq!(lines[1], "7E8 ");
}

#[test]
fn a_restarted_transfer_reports_only_the_one_it_abandoned() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    let (first, rest) = first_and_consecutive(&payload_of(20));
    can.port.inbox.push_back(frame(0x7E8, &first));
    for data in rest {
        can.port.inbox.push_back(frame(0x7E8, &data));
    }
    assert_eq!(can.recv(SHORT).unwrap().payload, payload_of(20));
    can.settle().unwrap();
    assert_eq!(unread_lines(&mut can), vec!["7E8 10 14 00 01 02 03 04 05"]);
}

#[test]
fn a_failing_port_ends_the_transfer() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    let (first, rest) = first_and_consecutive(&payload_of(20));
    can.port.inbox.push_back(frame(0x7E8, &first));
    can.port.fail_read = true;
    assert!(matches!(can.recv(SHORT), Err(Error::Adapter(_))));
    // Frames may have been lost meanwhile, so what follows isn't the transfer.
    can.port.fail_read = false;
    for data in rest {
        can.port.inbox.push_back(frame(0x7E8, &data));
    }
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
}

#[test]
fn a_bad_consecutive_frame_reports_the_transfer_it_ends_right_away() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    // The wrong sequence number ends the transfer.
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x23, 6, 7, 8, 9, 10, 11, 12]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    // No later request and no settle: the log must have it now.
    assert_eq!(
        unread_lines(&mut can),
        vec!["7E8 10 14 00 01 02 03 04 05", "7E8 23 06 07 08 09 0A 0B 0C"]
    );
    can.settle().unwrap();
    assert_eq!(unread_lines(&mut can), Vec::<String>::new());
}

#[test]
fn a_bad_frame_leaves_another_sources_kept_frames_alone() {
    let mut can = raw(Fake::default());
    can.send(&approve(Target::ObdFunctional, &[0x01, 0x00]))
        .unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E9, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x10, 20, 0, 1, 2, 3, 4, 5]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x23, 6, 7, 8, 9, 10, 11, 12]));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    assert_eq!(
        unread_lines(&mut can),
        vec!["7E8 10 14 00 01 02 03 04 05", "7E8 23 06 07 08 09 0A 0B 0C"]
    );
    can.settle().unwrap();
    assert_eq!(unread_lines(&mut can), vec!["7E9 10 14 00 01 02 03 04 05"]);
}

#[test]
fn a_stray_consecutive_frame_then_a_single_frame_keeps_the_stray_for_the_log() {
    let mut can = raw(Fake::default());
    can.send(&read_did(Target::Physical(0x7E0))).unwrap();
    can.port
        .inbox
        .push_back(frame(0x7E8, &[0x21, 6, 7, 8, 9, 10, 11, 12]));
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    assert_eq!(can.recv(SHORT).unwrap().payload, vec![0x62, 0xF1, 0x87]);
    can.settle().unwrap();
    assert_eq!(unread_lines(&mut can), vec!["7E8 21 06 07 08 09 0A 0B 0C"]);
}

#[test]
fn every_stale_frame_is_accounted_for_when_the_drain_fails() {
    let mut can = raw(Fake::default());
    for _ in 0..257 {
        can.port.inbox.push_back(frame(0x123, &[1, 2, 3]));
    }
    let result = can.send(&read_did(Target::Physical(0x7E0)));
    assert!(matches!(result, Err(Error::Adapter(m)) if m.contains("stale")));
    let events = can.take_events();
    let unread = events
        .iter()
        .filter(|e| matches!(e, LinkEvent::Unread { .. }))
        .count();
    let lost = events
        .iter()
        .map(|e| match e {
            LinkEvent::Lost(n) => *n,
            _ => 0,
        })
        .sum::<usize>();
    assert_eq!(unread + lost, 257);
    // The frame past the limit is recorded before the send fails, so it leaves the queue as well.
    assert_eq!(can.port.inbox.len(), 0);
}

#[test]
fn a_leftover_reply_past_the_limit_cannot_answer_the_next_request() {
    let mut can = raw(Fake::default());
    for _ in 0..300 {
        can.port.inbox.push_back(frame(0x123, &[1, 2, 3]));
    }
    can.port
        .inbox
        .push_back(frame(0x7E8, &[3, 0x62, 0xF1, 0x87]));
    let request = read_did(Target::Physical(0x7E0));
    assert!(can.send(&request).is_err());
    assert_eq!(can.port.log.len(), 0);
    can.take_events();
    // The retry drains the rest, the late reply included, instead of returning it.
    can.send(&request).unwrap();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    assert!(
        unread_lines(&mut can)
            .iter()
            .any(|line| line == "7E8 03 62 F1 87"),
    );
}

// ---- #112: modules behind one CAN ID, told apart by the extended address

// A request to the module at `address` behind 0x750, which the policy knows along with 0x0F,
// 0x2A and 0x40, all answering on 0x758.
fn behind_750(address: u8, payload: &[u8]) -> obdcracker_safety::Approved {
    let modules = [0x0F, 0x2A, 0x40].map(|address| obdcracker_safety::ModuleIds {
        request: 0x750,
        reply: 0x758,
        address: Some(address),
    });
    Policy::read_only()
        .narrowed_to(&modules)
        .unwrap()
        .approve(
            Protocol::Uds,
            Target::physical_extended(0x750, address),
            payload,
        )
        .unwrap()
}

// The frames the module at `address` sends for `payload`: a single frame, or a first frame and
// its consecutive frames.
fn sub_frames(address: u8, payload: &[u8]) -> Vec<Vec<u8>> {
    let len = payload.len();
    if len <= 6 {
        let mut single = vec![address, u8::try_from(len).unwrap()];
        single.extend(payload);
        return vec![single];
    }
    let mut first = vec![
        address,
        0x10 | u8::try_from(len >> 8).unwrap(),
        u8::try_from(len & 0xFF).unwrap(),
    ];
    first.extend(&payload[..5]);
    let consecutive = payload[5..].chunks(6).enumerate().map(|(i, chunk)| {
        let mut data = vec![address, 0x20 | u8::try_from((i + 1) & 0x0F).unwrap()];
        data.extend(chunk);
        data.resize(8, 0);
        data
    });
    std::iter::once(first).chain(consecutive).collect()
}

fn on_758(frames: &[Vec<u8>]) -> Vec<PortEvent> {
    frames.iter().map(|data| frame(0x758, data)).collect()
}

// The module at `address` answering any single-frame request with `reply`, and the rest of it
// once its flow control comes.
fn body_module(address: u8, reply: &[u8]) -> Fake {
    let frames = sub_frames(address, reply);
    Fake::answering(move |sent| {
        if sent.id != 0x750 || sent.data[0] != address {
            return Vec::new();
        }
        match sent.data[1] >> 4 {
            0 => on_758(&frames[..1]),
            3 => on_758(&frames[1..]),
            _ => Vec::new(),
        }
    })
}

fn from_2a(payload: &[u8]) -> Response {
    Response::new(0x758, payload.to_vec()).with_address(Some(0x2A))
}

#[test]
fn every_frame_of_a_sub_addressed_request_starts_with_its_address() {
    let pad = 0xAA;
    let cases: [(usize, Vec<[u8; 8]>); 4] = [
        (6, vec![[0x2A, 0x06, 0x19, 1, 2, 3, 4, 5]]),
        (
            7,
            vec![
                [0x2A, 0x10, 0x07, 0x19, 1, 2, 3, 4],
                [0x2A, 0x21, 5, 6, pad, pad, pad, pad],
            ],
        ),
        (
            11,
            vec![
                [0x2A, 0x10, 0x0B, 0x19, 1, 2, 3, 4],
                [0x2A, 0x21, 5, 6, 7, 8, 9, 10],
            ],
        ),
        (
            12,
            vec![
                [0x2A, 0x10, 0x0C, 0x19, 1, 2, 3, 4],
                [0x2A, 0x21, 5, 6, 7, 8, 9, 10],
                [0x2A, 0x22, 11, pad, pad, pad, pad, pad],
            ],
        ),
    ];
    for (len, expected) in cases {
        let mut can = raw(Fake::answering(|sent| {
            if sent.data[1] >> 4 == 1 {
                vec![frame(0x758, &[0x2A, 0x30, 0, 0])]
            } else {
                Vec::new()
            }
        }));
        let mut payload = vec![0x19];
        payload.extend((1..len).map(|i| u8::try_from(i).unwrap()));
        can.send(&behind_750(0x2A, &payload)).unwrap();
        let written = can.port.written();
        assert!(written.iter().all(|f| f.id == 0x750 && !f.extended));
        let data: Vec<[u8; 8]> = written
            .iter()
            .map(|f| f.data.as_slice().try_into().unwrap())
            .collect();
        assert_eq!(data, expected, "{len}");
        assert_eq!(
            can.port.filters(),
            [vec![Filter {
                id: 0x758,
                mask: 0x7FF,
                extended: false
            }]]
        );
    }
}

#[test]
fn a_sub_addressed_reply_of_each_edge_length_is_read_with_its_address() {
    for len in [6, 7, 4095] {
        let reply = payload_of(len);
        let mut can = raw(body_module(0x2A, &reply));
        can.send(&behind_750(0x2A, &[0x22, 0xF1, 0x87])).unwrap();
        let got = can.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(got, from_2a(&reply), "{len}");
        let written = can.port.written();
        assert_eq!(
            written[0].data,
            [0x2A, 3, 0x22, 0xF1, 0x87, 0xAA, 0xAA, 0xAA]
        );
        if len == 6 {
            assert_eq!(written.len(), 1);
        } else {
            assert_eq!(written.len(), 2, "{len}");
            assert_eq!(written[1].id, 0x750);
            assert_eq!(written[1].data, [0x2A, 0x30, 0, 0, 0xAA, 0xAA, 0xAA, 0xAA]);
        }
    }
}

#[test]
fn another_modules_frames_on_the_shared_reply_id_leave_the_reply_alone() {
    let reply = payload_of(20);
    let ours = sub_frames(0x2A, &reply);
    let other: Vec<Vec<u8>> = vec![
        // Response-pending, a first frame, a consecutive frame and a flow control of its own.
        vec![0x40, 0x03, 0x7F, 0x22, 0x78],
        vec![0x40, 0x10, 0x14, 0x62, 0xF1, 0x87, 1, 2],
        vec![0x40, 0x21, 3, 4, 5, 6, 7, 8],
        vec![0x40, 0x30, 0x00, 0x00],
        vec![0x40],
        vec![],
    ];
    let mut after_flow_control = vec![ours[1].clone()];
    after_flow_control.extend(other.clone());
    after_flow_control.extend(ours[2..].to_vec());
    let first = ours[0].clone();
    let mut can = raw(Fake::answering(move |sent| match sent.data[1] >> 4 {
        0 => on_758(std::slice::from_ref(&first)),
        _ => on_758(&after_flow_control),
    }));
    can.send(&behind_750(0x2A, &[0x22, 0xF1, 0x87])).unwrap();
    assert_eq!(can.recv(SHORT), Ok(from_2a(&reply)));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    // One flow control, ours.
    assert_eq!(can.port.written().len(), 2);
    assert_eq!(can.port.written()[1].data[..2], [0x2A, 0x30]);
    // The log still says what the others sent.
    assert_eq!(
        unread_lines(&mut can),
        [
            "758 40 03 7F 22 78",
            "758 40 10 14 62 F1 87 01 02",
            "758 40 21 03 04 05 06 07 08",
            "758 40 30 00 00",
            "758 40",
            "758 ",
        ]
    );
}

#[test]
fn another_modules_flow_control_does_not_pace_a_sub_addressed_request() {
    let long = [0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x90];
    // Overflow, then one frame a block with 127 ms between: neither is for us.
    let other = [[0x40, 0x32, 0, 0], [0x40, 0x30, 0x01, 0x7F]];
    let mut can = raw(Fake::answering(move |sent| {
        if sent.data[1] >> 4 != 1 {
            return Vec::new();
        }
        let mut events: Vec<PortEvent> = other.iter().map(|data| frame(0x758, data)).collect();
        events.push(frame(0x758, &[0x2A, 0x30, 0, 0]));
        events
    }));
    can.send(&behind_750(0x2A, &long)).unwrap();
    assert_eq!(can.port.written().len(), 2);
    assert_eq!(unread_lines(&mut can).len(), 2);
    // Only the other module's: ours never came.
    let mut can = raw(Fake::answering(|_| vec![frame(0x758, &[0x40, 0x30, 0, 0])]));
    assert_eq!(
        can.send(&behind_750(0x2A, &long)),
        Err(Error::Adapter(
            "no flow control from 758 within 60ms".to_owned()
        ))
    );
    assert_eq!(can.port.written().len(), 1);
}

#[test]
fn a_late_reply_from_the_module_asked_before_is_not_this_ones() {
    let late = sub_frames(0x0F, &[0x62, 0xF1, 0x87, 0x0F]);
    let ours = sub_frames(0x2A, &[0x62, 0xF1, 0x87, 0x2A]);
    let mut can = raw(Fake::answering(move |sent| {
        if sent.data[0] == 0x2A {
            let mut events = on_758(&late);
            events.extend(on_758(&ours));
            events
        } else {
            Vec::new()
        }
    }));
    can.send(&behind_750(0x0F, &[0x22, 0xF1, 0x87])).unwrap();
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    can.send(&behind_750(0x2A, &[0x22, 0xF1, 0x87])).unwrap();
    assert_eq!(can.recv(SHORT), Ok(from_2a(&[0x62, 0xF1, 0x87, 0x2A])));
    assert_eq!(can.recv(SHORT), Err(Error::Timeout));
    assert_eq!(unread_lines(&mut can), ["758 0F 04 62 F1 87 0F"]);
}

#[test]
fn an_untaken_reply_is_logged_with_its_modules_address() {
    let mut can = raw(Fake::answering(|sent| {
        if sent.data[1] >> 4 == 1 {
            vec![
                frame(0x758, &[0x2A, 0x03, 0x7F, 0x22, 0x31]),
                frame(0x758, &[0x2A, 0x30, 0, 0]),
            ]
        } else {
            Vec::new()
        }
    }));
    let long = [0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1, 0x90];
    can.send(&behind_750(0x2A, &long)).unwrap();
    can.settle().unwrap();
    assert_eq!(unread_lines(&mut can), ["758 2A 7F 22 31"]);
    // With normal addressing there is no byte to add.
    let mut can = raw(answers_early_then_allows());
    can.send(&long_request(Target::Physical(0x7E0), 21))
        .unwrap();
    can.settle().unwrap();
    assert_eq!(unread_lines(&mut can), ["7E8 7F 19 31"]);
}

#[test]
fn a_short_or_bad_frame_counts_only_with_the_modules_address() {
    let reply = payload_of(20);
    let ours = sub_frames(0x2A, &reply);
    // Frames with no byte to say whose they are, or another's, in the middle of the transfer.
    let mut can = raw(Fake::default());
    can.send(&behind_750(0x2A, &[0x22, 0xF1, 0x87])).unwrap();
    can.port.inbox.extend(on_758(&ours[..2]));
    can.port
        .inbox
        .extend(on_758(&[vec![], vec![0x40], vec![0x40, 0x40, 0x00]]));
    can.port.inbox.extend(on_758(&ours[2..]));
    assert_eq!(can.recv(SHORT), Ok(from_2a(&reply)));
    // The module's own bad frame ends its transfer, and both are kept for the log.
    for bad in [vec![0x2A], vec![0x2A, 0x40, 0x00]] {
        let mut can = raw(Fake::default());
        can.send(&behind_750(0x2A, &[0x22, 0xF1, 0x87])).unwrap();
        can.port.inbox.extend(on_758(&ours[..2]));
        can.port.inbox.push_back(frame(0x758, &bad));
        can.port.inbox.extend(on_758(&ours[2..]));
        assert_eq!(can.recv(SHORT), Err(Error::Timeout), "{bad:02X?}");
        let unread = unread_lines(&mut can);
        assert!(
            unread.iter().any(|line| line.starts_with("758 2A 10 14")),
            "{unread:?}"
        );
    }
}

#[test]
fn exchange_reads_a_sub_addressed_module() {
    let mut can = raw(Fake::answering(|_| {
        on_758(&[
            // The same DID from another module, then ours.
            vec![0x40, 0x04, 0x62, 0xF1, 0x87, 0x40],
            vec![0x2A, 0x04, 0x62, 0xF1, 0x87, 0x2A],
        ])
    }));
    let request = behind_750(0x2A, &[0x22, 0xF1, 0x87]);
    let replies = exchange(&mut can, &request, Expect::Module(0x758), Timing::default()).unwrap();
    assert_eq!(replies, [from_2a(&[0x62, 0xF1, 0x87, 0x2A])]);
}
