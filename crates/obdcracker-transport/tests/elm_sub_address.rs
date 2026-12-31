//! The ELM327/STN driver reading a module behind a sub-address (ISO-TP extended addressing),
//! against the fake adapter.

mod support;

use std::time::{Duration, Instant};

use obdcracker_safety::{Approved, ModuleIds, Policy, Protocol, SupplyVoltage, Target};
use obdcracker_transport::elm::{Elm, StnSegmenting};
use obdcracker_transport::fingerprint::UdsModule;
use obdcracker_transport::read_local::{Kwp2000Read, read_local};
use obdcracker_transport::{
    Audited, Error, Expect, LinkEvent, Listen, Response, Transport, exchange, hex,
};
use proptest::prelude::*;
use support::fake_elm::{FakeElm, FakeLink, Module, frames, printed_lines};

const fn module(request: u32, reply: u32, address: Option<u8>) -> ModuleIds {
    ModuleIds {
        request,
        reply,
        address,
    }
}

const CAR: [ModuleIds; 4] = [
    module(0x750, 0x758, Some(0x2A)),
    module(0x750, 0x758, Some(0x40)),
    module(0x7E0, 0x7E8, None),
    module(0x7E1, 0x7E9, Some(0x2A)),
];

const DID: [u8; 3] = [0x22, 0xF1, 0x87];
// Nine bytes, so it goes in two frames, or as `STPX`.
const LONG: [u8; 9] = [0x22, 0xF1, 0x87, 0xF1, 0x88, 0xF1, 0x89, 0xF1, 0x91];
const VIN: &[u8] = b"\x49\x02\x01WAUZZZ4G1EN000000";
const SEARCH: Duration = Duration::from_secs(1);

fn policy() -> Policy {
    Policy::read_only().narrowed_to(&CAR).unwrap()
}

fn sub(address: u8, payload: &[u8]) -> Approved {
    policy()
        .approve(
            Protocol::Uds,
            Target::physical_extended(0x750, address),
            payload,
        )
        .unwrap()
}

fn plain(target: Target, payload: &[u8]) -> Approved {
    Policy::read_only()
        .approve(Protocol::Uds, target, payload)
        .unwrap()
}

fn engine() -> Approved {
    plain(Target::Physical(0x7E0), &DID)
}

// A multi-frame answer that says which module gave it.
fn part(module: u8) -> Vec<u8> {
    let mut payload = vec![0x62, 0xF1, 0x87];
    payload.extend([module; 20]);
    payload
}

// Two modules behind 750, the engine ECU (7E0), two broadcast answers and a 29-bit module.
fn car() -> FakeElm {
    FakeElm::new(Box::new(|header, frame| match (header, frame) {
        (0x750, [address @ (0x2A | 0x40), 0x22, 0xF1, 0x87]) => vec![(0x758, part(*address))],
        (0x7E0, request) if request == DID || request == LONG => vec![(0x7E8, part(0x7E))],
        (0x7DF, [0x09, 0x02]) => vec![(0x7E8, VIN.to_vec()), (0x7E9, VIN.to_vec())],
        (0x18DA_10F1, [0x22, 0xF1, 0x87]) => vec![(0x18DA_F110, part(0x29))],
        _ => Vec::new(),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Adapter {
    // An ELM327, which only has `AT CEA`.
    Plain,
    // An STN with `STCAF`.
    Stn,
    // An STN whose firmware answers `?` to it.
    OldStn,
    // An STN that writes long requests as frames itself.
    Caf0Stn,
}

const ADAPTERS: [Adapter; 4] = [
    Adapter::Plain,
    Adapter::Stn,
    Adapter::OldStn,
    Adapter::Caf0Stn,
];

impl Adapter {
    fn fake(self, mut elm: FakeElm) -> FakeElm {
        if self != Self::Plain {
            elm.sti = Some("STN2232 v5.12.4".into());
        }
        elm.stcaf_unsupported = self == Self::OldStn;
        elm
    }

    fn connect(self, elm: FakeElm) -> Elm<FakeLink> {
        let mut elm = Elm::connect(FakeLink::new(self.fake(elm))).unwrap();
        if self == Self::Caf0Stn {
            elm.stn_segmenting(StnSegmenting::Caf0);
        }
        elm
    }

    fn segments(self) -> bool {
        matches!(self, Self::Plain | Self::Caf0Stn)
    }
}

fn replies(elm: &mut Elm<FakeLink>) -> Vec<Response> {
    std::iter::from_fn(|| elm.recv(SEARCH).ok()).collect()
}

fn read(elm: &mut Elm<FakeLink>, request: &Approved) -> Vec<Response> {
    elm.send(request).unwrap();
    replies(elm)
}

fn answer_from(source: u32, address: Option<u8>, module: u8) -> Response {
    Response::new(source, part(module)).with_address(address)
}

// What the host wrote after `from` commands.
fn since(elm: &Elm<FakeLink>, from: usize) -> Vec<String> {
    elm.link().elm.commands[from..].to_vec()
}

fn count(elm: &Elm<FakeLink>) -> usize {
    elm.link().elm.commands.len()
}

// The commands `request` takes on `elm`, which must answer it.
fn commands_for(elm: &mut Elm<FakeLink>, request: &Approved) -> Vec<String> {
    let from = count(elm);
    assert_ne!(read(elm, request), [], "{request:?}");
    since(elm, from)
}

fn sent_since(elm: &Elm<FakeLink>, from: usize) -> Vec<(u32, Vec<u8>)> {
    elm.link().elm.sent[from..].to_vec()
}

fn frame(id: u32, data: &[u8]) -> (u32, Vec<u8>) {
    (id, data.to_vec())
}

fn frame_2a() -> (u32, Vec<u8>) {
    frame(0x750, &[0x2A, 0x22, 0xF1, 0x87])
}

mod fake_adapter {
    use super::*;

    // Writes each command, and returns the lines printed for the last one.
    fn run(elm: &mut FakeElm, commands: &[&str]) -> Vec<String> {
        let mut lines = Vec::new();
        for command in commands {
            elm.write(format!("{command}\r").as_bytes());
            lines = printed_lines(&elm.read(usize::MAX));
        }
        lines
    }

    // The datasheet's extended-address example (ELM327DSH p. 47): an instrument cluster at
    // address 04, answering the tester at F1.
    fn cluster() -> FakeElm {
        let mut elm = FakeElm::new(Box::new(|header, frame| match (header, frame) {
            (0x7B0, [0x04, 0x10, 0x81]) => vec![(0x7C0, vec![0x50, 0x81])],
            (0x7B0, [0x04, 0x21, 0xA2]) => {
                vec![(0x7C0, [0x61, 0xA2, 1, 2, 5].repeat(4))]
            }
            _ => Vec::new(),
        }));
        elm.sub_reply_address = Some(0xF1);
        elm.settings.echo = false;
        run(
            &mut elm,
            &[
                "ATH1",
                "ATSP6",
                "AT SH 7B0",
                "AT CRA 7C0",
                "AT FC SH 7B0",
                "AT FC SD 04 30 FF 00",
                "AT FC SM1",
                "AT CEA 04",
            ],
        );
        elm
    }

    #[test]
    fn follows_the_datasheets_extended_address_example() {
        let mut elm = cluster();
        assert_eq!(run(&mut elm, &["10 81"]), ["7C0 F1 02 50 81 00 00 00 00"]);
        let long = run(&mut elm, &["21 A2"]);
        assert_eq!(long[0], "7C0 F1 10 14 61 A2 01 02 05");
        assert_eq!(long.len(), 4, "{long:?}");
        assert_eq!(
            elm.sent,
            [
                (0x7B0, vec![0x04, 0x10, 0x81]),
                (0x7B0, vec![0x04, 0x21, 0xA2])
            ]
        );
        assert_eq!(elm.flow_control_ids, [0x7B0]);
        assert_eq!(elm.flow_control_data, [[0x04, 0x30, 0xFF, 0x00]]);
    }

    #[test]
    fn cea_passes_only_frames_for_the_tester_address() {
        let mut elm = cluster();
        assert_eq!(run(&mut elm, &["AT TA F2", "10 81"]), ["NO DATA"]);
        assert_eq!(
            run(&mut elm, &["AT TA F1", "10 81"]),
            ["7C0 F1 02 50 81 00 00 00 00"]
        );
    }

    #[test]
    fn a_reset_ends_extended_addressing() {
        let mut elm = cluster();
        elm.sti = Some("STN2232 v5.12.4".into());
        run(&mut elm, &["AT TA F2", "STCAF 2,2A"]);
        assert_eq!(elm.settings.extended(), Some(0x2A));
        run(&mut elm, &["ATZ"]);
        assert_eq!((elm.settings.cea, elm.settings.stcaf), (None, None));
        assert_eq!(elm.settings.tester, 0xF1);
        elm.pp = vec![(0x06, 0xF2)];
        run(&mut elm, &["ATZ"]);
        assert_eq!(elm.settings.tester, 0xF2);
    }

    #[test]
    fn only_an_stn_with_the_command_takes_stcaf() {
        let mut plain = FakeElm::silent();
        plain.settings.echo = false;
        assert_eq!(run(&mut plain, &["STCAF 2,2A"]), ["?"]);
        let mut old = FakeElm::silent();
        old.settings.echo = false;
        old.sti = Some("STN1110 v3.0.0".into());
        old.stcaf_unsupported = true;
        assert_eq!(run(&mut old, &["STCAF 2,2A"]), ["?"]);
        old.stcaf_unsupported = false;
        assert_eq!(run(&mut old, &["STCAF 2,2A"]), ["OK"]);
        assert_eq!(run(&mut old, &["STCAF 0"]), ["OK"]);
        assert_eq!(old.settings.stcaf, None);
    }

    #[test]
    fn a_request_with_an_extended_address_has_one_byte_less() {
        let mut elm = cluster();
        assert_eq!(run(&mut elm, &["010203040506 07"]), ["?"]);
        assert_eq!(elm.sent, []);
        run(&mut elm, &["010203040506"]);
        assert_eq!(elm.sent, [(0x7B0, vec![4, 1, 2, 3, 4, 5, 6])]);
    }
}

mod commands {
    use super::*;

    #[test]
    fn an_stn_reads_a_sub_addressed_module_with_stcaf() {
        let mut elm = Adapter::Stn.connect(car());
        assert_eq!(
            commands_for(&mut elm, &sub(0x2A, &DID)),
            [
                "ATSH750",
                "STCAF2,2A",
                "ATFCSH750",
                "ATFCSD2A300000",
                "ATFCSM1",
                "ATCRA758",
                "22F187"
            ]
        );
        assert_eq!(elm.link().elm.sent, [frame_2a()]);
        assert_eq!(
            commands_for(&mut elm, &sub(0x40, &DID)),
            [
                "ATSH750",
                "STCAF2,40",
                "ATFCSH750",
                "ATFCSD40300000",
                "ATFCSM1",
                "22F187"
            ]
        );
        assert_eq!(
            commands_for(&mut elm, &engine()),
            ["STCAF0", "ATSH7E0", "ATFCSM0", "ATCRA7E8", "22F187"]
        );
        assert_eq!(elm.link().elm.settings.extended(), None);
    }

    #[test]
    fn a_plain_elm327_reads_it_with_at_cea() {
        let mut elm = Adapter::Plain.connect(car());
        assert_eq!(
            commands_for(&mut elm, &sub(0x2A, &DID)),
            [
                "ATSH750",
                "ATTA2A",
                "ATCEA2A",
                "ATFCSH750",
                "ATFCSD2A300003",
                "ATFCSM1",
                "ATCRA758",
                "22F187"
            ]
        );
        assert_eq!(
            commands_for(&mut elm, &sub(0x40, &DID)),
            [
                "ATSH750",
                "ATTA40",
                "ATCEA40",
                "ATFCSH750",
                "ATFCSD40300003",
                "ATFCSM1",
                "22F187"
            ]
        );
        assert_eq!(
            commands_for(&mut elm, &engine()),
            [
                "ATCEA",
                "ATTAF1",
                "ATSH7E0",
                "ATFCSH7E0",
                "ATFCSD300003",
                "ATFCSM1",
                "ATCRA7E8",
                "22F187"
            ]
        );
        let settings = &elm.link().elm.settings;
        assert_eq!((settings.extended(), settings.tester), (None, 0xF1));
    }

    #[test]
    fn an_stn_without_stcaf_is_asked_once_and_then_uses_at_cea() {
        let mut elm = Adapter::OldStn.connect(car());
        assert_eq!(
            commands_for(&mut elm, &sub(0x2A, &DID))[..4],
            ["ATSH750", "STCAF2,2A", "ATTA2A", "ATCEA2A"]
        );
        assert_eq!(
            commands_for(&mut elm, &sub(0x40, &DID))[..3],
            ["ATSH750", "ATTA40", "ATCEA40"]
        );
        assert_eq!(
            commands_for(&mut elm, &engine())[..3],
            ["ATCEA", "ATTAF1", "ATSH7E0"]
        );
        assert_eq!(
            commands_for(&mut elm, &sub(0x2A, &DID))[..3],
            ["ATSH750", "ATTA2A", "ATCEA2A"]
        );
    }

    #[test]
    fn a_second_request_to_the_same_module_changes_no_setting() {
        for adapter in ADAPTERS {
            let mut elm = adapter.connect(car());
            read(&mut elm, &sub(0x2A, &DID));
            let from = count(&elm);
            assert_eq!(
                elm.supply_voltage().unwrap(),
                SupplyVoltage::Known { millivolts: 12_600 }
            );
            elm.patient(Some(Duration::from_secs(5))).unwrap();
            elm.patient(None).unwrap();
            elm.settle().unwrap();
            assert_eq!(
                commands_for(&mut elm, &sub(0x2A, &DID)).last().unwrap(),
                "22F187"
            );
            let commands = since(&elm, from);
            assert!(
                !commands.iter().any(|c| c.starts_with("ATCEA")
                    || c.starts_with("ATTA")
                    || c.starts_with("STCAF")),
                "{adapter:?}: {commands:?}"
            );
            assert_eq!(elm.link().elm.sent, [frame_2a(), frame_2a()]);
        }
    }

    #[test]
    fn the_tester_address_goes_back_to_pp_06() {
        let mut fake = car();
        fake.pp = vec![(0x06, 0xF2)];
        let mut elm = Adapter::Plain.connect(fake);
        read(&mut elm, &sub(0x2A, &DID));
        assert_eq!(commands_for(&mut elm, &engine())[..2], ["ATCEA", "ATTAF2"]);
        assert_eq!(elm.link().elm.settings.tester, 0xF2);
    }

    #[test]
    fn an_adapter_without_parameters_has_the_factory_tester_address() {
        let mut fake = car();
        fake.unsupported = vec!["ATPPS".into()];
        let mut elm = Adapter::Plain.connect(fake);
        read(&mut elm, &sub(0x2A, &DID));
        assert_eq!(commands_for(&mut elm, &engine())[..2], ["ATCEA", "ATTAF1"]);
    }
}

mod switching {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ask {
        Module2A,
        Module40,
        Engine,
        Broadcast,
        Tp20,
        Long,
        Wide,
    }

    const ASKS: [Ask; 7] = [
        Ask::Module2A,
        Ask::Module40,
        Ask::Engine,
        Ask::Broadcast,
        Ask::Tp20,
        Ask::Long,
        Ask::Wide,
    ];

    impl Ask {
        fn request(self) -> Approved {
            match self {
                Self::Module2A => sub(0x2A, &DID),
                Self::Module40 => sub(0x40, &DID),
                Self::Engine => engine(),
                Self::Broadcast => plain(Target::ObdFunctional, &[0x09, 0x02]),
                Self::Tp20 => Policy::read_only().approve_tp20_setup(0x01).unwrap(),
                Self::Long => plain(Target::Physical(0x7E0), &LONG),
                Self::Wide => plain(Target::Physical29(0x18DA_10F1), &DID),
            }
        }

        // The frames this request puts on the bus, whatever came before it.
        fn frames(self, adapter: Adapter) -> Vec<(u32, Vec<u8>)> {
            match self {
                Self::Module2A => vec![frame_2a()],
                Self::Module40 => vec![frame(0x750, &[0x40, 0x22, 0xF1, 0x87])],
                Self::Engine => vec![frame(0x7E0, &DID)],
                Self::Broadcast => vec![frame(0x7DF, &[0x09, 0x02])],
                Self::Tp20 => vec![frame(0x200, self.request().payload())],
                Self::Long if adapter.segments() => frames(&LONG)
                    .into_iter()
                    .map(|data| (0x7E0, data))
                    .collect(),
                Self::Long => vec![frame(0x7E0, &LONG)],
                Self::Wide => vec![frame(0x18DA_10F1, &DID)],
            }
        }

        fn answers(self) -> Vec<Response> {
            match self {
                Self::Module2A => vec![answer_from(0x758, Some(0x2A), 0x2A)],
                Self::Module40 => vec![answer_from(0x758, Some(0x40), 0x40)],
                Self::Engine | Self::Long => vec![answer_from(0x7E8, None, 0x7E)],
                Self::Broadcast => vec![
                    Response::new(0x7E8, VIN.to_vec()),
                    Response::new(0x7E9, VIN.to_vec()),
                ],
                Self::Tp20 => Vec::new(),
                Self::Wide => vec![answer_from(0x18DA_F110, None, 0x29)],
            }
        }
    }

    // A connection that has seen the adapter echo, which a long request and TP2.0 need.
    fn warmed(adapter: Adapter) -> Elm<FakeLink> {
        let car = car().with_module(Module::new(0x7E0, 0x7E8));
        let mut elm = adapter.connect(car);
        ask(&mut elm, adapter, Ask::Engine);
        elm
    }

    fn ask(elm: &mut Elm<FakeLink>, adapter: Adapter, ask: Ask) {
        let from = elm.link().elm.sent.len();
        elm.send(&ask.request())
            .unwrap_or_else(|e| panic!("{adapter:?} {ask:?}: {e}"));
        assert_eq!(replies(elm), ask.answers(), "{adapter:?} {ask:?}");
        assert_eq!(
            sent_since(elm, from),
            ask.frames(adapter),
            "{adapter:?} {ask:?}"
        );
        let address = ask.request().target().extended_address();
        assert_eq!(
            elm.link().elm.settings.extended(),
            address,
            "{adapter:?} {ask:?}"
        );
        if address.is_none() {
            assert_eq!(elm.link().elm.settings.tester, 0xF1, "{adapter:?} {ask:?}");
        }
    }

    #[test]
    fn every_request_after_every_other_puts_only_its_own_frames_on_the_bus() {
        for adapter in ADAPTERS {
            let mut elm = warmed(adapter);
            for first in ASKS {
                for second in ASKS {
                    ask(&mut elm, adapter, first);
                    ask(&mut elm, adapter, second);
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn any_order_of_requests_puts_only_its_own_frames_on_the_bus(
            adapter in prop::sample::select(&ADAPTERS[..]),
            asks in prop::collection::vec(prop::sample::select(&ASKS[..]), 1..8),
        ) {
            let mut elm = warmed(adapter);
            for next in asks {
                ask(&mut elm, adapter, next);
            }
        }
    }

    #[test]
    fn a_sub_address_on_an_emissions_ecus_id_still_gets_its_own_flow_control() {
        // Unpaced, a request to 7E1 would otherwise keep the adapter's automatic flow control,
        // which names no sub-address.
        let fake = FakeElm::new(Box::new(|_, frame| match frame {
            [0x2A, 0x22, 0xF1, 0x87] => vec![(0x7E9, part(0x2A))],
            _ => Vec::new(),
        }));
        let mut elm = Adapter::Stn.connect(fake);
        let request = policy()
            .approve(Protocol::Uds, Target::physical_extended(0x7E1, 0x2A), &DID)
            .unwrap();
        assert_eq!(
            read(&mut elm, &request),
            [answer_from(0x7E9, Some(0x2A), 0x2A)]
        );
        assert_eq!(elm.link().elm.flow_control_data, [[0x2A, 0x30, 0x00, 0x00]]);
    }

    #[test]
    fn the_next_request_to_a_module_cuts_the_listen_short() {
        let mut fake = car();
        fake.listen_after_reply = Some(Duration::from_secs(1));
        let mut elm = Adapter::Stn.connect(fake);
        elm.send(&sub(0x2A, &DID)).unwrap();
        elm.recv(SEARCH).unwrap();
        let started = Instant::now();
        elm.send(&sub(0x2A, &DID)).unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            elm.recv(SEARCH).unwrap(),
            answer_from(0x758, Some(0x2A), 0x2A)
        );
    }

    #[test]
    fn a_listen_leaves_extended_addressing_first() {
        for adapter in [Adapter::Plain, Adapter::Stn] {
            let heard = vec![(Duration::from_millis(10), 0x712, vec![0x01, 0x02])];
            // A silent monitor belongs on a bus other nodes acknowledge.
            let mut fake = car().with_traffic(heard);
            fake.two_node_bus = false;
            let mut elm = adapter.connect(fake);
            read(&mut elm, &sub(0x2A, &DID));
            let from = count(&elm);
            let mut frames = Vec::new();
            elm.listen(
                &"7XX".parse().unwrap(),
                Duration::from_millis(100),
                &mut |frame| {
                    frames.push(frame.id);
                    Ok(std::ops::ControlFlow::Continue(()))
                },
            )
            .unwrap();
            assert_eq!(frames, [0x712], "{adapter:?}: {:?}", since(&elm, from));
            assert_eq!(elm.link().elm.settings.extended(), None);
        }
    }
}

mod lengths {
    use super::*;

    #[test]
    fn a_request_of_1_or_6_bytes_is_sent_in_one_frame() {
        for payload in [&[0x03][..], &[0x01, 0x00, 0x05, 0x0C, 0x0D, 0x0F]] {
            for adapter in ADAPTERS {
                let mut elm = adapter.connect(FakeElm::silent());
                elm.send(&sub(0x2A, payload)).unwrap();
                let mut bytes = vec![0x2A];
                bytes.extend(payload);
                assert_eq!(elm.link().elm.sent, [(0x750, bytes)], "{adapter:?}");
            }
        }
    }

    #[test]
    fn a_longer_request_is_refused_before_anything_is_written() {
        let long = [0x01, 0x00, 0x05, 0x0C, 0x0D, 0x0F, 0x11];
        for adapter in ADAPTERS {
            for request in [&long[..], &LONG] {
                let mut elm = adapter.connect(car());
                let written = elm.link().written.len();
                let error = elm.send(&sub(0x2A, request)).unwrap_err();
                assert!(error.to_string().contains("at most 6 bytes"), "{error}");
                assert_eq!(elm.link().written.len(), written, "{adapter:?}");
                // Nor after a request has put the adapter in extended addressing.
                read(&mut elm, &sub(0x2A, &DID));
                let written = elm.link().written.len();
                assert!(elm.send(&sub(0x2A, request)).is_err());
                assert_eq!(elm.link().written.len(), written, "{adapter:?}");
                assert_eq!(elm.link().elm.sent, [frame_2a()]);
            }
        }
    }

    #[test]
    fn replies_of_every_shape_are_read_paced_and_not() {
        // 6 bytes is the longest single frame, 7 the shortest first frame.
        for len in [1, 6, 7, 200] {
            let payload: Vec<u8> = (0..len).map(|i| 0x62 + (i % 5)).collect();
            for adapter in ADAPTERS {
                for baud in [9600, 115_200] {
                    let answer = payload.clone();
                    let fake = FakeElm::new(Box::new(move |_, _| vec![(0x758, answer.clone())]));
                    // At 115200 the fake's buffer isn't modelled: an STN isn't paced there.
                    let link = if baud == 9600 {
                        FakeLink::at_baud(adapter.fake(fake), baud)
                    } else {
                        FakeLink::new(adapter.fake(fake))
                    };
                    let mut elm = Elm::connect(link).unwrap();
                    let what = format!("{adapter:?} at {baud}, {len} bytes");
                    assert_eq!(
                        read(&mut elm, &sub(0x2A, &DID)),
                        [Response::new(0x758, payload.clone()).with_address(Some(0x2A))],
                        "{what}"
                    );
                    let expected: &[u8] = match (adapter, baud) {
                        (Adapter::Plain, 115_200) => &[0x2A, 0x30, 0x00, 0x03],
                        (_, 9600) => &[0x2A, 0x30, 0x00, 0x1F],
                        _ => &[0x2A, 0x30, 0x00, 0x00],
                    };
                    let sent = &elm.link().elm.flow_control_data;
                    assert_eq!(sent.len(), usize::from(len > 6), "{what}");
                    assert!(
                        sent.iter().all(|data| data == expected),
                        "{what}: {sent:02X?}"
                    );
                }
            }
        }
    }
}

mod reading {
    use super::*;

    fn unread(elm: &mut Elm<FakeLink>) -> Vec<String> {
        elm.take_events()
            .into_iter()
            .filter_map(|event| match event {
                LinkEvent::Unread { line, .. } => Some(line),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_line_without_the_modules_address_is_unread_and_changes_nothing() {
        let strays = [
            // No address byte, as an adapter that strips it would print.
            "758 07 62 F1 87 41 41 41 41",
            // Another module's answer, busy reply, first frame and consecutive frame.
            "758 40 07 62 F1 87 41 41 41",
            "758 40 03 7F 22 78 00 00 00",
            "758 40 10 14 62 F1 87 41 41",
            "758 40 21 41 41 41 41 41 41",
            // A consecutive frame without the address byte.
            "758 21 41 41 41 41 41 41 41",
        ];
        // Before the answer, and between its frames.
        for after in [0, 1, 2] {
            for adapter in [Adapter::Plain, Adapter::Stn] {
                let mut elm = adapter.connect(car());
                elm.link_mut().elm.stray_lines = strays
                    .iter()
                    .map(|line| (after, (*line).to_owned()))
                    .collect();
                assert_eq!(
                    read(&mut elm, &sub(0x2A, &DID)),
                    [answer_from(0x758, Some(0x2A), 0x2A)],
                    "{adapter:?} after {after}"
                );
                assert_eq!(unread(&mut elm), strays, "{adapter:?} after {after}");
            }
        }
    }

    #[test]
    fn lines_without_the_address_byte_are_no_reply() {
        let mut elm = Adapter::Stn.connect(FakeElm::silent());
        elm.link_mut().elm.stray_lines = vec![(0, "758 06 62 F1 87 41 42 43".into())];
        elm.send(&sub(0x2A, &DID)).unwrap();
        assert_eq!(elm.recv(SEARCH), Err(Error::Timeout));
        assert_eq!(unread(&mut elm), ["758 06 62 F1 87 41 42 43"]);
    }

    #[test]
    fn a_busy_module_behind_the_address_is_waited_for() {
        let fake = FakeElm::new(Box::new(|_, _| {
            vec![(0x758, vec![0x7F, 0x22, 0x78]), (0x758, part(0x2A))]
        }));
        let mut elm = Adapter::Stn.connect(fake);
        let replies = exchange(
            &mut elm,
            &sub(0x2A, &DID),
            Expect::Module(0x758),
            Elm::<FakeLink>::timing(),
        )
        .unwrap();
        assert_eq!(replies, [answer_from(0x758, Some(0x2A), 0x2A)]);
    }

    #[test]
    fn another_modules_busy_reply_isnt_this_ones() {
        let mut elm = Adapter::Stn.connect(FakeElm::silent());
        elm.link_mut().elm.stray_lines = vec![(0, "758 40 03 7F 22 78 00 00 00".into())];
        let result = exchange(
            &mut elm,
            &sub(0x2A, &DID),
            Expect::Module(0x758),
            Elm::<FakeLink>::timing(),
        );
        assert_eq!(result, Err(Error::Timeout));
    }

    #[test]
    fn the_audit_log_has_the_commands_the_address_and_the_unread_lines() {
        let path = std::env::temp_dir().join(format!(
            "obdcracker-elm-sub-address-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut fake = car();
        fake.stray_lines = vec![(0, "758 40 03 7F 22 78 00 00 00".into())];
        let elm = Adapter::Plain.connect(fake);
        let mut audited = Audited::open(&path, elm, "usb-serial").unwrap();
        exchange(
            &mut audited,
            &sub(0x2A, &DID),
            Expect::Module(0x758),
            Elm::<FakeLink>::timing(),
        )
        .unwrap();
        audited.settle().unwrap();
        drop(audited);
        let log = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        for needle in [
            r#""cmd":"ATTA2A""#,
            r#""cmd":"ATCEA2A""#,
            r#""cmd":"ATFCSD2A300003""#,
            r#""address":"2A""#,
            "758 40 03 7F 22 78 00 00 00",
            &hex(&part(0x2A)),
        ] {
            assert!(log.contains(needle), "{needle}: {log}");
        }
    }
}

mod failures {
    use super::*;

    // Requests that switch extended addressing on, change it and switch it off.
    fn steps() -> [(Approved, (u32, Vec<u8>)); 4] {
        [
            (engine(), frame(0x7E0, &DID)),
            (sub(0x2A, &DID), frame_2a()),
            (sub(0x40, &DID), frame(0x750, &[0x40, 0x22, 0xF1, 0x87])),
            (engine(), frame(0x7E0, &DID)),
        ]
    }

    // Runs the steps, going on past failures: a request that fails or not, the only frame it
    // may put on the bus is its own.
    fn only_own_frames(elm: &mut Elm<FakeLink>, what: &str) {
        for (request, own) in steps() {
            let from = elm.link().elm.sent.len();
            if elm.send(&request).is_ok() {
                while elm.recv(Duration::from_millis(50)).is_ok() {}
            }
            let sent = sent_since(elm, from);
            assert!(
                sent.is_empty() || sent == [own.clone()],
                "{what}: {sent:02X?} for {own:02X?}"
            );
        }
    }

    // The writes of a run with nothing wrong, after connecting.
    fn clean_writes(adapter: Adapter) -> Vec<(usize, Vec<u8>)> {
        let mut elm = adapter.connect(car());
        let connected = elm.link().writes.len();
        only_own_frames(&mut elm, "clean");
        assert_eq!(elm.link().elm.sent.len(), 4, "{adapter:?}");
        elm.link().writes[connected..]
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, write)| (connected + i, write))
            .collect()
    }

    #[test]
    fn a_flipped_bit_in_any_write_leaves_no_stale_address_on_the_bus() {
        std::thread::scope(|scope| {
            for adapter in ADAPTERS {
                for (at, write) in clean_writes(adapter) {
                    // A thread a bit: most of the time is spent waiting out timeouts.
                    for bit in 0..8 {
                        let length = write.len();
                        scope.spawn(move || {
                            // The carriage return too: without it the next write joins this line.
                            for index in 0..length {
                                let mut elm = adapter.connect(car());
                                elm.link_mut().corrupt_write_at = Some((at, index, 1 << bit));
                                only_own_frames(
                                    &mut elm,
                                    &format!("{adapter:?}, write {at}, byte {index}, bit {bit}"),
                                );
                            }
                        });
                    }
                }
            }
        });
    }

    #[test]
    fn a_link_that_dies_during_a_switch_leaves_no_stale_address_on_the_bus() {
        for adapter in ADAPTERS {
            for (writes, _) in clean_writes(adapter).into_iter().enumerate() {
                let mut elm = adapter.connect(car());
                elm.link_mut().kill_after_writes = Some(writes);
                only_own_frames(&mut elm, &format!("{adapter:?}, after {writes} writes"));
            }
        }
    }

    // The first request that fails, or `None`; then the driver must write nothing more.
    fn breaks_on(mut elm: Elm<FakeLink>, what: &str) -> Error {
        for (request, _) in steps() {
            match elm.send(&request) {
                Ok(()) => while elm.recv(Duration::from_millis(50)).is_ok() {},
                Err(error) => {
                    let written = elm.link().written.len();
                    assert!(elm.send(&engine()).is_err(), "{what}: {error}");
                    assert_eq!(elm.link().written.len(), written, "{what}: {error}");
                    return error;
                }
            }
        }
        panic!("{what}: nothing failed");
    }

    #[test]
    fn a_switching_command_that_is_refused_or_never_answered_ends_the_driver() {
        std::thread::scope(|scope| {
            for (adapter, command) in [
                (Adapter::Stn, "STCAF2,40"),
                (Adapter::Stn, "STCAF0"),
                (Adapter::Plain, "ATTA2A"),
                (Adapter::Plain, "ATTA40"),
                (Adapter::Plain, "ATCEA40"),
                (Adapter::Plain, "ATCEA"),
                (Adapter::Plain, "ATTAF1"),
                (Adapter::Plain, "ATFCSD2A300003"),
                (Adapter::OldStn, "ATCEA40"),
            ] {
                scope.spawn(move || {
                    let mut refused = car();
                    refused.unsupported = vec![command.into()];
                    let error = breaks_on(adapter.connect(refused), command);
                    assert!(
                        error.to_string().replace(' ', "").contains(command),
                        "{command}: {error}"
                    );
                });
                scope.spawn(move || {
                    let mut mute = car();
                    mute.mute = vec![command.into()];
                    breaks_on(adapter.connect(mute), command);
                });
            }
            // And the two that choose the command set, when they are never answered.
            for (adapter, command) in [(Adapter::Stn, "STCAF2,2A"), (Adapter::Plain, "ATCEA2A")] {
                scope.spawn(move || {
                    let mut mute = car();
                    mute.mute = vec![command.into()];
                    breaks_on(adapter.connect(mute), command);
                });
            }
        });
    }

    #[test]
    fn an_adapter_without_at_cea_refuses_the_request_and_goes_on_normally() {
        for adapter in [Adapter::Plain, Adapter::OldStn] {
            let mut fake = car();
            fake.unsupported = vec!["ATCEA2A".into()];
            let mut elm = adapter.connect(fake);
            let error = elm.send(&sub(0x2A, &DID)).unwrap_err();
            assert!(error.to_string().contains("AT CEA"), "{error}");
            assert_eq!(elm.link().elm.sent, []);
            assert_eq!(elm.link().elm.settings.tester, 0xF1, "{adapter:?}");
            assert_eq!(elm.recv(SEARCH), Err(Error::Timeout));
            assert_eq!(read(&mut elm, &engine()), [answer_from(0x7E8, None, 0x7E)]);
        }
    }

    #[test]
    fn an_adapter_that_echoes_whole_lines_is_never_sent_at_cea() {
        for adapter in [Adapter::Plain, Adapter::OldStn] {
            let mut fake = car();
            fake.echo_at_line_end = true;
            let mut elm = adapter.connect(fake);
            let error = elm.send(&sub(0x2A, &DID)).unwrap_err();
            assert!(error.to_string().contains("echo"), "{error}");
            let commands = &elm.link().elm.commands;
            assert!(
                !commands
                    .iter()
                    .any(|c| c.starts_with("ATCEA") || c.starts_with("ATTA")),
                "{adapter:?}: {commands:?}"
            );
            assert_eq!(elm.link().elm.sent, []);
            assert_eq!(read(&mut elm, &engine()), [answer_from(0x7E8, None, 0x7E)]);
        }
    }

    #[test]
    fn an_stn_that_echoes_whole_lines_still_has_stcaf() {
        let mut fake = car();
        fake.echo_at_line_end = true;
        let mut elm = Adapter::Stn.connect(fake);
        assert_eq!(
            read(&mut elm, &sub(0x2A, &DID)),
            [answer_from(0x758, Some(0x2A), 0x2A)]
        );
        assert_eq!(read(&mut elm, &engine()), [answer_from(0x7E8, None, 0x7E)]);
    }

    // `AT CEA` has one non-hex letter, so a flipped bit could make it a request: it is written
    // only with its echo checked before the carriage return.
    #[test]
    fn a_misheard_at_cea_never_reaches_the_bus() {
        std::thread::scope(|scope| {
            for command in ["ATCEA2A", "ATCEA"] {
                for index in 0..command.len() {
                    scope.spawn(move || {
                        for bit in 0..8 {
                            let what = format!("{command} byte {index} bit {bit}");
                            let mut elm = Adapter::Plain.connect(car());
                            if command == "ATCEA" {
                                read(&mut elm, &sub(0x2A, &DID));
                            }
                            let from = elm.link().elm.sent.len();
                            elm.link_mut().corrupt_write_of =
                                Some((command.as_bytes().to_vec(), index, 1 << bit));
                            let next = if command == "ATCEA" {
                                engine()
                            } else {
                                sub(0x2A, &DID)
                            };
                            let result = elm.send(&next);
                            assert!(elm.link().corrupt_write_of.is_none(), "{what}");
                            if result.is_ok() {
                                // Only a letter's case changed, which the adapter ignores.
                                assert!(
                                    bit == 5 && command.as_bytes()[index].is_ascii_alphabetic(),
                                    "{what}"
                                );
                                continue;
                            }
                            assert_eq!(sent_since(&elm, from), [], "{what}");
                            let written = elm.link().written.len();
                            assert!(elm.send(&engine()).is_err(), "{what}");
                            assert_eq!(elm.link().written.len(), written, "{what}");
                        }
                    });
                }
            }
        });
    }

    #[test]
    fn a_flipped_carriage_return_leaves_at_cea_unrun() {
        for command in ["ATCEA2A", "ATCEA"] {
            let mut elm = Adapter::Plain.connect(car());
            if command == "ATCEA" {
                read(&mut elm, &sub(0x2A, &DID));
            }
            let next = if command == "ATCEA" {
                engine()
            } else {
                sub(0x2A, &DID)
            };
            // The write after the command's is its carriage return.
            let mut probe = Adapter::Plain.connect(car());
            if command == "ATCEA" {
                read(&mut probe, &sub(0x2A, &DID));
            }
            probe.send(&next).unwrap();
            let at = probe
                .link()
                .writes
                .iter()
                .position(|w| w == command.as_bytes())
                .unwrap()
                + 1;
            elm.link_mut().corrupt_write_at = Some((at, 0, 0x01));
            let from = elm.link().elm.sent.len();
            assert!(elm.send(&next).is_err());
            assert_eq!(sent_since(&elm, from), [], "{command}");
        }
    }
}

mod library {
    use obdcracker_core::uds::DiagnosticSession;
    use obdcracker_transport::Timing;
    use obdcracker_transport::fingerprint::{DidValue, UdsModule};
    use obdcracker_transport::live::{DidPoll, Poller};
    use obdcracker_transport::scan::{DidFormat, ExtraDid, ScanModule, ScanOptions, scan_with};

    use super::*;

    const DIDS: [u16; 3] = [0x0101, 0x0102, 0x0103];

    // Answers any `22` behind 750 with each DID's two bytes, which are the module's address.
    fn answering() -> FakeElm {
        FakeElm::new(Box::new(|header, frame| match (header, frame) {
            (0x750, [address, 0x22, dids @ ..]) => {
                let mut reply = vec![0x62];
                for did in dids.chunks(2) {
                    reply.extend(did);
                    reply.extend([*address; 2]);
                }
                vec![(0x758, reply)]
            }
            _ => Vec::new(),
        }))
    }

    fn module(address: u8) -> UdsModule {
        UdsModule {
            name: format!("body {address:02X}"),
            request_id: 0x750,
            response_id: 0x758,
            address: Some(address),
        }
    }

    #[test]
    fn a_scan_and_a_poll_keep_every_request_to_one_frame() {
        let extra = DIDS.map(|id| ExtraDid {
            id,
            format: DidFormat::Hex,
            length: Some(2),
            session: DiagnosticSession::Default,
        });
        let timing = Timing::default();
        for adapter in ADAPTERS {
            let mut elm = adapter.connect(answering());
            let modules = [0x2A, 0x40].map(|address| ScanModule {
                module: module(address),
                extra_dids: extra.to_vec(),
            });
            let found = scan_with(
                &mut elm,
                &policy(),
                &modules,
                timing,
                &ScanOptions::default(),
            )
            .unwrap();
            for (scanned, address) in found.modules.iter().zip([0x2A, 0x40]) {
                for did in DIDS {
                    let value = Ok(DidValue::Bytes(vec![address; 2]));
                    assert!(
                        scanned.dids.contains(&(did, value)),
                        "{adapter:?} {did:04X}"
                    );
                }
            }

            let polls = [0x2A, 0x40].map(|address| DidPoll {
                module: module(address),
                dids: DIDS.map(|did| (did, Some(2))).to_vec(),
            });
            let mut poller = Poller::new(&policy(), &[], polls.to_vec()).unwrap();
            let sample = poller.poll(&mut elm, timing).unwrap();
            for (answer, address) in sample.dids.iter().zip([0x2A, 0x40]) {
                let split = DIDS.map(|did| (did, vec![address; 2])).to_vec();
                assert_eq!(answer.result.as_ref().unwrap().split, split, "{adapter:?}");
            }

            let mut to_the_modules = 0;
            for (header, frame) in &elm.link().elm.sent {
                if *header == 0x750 {
                    to_the_modules += 1;
                    assert!(matches!(frame[0], 0x2A | 0x40), "{adapter:?} {frame:02X?}");
                    // The address, a length byte the fake strips, and at most 6 bytes.
                    assert!(frame.len() <= 7, "{adapter:?} {frame:02X?}");
                }
            }
            assert!(to_the_modules > 0, "{adapter:?}");
        }
    }
}

mod discovery {
    use super::*;
    use obdcracker_transport::Timing;
    use obdcracker_transport::discover::{Found, discover};

    #[test]
    fn each_command_set_finds_the_modules_behind_one_id_and_leaves_the_engine_answering() {
        let candidates: Vec<ModuleIds> = [0x29, 0x2A, 0x3F, 0x40]
            .map(|address| module(0x750, 0x758, Some(address)))
            .into_iter()
            .collect();
        let policy = Policy::read_only().narrowed_to(&candidates).unwrap();
        for adapter in ADAPTERS {
            let mut elm = adapter.connect(car());
            let found = discover(&mut elm, &policy, &candidates, Timing::default()).unwrap();
            let addresses: Vec<Option<u8>> = found.iter().map(|m: &Found| m.address).collect();
            assert_eq!(addresses, [Some(0x2A), Some(0x40)], "{adapter:?}");
            let frames =
                [0x29, 0x2A, 0x3F, 0x40].map(|address| frame(0x750, &[address, 0x22, 0xF1, 0x87]));
            assert_eq!(elm.link().elm.sent, frames, "{adapter:?}");
            assert_eq!(
                read(&mut elm, &engine()),
                [answer_from(0x7E8, None, 0x7E)],
                "{adapter:?}"
            );
        }
    }
}

// KWP2000 reads are short requests: one frame each, with no `STPX` and no read to warm up.
#[test]
fn kwp2000_reads_send_one_frame_each() {
    let modules = [module(0x7B0, 0x7B8, None), module(0x750, 0x758, Some(0x2A))];
    let policy = Policy::read_only().narrowed_to(&modules).unwrap();
    let target = |name: &str, address: Option<u8>, request_id, response_id| UdsModule {
        name: name.to_owned(),
        request_id,
        response_id,
        address,
    };
    let combination = target("combination", None, 0x7B0, 0x7B8);
    let body = target("body", Some(0x2A), 0x750, 0x758);
    for adapter in ADAPTERS {
        let mut elm = adapter.connect(FakeElm::new(Box::new(|header, frame| {
            match (header, frame) {
                (0x7B0, [0x21, 0x01]) => vec![(0x7B8, vec![0x61, 0x01, 0xAA])],
                (0x750, [0x2A, 0x1A, 0x88]) => vec![(0x758, b"\x5A\x88PART NUMBER".to_vec())],
                _ => Vec::new(),
            }
        })));
        for (module, read, data) in [
            (&combination, Kwp2000Read::Local(0x01), &[0xAA][..]),
            (&body, Kwp2000Read::Identification(0x88), b"\x88PART NUMBER"),
        ] {
            let found = read_local(
                &mut elm,
                &policy,
                module,
                &[read],
                Elm::<FakeLink>::timing(),
            )
            .unwrap();
            assert_eq!(found.reads[0].data, Ok(data.to_vec()), "{adapter:?} {read}");
        }
        assert_eq!(
            elm.link().elm.sent,
            [
                frame(0x7B0, &[0x21, 0x01]),
                frame(0x750, &[0x2A, 0x1A, 0x88])
            ],
            "{adapter:?}"
        );
        let commands = &elm.link().elm.commands;
        assert!(
            commands.iter().all(|command| !command.starts_with("STPX")),
            "{adapter:?} {commands:?}"
        );
    }
}
