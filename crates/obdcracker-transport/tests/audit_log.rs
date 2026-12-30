//! Reading an audit log back: every line `Audited` writes, and nothing it wouldn't.
#![cfg(feature = "serde")]

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use obdcracker_safety::{
    Approved, ApprovedFlowControl, FeedOutcome, ModuleIds, Policy, Protocol, ReplyWindow,
    SupplyVoltage, Target,
};
use obdcracker_transport::audit_log::{self, Record};
use obdcracker_transport::{
    Audited, Error, Heard, LinkEvent, Listen, ListenEnd, ListenFilter, OnFrame, Response,
    Transport, log_failure,
};
use proptest::prelude::*;

fn temp_log(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "obdcracker-transport-audit-log-{}-{name}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

// A transport that does one of everything the audit log records.
#[derive(Default)]
struct Everything {
    events: Vec<LinkEvent>,
    sends: usize,
}

impl Transport for Everything {
    fn send(&mut self, _: &Approved) -> Result<(), Error> {
        self.sends += 1;
        if self.sends > 1 {
            return Err(Error::Adapter("gone \"away\"".to_owned()));
        }
        let at = SystemTime::now();
        self.events = vec![
            LinkEvent::Command {
                at,
                command: "ATSP6".to_owned(),
                answer: vec!["ATSP6".to_owned(), "OK".to_owned()],
            },
            LinkEvent::Unread {
                at,
                line: "7E8 01\\".to_owned(),
            },
            LinkEvent::Status {
                at,
                line: "NO DATA".to_owned(),
            },
            LinkEvent::Frame {
                at,
                sent: true,
                id: 0x7E0,
                data: vec![0x10, 0x09, 0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1],
            },
            LinkEvent::Frame {
                at,
                sent: false,
                id: 0x18DA_F110,
                data: vec![0x30, 0, 0, 0, 0, 0, 0, 0],
            },
            LinkEvent::Setting {
                at,
                name: "stn-segmenting".to_owned(),
                value: "caf0".to_owned(),
            },
            LinkEvent::Lost(3),
        ];
        Ok(())
    }

    fn recv(&mut self, _: Duration) -> Result<Response, Error> {
        Ok(Response::new(0x17FE_0076, vec![0x62, 0xF1, 0x87]))
    }

    fn supply_voltage(&mut self) -> Result<SupplyVoltage, Error> {
        Ok(if self.sends > 0 {
            SupplyVoltage::Unknown
        } else {
            SupplyVoltage::Known { millivolts: 12_600 }
        })
    }

    fn take_events(&mut self) -> Vec<LinkEvent> {
        std::mem::take(&mut self.events)
    }
}

impl Listen for Everything {
    fn listen(
        &mut self,
        _: &ListenFilter,
        _: Duration,
        on_frame: OnFrame<'_>,
    ) -> Result<ListenEnd, Error> {
        let _ = on_frame(&Heard::new(Duration::ZERO, 0x123, false, vec![1, 2]))?;
        let _ = on_frame(&Heard::new(Duration::ZERO, 0x123, true, Vec::new()))?;
        Ok(ListenEnd::Deadline)
    }
}

fn records(log: &[u8]) -> Vec<Record> {
    audit_log::parse(log)
        .unwrap()
        .into_iter()
        .map(|entry| entry.record)
        .collect()
}

#[test]
fn reads_a_line_of_every_kind_audited_writes() {
    let log = temp_log("every-kind");
    let read = Policy::read_only()
        .approve(Protocol::Uds, Target::Physical(0x7E0), &[0x22, 0xF1, 0x87])
        .unwrap();
    {
        let mut audited = Audited::open(&log, Everything::default(), "usb \"serial\"").unwrap();
        audited.supply_voltage().unwrap();
        audited.send(&read).unwrap();
        audited.recv(Duration::ZERO).unwrap();
        audited.supply_voltage().unwrap();
        audited.send(&read).unwrap_err();
        audited
            .listen(&"7XX".parse().unwrap(), Duration::ZERO, &mut |_| {
                Ok(std::ops::ControlFlow::Continue(()))
            })
            .unwrap();
    }
    log_failure(
        &log,
        "tcp",
        Vec::new(),
        "connect",
        &Error::Adapter("no".to_owned()),
    )
    .unwrap();

    let entries = audit_log::parse(&std::fs::read(&log).unwrap()).unwrap();
    for (i, entry) in entries.iter().enumerate() {
        assert_eq!(entry.line, i + 1);
        assert!(entry.ts_ms > 0);
    }
    assert_eq!(entries[0].link, "usb \"serial\"");
    assert_eq!(entries.last().unwrap().link, "tcp");
    let got: Vec<Record> = entries.into_iter().map(|entry| entry.record).collect();
    let request = Record::Tx {
        id: 0x7E0,
        address: None,
        payload: vec![0x22, 0xF1, 0x87],
    };
    assert_eq!(
        got,
        [
            Record::Voltage {
                millivolts: Some(12_600)
            },
            request.clone(),
            Record::Command {
                command: "ATSP6".to_owned(),
                answer: "ATSP6 / OK".to_owned(),
            },
            Record::Unread {
                line: "7E8 01\\".to_owned()
            },
            Record::Status {
                line: "NO DATA".to_owned()
            },
            Record::TxFrame {
                id: 0x7E0,
                payload: vec![0x10, 0x09, 0x22, 0xF1, 0x87, 0xF1, 0x89, 0xF1],
            },
            Record::RxFrame {
                id: 0x18DA_F110,
                payload: vec![0x30, 0, 0, 0, 0, 0, 0, 0],
            },
            Record::Setting {
                name: "stn-segmenting".to_owned(),
                value: "caf0".to_owned(),
            },
            Record::Lost { count: 3 },
            Record::Rx {
                id: 0x17FE_0076,
                address: None,
                payload: vec![0x62, 0xF1, 0x87],
            },
            Record::Voltage { millivolts: None },
            request,
            Record::Failed {
                op: "send".to_owned(),
                id: Some(0x7E0),
                error: "adapter error: gone \"away\"".to_owned(),
            },
            Record::Heard {
                id: 0x123,
                extended: false,
                data: vec![1, 2],
            },
            Record::Heard {
                id: 0x123,
                extended: true,
                data: Vec::new(),
            },
            Record::Failed {
                op: "connect".to_owned(),
                id: None,
                error: "adapter error: no".to_owned(),
            },
        ]
    );
}

// Takes any request and answers from the address it went to.
#[derive(Default)]
struct Answering(Option<(u32, Option<u8>)>);

impl Transport for Answering {
    fn send(&mut self, request: &Approved) -> Result<(), Error> {
        self.0 = request
            .reply_id()
            .map(|id| (id, request.target().extended_address()));
        Ok(())
    }

    fn recv(&mut self, _: Duration) -> Result<Response, Error> {
        let (id, address) = self.0.take().ok_or(Error::Timeout)?;
        Ok(Response::new(id, vec![0x62, 0xF1, 0x87]).with_address(address))
    }
}

#[test]
fn a_sub_addressed_modules_lines_hold_its_address_and_others_stay_as_they_were() {
    let log = temp_log("address");
    let policy = Policy::read_only()
        .narrowed_to(&[
            ModuleIds {
                request: 0x750,
                reply: 0x758,
                address: Some(0x2A),
            },
            ModuleIds {
                request: 0x7E0,
                reply: 0x7E8,
                address: None,
            },
        ])
        .unwrap();
    {
        let mut audited = Audited::open(&log, Answering::default(), "sim").unwrap();
        for target in [
            Target::physical_extended(0x750, 0x2A),
            Target::Physical(0x7E0),
        ] {
            let read = policy
                .approve(Protocol::Uds, target, &[0x22, 0xF1, 0x87])
                .unwrap();
            audited.send(&read).unwrap();
            audited.recv(Duration::ZERO).unwrap();
        }
    }
    let written = std::fs::read(&log).unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&written)
        .unwrap()
        .lines()
        .map(|line| line.split_once(',').unwrap().1)
        .collect();
    assert_eq!(
        lines,
        [
            r#""dir":"tx","id":"750","address":"2A","payload":"22 F1 87","link":"sim"}"#,
            r#""dir":"rx","id":"758","address":"2A","payload":"62 F1 87","link":"sim"}"#,
            r#""dir":"tx","id":"7E0","payload":"22 F1 87","link":"sim"}"#,
            r#""dir":"rx","id":"7E8","payload":"62 F1 87","link":"sim"}"#,
        ]
    );
    let addresses: Vec<Option<u8>> = records(&written)
        .into_iter()
        .map(|record| match record {
            Record::Tx { address, .. } | Record::Rx { address, .. } => address,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(addresses, [Some(0x2A), Some(0x2A), None, None]);
}

// A sub-addressed module's long reply, as a raw-CAN backend receives it: its flow control is
// reported, then the reply arrives.
struct LongSubReply(Option<Approved>);

impl Transport for LongSubReply {
    fn send(&mut self, request: &Approved) -> Result<(), Error> {
        self.0 = Some(request.clone());
        Ok(())
    }

    fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
        self.recv_logged(timeout, &mut |_| Ok(()))
    }

    fn recv_logged(
        &mut self,
        _: Duration,
        before_send: &mut dyn FnMut(&ApprovedFlowControl) -> Result<(), Error>,
    ) -> Result<Response, Error> {
        let request = self.0.take().ok_or(Error::Timeout)?;
        let first = [0x2A, 0x10, 0x07, 0x62, 0xF1, 0x87, 1, 2];
        match ReplyWindow::open(&request).unwrap().feed(0x758, &first) {
            Ok(FeedOutcome::SendFlowControl(token)) => before_send(&token)?,
            other => panic!("{other:?}"),
        }
        Ok(Response::new(0x758, vec![0x62, 0xF1, 0x87, 1, 2, 3, 4]).with_address(Some(0x2A)))
    }
}

#[test]
fn a_sub_addressed_request_flow_control_and_reply_read_back() {
    let log = temp_log("sub-flow-control");
    let request = Policy::read_only()
        .narrowed_to(&[ModuleIds {
            request: 0x750,
            reply: 0x758,
            address: Some(0x2A),
        }])
        .unwrap()
        .approve(
            Protocol::Uds,
            Target::physical_extended(0x750, 0x2A),
            &[0x22, 0xF1, 0x87],
        )
        .unwrap();
    {
        let mut audited = Audited::open(&log, LongSubReply(None), "gsusb").unwrap();
        audited.send(&request).unwrap();
        audited.recv(Duration::ZERO).unwrap();
    }
    let got: Vec<_> = records(&std::fs::read(&log).unwrap())
        .into_iter()
        .map(|record| match record {
            Record::Tx {
                id,
                address,
                payload,
            } => ("tx", id, address, payload),
            Record::Rx {
                id,
                address,
                payload,
            } => ("rx", id, address, payload),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        got,
        [
            ("tx", 0x750, Some(0x2A), vec![0x22, 0xF1, 0x87]),
            ("tx", 0x750, Some(0x2A), vec![0x30, 0x00, 0x00]),
            ("rx", 0x758, Some(0x2A), vec![0x62, 0xF1, 0x87, 1, 2, 3, 4]),
        ]
    );
}

#[test]
fn an_address_is_read_only_as_the_log_writes_it() {
    let with =
        |address: &str| TX.replace(r#""payload""#, &format!(r#""address":{address},"payload""#));
    for (text, address) in [(r#""00""#, 0x00), (r#""0F""#, 0x0F), (r#""FF""#, 0xFF)] {
        let got = records(with(text).as_bytes());
        assert!(
            matches!(&got[..], [Record::Tx { address: Some(a), .. }] if *a == address),
            "{got:?}"
        );
    }
    for bad in [
        r#""0f""#,
        r#""F""#,
        r#""00F""#,
        r#""+F""#,
        r#""100""#,
        r#""""#,
        r#""2A ""#,
        "15",
        "null",
        r#""2A","address":"2A""#,
    ] {
        refusal(with(bad).as_bytes());
    }
    // Only a request or a reply has one.
    for line in [
        r#"{"ts_ms":1,"dir":"tx_frame","id":"750","address":"2A","payload":"","link":"sim"}"#,
        r#"{"ts_ms":1,"dir":"rx_frame","id":"758","address":"2A","payload":"","link":"sim"}"#,
        r#"{"ts_ms":1,"dir":"err","op":"send","id":"750","address":"2A","error":"","link":"sim"}"#,
        r#"{"ts_ms":1,"dir":"heard","id":"750","address":"2A","payload":"","link":"sim"}"#,
    ] {
        refusal(line.as_bytes());
    }
}

const TX: &str = r#"{"ts_ms":1,"dir":"tx","id":"7E0","payload":"22 F1 87","link":"sim"}"#;

#[test]
fn an_empty_log_has_no_entries() {
    assert_eq!(records(b""), []);
}

#[test]
fn reads_windows_line_ends_and_a_last_line_without_one() {
    let unix = format!("{TX}\n{TX}\n");
    let windows = format!("{TX}\r\n{TX}\r\n");
    let unended = format!("{TX}\n{TX}");
    assert_eq!(records(unix.as_bytes()).len(), 2);
    assert_eq!(records(windows.as_bytes()), records(unix.as_bytes()));
    assert_eq!(records(unended.as_bytes()), records(unix.as_bytes()));
}

// The line number of the refusal of `bad` as a log's second line, and its text.
fn refusal(bad: &[u8]) -> String {
    let mut log = format!("{TX}\n").into_bytes();
    log.extend_from_slice(bad);
    log.push(b'\n');
    log.extend_from_slice(TX.as_bytes());
    let error = audit_log::parse(&log).expect_err(&String::from_utf8_lossy(bad));
    assert_eq!(error.line, 2, "{error}");
    let text = error.to_string();
    assert!(text.starts_with("line 2: "), "{text}");
    text
}

#[test]
fn refuses_a_truncated_last_line_with_its_number() {
    for end in 1..TX.len() {
        let log = format!("{TX}\n{}", &TX[..end]);
        assert_eq!(
            audit_log::parse(log.as_bytes()).expect_err(&log).line,
            2,
            "{log}"
        );
    }
}

#[test]
fn refuses_what_audited_doesnt_write() {
    let with = |from: &str, to: &str| {
        assert!(TX.contains(from), "{from}");
        TX.replace(from, to)
    };
    let bad = [
        String::new(),
        " ".to_owned(),
        "[]".to_owned(),
        "\"SECRET\"".to_owned(),
        "null".to_owned(),
        format!("{TX}{TX}"),
        with(r#""dir":"tx""#, r#""dir":"SECRET""#),
        with(r#""dir":"tx","#, ""),
        with(r#""dir":"tx""#, r#""dir":"tx","dir":"rx""#),
        with(r#""id":"7E0""#, r#""id":"7E0","id":"7E0""#),
        with(r#""link":"sim""#, r#""link":"sim","SECRET":1"#),
        with(r#""link":"sim""#, r#""link":1"#),
        with(r#","link":"sim""#, ""),
        with(r#""ts_ms":1,"#, ""),
        with(r#""ts_ms":1"#, r#""ts_ms":-1"#),
        with(r#""ts_ms":1"#, r#""ts_ms":1.5"#),
        with("7E0", "7e0"),
        with("7E0", "07E0"),
        with("7E0", "E0"),
        with("7E0", "+7E"),
        with("7E0", "0x7E0"),
        with("7E0", "20000000"),
        with("7E0", ""),
        with(r#""id":"7E0""#, r#""id":2016"#),
        with("22 F1 87", "22 F1 8"),
        with("22 F1 87", "22 F1 87 "),
        with("22 F1 87", "22  F1 87"),
        with("22 F1 87", "22F187"),
        with("22 F1 87", "22 f1 87"),
        with("22 F1 87", "22 F1 G7"),
        with("22 F1 87", "22 F1 +7"),
        with(r#""payload":"22 F1 87","#, ""),
        r#"{"ts_ms":1,"dir":"voltage","link":"sim"}"#.to_owned(),
        r#"{"ts_ms":1,"dir":"voltage","millivolts":4294967296,"link":"sim"}"#.to_owned(),
        r#"{"ts_ms":1,"dir":"voltage","millivolts":"12600","link":"sim"}"#.to_owned(),
        r#"{"ts_ms":1,"dir":"heard","id":"800","payload":"","link":"sim"}"#.to_owned(),
        r#"{"ts_ms":1,"dir":"heard","id":"0123","payload":"","link":"sim"}"#.to_owned(),
        r#"{"ts_ms":1,"dir":"lost","count":-1,"link":"sim"}"#.to_owned(),
    ];
    for line in bad {
        let text = refusal(line.as_bytes());
        // A line can hold a VIN, so the error says where and why without quoting it.
        assert!(!text.contains("SECRET"), "{line}: {text}");
    }
    refusal(b"{\"ts_ms\":1,\"dir\":\"status\",\"line\":\"\xff\",\"link\":\"sim\"}");
}

proptest! {
    #[test]
    fn never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = audit_log::parse(&bytes);
    }

    #[test]
    fn never_panics_on_a_damaged_line(at in 0..TX.len(), byte in any::<u8>()) {
        let mut line = TX.as_bytes().to_vec();
        line[at] = byte;
        let _ = audit_log::parse(&line);
    }
}
