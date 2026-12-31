//! The ELM327/STN driver reading a module behind a sub-address (ISO-TP extended addressing),
//! against the fake adapter.

mod support;

use support::fake_elm::{FakeElm, printed_lines};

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
