//! The simulated Camry against the replies the car sent (#96), both ways.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{ask, recorded};
use obdcracker_profile::{Profile, Protocol as ModuleProtocol};
use obdcracker_safety::Target;
use obdcracker_sim::SimBus;

const REPLIES: &str = include_str!("../../obdcracker-profile/tests/data/camry-replies.txt");
const FIXTURE: &str = include_str!("../fixtures/camry.toml");

#[test]
fn modules_answer_what_the_car_answered() {
    let profile = Profile::builtin("camry").unwrap();
    let mut car = SimBus::builtin("camry").unwrap();
    let mut asked = 0;
    for exchange in recorded(REPLIES) {
        if exchange.request[0] < 0x10 {
            continue;
        }
        let module = profile
            .modules
            .iter()
            .find(|m| m.response_id == exchange.source && m.extended_address == exchange.address)
            .unwrap();
        let target = match module.extended_address {
            Some(address) => Target::physical_extended(module.request_id, address),
            None => Target::Physical(module.request_id),
        };
        assert_eq!(
            ask("camry", &mut car, target, &exchange.request),
            [(exchange.source, exchange.address, exchange.reply)],
            "{} {:02X?}",
            module.name,
            exchange.request
        );
        asked += 1;
    }
    // 15 modules, 14 DIDs and 2 DTC reports each.
    assert_eq!(asked, 15 * 16);
}

#[test]
fn the_engine_answers_obd_as_the_car_did() {
    let mut car = SimBus::builtin("camry").unwrap();
    let mut broadcasts = 0;
    for exchange in recorded(REPLIES) {
        if exchange.request[0] >= 0x10 {
            continue;
        }
        let replies = ask("camry", &mut car, Target::ObdFunctional, &exchange.request);
        // The car also lists mode 09 PIDs a fixture has no key for.
        if exchange.request == [0x09, 0x00] {
            let [(source, _, reply)] = &replies[..] else {
                panic!("{replies:X?}");
            };
            assert!(
                *source == exchange.source
                    && reply.len() == exchange.reply.len()
                    && reply
                        .iter()
                        .zip(&exchange.reply)
                        .skip(2)
                        .all(|(a, b)| a & !b == 0),
                "{reply:02X?} lists more than {:02X?}",
                exchange.reply
            );
        } else {
            assert_eq!(
                replies,
                [(exchange.source, None, exchange.reply)],
                "{:02X?}",
                exchange.request
            );
        }
        broadcasts += 1;
    }
    assert!(broadcasts > 50, "{broadcasts}");
}

// What the replay above can't see: a fixture entry the car was never asked about or never showed.
#[test]
fn the_fixture_holds_nothing_the_car_didnt_show() {
    let profile = Profile::builtin("camry").unwrap();
    let recorded = recorded(REPLIES);
    let fixture: toml::Table = toml::from_str(FIXTURE).unwrap();
    assert_eq!(
        fixture.keys().map(String::as_str).collect::<Vec<_>>(),
        ["ecu"]
    );
    let ecus = fixture["ecu"].as_array().unwrap();
    let simulated: BTreeSet<&str> = ecus
        .iter()
        .map(|ecu| ecu["module"].as_str().unwrap())
        .collect();
    let listed: BTreeSet<&str> = profile.modules.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(simulated, listed);
    // The codes each module refused UDS with.
    let mut refused: BTreeMap<(u32, Option<u8>), BTreeSet<u8>> = BTreeMap::new();
    for exchange in &recorded {
        if let [0x7F, _, code] = exchange.reply[..] {
            refused
                .entry((exchange.source, exchange.address))
                .or_default()
                .insert(code);
        }
    }
    for ecu in ecus {
        let ecu = ecu.as_table().unwrap();
        let name = ecu["module"].as_str().unwrap();
        let module = profile.module(name).unwrap();
        // No module sent a DID or a DTC, so there is nothing else to hold.
        for key in ecu.keys() {
            assert!(
                matches!(key.as_str(), "module" | "refuses_with" | "obd"),
                "{name}: {key}"
            );
        }
        assert_eq!(ecu.contains_key("obd"), name == "engine", "{name}");
        // A kwp2000 module refuses with 11 unless told otherwise.
        let code = ecu
            .get("refuses_with")
            .map(|code| code.as_integer().unwrap());
        assert_eq!(
            code.is_some(),
            module.protocol == ModuleProtocol::Uds,
            "{name}"
        );
        let code = u8::try_from(code.unwrap_or(0x11)).unwrap();
        assert_eq!(
            refused[&(module.response_id, module.extended_address)],
            BTreeSet::from([code]),
            "{name}"
        );
    }
}
