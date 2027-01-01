//! The simulated Venza against the replies the car sent (#401), both ways.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{Recorded, ask, recorded};
use obdcracker_profile::{Profile, Protocol as ModuleProtocol};
use obdcracker_safety::Target;
use obdcracker_sim::SimBus;

const REPLIES: &str = include_str!("../../obdcracker-profile/tests/data/venza-replies.txt");
const FIXTURE: &str = include_str!("../fixtures/venza.toml");

#[test]
fn modules_answer_what_the_car_answered() {
    let profile = Profile::builtin("venza").unwrap();
    let mut car = SimBus::builtin("venza").unwrap();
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
        // The fixture lists none of the Venza's kwp2000 modules.
        if module.protocol != ModuleProtocol::Uds {
            continue;
        }
        let target = match module.extended_address {
            Some(address) => Target::physical_extended(module.request_id, address),
            None => Target::Physical(module.request_id),
        };
        assert_eq!(
            ask("venza", &mut car, target, &exchange.request),
            [(exchange.source, exchange.address, exchange.reply)],
            "{} {:02X?}",
            module.name,
            exchange.request
        );
        asked += 1;
    }
    // 37 modules, 14 DIDs and 2 DTC reports each, and the one read of two DIDs.
    assert_eq!(asked, 37 * 16 + 1);
}

#[test]
fn obd_ecus_answer_what_the_car_answered() {
    let mut car = SimBus::builtin("venza").unwrap();
    let mut broadcasts: BTreeMap<Vec<u8>, BTreeMap<u32, Vec<u8>>> = BTreeMap::new();
    for exchange in recorded(REPLIES) {
        if exchange.request[0] < 0x10 {
            broadcasts
                .entry(exchange.request)
                .or_default()
                .insert(exchange.source, exchange.reply);
        }
    }
    for (request, car_replies) in broadcasts {
        let replies: BTreeMap<u32, Vec<u8>> =
            ask("venza", &mut car, Target::ObdFunctional, &request)
                .into_iter()
                .map(|(source, _, reply)| (source, reply))
                .collect();
        // The car also lists mode 09 PIDs a fixture has no key for.
        if request == [0x09, 0x00] {
            assert!(replies.keys().eq(car_replies.keys()), "{replies:X?}");
            for (source, reply) in &replies {
                let car_reply = &car_replies[source];
                assert!(
                    reply.len() == car_reply.len()
                        && reply
                            .iter()
                            .zip(car_reply)
                            .skip(2)
                            .all(|(a, b)| a & !b == 0),
                    "{source:X}: {reply:02X?} lists more than {car_reply:02X?}"
                );
            }
            continue;
        }
        assert_eq!(replies, car_replies, "{request:02X?}");
    }
    let ecus: Vec<u32> = ask("venza", &mut car, Target::ObdFunctional, &[0x01, 0x00])
        .into_iter()
        .map(|(source, _, _)| source)
        .collect();
    assert_eq!(ecus, [0x7E8, 0x7EA, 0x7EB, 0x7ED, 0x7EE]);
}

// What the replay above can't see: a fixture entry the car was never asked about or never showed.
#[test]
fn the_fixture_holds_nothing_the_car_didnt_show() {
    let profile = Profile::builtin("venza").unwrap();
    let recorded = recorded(REPLIES);
    let fixture: toml::Table = toml::from_str(FIXTURE).unwrap();
    let ecus = fixture["ecu"].as_array().unwrap();
    let simulated: BTreeSet<&str> = ecus
        .iter()
        .map(|ecu| ecu["module"].as_str().unwrap())
        .collect();
    let uds: BTreeSet<&str> = profile
        .modules
        .iter()
        .filter(|m| m.protocol == ModuleProtocol::Uds)
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(simulated, uds);
    let integers = |ecu: &toml::Value, key: &str| -> Vec<i64> {
        ecu.get(key)
            .and_then(toml::Value::as_array)
            .map(|list| list.iter().map(|v| v.as_integer().unwrap()).collect())
            .unwrap_or_default()
    };
    for ecu in ecus {
        let name = ecu["module"].as_str().unwrap();
        let module = profile.module(name).unwrap();
        assert!(ecu.get("obd").is_none(), "{name}");
        let replies: Vec<&Recorded> = recorded
            .iter()
            .filter(|r| r.source == module.response_id && r.address == module.extended_address)
            .collect();
        // Only the two reports the session asked for.
        let reports = integers(ecu, "dtc_reports");
        assert!(
            !reports.is_empty() && reports.iter().all(|report| matches!(report, 1 | 2)),
            "{name}: {reports:?}"
        );
        let tables = |key: &str| {
            ecu.get(key)
                .and_then(toml::Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        for did in tables("did") {
            let id = u16::try_from(did["id"].as_integer().unwrap()).unwrap();
            let [high, low] = id.to_be_bytes();
            assert!(
                replies
                    .iter()
                    .any(|r| r.reply.starts_with(&[0x62, high, low])),
                "{name}: the car sent no DID {id:04X}"
            );
        }
        let hex = |value: &toml::Value| -> Vec<u8> {
            value
                .as_str()
                .unwrap()
                .split(' ')
                .map(|byte| u8::from_str_radix(byte, 16).unwrap())
                .collect()
        };
        for raw in tables("raw") {
            let (request, reply) = (hex(&raw["request"]), hex(&raw["reply"]));
            assert!(
                replies
                    .iter()
                    .any(|r| r.request == request && r.reply == reply),
                "{name}: the car never answered {request:02X?} with {reply:02X?}"
            );
        }
        for dtc in tables("dtc") {
            let code = u32::try_from(dtc["code"].as_integer().unwrap()).unwrap();
            let status = u8::try_from(dtc["status"].as_integer().unwrap()).unwrap();
            let [_, a, b, c] = code.to_be_bytes();
            assert!(
                replies.iter().any(|r| r.reply.starts_with(&[0x59, 0x02])
                    && r.reply[3..].chunks(4).any(|dtc| dtc == [a, b, c, status])),
                "{name}: the car sent no DTC {code:06X} with status {status:02X}"
            );
        }
    }
}
