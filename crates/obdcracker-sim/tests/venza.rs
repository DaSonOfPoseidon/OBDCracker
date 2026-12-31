//! The simulated Venza against the replies the car sent (#401), both ways.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use obdcracker_profile::{Profile, Protocol as ModuleProtocol};
use obdcracker_safety::{Policy, Protocol, Target};
use obdcracker_sim::SimBus;
use obdcracker_transport::Transport;

const REPLIES: &str = include_str!("../../obdcracker-profile/tests/data/venza-replies.txt");
const FIXTURE: &str = include_str!("../fixtures/venza.toml");

struct Recorded {
    source: u32,
    address: Option<u8>,
    request: Vec<u8>,
    reply: Vec<u8>,
}

fn recorded() -> Vec<Recorded> {
    let bytes = |text: &str| -> Vec<u8> {
        text.split(' ')
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect()
    };
    REPLIES
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (source, exchange) = line.split_once(' ').unwrap();
            let (request, reply) = exchange.split_once(" > ").unwrap();
            let (id, address) = source
                .split_once('/')
                .map_or((source, None), |(id, address)| (id, Some(address)));
            Recorded {
                source: u32::from_str_radix(id, 16).unwrap(),
                address: address.map(|a| u8::from_str_radix(a, 16).unwrap()),
                request: bytes(request),
                reply: bytes(reply),
            }
        })
        .collect()
}

// Through the policy narrowed to the profile, which alone reaches a module behind 0x750.
fn ask(car: &mut SimBus, target: Target, request: &[u8]) -> Vec<(u32, Option<u8>, Vec<u8>)> {
    let request = Profile::builtin("venza")
        .unwrap()
        .narrow(Policy::read_only())
        .unwrap()
        .approve(Protocol::Uds, target, request)
        .unwrap();
    car.send(&request).unwrap();
    std::iter::from_fn(|| car.recv(Duration::ZERO).ok())
        .map(|reply| (reply.source, reply.address, reply.payload))
        .collect()
}

#[test]
fn modules_answer_what_the_car_answered() {
    let profile = Profile::builtin("venza").unwrap();
    let mut car = SimBus::builtin("venza").unwrap();
    let mut asked = 0;
    for exchange in recorded() {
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
            ask(&mut car, target, &exchange.request),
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
    for exchange in recorded() {
        if exchange.request[0] < 0x10 {
            broadcasts
                .entry(exchange.request)
                .or_default()
                .insert(exchange.source, exchange.reply);
        }
    }
    for (request, car_replies) in broadcasts {
        let replies: BTreeMap<u32, Vec<u8>> = ask(&mut car, Target::ObdFunctional, &request)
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
    let ecus: Vec<u32> = ask(&mut car, Target::ObdFunctional, &[0x01, 0x00])
        .into_iter()
        .map(|(source, _, _)| source)
        .collect();
    assert_eq!(ecus, [0x7E8, 0x7EA, 0x7EB, 0x7ED, 0x7EE]);
}

// What the replay above can't see: a fixture entry the car was never asked about or never showed.
#[test]
fn the_fixture_holds_nothing_the_car_didnt_show() {
    let profile = Profile::builtin("venza").unwrap();
    let recorded = recorded();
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
