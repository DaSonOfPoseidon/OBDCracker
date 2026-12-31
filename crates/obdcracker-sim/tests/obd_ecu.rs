//! `[[obd_ecu]]`: simulated ECUs that answer OBD-II only, which the profile doesn't list.

use std::time::Duration;

use obdcracker_profile::Profile;
use obdcracker_safety::{Policy, Protocol, Target};
use obdcracker_sim::{Fault, FixtureError, SimBus};
use obdcracker_transport::Transport;

const PROFILE: &str = r#"
name = "one listed module"
bitrate = 500000

[[module]]
name = "transmission"
request_id = 0x7E1
response_id = 0x7E9
protocol = "uds"
"#;

const FIXTURE: &str = r#"
[[obd_ecu]]
request_id = 0x7E2
[obd_ecu.obd.pids]
"0D" = "22"

[[obd_ecu]]
request_id = 0x7E0
[obd_ecu.obd.pids]
"0C" = "0C 80"
"#;

fn car_with(profile: &str, fixture: &str) -> Result<SimBus, FixtureError> {
    SimBus::new(&Profile::from_toml(profile).unwrap(), fixture)
}

fn ask(car: &mut SimBus, target: Target, request: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let request = Policy::read_only()
        .approve(Protocol::Uds, target, request)
        .unwrap();
    car.send(&request).unwrap();
    std::iter::from_fn(|| car.recv(Duration::ZERO).ok())
        .map(|reply| (reply.source, reply.payload))
        .collect()
}

#[test]
fn answers_the_broadcast_and_its_own_request_id() {
    let mut car = car_with(PROFILE, FIXTURE).unwrap();
    // Every ECU answers, in fixture order.
    let sources: Vec<u32> = ask(&mut car, Target::ObdFunctional, &[0x01, 0x00])
        .into_iter()
        .map(|(source, _)| source)
        .collect();
    assert_eq!(sources, [0x7EA, 0x7E8]);
    assert_eq!(
        ask(&mut car, Target::Physical(0x7E0), &[0x01, 0x0C]),
        [(0x7E8, vec![0x41, 0x0C, 0x0C, 0x80])]
    );
    // A mode it doesn't support, asked directly and by broadcast.
    assert_eq!(
        ask(&mut car, Target::Physical(0x7E0), &[0x07]),
        [(0x7E8, vec![0x7F, 0x07, 0x11])]
    );
    assert_eq!(ask(&mut car, Target::ObdFunctional, &[0x07]), []);
    car.ecu_mut("obd 7E0")
        .unwrap()
        .set_fault(Some(Fault::Silent));
    assert_eq!(ask(&mut car, Target::Physical(0x7E0), &[0x01, 0x0C]), []);
}

#[test]
fn says_nothing_to_uds_services() {
    let mut car = car_with(PROFILE, FIXTURE).unwrap();
    for request in [
        &[0x10, 0x03][..],
        &[0x19, 0x02, 0xAF],
        &[0x22, 0xF1, 0x87],
        &[0x3E, 0x00],
    ] {
        assert_eq!(
            ask(&mut car, Target::Physical(0x7E0), request),
            [],
            "{request:02X?}"
        );
    }
}

#[test]
fn its_request_id_is_one_of_the_obd_ones() {
    for id in [0, 0x700, 0x7DF, 0x7E8, 0x10_07E0] {
        let fixture = format!("[[obd_ecu]]\nrequest_id = {id}\nobd = {{}}\n");
        assert!(
            matches!(car_with(PROFILE, &fixture), Err(FixtureError::Value(_))),
            "{id:X}"
        );
    }
    for id in [0x7E0, 0x7E7] {
        let fixture = format!("[[obd_ecu]]\nrequest_id = {id}\nobd = {{}}\n");
        assert!(car_with(PROFILE, &fixture).is_ok(), "{id:X}");
    }
}

#[test]
fn is_listed_once_with_obd_data_and_nothing_else() {
    let twice = "[[obd_ecu]]\nrequest_id = 0x7E0\nobd = {}\n".repeat(2);
    assert!(matches!(
        car_with(PROFILE, &twice),
        Err(FixtureError::Value(_))
    ));
    for fixture in [
        "[[obd_ecu]]\nrequest_id = 0x7E0\n",
        "[[obd_ecu]]\nobd = {}\n",
        "[[obd_ecu]]\nrequest_id = 0x7E0\nobd = {}\nmodule = \"transmission\"\n",
    ] {
        assert!(
            matches!(car_with(PROFILE, fixture), Err(FixtureError::Toml(_))),
            "{fixture}"
        );
    }
    let bad_pid = "[[obd_ecu]]\nrequest_id = 0x7E0\nobd = { pids = { \"0C\" = \"0C\" } }\n";
    assert!(matches!(
        car_with(PROFILE, bad_pid),
        Err(FixtureError::Value(_))
    ));
}

#[test]
fn takes_no_id_or_name_a_profile_module_has() {
    let fixture = "[[obd_ecu]]\nrequest_id = 0x7E0\nobd = {}\n";
    let module = |name: &str, request_id: u32, response_id: u32| {
        format!(
            "name = \"car\"\nbitrate = 500000\n[[module]]\nname = \"{name}\"\n\
             request_id = {request_id}\nresponse_id = {response_id}\nprotocol = \"uds\"\n"
        )
    };
    // Either of the module's IDs on either of the ECU's two, and the name the ECU goes by.
    for profile in [
        module("a", 0x7E0, 0x7F0),
        module("a", 0x7E8, 0x7F0),
        module("a", 0x701, 0x7E0),
        module("a", 0x701, 0x7E8),
        module("obd 7E0", 0x701, 0x709),
    ] {
        assert!(
            matches!(car_with(&profile, fixture), Err(FixtureError::Value(_))),
            "{profile}"
        );
    }
    assert!(car_with(&module("a", 0x701, 0x709), fixture).is_ok());
}
