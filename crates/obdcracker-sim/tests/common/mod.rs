//! A car's recorded replies (`obdcracker-profile/tests/data/`), and asking its simulated self.

use std::time::Duration;

use obdcracker_profile::Profile;
use obdcracker_safety::{Policy, Protocol, Target};
use obdcracker_sim::SimBus;
use obdcracker_transport::Transport;

pub struct Recorded {
    pub source: u32,
    pub address: Option<u8>,
    pub request: Vec<u8>,
    pub reply: Vec<u8>,
}

pub fn recorded(replies: &str) -> Vec<Recorded> {
    let bytes = |text: &str| -> Vec<u8> {
        text.split(' ')
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect()
    };
    replies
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

// Through the policy narrowed to the built-in profile, which alone reaches a module behind 0x750.
pub fn ask(
    builtin: &str,
    car: &mut SimBus,
    target: Target,
    request: &[u8],
) -> Vec<(u32, Option<u8>, Vec<u8>)> {
    let request = Profile::builtin(builtin)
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
