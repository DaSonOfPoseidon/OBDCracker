//! Drafts a vehicle profile from an audit log, offline: the modules that answered and the DIDs
//! they gave, to be reviewed before use. The rules are in
//! [`docs/profiles.md#drafting-a-profile`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#drafting-a-profile).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::RangeInclusive;

use obdcracker_core::obd;
use obdcracker_core::response::{self, Error as ReplyError, Nrc};
use obdcracker_core::uds;
use obdcracker_profile::draft::Draft;
use obdcracker_profile::{
    Decode, DidDef, DidSession, Module, Profile, ProfileError, Protocol, VinRule, standard_decode,
};
use obdcracker_safety::{ModuleIds, NarrowingError, Policy};

use crate::audit_log::{Entry, Record};
use crate::fingerprint::id_label;

const FUNCTIONAL: u32 = 0x7DF;
// The request IDs ISO 15765-4 pairs with the reply IDs 8 above them.
const OBD_REPLIES: RangeInclusive<u32> = 0x7E8..=0x7EF;
const PROFILE_IDS: RangeInclusive<u32> = 0x700..=0x7FF;
const LAST_OBD_SERVICE: u8 = 0x0A;
// Where VW TP2.0 channel setups go.
const TP20_SETUP: u32 = 0x200;
// How long a module must be quiet to be taken as out of the extended session: twice ISO 14229-2's
// S3 server time, for one that keeps the session somewhat longer than the standard's 5 s.
const SESSION_LAPSE_MS: u64 = 10_000;
const BAD_VIN: &str = "a VIN reply that holds no valid VIN was ignored";

/// What the log can't say.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// The profile's name.
    pub name: String,
    /// The bus's bitrate, needed unless the log shows an ELM327/STN adapter setting its
    /// protocol.
    pub bitrate: Option<u32>,
}

impl Options {
    /// A draft of this name, with no bitrate given.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            bitrate: None,
        }
    }
}

/// Why no profile could be drafted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DraftError {
    /// The log holds no request.
    NoRequests,
    /// Neither the log nor [`Options::bitrate`] says the bus's bitrate.
    NoBitrate,
    /// [`Options::bitrate`] isn't what the log's adapter was set to.
    Bitrate {
        /// The log's.
        log: u32,
        /// The one given.
        given: u32,
    },
    /// The log holds two different VINs, so it isn't one car's. The VINs aren't kept.
    TwoVins {
        /// The line with the first VIN.
        first_line: usize,
        /// The first line with another.
        line: usize,
    },
    /// The draft isn't a valid profile, such as one with a name no profile takes.
    Profile(ProfileError),
}

impl fmt::Display for DraftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRequests => f.write_str("the log holds no request"),
            Self::NoBitrate => f.write_str(
                "the log doesn't say the bus's bitrate (only an ELM327/STN session does), so give \
                 it: 250000 or 500000",
            ),
            Self::Bitrate { log, given } => write!(
                f,
                "the log's adapter was set to {log} bit/s, not the {given} given"
            ),
            Self::TwoVins { first_line, line } => write!(
                f,
                "lines {first_line} and {line} give two different VINs, and a profile is of one \
                 car: draft from one car's log"
            ),
            Self::Profile(e) => write!(f, "the draft isn't a valid profile: {e}"),
        }
    }
}

impl std::error::Error for DraftError {}

/// Drafts a profile from a log's entries ([`crate::audit_log::parse`]). It holds no value the car
/// gave, and of a VIN only the manufacturer code.
///
/// # Errors
///
/// [`DraftError`]: the log holds no request, two VINs or no bitrate, or the draft wouldn't be a
/// valid profile.
pub fn from_log(entries: &[Entry], options: &Options) -> Result<Draft, DraftError> {
    let mut log = Log::default();
    for entry in entries {
        match &entry.record {
            Record::Tx {
                id,
                address,
                payload,
            } => log.request(*id, *address, payload, entry.ts_ms),
            Record::Rx {
                id,
                address,
                payload,
            } => log.reply(*id, *address, payload, entry)?,
            Record::Command { command, answer } => log.command(command, answer),
            _ => {}
        }
    }
    log.draft(options)
}

// The request replies are matched against.
struct Request<'a> {
    id: u32,
    // The extended address, if the module is behind one.
    address: Option<u8>,
    payload: &'a [u8],
    // The modules that said response-pending to it.
    pending: BTreeSet<u32>,
    // Whether the module may have been in the extended session before this request.
    was_extended: bool,
}

// The values one DID was read with.
struct Samples {
    length: usize,
    same_length: bool,
    printable: bool,
}

// The request ID, reply ID and extended address one module answered with.
type Pair = (u32, u32, Option<u8>);

// Refusals of a UDS read that don't show the module speaks UDS.
#[derive(Default)]
struct Unconfirming {
    unsupported: bool,
    rejected: bool,
}

// What one such pairing showed.
#[derive(Default)]
struct Seen {
    uds: bool,
    unconfirming: Unconfirming,
    obd: bool,
    dids: BTreeMap<u16, Samples>,
    extended_dids: BTreeSet<u16>,
    grouped_dids: BTreeSet<u16>,
    // Text DIDs of ISO 14229-1 answered with something else.
    malformed_dids: BTreeSet<u16>,
    // DIDs answered with no data.
    empty_dids: BTreeSet<u16>,
    // DIDs asked for alone, and of those the ones refused and the ones answered "busy".
    asked_alone: BTreeSet<u16>,
    refused_dids: BTreeSet<u16>,
    busy_dids: BTreeSet<u16>,
    // The VIN DID, asked for alone, was answered with no VIN and no filler for one.
    bad_vin: bool,
}

impl Seen {
    // Counts what a final reply to a UDS read showed of the protocol.
    fn uds_read(&mut self, refusal: Option<Nrc>) {
        match refusal {
            Some(Nrc::ServiceNotSupported) => self.unconfirming.unsupported = true,
            Some(Nrc::GeneralReject) => self.unconfirming.rejected = true,
            _ => self.uds = true,
        }
    }

    // Counts the refusal of one DID's read. "Busy" refuses nothing about the DID.
    fn refused_alone(&mut self, did: u16, refusal: Option<Nrc>) {
        if refusal == Some(Nrc::BusyRepeatRequest) {
            self.busy_dids.insert(did);
        } else {
            self.refused_dids.insert(did);
        }
    }

    // Counts one value of a DID. A VIN is checked before.
    fn sample(&mut self, did: u16, data: &[u8], extended: bool) {
        let text = uds::decode_text(data);
        if did != uds::did::VIN && standard_decode(did) == Some(Decode::Text) && text.is_err() {
            self.malformed_dids.insert(did);
            return;
        }
        if extended {
            self.extended_dids.insert(did);
            return;
        }
        let samples = self.dids.entry(did).or_insert(Samples {
            length: data.len(),
            same_length: true,
            printable: true,
        });
        samples.same_length &= samples.length == data.len();
        samples.printable &= text.is_ok_and(|text| !text.is_empty());
    }
}

#[derive(Default)]
struct Log<'a> {
    open: Option<Request<'a>>,
    requested: bool,
    // Request IDs, with their extended address, whose module may be in the extended session, and
    // when it last heard or sent a frame.
    extended: BTreeMap<(u32, Option<u8>), u64>,
    pairs: BTreeMap<Pair, Seen>,
    // The request ID, address and DID of each read of one DID, answered or not.
    asked_alone: BTreeSet<(u32, Option<u8>, u16)>,
    // Every ID a request to or a reply from a sub-addressed module used.
    sub_addressed_ids: BTreeSet<u32>,
    // The request ID and address of each request the policy would refuse for its address.
    refused: BTreeSet<(u32, u8)>,
    // The VIN and the line it was first read on.
    vin: Option<(String, usize)>,
    protocol_set: bool,
    // Notes on frames and values the draft ignored, each once.
    ignored: BTreeSet<&'static str>,
}

impl<'a> Log<'a> {
    fn request(&mut self, id: u32, address: Option<u8>, payload: &'a [u8], now: u64) {
        // Only here: a reply can take longer than this to arrive, and the module heard its request
        // in time.
        self.extended
            .retain(|_, last| now.saturating_sub(*last) <= SESSION_LAPSE_MS);
        for (module, last) in &mut self.extended {
            // A broadcast has no address byte, so a module behind a shared ID doesn't hear it.
            if *module == (id, address) || (id == FUNCTIONAL && module.1.is_none()) {
                *last = now;
            }
        }
        // Flow control, which a backend sends while it receives a reply.
        if matches!(payload, [0x30, _, _]) {
            return;
        }
        self.requested = true;
        let was_extended = self.extended.contains_key(&(id, address));
        // Unanswered, it may still have switched the module.
        if matches!(payload, [0x10, 0x03 | 0x83]) {
            self.extended.insert((id, address), now);
        }
        self.open = None;
        if address.is_some() {
            self.sub_addressed_ids.insert(id);
        }
        if let Some(address) = address
            && refused_address(address)
        {
            self.refused.insert((id, address));
        } else if id > 0x7FF {
            self.ignored
                .insert("29-bit frames were skipped: a draft holds 11-bit modules only");
        } else if id == TP20_SETUP {
            self.ignored
                .insert("VW TP2.0 frames were skipped: a draft holds no TP2.0 module");
        } else {
            if let [0x22, high, low] = *payload {
                let did = u16::from_be_bytes([high, low]);
                self.asked_alone.insert((id, address, did));
            }
            self.open = Some(Request {
                id,
                address,
                payload,
                pending: BTreeSet::new(),
                was_extended,
            });
        }
    }

    fn command(&mut self, command: &str, answer: &str) {
        match command {
            // A new session of the tool. It resets the adapter, not the modules.
            "ATZ" => self.open = None,
            // ISO 15765-4 at 500 kbit/s, the protocols the ELM327 driver uses.
            "ATSP6" | "ATSP7" => {
                self.protocol_set |= answer.rsplit(" / ").next() == Some("OK");
            }
            _ => {}
        }
    }

    fn reply(
        &mut self,
        source: u32,
        address: Option<u8>,
        reply: &[u8],
        entry: &Entry,
    ) -> Result<(), DraftError> {
        if address.is_some() {
            self.sub_addressed_ids.insert(source);
        }
        let Some(open) = self.open.as_mut().filter(|open| open.address == address) else {
            return Ok(());
        };
        let asked = if open.id == FUNCTIONAL && OBD_REPLIES.contains(&source) {
            source - 8
        } else {
            open.id
        };
        if let Some(last) = self.extended.get_mut(&(asked, address)) {
            *last = entry.ts_ms;
        }
        let Some(&sid) = open.payload.first() else {
            return Ok(());
        };
        let answered = if open.pending.contains(&source) {
            response::answers_after_pending(open.payload, reply)
        } else {
            response::answers(open.payload, reply)
        };
        if !answered {
            return Ok(());
        }
        let request = if open.id != FUNCTIONAL {
            open.id
        } else if sid <= LAST_OBD_SERVICE && OBD_REPLIES.contains(&source) {
            source - 8
        } else {
            return Ok(());
        };
        let seen = self.pairs.entry((request, source, address)).or_default();
        let outcome = response::positive(sid, reply);
        let refusal = match outcome {
            Err(ReplyError::Negative(negative)) => Some(negative.nrc),
            _ => None,
        };
        if refusal.is_some_and(Nrc::is_pending) {
            open.pending.insert(source);
            return Ok(());
        }
        match sid {
            0x01..=LAST_OBD_SERVICE => seen.obd = true,
            0x19 | 0x22 => seen.uds_read(refusal),
            0x10 if refusal.is_some() && !open.was_extended => {
                self.extended.remove(&(request, address));
            }
            0x10 if reply.starts_with(&[0x50, 0x01]) => {
                self.extended.remove(&(request, address));
            }
            _ => {}
        }
        if outcome.is_err() {
            if let [0x22, high, low] = *open.payload {
                seen.refused_alone(u16::from_be_bytes([high, low]), refusal);
            }
            return Ok(());
        }
        let mut vin = None;
        if let [0x22, high, low] = *open.payload {
            let did = u16::from_be_bytes([high, low]);
            if let Ok(data) = uds::decode_did(reply, did) {
                if did == uds::did::VIN {
                    match obd::check_vin(data) {
                        Ok(text) => vin = Some(text),
                        Err(_) if obd::is_vin_placeholder(data) => {}
                        Err(_) => {
                            seen.bad_vin = true;
                            self.ignored.insert(BAD_VIN);
                            return Ok(());
                        }
                    }
                }
                seen.sample(did, data, self.extended.contains_key(&(request, address)));
            } else if did == uds::did::VIN {
                seen.bad_vin = true;
                self.ignored.insert(BAD_VIN);
            } else {
                // The reply echoes the DID, so only the data can be missing.
                seen.empty_dids.insert(did);
            }
        } else if let [0x22, asked @ ..] = open.payload {
            let dids = asked.as_chunks::<2>().0;
            seen.grouped_dids
                .extend(dids.iter().map(|&did| u16::from_be_bytes(did)));
        } else if open.payload == obd::vehicle_info(0x02) {
            match obd::decode_vin(reply) {
                Ok(text) => vin = Some(text),
                Err(_) => {
                    self.ignored.insert(BAD_VIN);
                }
            }
        }
        match vin {
            Some(vin) => self.saw_vin(vin, entry.line),
            None => Ok(()),
        }
    }

    fn saw_vin(&mut self, vin: &str, line: usize) -> Result<(), DraftError> {
        match &self.vin {
            Some((first, first_line)) if first != vin => Err(DraftError::TwoVins {
                first_line: *first_line,
                line,
            }),
            Some(_) => Ok(()),
            None => {
                self.vin = Some((vin.to_owned(), line));
                Ok(())
            }
        }
    }

    fn draft(mut self, options: &Options) -> Result<Draft, DraftError> {
        if !self.requested {
            return Err(DraftError::NoRequests);
        }
        let logged = self.protocol_set.then_some(500_000);
        let bitrate = match (logged, options.bitrate) {
            (Some(log), Some(given)) if log != given => {
                return Err(DraftError::Bitrate { log, given });
            }
            (log, given) => log.or(given).ok_or(DraftError::NoBitrate)?,
        };
        let mut header = vec![
            "Drafted by obdcracker from an audit log. Review it before use: it holds only what \
             that log showed."
                .to_owned(),
            "A DID's length is the one the log showed: remove it where the length can vary."
                .to_owned(),
        ];
        let mut notes: Vec<String> = self.ignored.into_iter().map(str::to_owned).collect();
        let vin = self.vin.as_ref().and_then(|(vin, _)| vin.get(..3));
        header.push(match vin {
            Some(wmi) => format!("VIN: {wmi}{}", "*".repeat(14)),
            None => {
                "VIN: no read of the VIN by itself gave one, so there is no [vin] table.".to_owned()
            }
        });
        let vin = vin.map(|wmi| VinRule {
            wmi: vec![wmi.to_owned()],
            vds: None,
            years: None,
        });

        notes.extend(self.refused.iter().map(|&(id, address)| {
            format!(
                "skipped the requests to {}: the policy refuses that extended address",
                id_label(id, Some(address))
            )
        }));
        for (&(request, _, address), seen) in &mut self.pairs {
            let module = (request, address, 0)..=(request, address, u16::MAX);
            seen.asked_alone = self.asked_alone.range(module).map(|read| read.2).collect();
        }
        let modules = modules(self.pairs, &self.sub_addressed_ids, &mut header, &mut notes);
        if modules.is_empty() {
            notes.push("no module is listed".to_owned());
        }
        let draft = Draft {
            profile: Profile {
                name: options.name.clone(),
                bitrate,
                modules,
                discovery: None,
                discovery_29bit: None,
                discovery_tp20: None,
                discovery_extended: None,
                vin,
                gateway_list: None,
                extended_data: Vec::new(),
            },
            header,
            notes,
            comments: BTreeMap::new(),
        };
        // Written once here, so a draft that couldn't be loaded is never returned.
        draft.to_toml().map_err(DraftError::Profile)?;
        Ok(draft)
    }
}

fn refused_address(address: u8) -> bool {
    // Any 11-bit pair a module could have, so only the address can be refused.
    let probe = ModuleIds {
        request: 0x750,
        reply: 0x758,
        address: Some(address),
    };
    matches!(
        Policy::read_only().narrowed_to(&[probe]),
        Err(NarrowingError::Address(_))
    )
}

// Whether the draft couldn't say, or the policy couldn't tell, which of two pairings a frame on
// an ID they share is from.
fn clash((request, reply, address): Pair, (other_request, other_reply, other): Pair) -> bool {
    [other_request, other_reply]
        .iter()
        .any(|&id| id == request || id == reply)
        && (address.is_none()
            || other.is_none()
            || address == other
            || other_request == reply
            || other_reply == request
            || (other_request == request && other_reply != reply))
}

// A module for each pairing that can be told apart and showed which protocol it speaks.
fn modules(
    pairs: BTreeMap<Pair, Seen>,
    sub_addressed_ids: &BTreeSet<u32>,
    header: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Vec<Module> {
    let keys: Vec<Pair> = pairs.keys().copied().collect();
    let mut modules = Vec::new();
    for (key @ (request, reply, address), seen) in pairs {
        let label = id_label(request, address);
        let pair = format!("{label} answered on {}", id_label(reply, address));
        if address.is_none()
            && [request, reply]
                .iter()
                .any(|id| sub_addressed_ids.contains(id))
        {
            notes.push(format!(
                "left out {pair}: a module with an extended address uses one of those IDs"
            ));
            continue;
        }
        if request == reply || keys.iter().any(|&other| other != key && clash(key, other)) {
            notes.push(format!(
                "left out {pair}: one of those IDs is in another pairing too, so which module is \
                 where isn't known"
            ));
            continue;
        }
        if [request, reply]
            .iter()
            .any(|id| !PROFILE_IDS.contains(id) || *id == FUNCTIONAL)
        {
            notes.push(format!("left out {pair}: a profile can't hold those IDs"));
            continue;
        }
        let protocol = if seen.uds {
            Protocol::Uds
        } else if seen.unconfirming.unsupported {
            let rejected = if seen.unconfirming.rejected {
                " and \"general reject\""
            } else {
                ""
            };
            header.push(format!(
                "module {label}: kwp2000 is unconfirmed, it answered only \"service not \
                 supported\"{rejected} to UDS reads."
            ));
            Protocol::Kwp2000
        } else if seen.unconfirming.rejected {
            header.push(format!(
                "module {label}: uds is unconfirmed, it answered only \"general reject\" to UDS \
                 reads."
            ));
            Protocol::Uds
        } else {
            let only = if seen.obd {
                "it answered only OBD-II"
            } else {
                "it gave no answer to a UDS read (22 or 19)"
            };
            notes.push(format!("left out {pair}: {only}"));
            continue;
        };
        note_dids(notes, &label, &seen);
        modules.push(Module {
            name: match (request, address) {
                (0x7E0, None) => "engine".to_owned(),
                (0x7E1, None) => "transmission".to_owned(),
                _ => format!("module {label}"),
            },
            vag_address: None,
            request_id: request,
            response_id: reply,
            protocol,
            extended_address: address,
            dids: seen.dids.into_iter().map(did_def).collect(),
            dtcs: Vec::new(),
        });
    }
    modules
}

// The DIDs the draft doesn't list: read only in the extended session, asked for only in reads of
// several (whose replies may have left some out), answered with a malformed value or no data, or
// asked for in a read of several and then alone to no value. A DID only ever asked for alone and
// refused, busy or unanswered gets no note: a scan asks for many a module doesn't have.
fn note_dids(notes: &mut Vec<String>, label: &str, seen: &Seen) {
    let mut note = |dids: Vec<u16>, why: &str| {
        if !dids.is_empty() {
            let plural = if dids.len() == 1 { "" } else { "s" };
            let dids: Vec<String> = dids.iter().map(|did| format!("{did:04X}")).collect();
            notes.push(format!(
                "module {label}: left out DID{plural} {}, {why}",
                dids.join(", ")
            ));
        }
    };
    let unlisted = |did: &u16| !seen.dids.contains_key(did);
    // BAD_VIN already says what a read of the VIN alone gave.
    let noted_as_bad_vin = |did: &u16| seen.bad_vin && *did == uds::did::VIN;
    note(
        seen.extended_dids
            .iter()
            .copied()
            .filter(unlisted)
            .collect(),
        "read only in the extended session",
    );
    note(
        seen.grouped_dids
            .iter()
            .copied()
            .filter(|did| unlisted(did) && !seen.asked_alone.contains(did))
            .collect(),
        "asked for only with other DIDs, which gives no lengths",
    );
    note(
        seen.malformed_dids
            .iter()
            .copied()
            .filter(|did| unlisted(did) && !seen.extended_dids.contains(did))
            .collect(),
        "answered with something other than the text ISO 14229-1 says it holds",
    );
    note(
        seen.empty_dids
            .iter()
            .copied()
            .filter(|did| {
                unlisted(did)
                    && !seen.extended_dids.contains(did)
                    && !seen.malformed_dids.contains(did)
            })
            .collect(),
        "answered with no data",
    );
    let got_nothing_alone = |did: &u16| {
        unlisted(did)
            && seen.grouped_dids.contains(did)
            && !seen.extended_dids.contains(did)
            && !seen.malformed_dids.contains(did)
            && !seen.empty_dids.contains(did)
            && !noted_as_bad_vin(did)
    };
    note(
        seen.refused_dids
            .iter()
            .copied()
            .filter(got_nothing_alone)
            .collect(),
        "refused when asked for by itself",
    );
    note(
        seen.busy_dids
            .iter()
            .copied()
            .filter(|did| got_nothing_alone(did) && !seen.refused_dids.contains(did))
            .collect(),
        "busy when asked for by itself",
    );
    note(
        seen.asked_alone
            .iter()
            .copied()
            .filter(|did| {
                got_nothing_alone(did)
                    && !seen.refused_dids.contains(did)
                    && !seen.busy_dids.contains(did)
            })
            .collect(),
        "not answered when asked for by itself",
    );
}

fn did_def((id, samples): (u16, Samples)) -> DidDef {
    DidDef {
        id,
        name: did_name(id),
        decode: standard_decode(id).unwrap_or(if samples.printable {
            Decode::Text
        } else {
            Decode::Hex
        }),
        length: u16::try_from(samples.length)
            .ok()
            .filter(|_| samples.same_length),
        session: DidSession::Default,
    }
}

// ISO 14229-1's names for the identification DIDs, as the built-in profiles write them.
fn did_name(id: u16) -> String {
    let name = match id {
        0xF187 => "spare part number",
        0xF188 => "software number",
        0xF189 => "software version",
        0xF18A => "system supplier",
        0xF18B => "manufacture date",
        0xF18C => "serial number",
        0xF190 => "VIN",
        0xF191 => "hardware number",
        0xF192 => "supplier hardware number",
        0xF193 => "supplier hardware version",
        0xF194 => "supplier software number",
        0xF195 => "supplier software version",
        0xF197 => "system name",
        0xF19E => "ODX file",
        _ => return format!("DID {id:04X}"),
    };
    name.to_owned()
}
