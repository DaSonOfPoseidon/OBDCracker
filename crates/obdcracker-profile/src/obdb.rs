//! A profile drafted from an `OBDb` signalset (`signalsets/v3/default.json`), to be reviewed before
//! use. The rules are in
//! [`docs/profiles.md#importing-an-obdb-signalset`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#importing-an-obdb-signalset).
//!
//! The file is untrusted input. Its data is CC BY-SA 4.0, so none of it is in this repo.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;
use std::ops::RangeInclusive;

use obdcracker_safety::{ModuleIds, Policy};
use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::draft::Draft;
use crate::{Decode, DidDef, DidSession, Module, Profile, ProfileError, Protocol, standard_decode};

const FUNCTIONAL: u32 = 0x7DF;
const LAST_11_BIT: u32 = 0x7FF;
// The request IDs ISO 15765-4 answers 8 above.
const OBD_REQUESTS: RangeInclusive<u32> = 0x7E0..=0x7E7;

/// Why a signalset gave no draft. Its message is printable ASCII, whatever the file held.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObdbError {
    /// The file isn't JSON, or isn't laid out as a signalset: a key or a type it doesn't have.
    Json(String),
    /// A command has a value the importer doesn't take.
    Command {
        /// Which command, the first being 1.
        number: usize,
        /// What is wrong with it.
        problem: String,
    },
    /// The top-level `diagnosticLevel` is neither `01` nor `03`.
    DiagnosticLevel(String),
    /// No command is for the model year.
    NoCommands {
        /// The model year asked for.
        year: u16,
    },
    /// The draft isn't a valid profile, such as at a bitrate no profile takes.
    Profile(ProfileError),
}

impl fmt::Display for ObdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Json(e) => format!("not a signalset: {e}"),
            Self::Command { number, problem } => format!("command {number}: {problem}"),
            Self::DiagnosticLevel(level) => format!(
                "diagnosticLevel is {level:?}, but only 01 (default) and 03 (extended) are imported"
            ),
            Self::NoCommands { year } => {
                format!("no command of the signalset is for model year {year}")
            }
            Self::Profile(e) => format!("the draft isn't a valid profile: {e}"),
        };
        // It can quote the file, and it reaches a terminal.
        for c in message.chars() {
            if c == ' ' || c.is_ascii_graphic() {
                write!(f, "{c}")?;
            } else {
                write!(f, "{}", c.escape_unicode())?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for ObdbError {}

/// Drafts a profile of the `model_year` car from an `OBDb` signalset, on a bus of `bitrate` bit/s
/// (the file gives none). It has the modules the year's commands go to and, on the UDS ones, their
/// DIDs, with no lengths: [`Draft::comments`] says how many bytes each one's signals need and
/// which entries are unverified, and [`Draft::notes`] says what was left out.
///
/// # Errors
///
/// [`ObdbError`]. A value the rules refuse fails the whole file, whatever years its command is
/// for; what a draft can't hold is left out with a note instead.
pub fn from_obdb_signalset(json: &[u8], model_year: u16, bitrate: u32) -> Result<Draft, ObdbError> {
    let commands = read(json)?;
    let all = commands.len();
    let year = i64::from(model_year);
    let commands: Vec<Command> = commands
        .into_iter()
        .filter(|c| c.filter.as_ref().is_none_or(|f| f.includes(year)))
        .collect();
    if commands.is_empty() {
        return Err(ObdbError::NoCommands { year: model_year });
    }

    let mut notes = Vec::new();
    let left = all - commands.len();
    if left > 0 {
        notes.push(format!(
            "left out, as not for model year {model_year}: {left} of {all} commands"
        ));
    }
    let candidates = candidates(commands, &mut notes);
    let candidates = without_clashes(candidates, &mut notes);
    let mut comments = BTreeMap::new();
    let modules: Vec<Module> = candidates
        .into_iter()
        .map(|candidate| candidate.module(year, &mut comments, &mut notes))
        .collect();
    if modules.is_empty() {
        notes.push("no module is listed".to_owned());
    }
    let draft = Draft {
        profile: Profile {
            name: format!("OBDb signalset, model year {model_year}"),
            bitrate,
            modules,
            discovery: None,
            discovery_29bit: None,
            discovery_tp20: None,
            discovery_extended: None,
            vin: None,
            gateway_list: None,
            extended_data: Vec::new(),
        },
        header: vec![
            format!(
                "Drafted by obdcracker from an OBDb signalset, for model year {model_year}. Review \
                 it before use: none of it was read from your car."
            ),
            "The data is from OBDb (https://github.com/OBDb), licensed CC BY-SA 4.0 \
             (https://creativecommons.org/licenses/by-sa/4.0/). This draft is a changed version of \
             it: keep this credit, and share it only under the same license."
                .to_owned(),
            "A comment over a DID gives the fewest bytes its signals need, which isn't the value's \
             length. \"unverified\" means the signalset marks the entry for debugging."
                .to_owned(),
        ],
        notes,
        comments,
    };
    // Written once here, so a draft that couldn't be loaded is never returned.
    draft.to_toml().map_err(ObdbError::Profile)?;
    Ok(draft)
}

// Every command of the file, each one checked whatever years it is for.
fn read(json: &[u8]) -> Result<Vec<Command>, ObdbError> {
    let Object(file): Object<Signalset> =
        serde_json::from_slice(json).map_err(|e| ObdbError::Json(e.to_string()))?;
    let extended = match file.diagnostic_level {
        None => false,
        Some(level) => extended_session(&level).ok_or(ObdbError::DiagnosticLevel(level))?,
    };
    file.commands
        .into_iter()
        .enumerate()
        .map(|(index, Object(raw))| {
            raw.check(extended).map_err(|problem| ObdbError::Command {
                number: index + 1,
                problem,
            })
        })
        .collect()
}

// Whether a diagnostic level is the extended session; `None` for a level that isn't imported.
fn extended_session(level: &str) -> Option<bool> {
    match level {
        "01" => Some(false),
        "03" => Some(true),
        _ => None,
    }
}

// A JSON object read as `T`. serde would also read a struct from an array, field by field.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Map<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Map<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(Map(PhantomData))
    }
}

// An optional key: `null` is refused like any other wrong type.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

// The top-level keys of OBDb's schema. Only `commands` and `diagnosticLevel` are used.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signalset {
    commands: Vec<Object<RawCommand>>,
    #[serde(rename = "diagnosticLevel", default, deserialize_with = "present")]
    diagnostic_level: Option<String>,
    #[serde(default, rename = "notice")]
    _notice: IgnoredAny,
    #[serde(default, rename = "ecu")]
    _ecu: IgnoredAny,
    #[serde(default, rename = "signalGroups")]
    _signal_groups: IgnoredAny,
    #[serde(default, rename = "synthetics")]
    _synthetics: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCommand {
    hdr: String,
    #[serde(default, deserialize_with = "present")]
    rax: Option<String>,
    #[serde(default, deserialize_with = "present")]
    eax: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pri: Option<String>,
    #[serde(default, deserialize_with = "present")]
    tst: Option<String>,
    #[serde(default, deserialize_with = "present")]
    tmo: Option<String>,
    #[serde(default, deserialize_with = "present")]
    din: Option<String>,
    #[serde(default, deserialize_with = "present")]
    dout: Option<String>,
    #[serde(default, rename = "fcm1")]
    _fcm1: bool,
    #[serde(default)]
    dbg: bool,
    cmd: Object<RawService>,
    freq: f64,
    #[serde(default, deserialize_with = "present")]
    baud: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    init: Option<Object<Init>>,
    #[serde(default, deserialize_with = "present")]
    proto: Option<Bus>,
    #[serde(default, deserialize_with = "present")]
    filter: Option<Object<Years>>,
    #[serde(default, deserialize_with = "present")]
    dbgfilter: Option<Object<Years>>,
    signals: Vec<Object<Signal>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    #[serde(rename = "01", default, deserialize_with = "present")]
    obd: Option<String>,
    #[serde(rename = "21", default, deserialize_with = "present")]
    local: Option<String>,
    #[serde(rename = "22", default, deserialize_with = "present")]
    did: Option<String>,
}

// K-line wake-up times. Only their presence matters: a command with them is K-line's.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Init {
    #[serde(rename = "lo")]
    _lo: u32,
    #[serde(rename = "hi")]
    _hi: u32,
}

// Read from a `String`: serde also reads a unit variant from `{"name": null}`.
#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
enum Bus {
    Iso9141,
    Iso14230,
    Can11,
    Can29,
}

impl TryFrom<String> for Bus {
    type Error = &'static str;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        match name.as_str() {
            "9141-2" => Ok(Self::Iso9141),
            "14230" => Ok(Self::Iso14230),
            "15765-4-11bit" => Ok(Self::Can11),
            "15765-4-29bit" => Ok(Self::Can29),
            _ => Err("proto is none of 9141-2, 14230, 15765-4-11bit and 15765-4-29bit"),
        }
    }
}

// A `filter` or `dbgfilter`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Years {
    #[serde(default, deserialize_with = "present")]
    from: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    to: Option<i64>,
    #[serde(rename = "years", default, deserialize_with = "present")]
    listed: Option<Vec<i64>>,
}

impl Years {
    fn includes(&self, year: i64) -> bool {
        let range = match (self.from, self.to) {
            // An empty filter restricts nothing, as in OBDb's own tools.
            (None, None) => return self.listed.as_ref().is_none_or(|y| y.contains(&year)),
            // `to` before `from` is a gap: up to `to`, or from `from`.
            (Some(from), Some(to)) if to < from => year <= to || year >= from,
            (from, to) => from.is_none_or(|f| year >= f) && to.is_none_or(|t| year <= t),
        };
        range || self.listed.as_ref().is_some_and(|y| y.contains(&year))
    }
}

#[derive(Deserialize)]
struct Signal {
    name: String,
    fmt: Object<Format>,
}

#[derive(Deserialize)]
struct Format {
    len: u64,
    #[serde(default)]
    bix: u64,
}

// A command whose every value was checked.
struct Command {
    header: u32,
    extended_address: Option<u8>,
    // `None` also for a reply ID written as a 29-bit one.
    reply: Option<u32>,
    service: Service,
    // Why the command goes to no module a draft can hold.
    skip: Option<Skip>,
    filter: Option<Years>,
    extended_session: bool,
    debug: bool,
    debug_years: Option<Years>,
    name: String,
    // How many bits of the reply's data its signals reach.
    bits: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    Obd(u8),
    Local(u8),
    Did(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Skip {
    KLine,
    Wide,
    Broadcast,
    Tester,
}

impl Skip {
    fn why(self) -> &'static str {
        match self {
            Self::KLine => "on K-line (ISO 9141-2 or 14230), which a draft doesn't hold",
            Self::Wide => "on 29-bit IDs, which a draft doesn't hold",
            Self::Broadcast => "sent to the OBD-II broadcast ID, which is no module",
            Self::Tester => {
                "whose tester address (tst) isn't the extended address, so a reply wouldn't start \
                 with the byte a profile expects"
            }
        }
    }
}

// `text` as a number, if it is hex digits of one of the `lengths`.
fn hex(key: &str, text: &str, lengths: RangeInclusive<usize>) -> Result<u32, String> {
    // `from_str_radix` takes a leading `+`.
    Some(text)
        .filter(|t| lengths.contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|t| u32::from_str_radix(t, 16).ok())
        .ok_or_else(|| {
            let (min, max) = lengths.into_inner();
            let digits = if min == max {
                min.to_string()
            } else {
                format!("{min} to {max}")
            };
            format!("{key} is {text:?}, not {digits} hex digits")
        })
}

fn byte(key: &str, text: &str) -> Result<u8, String> {
    let value = hex(key, text, 2..=2)?;
    u8::try_from(value).map_err(|e| format!("{key}: {e}"))
}

impl RawService {
    fn check(self) -> Result<Service, String> {
        match (self.obd, self.local, self.did) {
            (Some(pid), None, None) => byte("cmd 01", &pid).map(Service::Obd),
            (None, Some(id), None) => byte("cmd 21", &id).map(Service::Local),
            (None, None, Some(did)) => {
                let did = hex("cmd 22", &did, 4..=4)?;
                u16::try_from(did)
                    .map(Service::Did)
                    .map_err(|e| format!("cmd 22: {e}"))
            }
            _ => Err("cmd must name exactly one of the services 01, 21 and 22".to_owned()),
        }
    }
}

impl RawCommand {
    fn check(self, extended_by_default: bool) -> Result<Command, String> {
        let header = hex("hdr", &self.hdr, 3..=4)?;
        let reply = self
            .rax
            .as_deref()
            .map(|rax| hex("rax", rax, 2..=8))
            .transpose()?;
        let optional =
            |key, text: &Option<String>| text.as_deref().map(|text| byte(key, text)).transpose();
        let extended_address = optional("eax", &self.eax)?;
        let tester = optional("tst", &self.tst)?;
        optional("pri", &self.pri)?;
        optional("tmo", &self.tmo)?;
        let session = |key, text: &Option<String>| {
            text.as_deref()
                .map(|level| {
                    extended_session(level).ok_or_else(|| {
                        format!("{key} is {level:?}, but only 01 and 03 are imported")
                    })
                })
                .transpose()
        };
        let extended = session("din", &self.din)?.unwrap_or(extended_by_default);
        session("dout", &self.dout)?;
        if self.freq <= 0.0 {
            return Err("freq must be over 0".to_owned());
        }
        let service = self.cmd.0.check()?;
        if self.signals.is_empty() {
            return Err("signals is empty".to_owned());
        }
        let mut bits = 0;
        for Object(signal) in &self.signals {
            let Format { len, bix } = signal.fmt.0;
            let end = bix.checked_add(len).filter(|_| len > 0);
            bits = bits.max(end.ok_or("a signal's fmt has no bits, or more than can be counted")?);
        }
        let k_line = matches!(self.proto, Some(Bus::Iso9141 | Bus::Iso14230))
            || self.baud.is_some()
            || self.init.is_some();
        // A reply ID of more than 3 digits is written for 29-bit IDs.
        let wide_reply = self.rax.as_ref().is_some_and(|rax| rax.len() > 3);
        let wide = self.hdr.len() == 4
            || wide_reply
            || self.pri.is_some()
            || matches!(self.proto, Some(Bus::Can29));
        let skip = if k_line {
            Some(Skip::KLine)
        } else if wide {
            Some(Skip::Wide)
        } else if header == FUNCTIONAL {
            Some(Skip::Broadcast)
        } else if tester.is_some_and(|tester| Some(tester) != extended_address) {
            Some(Skip::Tester)
        } else {
            None
        };
        let name = self.signals.into_iter().next().map(|Object(s)| s.name);
        Ok(Command {
            header,
            extended_address,
            reply: reply.filter(|_| !wide_reply),
            service,
            skip,
            filter: self.filter.map(|Object(f)| f),
            extended_session: extended,
            debug: self.dbg,
            debug_years: self.dbgfilter.map(|Object(f)| f),
            name: name.unwrap_or_default(),
            bits,
        })
    }
}

impl Command {
    fn unverified(&self, year: i64) -> bool {
        self.debug || self.debug_years.as_ref().is_some_and(|f| f.includes(year))
    }
}

// A module's header and extended address, as notes write them.
fn address(header: u32, extended_address: Option<u8>) -> String {
    match extended_address {
        Some(byte) => format!("{header:03X} {byte:02X}"),
        None => format!("{header:03X}"),
    }
}

// A module the year's commands go to, with IDs a profile can hold.
struct Candidate {
    request: u32,
    reply: u32,
    extended_address: Option<u8>,
    protocol: Protocol,
    commands: Vec<Command>,
}

// One candidate for each header and extended address.
fn candidates(commands: Vec<Command>, notes: &mut Vec<String>) -> Vec<Candidate> {
    let mut skipped = BTreeMap::<(Skip, String), usize>::new();
    let mut groups = BTreeMap::<(u32, Option<u8>), Vec<Command>>::new();
    for command in commands {
        match command.skip {
            Some(skip) => {
                let at = address(command.header, command.extended_address);
                *skipped.entry((skip, at)).or_default() += 1;
            }
            None => groups
                .entry((command.header, command.extended_address))
                .or_default()
                .push(command),
        }
    }
    for ((skip, at), count) in skipped {
        let plural = if count == 1 { "" } else { "s" };
        notes.push(format!(
            "left out {count} command{plural} of {at}, {}",
            skip.why()
        ));
    }

    let mut candidates = Vec::new();
    for ((request, extended_address), commands) in groups {
        let at = address(request, extended_address);
        let protocol = if commands
            .iter()
            .any(|c| matches!(c.service, Service::Did(_)))
        {
            Protocol::Uds
        } else if commands
            .iter()
            .any(|c| matches!(c.service, Service::Local(_)))
        {
            Protocol::Kwp2000
        } else {
            notes.push(format!(
                "left out module {at}: it has only service-01 PIDs, which need no profile"
            ));
            continue;
        };
        let replies: BTreeSet<u32> = commands.iter().filter_map(|c| c.reply).collect();
        let mut replies = replies.into_iter();
        let reply = match (replies.next(), replies.next()) {
            (Some(reply), None) => reply,
            (Some(first), Some(second)) => {
                notes.push(format!(
                    "left out module {at}: its commands name different reply IDs, such as \
                     {first:03X} and {second:03X}"
                ));
                continue;
            }
            (None, _) if extended_address.is_none() && OBD_REQUESTS.contains(&request) => {
                request + 8
            }
            (None, _) => {
                notes.push(format!(
                    "left out module {at}: no command of it names the reply ID (rax), and only \
                     7E0 to 7E7 without an extended address imply one"
                ));
                continue;
            }
        };
        // The safety policy says which pairs a profile may address.
        let ids = ModuleIds {
            request,
            reply,
            address: None,
        };
        if request > LAST_11_BIT
            || reply > LAST_11_BIT
            || Policy::read_only().narrowed_to(&[ids]).is_err()
        {
            notes.push(format!(
                "left out module {at}: a profile can't hold {request:03X} answered on {reply:03X}"
            ));
            continue;
        }
        candidates.push(Candidate {
            request,
            reply,
            extended_address,
            protocol,
            commands,
        });
    }
    candidates
}

impl Candidate {
    fn shares_an_id(&self, other: &Self) -> bool {
        [self.request, self.reply]
            .iter()
            .any(|id| [other.request, other.reply].contains(id))
    }

    // Whether a profile and the policy can't both hold the two.
    fn clashes(&self, other: &Self) -> bool {
        let own_bytes = self.extended_address.is_some()
            && other.extended_address.is_some()
            && self.extended_address != other.extended_address;
        self.shares_an_id(other)
            && (!own_bytes
                || self.request == other.reply
                || self.reply == other.request
                // The policy takes one reply ID for a request ID.
                || (self.request == other.request && self.reply != other.reply))
    }

    fn address(&self) -> String {
        address(self.request, self.extended_address)
    }
}

// The candidates that can share a profile. A plain one gives way to sub-addressed ones on its IDs,
// and one whose extended address the policy refuses goes; of any other two that clash, both go,
// since the file doesn't say which is right.
fn without_clashes(candidates: Vec<Candidate>, notes: &mut Vec<String>) -> Vec<Candidate> {
    let (plain, extended): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|c| c.extended_address.is_none());
    let mut rest = Vec::new();
    for candidate in plain {
        match extended.iter().find(|e| candidate.shares_an_id(e)) {
            Some(other) => notes.push(format!(
                "left out module {}: it shares a CAN ID with module {}, and only modules that each \
                 have their own extended address can share one",
                candidate.address(),
                other.address()
            )),
            None => rest.push(candidate),
        }
    }
    // Dropped only now: a refused one still says its IDs are shared.
    for candidate in extended {
        let ids = ModuleIds {
            request: candidate.request,
            reply: candidate.reply,
            address: candidate.extended_address,
        };
        if Policy::read_only().narrowed_to(&[ids]).is_err() {
            notes.push(format!(
                "left out module {}: the safety policy refuses its extended address, which a \
                 module with normal addressing would read as a frame length",
                candidate.address()
            ));
        } else {
            rest.push(candidate);
        }
    }
    rest.sort_by_key(|c| (c.request, c.extended_address));

    let clashing: Vec<Option<String>> = rest
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            rest.iter()
                .enumerate()
                .find(|&(other, c)| other != index && candidate.clashes(c))
                .map(|(_, c)| c.address())
        })
        .collect();
    let mut kept = Vec::new();
    for (candidate, clash) in rest.into_iter().zip(clashing) {
        match clash {
            Some(other) => notes.push(format!(
                "left out module {} ({:03X} answered on {:03X}): it shares a CAN ID with module \
                 {other} in a way a profile can't hold",
                candidate.address(),
                candidate.request,
                candidate.reply
            )),
            None => kept.push(candidate),
        }
    }
    kept
}

impl Candidate {
    // The module, with its comments and the notes on what of its commands isn't listed.
    fn module(
        self,
        year: i64,
        comments: &mut BTreeMap<(String, Option<u16>), String>,
        notes: &mut Vec<String>,
    ) -> Module {
        let name = match (self.request, self.extended_address) {
            (0x7E0, None) => "engine".to_owned(),
            (0x7E1, None) => "transmission".to_owned(),
            _ => format!("module {}", self.address()),
        };
        let mut dids = BTreeMap::<u16, Vec<&Command>>::new();
        let mut local = BTreeSet::new();
        let mut obd = BTreeSet::new();
        for command in &self.commands {
            match command.service {
                Service::Did(did) => dids.entry(did).or_default().push(command),
                Service::Local(id) => {
                    local.insert(id);
                }
                Service::Obd(pid) => {
                    obd.insert(pid);
                }
            }
        }
        let mut count = |count: usize, what: &str, why: &str| {
            if count > 0 {
                let (plural, verb) = if count == 1 {
                    ("", "isn't")
                } else {
                    ("s", "aren't")
                };
                notes.push(format!("{name}: {count} {what}{plural} {verb} listed{why}"));
            }
        };
        count(
            local.len(),
            "service-21 identifier",
            ", since a profile can't hold them yet",
        );
        count(obd.len(), "service-01 PID", ": OBD-II needs no profile");

        let all_unverified = self.commands.iter().all(|c| c.unverified(year));
        let mut comment = Vec::new();
        if self.protocol == Protocol::Kwp2000 {
            comment.push(
                "kwp2000 because it has only service-21 reads, which aren't listed (make it uds \
                 if it answers UDS reads)",
            );
        }
        if all_unverified {
            comment.push("unverified: every entry for this module is marked for debugging");
        }
        if !comment.is_empty() {
            comments.insert((name.clone(), None), comment.join("; "));
        }

        let dids = dids
            .into_iter()
            .map(|(id, commands)| {
                let extended = commands.iter().filter(|c| c.extended_session).count();
                if extended > 0 && extended < commands.len() {
                    notes.push(format!(
                        "{name}: DID {id:04X} is listed for both sessions, so it is read in the \
                         default session"
                    ));
                }
                let bytes = commands
                    .iter()
                    .map(|c| c.bits)
                    .max()
                    .unwrap_or(0)
                    .div_ceil(8);
                let plural = if bytes == 1 { "" } else { "s" };
                let mut comment = format!("its signals need at least {bytes} byte{plural}");
                if commands.iter().any(|c| c.unverified(year)) {
                    comment.push_str("; unverified");
                }
                comments.insert((name.clone(), Some(id)), comment);
                let called = commands.first().map(|c| one_line(&c.name));
                DidDef {
                    id,
                    name: called
                        .filter(|called| !called.is_empty())
                        .unwrap_or_else(|| format!("DID {id:04X}")),
                    decode: standard_decode(id).unwrap_or(Decode::Hex),
                    // The signals give only a minimum, and a wrong length fails a correct reply.
                    length: None,
                    session: if extended == commands.len() {
                        DidSession::Extended
                    } else {
                        DidSession::Default
                    },
                }
            })
            .collect();
        Module {
            name,
            vag_address: None,
            request_id: self.request,
            response_id: self.reply,
            protocol: self.protocol,
            extended_address: self.extended_address,
            dids,
            dtcs: Vec::new(),
        }
    }
}

// A name on one line, with nothing that moves a terminal's cursor or reorders its text.
fn one_line(text: &str) -> String {
    let gap = |c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\u{AD}' | '\u{61C}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
            )
    };
    let words: Vec<&str> = text.split(gap).filter(|word| !word.is_empty()).collect();
    words.join(" ")
}
