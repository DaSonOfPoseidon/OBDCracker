//! Vehicle profiles: the manufacturer specifics of one car, as data.
//!
//! A profile says where each module sits on the bus (request and response CAN IDs, addressing,
//! protocol) and which identifiers it can read and how to show them. OBD-II needs no profile.
//!
//! A profile can only narrow what the safety policy allows, never widen it: it has no field that
//! names a service, so every request to a profile's module still goes through
//! `obdcracker_safety::Policy::approve`.
//!
//! See [`docs/profiles.md#file-format`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#file-format) for the file format.
//!
//! ```
//! use obdcracker_profile::Profile;
//!
//! let a7 = Profile::builtin("a7").unwrap();
//! let engine = a7.module("engine").unwrap();
//! assert_eq!((engine.request_id, engine.response_id), (0x7E0, 0x7E8));
//! ```

pub mod draft;
pub mod obdb;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use obdcracker_core::isotp::Addressing;
use obdcracker_core::obd::check_vin;
use obdcracker_core::uds;
use obdcracker_core::vin::Vin;
use obdcracker_safety::{ModuleIds, NarrowingError, Policy};
use serde::Deserialize;

mod extended_data;

pub use extended_data::{
    ExtendedData, ExtendedRecord, FieldDecode, FieldValue, RecordField, SplitRecord,
};

/// One car's profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// What car this is, e.g. `2014 Audi A7 3.0 TDI (C7)`.
    pub name: String,
    /// The diagnostic CAN bus's bitrate in bit/s: 250000 or 500000.
    pub bitrate: u32,
    /// The modules on the bus.
    #[serde(rename = "module", default)]
    pub modules: Vec<Module>,
    /// Where to look for modules the profile doesn't list, if anywhere.
    pub discovery: Option<Discovery>,
    /// Where to look on 29-bit IDs for modules the profile doesn't list, if anywhere.
    pub discovery_29bit: Option<Discovery29>,
    /// The modules to try VW TP2.0 channel setups to, if any. Without it, the profile allows no
    /// channel setup.
    pub discovery_tp20: Option<DiscoveryTp20>,
    /// Where to look for modules behind a shared CAN ID that the profile doesn't list, if
    /// anywhere.
    pub discovery_extended: Option<DiscoveryExtended>,
    /// The VINs this profile fits, if it says ([`Profile::matches_vin`]). Without it, a session
    /// can't check the car's VIN against the profile.
    pub vin: Option<VinRule>,
    /// The tables of the VAG gateway's installed-module list, if the car has them.
    pub gateway_list: Option<GatewayList>,
    /// How to split a DTC's extended data records ([`Profile::split_extended_data`]), no record
    /// twice. The car's modules share the layouts.
    #[serde(default)]
    pub extended_data: Vec<ExtendedRecord>,
}

/// The VINs a profile fits: all of the checks it gives must pass ([`Profile::matches_vin`]).
///
/// See [`docs/profiles.md#vin`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#vin).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VinRule {
    /// The manufacturer codes (VIN positions 1 to 3) the car may have, at least one, each 3 VIN
    /// characters, none twice.
    pub wmi: Vec<String>,
    /// A pattern for the descriptor section (positions 4 to 8): 5 characters, each a VIN
    /// character or `?` for any.
    pub vds: Option<String>,
    /// The first and last model year, inclusive, within 1980 to 2039. A VIN fits if any year its
    /// position 10 can mean is in the range ([`obdcracker_core::vin::Vin::model_years`]).
    #[serde(default, deserialize_with = "year_range")]
    pub years: Option<[u16; 2]>,
}

// serde reads `[2012, 2014, 2018]` into `[u16; 2]` without complaint, so check the length here.
fn year_range<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<[u16; 2]>, D::Error> {
    let Some(years) = Option::<Vec<u16>>::deserialize(deserializer)? else {
        return Ok(None);
    };
    <[u16; 2]>::try_from(years)
        .map(Some)
        .map_err(|years| serde::de::Error::invalid_length(years.len(), &"a first and a last year"))
}

impl VinRule {
    /// The model years a VIN can fall in: its code repeats every 30 years.
    pub const YEARS: std::ops::RangeInclusive<u16> = 1980..=2039;

    /// Whether `vin` passes every check this rule gives. A descriptor pattern that isn't 5
    /// characters matches nothing.
    #[must_use]
    pub fn matches(&self, vin: &Vin<'_>) -> bool {
        self.wmi.iter().any(|wmi| wmi == vin.wmi())
            && self.vds.as_ref().is_none_or(|pattern| {
                pattern.len() == vin.vds().len()
                    && pattern
                        .bytes()
                        .zip(vin.vds().bytes())
                        .all(|(want, got)| want == b'?' || want == got)
            })
            && self
                .years
                .is_none_or(|[first, last]| vin.model_years().any_in(first, last))
    }

    fn validate(&self) -> Result<(), ProfileError> {
        if self.wmi.is_empty() {
            return Err(ProfileError::VinNoWmi);
        }
        let mut seen = HashSet::new();
        for wmi in &self.wmi {
            // Padding it to a VIN makes the VIN character rule, and the length, the decoder's.
            if check_vin(format!("{wmi}00000000000000").as_bytes()).is_err() {
                return Err(ProfileError::VinWmi(wmi.clone()));
            }
            if !seen.insert(wmi.as_str()) {
                return Err(ProfileError::VinDuplicateWmi(wmi.clone()));
            }
        }
        if let Some(vds) = &self.vds {
            let filled = vds.replace('?', "0");
            if check_vin(format!("AAA{filled}000000000").as_bytes()).is_err() {
                return Err(ProfileError::VinVds(vds.clone()));
            }
        }
        if let Some([first, last]) = self.years
            && (first > last || !Self::YEARS.contains(&first) || !Self::YEARS.contains(&last))
        {
            return Err(ProfileError::VinYears([first, last]));
        }
        Ok(())
    }
}

/// The DIDs of a VAG gateway's installed-module list: parallel tables with one slot per module
/// ([`Profile::gateway_list_module`]). The two DIDs differ, and neither is one of the module's own
/// `[[module.did]]` ones, which scan reads in the format the profile gives.
///
/// See docs/profiles.md#gateway-list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayList {
    /// The name of the gateway's `[[module]]`: plain UDS, with no extended address.
    pub module: String,
    /// The DID of the table of one VAG address per slot (0 = empty slot).
    pub addresses: u16,
    /// The DID of the table of two-byte request IDs per slot (0 = none), if the car has one.
    pub request_ids: Option<u16>,
}

/// The modules to try VW TP2.0 channel setups to ([`Profile::tp20_modules`]): at least one, with no
/// number and no VAG address twice.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryTp20 {
    /// The modules, in the order to try them.
    pub modules: Vec<Tp20Module>,
}

/// A module to try on VW TP2.0, which has numbers of its own: a module's isn't its VAG address.
///
/// See [`docs/profiles.md#discovery-ranges`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#discovery-ranges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tp20Module {
    /// The TP2.0 number its channel setup goes to: not 0 (the tester's) or 0xF0 to 0xFF
    /// (broadcasts).
    pub number: u8,
    /// Its VAG diagnostic address, which a gateway lists it by.
    pub vag_address: u8,
}

impl DiscoveryTp20 {
    fn validate(&self) -> Result<(), ProfileError> {
        if self.modules.is_empty() {
            return Err(ProfileError::EmptyTp20Discovery);
        }
        let mut numbers = HashSet::new();
        let mut vag_addresses = HashSet::new();
        for module in &self.modules {
            let number = module.number;
            if Policy::read_only().approve_tp20_setup(number).is_err() || !numbers.insert(number) {
                return Err(ProfileError::Tp20Number(number));
            }
            if !vag_addresses.insert(module.vag_address) {
                return Err(ProfileError::DuplicateVagAddress(module.vag_address));
            }
        }
        Ok(())
    }
}

/// A range of 29-bit request IDs to try for modules a profile doesn't list, each answering on its
/// request ID plus a fixed offset. Every candidate must be a 29-bit pair the safety policy
/// accepts, and the range at most [`Discovery29::MAX_IDS`] long.
///
/// See [`docs/profiles.md#discovery-ranges`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#discovery-ranges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery29 {
    /// The first request ID to try.
    pub first_request_id: u32,
    /// The last request ID to try.
    pub last_request_id: u32,
    /// What to add to a request ID for its reply ID.
    pub reply_offset: u32,
}

impl Discovery29 {
    /// The most request IDs a range may hold: one byte of address, as VAG's scheme has.
    pub const MAX_IDS: u32 = 256;
}

/// A CAN ID pair behind which several modules sit, each picked by an extended-address byte, and
/// the range of addresses to ask for those a profile doesn't list
/// ([`Profile::candidates_extended`]). The safety policy must accept the pair and at least one
/// address. No module without an extended address may use either ID, and one with an extended
/// address only in the same role. No discovery range asks a request without an address byte on
/// them.
///
/// See [`docs/profiles.md#discovery-ranges`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#discovery-ranges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryExtended {
    /// The CAN ID every request goes to.
    pub request_id: u32,
    /// The CAN ID every module answers on.
    pub reply_id: u32,
    /// The first address to try.
    pub first_address: u8,
    /// The last address to try.
    pub last_address: u8,
}

impl DiscoveryExtended {
    fn uses(&self, id: u32) -> bool {
        self.request_id == id || self.reply_id == id
    }
}

/// A range of request IDs to try for modules a profile doesn't list, each answering on its
/// request ID plus a fixed offset. An ID that a candidate before it is answered on isn't asked, and
/// no other may be a listed module's reply ID.
///
/// See [`docs/profiles.md#discovery-ranges`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#discovery-ranges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    /// The first request ID to try.
    pub first_request_id: u32,
    /// The last request ID to try.
    pub last_request_id: u32,
    /// What to add to a request ID for its reply ID.
    pub reply_offset: u32,
    /// Where a second, wider pass ends, if there is one ([`Profile::wide_candidates`]). It is
    /// opt-in, and can send on the reply ID of a module that stayed silent in the first pass.
    #[serde(default)]
    pub wide_last_request_id: Option<u32>,
}

/// One module (ECU) on the bus.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    /// A short name, unique within the profile, such as `engine`.
    pub name: String,
    /// The VAG diagnostic address (`01` engine, `19` gateway), on VAG cars only.
    pub vag_address: Option<u8>,
    /// The 11-bit CAN ID requests are sent to.
    pub request_id: u32,
    /// The 11-bit CAN ID the module answers on.
    pub response_id: u32,
    /// The diagnostic protocol the module speaks.
    pub protocol: Protocol,
    /// The sub-address byte for ISO-TP extended addressing, if the module uses it. Not 0x01 to
    /// 0x07 or 0x10 to 0x1F, which [`Profile::validate`] refuses.
    pub extended_address: Option<u8>,
    /// The data identifiers this module can read beyond the standard ones.
    #[serde(rename = "did", default)]
    pub dids: Vec<DidDef>,
    /// The manufacturer's name for some of this module's DTCs, which scan and `dtc` print next to
    /// the code. Display only: it adds no request.
    #[serde(rename = "dtc", default)]
    pub dtcs: Vec<DtcDef>,
}

/// A manufacturer's name for one of a module's UDS DTCs.
///
/// See [`docs/profiles.md#dtc-names`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#dtc-names).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DtcDef {
    /// The DTC's three bytes, written as six upper-case hex digits.
    pub code: uds::UdsDtc,
    /// What it means, in one line of printable text with no space at either end.
    pub text: String,
}

impl Module {
    /// The profile's name for `dtc`, if this module has one.
    #[must_use]
    pub fn dtc_text(&self, dtc: uds::UdsDtc) -> Option<&str> {
        self.dtcs
            .iter()
            .find(|def| def.code == dtc)
            .map(|def| def.text.as_str())
    }

    /// Each DID with its length, in the order given, to decode a multi-DID read
    /// (`obdcracker_core::uds::decode_dids`). `None` if the profile doesn't give every one's
    /// length.
    #[must_use]
    pub fn did_layout(&self, dids: &[u16]) -> Option<Vec<(u16, usize)>> {
        dids.iter()
            .map(|&id| {
                let length = self.dids.iter().find(|did| did.id == id)?.length?;
                Some((id, usize::from(length)))
            })
            .collect()
    }

    fn validate_dtcs(&self) -> Result<(), ProfileError> {
        let module = &self.name;
        let mut seen = HashSet::new();
        for &DtcDef {
            code: dtc,
            ref text,
        } in &self.dtcs
        {
            // Padding and "every group" aren't a fault's code.
            if matches!(dtc.code(), 0x00_0000 | 0xFF_FFFF) {
                return Err(ProfileError::DtcCode {
                    module: module.clone(),
                    dtc,
                });
            }
            // The text reaches a terminal: one line, nothing that moves the cursor.
            if text.trim().is_empty() || text.trim() != text || text.chars().any(char::is_control) {
                return Err(ProfileError::DtcText {
                    module: module.clone(),
                    dtc,
                });
            }
            if !seen.insert(dtc) {
                return Err(ProfileError::DuplicateDtc {
                    module: module.clone(),
                    dtc,
                });
            }
        }
        Ok(())
    }

    // The policy says which addresses it refuses; its other refusals wait for `Profile::narrow`.
    fn validate_address(&self) -> Result<(), ProfileError> {
        match Policy::read_only().narrowed_to(&[self.ids()]) {
            Err(NarrowingError::Address(address)) => Err(ProfileError::ExtendedAddress {
                module: self.name.clone(),
                address,
            }),
            _ => Ok(()),
        }
    }

    /// How the module is addressed inside CAN frames.
    #[must_use]
    pub fn addressing(&self) -> Addressing {
        self.extended_address
            .map_or(Addressing::Normal, Addressing::Extended)
    }

    fn ids(&self) -> ModuleIds {
        ModuleIds {
            request: self.request_id,
            reply: self.response_id,
            address: self.extended_address,
        }
    }
}

/// A diagnostic protocol a module speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// UDS (ISO 14229) on ISO-TP.
    Uds,
    /// KWP2000 (ISO 14230) on ISO-TP, read through `obdcracker_transport::read_local`. Scan
    /// doesn't read such a module.
    Kwp2000,
    /// VW TP2.0 transport with KWP2000, read through `obdcracker_transport::tp20::ChannelSession`.
    /// Scan doesn't read such a module yet (#170).
    Tp20,
}

/// A readable data identifier and how to show its value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidDef {
    /// The 2-byte identifier.
    pub id: u16,
    /// What it holds, e.g. `VW coding`.
    pub name: String,
    /// How to show the value.
    pub decode: Decode,
    /// The value's length in bytes, if the module always sends this many. It lets several DIDs
    /// be read in one request.
    #[serde(default)]
    pub length: Option<u16>,
    /// The diagnostic session the module reads it in: the default one unless the profile says
    /// `extended`.
    #[serde(default)]
    pub session: DidSession,
}

/// The diagnostic session a module reads a DID in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DidSession {
    /// The session a module starts in.
    #[default]
    Default,
    /// The extended diagnostic session (`10 03`).
    Extended,
}

/// How to show a data identifier's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decode {
    /// Printable ASCII.
    Text,
    /// Raw bytes as hex.
    Hex,
}

/// Why a profile was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// The text isn't valid TOML, has an unknown field, or a field has the wrong type.
    Toml(String),
    /// A profile file couldn't be read, isn't UTF-8 or is over [`Profile::MAX_FILE_BYTES`].
    Read {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        error: String,
    },
    /// The bitrate isn't 250 or 500 kbit/s.
    Bitrate(u32),
    /// A CAN ID is outside 0x700..=0x7FF, or is the OBD-II broadcast ID 0x7DF.
    Id {
        /// The module it belongs to.
        module: String,
        /// The ID.
        id: u32,
    },
    /// A module's extended address is one the safety policy refuses, 0x01 to 0x07 or 0x10 to
    /// 0x1F ([`NarrowingError::Address`]).
    ExtendedAddress {
        /// The module.
        module: String,
        /// The address.
        address: u8,
    },
    /// Two modules, or one module's request and response, share a CAN ID without each having
    /// its own extended-address byte.
    DuplicateId(u32),
    /// Two modules share a name, ignoring case.
    DuplicateName(String),
    /// Two modules, or two in the TP2.0 discovery list, share a VAG address.
    DuplicateVagAddress(u8),
    /// A module lists the same DID twice.
    DuplicateDid {
        /// The module.
        module: String,
        /// The DID.
        did: u16,
    },
    /// A module lists the same DTC twice.
    DuplicateDtc {
        /// The module.
        module: String,
        /// The DTC.
        dtc: uds::UdsDtc,
    },
    /// A DTC's text is blank, has a space at either end, or has a control character.
    DtcText {
        /// The module.
        module: String,
        /// The DTC.
        dtc: uds::UdsDtc,
    },
    /// A DTC's code is 0x000000 (padding) or 0xFFFFFF (every group): neither names a fault.
    DtcCode {
        /// The module.
        module: String,
        /// The DTC.
        dtc: uds::UdsDtc,
    },
    /// A DID's length is 0: every DID value has at least one byte.
    DidLength {
        /// The module.
        module: String,
        /// The DID.
        did: u16,
    },
    /// A module lists a standard DID with another format than ISO 14229-1 gives it (see
    /// [`standard_decode`]).
    StandardDidFormat {
        /// The module.
        module: String,
        /// The DID.
        did: u16,
    },
    /// The profile, a module, a DID or an extended data field has an empty or blank name.
    EmptyName,
    /// A name starts or ends with spaces, so a lookup by its visible text wouldn't find it.
    PaddedName(String),
    /// A name has a control character. Names are printed to a terminal.
    ControlName(String),
    /// No built-in profile has this name.
    UnknownBuiltin(String),
    /// A discovery range's first request ID is after its last.
    DiscoveryRange,
    /// The 29-bit discovery range holds more than [`Discovery29::MAX_IDS`] request IDs.
    Discovery29TooLong,
    /// The extended discovery table's first address is after its last.
    ExtendedDiscoveryRange,
    /// The safety policy refuses the extended discovery table's CAN IDs, or they don't fit the
    /// listed modules (one with another reply ID, for example).
    ExtendedDiscovery(NarrowingError),
    /// The safety policy refuses every address in the extended discovery table's range.
    ExtendedDiscoveryEmpty,
    /// A CAN ID of the extended discovery table is one a module without an extended address
    /// uses, or one with an extended address uses the other way round.
    ExtendedDiscoveryId(u32),
    /// The discovery range doesn't fit the modules: an ID it would ask is a reply ID, is
    /// outside 0x700..=0x7FF, or is a module's request ID with another reply ID, and so on.
    Discovery(NarrowingError),
    /// The wide discovery range is empty, or isn't within the discovery range's reply IDs (the
    /// only IDs the first pass can show no module answers on), or goes past 0x7FF, or follows a
    /// discovery range that skips an ID because an earlier one is answered on it.
    WideDiscoveryRange,
    /// The TP2.0 discovery list has no module.
    EmptyTp20Discovery,
    /// The TP2.0 discovery list has a number no setup may go to (0, the tester's, or a broadcast
    /// from 0xF0), or has this number twice.
    Tp20Number(u8),
    /// The gateway list names no module, or one that isn't plain UDS (KWP2000, TP2.0 or extended
    /// addressing), which a scan can't read the tables from.
    GatewayListModule(String),
    /// A gateway list DID is the other table's, or one of its module's own DIDs.
    GatewayListDid {
        /// The gateway module.
        module: String,
        /// The DID.
        did: u16,
    },
    /// The `[vin]` table lists no manufacturer code.
    VinNoWmi,
    /// A manufacturer code in `[vin]` isn't 3 VIN characters (digits and upper case letters other
    /// than I, O and Q).
    VinWmi(String),
    /// `[vin]` lists a manufacturer code twice.
    VinDuplicateWmi(String),
    /// The descriptor pattern in `[vin]` isn't 5 characters that are VIN characters or `?`.
    VinVds(String),
    /// The model years in `[vin]` are reversed or outside 1980 to 2039.
    VinYears([u16; 2]),
    /// An extended data record's number is 0xFE or 0xFF, which ask for several records, or is
    /// listed twice.
    ExtendedRecord(u8),
    /// An extended data record has no fields, or two with one name, ignoring case.
    ExtendedRecordFields(u8),
    /// An extended data record's field has a length its decode doesn't take ([`FieldDecode`]).
    ExtendedFieldLength {
        /// The record.
        record: u8,
        /// The field's name.
        field: String,
    },
}

impl fmt::Display for ProfileError {
    #[expect(clippy::too_many_lines, reason = "one message per error")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(message) => write!(f, "invalid profile: {message}"),
            Self::Read { path, error } => write!(f, "can't read {}: {error}", path.display()),
            Self::Bitrate(bitrate) => {
                write!(f, "unsupported bitrate {bitrate} (use 250000 or 500000)")
            }
            Self::Id { module, id } => write!(
                f,
                "module {module}: CAN ID 0x{id:X} is outside 0x700..=0x7FF or is 0x7DF"
            ),
            Self::ExtendedAddress { module, address } => write!(
                f,
                "module {module}: the safety policy refuses extended address 0x{address:02X}"
            ),
            Self::DuplicateId(id) => write!(f, "CAN ID 0x{id:03X} is used twice"),
            Self::DuplicateName(name) => write!(f, "module name {name} is used twice"),
            Self::DuplicateVagAddress(address) => {
                write!(f, "VAG address {address:02X} is used twice")
            }
            Self::DuplicateDid { module, did } => {
                write!(f, "module {module}: DID 0x{did:04X} is listed twice")
            }
            Self::DuplicateDtc { module, dtc } => {
                write!(f, "module {module}: DTC {dtc} is listed twice")
            }
            Self::DtcText { module, dtc } => write!(
                f,
                "module {module}: DTC {dtc}'s text is blank, padded with spaces or has a control character"
            ),
            Self::DtcCode { module, dtc } => write!(
                f,
                "module {module}: DTC {dtc} isn't a fault code (000000 is padding, FFFFFF means every group)"
            ),
            Self::DidLength { module, did } => {
                write!(f, "module {module}: DID 0x{did:04X}'s length can't be 0")
            }
            Self::StandardDidFormat { module, did } => write!(
                f,
                "module {module}: DID 0x{did:04X} is text in ISO 14229-1, so its decode must be text"
            ),
            Self::EmptyName => f.write_str("names can't be empty"),
            Self::PaddedName(name) => write!(f, "name {name:?} starts or ends with spaces"),
            Self::ControlName(name) => write!(f, "name {name:?} has a control character"),
            Self::UnknownBuiltin(name) => write!(f, "no built-in profile named {name}"),
            Self::DiscoveryRange => {
                f.write_str("a discovery range's first request ID is after its last")
            }
            Self::Discovery29TooLong => write!(
                f,
                "discovery_29bit: the range holds more than {} request IDs",
                Discovery29::MAX_IDS
            ),
            Self::Discovery(e) => write!(f, "discovery: {e}"),
            Self::ExtendedDiscoveryRange => {
                f.write_str("discovery_extended: first_address is after last_address")
            }
            Self::ExtendedDiscovery(e) => write!(f, "discovery_extended: {e}"),
            Self::ExtendedDiscoveryEmpty => f.write_str(
                "discovery_extended: the safety policy refuses every address in the range",
            ),
            Self::ExtendedDiscoveryId(id) => write!(
                f,
                "discovery_extended: CAN ID 0x{id:03X} is a module's without an extended address, \
                 or a module with one uses it the other way round"
            ),
            Self::WideDiscoveryRange => f.write_str(
                "discovery: the wide range must have IDs after the discovery range, all of them its \
                 reply IDs and at most 0x7FF, and that range mustn't skip an ID because an earlier \
                 one is answered on it",
            ),
            Self::EmptyTp20Discovery => f.write_str("TP2.0 discovery: no module is listed"),
            Self::Tp20Number(number) => write!(
                f,
                "TP2.0 discovery: number {number:02X} is the tester's, a broadcast or listed twice"
            ),
            Self::GatewayListModule(module) => {
                write!(f, "gateway list: no plain UDS module is named {module:?}")
            }
            Self::GatewayListDid { module, did } => write!(
                f,
                "gateway list: DID {did:04X} is used twice or is one of {module}'s own"
            ),
            Self::VinNoWmi => write!(f, "[vin]: wmi lists no manufacturer code"),
            Self::VinWmi(wmi) => write!(
                f,
                "[vin]: wmi {wmi:?} isn't 3 VIN characters (digits and capitals but I, O, Q)"
            ),
            Self::VinDuplicateWmi(wmi) => write!(f, "[vin]: wmi {wmi:?} is listed twice"),
            Self::VinVds(vds) => write!(
                f,
                "[vin]: vds {vds:?} isn't 5 characters that are VIN characters or ?"
            ),
            Self::VinYears([first, last]) => write!(
                f,
                "[vin]: years {first} to {last} aren't a range within 1980 to 2039"
            ),
            Self::ExtendedRecord(number) => write!(
                f,
                "extended data: record {number:02X} is FE or FF, which mean several, or is listed twice"
            ),
            Self::ExtendedRecordFields(number) => write!(
                f,
                "extended data: record {number:02X} has no fields, or two with one name"
            ),
            Self::ExtendedFieldLength { record, field } => write!(
                f,
                "extended data: record {record:02X}'s field {field:?} has a length its decode doesn't take"
            ),
        }
    }
}

impl std::error::Error for ProfileError {}

/// The names of the built-in profiles whose `[vin]` table fits `vin`, in [`Profile::BUILTIN`]'s
/// order.
#[must_use]
pub fn builtins_matching(vin: &Vin<'_>) -> Vec<&'static str> {
    Profile::BUILTIN
        .into_iter()
        .filter(|name| Profile::builtin(name).is_ok_and(|profile| profile.matches_vin(vin)))
        .collect()
}

/// The ISO 14229-1 identification DIDs, which every module may have without a profile entry.
pub const STANDARD_DIDS: std::ops::RangeInclusive<u16> = 0xF180..=0xF19F;

/// How ISO 14229-1 says a standard identification DID is shown: [`Decode::Text`] for the VIN and
/// the part, software, hardware, system and ODX names. `None` for a DID that can hold any bytes
/// (dates, sessions, and so on) or isn't a standard one.
#[must_use]
pub fn standard_decode(did: u16) -> Option<Decode> {
    uds::did::is_text(did).then_some(Decode::Text)
}

const BITRATES: [u32; 2] = [250_000, 500_000];
const DIAGNOSTIC_IDS: std::ops::RangeInclusive<u32> = 0x700..=0x7FF;
const OBD_FUNCTIONAL_ID: u32 = 0x7DF;

impl Profile {
    /// The names [`Profile::builtin`] accepts.
    pub const BUILTIN: [&str; 3] = ["a7", "venza", "camry"];

    /// The largest file [`Profile::from_file`] reads.
    pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

    /// Parses and validates a profile.
    pub fn from_toml(text: &str) -> Result<Self, ProfileError> {
        let profile: Self = toml::from_str(text).map_err(|e| {
            // The parser quotes the line it refused, whatever bytes are on it.
            let printable = |c: char| match c {
                '\n' | '\t' => Some(c),
                // The end of a Windows line.
                '\r' => None,
                _ if c.is_control() => Some('?'),
                _ => Some(c),
            };
            ProfileError::Toml(e.to_string().chars().filter_map(printable).collect())
        })?;
        profile.validate()?;
        Ok(profile)
    }

    /// Reads a profile file, then parses and validates it as [`Profile::from_toml`] does its text.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Read`] when the file can't be read, isn't UTF-8 or is over
    /// [`Profile::MAX_FILE_BYTES`], otherwise as [`Profile::from_toml`].
    pub fn from_file(path: &Path) -> Result<Self, ProfileError> {
        let refused = |error: String| ProfileError::Read {
            path: path.to_owned(),
            error,
        };
        let mut bytes = Vec::new();
        // The read is capped, not the size the file system reports, which a device gives as 0.
        File::open(path)
            .and_then(|file| file.take(Self::MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
            .map_err(|e| refused(e.to_string()))?;
        if bytes.len() as u64 > Self::MAX_FILE_BYTES {
            return Err(refused("it's over 4 MiB".to_owned()));
        }
        let text = String::from_utf8(bytes).map_err(|e| refused(e.to_string()))?;
        Self::from_toml(&text)
    }

    /// A profile shipped with the crate, by name (see [`Profile::BUILTIN`]).
    pub fn builtin(name: &str) -> Result<Self, ProfileError> {
        match name {
            "a7" => Self::from_toml(include_str!("../profiles/audi-a7-c7.toml")),
            "venza" => Self::from_toml(include_str!("../profiles/toyota-venza-xu80.toml")),
            "camry" => Self::from_toml(include_str!("../profiles/toyota-camry-xv50.toml")),
            _ => Err(ProfileError::UnknownBuiltin(name.to_owned())),
        }
    }

    /// Whether the car with this VIN is one the profile's `[vin]` table fits. A profile without
    /// the table fits no VIN: check [`Profile::vin`] first to tell "no rule" from "not this car".
    #[must_use]
    pub fn matches_vin(&self, vin: &Vin<'_>) -> bool {
        self.vin.as_ref().is_some_and(|rule| rule.matches(vin))
    }

    /// The module with this name.
    #[must_use]
    pub fn module(&self, name: &str) -> Option<&Module> {
        self.modules.iter().find(|m| m.name == name)
    }

    /// Narrows `policy` to this car's modules ([`Policy::narrowed_to`]) and TP2.0 channel setups
    /// to the numbers of [`Profile::tp20_modules`]. A profile can only narrow the policy, never
    /// widen it.
    ///
    /// # Errors
    ///
    /// The modules' IDs are inconsistent, as a profile built or changed by hand can be: a request
    /// ID that is also a reply ID, for example.
    pub fn narrow(&self, policy: Policy) -> Result<Policy, NarrowingError> {
        self.narrow_with(policy, &[])
    }

    /// Like [`Profile::narrow`], but also allows each of [`Profile::candidates`], so modules the
    /// profile doesn't list can be looked for.
    ///
    /// # Errors
    ///
    /// As [`Profile::narrow`], counting the candidates as modules.
    pub fn narrow_for_discovery(&self, policy: Policy) -> Result<Policy, NarrowingError> {
        self.narrow_with(policy, &self.candidates())
    }

    /// The modules to try TP2.0 channel setups to, in order; none without a TP2.0 discovery list.
    #[must_use]
    pub fn tp20_modules(&self) -> &[Tp20Module] {
        self.discovery_tp20
            .as_ref()
            .map_or(&[], |discovery| &discovery.modules)
    }

    /// Each request ID in the discovery range with its reply ID, in order; none without one.
    /// Left out are an ID that an earlier candidate is answered on, one whose reply ID is a listed
    /// module's request ID or the OBD-II broadcast ID (0x7DF), one whose request or reply ID a
    /// listed module with an extended address or [`Profile::discovery_extended`] uses, and one
    /// past 0x7FF.
    #[must_use]
    pub fn candidates(&self) -> Vec<ModuleIds> {
        let Some(discovery) = self.discovery else {
            return Vec::new();
        };
        let mut pairs = self.discovery_pairs(discovery);
        pairs.retain(|&pair| self.is_candidate(pair));
        pairs
    }

    // Every ID of the discovery range that no earlier candidate is answered on, with its reply ID.
    // Not all are candidates: `is_candidate`.
    fn discovery_pairs(&self, discovery: Discovery) -> Vec<ModuleIds> {
        let last = discovery.last_request_id.min(*DIAGNOSTIC_IDS.end());
        let mut replies = HashSet::new();
        let mut pairs = Vec::new();
        for request in discovery.first_request_id..=last {
            if replies.contains(&request) {
                continue;
            }
            let pair = ModuleIds {
                request,
                reply: request.saturating_add(discovery.reply_offset),
                address: None,
            };
            // The broadcast ID counts as answered on, though that pair is never asked, so that a
            // range may pass over it.
            if self.is_candidate(pair) || pair.reply == OBD_FUNCTIONAL_ID {
                replies.insert(pair.reply);
            }
            pairs.push(pair);
        }
        pairs
    }

    // Sub-addressed modules' IDs take no frame without an address byte, listed or still to be
    // found.
    fn is_shared(&self, id: u32) -> bool {
        self.modules
            .iter()
            .any(|m| m.extended_address.is_some() && (m.request_id == id || m.response_id == id))
            || self.discovery_extended.is_some_and(|table| table.uses(id))
    }

    fn is_candidate(&self, pair: ModuleIds) -> bool {
        pair.reply != OBD_FUNCTIONAL_ID
            && self.modules.iter().all(|m| m.request_id != pair.reply)
            && !self.is_shared(pair.request)
            && !self.is_shared(pair.reply)
    }

    /// The second, wider pass's candidates ([`Discovery::wide_last_request_id`]): each request ID
    /// after the discovery range with its reply ID, in order, leaving out any whose request or
    /// reply ID a known module uses another way or [`Profile::discovery_extended`] uses, any
    /// OBD-II ID (0x7DF..=0x7EF), and any whose reply is past 0x7FF. Known modules are the
    /// profile's and `found`, which should be everything the first pass found.
    #[must_use]
    pub fn wide_candidates(&self, found: &[ModuleIds]) -> Vec<ModuleIds> {
        let Some(Discovery {
            last_request_id,
            reply_offset,
            wide_last_request_id: Some(wide_last),
            ..
        }) = self.discovery
        else {
            return Vec::new();
        };
        let known: Vec<ModuleIds> = self
            .module_ids()
            .into_iter()
            .chain(found.iter().copied())
            .collect();
        let obd = 0x7DF..=0x7EF;
        (last_request_id.saturating_add(1)..=wide_last.min(*DIAGNOSTIC_IDS.end()))
            .map(|request| ModuleIds {
                request,
                reply: request.saturating_add(reply_offset),
                address: None,
            })
            .filter(|candidate| {
                DIAGNOSTIC_IDS.contains(&candidate.reply)
                    && !obd.contains(&candidate.request)
                    && !obd.contains(&candidate.reply)
                    && !self.is_shared(candidate.request)
                    && !self.is_shared(candidate.reply)
                    && known.iter().all(|module| {
                        *module == *candidate
                            || (module.reply != candidate.request
                                && module.request != candidate.reply
                                && module.request != candidate.request
                                && module.reply != candidate.reply)
                    })
            })
            .collect()
    }

    /// The first pass's candidates to look for again, more patiently, before the wide pass:
    /// those not in `found` whose reply ID one of [`Profile::wide_candidates`]`(found)` would be
    /// sent to. Finding such a module first keeps the wide pass off its reply ID.
    #[must_use]
    pub fn recheck_candidates(&self, found: &[ModuleIds]) -> Vec<ModuleIds> {
        let wide = self.wide_candidates(found);
        self.candidates()
            .into_iter()
            .filter(|candidate| {
                !found.contains(candidate) && wide.iter().any(|w| w.request == candidate.reply)
            })
            .collect()
    }

    /// Each request ID in the 29-bit discovery range with its reply ID, in order; none without
    /// one.
    #[must_use]
    pub fn candidates_29bit(&self) -> Vec<ModuleIds> {
        let Some(discovery) = self.discovery_29bit else {
            return Vec::new();
        };
        (discovery.first_request_id..=discovery.last_request_id)
            .take(Discovery29::MAX_IDS as usize)
            .map(|request| ModuleIds {
                request,
                reply: request.saturating_add(discovery.reply_offset),
                address: None,
            })
            .collect()
    }

    /// The [`Profile::discovery_extended`] table's pair with each address of its range that the
    /// safety policy allows, in order; none without one.
    #[must_use]
    pub fn candidates_extended(&self) -> Vec<ModuleIds> {
        let Some(table) = self.discovery_extended else {
            return Vec::new();
        };
        (table.first_address..=table.last_address)
            .map(|address| ModuleIds {
                request: table.request_id,
                reply: table.reply_id,
                address: Some(address),
            })
            .filter(|&candidate| {
                !matches!(
                    Policy::read_only().narrowed_to(&[candidate]),
                    Err(NarrowingError::Address(_))
                )
            })
            .collect()
    }

    /// Like [`Profile::narrow`], but also allows `extra`: modules discovery found, or candidates
    /// to look for.
    ///
    /// # Errors
    ///
    /// As [`Profile::narrow`], counting `extra` as modules.
    pub fn narrow_with(
        &self,
        policy: Policy,
        extra: &[ModuleIds],
    ) -> Result<Policy, NarrowingError> {
        let mut modules = self.module_ids();
        modules.extend_from_slice(extra);
        let tp20: Vec<u8> = self.tp20_modules().iter().map(|m| m.number).collect();
        Ok(policy.narrowed_to(&modules)?.narrowed_to_tp20(&tp20))
    }

    fn module_ids(&self) -> Vec<ModuleIds> {
        self.modules.iter().map(Module::ids).collect()
    }

    /// Checks everything [`Profile::from_toml`] checks. Call it after building or changing a
    /// profile by hand.
    pub fn validate(&self) -> Result<(), ProfileError> {
        let names = std::iter::once(&self.name).chain(
            self.modules
                .iter()
                .flat_map(|m| std::iter::once(&m.name).chain(m.dids.iter().map(|did| &did.name))),
        );
        for name in names.chain(self.extended_field_names()) {
            if name.trim().is_empty() {
                return Err(ProfileError::EmptyName);
            }
            if name.trim() != name {
                return Err(ProfileError::PaddedName(name.clone()));
            }
            if name.chars().any(char::is_control) {
                return Err(ProfileError::ControlName(name.clone()));
            }
        }
        if !BITRATES.contains(&self.bitrate) {
            return Err(ProfileError::Bitrate(self.bitrate));
        }
        // A CAN ID is shared only by modules that each have their own extended-address byte.
        let mut ids: HashMap<u32, Vec<Option<u8>>> = HashMap::new();
        let mut names = HashSet::new();
        let mut addresses = HashSet::new();
        for module in &self.modules {
            module.validate_address()?;
            for id in [module.request_id, module.response_id] {
                if !DIAGNOSTIC_IDS.contains(&id) || id == OBD_FUNCTIONAL_ID {
                    return Err(ProfileError::Id {
                        module: module.name.clone(),
                        id,
                    });
                }
                let users = ids.entry(id).or_default();
                let sub = module.extended_address;
                if users
                    .iter()
                    .any(|&other| other.is_none() || sub.is_none() || other == sub)
                {
                    return Err(ProfileError::DuplicateId(id));
                }
                users.push(sub);
            }
            // Names that differ only in case count as the same.
            if !names.insert(module.name.to_lowercase()) {
                return Err(ProfileError::DuplicateName(module.name.clone()));
            }
            if let Some(address) = module.vag_address
                && !addresses.insert(address)
            {
                return Err(ProfileError::DuplicateVagAddress(address));
            }
            let mut dids = HashSet::new();
            for did in &module.dids {
                if standard_decode(did.id).is_some_and(|decode| decode != did.decode) {
                    return Err(ProfileError::StandardDidFormat {
                        module: module.name.clone(),
                        did: did.id,
                    });
                }
                if did.length == Some(0) {
                    return Err(ProfileError::DidLength {
                        module: module.name.clone(),
                        did: did.id,
                    });
                }
                if !dids.insert(did.id) {
                    return Err(ProfileError::DuplicateDid {
                        module: module.name.clone(),
                        did: did.id,
                    });
                }
            }
            module.validate_dtcs()?;
        }
        self.validate_discoveries()?;
        if let Some(list) = &self.gateway_list {
            self.validate_gateway_list(list)?;
        }
        if let Some(rule) = &self.vin {
            rule.validate()?;
        }
        self.validate_extended_data()
    }

    // Every table that says where to look for modules.
    fn validate_discoveries(&self) -> Result<(), ProfileError> {
        if let Some(discovery) = self.discovery {
            self.validate_discovery(discovery)?;
        }
        if let Some(discovery) = self.discovery_29bit {
            Self::validate_29_bit_discovery(discovery)?;
            self.narrow_with(Policy::read_only(), &self.candidates_29bit())
                .map_err(ProfileError::Discovery)?;
        }
        if let Some(discovery) = &self.discovery_tp20 {
            discovery.validate()?;
        }
        if let Some(table) = self.discovery_extended {
            self.validate_extended_discovery(table)?;
        }
        Ok(())
    }

    fn validate_gateway_list(&self, list: &GatewayList) -> Result<(), ProfileError> {
        let module = self
            .module(&list.module)
            .filter(|m| m.protocol == Protocol::Uds && m.extended_address.is_none())
            .ok_or_else(|| ProfileError::GatewayListModule(list.module.clone()))?;
        let mut seen = HashSet::new();
        for did in std::iter::once(list.addresses).chain(list.request_ids) {
            if module.dids.iter().any(|own| own.id == did) || !seen.insert(did) {
                return Err(ProfileError::GatewayListDid {
                    module: module.name.clone(),
                    did,
                });
            }
        }
        Ok(())
    }

    /// The gateway module and the DIDs of its installed-module list, if the profile has them.
    #[must_use]
    pub fn gateway_list_module(&self) -> Option<(&Module, &GatewayList)> {
        let list = self.gateway_list.as_ref()?;
        Some((self.module(&list.module)?, list))
    }

    fn validate_29_bit_discovery(discovery: Discovery29) -> Result<(), ProfileError> {
        let Discovery29 {
            first_request_id: first,
            last_request_id: last,
            reply_offset,
        } = discovery;
        if first > last {
            return Err(ProfileError::DiscoveryRange);
        }
        if last - first >= Discovery29::MAX_IDS {
            return Err(ProfileError::Discovery29TooLong);
        }
        for request in first..=last {
            // An 11-bit ID is no 29-bit candidate, whatever the policy says about it.
            if request <= *DIAGNOSTIC_IDS.end() {
                return Err(ProfileError::Discovery(NarrowingError::Request(request)));
            }
            let candidate = ModuleIds {
                request,
                reply: request.saturating_add(reply_offset),
                address: None,
            };
            Policy::read_only()
                .narrowed_to(&[candidate])
                .map_err(ProfileError::Discovery)?;
        }
        Ok(())
    }

    fn validate_extended_discovery(&self, table: DiscoveryExtended) -> Result<(), ProfileError> {
        if table.first_address > table.last_address {
            return Err(ProfileError::ExtendedDiscoveryRange);
        }
        for module in &self.modules {
            // The policy allows two modules one reply ID, so the roles are checked here.
            let clash = if module.extended_address.is_some() {
                [
                    (module.request_id, table.reply_id),
                    (module.response_id, table.request_id),
                ]
                .into_iter()
                .find_map(|(id, other_role)| (id == other_role).then_some(id))
            } else {
                [module.request_id, module.response_id]
                    .into_iter()
                    .find(|&id| table.uses(id))
            };
            if let Some(id) = clash {
                return Err(ProfileError::ExtendedDiscoveryId(id));
            }
        }
        let candidates = self.candidates_extended();
        if candidates.is_empty() {
            return Err(ProfileError::ExtendedDiscoveryEmpty);
        }
        self.narrow_with(Policy::read_only(), &candidates)
            .map_err(ProfileError::ExtendedDiscovery)?;
        Ok(())
    }

    fn validate_discovery(&self, discovery: Discovery) -> Result<(), ProfileError> {
        if discovery.first_request_id > discovery.last_request_id {
            return Err(ProfileError::DiscoveryRange);
        }
        if discovery.first_request_id < *DIAGNOSTIC_IDS.start() {
            return Err(ProfileError::Discovery(NarrowingError::Request(
                discovery.first_request_id,
            )));
        }
        // `candidates` stops at 0x7FF, so one past it is refused here.
        if discovery.last_request_id > *DIAGNOSTIC_IDS.end() {
            return Err(ProfileError::Discovery(NarrowingError::Request(
                discovery.last_request_id,
            )));
        }
        // Check every pair, not only what `candidates` keeps. A reply ID that is a listed module's
        // request ID is allowed: that is a module found past the range, then listed.
        let pairs = self.discovery_pairs(discovery);
        let asks_nothing = !pairs.iter().any(|&pair| self.is_candidate(pair));
        for &pair in &pairs {
            let request = pair.request;
            // A pair answered on the broadcast ID is left out, but not if nothing else is asked.
            if pair.reply != OBD_FUNCTIONAL_ID || asks_nothing {
                Policy::read_only()
                    .narrowed_to(&[pair])
                    .map_err(ProfileError::Discovery)?;
            }
            // A sub-addressed module's reply ID is never asked (`is_candidate`), so it may be in
            // the range.
            if self
                .modules
                .iter()
                .any(|module| module.extended_address.is_none() && module.response_id == request)
            {
                return Err(ProfileError::Discovery(NarrowingError::RequestIsReply(
                    request,
                )));
            }
        }
        self.narrow_for_discovery(Policy::read_only())
            .map_err(ProfileError::Discovery)?;
        if let Some(wide_last) = discovery.wide_last_request_id {
            // Only IDs the first pass listened on for a reply can be checked by it.
            let first_replies = discovery
                .first_request_id
                .saturating_add(discovery.reply_offset)
                ..=discovery
                    .last_request_id
                    .saturating_add(discovery.reply_offset);
            let wide = discovery.last_request_id.saturating_add(1)..=wide_last;
            // A range that skipped an ID as answered on didn't listen on every ID between its
            // first and last reply ID.
            let range = discovery.first_request_id..=discovery.last_request_id;
            if pairs.len() != range.count()
                || wide.is_empty()
                || !first_replies.contains(wide.start())
                || !first_replies.contains(wide.end())
                || wide_last > *DIAGNOSTIC_IDS.end()
            {
                return Err(ProfileError::WideDiscoveryRange);
            }
            self.narrow_with(Policy::read_only(), &self.wide_candidates(&[]))
                .map_err(ProfileError::Discovery)?;
        }
        Ok(())
    }
}
