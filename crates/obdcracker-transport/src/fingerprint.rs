//! Identifying the software on a car: calibration IDs, CVNs and identification DIDs.

use std::collections::BTreeSet;
use std::fmt;

use obdcracker_core::obd::{self, Cvn};
use obdcracker_core::response;
use obdcracker_core::uds::{self, did};
use obdcracker_core::vin;
use obdcracker_profile::Profile;
use obdcracker_safety::{Approved, Policy, Protocol, Rejection, Target};

use crate::{Error, Expect, Response, SessionError, Timing, Transport, exchange, hex};

/// The identification DIDs read from each module, in this order: spare part number (F187),
/// software number (F188), software version (F189), hardware number (F191) and ODX file (F19E).
pub const IDENTIFICATION_DIDS: [u16; 5] = [
    did::SPARE_PART_NUMBER,
    did::SOFTWARE_NUMBER,
    did::SOFTWARE_VERSION,
    did::HARDWARE_NUMBER,
    did::ODX_FILE,
];

/// A module to read over UDS, or over KWP2000 on ISO-TP ([`crate::read_local`]), by its CAN IDs
/// and, behind a shared ID, its extended address.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdsModule {
    /// What to call it in the results, such as `engine`.
    pub name: String,
    /// The CAN ID requests go to.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::can_id"))]
    pub request_id: u32,
    /// The CAN ID it answers on.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::can_id"))]
    pub response_id: u32,
    /// Its ISO-TP extended address, if it shares its IDs with other modules
    /// ([`Target::PhysicalExtended`]).
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::json::optional_byte"
        )
    )]
    pub address: Option<u8>,
}

/// A module's CAN ID as results show it: `7E8`, or with the extended address of a module behind a
/// shared ID, `758/2A`.
#[must_use]
pub fn id_label(id: u32, address: Option<u8>) -> String {
    address.map_or_else(
        || format!("{id:03X}"),
        |address| format!("{id:03X}/{address:02X}"),
    )
}

impl Fingerprint {
    /// Whether anything answered at all: a calibration ID, CVN or DID value, or a refusal.
    /// False means the car (or the adapter's link to it) was silent.
    #[must_use]
    pub fn anything_answered(&self) -> bool {
        let answered = |e: &ReadError| *e != ReadError::NoReply;
        !self.ecus.is_empty()
            || self
                .modules
                .iter()
                .flat_map(|m| &m.dids)
                .any(|(_, value)| value.as_ref().err().is_none_or(answered))
    }
}

impl UdsModule {
    /// Where requests to the module go: [`Target::physical_extended`] if it has an extended
    /// address, else [`Target::physical`].
    #[must_use]
    pub fn target(&self) -> Target {
        self.address.map_or_else(
            || Target::physical(self.request_id),
            |address| Target::physical_extended(self.request_id, address),
        )
    }

    /// The engine ECU at its OBD-II address (request 0x7E0, reply 0x7E8, ISO 15765-4).
    #[must_use]
    pub fn obd_engine() -> Self {
        Self {
            name: "engine".to_owned(),
            request_id: 0x7E0,
            response_id: 0x7E8,
            address: None,
        }
    }

    /// The transmission ECU at its OBD-II address (request 0x7E1, reply 0x7E9, ISO 15765-4).
    #[must_use]
    pub fn obd_transmission() -> Self {
        Self {
            name: "transmission".to_owned(),
            request_id: 0x7E1,
            response_id: 0x7E9,
            address: None,
        }
    }
}

/// What identifies the software on a car: each emissions ECU's calibration IDs and CVNs, and
/// each module's identification DIDs. A tune changes the CVNs, and usually the calibration IDs
/// and software versions too, so comparing fingerprints shows what changed.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// Every ECU that answered OBD-II mode 09 PID 04 or 06, by reply CAN ID.
    pub ecus: Vec<Calibration>,
    /// The modules asked for, in the order given.
    pub modules: Vec<Identification>,
}

/// One emissions ECU's calibrations.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Calibration {
    /// The CAN ID the ECU answered on.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::can_id"))]
    pub source: u32,
    /// Its calibration IDs (mode 09 PID 04). `None` is an empty slot, sent as only 0x00 padding.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome"))]
    pub calids: Result<Vec<Option<String>>, ReadError>,
    /// Its calibration verification numbers (mode 09 PID 06), one per calibration ID, in the same
    /// order. [`ReadError::CountMismatch`] if the counts differ.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome"))]
    pub cvns: Result<Vec<Cvn>, ReadError>,
}

/// One module's identification DIDs.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identification {
    /// The module's name, from [`UdsModule::name`].
    pub name: String,
    /// The CAN ID it answers on.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::can_id"))]
    pub response_id: u32,
    /// Its extended address, from [`UdsModule::address`].
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::json::optional_byte"
        )
    )]
    pub address: Option<u8>,
    /// Each of [`IDENTIFICATION_DIDS`] and its value.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::did_outcomes"))]
    pub dids: Vec<(u16, Result<DidValue, ReadError>)>,
}

/// An identification DID's value. ISO 14229-1 makes these text, but some modules answer with
/// binary data, which is kept rather than dropped.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DidValue {
    /// Printable text, without its padding.
    Text(String),
    /// Data that isn't printable text, as received. Shown as hex.
    Bytes(#[cfg_attr(feature = "serde", serde(with = "crate::json::bytes"))] Vec<u8>),
    /// A placeholder that says the module has no value stored, such as a VIN of 17 dashes
    /// ([`obdcracker_core::obd::is_vin_placeholder`]). The bytes are in the audit log.
    NotSet,
}

impl DidValue {
    /// A DID's data as `scan` shows it: [`Text`](Self::Text) when [`uds::decode_text`] accepts it
    /// (padding is dropped, so data that is only padding is empty text), otherwise
    /// [`Bytes`](Self::Bytes). It never gives [`NotSet`](Self::NotSet), which only a VIN check
    /// finds.
    #[must_use]
    pub fn from_data(data: &[u8]) -> Self {
        match uds::decode_text(data) {
            Ok(text) => Self::Text(text.to_owned()),
            Err(_) => Self::Bytes(data.to_vec()),
        }
    }
}

impl fmt::Display for DidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Bytes(bytes) => f.write_str(&hex(bytes)),
            Self::NotSet => f.write_str("not set"),
        }
    }
}

/// Why one value is missing from a fingerprint. Modules often don't support every DID, so this
/// doesn't stop the others being read.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// Nothing answered in time.
    NoReply,
    /// The module said it was busy (response-pending) but didn't answer in time
    /// ([`crate::Error::StillPending`]).
    StillPending,
    /// The module refused the request ([`response::Error::Negative`]).
    Reply(response::Error),
    /// The reply couldn't be decoded. It's kept so the reason can be seen without the audit log.
    Undecodable {
        /// Why it couldn't be decoded.
        error: response::Error,
        /// The reply, service ID first. For a DID read with others in one request, its own part
        /// of the reply: `62`, the DID and its data.
        #[cfg_attr(feature = "serde", serde(with = "crate::json::bytes"))]
        reply: Vec<u8>,
    },
    /// Only the extended diagnostic session reads it, and the scan wasn't asked to enter it
    /// ([`crate::scan::ScanOptions::extended`]). Nothing was sent for it.
    NeedsExtendedSession,
    /// The module refused to enter the extended diagnostic session (`10 03`) or to stay in it
    /// (`3E 00`), or its answer couldn't be decoded, so this value, which needs the session,
    /// wasn't read. The error names the refused service.
    SessionRefused {
        /// The refusal, or why the answer couldn't be decoded.
        error: response::Error,
        /// The module's answer, service ID first.
        #[cfg_attr(feature = "serde", serde(with = "crate::json::bytes"))]
        reply: Vec<u8>,
    },
    /// The CVNs don't pair with the calibration IDs: J1979 gives one CVN per calibration ID, so
    /// neither can be trusted to say which calibration a CVN checks. The raw replies are in the
    /// audit log.
    CountMismatch {
        /// How many calibration IDs the ECU reported.
        calids: usize,
        /// How many CVNs it reported.
        cvns: usize,
    },
}

impl ReadError {
    /// Whether the module refused the service as not supported (NRC 0x11), which says the module
    /// doesn't have what was asked for, unlike a timeout or any other refusal.
    #[must_use]
    pub fn is_not_supported(&self) -> bool {
        matches!(
            self,
            Self::Reply(response::Error::Negative(refusal))
                if refusal.nrc == response::Nrc::ServiceNotSupported
        )
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReply => f.write_str("no reply"),
            Self::StillPending => crate::Error::StillPending.fmt(f),
            Self::Reply(e) => e.fmt(f),
            Self::Undecodable { error, reply } => write!(f, "{error}:{}", Spaced(reply)),
            Self::NeedsExtendedSession => f.write_str("not read: needs the extended session"),
            // A refusal says all there is to say; the bytes show why anything else failed.
            Self::SessionRefused {
                error: error @ response::Error::Negative(_),
                ..
            } => write!(f, "not read: extended session: {error}"),
            Self::SessionRefused { error, reply } => {
                write!(f, "not read: extended session: {error}:{}", Spaced(reply))
            }
            Self::CountMismatch { calids, cvns } => {
                write!(f, "{cvns} CVNs for {calids} calibration IDs")
            }
        }
    }
}

impl std::error::Error for ReadError {}

struct Spaced<'a>(&'a [u8]);

impl fmt::Display for Spaced<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str(" (empty)");
        }
        self.0.iter().try_for_each(|byte| write!(f, " {byte:02X}"))
    }
}

/// Why a fingerprint couldn't be taken at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FingerprintError {
    /// The policy refused a request. Every request is approved before anything is sent, so
    /// nothing reached the bus.
    Rejected(Rejection),
    /// The adapter failed. What was read before then is lost; the audit log has it.
    Transport(Error),
    /// A module can't be put in the extended diagnostic session, such as one whose reply ID
    /// the policy doesn't know ([`SessionError::UnknownReplyId`]). Checked before anything is
    /// sent.
    Session(SessionError),
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(rejection) => write!(f, "safety policy {rejection}"),
            Self::Transport(e) => e.fmt(f),
            Self::Session(e) => write!(f, "extended session: {e}"),
        }
    }
}

impl std::error::Error for FingerprintError {}

/// Reads a car's [`Fingerprint`]: mode 09 PIDs 04 and 06 from every emissions ECU, then each of
/// [`IDENTIFICATION_DIDS`] from each module, one DID per request so no DID lengths are needed.
///
/// Every request is approved by `policy` before the first is sent. A timeout or refusal only
/// loses that value; an adapter error stops the fingerprint.
///
/// Where eight ECUs' long replies to one broadcast would overflow the adapter
/// ([`Transport::broadcasts_can_overflow`], such as a plain ELM327), it first broadcasts mode 01
/// PID 00 to learn which ECUs answer, then reads PIDs 04 and 06 from each of them in turn, by its
/// own request ID, in ascending reply ID order. If nothing answers `01 00`, or the policy gives one
/// of those ECUs no request of its own on its ISO 15765-4 reply ID (a vehicle profile leaves out
/// its request ID, or gives it another reply ID), both are broadcast instead.
pub fn fingerprint<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    modules: &[UdsModule],
    timing: Timing,
) -> Result<Fingerprint, FingerprintError> {
    let approve = |target, payload: &[u8]| {
        policy
            .approve(Protocol::Uds, target, payload)
            .map_err(FingerprintError::Rejected)
    };
    let calid_request = LongRead::approve(policy, &obd::vehicle_info(0x04))?;
    let cvn_request = LongRead::approve(policy, &obd::vehicle_info(0x06))?;
    let ecu_list_request = approve_ecu_list(policy)?;
    let did_requests = modules
        .iter()
        .map(|module| {
            IDENTIFICATION_DIDS
                .iter()
                .map(|&did| Ok((did, approve(module.target(), &uds::read_did(did))?)))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;

    let asked = ecus_to_ask(transport, &ecu_list_request, timing)?;
    let calids = calid_request.read(transport, &asked, timing)?;
    let cvns = cvn_request.read(transport, &asked, timing)?;
    let mut sources: Vec<u32> = calids.iter().chain(&cvns).map(|r| r.source).collect();
    sources.sort_unstable();
    sources.dedup();
    let ecus = sources
        .into_iter()
        .map(|source| {
            // How many calibration IDs the reply's framing declares, even if one of them
            // isn't valid text, so the CVNs can still be checked against it.
            let declared = from(&calids, source, |payload| {
                Ok(obd::decode_calids(payload)?.count())
            });
            let calids: Result<Vec<Option<String>>, _> = from(&calids, source, |payload| {
                obd::decode_calids(payload)?
                    .map(|calid| calid.map(|calid| calid.map(str::to_owned)))
                    .collect()
            });
            let cvns = match from(&cvns, source, |payload| -> Result<Vec<Cvn>, _> {
                Ok(obd::decode_cvns(payload)?.collect())
            }) {
                Ok(cvns) => match declared {
                    Ok(declared) if declared != cvns.len() => Err(ReadError::CountMismatch {
                        calids: declared,
                        cvns: cvns.len(),
                    }),
                    _ => Ok(cvns),
                },
                Err(e) => Err(e),
            };
            Calibration {
                source,
                calids,
                cvns,
            }
        })
        .collect();

    let mut identified = Vec::with_capacity(modules.len());
    for (module, requests) in modules.iter().zip(did_requests) {
        let mut dids = Vec::with_capacity(requests.len());
        for (did, request) in requests {
            let value = ask(transport, &request, module.response_id, timing, |payload| {
                decode_did_value(payload, did)
            })?;
            dids.push((did, value));
        }
        identified.push(Identification {
            name: module.name.clone(),
            response_id: module.response_id,
            address: module.address,
            dids,
        });
    }
    Ok(Fingerprint {
        ecus,
        modules: identified,
    })
}

/// Reads the VIN (OBD-II mode 09 PID 02) from every ECU that has one, and returns each reply
/// undecoded, with the ECU's reply CAN ID.
///
/// Where eight ECUs' replies to one broadcast would overflow the adapter
/// ([`Transport::broadcasts_can_overflow`], such as a plain ELM327), this first broadcasts mode 01
/// PID 00 to learn which ECUs answer, then asks each of them in turn by its own request ID, in
/// ascending reply ID order. If nothing answers `01 00`, or the policy gives one of those ECUs no
/// request of its own on its ISO 15765-4 reply ID (a vehicle profile leaves out its request ID, or
/// gives it another reply ID), `09 02` is broadcast after the `01 00`. On any other transport it
/// sends the one `09 02` broadcast and nothing else. Every request is approved by `policy`
/// before the first is sent.
///
/// An ECU that doesn't answer in time is left out. Replies aren't decoded: decode each on its own
/// ([`obd::decode_vin`]), because an ECU with no VIN may answer a request of its own with a
/// negative reply where it would have stayed silent for the broadcast.
///
/// # Errors
///
/// The policy refused a request, or the adapter failed. Nothing is returned from what was read
/// before the failure; the audit log has it.
pub fn read_vin<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    timing: Timing,
) -> Result<Vec<Response>, FingerprintError> {
    let vin_request = LongRead::approve(policy, &obd::vehicle_info(0x02))?;
    let ecu_list_request = approve_ecu_list(policy)?;
    let asked = ecus_to_ask(transport, &ecu_list_request, timing)?;
    vin_request.read(transport, &asked, timing)
}

/// What [`check_vin`] found when it compared the car's VIN with a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VinCheck {
    /// The car's VIN is one the profile's `[vin]` table fits.
    Match {
        /// The VIN.
        vin: String,
    },
    /// The car's VIN is not one the profile fits.
    Mismatch {
        /// The VIN.
        vin: String,
    },
    /// No ECU gave a VIN: none answered, or each refused or sent something that isn't a VIN.
    NoVin,
    /// ECUs gave different VINs, so the car can't be said to be any one of them.
    Conflicting {
        /// The distinct VINs, in the order they arrived.
        vins: Vec<String>,
    },
    /// The profile has no `[vin]` table, so there is nothing to compare with. Nothing was sent.
    ProfileHasNoVin,
}

impl VinCheck {
    /// Whether a session may go on: the VIN matched, or the profile says nothing about VINs. An
    /// unknown VIN ([`VinCheck::NoVin`], [`VinCheck::Conflicting`]) doesn't pass, as a mismatch
    /// doesn't.
    #[must_use]
    pub fn passes(&self) -> bool {
        matches!(self, Self::Match { .. } | Self::ProfileHasNoVin)
    }
}

/// Reads the car's VIN ([`read_vin`]) and checks it against `profile`'s `[vin]` table
/// ([`Profile::matches_vin`]), so a session can stop before it reads a car the profile isn't for.
///
/// Each reply is decoded on its own ([`obd::decode_vin`]) and an ECU whose reply isn't a VIN
/// (a refusal, as an ECU with no VIN often sends, or a malformed reply) is left out, so one
/// doesn't hide another's VIN. The distinct VINs left decide: none is [`VinCheck::NoVin`], two or
/// more [`VinCheck::Conflicting`], one is compared with the profile. A profile with no `[vin]`
/// table gives [`VinCheck::ProfileHasNoVin`] and sends nothing. Every request is approved by
/// `policy` first, and `09 02` is a read.
///
/// # Errors
///
/// As [`read_vin`].
pub fn check_vin<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    timing: Timing,
    profile: &Profile,
) -> Result<VinCheck, FingerprintError> {
    if profile.vin.is_none() {
        return Ok(VinCheck::ProfileHasNoVin);
    }
    let replies = read_vin(transport, policy, timing)?;
    let mut vins: Vec<&str> = Vec::new();
    for reply in &replies {
        if let Ok(vin) = obd::decode_vin(&reply.payload)
            && !vins.contains(&vin)
        {
            vins.push(vin);
        }
    }
    Ok(match vins.as_slice() {
        [] => VinCheck::NoVin,
        [text] => match vin::decode(text) {
            Ok(parsed) if profile.matches_vin(&parsed) => VinCheck::Match {
                vin: (*text).to_owned(),
            },
            Ok(_) => VinCheck::Mismatch {
                vin: (*text).to_owned(),
            },
            Err(_) => VinCheck::NoVin,
        },
        _ => VinCheck::Conflicting {
            vins: vins.into_iter().map(str::to_owned).collect(),
        },
    })
}

pub(crate) fn approve_ecu_list(policy: &Policy) -> Result<Approved, FingerprintError> {
    policy
        .approve(
            Protocol::Uds,
            Target::ObdFunctional,
            &obd::current_data(0x00),
        )
        .map_err(FingerprintError::Rejected)
}

// The reply IDs of the ECUs to ask one at a time: those that answer `01 00` where a broadcast of a
// long request can overflow the transport, and none elsewhere, where nothing extra is sent.
pub(crate) fn ecus_to_ask<T: Transport + ?Sized>(
    transport: &mut T,
    ecu_list_request: &Approved,
    timing: Timing,
) -> Result<Vec<u32>, FingerprintError> {
    if !transport.broadcasts_can_overflow() {
        return Ok(Vec::new());
    }
    // The supported-PID bitmap every ECU answers says which ECUs there are.
    Ok(broadcast(transport, ecu_list_request, timing)?
        .iter()
        .map(|r| r.source)
        .collect())
}

pub(crate) fn decode_did_value(payload: &[u8], did: u16) -> Result<DidValue, response::Error> {
    uds::decode_did(payload, did).map(DidValue::from_data)
}

// One module's decoded answer to `request`, or NoReply. Only an adapter failure is an error.
pub(crate) fn ask<T: Transport + ?Sized, V>(
    transport: &mut T,
    request: &Approved,
    response_id: u32,
    timing: Timing,
    decode: impl FnOnce(&[u8]) -> Result<V, response::Error>,
) -> Result<Result<V, ReadError>, FingerprintError> {
    match exchange(transport, request, Expect::Module(response_id), timing) {
        Ok(replies) => Ok(replies.first().map_or(Err(ReadError::NoReply), |reply| {
            decoded(&reply.payload, decode)
        })),
        Err(Error::Timeout) => Ok(Err(ReadError::NoReply)),
        Err(Error::StillPending) => Ok(Err(ReadError::StillPending)),
        Err(e) => Err(FingerprintError::Transport(e)),
    }
}

pub(crate) fn broadcast<T: Transport + ?Sized>(
    transport: &mut T,
    request: &Approved,
    timing: Timing,
) -> Result<Vec<Response>, FingerprintError> {
    exchange(transport, request, Expect::ObdEcus, timing).map_err(FingerprintError::Transport)
}

const FIRST_OBD_REQUEST: u32 = 0x7E0;
const FIRST_OBD_RESPONSE: u32 = 0x7E8;
const OBD_ECUS: usize = 8;

// An OBD-II request whose replies can be long, approved as the broadcast and as a request to each
// emissions ECU alone. Where the transport can't take eight ECUs' long replies at once
// (`Transport::broadcasts_can_overflow`) it is asked of each ECU in turn.
#[derive(Debug)]
pub(crate) struct LongRead {
    broadcast: Approved,
    // By request ID, 0x7E0 first. `None` where the policy refuses that ECU's ID, or says it
    // answers on an ID other than its ISO 15765-4 reply ID.
    physical: [Option<Approved>; OBD_ECUS],
}

impl LongRead {
    // Approves `payload` for the broadcast and for each emissions ECU, so everything `read` might
    // send is approved before the first request goes out.
    pub(crate) fn approve(policy: &Policy, payload: &[u8]) -> Result<Self, FingerprintError> {
        let broadcast = policy
            .approve(Protocol::Uds, Target::ObdFunctional, payload)
            .map_err(FingerprintError::Rejected)?;
        let mut physical = [const { None }; OBD_ECUS];
        for (slot, id) in physical.iter_mut().zip(FIRST_OBD_REQUEST..) {
            match policy.approve(Protocol::Uds, Target::Physical(id), payload) {
                Ok(request) if request.reply_id() == Some(id + 8) => *slot = Some(request),
                // The ECU would answer on an ID this read doesn't wait for.
                Ok(_) | Err(Rejection::WrongTarget) => {}
                Err(rejection) => return Err(FingerprintError::Rejected(rejection)),
            }
        }
        Ok(Self {
            broadcast,
            physical,
        })
    }

    // The request as a broadcast, which is what `read` sends unless the transport can overflow.
    pub(crate) fn broadcast_request(&self) -> &Approved {
        &self.broadcast
    }

    // The request's replies. `ecus` are the reply IDs of the ECUs known to answer.
    //
    // It is broadcast unless the transport can overflow on that, `ecus` isn't empty, and each ECU
    // in it has an approved request of its own on its ISO 15765-4 reply ID. Then each is asked in
    // turn, in ascending reply ID order, and one that doesn't answer in time is left out, as in a
    // broadcast.
    pub(crate) fn read<T: Transport + ?Sized>(
        &self,
        transport: &mut T,
        ecus: &[u32],
        timing: Timing,
    ) -> Result<Vec<Response>, FingerprintError> {
        let ecus: BTreeSet<u32> = ecus.iter().copied().collect();
        let requests: Option<Vec<(u32, &Approved)>> = ecus
            .iter()
            .map(|&source| {
                let index = usize::try_from(source.checked_sub(FIRST_OBD_RESPONSE)?).ok()?;
                Some((source, self.physical.get(index)?.as_ref()?))
            })
            .collect();
        let requests =
            requests.filter(|requests| !requests.is_empty() && transport.broadcasts_can_overflow());
        let Some(requests) = requests else {
            return broadcast(transport, &self.broadcast, timing);
        };
        let mut replies = Vec::new();
        for (source, request) in requests {
            match exchange(transport, request, Expect::Module(source), timing) {
                Ok(mut reply) => replies.append(&mut reply),
                Err(Error::Timeout | Error::StillPending) => {}
                Err(e) => return Err(FingerprintError::Transport(e)),
            }
        }
        Ok(replies)
    }
}

pub(crate) fn from<V>(
    replies: &[Response],
    source: u32,
    decode: impl FnOnce(&[u8]) -> Result<V, response::Error>,
) -> Result<V, ReadError> {
    let reply = replies
        .iter()
        .find(|r| r.source == source)
        .ok_or(ReadError::NoReply)?;
    decoded(&reply.payload, decode)
}

pub(crate) fn decoded<V>(
    reply: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<V, response::Error>,
) -> Result<V, ReadError> {
    decode(reply).map_err(|error| match error {
        response::Error::Negative(_) => ReadError::Reply(error),
        error => ReadError::Undecodable {
            error,
            reply: reply.to_vec(),
        },
    })
}
