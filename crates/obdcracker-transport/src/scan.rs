//! A read-only scan: what the default diagnostic session lets a tester read from a car's
//! emissions ECUs over OBD-II, and from each module over UDS.

use std::collections::{BTreeMap, BTreeSet};

use obdcracker_core::obd::{
    self, Dtc, FreezeFrameValue, MonitorStatus, SupportedPids, Unit, Value,
};
use obdcracker_core::response::{self, Error as ReplyError};
use obdcracker_core::uds::{self, DiagnosticSession, DtcCount, DtcRecord, did};
use obdcracker_safety::{Approved, Policy, Protocol, SupplyVoltage, Target};

use crate::dtc::{DtcReading, read_dtc_detail};
use crate::fingerprint::{
    DidValue, FingerprintError, LongRead, ReadError, UdsModule, ask, broadcast, decode_did_value,
    decoded, from,
};
use crate::{Error, ExtendedSession, Response, S3, SessionError, Timing, Transport};

/// The identification DIDs (ISO 14229-1 annex C) read from every module, in this order:
/// F187, F188, F189, F18A, F18B, F18C, F190 (VIN), F191, F192, F193, F194, F195, F197, F19E.
pub const SCAN_DIDS: [u16; 14] = [
    did::SPARE_PART_NUMBER,
    did::SOFTWARE_NUMBER,
    did::SOFTWARE_VERSION,
    0xF18A,
    0xF18B,
    0xF18C,
    did::VIN,
    did::HARDWARE_NUMBER,
    0xF192,
    0xF193,
    0xF194,
    0xF195,
    did::SYSTEM_NAME,
    did::ODX_FILE,
];

/// The DTC status bits scan asks for (ISO 14229-1 D.2), without the "not tested" bits.
/// See [`docs/scanning.md#dtcs`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/scanning.md#dtcs).
pub const FAULT_MASK: u8 = 0xAF;

// The record `ScanOptions::dtc_detail` asks for: every one the module stored.
const DETAIL_RECORD: u8 = 0xFF;

/// Why a scan couldn't be taken at all.
pub type ScanError = FingerprintError;

/// A module to scan, and the DIDs its vehicle profile adds to [`SCAN_DIDS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanModule {
    /// Where it sits on the bus.
    pub module: UdsModule,
    /// More DIDs to read after [`SCAN_DIDS`], or how to show one of them that has no fixed
    /// format, such as F18B. Each DID is read once, in its first entry's format. A DID
    /// ISO 14229-1 makes text ([`did::is_text`]) stays text, and F190 must be a VIN or
    /// [`DidValue::NotSet`].
    pub extra_dids: Vec<ExtraDid>,
}

/// A DID a vehicle profile adds, and how to show its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraDid {
    /// The 2-byte identifier.
    pub id: u16,
    /// How to show its value.
    pub format: DidFormat,
    /// Its value's length in bytes, if the module always sends this many. DIDs with a length
    /// are read up to three to a request, two for a module with an extended address
    /// ([`docs/scanning.md#did-batching`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/scanning.md#did-batching)).
    pub length: Option<u16>,
    /// The diagnostic session the module reads it in. One that needs the extended session is
    /// read only when [`ScanOptions::extended`] asks for it.
    pub session: DiagnosticSession,
}

/// What [`scan_with`] does beyond [`scan`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScanOptions {
    /// Read the DIDs that need the extended session ([`ExtraDid::session`]), with these S3
    /// timings ([`ExtendedSession`]). `None`, the default, changes no module's session, and
    /// those DIDs are [`ReadError::NeedsExtendedSession`].
    pub extended: Option<S3>,
    /// Read the snapshot and extended data records of each DTC a module lists
    /// ([`ModuleScan::dtc_details`]), with [`read_dtc_detail`]. `false`, the default, sends no
    /// request for them.
    pub dtc_detail: bool,
}

/// How to show a DID's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DidFormat {
    /// Text, or the bytes if they aren't printable.
    Text,
    /// Always the bytes, even when they happen to be printable, such as a coding value.
    Hex,
}

impl DidFormat {
    /// How scan shows DID `id`: text if ISO 14229-1 makes it text ([`did::is_text`]), else the
    /// format its profile entry gives, else text for the other [`SCAN_DIDS`] and bytes for a DID
    /// that is in neither.
    #[must_use]
    pub fn of(id: u16, profile: Option<Self>) -> Self {
        if did::is_text(id) {
            return Self::Text;
        }
        profile.unwrap_or(if SCAN_DIDS.contains(&id) {
            Self::Text
        } else {
            Self::Hex
        })
    }
}

impl DidValue {
    /// A DID's data shown as `format` says, like a scan: [`DidFormat::Hex`] is always
    /// [`Bytes`](Self::Bytes). [`DidFormat::Text`] is [`from_data`](Self::from_data), except for
    /// the VIN (F190), which is [`NotSet`](Self::NotSet) for a placeholder and
    /// [`Bytes`](Self::Bytes) unless it is a VIN ([`obd::check_vin`]).
    #[must_use]
    pub fn from_data_as(id: u16, format: DidFormat, data: &[u8]) -> Self {
        match format {
            DidFormat::Hex => Self::Bytes(data.to_vec()),
            DidFormat::Text if id == did::VIN => {
                if obd::is_vin_placeholder(data) {
                    Self::NotSet
                } else {
                    obd::check_vin(data).map_or_else(
                        |_| Self::Bytes(data.to_vec()),
                        |vin| Self::Text(vin.to_owned()),
                    )
                }
            }
            DidFormat::Text => Self::from_data(data),
        }
    }
}

/// Everything a scan read.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    /// Every ECU that answered an OBD-II request, by reply CAN ID.
    pub ecus: Vec<ObdEcu>,
    /// The modules asked for, in the order given.
    pub modules: Vec<ModuleScan>,
}

impl Scan {
    /// Whether anything answered at all, a refusal included. False means the car (or the
    /// adapter's link to it) was silent.
    #[must_use]
    pub fn anything_answered(&self) -> bool {
        !self.ecus.is_empty() || self.modules.iter().any(|m| m.answered)
    }
}

/// A mode 01 PID and its value.
pub type PidReading = (u8, Result<PidValue, ReadError>);

/// One emissions ECU's OBD-II data.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq)]
pub struct ObdEcu {
    /// The CAN ID the ECU answered on.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::can_id"))]
    pub source: u32,
    /// Each mode 01 PID the ECU says it supports, other than the bitmap PIDs (00, 20, …), and
    /// its value. An error if its first bitmap (PID 00) was missing or couldn't be decoded. A
    /// later bitmap that's missing or garbled ends its list there ([`ObdEcu::pids_cut_short`]).
    #[cfg_attr(feature = "serde", serde(with = "crate::json::pid_readings"))]
    pub pids: Result<Vec<PidReading>, ReadError>,
    /// Where its PID list was cut short, if it was: the later bitmap PID (20, 40, …) it said it
    /// supports but that was missing or couldn't be decoded, and why. No PID from that page on
    /// was read.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::pid_failure"))]
    pub pids_cut_short: Option<(u8, ReadError)>,
    /// The mode 09 PIDs it supports (mode 09 PID 00).
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome_pids"))]
    pub supported_info: Result<Vec<u8>, ReadError>,
    /// Its name (mode 09 PID 0A), as `acronym-name`, such as `ECM-EngineControl`.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome"))]
    pub ecu_name: Result<String, ReadError>,
    /// Its stored emissions DTCs (mode 03).
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome"))]
    pub stored_dtcs: Result<Vec<Dtc>, ReadError>,
    /// Its MIL, DTC count and readiness monitors, from the mode 01 PID 01 reply that
    /// [`ObdEcu::pids`] also holds as raw bytes. `None` if the ECU doesn't support PID 01, or the
    /// document this was read from predates it.
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "crate::json::option_outcome")
    )]
    pub monitor_status: Option<Result<MonitorStatus, ReadError>>,
    /// Its pending emissions DTCs (mode 07). A refusal as not supported shows in
    /// [`ReadError::is_not_supported`]. `None` only in a document that predates the read.
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "crate::json::option_outcome")
    )]
    pub pending_dtcs: Option<Result<Vec<Dtc>, ReadError>>,
    /// Its permanent emissions DTCs (mode 0A), read as [`ObdEcu::pending_dtcs`] is.
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "crate::json::option_outcome")
    )]
    pub permanent_dtcs: Option<Result<Vec<Dtc>, ReadError>>,
    /// Its freeze frame 0 (mode 02). `None` only in a document that predates the read.
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "crate::json::option_outcome")
    )]
    pub freeze_frame: Option<Result<FreezeFrame, ReadError>>,
    /// The mode 06 monitor IDs it supports, other than the bitmap IDs (00, 20, …). The test
    /// results behind them aren't read. A later bitmap that's missing or garbled ends the list
    /// there ([`ObdEcu::monitor_ids_cut_short`]). `None` only in a document that predates the
    /// read.
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "crate::json::option_outcome_pids")
    )]
    pub monitor_ids: Option<Result<Vec<u8>, ReadError>>,
    /// Where its monitor ID list was cut short, if it was: the later bitmap ID (20, 40, …) it
    /// said it supports but that was missing or couldn't be decoded, and why.
    #[cfg_attr(feature = "serde", serde(default, with = "crate::json::mid_failure"))]
    pub monitor_ids_cut_short: Option<(u8, ReadError)>,
}

/// One ECU's freeze frame 0: the data it stored when the DTC that caused it was set.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq)]
pub struct FreezeFrame {
    /// The DTC that stored the frame (mode 02 PID 02), or `None` if it says P0000, which means
    /// the ECU has no frame. Nothing else is read then.
    pub cause: Option<Dtc>,
    /// Each PID the frame holds other than the bitmap PIDs (00, 20, …) and the cause (02), and its
    /// value. An error if the first bitmap (PID 00) was missing or couldn't be decoded.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::pid_readings"))]
    pub pids: Result<Vec<PidReading>, ReadError>,
    /// Where its PID list was cut short, as [`ObdEcu::pids_cut_short`] says for mode 01.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::pid_failure"))]
    pub pids_cut_short: Option<(u8, ReadError)>,
}

/// A mode 01 PID's value.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq)]
pub enum PidValue {
    /// A physical quantity.
    Quantity {
        /// The value, scaled per SAE J1979.
        #[cfg_attr(feature = "serde", serde(with = "crate::json::finite"))]
        value: f32,
        /// Its unit.
        unit: Unit,
    },
    /// A PID that isn't decoded yet: its data bytes, as received.
    Raw(#[cfg_attr(feature = "serde", serde(with = "crate::json::bytes"))] Vec<u8>),
}

/// One module's identification and DTCs.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleScan {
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
    /// Each of [`SCAN_DIDS`], then each of [`ScanModule::extra_dids`], and its value. Batching
    /// and re-reads: [`docs/scanning.md#did-batching`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/scanning.md#did-batching).
    #[cfg_attr(feature = "serde", serde(with = "crate::json::did_outcomes"))]
    pub dids: Vec<(u16, Result<DidValue, ReadError>)>,
    /// How it encodes DTCs, and how many have a [`FAULT_MASK`] bit set (`ReadDTCInformation`
    /// 0x01).
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome"))]
    pub dtc_count: Result<DtcCount, ReadError>,
    /// Its DTCs with a [`FAULT_MASK`] bit set, and their status (`ReadDTCInformation` 0x02).
    /// Only bits the module says it supports count.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome"))]
    pub dtcs: Result<Vec<DtcRecord>, ReadError>,
    /// With [`ScanOptions::dtc_detail`] and a list in `dtcs`: what was read for each DTC in it,
    /// in its order, each DTC once. Fewer than the list holds if the module said it was busy or
    /// a read went unanswered ([`DtcDetail::busy`](crate::dtc::DtcDetail::busy), [`out_of_step`](crate::dtc::DtcDetail::out_of_step)): the last entry
    /// is the one that stopped it, and the DTCs after it weren't asked. `None` otherwise.
    /// See [`docs/scanning.md#dtc-detail`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/scanning.md#dtc-detail).
    #[cfg_attr(feature = "serde", serde(default))]
    pub dtc_details: Option<Vec<DtcReading>>,
    /// Whether the module answered anything at all, a refusal included. It can be true when
    /// every value above is [`ReadError::NoReply`] ([`docs/scanning.md#did-batching`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/scanning.md#did-batching)).
    pub answered: bool,
}

/// Scans a car, reading only: OBD-II from every emissions ECU (the supported PID bitmaps, then
/// each supported mode 01 PID; mode 09 PIDs 00 and 0A; mode 03), then each module's DIDs and
/// DTCs over UDS. It never changes a module's diagnostic session, so DIDs that need the extended
/// session are [`ReadError::NeedsExtendedSession`]; [`scan_with`] can read them.
///
/// Every request it could send is approved by `policy` before the first is sent. A timeout or
/// refusal only loses that value; an adapter error stops the scan.
///
/// Where eight ECUs' long replies to one broadcast would overflow the adapter
/// ([`Transport::broadcasts_can_overflow`], such as a plain ELM327), mode 09 PID 0A and mode 03
/// are read from each ECU that has answered so far in turn, by its own request ID, in ascending
/// reply ID order. If no ECU has answered, or the policy gives one of them no request of its own
/// on its ISO 15765-4 reply ID (a vehicle profile leaves out its request ID, or gives it another
/// reply ID), that read is the broadcast.
pub fn scan<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    modules: &[ScanModule],
    timing: Timing,
) -> Result<Scan, ScanError> {
    scan_with(transport, policy, modules, timing, &ScanOptions::default())
}

/// [`scan`], with `options`.
///
/// With [`ScanOptions::extended`], each module with DIDs that need the extended session is put
/// in it (`10 03`) after its other reads and returned to the default session (`10 01`). Those
/// requests are approved before anything is sent too, and the policy must know each such
/// module's reply ID, or [`FingerprintError::Session`] is returned. A module that refuses the
/// session or doesn't answer loses only those DIDs. See [`docs/scanning.md#when-a-session-fails`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/scanning.md#when-a-session-fails).
///
/// With [`ScanOptions::dtc_detail`], each module's last reads are the detail of the DTCs it
/// listed. Those requests are approved by `policy` again as they're read, and a pair is approved
/// up front for each module, so a policy that refuses them fails the scan before anything is sent.
pub fn scan_with<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    modules: &[ScanModule],
    timing: Timing,
    options: &ScanOptions,
) -> Result<Scan, ScanError> {
    let obd_requests = ObdRequests::approve(policy)?;
    let module_requests = modules
        .iter()
        .map(|scanned| module_requests(policy, scanned, options))
        .collect::<Result<Vec<ModuleRequests>, ScanError>>()?;
    let ecus = obd_requests.scan(transport, timing)?;

    let mut scanned = Vec::with_capacity(modules.len());
    for (scanned_module, requests) in modules.iter().zip(module_requests) {
        scanned.push(scan_module(
            transport,
            policy,
            &scanned_module.module,
            &requests,
            timing,
            options,
        )?);
    }
    Ok(Scan {
        ecus,
        modules: scanned,
    })
}

// Everything the OBD-II part of a scan could send, approved before the first request is.
struct ObdRequests {
    // Which PIDs are asked for depends on the bitmaps, so all are approved up front; so are mode
    // 02's, whose PIDs depend on the frame's bitmaps too.
    pids: Vec<Approved>,
    info: Approved,
    names: LongRead,
    dtcs: LongRead,
    pending: LongRead,
    permanent: LongRead,
    frame: Vec<Approved>,
    monitor_ids: Vec<Approved>,
}

impl ObdRequests {
    fn approve(policy: &Policy) -> Result<Self, ScanError> {
        let approve = |payload: &[u8]| {
            policy
                .approve(Protocol::Uds, Target::ObdFunctional, payload)
                .map_err(FingerprintError::Rejected)
        };
        Ok(Self {
            pids: (0..=u8::MAX)
                .map(|pid| approve(&obd::current_data(pid)))
                .collect::<Result<_, _>>()?,
            info: approve(&obd::vehicle_info(0x00))?,
            names: LongRead::approve(policy, &obd::vehicle_info(0x0A))?,
            dtcs: LongRead::approve(policy, &obd::stored_dtcs())?,
            pending: LongRead::approve(policy, &obd::pending_dtcs())?,
            permanent: LongRead::approve(policy, &obd::permanent_dtcs())?,
            frame: (0..=u8::MAX)
                .map(|pid| approve(&obd::freeze_frame(pid, FRAME)))
                .collect::<Result<_, _>>()?,
            monitor_ids: (0..=u8::MAX)
                .step_by(0x20)
                .map(|mid| approve(&obd::monitor_results(mid)))
                .collect::<Result<_, _>>()?,
        })
    }

    // Each ECU that answered anything, in the order docs/scanning.md gives: the mode 01 bitmaps and
    // PIDs, mode 09, then modes 03, 07 and 0A, the freeze frame and the mode 06 bitmaps. A read
    // that fails loses only its own value.
    fn scan<T: Transport + ?Sized>(
        &self,
        transport: &mut T,
        timing: Timing,
    ) -> Result<Vec<ObdEcu>, ScanError> {
        let supported = supported_pids(
            transport,
            |pid| &self.pids[usize::from(pid)],
            None,
            decode_bitmap,
            timing,
        )?;
        let mut statuses = BTreeMap::new();
        let mut values = pid_values(
            transport,
            &self.pids,
            &supported,
            timing,
            decode_pid_value,
            |pid, source, replies| {
                if pid == MONITOR_STATUS_PID {
                    statuses.insert(source, from(replies, source, obd::decode_monitor_status));
                }
            },
        )?;

        let info = broadcast(transport, &self.info, timing)?;
        // Where each ECU is asked in turn (`LongRead`), these are the ones that answered so far.
        let known: Vec<u32> = supported
            .keys()
            .copied()
            .chain(info.iter().map(|r| r.source))
            .collect();
        let names = self.names.read(transport, &known, timing)?;
        let dtcs = self.dtcs.read(transport, &known, timing)?;
        let known: Vec<u32> = known
            .into_iter()
            .chain(names.iter().chain(&dtcs).map(|r| r.source))
            .collect();
        let pending = self.pending.read(transport, &known, timing)?;
        let permanent = self.permanent.read(transport, &known, timing)?;
        let sources: BTreeSet<u32> = known
            .into_iter()
            .chain(pending.iter().chain(&permanent).map(|r| r.source))
            .collect();
        let mut frames = freeze_frames(transport, &self.frame, &sources, timing)?;
        let monitor_ids = supported_pids(
            transport,
            |mid| &self.monitor_ids[usize::from(mid / 0x20)],
            Some(&sources),
            obd::decode_supported_monitor_ids,
            timing,
        )?;
        Ok(sources
            .into_iter()
            .map(|source| {
                let (pids, pids_cut_short) = supported
                    .get(&source)
                    .cloned()
                    .unwrap_or((Err(ReadError::NoReply), None));
                let (monitor_ids, monitor_ids_cut_short) = monitor_ids
                    .get(&source)
                    .cloned()
                    .unwrap_or((Err(ReadError::NoReply), None));
                ObdEcu {
                    source,
                    pids: pids.map(|_| values.remove(&source).unwrap_or_default()),
                    pids_cut_short,
                    supported_info: from(&info, source, |payload| {
                        Ok(obd::decode_supported_info(payload)?.iter().collect())
                    }),
                    ecu_name: from(&names, source, |payload| {
                        let name = obd::decode_ecu_name(payload)?;
                        Ok(format!("{}-{}", name.acronym, name.name))
                    }),
                    stored_dtcs: from(&dtcs, source, |payload| {
                        Ok(obd::decode_stored_dtcs(payload)?.collect())
                    }),
                    monitor_status: statuses.remove(&source),
                    pending_dtcs: Some(from(&pending, source, |payload| {
                        Ok(obd::decode_pending_dtcs(payload)?.collect())
                    })),
                    permanent_dtcs: Some(from(&permanent, source, |payload| {
                        Ok(obd::decode_permanent_dtcs(payload)?.collect())
                    })),
                    freeze_frame: Some(frames.remove(&source).unwrap_or(Err(ReadError::NoReply))),
                    monitor_ids: Some(monitor_ids),
                    monitor_ids_cut_short,
                }
            })
            .collect())
    }
}

fn module_requests(
    policy: &Policy,
    scanned: &ScanModule,
    options: &ScanOptions,
) -> Result<ModuleRequests, ScanError> {
    let approve = |target, payload: &[u8]| {
        policy
            .approve(Protocol::Uds, target, payload)
            .map_err(FingerprintError::Rejected)
    };
    let target = scanned.module.target();
    let most = if scanned.module.address.is_some() {
        EXTENDED_BATCH
    } else {
        BATCH
    };
    let did_requests = |dids: Vec<ExtraDid>| {
        let batches = batches_of(&dids, most)
            .into_iter()
            .map(|batch| {
                let mut payload = vec![uds::READ_DATA_BY_IDENTIFIER];
                for &index in &batch {
                    payload.extend(dids[index].id.to_be_bytes());
                }
                Ok((batch, approve(target, &payload)?))
            })
            .collect::<Result<Vec<_>, ScanError>>()?;
        let dids = dids
            .into_iter()
            .map(|extra| Ok((extra, approve(target, &uds::read_did(extra.id))?)))
            .collect::<Result<Vec<_>, ScanError>>()?;
        Ok::<_, ScanError>(DidRequests { dids, batches })
    };
    let dids = dids_of(scanned);
    let order = dids.iter().map(|did| did.id).collect();
    let (extended, default): (Vec<_>, Vec<_>) = dids
        .into_iter()
        .partition(|did| did.session == DiagnosticSession::Extended);
    let extended = did_requests(extended)?;
    if options.extended.is_some() && !extended.dids.is_empty() {
        // What `ExtendedSession` sends, approved now so nothing is sent if it can't be.
        let enter = approve(target, &uds::session_control(DiagnosticSession::Extended))?;
        approve(target, &uds::tester_present())?;
        approve(target, &uds::session_control(DiagnosticSession::Default))?;
        if enter.reply_id().is_none() {
            return Err(FingerprintError::Session(SessionError::UnknownReplyId));
        }
    }
    if options.dtc_detail {
        // The DTCs aren't known yet, and what the policy approves doesn't depend on them: this
        // refuses before anything is sent where a module's detail reads would be refused.
        // `read_dtc_detail` approves each pair itself.
        let probe = uds::UdsDtc::new(1);
        approve(target, &uds::dtc_snapshots(probe, DETAIL_RECORD))?;
        approve(target, &uds::dtc_extended_data(probe, DETAIL_RECORD))?;
    }
    Ok(ModuleRequests {
        order,
        default: did_requests(default)?,
        extended,
        count: approve(target, &uds::dtc_count_by_status_mask(FAULT_MASK))?,
        dtcs: approve(target, &uds::dtcs_by_status_mask(FAULT_MASK))?,
    })
}

// `order` is the order the module's DID values are given in.
struct ModuleRequests {
    order: Vec<u16>,
    default: DidRequests,
    extended: DidRequests,
    count: Approved,
    dtcs: Approved,
}

// A read for each DID, and the multi-DID reads (by the indexes of the DIDs they read).
struct DidRequests {
    dids: Vec<(ExtraDid, Approved)>,
    batches: Vec<(Vec<usize>, Approved)>,
}

// Sends one read: straight to the transport, or through an extended session.
pub(crate) trait Ask {
    fn ask<V>(
        &mut self,
        request: &Approved,
        decode: impl FnOnce(&[u8]) -> Result<V, ReplyError>,
    ) -> Result<Result<V, ReadError>, ScanError> {
        self.ask_sent(request, decode).map(|(_, value)| value)
    }

    // `ask`, also saying whether `request` was sent: a session's keepalive can fail before it.
    fn ask_sent<V>(
        &mut self,
        request: &Approved,
        decode: impl FnOnce(&[u8]) -> Result<V, ReplyError>,
    ) -> Result<(bool, Result<V, ReadError>), ScanError>;

    // The supply voltage, through the transport the reads go to.
    fn supply_voltage(&mut self) -> Result<SupplyVoltage, Error>;
}

pub(crate) struct Direct<'a, T: ?Sized> {
    pub(crate) transport: &'a mut T,
    pub(crate) response_id: u32,
    pub(crate) timing: Timing,
}

impl<T: Transport + ?Sized> Ask for Direct<'_, T> {
    fn ask_sent<V>(
        &mut self,
        request: &Approved,
        decode: impl FnOnce(&[u8]) -> Result<V, ReplyError>,
    ) -> Result<(bool, Result<V, ReadError>), ScanError> {
        // Nothing comes before the request, and failing to send it is an adapter failure.
        ask(
            self.transport,
            request,
            self.response_id,
            self.timing,
            decode,
        )
        .map(|value| (true, value))
    }

    fn supply_voltage(&mut self) -> Result<SupplyVoltage, Error> {
        self.transport.supply_voltage()
    }
}

impl<T: Transport + ?Sized> Ask for ExtendedSession<'_, T> {
    fn ask_sent<V>(
        &mut self,
        request: &Approved,
        decode: impl FnOnce(&[u8]) -> Result<V, ReplyError>,
    ) -> Result<(bool, Result<V, ReadError>), ScanError> {
        if let Err(e) = self.keep_alive().and_then(|()| self.prepare(request)) {
            return session_error(e).map(|e| (false, Err(e)));
        }
        match self.exchange_prepared(request) {
            Ok(reply) => Ok((true, decoded(&reply.payload, decode))),
            Err(e) => session_error(e).map(|e| (true, Err(e))),
        }
    }

    fn supply_voltage(&mut self) -> Result<SupplyVoltage, Error> {
        ExtendedSession::supply_voltage(self)
    }
}

// What a session failure means for the values it was for: a lost answer or refusal loses only
// those, an adapter failure stops the scan. See docs/scanning.md#when-a-session-fails.
pub(crate) fn session_error(e: SessionError) -> Result<ReadError, ScanError> {
    match e {
        SessionError::Transport(Error::Timeout) => Ok(ReadError::NoReply),
        SessionError::Transport(Error::StillPending) => Ok(ReadError::StillPending),
        SessionError::Transport(e) => Err(FingerprintError::Transport(e)),
        // As far as the values go the session wasn't entered; the module leaves by itself after S3.
        SessionError::Unconfirmed { entry, .. } => session_error(*entry),
        SessionError::Retried(retry) => session_error(*retry),
        // A refusal of `10 03` or `3E 00`, or a positive answer with unusable timing.
        SessionError::Refused(reply) => {
            let sid = match *reply.as_slice() {
                // A refusal: `7F <service ID> <code>`.
                [0x7F, sid, ..] => sid,
                // A positive answer's service ID is the request's plus 0x40.
                [sid, ..] => sid.wrapping_sub(0x40),
                [] => uds::DIAGNOSTIC_SESSION_CONTROL,
            };
            Ok(ReadError::SessionRefused {
                error: response::positive(sid, &reply)
                    .err()
                    .unwrap_or(ReplyError::Malformed),
                reply,
            })
        }
        e => Err(FingerprintError::Session(e)),
    }
}

// Three DIDs (7 bytes) fit one CAN frame, which every adapter driver can send.
const BATCH: usize = 3;
// An extended address takes a byte of the frame, and the ELM327 driver sends such a module one
// frame only (6 bytes: `elm`), so two (5 bytes).
const EXTENDED_BATCH: usize = 2;
const READ_DIDS_REPLY: u8 = uds::READ_DATA_BY_IDENTIFIER + 0x40;

// The most a short ISO-TP first frame declares.
const MAX_REPLY: usize = 4095;

// Groups the DIDs with a length, in order, up to `most` a request and as many as one reply can
// carry. A DID left alone, or with length 0, is read on its own.
fn batches_of(dids: &[ExtraDid], most: usize) -> Vec<Vec<usize>> {
    let mut batches = Vec::new();
    let mut batch: Vec<usize> = Vec::new();
    let mut reply = 1;
    for (index, did) in dids.iter().enumerate() {
        let Some(length) = did.length.filter(|&length| length > 0) else {
            continue;
        };
        let size = 2 + usize::from(length);
        if batch.len() == most || reply + size > MAX_REPLY {
            batches.push(std::mem::take(&mut batch));
            reply = 1;
        }
        batch.push(index);
        reply += size;
    }
    batches.push(batch);
    batches.retain(|batch| batch.len() > 1);
    batches
}

// Splits a multi-DID reply by the lengths asked for. A module may leave DIDs out (ISO 14229-1),
// but those it sends must come in order, each at its length, with nothing left over.
fn split_batch(payload: &[u8], layout: &[(u16, usize)]) -> Result<Vec<(u16, Vec<u8>)>, ReplyError> {
    let mut rest = response::positive(uds::READ_DATA_BY_IDENTIFIER, payload)?;
    let mut layout = layout.iter();
    let mut values = Vec::new();
    while let [high, low, after @ ..] = rest {
        let id = u16::from_be_bytes([*high, *low]);
        let &(_, length) = layout
            .find(|(want, _)| *want == id)
            .ok_or(ReplyError::Malformed)?;
        let (data, next) = after.split_at_checked(length).ok_or(ReplyError::TooShort)?;
        values.push((id, data.to_vec()));
        rest = next;
    }
    if values.is_empty() || !rest.is_empty() {
        return Err(ReplyError::Malformed);
    }
    Ok(values)
}

// One ECU's supported PIDs so far, the bitmap that comes next, and where its chain broke.
struct Chain {
    pids: Result<Vec<u8>, ReadError>,
    next: Option<u8>,
    cut_short: Option<(u8, ReadError)>,
}

pub(crate) type Supported = (Result<Vec<u8>, ReadError>, Option<(u8, ReadError)>);

// Each ECU that answered the first bitmap and the PIDs it supports, per
// docs/scanning.md#module-discovery. PID E0 is the last bitmap. `request` gives the request for
// the bitmap at a base, and `decode` reads its reply. With `ecus`, only those ECUs' answers count,
// and nothing is sent if there are none.
pub(crate) fn supported_pids<'a, T: Transport + ?Sized>(
    transport: &mut T,
    request: impl Fn(u8) -> &'a Approved,
    ecus: Option<&BTreeSet<u32>>,
    decode: impl Fn(&[u8], u8) -> Result<SupportedPids, ReplyError>,
    timing: Timing,
) -> Result<BTreeMap<u32, Supported>, ScanError> {
    let mut chains: BTreeMap<u32, Chain> = BTreeMap::new();
    if ecus.is_some_and(BTreeSet::is_empty) {
        return Ok(BTreeMap::new());
    }
    let mut base = 0u8;
    loop {
        let replies = broadcast(transport, request(base), timing)?;
        let after = base.checked_add(0x20);
        for reply in &replies {
            if ecus.is_some_and(|ecus| !ecus.contains(&reply.source)) {
                continue;
            }
            let chain = if base == 0 {
                chains.entry(reply.source).or_insert(Chain {
                    pids: Ok(Vec::new()),
                    next: Some(0),
                    cut_short: None,
                })
            } else {
                match chains.get_mut(&reply.source) {
                    Some(chain) if chain.next == Some(base) => chain,
                    // A page this ECU didn't say it supports.
                    _ => continue,
                }
            };
            chain.next = None;
            match decoded(&reply.payload, |payload| decode(payload, base)) {
                Ok(bitmap) => {
                    if let Ok(pids) = &mut chain.pids {
                        pids.extend(bitmap.iter().filter(|pid| pid % 0x20 != 0));
                    }
                    chain.next = after.filter(|&after| bitmap.contains(after));
                }
                Err(e) if base == 0 => chain.pids = Err(e),
                Err(e) => chain.cut_short = Some((base, e)),
            }
        }
        // Said this page comes next but didn't answer it.
        for chain in chains.values_mut() {
            if chain.next == Some(base) {
                chain.next = None;
                chain.cut_short = Some((base, ReadError::NoReply));
            }
        }
        match after {
            Some(after) if chains.values().any(|chain| chain.next == Some(after)) => base = after,
            _ => break,
        }
    }
    Ok(chains
        .into_iter()
        .map(|(source, chain)| (source, (chain.pids, chain.cut_short)))
        .collect())
}

// Each PID that any ECU in `supported` lists, read once by broadcast. `decode` reads a reply, and
// `seen` is told each reply set for each ECU that listed the PID.
fn pid_values<T: Transport + ?Sized>(
    transport: &mut T,
    pid_requests: &[Approved],
    supported: &BTreeMap<u32, Supported>,
    timing: Timing,
    decode: impl Fn(&[u8], u8) -> Result<PidValue, ReplyError>,
    mut seen: impl FnMut(u8, u32, &[Response]),
) -> Result<BTreeMap<u32, Vec<PidReading>>, ScanError> {
    let wanted: BTreeSet<u8> = supported
        .values()
        .filter_map(|(pids, _)| pids.as_ref().ok())
        .flatten()
        .copied()
        .collect();
    let mut values: BTreeMap<u32, Vec<PidReading>> = BTreeMap::new();
    for pid in wanted {
        let replies = broadcast(transport, &pid_requests[usize::from(pid)], timing)?;
        for (&source, (pids, _)) in supported {
            if pids.as_ref().is_ok_and(|pids| pids.contains(&pid)) {
                let value = from(&replies, source, |payload| decode(payload, pid));
                values.entry(source).or_default().push((pid, value));
                seen(pid, source, &replies);
            }
        }
    }
    Ok(values)
}

// Each ECU in `ecus`' freeze frame 0: its cause (PID 02), then, for an ECU that has one, the PIDs
// its bitmaps list. Nothing is sent if there are no ECUs.
fn freeze_frames<T: Transport + ?Sized>(
    transport: &mut T,
    requests: &[Approved],
    ecus: &BTreeSet<u32>,
    timing: Timing,
) -> Result<BTreeMap<u32, Result<FreezeFrame, ReadError>>, ScanError> {
    let mut frames = BTreeMap::new();
    if ecus.is_empty() {
        return Ok(frames);
    }
    let replies = broadcast(transport, &requests[usize::from(FRAME_CAUSE_PID)], timing)?;
    let mut stored = BTreeMap::new();
    for &source in ecus {
        match from(&replies, source, decode_frame_cause) {
            Ok(Some(cause)) => {
                stored.insert(source, cause);
            }
            Ok(None) => {
                frames.insert(
                    source,
                    Ok(FreezeFrame {
                        cause: None,
                        pids: Ok(Vec::new()),
                        pids_cut_short: None,
                    }),
                );
            }
            Err(e) => {
                frames.insert(source, Err(e));
            }
        }
    }
    if stored.is_empty() {
        return Ok(frames);
    }
    let with_frame: BTreeSet<u32> = stored.keys().copied().collect();
    let mut supported = supported_pids(
        transport,
        |pid| &requests[usize::from(pid)],
        Some(&with_frame),
        decode_frame_bitmap,
        timing,
    )?;
    // The cause was read first, and isn't a value of its own.
    for (pids, _) in supported.values_mut() {
        if let Ok(pids) = pids {
            pids.retain(|&pid| pid != FRAME_CAUSE_PID);
        }
    }
    let mut values = pid_values(
        transport,
        requests,
        &supported,
        timing,
        decode_frame_pid,
        |_, _, _| {},
    )?;
    for (source, cause) in stored {
        let (pids, pids_cut_short) = supported
            .remove(&source)
            .unwrap_or((Err(ReadError::NoReply), None));
        frames.insert(
            source,
            Ok(FreezeFrame {
                cause: Some(cause),
                pids: pids.map(|_| values.remove(&source).unwrap_or_default()),
                pids_cut_short,
            }),
        );
    }
    Ok(frames)
}

fn scan_module<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    module: &UdsModule,
    requests: &ModuleRequests,
    timing: Timing,
    options: &ScanOptions,
) -> Result<ModuleScan, ScanError> {
    let response_id = module.response_id;
    let mut direct = Direct {
        transport,
        response_id,
        timing,
    };
    let (mut dids, mut batch_answered) = read_dids(&mut direct, &requests.default)?;
    let dtc_count = direct.ask(&requests.count, uds::decode_dtc_count)?;
    let dtcs: Result<Vec<DtcRecord>, ReadError> = direct.ask(&requests.dtcs, |payload| {
        let (availability, records) = uds::decode_dtcs_by_status_mask(payload)?;
        Ok(records
            .filter(|record| record.status.0 & availability.0 & FAULT_MASK != 0)
            .collect())
    })?;
    let replied =
        |e: &ReadError| !matches!(e, ReadError::NoReply | ReadError::NeedsExtendedSession);
    let answered = |dids: &[(u16, Result<DidValue, ReadError>)], batch_answered| {
        batch_answered
            || dids
                .iter()
                .any(|(_, value)| value.as_ref().err().is_none_or(replied))
            || dtc_count.as_ref().err().is_none_or(replied)
            || dtcs.as_ref().err().is_none_or(replied)
    };
    let extended = &requests.extended;
    if !extended.dids.is_empty() {
        let unread = |e: ReadError| {
            extended
                .dids
                .iter()
                .map(move |(did, _)| (did.id, Err(e.clone())))
        };
        match options.extended {
            None => dids.extend(unread(ReadError::NeedsExtendedSession)),
            // A module that answered nothing isn't there: no session to enter.
            Some(_) if !answered(&dids, batch_answered) => dids.extend(unread(ReadError::NoReply)),
            Some(s3) => {
                let target = module.target();
                match ExtendedSession::enter(transport, policy, target, timing, s3) {
                    Ok(mut session) => {
                        let (values, answered) = read_dids(&mut session, extended)?;
                        dids.extend(values);
                        batch_answered |= answered;
                        // A module that doesn't confirm `10 01` leaves the session after S3.
                        // A retried one may leave its answer queued, but a scan sends no more
                        // `10` requests to the module, and reads don't take a `50`/`7F 10`.
                        if let Err(e) = session.end() {
                            session_error(e)?;
                        }
                    }
                    // Dropping a session that may have been entered sent `10 01`.
                    Err(e) => dids.extend(unread(session_error(e)?)),
                }
            }
        }
    }
    // After the session reads, so a read that goes unanswered leaves nothing to read after it.
    let dtc_details = match &dtcs {
        Ok(listed) if options.dtc_detail => Some(read_dtc_details(
            transport,
            policy,
            module,
            listed.iter().map(|record| record.dtc),
            timing,
        )?),
        _ => None,
    };
    let answered = answered(&dids, batch_answered);
    // Each session's values were read apart: back to SCAN_DIDS, then the profile's.
    dids.sort_by_key(|(id, _)| requests.order.iter().position(|did| did == id));
    Ok(ModuleScan {
        name: module.name.clone(),
        response_id,
        address: module.address,
        dids,
        dtc_count,
        dtcs,
        dtc_details,
        answered,
    })
}

// Each DTC's detail, in the order given and once each, until the module says it's busy or a read
// goes unanswered: the module is then still on that read, or its late reply could pass for the
// next one's, so it's sent nothing more.
fn read_dtc_details<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    module: &UdsModule,
    dtcs: impl Iterator<Item = uds::UdsDtc>,
    timing: Timing,
) -> Result<Vec<DtcReading>, ScanError> {
    let mut readings: Vec<DtcReading> = Vec::new();
    let mut seen = BTreeSet::new();
    for dtc in dtcs.filter(|&dtc| seen.insert(dtc)) {
        let detail = read_dtc_detail(transport, policy, module, dtc, DETAIL_RECORD, timing)?;
        let stop = detail.out_of_step || detail.busy();
        readings.push(DtcReading { dtc, detail });
        if stop {
            break;
        }
    }
    Ok(readings)
}

// One DID and what reading it gave.
type DidReading = (u16, Result<DidValue, ReadError>);

// Reads each DID in `requests`, and whether any multi-DID read got an answer, which the values
// may not show.
fn read_dids(
    asker: &mut impl Ask,
    requests: &DidRequests,
) -> Result<(Vec<DidReading>, bool), ScanError> {
    let did_requests = &requests.dids;
    let mut values: Vec<Option<Result<DidValue, ReadError>>> = vec![None; did_requests.len()];
    let mut batch_answered = false;
    for index in 0..did_requests.len() {
        if values[index].is_some() {
            continue;
        }
        // A multi-DID read goes where its first DID comes.
        let Some((batch, request)) = requests.batches.iter().find(|(b, _)| b[0] == index) else {
            let (ExtraDid { id, format, .. }, request) = &did_requests[index];
            values[index] =
                Some(asker.ask(request, |payload| decode_scanned(payload, *id, *format))?);
            continue;
        };
        let layout: Vec<(u16, usize)> = batch
            .iter()
            .filter_map(|&i| {
                let did = did_requests[i].0;
                Some((did.id, usize::from(did.length?)))
            })
            .collect();
        // On a refusal, silence or a misfit reply, every DID in it is read alone next.
        let found = asker.ask(request, |payload| split_batch(payload, &layout))?;
        batch_answered |= found.as_ref().err() != Some(&ReadError::NoReply);
        let found = found.unwrap_or_default();
        for (id, data) in found {
            if let Some(&i) = batch.iter().find(|&&i| did_requests[i].0.id == id) {
                let mut single = vec![READ_DIDS_REPLY];
                single.extend(id.to_be_bytes());
                single.extend(data);
                let format = did_requests[i].0.format;
                values[i] = Some(decoded(&single, |single| {
                    decode_scanned(single, id, format)
                }));
            }
        }
        // Then the DIDs it left out. A late multi-DID reply could pass for the first DID's, so
        // each must be exactly its length ([`docs/scanning.md#did-batching`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/scanning.md#did-batching)).
        for &i in batch {
            if values[i].is_none() {
                let (
                    ExtraDid {
                        id, format, length, ..
                    },
                    request,
                ) = &did_requests[i];
                values[i] = Some(asker.ask(request, |payload| {
                    let data = uds::decode_did(payload, *id)?;
                    if length.is_some_and(|length| data.len() != usize::from(length)) {
                        return Err(ReplyError::Malformed);
                    }
                    decode_scanned(payload, *id, *format)
                })?);
            }
        }
    }
    let dids = did_requests
        .iter()
        .zip(values)
        .map(|((did, _), value)| (did.id, value.unwrap_or(Err(ReadError::NoReply))))
        .collect();
    Ok((dids, batch_answered))
}

// SCAN_DIDS, then the module's other extra DIDs, each once, as docs/scanning.md#did-batching says.
fn dids_of(scanned: &ScanModule) -> Vec<ExtraDid> {
    let mut dids: Vec<ExtraDid> = SCAN_DIDS
        .iter()
        .map(|&id| ExtraDid {
            id,
            format: DidFormat::Text,
            length: None,
            session: DiagnosticSession::Default,
        })
        .collect();
    let mut seen = BTreeSet::new();
    for &extra in &scanned.extra_dids {
        if !seen.insert(extra.id) {
            continue;
        }
        match dids.iter_mut().find(|did| did.id == extra.id) {
            Some(did) => {
                did.length = extra.length;
                did.session = extra.session;
                if !did::is_text(did.id) {
                    did.format = extra.format;
                }
            }
            None => dids.push(extra),
        }
    }
    dids
}

// ISO 14229-1 makes F190 a VIN, so anything there but a VIN or the placeholder is malformed.
fn decode_scanned(payload: &[u8], id: u16, format: DidFormat) -> Result<DidValue, ReplyError> {
    match format {
        DidFormat::Text if id == did::VIN => {
            let data = uds::decode_did(payload, id)?;
            if obd::is_vin_placeholder(data) {
                return Ok(DidValue::NotSet);
            }
            Ok(DidValue::Text(obd::check_vin(data)?.to_owned()))
        }
        DidFormat::Text => decode_did_value(payload, id),
        DidFormat::Hex => Ok(DidValue::Bytes(uds::decode_did(payload, id)?.to_vec())),
    }
}

fn single_reading(payload: &[u8], pid: u8) -> Result<Value<'_>, ReplyError> {
    let mut readings = obd::decode_current_data(payload)?;
    let reading = readings.next().ok_or(ReplyError::TooShort)??;
    if reading.pid != pid || readings.next().is_some() {
        return Err(ReplyError::Malformed);
    }
    Ok(reading.value)
}

pub(crate) fn decode_bitmap(payload: &[u8], base: u8) -> Result<SupportedPids, ReplyError> {
    match single_reading(payload, base)? {
        Value::Supported(bitmap) => Ok(bitmap),
        _ => Err(ReplyError::Malformed),
    }
}

fn decode_pid_value(payload: &[u8], pid: u8) -> Result<PidValue, ReplyError> {
    match single_reading(payload, pid)? {
        Value::Quantity { value, unit } => Ok(PidValue::Quantity { value, unit }),
        Value::Raw(data) => Ok(PidValue::Raw(data.to_vec())),
        Value::Supported(_) => Err(ReplyError::Malformed),
    }
}

// The freeze frame scan reads: the first.
const FRAME: u8 = 0;
const FRAME_CAUSE_PID: u8 = 0x02;
const MONITOR_STATUS_PID: u8 = 0x01;

fn decode_frame_cause(payload: &[u8]) -> Result<Option<Dtc>, ReplyError> {
    match obd::decode_freeze_frame(payload, FRAME_CAUSE_PID, FRAME)? {
        FreezeFrameValue::Cause(cause) => Ok(cause),
        FreezeFrameValue::Pid(_) => Err(ReplyError::Malformed),
    }
}

fn decode_frame_bitmap(payload: &[u8], base: u8) -> Result<SupportedPids, ReplyError> {
    match obd::decode_freeze_frame(payload, base, FRAME)? {
        FreezeFrameValue::Pid(Value::Supported(bitmap)) => Ok(bitmap),
        _ => Err(ReplyError::Malformed),
    }
}

fn decode_frame_pid(payload: &[u8], pid: u8) -> Result<PidValue, ReplyError> {
    match obd::decode_freeze_frame(payload, pid, FRAME)? {
        FreezeFrameValue::Pid(Value::Quantity { value, unit }) => {
            Ok(PidValue::Quantity { value, unit })
        }
        FreezeFrameValue::Pid(Value::Raw(data)) => Ok(PidValue::Raw(data.to_vec())),
        _ => Err(ReplyError::Malformed),
    }
}
