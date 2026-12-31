//! KWP2000 (ISO 14230-3) reads of one module on ISO-TP: identification (`1A`), local
//! identifiers (`21`) and DTCs by status (`18`), one request each. Nothing in a reply is decoded,
//! since each manufacturer lays these out its own way.
//! See [`docs/usage.md#read-local`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/usage.md#read-local).

use std::collections::BTreeSet;
use std::fmt;

use obdcracker_core::response::{self, Error as ReplyError, Nrc};
use obdcracker_safety::{Policy, Protocol, Rejection};

use crate::fingerprint::{FingerprintError, ReadError, UdsModule, ask};
use crate::{Error, Timing, Transport, hex};

/// The most reads one [`read_local`] may ask for.
pub const MAX_READS: usize = 32;

const READ_ECU_IDENTIFICATION: u8 = 0x1A;
const READ_DATA_BY_LOCAL_IDENTIFIER: u8 = 0x21;
const READ_DTCS_BY_STATUS: u8 = 0x18;
// Status 0x00 and group 0xFF00, every group (ISO 14230-3).
const EVERY_DTC: [u8; 4] = [READ_DTCS_BY_STATUS, 0x00, 0xFF, 0x00];
// Unanswered requests in a row that end a run, so an absent module doesn't cost a wait each.
const SILENT_LIMIT: u32 = 2;

/// One read of a KWP2000 module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kwp2000Read {
    /// `1A` with this identification option.
    Identification(u8),
    /// `21` with this local identifier.
    Local(u8),
    /// `18 00 FF 00`: `ReadDiagnosticTroubleCodesByStatus`, every group.
    Dtcs,
}

impl Kwp2000Read {
    /// The request this read sends.
    #[must_use]
    pub fn request(self) -> Vec<u8> {
        match self {
            Self::Identification(option) => vec![READ_ECU_IDENTIFICATION, option],
            Self::Local(id) => vec![READ_DATA_BY_LOCAL_IDENTIFIER, id],
            Self::Dtcs => EVERY_DTC.to_vec(),
        }
    }

    /// The read that sends exactly `request`, if one does.
    #[must_use]
    pub fn from_request(request: &[u8]) -> Option<Self> {
        match *request {
            [READ_ECU_IDENTIFICATION, option] => Some(Self::Identification(option)),
            [READ_DATA_BY_LOCAL_IDENTIFIER, id] => Some(Self::Local(id)),
            _ => (request == EVERY_DTC).then_some(Self::Dtcs),
        }
    }
}

impl fmt::Display for Kwp2000Read {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.request()))
    }
}

/// As JSON, the request's bytes, such as `"1A 88"`.
#[cfg(feature = "serde")]
impl serde::Serialize for Kwp2000Read {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::json::bytes::serialize(&self.request(), serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Kwp2000Read {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let request = crate::json::bytes::deserialize(deserializer)?;
        Self::from_request(&request).ok_or_else(|| {
            serde::de::Error::custom(format_args!("{} isn't a KWP2000 read", hex(&request)))
        })
    }
}

/// One request of a run and what it got.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRead {
    /// What was asked.
    pub request: Kwp2000Read,
    /// The module's data, or why there is none. After `21 xx` it is what follows `61 xx`. After
    /// `1A` and `18` it is all that follows `5A` or `58`: ISO 14230-3 leaves a `1A` reply's echo
    /// to the manufacturer. It is never empty.
    #[cfg_attr(feature = "serde", serde(with = "crate::json::outcome_bytes"))]
    pub data: Result<Vec<u8>, ReadError>,
    /// Whether this reply may be the late answer to an earlier request of the run: one of the
    /// same service went unanswered, and nothing in the reply says which of the two it answers
    /// (only a positive reply to `21` echoes what was asked).
    pub out_of_step: bool,
}

/// Why a run stopped before the end of its list.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalStop {
    /// Two requests in a row got no reply.
    Silent,
    /// The module said it was busy (NRC 0x21): read the rest a little later.
    Busy,
    /// The adapter failed; its state may be unknown, so connect again.
    Adapter(Error),
}

impl fmt::Display for LocalStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Silent => f.write_str("two requests in a row got no reply"),
            Self::Busy => f.write_str("the module is busy (NRC 0x21)"),
            Self::Adapter(e) => e.fmt(f),
        }
    }
}

/// What [`read_local`] got.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalReads {
    /// Each request that got a result, in the order asked.
    pub reads: Vec<LocalRead>,
    /// Why the run ended early, if it did.
    pub stop: Option<LocalStop>,
    /// The requests with no result, in order. None of them was sent, except that after
    /// [`LocalStop::Adapter`] the first may have been.
    pub not_read: Vec<Kwp2000Read>,
}

impl LocalReads {
    /// Whether any read got data.
    #[must_use]
    pub fn anything_read(&self) -> bool {
        self.reads.iter().any(|read| read.data.is_ok())
    }

    /// Whether an answer may still arrive and be taken for a later request's: a request went
    /// without a definite answer. Connect again before reading from this module again.
    #[must_use]
    pub fn out_of_step(&self) -> bool {
        matches!(self.stop, Some(LocalStop::Adapter(_)))
            || self.reads.iter().any(|read| unanswered(&read.data))
    }
}

fn unanswered(data: &Result<Vec<u8>, ReadError>) -> bool {
    matches!(data, Err(ReadError::NoReply | ReadError::StillPending))
}

/// Why [`read_local`] sent nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadLocalError {
    /// No read was given.
    NoReads,
    /// More than [`MAX_READS`] reads were given; holds how many.
    TooMany(usize),
    /// A read was asked for twice.
    Duplicate(Kwp2000Read),
    /// The policy refused a request.
    Rejected(Rejection),
}

impl fmt::Display for ReadLocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReads => f.write_str("nothing to read"),
            Self::TooMany(count) => write!(
                f,
                "{count} reads in one run is too many: at most {MAX_READS}"
            ),
            Self::Duplicate(read) => write!(f, "{read} is asked for twice"),
            Self::Rejected(rejection) => write!(f, "safety policy {rejection}"),
        }
    }
}

impl std::error::Error for ReadLocalError {}

/// Checks a list of reads for [`read_local`] without sending anything.
///
/// # Errors
///
/// [`ReadLocalError::NoReads`], [`ReadLocalError::TooMany`] or [`ReadLocalError::Duplicate`].
pub fn check_reads(reads: &[Kwp2000Read]) -> Result<(), ReadLocalError> {
    if reads.is_empty() {
        return Err(ReadLocalError::NoReads);
    }
    if reads.len() > MAX_READS {
        return Err(ReadLocalError::TooMany(reads.len()));
    }
    for (index, read) in reads.iter().enumerate() {
        if reads[..index].contains(read) {
            return Err(ReadLocalError::Duplicate(*read));
        }
    }
    Ok(())
}

/// Reads a KWP2000 module on ISO-TP, one request for each of `reads`, in order.
///
/// Every request is approved by `policy`, as [`Protocol::Kwp2000`], before the first is sent.
/// Each is sent once. A refusal or a silence is that read's result and the run goes on, until two
/// requests in a row get no reply or the module says it is busy ([`LocalStop`]). An adapter
/// failure ends the run and keeps what was read before it.
///
/// Only call it for a module that speaks KWP2000, as its vehicle profile says.
///
/// # Errors
///
/// [`ReadLocalError`]: the list is empty, too long or has a duplicate, or the policy refuses a
/// request. Nothing was sent.
pub fn read_local<T: Transport + ?Sized>(
    transport: &mut T,
    policy: &Policy,
    module: &UdsModule,
    reads: &[Kwp2000Read],
    timing: Timing,
) -> Result<LocalReads, ReadLocalError> {
    check_reads(reads)?;
    let requests = reads
        .iter()
        .map(|read| policy.approve(Protocol::Kwp2000, module.target(), &read.request()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(ReadLocalError::Rejected)?;
    let mut found = LocalReads {
        reads: Vec::with_capacity(reads.len()),
        stop: None,
        not_read: Vec::new(),
    };
    // The services with a request that went without a definite answer.
    let mut late = BTreeSet::new();
    let mut silent = 0;
    for (index, (&read, request)) in reads.iter().zip(&requests).enumerate() {
        let data = ask(transport, request, module.response_id, timing, |reply| {
            record(read, reply)
        });
        let data = match data {
            Ok(data) => data,
            Err(e) => {
                found.stop = Some(LocalStop::Adapter(match e {
                    FingerprintError::Transport(e) => e,
                    // Only an extended session or a policy check yields these, and this asks for
                    // neither.
                    e => Error::Adapter(e.to_string()),
                }));
                found.not_read = reads[index..].to_vec();
                break;
            }
        };
        let service = request.payload()[0];
        let echoed = matches!(read, Kwp2000Read::Local(_))
            && matches!(data, Ok(_) | Err(ReadError::Undecodable { .. }));
        let out_of_step = late.contains(&service) && data != Err(ReadError::NoReply) && !echoed;
        if unanswered(&data) {
            late.insert(service);
        }
        silent = if data == Err(ReadError::NoReply) {
            silent + 1
        } else {
            0
        };
        let busy = matches!(
            &data,
            Err(ReadError::Reply(ReplyError::Negative(refusal)))
                if refusal.nrc == Nrc::BusyRepeatRequest
        );
        found.reads.push(LocalRead {
            request: read,
            data,
            out_of_step,
        });
        let rest = &reads[index + 1..];
        let stop = if busy {
            Some(LocalStop::Busy)
        } else {
            (silent == SILENT_LIMIT).then_some(LocalStop::Silent)
        };
        if let Some(stop) = stop.filter(|_| !rest.is_empty()) {
            found.stop = Some(stop);
            found.not_read = rest.to_vec();
            break;
        }
    }
    Ok(found)
}

// The data in `reply` to `read`.
fn record(read: Kwp2000Read, reply: &[u8]) -> Result<Vec<u8>, ReplyError> {
    let request = read.request();
    let mut data = response::positive(request[0], reply)?;
    if let Kwp2000Read::Local(id) = read {
        let (&echo, rest) = data.split_first().ok_or(ReplyError::TooShort)?;
        if echo != id {
            return Err(ReplyError::Malformed);
        }
        data = rest;
    }
    if data.is_empty() {
        return Err(ReplyError::TooShort);
    }
    Ok(data.to_vec())
}
