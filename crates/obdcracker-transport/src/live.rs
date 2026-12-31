//! Live data: mode 01 PIDs and profile DIDs read again and again, one timestamped [`Sample`] per
//! [`Poller::poll`]. See
//! [`docs/library.md#live-data`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/library.md#live-data).
//!
//! The poller never sleeps: the caller decides when to poll, and [`next_due`] says when the next
//! one is due so a slow poll doesn't leave a backlog.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, Instant};

use obdcracker_core::obd::{self, MAX_PIDS_PER_REQUEST, Value};
use obdcracker_core::response::{Error as ReplyError, Nrc};
use obdcracker_core::uds;
use obdcracker_safety::{Approved, Policy, Protocol, Rejection, Target};

use crate::fingerprint::{FingerprintError, LongRead, ReadError, UdsModule, ask, decoded};
use crate::read_dids::{DidsData, ReadDidsError, check_dids, split};
use crate::scan::{PidReading, PidValue, decode_bitmap, supported_pids};
use crate::{Error, Timing, Transport};

/// The longest [`next_due`] waits after a poll started, so an interval can't overflow an
/// [`Instant`].
pub const LONGEST_INTERVAL: Duration = Duration::from_secs(3600);

/// A module and the DIDs to read from it on each poll, with one `22` request, or for a module with
/// an extended address ([`UdsModule::address`]) as many as it takes to name at most 2 DIDs in
/// each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidPoll {
    /// The module the DIDs are read from.
    pub module: UdsModule,
    /// Each DID, with its data's length where the module always sends the same number of bytes
    /// (from the vehicle profile). A reply doesn't say where one DID's data ends, so a DID with no
    /// length is split off only if it is the last one asked for; the bytes from an earlier one on
    /// come back as [`DidsData::unsplit`] (see [`crate::read_dids::read_dids`], whose rules a poll
    /// follows). At most [`crate::read_dids::MAX_DIDS`], none twice.
    ///
    /// For a module with an extended address, a DID with no length also ends its request, so
    /// every DID is split off.
    ///
    /// With 4 or more DIDs a plain module's request is over 7 bytes, which an
    /// [`crate::elm::Elm`] sends only once an earlier request has shown that the adapter echoes
    /// each character. A poller that also has PIDs sends those first; one with only DIDs must
    /// send something else first, or its first poll fails with [`PollError::Transport`] and
    /// nothing written.
    pub dids: Vec<(u16, Option<usize>)>,
}

/// Why a [`Poller`] couldn't be built or a poll failed. Nothing was sent for the errors
/// [`Poller::new`] gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollError {
    /// No PID and no DID to poll.
    NothingToPoll,
    /// A supported-PID bitmap (0x00, 0x20, ... 0xE0) isn't a value to poll.
    BitmapPid(u8),
    /// A PID is named twice, which would be read twice in a poll.
    DuplicatePid(u8),
    /// Two [`DidPoll`]s share a module name, or a request ID and extended address, which the
    /// sample couldn't tell apart.
    DuplicateModule(String),
    /// A module's DID list is empty, too long or names a DID twice
    /// ([`ReadDidsError::NoDids`], [`ReadDidsError::TooMany`] or [`ReadDidsError::Duplicate`]).
    BadDids {
        /// The module's name.
        module: String,
        /// What is wrong with its list.
        error: ReadDidsError,
    },
    /// No ECU that answered the supported-PID bitmaps lists any of the PIDs, and there are no
    /// DIDs, so a poll would send nothing. The PIDs are the poller's.
    NothingSupported(Vec<u8>),
    /// The policy refused a request, so nothing reached the bus.
    Rejected(Rejection),
    /// The adapter failed. What it was sent is in the audit log, and the poll's values are lost.
    Transport(Error),
}

impl fmt::Display for PollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NothingToPoll => f.write_str("no PID or DID to poll"),
            Self::BitmapPid(pid) => write!(f, "PID {pid:02X} is a supported-PID bitmap"),
            Self::DuplicatePid(pid) => write!(f, "PID {pid:02X} is named twice"),
            Self::DuplicateModule(name) => write!(f, "module {name} is named twice"),
            Self::BadDids { module, error } => write!(f, "module {module}: {error}"),
            Self::NothingSupported(pids) => {
                f.write_str("no ECU lists any of the PIDs")?;
                pids.iter().try_for_each(|pid| write!(f, " {pid:02X}"))
            }
            Self::Rejected(rejection) => write!(f, "safety policy {rejection}"),
            Self::Transport(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PollError {}

impl From<FingerprintError> for PollError {
    fn from(e: FingerprintError) -> Self {
        match e {
            FingerprintError::Rejected(rejection) => Self::Rejected(rejection),
            FingerprintError::Transport(e) => Self::Transport(e),
            // Only an extended session yields this, and a poll asks for none.
            e @ FingerprintError::Session(_) => Self::Transport(Error::Adapter(e.to_string())),
        }
    }
}

/// One poll's values.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    /// When the poll's first request was about to be sent.
    pub started: Instant,
    /// When its last reply was in (or its wait ran out).
    pub finished: Instant,
    /// Each emissions ECU that answered a mode 01 request, by reply CAN ID, with one reading per
    /// PID polled, in the order [`Poller::new`] was given them. A PID the ECU didn't answer is
    /// [`ReadError::NoReply`]. A reply that isn't exactly the PIDs asked for (an extra or
    /// repeated PID, a cut-off or surplus byte) is [`ReadError::Undecodable`] for every PID of
    /// that request, with the reply. Another ECU's values aren't affected.
    pub pids: BTreeMap<u32, Vec<PidReading>>,
    /// What each module answered, in the order the [`DidPoll`]s were given.
    pub dids: Vec<DidSample>,
    /// The PIDs polled that no emissions ECU lists in its supported-PID bitmaps, in the order
    /// given. They are never sent. Empty until an ECU has answered the bitmaps.
    pub unsupported_pids: Vec<u8>,
    /// Each ECU whose supported-PID bitmaps couldn't be read: one whose first bitmap was
    /// malformed or refused is left out of the poll, and one whose chain broke later keeps the
    /// PIDs listed before the break and loses those after it ([`ReadError::NoReply`] if the next
    /// bitmap it announced never came).
    pub bitmap_errors: BTreeMap<u32, ReadError>,
    /// Whether a request that should have been answered wasn't, in this poll or an earlier one:
    /// an ECU that lists a PID of a PID request didn't answer it, a module gave no answer to its
    /// DID request, the supported-PID bitmaps got no answer (or an announced next bitmap didn't
    /// come), or the adapter failed mid-poll. A reply that was only late may then arrive during a
    /// later poll that sends the same request, and be read as that poll's value: nothing in the
    /// reply tells them apart, so no value in this sample can be trusted to be fresh. It stays
    /// set, as [`crate::Left::out_of_step`] does: reconnect and build a new [`Poller`] to clear it.
    ///
    /// Only the ECUs that list one of a PID request's PIDs owe an answer to it. An ECU that lists
    /// none and stays silent (a broadcast reaches it, and it ignores it) sets nothing, and
    /// neither does a PID left out of a reply that answered the rest.
    pub out_of_step: bool,
}

/// One module's answer to a poll's `22` requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidSample {
    /// The module.
    pub module: UdsModule,
    /// Its answer, or why it gave none.
    pub result: Result<DidsData, ReadError>,
}

/// Reads a fixed list of mode 01 PIDs and profile DIDs on each [`Poller::poll`].
///
/// PIDs this crate decodes ([`obd::is_known_pid`]) go up to six to a broadcast request (SAE
/// J1979), in the order given. Any other PID gets a request of its own, since its length isn't
/// known and it would swallow the PIDs after it.
///
/// The first poll that finds an ECU reads every ECU's supported-PID bitmaps (`01 00`, `01 20`, ...
/// as far as each chains them; a poll asks again until one answers), as [`crate::scan::scan`]
/// does. A PID no ECU lists is never asked for ([`Sample::unsupported_pids`]), and only the ECUs
/// that list one of a request's PIDs owe an answer to it. A request is a broadcast; where the
/// transport can't take eight ECUs' long replies at once
/// ([`Transport::broadcasts_can_overflow`]), it goes instead to each of those ECUs alone, in
/// turn, as [`crate::fingerprint::fingerprint`] does for its long reads. An ECU that comes online
/// after the bitmaps were read is missed until a new `Poller`.
///
/// Every request is approved when the poller is built. A refusal is an error from
/// [`Poller::new`], and nothing is sent.
#[derive(Debug)]
pub struct Poller {
    // To approve the requests for the PIDs the bitmaps list, once they are read.
    policy: Policy,
    pids: Vec<u8>,
    // Each request's PIDs, as indexes into `pids`: the known PIDs in groups of up to six, then
    // each unknown one alone.
    batches: Vec<Batch>,
    // The mode 01 bitmap requests: PID 0x00, 0x20, ... 0xE0.
    bitmaps: Vec<Approved>,
    // What the ECUs list, once one has answered.
    listed: Option<Listed>,
    modules: Vec<DidRequest>,
    out_of_step: bool,
}

// Each emissions ECU's readings, by reply CAN ID.
type PidReadings = BTreeMap<u32, Vec<PidReading>>;

#[derive(Debug)]
struct Batch {
    indexes: Vec<usize>,
    pids: Vec<u8>,
    request: LongRead,
}

impl Batch {
    // The requests for those of `pids` that are in `wanted`: the known PIDs in groups of up to
    // six, then each unknown one alone. Each request's `indexes` are into `pids`.
    fn approve_all(policy: &Policy, pids: &[u8], wanted: &[u8]) -> Result<Vec<Self>, PollError> {
        let wanted = |index: &usize| wanted.contains(&pids[*index]);
        let known: Vec<usize> = (0..pids.len())
            .filter(|&index| obd::is_known_pid(pids[index]))
            .filter(wanted)
            .collect();
        let unknown = (0..pids.len())
            .filter(|&index| !obd::is_known_pid(pids[index]))
            .filter(wanted);
        let groups = known
            .chunks(MAX_PIDS_PER_REQUEST)
            .map(<[usize]>::to_vec)
            .chain(unknown.map(|index| vec![index]));
        let mut batches = Vec::new();
        for indexes in groups {
            let group: Vec<u8> = indexes.iter().map(|&index| pids[index]).collect();
            let mut buf = [0; 7];
            let Some(payload) = obd::current_data_multi(&group, &mut buf) else {
                unreachable!("a group is 1 to {MAX_PIDS_PER_REQUEST} PIDs");
            };
            batches.push(Self {
                indexes,
                pids: group,
                request: LongRead::approve(policy, payload)?,
            });
        }
        Ok(batches)
    }
}

// What the supported-PID bitmaps said.
#[derive(Debug)]
struct Listed {
    // The PIDs each ECU lists, by reply CAN ID. An ECU whose first bitmap failed isn't here.
    pids: BTreeMap<u32, BTreeSet<u8>>,
    errors: BTreeMap<u32, ReadError>,
    // The polled PIDs no ECU lists.
    unsupported: Vec<u8>,
}

#[derive(Debug)]
struct DidRequest {
    poll: DidPoll,
    lengths: BTreeMap<u16, usize>,
    // Each `22` request and the DIDs it names: one for a plain module.
    parts: Vec<(Vec<u16>, Approved)>,
}

// The DIDs each request names. A module with an extended address takes at most two, as an ELM327
// sends it one frame only (`elm`), and one of unknown length last, so that it can be split off.
fn parts_of(ids: &[u16], lengths: &BTreeMap<u16, usize>, address: Option<u8>) -> Vec<Vec<u16>> {
    if address.is_none() {
        return vec![ids.to_vec()];
    }
    let mut parts = Vec::new();
    let mut part = Vec::new();
    for &id in ids {
        part.push(id);
        if part.len() == 2 || lengths.get(&id).is_none_or(|&length| length == 0) {
            parts.push(std::mem::take(&mut part));
        }
    }
    if !part.is_empty() {
        parts.push(part);
    }
    parts
}

impl Poller {
    /// A poller for `pids` and `dids`.
    ///
    /// # Errors
    ///
    /// [`PollError::NothingToPoll`], [`PollError::BitmapPid`], [`PollError::DuplicatePid`],
    /// [`PollError::DuplicateModule`], [`PollError::BadDids`] or, when the policy refuses a
    /// request, [`PollError::Rejected`].
    pub fn new(policy: &Policy, pids: &[u8], dids: Vec<DidPoll>) -> Result<Self, PollError> {
        if pids.is_empty() && dids.is_empty() {
            return Err(PollError::NothingToPoll);
        }
        for (index, &pid) in pids.iter().enumerate() {
            if pid.is_multiple_of(0x20) {
                return Err(PollError::BitmapPid(pid));
            }
            if pids[..index].contains(&pid) {
                return Err(PollError::DuplicatePid(pid));
            }
        }
        let mut modules: Vec<DidRequest> = Vec::with_capacity(dids.len());
        for poll in dids {
            let taken = |other: &DidRequest| {
                other.poll.module.name == poll.module.name
                    || (other.poll.module.request_id, other.poll.module.address)
                        == (poll.module.request_id, poll.module.address)
            };
            if modules.iter().any(taken) {
                return Err(PollError::DuplicateModule(poll.module.name));
            }
            modules.push(DidRequest::approve(policy, poll)?);
        }
        let batches = Batch::approve_all(policy, pids, pids)?;
        let bitmaps = (0..=u8::MAX)
            .step_by(0x20)
            .map(|pid| {
                policy
                    .approve(
                        Protocol::Uds,
                        Target::ObdFunctional,
                        &obd::current_data(pid),
                    )
                    .map_err(PollError::Rejected)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            policy: policy.clone(),
            pids: pids.to_vec(),
            batches,
            bitmaps,
            listed: None,
            modules,
            out_of_step: false,
        })
    }

    /// The mode 01 requests for the PIDs, as broadcasts: the ones a poll sends once the
    /// supported-PID bitmaps are read, for the PIDs they list. Before that every PID is in them,
    /// which is what a dry run shows, since nothing answers it. Where the transport can't take
    /// eight ECUs' long replies at once ([`Transport::broadcasts_can_overflow`]) a poll sends
    /// each to the listing ECUs alone instead. Nothing is sent here.
    pub fn pid_requests(&self) -> impl Iterator<Item = &Approved> {
        self.batches
            .iter()
            .map(|batch| batch.request.broadcast_request())
    }

    /// The `22` requests a poll sends a module after its first: a module with an extended address
    /// can take several ([`DidPoll`]). A dry run, which gets no answer, sends only each module's
    /// first. Nothing is sent here.
    pub fn did_follow_ups(&self) -> impl Iterator<Item = &Approved> {
        self.modules
            .iter()
            .flat_map(|module| module.parts.iter().skip(1))
            .map(|(_, request)| request)
    }

    /// Reads every PID and DID once.
    ///
    /// The first poll with PIDs reads the supported-PID bitmaps. Then the PIDs are read, then each
    /// module's DIDs. A request nobody answers is an empty or [`ReadError::NoReply`] entry in the
    /// [`Sample`], not an error: only an adapter failure is one, and it loses the whole poll.
    /// Either leaves the poller [`Sample::out_of_step`].
    ///
    /// # Errors
    ///
    /// [`PollError::Transport`] when the adapter fails, and [`PollError::NothingSupported`] when
    /// the bitmaps show that nothing would be sent.
    pub fn poll<T: Transport + ?Sized>(
        &mut self,
        transport: &mut T,
        timing: Timing,
    ) -> Result<Sample, PollError> {
        let started = Instant::now();
        let mut unanswered = false;
        let read = self.read_all(transport, timing, &mut unanswered);
        // An adapter failure may leave a reply in flight, as a silent request may.
        self.out_of_step |= unanswered || matches!(read, Err(PollError::Transport(_)));
        let (pids, dids) = read?;
        let (unsupported_pids, bitmap_errors) = self
            .listed
            .as_ref()
            .map(|listed| (listed.unsupported.clone(), listed.errors.clone()))
            .unwrap_or_default();
        Ok(Sample {
            started,
            finished: Instant::now(),
            pids,
            dids,
            unsupported_pids,
            bitmap_errors,
            out_of_step: self.out_of_step,
        })
    }

    // The PIDs, then each module's DIDs. `unanswered` is set when a request that should have been
    // answered wasn't.
    fn read_all<T: Transport + ?Sized>(
        &mut self,
        transport: &mut T,
        timing: Timing,
        unanswered: &mut bool,
    ) -> Result<(PidReadings, Vec<DidSample>), PollError> {
        let mut pids = BTreeMap::new();
        if !self.pids.is_empty() {
            if self.listed.is_none()
                && let Some(listed) = self.list_pids(transport, timing, unanswered)?
            {
                // What no ECU lists is never asked for, so the requests are made again without
                // it.
                let wanted: Vec<u8> = (self.pids.iter().copied())
                    .filter(|pid| !listed.unsupported.contains(pid))
                    .collect();
                self.batches = Batch::approve_all(&self.policy, &self.pids, &wanted)?;
                self.listed = Some(listed);
            }
            if let Some(listed) = &self.listed {
                if listed.unsupported.len() == self.pids.len() && self.modules.is_empty() {
                    return Err(PollError::NothingSupported(self.pids.clone()));
                }
                pids = self.read_pids(transport, timing, listed, unanswered)?;
            }
        }
        let mut dids = Vec::with_capacity(self.modules.len());
        for module in &self.modules {
            let sample = module.read(transport, timing)?;
            *unanswered |= matches!(
                sample.result,
                Err(ReadError::NoReply | ReadError::StillPending)
            );
            dids.push(sample);
        }
        Ok((pids, dids))
    }

    // What each ECU lists, from `01 00` and the bitmaps it chains. None while no ECU has
    // answered, so the next poll asks again.
    fn list_pids<T: Transport + ?Sized>(
        &self,
        transport: &mut T,
        timing: Timing,
        unanswered: &mut bool,
    ) -> Result<Option<Listed>, PollError> {
        let found = supported_pids(
            transport,
            |base| &self.bitmaps[usize::from(base / 0x20)],
            None,
            decode_bitmap,
            timing,
        )?;
        if found.is_empty() {
            *unanswered = true;
            return Ok(None);
        }
        let mut pids = BTreeMap::new();
        let mut errors = BTreeMap::new();
        for (source, (listed, cut_short)) in found {
            match listed {
                Ok(list) => {
                    pids.insert(source, list.into_iter().collect::<BTreeSet<u8>>());
                }
                Err(e) => {
                    errors.insert(source, e);
                }
            }
            if let Some((_, e)) = cut_short {
                *unanswered |= e == ReadError::NoReply;
                errors.insert(source, e);
            }
        }
        let unsupported = self
            .pids
            .iter()
            .copied()
            .filter(|pid| !pids.values().any(|listed| listed.contains(pid)))
            .collect();
        Ok(Some(Listed {
            pids,
            errors,
            unsupported,
        }))
    }

    // Each ECU's readings, one per PID polled, in order. A request goes to the ECUs that list one
    // of its PIDs, and each of them owes an answer.
    fn read_pids<T: Transport + ?Sized>(
        &self,
        transport: &mut T,
        timing: Timing,
        listed: &Listed,
        unanswered: &mut bool,
    ) -> Result<PidReadings, PollError> {
        let mut slots: BTreeMap<u32, Vec<Option<Result<PidValue, ReadError>>>> = BTreeMap::new();
        for batch in &self.batches {
            let owed: Vec<u32> = listed
                .pids
                .iter()
                .filter(|(_, pids)| batch.pids.iter().any(|pid| pids.contains(pid)))
                .map(|(&source, _)| source)
                .collect();
            if owed.is_empty() {
                continue;
            }
            let replies = batch.request.read(transport, &owed, timing)?;
            // An ECU answers a request once; a repeat isn't another answer. An ECU the bitmaps
            // didn't list, or whose bitmap failed, is left out.
            let mut answered = BTreeSet::new();
            for reply in replies
                .iter()
                .filter(|r| listed.pids.contains_key(&r.source) && answered.insert(r.source))
            {
                let slot = slots
                    .entry(reply.source)
                    .or_insert_with(|| vec![None; self.pids.len()]);
                let values = decoded(&reply.payload, |payload| decode_batch(payload, &batch.pids));
                for (&index, &pid) in batch.indexes.iter().zip(&batch.pids) {
                    slot[index] = Some(match &values {
                        Ok(values) => values
                            .iter()
                            .find(|(got, _)| *got == pid)
                            .map_or(Err(ReadError::NoReply), |(_, value)| Ok(value.clone())),
                        Err(e) => Err(e.clone()),
                    });
                }
            }
            *unanswered |= owed.iter().any(|ecu| !answered.contains(ecu));
        }
        Ok(slots
            .into_iter()
            .map(|(source, slot)| {
                let readings = self
                    .pids
                    .iter()
                    .zip(slot)
                    .map(|(&pid, reading)| (pid, reading.unwrap_or(Err(ReadError::NoReply))))
                    .collect();
                (source, readings)
            })
            .collect())
    }
}

impl DidRequest {
    fn approve(policy: &Policy, poll: DidPoll) -> Result<Self, PollError> {
        let ids: Vec<u16> = poll.dids.iter().map(|&(id, _)| id).collect();
        check_dids(&ids).map_err(|error| PollError::BadDids {
            module: poll.module.name.clone(),
            error,
        })?;
        let lengths = poll
            .dids
            .iter()
            .filter_map(|&(id, length)| Some((id, length?)))
            .collect();
        let parts = parts_of(&ids, &lengths, poll.module.address)
            .into_iter()
            .map(|ids| {
                let mut payload = vec![uds::READ_DATA_BY_IDENTIFIER];
                payload.extend(ids.iter().flat_map(|id| id.to_be_bytes()));
                let request = policy
                    .approve(Protocol::Uds, poll.module.target(), &payload)
                    .map_err(PollError::Rejected)?;
                Ok((ids, request))
            })
            .collect::<Result<_, PollError>>()?;
        Ok(Self {
            poll,
            lengths,
            parts,
        })
    }

    fn read<T: Transport + ?Sized>(
        &self,
        transport: &mut T,
        timing: Timing,
    ) -> Result<DidSample, PollError> {
        Ok(DidSample {
            module: self.poll.module.clone(),
            result: self.read_parts(transport, timing)?,
        })
    }

    // The parts' answers put together as one request's would read. A module refuses a request as
    // out of range only when it supports none of its DIDs (ISO 14229-1), so such a part's DIDs
    // are left out, unless that leaves nothing. Any other failure is the module's answer, and
    // nothing more is asked: after silence a late refusal, which names no DID, could pass for the
    // next part's.
    fn read_parts<T: Transport + ?Sized>(
        &self,
        transport: &mut T,
        timing: Timing,
    ) -> Result<Result<DidsData, ReadError>, PollError> {
        let mut found = DidsData {
            split: Vec::new(),
            left_out: Vec::new(),
            unsplit: Vec::new(),
        };
        let mut refused = None;
        for (ids, request) in &self.parts {
            let answer = ask(
                transport,
                request,
                self.poll.module.response_id,
                timing,
                |reply| split(reply, ids, &|did| self.lengths.get(&did).copied()),
            )?;
            match answer {
                Ok(mut part) => {
                    found.split.append(&mut part.split);
                    found.left_out.append(&mut part.left_out);
                    found.unsplit = part.unsplit;
                }
                Err(e @ ReadError::Reply(ReplyError::Negative(refusal)))
                    if refusal.nrc == Nrc::RequestOutOfRange =>
                {
                    found.left_out.extend(ids);
                    refused = Some(e);
                }
                Err(e) => return Ok(Err(e)),
            }
        }
        Ok(match refused {
            Some(e) if found.split.is_empty() && found.unsplit.is_empty() => Err(e),
            _ => Ok(found),
        })
    }
}

// One ECU's reply to a request for `requested`: exactly the PIDs it answered, each asked for and
// named once, and nothing else. An ECU leaves out the PIDs it doesn't support, so a requested PID
// may be missing. Any other reply, a cut-off one included, is no answer at all.
fn decode_batch(payload: &[u8], requested: &[u8]) -> Result<Vec<(u8, PidValue)>, ReplyError> {
    let mut values: Vec<(u8, PidValue)> = Vec::with_capacity(requested.len());
    for reading in obd::decode_current_data(payload)? {
        let reading = reading?;
        if !requested.contains(&reading.pid) || values.iter().any(|(pid, _)| *pid == reading.pid) {
            return Err(ReplyError::Malformed);
        }
        let value = match reading.value {
            Value::Quantity { value, unit } => PidValue::Quantity { value, unit },
            Value::Raw(data) => PidValue::Raw(data.to_vec()),
            Value::Supported(_) => return Err(ReplyError::Malformed),
        };
        values.push((reading.pid, value));
    }
    Ok(values)
}

/// When the next poll is due, given that the last one `started` and the time is `now`.
///
/// That is `interval` after `started`, or `now` if that has passed, so a poll that took longer
/// than the interval is followed by one at once, not by a run of them to catch up. `interval` is
/// capped at [`LONGEST_INTERVAL`] so the sum can't overflow, and an interval of zero is due `now`.
/// The caller sleeps until the result, and passes the new poll's start next time.
#[must_use]
pub fn next_due(started: Instant, interval: Duration, now: Instant) -> Instant {
    started
        .checked_add(interval.min(LONGEST_INTERVAL))
        .map_or(now, |due| due.max(now))
}
