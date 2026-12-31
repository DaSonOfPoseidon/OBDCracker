//! One simulated module: answers requests the way a UDS ECU with optional OBD-II support does.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use obdcracker_core::response::Nrc;

use crate::FixtureError;
use crate::fixture::{DtcService, decodes_exactly};

/// A module's diagnostic session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Session {
    /// The session a module starts in.
    Default,
    /// The extended diagnostic session, which unlocks more reads.
    Extended,
}

/// A way to make a module misbehave, for testing code that reads its replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Never answer.
    Silent,
    /// Cut every reply to this many bytes. `Truncate(0)` drops replies, like `Silent`.
    Truncate(usize),
    /// Change every reply's first byte so it answers another service.
    WrongSid,
}

#[derive(Debug, Default)]
pub(crate) struct Obd {
    // Bitmap PIDs are computed from these. A PID in `sequences` is in here too, holding its
    // first value, so the bitmaps list it.
    pub(crate) pids: BTreeMap<u8, Vec<u8>>,
    // Mode 01 PIDs whose value changes on each request that names them.
    pub(crate) sequences: BTreeMap<u8, Sequence>,
    // Item count and data bytes.
    pub(crate) info: BTreeMap<u8, (u8, Vec<u8>)>,
    pub(crate) dtcs: Vec<u16>,
    // The modes below answer only where the fixture lists them: `None` is "not supported", and an
    // empty list is a reply with nothing in it.
    pub(crate) pending_dtcs: Option<Vec<u16>>,
    pub(crate) permanent_dtcs: Option<Vec<u16>>,
    pub(crate) freeze_frame: Option<FreezeFrame>,
    pub(crate) monitor_ids: Option<BTreeSet<u8>>,
}

#[derive(Debug)]
pub(crate) struct Sequence {
    // Never empty.
    values: Vec<Vec<u8>>,
    // How many requests have named the PID.
    served: usize,
}

// Freeze frame 0. The cause is PID 02; `None` says P0000, no frame.
#[derive(Debug, Default)]
pub(crate) struct FreezeFrame {
    pub(crate) cause: Option<u16>,
    pub(crate) pids: BTreeMap<u8, Vec<u8>>,
}

#[derive(Debug)]
pub(crate) struct Did {
    pub(crate) id: u16,
    pub(crate) data: Result<Vec<u8>, u8>,
    pub(crate) extended_only: bool,
    pub(crate) pending: u8,
}

#[derive(Debug)]
pub(crate) struct RawReply {
    pub(crate) request: Vec<u8>,
    pub(crate) reply: Vec<u8>,
    pub(crate) pending: u8,
}

/// One simulated module.
#[derive(Debug)]
pub struct Ecu {
    pub(crate) name: String,
    pub(crate) request_id: u32,
    pub(crate) response_id: u32,
    pub(crate) address: Option<u8>,
    pub(crate) obd: Option<Obd>,
    // Whether it says nothing to anything but the OBD-II modes.
    pub(crate) obd_only: bool,
    pub(crate) dids: Vec<Did>,
    pub(crate) dtc: DtcService,
    pub(crate) raw: Vec<RawReply>,
    // The code it refuses every request with that its raw replies and OBD-II data don't answer,
    // if it takes no UDS service.
    pub(crate) refuses_with: Option<Nrc>,
    pub(crate) session: Session,
    pub(crate) fault: Option<Fault>,
    pub(crate) s3: Duration,
    pub(crate) last_request: Instant,
}

/// S3server, ISO 14229-2: a module leaves a non-default session after 5 s without a request.
pub(crate) const S3_DEFAULT: Duration = Duration::from_secs(5);

const NEGATIVE: u8 = 0x7F;
const POSITIVE_OFFSET: u8 = 0x40;
// P2 50 ms, P2* 5000 ms in 10 ms units (ISO 14229-2 defaults).
const SESSION_TIMING: [u8; 4] = [0x00, 0x32, 0x01, 0xF4];
const SUPPRESS_POSITIVE: u8 = 0x80;

fn negative(sid: u8, nrc: Nrc) -> Vec<u8> {
    vec![NEGATIVE, sid, nrc.code()]
}

fn one(reply: Vec<u8>) -> Vec<Vec<u8>> {
    vec![reply]
}

impl Ecu {
    /// The module's name in the profile, such as `engine`, or `obd 7E0` for an `[[obd_ecu]]`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The module's current diagnostic session. A non-default session falls back to the default
    /// one after S3 without a request (see [`Ecu::set_s3`]).
    #[must_use]
    pub fn session(&self) -> Session {
        if self.last_request.elapsed() >= self.s3 {
            Session::Default
        } else {
            self.session
        }
    }

    /// Sets S3, how long the module stays in a non-default session without a request: 5 s by
    /// default (ISO 14229-2).
    pub fn set_s3(&mut self, s3: Duration) {
        // A session that already ran out stays out, whatever the new S3.
        self.session = self.session();
        self.s3 = s3;
    }

    /// Makes the module misbehave from now on, or behave again with `None`.
    pub fn set_fault(&mut self, fault: Option<Fault>) {
        self.fault = fault;
    }

    /// Makes mode 01 PID `pid` answer `values[0]` to the first request that names it,
    /// `values[1]` to the next, and so on, then the last value to every request after that. Each
    /// value is the PID's data, as a fixture's `[ecu.obd.pids]` gives it. A request for several
    /// PIDs advances each PID it names once. The PID is listed in the module's supported-PID
    /// bitmaps, and replaces any fixed value or earlier sequence it had, which starts over.
    ///
    /// # Errors
    ///
    /// [`FixtureError::NotObd`] for a module with no OBD-II data, and [`FixtureError::Value`] for
    /// no values, a bitmap PID (those are computed), or a value that isn't exactly one reading of
    /// the PID (the length SAE J1979 gives it; a PID this crate doesn't decode takes any length).
    /// Nothing changes then.
    pub fn set_pid_sequence(&mut self, pid: u8, values: Vec<Vec<u8>>) -> Result<(), FixtureError> {
        let Some(obd) = &mut self.obd else {
            return Err(FixtureError::NotObd(self.name.clone()));
        };
        let bad = |why: &str| FixtureError::Value(format!("PID {pid:02X}: {why}"));
        let Some(first) = values.first() else {
            return Err(bad("a sequence needs at least one value"));
        };
        if pid.is_multiple_of(0x20) {
            return Err(bad("bitmap PIDs are computed"));
        }
        if !values.iter().all(|value| decodes_exactly(pid, value)) {
            return Err(bad("wrong data length for this PID (SAE J1979)"));
        }
        obd.pids.insert(pid, first.clone());
        obd.sequences.insert(pid, Sequence { values, served: 0 });
        Ok(())
    }

    pub(crate) fn has_obd(&self) -> bool {
        self.obd.is_some()
    }

    pub(crate) fn answer(&mut self, request: &[u8], functional: bool) -> Vec<Vec<u8>> {
        // Fall back first if S3 ran out, then restart it.
        self.session = self.session();
        self.last_request = Instant::now();
        let mut replies = self.handle(request, functional);
        // ISO 14229-1: a functionally addressed request gets no "not supported" or "out of
        // range" refusal; the module stays silent instead.
        if functional {
            replies.retain(|reply| {
                !matches!(
                    reply.as_slice(),
                    [0x7F, _, 0x11 | 0x12 | 0x31 | 0x7E | 0x7F]
                )
            });
        }
        match self.fault {
            None => {}
            Some(Fault::Silent) => replies.clear(),
            Some(Fault::Truncate(len)) => replies.iter_mut().for_each(|r| r.truncate(len)),
            Some(Fault::WrongSid) => replies.iter_mut().for_each(|r| {
                if let Some(sid) = r.first_mut() {
                    *sid = sid.wrapping_add(1);
                }
            }),
        }
        replies.retain(|r| !r.is_empty());
        replies
    }

    fn handle(&mut self, request: &[u8], functional: bool) -> Vec<Vec<u8>> {
        let Some((&sid, data)) = request.split_first() else {
            return Vec::new();
        };
        if let Some(raw) = self.raw.iter().find(|raw| raw.request == request) {
            let mut replies = vec![negative(sid, Nrc::ResponsePending); usize::from(raw.pending)];
            replies.push(raw.reply.clone());
            return replies;
        }
        match sid {
            0x01 | 0x02 | 0x03 | 0x06 | 0x07 | 0x09 | 0x0A => match &mut self.obd {
                Some(obd) if obd.supports(sid) => obd.answer(sid, data).into_iter().collect(),
                // A module without OBD-II stays out of broadcast requests.
                None if functional => Vec::new(),
                // A broadcast gets no "not supported" refusal (`answer` drops it), so a module's
                // own code is only for a request to it.
                _ => {
                    let own = self.refuses_with.filter(|_| !functional);
                    one(negative(sid, own.unwrap_or(Nrc::ServiceNotSupported)))
                }
            },
            _ if self.obd_only => Vec::new(),
            _ if let Some(nrc) = self.refuses_with => one(negative(sid, nrc)),
            0x10 => self.session_control(data),
            0x19 => self.read_dtc_information(data),
            0x22 => self.read_dids(data),
            0x3E => tester_present(data),
            _ => one(negative(sid, Nrc::ServiceNotSupported)),
        }
    }

    fn session_control(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let &[sub] = data else {
            return one(negative(0x10, Nrc::IncorrectMessageLength));
        };
        let session = sub & !SUPPRESS_POSITIVE;
        self.session = match session {
            0x01 => Session::Default,
            0x03 => Session::Extended,
            _ => return one(negative(0x10, Nrc::SubFunctionNotSupported)),
        };
        if sub & SUPPRESS_POSITIVE != 0 {
            return Vec::new();
        }
        let mut reply = vec![0x50, session];
        reply.extend(SESSION_TIMING);
        one(reply)
    }

    fn read_dtc_information(&self, data: &[u8]) -> Vec<Vec<u8>> {
        let Some((&raw, args)) = data.split_first() else {
            return one(negative(0x19, Nrc::IncorrectMessageLength));
        };
        let sub = raw & !SUPPRESS_POSITIVE;
        if matches!(sub, 0x04 | 0x06) {
            return self.dtc_detail(raw, args);
        }
        let mask = match (sub, args) {
            (0x01 | 0x02, &[mask]) => mask,
            (0x0A, []) => 0xFF,
            (0x01 | 0x02 | 0x0A, _) => return one(negative(0x19, Nrc::IncorrectMessageLength)),
            _ => return one(negative(0x19, Nrc::SubFunctionNotSupported)),
        };
        if !self.dtc.reports.contains(&sub) {
            return one(negative(0x19, Nrc::SubFunctionNotSupported));
        }
        let mut replies = vec![negative(0x19, Nrc::ResponsePending); usize::from(self.dtc.pending)];
        // ISO 14229-1: after response-pending the positive reply is sent even with the bit set.
        if raw & SUPPRESS_POSITIVE != 0 && self.dtc.pending == 0 {
            return Vec::new();
        }
        let availability = self.dtc.availability;
        let matching = self
            .dtc
            .dtcs
            .iter()
            .filter(|&&(_, status)| sub == 0x0A || status & availability & mask != 0);
        let mut reply = vec![0x59, sub, availability];
        if sub == 0x01 {
            // The fixture refuses more than u16::MAX DTCs, so this never saturates.
            let count = u16::try_from(matching.count()).unwrap_or(u16::MAX);
            reply.push(self.dtc.format);
            reply.extend(count.to_be_bytes());
        } else {
            for &(code, status) in matching {
                reply.extend(&code.to_be_bytes()[1..]);
                reply.push(status);
            }
        }
        replies.push(reply);
        replies
    }

    // A DTC's snapshots (0x04) or extended data (0x06). The fixture holds no records, so a DTC
    // in its table is answered with its status and none; any other is out of range.
    fn dtc_detail(&self, raw: u8, args: &[u8]) -> Vec<Vec<u8>> {
        let sub = raw & !SUPPRESS_POSITIVE;
        // ISO 14229-1 checks the subfunction is supported before the message's full length.
        if !self.dtc.reports.contains(&sub) {
            return one(negative(0x19, Nrc::SubFunctionNotSupported));
        }
        let &[high, mid, low, _record] = args else {
            return one(negative(0x19, Nrc::IncorrectMessageLength));
        };
        let code = u32::from_be_bytes([0, high, mid, low]);
        let Some(&(_, status)) = self.dtc.dtcs.iter().find(|&&(dtc, _)| dtc == code) else {
            return one(negative(0x19, Nrc::RequestOutOfRange));
        };
        let mut replies = vec![negative(0x19, Nrc::ResponsePending); usize::from(self.dtc.pending)];
        // ISO 14229-1: after response-pending the positive reply is sent even with the bit set.
        if raw & SUPPRESS_POSITIVE != 0 && self.dtc.pending == 0 {
            return Vec::new();
        }
        replies.push(vec![0x59, sub, high, mid, low, status]);
        replies
    }

    fn read_dids(&self, data: &[u8]) -> Vec<Vec<u8>> {
        let (ids, partial) = data.as_chunks::<2>();
        if ids.is_empty() || !partial.is_empty() {
            return one(negative(0x22, Nrc::IncorrectMessageLength));
        }
        let mut reply = vec![0x22 + POSITIVE_OFFSET];
        let mut pending = 0;
        let mut found = false;
        for &id in ids {
            let id = u16::from_be_bytes(id);
            let readable = self.dids.iter().find(|did| {
                did.id == id && (!did.extended_only || self.session == Session::Extended)
            });
            if let Some(did) = readable {
                let data = match &did.data {
                    Ok(data) => data,
                    // ISO 14229-1 checks conditions for the whole request.
                    Err(nrc) => {
                        let mut replies =
                            vec![negative(0x22, Nrc::ResponsePending); usize::from(did.pending)];
                        replies.push(vec![NEGATIVE, 0x22, *nrc]);
                        return replies;
                    }
                };
                found = true;
                pending = pending.max(did.pending);
                reply.extend(id.to_be_bytes());
                reply.extend(data);
            }
        }
        // ISO 14229-1: unsupported DIDs are left out; if none is supported, the request is refused.
        if !found {
            return one(negative(0x22, Nrc::RequestOutOfRange));
        }
        let mut replies = vec![negative(0x22, Nrc::ResponsePending); usize::from(pending)];
        replies.push(reply);
        replies
    }
}

fn tester_present(data: &[u8]) -> Vec<Vec<u8>> {
    match *data {
        [0x00] => one(vec![0x7E, 0x00]),
        [SUPPRESS_POSITIVE] => Vec::new(),
        [_] => one(negative(0x3E, Nrc::SubFunctionNotSupported)),
        _ => one(negative(0x3E, Nrc::IncorrectMessageLength)),
    }
}

impl Obd {
    fn supports(&self, sid: u8) -> bool {
        match sid {
            0x02 => self.freeze_frame.is_some(),
            0x06 => self.monitor_ids.is_some(),
            0x07 => self.pending_dtcs.is_some(),
            0x0A => self.permanent_dtcs.is_some(),
            _ => true,
        }
    }

    // OBD-II modules don't answer what they don't support, so this is None then.
    fn answer(&mut self, sid: u8, data: &[u8]) -> Option<Vec<u8>> {
        let mut reply = vec![sid + POSITIVE_OFFSET];
        match (sid, data) {
            (0x01, pids) if (1..=6).contains(&pids.len()) => {
                for &pid in pids {
                    if let Some(bitmap) = self.pid_bitmap(pid) {
                        reply.push(pid);
                        reply.extend(bitmap);
                    } else if let Some(value) = self.current_value(pid) {
                        reply.push(pid);
                        reply.extend(value);
                    }
                }
                self.advance_sequences(pids);
            }
            (0x03, []) => dtc_list(&mut reply, &self.dtcs),
            (0x07, []) => dtc_list(&mut reply, self.pending_dtcs.as_ref()?),
            (0x0A, []) => dtc_list(&mut reply, self.permanent_dtcs.as_ref()?),
            (0x02, &[pid, FRAME]) => {
                let frame = self.freeze_frame.as_ref()?;
                reply.extend([pid, FRAME]);
                if pid == CAUSE_PID {
                    reply.extend(frame.cause.unwrap_or(0).to_be_bytes());
                } else if let Some(bits) = frame.pid_bitmap(pid) {
                    reply.extend(bits);
                } else {
                    reply.extend(frame.pids.get(&pid)?);
                }
            }
            (0x06, &[mid]) => {
                let bits = bitmap_page(self.monitor_ids.as_ref()?.iter().copied(), mid)?;
                reply.push(mid);
                reply.extend(bits);
            }
            (0x09, [0x00]) => {
                let bits = bitmap(0x00, self.info.keys().copied(), false);
                if bits == 0 {
                    return None;
                }
                reply.push(0x00);
                reply.extend(bits.to_be_bytes());
            }
            (0x09, &[pid]) => {
                let (count, data) = self.info.get(&pid)?;
                reply.extend([pid, *count]);
                reply.extend(data);
            }
            _ => return None,
        }
        (reply.len() > 1).then_some(reply)
    }

    // A mode 01 PID's data for this request. A sequence doesn't move on here, so a PID named
    // twice in one request answers the same value twice.
    fn current_value(&self, pid: u8) -> Option<Vec<u8>> {
        let Some(sequence) = self.sequences.get(&pid) else {
            return self.pids.get(&pid).cloned();
        };
        let last = sequence.values.len() - 1;
        Some(sequence.values[sequence.served.min(last)].clone())
    }

    // Moves each sequence the request named on to its next value, once however often it was named.
    fn advance_sequences(&mut self, pids: &[u8]) {
        for (pid, sequence) in &mut self.sequences {
            if pids.contains(pid) {
                sequence.served = sequence.served.saturating_add(1);
            }
        }
    }

    // The 4 data bytes of a mode 01 bitmap PID (0x00, 0x20, …), if the module supports it:
    // 0x00 whenever it has any PID, a later one when it has a PID above it.
    fn pid_bitmap(&self, pid: u8) -> Option<[u8; 4]> {
        // A module with no PIDs doesn't answer mode 01 at all.
        if self.pids.is_empty() {
            return None;
        }
        bitmap_page(self.pids.keys().copied(), pid)
    }
}

impl FreezeFrame {
    // The cause (PID 02) is always in the frame.
    fn pid_bitmap(&self, pid: u8) -> Option<[u8; 4]> {
        bitmap_page(self.pids.keys().copied().chain([CAUSE_PID]), pid)
    }
}

// The mode 03, 07 or 0A reply after its service ID: the count, then each code.
fn dtc_list(reply: &mut Vec<u8>, dtcs: &[u16]) {
    // The fixture refuses more than 255 codes, so this never saturates.
    reply.push(u8::try_from(dtcs.len()).unwrap_or(u8::MAX));
    for dtc in dtcs {
        reply.extend(dtc.to_be_bytes());
    }
}

// The 4 data bytes of a bitmap at `base` (0x00, 0x20, …) over `ids`, if there is one: 0x00 always,
// a later one when there is an ID above it.
fn bitmap_page(ids: impl Iterator<Item = u8> + Clone, base: u8) -> Option<[u8; 4]> {
    if !base.is_multiple_of(0x20) || !(base == 0 || ids.clone().any(|id| id > base)) {
        return None;
    }
    let more = ids.clone().any(|id| u16::from(id) > u16::from(base) + 0x20);
    Some(bitmap(base, ids, more).to_be_bytes())
}

const FRAME: u8 = 0;
const CAUSE_PID: u8 = 0x02;

// Bit 31 is PID base+1 and bit 0 is base+0x20 (set by `next`), as SAE J1979 gives it.
fn bitmap(base: u8, pids: impl Iterator<Item = u8>, next: bool) -> u32 {
    let mut bits = u32::from(next);
    for pid in pids {
        if let Some(offset @ 1..=31) = pid.checked_sub(base) {
            bits |= 1 << (32 - u32::from(offset));
        }
    }
    bits
}

#[cfg(test)]
mod tests {
    use obdcracker_profile::Profile;

    use crate::SimBus;

    // The policy sends UDS only to physical IDs today, so this calls the module directly.
    #[test]
    fn functional_uds_requests_get_no_not_supported_refusals() {
        let coding = "[[ecu]]\nmodule = \"engine\"\n[[ecu.did]]\nid = 0x0600\n\
                      hex = \"01 02 03 04 05 06 07 08 09 0A\"\nsession = \"extended\"\n";
        let mut bus = SimBus::new(&Profile::builtin("a7").unwrap(), coding).unwrap();
        let engine = bus.ecu_mut("engine").unwrap();
        // ISO 14229-1: a functionally addressed request gets no NRC 0x11, 0x12, 0x31, 0x7E or
        // 0x7F. The coding DID 0x0600 needs the extended session.
        for request in [
            &[0x22, 0x12, 0x34][..],
            &[0x19, 0x04, 0x00, 0x00, 0x00, 0xFF],
            &[0x10, 0x05],
            &[0x22, 0x06, 0x00],
            &[0x2E, 0x06, 0x00, 0x01],
        ] {
            assert_eq!(
                engine.answer(request, true),
                Vec::<Vec<u8>>::new(),
                "{request:02X?}"
            );
            assert_eq!(engine.answer(request, false).len(), 1, "{request:02X?}");
        }
        // Other refusals are still sent.
        assert_eq!(engine.answer(&[0x19, 0x02], true), [[0x7F, 0x19, 0x13]]);
    }
}
