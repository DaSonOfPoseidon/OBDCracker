# Scanning

How `scan`, `scan_with` and `sweep_dids` (in `crates/obdcracker-transport`) read a car. Everything here is read-only:
every request is approved by the policy before the first is sent. The audit log (the `Audited` wrapper, which the CLI
uses; a library caller must wrap the transport itself) records each one before it goes out.

## Module discovery

OBD-II emissions ECUs are found by broadcast: the mode 01 bitmap chain (PID 00, 20, ...), each mode 01 value PID
a bitmap advertises, mode 09 PIDs 00 and 0A and modes 03, 07 and 0A go to the functional address, and every CAN ID that
answers is an ECU. The freeze frame (mode 02, frame 0) and the mode 06 monitor-ID bitmaps are then broadcast too, and their
replies kept only for the ECUs found so far (none known, none sent). The policy approves every mode 01 PID up front, but one no bitmap lists is never sent. Other modules are
not discovered by `scan`; the caller gives it the modules to read (from a vehicle profile). `discover` looks for them
with one `22 F1 87` to each candidate request ID, or to each extended address behind a shared one
(`Profile::candidates_extended`), where only a reply from that address counts.

Mode 09 PIDs 0A (04 and 06 in `fingerprint`, 02 in `read_vin`) and modes 03, 07 and 0A can have long, multi-frame replies. Where the transport
says broadcasts can overflow (`Transport::broadcasts_can_overflow`: the ELM driver on every plain ELM327, and on an STN
below 115200 baud; [details](elm327.md#timing)), `scan_with`, `fingerprint` and `read_vin` ask each ECU already known for them by
its own request ID (0x7E0..=0x7E7), in ascending reply ID order, instead of broadcasting. `scan_with` knows the ECUs
from the bitmaps and the reply to mode 09 PID 00; `fingerprint` and `read_vin` broadcast mode 01 PID 00 first. An ECU
that doesn't answer is left out as in a broadcast, so it shows as `NoReply` in `scan` and isn't listed in `fingerprint`
or returned by `read_vin`. If the
policy gives one of the ECUs no request of its own on its ISO 15765-4 reply ID (a vehicle profile leaves out its
request ID, or gives it another reply ID), or no ECU has answered yet, that read is the broadcast. Every other
transport, a dry run included (it has no adapter to judge), sends the broadcasts alone: for `read_vin` and the CLI's
`vin`, the one `09 02`. `read_vin` returns each reply undecoded, because an ECU with no VIN may
refuse a request of its own where it stayed silent for the broadcast. Only these three do this: any other broadcast of a
long request can still overflow a slow link, so a caller sending its own should ask each ECU by its own request ID
where `broadcasts_can_overflow` is true.

Supported PIDs are read as a chain of bitmaps (PID 00, 20, 40, ... E0). Each ECU's chain follows only the bitmaps
that ECU says it supports, and ends at a bitmap that is missing or garbled even while another ECU's chain keeps the
requests going. A bad first bitmap makes the ECU's whole PID list an error; a bad later one cuts the list short
(`ObdEcu::pids_cut_short`) and no PID from that page on is read. Which PIDs get asked depends on the bitmaps, so all
256 mode 01 requests are approved up front.

The order is fixed: the mode 01 bitmaps and PIDs, mode 09, mode 03, mode 07, mode 0A, then mode 02 and mode 06. A failed
read loses only its own value (`ObdEcu::monitor_status` is decoded from the mode 01 PID 01 reply already read, with no
request of its own). A refusal of mode 07 or 0A as not supported (NRC 0x11) is an error that
`ReadError::is_not_supported` tells from the others. The freeze frame reads the cause (`02 02 00`) first and stops there
for an ECU that says P0000 or refuses the mode; for one with a frame it follows that frame's bitmaps (`02 00 00`,
`02 20 00`, ...) and reads each PID in them the way mode 01's are read (a bad PID is that PID's error, a bad later bitmap
cuts the list short, `FreezeFrame::pids_cut_short`). The mode 06 bitmaps (`06 00`, `06 20`, ...) are followed the same way
(`ObdEcu::monitor_ids_cut_short`); the test results behind the monitor IDs aren't read (#345). All 256 requests of
each of modes 01 and 02 are approved up front.

## DID batching

Each module is read for `SCAN_DIDS`, then the DIDs its profile adds (`ScanModule::extra_dids`), each once. A DID
takes its first extra entry's length and session, and its format unless ISO 14229-1 makes it text (`did::is_text`);
F190 must be a VIN or the placeholder for none.

DIDs with a known length are read up to three in one `22` request (7 bytes, one CAN frame, which every adapter driver
can send; an adapter that echoes as it reads could take more, but a scan doesn't use that yet), and as many as fit in `MAX_REPLY` (4095 bytes, the most a short ISO-TP first frame declares) of reply. A module with an extended address is
asked for at most two a request: its address byte leaves 6 bytes in a frame, and an ELM327 sends it no longer one. A multi-DID reply doesn't say where each value
ends, so the layout comes from the profile's lengths. The module may leave out DIDs it doesn't support, but those it
sends must come in the order asked, each at its length, with nothing left over; anything else is malformed.

DIDs a batch left out, and all of them if the batch was refused or didn't fit, are read again one at a time. These
single reads must be exactly the profile's length. The batch's reply can arrive late (after a timeout, or after a late
refusal to an earlier read was taken for its answer, since refusals echo no DID) and pass for the first DID's answer
with the others' bytes as its value. A value of another length, such as another ECU variant's, is malformed until the
profile is fixed. A DID with length 0 is read alone, as every DID value has at least one byte.

`ModuleScan::answered` is true if the module said anything at all, a refusal included, including a batch that was
answered and then read again singly, so it can be true while every value is `NoReply`.

## DTCs

Scan asks for DTCs with `FAULT_MASK` (0xAF): failed, failed this cycle, pending, confirmed, failed since last clear
and warning lamp. The "not tested" bits are left out, since with them a module lists every DTC it has never tested,
which on the A7 is its whole table (#49). Only status bits the module says it supports count, so a module that
ignores the mask can't list untested DTCs.

### DTC detail

With `ScanOptions::dtc_detail`, `scan_with` then reads each listed DTC's snapshot records (`19 04 <DTC> FF`) and
extended data records (`19 06 <DTC> FF`) with `read_dtc_detail`, one DTC after another in the order the module listed
them, and a DTC it lists twice once. Nothing is sent for a module whose DTC list wasn't read (`ModuleScan::dtc_details`
is `None`) or lists none (`Some` of an empty list). These reads come after everything else for the module, the
extended-session DIDs included, so a read that goes unanswered leaves nothing to read after it.

A module that says it is busy (NRC 0x21) to either read, or leaves one unanswered, gets no more of them: the busy one
is still on the read, and a late answer to the unanswered one could pass for the next DTC's. The entry that stopped it
is the last in `dtc_details`, so a list shorter than `dtcs` is a stop, and the entry says why (`DtcDetail::busy`,
`DtcDetail::out_of_step`). A read that went unanswered also leaves the connection out of step for the next request, as
for `dtc`. A reply that names another DTC than the one asked for isn't an answer either (it may be a late one), so it
is a stop of the same kind. A refusal of one read doesn't stop the other, or the next DTC: the A7 gateway refused the
snapshot read with `7F 19 13` and answered the extended data with no records (#124).

The records are as the module sent them (`dtc` explains how to read them, and `Profile::split_extended_data` splits the
extended data the profile lays out), and `dtc_details` isn't part of `diff`, since snapshots and counters change between
runs.

## Gateway list

When the vehicle profile has a `[gateway_list]` and its gateway answered the scan, scan sends two more reads to it:
`22 <addresses>` and, if the profile gives one, `22 <request_ids>` (`22 2A 2A` and `22 2A 2C` on the A7), in the
default session. Both are approved before the first is sent. The address table's slot count is its reply's data
length, and nothing checks that against the profile: the table must have at least one non-zero address. The request ID
table must hold exactly two bytes for each address-table slot. A request ID table that fails loses only the request IDs
(a warning); an address table that fails loses the list. After an unanswered read nothing more is sent to the gateway.
The A7's tables (#124) have 80 slots: 73 addresses (03 and 17 twice) and 8 request IDs. See [profiles](profiles.md#gateway-list).

## Extended session and TesterPresent

`scan` never enters the extended session, so it reports DIDs whose profile session is extended as
`ReadError::NeedsExtendedSession`. `scan_with` reads them when given `ScanOptions::extended`: then a module that has
such DIDs and answered something in the default session is put in the extended session after its other reads
(`10 03`), kept there with `TesterPresent` (`3E 00`) and returned to the default session (`10 01`). A module that
answered nothing isn't there, so no session is entered for it. `sweep_dids` doesn't consult profile sessions: without
`SweepOptions::extended` every DID is read in the default session, and with it the whole range is read in the
extended one.

The session's own requests are approved before anything is sent, and the policy must know the module's reply ID
(narrow it with the vehicle profile), or `FingerprintError::Session` is returned with nothing sent.

A module drops back to the default session on its own after S3 without a request (`S3::timeout`, 5 s by default,
S3server in ISO 14229-2). Nothing runs in the background, because a keepalive can't go out while a request is waiting
for its reply on the same adapter. `ExtendedSession::keep_alive` is called before each request: it sends
`TesterPresent` once `S3::keepalive` (2 s by default, S3client) has passed since the module last accepted a request.
If the session may have lapsed, it and `exchange` enter the session again first. Anything tied to the session, such as
security access, would be lost then; reads aren't.

The session is trusted only until halfway between `keepalive` and `timeout` (3.5 s by default). A request takes time to
reach the module, so one sent later could arrive after the module left the session, and a module in the default
session answers `TesterPresent` too, so that wouldn't show. From then on the session is entered again instead. Any S3
values are safe, they only change what's sent: with `keepalive` at or above `timeout`, `TesterPresent` is never sent
and the session is entered again once `timeout` has passed; a zero `keepalive` sends `TesterPresent` on every call; a
zero `timeout` enters the session again before every request.

Time is measured from just before each request the module accepted was sent, or from later if the transport can
bound when the answer left the bus (`Response::bus_time`). The module restarts S3 when it has sent its answer, which is
somewhere between the request and when the answer arrives, and an ELM adapter can take seconds to print a long one.
Without a bus time, an answer that took longer than the margin is followed by a new `10 03` before the next request,
even though response-pending replies kept the session alive meanwhile. The ELM driver gives a bus time on a serial
link, a lower bound that is never later than the answer left the bus
([`docs/elm327.md#when-a-reply-left-the-bus`](elm327.md#when-a-reply-left-the-bus)). The session ignores a bus time
before the request or after now. A late `10 03` costs session state, never a read sent into the default session. A
refused or unanswered request doesn't restart the clock: after a refused `10 03` the module is still in the default
session, and a `3E 00` would keep it there. Only a positive answer counts.

The module's positive answer to `10 03` gives its P2 and P2* for the session. Where they're longer than ISO 14229-2's
defaults (50 ms, 5 s), the session adds the difference to the caller's `Timing`, keeping any allowance the caller made
for its adapter. Older servers answer a bare `50 03`, which keeps the caller's timing.

`TesterPresent` is sent as `3E 00`, not with the suppress-positive-response bit (`3E 80`): a suppressed request that
succeeds gets no reply, so an ELM adapter would wait out its whole timeout every time.

Leaving: dropping an `ExtendedSession` sends `10 01` once and can't report a failure; `end` reports it, and retries
`10 01` once unless the module accepted or plainly refused it (`7F 10 <NRC>`, a definite answer that it stayed where it
was). An adapter failure on the first try is returned however the retry goes, as the adapter's state is unknown. A
retry that works sets `Left::out_of_step`: the first try's late `50 01` may have answered it, leaving the retry's own
answer queued, and a later `7F 10` can't be told apart from it. A retry that fails is `SessionError::Retried`, for the
same reason. If
entry wasn't confirmed (anything but a plain refusal; the module may have switched and only its reply been lost), the
session sends `10 01` straight away, and `SessionError::Unconfirmed` means that failed too: the module may stay in the
extended session until S3 runs out.

## When a session fails

A failure to enter, keep or use the session loses only the values it was for; values already read stay. The exception
is an adapter failure, which makes `scan_with` return an error with no `Scan`.

| Failure | Effect |
|---|---|
| The module doesn't answer (timeout) | those DIDs are `NoReply` |
| Response pending past the limit | those DIDs are `StillPending` |
| The module refuses `10 03` or `3E 00`, or its answer's timing can't be decoded | those DIDs are `SessionRefused` with the reply |
| `10 03` unconfirmed, then `10 01` unconfirmed | as the entry's failure; the module leaves the session itself after S3 |
| The adapter fails | the scan stops with an error |
| The policy lacks the reply ID or refuses a session request | `FingerprintError::Session` or `Rejected`, nothing sent |

A module that doesn't confirm `10 01` at the end is left to return after S3.

## Sweeps

`sweep_dids` sends one `22` per DID over a range (up to 65 536). It keeps what it found when it stops.

- A DID refused as out of range (NRC 0x31) isn't there and isn't listed.
- A DID with no final answer (no reply, or response-pending past `Timing::max_pending`) is listed as `NoReply` or
  `StillPending` once the module answers a later read or the range ends. If the sweep stops first, those reads aren't
  listed and `Stop::at` is the first of them: at `QUIET_LIMIT` (3) in a row, which means the module is gone or stuck,
  when the adapter fails, or when the extended session's keepalive or re-entry fails.
- UDS refusals don't name the DID. After an unanswered read, a later refusal or undecodable reply may be the late
  answer to it, even past answers that were plainly this connection's own, so the sweep stops (`Why::Unmatched`) with
  `Stop::at` on that DID. `Sweep::out_of_step` says a read or a session request went without a definite answer, so
  connect again before reading from the module again.
- A refusal of `22` itself (service not supported, in this session or at all, bad format, or busy) stops the sweep:
  every later read would get the same, and asking the next DID at once would only keep a busy module busy.
- A general reject (NRC 0x10) gives no reason, so it may be every DID's answer: that DID is listed and the sweep stops
  before the next, so going on always gets further.
- With `SweepOptions::extended`, the extended session's keepalive or re-entry may fail before a read goes out. That DID
  isn't reported to `progress` and the sweep stops there, since a caller checkpointing on progress would otherwise
  skip it. Resume from `Stop::at`.
- With `SweepOptions::patient`, the transport waits longer for each reply (`Transport::patient`), so a module's slow
  answer lands on the read it answers instead of the next. Nothing extra is sent: asking the DID again after a
  timeout would leave one of its two answers queued for the next read. Patience is set after every request is
  approved and ends afterwards whatever happens. Failing to set it stops the sweep before anything is sent, and
  failing to end it is a `Why::Adapter` stop.
- With `SweepOptions::voltage_watch`, the supply voltage is read again (`Transport::supply_voltage`) before every
  `interval`th read of the sweep (keepalives aren't counted, and a sweep of `interval` reads or fewer is never
  checked). A reading under the watch's refusal threshold stops the sweep before that read (`Why::LowVoltage`,
  `Stop::at` the first DID not read) and the extended session is left as usual. An unknown reading, or a failed one,
  doesn't stop it. `discover_with` and `DiscoverOptions::voltage_watch` do the same for discovery, counting from each
  call's first candidate and returning what answered in `Discovered`. See [safety](safety.md#supply-voltage).
- If leaving the session fails, `Sweep::still_extended` says why the module may still be in it. When the adapter fails
  on `10 01`, `still_extended` stays `None` and `Sweep::stop` is `Why::Adapter`; the module may still be in the session.

## One request for several DIDs

`read_dids::read_dids` (in `crates/obdcracker-transport`; the CLI's [`read-dids`](usage.md#read-dids)) sends one `22` with
1 to 21 DIDs, such as `22 F187 F188 F189 F191`, which `scan` doesn't (it batches at most 3, and only DIDs whose lengths
the profile gives) and `sweep_dids` doesn't (one DID per request). The caller gives each DID's length where it knows one
(`length_of`), and the reply is split only as far as that goes: every DID up to the first unknown one that isn't last,
then the rest as `DidsData::unsplit`. As in a scan's batch, the module may leave out DIDs it doesn't support: each echo
must be one of the DIDs not yet matched, so the order holds and none repeats, and the DIDs skipped are
`DidsData::left_out`. Each echo, each known length and the end of the reply are checked exactly as far as the reply is
split, and one that doesn't fit is `ReadError::Undecodable` with its bytes. The bytes after the first unknown-length DID
are not checked beyond its echo and one data byte, so DIDs after it aren't reported as left out. A reply that leaves out
every DID isn't an answer (a module with none of them refuses with `7F 22 31`). The request goes through the policy, and nothing is sent for
an empty list, more than 21 DIDs or a repeat. A request of 4 or more DIDs is over 7 bytes, so an ELM327 sends it in
segments only once it has shown it echoes as it reads, which its first request does: the CLI reads the first DID alone
first, and an importer must send some single-frame request first, or the read is refused with nothing written.
