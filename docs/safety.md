# Safety model

The main rule: **nothing this tool sends may brick or damage a car.** That rule comes from how the code is built, not
from developers being careful.

## The policy

- Every request goes through `obdcracker-safety`. Its `Policy` gives every OBD-II and UDS service a tier and returns an
  `Approved` request. That type can only be created inside `obdcracker-safety`, and every transport's `send` requires it.
- Anything not on the allowlist is rejected, unknown services included.
- The policy classifies each request by **protocol** (`Protocol::Uds`, which includes the OBD-II modes, or
  `Protocol::Kwp2000`), because service IDs mean different things in different protocols. In UDS `0x85` is
  ControlDTCSetting, but in KWP2000 `10 85` starts the programming (flashing) session. Every protocol has its own
  allowlist and banned list. KWP2000 has no suppress-positive-response bit, so its parameters are read unmasked.
- A module doesn't know which protocol the tester meant, so **a read in one protocol is never a locked or banned
  request in the other**: KWP2000's reads (`17`, `18`, `1A`, `21`, `3E`) aren't UDS services, or are UDS reads, and
  UDS's aren't KWP2000 services. Tests check every form of read both ways.
- **VW TP2.0 frames** (`Protocol::Tp20Channel`) take no caller bytes but a KWP2000 request: the policy builds them
  itself. `approve_tp20_setup` builds a channel setup to one module address (never 0, the tester's, nor a broadcast
  address from 0xF0). `tp20_channel` turns a positive answer to that setup, from the ID it's answered on and with
  the receive ID the setup asked for (0x300), into an `OpenTp20Channel`, which nothing else can build. Every frame
  on a channel needs one: `approve_tp20_parameters` (`A0`), `approve_tp20_keep_alive` (`A3`), `approve_tp20_ack`
  (`B<n>`), `approve_tp20_disconnect` (`A8`), and `approve_tp20_request`, which checks a KWP2000 request against the
  KWP2000 allowlist and tiers, as `approve` would, plus VAG's `10 89` session (see [Tiers](#tiers)), and wraps it in one
  data frame (at most 5 bytes). Each needs that receive ID and a send ID in 0x300..=0x7FF (below it are the car's own
  frames and the setup range), not an OBD-II ID and, once a profile narrows the policy, no ID of that profile's modules,
  since a frame there would reach that module. `approve` refuses them all, and refuses any service request to a TP2.0 target.
- A [vehicle profile](profiles.md) can only narrow what the policy allows, never widen it. That includes the TP2.0
  addresses: a profile without a TP2.0 list allows no channel setup.
- The policy applies to programs that [import the crates](library.md) too. There is no raw-frame escape hatch.

## Tiers

Each tier above read-only needs a cargo feature, an explicit runtime unlock, and passing preconditions.

| Tier | UDS and OBD-II | KWP2000 | Status |
|---|---|---|---|
| T0 Read | OBD-II modes 01/02/03/06/07/09/0A, UDS 0x22, 0x19, 0x3E, 0x10 (default/extended session) | 0x1A, 0x21, 0x22 (exactly one 2-byte common ID), 0x17, 0x18, 0x3E; on a TP2.0 channel only, 0x10 89 (VAG session) | allowed |
| T1 Clear DTCs | UDS 0x14, OBD-II mode 04 | 0x14 | planned |
| T2 Coding | UDS 0x2E, 0x27 | 0x2E, 0x3B, 0x27, 0x10 87 (adjustment session) | planned; needs a backup of the current value |
| T3 Flash | programming session, 0x31, 0x34/0x36/0x37, 0x11 | 0x10 85/86 (programming, development), 0x11, 0x31-0x3A, 0x3D | **hard-banned** until a separate design doc exists; will need a full backup of the current image |

The OBD-II reads are approved by shape: mode 01 takes one to six PIDs, 02 exactly one PID and one frame number, 06 one
monitor ID, 09 one PID, and 03, 07 and 0A no data. Mode 04 is T1, and mode 08 (control an on-board component) is
rejected. Modes 02, 06, 07 and 0A are UDS/OBD-II only: KWP2000 has no such services, so `approve` rejects them there.

Anything else is rejected, including KWP2000's IO control (0x30), memory reads (0x23) and every session other than the
banned and locked ones: ISO 14230-3 leaves what each value means to the manufacturer. The one exception is VAG's
`10 89`, a read **only on an open TP2.0 channel** (`approve_tp20_request`, exactly those two bytes): TP2.0 is used only
by the VW Group, whose modules answer `1A 9B` with `7F 1A 11` until they've entered it. `approve` still refuses it for
KWP2000, so no other make can reach it. KWP2000's `22` is a read of exactly one 2-byte common identifier (`scan --discover-tp20` reads a
module that refuses `1A 9B` as not supported this way, #317); none, half of one or
more than one is refused, since a second would put two records in one reply. The session ends when the channel closes (`A8`), and the coding, adaptation and
clearing requests it may let a module accept stay locked by their own tiers.

## Addressing

`approve` checks where a request goes as well as what it says. The constants are in
`crates/obdcracker-safety/src/lib.rs`.

- **11-bit IDs:** a module's request ID is in `0x700..=0x7FF`, except the broadcast `0x7DF` and the IDs OBD-II
  ECUs answer on (`0x7E8..=0x7EF`). A request on a response ID looks like an ECU's reply to everyone listening, so
  it is refused. Emissions ECUs listen on `0x7E0..=0x7E7` and answer on that ID + 8 (ISO 15765-4), which is the one
  reply ID the bare policy knows.
- **29-bit IDs:** two request ranges.
  - ISO 15765-4 normal fixed addressing: requests `0x18DA<module>F1` from the tester at `0xF1` (the module is never
    `0xF1`), answered on `0x18DAF1<module>`.
  - VAG: requests `0x17FC00xx`, answered on `0x17FE00xx`. Without a profile their reply IDs are unknown.
  - The ranges don't overlap the 11-bit one, so an ID's width follows from its value (`Target::physical`), and a
    29-bit ID is never sent as 11-bit or the other way round.
- **Extended addresses:** modules can share an 11-bit request and reply ID, told apart by an ISO-TP extended-address
  byte, the first data byte of every frame both ways (Toyota's body modules share `0x750`/`0x758`). Each is its own
  target (`Target::physical_extended`): the request ID follows the 11-bit rule above, and only a policy narrowed to
  that ID and address approves it. Addresses `0x01..=0x07` and `0x10..=0x1F` are always refused, since a module on
  the same ID with normal addressing could act on them. It reads `0x01..=0x07` as a frame's length, and `01 04 ...`
  is OBD-II mode 04, which clears DTCs. It reads `0x11..=0x1F` as the start of a multi-frame message: it would answer
  with flow control and wait for more frames, which later requests to addresses such as `0x21` and `0x22` could look
  like. `0x10` starts one too when the byte after it makes a length over 7, as in the first frame of a segmented
  request (`10 10 ..`); before a single frame's length byte it makes a length of 1 to 7, which ISO 15765-2 ignores.
- **Who sends to an extended address:** the raw CAN backends (gs_usb, SocketCAN) and the simulator put the address
  first in every frame, flow control included, and give it on the reply. The ELM327/STN driver has the adapter do the
  same, for requests of one frame only, and turns that off before any other request
  ([elm327.md](elm327.md#sub-addressed-modules); confirmed on a car with an STN, not with a plain ELM327). `DryRun` prints its
  frames, address byte first.
- **Looking behind a shared ID:** `scan --discover-extended` asks `22 F1 87`, a T0 read, once at each address of a
  profile's [`[discovery_extended]`](profiles.md#discovery-ranges) range (twice for one `--patient-ids` names that
  stayed silent), through a policy narrowed to the listed modules and those addresses. An address refused above is
  left out of the range, so it is never asked, and no discovery pass sends a request without an address byte to the
  table's IDs.
- **Narrowing to a profile:** a request must go to one of its modules' request IDs, with that module's extended
  address or none as it has, never to a reply ID. An extended address goes with 11-bit IDs only, and a request ID is
  used either with addresses or without. A module's reply ID must have its request ID's width: for 11-bit,
  `0x700..=0x7FF` but not `0x7DF`; for 29-bit, `0x18DAF1xx` (`xx` not `0xF1`) or `0x17FE00xx`. An ID can't be both one
  module's request and a module's reply, and a request ID has one reply ID. A profile only narrows, so it can't make a
  refused ID allowed.
- **VW TP2.0:** the tester is address 0, never a channel setup's target, and neither is `0xF0..=0xFF`, the
  broadcast addresses, which more than one module may answer. A setup is `<address> C0 00 10 00 03 01` on `0x200`:
  the module picks the ID it listens on, and the tester asks to be answered on `0x300` (for KWP2000). The module
  answers on `0x200 + address`, and a reply that gives any receive ID but `0x300` opens no channel. A disconnect
  (`A8`) is approved only on a channel whose receive ID is `0x300` and whose send ID is in `0x300..=0x7FF` (below it
  are the car's own frames and the setup range), not in `0x7DF..=0x7EF` (OBD-II) and, once the policy is narrowed to
  modules, not one of their IDs, since `A8` there would reach that module.

## Flow control

A raw-CAN backend must send an ISO-TP flow control (FC) frame while a module answers with a multi-frame reply.
FC isn't a request, so it never goes through `Policy::approve`, but it is still a frame on the bus. The only way to get
one is a `ReplyWindow`, opened from an `Approved` request, whose `feed` returns an `ApprovedFlowControl`. The token
can't be built elsewhere (a `compile_fail` doctest guards this) and isn't `Clone` or `Copy`.

A token is minted only when all four rules hold:

1. The reassembler asked for flow control: a real first frame or a block boundary. Nothing else mints one.
2. The source matches the request: `0x7E8..=0x7EF` for the OBD-II broadcast, or `Approved::reply_id()` for a physical
   target. For a module with an extended address, the frame's first byte must be that address too.
3. The destination is that source's physical request ID: the source minus 8 for the broadcast (never `0x7DF`), or the
   request's own target ID.
4. The status is continue-to-send. Wait and overflow are never minted.

A frame from any other ID is ignored, since foreign traffic is normal on a bus. So is a frame from the reply ID with
another extended address, or too short to have one: it belongs to another module that shares the ID, and a transfer
under way goes on. A frame from an accepted source that doesn't parse or fit its transfer is an error and drops only
that source's transfer. A module with an extended address gets its flow control behind it (`2A 30 00 00`), on the
request ID it shares.

**Fail closed:** a physical target with no known reply ID (`reply_id()` is `None`, as with a physical ID and no
profile) never gets a token. The window still completes a single frame from any source, so the caller must check the
reply's echoed service and ID, as `exchange` does. A first frame returns `NoFlowControl` and starts nothing, so a
backend can report that a multi-frame reply needs a known reply ID. TP2.0 requests open no window, since TP2.0
acknowledges its own frames.

A reply of up to 4095 bytes fits a window. A first frame announcing more (the 32-bit length escape) is an overflow
error and mints no token.

**Logged before it is sent.** A backend that sends flow control while it receives implements `Transport::recv_logged`
and calls its `before_send` argument with each token before putting the frame on the bus, sending only if that returns
`Ok`. `Audited` writes the frame to the audit log there (`"dir":"tx"`, `id` the token's destination, payload `30 00 00`,
and for a module with an extended address, `address`, which the payload doesn't repeat), so a log that can't be written
stops the frame, as it does for a request, and a crash during the send still leaves it on
record. The raw CAN backends (gs_usb, SocketCAN) send their flow control this way, under `recv`.
`Transport::recv_logged`'s default ignores `before_send`, for a backend that sends nothing under `recv` (the ELM327
adapter sends its own flow control); a backend that does send there must override it, and a wrapper must forward it.

A window has no timer; the backend drops it when the transfer ends. It reads and writes frames with the request's
addressing, and asks for block size 0 with no separation time.

## Back up before every change

A write (T1 and up) can't be approved without a `Backup` of what is on the module right now: read from the same
module, saved to disk and read back from disk. Every change is reversible from that backup, and each restore path is
tested end to end against the simulator (back up → write → restore → read back equals the original) before it touches
a car.

## Supply voltage

A low battery makes modules reset or refuse requests, and a long session with the engine off drains it. The adapter
reports the voltage it sees on the OBD port (`ATRV` on an ELM327 or STN: a command to the adapter, never a frame on
the bus), and `obdcracker-safety` gives that reading a type and a rule:

- `SupplyVoltage` is `Known { millivolts }` or `Unknown`. `Transport::supply_voltage` returns it, `Unknown` by default,
  and a transport that wraps another forwards it. An adapter that can't measure it (`gs_usb`, SocketCAN, a dry run),
  or whose answer isn't one clean voltage (`?`, an empty or garbled line), reports `Unknown`, not an error.
- `VoltageThresholds::DEFAULT` is 12.2 V to warn and 11.8 V to refuse, for a 12 V car with the engine off. Both
  are provisional. A voltage **under** a threshold counts: exactly 12.2 V is `Ok`, 12.199 V is `Low`; exactly 11.8 V
  is `Low`, 11.799 V is `TooLow`.
- `Precondition` is what a later tier will require before it unlocks (stable power comes first for coding, and for
  reading flash). `VoltageCheck::Ok` is the only value that satisfies it: **`Unknown` never passes**, and neither
  does `Low` or `TooLow`. Nothing requires it yet: `Policy::approve`, the tiers and the allowlists are unchanged, and
  T0 reads don't wait on the battery.

What the tools do with it today (the CLI's rules are in [usage](usage.md#battery-voltage)):

- Before any command that talks to the car, the CLI reads the voltage through the audited transport, so the reading
  is in the audit log, and warns when it is low or can't be read.
- Long commands (a sweep of over 256 DIDs, `scan --discover --wide`, `scan --discover-extended`, a `live` run with no
  `--duration` or one over 5 minutes) are refused below 11.8 V unless `--force-low-voltage` is given, and while they run the voltage is read again
  every 50 requests (`live`: every 50 polls or 30 s). A reading below 11.8 V stops the run with what it found; a sweep
  leaves its extended session as it ends any other way. The sweep's and the discovery's are the library's
  `VoltageWatch` on `SweepOptions` and `DiscoverOptions`, so a program that imports the crates can use the same guard;
  `live` reads `Transport::supply_voltage` itself, since a `Poller` never sleeps and its caller owns the loop. An `Unknown` reading, or one that couldn't be taken, doesn't stop a run: an adapter that can't measure
  would otherwise never finish one.
- The re-check never runs inside a VW TP2.0 channel or an ELM327's monitor: an AT command there would stop the
  adapter listening and could make the module drop the channel (#227, #228). The driver reports `Unknown` there and
  writes nothing, and TP2.0 discovery isn't watched.

An adapter without voltage sensing may print a fixed `0.0V`. That is read as a voltage of 0, so a long command is
refused with the same message; give `--force-low-voltage` if your adapter always says that.

## Seeing what will be sent

- `--dry-run` prints the exact frames a command would send without opening a device. Frames that depend on the
  car's answers (`scan`'s later PID bitmaps and PID reads) can't be known in advance; the dry run lists what they
  can be instead.
- `--sim a7` runs a command against a simulated A7 instead of a car, through the same policy and audit log.

## Audit log

Every frame sent or received in a real session is appended to an audit log, along with any adapter error (such as an
adapter mishearing a request it may already have sent), every command to the adapter (`"dir":"cmd"`, such as
`AT SH 7E0`, with its answer), every status line that ended a request instead of a reply (`"dir":"status"`, such as
`NO DATA`), every reply line the adapter printed after nothing read it any more (`"dir":"unread"`, such as a late
reply), every driver setting that changes how a request is sent (`"dir":"setting"`, such as
`"name":"stn-segmenting","value":"caf0"`, logged before the first request), and every reading of the supply voltage
(`"dir":"voltage"` with `"millivolts"`, `null` when unknown, after the `ATRV` command that took it). It holds only what the adapter hears through its receive filter, not the
whole bus. Requests and the flow control frames a backend sends while receiving are logged before they are sent, and the log
records which link a session used.

The log is JSON Lines, one object a line, each with `ts_ms` (milliseconds since the Unix epoch), `dir` and `link`, and
these keys for its `dir`:

| `dir` | Keys |
|---|---|
| `tx`, `rx` | `id`, `payload`, and `address` to or from a module with an extended address (`payload` is without it) |
| `tx_frame`, `rx_frame` | `id`, `payload` |
| `cmd` | `cmd`, `answer` |
| `unread`, `status` | `line` |
| `setting` | `name`, `value` |
| `lost` | `count` |
| `voltage` | `millivolts` |
| `heard` | `id` (3 digits for an 11-bit ID, 8 for a 29-bit one), `payload` |
| `err` | `op`, `error`, and `id` for a send |

An `id` is upper-case hex in at least three digits, a `payload` upper-case hex bytes separated by single spaces, and
an `address` two upper-case hex digits.
`audit_log::parse` (in `obdcracker-transport`, with its `serde` feature) reads a log back, and refuses a line that isn't
one of these: an unknown `dir`, a key missing, extra or given twice, or a number or ID spelled another way. The error
names the line and quotes nothing from it.

## Known gap: ELM327/STN adapters that echo whole lines

Their serial line has no checksum. On an adapter that echoes each character as it reads it (the OBDLink EX does), the
driver checks a request's echo before sending its carriage return, so a misheard request never reaches the bus (#34).
One that echoes only whole lines sends a request before the driver can check it, so a single bit error can turn an
approved read into another request, a locked or banned one included (a reset, clearing DTCs, one write). It can't
complete a flash sequence, and the driver stops at the first mismatched echo. It's a rare, accepted risk, reasoned in
[`elm327.md`](elm327.md). Prefer a USB or Wi-Fi adapter over a direct serial cable.

## How new capabilities are built

Test-first: golden-frame unit tests, then property tests and fuzzing of response parsers, then a simulated ECU
(`obdcracker-sim`), then a dry run on the car, and only then a live session.
