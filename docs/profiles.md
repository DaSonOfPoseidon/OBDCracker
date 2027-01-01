# Vehicle profiles

A profile is data, not code: module addresses, addressing mode, protocol per module, the identifiers to read and how to
decode them. Without a profile the tool falls back to generic OBD-II. Profiles are TOML files in
[`crates/obdcracker-profile/profiles/`](../crates/obdcracker-profile/profiles/); a profile has no field that names a
service, so it can't widen the [safety policy](safety.md). For outside sources to cross-check a profile against, and
which of them may be copied, see [third-party.md](third-party.md#reference-only).

| Profile | Expected setup (confirmed by a read-only module scan before use) |
|---|---|
| 2014 Audi A7 3.0 TDI (C7) | CAN 500k behind the J533 gateway; UDS on ISO-TP with 11-bit IDs: all 24 modules found so far answer UDS (#54), engine 0x7E0/0x7E8, head-up display 0x71B/0x785. A TP2.0/KWP2000-only module wouldn't show up in discovery, which only sends UDS. A 29-bit discovery range covers VAG's 0x17FC00xx IDs, untried on this car. A TP2.0 list names 12 of the 13 modules silent on ISO-TP (#92), all but the MMI (#89). Two of them opened a channel: the radio (TP2.0 number `52`) in session 6 (#124) and central electrics (`20`) in session 7 (#169). The project no longer has this car, so the profile is community-maintained: changes rest on the recorded sessions and contributors' cars |
| 2014 Toyota Camry (XV50, 2.5 L) | CAN 500k; ISO-TP with 11-bit IDs: one read-only session (#96) found 15 modules, 4 of them behind 0x750 with an extended-address byte. None sent a value to a UDS read. 13 refused every one as an unsupported service, the engine (0x7E0) included, and are listed as `kwp2000`, unconfirmed: no KWP2000 read has been sent to this car. The two airbag units (0x780, 0x784) refused every one with a general reject (0x10) and are listed as `uds`, unconfirmed too. Only the engine answered OBD-II. The module names are [opendbc's](third-party.md), unconfirmed on this car |
| 2024 Toyota Venza (XU80, hybrid) | CAN 500k; UDS on ISO-TP with 11-bit IDs: one read-only session (#401) found 45 modules, 30 of them behind 0x750 with an extended-address byte. 37 answer UDS; the other 8, all behind 0x750, refused every UDS read as an unsupported service and are listed as `kwp2000`, unconfirmed. 0x7E0, 0x7E2, 0x7E3, 0x7E5 and 0x7E6 answer OBD-II but gave no reply to UDS reads, so they aren't listed. The module names are [opendbc's](third-party.md), unconfirmed on this car |

**The Venza's OBD-II ECUs on a paced adapter.** A plain ELM327, or an STN below 115200 baud, can overflow when several
ECUs answer one broadcast at length, so the tool asks each in turn by its own request ID
([scanning](scanning.md#module-discovery)). With `--profile venza` it can't: the profile doesn't list 0x7E0, 0x7E2,
0x7E3, 0x7E5 or 0x7E6, so its policy refuses requests to them, and long OBD-II reads are broadcast to all five
(an overflow shows as `BUFFER FULL`). On such an adapter, read OBD-II (`vin`, `fingerprint`, `scan`, `live --pid`)
without `--profile`; a run with it, which the module reads need, can overflow.

## File format

A profile is TOML. Unknown fields are errors. `Profile::from_toml`, `Profile::from_file` and `Profile::validate` check
everything below. The built-in profiles, `a7`, `venza` and `camry`, are loaded by name (`Profile::builtin`), your own
from a file (`Profile::from_file`, at most 4 MiB, or [`--profile <FILE>`](usage.md#vehicle-profiles---profile) on the
CLI).

### Top level

| Field | Meaning |
|---|---|
| `name` | What car it is, such as `2014 Audi A7 3.0 TDI (C7)`. |
| `bitrate` | The diagnostic CAN bus's bitrate in bit/s, 250000 or 500000. It is fixed per car, since a wrong bitrate can flood the bus with error frames. |
| `[[module]]` | The modules on the bus. |
| `[vin]` | The VINs the car may have, which a command checks the car against ([below](#vin)) (optional). |
| `[discovery]` | Where to look on 11-bit IDs for modules the profile doesn't list (optional). |
| `[discovery_29bit]` | Where to look on 29-bit IDs (optional). |
| `[discovery_tp20]` | The modules to try VW TP2.0 channel setups to (optional). Without it the narrowed policy allows no channel setup. |
| `[gateway_list]` | The DIDs of a VAG gateway's installed-module list, which `scan` reads and compares with what answered (optional). |
| `[[extended_data]]` | How to split the extended data records a module stores with a DTC ([below](#extended-data-records)) (optional). |

Names (the profile's, modules', DIDs' and extended data fields') can't be empty or blank, start or end with spaces (so a
lookup by the visible text finds them) or hold a control character (they are printed to a terminal). Module names are
unique ignoring case.

### `[vin]`

Says which cars the profile is for. `fingerprint`, `scan`, `sweep`, `read-dids`, `read-local` and `dtc` read the car's VIN when `--profile`
is given and stop if the profile doesn't fit it ([usage](usage.md#checking-the-car-against---profile)); `vin` lists the
builtin profiles that fit. A profile with no `[vin]` table fits no VIN, and the check says so and goes on.

| Field | Meaning |
|---|---|
| `wmi` | The manufacturer codes (VIN positions 1 to 3) the car may have: at least one, each 3 VIN characters (digits and upper case letters except I, O and Q), none twice. Required. |
| `vds` | A pattern for the descriptor section (positions 4 to 8): 5 characters, each a VIN character or `?` for any one. Optional. |
| `years` | `[first, last]`: the model years, inclusive, `first` at most `last`, both within 1980 to 2039. A VIN fits if any year its position 10 can mean is in the range, so a VIN fits if either of its two candidate years is. A year code that isn't one (`U`, `Z`, `0`) fits no range. Optional. |

All the fields given must fit. Validation uses the same VIN character rule as the decoder (`obd::check_vin`), and
`years` takes exactly two numbers. The table only says which car the profile is for, so like the rest of the profile it
can't widen the safety policy.

The A7's table is `wmi = ["WAU"]` and `years = [2012, 2018]`. It has no `vds`: only the owner's one car's VIN was at hand, and
what the descriptor positions mean is Audi's, so a pattern would be a guess.

The Venza's is `wmi = ["JTE"]`, `vds = "AAAAH"` and `years = [2021, 2024]`. `JTE` alone also covers other Toyota SUVs,
so the descriptor section is pinned to the owner's car's. No other Venza's VIN was at hand, so another trim may be
refused ([`--ignore-vin-mismatch`](usage.md#checking-the-car-against---profile)).

The Camry's is `wmi = ["4T1"]`, `vds = "BF1FK"` and `years = [2012, 2014]`, pinned to the owner's car's in the same
way, since `4T1` alone covers other Toyotas. The years stop before the 2015 facelift, whose modules may differ.

### `[[module]]`

| Field | Meaning |
|---|---|
| `name` | A short name, unique within the profile, such as `engine`. |
| `vag_address` | The VAG diagnostic address (`01` engine, `19` gateway), on VAG cars only. Unique. |
| `request_id`, `response_id` | The 11-bit CAN IDs requests go to and the module answers on. Both in 0x700..=0x7FF and not the OBD-II broadcast 0x7DF. A CAN ID may be shared only by modules that each have an `extended_address`, all different. |
| `protocol` | `uds` (ISO 14229 on ISO-TP), `kwp2000` (ISO 14230 on ISO-TP) or `tp20` (VW TP2.0 transport with KWP2000). [`read-local`](usage.md#read-local) reads a `kwp2000` module (not yet confirmed on a car), and `scan` skips it; a `tp20` module can be read through `tp20::ChannelSession` (#142), but scan doesn't read the profile's `tp20` modules yet (#170). A [fixture](fixtures.md#kwp2000-modules) can simulate `uds` and `kwp2000` modules. |
| `extended_address` | The sub-address byte for ISO-TP extended addressing, if the module uses it. 0x01 to 0x07 and 0x10 to 0x1F are refused ([why](safety.md#addressing)). A policy narrowed to the profile reaches the module only with this byte. The raw CAN backends, the simulator and the [ELM327/STN driver](elm327.md#sub-addressed-modules) can send to it, and the [commands read it](usage.md#modules-behind-an-extended-address). [`scan --discover-extended`](usage.md#--discover-extended) looks behind a shared ID for those a profile doesn't list ([`[discovery_extended]`](#discovery-ranges)). |
| `[[module.did]]` | The data identifiers the module can read beyond the standard ones. |
| `[[module.dtc]]` | The manufacturer's names for some of the module's DTCs ([below](#dtc-names)). |

### `[[module.did]]`

| Field | Meaning |
|---|---|
| `id` | The 2-byte identifier. No repeats within a module. |
| `name` | What it holds, such as `VW coding`. |
| `decode` | `text` (printable ASCII) or `hex` (raw bytes as hex). The standard identification DIDs (0xF180..=0xF19F) with an ISO 14229-1 text format (the VIN, and the part, software, hardware, system and ODX names) must be `text`: `standard_decode` gives the format, and a DID with no fixed format takes the profile's. |
| `length` | The value's length in bytes, if the module always sends this many (not 0). It is fixed per ECU variant, not per DID, and lets several DIDs be read in one request, because a multi-DID reply doesn't say where each value ends. |
| `session` | `default` (the default) or `extended` (`10 03`): the session the module reads it in. |

### DTC names

`[[module.dtc]]` names a UDS DTC of the module, so `scan` and `dtc` print the name next to its code:

```toml
[[module.dtc]]
code = "0016A0"
text = "What the manufacturer calls it"
```

| Field | Meaning |
|---|---|
| `code` | The DTC's three bytes, a string of six upper-case hex digits, as `scan` lists it. Not `000000` (padding) or `FFFFFF` (every group). No repeats within a module; another module may use the same code. |
| `text` | What it means, on one line: not blank, no space at either end and no control character, since it is printed to a terminal. |

The names are display data only. They add no request and no service, so they don't touch the safety policy
(`Profile::narrow`), and a DTC without one prints as before. The text output shows the name in quotes after the code
(`77A gateway DTC 0016A0 "name" failed (status 01)`); the JSON output doesn't carry it. The built-in A7 profile has
none: there is no source for its codes' names that this project may copy.

### Extended data records

`[[extended_data]]` lays out one of the records a module stores with a DTC (`19 06`), so that
[`dtc`](usage.md#dtc) and `scan --dtc-detail` print its fields. The layouts hold for every module of the car:

```toml
[[extended_data]]
record = 0x02
fields = [
  { name = "reset counter", length = 1, decode = "number" },
  { name = "mileage (km)", length = 3, decode = "number" },
]
```

| Field | Meaning |
|---|---|
| `record` | The record's number. Not `0xFE` or `0xFF`, which ask for several records. No repeats. |
| `fields` | The record's fields in the order sent, at least one. Together they must cover the whole record, or the next one is looked for in the wrong place. |
| `name` | What the field holds. No repeats within a record, ignoring case. |
| `length` | The field's length in bytes. |
| `decode` | `number` (unsigned, big-endian, 1 to 4 bytes), `hex` (raw bytes as hex, 1 or more) or `vag_time` (4 bytes). |

`vag_time` is VAG's date and time. From the top bit: the year since 2000 (6 bits), month (4), day (5), hour (5), minute
(6) and second (6). Four bytes that aren't a date and time, such as all zeros, print as hex, and the other fields still
print. It is the car's own clock, which can be wrong, and nothing says its time zone.

A reply gives each record's number but not its length, so splitting (`Profile::split_extended_data`) stops at the first
record that has no layout, is cut short or comes a second time. Like the DTC names, the fields are display data only, and
the JSON output doesn't carry them.

The A7's two layouts come from its night vision module, the only one that has sent records so far, and fit the replies
of the brakes, rear climate and MMI of a contributor's 2018 A6 (C7) (#349). The names are those of VCDS, and
[Ross-Tech's manual](https://www.ross-tech.com/vcds-lite/manual/dtc.html) explains the priority, frequency and reset
counter. The mileage and date look to be from the fault's first time: on the A6 both stayed the same while the frequency
of two faults rose.

### Discovery ranges

Discovery looks for modules the profile doesn't list. Every candidate must be a request and reply pair the safety
policy accepts (`Policy::narrowed_to`), and validation checks every ID a range would ask before filtering any out.

`[discovery]` is a range of request IDs, each answering on its request ID plus `reply_offset` (0x6A on VAG cars, 8 on
Toyotas):

- `first_request_id` and `last_request_id`: the range, first no later than last, within 0x700 to 0x7FF.
- No request goes to a reply ID, since it would look like that module's reply to everything listening. The range is
  walked in order, and an ID that a candidate before it is answered on isn't asked. With an offset of 8, 0x700 to 0x7F7
  asks 0x700 to 0x707, 0x710 to 0x717 and so on, so start the range on a request ID. Any other ID in the range that is a
  listed module's reply ID is an error, unless that module has an `extended_address`.
- An ID that a listed module with an `extended_address` or `[discovery_extended]` uses, as request or reply, is left
  out of `Profile::candidates` and `Profile::wide_candidates`: no request without the address byte goes to it or is
  answered on it.
- A candidate whose reply ID is a listed module's request ID is left out of `Profile::candidates`, by design: it is a
  module found past the range, then listed.
- A candidate whose reply ID would be 0x7DF, the OBD-II broadcast, is left out too (0x7D7 with an offset of 8), without
  a note. A range that asks nothing else is an error.
- `wide_last_request_id` (optional) ends a second, wider pass. It starts right after `last_request_id`, with the same
  reply offset, and must lie within the first pass's reply IDs (the only IDs the first pass can show no module answers
  on), up to 0x7FF. It can't follow a range that skips an ID because an earlier one is answered on it (0x7DF included),
  as a long Toyota range does. A reply ID that is a listed module's request ID doesn't count, since the ID answered
  there isn't asked. The wide pass skips any
  OBD-II ID (0x7DF..=0x7EF), the `[discovery_extended]` IDs and any ID a known module (listed, or found by the first
  pass) uses, except a candidate that is exactly a known module's request and reply pair. A module that exists and stayed silent in the first pass may still
  own one of its IDs, so the wide pass can send on that module's reply ID. It is opt-in: a stray read there is a frame
  no module receives, since modules only send on their reply IDs.
- Before the wide pass, `Profile::recheck_candidates` looks again, more patiently, at first-pass candidates that
  didn't answer and whose reply ID the wide pass would use. That finds a module that was only slow or asleep. One that
  doesn't answer `22 F187` at all stays unseen.

`[discovery_29bit]` is the same with `first_request_id`, `last_request_id` and `reply_offset` as 29-bit IDs (on VAG
cars, requests on 0x17FC00xx and replies on 0x17FE00xx: offset 0x20000). Every ID must be above 0x7FF, every candidate
a 29-bit pair the safety policy accepts, and the range at most 256 IDs (one byte of address, as VAG's scheme has).

`[discovery_extended]` says where to look behind a CAN ID that several modules share, told apart by their extended
address, as Toyota's `0x750`:

```toml
[discovery_extended]
request_id = 0x750
reply_id = 0x758
first_address = 0x08
last_address = 0xFF
```

All four keys are required. `Profile::candidates_extended` is the pair with each address from `first_address` to
`last_address`, in order, leaving out every address the safety policy refuses
([0x01 to 0x07 and 0x10 to 0x1F](safety.md#addressing)), so a range may span them. Only `Profile::narrow_with` those
candidates allows them: `narrow` and `narrow_for_discovery` don't. Validation refuses:

- a `first_address` after `last_address`, or one over 0xFF;
- a range with no address the policy allows;
- a pair the policy refuses (`Policy::narrowed_to`), such as 29-bit IDs, 0x7DF or one ID both ways;
- either ID used by a module without an `extended_address`;
- a module with an `extended_address` that uses either ID the other way round (its `request_id` as this `reply_id`, or
  its `response_id` as this `request_id`), or this `request_id` with another reply ID.

`[discovery_tp20]` is `modules`, the modules to try in order, at least one:

```toml
[discovery_tp20]
modules = [
    { number = 0x52, vag_address = 0x56 },  # radio
]
```

- `number`: the TP2.0 number the [channel setup](tp20.md#frames) goes to. Not 0 (the tester's) or `0xF0` to `0xFF`
  (broadcasts), and none twice.
- `vag_address`: the module's VAG diagnostic address, as VCDS and the [gateway's list](#gateway-list) give it. None
  twice.

TP2.0 has numbers of its own, so the two differ: VAG address 52 is the passenger door, whose number is `23`. On the A7,
`52` and `20` gave part numbers that VCDS scans have at 56 and 09. The other ten are what two 2012 A7s in the
[CANHunter](https://github.com/OSUSecLab/CANHunter) dataset answered on, matched by the names they gave (#170); this car
wasn't tried on them.

## Gateway list

A VAG gateway keeps a list of the modules fitted to the car, as parallel tables with one slot per module, which `scan`
reads with `22` and compares with the modules it found (#172). The layout is VAG's, so it is profile data:

```toml
[gateway_list]
module = "gateway"      # a [[module]] name: plain UDS, no extended address
addresses = 0x2A2A      # DID of one VAG address per slot (00 = empty slot)
request_ids = 0x2A2C    # optional DID of two bytes of request CAN ID per slot (0000 = none)
```

`addresses` is required. The two DIDs must differ, and neither may be one of the module's own `[[module.did]]`
entries. On the A7 (#124) the gateway answers 80 slots: 73 addresses, with `03` and `17` listed twice, then
zero padding; the request ID table has 8 non-zero entries. A reply with another `request_ids` length than the
`addresses` table (two bytes per slot) is refused. A third table, `2A29`, is left out until its meaning is
confirmed: it looks like one byte per slot (`01` on the modules that answer on ISO-TP, `02` on those that don't) but that is a
guess.

On the A7 only six modules' addresses are confirmed by this list, each slot's request ID matching the module's (brakes
`03`, acc `13`, acc 2 `8B`, sensor cluster `3B`, steering `44`, image processing `8E`). The airbag `15`, climate `08`,
rear climate `28`, parking brake `53`, headlight range `55`, top view `6C`, rear lid `6D`, night vision `84`, camera `85`,
belt tensioners `8F` and `90`, scr `AC` and parking aid `10` are each the module's own claim: the list has the address but
no request ID for its slot, so each was matched by the name the module gave at its CAN ID (#231). For the airbag, climate,
parking brake, headlight range and rear lid, car session 12 (#334) read F197 and F19E at that CAN ID again, and they match
the module the profile names. The head-up display's `82` comes from an Audi bulletin.

Other sources agree on all of them. A VCDS scan prints F197 as the component and F19E as the ASAM dataset. The parking
aid's dataset, `EV_EPHVA18AU57X0000`, is at `10` in a
[C7 RS6 scan](https://forums.ross-tech.com/index.php?threads/32859/page-2). For the others, the names the A7 gives are at
the same address in a [2014 S7](https://audizine.com/threads/2014-s7-auto-scan.788489/) (all but `84` and `AC`) and in a
[2017 A6](https://forums.ross-tech.com/index.php?threads/20559/) (`AC`). Night vision's `84` is in an
[Audi bulletin](https://static.nhtsa.gov/odi/tsbs/2019/MC-10159810-0001.pdf) for the A6 and A7 (J853).

## Drafting a profile

[`obdcracker profile draft`](usage.md#profile-draft) (`draft::from_log` in `obdcracker-transport`) writes a profile
from an audit log. A draft is a starting point to review: it holds only what that log showed.

- **A reply counts only if it answers the last request** logged before it. Flow control frames aren't requests, and
  `7F <service> 78` (response pending) keeps the request open.
- **Modules** are the request and reply IDs, with the extended address where there is one, that answered a UDS read
  (`22` or `19`) from that address. Left out, with a note: an ID used by more than one such pairing (in either role), an
  ID outside 0x700..0x7FF or 0x7DF, a module that answered only OBD-II, and 29-bit and TP2.0 frames. `7E0` is named
  `engine` and `7E1` `transmission`, which `fingerprint` looks up; the others are `module XXX` by request ID, and
  `module XXX/AA` behind the extended address `AA`.
- **Extended addresses:** pairings that each have one may share a request and reply ID, or a reply ID, if their
  addresses differ. They are left out if their addresses match, if one's request ID is the other's reply ID, or if one
  request ID has two reply IDs. A pairing without an address is left out if any request or reply with one used its
  request or reply ID, so it isn't taken for a module behind it. Requests to an address the policy refuses
  ([0x01 to 0x07 and 0x10 to 0x1F](safety.md#addressing)) are skipped, with a note.
- **Protocol:** `uds` when a `22` or `19` got a positive reply or a refusal other than `10` (general reject) and `11`
  (service not supported). Failing that, `kwp2000` when any got `11`, and `uds` when `10` is all they got; a comment
  marks both unconfirmed.
- **DIDs** are those read one at a time and answered. A positive reply to a read of several DIDs shows the module speaks
  UDS but gives no lengths. A profile that gives lengths makes a scan read in this way, so draft from a session without
  one. A DID asked for only in such reads isn't listed, and a note names it if one of them got a positive reply. If it
  was also asked for alone, the note says what that gave instead, such as a refusal, busy (`21`) or no answer. A DID
  that was in no such positive reply gets no note for those three. `length` is set only if every sample had it; remove
  it where the value's length can vary, since a wrong one makes a correct reply read as malformed. A DID is `text` if
  ISO 14229-1 makes it text or every sample is printable, else `hex`. A reply with no data (`62 F1 87` alone) is no
  sample, and nor is one that isn't text to a DID ISO 14229-1 makes text; a DID with only such replies is left out with
  a note.
- **Extended session:** a DID read only while its module may have been in it (after `10 03`, until `50 01` or
  10 s in which it heard and sent nothing) is left out with a note, and no draft says `session = "extended"`. Add it
  by hand once it is known. A broadcast (7DF) counts for no module with an extended address, which doesn't hear it.
- **VIN:** `[vin]` gets the manufacturer code alone, with no years or descriptor pattern, and a comment shows the rest
  masked. A log with two different VINs is refused. A VIN read in a request for several DIDs isn't seen. An empty or
  malformed VIN reply is ignored with a note, and F190 then gets no note about how it was asked for; 17 of one filler
  byte, which means no VIN is stored, lists the DID.
- **No values:** no serial number, coding or other data from the car is in the draft. Names come from ISO 14229-1, else
  `DID XXXX`.
- **Not drafted:** discovery ranges, the gateway list, VAG addresses, DTC names and extended data layouts.

## Importing an OBDb signalset

[`obdcracker profile import-obdb`](usage.md#profile-import-obdb) (`obdb::from_obdb_signalset` in `obdcracker-profile`)
writes a profile from an [OBDb](https://github.com/OBDb) signalset, a model repo's `signalsets/v3/default.json`. A draft
is a starting point to review: none of it was read from your car. OBDb's data is CC BY-SA 4.0, so a draft's header
credits it, and none of it is in this repo.

- **The whole file is refused**, whatever years a command is for, if it has: a key the importer doesn't know at the top
  level or in a command, its `cmd`, `init` or a filter; a value of the wrong type (`null` included) for a key it reads,
  or one of those keys twice; a command that doesn't name exactly one of the services `01`, `21` and `22`; a `din`,
  `dout` or top-level `diagnosticLevel` other than `01` or `03`; an address or identifier with the wrong number of
  digits or a non-hex character; a `freq` that isn't over 0; or a command without signals, or a signal without a `name`
  or without bits (`fmt.len`).
- **Model year:** a command is for the year if it has no `filter` or an empty one (`{}`), or the year is in `years` or
  from `from` to `to` (either may be left out). A `to` before its `from` is a gap: up to `to`, or from `from`. A filter
  with an empty `years` and no `from` or `to` fits no year. A file with no command for the year is an error.
- **Modules** are one for each `hdr` and `eax`. The reply ID is its commands' `rax`, which a command without one takes
  from its siblings; with none at all, 7E0 to 7E7 without `eax` answer 8 higher. Left out, with a note: a module with
  no reply ID or two different ones, or with a pair a profile can't hold (an ID outside 0x700..0x7FF, 0x7DF, a request
  on an OBD-II reply ID 0x7E8..0x7EF, or one ID for both).
- **Commands left out**, with a note: on 29-bit IDs (a 4-digit `hdr`, a `rax` of over 3 digits, `pri`, or `proto`
  `15765-4-29bit`), on K-line (`proto` `9141-2` or `14230`, `baud` or `init`), sent to the broadcast 7DF, or with a
  `tst` that isn't their `eax`.
- **Shared IDs:** modules with their own `eax` may share a reply ID, and a request ID if they share the reply ID too.
  A module without `eax` that shares an ID with one that has it is left out; of any other two that can't share an ID,
  both are. One whose `eax` the policy refuses (01 to 07, 10 to 1F) is left out, and a module without `eax` on its IDs still is.
- **Protocol:** `uds` with any `22` command, `kwp2000` with only `21` (a comment says so). A module with only `01` is
  left out. `21` identifiers and `01` PIDs aren't listed, only counted in a note.
- **DIDs**, from `22`: `text` where ISO 14229-1 says so, else `hex`. No `length`, since the signals give only a minimum,
  which a comment shows: a wrong length makes a correct reply read as malformed. The name is the first signal's of the
  first command listing the DID, on one line, or `DID XXXX` when that is blank. `din` `03`, or a `diagnosticLevel` of
  `03` for a command without `din`, gives `session = "extended"`; a DID listed for both sessions gets the default one,
  with a note. A DID listed more than once is one entry, with the largest size, `unverified` if any of them is.
- **Unverified:** `dbg`, or a `dbgfilter` that includes the year (an empty one includes every year), keeps the entry
  and marks it `unverified` in its comment. A module whose every command is marked says so too.
- **Names:** `7E0` is `engine` and `7E1` `transmission`, which `fingerprint` looks up; the others are `module XXX` by
  request ID, with the extended address after it where there is one (`module 750 2A`).
- **Not drafted:** discovery ranges, `[vin]`, the gateway list, VAG addresses, DTC names and extended data layouts.

Only [`read-local`](usage.md#read-local) reads a `kwp2000` module: `scan` skips it, and `fingerprint` leaves the DIDs of
an `engine` or `transmission` that is one unread. An engine or transmission listed as `kwp2000` may still
answer UDS identification reads; change its `protocol` to `uds` to try it.

## Narrowing the policy

`Profile::narrow` narrows a safety policy to the car's modules. Physical requests may then only go to a module's
request ID, each approved request carries its module's reply ID, and TP2.0 channel setups may only go to the
`discovery_tp20` numbers. `narrow_for_discovery` also allows the 11-bit candidates (`Profile::candidates`). For 29-bit or wide discovery, pass
`candidates_29bit` or `wide_candidates` to `narrow_with` instead. A profile can only narrow the policy,
never widen it.
