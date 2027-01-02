# Using the CLI

Plug the adapter into the car and turn the ignition on. `vin`, `fingerprint`, `scan`, `sweep`, `dtc`, `read-dids`,
`read-local` and `live` send requests only through the [safety policy](safety.md), and with a real adapter they append to an audit log. `ports`, `adapter`, `monitor`,
`update`, `diff`, `profile draft` and `profile import-obdb` send nothing to the car (`monitor` writes an audit log too,
of the frames it heard). `ports`, `update`, `diff` and the two `profile` commands write no audit log; `adapter` writes
one only if connecting to the adapter fails, recording what it sent the adapter and heard back.

## Connecting

```sh
obdcracker adapter                                 # the one USB serial port plugged in is found for you; what the adapter is and the battery voltage, sends nothing on the bus
obdcracker ports                                   # list serial ports
obdcracker vin                                     # 115200 baud by default; --baud 38400 for many clones
obdcracker --tcp 192.168.0.10:35000 vin            # a Wi-Fi adapter
```

`--serial` is optional when exactly one port whose name looks like a USB adapter is plugged in: the CLI says
`using the adapter on <port>` and carries on as if you had given it, `--baud` included. With none it stops and says
so, and with several it lists them and asks you to pick one with `--serial`; both exit with status 2 and write no
audit log. Only names that look like USB adapters count (Linux `ttyUSB*` and `ttyACM*`; macOS `cu.usbserial*`,
`cu.usbmodem*`, `cu.SLAB_USBtoUART*` and `cu.wchusbserial*`), so built-in and Bluetooth ports are never picked on Linux
or macOS. On Linux those names also match other USB serial devices (Arduinos, modems, printers, GPS receivers). A lone
one is picked and gets AT commands written to it, so pass `--serial` when one is plugged in. Windows can't tell USB
from built-in ports, so every COM port counts there, and a lone built-in COM port would be picked and the connection
would fail as "not an ELM"; give `--serial` on a PC with one. Other systems count every port too.
`--serial`, `--tcp`, `--gsusb`, `--socketcan`, `--sim` and `--dry-run` skip the search, and `ports` still lists
every port.

### Sending a long request on an STN (`--elm-segmenting`)

```sh
obdcracker --elm-segmenting caf0 --profile a7 read-dids --module transmission --did F187,F188,F189,F191
```

A request of 8 to 44 bytes (a `22` read of 4 or more DIDs) goes out as raw frames the driver writes with `AT CAF0` on a
plain ELM327 ([how](elm327.md#multi-frame-requests-on-a-plain-elm327)), and on an STN chip such as an OBDLink, which
has `STPX` and segments a request itself, as `STPX` to an emissions ECU (0x7E0 to 0x7E7) and as `AT CAF0` frames to any
other module, such as the A7's gateway at 710 (#306). That is the default without the flag, and it is the choice that
needs no setup of the STN's flow control. `--elm-segmenting caf0` makes an STN take the frame path for every module
too, and `--elm-segmenting stpx` makes it send `STPX` to every module: the driver first adds the module's reply ID to
the STN's flow control filters and the pair of its IDs to its flow control pairs, with the 8 default pairs
([how](elm327.md#flow-control-for-stpx)), which has not run on the car yet ([design](design/elm-caf0-segmenting.md#13-forcing-it-on-an-stn-308)).
Every check of the frame path applies to it, and a request of 1 to 7 bytes is one frame either way. The audit log records the choice
before the first request (`"dir":"setting"`, `"name":"stn-segmenting"`, `"value":"caf0"` or `"stpx"`; nothing without
the flag). The option is for ELM327/STN
adapters: it is refused with `--gsusb`, `--socketcan`, `--sim` and `--dry-run`, and by `adapter` and `update`, with
status 2.

### A CANable or candleLight (`--gsusb`)

```sh
obdcracker --gsusb --profile a7 vin                 # the one gs_usb adapter plugged in, at the profile's bitrate
obdcracker --gsusb=3A9F20 --bitrate 500000 vin      # one of several, picked by serial number
obdcracker --gsusb --listen-only --bitrate 500000 vin  # never transmits: every request fails
```

The adapter carries ISO-TP over USB with no ELM327 in between ([details](gsusb.md)). `--gsusb=SERIAL` needs the `=`,
or the serial would be taken for the command. With several adapters and no serial the CLI lists them and exits with
status 2 without writing to any. The bitrate (250000 or 500000) comes from `--bitrate` or the `--profile`; if both are
given they must agree. Before the adapter goes on the bus it listens at that bitrate: frames confirm it; error frames
refuse; silence goes active with a warning when the bitrate was given and is refused when it was only the default
(500000). `--listen-only` never goes on the bus at all. The audit log's link names the mode and bitrate
(`gsusb:active:500000`). `adapter` is for ELM327/STN adapters only. Setup per OS is in [install](install.md#gs_usb-adapters).

### A SocketCAN interface (`--socketcan`, Linux)

```sh
obdcracker --socketcan can0 --profile a7 vin                    # at the profile's bitrate, which can0 must already have
obdcracker --socketcan can0 --bitrate 500000 fingerprint
obdcracker --socketcan can0 --listen-only vin                   # never transmits: every request fails
```

Any interface the kernel has a driver for: a CANable on the kernel's `gs_usb` driver, PCAN-USB, Kvaser, a Pi CAN HAT, or
`vcan` for tests ([details and setup](socketcan.md)). Unlike `--gsusb`, the program never sets the interface's bitrate or
mode: bring it up yourself (`sudo ip link set can0 up type can bitrate 500000`). `--bitrate` (250000 or 500000) or the
`--profile` is the bitrate the car's bus runs at, and only checked against the interface's own: another bitrate is refused,
and an interface that reports none (`vcan`) gets a warning. Without either, nothing is checked. A down or faulted
interface, one in listen-only or loopback mode (for an active session), and one that isn't a CAN interface are refused,
with what was read in the audit log. `--listen-only` never writes a frame, but only an interface whose controller is in listen-only mode (`ip link set can0 type can listen-only on`, set up by you) also stays from acknowledging what it hears; otherwise the program says so. The audit log's link names the interface and the
mode (`socketcan:can0:active`). `adapter` is for ELM327/STN adapters only. On other systems than Linux the option is
refused.

On macOS use the `/dev/cu.*` port. Leaving a wireless adapter plugged in drains the battery and lets anyone in range
connect, so the CLI warns about it, and the audit log records which link a session used. See
[adapters](adapters.md) for what's supported.

Two options, each with its own list of commands:

- `--dry-run` works with `vin`, `fingerprint`, `scan`, `sweep`, `dtc`, `read-dids`, `read-local`, `live` and `update`.
  The car commands print the frames they would send and open no adapter; `update` makes the same lookups and prints the command it would run, and installs
  nothing. `adapter`, `diff` and the `profile` commands refuse it, and `ports` ignores it.
- `--sim a7`, `--sim venza` and `--sim camry` work with `vin`, `fingerprint`, `scan`, `sweep`, `dtc`, `read-dids`,
  `read-local` and `live`, and run the command against a simulated A7, Venza or Camry. `adapter`, `update`, `diff` and
  the `profile` commands refuse them with status 2, and `ports` ignores them.

## Vehicle profiles (`--profile`)

```sh
obdcracker --profile a7 scan            # a built-in profile, by name
obdcracker --profile camry.toml scan    # a profile file
```

`--profile` takes a built-in profile's name (`a7`, `venza` or `camry`) or else reads the value as the path of a profile
file ([format](profiles.md#file-format)). A built-in name wins over a file of that name, so write `./a7` to load the
file. The file is read once, before any adapter is opened: one that can't be read, isn't UTF-8, is over 4 MiB or isn't a
valid profile ends the command with exit status 2 and nothing sent. A profile only narrows what the [safety
policy](safety.md) allows, whichever way it was loaded. `--sim` takes built-in names only, and can be given together
with a profile file, which then sets the addresses used on the simulated car.

## Battery voltage

Before `vin`, `fingerprint`, `scan`, `sweep`, `dtc`, `read-dids`, `read-local` and `live` send anything, the CLI asks the adapter what voltage
it sees (`ATRV`) and writes the reading to the audit log (`"dir":"voltage"`; an ELM327 or STN also logs the `ATRV`
command and its answer). A dry run has no car and reads nothing; `adapter` just shows the voltage. With the engine
off:

| Voltage | What happens |
|---|---|
| 12.2 V or more | nothing is printed |
| under 12.2 V, at least 11.8 V | a warning |
| under 11.8 V | a long command is refused (status 1, nothing sent); a short one gets a warning |
| not reported (`gs_usb`, SocketCAN, a clone that prints `?`) | a note that the battery isn't checked; the command goes on |

A voltage equal to a threshold is on its good side: exactly 12.2 V prints nothing, and exactly 11.8 V is only a
warning. A **long command** is a `sweep` of more than 256 DIDs (exactly 256 is short), `scan --discover --wide`, `scan
--discover-extended`, or a `live` run with no `--duration` or one over 5 minutes (exactly 5 minutes is short).

While a long command runs, the voltage is read again every 50 requests (`live`: every 50 polls or 30 s, whichever comes
first), and a reading under 11.8 V stops it: `sweep` and the discovery passes print what they found and exit with
status 1, `sweep` also says where to go on from (and leaves the extended session first, if it was in one), and `live`
keeps the rows it has written. A reading that is unknown, or fails, doesn't stop it.

`--force-low-voltage` skips both the refusal and the stop. The voltage is still read, logged and warned about.
Some adapters without voltage sensing always print `0.0V`, which is read as a voltage of 0: use the flag with those.

To try this without a car, `--sim` takes `--sim-voltage 11.5` (the simulated battery, 12.6 V by default) and
`--sim-voltage-drop 60:11.0` (the battery drops to 11 V once 60 requests have been sent):

```sh
obdcracker --sim a7 --sim-voltage 11.5 sweep --module engine --range 0600-0700   # refused: 257 DIDs
obdcracker --sim a7 --sim-voltage-drop 60:11.0 sweep --module engine --range 0600-0700   # stops at the check after request 100
```

The thresholds and the rules behind them are in [safety](safety.md#supply-voltage).

## `vin`

```sh
obdcracker vin
```

Prints each ECU's VIN (OBD-II mode 09 PID 02) as a `<reply ID> <VIN>` line, with the VIN's fields indented under it:

```
7E8 WAU2MBFC6EN093415
    manufacturer code: WAU
    descriptor section: 2MBFC
    check digit: 6 (correct; not required outside North America)
    model year: E = 1984 or 2014
    plant code: N
    serial: 093415
    matches profile: a7
```

The fields are ISO 3779's: positions 1 to 3, 4 to 8, 9, 10, 11 and 12 to 17. The descriptor section and the plant code
are shown as written, because what they mean is the manufacturer's.

- **Model year.** Position 10's code repeats every 30 years, so two years are shown. Position 7 narrows them only for
  some North American vehicles (passenger cars and light trucks, 49 CFR 565.15), and a VIN doesn't say which class it
  is, so none is narrowed to one. A profile's `years` range fits if either is in it. `U`, `Z` and `0` aren't year codes.
- **Check digit.** The digit the other 16 characters make (weights and letter values from 49 CFR 565.15, 10 written as
  `X`) is shown beside the one written. North America requires it, so a wrong one there is called wrong; elsewhere a
  mismatch is only noted, since those VINs needn't have a correct one.
- **Profile.** `matches profile` lists the builtin profiles whose `[vin]` table ([profiles](profiles.md#vin)) fits the VIN,
  or says none does. With `--profile` that doesn't fit, a `does not fit --profile a7` line follows, and the command still
  exits 0: reading the VIN is its job.

It is one broadcast, except on an
adapter whose driver paces its replies (every plain ELM327, and an STN below 115200 baud): there it broadcasts mode 01
PID 00 to find the ECUs, then asks each in turn by its own request ID, so that several ECUs' long replies don't
overflow the adapter ([details](scanning.md#module-discovery)). `--dry-run` shows the one broadcast. With `--profile`,
the requests to each ECU go only to request IDs the profile lists; if it leaves one out, the VINs are read by a
`09 02` broadcast after the `01 00`. An ECU that has no VIN may refuse a request of its own: that is
printed to stderr but isn't a failure if another ECU gave a VIN. A malformed VIN, or no VIN at all, exits 1.

### Checking the car against `--profile`

With `--profile`, `fingerprint`, `scan`, `sweep`, `read-dids`, `read-local`, `dtc` and `live` first read the car's VIN (the same `09 02`
request as `vin`, after the battery check and after the command's own arguments have been checked) and compare it with
the profile's `[vin]` table. Only an explicit `--profile` is checked: `--sim` already is the car its profile describes,
and without a profile there is nothing to compare with. `vin` itself is not checked.

| What the car says | What happens |
|---|---|
| a VIN the profile fits, or ECUs that all give the same one | the command goes on |
| a VIN the profile doesn't fit | refused: the message names the VIN and the profile, nothing else is sent, exit 1 |
| no VIN: no ECU answered, or each refused or sent something that isn't a VIN | refused, the same |
| ECUs that give different VINs | refused, the same: it can't be told which car this is, even if each fits |
| a profile with no `[vin]` table | a note that the VIN isn't checked; the command goes on |

An unknown VIN stops the command just as a mismatch does. An ECU that refuses `09 02` or sends a malformed reply is left
out when another gives a VIN. `--ignore-vin-mismatch` (it needs `--profile`) turns each refusal into a warning and goes
on. A failure of the adapter or the policy while reading the VIN stops the command whatever the flag says.

`--dry-run` shows the planned request and says the comparison was skipped; it never stops a dry run:

```
$ obdcracker --dry-run --profile a7 fingerprint
7DF 02 09 02
dry run: the car's VIN wasn't compared with the a7 profile
...
```

## Modules behind an extended address

Some cars put several modules on one pair of CAN IDs and tell them apart by an extended-address byte, as Toyota does on
0x750. A profile lists each with its [`extended_address`](profiles.md), and `scan`, `fingerprint`, `dtc`, `read-dids`,
`sweep` and `live` read it like any other module, as `read-local` does a `kwp2000` one. Text shows it as its reply ID and address (`758/2A`), and `--json`
documents give it an [`address`](json.md#field-forms) field.

Through an ELM327, a request to such a module is at most 6 bytes ([why](elm327.md#sub-addressed-modules)). Reading
one is confirmed on a car with an STN, not with a plain ELM327. `scan` and `live` split their own DID reads into two
DIDs a request. `read-dids` sends the one request you ask for, so it takes 2 DIDs there: a longer read is refused before
its request is written, with status 1. With a `--profile` that has a `[vin]` table, the
[VIN check](#checking-the-car-against---profile) has been sent by then. The other backends send it in segments.

`scan` reads the modules the profile lists; [`scan --discover-extended`](#--discover-extended) looks for the rest.

## `fingerprint`

```sh
obdcracker fingerprint
```

Identifies the engine and transmission software: calibration IDs and CVNs (OBD-II mode 09), then part numbers and
versions (UDS `22 F187`, `F188`, `F189`, `F191`, `F19E`), one read at a time. A tune changes the CVNs, so a saved
fingerprint shows later what changed. Module addresses come from the profile's `engine` and `transmission` modules
(`--profile`, else `--sim`), or the OBD-II engine and transmission IDs without one. The DIDs are read only from a plain
UDS module: for one the profile lacks, or lists with another protocol, a note on stderr says its DIDs aren't read, and
the calibration IDs and CVNs are read all the same. A profile with neither module is refused (exit 2).

On an adapter whose driver paces its replies (every plain ELM327, and an STN below 115200 baud) the calibration IDs and
CVNs are asked of each emissions ECU in turn rather than by broadcast, after a mode 01 PID 00 broadcast that finds the
ECUs, so that several ECUs' long replies don't overflow the adapter
([details](scanning.md#module-discovery)); `--dry-run` shows the broadcasts.

## `scan`

```sh
obdcracker --dry-run --profile a7 scan # what scan would send; opens no adapter
obdcracker --profile a7 scan
```

Reads everything the default diagnostic session allows, without changing any module's session. From each emissions
ECU it reads every supported mode 01 PID, mode 09 PIDs 00 and 0A, mode 03 stored DTCs, mode 07 pending DTCs and
mode 0A permanent DTCs (on an adapter whose driver paces its replies, PID 0A and modes 03, 07 and 0A are asked of each
ECU in turn rather than by broadcast; [details](scanning.md#module-discovery)), then the freeze frame (mode 02) and the
supported mode 06 monitor IDs. From each plain-UDS module
in the profile it reads the standard identification DIDs plus the profile's own DIDs, and its DTCs (`19 01 AF`,
`19 02 AF`). It lists only DTCs that are failed, pending, confirmed or failed since the last clear, not the module's
untested codes. DIDs whose length the profile gives are read three to a request (two for a module [behind an extended
address](#modules-behind-an-extended-address)); any a reply leaves out or doesn't fit are read again one at a time, and
must then be exactly that length.

### `--dtc-detail`

```sh
obdcracker --profile a7 scan --dtc-detail  # also read each listed DTC's snapshots and extended data
```

Also reads, for each DTC a module lists, its snapshot records (`19 04 <DTC> FF`) and extended data records
(`19 06 <DTC> FF`), the same reads as [`dtc`](#dtc), and prints them under the DTC in the same form:

```text
77A gateway DTC 0016A0 failed (status 01)
77A gateway DTC 0016A0 snapshots (service 0x19 refused: incorrect message length or invalid format (0x13))
77A gateway DTC 0016A0 extended data: none (status 01, failed)
```

A module with no DTCs, or whose DTC list wasn't read, is asked nothing more. A module that says it is busy or leaves a
read unanswered gets no more of them, and a line says how many DTCs weren't read and why; an unanswered read also prints
the same note as `dtc` about connecting again. A DTC whose profile has a name prints it in quotes after its code
([profile `[[module.dtc]]`](profiles.md#dtc-names)). The reads take a request or two per DTC, so a module with many
DTCs takes a while. They go after the module's other reads, and `diff` leaves them out because they change between runs.
`--dry-run` lists them.

### Readiness, pending and permanent DTCs, freeze frame, mode 06

After each ECU's stored DTCs, `scan` prints what a generic scan tool shows, each line starting with the ECU's CAN ID:

```
7E8 MIL off, 0 DTCs, compression ignition
7E8 monitor misfire complete (continuous)
7E8 monitor fuel system incomplete (continuous)
7E8 monitor exhaust gas sensor incomplete
7E8 pending DTCs P0299
7E8 permanent DTCs (none)
7E8 freeze frame stored by P0299
7E8 freeze frame PID 05 90 °C
7E8 mode 06 monitor IDs 01, 21
```

- **MIL and monitors** come from the mode 01 PID 01 reply, with no extra request: the lamp, the DTC count, the engine
  type and one line per monitor the ECU supports, `complete` or `incomplete`. Misfire, fuel system and components are
  continuous monitors. The rest run only when the car's conditions allow, so `incomplete` can just mean the drive
  cycle hasn't happened. An ECU without PID 01 prints none of these, and a reply that doesn't decode prints
  `readiness (<why>)`.
- **Pending (mode 07) and permanent (mode 0A) DTCs** print as a list, `(none)`, `(not supported)` where the ECU
  refused the mode, or `(<why>)` where the read failed. A broadcast an ECU doesn't support gets no answer, so
  `(no reply)` is also what an ECU without the mode shows; after an answered mode 07 it reads
  `(no reply; older ECUs ignore mode 0A)`.
- **The freeze frame** (mode 02, frame 0) starts with the DTC that stored it (PID 02). `freeze frame (none)` is a
  stored code of P0000, and then no more is read. Otherwise each PID the frame holds prints as in mode 01, and a PID
  that failed prints why.
- **Mode 06** prints the monitor IDs the ECU supports. The test results behind them aren't read yet (#345).

The scan sends 2 more broadcasts for modes 07 and 0A, 1 for the freeze frame's cause (more when a frame is stored: its
bitmaps and each PID in it) and 1 or more for the mode 06 bitmaps. With no ECU known by then, modes 02 and 06 aren't sent at all.

### Gateway list

If the profile has a `[gateway_list]` ([profiles](profiles.md#gateway-list)) and its gateway answered, scan ends by
reading the gateway's installed-module list and comparing it with the modules it tried (this example is a scan with
`--discover-tp20`; without it the 12 `silent` addresses are `not tried`):

```
gateway lists 73 installed modules: 26 found, 12 silent, 35 not in profile
  05 silent
  34 not in profile (request 0x755)
  22 not in profile (request 0x71D)
```

The summary counts each status and names the addresses when there are 8 or fewer of a status; each module that wasn't
found then gets a line, with its request CAN ID if the gateway gave one. An address the gateway lists twice shows
twice. The statuses:

- `found`: a profile module with that VAG address answered the scan, or a TP2.0 setup to it (`--discover-tp20`).
- `silent`: it was tried and nothing answered. A TP2.0 setup counts as a try only with `--discover-tp20`.
- `not tried`: a profile module has the address but scan skipped it, such as one that isn't plain UDS, or the profile lists
  it under `[discovery_tp20]` and scan wasn't given `--discover-tp20`.
- `not in profile`: no profile module has that VAG address. That includes a module the profile lists without a
  `vag_address`.

A `found` module is only as certain as its profile address. On the A7, thirteen addresses (airbag 15, climate 08, rear
climate 28, parking brake 53, headlight range 55, top view 6C, rear lid 6D, night vision 84, camera 85, belt tensioners
8F and 90, scr AC, parking aid 10) are each the module's own claim, not confirmed by the gateway's list
([profiles](profiles.md#gateway-list)).

If the list can't be read, scan prints a `warning:` and its result and exit status are unchanged. `--dry-run` says
which two reads a live scan adds.

### `--extended`

```sh
obdcracker --profile a7 scan --extended  # also read the profile's extended-session DIDs
```

Also reads the DIDs the profile marks `session = "extended"`. After a module's other reads it enters the extended
session (`10 03`), reads them (with `3E 00` before a read once 2 s have passed since the module last accepted one), and
returns it to the default session (`10 01`). A module with no such DIDs isn't switched, and without `--extended` those
DIDs show as not read. A module that refuses the session loses only those DIDs.

### `--discover`

```sh
obdcracker --profile a7 scan --discover  # also look for modules the profile doesn't list
```

First looks for modules the profile doesn't list. It reads the part number (`22 F1 87`) from each request ID in the
profile's discovery range, one at a time and through the policy narrowed to those IDs, then scans whatever answered
along with the profile's modules. A module the profile lists with a protocol other than `uds` (such as `kwp2000`) is
only reported, since `scan` can't read it ([`read-local`](#read-local) reads a `kwp2000` one). Whatever a discovery pass finds counts as an answer, so scan doesn't end
with `nothing answered`. An ID in the range that another one is answered on isn't asked
([details](profiles.md#discovery-ranges)). On the A7 the range is 0x700 to 0x769, replies at +0x6A. A module whose
request ID is past 0x769 isn't found by that pass.

### `--patient-ids`

```sh
obdcracker --profile a7 scan --discover --patient-ids 71D,755  # and ask these again, patiently
obdcracker --profile body.toml scan --discover-extended --patient-ids 750/2A
```

With `--discover` or `--discover-extended`. After that pass, asks again each one listed here that didn't answer,
waiting up to 5 s for each (about 1 s on a plain ELM327), for a module that answers slowly. The A7 gateway's tables
list 71D and 755 as request IDs (#169).

A request ID of `--discover` is three hex digits. An address of [`--discover-extended`](#--discover-extended) is the
request ID, `/` and two hex digits, such as `750/2A`. Each must be one its pass asks, listed once, with that pass's
flag given; anything else is refused before anything is sent. A bare `750` is refused when the profile's
`[discovery_extended]` table shares it: give the address too. With `--wide`, the recheck before the wide pass skips the
IDs already asked here.

### `--discover --wide`

```sh
obdcracker --profile a7 scan --discover --wide  # and past the discovery range
```

Then looks further, at 0x76A to 0x795 on the A7 (replies up to 0x7FF), where VW's MQB cars put the MMI (0x773). Those
request IDs are the first pass's reply IDs. It skips those a module it knows of (listed in the profile, or just found)
answers on, and any whose reply would be an OBD-II ID. A module that stayed silent in the first pass could still own
one, so before the wide pass it asks each of those first-pass IDs again, waiting up to 5 s for each, to find a module
that was only slow. The wide pass waits as long, for modules such as the MMI whose replies the gateway may route
slowly. An OBDLink (STN chip) can wait that long; a plain ELM327 waits about 1 s at most, and the output says so. One
that doesn't answer `22 F1 87` at all could still own one, so `--wide` is opt-in and may send a read on that module's
reply ID: a frame no module receives, since modules only send on theirs. A module that speaks only KWP2000/TP2.0, as
some older MMIs may, doesn't answer any pass. `--wide` is a long command: it is refused on a low battery and stopped
if the battery drops ([Battery voltage](#battery-voltage)).

### `--discover-29bit`

```sh
obdcracker --profile a7 scan --discover-29bit  # look on 29-bit IDs too
```

Looks on 29-bit CAN IDs, as `--discover` does on 11-bit ones: the part number (`22 F1 87`) from each request ID in the
profile's 29-bit discovery range, then a scan of whatever answered, as with [`--discover`](#--discover). On the A7
that's VAG's 0x17FC0000 to 0x17FC00FF, replies on 0x17FE00xx (256 reads, about 4 minutes on an ELM adapter). The
adapter switches to 29-bit CAN for them and back. It can run with `--discover` or alone. Whether the A7 has any module on these IDs is unknown (#89).

### `--discover-extended`

```sh
obdcracker --profile body.toml scan --discover-extended  # look behind a shared CAN ID
```

Looks for the modules behind a CAN ID that several share, told apart by their
[extended address](#modules-behind-an-extended-address), as Toyota's `0x750`. The profile's
[`[discovery_extended]`](profiles.md#discovery-ranges) table gives the request and reply IDs and the address range.
Each address gets one part-number read (`22 F1 87`) through a policy narrowed to the profile's modules and those
addresses, and only a reply from that address counts. The addresses the policy always refuses are never asked
([why](safety.md#addressing)). Whatever answers, a refusal included, is printed as `758/2A found at 750/2A` and then
scanned, as with [`--discover`](#--discover); one the profile doesn't list is named `module-750/2A`. `profile draft`
turns the run's audit log into modules with an `extended_address`, each with the protocol its UDS reads showed
([rules](profiles.md#drafting-a-profile)).

Through an ELM327 a silent address takes about 1.2 s, so a range of 0x08 to 0xFF (232 addresses) takes about 5
minutes. It is a long command: refused on a low battery and stopped if the battery drops
([Battery voltage](#battery-voltage)). It runs alone or with the other discovery passes. A profile without the table
ends the command with status 2 and nothing sent. With `--dry-run` it prints the request to every address, in order.

### `--discover-tp20`

```sh
obdcracker --profile a7 scan --discover-tp20  # then look for VW TP2.0 modules
```

After the scan, sends a VW TP2.0 channel setup (`<number> C0 00 10 00 03 01` on 0x200) to each module in the
profile's TP2.0 list. On the A7 these are 12 of the 13 modules that stayed silent on ISO-TP (#92), all but the MMI
(#89). The `TP2.0` lines show a module's TP2.0 number, while the gateway list shows its VAG address: the A7's radio is
`TP2.0 52` in the first and `56` in the second ([profiles](profiles.md#discovery-ranges)). For each module that
answers, it shows the channel it gave, a refusal or the bytes it sent. It then closes each channel with `A8`. Then, for
each module that gave a channel, it opens one again, asks for VAG's diagnostic session (`10 89`, which the modules want
before they answer reads: car session 9's module 52 answered `1A 9B` with `7F 1A 11` without it), reads the module's
identification (KWP2000 `1A 9B`), showing the bytes and their printable text, and closes the channel, which ends the
session ([how](tp20.md#data-transfer)). A module that answers `1A 9B` with `7F 1A 11` (service not supported, whatever the
session) is asked on the same channel for its part number (`22 F1 87`) and its ODX name (`22 F1 9E`) instead, one request
each, since KWP2000's `22` takes one identifier. Each is a line of its own, `TP2.0 52 F187 4G0035082G`: the text if it's
printable, written as scan writes a DID's text (the padding a module adds is dropped, and it's quoted only when it starts
with `(`, `[` or `"`), the bytes in brackets if not, `(empty)` for no value, `refused (...)` or
`not read (...)` otherwise, with the reply's bytes if it isn't `62` and the ID asked for. A read that fails closes the
channel, so the next is shown as not read without being sent. Any other refusal of `1A 9B` sends no `22`. The `1A 9B` line ends with the session the read ran in: `(session 89)` if the
module answered exactly `50 89`, else `(default session: ...)` with why (`10 89` refused with its code, not answered,
or answered with other bytes), and the read is still tried, on a new channel if the failed request closed the first. A record that doesn't start with
the `9B` it answers is shown as not read, with its bytes. An adapter failure on a channel ends the scan with an error.
The modules aren't scanned otherwise. A disconnect goes
only on a channel a module gave in answer to its setup, answered on 0x300 as the setup asked, and never on an ID
below 0x300, an ID a profile module uses, or the OBD-II IDs. If the policy refuses one, the output says so, and
the module closes the idle channel by itself. Over an ELM adapter it needs one that echoes each character as it reads it,
such as an OBDLink ([why](elm327.md#vw-tp20-channel-frames)); with `--gsusb` or `--socketcan` the frames go out as raw CAN
frames of their own length ([how](raw-can.md#vw-tp20)).

## `sweep`

```sh
obdcracker --profile a7 sweep --module "head-up display" --range 0600-06FF  # DIDs it answers
```

Looks for the DIDs one profile module has that no profile lists yet, such as the head-up display's adaptation values.
It reads each DID in the range (`22 xxxx`), one request each, and lists those the module answers, skipping refusals as
out of range (NRC 0x31). It asks for an explicit range and prints how many reads that is first. It stops early, keeping
what it found, if the module goes quiet (3 reads in a row with no final answer), refuses `22` itself (such as "service
not supported in active session"), says it's busy, or the adapter fails, and prints the command to go on with when
that can help. `--extended` sweeps in the extended session, entered and left as `scan --extended` does, and warns if
the module may not have left it. A sweep that finishes after a request went without a definite answer notes that a
late answer may yet arrive, so connect again before reading from that module again. A sweep of more than 256 DIDs is
a long command: it is refused on a low battery and stopped if the battery drops
([Battery voltage](#battery-voltage)).

`--patient` waits up to 5 s for each reply (about 1 s on a plain ELM327), for a module that answers slowly: the A7's
gateway refuses `22 00BE` after more than 1.1 s, so a usual sweep takes that refusal for the next read's answer and
stops there (#171). Each read then takes up to the full wait, so give it a narrow range, such as `--range 00BE-00BE`.

## `dtc`

```sh
obdcracker --profile a7 dtc --module gateway --code 0016A0  # one DTC's stored detail
```

Reads one DTC from one profile module: every snapshot record (`19 04 <DTC> FF`), what the module stored when the fault
happened, then every extended data record (`19 06 <DTC> FF`), such as how often it happened. The code is the six hex
digits `scan` lists. Records print as hex, each a record number and its data: their lengths depend on the module's data
identifiers, so only extended data the profile lays out is [split up](#split-extended-data). A snapshot reply whose
first record is shorter than the identifiers its count declares (each a 2-byte DID and data), or that declares none, is
shown as undecodable, with its bytes. A refusal of one read doesn't stop the other. If the snapshot read goes
unanswered, the extended data isn't asked, because a late refusal doesn't say which read it answers; nor if the module
says it's busy (NRC 0x21), since it's still on the first.
The code can't be 000000 (no code) or FFFFFF (every group). If the module answers nothing, the command fails. If the
profile names the DTC (`[[module.dtc]]`), the name is printed in quotes after the code. [`scan --dtc-detail`](#--dtc-detail)
reads these for every DTC a module lists.

`--record 01` reads only that record of each instead (`19 04 <DTC> 01`, then `19 06 <DTC> 01`), as two hex digits;
the default is `FF`, every record. `FE` is refused: it means every OBD record only to the extended data read. It's
for a module that refuses `FF` but may answer a single record (#169). A reply for another record isn't taken as the
answer, since it may be a late answer to an earlier request.

### Split extended data

Under the bytes, each extended data record the profile lays out
([`[[extended_data]]`](profiles.md#extended-data-records)) prints its fields on a line of its own. The bytes from the
first record it doesn't lay out follow as `not split`; if that is the first record of all, there is nothing to add:

```text
791 night vision DTC 001017 extended data: [01 06 FE 02 3B 02 3C 84 00 00 68 98 0A 26 77 76 76 1B 79 75 7B 17] (status 09, failed, confirmed)
791 night vision DTC 001017 extended data 01: priority 6, fault frequency 254
791 night vision DTC 001017 extended data 02: reset counter 59, mileage (km) 146564, unknown [00 00], date 2026-02-12 00:40:38
791 night vision DTC 001017 extended data not split: [77 76 76 1B 79 75 7B 17]
```

The date is from the car's own clock, which can be wrong. The mileage is the car's too, in the bytes as well as in the
fields, so look before you share the output.

## `read-dids`

```sh
obdcracker --profile a7 read-dids --module transmission --did F187,F188,F189,F191  # one request for four DIDs
```

Reads several DIDs from one profile module with a single request (`22` and each DID), such as the four identification
DIDs: 9 bytes, so it goes out in segments. The DIDs are four hex digits each, comma-separated, in the order the reply
must hold them: 1 to 21 (a request of at most 43 bytes, under the driver's 44), with no repeats. The policy approves the
request as it does any other, the profile can only narrow it, and nothing is sent if it refuses.

Through an ELM327 (`--serial` or `--tcp`), a read of 4 or more DIDs first sends a read of the first DID alone, since the
adapter sends a request over 7 bytes in segments only once an earlier request has shown that it echoes each character.
If the module doesn't answer that read, the long request isn't sent. Every other backend (`--gsusb`, `--socketcan`,
`--sim`) sends the one request. `--dry-run` has no backend, so it says both. A module [behind an extended
address](#modules-behind-an-extended-address) gets no first read, and through an ELM327 takes at most 2 DIDs.

A module leaves out of its reply the DIDs it doesn't support (ISO 14229-1; it refuses with `7F 22 31` only when it has
none of them), so the reply may hold fewer DIDs than were asked for, still in the order asked. Each DID it left out is
printed as `<ID> <module> <DID> (not in the reply)`, and the read still succeeds.

The reply doesn't say where one DID's data ends, so it is split only as far as the profile gives lengths. Each DID whose
length the profile gives is shown as `scan` shows it. A DID is text if ISO 14229-1 names it as text (F187, F188, F189,
F191, F197 and F19E), else it takes the format its profile entry gives, else it is text if `scan` reads it by default
and hex if not. Text is shown as `<ID> <module> <DID> <text>` without its padding (`7E9 transmission F187 4G0907401N`)
when its data is printable, else as `<ID> <module> <DID> [bytes]` in hex. Text whose data is only padding (spaces or
NULs) is shown as `<ID> <module> <DID> (empty)`, and text that starts with `(`, `[` or `"` is put in double quotes
(`"(empty)"`, with `\"` and `\\` inside) so it can't pass for a marker, for bytes or for quoted text. A DID the profile
gives as `hex` (such as F18B) is always hex. F190 is text only if it is a VIN (17 bytes of one filler, such as dashes,
is `(not set)`, and anything else is hex). The `--json` document keeps the bytes. From the first DID in the reply with
no length that isn't the last one asked for, the rest is printed whole, as `<ID> <module> <DIDs> not split, as the
profile gives no length for the first [bytes]`, from that DID's echo on (a DID with no length that is the last one asked
for takes the rest of the reply). The reply is checked exactly as far as it is split: each echo is one of the DIDs asked
for and comes in the order asked, with none repeated; each known length is held to; and nothing is left over once the
last DID is split. The length of a DID the reply leaves out doesn't matter. The bytes after the first DID with no length
aren't checked beyond that DID's echo and one data byte, so the DIDs after it aren't reported as left out: they are in
the `not split` line. A reply that fails any check (a DID out of order, a DID not asked for, bytes after the last one,
or a reply that leaves out every DID) is printed as `(reply is malformed: <bytes>)` and shows no values; a refusal is
printed by name, as `scan` does. The command exits 0 when the module gave a good reply, left-out DIDs included, 1 when
it didn't, refused or said nothing, and 2 for a bad command line (a DID that isn't four hex digits, a repeat, none or
more than 21, a module the profile doesn't have, no profile).

An ELM327 sends a request over 7 bytes in segments only on an adapter that has shown it echoes each character as it
reads it, and its first request shows that, so with 4 or more DIDs the command first reads the first DID alone (a single
frame to the same module, through the same policy) and then sends the whole read: the audit log has both. A list the
command would refuse is refused before that first read. If the first read gets no answer, the whole read isn't sent
(status 1), since the module's late answer could be taken for the whole read's; a refusal counts as an answer. `--dry-run`
prints the frames of the whole request only, and `--elm-segmenting caf0` chooses how an STN sends it
([above](#sending-a-long-request-on-an-stn---elm-segmenting)).

## `read-local`

```sh
obdcracker --profile camry read-local --module engine --ident 88,9B --local 01,02 --dtcs
```

Reads one profile module that speaks KWP2000 (ISO 14230-3) on ISO-TP, the profile's `protocol = "kwp2000"`, to find
out which reads it answers. No car has confirmed it yet: it has been run only against simulated modules and a fake
adapter.

| Option | What it sends |
|---|---|
| `--ident 88,9B` | `1A 88`, then `1A 9B`: ReadEcuIdentification, one request for each identification option |
| `--local 01,02` | `21 01`, then `21 02`: ReadDataByLocalIdentifier, one request for each local identifier |
| `--dtcs` | `18 00 FF 00`: ReadDiagnosticTroubleCodesByStatus, every group |

Give at least one of the three. Each value is two hex digits, with no repeats within a list, and a run is at most 32
requests in all. They go out once each, in the order identification, local identifiers, DTCs, and the policy approves
every one, as KWP2000 reads, before the first is sent. `read-local` takes only a `kwp2000` module, and `read-dids`,
`sweep`, `dtc` and `live` take only a `uds` one.

Each request is printed with the module's reply ID and name. Nothing is decoded, since each manufacturer lays these
replies out its own way:

```
7B8 combination 1A 87 (no reply)
7B8 combination 1A 88 [88 41 42] (may answer an earlier request)
7B8 combination 21 01 [41 42 43] "ABC"
7B8 combination 21 02 (service 0x21 refused: request out of range (0x31))
7B8 combination 18 00 FF 00 [00]
```

After `21 XX` the bytes are what follows `61 XX`. After `1A` and `18` they are everything that follows `5A` or `58`:
ISO 14230-3 leaves what a `1A` reply echoes to the manufacturer. A `1A` or `21` reply whose bytes are all printable
ASCII is also shown as quoted text (with `\"` and `\\` inside). A reply too short to hold anything is printed with the
reason and its bytes, and a refusal by name.

A refusal or a silence doesn't stop the run, with two exceptions, and then the requests not sent are named on stderr:

- two requests in a row get no reply, so a module that isn't there doesn't cost a wait for each request;
- the module says it is busy (NRC 0x21): ask for the rest a little later.

A failure of the adapter ends the run too, and what was read before it is still printed.

`(may answer an earlier request)` means an earlier request of the same service went unanswered, and nothing in this
reply says which of the two it answers: only a positive reply to `21` echoes what was asked. Read it again on its own
before relying on it.

The command exits 0 when any request got data, 1 when none did or the adapter failed, and 2 for a bad command line (none
of the three options, a value that isn't two hex digits, a repeat, more than 32 requests, a module the profile doesn't
have or one that isn't `kwp2000`, no profile). `--dry-run` prints the frames of every request.
[`--json`](json.md#read-local) has the same reads.

No simulated car answers KWP2000's own `read-local` reads for its `kwp2000` modules. The Venza's are silent under
`--sim venza`. The Camry's refuse every `read-local` request with NRC 0x11 under `--sim camry`, which is a stand-in:
the car was never sent one. The Camry's engine is still listed as `kwp2000` and its fixture carries its OBD-II data, so
under `--sim camry` `scan` reports its mode 01 PIDs and `fingerprint` reports its mode 09 calibration IDs and CVNs;
neither reads its DIDs (`scan` skips a `kwp2000` module, and `fingerprint` leaves its DIDs unread).

## `live`

```sh
obdcracker --sim a7 live --pid 0C,0D,05,0B --interval 250ms --duration 60s --csv drive.csv
obdcracker --profile a7 live --pid 0C --did transmission:F187,transmission:F189   # PIDs and profile DIDs together
```

Reads mode 01 PIDs, and DIDs from profile modules, again and again: a poll every `--interval`, for `--duration` or until
Ctrl-C. It reads only, through the [safety policy](safety.md), and is the CLI's face of the library's
[`Poller`](library.md#live-data). At least one of `--pid` and `--did` is needed.

| Option | |
|---|---|
| `--pid 0C,0D,05,0B` | The PIDs, two hex digits each. A supported-PID bitmap (`00`, `20`, ...) or a repeat is refused (status 2) |
| `--did engine:F190,transmission:F187` | `MODULE:DID`: the module's name in the profile and four hex digits. Needs `--profile` or `--sim`, and a plain UDS module. One request a module each poll, in the order each module is first named; 1 to 21 DIDs a module, no repeats |
| `--interval 250ms` | The time from the start of one poll to the start of the next: `250ms`, `2s`, `5m` or `1h`, a whole number and a unit. At least 50 ms, at most 1 h. Default 250 ms |
| `--duration 60s` | Stop after this long. Not 0. Default: go on until Ctrl-C. The first poll is always taken, and another only if it is due before the duration is over |
| `--csv drive.csv` | Append the values to this file ([below](#the-csv)) |

**Timing.** Polls don't pile up. A poll that takes longer than the interval is followed by the next one at once, not by a
run of them to catch up (`next_due` in the library), so a slow adapter polls as fast as it can instead of falling behind.
The time column shows when each poll really started.

**What it shows.** Each sample is the PIDs each ECU answered (`7E8 0C 812.5 rpm`) and then each module's DIDs
(`7E9 transmission F187 "4G0927158Q"`). On a terminal the table is drawn again in place, under a `sample 12 at 2950 ms`
heading; on Windows, or when stdout isn't a terminal, each sample is one line instead, `2950 ms | 7E8 0C 812.5 rpm |
7E8 0D 0 km/h | ...`, so a pipe or a file works with a line-by-line tool. On a terminal a line wider than the window
is cut at the window's width, not wrapped, so the redraw stays aligned; widen the window to see the rest. The width is read
for each draw, so a resize is picked up, and it counts characters, so a double-width character could still reach past the
edge (autowrap off keeps the rows aligned then). Where the width can't be read (Windows has no redraw anyway), the line is
written whole and the terminal cuts it. Autowrap is turned off for each
draw and back on at its end; a Ctrl-C that lands in the middle of a draw too big for the terminal's buffer can leave it off,
and `reset` brings it back. Notes and warnings go to stderr.

- **A PID an ECU doesn't have** gets no line. A PID that **no** ECU lists in its supported-PID bitmaps is said once
  (`note: no ECU lists PID 0B: it is not polled`) and never asked for. If none of the PIDs is listed and there are no
  DIDs, the command says so and exits 1.
- **An ECU whose list of supported PIDs couldn't be read** (or only in part) is said once as a warning, and the PIDs it
  didn't list aren't polled from it.
- **A reply that can't be read** is shown as `7E8 0C malformed (...)` (or `(service 0x01 refused: ...)`) and gets no CSV row.
  A module's refusal of its DID request is one line for the module: `7E9 transmission F187 F189 (service 0x22 refused:
  ...)`.
- **A DID** is shown as text, in quotes (a quote or backslash in it is escaped), where it is text (the standard's
  identification DIDs and the profile's `decode = "text"`) and the data is printable, else as `[bytes]` in hex, so the
  text `[FF]` (`"[FF]"`) and the byte FF (`[FF]`) can't be mistaken for each other. The VIN (F190) is a VIN, `(not set)` or bytes. A DID the module left out
  of its reply is `(not in the reply)`, and the ones after a DID the profile gives no length for are shown whole, as
  [`read-dids`](#read-dids) does, with neither a CSV row.
- **Through an ELM327,** a poll of only DIDs, with 4 or more for a module (a request of over 7 bytes), first reads that
  module's first DID alone, as `read-dids` does, since a plain ELM327 sends a long request only once an earlier one has
  shown that it echoes each character. If that read gets no answer, the command stops (status 1) before the long request. A
  poll with PIDs sends the supported-PID bitmaps first, so it needs no such read.
- **A module [behind an extended address](#modules-behind-an-extended-address)** is asked for two DIDs a request, one
  request after another, and needs no first read. A DID the profile gives no length for ends its request, so none of
  its DIDs is shown `not split`. A request refused as out of range (`7F 22 31`) leaves its DIDs `(not in the reply)`, unless every
  request of the module is refused so; any other failure is one line for the module, and the rest of its requests
  aren't sent.

**It stops, with status 1, when the battery drops.** A `live` run with no `--duration`, or one over 5 minutes, is a [long
command](#battery-voltage): it is refused on a battery under 11.8 V, and the voltage is read again every 50 polls or 30
s, whichever comes first (each reading is in the audit log). A reading under 11.8 V stops the run with `stopped: the
supply voltage fell to ...`. `--force-low-voltage` skips both. A shorter run only gets the warning.

**It stops, with status 1, when a request goes unanswered.** A reply that only missed one poll's wait can arrive during the
next poll, which sends the same request, and be read as that poll's value. Nothing in it tells them apart, so no value after
the silence can be trusted: the first sample with a request an ECU should have answered but didn't (an ECU that lists a PID
and is silent, a module that doesn't answer its DID request, no ECU answering the bitmaps) isn't shown or
written, and the command stops with `stopped: a request went unanswered`. The rows already written stay in the CSV, with
no marker row in it: run the command again to continue. An ECU that doesn't list a PID is silent to it every time and
doesn't count. Also status 1: the adapter fails, the policy refuses a request, or the CSV file can't be opened or
written. Status 2: a bad command line, as for the other commands, and `--json`, which `live` refuses since its table has no
JSON document.

**`--dry-run`** polls once through the dry run: it prints the frames of the bitmap request (`01 00`) and of each module's DID
request, then the PID requests a poll sends once the bitmaps are read (up to six known PIDs a request, any other PID
alone), then the further DID requests of a module [behind an extended address](#modules-behind-an-extended-address), and
says what the rest of a live run does. It takes no `--csv`, since nothing is written.

### The CSV

`--csv FILE` appends to `FILE`, writing the header first if the file is new or empty:

```
elapsed_ms,ecu,pid_or_did,value,unit
0,"7E8","0C",812.5,"rpm"
0,"7E8","0D",0,"km/h"
0,"7E9","F187","""4G0927158Q""",""
250,"7E8","0C",830,"rpm"
```

One row for each value of each sample, in the long form that is easy to diff and to plot. `elapsed_ms` is the time from the
start of the command to the start of the sample's poll, the same for every row of a sample. `ecu` is the reply CAN ID as
three hex digits (a DID's is its module's, with `/` and the address for a module behind an extended address: `758/2A`). `pid_or_did` is two hex digits for a PID and four for a DID. `value` is a
number for a PID the library decodes, written as it is, and everything else (a PID it doesn't decode, as `[bytes]`; a
DID, as text or `[bytes]`) is text. A DID's text is quoted inside the field, as in the table (`"""4G0927158Q"""` once the
field is quoted), so the text `[FF]` and the byte FF differ. `unit` is the PID's unit, or empty. **Every field that isn't a
plain number is quoted, with any quote inside it doubled**, so a comma or a quote in a DID's text can't move a column.

A value that couldn't be read gets no row, so a gap in a PID's rows is a failure or an ECU that doesn't have it; the table
and stderr say which. A file that already has data must start with this header, or the command refuses it (status 1) and
leaves it alone; a last row cut off without its line break is ended first. Each sample's rows are written to the file in one
write, so what Ctrl-C leaves is whole samples.

### The audit log

Every request goes in the [audit log](safety.md#audit-log), however long it runs, and there is no way to leave
requests out. On the simulated A7, with two ECUs answering the PID request, a poll is three lines, one request and a
reply each, about 270 bytes: at 4 Hz that is 1.1 KB a second, about 4 MB an hour. An ELM327 logs its own lines too (the
frames it was written and read), so expect more. A long drive's log is big; point `--audit-log` somewhere with room, or
rotate it between runs.

## `monitor`

```sh
obdcracker --serial /dev/ttyUSB0 monitor --filter 7EX --duration 30s
obdcracker --dry-run monitor --filter 18DAF1XX   # the adapter commands it would write
```

Listens to the bus through an ELM327 or STN adapter and prints each CAN frame it hears, `<milliseconds since the start>
<CAN ID> <data>`, one to a line (`     412 7E8 03 41 0C 1A`). It **sends nothing**: no request, no frame. It writes only
commands to the adapter, and the first is the one that makes the monitor silent on the bus (`STCMM 0` on an STN,
`AT CSM 1` otherwise), which must answer `OK` or the command stops before it listens. The order, and why, are in
[the ELM327 notes](elm327.md#listen-only-monitor). Every frame heard goes in the audit log as `"dir":"heard"`, with the
adapter commands around it, and no `"dir":"tx"` entry is ever written.

| Option | |
|---|---|
| `--filter 7EX` | Which CAN IDs to show, as an ELM327 `AT CRA` pattern: 3 characters for 11-bit IDs or 8 for 29-bit ones, each a hex digit or `X` for any digit, upper- or lower-case. A first digit above 7 (3 characters) or 1 (8 characters) is refused, since no ID has it. Default `7XX`, every diagnostic ID. A 29-bit pattern switches the adapter to 29-bit CAN for the listen, as `scan --discover-29bit` does. Narrowing by data bytes (`AT CF`, `AT CM`, the STN's own filters) isn't offered |
| `--duration 30s` | How long to listen: `500ms`, `30s`, `5m`, a whole number and a unit, 1 ms to 5 minutes. Not 0. Default 30 s |

- **The bus must have other nodes.** The monitor acknowledges nothing, and a CAN frame needs one node to acknowledge it.
  Behind the gateway of a car with only this adapter and one module on that bus, the module repeats a frame nobody
  acknowledges and the adapter says `CAN ERROR`: `monitor` then fails with that, printing no repeat as a frame. It is a
  tap for a bus other nodes talk on, such as the gateway with the engine and transmission modules, not for hearing a
  module answer a tester that isn't there ([why](elm327.md#listen-only-monitor)).
- **It fails** (status 1) if the adapter can't be silent, if the adapter prints `BUFFER FULL` (frames were lost: narrow
  `--filter` or use a faster baud rate), says `CAN ERROR` or another failure, stops monitoring by itself, or prints
  something that isn't a frame. A frame the adapter couldn't read (`<DATA ERROR`) is logged and the listen goes on. The
  frames heard before a failure stay printed and logged.
- **Ctrl-C** ends the process at once. The adapter is left monitoring until it is next reset, which the next connection
  does; the frames already printed are in the audit log.
- **Short on purpose.** A monitor holds the adapter awake and can't read the battery while it runs (any command stops
  it), so `--duration` stops at 5 minutes and the [battery guard](#battery-voltage) reads the voltage once before the
  run, as for other short commands: it warns on a low battery and doesn't refuse. Run it again for longer.
- **Not with** `--json` (it prints text), `--sim` (no bus), `--elm-segmenting` (no request), or `--gsusb`/`--socketcan`:
  those adapters' listen-only mode isn't wired to `monitor` yet (#42), and the program says so. Status 2 for each.
- **`--dry-run`** opens no adapter and prints the adapter commands for an STN and for another ELM327, in order, with the
  `X` that stops the monitor. A connection that has already set some of them skips those; an unpaced STN adds `AT AT0`
  and `AT AT1` around the modes.
- A Wi-Fi adapter gets the usual warning about the battery and anyone in range.

## `diff`

```sh
obdcracker --json fingerprint > before.json
# ... have the car tuned ...
obdcracker --json fingerprint > after.json
obdcracker diff before.json after.json
```

Compares two [`--json`](#json-output---json) documents of the same command and prints what changed from the first to the
second, one line per change, or `no changes`. It opens no adapter, needs no profile and writes no audit log, so every flag
that picks an adapter, a profile or the log (and `--dry-run`) is refused with status 2. It works on `fingerprint`, `scan`,
`sweep`, `vin` and `read-dids` documents; a document of another command (`read-local`, `dtc`, `adapter`, `ports`, or
`diff`'s own output),
two documents of different commands, a file that can't be read, isn't UTF-8 or JSON, is over 64 MiB, has a schema this build
doesn't read, or a result that isn't its command's is an error that names the file (status 2, nothing on stdout).

```
7E8 CALID 1: "4G0907589F" → "4G0907589G"
7E8 CVN 1: 9BF7470D → 38D3FF82
transmission F189 "0005" → "0006"
module added: 5F mmi (0x77F)
engine DTC new: 0016A0 (confirmed)
```

A DID's, CALID's or ECU name's text is in double quotes (`\"` and `\\` for those characters), so it can't pass for bytes
(`[01]`) or a marker (`(absent)`, `(not set)`, `(empty)`, or why a read failed, such as `(no reply)`).

- **Exit status:** 0 when nothing changed, 1 when something did (as `diff(1)` does), 2 on an error.
- **What is compared:** each emissions ECU's calibration IDs and CVNs by slot (`fingerprint`), its supported mode 01 and
  mode 09 PIDs, name and stored DTCs (`scan`), its pending and permanent DTCs, the MIL and each readiness monitor both
  reads say it supports (`scan`: `7E8 MIL: off → on`, `7E8 monitor exhaust gas sensor: incomplete → complete`), the modules found, each module's DIDs (a DID's text, bytes, "not set", or
  why it wasn't read, and a DID only one document has), whether it answered, and its DTCs: new, cleared, or with a
  changed status (`scan`). Part and software numbers are DIDs, so they show here. The live values of mode 01 PIDs, a DTC
  count, a freeze frame and the mode 06 monitor IDs aren't compared, since they change on every run. A scan from before
  these reads (JSON schema 1) compares with a newer one without reporting them as changes.
- **Matching:** ECUs by their reply CAN ID, and modules by name, reply CAN ID and [extended
  address](#modules-behind-an-extended-address) together, so a module that answers on another ID or address is one removed
  and one added. An ECU or module in only one document is one line; what it holds isn't listed.
- **A list that failed:** if a list (calibration IDs, DTCs, ...) couldn't be read in one document and was in the other, the
  line says it can't be compared (`engine DTCs can't be compared: old read, new no reply`) instead of listing every entry
  as new or cleared.
- **Order:** the same whatever order the documents list things in: ECUs by CAN ID, then modules by name, CAN ID and address,
  and within each by DID or DTC. A file that lists the same ECU, module, DID, DTC or PID twice (a hand-edited one) is an
  error that names the file and the entry (status 2): which entry is the car's can't be told, so nothing is compared.
- **VINs:** a VIN is shown only when it changed (`vin`: `7E8 VIN <old> → <new>`; `scan`: the F190 line). An ECU that only one
  `vin` document has is `7E8 ECU added` or `removed`, without its VIN.
- **`sweep`:** both documents must be of the same module. A sweep that stopped early (the battery guard, a silent module)
  didn't read what is past its stop, so only the DIDs both sweeps read in full are compared; when that is less than the
  range either sweep asked for (two sweeps that stopped at the same DID included), a note on stderr gives it. Two sweeps
  with no DID in common are an error.
- **`read-dids`:** both documents must be of the same module and have asked for the same DIDs. The split DIDs' bytes are
  compared (a DID split in one and left out of the other is `(absent)` on the left-out side), and the bytes the profile
  gave no length for (`unsplit data`).
- **Text from the files** is shown as printable ASCII, anything else as `\u{...}`, so a document can't put an escape sequence
  on your terminal.
- **`--json diff`** prints the changes in the usual [envelope](json.md#diff), and the exit status above.

## `profile draft`

```sh
obdcracker --audit-log camry.jsonl scan                       # on the car, with no --profile
obdcracker profile draft camry.jsonl > camry.toml             # later, at a desk
obdcracker --profile camry.toml scan                          # after reading it through
```

With no `--profile`, `scan` asks only the engine and transmission. To find the other modules, also run
`scan --discover` into the same log, with a profile that holds only a `name`, the `bitrate` and a
[`[discovery]`](profiles.md#discovery-ranges) range.

Reads an [audit log](safety.md#audit-log) and prints a [vehicle profile](profiles.md#file-format) drafted from it on
stdout: the modules that answered, the DIDs they gave and their lengths, the bitrate and the VIN's manufacturer code. It
holds no other value the car gave. Notes on what was left out, and why, are on stderr, though a DID that was only ever
refused, busy or unanswered has none. A comment in the draft marks a protocol the log couldn't confirm. [The
rules](profiles.md#drafting-a-profile) say what a draft takes from a log; read it through before using it.

- `--name <NAME>`: the profile's name (default `draft`).
- `--bus-bitrate <BIT/S>`: the bus's bitrate, 250000 or 500000. Only a log of an ELM327/STN session says it, so give it
  for a `gs_usb`, SocketCAN or `--sim` log. One that differs from what the log's adapter was set to is an error.

It opens no adapter and writes no audit log, so every flag that picks an adapter, a profile or the log (and `--dry-run`
and `--json`) is refused with status 2. A log that can't be read, is over 256 MiB, has a line the audit log doesn't write
(the error gives the line's number), holds no request or two different VINs is an error (status 1, nothing on stdout).

The default log, `obdcracker.audit.jsonl`, is appended to by every session in that directory: give each car its own
(`--audit-log camry.jsonl`), since one profile is of one car.

## `profile import-obdb`

```sh
obdcracker profile import-obdb default.json --year 2024 --bus-bitrate 500000 > venza.toml
obdcracker --dry-run --profile venza.toml scan                # after reading it through
```

Reads an [OBDb](https://github.com/OBDb) signalset you downloaded (`signalsets/v3/default.json` of your model's repo)
and prints a [vehicle profile](profiles.md#file-format) drafted from it on stdout: the modules the model year's commands
go to, and their DIDs. What was left out, and why, is on stderr. [The rules](profiles.md#importing-an-obdb-signalset)
say what a draft takes from the file; read it through before using it, since none of it was read from your car. OBDb's
data is CC BY-SA 4.0: the draft's header credits it, and names the file.

- `--year <YEAR>`: the car's model year.
- `--bus-bitrate <BIT/S>`: the bus's bitrate, 250000 or 500000. The file doesn't give one.

It opens no adapter and writes no audit log, and refuses the same flags as [`profile draft`](#profile-draft). A file
that can't be read, is over 4 MiB, is refused by the rules or has no command for the year is an error (status 1,
nothing on stdout).

## JSON output (`--json`)

```sh
obdcracker --json scan > scan.json     # one JSON document on stdout, notes and warnings on stderr
obdcracker --sim a7 --json vin
```

`--json` goes before the command, like the other flags. It works with `vin`, `fingerprint`, `scan`, `sweep`,
`read-dids`, `read-local`, `dtc`, `adapter` and `ports`, and prints the changes [`diff`](#diff) finds. It is refused with `--dry-run`,
`live`, `update` and the `profile` commands (status 2). stdout holds only the document, and the exit status is the one
the text output would give. The fields and their forms are in
[JSON output](json.md).

## `update`

```sh
obdcracker update                          # the highest release, if it is newer than this build
obdcracker update 0.2.0                    # that release (v0.2.0 works too)
obdcracker update --main                   # the newest commit on main
obdcracker --dry-run update                # look it up and say what would be installed; installs nothing
obdcracker update 0.1.0 --allow-downgrade  # replace this build with an older one
```

Looks a release (or `main`) up on GitHub, checks that it is newer than this build, and runs the
[install script](install.md) at that exact commit: `sh install.sh --ref <commit>` on macOS and Linux, and
`powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1 -Ref <commit>` on Windows, each downloaded from
`raw.githubusercontent.com` at the same commit first. The script builds from source, so an update takes as long as a
first install. It needs `curl` (Windows 10 and later have `curl.exe`) or, on a system without it, `wget`.

- **Which release:** only published releases whose tag is exactly `v<major>.<minor>.<patch>` count (not drafts,
  pre-releases or other tags). Without a version it takes the highest version, not the newest.
- **Newer than this build:** this build's version and commit are in `obdcracker --version`. When the commit is
  known, GitHub compares it with the target's. The target is installed when it is ahead, and `update` says it is up
  to date when the commits are the same. A target that is behind, on a different line of history or not known to GitHub
  (a build from a local checkout) is refused.
- **Older versions:** a release with a lower version than this build is refused before any commit is compared.
  `--allow-downgrade` replaces the refusals above, and says which build it replaces with which (versions and short
  commits) before it installs. It doesn't change "up to date": the same commit is never reinstalled.
- **A build with no recorded commit** (`unknown` in `--version`: one made before `update` existed, or by a plain
  `cargo build`) can't be compared. It installs a release with a strictly higher version, and refuses `--main` and
  the same version unless `--allow-downgrade` is given. Running the [install script](install.md#updating) once
  replaces it with a build that records its commit.
- **`--dry-run`** goes before `update`, as for every command. It makes the same lookups and prints the command it
  would run, and downloads and installs nothing.
- **No adapter:** `update` opens no adapter and writes no audit log. `--serial`, `--tcp`, `--gsusb`, `--socketcan`,
  `--sim`, `--profile`, `--baud`, `--elm-segmenting`, `--listen-only`, `--bitrate`, `--sim-voltage`,
  `--sim-voltage-drop`, `--force-low-voltage`, `--ignore-vin-mismatch`, `--json` and `--audit-log` are refused with
  status 2.
- **Rate limit:** GitHub's API allows 60 requests an hour per address without signing in. `update` and
  `update <VERSION>` make one request per release page, one for the target's commit and, when the installed commit is
  known and differs from the target's, one comparison. `update --main` reads no release list, so it makes the commit
  lookup and that comparison only. The release list is read 100 releases at a time, and a page is read while the one
  before it was full: 99 releases take one page, and exactly 100 take two (the second empty). A list of exactly 1000
  releases takes eleven pages, and a longer one is refused after the eleventh. When the list has no
  release to install (none listed, or a named version missing) or the one it has is lower than this build's (without
  `--allow-downgrade`), `update` is refused before the commit is looked up. When GitHub refuses, `update` says so.
- **Exit status:** 0 when this build is up to date or was updated, 1 when the update was refused or failed (a
  script that failed with a code from 1 to 255 gives that code), 2 for a bad command line.
- **On Windows** the running `obdcracker.exe` can't be overwritten, so it is renamed to `obdcracker.old.exe` beside
  it and a copy of it takes its place while the script runs. The script then replaces the copy, and a failed or
  cancelled (Ctrl+C) update leaves a working `obdcracker.exe`. If the script removed the program and left none, the
  old one is renamed back. `obdcracker.old.exe` (and `obdcracker.copy.exe`, which only an interrupted update at the
  worst moment leaves) are removed by the next `update`, since Windows can't delete a program that is running.
