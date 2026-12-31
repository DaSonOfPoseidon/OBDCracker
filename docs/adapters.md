# Adapters

An adapter backend has two parts: the **link** that carries bytes to the adapter, and the **driver** that speaks the
adapter's command set. The ELM driver takes any two-way byte stream, so serial, TCP and BLE share one tested driver.

| Driver | Hardware | Links | OS | Status |
|---|---|---|---|---|
| `mock` | none (tests) | — | all | done |
| `sim` | none: a simulated car from a vehicle profile and a fixture (`--sim a7`) | — | all | done |
| `elm` | ELM327 v2.0+ / STN (e.g. OBDLink EX, MX+, CX) | USB serial, Wi-Fi (TCP); Bluetooth LE and Classic planned | all | done for USB serial and TCP; three read-only sessions on the A7 over USB (OBDLink EX). Clones that refuse `AT CRA` with `X` digits are refused at connect ([clone policy](elm327.md#clones)). Multi-frame requests: `STPX` on an STN, checked on an OBDLink EX (STN2232 v5.12.4, #215) for the emissions ECUs at 0x7E0 to 0x7E7; on a plain ELM327 as raw frames with `AT CAF0`, from the datasheet only, not yet run on one (#214), which an STN takes too for every other module by default (#306, #308); `--elm-segmenting stpx` sends `STPX` to every module after setting up the STN's flow control (#306), `caf0` the frames to every module. Listens to the bus without sending (`monitor`, `Listen`): silent monitoring, a filter, `STM` or `AT MA` ([details](elm327.md#listen-only-monitor)) |
| `gsusb` | CANable / candleLight (USB-C) and an OBD2-to-DB9 cable | USB | all | built on `nusb`, ISO-TP and VW TP2.0, with listen-only mode and a [bitrate check](gsusb.md#the-bitrate-check) before it goes on the bus; tested against a fake device, not yet on hardware ([details](gsusb.md)) |
| `socketcan` | any SocketCAN interface: a CANable on the kernel's `gs_usb` driver, PCAN-USB, Kvaser, a Pi CAN HAT, `vcan` | kernel | Linux | raw CAN on the [shared ISO-TP and VW TP2.0 core](raw-can.md), with listen-only mode; reads the interface's state, bitrate and modes and never changes them; run against `vcan` and a fake, not yet on a real controller ([details](socketcan.md)) |
| `j2534` | J2534 pass-thru (Tactrix OpenPort, Toyota Mini VCI, VAS 5054A clones) | vendor DLL | Windows | later |
| `dpdu` | ISO 22900 D-PDU API (what ODIS uses) | vendor DLL | Windows | maybe |

Leaving a wireless adapter plugged in drains the battery and lets anyone in range connect, so the CLI warns about it, and
the audit log records which link a session used.

## Supply voltage

Which backends can report the voltage on the OBD port, for the [battery guard](safety.md#supply-voltage)
(`Transport::supply_voltage`):

| Backend | Reports it? |
|---|---|
| `elm` (ELM327 and STN) | yes, with `ATRV`. A clone may answer `?`, which is unknown. Not while a VW TP2.0 channel is open or the adapter is monitoring: there it is unknown and nothing is written |
| `sim` | yes: 12.6 V, or what `--sim-voltage` / `--sim-voltage-drop` (or `SimBus::set_supply_voltage`) say |
| `gsusb`, `socketcan` | no: always unknown |
| `dry-run`, `mock` | no: always unknown |

An adapter that reports nothing never passes a [precondition](safety.md#supply-voltage), and a long command on it is
neither refused nor stopped: the CLI says the battery isn't checked.

## The ELM driver

The ELM driver sends single-frame requests (up to 7 bytes: the OBD-II reads, and UDS 0x22 with up to 3 DIDs), and on
an adapter that echoes as it reads longer ones, up to 44 bytes: as `STPX` on an STN chip such as the OBDLink EX, to an
emissions ECU at 0x7E0 to 0x7E7 ([details](elm327.md#multi-frame-requests); to any other module with
`--elm-segmenting stpx`, or by default when the `AT CAF0` path can't run, for one when the adapter's `AT PPS` summary
doesn't list PP 26, both with the [flow control setup](elm327.md#flow-control-for-stpx)), and on a plain ELM327, and on
an STN to any other module by default, as raw ISO-TP frames it writes itself with `AT CAF0`,
to a module whose reply ID is known ([details](elm327.md#multi-frame-requests-on-a-plain-elm327)). The second follows the
datasheet and has not run on a plain ELM327 or a clone yet. It never lets the adapter search for a protocol, and stops if the
adapter stops answering. On a plain ELM327 it paces a physical request's long reply to the link's speed, so its
512-byte buffer doesn't overflow (down to about 2300 baud).
Broadcasts can't be paced, so `scan`, `fingerprint` and `vin` ask each ECU for its long replies (mode 09 PIDs 02, 04, 06
and 0A, mode 03) by its own request ID where the driver paces ([`Transport::broadcasts_can_overflow`](scanning.md#module-discovery)):
every plain ELM327, and an STN below 115200 baud. A dry run has no adapter to judge, so it shows the broadcasts. Any
other broadcast whose ECUs send multi-frame replies, sent by a library caller, can still overflow a slow link, which
the driver reports as `BUFFER FULL`.

Sub-addressed modules (Toyota's behind 0x750) get requests of up to 6 bytes, with `STCAF 2` on an STN chip and
`AT CEA` otherwise, which then needs an adapter that echoes as it reads ([details](elm327.md#sub-addressed-modules)).
Confirmed on two cars with an OBDLink EX (an STN). The `AT CEA` path is tested against the fake adapter only.

It sends VW TP2.0 frames raw (`AT CAF0`), and only on an adapter that echoes each character as it reads it, such as
the OBDLink EX; whole-line echoers, such as many clones, can't send them. On an open channel it stops the adapter
listening to send each ACK in time, rather than wait out its timeout, and keeps adaptive timing off so it listens for
the module's data after the ACK (#218); the timing on a real module was confirmed in session 12 (#334): the first data frame came about 80 ms after the ACK. On an STN a data frame and an ACK go as one batched line with `STM` (`STBC 1`, asked once when raw mode starts), so the module's first frames after its ACK aren't lost to the re-arm (#333); the OBDLink EX's firmware takes it, as `STBC 1` answered `OK` in session 12 (#334) ([details](elm327.md#vw-tp20-channel-frames)).

[`elm327.md`](elm327.md) lists the adapter behaviour it relies on, with datasheet pages. It's tested against a fake
adapter written from the datasheet, against the simulated A7, and against
[ELM327-emulator](https://github.com/Ircama/ELM327-emulator), an independent implementation. That last test is opt-in
(`#[ignore]`) and runs in a CI job that doesn't block merging yet.
