# Documentation

## Using OBDCracker

- [Install](install.md): one-command install on Windows, macOS and Linux
- [Using the CLI](usage.md): `adapter`, `ports`, `vin`, `fingerprint`, `scan`, `sweep`, `dtc`, `read-dids`, `read-local`, `live`, `monitor`, `diff`, `update` and their options
- [JSON output](json.md): `--json`, the document's envelope and schema version, and each command's result
- [Using it as a library](library.md): importing the `obdcracker` crate
- [Safety model](safety.md): the policy, tiers, backups, dry runs and the audit log

## Reference

- [Adapters](adapters.md): supported adapter drivers and links
- [Protocols](protocols.md): physical, transport and diagnostic protocol status
- [Vehicle profiles](profiles.md): what a profile holds, and the profiles so far
- [Scanning](scanning.md): module discovery, DID batching, the gateway list, the extended session and sweeps
- [Raw CAN](raw-can.md): the ISO-TP transport shared by the `gsusb` and `socketcan` backends
- [gs_usb adapters](gsusb.md): the `gsusb` backend's USB protocol, connect step and bitrate check
- [SocketCAN interfaces](socketcan.md): the `socketcan` backend's checks, how a sent frame is confirmed, and its vcan tests
- [VW TP2.0](tp20.md): TP2.0 frames, ACKs, keep-alive, channel setup and disconnect
- [Fixture files](fixtures.md): what a simulated module answers, field by field
- [ELM327 notes](elm327.md): the adapter behaviour the `elm` driver relies on, with datasheet pages

## Design notes

- [ELM327 requests over 7 bytes with `AT CAF0`](design/elm-caf0-segmenting.md): approved and built (#214); an STN takes it for modules outside 0x7E0 to 0x7E7 by default (#308, #306)
- [Hearing a TP2.0 answer after the ACK on an STN](design/tp20-stn-listen.md): batched `<frame>|STM` on an STN, built (#333), run on the car in session 12 (#334), with some checks left for session 13 (#359)

## Contributing

- [Contributing](CONTRIBUTING.md): how changes land, issues, reviews and commits
- [Development](development.md): crate layout and checks
- [Releasing](releasing.md): version bump, tag and the release workflow
- [Pitfalls](pitfalls.md): classes of bug reviews have caught; read before making a change
- [Third-party test data](third-party.md): outside sources used in tests, and their licenses
