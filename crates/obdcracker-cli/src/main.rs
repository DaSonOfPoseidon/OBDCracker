//! The `obdcracker` command-line tool.

mod diff;
mod json;
mod live_cmd;
mod monitor_cmd;
mod obd_modes;
mod profile_cmd;
mod read_local_cmd;
mod update;
mod vin_cmd;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::builder::{OsStringValueParser, PossibleValuesParser, TypedValueParser};
use clap::parser::ValueSource;
use clap::{ArgGroup, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use obdcracker_core::obd;
use obdcracker_core::response::{self, Error as ReplyError, Nrc};
use obdcracker_core::uds::{self, DiagnosticSession, UdsDtc};
use obdcracker_profile::{
    Decode, DidSession, FieldValue, Module, Profile, ProfileError, Protocol, Tp20Module,
};
use obdcracker_safety::{ModuleIds, Policy, SupplyVoltage, VoltageCheck, VoltageThresholds};
use obdcracker_sim::SimBus;
use obdcracker_transport::discover::{self, DiscoverOptions};
use obdcracker_transport::dtc::{self, DtcDetail, RecordData};
use obdcracker_transport::elm::codec::parse_voltage;
use obdcracker_transport::elm::{Elm, StnSegmenting};
use obdcracker_transport::fingerprint::{
    self, DidValue, Fingerprint, ReadError, UdsModule, id_label,
};
use obdcracker_transport::gateway::{self, Compared, GatewayTables, ListedAs, Tried};
use obdcracker_transport::gsusb::{self, BitrateCheck, BitrateSource, ConnectError, GsUsb};
use obdcracker_transport::link::{self, FindAdapterError, Link, SerialLink, TcpLink};
use obdcracker_transport::read_dids::{self, DidsData};
use obdcracker_transport::scan::{
    self, DidFormat, ExtraDid, PidValue, Scan, ScanModule, ScanOptions,
};
use obdcracker_transport::sweep::{self, SweepOptions};
use obdcracker_transport::tp20::{self, Answer, ChannelSession, Disconnect};
use obdcracker_transport::voltage::VoltageWatch;
use obdcracker_transport::{
    Audited, DryRun, ListenFilter, S3, Timing, Transport, hex, log_events, log_failure,
};

const DEFAULT_BAUD: u32 = 115_200;
// ISO 15765-4 allows 250 or 500 kbit/s; nearly every car's OBD port is on 500.
const DEFAULT_BITRATE: u32 = 500_000;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

// A line that isn't the command's result: on stdout, or on stderr under --json so that stdout
// holds only the document.
macro_rules! progress {
    ($json:expr, $($arg:tt)*) => {
        if $json {
            eprintln!($($arg)*)
        } else {
            println!($($arg)*)
        }
    };
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per command-line flag"
)]
#[derive(Debug, Parser)]
#[command(
    // The binary's name, not the package's (obdcracker-cli), which `--version` would print
    name = "obdcracker",
    about = "Talk to a car's diagnostic bus through an OBD2 adapter",
    // The adapters that put CAN frames on the bus themselves, which --listen-only and --bitrate
    // are for.
    group(ArgGroup::new("can").args(["gsusb", "socketcan"]))
)]
struct Cli {
    /// Use an ELM327/STN adapter on this serial port (e.g. /dev/ttyUSB0, COM3); found
    /// automatically when only one USB serial port is plugged in
    #[arg(long, value_name = "PORT", group = "adapter")]
    serial: Option<PathBuf>,

    /// The serial port's baud rate [default: 115200, for `OBDLink` adapters; ELM327 clones use
    /// 38400, 9600, 230400 or 500000]
    #[arg(long, conflicts_with_all = ["tcp", "dry_run", "sim", "gsusb", "socketcan"])]
    baud: Option<u32>,

    /// Use a Wi-Fi ELM327/STN adapter at this address (e.g. 192.168.0.10:35000)
    #[arg(long, value_name = "HOST:PORT", group = "adapter")]
    tcp: Option<String>,

    /// With an ELM327/STN adapter: how a request of 8 to 44 bytes is sent. Without this flag an
    /// STN (an `OBDLink`) lets its own `STPX` segment the request to an emissions ECU (7E0 to
    /// 7E7) and has the driver write the frames, as on a plain ELM327, to any other module.
    /// `stpx` forces `STPX` for every module, after setting up the STN's flow control for the
    /// module; `caf0` forces the driver's frames. A plain ELM327 always writes the frames, and 1
    /// to 7 bytes are always one frame. Recorded in the audit log
    #[arg(long, value_enum, value_name = "METHOD",
          conflicts_with_all = ["dry_run", "sim", "gsusb", "socketcan"])]
    elm_segmenting: Option<ElmSegmenting>,

    /// Use a CANable/candleLight (`gs_usb`) adapter on USB, on the one plugged in or the one with
    /// this serial number (written `--gsusb=SERIAL`, with the `=`). Checks the bitrate listening
    /// before it goes on the bus
    #[arg(long, value_name = "SERIAL", group = "adapter", num_args = 0..=1,
          require_equals = true, default_missing_value = "")]
    gsusb: Option<String>,

    /// Use a SocketCAN interface (Linux), such as can0, whatever adapter is behind it. Never
    /// changes the interface's bitrate or mode: set it up first (`ip link set can0 up type can
    /// bitrate 500000`)
    #[arg(long, value_name = "IFACE", group = "adapter")]
    socketcan: Option<String>,

    /// With --gsusb or --socketcan: only listen. Nothing is ever transmitted, so every request
    /// fails
    #[arg(long, requires = "can", conflicts_with_all = ["serial", "tcp", "dry_run", "sim"])]
    listen_only: bool,

    /// With --gsusb or --socketcan: the bus's bitrate, 250000 or 500000. With --gsusb [default:
    /// the --profile's, else 500000, which needs frames on the bus to be confirmed]; it sets the
    /// adapter's rate. With --socketcan [default: the --profile's, else none]; it is only checked
    /// against the interface's own, and a difference is refused
    #[arg(long, value_name = "BIT/S", requires = "can", value_parser = parse_bitrate,
          conflicts_with_all = ["serial", "tcp", "dry_run", "sim"])]
    bitrate: Option<u32>,

    /// Print the frames that would be sent without opening any adapter; with `update`, only look
    /// the release up and say what would be installed
    #[arg(long, group = "adapter")]
    dry_run: bool,

    /// Talk to a simulated car with this vehicle profile instead of an adapter
    #[arg(long, value_name = "PROFILE", group = "adapter",
          value_parser = PossibleValuesParser::new(Profile::BUILTIN)
              .try_map(|name| load_profile(name.as_ref())))]
    sim: Option<ChosenProfile>,

    /// The vehicle profile that gives module addresses: a built-in one by name (a7, venza, camry),
    /// else a profile file (docs/profiles.md) [default: the --sim profile, else the OBD-II engine
    /// and transmission IDs]. Before `fingerprint`, `scan`, `sweep`, `read-dids`, `read-local`, `dtc`
    /// and `live`, the car's VIN is read and checked against the profile (see
    /// --ignore-vin-mismatch)
    #[arg(long, value_name = "PROFILE",
          value_parser = OsStringValueParser::new().try_map(|given| load_profile(&given)))]
    profile: Option<ChosenProfile>,

    /// With --sim: the simulated car's battery voltage, such as 11.5 [default: 12.6]. To try the
    /// low-voltage guard
    #[arg(long, value_name = "VOLTS", requires = "sim", value_parser = parse_volts,
          conflicts_with_all = ["serial", "tcp", "dry_run", "gsusb", "socketcan"])]
    sim_voltage: Option<u32>,

    /// With --sim: the battery voltage drops to VOLTS once REQUESTS requests have been sent, as
    /// `60:11.5`. To try the guard that stops a long run
    #[arg(long, value_name = "REQUESTS:VOLTS", requires = "sim", value_parser = parse_volt_drop,
          conflicts_with_all = ["serial", "tcp", "dry_run", "gsusb", "socketcan"])]
    sim_voltage_drop: Option<(usize, u32)>,

    /// Go on with a long command (a sweep of over 256 DIDs, `scan --discover --wide`, `scan
    /// --discover-extended`, a `live` run with no --duration or over 5 minutes) although the
    /// adapter reports a battery voltage below 11.8 V, and don't stop it if the voltage drops
    /// further. The voltage is still read, logged and warned about
    #[arg(long)]
    force_low_voltage: bool,

    /// Go on although the car's VIN isn't the one --profile fits, or couldn't be read. Before
    /// `fingerprint`, `scan`, `sweep`, `read-dids`, `read-local`, `dtc` and `live`, a given
    /// --profile makes the tool read the VIN (mode 09 PID 02) and stop when it doesn't match, when
    /// no ECU gives one, or when ECUs give different ones. The mismatch is still printed, as a
    /// warning
    #[arg(long, requires = "profile")]
    ignore_vin_mismatch: bool,

    /// Print one JSON document on stdout instead of text (docs/json.md), for `vin`, `fingerprint`,
    /// `scan`, `sweep`, `read-dids`, `read-local`, `dtc`, `adapter` and `ports`, and for the changes
    /// `diff` finds. Notes and warnings stay on stderr. Not with --dry-run, which prints the frames
    /// it would send, or `update`
    #[arg(long, conflicts_with = "dry_run")]
    json: bool,

    /// Append every request and reply to this JSON Lines file
    #[arg(long, default_value = "obdcracker.audit.jsonl")]
    audit_log: PathBuf,

    #[command(subcommand)]
    command: Command,
}

// A profile as `--profile` or `--sim` named it, loaded once, when the arguments are read.
#[derive(Debug, Clone)]
struct ChosenProfile {
    name: String,
    profile: Arc<Profile>,
}

// A built-in name wins over a file of that name, so `./a7` is how to name the file.
fn load_profile(given: &OsStr) -> Result<ChosenProfile, String> {
    let loaded = match given.to_str().filter(|n| Profile::BUILTIN.contains(n)) {
        Some(builtin) => Profile::builtin(builtin),
        None => Profile::from_file(Path::new(given)),
    };
    match loaded {
        Ok(profile) => Ok(ChosenProfile {
            name: given.to_string_lossy().into_owned(),
            profile: Arc::new(profile),
        }),
        // A mistyped built-in name reads as a file that isn't there.
        Err(e @ ProfileError::Read { .. }) => Err(format!(
            "{e}; the built-in profiles are: {}",
            Profile::BUILTIN.join(", ")
        )),
        Err(e) => Err(e.to_string()),
    }
}

// The profile a command goes by: `--profile`, else the `--sim` car's.
fn profile_or_sim(cli: &Cli) -> Option<&ChosenProfile> {
    cli.profile.as_ref().or(cli.sim.as_ref())
}

// How an STN sends a request over 7 bytes (`--elm-segmenting`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ElmSegmenting {
    // The STN's own `STPX` for every module
    Stpx,
    // The driver's raw frames written with `AT CAF0`, as on a plain ELM327, for every module
    Caf0,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Read the VIN from every emissions ECU (OBD-II mode 09 PID 02) and decode it: manufacturer
    /// code, model year, plant, check digit, and the builtin profile that fits
    Vin,
    /// Identify the engine and transmission software: calibration IDs and CVNs (mode 09 PIDs 04
    /// and 06), then part numbers and versions (UDS 0x22 F187, F188, F189, F191, F19E)
    Fingerprint,
    /// Read everything the default diagnostic session allows: every supported mode 01 PID, mode
    /// 09 PIDs 00 and 0A and mode 03 DTCs from each emissions ECU, then each profile module's
    /// identification and profile DIDs and its DTCs that are failed, pending, confirmed or failed
    /// since the last clear (UDS 0x22 and 0x19)
    #[command(group(ArgGroup::new("patient_passes")
        .args(["discover", "discover_extended"])
        .multiple(true)))]
    Scan {
        /// First look for modules the profile doesn't list: read the part number (UDS 0x22 F187)
        /// from each request ID in the profile's discovery range (on the A7, 0x700 to 0x769), but
        /// not from an ID that another one is answered on, then scan those that answer too. In any
        /// discovery pass, a listed module that isn't UDS is only reported
        #[arg(long)]
        discover: bool,
        /// Also read the DIDs the profile says need the extended diagnostic session: each module
        /// that has any is switched to it (UDS 0x10 03) after its other reads, kept there with
        /// a tester-present request (0x3E 00), and switched back (0x10 01)
        #[arg(long)]
        extended: bool,
        /// With --discover, then look further: each request ID after the discovery range (on the
        /// A7, 0x76A to 0x795) that no module found or listed answers on, such as the MMI's.
        /// These are the first range's reply IDs, so a module that stayed silent there may own one
        #[arg(long, requires = "discover")]
        wide: bool,
        /// With --discover or --discover-extended, then ask these again, waiting up to 5 s each
        /// (about 1 s on a plain ELM327), unless they answered the first pass: for modules that
        /// answer slowly, such as those the A7 gateway's tables list at 71D and 755. A request ID
        /// of --discover is three hex digits, and an address of --discover-extended is the ID
        /// and the address, such as 750/2A. Comma-separated
        #[arg(long, requires = "patient_passes", value_delimiter = ',',
              value_parser = parse_patient_id)]
        patient_ids: Vec<PatientId>,
        /// Also look on 29-bit CAN IDs: read the part number (UDS 0x22 F187) from each request ID
        /// in the profile's 29-bit discovery range (on the A7, VAG's 0x17FC0000 to 0x17FC00FF,
        /// answered on 0x17FE00xx), then scan those that answer too. The adapter switches to
        /// 29-bit CAN for them and back
        #[arg(long)]
        discover_29bit: bool,
        /// Also look behind a CAN ID that several modules share, as Toyota's 0x750: read the part
        /// number (UDS 0x22 F187) from each extended address in the profile's
        /// `[discovery_extended]` table, then scan those that answer too. A silent address takes
        /// about 1.2 s
        #[arg(long)]
        discover_extended: bool,
        /// After the scan, look for VW TP2.0 modules: send a channel setup to each module in the
        /// profile's TP2.0 list (on the A7, those silent on ISO-TP but the MMI), by its number, show
        /// the channel each one gives, and close it again (A8). Then read each
        /// module's identification (KWP2000 1A 9B, after VAG's session request 10 89) on a
        /// channel of its own, closed the same way. A module that answers 1A 9B with "service
        /// not supported" is asked on that channel for its part number (22 F1 87) and ODX name
        /// (22 F1 9E) instead.
        /// An ELM adapter must echo each character as it reads it, such as an `OBDLink` EX;
        /// --gsusb and --socketcan send the frames themselves
        #[arg(long)]
        discover_tp20: bool,
        /// Also read the detail of each DTC a module lists: its snapshot records and extended
        /// data records (UDS 0x19 04 and 06, record FF), printed under the DTC. A module that
        /// says it is busy or leaves a read unanswered gets no more of them
        #[arg(long)]
        dtc_detail: bool,
    },
    /// Look for the DIDs a module has: read each DID in a range (UDS 0x22), one request each, and
    /// list those it answers. Reads only. Needs a profile (--profile or --sim) that lists the
    /// module
    Sweep {
        /// The module's name in the profile, such as "head-up display"
        #[arg(long)]
        module: String,
        /// The DIDs to read, as hex: FIRST-LAST, such as 0600-06FF. A whole range is 65536 reads
        #[arg(long, value_parser = parse_did_range)]
        range: (u16, u16),
        /// Read in the extended diagnostic session: switch the module to it first (UDS 0x10 03),
        /// keep it there with a tester-present request (0x3E 00), and switch it back (0x10 01)
        #[arg(long)]
        extended: bool,
        /// Wait up to 5 s for each reply (about 1 s on a plain ELM327), for a module that
        /// answers slowly, so its late answer isn't taken for the next read's. Each read then
        /// takes up to that long, so give it a narrow range
        #[arg(long)]
        patient: bool,
    },
    /// Read several DIDs from a module in one request (UDS 0x22 with each DID), such as
    /// `--module transmission --did F187,F188,F189,F191`. Reads only. Needs a profile (--profile
    /// or --sim) that lists the module. The reply is split into DIDs only where the profile gives
    /// each one's length; what it can't split is shown as the bytes the module sent
    ReadDids {
        /// The module's name in the profile, such as "transmission"
        #[arg(long)]
        module: String,
        /// The DIDs to read, in order, as four hex digits each, comma-separated: 1 to 21, no
        /// repeats
        #[arg(long, value_delimiter = ',', required = true, value_parser = parse_did)]
        did: Vec<u16>,
    },
    /// Read a KWP2000 module's identification (1A), local identifiers (21) and DTCs (18), one
    /// request each in that order, such as `--module engine --ident 88,9B --local 01,02 --dtcs`.
    /// Reads only. Needs a profile (--profile or --sim) that lists the module as kwp2000. Nothing
    /// in a reply is decoded. At most 32 requests; two in a row without a reply, or a busy module,
    /// stop the rest
    #[command(group(ArgGroup::new("reads")
        .args(["ident", "local", "dtcs"])
        .required(true)
        .multiple(true)))]
    ReadLocal {
        /// The module's name in the profile, such as "engine"
        #[arg(long)]
        module: String,
        /// The identification options to read (1A), as two hex digits each, comma-separated, no
        /// repeats
        #[arg(long, value_delimiter = ',', value_parser = parse_local_byte)]
        ident: Vec<u8>,
        /// The local identifiers to read (21), as two hex digits each, comma-separated, no repeats
        #[arg(long, value_delimiter = ',', value_parser = parse_local_byte)]
        local: Vec<u8>,
        /// Read the DTCs of every group (18 00 FF 00)
        #[arg(long)]
        dtcs: bool,
    },
    /// Read mode 01 PIDs and profile DIDs again and again, such as `--pid 0C,0D,05,0B --interval
    /// 250ms --duration 60s --csv drive.csv`. Shows a table that is drawn again in place on a
    /// terminal (one line a sample otherwise) and appends one CSV row for each value
    /// (`elapsed_ms,ecu,pid_or_did,value,unit`). Reads only. `--did` needs a profile (--profile or
    /// --sim) that lists the module. Stops when --duration is over, or at Ctrl-C, which keeps the
    /// rows already written. Every request goes in the audit log
    #[command(group(ArgGroup::new("what").args(["pid", "did"]).required(true).multiple(true)))]
    Live {
        /// The mode 01 PIDs, as two hex digits each, comma-separated, such as 0C,0D,05,0B. A PID
        /// no ECU lists is said once and not asked for
        #[arg(long, value_delimiter = ',', value_parser = live_cmd::parse_pid)]
        pid: Vec<u8>,
        /// The DIDs, each as MODULE:DID with the module's name in the profile and four hex digits,
        /// comma-separated, such as transmission:F187,transmission:F189. One request a module
        /// each poll, 1 to 21 DIDs a module, no repeats
        #[arg(long, value_delimiter = ',', value_parser = live_cmd::parse_module_did)]
        did: Vec<(String, u16)>,
        /// How long between the start of one poll and the next, such as 250ms or 2s: 50ms to 1h.
        /// A poll that takes longer is followed by the next at once
        #[arg(long, default_value = "250ms", value_name = "TIME",
              value_parser = live_cmd::parse_interval)]
        interval: Duration,
        /// Stop after this long, such as 60s, 5m or 1h [default: go on until Ctrl-C]
        #[arg(long, value_name = "TIME", value_parser = live_cmd::parse_duration)]
        duration: Option<Duration>,
        /// Append the values to this CSV file, which gets a header line if it is new or empty
        #[arg(long, value_name = "FILE")]
        csv: Option<PathBuf>,
    },
    /// Listen to the bus and print each CAN frame heard, such as `--filter 7EX --duration 30s`:
    /// the milliseconds since the start, the CAN ID and the data. Sends nothing: the adapter is
    /// put in silent monitoring first (it refuses to listen if it can't), and every frame heard
    /// goes in the audit log. It acknowledges nothing on the bus either, so it hears only what
    /// other nodes acknowledge: a module's reply to a tester that isn't there is not heard. Needs
    /// an ELM327/STN adapter that echoes each character (such as an `OBDLink`)
    Monitor {
        /// Which CAN IDs to show, as an ELM327 `AT CRA` pattern: 3 characters for 11-bit IDs or 8
        /// for 29-bit ones, each a hex digit or X for any digit, such as 7EX (the emissions ECUs'
        /// replies) or 18DAF1XX. Narrow it on a busy bus: the adapter drops frames it can't print
        /// as fast as they come (BUFFER FULL) and the monitor then fails
        #[arg(long, default_value = "7XX", value_name = "PATTERN")]
        filter: ListenFilter,
        /// How long to listen, such as 500ms, 30s or 5m: 1ms to 5m
        #[arg(long, default_value = monitor_cmd::DEFAULT_DURATION, value_name = "TIME",
              value_parser = monitor_cmd::parse_duration)]
        duration: Duration,
    },
    /// Read one DTC's snapshot records and extended data records from a module (UDS 0x19 04
    /// and 06). Reads only. Needs a profile (--profile or --sim) that lists the module
    Dtc {
        /// The module's name in the profile, such as "gateway"
        #[arg(long)]
        module: String,
        /// The DTC, as six hex digits, as scan lists it, such as 0016A0
        #[arg(long, value_parser = parse_dtc)]
        code: UdsDtc,
        /// The record number to read of each, as two hex digits, such as 01; FF is every record.
        /// FE isn't taken: it would mean one record to the snapshot read and every OBD record to
        /// the extended data read
        #[arg(long, value_parser = parse_record, default_value = "FF")]
        record: u8,
    },
    /// List this computer's serial ports
    Ports,
    /// Install a newer release of this tool, or the newest commit on main: look it up on GitHub,
    /// check it is newer than this build, then run the install script at that commit. Uses no
    /// adapter. With --dry-run, only says what it would do
    Update {
        /// The release to install, such as 0.2.0 or v0.2.0 [default: the highest release]
        #[arg(value_name = "VERSION", value_parser = update_version, conflicts_with = "main")]
        version: Option<update::Version>,
        /// Install the newest commit on main instead of a release
        #[arg(long)]
        main: bool,
        /// Replace this build with an older release, with a commit that isn't newer than this
        /// build's, or with one that can't be compared with it (a build that records no commit)
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// Show what the adapter is and the voltage it sees; sends nothing on the bus
    Adapter,
    /// Compare two `--json` documents of one command (`vin`, `fingerprint`, `scan`, `sweep` or
    /// `read-dids`) and print what changed from OLD to NEW: calibration IDs and CVNs, part and
    /// software numbers, the modules found, DTCs, DIDs. Uses no adapter or audit log. Exits 0 when
    /// nothing changed, 1 when something did, 2 on an error
    Diff {
        /// The earlier document
        #[arg(value_name = "OLD")]
        old: PathBuf,
        /// The later document
        #[arg(value_name = "NEW")]
        new: PathBuf,
    },
    /// Work with vehicle profile files
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// Draft a profile from an audit log and print it as TOML, to review before using it: the
    /// modules that answered a UDS read, the DIDs they gave, and the VIN's manufacturer code. No
    /// other value from the car goes in it. What was left out is said on stderr. Uses no adapter or
    /// audit log
    Draft {
        /// The audit log of a session on the car, such as a scan's
        #[arg(value_name = "LOG")]
        log: PathBuf,
        /// The profile's name
        #[arg(long, default_value = "draft")]
        name: String,
        /// The diagnostic bus's bitrate, 250000 or 500000, needed unless the log is of an
        /// ELM327/STN session
        #[arg(long, value_name = "BIT/S", value_parser = parse_bitrate)]
        bus_bitrate: Option<u32>,
    },
    /// Draft a profile from an `OBDb` signalset (`signalsets/v3/default.json` of a model's repo,
    /// CC BY-SA 4.0) and print it as TOML, to review before using it: the modules the model year's
    /// commands go to, and their DIDs. What was left out is said on stderr. Uses no adapter or
    /// audit log
    ImportObdb {
        /// The signalset you downloaded
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// The car's model year
        #[arg(long)]
        year: u16,
        /// The diagnostic bus's bitrate, 250000 or 500000: the file gives none
        #[arg(long, value_name = "BIT/S", value_parser = parse_bitrate)]
        bus_bitrate: u32,
    },
}

// What this binary was built from: the version, and the commit the installer was told (`unknown`
// when it wasn't: see build.rs).
#[derive(Debug, Clone, Copy)]
struct Build {
    version: &'static str,
    commit: &'static str,
}

const BUILD: Build = Build {
    version: env!("CARGO_PKG_VERSION"),
    commit: env!("OBDCRACKER_BUILD_COMMIT"),
};

impl std::fmt::Display for Build {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (commit {})", self.version, self.commit)
    }
}

fn command() -> clap::Command {
    // clap keeps the version as a `&'static str`, and this runs once per process.
    Cli::command().version(&*Box::leak(BUILD.to_string().into_boxed_str()))
}

fn update_version(text: &str) -> Result<update::Version, String> {
    update::Version::parse_request(text)
        .ok_or_else(|| format!("'{text}' isn't a release version such as 0.2.0 or v0.2.0"))
}

// The first flag that picks an adapter, a car's profile or the audit log, none of which `update`,
// `diff` or a `profile` command uses. `--audit-log` has a default, so only one the user typed counts.
fn flag_adapter_free_ignores(cli: &Cli, audit_log_given: bool) -> Option<&'static str> {
    [
        (cli.serial.is_some(), "--serial"),
        (cli.tcp.is_some(), "--tcp"),
        (cli.gsusb.is_some(), "--gsusb"),
        (cli.socketcan.is_some(), "--socketcan"),
        (cli.sim.is_some(), "--sim"),
        (cli.profile.is_some(), "--profile"),
        (cli.baud.is_some(), "--baud"),
        (cli.elm_segmenting.is_some(), "--elm-segmenting"),
        (cli.listen_only, "--listen-only"),
        (cli.bitrate.is_some(), "--bitrate"),
        (cli.sim_voltage.is_some(), "--sim-voltage"),
        (cli.sim_voltage_drop.is_some(), "--sim-voltage-drop"),
        (cli.force_low_voltage, "--force-low-voltage"),
        (cli.ignore_vin_mismatch, "--ignore-vin-mismatch"),
        (audit_log_given, "--audit-log"),
    ]
    .into_iter()
    .find_map(|(given, name)| given.then_some(name))
}

fn update(cli: &Cli, audit_log_given: bool) -> ExitCode {
    let Command::Update {
        version,
        main,
        allow_downgrade,
    } = &cli.command
    else {
        unreachable!()
    };
    if cli.json {
        eprintln!("`update` prints text only, so --json doesn't apply");
        return ExitCode::from(2);
    }
    if let Some(flag) = flag_adapter_free_ignores(cli, audit_log_given) {
        eprintln!(
            "`update` uses no adapter or audit log, so {flag} doesn't apply (only --dry-run does)"
        );
        return ExitCode::from(2);
    }
    let want = if *main {
        update::Want::Main
    } else {
        version.map_or(update::Want::Latest, update::Want::Version)
    };
    let installed = match update::Installed::from_build(BUILD.version, BUILD.commit) {
        Ok(installed) => installed,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("error: can't find this program's own file: {e}");
            return ExitCode::FAILURE;
        }
    };
    let setup = update::Setup {
        http: &update::SystemHttp::new(),
        runner: &update::SystemRunner,
        exe: &exe,
        temp_dir: &std::env::temp_dir(),
        windows: cfg!(windows),
    };
    let options = update::Options {
        want,
        allow_downgrade: *allow_downgrade,
        dry_run: cli.dry_run,
    };
    ExitCode::from(update::run(
        &options,
        &installed,
        &setup,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    ))
}

fn main() -> ExitCode {
    let matches = command().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if let Command::Ports = cli.command {
        return ports(&cli);
    }
    if let Command::Update { .. } = cli.command {
        let audit_log_given = matches.value_source("audit_log") == Some(ValueSource::CommandLine);
        return update(&cli, audit_log_given);
    }
    if let Command::Diff { old, new } = &cli.command {
        let audit_log_given = matches.value_source("audit_log") == Some(ValueSource::CommandLine);
        return diff::run(&cli, audit_log_given, old, new);
    }
    if let Command::Profile { command } = &cli.command {
        let audit_log_given = matches.value_source("audit_log") == Some(ValueSource::CommandLine);
        return profile_cmd::run(&cli, audit_log_given, command);
    }
    if let Command::Monitor { .. } = cli.command
        && let Some(code) = monitor_cmd::before_opening(&cli)
    {
        return code;
    }
    if let Some(port) = &cli.serial {
        open_serial(&cli, port)
    } else if let Some(addr) = &cli.tcp {
        eprintln!(
            "warning: a Wi-Fi adapter left plugged in drains the battery, and anyone in range can \
             connect to it. Unplug it when you're done."
        );
        match TcpLink::connect(addr.as_str(), TCP_CONNECT_TIMEOUT) {
            Ok(link) => adapter(&cli, link),
            Err(e) => {
                eprintln!("can't connect to {addr}: {e}");
                ExitCode::FAILURE
            }
        }
    } else if let Some(serial) = &cli.gsusb {
        open_gsusb(&cli, serial)
    } else if let Some(interface) = &cli.socketcan {
        open_socketcan(&cli, interface)
    } else if (cli.sim.is_some() || cli.dry_run) && matches!(cli.command, Command::Adapter) {
        eprintln!("`adapter` needs a real adapter: use --serial <PORT> or --tcp <HOST:PORT>");
        ExitCode::from(2)
    } else if let Some(sim) = &cli.sim {
        match SimBus::builtin(&sim.name) {
            Ok(mut car) => {
                if let Some(millivolts) = cli.sim_voltage {
                    car.set_supply_voltage(SupplyVoltage::Known { millivolts });
                }
                if let Some((requests, millivolts)) = cli.sim_voltage_drop {
                    car.drop_supply_voltage_after(requests, SupplyVoltage::Known { millivolts });
                }
                run(&cli, car, "sim", Timing::default(), false)
            }
            Err(e) => {
                eprintln!("can't build the simulated car: {e}");
                ExitCode::FAILURE
            }
        }
    } else if cli.dry_run {
        run(
            &cli,
            DryRun::new(std::io::stdout()),
            "dry-run",
            Timing::default(),
            false,
        )
    } else {
        match find_adapter() {
            Ok(port) => {
                eprintln!("using the adapter on {}", port.display());
                open_serial(&cli, &port)
            }
            Err(FindAdapterError::NotFound) => {
                eprintln!(
                    "no adapter found; plug one in, or use --serial <PORT>, --tcp <HOST:PORT> or \
                     --gsusb or --socketcan <IFACE>, or try --dry-run or --sim <PROFILE>"
                );
                ExitCode::from(2)
            }
            Err(e @ FindAdapterError::Many(_)) => {
                eprintln!("{e}; pick one with --serial <PORT>");
                ExitCode::from(2)
            }
            Err(e) => {
                eprintln!("{e}; use --serial <PORT>");
                ExitCode::from(2)
            }
        }
    }
}

// The bitrate to listen at and where it came from: `--bitrate`, else the profile's, else the usual
// 500000, which only counts once frames on the bus confirm it. Both given must agree: a bitrate that
// differs from the car's profile floods its bus with errors.
fn gsusb_bitrate(cli: &Cli) -> Result<(u32, BitrateSource), String> {
    Ok(match configured_bitrate(cli)? {
        Some(bitrate) => (bitrate, BitrateSource::Configured),
        None => (DEFAULT_BITRATE, BitrateSource::Assumed),
    })
}

// The bitrate the user or the vehicle profile gave, if either did. Both given must agree.
fn configured_bitrate(cli: &Cli) -> Result<Option<u32>, String> {
    let profile = cli.profile.as_ref().map(|chosen| chosen.profile.bitrate);
    match (cli.bitrate, profile) {
        (Some(given), Some(profile)) if given != profile => Err(format!(
            "--bitrate {given} contradicts the profile, whose bus runs at {profile} bit/s"
        )),
        (Some(bitrate), _) | (None, Some(bitrate)) => Ok(Some(bitrate)),
        (None, None) => Ok(None),
    }
}

fn open_gsusb(cli: &Cli, serial: &str) -> ExitCode {
    if let Command::Adapter = cli.command {
        eprintln!("`adapter` is for ELM327/STN adapters; a gs_usb adapter has nothing to report");
        return ExitCode::from(2);
    }
    let (bitrate, source) = match gsusb_bitrate(cli) {
        Ok(chosen) => chosen,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut options = gsusb::Options::new(bitrate);
    options.bitrate_source = source;
    options.serial = (!serial.is_empty()).then(|| serial.to_owned());
    if cli.listen_only {
        options.mode = gsusb::Mode::ListenOnly;
    }
    let link = options.link_name();
    let adapter = match GsUsb::open(&options) {
        Ok(adapter) => adapter,
        Err(e) => {
            if let ConnectError::Failed(failed) = &e {
                // What the adapter was sent and said before it failed is evidence too.
                if let Err(log) = log_failure(
                    &cli.audit_log,
                    link.as_str(),
                    failed.events.clone(),
                    "connect",
                    &failed.error,
                ) {
                    eprintln!("can't write audit log {}: {log}", cli.audit_log.display());
                }
            }
            eprintln!("{e}");
            return match e {
                ConnectError::Failed(_) => ExitCode::FAILURE,
                _ => ExitCode::from(2),
            };
        }
    };
    match adapter.bitrate_check() {
        BitrateCheck::Confirmed => {
            eprintln!("using a gs_usb adapter at {bitrate} bit/s: frames were heard at that rate");
        }
        BitrateCheck::Unconfirmed => eprintln!(
            "warning: no frames were heard at {bitrate} bit/s, so that bitrate is unconfirmed. \
             The adapter went on the bus at the rate you gave; if the car runs at another, it \
             disrupts the bus. Switch the ignition on and check --bitrate"
        ),
        BitrateCheck::NotChecked => eprintln!(
            "using a gs_usb adapter at {bitrate} bit/s, listen-only: nothing will be sent, so \
             every request fails"
        ),
        _ => {}
    }
    run_gsusb(cli, adapter, &link)
}

#[cfg(not(target_os = "linux"))]
fn open_socketcan(_cli: &Cli, _interface: &str) -> ExitCode {
    eprintln!("--socketcan is for Linux; use --gsusb for a CANable or candleLight on this system");
    ExitCode::from(2)
}

// The warning for an interface that reports no bitrate. A wrong rate disturbs the bus only where
// the controller transmits: an active session sends frames, and a controller that isn't in
// listen-only mode sends error frames at the wrong rate. Only a listen-only controller just misses
// or misreads frames.
#[cfg(target_os = "linux")]
fn socketcan_unconfirmed_warning(
    name: &str,
    bitrate: u32,
    listen_only: bool,
    controller_listen_only: Option<bool>,
) -> String {
    let effect = match (listen_only, controller_listen_only) {
        (false, _) => "sending disturbs it",
        (true, Some(true)) => "frames will be missed or misread",
        (true, Some(false)) => {
            "the controller can send error frames and disturb the bus, since it isn't in \
             listen-only mode"
        }
        (true, None) => {
            "the controller can send error frames and disturb the bus, since it isn't in \
             listen-only mode (or doesn't say)"
        }
    };
    format!(
        "warning: {name} reports no bitrate, so {bitrate} bit/s is unconfirmed. If the car's bus \
         runs at another rate, {effect}. Check how the interface was set up"
    )
}

// The interface is only read and a socket opened on it: its bitrate and mode are never set, so
// there is nothing to take back down afterwards.
#[cfg(target_os = "linux")]
fn open_socketcan(cli: &Cli, interface: &str) -> ExitCode {
    use obdcracker_transport::socketcan::{self, SocketCan};

    if let Command::Adapter = cli.command {
        eprintln!(
            "`adapter` is for ELM327/STN adapters; a SocketCAN interface has nothing to report"
        );
        return ExitCode::from(2);
    }
    let bitrate = match configured_bitrate(cli) {
        Ok(bitrate) => bitrate,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut options = socketcan::Options::new(interface);
    options.bitrate = bitrate;
    if cli.listen_only {
        options.mode = socketcan::Mode::ListenOnly;
    }
    let link = options.link_name();
    let adapter = match SocketCan::open(&options) {
        Ok(adapter) => adapter,
        Err(failed) => {
            // What was read from the interface before it was refused is evidence too.
            if let Err(log) = log_failure(
                &cli.audit_log,
                link.as_str(),
                failed.events.clone(),
                "connect",
                &failed.error,
            ) {
                eprintln!("can't write audit log {}: {log}", cli.audit_log.display());
            }
            eprintln!("{}", failed.error);
            return ExitCode::FAILURE;
        }
    };
    let name = adapter.interface();
    let rate = adapter.bitrate().map_or_else(
        || "no bitrate reported".to_owned(),
        |b| format!("{b} bit/s"),
    );
    let listen_only = adapter.mode() == socketcan::Mode::ListenOnly;
    let controller_listen_only = adapter.controller_listen_only();
    match adapter.bitrate_check() {
        socketcan::BitrateCheck::Matched => {
            eprintln!("using {name} ({rate}, as asked for)");
        }
        socketcan::BitrateCheck::Unconfirmed => eprintln!(
            "{}",
            socketcan_unconfirmed_warning(
                name,
                bitrate.unwrap_or(0),
                listen_only,
                controller_listen_only
            )
        ),
        _ => eprintln!("using {name} ({rate})"),
    }
    if listen_only {
        eprintln!("listen-only: nothing will be sent, so every request fails");
        if controller_listen_only != Some(true) {
            eprintln!(
                "warning: {name}'s controller isn't in listen-only mode (or doesn't say), so it \
                 still acknowledges the frames it hears. Take it down and set `listen-only on` \
                 if the car must not notice the tap"
            );
        }
    }
    run(cli, adapter, &link, Timing::default(), false)
}

// Runs the command, then takes the controller off the bus explicitly, so a reset that fails is
// reported: a controller left on the bus keeps acknowledging frames.
fn run_gsusb(cli: &Cli, mut adapter: GsUsb, link: &str) -> ExitCode {
    let code = run(cli, Borrowed(&mut adapter), link, Timing::default(), false);
    match adapter.close() {
        Ok(events) => {
            // The reset is a command to the adapter, so it is logged like the rest.
            if let Err(log) = log_events(&cli.audit_log, link, events) {
                eprintln!("can't write audit log {}: {log}", cli.audit_log.display());
            }
            code
        }
        Err(failed) => {
            eprintln!(
                "can't reset the CAN controller: {}. Unplug the adapter so it stops acknowledging \
                 frames on the car's bus",
                failed.error
            );
            if let Err(log) =
                log_failure(&cli.audit_log, link, failed.events, "close", &failed.error)
            {
                eprintln!("can't write audit log {}: {log}", cli.audit_log.display());
            }
            ExitCode::FAILURE
        }
    }
}

// Lends the adapter to `run`, which wants to own its transport. Forwards every method, the ones
// with defaults too.
struct Borrowed<'a>(&'a mut GsUsb);

impl Transport for Borrowed<'_> {
    fn send(
        &mut self,
        request: &obdcracker_safety::Approved,
    ) -> Result<(), obdcracker_transport::Error> {
        self.0.send(request)
    }

    fn recv(
        &mut self,
        timeout: Duration,
    ) -> Result<obdcracker_transport::Response, obdcracker_transport::Error> {
        self.0.recv(timeout)
    }

    fn recv_logged(
        &mut self,
        timeout: Duration,
        before_send: &mut dyn FnMut(
            &obdcracker_safety::ApprovedFlowControl,
        ) -> Result<(), obdcracker_transport::Error>,
    ) -> Result<obdcracker_transport::Response, obdcracker_transport::Error> {
        self.0.recv_logged(timeout, before_send)
    }

    fn patient(
        &mut self,
        wait: Option<Duration>,
    ) -> Result<Option<Duration>, obdcracker_transport::Error> {
        self.0.patient(wait)
    }

    fn broadcasts_can_overflow(&self) -> bool {
        self.0.broadcasts_can_overflow()
    }

    fn supply_voltage(&mut self) -> Result<SupplyVoltage, obdcracker_transport::Error> {
        self.0.supply_voltage()
    }

    fn take_events(&mut self) -> Vec<obdcracker_transport::LinkEvent> {
        self.0.take_events()
    }

    fn settle(&mut self) -> Result<(), obdcracker_transport::Error> {
        self.0.settle()
    }
}

fn open_serial(cli: &Cli, port: &Path) -> ExitCode {
    match SerialLink::open(port, cli.baud.unwrap_or(DEFAULT_BAUD)) {
        Ok(link) => adapter(cli, link),
        Err(e) => {
            eprintln!("can't open {}: {e}", port.display());
            ExitCode::FAILURE
        }
    }
}

// Tests set OBDCRACKER_TEST_PORTS (paths separated by `;`, empty for none) so they never reach a
// real adapter, in debug or release builds. It only chooses among paths the user names, as
// --serial does.
fn find_adapter() -> Result<PathBuf, FindAdapterError> {
    match std::env::var_os("OBDCRACKER_TEST_PORTS") {
        Some(ports) => {
            let ports = ports.to_string_lossy();
            link::find_adapter_in(
                ports
                    .split(';')
                    .filter(|p| !p.is_empty())
                    .map(PathBuf::from)
                    .collect(),
            )
        }
        None => link::find_adapter(),
    }
}

fn ports(cli: &Cli) -> ExitCode {
    match SerialLink::available_ports() {
        Ok(ports) if cli.json => {
            let ports = json::Ports {
                ports: ports
                    .iter()
                    .map(|port| port.display().to_string())
                    .collect(),
            };
            printed(json::print("ports", &ports))
        }
        Ok(ports) => {
            for port in ports {
                println!("{}", port.display());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("can't list serial ports: {e}");
            ExitCode::FAILURE
        }
    }
}

fn adapter<L: Link>(cli: &Cli, link: L) -> ExitCode {
    if let (Command::Adapter, Some(_)) = (&cli.command, cli.elm_segmenting) {
        eprintln!("`adapter` sends no request, so --elm-segmenting doesn't apply");
        return ExitCode::from(2);
    }
    let kind = link.kind();
    let mut elm = match Elm::connect_reporting(link) {
        Ok(elm) => elm,
        Err(failed) => {
            // What the adapter was sent and said before it failed is evidence too.
            if let Err(e) = log_failure(
                &cli.audit_log,
                kind.name(),
                failed.events,
                "connect",
                &failed.error,
            ) {
                eprintln!("can't write audit log {}: {e}", cli.audit_log.display());
            }
            eprintln!("{}", failed.error);
            return ExitCode::FAILURE;
        }
    };
    if let Command::Adapter = cli.command {
        return match elm.info() {
            Ok(info) if cli.json => {
                let report = json::AdapterReport {
                    adapter: info,
                    link: kind.name().to_owned(),
                };
                printed(json::print("adapter", &report))
            }
            Ok(info) => {
                println!("adapter: {}", info.id);
                if let Some(stn) = info.stn {
                    println!("STN chip: {stn}");
                }
                println!("voltage: {}", info.voltage.as_deref().unwrap_or("unknown"));
                println!("link: {}", kind.name());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Monitor { .. } = cli.command {
        return monitor_cmd::run(cli, elm, kind.name());
    }
    // Before the audit log opens, so its first lines say how requests will be sent.
    if let Some(method) = cli.elm_segmenting {
        elm.stn_segmenting(match method {
            ElmSegmenting::Stpx => StnSegmenting::Stpx,
            ElmSegmenting::Caf0 => StnSegmenting::Caf0,
        });
    }
    run(cli, elm, kind.name(), Elm::<L>::timing(), true)
}

// `elm` is true for the ELM327 driver, the one backend that needs `read-dids`' warm-up.
fn run<T: Transport>(cli: &Cli, transport: T, link: &str, timing: Timing, elm: bool) -> ExitCode {
    let mut transport = match Audited::open(&cli.audit_log, transport, link) {
        Ok(transport) => transport,
        Err(e) => {
            eprintln!("can't open audit log {}: {e}", cli.audit_log.display());
            return ExitCode::FAILURE;
        }
    };
    // A dry run has no car to measure.
    if !cli.dry_run
        && let Err(code) = check_supply(cli, &mut transport)
    {
        return code;
    }
    if let Command::Fingerprint = cli.command {
        return run_fingerprint(cli, &mut transport, timing);
    }
    if let Command::Scan {
        discover,
        wide,
        ref patient_ids,
        extended,
        discover_29bit,
        discover_extended,
        discover_tp20,
        dtc_detail,
    } = cli.command
    {
        let passes = Discovery {
            discover,
            wide,
            discover_29bit,
            discover_extended,
            discover_tp20,
        };
        return run_scan(
            cli,
            &mut transport,
            timing,
            passes,
            patient_ids,
            ScanReads {
                extended,
                dtc_detail,
            },
        );
    }
    if let Command::Sweep {
        module,
        range,
        extended,
        patient,
    } = &cli.command
    {
        let mut options = SweepOptions::default();
        options.extended = extended.then(S3::default);
        options.patient = patient.then_some(discover::PATIENT_WAIT);
        options.voltage_watch = voltage_watch(cli);
        return run_sweep(cli, &mut transport, timing, module, *range, &options);
    }
    if let Command::Dtc {
        module,
        code,
        record,
    } = &cli.command
    {
        return run_dtc(cli, &mut transport, timing, module, *code, *record);
    }
    if let Command::ReadDids { module, did } = &cli.command {
        return run_read_dids(cli, &mut transport, timing, module, did, elm);
    }
    if let Command::ReadLocal { .. } = cli.command {
        return read_local_cmd::run(cli, &mut transport, timing);
    }
    if let Command::Live { .. } = cli.command {
        return live_cmd::run(cli, &mut transport, timing, elm);
    }
    match cli.command {
        Command::Vin => run_vin(cli, &mut transport, timing),
        // Handled before any transport is opened, or above.
        Command::Ports
        | Command::Adapter
        | Command::Fingerprint
        | Command::Scan { .. }
        | Command::Sweep { .. }
        | Command::Dtc { .. }
        | Command::ReadDids { .. }
        | Command::ReadLocal { .. }
        | Command::Live { .. }
        | Command::Monitor { .. }
        | Command::Update { .. }
        | Command::Diff { .. }
        | Command::Profile { .. } => unreachable!(),
    }
}

// A sweep of more DIDs than this, or a wide discovery, runs long enough to flatten a battery.
const LONG_SWEEP_DIDS: u32 = 256;
// So does a `live` run with no end, or one that lasts longer than this.
const LONG_LIVE: Duration = Duration::from_secs(300);

// What the command is called if it is long, for the refusal that names it.
fn long_command(cli: &Cli) -> Option<String> {
    match &cli.command {
        Command::Sweep {
            range: (first, last),
            ..
        } => {
            let count = u32::from(*last) - u32::from(*first) + 1;
            (count > LONG_SWEEP_DIDS).then(|| format!("a sweep of {count} DIDs"))
        }
        Command::Scan {
            discover: true,
            wide: true,
            ..
        } => Some("scan --discover --wide".to_owned()),
        Command::Scan {
            discover_extended: true,
            ..
        } => Some("scan --discover-extended".to_owned()),
        Command::Live { duration, .. } if duration.is_none_or(|duration| duration > LONG_LIVE) => {
            Some("a live run with no --duration or over 5 minutes".to_owned())
        }
        _ => None,
    }
}

// The watch that stops a long command when the voltage drops, unless the user forced it. A short
// one is neither refused at the start nor stopped partway, so a warning is all it gets.
fn voltage_watch(cli: &Cli) -> Option<VoltageWatch> {
    (!cli.force_low_voltage && !cli.dry_run && long_command(cli).is_some())
        .then(VoltageWatch::default)
}

// Reads the battery voltage through the audited transport, so it is logged, and says what it
// means for the command: a note when the adapter can't tell, a warning when it is low, and for a
// long command a refusal when it is too low, unless forced.
fn check_supply<T: Transport>(cli: &Cli, transport: &mut T) -> Result<(), ExitCode> {
    let thresholds = VoltageThresholds::DEFAULT;
    let supply = match transport.supply_voltage() {
        Ok(supply) => supply,
        Err(e) => {
            eprintln!("note: couldn't read the supply voltage ({e}), so the battery isn't checked");
            return Ok(());
        }
    };
    let long = long_command(cli);
    match thresholds.check(supply) {
        VoltageCheck::Ok => {}
        VoltageCheck::Unknown => eprintln!(
            "note: this adapter doesn't report its supply voltage, so the battery isn't checked"
        ),
        VoltageCheck::Low => eprintln!(
            "warning: the supply voltage is {supply}, below {}: with the engine off, a long \
             session can flatten the battery",
            volts(thresholds.warn_mv)
        ),
        VoltageCheck::TooLow => match long {
            Some(what) if !cli.force_low_voltage => {
                eprintln!(
                    "refused: the supply voltage is {supply}, below {}, and {what} runs long \
                     enough to flatten the battery. Charge it or run the engine, or give \
                     --force-low-voltage to go on anyway (it won't stop if the voltage drops \
                     further)",
                    volts(thresholds.refuse_mv)
                );
                return Err(ExitCode::FAILURE);
            }
            Some(_) => eprintln!(
                "warning: the supply voltage is {supply}, below {}; going on because of \
                 --force-low-voltage",
                volts(thresholds.refuse_mv)
            ),
            None => eprintln!(
                "warning: the supply voltage is {supply}, below {}; this command is short, so \
                 it goes on, but a long one would be refused",
                volts(thresholds.refuse_mv)
            ),
        },
    }
    Ok(())
}

fn volts(millivolts: u32) -> SupplyVoltage {
    SupplyVoltage::Known { millivolts }
}

// The exit status for a command that has only a document to print.
fn printed(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// Each ECU's reply is decoded on its own, so one bad reply doesn't hide the others. An ECU with no
// VIN commonly refuses a request of its own where it stays silent for a broadcast, so a refusal
// doesn't fail the command when another ECU gave a VIN.
fn run_vin<T: Transport>(cli: &Cli, transport: &mut T, timing: Timing) -> ExitCode {
    let policy = match policy(cli) {
        Ok(policy) => policy,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let replies = match fingerprint::read_vin(transport, &policy, timing) {
        Ok(replies) => replies,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if replies.is_empty() {
        if cli.dry_run {
            println!("dry run: nothing was sent");
            return ExitCode::SUCCESS;
        }
        eprintln!("no ECU answered");
        return ExitCode::FAILURE;
    }
    let profile = cli
        .profile
        .as_ref()
        .map(|chosen| (chosen.name.as_str(), &*chosen.profile));
    let (mut found, mut failed) = (false, false);
    let mut vins = Vec::new();
    for reply in replies {
        match obd::decode_vin(&reply.payload) {
            Ok(vin) => {
                let decoded = obdcracker_core::vin::decode(vin)
                    .map(|parsed| vin_cmd::Decoded::new(parsed, profile));
                if cli.json {
                    if let Ok(decoded) = &decoded {
                        vins.push(decoded.entry(reply.source));
                    }
                } else {
                    println!("{:03X} {vin}", reply.source);
                    if let Ok(decoded) = &decoded {
                        decoded.lines().iter().for_each(|line| println!("{line}"));
                    }
                }
                found = true;
            }
            Err(e) => {
                eprintln!("{:03X} {e}: {}", reply.source, hex(&reply.payload));
                failed |= !matches!(e, ReplyError::Negative(_));
            }
        }
    }
    if cli.json && !json::print("vin", &vins) {
        return ExitCode::FAILURE;
    }
    if found && !failed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// The read-only policy, narrowed to the profile's modules when there is one, so requests go only
// to its request IDs and the adapter shows only each module's own replies.
fn policy(cli: &Cli) -> Result<Policy, String> {
    let Some(ChosenProfile { name, profile }) = profile_or_sim(cli) else {
        return Ok(Policy::read_only());
    };
    profile
        .narrow(Policy::read_only())
        .map_err(|e| format!("profile {name}: {e}"))
}

// The engine and transmission whose DIDs to read: whichever of them the profile has as plain UDS.
// None is an answer too, for a profile that has them: OBD-II's calibration IDs are still read.
fn fingerprint_modules(cli: &Cli) -> Result<Vec<UdsModule>, String> {
    let Some(ChosenProfile { name, profile }) = profile_or_sim(cli) else {
        return Ok(vec![UdsModule::obd_engine(), UdsModule::obd_transmission()]);
    };
    let wanted = ["engine", "transmission"];
    if wanted.iter().all(|wanted| profile.module(wanted).is_none()) {
        return Err(format!(
            "profile {name} has no engine or transmission module"
        ));
    }
    let mut modules = Vec::new();
    for wanted in wanted {
        match profile.module(wanted) {
            Some(module) if module.protocol == Protocol::Uds => modules.push(UdsModule {
                name: module.name.clone(),
                request_id: module.request_id,
                response_id: module.response_id,
                address: module.extended_address,
            }),
            Some(_) => eprintln!(
                "note: profile {name}'s {wanted} module isn't plain UDS, so its DIDs aren't read"
            ),
            None => {
                eprintln!("note: profile {name} has no {wanted} module, so its DIDs aren't read");
            }
        }
    }
    Ok(modules)
}

fn run_fingerprint<T: Transport>(cli: &Cli, transport: &mut T, timing: Timing) -> ExitCode {
    let (modules, policy) = match fingerprint_modules(cli).and_then(|m| Ok((m, policy(cli)?))) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if let Err(code) = vin_cmd::check_profile(cli, transport, timing) {
        return code;
    }
    match fingerprint::fingerprint(transport, &policy, &modules, timing) {
        Ok(_) if cli.dry_run => {
            println!("dry run: nothing was sent");
            ExitCode::SUCCESS
        }
        Ok(found) => {
            if cli.json {
                if !json::print("fingerprint", &found) {
                    return ExitCode::FAILURE;
                }
            } else {
                print_fingerprint(&found);
            }
            if found.anything_answered() {
                ExitCode::SUCCESS
            } else {
                eprintln!("nothing answered: check the ignition and the adapter's connection");
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn print_fingerprint(found: &Fingerprint) {
    if found.ecus.is_empty() {
        println!("no ECU answered mode 09 PIDs 04 and 06");
    }
    for ecu in &found.ecus {
        match &ecu.calids {
            Ok(calids) => {
                let calids: Vec<_> = calids
                    .iter()
                    .map(|calid| calid.as_deref().unwrap_or("(empty)"))
                    .collect();
                println!("{:03X} CALID {}", ecu.source, calids.join(", "));
            }
            Err(e) => println!("{:03X} CALID ({e})", ecu.source),
        }
        match &ecu.cvns {
            Ok(cvns) => {
                let cvns: Vec<_> = cvns.iter().map(ToString::to_string).collect();
                println!("{:03X} CVN   {}", ecu.source, cvns.join(", "));
            }
            Err(e) => println!("{:03X} CVN   ({e})", ecu.source),
        }
    }
    for module in &found.modules {
        let id = id_label(module.response_id, module.address);
        print_dids(&id, &module.name, &module.dids);
    }
}

// `from_str_radix` also takes a leading `+`, so check every character first.
fn is_hex(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_did_range(text: &str) -> Result<(u16, u16), String> {
    let did = |part: &str| {
        if (1..=4).contains(&part.len()) && is_hex(part) {
            u16::from_str_radix(part, 16).map_err(|e| e.to_string())
        } else {
            Err(format!("{part:?} isn't a DID: up to four hex digits"))
        }
    };
    let (first, last) = text
        .split_once('-')
        .ok_or_else(|| format!("{text:?} isn't a range: give FIRST-LAST, such as 0600-06FF"))?;
    let (first, last) = (did(first)?, did(last)?);
    if first > last {
        return Err(format!(
            "the range starts at {first:04X}, after its end {last:04X}"
        ));
    }
    Ok((first, last))
}

// The profile's module `name`, which must speak `protocol`, and the profile's policy.
fn profile_module(
    cli: &Cli,
    name: &str,
    command: &str,
    protocol: Protocol,
) -> Result<(UdsModule, Policy), String> {
    let Some(chosen) = profile_or_sim(cli) else {
        return Err(format!(
            "{command} needs a profile that lists the module (--profile or --sim)"
        ));
    };
    let module = chosen
        .profile
        .module(name)
        .ok_or_else(|| format!("profile {} has no module named {name:?}", chosen.name))?;
    if module.protocol != protocol {
        let needed = match protocol {
            Protocol::Uds => "plain UDS",
            Protocol::Kwp2000 => "a kwp2000 module",
            Protocol::Tp20 => "a tp20 module",
        };
        let instead = match module.protocol {
            Protocol::Uds => "it is uds, which read-dids, sweep, dtc and live read",
            Protocol::Kwp2000 => "it is kwp2000, which read-local reads",
            Protocol::Tp20 => "it is tp20: see scan --discover-tp20",
        };
        return Err(format!(
            "{name} isn't {needed}, which {command} needs: {instead}"
        ));
    }
    let module = UdsModule {
        name: module.name.clone(),
        request_id: module.request_id,
        response_id: module.response_id,
        address: module.extended_address,
    };
    Ok((module, policy(cli)?))
}

// Exactly two hex digits. `from_str_radix` alone would also take `+1`. FE means every OBD record
// only to the extended data read; to the snapshot read it's one record, so the two would differ.
fn parse_record(text: &str) -> Result<u8, String> {
    if text.len() != 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{text:?} isn't a record number: give two hex digits, such as 01"
        ));
    }
    match u8::from_str_radix(text, 16).map_err(|e| e.to_string())? {
        0xFE => {
            Err("FE means every OBD record only for extended data; give FF for every record".into())
        }
        record => Ok(record),
    }
}

// Millivolts, from a voltage in volts such as 11.5.
fn parse_volts(text: &str) -> Result<u32, String> {
    parse_voltage(text)
        .ok_or_else(|| format!("'{text}' isn't a voltage in volts, such as 11.5 (0 to 99.999)"))
}

// `REQUESTS:VOLTS`, such as `60:11.5`.
fn parse_volt_drop(text: &str) -> Result<(usize, u32), String> {
    let (requests, volts) = text
        .split_once(':')
        .ok_or_else(|| format!("'{text}' isn't REQUESTS:VOLTS, such as 60:11.5"))?;
    let requests = requests
        .parse()
        .map_err(|_| format!("'{requests}' isn't a number of requests"))?;
    Ok((requests, parse_volts(volts)?))
}

fn parse_bitrate(text: &str) -> Result<u32, String> {
    match text {
        "250000" => Ok(250_000),
        "500000" => Ok(500_000),
        _ => Err(format!(
            "{text:?} isn't a diagnostic CAN bitrate: give 250000 or 500000"
        )),
    }
}

// A request ID of `--patient-ids`, with the extended address behind it if one was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PatientId {
    request: u32,
    address: Option<u8>,
}

// Exactly three hex digits, then nothing or `/` and two. `from_str_radix` alone would also take
// `+1D`.
fn parse_patient_id(text: &str) -> Result<PatientId, String> {
    let (id, address) = match text.split_once('/') {
        Some((id, address)) => (id, Some(address)),
        None => (text, None),
    };
    let digits = |text: &str, length| text.len() == length && is_hex(text);
    if !digits(id, 3) || address.is_some_and(|address| !digits(address, 2)) {
        return Err(format!(
            "{text:?} isn't a request ID: give three hex digits, such as 71D, or with the \
             extended address of a module behind it, such as 750/2A"
        ));
    }
    Ok(PatientId {
        request: u32::from_str_radix(id, 16).map_err(|e| e.to_string())?,
        address: address
            .map(|address| u8::from_str_radix(address, 16))
            .transpose()
            .map_err(|e| e.to_string())?,
    })
}

// Six hex digits, and not 000000 (no code) or FFFFFF (every group).
fn parse_dtc(text: &str) -> Result<UdsDtc, String> {
    if text.len() != 6 || !is_hex(text) {
        return Err(format!(
            "{text:?} isn't a DTC: give six hex digits, such as 0016A0"
        ));
    }
    match u32::from_str_radix(text, 16).map_err(|e| e.to_string())? {
        0 | 0xFF_FFFF => Err(format!(
            "{text} isn't one DTC: 000000 is no code and FFFFFF means every group"
        )),
        code => Ok(UdsDtc::new(code)),
    }
}

fn run_dtc<T: Transport>(
    cli: &Cli,
    transport: &mut T,
    timing: Timing,
    name: &str,
    code: UdsDtc,
    record: u8,
) -> ExitCode {
    let (module, policy) = match profile_module(cli, name, "dtc", Protocol::Uds) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if let Err(code) = vin_cmd::check_profile(cli, transport, timing) {
        return code;
    }
    let found = match dtc::read_dtc_detail(transport, &policy, &module, code, record, timing) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if cli.dry_run {
        println!("dry run: nothing was sent");
        // Nothing answers a dry run, so the second read was left out.
        println!(
            "a live read also sends 19 06 {code} {record:02X} once 19 04 {code} {record:02X} is \
             answered",
            code = hex(&code.code().to_be_bytes()[1..])
        );
        return ExitCode::SUCCESS;
    }
    let (out_of_step, answered) = (found.out_of_step, found.answered());
    if cli.json {
        let report = json::DtcReport {
            module: module.clone(),
            dtc: code,
            record,
            detail: found,
        };
        if !json::print("dtc", &report) {
            return ExitCode::FAILURE;
        }
    } else {
        let profile = profile_of(cli);
        let text = profile
            .and_then(|profile| profile.module(name))
            .and_then(|listed| listed.dtc_text(code));
        let label = dtc_label(&code.to_string(), text);
        let id = id_label(module.response_id, module.address);
        for line in dtc_detail_lines(&id, &module.name, &label, &found, profile) {
            println!("{line}");
        }
    }
    if out_of_step {
        eprintln!("{}", dtc_out_of_step_note(&module.name));
    }
    if answered {
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "{} answered nothing: check the ignition, the adapter's connection and the profile",
            module.name
        );
        ExitCode::FAILURE
    }
}

// What was read for one DTC: its snapshots, then its extended data and the fields the profile
// splits it into. `label` is the DTC as `dtc_label` prints it.
fn dtc_detail_lines(
    id: &str,
    name: &str,
    label: &str,
    found: &DtcDetail,
    profile: Option<&Profile>,
) -> Vec<String> {
    let line = |what: &str, value: &Result<RecordData, ReadError>| match value {
        Ok(data) if data.records.is_empty() => format!(
            "{id} {name} DTC {label} {what}: none (status {:02X}, {})",
            data.status.0, data.status
        ),
        Ok(data) => format!(
            "{id} {name} DTC {label} {what}: [{}] (status {:02X}, {})",
            hex(&data.records),
            data.status.0,
            data.status
        ),
        Err(e) => format!("{id} {name} DTC {label} {what} ({e})"),
    };
    let extended = match &found.extended_data {
        Some(value) => line("extended data", value),
        None => format!(
            "{id} {name} DTC {label} extended data not read: the snapshot read {}",
            if found.out_of_step {
                "went unanswered"
            } else {
                "found the module busy"
            }
        ),
    };
    let mut lines = vec![line("snapshots", &found.snapshots), extended];
    if let (Some(profile), Some(Ok(data))) = (profile, &found.extended_data) {
        let split = profile.split_extended_data(&data.records);
        for record in &split.records {
            let fields: Vec<_> = record
                .fields
                .iter()
                .map(|(field, value)| format!("{field} {}", extended_field(value)))
                .collect();
            lines.push(format!(
                "{id} {name} DTC {label} extended data {:02X}: {}",
                record.number,
                fields.join(", ")
            ));
        }
        // With no record split, the line above has these bytes already.
        if !split.records.is_empty() && !split.unsplit.is_empty() {
            lines.push(format!(
                "{id} {name} DTC {label} extended data not split: [{}]",
                hex(split.unsplit)
            ));
        }
    }
    lines
}

fn extended_field(value: &FieldValue<'_>) -> String {
    match value {
        FieldValue::Number(number) => number.to_string(),
        FieldValue::Time {
            year,
            month,
            day,
            hour,
            minute,
            second,
        } => format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"),
        FieldValue::Raw(bytes) => format!("[{}]", hex(bytes)),
    }
}

// The most DIDs a `22` read can name and still fit one CAN frame: 1 + 2 * 3 = 7 bytes.
const SINGLE_FRAME_DIDS: usize = 3;
// And for a module with an extended address, whose byte leaves 6.
const EXTENDED_FRAME_DIDS: usize = 2;

// Exactly two hex digits: a KWP2000 identification option or local identifier.
fn parse_local_byte(text: &str) -> Result<u8, String> {
    if text.len() == 2 && is_hex(text) {
        u8::from_str_radix(text, 16).map_err(|e| e.to_string())
    } else {
        Err(format!(
            "{text:?} isn't a byte: give two hex digits, such as 88"
        ))
    }
}

// Four hex digits: `F18` could be 0F18 or F180, and a DID read of the wrong one is still a read.
fn parse_did(text: &str) -> Result<u16, String> {
    if text.len() == 4 && is_hex(text) {
        u16::from_str_radix(text, 16).map_err(|e| e.to_string())
    } else {
        Err(format!(
            "{text:?} isn't a DID: give four hex digits, such as F187"
        ))
    }
}

// The length of each DID in the profile's module that gives one, which lets a reply be split.
fn module_did_lengths(cli: &Cli, name: &str) -> Vec<(u16, usize)> {
    profile_or_sim(cli)
        .and_then(|chosen| {
            let module = chosen.profile.module(name)?;
            Some(
                module
                    .dids
                    .iter()
                    .filter_map(|did| Some((did.id, usize::from(did.length?))))
                    .collect(),
            )
        })
        .unwrap_or_default()
}

// How the profile's module says to show each DID that gives a format.
fn module_did_formats(cli: &Cli, name: &str) -> Vec<(u16, DidFormat)> {
    profile_or_sim(cli)
        .and_then(|chosen| {
            let module = chosen.profile.module(name)?;
            Some(
                module
                    .dids
                    .iter()
                    .map(|did| {
                        let format = match did.decode {
                            Decode::Text => DidFormat::Text,
                            Decode::Hex => DidFormat::Hex,
                        };
                        (did.id, format)
                    })
                    .collect(),
            )
        })
        .unwrap_or_default()
}

// An ELM327 sends a request over 7 bytes in segments only once it has shown that it echoes each
// character as it reads it, and its first request shows that. So a request that long follows a
// read of its first DID alone: a single frame, the same module, the same policy. Only a definite
// answer lets the long request go: after silence, the module's late answer could be taken for the
// long request's. No other backend needs it, so it sends nothing extra.
fn elm_warm_up<T: Transport>(
    transport: &mut T,
    policy: &Policy,
    module: &UdsModule,
    dids: &[u16],
    length_of: impl Fn(u16) -> Option<usize>,
    timing: Timing,
) -> Result<(), ExitCode> {
    match read_dids::read_dids(transport, policy, module, &dids[..1], length_of, timing) {
        Ok(Err(e @ (ReadError::NoReply | ReadError::StillPending))) => {
            eprintln!(
                "{} didn't answer the first read of {:04X} ({e}), so the request of {} DIDs \
                 wasn't sent: its late answer could be taken for that request's. Connect \
                 again and retry",
                module.name,
                dids[0],
                dids.len()
            );
            Err(ExitCode::FAILURE)
        }
        Ok(_) => Ok(()),
        Err(e) => {
            eprintln!("{e}");
            Err(ExitCode::FAILURE)
        }
    }
}

fn run_read_dids<T: Transport>(
    cli: &Cli,
    transport: &mut T,
    timing: Timing,
    name: &str,
    dids: &[u16],
    elm: bool,
) -> ExitCode {
    let (module, policy) = match profile_module(cli, name, "read-dids", Protocol::Uds) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    // Before anything is sent, the warm-up included.
    if let Err(e) = read_dids::check_dids(dids) {
        eprintln!("{e}");
        return ExitCode::from(2);
    }
    if let Err(code) = vin_cmd::check_profile(cli, transport, timing) {
        return code;
    }
    let lengths = module_did_lengths(cli, name);
    let length_of = |did: u16| {
        lengths
            .iter()
            .find(|&&(known, _)| known == did)
            .map(|&(_, length)| length)
    };
    // An ELM327 refuses a request this long to a module with an extended address, so there is
    // nothing to warm it up for.
    if elm
        && dids.len() > SINGLE_FRAME_DIDS
        && module.address.is_none()
        && !cli.dry_run
        && let Err(code) = elm_warm_up(transport, &policy, &module, dids, length_of, timing)
    {
        return code;
    }
    let read = match read_dids::read_dids(transport, &policy, &module, dids, length_of, timing) {
        Ok(read) => read,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if cli.dry_run {
        println!("dry run: nothing was sent");
        // A dry run has no backend, so it can't say which one a live read would use.
        if module.address.is_some() && dids.len() > EXTENDED_FRAME_DIDS {
            println!(
                "a live read sends the request once; an ELM327 refuses one this long to a module \
                 with an extended address (over 6 bytes)"
            );
        } else if module.address.is_none() && dids.len() > SINGLE_FRAME_DIDS {
            println!(
                "through an ELM327 a live read first sends a one-DID read of {:04X}, then the \
                 request once; other adapters send the request once",
                dids[0]
            );
        } else {
            println!("a live read sends the request once");
        }
        println!(
            "the request goes to {} ({}), and the reply is checked to hold the DIDs in order \
             (a module may leave some out), with its length where the profile gives one",
            module.name,
            id_label(module.request_id, module.address)
        );
        return ExitCode::SUCCESS;
    }
    let (id, module_name) = (id_label(module.response_id, module.address), &module.name);
    if cli.json {
        let report = json::ReadDidsReport {
            module: module.clone(),
            dids: dids.to_vec(),
            read: read.clone(),
        };
        if !json::print("read-dids", &report) {
            return ExitCode::FAILURE;
        }
    }
    match read {
        Ok(found) => {
            if !cli.json {
                let formats = module_did_formats(cli, name);
                print_dids_data(&id, module_name, dids, &formats, &found);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if !cli.json {
                println!("{id} {module_name} {} ({e})", did_list(dids));
            }
            if e == ReadError::NoReply {
                eprintln!("{module_name} answered nothing: check the ignition and the adapter");
            }
            ExitCode::FAILURE
        }
    }
}

fn did_list(dids: &[u16]) -> String {
    dids.iter()
        .map(|did| format!("{did:04X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// Each DID in request order: its value, shown as `scan` shows it, if it could be split, or that the reply left it
// out. Then the DIDs the bytes of the rest hold, as the module sent them.
fn print_dids_data(
    id: &str,
    name: &str,
    dids: &[u16],
    formats: &[(u16, DidFormat)],
    found: &DidsData,
) {
    let mut unsplit = Vec::new();
    for &did in dids {
        if let Some((_, data)) = found.split.iter().find(|(split, _)| *split == did) {
            let profile = formats.iter().find(|(f, _)| *f == did).map(|&(_, f)| f);
            let value = DidValue::from_data_as(did, DidFormat::of(did, profile), data);
            println!("{id} {name} {did:04X} {}", did_value(&value));
        } else if found.left_out.contains(&did) {
            println!("{id} {name} {did:04X} (not in the reply)");
        } else {
            unsplit.push(did);
        }
    }
    if !found.unsplit.is_empty() {
        println!(
            "{id} {name} {} not split, as the profile gives no length for the first [{}]",
            did_list(&unsplit),
            hex(&found.unsplit)
        );
    }
}

fn run_sweep<T: Transport>(
    cli: &Cli,
    transport: &mut T,
    timing: Timing,
    name: &str,
    (first, last): (u16, u16),
    options: &SweepOptions,
) -> ExitCode {
    let (module, policy) = match profile_module(cli, name, "sweep", Protocol::Uds) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if let Err(code) = vin_cmd::check_profile(cli, transport, timing) {
        return code;
    }
    let count = u32::from(last) - u32::from(first) + 1;
    let (most, each) = match options.patient {
        Some(wait) => ("up to", u32::try_from(wait.as_millis()).unwrap_or(u32::MAX)),
        None => ("about", 50),
    };
    eprintln!(
        "sweep: {count} reads of {} ({}), {most} {} min",
        module.name,
        id_label(module.request_id, module.address),
        count.saturating_mul(each).div_ceil(60_000)
    );
    let progress = |did: u16| {
        if did & 0xFF == 0xFF && did != last {
            eprintln!("sweep: read up to {did:04X}");
        }
    };
    let found = match sweep::sweep_dids_reporting(
        transport,
        &policy,
        &module,
        first..=last,
        timing,
        options,
        progress,
    ) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if cli.dry_run {
        println!("dry run: nothing was sent");
        // Nothing answers a dry run, so the sweep stopped after a few reads.
        println!(
            "a live sweep reads every DID from 22 {first:04X} to 22 {last:04X}, one request each, \
             and stops early if the module stops answering"
        );
        return ExitCode::SUCCESS;
    }
    print_sweep(cli, &module, found, (first, last))
}

fn print_sweep(
    cli: &Cli,
    module: &UdsModule,
    found: sweep::Sweep,
    (first, last): (u16, u16),
) -> ExitCode {
    let report = json::SweepReport {
        module: module.clone(),
        first,
        last,
        sweep: found,
    };
    let found = &report.sweep;
    if cli.json {
        if !json::print("sweep", &report) {
            return ExitCode::FAILURE;
        }
    } else {
        print_sweep_found(module, found);
    }
    if let Some(e) = &found.still_extended {
        eprintln!(
            "warning: {} may still be in the extended session ({e}); it returns to the default \
             session by itself within about 5 s",
            module.name
        );
    }
    if found.out_of_step {
        eprintln!("{}", sweep_out_of_step_note(&module.name));
    }
    match &found.stop {
        None => ExitCode::SUCCESS,
        Some(stop) => {
            eprintln!("stopped at {:04X}: {}", stop.at, stop.why);
            // A module that refused `22` or the session refuses it again; the rest may pass.
            let busy = matches!(
                &stop.why,
                sweep::Why::Module(ReadError::Reply(ReplyError::Negative(refusal)))
                    if [Nrc::BusyRepeatRequest, Nrc::GeneralReject].contains(&refusal.nrc)
            );
            if busy
                || matches!(
                    stop.why,
                    sweep::Why::Module(ReadError::NoReply | ReadError::StillPending)
                        | sweep::Why::Unmatched(_)
                        | sweep::Why::LowVoltage(_)
                        | sweep::Why::Adapter(_)
                )
            {
                if let sweep::Why::LowVoltage(_) = stop.why {
                    eprintln!(
                        "stopped to protect the battery: charge it or run the engine before going \
                         on (--force-low-voltage skips this check)"
                    );
                }
                // An argument that isn't UTF-8 can't be printed as it was given.
                let ran: Option<Vec<String>> = std::env::args_os()
                    .map(|arg| arg.into_string().ok())
                    .collect();
                match ran.and_then(|ran| resume_command(ran, stop.at, last, cfg!(windows))) {
                    Some(command) => eprintln!("to go on: {command}"),
                    None => eprintln!(
                        "to go on: run the same command with --range {:04X}-{last:04X}",
                        stop.at
                    ),
                }
            }
            ExitCode::FAILURE
        }
    }
}

fn print_sweep_found(module: &UdsModule, found: &sweep::Sweep) {
    let id = id_label(module.response_id, module.address);
    for (did, value) in &found.found {
        match value {
            Ok(data) => println!("{id} {} {did:04X} [{}]", module.name, hex(data)),
            Err(e) => println!("{id} {} {did:04X} ({e})", module.name),
        }
    }
    let unanswered = found.found.len() - found.answered();
    println!(
        "sweep: {} DIDs answered{}",
        found.answered(),
        if unanswered > 0 {
            format!(", {unanswered} unanswered (worth reading again)")
        } else {
            String::new()
        }
    );
}

// Bracketed hex for bytes, so binary data can't pass for text that looks like hex. Text that was only padding is
// `(empty)`, not a blank line, so text that starts like a marker, like bytes or with a quote is quoted to stay distinct.
fn did_value(value: &DidValue) -> String {
    match value {
        DidValue::Text(text) if text.is_empty() => "(empty)".to_owned(),
        DidValue::Text(text) if text.starts_with(['(', '[', '"']) => format!("{text:?}"),
        DidValue::Text(text) => text.clone(),
        bytes @ DidValue::Bytes(_) => format!("[{bytes}]"),
        DidValue::NotSet => "(not set)".to_owned(),
    }
}

fn print_dids(id: &str, name: &str, dids: &[(u16, Result<DidValue, ReadError>)]) {
    for (did, value) in dids {
        match value {
            Ok(value) => println!("{id} {name} {did:04X} {}", did_value(value)),
            Err(e) => println!("{id} {name} {did:04X} ({e})"),
        }
    }
}

fn scan_modules(cli: &Cli) -> Vec<ScanModule> {
    let Some(ChosenProfile { profile, .. }) = profile_or_sim(cli) else {
        return [UdsModule::obd_engine(), UdsModule::obd_transmission()]
            .into_iter()
            .map(|module| ScanModule {
                module,
                extra_dids: Vec::new(),
            })
            .collect();
    };
    let mut modules = Vec::with_capacity(profile.modules.len());
    for module in &profile.modules {
        if module.protocol != Protocol::Uds {
            eprintln!(
                "skipping {}: it isn't plain UDS, which scan needs",
                module.name
            );
            continue;
        }
        modules.push(ScanModule {
            module: UdsModule {
                name: module.name.clone(),
                request_id: module.request_id,
                response_id: module.response_id,
                address: module.extended_address,
            },
            extra_dids: module
                .dids
                .iter()
                .map(|did| ExtraDid {
                    id: did.id,
                    format: match did.decode {
                        Decode::Text => DidFormat::Text,
                        Decode::Hex => DidFormat::Hex,
                    },
                    length: did.length,
                    session: match did.session {
                        DidSession::Default => DiagnosticSession::Default,
                        DidSession::Extended => DiagnosticSession::Extended,
                    },
                })
                .collect(),
        });
    }
    modules
}

#[expect(clippy::struct_excessive_bools, reason = "one flag per discovery step")]
#[derive(Debug, Clone, Copy)]
struct Discovery {
    discover: bool,
    wide: bool,
    discover_29bit: bool,
    discover_extended: bool,
    discover_tp20: bool,
}

// The reads `scan` was asked to add.
#[derive(Debug, Clone, Copy, Default)]
struct ScanReads {
    extended: bool,
    dtc_detail: bool,
}

fn run_scan<T: Transport>(
    cli: &Cli,
    transport: &mut T,
    timing: Timing,
    passes: Discovery,
    patient_ids: &[PatientId],
    reads: ScanReads,
) -> ExitCode {
    let (mut modules, mut policy) = match policy(cli) {
        Ok(policy) => (scan_modules(cli), policy),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let tp20_modules = if passes.discover_tp20 {
        match tp20_modules(cli) {
            Ok(modules) => Some(modules),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };
    // Every argument is checked before the VIN check sends the first request.
    let setups = match discovery_setups(cli, passes, patient_ids) {
        Ok(setups) => setups,
        Err(code) => return code,
    };
    if let Err(code) = vin_cmd::check_profile(cli, transport, timing) {
        return code;
    }
    let discovery_answered = match run_discovery(
        cli,
        transport,
        timing,
        passes.wide,
        setups,
        &mut modules,
        &mut policy,
    ) {
        Ok(answered) => answered,
        Err(code) => return code,
    };
    let options = scan_options(reads);
    // A TP2.0 pass goes after the scan, whose ISO-TP requests show whether the adapter echoes
    // each character as it reads it, which the ELM driver's raw mode needs.
    let mut scanned = None;
    let mut answered = match scan::scan_with(transport, &policy, &modules, timing, &options) {
        Ok(_) if cli.dry_run => {
            print_scan_dry_run(cli, reads);
            true
        }
        Ok(found) => {
            if !cli.json {
                print_scan(&found, profile_of(cli));
            }
            note_out_of_step_detail(&found);
            let answered = found.anything_answered();
            scanned = Some(found);
            answered
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    answered |= discovery_answered;
    // A module that's silent on ISO-TP may still answer on TP2.0.
    let mut tp20_tries = Vec::new();
    if let Some(modules) = tp20_modules {
        match discover_tp20_modules(transport, &policy, modules, timing, cli) {
            Ok(found) => {
                answered |= !found.is_empty();
                tp20_tries = tp20_outcomes(modules, &found);
            }
            Err(code) => return code,
        }
        if cli.dry_run {
            println!("{TP20_DRY_RUN_NOTE}");
        }
    } else if let Some(profile) = profile_of(cli) {
        // Without --discover-tp20 the profile's TP2.0 modules are ones this scan left alone.
        tp20_tries = profile
            .tp20_modules()
            .iter()
            .map(|module| (module.vag_address, Tried::NotTried))
            .collect();
    }
    if let (Some(profile), Some(scanned)) = (profile_of(cli), &scanned) {
        show_gateway_list(
            cli, profile, transport, &policy, scanned, tp20_tries, timing,
        );
    }
    if cli.json
        && let Some(scanned) = &scanned
        && !json::print("scan", scanned)
    {
        return ExitCode::FAILURE;
    }
    if answered {
        ExitCode::SUCCESS
    } else {
        eprintln!("nothing answered: check the ignition and the adapter's connection");
        ExitCode::FAILURE
    }
}

// Runs the discovery passes set up, adding the modules they find to `modules` and narrowing
// `policy` to them. Says whether anything answered, a listed module included.
fn run_discovery<T: Transport>(
    cli: &Cli,
    transport: &mut T,
    timing: Timing,
    wide: bool,
    (discovery, listed): (Option<DiscoverySetup>, Vec<ListedSetup>),
    modules: &mut Vec<ScanModule>,
    policy: &mut Policy,
) -> Result<bool, ExitCode> {
    let mut answered = false;
    if let Some(setup) = discovery {
        let discovered = discover_modules(cli, transport, timing, wide, setup)?;
        answered |= discovered.answered;
        modules.extend(discovered.unlisted);
        *policy = discovered.policy;
    }
    for setup in listed {
        let discovered = discover_listed(cli, transport, timing, modules, setup)?;
        answered |= discovered.answered;
        modules.extend(discovered.unlisted);
        *policy = discovered.policy;
    }
    Ok(answered)
}

fn scan_options(reads: ScanReads) -> ScanOptions {
    let mut options = ScanOptions::default();
    options.dtc_detail = reads.dtc_detail;
    if reads.extended {
        eprintln!(
            "note: --extended switches each module with extended-session DIDs to the extended \
             diagnostic session (10 03) and back (10 01); it only reads"
        );
        options.extended = Some(S3::default());
    }
    options
}

// A module whose DTC detail read went unanswered: its late reply may still arrive.
fn note_out_of_step_detail(found: &Scan) {
    for module in &found.modules {
        let details = module.dtc_details.iter().flatten();
        if details
            .into_iter()
            .any(|reading| reading.detail.out_of_step)
        {
            eprintln!("{}", dtc_out_of_step_note(&module.name));
        }
    }
}

// The set-up of each discovery pass asked for, which refuses what can't work before anything is
// sent: the 11-bit range's, then those over a list of candidates, in the order they run.
fn discovery_setups(
    cli: &Cli,
    passes: Discovery,
    patient_ids: &[PatientId],
) -> Result<(Option<DiscoverySetup>, Vec<ListedSetup>), ExitCode> {
    check_patient_passes(cli, passes, patient_ids).map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(2)
    })?;
    let (extended, plain): (Vec<PatientId>, Vec<PatientId>) =
        patient_ids.iter().partition(|id| id.address.is_some());
    let discovery = passes
        .discover
        .then(|| discovery_setup(cli, passes.wide, &plain))
        .transpose()?;
    let mut listed = Vec::new();
    if passes.discover_29bit {
        listed.push(discovery_29_bit_setup(cli)?);
    }
    if passes.discover_extended {
        listed.push(discovery_extended_setup(cli, &extended)?);
    }
    Ok((discovery, listed))
}

// Each patient ID needs the pass that asks it, and a shared CAN ID needs an address too.
fn check_patient_passes(
    cli: &Cli,
    passes: Discovery,
    patient_ids: &[PatientId],
) -> Result<(), String> {
    let shared = profile_of(cli)
        .and_then(|profile| profile.discovery_extended)
        .map(|table| table.request_id);
    for &PatientId { request, address } in patient_ids {
        match address {
            None if shared == Some(request) => {
                return Err(format!(
                    "--patient-ids: {request:03X} is shared by modules behind an extended \
                     address: give its address too, as in {request:03X}/2A"
                ));
            }
            None if !passes.discover => {
                return Err(format!("--patient-ids: {request:03X} needs --discover"));
            }
            Some(_) if !passes.discover_extended => {
                return Err(format!(
                    "--patient-ids: {} needs --discover-extended",
                    id_label(request, address)
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn print_scan_dry_run(cli: &Cli, reads: ScanReads) {
    println!("dry run: nothing was sent");
    // Nothing answers a dry run, so the reads that depend on the answers aren't shown.
    println!(
        "a live scan also sends, to 7DF: 01 20, 01 40, ... up to 01 E0 while an ECU says \
         the next bitmap is supported, then 01 <PID> for each PID an ECU says it supports \
         (mode 01 reads only)"
    );
    println!(
        "and, once an ECU has answered: 02 02 00, then for each ECU whose freeze frame says a DTC \
         stored it, 02 00 00, 02 20 00, ... while the bitmap says the next is supported, and 02 \
         <PID> 00 for each PID it lists; and 06 00, 06 20, ... while an ECU says the next bitmap \
         is supported (mode 06 bitmaps only, no test results)"
    );
    let extended = profile_of(cli).is_some_and(|profile| {
        profile
            .modules
            .iter()
            .any(|m| m.protocol == Protocol::Uds && m.extended_address.is_some())
    });
    println!(
        "and, to each module: 22 reads of its DIDs (up to three to a request{}), then 19 01 AF \
         and 19 02 AF (its DTCs with a fault bit set)",
        if extended {
            ", two to a module with an extended address"
        } else {
            ""
        }
    );
    if reads.dtc_detail {
        // The DTCs come from the module's answer, which a dry run doesn't get.
        println!(
            "with --dtc-detail, a live scan then sends 19 04 <DTC> FF and 19 06 <DTC> FF for each \
             DTC a module lists (snapshot and extended data records)"
        );
    }
    print_gateway_list_preview(cli);
    if reads.extended {
        // `10 03` gets no answer here, so the reads it would allow aren't shown.
        println!(
            "with --extended, a live scan also reads each extended-session DID (22 <DID>) \
             between a module's 10 03 and 10 01, with 3E 00 before a read once 2 s have \
             passed since the module last accepted one"
        );
    }
}

// What a TP2.0 pass did with each module it tried, by VAG address, as the gateway lists them.
// `answered` holds TP2.0 numbers.
fn tp20_outcomes(tried: &[Tp20Module], answered: &[u8]) -> Vec<(u8, Tried)> {
    tried
        .iter()
        .map(|module| {
            let outcome = if answered.contains(&module.number) {
                Tried::Answered
            } else {
                Tried::Silent
            };
            (module.vag_address, outcome)
        })
        .collect()
}

fn print_gateway_list_preview(cli: &Cli) {
    let Some(profile) = profile_of(cli) else {
        return;
    };
    let Some((module, list)) = profile.gateway_list_module() else {
        return;
    };
    let dids = std::iter::once(list.addresses).chain(list.request_ids);
    let dids: Vec<_> = dids
        .map(|did| format!("22 {:02X} {:02X}", did >> 8, did & 0xFF))
        .collect();
    println!(
        "a live scan also reads the gateway's installed-module list, to {:03X}: {}",
        module.request_id,
        dids.join(", ")
    );
}

fn profile_of(cli: &Cli) -> Option<&Profile> {
    profile_or_sim(cli).map(|chosen| &*chosen.profile)
}

// Reads the gateway's list of installed modules, if the profile has one and the gateway answered
// the scan, and compares it with what answered. Any failure is a warning: the scan's result
// stands. `tp20_tries` is what the TP2.0 pass did with each module it tried, by VAG address.
fn show_gateway_list<T: Transport>(
    cli: &Cli,
    profile: &Profile,
    transport: &mut T,
    policy: &Policy,
    scanned: &Scan,
    tp20_tries: Vec<(u8, Tried)>,
    timing: Timing,
) {
    let Some((module, list)) = profile.gateway_list_module() else {
        return;
    };
    if !scanned
        .modules
        .iter()
        .any(|m| m.name == module.name && m.answered)
    {
        return;
    }
    let gateway_module = UdsModule {
        name: module.name.clone(),
        request_id: module.request_id,
        response_id: module.response_id,
        address: module.extended_address,
    };
    let tables = GatewayTables {
        addresses: list.addresses,
        request_ids: list.request_ids,
    };
    let read = match gateway::read_gateway_list(transport, policy, &gateway_module, tables, timing)
    {
        Ok(Ok(read)) => read,
        Ok(Err(e)) => {
            eprintln!("warning: the gateway's installed-module list wasn't read ({e})");
            return;
        }
        Err(e) => {
            eprintln!("warning: the gateway's installed-module list wasn't read ({e})");
            return;
        }
    };
    if let Err(e) = &read.request_ids {
        eprintln!("warning: the gateway's request ID table wasn't read ({e})");
    }
    // What the scan did with each profile module, then what the TP2.0 pass did with its own.
    let mut tries: Vec<(u8, Tried)> = profile
        .modules
        .iter()
        .filter_map(|m| {
            let tried = match scanned.modules.iter().find(|s| s.name == m.name) {
                Some(s) if s.answered => Tried::Answered,
                Some(_) => Tried::Silent,
                None => Tried::NotTried,
            };
            Some((m.vag_address?, tried))
        })
        .collect();
    tries.extend(tp20_tries);
    for line in gateway_list_lines(&gateway::compare(&read.installed, &tries)) {
        progress!(cli.json, "{line}");
    }
}

// Most addresses a summary line names for one status; more are left to the lines below it.
const SUMMARY_ADDRESSES: usize = 8;

// The summary line, then one line for each listed module that wasn't found.
fn gateway_list_lines(compared: &[Compared]) -> Vec<String> {
    let of = |status: ListedAs| compared.iter().filter(move |c| c.status == status);
    let address = |c: &Compared| format!("{:02X}", c.installed.address);
    let mut parts = Vec::new();
    let found = of(ListedAs::Found).count();
    if found > 0 {
        parts.push(format!("{found} found"));
    }
    for (status, name) in [
        (ListedAs::Silent, "silent"),
        (ListedAs::NotTried, "not tried"),
        (ListedAs::NotInProfile, "not in profile"),
    ] {
        let listed: Vec<String> = of(status)
            .map(|c| match (status, c.installed.request_id) {
                (ListedAs::NotInProfile, Some(id)) => format!("{} at 0x{id:03X}", address(c)),
                _ => address(c),
            })
            .collect();
        match listed.len() {
            0 => {}
            // The lines below name them all.
            n if n > SUMMARY_ADDRESSES => parts.push(format!("{n} {name}")),
            n => parts.push(format!("{n} {name} ({})", listed.join(", "))),
        }
    }
    let n = compared.len();
    let plural = if n == 1 { "" } else { "s" };
    let mut lines = vec![format!(
        "gateway lists {n} installed module{plural}: {}",
        parts.join(", ")
    )];
    for c in compared {
        let status = match c.status {
            ListedAs::Found => continue,
            ListedAs::Silent => "silent",
            ListedAs::NotTried => "not tried",
            ListedAs::NotInProfile => "not in profile",
        };
        let request = c
            .installed
            .request_id
            .map_or_else(String::new, |id| format!(" (request 0x{id:03X})"));
        lines.push(format!("  {} {status}{request}", address(c)));
    }
    lines
}

fn tp20_modules(cli: &Cli) -> Result<&[Tp20Module], String> {
    let Some(ChosenProfile { name, profile }) = profile_or_sim(cli) else {
        return Err(
            "--discover-tp20 needs a profile with TP2.0 modules (--profile or --sim)".to_owned(),
        );
    };
    let modules = profile.tp20_modules();
    if modules.is_empty() {
        return Err(format!(
            "--discover-tp20 needs a profile with TP2.0 modules, and {name} has none"
        ));
    }
    Ok(modules)
}

// What a dry-run TP2.0 pass says a live one also sends.
const TP20_DRY_RUN_NOTE: &str = "a live TP2.0 pass also sends, on each channel a module gives: A8 \
    (disconnect); then it opens the channel again to read the module's identification: A0, 10 89 \
    (VAG's session) and 1A 9B in one data frame each, an ACK of each that asks, and A8; a module \
    that refuses 1A 9B as not supported is also asked 22 F1 87 and 22 F1 9E, the same way";

// Sends a TP2.0 channel setup to each module and closes each channel one gives, printing what each
// module that answered did. Returns the TP2.0 numbers of those that did.
fn discover_tp20_modules<T: Transport>(
    transport: &mut T,
    policy: &Policy,
    modules: &[Tp20Module],
    timing: Timing,
    cli: &Cli,
) -> Result<Vec<u8>, ExitCode> {
    let (dry_run, json) = (cli.dry_run, cli.json);
    let numbers: Vec<u8> = modules.iter().map(|module| module.number).collect();
    let found = tp20::probe(transport, policy, &numbers, timing).map_err(|e| {
        eprintln!("{e}");
        ExitCode::FAILURE
    })?;
    for module in &found {
        let answer = match &module.answer {
            Answer::Channel(channel) => format!(
                "gave channel {:03X} (it answers on {:03X})",
                channel.send_id, channel.receive_id
            ),
            Answer::Refused(op) => format!("refused a channel ({op:02X})"),
            Answer::Undecodable(bytes) => format!("sent an unreadable answer [{}]", hex(bytes)),
        };
        let disconnect = match &module.disconnect {
            None => String::new(),
            Some(Disconnect::Closed) => ", closed".to_owned(),
            Some(Disconnect::NoReply) => {
                ", no answer to A8 (the module closes an idle channel by itself)".to_owned()
            }
            Some(Disconnect::NotSent(rejection)) => {
                format!(", A8 not sent ({rejection}); the module closes an idle channel by itself")
            }
        };
        progress!(json, "TP2.0 {:02X} {answer}{disconnect}", module.address);
    }
    if dry_run {
        println!("TP2.0 discovery: dry run, no channel setup was sent");
    } else {
        progress!(
            json,
            "TP2.0 discovery: {} of {} addresses answered",
            found.len(),
            numbers.len()
        );
    }
    if !dry_run {
        for module in &found {
            if matches!(module.answer, Answer::Channel(_)) {
                // The adapter's state is unknown after it fails, so nothing more is sent.
                let read = tp20_identification(transport, policy, module.address, timing).map_err(
                    |e| {
                        eprintln!("TP2.0 {:02X} identification: {e}", module.address);
                        ExitCode::FAILURE
                    },
                )?;
                progress!(
                    json,
                    "TP2.0 {:02X} identification: {}",
                    module.address,
                    read.shown
                );
                for line in &read.common_ids {
                    progress!(json, "TP2.0 {:02X} {line}", module.address);
                }
            }
        }
    }
    Ok(found.iter().map(|module| module.address).collect())
}

// VAG's ECU identification (KWP2000 `ReadEcuIdentification`, option 0x9B).
const TP20_IDENTIFICATION: [u8; 2] = [0x1A, 0x9B];

// VAG's diagnostic session: the modules refuse reads (`7F 1A 11`) until they've entered it, and
// it ends when the channel closes.
const TP20_SESSION: [u8; 2] = [0x10, 0x89];

// The common identifiers read from a module that refuses `1A 9B` with "service not supported":
// the part number (F187) and the ODX name (F19E), as in UDS. Each is its own request, since a
// KWP2000 `22` takes one.
const TP20_COMMON_IDS: [u16; 2] = [0xF187, 0xF19E];

// What a TP2.0 module's identification read came to.
struct Identification {
    // The `1A 9B` line, with the session it was read in.
    shown: String,
    // One line for each common identifier read after the module refused `1A 9B`, if it did.
    common_ids: Vec<String>,
}

// Reads a TP2.0 module's identification on a channel of its own, after asking for VAG's session,
// and says what came back and which session it was read in. A module that doesn't enter the
// session is still read in the default one, on a new channel if the failed request closed the
// first. A module that answers `1A 9B` with `7F 1A 11` is asked for its common identifiers on
// the same channel. An adapter failure, opening, reading or closing, is the error.
fn tp20_identification<T: Transport>(
    transport: &mut T,
    policy: &Policy,
    address: u8,
    timing: Timing,
) -> Result<Identification, tp20::ChannelError> {
    match identification_on_channel(transport, policy, address, timing, None)? {
        Identified::Shown(shown) => Ok(shown),
        // A request that fails (no answer in time, a message that doesn't answer it) closes the
        // channel, so the default-session read gets one of its own.
        Identified::SessionLost(why) => {
            match identification_on_channel(transport, policy, address, timing, Some(why))? {
                Identified::Shown(shown) => Ok(shown),
                Identified::SessionLost(_) => unreachable!("a read in the default session"),
            }
        }
    }
}

fn is_printable(byte: u8) -> bool {
    byte == b' ' || byte.is_ascii_graphic()
}

// A module's bytes as text, with a dot for each one that isn't printable ASCII.
fn dotted_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if is_printable(b) { char::from(b) } else { '.' })
        .collect()
}

enum Identified {
    Shown(Identification),
    // The channel closed after the session request failed, for this reason.
    SessionLost(String),
}

// One channel: asks for the session, unless `default_session` says why that failed on an earlier
// channel, and reads the identification.
fn identification_on_channel<T: Transport>(
    transport: &mut T,
    policy: &Policy,
    address: u8,
    timing: Timing,
    default_session: Option<String>,
) -> Result<Identified, tp20::ChannelError> {
    let mut session = match ChannelSession::open(transport, policy, address, timing) {
        Ok(session) => session,
        Err(e @ tp20::ChannelError::Transport(_)) => return Err(e),
        Err(e) => {
            return Ok(Identified::Shown(Identification {
                shown: match default_session {
                    None => format!("no channel ({e})"),
                    Some(why) => format!("no channel ({e}) (default session: {why})"),
                },
                common_ids: Vec::new(),
            }));
        }
    };
    // The answer's echo is checked exactly: ECU replies are untrusted, and only `50 89` says the
    // session was entered.
    let in_session = match default_session {
        Some(why) => Err(why),
        None => match session.request(&TP20_SESSION) {
            Err(e @ tp20::ChannelError::Transport(_)) => return Err(e),
            Err(e @ tp20::ChannelError::Rejected(_)) => Err(format!("10 89 not sent ({e})")),
            Err(e) => {
                // The channel is closed by now.
                let _ = session.close();
                return Ok(Identified::SessionLost(format!("10 89 not answered ({e})")));
            }
            Ok(answer) => match response::positive(TP20_SESSION[0], &answer) {
                Ok([echo]) if *echo == TP20_SESSION[1] => Ok(()),
                Err(ReplyError::Negative(refusal)) => {
                    Err(format!("10 89 refused ({})", refusal.nrc))
                }
                _ => Err(format!("10 89 answered {}", hex(&answer))),
            },
        },
    };
    let read = session.request(&TP20_IDENTIFICATION);
    // Only that refusal: any other says something else is wrong, which `22` wouldn't fix. The
    // answer is checked as a refusal of `1A` exactly, as the line below shows it.
    let refused_1a = matches!(
        read.as_deref().map(|answer| response::positive(TP20_IDENTIFICATION[0], answer)),
        Ok(Err(ReplyError::Negative(refusal))) if refusal.nrc == Nrc::ServiceNotSupported
    );
    let mut common_ids = Vec::new();
    if refused_1a {
        for id in TP20_COMMON_IDS {
            let [high, low] = id.to_be_bytes();
            // After an error the channel is closed, so the next read says so without sending.
            common_ids.push(match session.request(&[COMMON_ID_READ, high, low]) {
                Err(e @ tp20::ChannelError::Transport(_)) => return Err(e),
                Err(e) => format!("{id:04X} not read ({e})"),
                Ok(answer) => show_common_id(id, &answer),
            });
        }
    }
    let closed = session.close();
    if let Err(e @ tp20::ChannelError::Transport(_)) = read {
        return Err(e);
    }
    if let Err(e @ tp20::ChannelError::Transport(_)) = closed {
        return Err(e);
    }
    let shown = match read {
        Err(e) => format!("not read ({e})"),
        Ok(answer) => match response::positive(TP20_IDENTIFICATION[0], &answer) {
            Err(ReplyError::Negative(refusal)) => format!("refused ({})", refusal.nrc),
            Err(e) => format!("not read ({e}) [{}]", hex(&answer)),
            // The generic KWP2000 match leaves the record to the manufacturer; VAG's starts with
            // the option it answers.
            Ok([]) => format!("not read (no option) [{}]", hex(&answer)),
            Ok([option, ..]) if *option != TP20_IDENTIFICATION[1] => format!(
                "not read (option {option:02X}, not {:02X}) [{}]",
                TP20_IDENTIFICATION[1],
                hex(&answer)
            ),
            // The rest of its record is VAG's: shown as bytes, and as text where printable.
            Ok([_, rest @ ..]) => format!("[{}] \"{}\"", hex(&answer), dotted_text(rest)),
        },
    };
    Ok(Identified::Shown(Identification {
        shown: match in_session {
            Ok(()) => format!("{shown} (session 89)"),
            Err(why) => format!("{shown} (default session: {why})"),
        },
        common_ids,
    }))
}

// KWP2000's `ReadDataByCommonIdentifier`.
const COMMON_ID_READ: u8 = 0x22;

// A module's answer to the read of common identifier `id`, as a line. ECU replies are untrusted,
// so it must be `62` and `id` echoed exactly; whatever follows is the module's data, shown as text
// if it's printable (the way scan shows a UDS text DID, through `did_value`) and as bytes if not.
fn show_common_id(id: u16, answer: &[u8]) -> String {
    match response::positive(COMMON_ID_READ, answer) {
        Err(ReplyError::Negative(refusal)) => format!("{id:04X} refused ({})", refusal.nrc),
        Err(e) => format!("{id:04X} not read ({e}) [{}]", hex(answer)),
        Ok(rest) => match rest.split_first_chunk::<2>() {
            Some((echo, data)) if *echo == id.to_be_bytes() => match uds::decode_text(data) {
                Ok(text) => format!("{id:04X} {}", did_value(&DidValue::Text(text.to_owned()))),
                Err(_) => format!("{id:04X} [{}]", hex(data)),
            },
            _ => format!(
                "{id:04X} not read (not an answer for {id:04X}) [{}]",
                hex(answer)
            ),
        },
    }
}

// The command that ran, with its `--range` starting at `from`, for a shell to run again: a
// Windows one if `windows`. None if a word can't be written so every such shell reads it as is.
fn resume_command(
    ran: impl IntoIterator<Item = String>,
    from: u16,
    last: u16,
    windows: bool,
) -> Option<String> {
    let range = format!("{from:04X}-{last:04X}");
    let mut ran = ran.into_iter();
    // The program as installed, not however this run reached it.
    ran.next();
    let mut words = vec!["obdcracker".to_owned()];
    let mut range_next = false;
    for word in ran {
        words.push(if range_next {
            range.clone()
        } else if word.starts_with("--range=") {
            format!("--range={range}")
        } else {
            word.clone()
        });
        range_next = word == "--range";
    }
    Some(
        words
            .iter()
            .map(|word| shell_word(word, windows))
            .collect::<Option<Vec<_>>>()?
            .join(" "),
    )
}

// `word` as one shell word: as is if no shell treats any of it specially, in double quotes if it
// only has spaces too (POSIX shells, PowerShell and cmd all read those), else quoted for the
// platform's shell. On Windows a backslash is an ordinary character (`\\.\COM10`), and cmd
// groups words only with double quotes; but inside them PowerShell still expands `$` and `` ` ``
// (and reads typographic quotes as quotes), cmd `%` (and `!` with delayed expansion), so any
// other word gives None rather than trusting a list of what's special.
fn shell_word(word: &str, windows: bool) -> Option<String> {
    // PowerShell reads a leading `@` as splatting or an array.
    if windows && word.starts_with('@') {
        return None;
    }
    let plain =
        |c: char| c.is_ascii_alphanumeric() || "-_./=:,+@".contains(c) || (windows && c == '\\');
    Some(if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else if word.chars().all(|c| plain(c) || c == ' ') {
        format!("\"{word}\"")
    } else if windows {
        return None;
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    })
}

// Looks for modules in the profile's discovery range, then patiently at each of `patient_ids`
// that didn't answer, and with `wide` in its wide range too, and prints each that answers.
// Returns those the profile doesn't list, to scan with the rest, and the policy narrowed to the
// profile's modules and the ones found.
// What `--discover` needs, checked before anything is sent: a profile with a discovery range, the
// wide range if asked for, and the patient IDs.
struct DiscoverySetup {
    name: String,
    profile: Arc<Profile>,
    candidates: Vec<ModuleIds>,
    patient: Vec<ModuleIds>,
    policy: Policy,
}

fn discovery_setup(
    cli: &Cli,
    wide: bool,
    patient_ids: &[PatientId],
) -> Result<DiscoverySetup, ExitCode> {
    let usage = |e: String| {
        eprintln!("{e}");
        ExitCode::from(2)
    };
    let Some(ChosenProfile { name, profile }) = profile_or_sim(cli) else {
        return Err(usage(
            "--discover needs a profile with a discovery range (--profile or --sim)".to_owned(),
        ));
    };
    let candidates = profile.candidates();
    if profile.discovery.is_none() {
        return Err(usage(format!(
            "--discover needs a profile with a discovery range, and {name} has none"
        )));
    }
    if candidates.is_empty() {
        return Err(usage(format!(
            "--discover has nothing to ask: each ID in {name}'s discovery range, or its reply \
             ID, is one that modules behind an extended address use, or is answered on a listed \
             module's request ID"
        )));
    }
    if wide
        && profile
            .discovery
            .is_none_or(|range| range.wide_last_request_id.is_none())
    {
        return Err(usage(format!(
            "--wide needs a profile with a wide discovery range, and {name} has none"
        )));
    }
    if wide && profile.wide_candidates(&[]).is_empty() {
        return Err(usage(format!(
            "--wide has nothing to ask: every ID in {name}'s wide discovery range is an OBD-II \
             one, one a listed module or [discovery_extended] uses, or one answered past 0x7FF"
        )));
    }
    let patient =
        patient_candidates(name, "discovery asks", &candidates, patient_ids).map_err(usage)?;
    let policy = profile
        .narrow_for_discovery(Policy::read_only())
        .map_err(|e| usage(format!("profile {name}: {e}")))?;
    Ok(DiscoverySetup {
        name: name.clone(),
        profile: Arc::clone(profile),
        candidates,
        patient,
        policy,
    })
}

// What a discovery step hands the scan.
struct Discovered {
    // The modules found that the profile doesn't list.
    unlisted: Vec<ScanModule>,
    // The policy narrowed to the modules known so far.
    policy: Policy,
    // Whether anything answered, a listed module included, which the scan may not read.
    answered: bool,
}

impl Discovered {
    fn new(profile: &Profile, found: &[discover::Found], policy: Policy) -> Self {
        Self {
            unlisted: unlisted(profile, found),
            policy,
            answered: !found.is_empty(),
        }
    }
}

fn discover_modules<T: Transport>(
    cli: &Cli,
    transport: &mut T,
    timing: Timing,
    wide: bool,
    setup: DiscoverySetup,
) -> Result<Discovered, ExitCode> {
    let DiscoverySetup {
        name,
        profile,
        candidates,
        mut patient,
        policy,
    } = setup;
    let name = &name;
    let pass = |name, patient| Pass {
        name,
        asked: "request IDs",
        patient,
        watch: voltage_watch(cli),
        json: cli.json,
    };
    let mut found = discover_pass(
        transport,
        &policy,
        &candidates,
        timing,
        &profile,
        &pass("discovery", None),
    )?;
    let known: Vec<ModuleIds> = found.iter().map(module_ids).collect();
    patient.retain(|candidate| !known.contains(candidate));
    if !patient.is_empty() {
        let again = discover_pass(
            transport,
            &policy,
            &patient,
            timing,
            &profile,
            &pass("patient recheck", Some(discover::PATIENT_WAIT)),
        )?;
        found.extend(again);
    }
    if wide {
        // Before sending on a first-pass reply ID, look again, more patiently, for a module
        // that may own it but was slow to answer. The first pass waited the adapter's usual
        // timeout; only a longer one can catch it (#87).
        let known: Vec<ModuleIds> = found.iter().map(module_ids).collect();
        let mut recheck = profile.recheck_candidates(&known);
        // Those --patient-ids named were asked just as patiently already.
        recheck.retain(|candidate| !patient.contains(candidate));
        if !recheck.is_empty() {
            let again = discover_pass(
                transport,
                &policy,
                &recheck,
                timing,
                &profile,
                &pass("recheck", Some(discover::PATIENT_WAIT)),
            )?;
            found.extend(again);
        }
    }
    let narrow = |extra: &[ModuleIds]| {
        profile
            .narrow_with(Policy::read_only(), extra)
            .map_err(|e| {
                eprintln!("profile {name}: {e}");
                ExitCode::FAILURE
            })
    };
    let mut known: Vec<ModuleIds> = found.iter().map(module_ids).collect();
    if !wide {
        return Ok(Discovered::new(&profile, &found, narrow(&known)?));
    }
    // The wide range's request IDs are the first pass's reply IDs: skip those a module found
    // there answers on.
    let wide_candidates = profile.wide_candidates(&known);
    let wide_policy = narrow(&[known.as_slice(), &wide_candidates].concat())?;
    // Patient too: modules out here, such as the MMI, may answer slowly through the gateway.
    let more = discover_pass(
        transport,
        &wide_policy,
        &wide_candidates,
        timing,
        &profile,
        &pass("wide discovery", Some(discover::PATIENT_WAIT)),
    )?;
    known.extend(more.iter().map(module_ids));
    found.extend(more);
    Ok(Discovered::new(&profile, &found, narrow(&known)?))
}

// What a pass over a listed set of candidates needs, checked before anything is sent.
struct ListedSetup {
    name: String,
    profile: Arc<Profile>,
    pass: &'static str,
    // What the candidates are, in the pass's summary.
    asked: &'static str,
    candidates: Vec<ModuleIds>,
    patient: Vec<ModuleIds>,
    // The policy for this pass alone.
    policy: Policy,
}

impl ListedSetup {
    fn new(
        chosen: &ChosenProfile,
        pass: &'static str,
        asked: &'static str,
        candidates: Vec<ModuleIds>,
    ) -> Result<Self, String> {
        let ChosenProfile { name, profile } = chosen;
        let policy = profile
            .narrow_with(Policy::read_only(), &candidates)
            .map_err(|e| format!("profile {name}: {e}"))?;
        Ok(Self {
            name: name.clone(),
            profile: Arc::clone(profile),
            pass,
            asked,
            candidates,
            patient: Vec::new(),
            policy,
        })
    }
}

fn discovery_29_bit_setup(cli: &Cli) -> Result<ListedSetup, ExitCode> {
    let usage = |e: String| {
        eprintln!("{e}");
        ExitCode::from(2)
    };
    let Some(chosen) = profile_or_sim(cli) else {
        return Err(usage(
            "--discover-29bit needs a profile with a 29-bit discovery range (--profile or --sim)"
                .to_owned(),
        ));
    };
    let candidates = chosen.profile.candidates_29bit();
    if candidates.is_empty() {
        return Err(usage(format!(
            "--discover-29bit needs a profile with a 29-bit discovery range, and {} has none",
            chosen.name
        )));
    }
    ListedSetup::new(chosen, "29-bit discovery", "request IDs", candidates).map_err(usage)
}

fn discovery_extended_setup(cli: &Cli, patient_ids: &[PatientId]) -> Result<ListedSetup, ExitCode> {
    let usage = |e: String| {
        eprintln!("{e}");
        ExitCode::from(2)
    };
    let Some(chosen) = profile_or_sim(cli) else {
        return Err(usage(
            "--discover-extended needs a profile with a [discovery_extended] table (--profile or \
             --sim)"
                .to_owned(),
        ));
    };
    let candidates = chosen.profile.candidates_extended();
    if candidates.is_empty() {
        return Err(usage(format!(
            "--discover-extended needs a profile with a [discovery_extended] table, and {} has \
             none",
            chosen.name
        )));
    }
    let patient = patient_candidates(
        &chosen.name,
        "extended discovery asks",
        &candidates,
        patient_ids,
    )
    .map_err(usage)?;
    let setup =
        ListedSetup::new(chosen, "extended discovery", "addresses", candidates).map_err(usage)?;
    Ok(ListedSetup { patient, ..setup })
}

// Asks a listed set of candidates, then patiently those of its patient ones that stayed silent.
// Its policy is narrowed to the profile's modules, those already known and those found.
fn discover_listed<T: Transport>(
    cli: &Cli,
    transport: &mut T,
    timing: Timing,
    known: &[ScanModule],
    setup: ListedSetup,
) -> Result<Discovered, ExitCode> {
    let ListedSetup {
        name,
        profile,
        pass,
        asked,
        candidates,
        mut patient,
        policy,
    } = setup;
    let run = |name, patient| Pass {
        name,
        asked,
        patient,
        watch: voltage_watch(cli),
        json: cli.json,
    };
    let mut found = discover_pass(
        transport,
        &policy,
        &candidates,
        timing,
        &profile,
        &run(pass, None),
    )?;
    let answered: Vec<ModuleIds> = found.iter().map(module_ids).collect();
    patient.retain(|candidate| !answered.contains(candidate));
    if !patient.is_empty() {
        let again = discover_pass(
            transport,
            &policy,
            &patient,
            timing,
            &profile,
            &run("extended patient recheck", Some(discover::PATIENT_WAIT)),
        )?;
        found.extend(again);
    }
    let mut ids: Vec<ModuleIds> = known
        .iter()
        .map(|scanned| ModuleIds {
            request: scanned.module.request_id,
            reply: scanned.module.response_id,
            address: scanned.module.address,
        })
        .collect();
    ids.extend(found.iter().map(module_ids));
    let policy = profile
        .narrow_with(Policy::read_only(), &ids)
        .map_err(|e| {
            eprintln!("profile {name}: {e}");
            ExitCode::FAILURE
        })?;
    Ok(Discovered::new(&profile, &found, policy))
}

// The candidate for each of `ids`, in order: each must be one of `pass`'s, and listed once.
fn patient_candidates(
    name: &str,
    pass: &str,
    candidates: &[ModuleIds],
    ids: &[PatientId],
) -> Result<Vec<ModuleIds>, String> {
    let mut patient = Vec::new();
    for &PatientId { request, address } in ids {
        let label = id_label(request, address);
        let Some(&candidate) = candidates
            .iter()
            .find(|c| c.request == request && c.address == address)
        else {
            let what = if address.is_some() {
                "an address"
            } else {
                "a request ID"
            };
            return Err(format!(
                "--patient-ids: {label} isn't {what} that {name}'s {pass}"
            ));
        };
        if patient.contains(&candidate) {
            return Err(format!("--patient-ids: {label} is listed twice"));
        }
        patient.push(candidate);
    }
    Ok(patient)
}

fn module_ids(found: &discover::Found) -> ModuleIds {
    ModuleIds {
        request: found.request_id,
        reply: found.response_id,
        address: found.address,
    }
}

// How a discovery pass asks. A `patient` pass asks the adapter to wait up to that long for each
// reply, and says how long it really waited. A `watch` stops it when the voltage drops.
struct Pass<'a> {
    name: &'a str,
    // What it asks, in its summary: request IDs or addresses.
    asked: &'a str,
    patient: Option<Duration>,
    watch: Option<VoltageWatch>,
    json: bool,
}

// One discovery pass over `candidates`, printing each module that answers, those found before a
// low voltage stopped it included.
fn discover_pass<T: Transport>(
    transport: &mut T,
    policy: &Policy,
    candidates: &[ModuleIds],
    timing: Timing,
    profile: &Profile,
    pass: &Pass,
) -> Result<Vec<discover::Found>, ExitCode> {
    let mut options = DiscoverOptions::default();
    options.patient = pass.patient;
    options.voltage_watch = pass.watch;
    let discovered = discover::discover_with(transport, policy, candidates, timing, &options)
        .map_err(|e| {
            eprintln!("{e}");
            ExitCode::FAILURE
        })?;
    let found = discovered.found;
    let name = match (pass.patient, discovered.waited) {
        (Some(wait), Some(waited)) => {
            let most = if waited < wait {
                ", the most this adapter can"
            } else {
                ""
            };
            format!(
                "{}, waiting up to {:.1} s each{most}",
                pass.name,
                waited.as_secs_f64()
            )
        }
        _ => pass.name.to_owned(),
    };
    for module in &found {
        let listed = listed_module(profile, module);
        let known = listed.map_or_else(
            || " (not in profile)".to_owned(),
            |listed| format!(" (profile: {})", listed.name),
        );
        let part = match &module.part_number {
            Ok(value) => did_value(value),
            Err(e) => format!("({e})"),
        };
        progress!(
            pass.json,
            "{} found at {}{known}, F187 {part}",
            id_label(module.response_id, module.address),
            id_label(module.request_id, module.address)
        );
    }
    // A pass stopped for the battery asked only the first of its request IDs.
    let asked = discovered
        .low_voltage
        .map_or(candidates.len(), |low| low.after);
    progress!(
        pass.json,
        "{name}: {} of {asked} {} answered",
        found.len(),
        pass.asked
    );
    if let Some(low) = discovered.low_voltage {
        eprintln!(
            "stopped: {low}, and the other {} {} weren't asked. Charge the battery or \
             run the engine before going on (--force-low-voltage skips this check)",
            candidates.len() - asked,
            pass.asked
        );
        return Err(ExitCode::FAILURE);
    }
    Ok(found)
}

// The profile's module at the ID, and address, a module was found at.
fn listed_module<'a>(profile: &'a Profile, found: &discover::Found) -> Option<&'a Module> {
    profile.modules.iter().find(|listed| {
        listed.request_id == found.request_id && listed.extended_address == found.address
    })
}

fn unlisted(profile: &Profile, found: &[discover::Found]) -> Vec<ScanModule> {
    found
        .iter()
        .filter(|module| listed_module(profile, module).is_none())
        .map(|module| ScanModule {
            module: UdsModule {
                name: format!("module-{}", id_label(module.request_id, module.address)),
                request_id: module.request_id,
                response_id: module.response_id,
                address: module.address,
            },
            extra_dids: Vec::new(),
        })
        .collect()
}

fn print_scan(found: &Scan, profile: Option<&Profile>) {
    if found.ecus.is_empty() {
        println!("no ECU answered OBD-II modes 01, 03, 07, 09 or 0A");
    }
    for ecu in &found.ecus {
        let id = ecu.source;
        match &ecu.pids {
            Ok(pids) => {
                for (pid, value) in pids {
                    match value {
                        Ok(PidValue::Quantity { value, unit }) => {
                            // A count or a ratio has no unit, so no trailing space either.
                            println!(
                                "{}",
                                format!("{id:03X} PID {pid:02X} {value} {unit}").trim_end()
                            );
                        }
                        Ok(PidValue::Raw(bytes)) => {
                            println!("{id:03X} PID {pid:02X} [{}]", hex(bytes));
                        }
                        Err(e) => println!("{id:03X} PID {pid:02X} ({e})"),
                    }
                }
            }
            Err(e) => println!("{id:03X} PIDs ({e})"),
        }
        if let Some((page, e)) = &ecu.pids_cut_short {
            println!("{id:03X} PIDs from {page:02X} on not read ({e})");
        }
        match &ecu.supported_info {
            Ok(pids) => {
                let pids: Vec<_> = pids.iter().map(|pid| format!("{pid:02X}")).collect();
                println!("{id:03X} mode 09 PIDs {}", pids.join(", "));
            }
            Err(e) => println!("{id:03X} mode 09 PIDs ({e})"),
        }
        match &ecu.ecu_name {
            Ok(name) => println!("{id:03X} ECU name {name}"),
            Err(e) => println!("{id:03X} ECU name ({e})"),
        }
        match &ecu.stored_dtcs {
            Ok(dtcs) if dtcs.is_empty() => println!("{id:03X} stored DTCs (none)"),
            Ok(dtcs) => {
                let dtcs: Vec<_> = dtcs.iter().map(ToString::to_string).collect();
                println!("{id:03X} stored DTCs {}", dtcs.join(", "));
            }
            Err(e) => println!("{id:03X} stored DTCs ({e})"),
        }
        for line in obd_modes::lines(ecu) {
            println!("{line}");
        }
    }
    for module in &found.modules {
        let (id, name) = (id_label(module.response_id, module.address), &module.name);
        print_dids(&id, name, &module.dids);
        let format = match &module.dtc_count {
            Ok(count) => {
                // The module's own count, which may ignore the mask; the list below is filtered.
                println!(
                    "{id} {name} DTC format {:02X}, the module counts {} for mask {:02X}",
                    count.format.code(),
                    count.count,
                    obdcracker_transport::scan::FAULT_MASK
                );
                Some(count.format)
            }
            Err(e) => {
                println!("{id} {name} DTC count ({e})");
                None
            }
        };
        for line in dtc_lines(module, format, profile) {
            println!("{line}");
        }
    }
}

// A DTC as printed: its code, then the profile's name for it in quotes if it has one.
fn dtc_label(code: &str, name: Option<&str>) -> String {
    name.map_or_else(|| code.to_owned(), |name| format!("{code} {name:?}"))
}

// A module's DTC lines: each DTC with its status, and under it, with `--dtc-detail`, what was read
// for it. `format` is how the module says it encodes DTCs.
fn dtc_lines(
    module: &scan::ModuleScan,
    format: Option<uds::DtcFormat>,
    profile: Option<&Profile>,
) -> Vec<String> {
    let (id, name) = (id_label(module.response_id, module.address), &module.name);
    // The profile's names only for the module it lists: a discovered module's name could be
    // anything.
    let names = profile
        .and_then(|profile| profile.module(name))
        .filter(|listed| {
            (listed.response_id, listed.extended_address) == (module.response_id, module.address)
        });
    let dtcs = match &module.dtcs {
        Ok(dtcs) if dtcs.is_empty() => return vec![format!("{id} {name} DTCs (no faults)")],
        Ok(dtcs) => dtcs,
        Err(e) => return vec![format!("{id} {name} DTCs ({e})")],
    };
    let mut lines = Vec::new();
    let mut shown = BTreeSet::new();
    for record in dtcs {
        // The J2012 form only when the module said its DTCs are in that format.
        let code = format
            .and_then(|format| record.dtc.j2012(format))
            .map_or_else(|| record.dtc.to_string(), |dtc| dtc.to_string());
        let text = names.and_then(|listed| listed.dtc_text(record.dtc));
        lines.push(format!(
            "{id} {name} DTC {} {} (status {:02X})",
            dtc_label(&code, text),
            record.status,
            record.status.0
        ));
        // A DTC the module lists twice was read once.
        let reading = module
            .dtc_details
            .iter()
            .flatten()
            .find(|reading| reading.dtc == record.dtc);
        if let Some(reading) = reading.filter(|_| shown.insert(record.dtc)) {
            let label = dtc_label(&record.dtc.to_string(), text);
            lines.extend(dtc_detail_lines(
                &id,
                name,
                &label,
                &reading.detail,
                profile,
            ));
        }
    }
    if let Some(details) = &module.dtc_details {
        let listed: BTreeSet<_> = dtcs.iter().map(|record| record.dtc).collect();
        let unread = listed.len().saturating_sub(details.len());
        if unread > 0 {
            let why = match details.last().map(|reading| &reading.detail) {
                Some(last) if last.busy() => "the module said it was busy",
                Some(last) if last.out_of_step => "a read went unanswered",
                _ => "the reads stopped",
            };
            lines.push(format!(
                "{id} {name} DTC detail not read for {unread} more: {why}"
            ));
        }
    }
    lines
}

fn dtc_out_of_step_note(module: &str) -> String {
    out_of_step_note("a read went unanswered", module)
}

// A sweep is also out of step when a `10 01` timed out and its retry was answered.
fn sweep_out_of_step_note(module: &str) -> String {
    out_of_step_note("a request went without a definite answer", module)
}

fn out_of_step_note(what: &str, module: &str) -> String {
    format!(
        "note: {what}, so a late answer may still arrive; connect again before \
         reading from {module} again"
    )
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;
    use std::time::Duration;

    use crate::{BUILD, Build, command};
    use clap::Parser;
    use obdcracker_core::response::{Error as ReplyError, NegativeResponse, Nrc};
    use obdcracker_core::tp20::Channel;
    use obdcracker_core::uds::{DtcRecord, DtcStatus, UdsDtc};
    use obdcracker_profile::Profile;
    use obdcracker_safety::{Approved, Target};
    use obdcracker_sim::SimBus;
    use obdcracker_transport::dtc::{DtcDetail, DtcReading, RecordData};
    use obdcracker_transport::fingerprint::ReadError;
    use obdcracker_transport::gateway::{Compared, Installed, ListedAs};
    use obdcracker_transport::scan::ModuleScan;
    use obdcracker_transport::{Error, Response, Timing, Transport};

    use obdcracker_transport::gsusb::BitrateSource;

    #[cfg(target_os = "linux")]
    use super::socketcan_unconfirmed_warning;
    use super::{
        Cli, Discovery, ScanReads, configured_bitrate, dtc_detail_lines, dtc_lines,
        dtc_out_of_step_note, gateway_list_lines, gsusb_bitrate, resume_command, run_scan,
        show_common_id, sweep_out_of_step_note, tp20_identification,
    };

    // A module with two DTCs: 0016A0, whose snapshot read the A7's gateway refused with 7F 19 13
    // while its extended data answered with no records (#124), and 029900.
    fn listing(details: Option<Vec<DtcReading>>) -> ModuleScan {
        let record = |code, status| DtcRecord {
            dtc: UdsDtc::new(code),
            status: DtcStatus(status),
        };
        ModuleScan {
            name: "gateway".to_owned(),
            response_id: 0x77A,
            address: None,
            dids: vec![],
            dtc_count: Err(ReadError::NoReply),
            dtcs: Ok(vec![record(0x00_16A0, 0x01), record(0x02_9900, 0x08)]),
            dtc_details: details,
            answered: true,
        }
    }

    fn reading(code: u32, snapshots: Result<RecordData, ReadError>) -> DtcReading {
        DtcReading {
            dtc: UdsDtc::new(code),
            detail: DtcDetail {
                snapshots,
                extended_data: Some(Ok(RecordData {
                    status: DtcStatus(0x01),
                    records: vec![],
                })),
                out_of_step: false,
            },
        }
    }

    fn refused() -> ReadError {
        ReadError::Reply(ReplyError::Negative(NegativeResponse {
            sid: 0x19,
            nrc: Nrc::IncorrectMessageLength,
        }))
    }

    // A profile whose gateway names one of the two DTCs.
    fn named_profile() -> Profile {
        let toml = "name = \"test car\"\nbitrate = 500000\n\
                    [[module]]\nname = \"gateway\"\nrequest_id = 0x710\nresponse_id = 0x77A\n\
                    protocol = \"uds\"\n\
                    [[module.dtc]]\ncode = \"0016A0\"\ntext = \"Test \\\"fault\\\"\"\n";
        Profile::from_toml(toml).unwrap()
    }

    #[test]
    fn a_dtc_the_profile_names_prints_its_name_in_quotes() {
        let profile = named_profile();
        let lines = dtc_lines(&listing(None), None, Some(&profile));
        assert_eq!(
            lines,
            [
                r#"77A gateway DTC 0016A0 "Test \"fault\"" failed (status 01)"#,
                "77A gateway DTC 029900 confirmed (status 08)",
            ]
        );
        // Without a profile the lines are as they were.
        assert_eq!(
            dtc_lines(&listing(None), None, None),
            [
                "77A gateway DTC 0016A0 failed (status 01)",
                "77A gateway DTC 029900 confirmed (status 08)",
            ]
        );
    }

    #[test]
    fn dtc_detail_goes_under_its_dtc_with_the_name_and_the_code_dtc_takes() {
        let profile = named_profile();
        let details = vec![
            reading(0x00_16A0, Err(refused())),
            reading(
                0x02_9900,
                Ok(RecordData {
                    status: DtcStatus(0x08),
                    records: vec![0x01, 0x01, 0x12],
                }),
            ),
        ];
        // As `7F 19 13`, then `59 06 00 16 A0 01`, came back in #124.
        let lines = dtc_lines(
            &listing(Some(details)),
            Some(obdcracker_core::uds::DtcFormat::SaeJ2012Da00),
            Some(&profile),
        );
        assert_eq!(
            lines,
            [
                r#"77A gateway DTC P0016-A0 "Test \"fault\"" failed (status 01)"#,
                r#"77A gateway DTC 0016A0 "Test \"fault\"" snapshots (service 0x19 refused: incorrect message length or invalid format (0x13))"#,
                r#"77A gateway DTC 0016A0 "Test \"fault\"" extended data: none (status 01, failed)"#,
                "77A gateway DTC P0299-00 confirmed (status 08)",
                "77A gateway DTC 029900 snapshots: [01 01 12] (status 08, confirmed)",
                "77A gateway DTC 029900 extended data: none (status 01, failed)",
            ]
        );
    }

    #[test]
    fn extended_data_the_profile_lays_out_is_split_under_its_bytes() {
        let toml = "name = \"test car\"\nbitrate = 500000\n\
                    [[extended_data]]\nrecord = 0x01\nfields = [\
                    { name = \"count\", length = 1, decode = \"number\" }, \
                    { name = \"unknown\", length = 2, decode = \"hex\" }, \
                    { name = \"date\", length = 4, decode = \"vag_time\" }]\n";
        let profile = Profile::from_toml(toml).unwrap();
        let split = |records: &[u8]| {
            let mut found = reading(0x00_16A0, Err(refused())).detail;
            found.extended_data = Some(Ok(RecordData {
                status: DtcStatus(0x01),
                records: records.to_vec(),
            }));
            let lines = dtc_detail_lines("77A", "gateway", "0016A0", &found, Some(&profile));
            lines[2..].to_vec()
        };
        let whole = [0x01, 0x05, 0x00, 0x0A, 0x0D, 0x0A, 0x61, 0xC8];
        let first = "77A gateway DTC 0016A0 extended data 01: count 5, unknown [00 0A], \
                     date 2003-04-05 06:07:08";
        assert_eq!(split(&whole), [first]);
        assert_eq!(
            split(&[&whole[..], &[0x71, 0x01]].concat()),
            [
                first,
                "77A gateway DTC 0016A0 extended data not split: [71 01]"
            ]
        );
        // The line above has every byte already.
        assert_eq!(split(&[0x71, 0x01]), Vec::<String>::new());
        assert_eq!(split(&[]), Vec::<String>::new());
    }

    #[test]
    fn a_stopped_detail_says_how_many_dtcs_were_not_read_and_why() {
        let mut stopped = reading(0x00_16A0, Err(ReadError::NoReply));
        stopped.detail.extended_data = None;
        stopped.detail.out_of_step = true;
        let lines = dtc_lines(&listing(Some(vec![stopped])), None, None);
        assert_eq!(
            lines,
            [
                "77A gateway DTC 0016A0 failed (status 01)",
                "77A gateway DTC 0016A0 snapshots (no reply)",
                "77A gateway DTC 0016A0 extended data not read: the snapshot read went unanswered",
                "77A gateway DTC 029900 confirmed (status 08)",
                "77A gateway DTC detail not read for 1 more: a read went unanswered",
            ]
        );
        let busy = reading(
            0x00_16A0,
            Err(ReadError::Reply(ReplyError::Negative(NegativeResponse {
                sid: 0x19,
                nrc: Nrc::BusyRepeatRequest,
            }))),
        );
        let mut busy = busy;
        busy.detail.extended_data = None;
        let lines = dtc_lines(&listing(Some(vec![busy])), None, None);
        assert_eq!(
            lines.last().unwrap(),
            "77A gateway DTC detail not read for 1 more: the module said it was busy"
        );
        assert!(lines.iter().any(|l| {
            l.ends_with("extended data not read: the snapshot read found the module busy")
        }));
    }

    fn compared(address: u8, request_id: Option<u16>, status: ListedAs) -> Compared {
        Compared {
            installed: Installed {
                slot: 0,
                address,
                request_id,
            },
            status,
        }
    }

    #[test]
    fn the_gateway_list_summary_counts_each_status_and_names_the_few_that_are_not_found() {
        let compared = [
            compared(0x01, None, ListedAs::Found),
            compared(0x13, Some(0x757), ListedAs::Silent),
            compared(0x1B, None, ListedAs::Silent),
            compared(0x05, None, ListedAs::NotTried),
            compared(0x22, Some(0x71D), ListedAs::NotInProfile),
        ];
        assert_eq!(
            gateway_list_lines(&compared),
            [
                "gateway lists 5 installed modules: 1 found, 2 silent (13, 1B), \
                 1 not tried (05), 1 not in profile (22 at 0x71D)",
                "  13 silent (request 0x757)",
                "  1B silent",
                "  05 not tried",
                "  22 not in profile (request 0x71D)",
            ]
        );
    }

    #[test]
    fn the_gateway_list_summary_handles_one_module_none_missing_and_many_missing() {
        assert_eq!(
            gateway_list_lines(&[compared(0x01, None, ListedAs::Found)]),
            ["gateway lists 1 installed module: 1 found"]
        );
        let many: Vec<_> = (1..=9)
            .map(|a| compared(a, None, ListedAs::Silent))
            .collect();
        let lines = gateway_list_lines(&many);
        assert_eq!(lines[0], "gateway lists 9 installed modules: 9 silent");
        assert_eq!(lines.len(), 10);
    }

    fn a7_with_tp20() -> SimBus {
        let mut bus = SimBus::builtin("a7").unwrap();
        bus.add_tp20(
            0x52,
            Channel {
                send_id: 0x740,
                receive_id: 0x300,
            },
        )
        .unwrap();
        bus.add_tp20_answer(0x52, &[0x1A, 0x9B], b"\x5A\x9B4G0907401")
            .unwrap();
        // Session 9: it refuses `1A 9B` until the tester has sent `10 89`.
        bus.add_tp20_answer(0x52, &[0x10, 0x89], &[0x50, 0x89])
            .unwrap();
        bus.require_tp20_session(0x52).unwrap();
        bus
    }

    // A module at 0x5F that answers `1A 9B` with `record` and `10 89` with `session`, if any.
    fn tp20_module(session: Option<&[u8]>, record: &[u8]) -> SimBus {
        let mut bus = SimBus::builtin("a7").unwrap();
        bus.add_tp20(
            0x5F,
            Channel {
                send_id: 0x740,
                receive_id: 0x300,
            },
        )
        .unwrap();
        bus.add_tp20_answer(0x5F, &[0x1A, 0x9B], record).unwrap();
        if let Some(session) = session {
            bus.add_tp20_answer(0x5F, &[0x10, 0x89], session).unwrap();
        }
        bus
    }

    // The requests the tester sent on the channel, in order: `10 89`, `1A 9B` and the `22` reads
    // as their bytes.
    fn requests(sent: &[Approved]) -> Vec<Vec<u8>> {
        sent.iter()
            .filter(|request| request.target() == Target::Tp20Channel(0x740))
            .filter_map(|request| request.payload().get(3..).map(<[u8]>::to_vec))
            .filter(|bytes| matches!(bytes.first(), Some(0x10 | 0x1A | 0x22)))
            .collect()
    }

    fn scan(bus: &mut impl Transport, discover: bool) -> ExitCode {
        let cli = Cli::try_parse_from(["obdcracker", "--sim", "a7", "scan"]).unwrap();
        let passes = Discovery {
            discover,
            wide: false,
            discover_29bit: false,
            discover_extended: false,
            discover_tp20: true,
        };
        run_scan(
            &cli,
            bus,
            Timing::default(),
            passes,
            &[],
            ScanReads::default(),
        )
    }

    // On the module's channel: how many frames had this payload.
    fn on_channel(sent: &[Approved], payload: &[u8]) -> usize {
        sent.iter()
            .filter(|request| {
                request.target() == Target::Tp20Channel(0x740) && request.payload() == payload
            })
            .count()
    }

    fn disconnects(sent: &[Approved]) -> usize {
        on_channel(sent, &[0xA8])
    }

    #[test]
    fn a_tp20_identification_is_shown_as_bytes_and_text_and_a_refusal_as_one() {
        let policy = obdcracker_safety::Policy::read_only();
        let mut bus = a7_with_tp20();
        assert_eq!(
            tp20_identification(&mut bus, &policy, 0x52, Timing::default())
                .unwrap()
                .shown,
            "[5A 9B 34 47 30 39 30 37 34 30 31] \"4G0907401\" (session 89)"
        );
        // The session comes first, and nothing else is sent before the read.
        assert_eq!(requests(bus.sent()), [vec![0x10, 0x89], vec![0x1A, 0x9B]],);
        // A module with no identification refuses the read, in the session it entered.
        let mut bus = tp20_module(Some(&[0x50, 0x89]), &[0x7F, 0x1A, 0x12]);
        let shown = tp20_identification(&mut bus, &policy, 0x5F, Timing::default())
            .unwrap()
            .shown;
        assert!(
            shown.starts_with("refused (") && shown.ends_with(") (session 89)"),
            "{shown}"
        );
    }

    #[test]
    fn a_module_that_refuses_the_session_is_still_read_in_the_default_one() {
        let policy = obdcracker_safety::Policy::read_only();
        let record = b"\x5A\x9B4G0907401";
        // No answer for `10 89` is `7F 10 11`, and a refusal of its own is one too.
        for session in [None, Some(&[0x7F, 0x10, 0x12][..])] {
            let mut bus = tp20_module(session, record);
            let shown = tp20_identification(&mut bus, &policy, 0x5F, Timing::default())
                .unwrap()
                .shown;
            assert!(
                shown.starts_with("[5A 9B 34 47 30 39 30 37 34 30 31] \"4G0907401\" (default session: 10 89 refused ("),
                "{shown}"
            );
            assert_eq!(requests(bus.sent()), [vec![0x10, 0x89], vec![0x1A, 0x9B]]);
        }
        // And one that refuses both says both.
        let mut bus = tp20_module(None, &[0x7F, 0x1A, 0x11]);
        let shown = tp20_identification(&mut bus, &policy, 0x5F, Timing::default())
            .unwrap()
            .shown;
        assert!(
            shown.starts_with("refused (") && shown.contains("(default session: 10 89 refused ("),
            "{shown}"
        );
    }

    // The adapter loses the tester's `10 89` (data frame 10 00 02 10 89), so nothing answers it.
    struct LosesSessionRequest(SimBus);

    impl Transport for LosesSessionRequest {
        fn send(&mut self, request: &Approved) -> Result<(), Error> {
            if request.payload() == [0x10, 0x00, 0x02, 0x10, 0x89] {
                return Ok(());
            }
            self.0.send(request)
        }

        fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
            self.0.recv(timeout)
        }
    }

    #[test]
    fn a_session_request_nothing_answers_is_followed_by_a_read_on_a_new_channel() {
        let policy = obdcracker_safety::Policy::read_only();
        let timing = Timing {
            p2: Duration::from_millis(20),
            ..Timing::default()
        };
        let mut bus = LosesSessionRequest(tp20_module(Some(&[0x50, 0x89]), b"\x5A\x9B4G0907401"));
        let shown = tp20_identification(&mut bus, &policy, 0x5F, timing)
            .unwrap()
            .shown;
        assert!(
            shown.starts_with("[5A 9B 34 47 30 39 30 37 34 30 31] \"4G0907401\" (default session: 10 89 not answered ("),
            "{shown}"
        );
        // Two channels were opened, and each closed.
        let sent = bus.0.sent();
        let setups = sent
            .iter()
            .filter(|request| matches!(request.target(), Target::Tp20Setup(0x5F)))
            .count();
        assert_eq!(setups, 2);
        assert_eq!(on_channel(sent, &[0xA8]), 2);
        assert_eq!(on_channel(sent, &[0x10, 0x00, 0x02, 0x1A, 0x9B]), 1);
    }

    #[test]
    fn a_session_answer_that_isnt_50_89_isnt_taken_as_entered() {
        let policy = obdcracker_safety::Policy::read_only();
        let record = b"\x5A\x9B4G0907401";
        // The wrong session echoed, and trailing bytes after the right one.
        for (answer, shown) in [
            (&[0x50, 0x81][..], "10 89 answered 50 81"),
            (&[0x50, 0x89, 0x00], "10 89 answered 50 89 00"),
            (&[0x50], "10 89 answered 50"),
        ] {
            let mut bus = tp20_module(Some(answer), record);
            let got = tp20_identification(&mut bus, &policy, 0x5F, Timing::default())
                .unwrap()
                .shown;
            assert_eq!(
                got,
                format!(
                    "[5A 9B 34 47 30 39 30 37 34 30 31] \"4G0907401\" (default session: {shown})"
                )
            );
        }
    }

    #[test]
    fn a_tp20_record_without_the_9b_echo_isnt_shown_as_the_identification() {
        let policy = obdcracker_safety::Policy::read_only();
        for (record, shown) in [
            (
                &b"\x5A\x904G0907401"[..],
                "not read (option 90, not 9B) [5A 90 34 47 30 39 30 37 34 30 31]",
            ),
            (&b"\x5A"[..], "not read (no option) [5A]"),
        ] {
            let mut bus = tp20_module(Some(&[0x50, 0x89]), record);
            assert_eq!(
                tp20_identification(&mut bus, &policy, 0x5F, Timing::default())
                    .unwrap()
                    .shown,
                format!("{shown} (session 89)")
            );
        }
    }

    // A module at 0x5F that enters VAG's session, refuses `1A 9B` as not supported, and answers
    // the common-ID reads with these.
    fn refuses_1a(part: &[u8], odx: &[u8]) -> SimBus {
        let mut bus = tp20_module(Some(&[0x50, 0x89]), &[0x7F, 0x1A, 0x11]);
        bus.add_tp20_answer(0x5F, &[0x22, 0xF1, 0x87], part)
            .unwrap();
        bus.add_tp20_answer(0x5F, &[0x22, 0xF1, 0x9E], odx).unwrap();
        bus
    }

    #[test]
    fn a_module_that_refuses_1a_as_not_supported_is_read_by_common_id() {
        let policy = obdcracker_safety::Policy::read_only();
        let mut bus = refuses_1a(b"\x62\xF1\x874G8959802B", b"\x62\xF1\x9E8P0959802   ");
        let read = tp20_identification(&mut bus, &policy, 0x5F, Timing::default()).unwrap();
        assert!(
            read.shown.starts_with("refused (") && read.shown.ends_with(") (session 89)"),
            "{}",
            read.shown
        );
        // The padding a module adds isn't part of the text.
        assert_eq!(read.common_ids, ["F187 4G8959802B", "F19E 8P0959802"]);
        // On the one channel, after the session and the refused read, one ID per request.
        let sent = bus.sent();
        assert_eq!(
            requests(sent),
            [
                vec![0x10, 0x89],
                vec![0x1A, 0x9B],
                vec![0x22, 0xF1, 0x87],
                vec![0x22, 0xF1, 0x9E],
            ]
        );
        let setups = sent
            .iter()
            .filter(|request| matches!(request.target(), Target::Tp20Setup(0x5F)))
            .count();
        assert_eq!((setups, disconnects(sent)), (1, 1));
    }

    #[test]
    fn a_module_that_refuses_the_session_and_1a_is_still_read_by_common_id() {
        let policy = obdcracker_safety::Policy::read_only();
        let mut bus = tp20_module(None, &[0x7F, 0x1A, 0x11]);
        bus.add_tp20_answer(0x5F, &[0x22, 0xF1, 0x87], b"\x62\xF1\x874G8959802B")
            .unwrap();
        bus.add_tp20_answer(0x5F, &[0x22, 0xF1, 0x9E], b"\x62\xF1\x9E8P0959802")
            .unwrap();
        let read = tp20_identification(&mut bus, &policy, 0x5F, Timing::default()).unwrap();
        assert!(
            read.shown.contains("(default session: 10 89 refused ("),
            "{}",
            read.shown
        );
        assert_eq!(read.common_ids, ["F187 4G8959802B", "F19E 8P0959802"]);
    }

    #[test]
    fn a_common_id_that_isnt_text_is_shown_as_bytes_and_an_empty_one_as_empty() {
        let policy = obdcracker_safety::Policy::read_only();
        let mut bus = refuses_1a(
            &[0x62, 0xF1, 0x87, 0xFF, 0x00, 0x01],
            &[0x62, 0xF1, 0x9E, 0x20],
        );
        let read = tp20_identification(&mut bus, &policy, 0x5F, Timing::default()).unwrap();
        assert_eq!(read.common_ids, ["F187 [FF 00 01]", "F19E (empty)"]);
        let mut bus = refuses_1a(&[0x62, 0xF1, 0x87], &[0x7F, 0x22, 0x31]);
        let read = tp20_identification(&mut bus, &policy, 0x5F, Timing::default()).unwrap();
        assert_eq!(read.common_ids[0], "F187 (empty)");
        assert!(
            read.common_ids[1].starts_with("F19E refused ("),
            "{:?}",
            read.common_ids
        );
    }

    #[test]
    fn a_module_with_no_answer_for_the_common_ids_refuses_them_and_is_still_closed() {
        let policy = obdcracker_safety::Policy::read_only();
        let mut bus = tp20_module(Some(&[0x50, 0x89]), &[0x7F, 0x1A, 0x11]);
        let read = tp20_identification(&mut bus, &policy, 0x5F, Timing::default()).unwrap();
        assert_eq!(read.common_ids.len(), 2);
        assert!(
            read.common_ids
                .iter()
                .all(|line| line.contains(" refused ("))
        );
        assert_eq!(disconnects(bus.sent()), 1);
    }

    #[test]
    fn only_not_supported_sends_the_common_id_reads() {
        let policy = obdcracker_safety::Policy::read_only();
        // Wrong format (0x12), conditions not correct (0x22), not in this session (0x7F), and an
        // answer: none of them is "this module has no 1A".
        for record in [
            &[0x7F, 0x1A, 0x12][..],
            &[0x7F, 0x1A, 0x22],
            &[0x7F, 0x1A, 0x7F],
            b"\x5A\x9B4G0907401",
        ] {
            let mut bus = tp20_module(Some(&[0x50, 0x89]), record);
            bus.add_tp20_answer(0x5F, &[0x22, 0xF1, 0x87], b"\x62\xF1\x87X")
                .unwrap();
            let read = tp20_identification(&mut bus, &policy, 0x5F, Timing::default()).unwrap();
            assert!(read.common_ids.is_empty(), "{record:02X?}");
            assert_eq!(
                requests(bus.sent()),
                [vec![0x10, 0x89], vec![0x1A, 0x9B]],
                "{record:02X?}"
            );
        }
    }

    #[test]
    fn a_common_id_answer_is_checked_exactly() {
        for (answer, shown) in [
            (&[0x62, 0xF1, 0x87, 0x41, 0x42][..], "F187 AB"),
            (&[0x62, 0xF1, 0x87, 0x34, 0x47, 0x30, 0x20], "F187 4G0"),
            // Text that starts like a marker is quoted, as scan's DID lines do.
            (
                &[0x62, 0xF1, 0x87, 0x22, 0x61, 0x22, 0x62],
                "F187 \"\\\"a\\\"b\"",
            ),
            (&[0x62, 0xF1, 0x87, 0x5B, 0x31], "F187 \"[1\""),
            (&[0x62, 0xF1, 0x87, 0x61, 0x22, 0x62], "F187 a\"b"),
            (&[0x62, 0xF1, 0x87], "F187 (empty)"),
            (&[0x62, 0xF1, 0x87, 0x00, 0x20], "F187 (empty)"),
            (&[0x62, 0xF1, 0x87, 0x41, 0x00, 0x42], "F187 [41 00 42]"),
            (&[0x62, 0xF1, 0x87, 0xC3, 0xA9], "F187 [C3 A9]"),
            (
                &[0x62, 0xF1, 0x88, 0x41],
                "F187 not read (not an answer for F187) [62 F1 88 41]",
            ),
            (
                &[0x62, 0xF1],
                "F187 not read (not an answer for F187) [62 F1]",
            ),
            (&[0x62], "F187 not read (not an answer for F187) [62]"),
            (
                &[0x5A, 0x9B, 0x41],
                "F187 not read (reply is for another service (0x5A)) [5A 9B 41]",
            ),
            (
                &[0x7F, 0x1A, 0x31],
                "F187 not read (reply is for another service (0x7F)) [7F 1A 31]",
            ),
            (&[], "F187 not read (reply is too short) []"),
        ] {
            assert_eq!(show_common_id(0xF187, answer), shown, "{answer:02X?}");
        }
        assert!(show_common_id(0xF187, &[0x7F, 0x22, 0x31]).starts_with("F187 refused ("));
    }

    // The adapter fails on the second common-ID read (data frame 10 00 03 22 F1 9E).
    struct FailsOnTheSecondId(SimBus);

    impl Transport for FailsOnTheSecondId {
        fn send(&mut self, request: &Approved) -> Result<(), Error> {
            if request.target() == Target::Tp20Channel(0x740)
                && request.payload().ends_with(&[0x22, 0xF1, 0x9E])
            {
                return Err(Error::Adapter("the link went away".into()));
            }
            self.0.send(request)
        }

        fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
            self.0.recv(timeout)
        }
    }

    #[test]
    fn an_adapter_failure_between_the_common_id_reads_is_the_error() {
        let policy = obdcracker_safety::Policy::read_only();
        let mut bus = FailsOnTheSecondId(refuses_1a(
            b"\x62\xF1\x874G8959802B",
            b"\x62\xF1\x9E8P0959802",
        ));
        let failed = tp20_identification(&mut bus, &policy, 0x5F, Timing::default());
        assert!(
            matches!(
                failed,
                Err(obdcracker_transport::tp20::ChannelError::Transport(_))
            ),
            "{:?}",
            failed.map(|read| read.common_ids)
        );
    }

    // The adapter loses the first common-ID read (data frame 10 00 03 22 F1 87), so nothing
    // answers it and the channel is lost between the reads.
    struct LosesTheFirstId(SimBus);

    impl Transport for LosesTheFirstId {
        fn send(&mut self, request: &Approved) -> Result<(), Error> {
            if request.target() == Target::Tp20Channel(0x740)
                && request.payload().ends_with(&[0x22, 0xF1, 0x87])
            {
                return Ok(());
            }
            self.0.send(request)
        }

        fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
            self.0.recv(timeout)
        }
    }

    #[test]
    fn a_channel_lost_during_the_first_common_id_read_is_reported_for_both() {
        let policy = obdcracker_safety::Policy::read_only();
        let timing = Timing {
            p2: Duration::from_millis(20),
            ..Timing::default()
        };
        let mut bus = LosesTheFirstId(refuses_1a(
            b"\x62\xF1\x874G8959802B",
            b"\x62\xF1\x9E8P0959802",
        ));
        let read = tp20_identification(&mut bus, &policy, 0x5F, timing).unwrap();
        assert!(
            read.common_ids[0].starts_with("F187 not read ("),
            "{:?}",
            read.common_ids
        );
        assert!(
            read.common_ids[1].starts_with("F19E not read ("),
            "{:?}",
            read.common_ids
        );
        // The second read sent nothing, and the channel was closed once.
        assert_eq!(
            on_channel(bus.0.sent(), &[0x10, 0x00, 0x03, 0x22, 0xF1, 0x9E]),
            0
        );
        assert_eq!(disconnects(bus.0.sent()), 1);
    }

    // Discovery works, then the adapter fails on the first frame on a channel.
    struct FailsOnChannels(SimBus);

    impl Transport for FailsOnChannels {
        fn send(&mut self, request: &Approved) -> Result<(), Error> {
            if request.target() == Target::Tp20Channel(0x740) && request.payload() != [0xA8] {
                return Err(Error::Adapter("the link went away".into()));
            }
            self.0.send(request)
        }

        fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
            self.0.recv(timeout)
        }
    }

    #[test]
    fn an_adapter_failure_while_reading_identifications_fails_the_scan() {
        let mut bus = FailsOnChannels(a7_with_tp20());
        assert_eq!(scan(&mut bus, false), ExitCode::FAILURE);
    }

    #[test]
    fn discovery_doesnt_keep_tp20_disconnects_off_channels_in_its_range() {
        // 0x740 is in the A7's discovery range, but no module answered there.
        let mut bus = a7_with_tp20();
        assert_eq!(scan(&mut bus, true), ExitCode::SUCCESS);
        // The probe's, and the identification read's.
        assert_eq!(disconnects(bus.sent()), 2);
    }

    // The ISO-TP modules are asleep; only TP2.0 answers.
    struct Tp20Only(SimBus);

    impl Transport for Tp20Only {
        fn send(&mut self, request: &Approved) -> Result<(), Error> {
            self.0.send(request)
        }

        fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
            loop {
                let reply = self.0.recv(timeout)?;
                if (0x200..=0x300).contains(&reply.source) {
                    return Ok(reply);
                }
            }
        }
    }

    #[test]
    fn tp20_discovery_runs_after_a_silent_iso_tp_scan() {
        let mut bus = Tp20Only(a7_with_tp20());
        assert_eq!(scan(&mut bus, false), ExitCode::SUCCESS);
        assert_eq!(disconnects(bus.0.sent()), 2);
        // Each channel a module gives is read for its identification.
        assert_eq!(on_channel(bus.0.sent(), &[0x10, 0x00, 0x02, 0x10, 0x89]), 1);
        assert_eq!(on_channel(bus.0.sent(), &[0x11, 0x00, 0x02, 0x1A, 0x9B]), 1);
        // With nothing on TP2.0 either, nothing answered.
        let mut bus = Tp20Only(SimBus::builtin("a7").unwrap());
        assert_eq!(scan(&mut bus, false), ExitCode::FAILURE);
    }

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|&w| w.to_owned()).collect()
    }

    #[test]
    fn the_resume_command_is_the_one_that_ran_from_where_it_stopped() {
        let ran = args(&[
            "/usr/local/bin/obdcracker",
            "--serial",
            "/dev/ttyUSB0",
            "--profile",
            "a7",
            "--audit-log",
            "car4-hud.jsonl",
            "sweep",
            "--module",
            "head-up display",
            "--range",
            "0000-0FFF",
            "--extended",
        ]);
        assert_eq!(
            resume_command(ran, 0x0123, 0x0FFF, false).unwrap(),
            "obdcracker --serial /dev/ttyUSB0 --profile a7 --audit-log car4-hud.jsonl sweep \
             --module \"head-up display\" --range 0123-0FFF --extended"
        );
        let ran = args(&[
            "obdcracker",
            "--sim",
            "a7",
            "sweep",
            "--range=0-ff",
            "--module",
            "x",
        ]);
        assert_eq!(
            resume_command(ran, 0x0080, 0x00FF, false).unwrap(),
            "obdcracker --sim a7 sweep --range=0080-00FF --module x"
        );
        // A word a shell would expand is quoted so it isn't.
        let ran = args(&["obdcracker", "--tcp", "a$b", "sweep", "--range", "0-1"]);
        assert_eq!(
            resume_command(ran.clone(), 1, 1, false).unwrap(),
            "obdcracker --tcp 'a$b' sweep --range 0001-0001"
        );
        // Windows shells expand `$` (PowerShell), `%` and, with delayed expansion, `!` (cmd)
        // even in double quotes.
        assert_eq!(resume_command(ran, 1, 1, true), None);
        // PowerShell also reads typographic quotes as quotes, so only known-plain words are
        // written, whatever else a shell might treat specially.
        for word in [
            "%run%.jsonl",
            r"C:\logs\!CAR!\audit.jsonl",
            "car\u{201C} 4.jsonl",
            "car\u{2019}s log.jsonl",
            "a^b c",
            "(car).jsonl",
            // PowerShell reads a leading `@` as splatting or an array.
            "@args",
            "caf\u{E9}.jsonl",
        ] {
            let ran = args(&["obdcracker", "--audit-log", word, "sweep", "--range", "0-1"]);
            assert_eq!(resume_command(ran, 1, 1, true), None, "{word}");
        }
        // cmd.exe groups only with double quotes, and a backslash is part of a path there.
        let ran = args(&[
            r"C:\tools\obdcracker.exe",
            "--serial",
            r"\\.\COM10",
            "--audit-log",
            r"C:\car 4\hud.jsonl",
            "sweep",
            "--module",
            "head-up display",
            "--range",
            "0000-0FFF",
        ]);
        assert_eq!(
            resume_command(ran, 0x0123, 0x0FFF, true).unwrap(),
            r#"obdcracker --serial \\.\COM10 --audit-log "C:\car 4\hud.jsonl" sweep --module "head-up display" --range 0123-0FFF"#
        );
    }

    #[test]
    fn dtc_note_reads_as_one_sentence() {
        assert_eq!(
            dtc_out_of_step_note("gateway"),
            "note: a read went unanswered, so a late answer may still arrive; connect again \
             before reading from gateway again"
        );
    }

    #[test]
    fn sweep_note_says_a_request_went_without_a_definite_answer() {
        assert_eq!(
            sweep_out_of_step_note("gateway"),
            "note: a request went without a definite answer, so a late answer may still arrive; \
             connect again before reading from gateway again"
        );
    }

    fn parse(words: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(words)
    }

    // What `update` was given: the version, `--main` and `--allow-downgrade`.
    fn update_args(words: &[&str]) -> Result<(Option<String>, bool, bool), clap::Error> {
        let cli = parse(&[&["obdcracker", "update"], words].concat())?;
        let crate::Command::Update {
            version,
            main,
            allow_downgrade,
        } = cli.command
        else {
            panic!("not update");
        };
        Ok((version.map(|v| v.to_string()), main, allow_downgrade))
    }

    #[test]
    fn update_takes_no_arguments_a_version_or_main() {
        assert_eq!(update_args(&[]).unwrap(), (None, false, false));
        assert_eq!(
            update_args(&["0.2.0"]).unwrap(),
            (Some("0.2.0".into()), false, false)
        );
        assert_eq!(
            update_args(&["v0.2.0"]).unwrap(),
            (Some("0.2.0".into()), false, false)
        );
        assert_eq!(update_args(&["--main"]).unwrap(), (None, true, false));
        assert_eq!(
            update_args(&["0.0.9", "--allow-downgrade"]).unwrap(),
            (Some("0.0.9".into()), false, true)
        );
        assert_eq!(
            update_args(&["--main", "--allow-downgrade"]).unwrap(),
            (None, true, true)
        );
    }

    #[test]
    fn update_refuses_a_version_with_main_and_a_version_that_isnt_one() {
        let err = update_args(&["0.2.0", "--main"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(err.to_string().contains("cannot be used with"), "{err}");
        for bad in ["latest", "0.2", "V0.2.0", "0.2.0-rc1", "01.2.3", "main", ""] {
            let err = update_args(&[bad]).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{bad}");
        }
        assert_eq!(update_args(&["0.2.0", "0.3.0"]).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn update_ignores_no_flag_that_picks_an_adapter() {
        for words in [
            &["--serial", "COM3"][..],
            &["--tcp", "127.0.0.1:35000"],
            &["--gsusb"],
            &["--socketcan", "can0"],
            &["--sim", "a7"],
            &["--profile", "a7"],
            &["--baud", "9600"],
            &["--gsusb", "--listen-only"],
            &["--gsusb", "--bitrate", "500000"],
            &["--force-low-voltage"],
        ] {
            let cli = parse(&[&["obdcracker"], words, &["update"]].concat()).unwrap();
            let flag = crate::flag_adapter_free_ignores(&cli, false);
            assert_eq!(flag, Some(words[0]), "{words:?}");
        }
        let cli = parse(&["obdcracker", "update"]).unwrap();
        assert_eq!(crate::flag_adapter_free_ignores(&cli, false), None);
        assert_eq!(
            crate::flag_adapter_free_ignores(&cli, true),
            Some("--audit-log")
        );
        // --dry-run is the one global flag it uses
        let cli = parse(&["obdcracker", "--dry-run", "update"]).unwrap();
        assert_eq!(crate::flag_adapter_free_ignores(&cli, false), None);
        assert!(cli.dry_run);
    }

    #[test]
    fn the_simulated_battery_takes_volts_and_a_drop_takes_requests_and_volts() {
        assert_eq!(crate::parse_volts("11.5"), Ok(11_500));
        assert_eq!(crate::parse_volts("11.799V"), Ok(11_799));
        for bad in ["", "abc", "-1", "100", "11.5.1", "11,5"] {
            assert!(crate::parse_volts(bad).is_err(), "{bad}");
        }
        assert_eq!(crate::parse_volt_drop("60:11.5"), Ok((60, 11_500)));
        assert_eq!(crate::parse_volt_drop("0:0"), Ok((0, 0)));
        for bad in [
            "60",
            "60:",
            ":11.5",
            "x:11.5",
            "-1:11.5",
            "60:x",
            "60:11.5:1",
        ] {
            assert!(crate::parse_volt_drop(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_simulated_battery_flags_need_sim_and_exclude_the_other_adapters() {
        let sim = parse(&["obdcracker", "--sim", "a7", "--sim-voltage", "11.5", "vin"]).unwrap();
        assert_eq!(sim.sim_voltage, Some(11_500));
        let sim = parse(&[
            "obdcracker",
            "--sim",
            "a7",
            "--sim-voltage-drop",
            "60:11.5",
            "vin",
        ])
        .unwrap();
        assert_eq!(sim.sim_voltage_drop, Some((60, 11_500)));
        for flag in [
            &["--sim-voltage", "11.5"][..],
            &["--sim-voltage-drop", "60:11.5"],
        ] {
            for adapter in [
                &[][..],
                &["--tcp", "127.0.0.1:1"],
                &["--serial", "COM3"],
                &["--dry-run"],
                &["--gsusb"],
                &["--socketcan", "can0"],
            ] {
                let words = [&["obdcracker"][..], adapter, flag, &["vin"]].concat();
                assert!(parse(&words).is_err(), "{words:?}");
            }
        }
    }

    #[test]
    fn only_a_sweep_of_over_256_dids_and_a_wide_discovery_are_long() {
        let long = |words: &[&str]| crate::long_command(&parse(words).unwrap()).is_some();
        let sweep = |range: &str| {
            long(&[
                "obdcracker",
                "--sim",
                "a7",
                "sweep",
                "--module",
                "engine",
                "--range",
                range,
            ])
        };
        assert!(!sweep("0600-0600"));
        assert!(!sweep("0600-06FF"), "exactly 256 DIDs");
        assert!(sweep("0600-0700"), "257 DIDs");
        assert!(sweep("0000-FFFF"));
        assert!(long(&["obdcracker", "scan", "--discover", "--wide"]));
        for words in [
            &["scan"][..],
            &["scan", "--discover"],
            &["scan", "--discover", "--patient-ids", "71D"],
            &["scan", "--discover-29bit"],
            &["vin"],
            &["fingerprint"],
        ] {
            let words = [&["obdcracker"][..], words].concat();
            assert!(!long(&words), "{words:?}");
        }
    }

    #[test]
    fn version_shows_the_build_commit() {
        let build = Build {
            version: "1.2.3",
            commit: "unknown",
        };
        assert_eq!(build.to_string(), "1.2.3 (commit unknown)");
        let err = command()
            .try_get_matches_from(["obdcracker", "--version"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(err.to_string(), format!("obdcracker {BUILD}\n"));
    }

    #[test]
    fn gsusb_takes_a_serial_only_with_an_equals_sign() {
        let cli = parse(&["obdcracker", "--gsusb", "vin"]).unwrap();
        assert_eq!(cli.gsusb.as_deref(), Some(""));
        let cli = parse(&["obdcracker", "--gsusb=ABC123", "vin"]).unwrap();
        assert_eq!(cli.gsusb.as_deref(), Some("ABC123"));
        // Without the `=`, `ABC123` would be taken for the command.
        assert!(parse(&["obdcracker", "--gsusb", "ABC123", "vin"]).is_err());
        assert_eq!(parse(&["obdcracker", "vin"]).unwrap().gsusb, None);
    }

    #[test]
    fn the_gsusb_options_need_gsusb_and_exclude_the_other_adapters() {
        for words in [
            &["obdcracker", "--listen-only", "vin"][..],
            &["obdcracker", "--bitrate", "500000", "vin"],
            &["obdcracker", "--tcp", "x:1", "--listen-only", "vin"],
            &["obdcracker", "--sim", "a7", "--bitrate", "500000", "vin"],
            &["obdcracker", "--gsusb", "--tcp", "x:1", "vin"],
            &["obdcracker", "--gsusb", "--serial", "/dev/null", "vin"],
            &["obdcracker", "--gsusb", "--sim", "a7", "vin"],
            &["obdcracker", "--gsusb", "--dry-run", "vin"],
            &["obdcracker", "--gsusb", "--baud", "38400", "vin"],
            &["obdcracker", "--gsusb", "--bitrate", "125000", "vin"],
            &["obdcracker", "--gsusb", "--bitrate", "500001", "vin"],
            &["obdcracker", "--gsusb", "--bitrate", "", "vin"],
        ] {
            assert!(parse(words).is_err(), "{words:?}");
        }
        let cli = parse(&[
            "obdcracker",
            "--gsusb",
            "--listen-only",
            "--bitrate",
            "250000",
            "vin",
        ])
        .unwrap();
        assert!(cli.listen_only);
        assert_eq!(cli.bitrate, Some(250_000));
    }

    #[test]
    fn socketcan_takes_an_interface_and_excludes_the_other_adapters() {
        let cli = parse(&["obdcracker", "--socketcan", "can0", "vin"]).unwrap();
        assert_eq!(cli.socketcan.as_deref(), Some("can0"));
        assert_eq!(parse(&["obdcracker", "vin"]).unwrap().socketcan, None);
        for words in [
            &["obdcracker", "--socketcan", "can0", "--gsusb", "vin"][..],
            &["obdcracker", "--socketcan", "can0", "--gsusb=ABC", "vin"],
            &["obdcracker", "--socketcan", "can0", "--tcp", "x:1", "vin"],
            &[
                "obdcracker",
                "--socketcan",
                "can0",
                "--serial",
                "/dev/null",
                "vin",
            ],
            &["obdcracker", "--socketcan", "can0", "--sim", "a7", "vin"],
            &["obdcracker", "--socketcan", "can0", "--dry-run", "vin"],
            &[
                "obdcracker",
                "--socketcan",
                "can0",
                "--baud",
                "38400",
                "vin",
            ],
            &[
                "obdcracker",
                "--socketcan",
                "can0",
                "--bitrate",
                "125000",
                "vin",
            ],
            &["obdcracker", "--socketcan", "can0", "--bitrate", "", "vin"],
            &[
                "obdcracker",
                "--socketcan",
                "can0",
                "--tcp",
                "x:1",
                "--listen-only",
                "vin",
            ],
            &[
                "obdcracker",
                "--socketcan",
                "can0",
                "--sim",
                "a7",
                "--bitrate",
                "500000",
                "vin",
            ],
        ] {
            assert!(parse(words).is_err(), "{words:?}");
        }
        let cli = parse(&[
            "obdcracker",
            "--socketcan",
            "can0",
            "--listen-only",
            "--bitrate",
            "250000",
            "vin",
        ])
        .unwrap();
        assert!(cli.listen_only);
        assert_eq!(cli.bitrate, Some(250_000));
    }

    #[test]
    fn socketcan_with_no_interface_fails_on_the_missing_value() {
        let err = parse(&["obdcracker", "--socketcan"]).unwrap_err();
        assert!(
            err.to_string()
                .contains("a value is required for '--socketcan <IFACE>'"),
            "{err}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unconfirmed_socketcan_bitrate_says_what_a_wrong_one_does_in_each_mode() {
        let active = socketcan_unconfirmed_warning("vcan0", 500_000, false, Some(false));
        assert!(active.contains("vcan0 reports no bitrate"), "{active}");
        assert!(active.contains("500000 bit/s is unconfirmed"), "{active}");
        assert!(active.contains("sending disturbs it"), "{active}");

        // Listen-only with a controller that is listen-only too sends nothing: frames are only missed.
        let passive = socketcan_unconfirmed_warning("vcan0", 500_000, true, Some(true));
        assert!(passive.contains("500000 bit/s is unconfirmed"), "{passive}");
        assert!(passive.contains("missed or misread"), "{passive}");
        assert!(!passive.contains("sending"), "{passive}");
        assert!(!passive.contains("disturb"), "{passive}");
        assert!(!passive.contains("error frames"), "{passive}");

        // Listen-only only at the application level: the controller can still send error frames.
        let shared = socketcan_unconfirmed_warning("vcan0", 500_000, true, Some(false));
        assert!(shared.contains("500000 bit/s is unconfirmed"), "{shared}");
        assert!(shared.contains("error frames"), "{shared}");
        assert!(shared.contains("disturb the bus"), "{shared}");
        assert!(shared.contains("isn't in listen-only mode"), "{shared}");
        assert!(!shared.contains("doesn't say"), "{shared}");
        assert!(!shared.contains("missed or misread"), "{shared}");

        // A controller that doesn't report its mode may be the same as the one above, so the
        // warning doesn't state it as a fact.
        let unreported = socketcan_unconfirmed_warning("vcan0", 500_000, true, None);
        assert!(
            unreported.contains("500000 bit/s is unconfirmed"),
            "{unreported}"
        );
        assert!(unreported.contains("error frames"), "{unreported}");
        assert!(unreported.contains("disturb the bus"), "{unreported}");
        assert!(
            unreported.contains("isn't in listen-only mode (or doesn't say)"),
            "{unreported}"
        );
        assert!(!unreported.contains("missed or misread"), "{unreported}");
    }

    #[test]
    fn the_socketcan_bitrate_is_the_flag_or_the_profile_or_none() {
        let bitrate = |words: &[&str]| configured_bitrate(&parse(words).unwrap());
        assert_eq!(
            bitrate(&[
                "obdcracker",
                "--socketcan",
                "can0",
                "--bitrate",
                "250000",
                "vin"
            ]),
            Ok(Some(250_000))
        );
        assert_eq!(
            bitrate(&[
                "obdcracker",
                "--socketcan",
                "can0",
                "--profile",
                "a7",
                "vin"
            ]),
            Ok(Some(500_000))
        );
        // No guess: the interface's own bitrate is what the session uses.
        assert_eq!(
            bitrate(&["obdcracker", "--socketcan", "can0", "vin"]),
            Ok(None)
        );
        let err = bitrate(&[
            "obdcracker",
            "--socketcan",
            "can0",
            "--profile",
            "a7",
            "--bitrate",
            "250000",
            "vin",
        ])
        .unwrap_err();
        assert!(err.contains("contradicts"), "{err}");
    }

    #[test]
    fn the_gsusb_bitrate_comes_from_the_flag_or_the_profile_or_is_a_guess() {
        let bitrate = |words: &[&str]| gsusb_bitrate(&parse(words).unwrap());
        assert_eq!(
            bitrate(&["obdcracker", "--gsusb", "--bitrate", "250000", "vin"]),
            Ok((250_000, BitrateSource::Configured))
        );
        assert_eq!(
            bitrate(&["obdcracker", "--gsusb", "--profile", "a7", "vin"]),
            Ok((500_000, BitrateSource::Configured))
        );
        assert_eq!(
            bitrate(&[
                "obdcracker",
                "--gsusb",
                "--profile",
                "a7",
                "--bitrate",
                "500000",
                "vin"
            ]),
            Ok((500_000, BitrateSource::Configured))
        );
        assert_eq!(
            bitrate(&["obdcracker", "--gsusb", "vin"]),
            Ok((500_000, BitrateSource::Assumed))
        );
        // A flag that contradicts the car's profile is refused, not obeyed.
        let err = bitrate(&[
            "obdcracker",
            "--gsusb",
            "--profile",
            "a7",
            "--bitrate",
            "250000",
            "vin",
        ])
        .unwrap_err();
        assert!(err.contains("contradicts"), "{err}");
    }
}
