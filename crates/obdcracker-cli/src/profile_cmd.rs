//! `obdcracker profile draft LOG` and `profile import-obdb FILE`: a vehicle profile drafted from an
//! audit log (`docs/usage.md#profile-draft`) or an `OBDb` signalset
//! (`docs/usage.md#profile-import-obdb`). Neither opens an adapter or writes an audit log.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use obdcracker_profile::draft::Draft;
use obdcracker_profile::obdb;
use obdcracker_transport::audit_log;
use obdcracker_transport::draft::{self, DraftError, Options};

use crate::{Cli, ProfileCommand};

// Far more than a scan writes; days of `live` polling can pass it.
const MAX_LOG: u64 = 256 << 20;
// Many times the signalsets OBDb publishes.
const MAX_SIGNALSET: u64 = 4 << 20;

pub(crate) fn run(cli: &Cli, audit_log_given: bool, command: &ProfileCommand) -> ExitCode {
    let (called, reads) = match command {
        ProfileCommand::Draft { .. } => ("profile draft", "a log"),
        ProfileCommand::ImportObdb { .. } => ("profile import-obdb", "a signalset"),
    };
    let ignored = crate::flag_adapter_free_ignores(cli, audit_log_given)
        .or_else(|| cli.dry_run.then_some("--dry-run"))
        .or_else(|| cli.json.then_some("--json"));
    if let Some(flag) = ignored {
        eprintln!("`{called}` only reads {reads}, so {flag} doesn't apply");
        return ExitCode::from(2);
    }
    let drafted = match command {
        ProfileCommand::Draft {
            log,
            name,
            bus_bitrate,
        } => {
            let mut options = Options::new(name);
            options.bitrate = *bus_bitrate;
            from_log(log, &options)
        }
        ProfileCommand::ImportObdb {
            file,
            year,
            bus_bitrate,
        } => from_signalset(file, *year, *bus_bitrate),
    };
    let written = drafted.and_then(|draft| {
        let text = draft.to_toml().map_err(|e| e.to_string())?;
        for note in &draft.notes {
            eprintln!("note: {note}");
        }
        std::io::stdout()
            .write_all(text.as_bytes())
            .map_err(|e| format!("can't write the profile: {e}"))?;
        Ok(draft.profile.modules.len())
    });
    match written {
        Ok(modules) => {
            eprintln!("modules in the draft: {modules}. Review it before using it");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

// The file's bytes, if there are no more than `max`.
fn read(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let failed = |why: String| format!("can't read {}: {why}", path.display());
    let mut bytes = Vec::new();
    // The read is capped, not the size the file system reports, which a device gives as 0.
    File::open(path)
        .and_then(|file| file.take(max + 1).read_to_end(&mut bytes))
        .map_err(|e| failed(e.to_string()))?;
    if bytes.len() as u64 > max {
        return Err(failed(format!("it's over {} MiB", max >> 20)));
    }
    Ok(bytes)
}

fn from_log(path: &Path, options: &Options) -> Result<Draft, String> {
    let bytes = read(path, MAX_LOG)?;
    let entries = audit_log::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    draft::from_log(&entries, options).map_err(|e| match e {
        DraftError::NoBitrate => format!("{e} (--bus-bitrate)"),
        _ => e.to_string(),
    })
}

fn from_signalset(path: &Path, year: u16, bitrate: u32) -> Result<Draft, String> {
    let bytes = read(path, MAX_SIGNALSET)?;
    let mut draft = obdb::from_obdb_signalset(&bytes, year, bitrate)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(name) = path.file_name() {
        // After the line that says what the draft is.
        let at = draft.header.len().min(1);
        draft
            .header
            .insert(at, format!("Source file: {}", name.to_string_lossy()));
    }
    Ok(draft)
}
