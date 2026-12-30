//! `obdcracker profile draft LOG`: a vehicle profile drafted from an audit log
//! (`docs/usage.md#profile-draft`). It opens no adapter and writes no audit log.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use obdcracker_profile::draft::Draft;
use obdcracker_transport::audit_log;
use obdcracker_transport::draft::{self, DraftError, Options};

use crate::Cli;

// Far more than a scan writes; days of `live` polling can pass it.
const MAX_LOG: u64 = 256 << 20;

pub(crate) fn draft(
    cli: &Cli,
    audit_log_given: bool,
    log: &Path,
    name: &str,
    bus_bitrate: Option<u32>,
) -> ExitCode {
    let ignored = crate::flag_adapter_free_ignores(cli, audit_log_given)
        .or_else(|| cli.dry_run.then_some("--dry-run"))
        .or_else(|| cli.json.then_some("--json"));
    if let Some(flag) = ignored {
        eprintln!("`profile draft` only reads a log, so {flag} doesn't apply");
        return ExitCode::from(2);
    }
    let mut options = Options::new(name);
    options.bitrate = bus_bitrate;
    let written = read(log, &options).and_then(|draft| {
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

fn read(path: &Path, options: &Options) -> Result<Draft, String> {
    let failed = |why: String| format!("can't read {}: {why}", path.display());
    let mut bytes = Vec::new();
    // The read is capped, not the size the file system reports, which a device gives as 0.
    File::open(path)
        .and_then(|file| file.take(MAX_LOG + 1).read_to_end(&mut bytes))
        .map_err(|e| failed(e.to_string()))?;
    if bytes.len() as u64 > MAX_LOG {
        return Err(failed("it's over 256 MiB".to_owned()));
    }
    let entries = audit_log::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    draft::from_log(&entries, options).map_err(|e| match e {
        DraftError::NoBitrate => format!("{e} (--bus-bitrate)"),
        _ => e.to_string(),
    })
}
