//! `read-local`: reads a `kwp2000` module's identification, local identifiers and DTCs
//! (`docs/usage.md#read-local`).

use std::process::ExitCode;

use obdcracker_profile::Protocol;
use obdcracker_safety::Policy;
use obdcracker_transport::fingerprint::{ReadError, UdsModule, id_label};
use obdcracker_transport::read_local::{
    self, Kwp2000Read, LocalRead, LocalReads, LocalStop, check_reads,
};
use obdcracker_transport::{Timing, Transport, hex};

use crate::{Cli, Command, dotted_text, is_printable, json, profile_module, vin_cmd};

pub(crate) fn run<T: Transport>(cli: &Cli, transport: &mut T, timing: Timing) -> ExitCode {
    let Command::ReadLocal {
        module: name,
        ident,
        local,
        dtcs,
    } = &cli.command
    else {
        unreachable!("only read-local comes here")
    };
    // Identification first, then the local identifiers, then the DTCs.
    let reads: Vec<Kwp2000Read> = ident
        .iter()
        .map(|&option| Kwp2000Read::Identification(option))
        .chain(local.iter().map(|&id| Kwp2000Read::Local(id)))
        .chain(dtcs.then_some(Kwp2000Read::Dtcs))
        .collect();
    let reads = reads.as_slice();
    let (module, policy) = match profile_module(cli, name, "read-local", Protocol::Kwp2000) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    // Before anything is sent, the check of the VIN included.
    if let Err(e) = check_reads(reads) {
        eprintln!("{e}");
        return ExitCode::from(2);
    }
    if let Err(code) = vin_cmd::check_profile(cli, transport, timing) {
        return code;
    }
    if cli.dry_run {
        return dry_run(transport, timing, &module, &policy, reads);
    }
    let found = match read_local::read_local(transport, &policy, &module, reads, timing) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    print(cli, module, found)
}

// Nothing answers a dry run, so a run would stop after two requests: each read is a run of its own,
// to print every frame.
fn dry_run<T: Transport>(
    transport: &mut T,
    timing: Timing,
    module: &UdsModule,
    policy: &Policy,
    reads: &[Kwp2000Read],
) -> ExitCode {
    for &read in reads {
        let failed = match read_local::read_local(transport, policy, module, &[read], timing) {
            Ok(found) => match found.stop {
                Some(stop) => stop.to_string(),
                None => continue,
            },
            Err(e) => e.to_string(),
        };
        eprintln!("{failed}");
        return ExitCode::FAILURE;
    }
    println!("dry run: nothing was sent");
    println!(
        "a live read sends each request once to {} ({}), in this order, and stops after two in a \
         row get no reply",
        module.name,
        id_label(module.request_id, module.address)
    );
    ExitCode::SUCCESS
}

fn print(cli: &Cli, module: UdsModule, found: LocalReads) -> ExitCode {
    let report = json::ReadLocalReport {
        module,
        local: found,
    };
    let (module, found) = (&report.module, &report.local);
    if cli.json {
        if !json::print("read-local", &report) {
            return ExitCode::FAILURE;
        }
    } else {
        let id = id_label(module.response_id, module.address);
        for read in &found.reads {
            println!("{id} {} {}", module.name, line(read));
        }
    }
    if let Some(stop) = &found.stop {
        let not_read: Vec<String> = found.not_read.iter().map(ToString::to_string).collect();
        let not_read = not_read.join(", ");
        match stop {
            // The request the adapter failed on may have gone out.
            LocalStop::Adapter(_) => {
                eprintln!("stopped: {stop}; not read (the first may have been sent): {not_read}");
            }
            LocalStop::Silent | LocalStop::Busy => {
                eprintln!("stopped: {stop}; not read: {not_read}");
            }
        }
    }
    let failed = matches!(found.stop, Some(LocalStop::Adapter(_)));
    let silent = found
        .reads
        .iter()
        .all(|read| read.data == Err(ReadError::NoReply));
    if silent && !failed {
        eprintln!(
            "{} answered nothing: check the ignition and the adapter",
            module.name
        );
    }
    if found.anything_read() && !failed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// One read as a line, after the module: its bytes, and as text where every one is printable, or why
// there are none. A DTC reply is a count and codes, never text.
fn line(read: &LocalRead) -> String {
    let shown = match &read.data {
        Ok(data) => {
            if read.request != Kwp2000Read::Dtcs && data.iter().all(|&b| is_printable(b)) {
                // Quoted with any `"` or `\` in it escaped.
                format!("[{}] {:?}", hex(data), dotted_text(data))
            } else {
                format!("[{}]", hex(data))
            }
        }
        Err(e) => format!("({e})"),
    };
    let doubt = if read.out_of_step {
        " (may answer an earlier request)"
    } else {
        ""
    };
    format!("{} {shown}{doubt}", read.request)
}
