//! A profile drafted from what was observed or imported, to be reviewed before use: see
//! [`docs/profiles.md#drafting-a-profile`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#drafting-a-profile)
//! and [`#importing-an-obdb-signalset`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#importing-an-obdb-signalset).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use crate::{
    Decode, DidDef, DidSession, Discovery, Discovery29, DiscoveryExtended, DiscoveryTp20, DtcDef,
    ExtendedRecord, FieldDecode, GatewayList, Module, Profile, ProfileError, Protocol, RecordField,
    Tp20Module, VinRule,
};

/// A drafted profile, with what its reader should know about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// The profile.
    pub profile: Profile,
    /// Comments written above the profile, such as what to check before using it.
    pub header: Vec<String>,
    /// What was left out of the profile, and why.
    pub notes: Vec<String>,
    /// Comments written above a module, or above one of its DIDs, in the file, keyed by the
    /// module's name and the DID (`None` for the module itself).
    pub comments: BTreeMap<(String, Option<u16>), String>,
}

impl Draft {
    /// The draft as a profile file, with its header and [`Draft::comments`] as comments (the notes
    /// aren't in it) and CAN IDs and DIDs in hex.
    ///
    /// # Errors
    ///
    /// The profile isn't one [`Profile::from_toml`] accepts, or the file would be over
    /// [`Profile::MAX_FILE_BYTES`], which [`Profile::from_file`] doesn't read.
    pub fn to_toml(&self) -> Result<String, ProfileError> {
        self.profile.validate()?;
        let mut out = String::new();
        for entry in &self.header {
            write_comment(&mut out, entry);
        }
        write_profile(&mut out, &self.profile, &self.comments)
            .map_err(|e| ProfileError::Toml(format!("can't write the profile: {e}")))?;
        if out.len() as u64 > Profile::MAX_FILE_BYTES {
            return Err(ProfileError::Toml(
                "the profile would be over 4 MiB, which can't be loaded".to_owned(),
            ));
        }
        if Profile::from_toml(&out)? != self.profile {
            return Err(ProfileError::Toml(
                "the written profile doesn't read back as it was".to_owned(),
            ));
        }
        Ok(out)
    }
}

// A TOML string, escaped by the parser's own writer.
fn quoted(text: &str) -> toml::Value {
    toml::Value::String(text.to_owned())
}

// A comment ends at the end of its line, and TOML allows no control character in one.
fn write_comment(out: &mut String, comment: &str) {
    for line in comment.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        out.push_str("# ");
        out.extend(line.chars().map(|c| if c.is_control() { '?' } else { c }));
        out.push('\n');
    }
}

type Comments = BTreeMap<(String, Option<u16>), String>;

// Every struct is taken apart, so a new field can't be left out of the file unnoticed.
fn write_profile(out: &mut String, profile: &Profile, comments: &Comments) -> fmt::Result {
    let Profile {
        name,
        bitrate,
        modules,
        discovery,
        discovery_29bit,
        discovery_tp20,
        discovery_extended,
        vin,
        gateway_list,
        extended_data,
    } = profile;
    writeln!(out, "name = {}", quoted(name))?;
    writeln!(out, "bitrate = {bitrate}")?;
    if let Some(vin) = vin {
        write_vin(out, vin)?;
    }
    for module in modules {
        write_module(out, module, comments)?;
    }
    if let Some(&Discovery {
        first_request_id,
        last_request_id,
        reply_offset,
        wide_last_request_id,
    }) = discovery.as_ref()
    {
        writeln!(out, "\n[discovery]")?;
        writeln!(out, "first_request_id = 0x{first_request_id:03X}")?;
        writeln!(out, "last_request_id = 0x{last_request_id:03X}")?;
        writeln!(out, "reply_offset = 0x{reply_offset:X}")?;
        if let Some(last) = wide_last_request_id {
            writeln!(out, "wide_last_request_id = 0x{last:03X}")?;
        }
    }
    if let Some(&Discovery29 {
        first_request_id,
        last_request_id,
        reply_offset,
    }) = discovery_29bit.as_ref()
    {
        writeln!(out, "\n[discovery_29bit]")?;
        writeln!(out, "first_request_id = 0x{first_request_id:08X}")?;
        writeln!(out, "last_request_id = 0x{last_request_id:08X}")?;
        writeln!(out, "reply_offset = 0x{reply_offset:X}")?;
    }
    if let Some(table) = discovery_tp20 {
        write_discovery_tp20(out, table)?;
    }
    if let Some(table) = discovery_extended {
        write_discovery_extended(out, table)?;
    }
    if let Some(GatewayList {
        module,
        addresses,
        request_ids,
    }) = gateway_list
    {
        writeln!(out, "\n[gateway_list]")?;
        writeln!(out, "module = {}", quoted(module))?;
        writeln!(out, "addresses = 0x{addresses:04X}")?;
        if let Some(did) = request_ids {
            writeln!(out, "request_ids = 0x{did:04X}")?;
        }
    }
    for ExtendedRecord { number, fields } in extended_data {
        writeln!(out, "\n[[extended_data]]")?;
        writeln!(out, "record = 0x{number:02X}")?;
        writeln!(out, "fields = [")?;
        for RecordField {
            name,
            length,
            decode,
        } in fields
        {
            let decode = match decode {
                FieldDecode::Number => "number",
                FieldDecode::Hex => "hex",
                FieldDecode::VagTime => "vag_time",
            };
            writeln!(
                out,
                "  {{ name = {}, length = {length}, decode = \"{decode}\" }},",
                quoted(name)
            )?;
        }
        writeln!(out, "]")?;
    }
    Ok(())
}

fn write_discovery_tp20(out: &mut String, table: &DiscoveryTp20) -> fmt::Result {
    let DiscoveryTp20 { modules } = table;
    writeln!(out, "\n[discovery_tp20]")?;
    writeln!(out, "modules = [")?;
    for &Tp20Module {
        number,
        vag_address,
    } in modules
    {
        writeln!(
            out,
            "    {{ number = 0x{number:02X}, vag_address = 0x{vag_address:02X} }},"
        )?;
    }
    writeln!(out, "]")
}

fn write_discovery_extended(out: &mut String, table: &DiscoveryExtended) -> fmt::Result {
    let &DiscoveryExtended {
        request_id,
        reply_id,
        first_address,
        last_address,
    } = table;
    writeln!(out, "\n[discovery_extended]")?;
    writeln!(out, "request_id = 0x{request_id:03X}")?;
    writeln!(out, "reply_id = 0x{reply_id:03X}")?;
    writeln!(out, "first_address = 0x{first_address:02X}")?;
    writeln!(out, "last_address = 0x{last_address:02X}")
}

fn write_vin(out: &mut String, vin: &VinRule) -> fmt::Result {
    let VinRule { wmi, vds, years } = vin;
    let wmi: Vec<String> = wmi.iter().map(|code| quoted(code).to_string()).collect();
    writeln!(out, "\n[vin]")?;
    writeln!(out, "wmi = [{}]", wmi.join(", "))?;
    if let Some(vds) = vds {
        writeln!(out, "vds = {}", quoted(vds))?;
    }
    if let Some([first, last]) = years {
        writeln!(out, "years = [{first}, {last}]")?;
    }
    Ok(())
}

fn write_module(out: &mut String, module: &Module, comments: &Comments) -> fmt::Result {
    let Module {
        name,
        vag_address,
        request_id,
        response_id,
        protocol,
        extended_address,
        dids,
        dtcs,
    } = module;
    out.push('\n');
    if let Some(comment) = comments.get(&(name.clone(), None)) {
        write_comment(out, comment);
    }
    writeln!(out, "[[module]]")?;
    writeln!(out, "name = {}", quoted(name))?;
    if let Some(address) = vag_address {
        writeln!(out, "vag_address = 0x{address:02X}")?;
    }
    writeln!(out, "request_id = 0x{request_id:03X}")?;
    writeln!(out, "response_id = 0x{response_id:03X}")?;
    let protocol = match protocol {
        Protocol::Uds => "uds",
        Protocol::Kwp2000 => "kwp2000",
        Protocol::Tp20 => "tp20",
    };
    writeln!(out, "protocol = {}", quoted(protocol))?;
    if let Some(address) = extended_address {
        writeln!(out, "extended_address = 0x{address:02X}")?;
    }
    for did in dids {
        let DidDef {
            id,
            name,
            decode,
            length,
            session,
        } = did;
        out.push('\n');
        if let Some(comment) = comments.get(&(module.name.clone(), Some(*id))) {
            write_comment(out, comment);
        }
        writeln!(out, "[[module.did]]")?;
        writeln!(out, "id = 0x{id:04X}")?;
        writeln!(out, "name = {}", quoted(name))?;
        let decode = match decode {
            Decode::Text => "text",
            Decode::Hex => "hex",
        };
        writeln!(out, "decode = {}", quoted(decode))?;
        if let Some(length) = length {
            writeln!(out, "length = {length}")?;
        }
        if *session == DidSession::Extended {
            writeln!(out, "session = {}", quoted("extended"))?;
        }
    }
    for DtcDef { code, text } in dtcs {
        writeln!(out, "\n[[module.dtc]]")?;
        writeln!(out, "code = {}", quoted(&code.to_string()))?;
        writeln!(out, "text = {}", quoted(text))?;
    }
    Ok(())
}
