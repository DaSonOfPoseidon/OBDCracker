//! Reads an audit log back, the JSON Lines [`Audited`](crate::Audited) writes. A log is untrusted
//! input: a line that doesn't hold exactly the keys and values of one it writes is an error, never
//! skipped. See
//! [`docs/safety.md#audit-log`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/safety.md#audit-log).

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, Visitor};
use serde_json::Value;

/// One line of an audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// The line's number in the log, from 1.
    pub line: usize,
    /// When it happened, in milliseconds since the Unix epoch.
    pub ts_ms: u64,
    /// How the adapter was connected, such as `usb-serial`.
    pub link: String,
    /// What happened.
    pub record: Record,
}

/// What one line records. [`Audited`](crate::Audited) says when it writes each.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Record {
    /// A request, or a flow control frame, on its way out (`"dir":"tx"`).
    Tx {
        /// The CAN ID it went to.
        id: u32,
        /// The extended-address byte, for a sub-addressed module.
        address: Option<u8>,
        /// The reassembled request, service ID first.
        payload: Vec<u8>,
    },
    /// A reply (`"dir":"rx"`).
    Rx {
        /// The CAN ID it came from.
        id: u32,
        /// The extended-address byte, for a sub-addressed module.
        address: Option<u8>,
        /// The reassembled reply, service ID first.
        payload: Vec<u8>,
    },
    /// A command to the adapter itself (`"dir":"cmd"`).
    Command {
        /// The command, as written.
        command: String,
        /// Its answer's lines, joined with ` / `.
        answer: String,
    },
    /// A reply line nothing read (`"dir":"unread"`).
    Unread {
        /// The line as the adapter printed it.
        line: String,
    },
    /// A status line that ended a request (`"dir":"status"`).
    Status {
        /// The line as the adapter printed it.
        line: String,
    },
    /// A CAN frame the driver wrote to send a request in segments (`"dir":"tx_frame"`).
    TxFrame {
        /// The frame's CAN ID.
        id: u32,
        /// The frame's data.
        payload: Vec<u8>,
    },
    /// A flow control frame the driver read for such a request (`"dir":"rx_frame"`).
    RxFrame {
        /// The frame's CAN ID.
        id: u32,
        /// The frame's data.
        payload: Vec<u8>,
    },
    /// A driver setting that changes how requests are sent (`"dir":"setting"`).
    Setting {
        /// The setting's name.
        name: String,
        /// What it was set to.
        value: String,
    },
    /// Events that were lost (`"dir":"lost"`).
    Lost {
        /// How many.
        count: u64,
    },
    /// A reading of the supply voltage (`"dir":"voltage"`).
    Voltage {
        /// The voltage, or `None` when it wasn't known.
        millivolts: Option<u32>,
    },
    /// A frame heard while listening (`"dir":"heard"`).
    Heard {
        /// The frame's CAN ID.
        id: u32,
        /// Whether the ID is a 29-bit one.
        extended: bool,
        /// The frame's data.
        data: Vec<u8>,
    },
    /// A call that failed (`"dir":"err"`).
    Failed {
        /// The call, such as `send`.
        op: String,
        /// The request's CAN ID, for a send.
        id: Option<u32>,
        /// The error's text.
        error: String,
    },
}

/// Why a log couldn't be read. It quotes nothing from the line, which may hold a VIN.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditLogError {
    /// The line's number, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub problem: String,
}

impl fmt::Display for AuditLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.problem)
    }
}

impl std::error::Error for AuditLogError {}

/// Reads a whole log, in order. Lines may end in `\n` or `\r\n`, and the last needs neither.
///
/// # Errors
///
/// The first line that doesn't hold what one [`Audited`](crate::Audited) writes does: a line cut
/// short, an unknown `dir`, a key that is missing, extra or given twice, or a CAN ID or payload
/// spelled another way than the log's.
pub fn parse(log: &[u8]) -> Result<Vec<Entry>, AuditLogError> {
    let mut lines: Vec<&[u8]> = log.split(|&b| b == b'\n').collect();
    // What follows the last line end, or all of an empty log.
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    lines
        .into_iter()
        .zip(1..)
        .map(|(text, line)| {
            entry(text.strip_suffix(b"\r").unwrap_or(text), line)
                .map_err(|problem| AuditLogError { line, problem })
        })
        .collect()
}

fn entry(text: &[u8], number: usize) -> Result<Entry, String> {
    let text = std::str::from_utf8(text).map_err(|_| "it isn't UTF-8".to_owned())?;
    let mut fields: Fields = serde_json::from_str(text).map_err(|e| {
        // serde_json's own text can quote the line.
        if !e.is_data() {
            "it isn't valid JSON".to_owned()
        } else if e.to_string().starts_with(TWICE) {
            TWICE.to_owned()
        } else {
            "it isn't a JSON object".to_owned()
        }
    })?;
    let ts_ms = fields.number("ts_ms")?;
    let link = fields.string("link")?;
    let record = match fields.string("dir")?.as_str() {
        "tx" => Record::Tx {
            id: fields.id()?,
            address: fields.address()?,
            payload: fields.payload()?,
        },
        "rx" => Record::Rx {
            id: fields.id()?,
            address: fields.address()?,
            payload: fields.payload()?,
        },
        "cmd" => Record::Command {
            command: fields.string("cmd")?,
            answer: fields.string("answer")?,
        },
        "unread" => Record::Unread {
            line: fields.string("line")?,
        },
        "status" => Record::Status {
            line: fields.string("line")?,
        },
        "tx_frame" => Record::TxFrame {
            id: fields.id()?,
            payload: fields.payload()?,
        },
        "rx_frame" => Record::RxFrame {
            id: fields.id()?,
            payload: fields.payload()?,
        },
        "setting" => Record::Setting {
            name: fields.string("name")?,
            value: fields.string("value")?,
        },
        "lost" => Record::Lost {
            count: fields.number("count")?,
        },
        "voltage" => Record::Voltage {
            millivolts: fields.millivolts()?,
        },
        "heard" => {
            let (id, extended) = heard_id(&fields.string("id")?)?;
            Record::Heard {
                id,
                extended,
                data: fields.payload()?,
            }
        }
        "err" => Record::Failed {
            op: fields.string("op")?,
            id: fields
                .0
                .contains_key("id")
                .then(|| fields.id())
                .transpose()?,
            error: fields.string("error")?,
        },
        _ => return Err("its \"dir\" isn't one this build writes".to_owned()),
    };
    if !fields.0.is_empty() {
        return Err("it has a key its \"dir\" doesn't take".to_owned());
    }
    Ok(Entry {
        line: number,
        ts_ms,
        link,
        record,
    })
}

const TWICE: &str = "a key is given twice";
const MAX_CAN_ID: u32 = 0x1FFF_FFFF;

// A line's keys and values, each taken as it is read, so what is left over is what doesn't belong.
struct Fields(BTreeMap<String, Value>);

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Keys;
        impl<'de> Visitor<'de> for Keys {
            type Value = Fields;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    if fields.insert(key, value).is_some() {
                        return Err(A::Error::custom(TWICE));
                    }
                }
                Ok(Fields(fields))
            }
        }
        deserializer.deserialize_map(Keys)
    }
}

impl Fields {
    fn take(&mut self, key: &str) -> Result<Value, String> {
        self.0
            .remove(key)
            .ok_or_else(|| format!("it has no \"{key}\""))
    }

    fn string(&mut self, key: &str) -> Result<String, String> {
        match self.take(key)? {
            Value::String(text) => Ok(text),
            _ => Err(format!("its \"{key}\" isn't a string")),
        }
    }

    fn number(&mut self, key: &str) -> Result<u64, String> {
        self.take(key)?
            .as_u64()
            .ok_or_else(|| format!("its \"{key}\" isn't a whole number from 0"))
    }

    // As the log writes it: upper-case hex, at least three digits and no more zeros than that.
    fn id(&mut self) -> Result<u32, String> {
        let text = self.string("id")?;
        u32::from_str_radix(&text, 16)
            .ok()
            .filter(|&id| id <= MAX_CAN_ID && format!("{id:03X}") == text)
            .ok_or_else(|| "its \"id\" isn't a CAN ID".to_owned())
    }

    // As the log writes it, and only for a sub-addressed module: two upper-case hex digits.
    fn address(&mut self) -> Result<Option<u8>, String> {
        if !self.0.contains_key("address") {
            return Ok(None);
        }
        let text = self.string("address")?;
        u8::from_str_radix(&text, 16)
            .ok()
            .filter(|byte| format!("{byte:02X}") == text)
            .map(Some)
            .ok_or_else(|| "its \"address\" isn't a byte in hex".to_owned())
    }

    fn payload(&mut self) -> Result<Vec<u8>, String> {
        let text = self.string("payload")?;
        if text.is_empty() {
            return Ok(Vec::new());
        }
        text.split(' ')
            .map(|byte| {
                u8::from_str_radix(byte, 16)
                    .ok()
                    .filter(|b| format!("{b:02X}") == byte)
            })
            .collect::<Option<_>>()
            .ok_or_else(|| "its \"payload\" isn't bytes in hex".to_owned())
    }

    fn millivolts(&mut self) -> Result<Option<u32>, String> {
        let value = self.take("millivolts")?;
        if value.is_null() {
            return Ok(None);
        }
        value
            .as_u64()
            .and_then(|millivolts| u32::try_from(millivolts).ok())
            .map(Some)
            .ok_or_else(|| "its \"millivolts\" isn't a voltage".to_owned())
    }
}

// A heard frame's ID says its width: three digits for 11 bits, eight for 29.
fn heard_id(text: &str) -> Result<(u32, bool), String> {
    let (extended, max) = match text.len() {
        3 => (false, 0x7FF),
        8 => (true, MAX_CAN_ID),
        _ => return Err("its \"id\" isn't a CAN ID".to_owned()),
    };
    u32::from_str_radix(text, 16)
        .ok()
        .filter(|&id| id <= max)
        .filter(|&id| {
            if extended {
                format!("{id:08X}") == text
            } else {
                format!("{id:03X}") == text
            }
        })
        .map(|id| (id, extended))
        .ok_or_else(|| "its \"id\" isn't a CAN ID".to_owned())
}
