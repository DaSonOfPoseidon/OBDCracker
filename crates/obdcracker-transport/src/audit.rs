use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use obdcracker_safety::{Approved, ApprovedFlowControl, SupplyVoltage};

use crate::{
    Error, Heard, LinkEvent, Listen, ListenEnd, ListenFilter, OnFrame, Response, Transport, hex,
};

/// Wraps a transport and appends every request, and every reply the transport returns, to a JSON
/// Lines file. Requests are logged before they are sent, so a send that crashes the program is
/// still on record, and so are the flow control frames a transport sends while it receives
/// ([`Transport::recv_logged`]), as `"dir":"tx"`. A request to a sub-addressed module, the flow
/// control sent to it and a reply from it also have its extended-address byte as `"address"`, two
/// hex digits, and their `"payload"` is without that byte; other lines don't have the key. After
/// every call it also logs the transport's
/// [`LinkEvent`]s: commands to the adapter (`"dir":"cmd"`), the frames a driver wrote to send a
/// request in segments and the flow control it read (`"dir":"tx_frame"` and `"dir":"rx_frame"`,
/// with the ID and the 8 data bytes as `"payload"`), reply lines nobody read before the
/// next request (`"dir":"unread"`), status lines that ended a request, such as `NO DATA`
/// (`"dir":"status"`), driver settings that change how a request is sent, such as
/// [`Elm::stn_segmenting`](crate::elm::Elm::stn_segmenting) (`"dir":"setting"`, with `"name"` and
/// `"value"`), how many events were lost (`"dir":"lost"`), and each reading of the supply voltage
/// ([`Transport::supply_voltage`], `"dir":"voltage"` with `"millivolts"`, `null` when unknown), and
/// each frame heard in a listen ([`Listen::listen`], `"dir":"heard"` with the ID, 3 or 8 digits, and the
/// data as `"payload"`).
/// Each line's `ts_ms` is
/// when it happened (for a reply line, when the driver read it from the link), so an event can
/// be logged after a later request. When dropped, it has the transport read what's left of the
/// last request ([`Transport::settle`]) and logs that too, unless it was settled since.
///
/// Errors from `send` and `recv` are logged too (`"dir":"err"`, with `"op"` naming the call), so
/// the log shows when an adapter misheard a request it may already have sent. A
/// [`Error::Timeout`] from `recv` isn't, since every exchange ends waiting for replies that don't
/// come.
#[derive(Debug)]
pub struct Audited<T: Transport> {
    inner: T,
    log: File,
    // Already escaped for a JSON string, so every line stays valid JSON whatever the link is
    // called (Windows ports such as `\\.\COM10` contain backslashes).
    link: String,
    // `settle` was called, and nothing since, so dropping has nothing to settle.
    settled: bool,
}

impl<T: Transport> Audited<T> {
    /// Opens `path` for appending. `link` names how the adapter is connected (e.g. `usb-serial`,
    /// `tcp`, `dry-run`) and is stored with every entry. What the transport did before, such as
    /// setting the adapter up, is logged first.
    pub fn open(path: &Path, inner: T, link: impl Into<String>) -> io::Result<Self> {
        let log = OpenOptions::new().create(true).append(true).open(path)?;
        let mut audited = Self {
            inner,
            log,
            link: json_escape(&link.into()),
            settled: false,
        };
        audited.record_events().map_err(io::Error::other)?;
        Ok(audited)
    }

    fn record(
        &mut self,
        dir: &str,
        id: u32,
        address: Option<u8>,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.write(&frame_fields(dir, id, address, payload))
    }

    // Logs `error` from the `op` call, then returns it. `id` is the request's CAN ID, for a send.
    fn record_error(&mut self, op: &str, id: Option<u32>, error: Error) -> Error {
        let text = error.to_string();
        let id = id.map(|id| format!("{id:03X}"));
        let mut pairs = vec![("dir", "err"), ("op", op)];
        pairs.extend(id.as_deref().map(|id| ("id", id)));
        pairs.push(("error", &text));
        let fields = string_fields(&pairs);
        // The adapter's error matters more than the log's.
        let _ = self.write(&fields);
        error
    }

    fn record_events(&mut self) -> Result<(), Error> {
        for event in self.inner.take_events() {
            match event {
                LinkEvent::Command {
                    at,
                    command,
                    answer,
                } => self.write_at(
                    at,
                    &string_fields(&[
                        ("dir", "cmd"),
                        ("cmd", &command),
                        ("answer", &answer.join(" / ")),
                    ]),
                )?,
                LinkEvent::Unread { at, line } => {
                    self.write_at(at, &string_fields(&[("dir", "unread"), ("line", &line)]))?;
                }
                LinkEvent::Status { at, line } => {
                    self.write_at(at, &string_fields(&[("dir", "status"), ("line", &line)]))?;
                }
                LinkEvent::Frame { at, sent, id, data } => self.write_at(
                    at,
                    &frame_fields(if sent { "tx_frame" } else { "rx_frame" }, id, None, &data),
                )?,
                LinkEvent::Setting { at, name, value } => self.write_at(
                    at,
                    &string_fields(&[("dir", "setting"), ("name", &name), ("value", &value)]),
                )?,
                LinkEvent::Lost(count) => {
                    self.write(&format!(r#""dir":"lost","count":{count}"#))?;
                }
            }
        }
        Ok(())
    }

    fn write(&mut self, fields: &str) -> Result<(), Error> {
        self.write_at(SystemTime::now(), fields)
    }

    fn write_at(&mut self, at: SystemTime, fields: &str) -> Result<(), Error> {
        write_line(&mut self.log, &self.link, at, fields)
    }
}

// `"key":"value"` for each pair, in order, with every value escaped. Every string field of a line
// goes through here, so none can be written raw.
fn string_fields(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (i, (key, value)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, r#""{}":"{}""#, json_escape(key), json_escape(value));
    }
    out
}

fn frame_fields(dir: &str, id: u32, address: Option<u8>, payload: &[u8]) -> String {
    let id = format!("{id:03X}");
    let address = address.map(|address| format!("{address:02X}"));
    let payload = hex(payload);
    let mut pairs = vec![("dir", dir), ("id", &id)];
    pairs.extend(address.as_deref().map(|address| ("address", address)));
    pairs.push(("payload", &payload));
    string_fields(&pairs)
}

// A frame heard while listening. Its ID is written at the width it has, so `123` and `00000123`
// are not the same entry.
fn heard_fields(heard: &Heard) -> String {
    let id = if heard.extended {
        format!("{:08X}", heard.id)
    } else {
        format!("{:03X}", heard.id)
    };
    string_fields(&[
        ("dir", "heard"),
        ("id", &id),
        ("payload", &hex(&heard.data)),
    ])
}

fn write_line(log: &mut File, link: &str, at: SystemTime, fields: &str) -> Result<(), Error> {
    let ts_ms = at.duration_since(UNIX_EPOCH).map_or(0, |t| t.as_millis());
    writeln!(log, r#"{{"ts_ms":{ts_ms},{fields},"link":"{link}"}}"#)
        .map_err(|e| Error::Adapter(format!("audit log: {e}")))
}

impl<T: Transport> Transport for Audited<T> {
    fn send(&mut self, request: &Approved) -> Result<(), Error> {
        self.settled = false;
        let id = request.target().can_id();
        let address = request.target().extended_address();
        self.record("tx", id, address, request.payload())?;
        let sent = self.inner.send(request);
        // What the adapter did on the way happened before any failure, which matters more than
        // the log's.
        let logged = self.record_events();
        sent.map_err(|e| self.record_error("send", Some(id), e))?;
        logged
    }

    fn recv(&mut self, timeout: Duration) -> Result<Response, Error> {
        self.recv_logged(timeout, &mut |_| Ok(()))
    }

    // A flow control frame the transport sends while it receives is logged before it goes out,
    // as a request is: a log that can't take the record stops the frame.
    fn recv_logged(
        &mut self,
        timeout: Duration,
        before_send: &mut dyn FnMut(&ApprovedFlowControl) -> Result<(), Error>,
    ) -> Result<Response, Error> {
        self.settled = false;
        let (log, link) = (&mut self.log, &self.link);
        let received = self.inner.recv_logged(timeout, &mut |token| {
            let address = token.address();
            // The frame starts with the address byte, which has its own key.
            let payload = &token.data()[usize::from(address.is_some())..];
            let fields = frame_fields("tx", token.destination_id(), address, payload);
            write_line(log, link, SystemTime::now(), &fields)?;
            before_send(token)
        });
        let logged = self.record_events();
        let response = match received {
            Ok(response) => response,
            Err(Error::Timeout) => return logged.and(Err(Error::Timeout)),
            Err(e) => return Err(self.record_error("recv", None, e)),
        };
        logged?;
        self.record("rx", response.source, response.address, &response.payload)?;
        Ok(response)
    }

    fn patient(&mut self, wait: Option<Duration>) -> Result<Option<Duration>, Error> {
        self.settled = false;
        let result = self.inner.patient(wait);
        let logged = self.record_events();
        let waits = result.map_err(|e| self.record_error("patient", None, e))?;
        logged?;
        Ok(waits)
    }

    fn broadcasts_can_overflow(&self) -> bool {
        self.inner.broadcasts_can_overflow()
    }

    // Logged whatever the transport is, so the log says what the battery was even where no
    // command shows it (the simulator), or that it wasn't known.
    fn supply_voltage(&mut self) -> Result<SupplyVoltage, Error> {
        self.settled = false;
        let result = self.inner.supply_voltage();
        let logged = self.record_events();
        let supply = result.map_err(|e| self.record_error("supply_voltage", None, e))?;
        logged?;
        let millivolts = match supply {
            SupplyVoltage::Known { millivolts } => millivolts.to_string(),
            SupplyVoltage::Unknown => "null".to_owned(),
        };
        self.write(&format!(r#""dir":"voltage","millivolts":{millivolts}"#))?;
        Ok(supply)
    }

    fn take_events(&mut self) -> Vec<LinkEvent> {
        // Already logged.
        Vec::new()
    }

    fn settle(&mut self) -> Result<(), Error> {
        self.settled = true;
        let settled = self.inner.settle();
        let logged = self.record_events();
        settled.map_err(|e| self.record_error("settle", None, e))?;
        logged
    }
}

impl<T: Transport + Listen> Listen for Audited<T> {
    // Each frame is logged (`"dir":"heard"`) before the callback sees it, so a log that can't take
    // it stops the listen. The adapter commands the listen sent follow, with their own times.
    fn listen(
        &mut self,
        filter: &ListenFilter,
        wait: Duration,
        on_frame: OnFrame<'_>,
    ) -> Result<ListenEnd, Error> {
        self.settled = false;
        let (log, link) = (&mut self.log, &self.link);
        let ended = self.inner.listen(filter, wait, &mut |heard| {
            write_line(log, link, SystemTime::now(), &heard_fields(heard))?;
            on_frame(heard)
        });
        let logged = self.record_events();
        let end = ended.map_err(|e| self.record_error("listen", None, e))?;
        logged?;
        Ok(end)
    }
}

impl<T: Transport> Drop for Audited<T> {
    // What's left of the last request is logged before the session ends. Nothing can report a
    // failure from here.
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let settled = self.inner.settle();
        let _ = self.record_events();
        if let Err(e) = settled {
            self.record_error("settle", None, e);
        }
    }
}

/// Appends `events` to the audit log at `path`, as [`Audited`] would have: for what a transport
/// did after it was taken out of its wrapper, such as a `gs_usb` adapter's final reset.
///
/// # Errors
///
/// The log can't be opened or written.
pub fn log_events(path: &Path, link: impl Into<String>, events: Vec<LinkEvent>) -> io::Result<()> {
    Audited::open(path, Replay(events), link).map(|_| ())
}

/// Appends `events`, then `error` from the `op` call, to the audit log at `path`, as
/// [`Audited`] would have: for a transport that failed before it could be wrapped, such as an
/// adapter whose setup failed ([`crate::elm::Elm::connect_reporting`]).
///
/// # Errors
///
/// The log can't be opened or written.
pub fn log_failure(
    path: &Path,
    link: impl Into<String>,
    events: Vec<LinkEvent>,
    op: &str,
    error: &Error,
) -> io::Result<()> {
    let mut audited = Audited::open(path, Replay(events), link)?;
    let fields = string_fields(&[("dir", "err"), ("op", op), ("error", &error.to_string())]);
    audited.write(&fields).map_err(io::Error::other)
}

struct Replay(Vec<LinkEvent>);

impl Transport for Replay {
    fn send(&mut self, _: &Approved) -> Result<(), Error> {
        Err(Error::Adapter("nothing to send through".to_owned()))
    }

    fn recv(&mut self, _: Duration) -> Result<Response, Error> {
        Err(Error::Timeout)
    }

    fn take_events(&mut self) -> Vec<LinkEvent> {
        std::mem::take(&mut self.0)
    }
}

// Escapes `s` for the inside of a JSON string (RFC 8259, section 7): quotes, backslashes and
// control characters U+0000 to U+001F.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}
