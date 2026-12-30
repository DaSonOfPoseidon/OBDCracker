//! A DTC's extended data records (`19 06`), split into fields by the layouts a profile gives.
//!
//! See [`docs/profiles.md#extended-data-records`](https://github.com/DaSonOfPoseidon/OBDCracker/blob/main/docs/profiles.md#extended-data-records).

use std::collections::HashSet;

use serde::Deserialize;

use crate::{Profile, ProfileError};

/// How to split one of a DTC's extended data records, in every module of the car.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedRecord {
    /// The record's number. Not 0xFE or 0xFF, which ask for several records.
    #[serde(rename = "record")]
    pub number: u8,
    /// Its fields in the order sent, which cover the whole record: at least one, and no name
    /// twice, ignoring case.
    pub fields: Vec<RecordField>,
}

/// One field of an extended data record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordField {
    /// What it holds, e.g. `mileage (km)`.
    pub name: String,
    /// Its length in bytes, one its [`FieldDecode`] takes.
    pub length: u8,
    /// How to read it.
    pub decode: FieldDecode,
}

/// How to read a field of an extended data record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldDecode {
    /// An unsigned big-endian number of 1 to 4 bytes.
    Number,
    /// Raw bytes, at least one.
    Hex,
    /// VAG's date and time in 4 bytes. From the top bit: the year since 2000 (6 bits), month (4),
    /// day (5), hour (5), minute (6) and second (6).
    VagTime,
}

/// A DTC's extended data records, as [`Profile::split_extended_data`] splits them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedData<'a> {
    /// The records the profile lays out, in the order sent.
    pub records: Vec<SplitRecord<'a>>,
    /// Every byte from the first record that couldn't be split, its number included: one the
    /// profile doesn't lay out, one cut short or one sent twice. Empty if every record was split.
    pub unsplit: &'a [u8],
}

/// One extended data record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitRecord<'a> {
    /// The record's number.
    pub number: u8,
    /// Each field's name and value, in the order sent.
    pub fields: Vec<(&'a str, FieldValue<'a>)>,
}

/// The value of an extended data record's field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldValue<'a> {
    /// An unsigned number.
    Number(u32),
    /// A date and time, by the car's clock.
    Time {
        /// The year, 2000 to 2063.
        year: u16,
        /// The month, from 1.
        month: u8,
        /// The day of the month, from 1.
        day: u8,
        /// The hour, 0 to 23.
        hour: u8,
        /// The minute.
        minute: u8,
        /// The second.
        second: u8,
    },
    /// The bytes as sent: a field the profile gives as hex, or a date and time that isn't one,
    /// such as all zeros.
    Raw(&'a [u8]),
}

impl FieldDecode {
    fn takes(self, length: u8) -> bool {
        match self {
            Self::Number => (1..=4).contains(&length),
            Self::Hex => length > 0,
            Self::VagTime => length == 4,
        }
    }

    // A length `validate` refuses reads as raw bytes: a profile built by hand may not be valid.
    fn read(self, bytes: &[u8]) -> FieldValue<'_> {
        let value = match self {
            Self::Number if (1..=4).contains(&bytes.len()) => Some(FieldValue::Number(
                bytes.iter().fold(0, |n, &byte| n << 8 | u32::from(byte)),
            )),
            Self::VagTime => bytes.try_into().ok().and_then(vag_time),
            Self::Number | Self::Hex => None,
        };
        value.unwrap_or(FieldValue::Raw(bytes))
    }
}

fn vag_time([a, b, c, d]: [u8; 4]) -> Option<FieldValue<'static>> {
    let year = 2000 + u16::from(a >> 2);
    let month = (a & 0x03) << 2 | b >> 6;
    let day = b >> 1 & 0x1F;
    let hour = (b & 0x01) << 4 | c >> 4;
    let minute = (c & 0x0F) << 2 | d >> 6;
    let second = d & 0x3F;
    let days = match month {
        // Every fourth year is a leap year from 2000 to 2063.
        2 if year.is_multiple_of(4) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    let exists = (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60;
    exists.then_some(FieldValue::Time {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

impl ExtendedRecord {
    // This record from the bytes after its number, and the bytes after it. `None` if it's cut
    // short.
    fn split<'a>(&'a self, mut bytes: &'a [u8]) -> Option<(SplitRecord<'a>, &'a [u8])> {
        let mut fields = Vec::with_capacity(self.fields.len());
        for field in &self.fields {
            let (value, rest) = bytes.split_at_checked(usize::from(field.length))?;
            fields.push((field.name.as_str(), field.decode.read(value)));
            bytes = rest;
        }
        let number = self.number;
        Some((SplitRecord { number, fields }, bytes))
    }
}

impl Profile {
    /// Splits a DTC's extended data records ([`obdcracker_core::uds::DtcData::records`]) into the
    /// fields [`Profile::extended_data`] gives them. A record doesn't say its length, so splitting
    /// stops at the first one that has no layout, is cut short or repeats a number
    /// ([`ExtendedData::unsplit`]).
    #[must_use]
    pub fn split_extended_data<'a>(&'a self, records: &'a [u8]) -> ExtendedData<'a> {
        let mut split = ExtendedData {
            records: Vec::new(),
            unsplit: records,
        };
        while let [number, bytes @ ..] = split.unsplit
            && split.records.iter().all(|record| record.number != *number)
            && let Some(layout) = self.extended_data.iter().find(|l| l.number == *number)
            && let Some((record, rest)) = layout.split(bytes)
        {
            split.records.push(record);
            split.unsplit = rest;
        }
        split
    }

    pub(crate) fn extended_field_names(&self) -> impl Iterator<Item = &String> {
        let fields = self.extended_data.iter().flat_map(|record| &record.fields);
        fields.map(|field| &field.name)
    }

    pub(crate) fn validate_extended_data(&self) -> Result<(), ProfileError> {
        let mut numbers = HashSet::new();
        for ExtendedRecord { number, fields } in &self.extended_data {
            // 0xFE asks for every OBD record and 0xFF for every one (ISO 14229-1).
            if matches!(number, 0xFE | 0xFF) || !numbers.insert(number) {
                return Err(ProfileError::ExtendedRecord(*number));
            }
            let mut names = HashSet::new();
            if fields.is_empty() || !fields.iter().all(|f| names.insert(f.name.to_lowercase())) {
                return Err(ProfileError::ExtendedRecordFields(*number));
            }
            if let Some(field) = fields.iter().find(|f| !f.decode.takes(f.length)) {
                return Err(ProfileError::ExtendedFieldLength {
                    record: *number,
                    field: field.name.clone(),
                });
            }
        }
        Ok(())
    }
}
