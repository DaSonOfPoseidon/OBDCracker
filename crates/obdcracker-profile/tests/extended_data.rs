//! Splitting a DTC's extended data records with the layouts a profile gives.

use obdcracker_core::uds::{self, UdsDtc};
use obdcracker_profile::{
    ExtendedRecord, FieldDecode, FieldValue, Profile, ProfileError, RecordField,
};
use proptest::prelude::*;

// The A7's night vision module on DTC 001017, engine on (car session 13, #349).
const NIGHT_VISION: [u8; 28] = [
    0x59, 0x06, 0x00, 0x10, 0x17, 0x09, 0x01, 0x06, 0xFE, 0x02, 0x3B, 0x02, 0x3C, 0x84, 0x00, 0x00,
    0x68, 0x98, 0x0A, 0x26, 0x77, 0x76, 0x76, 0x1B, 0x79, 0x75, 0x7B, 0x17,
];

const BOTH_RECORDS: &str = r#"
[[extended_data]]
record = 0x01
fields = [{ name = "count", length = 1, decode = "number" }]

[[extended_data]]
record = 0x02
fields = [
  { name = "distance", length = 3, decode = "number" },
  { name = "unknown", length = 2, decode = "hex" },
  { name = "date", length = 4, decode = "vag_time" },
]
"#;

fn with_layouts(layouts: &str) -> Result<Profile, ProfileError> {
    Profile::from_toml(&format!(
        "name = \"test car\"\nbitrate = 500000\n{layouts}\n[[module]]\nname = \"engine\"\n\
         request_id = 0x7E0\nresponse_id = 0x7E8\nprotocol = \"uds\"\n"
    ))
}

fn one_record(number: &str, fields: &str) -> Result<Profile, ProfileError> {
    with_layouts(&format!(
        "[[extended_data]]\nrecord = {number}\nfields = [{fields}]\n"
    ))
}

fn numbers(profile: &Profile, records: &[u8]) -> Vec<u8> {
    let split = profile.split_extended_data(records);
    split.records.iter().map(|record| record.number).collect()
}

// Year since 2000, month, day, hour, minute, second, from the top bit down.
fn packed([year, month, day, hour, minute, second]: [u32; 6]) -> [u8; 4] {
    (year << 26 | month << 22 | day << 17 | hour << 12 | minute << 6 | second).to_be_bytes()
}

// What a date field reads these bytes as, or `None` if it leaves them raw.
fn date(bytes: [u8; 4]) -> Option<[u16; 6]> {
    let field = r#"{ name = "date", length = 4, decode = "vag_time" }"#;
    let profile = one_record("0x02", field).unwrap();
    let records = [&[0x02][..], &bytes].concat();
    match profile.split_extended_data(&records).records[0].fields[0].1 {
        FieldValue::Time {
            year,
            month,
            day,
            hour,
            minute,
            second,
        } => Some([
            year,
            month.into(),
            day.into(),
            hour.into(),
            minute.into(),
            second.into(),
        ]),
        FieldValue::Raw(raw) => {
            assert_eq!(raw, bytes);
            None
        }
        FieldValue::Number(number) => panic!("{number}"),
    }
}

#[test]
fn the_a7_profile_splits_the_night_vision_modules_records() {
    let a7 = Profile::builtin("a7").unwrap();
    let dtc = UdsDtc::new(0x00_1017);
    let data = uds::decode_dtc_extended_data(&NIGHT_VISION, dtc, 0xFF).unwrap();
    let split = a7.split_extended_data(data.records);
    let [first, second] = split.records.as_slice() else {
        panic!("{split:?}");
    };
    assert_eq!(first.number, 0x01);
    assert_eq!(
        first.fields,
        [
            ("priority", FieldValue::Number(6)),
            ("fault frequency", FieldValue::Number(254)),
        ]
    );
    assert_eq!(second.number, 0x02);
    assert_eq!(
        second.fields,
        [
            ("reset counter", FieldValue::Number(59)),
            ("mileage (km)", FieldValue::Number(146_564)),
            ("unknown", FieldValue::Raw(&[0x00, 0x00])),
            (
                "date",
                FieldValue::Time {
                    year: 2026,
                    month: 2,
                    day: 12,
                    hour: 0,
                    minute: 40,
                    second: 38,
                }
            ),
        ]
    );
    // Nothing says what these are, or whether a record 77 starts here.
    assert_eq!(
        split.unsplit,
        [0x77, 0x76, 0x76, 0x1B, 0x79, 0x75, 0x7B, 0x17]
    );
}

#[test]
fn splitting_stops_at_the_first_record_the_profile_does_not_lay_out() {
    let profile = with_layouts(BOTH_RECORDS).unwrap();
    // Where record 71 ends isn't known, so the 01 inside it isn't taken for a record.
    let records = [0x01, 0x05, 0x71, 0x01, 0x06, 0x01, 0x07];
    assert_eq!(numbers(&profile, &records), [0x01]);
    let unknown = &records[2..];
    assert_eq!(profile.split_extended_data(&records).unsplit, unknown);
    assert_eq!(numbers(&profile, unknown), [0u8; 0]);
    assert_eq!(profile.split_extended_data(unknown).unsplit, unknown);
}

#[test]
fn a_record_cut_short_or_sent_twice_is_not_split() {
    let profile = with_layouts(BOTH_RECORDS).unwrap();
    let whole = [0x02, 0x00, 0x01, 0x02, 0xAA, 0xBB, 0x68, 0x98, 0x0A, 0x26];
    assert_eq!(numbers(&profile, &whole), [0x02]);
    assert_eq!(profile.split_extended_data(&whole).unsplit, [0u8; 0]);
    for end in 0..whole.len() {
        let split = profile.split_extended_data(&whole[..end]);
        assert!(split.records.is_empty(), "{end}: {split:?}");
        assert_eq!(split.unsplit, &whole[..end]);
    }
    // A module sends each record once, so a repeat means the bytes were split wrongly.
    let split = profile.split_extended_data(&[0x01, 0x05, 0x01, 0x06]);
    assert_eq!(split.records.len(), 1);
    assert_eq!(split.unsplit, [0x01, 0x06]);
}

#[test]
fn a_profile_without_layouts_splits_nothing() {
    let profile = with_layouts("").unwrap();
    let records = [0x01, 0x06, 0xFE];
    assert_eq!(numbers(&profile, &records), [0u8; 0]);
    assert_eq!(profile.split_extended_data(&records).unsplit, records);
}

#[test]
fn a_date_the_calendar_or_the_clock_does_not_have_stays_raw() {
    // The first and last that fit, and 29 February in a leap year.
    assert_eq!(date([0x00, 0x42, 0x00, 0x00]), Some([2000, 1, 1, 0, 0, 0]));
    assert_eq!(
        date([0xFF, 0x3F, 0x7E, 0xFB]),
        Some([2063, 12, 31, 23, 59, 59])
    );
    assert_eq!(
        date(packed([28, 2, 29, 0, 0, 0])),
        Some([2028, 2, 29, 0, 0, 0])
    );
    // Never set.
    assert_eq!(date([0x00; 4]), None);
    assert_eq!(date([0xFF; 4]), None);
    for fields in [
        [26, 0, 1, 0, 0, 0],
        [26, 13, 1, 0, 0, 0],
        [26, 1, 0, 0, 0, 0],
        [26, 2, 29, 0, 0, 0],
        [28, 2, 30, 0, 0, 0],
        [26, 4, 31, 0, 0, 0],
        [26, 1, 1, 24, 0, 0],
        [26, 1, 1, 0, 60, 0],
        [26, 1, 1, 0, 0, 60],
    ] {
        assert_eq!(date(packed(fields)), None, "{fields:?}");
    }
}

#[test]
fn a_bad_date_leaves_the_other_fields_and_records_split() {
    let profile = with_layouts(BOTH_RECORDS).unwrap();
    // 30 February 2026.
    let date = packed([26, 2, 30, 0, 40, 38]);
    let records = [
        &[0x02, 0x00, 0x01, 0x02, 0xAA, 0xBB][..],
        &date,
        &[0x01, 0x05],
    ]
    .concat();
    let split = profile.split_extended_data(&records);
    let [second, first] = split.records.as_slice() else {
        panic!("{split:?}");
    };
    assert_eq!(
        second.fields,
        [
            ("distance", FieldValue::Number(258)),
            ("unknown", FieldValue::Raw(&[0xAA, 0xBB])),
            ("date", FieldValue::Raw(&date)),
        ]
    );
    assert_eq!(first.fields, [("count", FieldValue::Number(5))]);
    assert_eq!(split.unsplit, [0u8; 0]);
}

#[test]
fn a_layout_reads_from_the_profile_as_written() {
    let profile = with_layouts(BOTH_RECORDS).unwrap();
    assert_eq!(profile.extended_data.len(), 2);
    assert_eq!(
        profile.extended_data[0],
        ExtendedRecord {
            number: 0x01,
            fields: vec![RecordField {
                name: "count".to_owned(),
                length: 1,
                decode: FieldDecode::Number,
            }],
        }
    );
}

#[test]
fn rejects_a_record_number_that_is_not_one_record_or_is_listed_twice() {
    let field = r#"{ name = "count", length = 1, decode = "number" }"#;
    // 0xFE and 0xFF ask for several records, so no record has that number.
    for number in [0xFE, 0xFF] {
        assert_eq!(
            one_record(&number.to_string(), field).unwrap_err(),
            ProfileError::ExtendedRecord(number)
        );
    }
    for number in [0x00, 0xFD] {
        assert!(one_record(&number.to_string(), field).is_ok());
    }
    assert_eq!(
        with_layouts(&format!("{BOTH_RECORDS}{BOTH_RECORDS}")).unwrap_err(),
        ProfileError::ExtendedRecord(0x01)
    );
}

#[test]
fn rejects_a_record_with_no_fields_or_two_of_one_name() {
    let twice = r#"{ name = "count", length = 1, decode = "number" },
        { name = "Count", length = 1, decode = "hex" }"#;
    for fields in ["", twice] {
        assert_eq!(
            one_record("0x02", &fields.replace('\n', " ")).unwrap_err(),
            ProfileError::ExtendedRecordFields(0x02),
            "{fields:?}"
        );
    }
}

#[test]
fn rejects_a_field_length_its_decode_cannot_take() {
    let field = |length: u32, decode: &str| {
        one_record(
            "0x02",
            &format!("{{ name = \"value\", length = {length}, decode = \"{decode}\" }}"),
        )
    };
    for (length, decode) in [
        (0, "number"),
        (5, "number"),
        (0, "hex"),
        (3, "vag_time"),
        (5, "vag_time"),
    ] {
        assert_eq!(
            field(length, decode).unwrap_err(),
            ProfileError::ExtendedFieldLength {
                record: 0x02,
                field: "value".to_owned(),
            },
            "{decode} of {length}"
        );
    }
    for (length, decode) in [(1, "number"), (4, "number"), (255, "hex"), (4, "vag_time")] {
        assert!(field(length, decode).is_ok(), "{decode} of {length}");
    }
}

#[test]
fn a_field_name_follows_the_rules_of_the_other_names() {
    let named = |name: &str| {
        one_record(
            "0x02",
            &format!("{{ name = \"{name}\", length = 1, decode = \"number\" }}"),
        )
        .unwrap_err()
    };
    assert_eq!(named(" "), ProfileError::EmptyName);
    assert_eq!(named("count "), ProfileError::PaddedName("count ".into()));
    let control = ProfileError::ControlName("\u{1b}[2J".into());
    assert_eq!(named("\\u001b[2J"), control);
}

#[test]
fn a_layout_takes_no_other_key_and_no_other_decode() {
    for fields in [
        r#"{ name = "count", length = 1, decode = "text" }"#,
        r#"{ name = "count", length = 1, decode = "number", unit = "km" }"#,
        r#"{ name = "count", decode = "number" }"#,
    ] {
        assert!(
            matches!(one_record("0x02", fields), Err(ProfileError::Toml(_))),
            "{fields}"
        );
    }
}

#[test]
fn a_hand_built_layout_that_does_not_validate_still_splits_without_a_panic() {
    let mut profile = with_layouts(BOTH_RECORDS).unwrap();
    profile.extended_data = [
        (0x01, 5, FieldDecode::Number),
        (0x02, 3, FieldDecode::VagTime),
        (0x03, 0, FieldDecode::Number),
    ]
    .into_iter()
    .map(|(number, length, decode)| ExtendedRecord {
        number,
        fields: vec![RecordField {
            name: "value".to_owned(),
            length,
            decode,
        }],
    })
    .collect();
    let records = [0x01, 1, 2, 3, 4, 5, 0x02, 6, 7, 8, 0x03];
    let split = profile.split_extended_data(&records);
    let values: Vec<_> = split.records.iter().map(|r| r.fields[0].1).collect();
    assert_eq!(
        values,
        [&records[1..6], &records[7..10], &[]].map(FieldValue::Raw)
    );
    assert_eq!(split.unsplit, [0u8; 0]);
}

proptest! {
    #[test]
    fn splitting_any_bytes_accounts_for_each_of_them_once(
        records in prop::collection::vec(prop_oneof![Just(0x01u8), Just(0x02), any::<u8>()], 0..40),
    ) {
        let profile = with_layouts(BOTH_RECORDS).unwrap();
        let split = profile.split_extended_data(&records);
        let length = |number| match number {
            0x01 => 2,
            0x02 => 10,
            _ => panic!("{split:?}"),
        };
        let taken: usize = split.records.iter().map(|record| length(record.number)).sum();
        prop_assert_eq!(split.unsplit, &records[taken..]);
        prop_assert!(split.records.len() <= 2);
    }

    #[test]
    fn every_date_a_month_always_has_reads_back(
        year in 0u32..64, month in 1u32..=12, day in 1u32..=28,
        hour in 0u32..24, minute in 0u32..60, second in 0u32..60,
    ) {
        let want = [2000 + year, month, day, hour, minute, second];
        let got = date(packed([year, month, day, hour, minute, second]));
        prop_assert_eq!(got.map(|got| got.map(u32::from)), Some(want));
    }
}
