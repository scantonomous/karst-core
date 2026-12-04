//! UTC timestamps with second precision, written as RFC 3339 (`2026-11-10T14:39:40Z`).
//!
//! Hand-written: the model needs only this one format, and no date crate
//! is in the reviewed set. Dates are proleptic Gregorian, using Howard Hinnant's civil-date
//! algorithms (<https://howardhinnant.github.io/date_algorithms.html>).

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 1970-01-01T00:00:00Z.
const MIN_SECONDS: i64 = 0;
/// 9999-12-31T23:59:59Z, the last instant with a four-digit year.
const MAX_SECONDS: i64 = 253_402_300_799;
const SECONDS_PER_DAY: i64 = 86_400;

/// An instant between 1970-01-01T00:00:00Z and 9999-12-31T23:59:59Z, to the second.
/// Orders by instant. Its only text form is `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimestampError {
    /// Seconds before 1970 or after year 9999.
    OutOfRange(i64),
    /// Text that is not exactly `YYYY-MM-DDTHH:MM:SSZ` with a real date and time.
    Malformed(&'static str),
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange(secs) => {
                write!(f, "timestamp {secs} is outside 1970-01-01..=9999-12-31")
            }
            Self::Malformed(problem) => write!(
                f,
                "invalid timestamp: {problem} (expected YYYY-MM-DDTHH:MM:SSZ)"
            ),
        }
    }
}

impl std::error::Error for TimestampError {}

impl Timestamp {
    /// 1970-01-01T00:00:00Z, the earliest timestamp.
    pub const EPOCH: Self = Self(0);

    pub fn from_unix_seconds(secs: i64) -> Result<Self, TimestampError> {
        if (MIN_SECONDS..=MAX_SECONDS).contains(&secs) {
            Ok(Self(secs))
        } else {
            Err(TimestampError::OutOfRange(secs))
        }
    }

    pub const fn unix_seconds(self) -> i64 {
        self.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // In range, so both parts are non-negative and the year has four digits.
        let (year, month, day) = civil_from_days(self.0.div_euclid(SECONDS_PER_DAY));
        let secs = self.0.rem_euclid(SECONDS_PER_DAY);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60
        )
    }
}

impl FromStr for Timestamp {
    type Err = TimestampError;

    fn from_str(text: &str) -> Result<Self, TimestampError> {
        let b = text.as_bytes();
        if b.len() != 20 {
            return Err(TimestampError::Malformed("wrong length"));
        }
        for (at, sep) in [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ] {
            if b[at] != sep {
                return Err(TimestampError::Malformed("wrong separator"));
            }
        }
        let year = digits(&b[0..4])?;
        let month = digits(&b[5..7])?;
        let day = digits(&b[8..10])?;
        let hour = digits(&b[11..13])?;
        let minute = digits(&b[14..16])?;
        let second = digits(&b[17..19])?;
        if !(1..=12).contains(&month) {
            return Err(TimestampError::Malformed("no such month"));
        }
        if day < 1 || day > days_in_month(year, month) {
            return Err(TimestampError::Malformed("no such day"));
        }
        // No leap seconds: AWS reports none, and Unix time has none.
        if hour > 23 || minute > 59 || second > 59 {
            return Err(TimestampError::Malformed("no such time"));
        }
        let secs = days_from_civil(year, month, day) * SECONDS_PER_DAY
            + hour * 3600
            + minute * 60
            + second;
        Self::from_unix_seconds(secs)
    }
}

/// The value of ASCII decimal digits; anything else is an error.
fn digits(bytes: &[u8]) -> Result<i64, TimestampError> {
    bytes.iter().try_fold(0_i64, |acc, &b| {
        if b.is_ascii_digit() {
            Ok(acc * 10 + i64::from(b - b'0'))
        } else {
            Err(TimestampError::Malformed("expected a digit"))
        }
    })
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 of a valid proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The proleptic Gregorian date `days` after 1970-01-01, as (year, month, day).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TimestampVisitor;

        impl Visitor<'_> for TimestampVisitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a UTC timestamp like 2026-11-10T14:39:40Z")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Timestamp, E> {
                text.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TimestampVisitor)
    }
}

/// Exactly the strings `Timestamp::from_str` accepts, month lengths and leap years included,
/// so a value that passes schema validation elsewhere also loads here. Checked against Python's
/// calendar by scripts/tests/test_timestamp_pattern.py.
const SCHEMA_PATTERN: &str = concat!(
    "^(",
    // Any year from 1970, with a day every year has.
    "(19[7-9][0-9]|[2-9][0-9]{3})-",
    "((0[13578]|1[02])-(0[1-9]|[12][0-9]|3[01])",
    "|(0[469]|11)-(0[1-9]|[12][0-9]|30)",
    "|02-(0[1-9]|1[0-9]|2[0-8]))",
    // February 29 of a leap year: divisible by 4 but not by 100, or divisible by 400.
    "|(19(7[26]|8[048]|9[26])",
    "|[2-9][0-9](0[48]|[2468][048]|[13579][26])",
    "|([2468][048]|[3579][26])00)-02-29",
    ")T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z",
    // Ends the match at the end of the text; `$` would also match before a trailing newline in
    // Python and Java.
    r"(?![\s\S])",
);

impl JsonSchema for Timestamp {
    fn schema_name() -> Cow<'static, str> {
        "Timestamp".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        crate::schema::string_schema(
            "A UTC instant to the second, from 1970-01-01T00:00:00Z to 9999-12-31T23:59:59Z, \
             with no leap seconds.",
            // No `format: date-time`: it would admit leap seconds and offsets, which this type
            // rejects.
            SCHEMA_PATTERN,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KNOWN: [(&str, i64); 6] = [
        ("1970-01-01T00:00:00Z", 0),
        ("2000-02-29T12:00:00Z", 951_825_600),
        ("2026-11-10T14:39:40Z", 1_794_321_580),
        ("2100-02-28T23:59:59Z", 4_107_542_399),
        ("2400-02-29T00:00:00Z", 13_574_563_200),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ];

    #[test]
    fn known_instants() -> Result<(), Box<dyn std::error::Error>> {
        for (text, secs) in KNOWN {
            let t = Timestamp::from_unix_seconds(secs)?;
            assert_eq!(t.to_string(), text);
            assert_eq!(text.parse::<Timestamp>()?, t);
            assert_eq!(t.unix_seconds(), secs);
        }
        Ok(())
    }

    #[test]
    fn round_trips_across_the_range() -> Result<(), Box<dyn std::error::Error>> {
        // A fixed-seed LCG, so failures reproduce.
        let mut state: u64 = 0x5ca5_1200_cafe_f00d;
        for _ in 0..20_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let secs = i64::try_from((state >> 11) % 253_402_300_800)?;
            let t = Timestamp::from_unix_seconds(secs)?;
            let text = t.to_string();
            assert_eq!(text.parse::<Timestamp>()?, t, "{secs} -> {text}");
        }
        Ok(())
    }

    #[test]
    fn out_of_range_seconds_are_rejected() {
        assert!(Timestamp::from_unix_seconds(-1).is_err());
        assert!(Timestamp::from_unix_seconds(253_402_300_800).is_err());
        assert!(Timestamp::from_unix_seconds(i64::MIN).is_err());
        assert!(Timestamp::from_unix_seconds(i64::MAX).is_err());
    }

    #[test]
    fn text_other_than_the_one_form_is_rejected() {
        let cases = [
            ("2026-11-10T14:39:40", "wrong length"),
            ("2026-11-10T14:39:40.0Z", "wrong length"),
            ("2026-11-10 14:39:40Z", "wrong separator"),
            ("2026-11-10T14:39:40z", "wrong separator"),
            ("2026/11/10T14:39:40Z", "wrong separator"),
            ("2026-13-10T14:39:40Z", "no such month"),
            ("2026-00-10T14:39:40Z", "no such month"),
            ("2026-02-29T14:39:40Z", "no such day"),
            ("2100-02-29T00:00:00Z", "no such day"),
            ("2026-11-00T14:39:40Z", "no such day"),
            ("2026-11-10T24:00:00Z", "no such time"),
            ("2026-11-10T23:60:00Z", "no such time"),
            ("2026-11-10T23:59:60Z", "no such time"),
        ];
        for (text, problem) in cases {
            assert_eq!(
                text.parse::<Timestamp>(),
                Err(TimestampError::Malformed(problem)),
                "{text}"
            );
        }
        for text in [
            "+026-11-10T14:39:40Z",
            "2026-1a-10T14:39:40Z",
            "2026-11-10T14:3 :40Z",
        ] {
            assert!(
                matches!(text.parse::<Timestamp>(), Err(TimestampError::Malformed(_))),
                "{text}"
            );
        }
    }

    #[test]
    fn timestamps_order_by_instant() -> Result<(), Box<dyn std::error::Error>> {
        let a: Timestamp = "2026-11-09T23:59:59Z".parse()?;
        let b: Timestamp = "2026-11-10T00:00:00Z".parse()?;
        assert!(a < b);
        Ok(())
    }
}
