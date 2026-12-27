#![deny(unsafe_code)]
//! UTC timestamps and signed durations for the HSM.
//!
//! [`Timestamp`] and [`Duration`] are the time types that other crates store, hash, sign and
//! send, so their encodings are part of the persisted and wire formats. The audit hash chain
//! covers the text of each event's timestamp, webhook signatures cover the JSON of each event,
//! and stored keys, leases and slashing records embed both types.
//!
//! # Encodings
//!
//! | Form | Encoding | Example |
//! |---|---|---|
//! | [`Timestamp`] in serde and `Display` | RFC 3339 ending in `Z` | `2026-01-15T10:30:45.120Z` |
//! | [`Timestamp::to_rfc3339`] | RFC 3339 ending in `+00:00` | `2026-01-15T10:30:45.120+00:00` |
//! | [`Timestamp::to_compact`] | `YYYYMMDD_HHMMSS_mmm` | `20260115_103045_120` |
//! | [`Duration`] in serde | `[seconds, nanoseconds]`, nanoseconds never negative | `[-1, 500000000]` is −0.5 s |
//!
//! Fractional seconds take 0, 3, 6 or 9 digits, whichever is the shortest that is exact.
//! Changing any of this breaks existing audit chains and stored data. The tests pin every form
//! byte for byte.
//!
//! # Arithmetic
//!
//! Arithmetic saturates at the ends of each type's range. An absurd time-to-live gives an expiry
//! in the year 9999 instead of a panic, which would abort the server.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::{Add, AddAssign, Range, Sub};
use std::str::FromStr;
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, SignedDuration, Time, UtcDateTime};

/// The text is not a [`Timestamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected an RFC 3339 timestamp between the years 0000 and 9999")]
pub struct ParseTimestampError;

/// A UTC instant with nanosecond precision, between the years 0000 and 9999.
///
/// RFC 3339 covers exactly those years, so every value survives a round trip through text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(UtcDateTime);

impl Timestamp {
    /// `0000-01-01T00:00:00Z`
    pub const MIN: Self = match Date::from_calendar_date(0, Month::January, 1) {
        Ok(date) => Self(UtcDateTime::new(date, Time::MIDNIGHT)),
        Err(_) => unreachable!(),
    };

    /// `9999-12-31T23:59:59.999999999Z`
    pub const MAX: Self = Self(UtcDateTime::MAX);

    /// The current time.
    pub fn now() -> Self {
        Self(UtcDateTime::now())
    }

    /// The instant `seconds` after the Unix epoch, or `None` outside the supported years.
    pub fn from_unix_seconds(seconds: i64) -> Option<Self> {
        UtcDateTime::from_unix_timestamp(seconds)
            .ok()
            .and_then(Self::in_range)
    }

    /// Seconds since the Unix epoch, rounded down.
    pub fn unix_seconds(self) -> i64 {
        self.0.unix_timestamp()
    }

    /// RFC 3339 text with a `+00:00` offset, the spelling that the audit hash chain covers.
    pub fn to_rfc3339(self) -> String {
        format!("{}+00:00", WithoutOffset(self.0))
    }

    /// `YYYYMMDD_HHMMSS_mmm`, for file names that sort by time. Drops anything below a millisecond.
    pub fn to_compact(self) -> String {
        let (year, month, day) = self.0.to_calendar_date();
        let (hour, minute, second, millisecond) = self.0.as_hms_milli();
        let month = u8::from(month);
        format!("{year:04}{month:02}{day:02}_{hour:02}{minute:02}{second:02}_{millisecond:03}")
    }

    /// Reads the form written by [`Timestamp::to_compact`].
    pub fn from_compact(text: &str) -> Result<Self, ParseTimestampError> {
        let part = |range: Range<usize>| text.get(range).ok_or(ParseTimestampError);
        if text.len() != 19 || part(8..9)? != "_" || part(15..16)? != "_" {
            return Err(ParseTimestampError);
        }
        let (year, month, day) = (part(0..4)?, part(4..6)?, part(6..8)?);
        let (hour, minute, second) = (part(9..11)?, part(11..13)?, part(13..15)?);
        let millisecond = part(16..19)?;
        format!("{year}-{month}-{day}T{hour}:{minute}:{second}.{millisecond}Z").parse()
    }

    fn in_range(value: UtcDateTime) -> Option<Self> {
        (value >= Self::MIN.0).then_some(Self(value))
    }
}

/// RFC 3339 date and time without the offset, with the shortest exact fraction.
struct WithoutOffset(UtcDateTime);

impl fmt::Display for WithoutOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = self.0.to_calendar_date();
        let (hour, minute, second, nanosecond) = self.0.as_hms_nano();
        let month = u8::from(month);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )?;
        match nanosecond {
            0 => Ok(()),
            n if n % 1_000_000 == 0 => write!(f, ".{:03}", n / 1_000_000),
            n if n % 1_000 == 0 => write!(f, ".{:06}", n / 1_000),
            n => write!(f, ".{n:09}"),
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}Z", WithoutOffset(self.0))
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Reads RFC 3339 text with any offset and converts it to UTC.
///
/// `T`, `t` or a space may separate the date from the time. Digits past the nanosecond are
/// dropped. A leap second is read as the last nanosecond before it, because a [`Timestamp`]
/// counts Unix time and has no second 60.
impl FromStr for Timestamp {
    type Err = ParseTimestampError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // `Rfc3339` accepts any byte as the separator.
        if !matches!(text.as_bytes().get(10), Some(b'T' | b't' | b' ')) {
            return Err(ParseTimestampError);
        }
        OffsetDateTime::parse(text, &Rfc3339)
            .ok()
            // The offset can carry a time on the first or last day out of range.
            .and_then(OffsetDateTime::checked_to_utc)
            .and_then(Self::in_range)
            .ok_or(ParseTimestampError)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;

        impl de::Visitor<'_> for TextVisitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 timestamp")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Timestamp, E> {
                text.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TextVisitor)
    }
}

impl Add<Duration> for Timestamp {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self {
        Self(self.0.saturating_add(rhs.0)).max(Self::MIN)
    }
}

impl AddAssign<Duration> for Timestamp {
    fn add_assign(&mut self, rhs: Duration) {
        *self = *self + rhs;
    }
}

impl Sub<Duration> for Timestamp {
    type Output = Self;

    fn sub(self, rhs: Duration) -> Self {
        Self(self.0.saturating_sub(rhs.0)).max(Self::MIN)
    }
}

/// The time from `rhs` to `self`, negative when `rhs` is later.
impl Sub for Timestamp {
    type Output = Duration;

    fn sub(self, rhs: Self) -> Duration {
        Duration(self.0 - rhs.0)
    }
}

/// A signed length of time with nanosecond precision, up to `i64::MAX` milliseconds either way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(SignedDuration);

impl Duration {
    /// The longest negative duration.
    pub const MIN: Self = Self(SignedDuration::milliseconds(-i64::MAX));

    /// No time at all.
    pub const ZERO: Self = Self(SignedDuration::ZERO);

    /// The longest positive duration.
    pub const MAX: Self = Self(SignedDuration::milliseconds(i64::MAX));

    /// A number of milliseconds.
    pub fn milliseconds(milliseconds: i64) -> Self {
        Self::saturate(SignedDuration::milliseconds(milliseconds))
    }

    /// A number of seconds.
    pub fn seconds(seconds: i64) -> Self {
        Self::saturate(SignedDuration::seconds(seconds))
    }

    /// A number of minutes.
    pub fn minutes(minutes: i64) -> Self {
        Self::seconds(minutes.saturating_mul(60))
    }

    /// A number of hours.
    pub fn hours(hours: i64) -> Self {
        Self::seconds(hours.saturating_mul(3_600))
    }

    /// A number of 24-hour days.
    pub fn days(days: i64) -> Self {
        Self::seconds(days.saturating_mul(86_400))
    }

    /// A number of 7-day weeks.
    pub fn weeks(weeks: i64) -> Self {
        Self::seconds(weeks.saturating_mul(604_800))
    }

    /// Whole seconds, rounded toward zero.
    pub fn whole_seconds(self) -> i64 {
        self.0.whole_seconds()
    }

    /// The unsigned equivalent, or `None` when negative.
    pub fn to_std(self) -> Option<std::time::Duration> {
        self.0.try_into().ok()
    }

    fn saturate(value: SignedDuration) -> Self {
        Self(value).clamp(Self::MIN, Self::MAX)
    }
}

/// Saturates at [`Duration::MAX`].
impl From<std::time::Duration> for Duration {
    fn from(value: std::time::Duration) -> Self {
        SignedDuration::try_from(value).map_or(Self::MAX, Self::saturate)
    }
}

impl Add for Duration {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self::saturate(self.0.saturating_add(rhs.0))
    }
}

impl Sub for Duration {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self::saturate(self.0.saturating_sub(rhs.0))
    }
}

const NANOS_PER_SECOND: i32 = 1_000_000_000;

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // `time` gives both parts the same sign. The stored form keeps nanoseconds positive.
        let (seconds, nanos) = (self.0.whole_seconds(), self.0.subsec_nanoseconds());
        if nanos < 0 {
            (seconds - 1, nanos + NANOS_PER_SECOND).serialize(serializer)
        } else {
            (seconds, nanos).serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (seconds, nanos) = <(i64, i32)>::deserialize(deserializer)?;
        SignedDuration::seconds(seconds)
            .checked_add(SignedDuration::nanoseconds(nanos.into()))
            .map(Self)
            .filter(|value| {
                (0..NANOS_PER_SECOND).contains(&nanos) && (Self::MIN..=Self::MAX).contains(value)
            })
            .ok_or_else(|| de::Error::custom("duration out of range"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unix seconds, stored text, text under the audit hash, and file-name form.
    const INSTANTS: [(i64, &str, &str, &str); 9] = [
        (
            -62_167_219_200,
            "0000-01-01T00:00:00Z",
            "0000-01-01T00:00:00+00:00",
            "00000101_000000_000",
        ),
        (
            -1,
            "1969-12-31T23:59:59.500Z",
            "1969-12-31T23:59:59.500+00:00",
            "19691231_235959_500",
        ),
        (
            0,
            "1970-01-01T00:00:00Z",
            "1970-01-01T00:00:00+00:00",
            "19700101_000000_000",
        ),
        (
            951_782_400,
            "2000-02-29T00:00:00Z",
            "2000-02-29T00:00:00+00:00",
            "20000229_000000_000",
        ),
        (
            1_768_473_045,
            "2026-01-15T10:30:45.120Z",
            "2026-01-15T10:30:45.120+00:00",
            "20260115_103045_120",
        ),
        (
            1_768_473_045,
            "2026-01-15T10:30:45.000123Z",
            "2026-01-15T10:30:45.000123+00:00",
            "20260115_103045_000",
        ),
        (
            1_768_473_045,
            "2026-01-15T10:30:45.123456789Z",
            "2026-01-15T10:30:45.123456789+00:00",
            "20260115_103045_123",
        ),
        (
            1_768_473_045,
            "2026-01-15T10:30:45.000000100Z",
            "2026-01-15T10:30:45.000000100+00:00",
            "20260115_103045_000",
        ),
        (
            253_402_300_799,
            "9999-12-31T23:59:59.999999999Z",
            "9999-12-31T23:59:59.999999999+00:00",
            "99991231_235959_999",
        ),
    ];

    /// JSON, postcard bytes and whole seconds.
    const DURATIONS: [(&str, &[u8], i64); 5] = [
        ("[0,0]", &[0x00, 0x00], 0),
        ("[3600,0]", &[0xa0, 0x38, 0x00], 3_600),
        ("[1,500000000]", &[0x02, 0x80, 0x94, 0xeb, 0xdc, 0x03], 1),
        ("[-1,500000000]", &[0x01, 0x80, 0x94, 0xeb, 0xdc, 0x03], 0),
        ("[-2,500000000]", &[0x03, 0x80, 0x94, 0xeb, 0xdc, 0x03], -1),
    ];

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    #[test]
    fn timestamp_encodings_are_fixed() {
        for (seconds, stored, hashed, compact) in INSTANTS {
            let timestamp = at(stored);
            assert_eq!(timestamp.unix_seconds(), seconds, "{stored}");
            assert_eq!(timestamp.to_string(), stored);
            assert_eq!(format!("{timestamp:?}"), stored);
            assert_eq!(timestamp.to_rfc3339(), hashed);
            assert_eq!(at(hashed), timestamp);
            assert_eq!(timestamp.to_compact(), compact);

            let json = format!("\"{stored}\"");
            assert_eq!(serde_json::to_string(&timestamp).unwrap(), json);
            assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), timestamp);

            let mut binary = vec![u8::try_from(stored.len()).unwrap()];
            binary.extend_from_slice(stored.as_bytes());
            assert_eq!(postcard::to_allocvec(&timestamp).unwrap(), binary);
            assert_eq!(
                postcard::from_bytes::<Timestamp>(&binary).unwrap(),
                timestamp
            );
        }
    }

    #[test]
    fn duration_encodings_are_fixed() {
        for (json, binary, whole_seconds) in DURATIONS {
            let duration: Duration = serde_json::from_str(json).unwrap();
            assert_eq!(duration.whole_seconds(), whole_seconds, "{json}");
            assert_eq!(serde_json::to_string(&duration).unwrap(), json);
            assert_eq!(postcard::to_allocvec(&duration).unwrap(), binary);
            assert_eq!(postcard::from_bytes::<Duration>(binary).unwrap(), duration);
        }
    }

    #[test]
    fn durations_at_the_limits_round_trip() {
        for (limit, json) in [
            (Duration::MIN, "[-9223372036854776,193000000]"),
            (Duration::MAX, "[9223372036854775,807000000]"),
        ] {
            assert_eq!(serde_json::to_string(&limit).unwrap(), json);
            assert_eq!(serde_json::from_str::<Duration>(json).unwrap(), limit);
        }
        for json in [
            "[-9223372036854776,192999999]",
            "[9223372036854775,807000001]",
            "[9223372036854775807,0]",
            "[-9223372036854775808,0]",
            "[0,-1]",
            "[0,1000000000]",
        ] {
            assert!(serde_json::from_str::<Duration>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn reads_any_rfc3339_offset_and_separator() {
        let expected = at("2026-01-15T10:30:45.120Z");
        for text in [
            "2026-01-15t10:30:45.12z",
            "2026-01-15 10:30:45.120000000999Z",
            "2026-01-15T12:30:45.12+02:00",
            "2026-01-14T23:00:45.12-11:30",
        ] {
            assert_eq!(at(text), expected, "{text}");
        }
    }

    #[test]
    fn reads_a_leap_second_as_the_nanosecond_before_it() {
        let expected = at("2016-12-31T23:59:59.999999999Z");
        for text in ["2016-12-31T23:59:60Z", "2017-01-01T08:59:60.5+09:00"] {
            assert_eq!(at(text), expected, "{text}");
        }
    }

    #[test]
    fn refuses_text_outside_rfc3339() {
        for text in [
            "",
            "2026-01-15",
            "2026-01-15T10:30:45",
            "2026-01-15_10:30:45Z",
            "2026-01-15T10:30:45 UTC",
            "2026-01-15T10:30:45+0000",
            "2026-1-15T10:30:45Z",
            "2026-02-29T10:30:45Z",
            "2026-01-15T24:30:45Z",
            "2026-01-15T10:30:45.Z",
            // Second 60 where no leap second can be
            "2026-01-15T10:30:60Z",
            "2026-01-15T10:30:45Z ",
            "+2026-01-15T10:30:45Z",
            "1768473045",
            // In range as written, but not in UTC
            "0000-01-01T00:00:00+00:01",
            "9999-12-31T23:59:59-00:01",
        ] {
            assert_eq!(
                text.parse::<Timestamp>(),
                Err(ParseTimestampError),
                "{text:?}"
            );
        }
    }

    #[test]
    fn compact_form_round_trips_to_the_millisecond() {
        assert_eq!(
            Timestamp::from_compact("20260115_103045_120"),
            Ok(at("2026-01-15T10:30:45.120Z"))
        );
        for text in [
            "",
            "20260115_103045",
            "20260115_103045_12",
            "20260115_103045_1200",
            "20260115-103045-120",
            "20261315_103045_120",
            "2026011५_103045_1",
            "+0260115_103045_120",
        ] {
            assert_eq!(
                Timestamp::from_compact(text),
                Err(ParseTimestampError),
                "{text:?}"
            );
        }
    }

    #[test]
    fn unix_seconds_outside_the_supported_years_are_refused() {
        assert_eq!(
            Timestamp::from_unix_seconds(1_768_473_045),
            Some(at("2026-01-15T10:30:45Z"))
        );
        for seconds in [i64::MIN, -62_167_219_201, 253_402_300_800, i64::MAX] {
            assert_eq!(Timestamp::from_unix_seconds(seconds), None, "{seconds}");
        }
    }

    #[test]
    fn differences_are_signed() {
        let (early, late) = (at("2026-01-15T10:00:00Z"), at("2026-01-15T11:00:00.5Z"));
        assert_eq!((late - early).whole_seconds(), 3_600);
        assert_eq!((early - late).whole_seconds(), -3_600);
        assert_eq!(early + (late - early), late);
        assert_eq!(late - (late - early), early);
        assert_eq!(
            (late - early).to_std(),
            Some(std::time::Duration::from_millis(3_600_500))
        );
        assert_eq!((early - late).to_std(), None);
    }

    #[test]
    fn units_agree() {
        assert_eq!(Duration::weeks(1), Duration::days(7));
        assert_eq!(Duration::days(1), Duration::hours(24));
        assert_eq!(Duration::hours(1), Duration::minutes(60));
        assert_eq!(Duration::minutes(1), Duration::seconds(60));
        assert_eq!(Duration::seconds(1), Duration::milliseconds(1_000));
        assert_eq!(
            Duration::seconds(1),
            std::time::Duration::from_secs(1).into()
        );
    }

    #[test]
    fn arithmetic_saturates() {
        let now = Timestamp::now();
        for huge in [
            Duration::MAX,
            Duration::seconds(i64::MAX),
            Duration::weeks(i64::MAX),
            Duration::from(std::time::Duration::MAX),
            Duration::MAX + Duration::MAX,
        ] {
            assert_eq!(huge, Duration::MAX);
            assert_eq!(now + huge, Timestamp::MAX);
            assert_eq!(now - huge, Timestamp::MIN);
        }
        assert_eq!(Duration::days(i64::MIN), Duration::MIN);
        assert_eq!(Duration::MIN - Duration::MAX, Duration::MIN);
        assert_eq!(now + Duration::MIN, Timestamp::MIN);
        assert_eq!(now - Duration::MIN, Timestamp::MAX);

        let mut expiry = now;
        expiry += Duration::MAX;
        assert_eq!(expiry, Timestamp::MAX);
    }

    #[test]
    fn now_is_the_system_clock() {
        let unix = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
        };
        let before = unix();
        let now = Timestamp::now().unix_seconds();
        assert!((before..=unix()).contains(&now));
    }
}
