//! Dates: RFC 3339 date-times read into Datalog dates (seconds from
//! 1970-01-01T00:00:00Z, the instant in UTC, the fraction truncated), and
//! the core's own date-time for values given by callers.

use std::fmt;

/// A date-time as a caller gives it (a Python `datetime`): the wall-clock
/// time as seconds from 1970-01-01T00:00:00 in its own offset, the
/// microseconds, and the offset from UTC, None for a naive date-time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    pub local_seconds: i64,
    pub microsecond: u32,
    pub offset_seconds: Option<i32>,
}

impl DateTime {
    /// An aware date-time in UTC.
    pub fn from_unix(seconds: i64) -> Self {
        DateTime {
            local_seconds: seconds,
            microsecond: 0,
            offset_seconds: Some(0),
        }
    }

    /// The instant as seconds from the epoch, None when naive.
    pub fn unix_seconds(&self) -> Option<i64> {
        self.offset_seconds
            .map(|offset| self.local_seconds - i64::from(offset))
    }
}

/// Why a date-time is not a Datalog date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateError {
    /// Not an RFC 3339 date-time (section 5.6), or a naive date-time.
    Invalid,
    /// Before 1970-01-01T00:00:00Z, or a UTC date after year 9999.
    OutOfRange,
}

impl fmt::Display for DateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DateError::Invalid => write!(formatter, "not an RFC 3339 date-time"),
            DateError::OutOfRange => write!(formatter, "date-time out of range"),
        }
    }
}

/// The parts of an RFC 3339 date-time text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDateTime {
    pub date_time: DateTime,
    /// The digits after the point, empty without a fraction.
    pub fraction: String,
}

/// Reads `YYYY-MM-DDThh:mm:ss[.fraction](Z|+hh:mm|-hh:mm)`, `T` and `Z` in
/// either case, offset hours 00 to 23 and minutes 00 to 59; the date and
/// time must exist (no year 0, no second 60).
pub fn parse_rfc3339(text: &str) -> Result<ParsedDateTime, DateError> {
    let bytes = text.as_bytes();
    let digits = |start: usize, length: usize| -> Result<i64, DateError> {
        let part = bytes.get(start..start + length).ok_or(DateError::Invalid)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return Err(DateError::Invalid);
        }
        Ok(part
            .iter()
            .fold(0, |value, digit| value * 10 + i64::from(digit - b'0')))
    };
    let expect = |index: usize, allowed: &[u8]| -> Result<(), DateError> {
        match bytes.get(index) {
            Some(byte) if allowed.contains(byte) => Ok(()),
            _ => Err(DateError::Invalid),
        }
    };

    let year = digits(0, 4)?;
    expect(4, b"-")?;
    let month = digits(5, 2)?;
    expect(7, b"-")?;
    let day = digits(8, 2)?;
    expect(10, b"Tt")?;
    let hour = digits(11, 2)?;
    expect(13, b":")?;
    let minute = digits(14, 2)?;
    expect(16, b":")?;
    let second = digits(17, 2)?;

    let mut index = 19;
    let mut fraction = String::new();
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == start {
            return Err(DateError::Invalid);
        }
        fraction = text[start..index].to_owned();
    }

    let offset_seconds = match bytes.get(index) {
        Some(b'Z' | b'z') => {
            index += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let offset_hour = digits(index + 1, 2)?;
            expect(index + 3, b":")?;
            let offset_minute = digits(index + 4, 2)?;
            if offset_hour > 23 || offset_minute > 59 {
                return Err(DateError::Invalid);
            }
            let magnitude = (offset_hour * 3600 + offset_minute * 60) as i32;
            index += 6;
            if *sign == b'-' {
                -magnitude
            } else {
                magnitude
            }
        }
        _ => return Err(DateError::Invalid),
    };
    if index != bytes.len() {
        return Err(DateError::Invalid);
    }

    let is_valid = (1..=9999).contains(&year)
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 59;
    if !is_valid {
        return Err(DateError::Invalid);
    }

    let local_seconds =
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    let microsecond = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(6)
        .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'));
    Ok(ParsedDateTime {
        date_time: DateTime {
            local_seconds,
            microsecond,
            offset_seconds: Some(offset_seconds),
        },
        fraction,
    })
}

/// The Datalog date of an aware date-time: seconds from the epoch, the
/// fraction truncated.
pub fn to_datalog_date(date_time: &DateTime) -> Result<u64, DateError> {
    let seconds = date_time.unix_seconds().ok_or(DateError::Invalid)?;
    // year 9999 ends at this instant; Python's datetime stops there
    const END_OF_YEAR_9999: i64 = 253_402_300_800;
    if seconds >= END_OF_YEAR_9999 {
        return Err(DateError::OutOfRange);
    }
    u64::try_from(seconds).map_err(|_| DateError::OutOfRange)
}

/// The Datalog date of an RFC 3339 date-time text.
pub fn parse_datalog_date(text: &str) -> Result<u64, DateError> {
    to_datalog_date(&parse_rfc3339(text)?.date_time)
}

/// `YYYY-MM-DDThh:mm:ssZ` of a Datalog date.
pub fn format_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap_year(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// Howard Hinnant's algorithms: days from 1970-01-01 and back
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(parse_datalog_date("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(
            parse_datalog_date("2026-06-01t02:00:00.999+02:00"),
            parse_datalog_date("2026-06-01T00:00:00Z")
        );
        assert_eq!(
            parse_datalog_date("1969-12-31T23:59:59Z"),
            Err(DateError::OutOfRange)
        );
        assert_eq!(
            parse_datalog_date("9999-12-31T23:59:59-01:00"),
            Err(DateError::OutOfRange)
        );
        for text in [
            "0000-01-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00+05:60",
            "2026-01-01T00:00:00+0100",
            "2026-01-01T00:00:00,5Z",
            "2026-01-01T00:00:00",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00:00:00.Z",
        ] {
            assert_eq!(parse_datalog_date(text), Err(DateError::Invalid), "{text}");
        }
        assert_eq!(
            format_utc(parse_datalog_date("2024-02-29T12:34:56Z").unwrap()),
            "2024-02-29T12:34:56Z"
        );
    }
}
