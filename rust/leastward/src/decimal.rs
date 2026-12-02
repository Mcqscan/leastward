//! Exact decimals: sign, digits and exponent, never rounded.
//!
//! Numbers are scaled to millionths by shifting the exponent (section 2.4),
//! so a decimal of any length keeps its value: `too_precise` when a
//! non-zero digit is left after the point, `out_of_range` outside int64.
//! JSON numbers that are not integer text are first read as the binary64
//! nearest to them and written as their shortest decimal (ryu), as Python's
//! `Decimal(str(float))` does.

use std::cmp::Ordering;

use crate::json::{Number, NumberKind};

/// An exact decimal: `(-1)^negative * digits * 10^exponent`, `digits`
/// without leading or trailing zeros (empty for zero).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Decimal {
    negative: bool,
    digits: Vec<u8>,
    exponent: i64,
}

/// Why a number does not scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScaleError {
    TooPrecise,
    OutOfRange,
}

// exponents beyond are out of any range this module answers for
const EXPONENT_LIMIT: i64 = 1 << 40;

/// The most digits of a decimal of a Python caller written positionally, as
/// many as an integer text may hold (`json::MAX_INTEGER_DIGITS`): a
/// `Decimal` keeps its exponent (`1E+999999999`), so its positional text
/// could take gigabytes. Policies refuse longer decimals and messages quote
/// them by their text; scaling (`scale`) never writes them.
pub const MAX_DECIMAL_DIGITS: u64 = crate::json::MAX_INTEGER_DIGITS as u64;

impl Decimal {
    pub fn zero() -> Self {
        Decimal {
            negative: false,
            digits: Vec::new(),
            exponent: 0,
        }
    }

    /// Reads decimal text: `-?digits[.digits][(e|E)[+-]digits]`, or with
    /// digits only after the point (`.5`), as Python's `Decimal` reads it.
    pub fn parse(text: &str) -> Option<Self> {
        let (negative, rest) = match text.as_bytes().first()? {
            b'-' => (true, &text[1..]),
            b'+' => (false, &text[1..]),
            _ => (false, text),
        };
        let (mantissa, exponent_text) = match rest.find(['e', 'E']) {
            Some(index) => (&rest[..index], Some(&rest[index + 1..])),
            None => (rest, None),
        };
        let (integer_part, fraction_part) = match mantissa.find('.') {
            Some(index) => (&mantissa[..index], &mantissa[index + 1..]),
            None => (mantissa, ""),
        };
        let all_digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
        if integer_part.is_empty() && fraction_part.is_empty()
            || !all_digits(integer_part)
            || !all_digits(fraction_part)
        {
            return None;
        }

        let mut exponent: i64 = match exponent_text {
            None => 0,
            Some(text) => {
                let (sign, digits) = match text.as_bytes().first()? {
                    b'-' => (-1, &text[1..]),
                    b'+' => (1, &text[1..]),
                    _ => (1, text),
                };
                if digits.is_empty() || !all_digits(digits) {
                    return None;
                }
                let mut value: i64 = 0;
                for byte in digits.bytes() {
                    value = (value * 10 + i64::from(byte - b'0')).min(EXPONENT_LIMIT);
                }
                sign * value
            }
        };
        exponent -= fraction_part.len() as i64;
        let digits: Vec<u8> = integer_part
            .bytes()
            .chain(fraction_part.bytes())
            .map(|byte| byte - b'0')
            .collect();
        Some(Decimal::from_parts(negative, digits, exponent))
    }

    fn from_parts(negative: bool, mut digits: Vec<u8>, mut exponent: i64) -> Self {
        let leading = digits.iter().take_while(|&&digit| digit == 0).count();
        digits.drain(..leading);
        while digits.last() == Some(&0) {
            digits.pop();
            exponent += 1;
        }
        if digits.is_empty() {
            return Decimal::zero();
        }
        Decimal {
            negative,
            digits,
            exponent,
        }
    }

    /// The exact value of a number, None when it is not finite: integer
    /// text exactly, other JSON text as its binary64 value written
    /// shortest, a decimal exactly.
    pub fn from_number(number: &Number) -> Option<Self> {
        match number.kind() {
            NumberKind::NonFinite => None,
            NumberKind::Decimal => Decimal::parse(number.text()),
            NumberKind::Json if number.is_integer_text() => Decimal::parse(number.text()),
            NumberKind::Json => Decimal::from_f64(number.to_f64()),
        }
    }

    /// The value of a finite binary64 by its shortest decimal, None if not
    /// finite.
    pub fn from_f64(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        let mut buffer = ryu::Buffer::new();
        Decimal::parse(buffer.format_finite(value))
    }

    /// The exact value of a finite binary64 (every binary fraction is a
    /// finite decimal), None if not finite: Python's comparison of a float
    /// with an integer or a `Decimal`.
    pub fn from_f64_exact(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        let bits = value.to_bits();
        let biased = ((bits >> 52) & 0x7ff) as i64;
        let fraction = bits & ((1 << 52) - 1);
        let (mantissa, binary_exponent) = if biased == 0 {
            (fraction, -1074)
        } else {
            (fraction | 1 << 52, biased - 1075)
        };

        // little-endian decimal digits, multiplied in place
        let mut digits: Vec<u8> = mantissa
            .to_string()
            .bytes()
            .rev()
            .map(|byte| byte - b'0')
            .collect();
        let multiply = |digits: &mut Vec<u8>, factor: u8| {
            let mut carry = 0;
            for digit in digits.iter_mut() {
                let product = *digit * factor + carry;
                *digit = product % 10;
                carry = product / 10;
            }
            if carry > 0 {
                digits.push(carry);
            }
        };
        // m * 2^e = m * 5^-e * 10^e for e < 0
        let (factor, count, exponent) = if binary_exponent >= 0 {
            (2, binary_exponent, 0)
        } else {
            (5, -binary_exponent, binary_exponent)
        };
        for _ in 0..count {
            multiply(&mut digits, factor);
        }
        digits.reverse();
        Some(Decimal::from_parts(value < 0.0, digits, exponent))
    }

    /// The significant digits as text (empty for zero) and the position of
    /// the decimal point before them: the value is `0.DIGITS * 10^point`.
    pub fn significand(&self) -> (String, i64) {
        let digits = self
            .digits
            .iter()
            .map(|digit| (b'0' + digit) as char)
            .collect();
        (digits, self.digits.len() as i64 + self.exponent)
    }

    pub fn from_i64(value: i64) -> Self {
        Decimal::parse(&value.to_string()).expect("integer text")
    }

    /// The number of digits of the positional text (`to_positional`).
    pub fn positional_digit_count(&self) -> u64 {
        let length = self.digits.len() as u64;
        if self.exponent >= 0 {
            length + self.exponent as u64
        } else if length as i64 + self.exponent > 0 {
            length
        } else {
            // `0.` and the zeros before the digits
            1 + self.exponent.unsigned_abs()
        }
    }

    pub fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    pub fn is_negative(&self) -> bool {
        self.negative && !self.is_zero()
    }

    pub fn is_integral(&self) -> bool {
        self.exponent >= 0 || self.is_zero()
    }

    /// The value times 10^6 as an int64 (section 2.4).
    pub fn scale(&self) -> Result<i64, ScaleError> {
        self.shifted(6).to_i64_exact()
    }

    fn shifted(&self, places: i64) -> Decimal {
        if self.is_zero() {
            return Decimal::zero();
        }
        Decimal {
            exponent: self.exponent + places,
            ..self.clone()
        }
    }

    /// The value as an int64: `TooPrecise` if not integral, `OutOfRange`
    /// outside int64.
    pub fn to_i64_exact(&self) -> Result<i64, ScaleError> {
        if self.is_zero() {
            return Ok(0);
        }
        if self.exponent < 0 {
            return Err(ScaleError::TooPrecise);
        }
        // int64 has 19 digits
        if self.digits.len() as i64 + self.exponent > 19 {
            return Err(ScaleError::OutOfRange);
        }
        let mut magnitude: i128 = 0;
        for &digit in &self.digits {
            magnitude = magnitude * 10 + i128::from(digit);
        }
        magnitude *= 10_i128.pow(self.exponent as u32);
        let value = if self.negative { -magnitude } else { magnitude };
        i64::try_from(value).map_err(|_| ScaleError::OutOfRange)
    }

    /// The value as an integer, when integral and within int128.
    pub fn to_i128(&self) -> Option<i128> {
        if self.is_zero() {
            return Some(0);
        }
        if self.exponent < 0 || self.digits.len() as i64 + self.exponent > 38 {
            return None;
        }
        let mut magnitude: i128 = 0;
        for &digit in &self.digits {
            magnitude = magnitude * 10 + i128::from(digit);
        }
        magnitude *= 10_i128.pow(self.exponent as u32);
        Some(if self.negative { -magnitude } else { magnitude })
    }

    /// Positional text: no exponent, no trailing zero in the fraction, `0`
    /// for zero (Python's `format(value, "f")` without trailing zeros).
    pub fn to_positional(&self) -> String {
        if self.is_zero() {
            return "0".to_owned();
        }
        let digits: String = self
            .digits
            .iter()
            .map(|digit| (b'0' + digit) as char)
            .collect();
        let sign = if self.negative { "-" } else { "" };
        if self.exponent >= 0 {
            return format!("{sign}{digits}{}", "0".repeat(self.exponent as usize));
        }
        let point = digits.len() as i64 + self.exponent;
        if point > 0 {
            let (integer, fraction) = digits.split_at(point as usize);
            format!("{sign}{integer}.{fraction}")
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-point) as usize))
        }
    }
}

impl std::fmt::Display for Decimal {
    /// Positional text, or `digitsE+n` when the exponent is far from zero
    /// (a positional text could be gigabytes long).
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.exponent.abs() <= 64 {
            return formatter.write_str(&self.to_positional());
        }
        let digits: String = self
            .digits
            .iter()
            .map(|digit| (b'0' + digit) as char)
            .collect();
        let sign = if self.negative { "-" } else { "" };
        write!(formatter, "{sign}{digits}E{:+}", self.exponent)
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let sign = |value: &Decimal| {
            if value.is_zero() {
                0
            } else if value.negative {
                -1
            } else {
                1
            }
        };
        let (left_sign, right_sign) = (sign(self), sign(other));
        if left_sign != right_sign || left_sign == 0 {
            return left_sign.cmp(&right_sign);
        }
        // same sign: compare magnitudes by the position of the first digit
        let magnitude = {
            let left_top = self.digits.len() as i64 + self.exponent;
            let right_top = other.digits.len() as i64 + other.exponent;
            left_top.cmp(&right_top).then_with(|| {
                let length = self.digits.len().max(other.digits.len());
                let digit = |value: &Decimal, index: usize| *value.digits.get(index).unwrap_or(&0);
                (0..length)
                    .map(|index| digit(self, index).cmp(&digit(other, index)))
                    .find(|ordering| ordering.is_ne())
                    .unwrap_or(Ordering::Equal)
            })
        };
        if left_sign < 0 {
            magnitude.reverse()
        } else {
            magnitude
        }
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scale(text: &str) -> Result<i64, ScaleError> {
        Decimal::parse(text).unwrap().scale()
    }

    #[test]
    fn scaling() {
        assert_eq!(scale("12.5"), Ok(12_500_000));
        assert_eq!(scale("-0.000001"), Ok(-1));
        assert_eq!(scale("0.0000001"), Err(ScaleError::TooPrecise));
        assert_eq!(scale("1E+5"), Ok(100_000_000_000));
        assert_eq!(scale("-0.0"), Ok(0));
        assert_eq!(scale("9223372036854.775807"), Ok(i64::MAX));
        assert_eq!(scale("-9223372036854.775808"), Ok(i64::MIN));
        assert_eq!(scale("9223372036854.775808"), Err(ScaleError::OutOfRange));
        // the known case of the 28-digit context: exact, so too precise
        assert_eq!(
            scale("12345678901234567890123.0000001"),
            Err(ScaleError::TooPrecise)
        );
        assert_eq!(
            scale("1.00000000000000000000000000001"),
            Err(ScaleError::TooPrecise)
        );
        assert_eq!(
            scale("1e999999999999999999999"),
            Err(ScaleError::OutOfRange)
        );
    }

    #[test]
    fn floats_by_their_shortest_text() {
        let number = Number::from_json_text("0.1000000000000000055511151231257827");
        assert_eq!(Decimal::from_number(&number), Decimal::parse("0.1"));
        assert_eq!(Decimal::from_number(&Number::from_json_text("1e400")), None);
        let big = Number::from_json_text("123456789012345678901234567890");
        assert_eq!(
            Decimal::from_number(&big).unwrap().to_positional(),
            "123456789012345678901234567890"
        );
    }

    #[test]
    fn positional_digit_count() {
        let count = |text: &str| Decimal::parse(text).unwrap().positional_digit_count();
        assert_eq!(count("1E+4299"), 4300);
        assert_eq!(count("-12.5"), 3);
        assert_eq!(count("0.05"), 3);
        assert_eq!(count("1E-4299"), 4300);
        assert_eq!(count("0E+999999999999"), 0);
        assert!(count("1E+999999999999") > MAX_DECIMAL_DIGITS);
        assert_eq!(scale("1E-999999999999"), Err(ScaleError::TooPrecise));
    }

    #[test]
    fn order_and_text() {
        let parse = |text| Decimal::parse(text).unwrap();
        assert!(parse("-2") < parse("-1.5"));
        assert!(parse("0.001") < parse("0.01"));
        assert!(parse("10") > parse("9.99"));
        assert_eq!(parse("007.50").to_positional(), "7.5");
        assert_eq!(parse("1E+3").to_positional(), "1000");
        assert_eq!(parse("-0.0005").to_positional(), "-0.0005");
        assert!(parse("5.0").is_integral());
        assert_eq!(parse("1.0"), parse("1"));
    }
}
