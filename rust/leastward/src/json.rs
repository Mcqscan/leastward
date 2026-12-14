//! JSON values and the core's JSON reader.
//!
//! The reader keeps what the profile needs and serde_json drops: each
//! number's text (integers beyond 64 bits stay exact, `1e400` is read and
//! refused later as out of range, floats are rounded once, from the text),
//! the members of an object in their order (section 3.1: the expansion
//! budget, the rendering of refusals), lone UTF-16 surrogates (detected, not
//! decoded), duplicate member names and the nesting depth.
//!
//! It reads text as Python's `json.loads` does with the hooks of
//! `parse_request_body`, and refuses in the same order: a syntax error or a
//! duplicate name (when its object closes) at the point of the text where
//! it is met; then, once the whole text is read, nesting deeper than
//! `MAX_DEPTH`, then a lone surrogate. Nesting deeper than
//! `HARD_MAX_DEPTH` (Python's recursion limit) is refused where it is met.
//! Bytes are decoded as `json.loads` decodes them: UTF-8 (with or without a
//! byte order mark), UTF-16 or UTF-32 detected from the first bytes, and
//! surrogates written in the encoding kept as lone surrogates.

use std::fmt;

/// Deepest nesting of a request body: an object or array is one level more
/// than its deepest member.
pub const MAX_DEPTH: usize = 64;
/// Deepest nesting the reader builds, whatever the options: Python's
/// recursion limit, met while parsing.
pub const HARD_MAX_DEPTH: usize = 1000;
/// Most digits of an integer text (CPython's `int` digit limit).
pub const MAX_INTEGER_DIGITS: usize = 4300;

/// A JSON string, or a member name. A string that held a lone UTF-16
/// surrogate keeps its code units in WTF-8 (`surrogate_form`), and `text`
/// holds U+FFFD in place of each surrogate: two strings are equal only when
/// their code units are, so `"\ud800"` and `"\udbff"` are two names.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JsonString {
    text: String,
    surrogate_form: Option<Box<[u8]>>,
}

impl JsonString {
    pub fn new(text: impl Into<String>) -> Self {
        JsonString {
            text: text.into(),
            surrogate_form: None,
        }
    }

    /// A string that held a lone surrogate: `text` with U+FFFD in place of
    /// the surrogates, `wtf8` its code units in WTF-8 (UTF-8 where a lone
    /// surrogate is encoded as three bytes of its own).
    pub fn with_surrogate(text: impl Into<String>, wtf8: Vec<u8>) -> Self {
        JsonString {
            text: text.into(),
            surrogate_form: Some(wtf8.into_boxed_slice()),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn has_surrogate(&self) -> bool {
        self.surrogate_form.is_some()
    }
}

impl From<&str> for JsonString {
    fn from(text: &str) -> Self {
        JsonString::new(text)
    }
}

impl From<String> for JsonString {
    fn from(text: String) -> Self {
        JsonString::new(text)
    }
}

/// How a number's text is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NumberKind {
    /// JSON number text: integer syntax is an exact integer, anything else
    /// the binary64 nearest to it (as `json.loads` reads it).
    Json,
    /// An exact decimal (`1.5`, `1E+5`): a `Decimal` of a Python caller.
    Decimal,
    /// Beyond any finite value: an infinite float or a non-finite
    /// `Decimal` of a Python caller; refused as out of range.
    NonFinite,
}

/// A number and its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Number {
    text: String,
    kind: NumberKind,
}

impl Number {
    /// A number from JSON number text, which must match JSON's grammar.
    pub fn from_json_text(text: impl Into<String>) -> Self {
        Number {
            text: text.into(),
            kind: NumberKind::Json,
        }
    }

    /// An exact decimal from its text (`-12.5`, `1E+5`).
    pub fn from_decimal_text(text: impl Into<String>) -> Self {
        Number {
            text: text.into(),
            kind: NumberKind::Decimal,
        }
    }

    /// A number beyond any finite value.
    pub fn non_finite() -> Self {
        Number {
            text: "Infinity".to_owned(),
            kind: NumberKind::NonFinite,
        }
    }

    pub fn from_i64(value: i64) -> Self {
        Number::from_json_text(value.to_string())
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn kind(&self) -> &NumberKind {
        &self.kind
    }

    /// Whether the text is an integer of JSON (no fraction, no exponent):
    /// `json.loads` reads it as an exact `int`.
    pub fn is_integer_text(&self) -> bool {
        self.kind == NumberKind::Json && !self.text.contains(['.', 'e', 'E'])
    }

    /// The binary64 value: nearest to the text, infinite beyond.
    pub fn to_f64(&self) -> f64 {
        match self.kind {
            NumberKind::NonFinite => f64::INFINITY,
            _ => self.text.parse::<f64>().unwrap_or(f64::NAN),
        }
    }
}

/// An object: its members in order.
pub type Members = Vec<(JsonString, Value)>;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(JsonString),
    Array(Vec<Value>),
    Object(Members),
}

impl Value {
    pub fn string(text: impl Into<String>) -> Value {
        Value::String(JsonString::new(text))
    }

    pub fn as_object(&self) -> Option<&Members> {
        match self {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// The member of an object named `key`, None if absent or not an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()
            .and_then(|members| get_member(members, key))
    }

    /// The nesting depth: 0 for a scalar, one more per object or array.
    pub fn depth(&self) -> usize {
        let mut depth = 0;
        let mut pending = vec![(self, 1)];
        while let Some((value, level)) = pending.pop() {
            let children: Vec<&Value> = match value {
                Value::Object(members) => members.iter().map(|(_, child)| child).collect(),
                Value::Array(items) => items.iter().collect(),
                _ => continue,
            };
            depth = depth.max(level);
            pending.extend(children.into_iter().map(|child| (child, level + 1)));
        }
        depth
    }

    /// Whether a string or member name of the value holds a lone surrogate.
    pub fn holds_surrogate(&self) -> bool {
        match self {
            Value::String(text) => text.has_surrogate(),
            Value::Array(items) => items.iter().any(Value::holds_surrogate),
            Value::Object(members) => members
                .iter()
                .any(|(key, child)| key.has_surrogate() || child.holds_surrogate()),
            _ => false,
        }
    }
}

/// The value of the member named `key`, the last one if there are several.
pub fn get_member<'a>(members: &'a Members, key: &str) -> Option<&'a Value> {
    members
        .iter()
        .rev()
        .find(|(name, _)| name.as_str() == key)
        .map(|(_, value)| value)
}

/// Sets the member named `key`: in place if present, appended otherwise
/// (as a Python dict assignment).
pub fn set_member(members: &mut Members, key: &str, value: Value) {
    match members.iter_mut().find(|(name, _)| name.as_str() == key) {
        Some((_, slot)) => *slot = value,
        None => members.push((JsonString::new(key), value)),
    }
}

/// Why a text is not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Not JSON (`NaN` and `Infinity` included), or bytes that do not decode.
    Syntax { message: String, offset: usize },
    /// An object holds two members of this name.
    DuplicateName(String),
    /// Nested deeper than the limit.
    TooDeep,
    /// A string or member name holds a lone UTF-16 surrogate.
    Surrogate,
}

impl fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Syntax { message, offset } => {
                write!(formatter, "not JSON: {message} at byte {offset}")
            }
            ReadError::DuplicateName(name) => {
                let quoted = crate::projection::python_str_repr(name);
                write!(formatter, "duplicate member name {quoted}")
            }
            ReadError::TooDeep => write!(formatter, "nested deeper than the limit"),
            ReadError::Surrogate => write!(formatter, "a string holds a UTF-16 surrogate"),
        }
    }
}

impl std::error::Error for ReadError {}

/// What the reader refuses besides syntax errors.
#[derive(Clone, Debug)]
pub struct ReadOptions {
    /// Refuse two members of the same name in one object; otherwise the
    /// last one wins, in the place of the first (as `json.loads`).
    pub refuse_duplicates: bool,
    /// Refuse nesting deeper than this, once the whole text is read.
    pub max_depth: Option<usize>,
    /// Refuse lone surrogates, once the whole text is read; otherwise keep
    /// them, flagged (`JsonString::has_surrogate`).
    pub refuse_surrogates: bool,
}

impl ReadOptions {
    /// The options of a request body (`parse_request_body`).
    pub fn request() -> Self {
        ReadOptions {
            refuse_duplicates: true,
            max_depth: Some(MAX_DEPTH),
            refuse_surrogates: true,
        }
    }

    /// Plain JSON, as `json.loads` without hooks reads it: duplicates
    /// merged, surrogates kept and flagged.
    pub fn lenient() -> Self {
        ReadOptions {
            refuse_duplicates: false,
            max_depth: None,
            refuse_surrogates: false,
        }
    }
}

/// Reads a JSON text.
pub fn read_str(text: &str, options: &ReadOptions) -> Result<Value, ReadError> {
    if text.starts_with('\u{feff}') {
        return Err(syntax("unexpected UTF-8 byte order mark", 0));
    }
    read_wtf8(text.as_bytes(), options)
}

/// Reads JSON bytes in the encoding `json.loads` detects (see the module
/// documentation).
pub fn read_bytes(data: &[u8], options: &ReadOptions) -> Result<Value, ReadError> {
    let wtf8 = decode(data)?;
    read_wtf8(&wtf8, options)
}

fn read_wtf8(data: &[u8], options: &ReadOptions) -> Result<Value, ReadError> {
    let mut reader = Reader {
        data,
        position: 0,
        options,
        max_depth_seen: 0,
        surrogate: false,
    };
    reader.skip_white_space();
    let value = reader.read_value(1)?;
    reader.skip_white_space();
    if reader.position != data.len() {
        return Err(syntax("extra data", reader.position));
    }

    if let Some(max_depth) = options.max_depth {
        if reader.max_depth_seen > max_depth {
            return Err(ReadError::TooDeep);
        }
    }
    if options.refuse_surrogates && reader.surrogate {
        return Err(ReadError::Surrogate);
    }
    Ok(value)
}

fn syntax(message: &str, offset: usize) -> ReadError {
    ReadError::Syntax {
        message: message.to_owned(),
        offset,
    }
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
    options: &'a ReadOptions,
    max_depth_seen: usize,
    surrogate: bool,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.data.get(self.position).copied()
    }

    fn skip_white_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.position += 1;
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), ReadError> {
        if self.data[self.position..].starts_with(literal) {
            self.position += literal.len();
            Ok(())
        } else {
            Err(syntax("expecting value", self.position))
        }
    }

    /// Reads a value at `depth` (its level if it is a container).
    fn read_value(&mut self, depth: usize) -> Result<Value, ReadError> {
        match self.peek() {
            Some(b'{') => self.read_object(depth),
            Some(b'[') => self.read_array(depth),
            Some(b'"') => Ok(Value::String(self.read_string()?)),
            Some(b't') => self.expect_literal(b"true").map(|_| Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false").map(|_| Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null").map(|_| Value::Null),
            Some(b'-' | b'0'..=b'9') => self.read_number(),
            _ => Err(syntax("expecting value", self.position)),
        }
    }

    fn enter(&mut self, depth: usize) -> Result<(), ReadError> {
        if depth > HARD_MAX_DEPTH {
            return Err(ReadError::TooDeep);
        }
        self.max_depth_seen = self.max_depth_seen.max(depth);
        Ok(())
    }

    fn read_object(&mut self, depth: usize) -> Result<Value, ReadError> {
        self.enter(depth)?;
        self.position += 1;
        let mut members: Members = Vec::new();
        self.skip_white_space();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Value::Object(members));
        }

        loop {
            self.skip_white_space();
            if self.peek() != Some(b'"') {
                return Err(syntax(
                    "expecting property name enclosed in double quotes",
                    self.position,
                ));
            }
            let key = self.read_string()?;
            self.skip_white_space();
            if self.peek() != Some(b':') {
                return Err(syntax("expecting ':' delimiter", self.position));
            }
            self.position += 1;
            self.skip_white_space();
            let value = self.read_value(depth + 1)?;
            members.push((key, value));
            self.skip_white_space();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    break;
                }
                _ => return Err(syntax("expecting ',' delimiter", self.position)),
            }
        }

        Ok(Value::Object(self.merge_duplicates(members)?))
    }

    /// Refuses or merges members of the same name, once the object closes.
    fn merge_duplicates(&self, members: Members) -> Result<Members, ReadError> {
        let mut merged: Members = Vec::with_capacity(members.len());
        let mut seen = std::collections::HashSet::new();
        for (key, value) in members {
            if seen.insert(key.clone()) {
                merged.push((key, value));
            } else if self.options.refuse_duplicates {
                return Err(ReadError::DuplicateName(key.as_str().to_owned()));
            } else if let Some(slot) = merged.iter_mut().find(|(name, _)| *name == key) {
                slot.1 = value;
            }
        }
        Ok(merged)
    }

    fn read_array(&mut self, depth: usize) -> Result<Value, ReadError> {
        self.enter(depth)?;
        self.position += 1;
        let mut items = Vec::new();
        self.skip_white_space();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Value::Array(items));
        }

        loop {
            self.skip_white_space();
            items.push(self.read_value(depth + 1)?);
            self.skip_white_space();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(syntax("expecting ',' delimiter", self.position)),
            }
        }
    }

    fn read_digits(&mut self) -> usize {
        let start = self.position;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position += 1;
        }
        self.position - start
    }

    fn read_number(&mut self) -> Result<Value, ReadError> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        let integer_start = self.position;
        let integer_digits = self.read_digits();
        // `-Infinity` and a lone `-` are not numbers
        if integer_digits == 0 {
            return Err(syntax("expecting value", start));
        }
        // a leading zero ends the number: `01` is `0` followed by extra data
        if self.data[integer_start] == b'0' {
            self.position = integer_start + 1;
        }

        let mut is_integer = true;
        if self.peek() == Some(b'.')
            && matches!(self.data.get(self.position + 1), Some(b'0'..=b'9'))
        {
            self.position += 1;
            self.read_digits();
            is_integer = false;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mark = self.position;
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if self.read_digits() == 0 {
                // not an exponent: the number ends before the `e`
                self.position = mark;
            } else {
                is_integer = false;
            }
        }

        let text =
            std::str::from_utf8(&self.data[start..self.position]).expect("number text is ASCII");
        if is_integer && text.trim_start_matches('-').len() > MAX_INTEGER_DIGITS {
            return Err(syntax("integer text too long", start));
        }
        Ok(Value::Number(Number::from_json_text(text)))
    }

    fn read_hex4(&mut self) -> Result<u32, ReadError> {
        let digits = self
            .data
            .get(self.position..self.position + 4)
            .ok_or_else(|| syntax("invalid \\uXXXX escape", self.position))?;
        let mut value = 0;
        for &digit in digits {
            let nibble = (digit as char)
                .to_digit(16)
                .ok_or_else(|| syntax("invalid \\uXXXX escape", self.position))?;
            value = value * 16 + nibble;
        }
        self.position += 4;
        Ok(value)
    }

    fn read_string(&mut self) -> Result<JsonString, ReadError> {
        let start = self.position;
        self.position += 1;
        let mut text = String::new();
        // the code units in WTF-8, kept from the first lone surrogate on
        let mut wtf8: Option<Vec<u8>> = None;
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| syntax("unterminated string", start))?;
            match byte {
                b'"' => {
                    self.position += 1;
                    break;
                }
                b'\\' => {
                    self.position += 1;
                    let escape = self
                        .peek()
                        .ok_or_else(|| syntax("unterminated string", start))?;
                    self.position += 1;
                    let character = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut code = self.read_hex4()?;
                            // a high surrogate pairs with an escaped low one
                            if (0xd800..=0xdbff).contains(&code)
                                && self.data[self.position..].starts_with(b"\\u")
                            {
                                let mark = self.position;
                                self.position += 2;
                                let low = self.read_hex4()?;
                                if (0xdc00..=0xdfff).contains(&low) {
                                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                } else {
                                    self.position = mark;
                                }
                            }
                            match char::from_u32(code) {
                                Some(character) => character,
                                None => {
                                    let form = wtf8.get_or_insert_with(|| text.clone().into());
                                    push_wtf8(form, code);
                                    text.push('\u{fffd}');
                                    continue;
                                }
                            }
                        }
                        _ => return Err(syntax("invalid \\escape", self.position - 2)),
                    };
                    text.push(character);
                    if let Some(form) = &mut wtf8 {
                        push_wtf8(form, character as u32);
                    }
                }
                0x00..=0x1f => return Err(syntax("invalid control character", self.position)),
                _ => {
                    let length = utf8_length(byte);
                    let bytes = &self.data[self.position..self.position + length];
                    // a surrogate encoded in the input (decoded with surrogatepass)
                    if length == 3 && bytes[0] == 0xed && bytes[1] >= 0xa0 {
                        let form = wtf8.get_or_insert_with(|| text.clone().into());
                        form.extend_from_slice(bytes);
                        text.push('\u{fffd}');
                    } else {
                        text.push_str(std::str::from_utf8(bytes).expect("input is WTF-8"));
                        if let Some(form) = &mut wtf8 {
                            form.extend_from_slice(bytes);
                        }
                    }
                    self.position += length;
                }
            }
        }

        match wtf8 {
            Some(form) => {
                self.surrogate = true;
                Ok(JsonString::with_surrogate(text, form))
            }
            None => Ok(JsonString::new(text)),
        }
    }
}

fn utf8_length(lead: u8) -> usize {
    match lead {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

/// Decodes bytes as `json.loads` does (`json.detect_encoding`, then
/// `surrogatepass`), into WTF-8: UTF-8 where lone surrogates are encoded
/// as three bytes of their own.
fn decode(data: &[u8]) -> Result<Vec<u8>, ReadError> {
    let encoding = detect_encoding(data);
    match encoding {
        Encoding::Utf8 => {
            check_wtf8(data)?;
            Ok(data.to_vec())
        }
        Encoding::Utf8Bom => {
            check_wtf8(&data[3..])?;
            Ok(data[3..].to_vec())
        }
        Encoding::Utf16 { big_endian, skip } => {
            let body = &data[skip..];
            if !body.len().is_multiple_of(2) {
                return Err(syntax("truncated UTF-16 data", data.len()));
            }
            let unit_list: Vec<u16> = body
                .chunks(2)
                .map(|pair| {
                    if big_endian {
                        u16::from_be_bytes([pair[0], pair[1]])
                    } else {
                        u16::from_le_bytes([pair[0], pair[1]])
                    }
                })
                .collect();
            let mut output = Vec::with_capacity(unit_list.len());
            let mut index = 0;
            while index < unit_list.len() {
                let unit = u32::from(unit_list[index]);
                let next = unit_list.get(index + 1).map(|&next| u32::from(next));
                let code = match next {
                    Some(low)
                        if (0xd800..=0xdbff).contains(&unit)
                            && (0xdc00..=0xdfff).contains(&low) =>
                    {
                        index += 1;
                        0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00)
                    }
                    _ => unit,
                };
                push_wtf8(&mut output, code);
                index += 1;
            }
            Ok(output)
        }
        Encoding::Utf32 { big_endian, skip } => {
            let body = &data[skip..];
            if !body.len().is_multiple_of(4) {
                return Err(syntax("truncated UTF-32 data", data.len()));
            }
            let mut output = Vec::with_capacity(body.len());
            for quad in body.chunks(4) {
                let quad = [quad[0], quad[1], quad[2], quad[3]];
                let code = if big_endian {
                    u32::from_be_bytes(quad)
                } else {
                    u32::from_le_bytes(quad)
                };
                if code > 0x10ffff {
                    return Err(syntax("code point beyond U+10FFFF", 0));
                }
                push_wtf8(&mut output, code);
            }
            Ok(output)
        }
    }
}

enum Encoding {
    Utf8,
    Utf8Bom,
    Utf16 { big_endian: bool, skip: usize },
    Utf32 { big_endian: bool, skip: usize },
}

fn detect_encoding(data: &[u8]) -> Encoding {
    if data.starts_with(&[0x00, 0x00, 0xfe, 0xff]) {
        return Encoding::Utf32 {
            big_endian: true,
            skip: 4,
        };
    }
    if data.starts_with(&[0xff, 0xfe, 0x00, 0x00]) {
        return Encoding::Utf32 {
            big_endian: false,
            skip: 4,
        };
    }
    if data.starts_with(&[0xfe, 0xff]) {
        return Encoding::Utf16 {
            big_endian: true,
            skip: 2,
        };
    }
    if data.starts_with(&[0xff, 0xfe]) {
        return Encoding::Utf16 {
            big_endian: false,
            skip: 2,
        };
    }
    if data.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Encoding::Utf8Bom;
    }
    if data.len() >= 4 {
        if data[0] == 0 {
            return if data[1] != 0 {
                Encoding::Utf16 {
                    big_endian: true,
                    skip: 0,
                }
            } else {
                Encoding::Utf32 {
                    big_endian: true,
                    skip: 0,
                }
            };
        }
        if data[1] == 0 {
            return if data[2] != 0 || data[3] != 0 {
                Encoding::Utf16 {
                    big_endian: false,
                    skip: 0,
                }
            } else {
                Encoding::Utf32 {
                    big_endian: false,
                    skip: 0,
                }
            };
        }
    } else if data.len() == 2 {
        if data[0] == 0 {
            return Encoding::Utf16 {
                big_endian: true,
                skip: 0,
            };
        }
        if data[1] == 0 {
            return Encoding::Utf16 {
                big_endian: false,
                skip: 0,
            };
        }
    }
    Encoding::Utf8
}

fn push_wtf8(output: &mut Vec<u8>, code: u32) {
    match char::from_u32(code) {
        Some(character) => {
            let mut buffer = [0; 4];
            output.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
        }
        // a lone surrogate, encoded as UTF-8 would if it allowed it
        None => output.extend_from_slice(&[
            0xe0 | (code >> 12) as u8,
            0x80 | ((code >> 6) & 0x3f) as u8,
            0x80 | (code & 0x3f) as u8,
        ]),
    }
}

/// Checks UTF-8 that may hold encoded surrogates (Python's `surrogatepass`);
/// overlong forms and other invalid sequences are refused.
fn check_wtf8(data: &[u8]) -> Result<(), ReadError> {
    let mut index = 0;
    while index < data.len() {
        match std::str::from_utf8(&data[index..]) {
            Ok(_) => return Ok(()),
            Err(error) => {
                index += error.valid_up_to();
                let rest = &data[index..];
                let is_surrogate = rest.len() >= 3
                    && rest[0] == 0xed
                    && (0xa0..=0xbf).contains(&rest[1])
                    && (0x80..=0xbf).contains(&rest[2]);
                if !is_surrogate {
                    return Err(syntax("invalid UTF-8", index));
                }
                index += 3;
            }
        }
    }
    Ok(())
}

/// Whether two values are equal as Python compares the objects `json.loads`
/// gives: objects whatever their member order, numbers by value.
pub fn json_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => {
            let (left, right) = (
                crate::decimal::Decimal::from_number(left),
                crate::decimal::Decimal::from_number(right),
            );
            matches!((left, right), (Some(left), Some(right)) if left == right)
        }
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(a, b)| json_equal(a, b))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, value)| {
                    right
                        .iter()
                        .any(|(other_key, other)| other_key == key && json_equal(value, other))
                })
        }
        _ => left == right,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(text: &str) -> Result<Value, ReadError> {
        read_str(text, &ReadOptions::request())
    }

    #[test]
    fn numbers_keep_their_text() {
        let value = request("[1e400, 123456789012345678901234567890, -0, 0.1]").unwrap();
        let texts: Vec<&str> = value
            .as_array()
            .unwrap()
            .iter()
            .map(|item| match item {
                Value::Number(number) => number.text(),
                _ => "",
            })
            .collect();
        assert_eq!(
            texts,
            ["1e400", "123456789012345678901234567890", "-0", "0.1"]
        );
    }

    #[test]
    fn refusals() {
        assert!(matches!(request("NaN"), Err(ReadError::Syntax { .. })));
        assert!(matches!(
            request("-Infinity"),
            Err(ReadError::Syntax { .. })
        ));
        assert!(matches!(request("01"), Err(ReadError::Syntax { .. })));
        assert!(matches!(request("[1,]"), Err(ReadError::Syntax { .. })));
        assert!(matches!(request("\"\t\""), Err(ReadError::Syntax { .. })));
        assert_eq!(
            request(r#"{"a": 1, "a": 2}"#),
            Err(ReadError::DuplicateName("a".into()))
        );
        assert_eq!(request(r#"["\ud800"]"#), Err(ReadError::Surrogate));
        assert_eq!(request(r#"["\ud800x"]"#), Err(ReadError::Surrogate));
        assert!(request(r#"["\ud83d\ude00"]"#).is_ok());
        let deep = "[".repeat(65) + &"]".repeat(65);
        assert_eq!(request(&deep), Err(ReadError::TooDeep));
        let limit = "[".repeat(64) + &"]".repeat(64);
        assert!(request(&limit).is_ok());
        let too_deep = "[".repeat(5000);
        assert_eq!(request(&too_deep), Err(ReadError::TooDeep));
    }

    #[test]
    fn order_of_refusals() {
        // a syntax error anywhere wins over depth and surrogates
        let text = "[".repeat(70) + "\"\\ud800\"" + &"]".repeat(70) + "x";
        assert!(matches!(request(&text), Err(ReadError::Syntax { .. })));
        // depth before surrogates
        let text = "[".repeat(70) + "\"\\ud800\"" + &"]".repeat(70);
        assert_eq!(request(&text), Err(ReadError::TooDeep));
        // a duplicate closing before a syntax error wins
        assert!(matches!(
            request(r#"[{"a": 1, "a": 2}, x]"#),
            Err(ReadError::DuplicateName(_))
        ));
    }

    #[test]
    fn names_with_lone_surrogates_compare_by_code_units() {
        // other surrogates, or a surrogate and U+FFFD: two names
        for text in [
            r#"{"\ud800": 1, "\udbff": 2}"#,
            r#"{"a\ud800": 1, "a\udc00": 2}"#,
            r#"{"\ud800\ufffd": 1, "\ufffd\ud800": 2}"#,
            r#"{"\ud800": 1, "\ufffd": 2}"#,
        ] {
            assert_eq!(request(text), Err(ReadError::Surrogate), "{text}");
            let value = read_str(text, &ReadOptions::lenient()).unwrap();
            assert!(
                matches!(value, Value::Object(members) if members.len() == 2),
                "{text}"
            );
        }

        // the same surrogate, escaped or encoded: one name
        assert!(matches!(
            request(r#"{"\ud800": 1, "\ud800": 2}"#),
            Err(ReadError::DuplicateName(_))
        ));
        assert!(matches!(
            read_bytes(
                b"{\"\\ud800x\": 1, \"\xed\xa0\x80x\": 2}",
                &ReadOptions::request()
            ),
            Err(ReadError::DuplicateName(_))
        ));
    }

    #[test]
    fn bytes_in_other_encodings() {
        let utf16: Vec<u8> = "[\"é\"]"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        assert_eq!(
            read_bytes(&utf16, &ReadOptions::request()).unwrap(),
            Value::Array(vec![Value::string("é")])
        );
        let with_bom = [&[0xef, 0xbb, 0xbf][..], b"[1]"].concat();
        assert!(read_bytes(&with_bom, &ReadOptions::request()).is_ok());
        assert!(read_str("\u{feff}[1]", &ReadOptions::request()).is_err());
        assert_eq!(
            read_bytes(b"[\"\xed\xa0\x80\"]", &ReadOptions::request()),
            Err(ReadError::Surrogate)
        );
        assert!(matches!(
            read_bytes(b"[\"a\xc0\xa2\"]", &ReadOptions::request()),
            Err(ReadError::Syntax { .. })
        ));
    }

    #[test]
    fn members_keep_their_order() {
        let value = request(r#"{"y": 1, "x": 2}"#).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(keys, ["y", "x"]);
        let merged = read_str(r#"{"a": 1, "b": 2, "a": 3}"#, &ReadOptions::lenient()).unwrap();
        assert_eq!(
            merged.get("a"),
            Some(&Value::Number(Number::from_json_text("3")))
        );
        assert_eq!(merged.as_object().unwrap()[0].0.as_str(), "a");
    }
}
