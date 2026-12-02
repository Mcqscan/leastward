//! Compressed text form of tokens (section 6.7).
//!
//! A token travels as text in one of two forms: plain, the URL-safe base64
//! of the serialized token; compressed, `leastward-deflate-2.` followed by
//! the URL-safe base64, without padding, of a raw DEFLATE stream of the
//! serialized token, compressed with the fixed dictionary of version 2.
//!
//! Reading inflates with `miniz_oxide`'s low-level decompressor into a
//! non-wrapping buffer that starts with the dictionary, so back-references
//! reach into it; the buffer ends one byte past `MAX_TOKEN_BYTES`, so the
//! cap is held by the buffer itself. Writing uses the core's own DEFLATE
//! writer (`deflate`). Both are free of `unsafe` code.
//!
//! Python behaviour kept where the profile is silent: base64 whose last
//! character has non-zero unused bits decodes (as CPython's
//! `urlsafe_b64decode`), and a plain text may carry `=` padding, even too
//! much of it.

mod deflate;

use std::fmt;

use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use miniz_oxide::inflate::core::{decompress, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;
use sha2::{Digest, Sha256};

/// The version of the compressed form this library writes.
pub const VERSION: u32 = 2;
/// The prefix of a compressed form of `VERSION`.
pub const PREFIX: &str = "leastward-deflate-2.";
/// The largest serialized token a compressed form may decompress to: every
/// authorization loads the whole token, so its size is a cost of its own.
pub const MAX_TOKEN_BYTES: usize = 128 << 10;
/// DEFLATE's window: bytes of a dictionary beyond it are never referred to.
pub const MAX_DICTIONARY_BYTES: usize = 1 << 15;
/// SHA-256 of the dictionary of version 2, as the profile states it.
pub const DICTIONARY_2_SHA256: &str =
    "21e98f98f4d3d73010c2a240b593abf0cd8bc691a4c5a5e21146ca37bc9b1d10";

const PREFIX_START: &str = "leastward-deflate-";
const DICTIONARY_2: &[u8] = include_bytes!("dictionary_2.bin");

/// Why a token's text does not decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenCompressionError {
    UnknownVersion(String),
    NotBase64,
    Corrupt,
    Truncated,
    DataAfterStream,
    PastCap,
}

impl fmt::Display for TokenCompressionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenCompressionError::UnknownVersion(version) => {
                write!(
                    formatter,
                    "unknown version of the compressed form: {version}"
                )
            }
            TokenCompressionError::NotBase64 => write!(formatter, "token is not URL-safe base64"),
            TokenCompressionError::Corrupt => write!(formatter, "corrupt compressed token"),
            TokenCompressionError::Truncated => write!(formatter, "truncated compressed token"),
            TokenCompressionError::DataAfterStream => {
                write!(formatter, "data after the end of the compressed token")
            }
            TokenCompressionError::PastCap => {
                write!(
                    formatter,
                    "compressed token decompresses past {MAX_TOKEN_BYTES} bytes"
                )
            }
        }
    }
}

impl std::error::Error for TokenCompressionError {}

/// The dictionary of a version, None if the version is unknown.
pub fn get_dictionary(version: u32) -> Option<&'static [u8]> {
    match version {
        2 => Some(DICTIONARY_2),
        _ => None,
    }
}

/// The SHA-256 of a dictionary, in lower-case hex.
pub fn get_dictionary_sha256(dictionary: &[u8]) -> String {
    Sha256::digest(dictionary)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The compressed form of a serialized token.
pub fn compress_token(data: &[u8]) -> String {
    let stream = deflate::compress(DICTIONARY_2, data);
    let mut text = String::with_capacity(PREFIX.len() + stream.len() * 4 / 3 + 4);
    text.push_str(PREFIX);
    encode_base64url(&stream, &mut text);
    text
}

/// The serialized token of a text of either form, unverified.
pub fn decompress_token(text: &str) -> Result<Vec<u8>, TokenCompressionError> {
    let Some(rest) = text.strip_prefix(PREFIX_START) else {
        return decode_base64url(text, true);
    };
    let digit_count = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count == 0 || rest.as_bytes().get(digit_count) != Some(&b'.') {
        // no version, or no `.` after it: not a compressed form
        return decode_base64url(text, true);
    }

    let version_text = &rest[..digit_count];
    let dictionary = match version_text.parse::<u32>() {
        Ok(version) if version.to_string() == version_text => get_dictionary(version),
        _ => None,
    }
    .ok_or_else(|| TokenCompressionError::UnknownVersion(version_text.to_owned()))?;
    let stream = decode_base64url(&rest[digit_count + 1..], false)?;
    inflate(dictionary, &stream)
}

/// Inflates a raw DEFLATE stream that may refer to `dictionary`.
fn inflate(dictionary: &[u8], stream: &[u8]) -> Result<Vec<u8>, TokenCompressionError> {
    let mut buffer = vec![0; dictionary.len() + MAX_TOKEN_BYTES + 1];
    buffer[..dictionary.len()].copy_from_slice(dictionary);
    let mut decompressor = DecompressorOxide::new();
    let (status, read, written) = decompress(
        &mut decompressor,
        stream,
        &mut buffer,
        dictionary.len(),
        TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    match status {
        TINFLStatus::Done => {}
        TINFLStatus::HasMoreOutput => return Err(TokenCompressionError::PastCap),
        TINFLStatus::NeedsMoreInput | TINFLStatus::FailedCannotMakeProgress => {
            return Err(TokenCompressionError::Truncated);
        }
        _ => return Err(TokenCompressionError::Corrupt),
    }
    // a stream of exactly the buffer's size ends with Done
    if written > MAX_TOKEN_BYTES {
        return Err(TokenCompressionError::PastCap);
    }
    if read != stream.len() {
        return Err(TokenCompressionError::DataAfterStream);
    }
    buffer.truncate(dictionary.len() + written);
    Ok(buffer.split_off(dictionary.len()))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_base64url(data: &[u8], output: &mut String) {
    for chunk in data.chunks(3) {
        let bits = chunk.iter().enumerate().fold(0u32, |bits, (index, &byte)| {
            bits | u32::from(byte) << (16 - 8 * index)
        });
        for index in 0..=chunk.len() {
            output.push(ALPHABET[(bits >> (18 - 6 * index) & 0x3f) as usize] as char);
        }
    }
}

/// Decodes URL-safe base64; `padded` allows up to two `=` at the end.
fn decode_base64url(text: &str, padded: bool) -> Result<Vec<u8>, TokenCompressionError> {
    let data = if padded {
        let stripped = text.trim_end_matches('=');
        if text.len() - stripped.len() > 2 {
            return Err(TokenCompressionError::NotBase64);
        }
        stripped
    } else {
        text
    };
    if data.len() % 4 == 1 {
        return Err(TokenCompressionError::NotBase64);
    }

    let mut output = Vec::with_capacity(data.len() * 3 / 4);
    for chunk in data.as_bytes().chunks(4) {
        let mut bits = 0u32;
        for (index, &character) in chunk.iter().enumerate() {
            let value = match character {
                b'A'..=b'Z' => character - b'A',
                b'a'..=b'z' => character - b'a' + 26,
                b'0'..=b'9' => character - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err(TokenCompressionError::NotBase64),
            };
            bits |= u32::from(value) << (18 - 6 * index);
        }
        // the unused bits of a partial group are ignored
        for index in 0..chunk.len() - 1 {
            output.push((bits >> (16 - 8 * index)) as u8);
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_is_the_profile_file() {
        let profile_file = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../spec/compression/dictionary_2.bin"
        ))
        .expect("the profile's dictionary");
        assert_eq!(DICTIONARY_2, profile_file.as_slice());
        assert_eq!(get_dictionary_sha256(DICTIONARY_2), DICTIONARY_2_SHA256);
    }

    #[test]
    fn base64() {
        assert_eq!(decode_base64url("AP", false), Ok(vec![0]));
        assert_eq!(decode_base64url("APA", false), Ok(vec![0, 0xf0]));
        assert_eq!(decode_base64url("AAAA==", true), Ok(vec![0, 0, 0]));
        assert_eq!(
            decode_base64url("AA==", false),
            Err(TokenCompressionError::NotBase64)
        );
        assert_eq!(
            decode_base64url("AAAAA", true),
            Err(TokenCompressionError::NotBase64)
        );
        assert_eq!(
            decode_base64url("AA===", true),
            Err(TokenCompressionError::NotBase64)
        );
        let mut text = String::new();
        encode_base64url(&[0xfb, 0xff, 0x01, 0x02], &mut text);
        assert_eq!(text, "-_8BAg");
        assert_eq!(
            decode_base64url(&text, false),
            Ok(vec![0xfb, 0xff, 0x01, 0x02])
        );
    }

    #[test]
    fn round_trips() {
        let sample_list: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            DICTIONARY_2[100..3000].to_vec(),
            (0..70_000u32)
                .map(|index| (index * 7919 % 251) as u8)
                .collect(),
            vec![0; 100_000],
            [DICTIONARY_2, DICTIONARY_2, b"tail"].concat(),
        ];
        for sample in sample_list {
            let text = compress_token(&sample);
            assert!(text.starts_with(PREFIX));
            assert_eq!(decompress_token(&text).unwrap(), sample);
        }
    }

    #[test]
    fn refusals() {
        let text = compress_token(b"some token bytes, some token bytes");
        assert!(matches!(
            decompress_token(&text.replace("deflate-2", "deflate-02")),
            Err(TokenCompressionError::UnknownVersion(_))
        ));
        assert_eq!(
            decompress_token(&format!("{text}!")).err(),
            Some(TokenCompressionError::NotBase64)
        );
        assert_eq!(
            decompress_token(&text[..text.len() - 4]).err(),
            Some(TokenCompressionError::Truncated)
        );
        assert_eq!(
            decompress_token(&format!("{text}AA")).err(),
            Some(TokenCompressionError::DataAfterStream)
        );
        let past_cap = compress_token(&vec![b'x'; MAX_TOKEN_BYTES + 1]);
        assert_eq!(
            decompress_token(&past_cap).err(),
            Some(TokenCompressionError::PastCap)
        );
        let at_cap = compress_token(&vec![b'x'; MAX_TOKEN_BYTES]);
        assert_eq!(decompress_token(&at_cap).unwrap().len(), MAX_TOKEN_BYTES);
    }
}
