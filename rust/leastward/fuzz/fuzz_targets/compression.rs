//! The compressed form both ways on arbitrary bytes: the writer's stream
//! decompresses to its input; the reader never panics and never returns
//! more than `MAX_TOKEN_BYTES`, on arbitrary text and on arbitrary bytes
//! taken as a raw DEFLATE stream.
//!
//! Usage: `cargo +nightly fuzz run compression` in `rust/leastward`.

#![no_main]

use leastward::compression::{compress_token, decompress_token, MAX_TOKEN_BYTES, PREFIX};
use libfuzzer_sys::fuzz_target;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_base64url(data: &[u8]) -> String {
    let mut text = String::new();
    for chunk in data.chunks(3) {
        let bits = chunk.iter().enumerate()
            .fold(0u32, |bits, (index, &byte)| bits | u32::from(byte) << (16 - 8 * index));
        for index in 0..=chunk.len() {
            text.push(ALPHABET[(bits >> (18 - 6 * index) & 0x3f) as usize] as char);
        }
    }
    text
}

fuzz_target!(|data: &[u8]| {
    let compressed = compress_token(data);
    assert_eq!(decompress_token(&compressed).expect("the writer's stream reads"), data);

    let as_stream = format!("{PREFIX}{}", encode_base64url(data));
    if let Ok(output) = decompress_token(&as_stream) {
        assert!(output.len() <= MAX_TOKEN_BYTES);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(output) = decompress_token(text) {
            assert!(output.len() <= MAX_TOKEN_BYTES);
        }
    }
});
