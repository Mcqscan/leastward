//! A raw DEFLATE writer (RFC 1951) with a preset dictionary.
//!
//! One final block with the fixed Huffman codes (section 3.2.6): at the
//! sizes of tokens, custom code tables do not pay for themselves (zlib's
//! level 9 writes fixed codes too for every vector token). Matches are
//! searched in the dictionary and the data with hash chains on 3 bytes,
//! nearest first, up to `MAX_CHAIN` candidates, within the 32 KiB window;
//! lazy matching as zlib's (a match is deferred by one byte when the next
//! one is longer); a match is taken only when its bit cost is below the
//! literals it replaces. Incompressible input grows by up to 12.5% (fixed
//! codes spend 9 bits on the bytes 144 to 255).

const WINDOW: usize = 1 << 15;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MAX_CHAIN: usize = 4096;
const HASH_BITS: u32 = 15;
const NONE: u32 = u32::MAX;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Compresses `data` into a raw DEFLATE stream that may refer to the last
/// `WINDOW` bytes of `dictionary`.
pub fn compress(dictionary: &[u8], data: &[u8]) -> Vec<u8> {
    let dictionary = &dictionary[dictionary.len().saturating_sub(WINDOW)..];
    let mut input = Vec::with_capacity(dictionary.len() + data.len());
    input.extend_from_slice(dictionary);
    input.extend_from_slice(data);

    let mut matcher = Matcher::new(&input);
    for position in 0..dictionary.len() {
        matcher.insert(position);
    }

    let mut writer = BitWriter::default();
    // BFINAL = 1, BTYPE = 01 (fixed codes)
    writer.write_bits(1, 1);
    writer.write_bits(1, 2);

    let mut position = dictionary.len();
    let mut pending: Option<(usize, usize)> = None;
    while position < input.len() {
        let current = match pending.take() {
            Some(found) => Some(found),
            None => matcher.find(position),
        };
        matcher.insert(position);
        let Some((length, distance)) = current.filter(|&(length, distance)| {
            is_worth_it(&input[position..position + length], length, distance)
        }) else {
            write_literal(&mut writer, input[position]);
            position += 1;
            continue;
        };

        // lazy matching: a longer match one byte later wins
        if length < MAX_MATCH && position + 1 < input.len() {
            if let Some(next) = matcher.find(position + 1) {
                if next.0 > length
                    && is_worth_it(&input[position + 1..position + 1 + next.0], next.0, next.1)
                {
                    write_literal(&mut writer, input[position]);
                    position += 1;
                    pending = Some(next);
                    continue;
                }
            }
        }

        write_match(&mut writer, length, distance);
        for skipped in position + 1..position + length {
            matcher.insert(skipped);
        }
        position += length;
    }

    // end of block
    write_symbol(&mut writer, 256);
    writer.finish()
}

/// Whether a match costs fewer bits than the literals it replaces.
fn is_worth_it(replaced: &[u8], length: usize, distance: usize) -> bool {
    let literal_bits: usize = replaced.iter().map(|&byte| literal_cost(byte)).sum();
    match_cost(length, distance) < literal_bits
}

fn literal_cost(byte: u8) -> usize {
    if byte < 144 {
        8
    } else {
        9
    }
}

fn length_code(length: usize) -> usize {
    LENGTH_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= length)
        .expect("length >= 3")
}

fn distance_code(distance: usize) -> usize {
    DISTANCE_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= distance)
        .expect("distance >= 1")
}

fn match_cost(length: usize, distance: usize) -> usize {
    let code = length_code(length);
    let symbol_bits = if 257 + code < 280 { 7 } else { 8 };
    symbol_bits
        + usize::from(LENGTH_EXTRA[code])
        + 5
        + usize::from(DISTANCE_EXTRA[distance_code(distance)])
}

/// Writes a literal/length symbol with its fixed code, most significant
/// bit first.
fn write_symbol(writer: &mut BitWriter, symbol: u16) {
    let (code, length) = match symbol {
        0..=143 => (0x30 + symbol, 8),
        144..=255 => (0x190 + symbol - 144, 9),
        256..=279 => (symbol - 256, 7),
        _ => (0xc0 + symbol - 280, 8),
    };
    writer.write_code(u32::from(code), length);
}

fn write_literal(writer: &mut BitWriter, byte: u8) {
    write_symbol(writer, u16::from(byte));
}

fn write_match(writer: &mut BitWriter, length: usize, distance: usize) {
    let code = length_code(length);
    write_symbol(writer, 257 + code as u16);
    writer.write_bits(
        (length - usize::from(LENGTH_BASE[code])) as u32,
        u32::from(LENGTH_EXTRA[code]),
    );
    let code = distance_code(distance);
    writer.write_code(code as u32, 5);
    writer.write_bits(
        (distance - usize::from(DISTANCE_BASE[code])) as u32,
        u32::from(DISTANCE_EXTRA[code]),
    );
}

/// Hash chains over the input: `head` holds the latest position of each
/// hash, `previous` the position before with the same hash.
struct Matcher<'a> {
    input: &'a [u8],
    head: Vec<u32>,
    previous: Vec<u32>,
}

impl<'a> Matcher<'a> {
    fn new(input: &'a [u8]) -> Self {
        Matcher {
            input,
            head: vec![NONE; 1 << HASH_BITS],
            previous: vec![NONE; input.len()],
        }
    }

    fn hash(&self, position: usize) -> Option<usize> {
        let bytes = self.input.get(position..position + MIN_MATCH)?;
        let value = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
        Some((value.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize)
    }

    fn insert(&mut self, position: usize) {
        if let Some(hash) = self.hash(position) {
            self.previous[position] = self.head[hash];
            self.head[hash] = position as u32;
        }
    }

    /// The longest match at `position` (nearest among equals), as
    /// `(length, distance)`; positions from `position` on are not inserted.
    fn find(&self, position: usize) -> Option<(usize, usize)> {
        let hash = self.hash(position)?;
        let limit = (self.input.len() - position).min(MAX_MATCH);
        let mut best: Option<(usize, usize)> = None;
        let mut candidate = self.head[hash];
        let mut chain = 0;
        while candidate != NONE && chain < MAX_CHAIN {
            let start = candidate as usize;
            if start >= position {
                candidate = self.previous[start];
                continue;
            }
            let distance = position - start;
            if distance > WINDOW {
                break;
            }
            let length = self.input[start..]
                .iter()
                .zip(&self.input[position..position + limit])
                .take_while(|(left, right)| left == right)
                .count();
            if length >= MIN_MATCH && best.is_none_or(|(best_length, _)| length > best_length) {
                best = Some((length, distance));
                if length == limit {
                    break;
                }
            }
            candidate = self.previous[start];
            chain += 1;
        }
        best
    }
}

/// Bits written least significant first, as DEFLATE packs them.
#[derive(Default)]
struct BitWriter {
    output: Vec<u8>,
    buffer: u64,
    count: u32,
}

impl BitWriter {
    fn write_bits(&mut self, value: u32, count: u32) {
        self.buffer |= u64::from(value) << self.count;
        self.count += count;
        while self.count >= 8 {
            self.output.push(self.buffer as u8);
            self.buffer >>= 8;
            self.count -= 8;
        }
    }

    /// Writes a Huffman code, most significant bit first.
    fn write_code(&mut self, code: u32, length: u32) {
        let reversed = code.reverse_bits() >> (32 - length);
        self.write_bits(reversed, length);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.output.push(self.buffer as u8);
        }
        self.output
    }
}
