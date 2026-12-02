"""
Intention:
    Compressed text form of Leastward tokens, so that a grant fits the
    usual 8190-byte header line far longer. A token travels as a string
    (`Authorization: Bearer`, the issuer's token response, a harness's
    configuration) in one of two forms:
    - plain: the URL-safe base64 of the serialized Biscuit token, as
      `Biscuit.to_base64` writes it;
    - compressed: `leastward-deflate-2.` followed by the URL-safe base64,
      without padding, of a raw DEFLATE stream of the serialized token,
      compressed with a fixed dictionary that ships with the profile
      (`spec/compression/dictionary_2.bin`). `2` is the version of the
      compressed form, which names its dictionary; version 1, built for
      the blocks of compiler 2, is no longer read.
    Compression is a text form only: the blocks, their signatures and
    their verification are Biscuit's, unchanged.

Implementation details:
    - both functions wrap the core library, in Rust (`leastward._core`,
      the crate's `compression` module): the reader inflates with
      `miniz_oxide`, the writer is the core's own (fixed Huffman codes),
      both without `unsafe` code; neither holds the GIL.
    - `compress_token(token)` writes the compressed form. The compressor
      is not normative: a decompressor reads any valid stream.
      `COMPRESSION_LEVEL` (6) is kept for callers, unused.
    - `decompress_token(text)` returns the serialized token of a string of
      either form, unverified: decompressed when the text starts with
      `leastward-deflate-<version>.`, base64-decoded otherwise. Verify it
      with `Biscuit.from_bytes(data, public_key_or_provider)`, as
      `leastward.resource_server.verify_token` does.
    - it raises `TokenCompressionError` (a `ValueError`) on an unknown
      version, base64 with characters outside the URL-safe alphabet (or
      padding, in the compressed form), a corrupt or truncated stream, data
      after the end of the stream, and a stream that decompresses past
      `MAX_TOKEN_BYTES` (128 KiB): the decoder stops there, so a small header
      cannot expand to megabytes. A string without the prefix is never
      refused here unless its base64 does not decode: Biscuit decides.
    - a `.` cannot appear in base64url, so no plain token starts with the
      prefix.
    - the dictionary is built into the core (`get_dictionary`), a copy of
      the profile's file with the hash it states (`DICTIONARY_SHA256`); a
      test checks the copy and the profile's file are the same bytes.

Usage tips:
    from leastward.biscuit import Biscuit
    from leastward import compression

    text = compression.compress_token(token)       # "leastward-deflate-2.…"
    token = Biscuit.from_bytes(compression.decompress_token(text), public_key)
    # a plain token reads too
    token = Biscuit.from_bytes(compression.decompress_token(token.to_base64()), public_key)
"""

from leastward import _core
from leastward._core import decompress_token, get_dictionary

# the version of the compressed form this library writes
VERSION = _core.COMPRESSION_VERSION
PREFIX = f"leastward-deflate-{VERSION}."
# the largest serialized token a compressed form may decompress to
MAX_TOKEN_BYTES = _core.MAX_TOKEN_BYTES
# DEFLATE's window: bytes of a dictionary beyond it are never referred to
MAX_DICTIONARY_BYTES = _core.MAX_DICTIONARY_BYTES
COMPRESSION_LEVEL = 6
# SHA-256 of each dictionary, as the profile states it (section 6.7)
DICTIONARY_SHA256 = {
    2: _core.DICTIONARY_2_SHA256,
}


class TokenCompressionError(ValueError):
    """A token's text does not decode: unknown version, bad base64, corrupt stream, too large."""


def compress_token(token):
    """Return the compressed form of a token.

    Args:
        token (Biscuit): The token.

    Returns:
        str: `PREFIX` followed by the unpadded URL-safe base64 of the raw
        DEFLATE stream of the serialized token.
    """
    return _core.compress_token_bytes(token.to_bytes())


__all__ = [
    "COMPRESSION_LEVEL",
    "DICTIONARY_SHA256",
    "MAX_DICTIONARY_BYTES",
    "MAX_TOKEN_BYTES",
    "PREFIX",
    "VERSION",
    "TokenCompressionError",
    "compress_token",
    "decompress_token",
    "get_dictionary",
]
