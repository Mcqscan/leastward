"""
Intention:
    Compressed text form of AgentDiet tokens, so that a grant fits the
    usual 8190-byte header line far longer. A token travels as a string
    (`Authorization: Bearer`, the issuer's token response, a harness's
    configuration) in one of two forms:
    - plain: the URL-safe base64 of the serialized Biscuit token, as
      `Biscuit.to_base64` writes it;
    - compressed: `agentdiet-deflate-2.` followed by the URL-safe base64,
      without padding, of a raw DEFLATE stream of the serialized token,
      compressed with a fixed dictionary that ships with the profile
      (`spec/compression/dictionary_2.bin`). `2` is the version of the
      compressed form, which names its dictionary; version 1, built for
      the blocks of compiler 2, is no longer read.
    Compression is a text form only: the blocks, their signatures and
    their verification are Biscuit's, unchanged.

Implementation details:
    - `compress_token(token)` writes the compressed form, at
      `COMPRESSION_LEVEL` (6). The level is not normative: every level
      writes the same stream format, and a decompressor reads any of them.
    - `decompress_token(text)` returns the serialized token of a string of
      either form, unverified: decompressed when the text starts with
      `agentdiet-deflate-<version>.`, base64-decoded otherwise. Verify it
      with `Biscuit.from_bytes(data, public_key_or_provider)`, as
      `agentdiet.resource_server.verify_token` does.
    - it raises `TokenCompressionError` (a `ValueError`) on an unknown
      version, base64 with characters outside the URL-safe alphabet (or
      padding, in the compressed form), a corrupt or truncated stream, data
      after the end of the stream, and a stream that decompresses past
      `MAX_TOKEN_BYTES` (1 MiB): the decoder stops there, so a small header
      cannot expand to megabytes. A string without the prefix is never
      refused here unless its base64 does not decode: Biscuit decides.
    - a `.` cannot appear in base64url, so no plain token starts with the
      prefix.
    - dictionaries are package data (`dictionary_<N>.bin`, a copy of the
      profile's file), read once (`get_dictionary`) and checked against
      `DICTIONARY_SHA256`, the hash the profile states; a test checks the copy and the profile's
      file are the same bytes.

Usage tips:
    from biscuit_auth import Biscuit
    from agentdiet import compression

    text = compression.compress_token(token)       # "agentdiet-deflate-2.…"
    token = Biscuit.from_bytes(compression.decompress_token(text), public_key)
    # a plain token reads too
    token = Biscuit.from_bytes(compression.decompress_token(token.to_base64()), public_key)
"""

import base64
import functools
import hashlib
import re
import zlib
from importlib import resources

# the version of the compressed form this library writes
VERSION = 2
PREFIX = f"agentdiet-deflate-{VERSION}."
# the largest serialized token a compressed form may decompress to
MAX_TOKEN_BYTES = 1 << 20
# DEFLATE's window: bytes of a dictionary beyond it are never referred to
MAX_DICTIONARY_BYTES = 1 << 15
COMPRESSION_LEVEL = 6
# SHA-256 of each dictionary, as the profile states it (section 6.7)
DICTIONARY_SHA256 = {
    2: "21e98f98f4d3d73010c2a240b593abf0cd8bc691a4c5a5e21146ca37bc9b1d10",
}

_PREFIX_PATTERN = re.compile(r"agentdiet-deflate-([0-9]+)\.")
_BASE64_PATTERN = re.compile(r"[A-Za-z0-9_-]*")
_PADDED_BASE64_PATTERN = re.compile(r"[A-Za-z0-9_-]*={0,2}")
# raw DEFLATE: no zlib or gzip header, 32 KiB window
_WINDOW_BITS = -15


class TokenCompressionError(ValueError):
    """A token's text does not decode: unknown version, bad base64, corrupt stream, too large."""


@functools.cache
def get_dictionary(version):
    """Return the dictionary of a version, checked against its stated hash.

    Raises:
        KeyError: The version is unknown.
        RuntimeError: The package's file does not have the stated hash.
    """
    expected_hash = DICTIONARY_SHA256[version]
    data = resources.files(__package__).joinpath(f"dictionary_{version}.bin").read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_hash:
        raise RuntimeError(f"dictionary_{version}.bin does not have the profile's SHA-256")
    return data


def compress_token(token):
    """Return the compressed form of a token.

    Args:
        token (Biscuit): The token.

    Returns:
        str: `PREFIX` followed by the unpadded URL-safe base64 of the raw
        DEFLATE stream of the serialized token.
    """
    compressor = zlib.compressobj(COMPRESSION_LEVEL, zlib.DEFLATED, _WINDOW_BITS,
                                  zdict=get_dictionary(VERSION))
    stream = compressor.compress(token.to_bytes()) + compressor.flush()
    return PREFIX + base64.urlsafe_b64encode(stream).rstrip(b"=").decode("ascii")


def decompress_token(text):
    """Return the serialized token of a string of either form, unverified.

    Args:
        text (str): A compressed form (`agentdiet-deflate-<version>.…`) or
            a plain token (URL-safe base64).

    Returns:
        bytes: The serialized token, for `Biscuit.from_bytes`.

    Raises:
        TokenCompressionError: The text does not decode (see the module
            docstring).
    """
    match = _PREFIX_PATTERN.match(text)
    if match is None:
        return _decode_base64(text, _PADDED_BASE64_PATTERN)

    version_text = match.group(1)
    version = next((version for version in DICTIONARY_SHA256 if str(version) == version_text),
                   None)
    if version is None:
        raise TokenCompressionError(f"unknown version of the compressed form: {version_text}")

    stream = _decode_base64(text[match.end():], _BASE64_PATTERN)
    decompressor = zlib.decompressobj(_WINDOW_BITS, zdict=get_dictionary(version))
    try:
        data = decompressor.decompress(stream, MAX_TOKEN_BYTES + 1)
    except zlib.error as error:
        raise TokenCompressionError(f"corrupt compressed token: {error}") from None
    if len(data) > MAX_TOKEN_BYTES:
        raise TokenCompressionError(f"compressed token decompresses past {MAX_TOKEN_BYTES} "
                                    f"bytes")
    if not decompressor.eof:
        raise TokenCompressionError("truncated compressed token")
    if decompressor.unused_data:
        raise TokenCompressionError("data after the end of the compressed token")
    return data


def _decode_base64(text, pattern):
    """Return the bytes of URL-safe base64 text that matches pattern whole."""
    if pattern.fullmatch(text) is None or len(text.rstrip("=")) % 4 == 1:
        raise TokenCompressionError("token is not URL-safe base64")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise TokenCompressionError("token is not URL-safe base64") from None
