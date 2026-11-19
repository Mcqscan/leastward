"""Compressed text form of tokens; see `compression.compression`."""

from agentdiet.compression.compression import (
    COMPRESSION_LEVEL,
    DICTIONARY_SHA256,
    MAX_DICTIONARY_BYTES,
    MAX_TOKEN_BYTES,
    PREFIX,
    VERSION,
    TokenCompressionError,
    compress_token,
    decompress_token,
    get_dictionary,
)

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
