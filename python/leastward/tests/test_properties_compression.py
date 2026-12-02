"""
Intention:
    Property tests of the compressed text form of tokens
    (`leastward.compression`, section 6.7 of the profile): any token reads
    back from either form, `decompress_token` refuses every other string
    with `TokenCompressionError` only, and the 128 KiB cap holds on every
    side of it.

Implementation details:
    - tokens: a grant compiled from the policies of
      `test_properties_compiler.policies`, or a raw authority block of
      facts holding arbitrary strings (`strategies.edge_text`, and any
      Unicode text), then up to two appended blocks of either kind.
    - strings: any text; the prefix followed by any text; the prefix
      followed by the base64 of random bytes, of a stream mutated from a
      real token's stream, or of a stream deflated without the dictionary.
    - the cap: a stream of zeros of a size drawn around `MAX_TOKEN_BYTES`.

Usage tips:
    uv run pytest tests/test_properties_compression.py
"""

import base64
import zlib

from leastward import compression
from leastward.biscuit import Biscuit, BiscuitBuilder, BlockBuilder, Fact, KeyPair
from hypothesis import assume, given
from hypothesis import strategies as st
from strategies import edge_text
from test_properties_compiler import compile_or_none, policies

_key_pair = KeyPair()


@st.composite
def raw_blocks(draw):
    """Draw the facts of a raw block: strings and integers of any value."""
    fact_list = []
    for value in draw(st.lists(st.one_of(edge_text(max_size=20), st.text(max_size=20),
                                         st.integers(-(2 ** 63), 2 ** 63 - 1)),
                               min_size=1, max_size=5)):
        fact_list.append(Fact("note({value})", {"value": value}))
    return fact_list


@st.composite
def tokens(draw):
    """Draw a signed token: a compiled or raw authority block, then appended blocks."""
    builder = None
    if draw(st.booleans()):
        builder = compile_or_none([draw(policies(max_size=1))], "grant")
    if builder is None:
        builder = BiscuitBuilder()
        for fact in draw(raw_blocks()):
            builder.add_fact(fact)
    token = builder.build(_key_pair.private_key)

    for _ in range(draw(st.integers(0, 2))):
        block = None
        if draw(st.booleans()):
            block = compile_or_none([draw(policies(max_size=1))], "caveat")
        if block is None:
            block = BlockBuilder()
            for fact in draw(raw_blocks()):
                block.add_fact(fact)
        token = token.append(block)
    return token


def _encode(stream):
    return base64.urlsafe_b64encode(stream).rstrip(b"=").decode()


@st.composite
def compressed_like_strings(draw):
    """Draw strings that start with the prefix, most of them base64 of a stream."""
    kind = draw(st.sampled_from(["text", "random", "mutated", "no_dictionary"]))
    if kind == "text":
        return compression.PREFIX + draw(st.text(max_size=40))
    if kind == "random":
        return compression.PREFIX + _encode(draw(st.binary(max_size=200)))

    data = draw(tokens()).to_bytes()
    if kind == "no_dictionary":
        compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
        return compression.PREFIX + _encode(compressor.compress(data) + compressor.flush())
    # drawn before the stream, whose length varies with the token's random keys
    mutation_list = draw(st.lists(st.tuples(st.integers(0, 2 ** 16), st.integers(0, 255)),
                                  min_size=1, max_size=3))
    stream = bytearray(base64.urlsafe_b64decode(
        compression.compress_token(Biscuit.from_bytes(data, _key_pair.public_key))
        .removeprefix(compression.PREFIX) + "=="))
    for position, value in mutation_list:
        stream[position % len(stream)] = value
    return compression.PREFIX + _encode(bytes(stream))


@given(tokens())
def test_any_token_reads_back_from_either_form(token):
    data = token.to_bytes()

    assert compression.decompress_token(compression.compress_token(token)) == data
    assert compression.decompress_token(token.to_base64()) == data
    assert Biscuit.from_bytes(compression.decompress_token(compression.compress_token(token)),
                              _key_pair.public_key).to_bytes() == data


@given(st.one_of(st.text(max_size=60), compressed_like_strings()))
def test_decompress_raises_only_its_own_error(text):
    try:
        data = compression.decompress_token(text)
    except compression.TokenCompressionError:
        return
    assert isinstance(data, bytes)
    assert len(data) <= compression.MAX_TOKEN_BYTES


@given(st.integers(-64, 64))
def test_cap_holds_around_its_value(offset):
    size = compression.MAX_TOKEN_BYTES + offset
    assume(size > 0)
    compressor = zlib.compressobj(6, zlib.DEFLATED, -15,
                                  zdict=compression.get_dictionary(compression.VERSION))
    text = compression.PREFIX + _encode(compressor.compress(bytes(size)) + compressor.flush())

    if size <= compression.MAX_TOKEN_BYTES:
        assert len(compression.decompress_token(text)) == size
        return
    try:
        compression.decompress_token(text)
    except compression.TokenCompressionError:
        return
    raise AssertionError(f"{size} bytes decompressed past the cap")
