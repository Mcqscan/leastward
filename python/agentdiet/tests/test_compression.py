"""
Intention:
    Unit tests for `agentdiet.compression`, the compressed text form of
    tokens: the round trip of either form, every refusal of
    `decompress_token` (unknown version, bad base64, corrupt, truncated or
    trailing stream, the 1 MiB cap), a stream of another dictionary (does
    not verify) and one without any (reads: it never refers to it), the
    frozen dictionary files and their reproducible generation, and
    `rs.verify_token` on both forms.

Implementation details:
    - frozen files: every `spec/compression/dictionary_<N>.bin` has the
      SHA-256 the profile states (section 6.7 of `spec/profile.md`) and the
      library's `DICTIONARY_SHA256`, and the package's copy is the same
      bytes; an accidental edit or regeneration fails here.
    - reproducible generation: `scripts/generate_dictionary.py` (loaded by
      path) writes into a temporary directory twice, the same bytes both
      times, and refuses to overwrite. It is not compared with the frozen
      dictionary: a later compiler may write other blocks without making
      that dictionary wrong, only less efficient.
    - streams for the refusals are written with `zlib` directly, with and
      without the dictionary.

Usage tips:
    uv run pytest tests/test_compression.py
"""

import base64
import hashlib
import importlib.util
import re
import zlib
from pathlib import Path

import pytest
from agentdiet import compression
from agentdiet.caveats import caveats as cv
from agentdiet.resource_server import resource_server as rs
from biscuit_auth import Biscuit, BiscuitValidationError, BlockBuilder, KeyPair

REPOSITORY_DIR = Path(__file__).resolve().parents[3]
SPEC_DICTIONARY_DIR = REPOSITORY_DIR / "spec" / "compression"
PACKAGE_DICTIONARY_DIR = Path(compression.__file__).parent
PROFILE_PATH = REPOSITORY_DIR / "spec" / "profile.md"
GENERATOR_PATH = Path(__file__).resolve().parents[1] / "scripts" / "generate_dictionary.py"

SCHEMA = {"type": "object", "properties": {"customer": {"type": "string"},
                                           "amount": {"type": "number"}}}
SCHEMA_BY_TOOL_DICT = {("orders", "query_orders"): SCHEMA}
POLICY = cv.ToolPolicy("orders", "query_orders", [cv.Equals(["customer"], "acme"),
                                                  cv.AtMost(["amount"], 100)])


@pytest.fixture(scope="module")
def key_pair():
    return KeyPair()


@pytest.fixture(scope="module")
def token(key_pair):
    builder = cv.compile_grant_block([POLICY], SCHEMA_BY_TOOL_DICT, user="alice")
    builder.set_root_key_id(1)
    return builder.build(key_pair.private_key)


@pytest.fixture(scope="module")
def issuer_by_key_id_dict(key_pair):
    return {1: rs.TrustedIssuer("issuer", 1, key_pair.public_key, frozenset({"orders"}))}


def _deflate(data, dictionary=None):
    """Return the unpadded URL-safe base64 of a raw DEFLATE stream of data."""
    if dictionary is None:
        compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
    else:
        compressor = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=dictionary)
    stream = compressor.compress(data) + compressor.flush()
    return base64.urlsafe_b64encode(stream).rstrip(b"=").decode()


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_dictionary", GENERATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_compressed_form_reads_back(token, key_pair):
    text = compression.compress_token(token)

    assert text.startswith("agentdiet-deflate-2.")
    assert re.fullmatch(r"[A-Za-z0-9_-]*", text.removeprefix(compression.PREFIX))
    assert compression.decompress_token(text) == token.to_bytes()
    assert Biscuit.from_bytes(compression.decompress_token(text),
                              key_pair.public_key).to_bytes() == token.to_bytes()


def test_compressed_form_is_smaller(token):
    assert len(compression.compress_token(token)) < len(token.to_base64()) / 2


def test_plain_form_reads_as_before(token):
    assert compression.decompress_token(token.to_base64()) == token.to_bytes()


def test_appended_block_reads_back(token, key_pair):
    child = Biscuit.from_bytes(compression.decompress_token(compression.compress_token(token)),
                               key_pair.public_key).append(BlockBuilder('note("x");'))

    data = compression.decompress_token(compression.compress_token(child))

    assert Biscuit.from_bytes(data, key_pair.public_key).block_count() == 2


@pytest.mark.parametrize("text, message", [
    ("agentdiet-deflate-3.AAAA", "unknown version"),
    ("agentdiet-deflate-1.AAAA", "unknown version"),
    ("agentdiet-deflate-0.AAAA", "unknown version"),
    ("agentdiet-deflate-02.AAAA", "unknown version"),
    ("agentdiet-deflate-2.AA+A", "not URL-safe base64"),
    ("agentdiet-deflate-2.AAAA==", "not URL-safe base64"),
    ("agentdiet-deflate-2.AAAAA", "not URL-safe base64"),
    ("agentdiet-deflate-2.", "truncated"),
    ("agentdiet-deflate-2.____", "corrupt"),
    ("not a token", "not URL-safe base64"),
    ("abc.def", "not URL-safe base64"),
    ("é", "not URL-safe base64"),
])
def test_text_that_does_not_decode_is_refused(text, message):
    with pytest.raises(compression.TokenCompressionError, match=message):
        compression.decompress_token(text)


def test_truncated_and_trailing_streams_are_refused(token):
    text = compression.compress_token(token)

    with pytest.raises(compression.TokenCompressionError, match="truncated"):
        compression.decompress_token(text[:-8])
    trailing = _deflate(token.to_bytes(), compression.get_dictionary(compression.VERSION))
    stream = base64.urlsafe_b64decode(trailing + "=" * (-len(trailing) % 4)) + b"\x00"
    with pytest.raises(compression.TokenCompressionError, match="after the end"):
        compression.decompress_token(
            compression.PREFIX + base64.urlsafe_b64encode(stream).rstrip(b"=").decode())


def test_stream_without_dictionary_reads(token, key_pair):
    # a stream that never refers to the dictionary decodes the same with it
    text = compression.PREFIX + _deflate(token.to_bytes())

    assert compression.decompress_token(text) == token.to_bytes()


def test_stream_of_another_dictionary_does_not_verify(token, key_pair):
    other_dictionary = bytes(reversed(compression.get_dictionary(compression.VERSION)))
    text = compression.PREFIX + _deflate(token.to_bytes(), other_dictionary)

    try:
        data = compression.decompress_token(text)
    except compression.TokenCompressionError:
        return
    assert data != token.to_bytes()
    with pytest.raises(BiscuitValidationError):
        Biscuit.from_bytes(data, key_pair.public_key)


def test_stream_past_the_cap_is_refused():
    dictionary = compression.get_dictionary(compression.VERSION)
    at_cap = compression.PREFIX + _deflate(bytes(compression.MAX_TOKEN_BYTES), dictionary)
    over_cap = compression.PREFIX + _deflate(bytes(compression.MAX_TOKEN_BYTES + 1), dictionary)

    assert len(compression.decompress_token(at_cap)) == compression.MAX_TOKEN_BYTES
    assert len(over_cap) < 2000
    with pytest.raises(compression.TokenCompressionError, match="past"):
        compression.decompress_token(over_cap)


def test_verify_token_reads_both_forms(token, issuer_by_key_id_dict):
    for text in (compression.compress_token(token), token.to_base64()):
        verified, issuer = rs.verify_token(text, issuer_by_key_id_dict, "orders")
        assert verified.to_bytes() == token.to_bytes()
        assert issuer.root_key_id == 1

    header = f"Bearer {compression.compress_token(token)}"
    rs.verify_authorization([header], issuer_by_key_id_dict, "orders")


@pytest.mark.parametrize("text", [
    "agentdiet-deflate-3.AAAA",
    "agentdiet-deflate-2.____",
    compression.PREFIX + _deflate(bytes(compression.MAX_TOKEN_BYTES + 1),
                                  compression.get_dictionary(compression.VERSION)),
])
def test_verify_token_refuses_what_does_not_decode(text, issuer_by_key_id_dict):
    with pytest.raises(rs.TokenError, match="malformed") as error_info:
        rs.verify_token(text, issuer_by_key_id_dict, "orders")

    assert error_info.value.rejection_class == rs.MALFORMED_OR_UNTRUSTED


def test_verify_token_refuses_a_compressed_token_of_another_key(token, issuer_by_key_id_dict):
    builder = cv.compile_grant_block([POLICY], SCHEMA_BY_TOOL_DICT)
    builder.set_root_key_id(1)
    forged = builder.build(KeyPair().private_key)

    with pytest.raises(rs.TokenError, match="malformed or not signed"):
        rs.verify_token(compression.compress_token(forged), issuer_by_key_id_dict, "orders")


def test_dictionary_files_are_frozen():
    spec_path_list = sorted(SPEC_DICTIONARY_DIR.glob("dictionary_*.bin"))
    profile_text = PROFILE_PATH.read_text()

    assert [path.name for path in spec_path_list] == [
        f"dictionary_{version}.bin" for version in sorted(compression.DICTIONARY_SHA256)]
    for path in spec_path_list:
        version = int(path.stem.removeprefix("dictionary_"))
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        assert digest == compression.DICTIONARY_SHA256[version]
        assert f"`compression/dictionary_{version}.bin`" in profile_text
        assert digest in profile_text
        assert (PACKAGE_DICTIONARY_DIR / path.name).read_bytes() == data
        assert compression.get_dictionary(version) == data
        assert len(data) <= compression.MAX_DICTIONARY_BYTES


def test_dictionary_generation_is_reproducible(tmp_path):
    generator = _load_generator()

    first = generator.write_dictionary(1, tmp_path / "first").read_bytes()
    second = generator.write_dictionary(1, tmp_path / "second").read_bytes()

    assert first == second
    assert 0 < len(first) <= compression.MAX_DICTIONARY_BYTES
    with pytest.raises(FileExistsError):
        generator.write_dictionary(1, tmp_path / "first")
