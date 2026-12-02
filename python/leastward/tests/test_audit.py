"""
Intention:
    Tests for `leastward.audit.audit` and the RFC 8785 serializer it hashes
    arguments with (`ts.to_canonical_json`): numbers as ECMAScript writes
    them, member names in UTF-16 order, what cannot be written, the
    argument hash, the time format, the emitter's sink (default JSON line,
    a failing sink logged, or raising when fail-closed) and the harness
    helper that appends a caveat block, and that every rejection class and
    denial cause the package exports builds an event. The event shapes
    themselves are pinned by the `audit` vectors (tests/test_vectors.py).

Implementation details:
    - tokens are signed with a fresh key pair, with one tool whose schema
      has an integer argument `count`.

Usage tips:
    uv run pytest tests/test_audit.py
"""

import hashlib
import json
import logging
from datetime import UTC, datetime

import pytest
from leastward.audit import audit
from leastward.biscuit import KeyPair
from leastward.caveats import caveats as cv
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

SCHEMA_BY_TOOL_DICT = {("notes", "read"): {"type": "object",
                                           "properties": {"count": {"type": "integer"}}}}
READ_POLICY = cv.ToolPolicy(server="notes", tool="read",
                            constraints=[cv.AtMost(path=["count"], max=10)])


@pytest.fixture
def token():
    builder = cv.compile_grant_block([cv.ToolPolicy(server="notes", tool="read")],
                                     SCHEMA_BY_TOOL_DICT, user="alice")
    return builder.build(KeyPair().private_key)


@pytest.mark.parametrize(("value", "text"), [
    (1.0, "1"),
    (100, "100"),
    (1e2, "100"),
    (-0.0, "0"),
    (0.5, "0.5"),
    (-1.5, "-1.5"),
    (123.456, "123.456"),
    (1e20, "100000000000000000000"),
    (1e21, "1e+21"),
    (1.5e21, "1.5e+21"),
    (0.000001, "0.000001"),
    (1e-7, "1e-7"),
    (1.25e-7, "1.25e-7"),
    (5e-324, "5e-324"),
    (2**53 + 1, "9007199254740992"),
])
def test_numbers_are_written_as_ecmascript_writes_them(value, text):
    assert ts.to_canonical_json(value) == text


def test_members_are_sorted_by_utf16_code_units():
    # U+1F600 is D83D DE00 in UTF-16: before U+FFFF, after it by code point
    assert ts.to_canonical_json({"￿": 1, "\U0001f600": 2, "b": 3, "a": [True, None]}) == (
        '{"a":[true,null],"b":3,"\U0001f600":2,"￿":1}')


def test_strings_escape_quotes_backslashes_and_controls_only():
    assert ts.to_canonical_json("é\n\x01 \x7f\"\\/") == '"é\\n\\u0001 \x7f\\"\\\\/"'


@pytest.mark.parametrize("value", [float("inf"), 10**400, "\ud800", {"\udc00": 1}])
def test_values_rfc_8785_cannot_write_are_refused(value):
    with pytest.raises(ts.CanonicalJsonError):
        ts.to_canonical_json(value)


def test_arguments_hash_is_the_sha256_of_the_canonical_text():
    assert audit.get_arguments_hash({"b": 1.0, "a": "x"}) == hashlib.sha256(
        b'{"a":"x","b":1}').hexdigest()


def test_arguments_hash_is_none_beyond_binary64():
    assert audit.get_arguments_hash({"amount": float("inf")}) is None


def test_time_is_written_in_utc_milliseconds_truncated():
    moment = datetime.fromisoformat("2026-06-01T02:00:00.999999+02:00")
    assert audit.format_time(moment) == "2026-06-01T00:00:00.999Z"


def test_default_sink_writes_one_json_line(token, caplog):
    caplog.set_level(logging.INFO, logger="leastward.audit")
    emitter = audit.Emitter(audit.GATEWAY, "https://gateway.example")
    event = emitter.listing_served(token, 1, "notes", "https://gateway.example/notes/mcp",
                                   ["read"])
    (record,) = [record for record in caplog.records if record.name == "leastward.audit"]
    assert "\n" not in record.getMessage()
    assert json.loads(record.getMessage()) == event


def test_failing_sink_is_logged_and_ignored(token, caplog):
    def fail(_event):
        raise RuntimeError("collector down")

    emitter = audit.Emitter(audit.SERVER, "https://notes.example/mcp", sink=fail)
    emitter.token_rejected("expired", "notes", "https://notes.example/mcp", token, 1)
    assert any(record.levelno == logging.ERROR and record.name == "leastward.audit"
               for record in caplog.records)


def test_failing_sink_raises_when_fail_closed(token):
    def fail(_event):
        raise RuntimeError("collector down")

    emitter = audit.Emitter(audit.SERVER, "https://notes.example/mcp", sink=fail,
                            fail_closed=True)
    with pytest.raises(audit.AuditError):
        emitter.token_rejected("expired", "notes", "https://notes.example/mcp", token, 1)


def test_append_caveat_block_emits_block_appended(token):
    event_list = []
    emitter = audit.Emitter(audit.HARNESS, "planner", sink=event_list.append)
    expires_at = datetime(2030, 1, 1, tzinfo=UTC)
    child = audit.append_caveat_block(token, [READ_POLICY], SCHEMA_BY_TOOL_DICT, emitter,
                                      issuer_key_id=3, agent="reader", expires_at=expires_at)
    (event,) = event_list
    assert child.block_count() == 2
    assert event["token"]["revocation_ids"] == child.revocation_ids
    assert event["token"]["revocation_ids"][:1] == token.revocation_ids
    assert (event["block"], event["agent"]) == (1, "reader")
    assert event["expires_at"] == "2030-01-01T00:00:00Z"
    assert event["policies"][0]["constraints"][0]["type"] == "at_most"


def test_malformed_token_rejection_carries_no_token(token):
    event = audit.build_token_rejected(audit.get_emitter_dict(audit.GATEWAY, "g"),
                                       datetime(2026, 1, 1, tzinfo=UTC),
                                       "malformed_or_untrusted", "notes", None, token, 1)
    assert "token" not in event


@pytest.mark.parametrize("rejection_class", rs.REJECTION_CLASS_LIST)
def test_every_rejection_class_builds_an_event(rejection_class, token):
    event = audit.build_token_rejected(audit.get_emitter_dict(audit.GATEWAY, "g"),
                                       datetime(2026, 1, 1, tzinfo=UTC), rejection_class,
                                       "notes", None, token, 1)
    assert event["class"] == rejection_class


@pytest.mark.parametrize("cause", rs.DENIAL_CAUSE_LIST)
def test_every_denial_cause_builds_an_event(cause, token):
    event = audit.build_call_decided(audit.get_emitter_dict(audit.GATEWAY, "g"),
                                     datetime(2026, 1, 1, tzinfo=UTC), token, 1, "notes", "read",
                                     "https://example.com/notes/mcp", {},
                                     rs.CallDecision(cause, "denied"))
    assert event["cause"] == cause
