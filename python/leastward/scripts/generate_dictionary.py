"""
Intention:
    Build the preset dictionary of the compressed token form
    (`leastward.compression`): the bytes a raw DEFLATE stream of a token
    is compressed against, a file of the profile,
    `spec/compression/dictionary_<N>.bin`. Built once per version of the
    compressed form, then frozen (section 6.7 of the profile): the script
    writes a new version only and refuses to overwrite an existing file.

Implementation details:
    - content: the serialized blocks of a skeleton token
      (`build_dictionary`).
    - deterministic: block bytes hold no key or signature, and the values
      are fixed, so the same compiler writes the same bytes; a test
      regenerates the dictionary into a temporary directory twice and
      compares.

Usage tips:
    # from the repository root: writes the next version, prints its SHA-256
    uv run python python/leastward/scripts/generate_dictionary.py --version 2
    # elsewhere (a check of what the current compiler would write)
    uv run python python/leastward/scripts/generate_dictionary.py --version 1 \\
        --output-dir /tmp/dictionary
"""

import argparse
import hashlib
import sys
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

from leastward import compression as cp
from leastward.biscuit import Algorithm, KeyPair, PrivateKey
from leastward.caveats import caveats as cv

DICTIONARY_DIR = Path(__file__).resolve().parents[3] / "spec" / "compression"

SERVER_NAME = "server"
TOOL_NAME = "tool"
USER = "user@example.com"
RESOURCE_URI = "https://mcp.example.com/mcp"
EXPIRES_AT = datetime(2026, 1, 1, tzinfo=UTC)

STRING = {"type": "string"}
STRING_ARRAY = {"type": "array", "items": {"type": "string"}}
SKELETON_SCHEMA = {
    "type": "object",
    "properties": {
        "text": STRING,
        "status": STRING,
        "count": {"type": "integer"},
        "offset": {"type": "integer"},
        "amount": {"type": "number"},
        "when": {"type": "string", "format": "date-time"},
        "mode": STRING,
        "flag": {"type": "boolean"},
        "tags": STRING_ARRAY,
        "to": STRING,
        "recipients": STRING_ARRAY,
        "cc": STRING,
        "url": STRING,
        "urls": STRING_ARRAY,
        "path": STRING,
        "paths": STRING_ARRAY,
        "name": STRING,
        "names": STRING_ARRAY,
        "title": STRING,
        "items": {"type": "array", "items": {"type": "integer"}},
        "page": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
        "filter": {"type": "object", "properties": {"limit": {"type": "integer"},
                                                    "region": STRING}},
    },
}

# protocol buffers wire types
_VARINT = 0
_FIXED64 = 1
_LENGTH_DELIMITED = 2
_FIXED32 = 5


def get_constraint_list(required):
    """Return one constraint of every type, required or optional where it has the choice."""
    domain_list = ["example.com"]
    constraint_list = [
        cv.Equals(path=["text"], value="value", required=required),
        cv.OneOf(path=["status"], values=["open", "closed"], required=required),
        cv.AtMost(path=["count"], max=100, required=required),
        cv.AtLeast(path=["offset"], min=0, required=required),
        cv.Between(path=["amount"], min=Decimal(0), max=Decimal("1000.5"), required=required),
        cv.DateRange(path=["when"], after="2025-01-01T00:00:00Z", before="2026-01-01T00:00:00Z",
                     required=required),
        cv.EmailInDomain(path=["to"], domains=domain_list, required=required),
        cv.EmailInDomain(path=["recipients"], domains=domain_list, required=required),
        cv.EmailListInDomain(path=["cc"], domains=domain_list, required=required),
        cv.UrlHostIn(path=["url"], hosts=domain_list, required=required),
        cv.UrlHostIn(path=["urls"], hosts=domain_list, required=required),
        cv.PathBeneath(path=["path"], root="/data", required=required),
        cv.PathBeneath(path=["paths"], root="/data", required=required),
        cv.NamePrefix(path=["name"], prefix="prefix/", required=required),
        cv.NamePrefix(path=["names"], prefix="prefix/", required=required),
        cv.MaxLength(path=["title"], max=100, required=required),
        cv.AtMost(path=["filter", "limit"], max=10, required=required),
        cv.Equals(path=["page"], value=1, required=required),
    ]
    if not required:
        constraint_list += [
            cv.Forbid(path=["mode"], value="value"),
            cv.Absent(path=["flag"]),
            cv.AllItemsIn(path=["tags"], values=["red", "green"]),
            cv.MaxItems(path=["items"], max=10),
        ]
    return constraint_list


def build_skeleton_token():
    """Return the skeleton token: the grant block, then one caveat block.

    For one tool holding an argument of every type, with one constraint of
    every type of the profile's catalogue, required and optional where the
    type has the choice, an expiry, an audience check and a user.
    """
    schema_by_tool_dict = {(SERVER_NAME, TOOL_NAME): SKELETON_SCHEMA}
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME,
                                 constraints=(get_constraint_list(True)
                                              + get_constraint_list(False)))]
    builder = cv.compile_grant_block(policy_list, schema_by_tool_dict, expires_at=EXPIRES_AT,
                                     user=USER)
    builder.add_check(cv.get_resource_check(RESOURCE_URI))
    # the key signs nothing that reaches the dictionary
    private_key = PrivateKey.from_bytes(bytes(32), Algorithm.Ed25519)
    token = builder.build(KeyPair.from_private_key(private_key).private_key)
    return token.append(cv.compile_caveat_block(policy_list, schema_by_tool_dict,
                                                expires_at=EXPIRES_AT))


def _read_varint(data, offset):
    """Return (value, next offset) of the varint at offset."""
    value = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7


def _read_field_list(data):
    """Return the (field number, value) pairs of a message; values of length-delimited
    fields as bytes, of others as integers."""
    field_list = []
    offset = 0
    while offset < len(data):
        key, offset = _read_varint(data, offset)
        number, wire_type = key >> 3, key & 0x07
        if wire_type == _VARINT:
            value, offset = _read_varint(data, offset)
        elif wire_type == _LENGTH_DELIMITED:
            length, offset = _read_varint(data, offset)
            value = data[offset:offset + length]
            offset += length
        elif wire_type == _FIXED64:
            value, offset = int.from_bytes(data[offset:offset + 8], "little"), offset + 8
        elif wire_type == _FIXED32:
            value, offset = int.from_bytes(data[offset:offset + 4], "little"), offset + 4
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
        field_list.append((number, value))
    return field_list


def get_block_bytes_list(token_bytes):
    """Return the serialized blocks of a serialized token, authority block first.

    A minimal protocol buffers reader: `Biscuit.authority` (field 2) and
    `Biscuit.blocks` (field 3) are `SignedBlock`s whose field 1 is the
    block (the `block` bytes, without signatures and keys).
    """
    block_list = []
    for number, value in _read_field_list(token_bytes):
        if number in (2, 3):
            block_list += [block for block_number, block in _read_field_list(value)
                           if block_number == 1]
    return block_list


def build_dictionary():
    """Return the dictionary bytes the current compiler writes.

    The serialized blocks of the skeleton token (`build_skeleton_token`),
    without signatures and keys, which are random: the caveat block first,
    then the grant block. DEFLATE codes nearer matches shorter, and every
    token has a grant block.

    Raises:
        ValueError: The dictionary is over 32 KiB, DEFLATE's window
            (`cp.MAX_DICTIONARY_BYTES`).
    """
    grant_bytes, caveat_bytes = get_block_bytes_list(build_skeleton_token().to_bytes())
    dictionary = caveat_bytes + grant_bytes
    if len(dictionary) > cp.MAX_DICTIONARY_BYTES:
        raise ValueError(f"dictionary of {len(dictionary)} bytes, over "
                         f"{cp.MAX_DICTIONARY_BYTES}")
    return dictionary


def write_dictionary(version, output_dir=DICTIONARY_DIR):
    """Write `dictionary_<version>.bin` in output_dir and return its path.

    Raises:
        FileExistsError: The file exists: a version is never regenerated.
    """
    path = Path(output_dir) / f"dictionary_{version}.bin"
    if path.exists():
        raise FileExistsError(f"{path} exists: a dictionary is frozen once written, "
                              f"write a new version")
    dictionary = build_dictionary()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(dictionary)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--version", type=int, required=True,
                        help="version of the compressed form the dictionary is for")
    parser.add_argument("--output-dir", type=Path, default=DICTIONARY_DIR)
    args = parser.parse_args()

    try:
        path = write_dictionary(args.version, args.output_dir)
    except FileExistsError as error:
        print(error, file=sys.stderr)
        return 1

    data = path.read_bytes()
    print(f"{path}: {len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
