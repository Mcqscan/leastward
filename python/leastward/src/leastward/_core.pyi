"""Type stubs of the native module `leastward._core`, built from the binding crate.

The Biscuit classes and errors are public through `leastward.biscuit`, and
`InternalError` through `leastward`; the functions and constants are the
entry points that the Python modules of `leastward` wrap. JSON values cross
as `json.loads` returns them; the Python classes some functions take or
return (`TrustedIssuer`, `CallDeniedError`…) are those of the wrapping
modules. `stubtest leastward._core` checks this file against the module.
"""

from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, ClassVar, TypeAlias, final

from leastward.resource_server.resource_server import (
    BudgetEntry,
    CallDecision,
    CallDeniedError,
    FailedCheck,
    TrustedIssuer,
)
from leastward.tool_schema.tool_schema import ProjectionError

__all__ = [
    "AUTHORIZER_MAX_TIME_MS",
    "COMPILER_VERSION",
    "COMPRESSION_VERSION",
    "COST_REASON",
    "DEFAULT_MAX_ITEMS",
    "DESCRIPTION_HEADER",
    "DESCRIPTION_MAX_LENGTH",
    "DICTIONARY_2_SHA256",
    "EXPIRED_TEXT",
    "ISSUER_MODE",
    "LEDGER_UNAVAILABLE_REASON",
    "LIMIT_REASON",
    "MAX_ARGUMENTS_DEPTH",
    "MAX_DEPTH",
    "MAX_DICTIONARY_BYTES",
    "MAX_EXPRESSION_OPS",
    "MAX_PATTERN_COST",
    "MAX_TOKEN_BYTES",
    "MAX_TOKEN_SYMBOLS",
    "MIN_COMPILER_VERSION",
    "NOT_JSON_REASON",
    "NUMBER_SCALE",
    "OTHER_AUDIENCE_TEXT",
    "OTHER_CHECKS_LINE",
    "OUTDATED_COMPILER_TEXT",
    "PATTERN_BASE_COST",
    "PATTERN_CHARACTER_COST",
    "PROFILE_VERSION",
    "PROJECTION_VERSION",
    "QUOTE_LENGTH",
    "REASON_LENGTH",
    "REQUIRED_PROJECTION_VERSION",
    "SCHEMA_HASH_LENGTH",
    "TOO_COSTLY_TEXT",
    "TYPE_ERROR_REASON",
    "UNRECOGNIZED_BLOCK_TEXT",
    "UNSAFE_CHARACTERS",
    "Algorithm",
    "AuthorizationError",
    "Authorizer",
    "AuthorizerBuilder",
    "AuthorizerLimits",
    "Biscuit",
    "BiscuitBlockError",
    "BiscuitBuildError",
    "BiscuitBuilder",
    "BiscuitSerializationError",
    "BiscuitValidationError",
    "BlockBuilder",
    "Check",
    "DataLogError",
    "Fact",
    "InternalError",
    "KeyPair",
    "Policy",
    "PrivateKey",
    "PublicKey",
    "Rule",
    "TokenErrorData",
    "UnverifiedBiscuit",
    "_panic_for_tests",
    "accepts",
    "annotate_tool_list_core",
    "audit_build_block_appended",
    "audit_build_call_decided",
    "audit_build_listing_served",
    "audit_build_request_rejected",
    "audit_build_token_issued",
    "audit_build_token_rejected",
    "audit_format_time",
    "audit_get_arguments_hash",
    "audit_get_token_dict",
    "authorize_call",
    "authorize_listing",
    "build_authorizer_builder",
    "build_email_list_pattern",
    "build_email_pattern",
    "build_path_pattern",
    "build_prefix_pattern",
    "build_url_pattern",
    "check_pattern",
    "compile_caveat_block",
    "compile_constraint",
    "compile_grant_block",
    "compress_token_bytes",
    "convert_leaf_value",
    "decompress_token",
    "describe",
    "explain_violation",
    "format_path",
    "get_argument_list",
    "get_argument_summary",
    "get_authorizer_check_list",
    "get_authorizer_source",
    "get_binding_check",
    "get_block_statement_list",
    "get_compiler_check",
    "get_depth",
    "get_dictionary",
    "get_fact_list",
    "get_failed_check_detail_list",
    "get_failed_check_list",
    "get_guarded_code",
    "get_pattern",
    "get_policy_list",
    "get_projection_check",
    "get_resource_check",
    "get_schema_hash",
    "get_sub_schema",
    "get_type_set",
    "get_unconstrained_argument_list",
    "holds_surrogate",
    "is_allow_policy_matched",
    "is_compiler_check",
    "is_expiry_check",
    "is_limit_error",
    "is_projection_check",
    "is_resource_check",
    "is_type_error",
    "matches",
    "normalize_default_scheme",
    "normalize_domain",
    "normalize_domain_list",
    "normalize_json_form",
    "normalize_port_list",
    "normalize_prefix",
    "normalize_root",
    "normalize_schema",
    "normalize_scheme_list",
    "parse_email_list_pattern",
    "parse_email_pattern",
    "parse_path_pattern",
    "parse_prefix_pattern",
    "parse_request_body",
    "parse_url_pattern",
    "quote_value",
    "read_call_params",
    "read_constraint",
    "read_tool_policy",
    "read_tool_policy_list",
    "recognize_check",
    "rs_authorize_call",
    "rs_get_budget_denial",
    "rs_get_denial_reason",
    "rs_get_failed_check_list",
    "rs_get_granted_tool_set",
    "rs_get_ledger_unavailable_denial",
    "rs_get_listed_tool_set",
    "rs_get_listing_denial",
    "rs_get_projection_reason",
    "rs_get_user",
    "rs_has_catalog_access",
    "rs_has_catalog_index_access",
    "rs_is_expired",
    "rs_is_tool_listed",
    "rs_may_use_passthrough",
    "rs_verify_authorization",
    "rs_verify_token",
    "sort_values",
    "to_canonical_json",
    "to_schema_fragment",
]

_Json: TypeAlias = Any
_Path: TypeAlias = Sequence[str | int]
_SchemaByTool: TypeAlias = dict[tuple[str, str], _Json]
_Term: TypeAlias = (
    bool
    | int
    | str
    | datetime
    | bytes
    | list[Any]
    | tuple[Any, ...]
    | set[Any]
    | frozenset[Any]
    | dict[str | int, Any]
    | None
)
_Parameters: TypeAlias = dict[str, _Term]
_ScopeParameters: TypeAlias = dict[str, PublicKey]
_Root: TypeAlias = PublicKey | Callable[[int | None], PublicKey]

# ---------------------------------------------------------------- errors

class InternalError(Exception):
    """A defect of the core library: a Rust panic, raised as an `Exception`
    so that callers which deny on any error deny."""

class AuthorizationError(Exception):
    """An authorization failed: a check, a policy, a limit or an error of
    evaluation. The profile's operations read its failed checks as data."""

class BiscuitValidationError(Exception):
    """A token could not be deserialized or its signatures verified."""

class DataLogError(Exception):
    """A Datalog statement or a parameter could not be read."""

class BiscuitBuildError(Exception):
    """A token could not be built."""

class BiscuitBlockError(Exception):
    """A block could not be appended or read."""

class BiscuitSerializationError(Exception):
    """A token could not be serialized."""

@final
class TokenErrorData:
    """The error biscuit-auth returned, held by an `AuthorizationError`."""

# ---------------------------------------------------------------- keys

@final
class Algorithm:
    """The signature algorithm of a key."""

    Ed25519: ClassVar[Algorithm]
    Secp256r1: ClassVar[Algorithm]
    Secp384r1: ClassVar[Algorithm]

    def __int__(self) -> int: ...

@final
class PublicKey:
    """A public key."""

    def __new__(cls, text: str) -> PublicKey:
        """A public key from its text form, `ed25519/<hex>`,
        `secp256r1/<hex>` or `secp384r1/<hex>`; `ValueError` otherwise."""

    @staticmethod
    def from_bytes(data: bytes, algorithm: Algorithm) -> PublicKey:
        """A public key from its raw bytes."""

    def to_bytes(self) -> bytes:
        """The key's raw bytes."""

@final
class PrivateKey:
    """A private key."""

    def __new__(cls, text: str) -> PrivateKey:
        """A private key from its text form, `ed25519-private/<hex>`,
        `secp256r1-private/<hex>` or `secp384r1-private/<hex>`;
        `ValueError` otherwise."""

    @staticmethod
    def from_bytes(data: bytes, algorithm: Algorithm) -> PrivateKey:
        """A private key from its raw bytes."""

    def to_bytes(self) -> bytes:
        """The key's raw bytes."""

@final
class KeyPair:
    """A private key and its public key."""

    def __new__(cls) -> KeyPair:
        """A new random Ed25519 key pair."""

    @staticmethod
    def from_private_key(private_key: PrivateKey) -> KeyPair:
        """The key pair of a private key."""

    @property
    def public_key(self) -> PublicKey: ...
    @property
    def private_key(self) -> PrivateKey: ...

# ---------------------------------------------------------------- tokens

@final
class Biscuit:
    """A token whose signatures are verified, the root's included."""

    @staticmethod
    def from_bytes(data: bytes, root: _Root) -> Biscuit:
        """A token from its binary form, verified with `root`: a
        `PublicKey`, or a callable from the root key id (int or None) to
        one; `BiscuitValidationError` otherwise."""

    @staticmethod
    def from_base64(text: str, root: _Root) -> Biscuit:
        """A token from its URL-safe base64 form, verified as `from_bytes`."""

    def to_bytes(self) -> bytes:
        """The token's binary form."""

    def to_base64(self) -> str:
        """The token's URL-safe base64 form."""

    def append(self, block: BlockBuilder) -> Biscuit:
        """The token with `block` appended, signed with a new Ed25519 key."""

    def append_with_key(self, block: BlockBuilder, next_key: PrivateKey) -> Biscuit:
        """The token with `block` appended; the next block appended is
        signed with `next_key`."""

    def block_count(self) -> int:
        """The number of blocks, the authority block included."""

    def block_source(self, index: int) -> str:
        """The Datalog source of a block (0 is the authority block)."""

    @property
    def revocation_ids(self) -> list[str]:
        """One revocation id per block, in block order, lower-case hex."""

@final
class UnverifiedBiscuit:
    """A token read without its root key: the signatures between its blocks
    are checked, the root's is not until `verify`."""

    @staticmethod
    def from_bytes(data: bytes) -> UnverifiedBiscuit:
        """A token from its binary form."""

    @staticmethod
    def from_base64(text: str) -> UnverifiedBiscuit:
        """A token from its URL-safe base64 form."""

    def to_bytes(self) -> bytes:
        """The token's binary form."""

    def to_base64(self) -> str:
        """The token's URL-safe base64 form."""

    def append(self, block: BlockBuilder) -> UnverifiedBiscuit:
        """The token with `block` appended, signed with a new Ed25519 key."""

    def block_count(self) -> int:
        """The number of blocks, the authority block included."""

    def block_source(self, index: int) -> str:
        """The Datalog source of a block (0 is the authority block)."""

    def root_key_id(self) -> int | None:
        """The root key id the token names, if any."""

    @property
    def revocation_ids(self) -> list[str]:
        """One revocation id per block, in block order, lower-case hex."""

    def verify(self, root: _Root) -> Biscuit:
        """The token, its root signature checked with `root` (as
        `Biscuit.from_bytes`)."""

# ---------------------------------------------------------------- builders

@final
class BiscuitBuilder:
    """The authority block of a new token."""

    def __new__(
        cls,
        source: str | None = None,
        parameters: _Parameters | None = None,
        scope_parameters: _ScopeParameters | None = None,
    ) -> BiscuitBuilder:
        """A builder, from Datalog `source` with `{name}` parameters."""

    def add_fact(self, fact: Fact) -> None: ...
    def add_check(self, check: Check) -> None: ...
    def set_root_key_id(self, root_key_id: int) -> None: ...
    def build(self, private_key: PrivateKey) -> Biscuit:
        """The token, signed with the root's `private_key`."""

@final
class BlockBuilder:
    """An attenuation block, to append to a token."""

    def __new__(
        cls,
        source: str | None = None,
        parameters: _Parameters | None = None,
        scope_parameters: _ScopeParameters | None = None,
    ) -> BlockBuilder:
        """A builder, from Datalog `source` with `{name}` parameters."""

    def add_fact(self, fact: Fact) -> None: ...
    def add_check(self, check: Check) -> None: ...
    def add_code(
        self,
        source: str,
        parameters: _Parameters | None = None,
        scope_parameters: _ScopeParameters | None = None,
    ) -> None:
        """Adds the statements of Datalog `source`."""

@final
class AuthorizerLimits:
    """The limits of an authorizer's evaluation."""

    @property
    def max_facts(self) -> int: ...
    @property
    def max_iterations(self) -> int: ...
    @property
    def max_time(self) -> timedelta: ...

@final
class AuthorizerBuilder:
    """The facts, checks and policies of an authorizer."""

    def __new__(
        cls,
        source: str | None = None,
        parameters: _Parameters | None = None,
        scope_parameters: _ScopeParameters | None = None,
    ) -> AuthorizerBuilder:
        """A builder, from Datalog `source` with `{name}` parameters."""

    def limits(self) -> AuthorizerLimits: ...
    def build(self, token: Biscuit) -> Authorizer:
        """An authorizer of `token`."""

    def build_unauthenticated(self) -> Authorizer:
        """An authorizer without a token."""

@final
class Authorizer:
    """An authorizer, built by `AuthorizerBuilder`."""

    def authorize(self) -> int:
        """Runs the checks and policies; the index of the allow policy that
        matched, or `AuthorizationError`."""

    def query(self, rule: Rule) -> list[Fact]:
        """The facts `rule` produces."""

# ---------------------------------------------------------------- statements

@final
class Fact:
    """A Datalog fact."""

    def __new__(cls, source: str, parameters: _Parameters | None = None) -> Fact:
        """A fact from its source, with `{name}` parameters."""

    @property
    def name(self) -> str:
        """The predicate's name."""

    @property
    def terms(self) -> list[Any]:
        """The predicate's terms as Python values (dates as aware UTC
        datetimes)."""

@final
class Rule:
    """A Datalog rule."""

    def __new__(cls, source: str, parameters: _Parameters | None = None) -> Rule:
        """A rule from its source, with `{name}` parameters."""

@final
class Check:
    """A Datalog check."""

    def __new__(cls, source: str, parameters: _Parameters | None = None) -> Check:
        """A check from its source, with `{name}` parameters."""

@final
class Policy:
    """A Datalog allow or deny policy."""

    def __new__(cls, source: str, parameters: _Parameters | None = None) -> Policy:
        """A policy from its source, with `{name}` parameters."""

# ---------------------------------------------------------------- constants

MIN_COMPILER_VERSION: int
AUTHORIZER_MAX_TIME_MS: int
PROJECTION_VERSION: int
NUMBER_SCALE: int
MAX_DEPTH: int
MAX_ARGUMENTS_DEPTH: int
SCHEMA_HASH_LENGTH: int
COMPILER_VERSION: int
REQUIRED_PROJECTION_VERSION: int
PATTERN_BASE_COST: int
PATTERN_CHARACTER_COST: int
MAX_PATTERN_COST: int
DEFAULT_MAX_ITEMS: int

COMPRESSION_VERSION: int
MAX_TOKEN_BYTES: int
MAX_DICTIONARY_BYTES: int
DICTIONARY_2_SHA256: str

QUOTE_LENGTH: int
UNSAFE_CHARACTERS: str

REASON_LENGTH: int
OUTDATED_COMPILER_TEXT: str
EXPIRED_TEXT: str
OTHER_AUDIENCE_TEXT: str
COST_REASON: str
LIMIT_REASON: str
TYPE_ERROR_REASON: str
NOT_JSON_REASON: str
UNRECOGNIZED_BLOCK_TEXT: str
TOO_COSTLY_TEXT: str
MAX_EXPRESSION_OPS: int
MAX_TOKEN_SYMBOLS: int
LEDGER_UNAVAILABLE_REASON: str
DESCRIPTION_HEADER: str
OTHER_CHECKS_LINE: str
DESCRIPTION_MAX_LENGTH: int

PROFILE_VERSION: str
ISSUER_MODE: str

# ---------------------------------------------------------------- tool_schema

def parse_request_body(body: str | bytes) -> _Json: ...
def read_call_params(params: _Json) -> tuple[str, _Json]: ...
def get_depth(value: _Json) -> int: ...
def holds_surrogate(value: _Json) -> bool: ...
def authorize_call(
    token: Biscuit,
    server_name: str,
    tool_name: str,
    arguments_dict: _Json,
    schema_dict: _Json,
    extra_fact_list: Sequence[Fact] | None = None,
    extra_check_list: Sequence[Check] | None = None,
    max_time: timedelta | None = None,
    min_compiler_version: int | None = None,
    now: datetime | None = None,
) -> Authorizer: ...
def authorize_listing(
    token: Biscuit,
    server_name: str,
    tool_name: str,
    schema_dict: _Json,
    extra_fact_list: Sequence[Fact] | None = None,
    extra_check_list: Sequence[Check] | None = None,
    max_time: timedelta | None = None,
    min_compiler_version: int | None = None,
    now: datetime | None = None,
) -> Authorizer: ...
def get_compiler_check(min_version: int | None = None) -> Check: ...
def is_compiler_check(check_source: str) -> bool: ...
def get_authorizer_check_list(
    min_compiler_version: int | None = None,
    extra_check_list: Sequence[Check] | None = None,
) -> list[Check]: ...
def get_failed_check_detail_list(
    error: AuthorizationError,
    token: object = None,
    authorizer_check_list: object = None,
) -> list[tuple[int | str, str]]: ...
def get_failed_check_list(
    error: AuthorizationError,
    token: object = None,
    authorizer_check_list: object = None,
) -> list[str]: ...
def is_limit_error(error: AuthorizationError) -> bool: ...
def is_type_error(error: AuthorizationError) -> bool: ...
def is_allow_policy_matched(error: AuthorizationError) -> bool: ...
def get_block_statement_list(token: Biscuit) -> list[list[str]]: ...
def get_fact_list(
    server_name: str,
    tool_name: str,
    arguments_dict: _Json,
    schema_dict: _Json,
    now: datetime | None = None,
) -> list[Fact]: ...
def get_policy_list() -> list[Policy]: ...
def get_authorizer_source(fact_list: Sequence[Fact], policy_list: Sequence[Policy]) -> str: ...
def build_authorizer_builder(
    fact_list: Sequence[Fact],
    policy_list: Sequence[Policy],
    check_list: Sequence[Check] | None = None,
    max_time: timedelta | None = None,
) -> AuthorizerBuilder: ...
def normalize_schema(schema_dict: _Json) -> _Json: ...
def get_argument_summary(schema_dict: _Json) -> list[_Json]: ...
def get_schema_hash(schema_dict: _Json) -> bytes: ...
def convert_leaf_value(
    value: _Json | datetime, schema_dict: _Json
) -> int | str | bool | datetime: ...
def get_sub_schema(schema_dict: _Json, path_list: _Path) -> _Json: ...
def get_type_set(schema_dict: _Json) -> set[str]: ...
def to_canonical_json(value: _Json) -> str: ...

# ---------------------------------------------------------------- compression

def compress_token_bytes(data: bytes) -> str: ...
def decompress_token(text: str) -> bytes: ...
def get_dictionary(version: int) -> bytes: ...

# ---------------------------------------------------------------- caveats

def normalize_json_form(kind: str, data: _Json) -> _Json: ...
def compile_caveat_block(
    tool_policy_list: Iterable[_Json],
    schema_by_tool_dict: _SchemaByTool | None,
    expires_at: datetime | None = None,
    block_index: int | None = None,
) -> BlockBuilder: ...
def compile_grant_block(
    tool_policy_list: Iterable[_Json],
    schema_by_tool_dict: _SchemaByTool | None,
    expires_at: datetime | None = None,
    user: str | None = None,
) -> BiscuitBuilder: ...
def compile_constraint(constraint: _Json, schema_dict: _Json) -> list[str]: ...
def get_projection_check(min_version: int = ...) -> Check: ...
def is_projection_check(check_source: str) -> bool: ...
def get_resource_check(resource_uri: str) -> Check: ...
def is_resource_check(check_source: str) -> bool: ...
def is_expiry_check(check_source: str) -> bool: ...
def get_binding_check(binding_list: Sequence[tuple[str, str, bytes]]) -> Check: ...
def get_guarded_code(quantifier_name: str, predicate: str, expression: str) -> str: ...
def format_path(path_list: _Path) -> str: ...
def quote_value(value: _Json, is_missing: bool = False) -> str: ...
def describe(constraint: _Json, is_array: bool = False) -> str: ...
def explain_violation(constraint: _Json, value: _Json, is_missing: bool = False) -> str: ...
def to_schema_fragment(constraint: _Json) -> _Json: ...
def accepts(constraint: _Json, value: _Json) -> bool: ...
def get_pattern(constraint: _Json) -> str | None: ...
def read_tool_policy_list(json_list: _Json) -> _Json: ...
def read_tool_policy(json_dict: _Json) -> _Json: ...
def read_constraint(json_dict: _Json) -> _Json: ...
def get_argument_list(schema_dict: _Json) -> list[_Json]: ...
def get_unconstrained_argument_list(
    tool_policy_list: Iterable[_Json],
    schema_by_tool_dict: _SchemaByTool | None,
) -> list[_Json]: ...
def sort_values(value_list: _Json) -> _Json: ...
def normalize_domain(domain: str) -> str: ...
def normalize_domain_list(domain_list: Sequence[str]) -> list[str]: ...
def normalize_root(root: str) -> str: ...
def normalize_prefix(prefix: str) -> str: ...
def build_email_pattern(domain_list: Sequence[str], include_subdomains: bool) -> str: ...
def build_email_list_pattern(domain_list: Sequence[str], include_subdomains: bool) -> str: ...
def normalize_scheme_list(scheme_list: Sequence[str]) -> list[str]: ...
def normalize_default_scheme(
    default_scheme: str | None, scheme_list: Sequence[str]
) -> str | None: ...
def normalize_port_list(port_list: Sequence[int] | None) -> list[int] | None: ...
def build_url_pattern(
    host_list: Sequence[str],
    include_subdomains: bool,
    scheme_list: Sequence[str],
    port_list: Sequence[int] | None,
    optional_scheme: bool = False,
) -> str: ...
def parse_url_pattern(
    pattern: str,
) -> tuple[list[str], bool, list[str], list[int] | None, str | None] | None: ...
def build_path_pattern(root: str) -> str: ...
def build_prefix_pattern(prefix: str) -> str: ...
def parse_email_pattern(pattern: str) -> tuple[list[str], bool] | None: ...
def parse_email_list_pattern(pattern: str) -> tuple[list[str], bool] | None: ...
def parse_path_pattern(pattern: str) -> str | None: ...
def parse_prefix_pattern(pattern: str) -> str | None: ...
def matches(pattern: str, value: str) -> bool: ...
def check_pattern(pattern: str, sample: str) -> None: ...
def recognize_check(
    check_source: str,
    schema_by_tool_dict: _SchemaByTool | None = None,
    block_index: int = 0,
) -> dict[str, Any] | None: ...

# ---------------------------------------------------------------- resource_server

def rs_verify_authorization(
    authorization_list: Sequence[str],
    issuer_by_key_id_dict: dict[int | None, TrustedIssuer],
    server_name: str | None = None,
    resource_uri: str | None = None,
    now: datetime | None = None,
) -> tuple[Biscuit, TrustedIssuer]: ...
def rs_verify_token(
    token_b64: str,
    issuer_by_key_id_dict: dict[int | None, TrustedIssuer],
    server_name: str | None = None,
    resource_uri: str | None = None,
    now: datetime | None = None,
) -> tuple[Biscuit, TrustedIssuer]: ...
def rs_is_expired(token: Biscuit, now: datetime | None = None) -> bool: ...
def rs_get_granted_tool_set(token: Biscuit, server_name: str) -> set[str]: ...
def rs_has_catalog_access(token: Biscuit, issuer: TrustedIssuer, server_name: str) -> bool: ...
def rs_has_catalog_index_access(token: Biscuit, issuer: TrustedIssuer) -> bool: ...
def rs_get_user(token: Biscuit) -> str | None: ...
def rs_get_listed_tool_set(
    token: Biscuit,
    server_name: str,
    schema_by_tool_name_dict: Mapping[str, _Json],
    resource_uri: str,
    max_time: timedelta | None = None,
    now: datetime | None = None,
) -> set[str]: ...
def rs_may_use_passthrough(
    token: Biscuit,
    server_name: str,
    schema_by_tool_name_dict: Mapping[str, _Json],
    resource_uri: str,
    max_time: timedelta | None = None,
    now: datetime | None = None,
) -> bool: ...
def rs_get_listing_denial(
    token: Biscuit,
    server_name: str,
    tool_name: str,
    schema_dict: _Json,
    resource_uri: str,
    max_time: timedelta | None = None,
    now: datetime | None = None,
) -> CallDeniedError | None: ...
def rs_is_tool_listed(
    token: Biscuit,
    server_name: str,
    tool_name: str,
    schema_dict: _Json,
    resource_uri: str,
    max_time: timedelta | None = None,
    now: datetime | None = None,
) -> bool: ...
def rs_authorize_call(
    token: Biscuit,
    server_name: str,
    tool_name: str,
    arguments_dict: _Json,
    schema_dict: _Json,
    resource_uri: str,
    max_time: timedelta | None = None,
    now: datetime | None = None,
    has_ledger: bool = False,
) -> list[BudgetEntry]: ...
def rs_get_budget_denial(entry: BudgetEntry, spent: int) -> CallDeniedError: ...
def rs_get_ledger_unavailable_denial() -> CallDeniedError: ...
def rs_get_denial_reason(
    error: AuthorizationError,
    server_name: str,
    tool_name: str,
    arguments_dict: _Json,
    schema_dict: _Json,
) -> str: ...
def rs_get_failed_check_list(
    error: AuthorizationError,
    server_name: str,
    tool_name: str,
    arguments_dict: _Json,
    schema_dict: _Json,
) -> list[FailedCheck]: ...
def rs_get_projection_reason(error: ProjectionError) -> str: ...
def annotate_tool_list_core(
    token: Biscuit,
    server_name: str,
    tool_list: Sequence[_Json],
    description: bool = True,
    keywords: bool = True,
    description_max_length: int = ...,
) -> list[dict[str, Any] | None]: ...

# ---------------------------------------------------------------- audit

def audit_format_time(now: datetime) -> str: ...
def audit_get_arguments_hash(arguments_dict: _Json) -> str | None: ...
def audit_get_token_dict(token: Biscuit, issuer_key_id: int | None) -> dict[str, Any]: ...
def audit_build_token_issued(
    kind: str,
    name: str,
    now: datetime,
    token: Biscuit,
    issuer_key_id: int | None,
    client_id: str | None,
    server_name: str | None,
    resource_uri: str | None,
    tool_name_list: Sequence[str],
    policy_list: Iterable[_Json],
    expires_at: datetime,
    catalog: bool = False,
    catalog_index: bool = False,
) -> dict[str, Any]: ...
def audit_build_block_appended(
    kind: str,
    name: str,
    now: datetime,
    token: Biscuit,
    issuer_key_id: int | None,
    policy_list: Iterable[_Json],
    agent: str | None = None,
    expires_at: datetime | None = None,
) -> dict[str, Any]: ...
def audit_build_listing_served(
    kind: str,
    name: str,
    now: datetime,
    token: Biscuit,
    issuer_key_id: int | None,
    server_name: str,
    resource_uri: str,
    tool_name_list: Sequence[str],
    catalog: bool = False,
) -> dict[str, Any]: ...
def audit_build_call_decided(
    kind: str,
    name: str,
    now: datetime,
    token: Biscuit,
    issuer_key_id: int | None,
    server_name: str,
    tool_name: str,
    resource_uri: str,
    arguments_dict: _Json,
    decision: CallDecision,
    copy_arguments: bool = False,
) -> dict[str, Any]: ...
def audit_build_token_rejected(
    kind: str,
    name: str,
    now: datetime,
    rejection_class: str,
    server_name: str | None,
    resource_uri: str | None,
    token: Biscuit | None = None,
    issuer_key_id: int | None = None,
) -> dict[str, Any]: ...
def audit_build_request_rejected(
    kind: str,
    name: str,
    now: datetime,
    token: Biscuit,
    issuer_key_id: int | None,
    request_class: str,
    server_name: str,
    resource_uri: str,
    method: str | None = None,
) -> dict[str, Any]: ...

# ---------------------------------------------------------------- tests

def _panic_for_tests(message: str) -> None: ...
