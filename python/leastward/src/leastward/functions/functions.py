"""
Intention:
    Authorize calls to plain Python functions with Leastward tokens, without
    MCP (Model Context Protocol), a gateway or a server: a decorator makes a
    function a tool of the profile, so that tokens can grant it, holders can
    narrow it, and each call is authorized before the function's body runs.
    - `@ward(namespace=None, name=None, token_required=True)` registers the
      function under `(namespace, name)` and derives its `inputSchema` from
      its signature;
    - `function.arg("amount").at_most(10)` builds a constraint on one
      argument (string path, or a list for nested arguments);
    - `function.allow(*constraints)` is the function's `ToolPolicy`;
    - `grant(*items, private_key=..., root_key_id=None)` issues a token
      for the functions named by its items: policies, constraints (which
      allow their function implicitly: `grant(f.arg("x").at_most(5),
      private_key=...)`) or decorated functions (allowed without
      constraints); `root_key_id` lets a verifier that trusts several keys
      (`resource_server.verify_token`) pick the one to check it with;
      `narrow_to(token, *items)` keeps only the functions named by items of
      the same three kinds; `narrow_by(token, *constraints)` keeps every
      granted function and adds the constraints;
    - `with using(token): transfer(amount=3)` authorizes the plain call;
      `transfer.call(token, amount=3)` is the explicit form. Without trusted
      issuers, any token is checked as it is, one signed in the process
      with a key of its own as well. `set_trusted_issuers(issuer_list)`
      makes every call verify the token's signature first (a token or its
      text), so only tokens of those issuers pass. A refused call
      raises `CallDeniedError` with the reason for the caller, as the gateway
      refuses; a call without a token raises `MissingTokenError` unless the
      function is declared `token_required=False`.
    - audit events of the checked calls and of the narrowings, in the shape
      the gateway emits them, to a sink `set_audit` chooses.
    - budgets: `function.arg("amount").total_at_most(500)` and
      `function.max_calls(3)` limit a function across calls; `set_ledger`
      sets the ledger that keeps the totals, for the whole process.

Implementation details:
    - the profile's vocabulary is MCP's: a token grants `right(server,
      tool)`. Here the namespace is written as the server and the name as
      the tool; `allow` returns the profile's `ToolPolicy`, with those
      fields.
    - the name is the function's module and `__qualname__`. A function
      of `__main__` takes the module name its file would have once
      imported: `__spec__.name` under `python -m`, the file's stem when the
      file is run; without either (REPL, `python -c`, a script read from
      standard input, notebooks) the name is the `__qualname__` alone. The
      default namespace is `python:<top-level package>`, or
      `DEFAULT_NAMESPACE` without a module.
      Namespace and name are written in the token: renaming or moving a
      function retires the tokens that grant it.
    - the registry maps `(namespace, name)` to the registered function, under
      a lock. A function with the same key but another source (real path of
      `co_filename`, `co_firstlineno`) is refused (`DUPLICATE`); the same
      source registered again (a module imported both as `__main__` and by
      name) replaces the entry. The schema hash cannot tell two functions
      apart: two functions with one signature have the same schema.
    - the schema is the JSON Schema of a pydantic model built from the
      signature (`create_model`, annotations evaluated with `eval_str`, an
      unannotated parameter typed `Any`, defaults kept); `*args` and
      `**kwargs` have no name to constrain and raise `TypeError`. The
      schema hash covers the whole schema, so the MCP SDK's schema of the
      same function (titles, model name) differs: a token for one does not
      authorize the other.
    - a call binds its arguments to the signature and fills in the
      defaults before the check, so the token checks the values the body
      receives (`transfer()` with `amount=100` is checked as 100). The
      values cross as their JSON form (`to_jsonable_python`); the
      projection refuses a value of another JSON type than the schema's.
      The decision is `resource_server.decide_call`, with the server name as
      the resource URI.
    - `using` sets a `ContextVar`: each thread and asyncio task sees its own
      token, and the previous one is restored on exit. A token set there is
      checked even for `token_required=False` functions.
    - constraints are checked against the function's schema when built
      (`cv.compile_constraint`): an unknown argument or a constraint of
      another type raises `PolicyError` on that line, not when the token is
      compiled. `arg` refuses an unknown top-level argument at once.
    - `grant` and `narrow_to` merge the constraints of a function into its
      first policy among the items, or into one new policy at the place of
      its first constraint. Every constraint is a check of its own, guarded
      by its tool, in the authority block as in a caveat block, so merging
      and the order of the items change the token's bytes, never what it
      allows.
    - `narrow_by` reads the granted functions from the authority block's
      `right` facts, in every namespace; one not registered in this process
      raises `RegistryError` (`UNREGISTERED`), since a caveat block that
      does not list it would drop it.
    - budgets (`leastward.budgets`): the ledger of `set_ledger` (None by
      default: budgeted functions are refused, never counted in a ledger
      chosen silently) spends a call's budgets after the decision and
      before the body, never refunded, through `budgets.decide_and_spend`;
      an exhausted budget raises `CallDeniedError` with cause `budget`, an
      unavailable ledger with cause `ledger_unavailable`. Expired entries
      stay until the application calls the ledger's `delete_expired`.
    - trusted issuers (`set_trusted_issuers`, process-wide, None by
      default): each checked call verifies the token with
      `resource_server.verify_token` before the decision, the namespace as
      the server name (an issuer must list it in its `server_set`). A
      token object is serialized for this (`to_base64`): a parsed token
      does not expose the key that signed it. Each call pays a signature
      verification. A failed verification emits `token_rejected` and
      raises `TokenError`. A token's text without trusted issuers raises
      `TypeError`: there is no key to read it with.
    - `async def` functions get an `AsyncWardFunction`, whose calls return a
      coroutine: the check runs when it is awaited, on the event loop.
      `inspect.iscoroutinefunction` is False for it.
    - audit events (`leastward.audit`), to the sink of `set_audit` (default:
      one JSON line per event on the `leastward.audit` logger, at INFO):
      - `call_decided` for each checked call, before the body runs (kind
        `server`: the decision is the resource server's), with the decision
        once its budgets are spent, arguments hashed,
        copied with `copy_arguments`; `token_rejected` for a token that
        expired; `request_rejected` for arguments the authorizer refuses to
        read (`ts.InvalidRequestError`: a surrogate, nesting too deep), with
        no method. The call's `server` and `resource` are the namespace.
      - `block_appended` for `narrow_to` and `narrow_by` (kind `harness`),
        with the `agent` that asked, if given.
      - no `token_issued` for `grant`: that event is the OAuth issuer's
        (one server, a client, an expiry), and a grant here may span
        namespaces. The token's revocation ids identify it in every later
        event: a child's list starts with its parent's.
      - `issuer_key_id` is the root key id of the trusted issuer that
        verified the token; None without trusted issuers.
      - with `fail_closed`, a sink failure raises `AuditError` from the
        check or from `narrow_*`, so the body does not run and no token is
        returned. A call without a token emits nothing.
    - methods: `__set_name__`, called when the class is created, drops the
      first parameter (`self`) from the signature and the schema and
      registers the function again (same key and source); `__get__` binds
      the instance (`BoundWardFunction`), passed to the body but not to the
      check: a token for `Account.transfer` allows it on every instance.
      The bound method shows the method's name and docstring, and its
      signature without `self` (`__signature__`), as agent frameworks read
      them to declare a tool.
      `Account.transfer(account, ...)` takes the instance first, as a plain
      function would. `@staticmethod` over `@ward()` is a function (no
      `__set_name__` reaches it); `@classmethod` over `@ward()` raises
      `TypeError` when accessed on Python 3.11 and 3.12, which chain its
      `__get__` (3.13 does not: the class then reaches the check and is
      refused as no JSON value).

Usage tips:
    from leastward.biscuit import KeyPair
    from leastward.functions import ward, grant, narrow_by, using

    @ward()
    def transfer(amount: int): ...

    @ward()
    def get_balance(account: str): ...

    key_pair = KeyPair()
    token = grant(transfer.allow(transfer.arg("amount").at_most(10)),
                  get_balance.allow(), private_key=key_pair.private_key)
    token = narrow_by(token, transfer.arg("amount").at_most(5))
    with using(token):
        transfer(amount=3)          # runs
        transfer(amount=7)          # raises CallDeniedError
    transfer.call(token, amount=3)  # the same check, without `using`

    set_trusted_issuers([TrustedIssuer("billing", 1, public_key,
                                       frozenset({transfer.namespace}))])
    with using(token_text):         # or a token; only tokens of `billing` pass
        transfer(amount=3)

    set_audit("billing-worker", sink=queue.put_nowait, fail_closed=True)

    set_ledger(InMemoryLedger())   # from leastward.budgets
    token = grant(transfer.allow(transfer.arg("amount").total_at_most(500),
                                 transfer.max_calls(20)), private_key=...)
"""

import contextlib
import contextvars
import functools
import inspect
import os
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import create_model
from pydantic_core import to_jsonable_python

from leastward.audit import audit
from leastward.biscuit import AuthorizerBuilder, Rule
from leastward.budgets import budgets as bd
from leastward.caveats import caveats as cv
from leastward.caveats import errors
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

# prefix of the default namespace: `python:<top-level package>`
NAMESPACE_PREFIX = "python:"
# default namespace of the functions whose module has no name
DEFAULT_NAMESPACE = "python"

# name of the emitter of the audit events, unless `set_audit` names it
DEFAULT_EMITTER_NAME = "leastward.functions"

# codes of RegistryError
DUPLICATE = "duplicate"
UNREGISTERED = "unregistered"
CODE_LIST = [DUPLICATE, UNREGISTERED]

_token_variable = contextvars.ContextVar("leastward_functions_token", default=None)
_registry_lock = threading.Lock()
# (namespace, name) -> the WardFunction registered under it
_function_by_key_dict = {}


@dataclass(frozen=True)
class _AuditSettings:
    """The emitters of the audit events, replaced as a whole by `set_audit`."""

    server_emitter: Any
    harness_emitter: Any
    copy_arguments: bool


def _make_audit_settings(name, sink, copy_arguments, fail_closed):
    return _AuditSettings(audit.Emitter(audit.SERVER, name, sink, fail_closed),
                          audit.Emitter(audit.HARNESS, name, sink, fail_closed),
                          copy_arguments)


_audit_settings = _make_audit_settings(DEFAULT_EMITTER_NAME, None, False, False)
# the budget ledger of `set_ledger`; None refuses budgeted functions
_ledger = None
# root key id -> TrustedIssuer; None: tokens are checked as they are
_issuer_by_key_id_dict = None


class RegistryError(LookupError):
    """A function the registry refuses or does not know; `code` (one of `CODE_LIST`) says why."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ArgumentConstraint:
    """A constraint of a decorated function: on one argument, or on its calls.

    Attributes:
        function (WardFunction): The function it constrains.
        constraint (Constraint): The constraint, e.g. `cv.AtMost`.
    """

    function: "WardFunction"
    constraint: Any


class Argument:
    """One argument of a decorated function; its methods build constraints on it.

    Each method builds the constraint of `leastward.caveats` of the same
    name, checked against the function's schema at once.
    """

    def __init__(self, function, path):
        self.function = function
        self.path = path

    def _build(self, constraint_class, **parameter_dict):
        constraint = constraint_class(path=self.path, **parameter_dict)
        cv.compile_constraint(constraint, self.function.schema)
        return ArgumentConstraint(self.function, constraint)

    def equals(self, value):
        """The argument is `value`."""
        return self._build(cv.Equals, value=value)

    def one_of(self, values):
        """The argument is one of `values`."""
        return self._build(cv.OneOf, values=list(values))

    def forbid(self, value):
        """The argument is not `value` (nor an array holding it)."""
        return self._build(cv.Forbid, value=value)

    def absent(self):
        """The argument is not sent (an explicit `null` passes)."""
        return self._build(cv.Absent)

    def at_most(self, maximum):
        """The numeric argument is at most `maximum`."""
        return self._build(cv.AtMost, max=maximum)

    def at_least(self, minimum):
        """The numeric argument is at least `minimum`."""
        return self._build(cv.AtLeast, min=minimum)

    def between(self, minimum, maximum):
        """The numeric argument is between `minimum` and `maximum`, both included."""
        return self._build(cv.Between, min=minimum, max=maximum)

    def date_range(self, after=None, before=None):
        """The date-time argument is within the bounds (RFC 3339 text)."""
        return self._build(cv.DateRange, after=after, before=before)

    def email_in_domain(self, domains, include_subdomains=False):
        """The argument is one email address in one of `domains`."""
        return self._build(cv.EmailInDomain, domains=list(domains),
                           include_subdomains=include_subdomains)

    def email_list_in_domain(self, domains, include_subdomains=False):
        """The argument is a list of email addresses, each in one of `domains`."""
        return self._build(cv.EmailListInDomain, domains=list(domains),
                           include_subdomains=include_subdomains)

    def url_host_in(self, hosts, include_subdomains=False, schemes=("https",), ports=None,
                    default_scheme=None):
        """The argument is a URL on one of `hosts` (see `cv.UrlHostIn`)."""
        return self._build(cv.UrlHostIn, hosts=list(hosts),
                           include_subdomains=include_subdomains, schemes=list(schemes),
                           ports=None if ports is None else list(ports),
                           default_scheme=default_scheme)

    def path_beneath(self, root):
        """The argument is a path beneath `root`."""
        return self._build(cv.PathBeneath, root=root)

    def name_prefix(self, prefix):
        """The argument is a name starting with `prefix`."""
        return self._build(cv.NamePrefix, prefix=prefix)

    def max_length(self, maximum):
        """The string argument has at most `maximum` characters."""
        return self._build(cv.MaxLength, max=maximum)

    def max_items(self, maximum):
        """The array argument has at most `maximum` items."""
        return self._build(cv.MaxItems, max=maximum)

    def all_items_in(self, values):
        """Every item of the array argument is one of `values`."""
        return self._build(cv.AllItemsIn, values=list(values))

    def total_at_most(self, maximum, required=True):
        """Over the calls, the numeric argument adds up to at most `maximum` (a budget).

        With `required=False`, a call without the argument counts 0.
        """
        return self._build(cv.TotalAtMost, max=maximum, required=required)


class WardFunction:
    """A decorated function: a tool of the profile, authorized on each call.

    Attributes:
        function (Callable): The decorated function.
        namespace (str): Namespace, written in tokens as the server.
        name (str): Name, written in tokens as the tool.
        schema (dict): The function's `inputSchema`.
        token_required (bool): Whether a call without a token is refused.
        is_method (bool): Whether it is a method of a class (`self` left
            out of the schema).
    """

    def __init__(self, function, namespace, name, token_required):
        functools.update_wrapper(self, function)
        self.function = function
        self.namespace = namespace
        self.name = name
        self.token_required = token_required
        self.signature = inspect.signature(function, eval_str=True)
        self.schema = _build_schema(function, self.signature)
        self.source = _get_source(function)
        self.is_method = False

    @property
    def key(self):
        """The function's `(namespace, name)`."""
        return (self.namespace, self.name)

    def __repr__(self):
        return f"<WardFunction {self.name} in {self.namespace}>"

    def __set_name__(self, owner, name):
        self.signature = self.signature.replace(
            parameters=list(self.signature.parameters.values())[1:])
        self.schema = _build_schema(self.function, self.signature)
        self.is_method = True
        _register(self)

    def __get__(self, instance, owner=None):
        if instance is None:
            return self
        if not self.is_method:
            raise TypeError(f"{self.name}: ward does not support class methods")
        return BoundWardFunction(self, instance)

    def __call__(self, *args, **kwargs):
        instance_tuple, args = self._split_instance(args)
        return self._run(instance_tuple, _token_variable.get(), args, kwargs)

    def call(self, token, /, *args, **kwargs):
        """Authorize the call against `token`, then run the function.

        Args:
            token (Biscuit | str | None): The token, or its text (compressed
                or plain) when trusted issuers are set.

        Raises:
            CallDeniedError: The token does not allow the call.
            TokenError: The token expired, or is not signed by a trusted
                issuer of the function's namespace.
            TypeError: The token is text and no trusted issuers are set.
        """
        instance_tuple, args = self._split_instance(args)
        return self._run(instance_tuple, token, args, kwargs)

    def arg(self, path):
        """Return the argument at `path` (a name, or a list of keys and indexes).

        Raises:
            PolicyError: The function has no such top-level argument
                (`UNKNOWN_PATH`).
        """
        path_list = [path] if isinstance(path, str) else list(path)
        if not path_list or path_list[0] not in self.schema.get("properties", {}):
            raise errors.PolicyError(errors.UNKNOWN_PATH,
                                     f"{self.name} has no argument {path_list!r}")

        return Argument(self, path_list)

    def max_calls(self, maximum):
        """Return the budget of at most `maximum` calls of the function."""
        constraint = cv.MaxCalls(max=maximum)
        cv.compile_constraint(constraint, self.schema)
        return ArgumentConstraint(self, constraint)

    def allow(self, *argument_constraints):
        """Return the function's `ToolPolicy`, under the given constraints.

        Raises:
            ValueError: A constraint is on another function's argument.
        """
        constraint_list = []
        for argument_constraint in argument_constraints:
            if argument_constraint.function.key != self.key:
                raise ValueError(f"a constraint on {argument_constraint.function.name} "
                                 f"cannot restrict {self.name}")
            constraint_list.append(argument_constraint.constraint)

        return cv.ToolPolicy(server=self.namespace, tool=self.name,
                             constraints=constraint_list)

    def _split_instance(self, args):
        if not self.is_method:
            return (), args
        if not args:
            raise TypeError(f"{self.name} needs its instance")
        return args[:1], args[1:]

    def _run(self, instance_tuple, token, args, kwargs):
        self._check(token, args, kwargs)
        return self.function(*instance_tuple, *args, **kwargs)

    def _verify(self, token, emitter):
        issuer_by_key_id_dict = _issuer_by_key_id_dict
        if issuer_by_key_id_dict is None:
            if isinstance(token, str):
                raise TypeError(f"{self.name}: a token's text needs trusted issuers to verify "
                                f"it (set_trusted_issuers)")
            return token, None

        token_text = token if isinstance(token, str) else token.to_base64()
        try:
            token, issuer = rs.verify_token(token_text, issuer_by_key_id_dict, self.namespace)
        except rs.TokenError as error:
            emitter.token_rejected(error.rejection_class, self.namespace, self.namespace,
                                   error.token)
            raise

        return token, issuer.root_key_id

    def _check(self, token, args, kwargs):
        if token is None:
            if self.token_required:
                raise rs.MissingTokenError(f"{self.name} needs a token: call it inside "
                                           f"`using(token)`, or with `call(token, ...)`")
            return

        bound = self.signature.bind(*args, **kwargs)
        bound.apply_defaults()
        arguments_dict = to_jsonable_python(dict(bound.arguments))
        audit_settings = _audit_settings
        emitter = audit_settings.server_emitter
        token, issuer_key_id = self._verify(token, emitter)

        try:
            decision = bd.decide_and_spend(token, self.namespace, self.name, arguments_dict,
                                           self.schema, self.namespace, _ledger, emitter,
                                           issuer_key_id=issuer_key_id,
                                           copy_arguments=audit_settings.copy_arguments)
        except rs.TokenError as error:
            emitter.token_rejected(error.rejection_class, self.namespace, self.namespace, token,
                                   issuer_key_id)
            raise
        except ts.InvalidRequestError as error:
            emitter.request_rejected(token, issuer_key_id, error.code, self.namespace,
                                     self.namespace)
            raise

        if decision.is_allowed:
            return

        reason = decision.reason or f"the token does not allow {self.name}"
        raise rs.CallDeniedError(reason, decision.cause, decision.failed_check_list,
                                 decision.code, decision.path)


class AsyncWardFunction(WardFunction):
    """A decorated `async def` function; calls are authorized when awaited."""

    async def _run(self, instance_tuple, token, args, kwargs):
        self._check(token, args, kwargs)
        return await self.function(*instance_tuple, *args, **kwargs)


class BoundWardFunction:
    """A decorated method bound to its instance, which the check does not see.

    It has the method's name and docstring, and its signature without `self`.
    Other attributes (`arg`, `allow`, `name`, ...) are the method's.
    """

    def __init__(self, function, instance):
        functools.update_wrapper(self, function.function)
        self.__signature__ = function.signature
        self.function = function
        self.instance = instance

    def __getattr__(self, name):
        return getattr(self.function, name)

    def __repr__(self):
        return f"<bound {self.function!r} of {self.instance!r}>"

    def __call__(self, *args, **kwargs):
        return self.function._run((self.instance,), _token_variable.get(), args, kwargs)

    def call(self, token, /, *args, **kwargs):
        """Authorize the call against `token`, then run the method."""
        return self.function._run((self.instance,), token, args, kwargs)


def ward(*, namespace=None, name=None, token_required=True):
    """Return a decorator that registers a function as a tool of the profile.

    Args:
        namespace (str | None): Namespace; None means
            `python:<top-level package>`.
        name (str | None): Name; None means the module and
            `__qualname__`, or the `__qualname__` alone when the module has
            no name.
        token_required (bool): Whether a call without a token is refused;
            False runs it unchecked.

    Raises:
        RegistryError: Another function is registered under the same
            namespace and name (`DUPLICATE`).
        TypeError: The function takes `*args` or `**kwargs`, or is not a
            Python function.
    """

    def decorate(function):
        if not hasattr(function, "__code__"):
            raise TypeError(f"ward decorates Python functions, not {function!r}")

        module_name = _get_module_name(function)
        if name is not None:
            function_name = name
        elif module_name is not None:
            function_name = f"{module_name}.{function.__qualname__}"
        else:
            function_name = function.__qualname__

        if namespace is not None:
            namespace_name = namespace
        elif module_name is not None:
            namespace_name = NAMESPACE_PREFIX + module_name.split(".")[0]
        else:
            namespace_name = DEFAULT_NAMESPACE

        function_class = (AsyncWardFunction if inspect.iscoroutinefunction(function)
                          else WardFunction)
        ward_function = function_class(function, namespace_name, function_name, token_required)
        _register(ward_function)
        return ward_function

    return decorate


def grant(*policies, private_key, root_key_id=None, expires_at=None, user=None):
    """Return a token granting the named functions, signed with `private_key`.

    Each item of `policies` is a `ToolPolicy` (`function.allow(...)`), a
    constraint (`function.arg("x").at_most(5)`, `function.max_calls(3)`),
    which allows its function implicitly, or a decorated function, allowed
    without constraints:

        grant(send_email.arg("to").email_in_domain(["acme.com"]),
              send_email.max_calls(3), read_file, private_key=...)

    Constraints and policies of one function are merged as in `narrow_to`:
    the merging and the order of the items change the token's bytes only.

    Args:
        *policies (ToolPolicy | ArgumentConstraint | WardFunction): The
            granted functions and their constraints.
        private_key (PrivateKey): Root key of the token.
        root_key_id (int | None): Id of the root key, written in the token;
            None writes none.
        expires_at (datetime | None): Aware expiry of the token.
        user (str | None): The user the token acts for.

    Raises:
        RegistryError: A policy names a function not registered
            (`UNREGISTERED`).
        PolicyError: A policy does not compile.
        TypeError: An item is none of the three kinds.
    """
    policy_list = _merge_policies(policies, "grant")
    block = cv.compile_grant_block(policy_list, _get_schema_by_tool_dict(policy_list),
                                   expires_at=expires_at, user=user)
    if root_key_id is not None:
        block.set_root_key_id(root_key_id)
    return block.build(private_key)


def narrow_to(token, *policies, expires_at=None, agent=None):
    """Return the token attenuated to the named functions only.

    Functions the token grants but `policies` do not name are denied from
    then on; the constraints are added to the token's. Each item of
    `policies` is a `ToolPolicy` (`function.allow(...)`), a constraint
    (`function.arg("x").at_most(5)`, `function.max_calls(3)`), which
    allows its function implicitly, or a decorated function, allowed
    without constraints:

        narrow_to(token, send_email.arg("to").email_in_domain(["acme.com"]),
                  send_email.max_calls(3), read_file)

    The constraints of a function join its first policy, or make one
    together at the place of the first. Merging changes nothing a call
    sees: each constraint is checked on its own, whatever the policy that
    holds it, and every constraint on a function must hold. The order of
    the items changes the token's bytes only (and, for a refused call,
    which failed constraint its reason names), never what is allowed.

    Unlike `narrow_by`, which keeps every function the token grants,
    a function not named is dropped: `narrow_to(token, c)` keeps only the
    function of `c`. Emits `block_appended`, naming `agent` (who asked for
    the block), if given.

    Raises:
        RegistryError: A policy names a function not registered
            (`UNREGISTERED`).
        PolicyError: A policy does not compile.
        TypeError: An item is none of the three kinds.
        AuditError: The audit sink failed and is fail-closed.
    """
    policy_list = _merge_policies(policies, "narrow_to")
    return audit.append_caveat_block(token, policy_list, _get_schema_by_tool_dict(policy_list),
                                     _audit_settings.harness_emitter, agent=agent,
                                     expires_at=expires_at)


def narrow_by(token, *argument_constraints, expires_at=None, agent=None):
    """Return the token attenuated by the constraints, every granted function kept.

    Emits `block_appended`, as `narrow_to`.

    Raises:
        RegistryError: The token grants a function not registered in this
            process (`UNREGISTERED`): a caveat block not naming it would
            drop it.
        PolicyError: A constraint does not compile.
        AuditError: The audit sink failed and is fail-closed.
    """
    constraint_list_by_key_dict = {}
    for argument_constraint in argument_constraints:
        key = argument_constraint.function.key
        constraint_list_by_key_dict.setdefault(key, []).append(argument_constraint)

    key_list = _get_granted_key_list(token)
    key_list += [key for key in constraint_list_by_key_dict if key not in key_list]
    policy_list = []
    for key in key_list:
        function = _get_registered(key)
        policy_list.append(function.allow(*constraint_list_by_key_dict.get(key, [])))

    return narrow_to(token, *policy_list, expires_at=expires_at, agent=agent)


def set_audit(name=DEFAULT_EMITTER_NAME, sink=None, copy_arguments=False, fail_closed=False):
    """Set where the audit events of this mode go, for the whole process.

    Args:
        name (str): The emitter's name in the events (e.g. the process's).
        sink (Callable[[dict], None] | None): Receives each event; None
            means `audit.log_sink`.
        copy_arguments (bool): Copy the arguments of calls into their
            events; they are hashed either way.
        fail_closed (bool): Refuse a call, or a narrowing, whose event the
            sink failed to take (`AuditError`).
    """
    global _audit_settings
    _audit_settings = _make_audit_settings(name, sink, copy_arguments, fail_closed)


def set_ledger(ledger):
    """Set the budget ledger of the decorated functions, for the whole process.

    Args:
        ledger (budgets.Ledger | None): Keeps the totals of the tokens'
            budgets (e.g. `budgets.InMemoryLedger()`); None, the default,
            refuses calls of budgeted functions.
    """
    global _ledger
    _ledger = ledger


def set_trusted_issuers(issuer_list):
    """Set the issuers whose tokens the decorated functions accept, for the process.

    Args:
        issuer_list (list[TrustedIssuer] | None): The trusted issuers, one
            per root key id; each call verifies the token's signature with
            the key its root key id selects. None, the default, checks
            tokens as they are, whoever signed them.

    Raises:
        ValueError: Two issuers have the same root key id.
    """
    global _issuer_by_key_id_dict
    if issuer_list is None:
        _issuer_by_key_id_dict = None
        return

    issuer_by_key_id_dict = {}
    for issuer in issuer_list:
        if issuer.root_key_id in issuer_by_key_id_dict:
            raise ValueError(f"two trusted issuers have root key id {issuer.root_key_id}")
        issuer_by_key_id_dict[issuer.root_key_id] = issuer

    _issuer_by_key_id_dict = issuer_by_key_id_dict


@contextlib.contextmanager
def using(token):
    """Authorize the decorated functions called in the block against `token`.

    `token` is a `Biscuit`, or its text when trusted issuers are set.
    """
    reset_token = _token_variable.set(token)
    try:
        yield token
    finally:
        _token_variable.reset(reset_token)


def _get_registered(key):
    with _registry_lock:
        function = _function_by_key_dict.get(key)
    if function is None:
        raise RegistryError(UNREGISTERED, f"no function {key[1]!r} in {key[0]!r} is registered "
                                          f"in this process")
    return function


def _register(ward_function):
    with _registry_lock:
        registered = _function_by_key_dict.get(ward_function.key)
        if registered is not None and registered.source != ward_function.source:
            file_name, line = registered.source
            raise RegistryError(DUPLICATE, f"{ward_function.name!r} in "
                                           f"{ward_function.namespace!r} is already the "
                                           f"function of {file_name}, line {line}")
        _function_by_key_dict[ward_function.key] = ward_function


def _merge_policies(policies, caller):
    item_list = []
    for item in policies:
        if isinstance(item, BoundWardFunction):
            item = item.function
        if isinstance(item, WardFunction):
            item = item.allow()
        if not isinstance(item, (cv.ToolPolicy, ArgumentConstraint)):
            raise TypeError(f"{caller} takes policies, constraints and decorated functions, "
                            f"not {type(item).__name__}")
        item_list.append(item)

    policy_key_set = {(item.server, item.tool) for item in item_list
                      if isinstance(item, cv.ToolPolicy)}
    slot_list = []
    slot_by_key_dict = {}
    for item in item_list:
        if isinstance(item, cv.ToolPolicy):
            slot = (item, [])
            slot_list.append(slot)
            slot_by_key_dict.setdefault((item.server, item.tool), slot)
            continue

        key = item.function.key
        if key in policy_key_set:
            continue
        if key not in slot_by_key_dict:
            slot = (item.function.allow(), [])
            slot_list.append(slot)
            slot_by_key_dict[key] = slot
        slot_by_key_dict[key][1].append(item.constraint)

    for item in item_list:
        if isinstance(item, ArgumentConstraint) and item.function.key in policy_key_set:
            slot_by_key_dict[item.function.key][1].append(item.constraint)

    return [cv.ToolPolicy(server=policy.server, tool=policy.tool,
                          constraints=[*policy.constraints, *constraint_list])
            if constraint_list else policy
            for policy, constraint_list in slot_list]


def _get_schema_by_tool_dict(policies):
    return {(policy.server, policy.tool): _get_registered((policy.server, policy.tool)).schema
            for policy in policies}


def _get_granted_key_list(token):
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("granted($server, $tool) <- right($server, $tool)"))
    key_list = []
    for fact in fact_list:
        key = tuple(fact.terms)
        if all(isinstance(term, str) for term in key) and key not in key_list:
            key_list.append(key)

    return key_list


def _get_module_name(function):
    module_name = function.__module__
    if module_name != "__main__":
        return module_name

    main_module = sys.modules.get("__main__")
    spec = getattr(main_module, "__spec__", None)
    if spec is not None and spec.name:
        return spec.name

    file_name = getattr(main_module, "__file__", None)
    if file_name and os.path.isfile(file_name):
        return Path(file_name).stem
    return None


def _get_source(function):
    code = function.__code__
    return (os.path.realpath(code.co_filename), code.co_firstlineno)


def _build_schema(function, signature):
    field_dict = {}
    for parameter in signature.parameters.values():
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            raise TypeError(f"{function.__qualname__}: *{parameter.name} has no name to "
                            f"constrain; use named parameters")

        annotation = Any if parameter.annotation is parameter.empty else parameter.annotation
        default = ... if parameter.default is parameter.empty else parameter.default
        field_dict[parameter.name] = (annotation, default)

    return create_model(function.__name__, **field_dict).model_json_schema()
