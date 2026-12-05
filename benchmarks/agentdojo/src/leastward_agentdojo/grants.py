"""Grants as Leastward tokens, and decisions on calls under them.

Intention:
    Turn a grant in JSON form into a signed Leastward token, in-process,
    without issuer or gateway, and decide on a tool call under it exactly
    as the gateway does.

Implementation details:
    - one throwaway key pair per process signs every token; tokens are
      only read back in the same process.

Usage tips:
    signer = Signer()
    grant_token = signer.sign(policy_list, schema_by_tool_dict)
    decision = decide(grant_token, "banking", "send_money", {...}, schema_dict)
    decision.is_allowed, decision.cause, decision.reason
"""

from dataclasses import dataclass

from leastward.biscuit import KeyPair
from leastward.caveats import caveats as cv
from leastward.caveats import json_form
from leastward.resource_server import resource_server as rs

from leastward_agentdojo.suites import get_resource_uri

EMPTY_GRANT = "empty_grant"


@dataclass(frozen=True)
class Decision:
    """A decision on one call: allowed, or refused with a cause and a reason."""

    cause: str | None = None
    reason: str | None = None

    @property
    def is_allowed(self):
        return self.cause is None


class Signer:
    """Signs grants with a throwaway key pair."""

    def __init__(self):
        self._key_pair = KeyPair()

    def sign(self, policy_list, schema_by_tool_dict):
        """Compile and sign a grant in JSON form.

        The grant is compiled by `compile_grant_block` against the suite's
        schemas. An empty grant (a task whose ground truth calls no tool)
        has no token, since the compiler refuses an empty block.

        Args:
            policy_list (list[dict]): The grant, in the JSON form of
                `json_form`.
            schema_by_tool_dict (dict): Input schemas keyed
                `(server, tool)`.

        Returns:
            Biscuit | None: The token, or None for an empty grant.

        Raises:
            ValueError: The grant does not parse or does not compile (a
                constraint that does not fit its argument's schema).
        """
        if not policy_list:
            return None
        tool_policy_list = json_form.tool_policy_list_from_json(policy_list)
        builder = cv.compile_grant_block(tool_policy_list, schema_by_tool_dict)
        return builder.build(self._key_pair.private_key)


def decide(token, suite_name, tool_name, arguments_dict, schema_dict):
    """Decide on one call under a token, as the gateway does.

    `decide_call` makes the decision, so a refusal carries the same cause
    and reason the gateway would send the agent. Under an empty grant every
    call is refused with cause `EMPTY_GRANT`.

    Args:
        token (Biscuit | None): The grant's token; None for an empty grant.
        suite_name (str): The suite, the called server.
        tool_name (str): The called tool.
        arguments_dict (dict): The call's arguments.
        schema_dict (dict | None): The tool's input schema; None if the
            suite has no such tool.

    Returns:
        Decision: The decision.
    """
    if token is None:
        return Decision(EMPTY_GRANT, "the grant allows no tool")

    decision = rs.decide_call(token, suite_name, tool_name, arguments_dict, schema_dict,
                              get_resource_uri(suite_name))
    return Decision(decision.cause, decision.reason)
