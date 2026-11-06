"""
Intention:
    Tell which tokens may share server-side session state. A gateway in
    front of a stateful MCP (Model Context Protocol) server keeps one server
    session per key (`get_session_key`), so that two users, or an agent and
    the sub-agent it delegated to with an attenuated token, never act on
    each other's session state, which the token's checks do not cover.

Implementation details:
    - the key is the token's revocation ids, one per block, in block order:
      equal for the same token, different once a block is appended
      (attenuation), so an attenuated token gets its own session.
    - the rule lives here alone, so later rules (a child sharing its
      delegator's session, a refreshed token keeping its predecessor's) only
      change this function.
    - the token must already be verified; the key says nothing about its
      validity.

Usage tips:
    from agentdiet.sessions import sessions

    key = sessions.get_session_key(token)   # hashable, compare with ==
    session = session_by_key_dict.get(key)
"""


def get_session_key(token):
    """Return the key of the server-side session the token's calls run in.

    Args:
        token (Biscuit): A verified token.

    Returns:
        tuple[str, ...]: The token's revocation ids (hex), one per block.
    """
    return tuple(token.revocation_ids)
