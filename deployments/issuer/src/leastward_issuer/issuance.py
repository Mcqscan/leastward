"""Issue the tokens handed to clients.

A token handed to an MCP (Model Context Protocol) client is a root block with
the operator's rights for one user on one server, plus a caveat block with the
choices the user approved on the consent page. The token without the caveat
block never leaves the issuer (section 9.1 of the profile).

Implementation details:
    - root block (`build_root_block`), caveat block (`build_caveat_block`),
      both signed by `issue_token`. The caveat block is compiled for its
      index in the token, written in its budget declarations: the root
      token's `block_count()`, `CAVEAT_BLOCK_INDEX` where the consent page
      compiles it before any token exists.
    - the same builders serve the consent page's dry run, signed by a
      throwaway key.
    - errors raise `ValueError` (from the framework's compiler, or for
      rights / approvals / expiry that do not fit).

Usage tips:
    token = issue_token(config.get_active_signing_key(), "inspector", "alice", "orders",
                        config.get_resource_uri("orders"), right_list,
                        approved_policy_list, schema_by_tool_dict, expires_at,
                        emitter=audit.Emitter(audit.ISSUER, config.public_url))
    compression.compress_token(token)    # the text handed out
"""

from datetime import UTC, datetime

from leastward.caveats import caveats as cv

# the index of the caveat block: the root block's is 0
CAVEAT_BLOCK_INDEX = 1


def build_root_block(user, resource_uri, right_list, schema_by_tool_dict, expires_at):
    """Return the unsigned root block granting right_list to user.

    `compile_grant_block` of the rights (one `right(server, tool)` per
    tool, no constraints in v1), the `user(<sub>)` fact, the fixed-shape
    expiry check, and an audience check `check if mcp:resource(<resource
    URI>)` (`cv.get_resource_check`, a shape the framework's decompiler
    recognizes): the gateway adds the called endpoint's canonical URI as
    `mcp:resource`, so the token works on that server only (RFC 8707, MCP
    audience validation).

    Args:
        user (str): Subject of the token (the IdP `sub`).
        resource_uri (str): Canonical URI of the server's endpoint.
        right_list (list[ToolPolicy]): Granted tools, without constraints.
        schema_by_tool_dict (dict): `(server, tool) -> inputSchema`.
        expires_at (datetime): Aware expiry of the token.

    Returns:
        BiscuitBuilder: The root block, without root key id.

    Raises:
        ValueError: No rights, or the compiler rejects the input.
    """
    if not right_list:
        raise ValueError("the user has no rights on this server")
    builder = cv.compile_grant_block(right_list, schema_by_tool_dict, expires_at=expires_at,
                                     user=user)
    builder.add_check(cv.get_resource_check(resource_uri))
    return builder


def build_caveat_block(approved_policy_list, right_list, schema_by_tool_dict, block_index):
    """Return the caveat block of the user's approved policies.

    `compile_caveat_block` of the approved policies. Every approved tool
    must be one of the rights (a caveat block cannot widen a token, but a
    mismatch is a caller bug).

    Args:
        approved_policy_list (list[ToolPolicy]): Tools the user approved,
            with the constraints they chose.
        right_list (list[ToolPolicy]): The user's rights on the server.
        schema_by_tool_dict (dict): `(server, tool) -> inputSchema`.
        block_index (int): `block_count()` of the token the block is
            appended to, written in its budget declarations.

    Returns:
        BlockBuilder: The caveat block.

    Raises:
        ValueError: No tool approved, an approved tool is not a right, or
            a constraint does not fit its argument's schema.
    """
    right_set = {(right.server, right.tool) for right in right_list}
    for tool_policy in approved_policy_list:
        if (tool_policy.server, tool_policy.tool) not in right_set:
            raise ValueError(f"tool not granted to the user: "
                             f"{tool_policy.server}/{tool_policy.tool}")
    return cv.compile_caveat_block(approved_policy_list, schema_by_tool_dict,
                                   block_index=block_index)


def issue_token(signing_key, client_id, user, server_name, resource_uri, right_list,
                approved_policy_list, schema_by_tool_dict, expires_at, emitter=None):
    """Sign a token for one user, one client and one server.

    Signs the root block with the active key, sets its root key id, appends
    the caveat block and emits a `token_issued` audit event
    (`leastward.audit`: client, server, resource, the granted tools, the
    approved policies, expiry, revocation ids, user) before returning the
    token; a fail-closed emitter whose sink fails raises `AuditError`, and
    no token is handed out.

    Args:
        signing_key (SigningKey): The active signing key.
        client_id (str): OAuth client the token is issued to, for the
            audit event.
        user (str): Subject of the token (the IdP `sub`).
        server_name (str): Gateway name of the server.
        resource_uri (str): Canonical URI of the server's endpoint.
        right_list (list[ToolPolicy]): The user's rights on the server.
        approved_policy_list (list[ToolPolicy]): The user's approved
            choices.
        schema_by_tool_dict (dict): `(server, tool) -> inputSchema`.
        expires_at (datetime): Aware expiry, in the future.
        emitter (audit.Emitter | None): Emitter of the `token_issued`
            event; None emits none (e.g. tests).

    Returns:
        Biscuit: The token: root block and caveat block.

    Raises:
        ValueError: See `build_root_block` and `build_caveat_block`, or
            `expires_at` is not an aware datetime in the future.
        audit.AuditError: The fail-closed audit sink failed.
    """
    if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
        raise ValueError(f"expires_at must be an aware datetime: {expires_at!r}")
    if expires_at <= datetime.now(tz=UTC):
        raise ValueError("expires_at must be in the future")
    builder = build_root_block(user, resource_uri, right_list, schema_by_tool_dict, expires_at)
    builder.set_root_key_id(signing_key.root_key_id)
    token = builder.build(signing_key.private_key)
    block = build_caveat_block(approved_policy_list, right_list, schema_by_tool_dict,
                               token.block_count())
    token = token.append(block)
    if emitter is not None:
        emitter.token_issued(token, signing_key.root_key_id, client_id, server_name,
                             resource_uri, [right.tool for right in right_list],
                             approved_policy_list, expires_at)
    return token
