"""
Intention:
    The Leastward demo's notes MCP (Model Context Protocol) server in embedded
    mode: no gateway in front of it, it verifies the Biscuit tokens of the
    demo's issuer and authorizes its own calls (`leastward.mcp_server`), and
    keeps notes per user, the token's `user`. Same tools as the gateway's
    notes server (`notes_list`, `notes_get`, `notes_create`, `notes_update`,
    `notes_delete`, `notes_share`; notes have an optional `url`).

Implementation details:
    - MCP SDK `MCPServer`, Streamable HTTP at `/mcp`, protocol revision
      2026-07-28; `ServerAuthorization` gives its token verifier and auth
      settings (protected resource metadata naming the issuer) and protects
      it (listing and call checks, other methods and older revisions
      refused).
    - server name `notes_embedded` (the `mcp:server` value the issuer grants
      tools under); trusted issuer: root key id 1, public key from
      `NOTES_ISSUER_PUBLIC_KEY`, with catalog access so the issuer can read
      the tools. `NOTES_RESOURCE_URI` is the canonical URI clients reach
      the endpoint at (`http://localhost:8300/mcp` in the demo), and
      `NOTES_AUTHORIZATION_SERVER` the issuer's URL; all three are
      required.
    - budgets of the tokens (`max_calls`, `total_at_most`) are counted in
      an `InMemoryLedger`: one process, totals lost on restart.
    - notes per user: a dict of note dicts per token `user` (the Keycloak
      user id in the demo), lost on restart; each user's first request
      creates one sample note. Ids are per user. A token without `user`
      gets an error.
    - optional arguments are `int | None` / `str | None`, as in the
      gateway's notes server.
    - the bind host (`NOTES_HOST`, default `0.0.0.0`) is passed to the SDK,
      which checks the `Host` header (DNS rebinding protection) only for
      loopback binds.

Usage tips:
    NOTES_ISSUER_PUBLIC_KEY=ed25519/<hex> NOTES_RESOURCE_URI=http://localhost:8300/mcp \\
        NOTES_AUTHORIZATION_SERVER=http://localhost:8200 uv run python server.py
    # issuer config: "resource_servers": {"notes_embedded": {
    #     "resource": "http://localhost:8300/mcp", "url": "http://notes_embedded:8300/mcp"}}
"""

import os

import uvicorn
from leastward.biscuit import PublicKey
from leastward.budgets import InMemoryLedger
from leastward.mcp_server.mcp_server import ServerAuthorization, get_verified_token
from leastward.resource_server.resource_server import TrustedIssuer
from mcp.server.mcpserver import MCPServer

SERVER_NAME = "notes_embedded"


def make_server(authorization):
    """Return the notes MCP server, protected by authorization."""
    server = MCPServer("notes", token_verifier=authorization.token_verifier,
                       auth=authorization.auth_settings)
    note_dict_by_user_dict = {}

    def get_note_dict():
        """Return the notes of the token's user, creating their sample note."""
        user = get_verified_token().user
        if user is None:
            raise ValueError("the token names no user")
        if user not in note_dict_by_user_dict:
            note_dict_by_user_dict[user] = {}
            add_note(note_dict_by_user_dict[user], "Welcome", f"notes of user {user}")
        return note_dict_by_user_dict[user]

    def add_note(note_dict, title, content, url=None):
        note_id = max(note_dict, default=0) + 1
        note_dict[note_id] = {"id": note_id, "title": title, "content": content, "url": url,
                              "shared_with": []}
        return note_dict[note_id]

    @server.tool()
    def notes_list(limit: int | None = None) -> list[dict]:
        """List your notes (id and title), oldest first, at most `limit` of them."""
        note_list = [{"id": note["id"], "title": note["title"]}
                     for note in get_note_dict().values()]
        return note_list if limit is None else note_list[:limit]

    @server.tool()
    def notes_get(note_id: int) -> dict:
        """Return one of your notes with its content."""
        note_dict = get_note_dict()
        if note_id not in note_dict:
            raise ValueError(f"no note {note_id}")
        return note_dict[note_id]

    @server.tool()
    def notes_create(title: str, content: str, url: str | None = None) -> dict:
        """Create a note, with an optional link, and return it."""
        return add_note(get_note_dict(), title, content, url)

    @server.tool()
    def notes_update(note_id: int, title: str | None = None, content: str | None = None,
                     url: str | None = None) -> dict:
        """Change the title, content and/or link of one of your notes and return it."""
        note_dict = get_note_dict()
        if note_id not in note_dict:
            raise ValueError(f"no note {note_id}")
        note = note_dict[note_id]
        if title is not None:
            note["title"] = title
        if content is not None:
            note["content"] = content
        if url is not None:
            note["url"] = url
        return note

    @server.tool()
    def notes_share(note_id: int, email: str) -> str:
        """Share one of your notes with someone, by email address."""
        note_dict = get_note_dict()
        if note_id not in note_dict:
            raise ValueError(f"no note {note_id}")
        note_dict[note_id]["shared_with"].append(email)
        return f"shared note {note_id} with {email}"

    @server.tool()
    def notes_delete(note_id: int) -> str:
        """Delete one of your notes."""
        if get_note_dict().pop(note_id, None) is None:
            raise ValueError(f"no note {note_id}")
        return f"deleted note {note_id}"

    authorization.protect(server)
    return server


def main():
    try:
        public_key = PublicKey(os.environ["NOTES_ISSUER_PUBLIC_KEY"])
        resource_uri = os.environ["NOTES_RESOURCE_URI"]
        authorization_server = os.environ["NOTES_AUTHORIZATION_SERVER"]
    except KeyError as error:
        raise SystemExit(f"{error.args[0]} is not set") from None
    authorization = ServerAuthorization(SERVER_NAME, resource_uri, authorization_server, {
        1: TrustedIssuer("issuer", 1, public_key, frozenset({SERVER_NAME}), catalog=True)},
        ledger=InMemoryLedger())
    host = os.environ.get("NOTES_HOST", "0.0.0.0")
    # the SDK checks the Host header only for loopback binds
    app = make_server(authorization).streamable_http_app(host=host)
    uvicorn.run(app, host=host, port=int(os.environ.get("NOTES_PORT", "8300")))


if __name__ == "__main__":
    main()
