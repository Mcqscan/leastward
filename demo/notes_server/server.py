"""
Intention:
    A small sample MCP (Model Context Protocol) server for the Leastward
    demo: in-memory notes behind the gateway, with the tool names the
    recipes use (`notes_list`, `notes_get`, `notes_create`,
    `notes_update`, `notes_delete`, `notes_share`).

Implementation details:
    - MCP SDK `MCPServer`, Streamable HTTP at `/mcp`, protocol revision
      2026-07-28 (what the gateway speaks).
    - notes have an optional `url`; `notes_share(note_id, email)` records
      the address on the note (`shared_with`), no mail is sent. They give
      the demo a URL and a recipient argument, for typed constraints
      (`url_host_in`, `email_in_domain`), suggested from the argument names.
    - notes live in a dict, lost on restart; ids are increasing integers.
      Two notes are created at startup so listing shows something.
    - optional arguments are `int | None` / `str | None`, which Pydantic
      renders as `anyOf` with `null`, as most Python MCP servers do; the
      leastward framework types them like their non-null branch.
    - every request must carry `Authorization: Bearer <NOTES_TOKEN>`, the
      gateway's credential for this server (401 otherwise), so only the
      gateway can call it.
    - the bind host (`NOTES_HOST`, default `0.0.0.0`) is passed to the SDK,
      which checks the `Host` header (DNS rebinding protection) only for
      loopback binds: in the compose network the gateway calls
      `notes:8012`. The bearer token guards the other cases.

Usage tips:
    NOTES_TOKEN=demo-only-notes-token uv run python server.py   # 0.0.0.0:8012
    # behind the gateway: "url": "http://notes:8012/mcp", "bearer_token_env": "NOTES_TOKEN"
"""

import os

import uvicorn
from mcp.server.mcpserver import MCPServer


class RequireBearer:
    """ASGI wrapper: refuse HTTP requests without the expected bearer token."""

    def __init__(self, app, token):
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and dict(scope["headers"]).get(b"authorization") != \
                self.expected:
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)


def make_server():
    """Return the notes MCP server, with two sample notes."""
    server = MCPServer("notes")
    note_by_id_dict = {}
    next_id_list = [1]

    def add_note(title, content, url=None):
        note_id = next_id_list[0]
        next_id_list[0] += 1
        note_by_id_dict[note_id] = {"id": note_id, "title": title, "content": content,
                                    "url": url, "shared_with": []}
        return note_by_id_dict[note_id]

    add_note("Groceries", "milk, eggs, bread")
    add_note("Meeting", "project review on Thursday at 10:00")

    @server.tool()
    def notes_list(limit: int | None = None) -> list[dict]:
        """List notes (id and title), oldest first, at most `limit` of them."""
        note_list = [{"id": note["id"], "title": note["title"]}
                     for note in note_by_id_dict.values()]
        return note_list if limit is None else note_list[:limit]

    @server.tool()
    def notes_get(note_id: int) -> dict:
        """Return one note with its content."""
        if note_id not in note_by_id_dict:
            raise ValueError(f"no note {note_id}")
        return note_by_id_dict[note_id]

    @server.tool()
    def notes_create(title: str, content: str, url: str | None = None) -> dict:
        """Create a note, with an optional link, and return it."""
        return add_note(title, content, url)

    @server.tool()
    def notes_update(note_id: int, title: str | None = None, content: str | None = None,
                     url: str | None = None) -> dict:
        """Change the title, content and/or link of a note and return it."""
        if note_id not in note_by_id_dict:
            raise ValueError(f"no note {note_id}")
        note = note_by_id_dict[note_id]
        if title is not None:
            note["title"] = title
        if content is not None:
            note["content"] = content
        if url is not None:
            note["url"] = url
        return note

    @server.tool()
    def notes_share(note_id: int, email: str) -> str:
        """Share a note with someone, by email address."""
        if note_id not in note_by_id_dict:
            raise ValueError(f"no note {note_id}")
        note_by_id_dict[note_id]["shared_with"].append(email)
        return f"shared note {note_id} with {email}"

    @server.tool()
    def notes_delete(note_id: int) -> str:
        """Delete a note."""
        if note_by_id_dict.pop(note_id, None) is None:
            raise ValueError(f"no note {note_id}")
        return f"deleted note {note_id}"

    return server


def main():
    token = os.environ.get("NOTES_TOKEN")
    if not token:
        raise SystemExit("NOTES_TOKEN is not set: the bearer token the gateway sends")
    host = os.environ.get("NOTES_HOST", "0.0.0.0")
    # the SDK checks the Host header only for loopback binds
    app = RequireBearer(make_server().streamable_http_app(host=host), token)
    uvicorn.run(app, host=host, port=int(os.environ.get("NOTES_PORT", "8012")))


if __name__ == "__main__":
    main()
