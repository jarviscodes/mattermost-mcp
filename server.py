#!/usr/bin/env python3
"""
Mattermost MCP server.

Exposes tools to fetch an RSS/Atom feed and post messages to a self-hosted
Mattermost server (e.g. https://mattermost.your-domain.example).

Two transports are supported:

  * stdio (default)  - launched as a child process by a local Claude app.
  * streamable-http  - hosted on a VPS so any Claude client can reach it.

Configuration via environment variables (see README.md):

    MATTERMOST_URL    Base server URL, e.g. https://mattermost.your-domain.example
    MATTERMOST_TOKEN  Mattermost bot personal access token
    MATTERMOST_TEAM   Default team name (e.g. YOUR-TEAM)

    MCP_TRANSPORT     "stdio" (default) or "http"
    MCP_AUTH          For http: "oauth" (default), "bearer", or "none".
                        - oauth : OAuth 2.1 (DCR + PKCE); works with Claude's
                                  "Add custom connector" dialog. See auth.py.
                        - bearer: static "Authorization: Bearer <MCP_API_KEY>".
                        - none  : no auth (do not expose publicly).
    MCP_API_KEY       Required when MCP_AUTH=bearer.
    MCP_HOST          Bind address for http (default 127.0.0.1)
    MCP_PORT          Port for http (default 8000)
    MCP_PATH          HTTP path for the MCP endpoint (default /mcp)

    OAuth mode also needs: MCP_ISSUER, MCP_OWNER_PASSWORD (see auth.py).
"""
from __future__ import annotations

import os
import json
import hmac
import urllib.request
import urllib.error
from typing import Any

from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings


def _transport_security() -> TransportSecuritySettings | None:
    """Allow the public hostname through the SDK's DNS-rebinding protection.

    Behind a reverse proxy the Host header is the public name (e.g.
    mcp.your-domain.example), which the SDK rejects with HTTP 421 unless it is in
    allowed_hosts. We derive that from MCP_ISSUER and allow overrides via
    MCP_ALLOWED_HOSTS / MCP_ALLOWED_ORIGINS (comma-separated).
    """
    hosts: list[str] = ["127.0.0.1", "127.0.0.1:8000", "localhost", "localhost:8000"]
    origins: list[str] = ["https://claude.ai"]

    issuer = os.environ.get("MCP_ISSUER", "").rstrip("/")
    if issuer:
        netloc = urlparse(issuer).netloc
        if netloc:
            hosts += [netloc, f"{netloc}:443"]
        origins.append(issuer)

    hosts += [h.strip() for h in os.environ.get("MCP_ALLOWED_HOSTS", "").split(",") if h.strip()]
    origins += [o.strip() for o in os.environ.get("MCP_ALLOWED_ORIGINS", "").split(",") if o.strip()]

    return TransportSecuritySettings(
        allowed_hosts=sorted(set(hosts)),
        allowed_origins=sorted(set(origins)),
    )


mcp = FastMCP("mattermost", transport_security=_transport_security())


def _cfg() -> tuple[str, str, str]:
    url = os.environ.get("MATTERMOST_URL", "").rstrip("/")
    token = os.environ.get("MATTERMOST_TOKEN", "")
    team = os.environ.get("MATTERMOST_TEAM", "")
    if not url or not token:
        raise RuntimeError(
            "MATTERMOST_URL and MATTERMOST_TOKEN must be set in the environment."
        )
    return url, token, team


def _api(method: str, path: str, body: Any | None = None) -> Any:
    """Make an authenticated request against the Mattermost API v4."""
    url, token, _ = _cfg()
    endpoint = f"{url}/api/v4{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(endpoint, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        raise RuntimeError(f"Mattermost API {e.code} on {method} {path}: {detail}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"Could not reach Mattermost at {endpoint}: {e.reason}")


def _resolve_team_id(team_name: str | None) -> str:
    _, _, default_team = _cfg()
    name = team_name or default_team
    if not name:
        raise RuntimeError("No team specified and MATTERMOST_TEAM is not set.")
    team = _api("GET", f"/teams/name/{name}")
    return team["id"]


def _resolve_channel_id(team_id: str, channel_name: str) -> str:
    candidates = [channel_name, channel_name.strip().lower().replace(" ", "-")]
    last_err = None
    for cand in dict.fromkeys(candidates):
        try:
            ch = _api("GET", f"/teams/{team_id}/channels/name/{cand}")
            return ch["id"]
        except RuntimeError as e:
            last_err = e
    raise RuntimeError(
        f"Channel '{channel_name}' not found in team. Last error: {last_err}"
    )


def _me() -> dict:
    return _api("GET", "/users/me")


@mcp.tool()
def whoami() -> str:
    """Verify the bot token and return the authenticated account's username."""
    u = _me()
    url, _, team = _cfg()
    return (
        f"Authenticated as @{u.get('username')} (id {u.get('id')}) on {url}; "
        f"default team: {team or '(none)'}"
    )


@mcp.tool()
def fetch_rss(feed_url: str, max_articles: int = 5) -> str:
    """Fetch and parse an RSS/Atom feed.

    Returns a JSON array of {title, link, published, summary}, newest first.
    """
    try:
        import feedparser  # type: ignore
    except ImportError:
        raise RuntimeError("feedparser is not installed. Run: pip install feedparser")

    parsed = feedparser.parse(feed_url)
    if getattr(parsed, "bozo", 0) and not parsed.entries:
        raise RuntimeError(
            f"Could not parse feed at {feed_url}: {parsed.get('bozo_exception')}"
        )

    items = []
    for entry in parsed.entries[: max(1, int(max_articles))]:
        items.append(
            {
                "title": entry.get("title", "(untitled)"),
                "link": entry.get("link", ""),
                "published": entry.get("published", entry.get("updated", "")),
                "summary": entry.get("summary", ""),
            }
        )
    return json.dumps(items, indent=2)


@mcp.tool()
def post_to_channel(channel: str, message: str, team: str | None = None) -> str:
    """Post a message to a Mattermost channel (Markdown supported)."""
    team_id = _resolve_team_id(team)
    channel_id = _resolve_channel_id(team_id, channel)
    post = _api("POST", "/posts", {"channel_id": channel_id, "message": message})
    return f"Posted to '{channel}' (post id {post.get('id')})."


@mcp.tool()
def post_to_user(username: str, message: str) -> str:
    """Send a direct message to a Mattermost user (Markdown supported)."""
    username = username.lstrip("@")
    me = _me()
    target = _api("GET", f"/users/username/{username}")
    channel = _api("POST", "/channels/direct", [me["id"], target["id"]])
    post = _api("POST", "/posts", {"channel_id": channel["id"], "message": message})
    return f"Sent DM to @{username} (post id {post.get('id')})."


def _build_http_app():
    """Build the streamable-http ASGI app with the configured auth gate.

    MCP_AUTH selects the gate:
      * oauth  (default) - OAuth 2.1 DCR+PKCE (see auth.py); for Claude's
                           custom-connector dialog.
      * bearer           - static Authorization: Bearer <MCP_API_KEY>.
      * none             - no auth (never expose publicly).
    GET /healthz is always open for uptime checks.
    """
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse, PlainTextResponse
    from starlette.routing import Route

    mode = os.environ.get("MCP_AUTH", "oauth").lower()
    mcp_path = os.environ.get("MCP_PATH", "/mcp")
    inner = mcp.streamable_http_app()

    if mode == "oauth":
        import auth

        return auth.install_oauth(inner, mcp_path)

    async def health(_request):
        return PlainTextResponse("ok")

    inner.router.routes.append(Route("/healthz", health, methods=["GET"]))

    if mode == "none":
        return inner

    if mode == "bearer":
        api_key = os.environ.get("MCP_API_KEY", "")
        if not api_key:
            raise RuntimeError("MCP_API_KEY must be set when MCP_AUTH=bearer.")

        class AuthMiddleware(BaseHTTPMiddleware):
            async def dispatch(self, request, call_next):
                if request.url.path == "/healthz":
                    return await call_next(request)
                header = request.headers.get("authorization", "")
                prefix = "Bearer "
                presented = header[len(prefix):] if header.startswith(prefix) else ""
                if not presented or not hmac.compare_digest(presented, api_key):
                    return JSONResponse({"error": "unauthorized"}, status_code=401)
                return await call_next(request)

        inner.add_middleware(AuthMiddleware)
        return inner

    raise RuntimeError(f"Unknown MCP_AUTH mode: {mode!r}")


app = None
if os.environ.get("MCP_TRANSPORT", "stdio").lower() == "http":
    app = _build_http_app()


def main() -> None:
    transport = os.environ.get("MCP_TRANSPORT", "stdio").lower()
    if transport == "http":
        import uvicorn

        host = os.environ.get("MCP_HOST", "127.0.0.1")
        port = int(os.environ.get("MCP_PORT", "8000"))
        uvicorn.run(_build_http_app(), host=host, port=port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
