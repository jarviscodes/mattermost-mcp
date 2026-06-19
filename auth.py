#!/usr/bin/env python3
"""
Minimal OAuth 2.1 authorization server for the Mattermost MCP connector.

Implements exactly what Claude's custom-connector flow needs for `oauth_dcr`:

  * RFC 9728 protected-resource metadata  (/.well-known/oauth-protected-resource)
  * RFC 8414 authorization-server metadata (/.well-known/oauth-authorization-server)
  * RFC 7591 dynamic client registration   (POST /register)
  * Authorization-code grant with PKCE S256 (GET /authorize + POST /authorize/consent)
  * Token + refresh-token grant             (POST /token)
  * Bearer validation for the MCP endpoint, with an RFC 9728 401 challenge.

User consent is gated by a single owner password (MCP_OWNER_PASSWORD): the
OAuth "user" is you. State is persisted in SQLite so restarts don't drop
existing connections.

Env:
  MCP_ISSUER          Public base URL, e.g. https://mcp.your-domain.example  (no trailing /)
  MCP_RESOURCE        Resource id (the MCP URL), default MCP_ISSUER + MCP_PATH
  MCP_OWNER_PASSWORD  Password for the consent screen (required)
  MCP_OAUTH_DB        SQLite path, default ./oauth.db
  MCP_PATH            MCP endpoint path, default /mcp
"""
from __future__ import annotations

import os
import json
import time
import hmac
import base64
import hashlib
import secrets
import sqlite3
from urllib.parse import urlencode

from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, HTMLResponse
from starlette.routing import Route
from starlette.middleware.base import BaseHTTPMiddleware

ACCESS_TTL = 3600            # 1 hour
REFRESH_TTL = 60 * 60 * 24 * 30   # 30 days
CODE_TTL = 300               # 5 minutes


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _now() -> int:
    return int(time.time())


class Store:
    def __init__(self, path: str):
        self.path = path
        self._init()

    def _conn(self):
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        return c

    def _init(self):
        with self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    redirect_uris TEXT NOT NULL,
                    created INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS codes (
                    code TEXT PRIMARY KEY,
                    client_id TEXT, redirect_uri TEXT,
                    code_challenge TEXT, scope TEXT, expires INTEGER
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    token TEXT PRIMARY KEY,
                    kind TEXT,            -- 'access' or 'refresh'
                    client_id TEXT, scope TEXT, expires INTEGER
                );
                """
            )

    # clients ---------------------------------------------------------------
    def add_client(self, client_id: str, redirect_uris: list[str]):
        with self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO clients VALUES (?,?,?)",
                (client_id, json.dumps(redirect_uris), _now()),
            )

    def get_client(self, client_id: str):
        with self._conn() as c:
            r = c.execute("SELECT * FROM clients WHERE client_id=?", (client_id,)).fetchone()
            return dict(r) if r else None

    # codes -----------------------------------------------------------------
    def add_code(self, code, client_id, redirect_uri, challenge, scope):
        with self._conn() as c:
            c.execute(
                "INSERT INTO codes VALUES (?,?,?,?,?,?)",
                (code, client_id, redirect_uri, challenge, scope, _now() + CODE_TTL),
            )

    def pop_code(self, code):
        with self._conn() as c:
            r = c.execute("SELECT * FROM codes WHERE code=?", (code,)).fetchone()
            if r:
                c.execute("DELETE FROM codes WHERE code=?", (code,))
            return dict(r) if r else None

    # tokens ----------------------------------------------------------------
    def add_token(self, token, kind, client_id, scope, ttl):
        with self._conn() as c:
            c.execute(
                "INSERT INTO tokens VALUES (?,?,?,?,?)",
                (token, kind, client_id, scope, _now() + ttl),
            )

    def get_token(self, token, kind):
        with self._conn() as c:
            r = c.execute(
                "SELECT * FROM tokens WHERE token=? AND kind=?", (token, kind)
            ).fetchone()
            return dict(r) if r else None

    def del_token(self, token):
        with self._conn() as c:
            c.execute("DELETE FROM tokens WHERE token=?", (token,))


def install_oauth(inner_app, mcp_path: str):
    """Mount OAuth routes + bearer validation onto the MCP streamable app."""
    issuer = os.environ.get("MCP_ISSUER", "").rstrip("/")
    if not issuer:
        raise RuntimeError("MCP_ISSUER must be set for MCP_AUTH=oauth.")
    resource = os.environ.get("MCP_RESOURCE", issuer + mcp_path)
    owner_pw = os.environ.get("MCP_OWNER_PASSWORD", "")
    if not owner_pw:
        raise RuntimeError("MCP_OWNER_PASSWORD must be set for MCP_AUTH=oauth.")
    store = Store(os.environ.get("MCP_OAUTH_DB", "oauth.db"))

    prm_url = f"{issuer}/.well-known/oauth-protected-resource"

    # --- discovery metadata -------------------------------------------------
    async def protected_resource(_req):
        return JSONResponse(
            {"resource": resource, "authorization_servers": [issuer]}
        )

    async def as_metadata(_req):
        return JSONResponse(
            {
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/authorize",
                "token_endpoint": f"{issuer}/token",
                "registration_endpoint": f"{issuer}/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": ["mcp"],
            }
        )

    # --- dynamic client registration (RFC 7591) -----------------------------
    async def register(req):
        try:
            body = await req.json()
        except Exception:
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        redirect_uris = body.get("redirect_uris") or []
        if not redirect_uris:
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris required"},
                status_code=400,
            )
        client_id = "mcp-" + secrets.token_urlsafe(16)
        store.add_client(client_id, redirect_uris)
        return JSONResponse(
            {
                "client_id": client_id,
                "client_id_issued_at": _now(),
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
            status_code=201,
        )

    # --- authorization endpoint --------------------------------------------
    async def authorize(req):
        q = req.query_params
        client_id = q.get("client_id", "")
        redirect_uri = q.get("redirect_uri", "")
        client = store.get_client(client_id)
        if not client or redirect_uri not in json.loads(client["redirect_uris"]):
            return PlainTextResponse("invalid client_id or redirect_uri", status_code=400)
        if q.get("response_type") != "code":
            return _err_redirect(redirect_uri, q.get("state"), "unsupported_response_type")
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return _err_redirect(redirect_uri, q.get("state"), "invalid_request")

        # Minimal consent screen.
        fields = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": q.get("state", ""),
            "code_challenge": q.get("code_challenge"),
            "scope": q.get("scope", "mcp"),
        }
        hidden = "".join(
            f'<input type="hidden" name="{k}" value="{_html(v)}">' for k, v in fields.items()
        )
        html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>Authorize Mattermost MCP</title>
<style>body{{font-family:system-ui;max-width:30rem;margin:4rem auto;padding:0 1rem}}
input[type=password]{{width:100%;padding:.6rem;margin:.5rem 0;font-size:1rem}}
button{{padding:.6rem 1.2rem;font-size:1rem;cursor:pointer}}</style></head>
<body><h2>Authorize access</h2>
<p>Claude is requesting access to your Mattermost MCP connector
(<code>{_html(resource)}</code>). Enter the owner password to allow.</p>
<form method="post" action="/authorize/consent">{hidden}
<input type="password" name="password" placeholder="Owner password" autofocus required>
<button type="submit">Allow</button></form></body></html>"""
        return HTMLResponse(html)

    async def consent(req):
        form = await req.form()
        client_id = form.get("client_id", "")
        redirect_uri = form.get("redirect_uri", "")
        state = form.get("state", "")
        challenge = form.get("code_challenge", "")
        scope = form.get("scope", "mcp")
        client = store.get_client(client_id)
        if not client or redirect_uri not in json.loads(client["redirect_uris"]):
            return PlainTextResponse("invalid client", status_code=400)
        if not hmac.compare_digest(form.get("password", ""), owner_pw):
            return _err_redirect(redirect_uri, state, "access_denied")
        code = secrets.token_urlsafe(32)
        store.add_code(code, client_id, redirect_uri, challenge, scope)
        params = {"code": code}
        if state:
            params["state"] = state
        return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=302)

    # --- token endpoint -----------------------------------------------------
    async def token(req):
        form = await req.form()
        grant = form.get("grant_type")
        if grant == "authorization_code":
            code = form.get("code", "")
            verifier = form.get("code_verifier", "")
            redirect_uri = form.get("redirect_uri", "")
            rec = store.pop_code(code)
            if not rec or rec["expires"] < _now():
                return _token_err("invalid_grant", "code invalid or expired")
            if rec["redirect_uri"] != redirect_uri:
                return _token_err("invalid_grant", "redirect_uri mismatch")
            expected = _b64u(hashlib.sha256(verifier.encode()).digest())
            if not hmac.compare_digest(expected, rec["code_challenge"]):
                return _token_err("invalid_grant", "PKCE verification failed")
            return _issue(store, rec["client_id"], rec["scope"])
        if grant == "refresh_token":
            rt = form.get("refresh_token", "")
            rec = store.get_token(rt, "refresh")
            if not rec or rec["expires"] < _now():
                return _token_err("invalid_grant", "refresh token invalid or expired")
            store.del_token(rt)  # rotate
            return _issue(store, rec["client_id"], rec["scope"])
        return _token_err("unsupported_grant_type", f"unsupported grant: {grant}")

    async def health(_req):
        return PlainTextResponse("ok")

    # --- bearer validation middleware --------------------------------------
    open_prefixes = (
        "/healthz",
        "/.well-known/",
        "/authorize",
        "/token",
        "/register",
    )

    class BearerValidation(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            path = request.url.path
            if any(path == p or path.startswith(p) for p in open_prefixes):
                return await call_next(request)
            # Everything else (the MCP endpoint) needs a valid access token.
            header = request.headers.get("authorization", "")
            tok = header[7:] if header.startswith("Bearer ") else ""
            rec = store.get_token(tok, "access") if tok else None
            if not rec or rec["expires"] < _now():
                return JSONResponse(
                    {"error": "invalid_token"},
                    status_code=401,
                    headers={
                        "WWW-Authenticate": f'Bearer resource_metadata="{prm_url}"'
                    },
                )
            return await call_next(request)

    inner_app.add_middleware(BearerValidation)
    inner_app.router.routes.extend(
        [
            Route("/.well-known/oauth-protected-resource", protected_resource),
            Route(f"/.well-known/oauth-protected-resource{mcp_path}", protected_resource),
            Route("/.well-known/oauth-authorization-server", as_metadata),
            Route("/register", register, methods=["POST"]),
            Route("/authorize", authorize, methods=["GET"]),
            Route("/authorize/consent", consent, methods=["POST"]),
            Route("/token", token, methods=["POST"]),
            Route("/healthz", health, methods=["GET"]),
        ]
    )
    return inner_app


def _issue(store: "Store", client_id: str, scope: str):
    at = secrets.token_urlsafe(32)
    rt = secrets.token_urlsafe(32)
    store.add_token(at, "access", client_id, scope, ACCESS_TTL)
    store.add_token(rt, "refresh", client_id, scope, REFRESH_TTL)
    return JSONResponse(
        {
            "access_token": at,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL,
            "refresh_token": rt,
            "scope": scope,
        },
        headers={"Cache-Control": "no-store"},
    )


def _token_err(code: str, desc: str):
    return JSONResponse(
        {"error": code, "error_description": desc},
        status_code=400,
        headers={"Cache-Control": "no-store"},
    )


def _err_redirect(redirect_uri: str, state, error: str):
    params = {"error": error}
    if state:
        params["state"] = state
    return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=302)


def _html(s: str) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
