"""FastAPI server for the standalone MCP Gateway & Connector Hub."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .config import BridgeSettings
from .db import GatewayDB
from .manager import ConnectorManager

settings = BridgeSettings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger(__name__)

_resolved_db_url = settings.resolved_database_url
db = GatewayDB(
    database_url=_resolved_db_url,
    sqlite_path=None if _resolved_db_url else settings.sqlite_path,
    encryption_secret=settings.session_secret or settings.admin_token,
    allowed_commands=settings.allowed_command_set,
)
db.init_schema()

manager = ConnectorManager(db)
STATIC_DIR = Path(__file__).parent / "static"
ADMIN_COOKIE = "botler_bridge_admin"


def _cookie_sig() -> str:
    secret = (settings.session_secret or settings.admin_token or "dev-secret").encode("utf-8")
    return hmac.new(secret, b"botler-bridge-admin-session", hashlib.sha256).hexdigest()


def _is_admin_request(request: Request) -> bool:
    expected = settings.admin_token.strip()
    if not expected:
        return False
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.startswith("Bearer "):
        tok = auth_hdr.removeprefix("Bearer ").strip()
        if secrets.compare_digest(tok, expected):
            return True
    cookie = request.cookies.get(ADMIN_COOKIE, "")
    if cookie and secrets.compare_digest(cookie, _cookie_sig()):
        return True
    return False


def require_admin(request: Request) -> str:
    if not _is_admin_request(request):
        raise HTTPException(status_code=401, detail="Admin authentication required.")
    return "admin"


def _extract_client_token(request: Request) -> str:
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.startswith("Bearer "):
        return auth_hdr.removeprefix("Bearer ").strip()
    return (request.headers.get("x-api-key") or "").strip()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    manager.start_reaper()
    try:
        yield
    finally:
        await manager.stop_all()
        db.close()


app = FastAPI(
    title="Botler Bridge",
    description="Botler Bridge — Standalone authenticated Streamable HTTP MCP gateway for stdio and remote HTTP MCP servers",
    version=__version__,
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------
class AdminLoginPayload(BaseModel):
    token: str = Field(..., min_length=1)


class ConnectorPayload(BaseModel):
    slug: str = Field(..., min_length=1, max_length=63)
    name: str = Field(..., min_length=1, max_length=100)
    description: str = ""
    transport: str = Field(default="stdio", pattern="^(stdio|http)$")
    url: str = ""
    command: str = ""
    args: list[str] = Field(default_factory=list)
    auth_type: str = Field(default="none", pattern="^(none|bearer|api_key|basic|custom_headers)$")
    secrets: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    request_timeout: float = 30.0
    idle_timeout: int = 900


class ApiKeyCreatePayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    description: str = ""
    allowed_slugs: list[str] = Field(default_factory=lambda: ["*"])


# ---------------------------------------------------------------------------
# Web UI & Health
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def index() -> HTMLResponse:
    return HTMLResponse(content=(STATIC_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    connectors = db.list_connectors(include_secret=False)
    return {
        "status": "ok",
        "version": __version__,
        "db_backend": db.backend,
        "db_ok": db.ping(),
        "active_connectors": len(manager._active),
        "total_connectors": len(connectors),
    }


# ---------------------------------------------------------------------------
# Admin Auth
# ---------------------------------------------------------------------------
@app.get("/api/auth/me")
async def api_auth_me(request: Request) -> dict[str, Any]:
    return {
        "authenticated": _is_admin_request(request),
        "version": __version__,
        "allowed_commands": sorted(db.allowed_commands),
    }


@app.post("/api/auth/login")
async def api_auth_login(req: AdminLoginPayload, request: Request, response: Response) -> dict[str, bool]:
    expected = settings.admin_token.strip()
    if not expected or not secrets.compare_digest(req.token.strip(), expected):
        raise HTTPException(status_code=401, detail="Invalid admin token.")
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(
        key=ADMIN_COOKIE,
        value=_cookie_sig(),
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=86400,
        path="/",
    )
    return {"ok": True}


@app.post("/api/auth/logout")
async def api_auth_logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(key=ADMIN_COOKIE, path="/")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Admin: Connectors, Client API Keys & Audit Logs
# ---------------------------------------------------------------------------
@app.get("/api/connectors")
async def api_list_connectors(_actor: str = Depends(require_admin)) -> dict[str, Any]:
    out = []
    for c in db.list_connectors(include_secret=False):
        c["runtime"] = manager.runtime_status(c["slug"])
        out.append(c)
    return {"connectors": out, "allowed_commands": sorted(db.allowed_commands)}


@app.post("/api/connectors", status_code=status.HTTP_201_CREATED)
async def api_create_connector(
    req: ConnectorPayload, actor: str = Depends(require_admin)
) -> dict[str, Any]:
    try:
        created = db.upsert_connector(req.model_dump(), actor=actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"connector": created}


@app.put("/api/connectors/{connector_id}")
async def api_update_connector(
    connector_id: str, req: ConnectorPayload, actor: str = Depends(require_admin)
) -> dict[str, Any]:
    existing = db.get_connector(connector_id, include_secret=False)
    try:
        updated = db.upsert_connector(req.model_dump(), actor=actor, connector_id=connector_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if existing:
        await manager.evict(existing["slug"])
    await manager.evict(updated["slug"])
    return {"connector": updated}


@app.delete("/api/connectors/{connector_id}")
async def api_delete_connector(
    connector_id: str, actor: str = Depends(require_admin)
) -> dict[str, bool]:
    existing = db.get_connector(connector_id, include_secret=False)
    deleted = db.delete_connector(connector_id, actor=actor)
    if existing:
        await manager.evict(existing["slug"])
    return {"deleted": deleted}


@app.post("/api/connectors/{slug}/test")
async def api_test_connector(slug: str, _actor: str = Depends(require_admin)) -> dict[str, Any]:
    try:
        return await manager.inspect_tools(slug)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Connection failed: {exc}") from exc


@app.get("/api/keys")
async def api_list_keys(_actor: str = Depends(require_admin)) -> dict[str, Any]:
    return {"keys": db.list_api_keys()}


@app.post("/api/keys", status_code=status.HTTP_201_CREATED)
async def api_create_key(
    req: ApiKeyCreatePayload, actor: str = Depends(require_admin)
) -> dict[str, Any]:
    try:
        key_record, plaintext = db.create_api_key(
            name=req.name,
            description=req.description,
            allowed_slugs=req.allowed_slugs,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"key": key_record, "plaintext_key": plaintext}


@app.delete("/api/keys/{key_id}")
async def api_revoke_key(key_id: str, actor: str = Depends(require_admin)) -> dict[str, bool]:
    return {"deleted": db.revoke_api_key(key_id, actor=actor)}


@app.get("/api/audit-logs")
async def api_audit_logs(limit: int = 100, _actor: str = Depends(require_admin)) -> dict[str, Any]:
    return {"logs": db.list_audit_logs(limit=limit)}


# ---------------------------------------------------------------------------
# Authenticated Streamable HTTP MCP Endpoint: /mcp/{slug}
# ---------------------------------------------------------------------------
@app.post("/mcp/{slug}")
async def mcp_streamable_http_post(slug: str, request: Request) -> Response:
    token = _extract_client_token(request)
    key_record = db.verify_api_key(token)
    if not key_record:
        db.log_audit("anonymous", "mcp.auth_denied", slug, {"reason": "invalid_or_missing_token"})
        raise HTTPException(status_code=401, detail="Valid Bearer token or X-API-Key is required.")

    clean_slug = slug.strip().lower()
    allowed = set(key_record.get("allowed_slugs") or [])
    if "*" not in allowed and clean_slug not in allowed:
        db.log_audit(key_record["name"], "mcp.acl_denied", clean_slug, {"allowed_slugs": sorted(allowed)})
        raise HTTPException(
            status_code=403,
            detail=f"API key '{key_record['name']}' is not authorized for connector '{clean_slug}'.",
        )

    try:
        body = await request.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Invalid JSON-RPC body: {exc}") from exc

    if isinstance(body, list):
        responses = []
        for item in body:
            if isinstance(item, dict):
                if item.get("method") == "tools/call":
                    tool_name = (item.get("params") or {}).get("name", "")
                    db.log_audit(key_record["name"], "mcp.tools_call", f"{clean_slug}/{tool_name}", {})
                res = await manager.handle_jsonrpc(clean_slug, item)
                if res is not None:
                    responses.append(res)
        if not responses:
            return Response(status_code=202)
        return JSONResponse(content=responses)

    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON-RPC payload must be an object or array.")

    if body.get("method") == "tools/call":
        tool_name = (body.get("params") or {}).get("name", "")
        db.log_audit(key_record["name"], "mcp.tools_call", f"{clean_slug}/{tool_name}", {})

    result = await manager.handle_jsonrpc(clean_slug, body)
    if result is None:
        return Response(status_code=202)
    return JSONResponse(content=result)


@app.delete("/mcp/{slug}")
async def mcp_streamable_http_delete(slug: str, request: Request) -> Response:
    token = _extract_client_token(request)
    if not db.verify_api_key(token):
        raise HTTPException(status_code=401, detail="Valid Bearer token or X-API-Key is required.")
    return Response(status_code=204)
