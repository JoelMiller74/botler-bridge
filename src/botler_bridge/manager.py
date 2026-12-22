"""Managed stdio and remote HTTP MCP connector pool with idle auto-reaping."""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

import httpx2
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from . import __version__
from .db import GatewayDB

logger = logging.getLogger(__name__)

# Only safe baseline environment variables are inherited by stdio MCP subprocesses.
# Gateway secrets (MCP_GW_ADMIN_TOKEN, MCP_GW_PG_PASSWORD, MCP_GW_SESSION_SECRET, etc.) are NEVER passed.
_SAFE_BASE_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "TZ",
        "UV_CACHE_DIR",
        "NPM_CONFIG_CACHE",
        "XDG_CACHE_HOME",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "PATHEXT",
        "COMSPEC",
    }
)


def _build_safe_stdio_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_BASE_ENV_KEYS}
    if extra_env:
        for k, v in extra_env.items():
            if str(k).strip():
                env[str(k).strip()] = str(v)
    return env


def _build_upstream_http_headers(auth_type: str, secrets: dict[str, Any]) -> dict[str, str]:
    atype = (auth_type or "none").strip().lower()
    if atype == "bearer":
        tok = str(secrets.get("token") or "").strip()
        return {"Authorization": f"Bearer {tok}"} if tok else {}
    if atype == "api_key":
        hname = str(secrets.get("header_name") or "X-API-Key").strip() or "X-API-Key"
        prefix = str(secrets.get("key_prefix") or "")
        key = str(secrets.get("api_key") or "").strip()
        return {hname: f"{prefix}{key}"} if key else {}
    if atype == "basic":
        u = str(secrets.get("username") or "")
        p = str(secrets.get("password") or "")
        if not u and not p:
            return {}
        enc = base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {enc}"}
    if atype == "custom_headers":
        hdrs = secrets.get("headers") if isinstance(secrets.get("headers"), dict) else {}
        return {str(k): str(v) for k, v in hdrs.items() if str(k).strip() and str(v)}
    return {}


@dataclass
class ActiveConnector:
    """Live MCP ClientSession handle owned by a dedicated asyncio.Task for AnyIO cancel-scope safety."""

    slug: str
    connector_id: str
    updated_at: str
    idle_timeout: int
    session: ClientSession
    stop_event: asyncio.Event
    owner_task: asyncio.Task[None]
    server_info: dict[str, Any] = field(default_factory=dict)
    instructions: str = ""
    last_used: float = field(default_factory=time.monotonic)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    tool_count: int = 0
    error: str | None = None


class ConnectorManager:
    """Manages on-demand stdio & HTTP MCP sessions and reaps idle workers automatically."""

    def __init__(self, db: GatewayDB) -> None:
        self.db = db
        self._active: dict[str, ActiveConnector] = {}
        self._connect_locks: dict[str, asyncio.Lock] = {}
        self._reaper_task: asyncio.Task[None] | None = None
        self._last_errors: dict[str, str] = {}

    def start_reaper(self) -> None:
        if self._reaper_task is None or self._reaper_task.done():
            self._reaper_task = asyncio.create_task(self._reaper_loop(), name="mcp-gateway-reaper")

    async def stop_all(self) -> None:
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            try:
                await self._reaper_task
            except asyncio.CancelledError:
                pass
            self._reaper_task = None
        for slug in list(self._active.keys()):
            await self.evict(slug)

    async def _reaper_loop(self) -> None:
        while True:
            await asyncio.sleep(30)
            await self.reap_idle()

    async def reap_idle(self) -> list[str]:
        """Close any active connector whose idle time exceeds its configured idle_timeout."""
        now = time.monotonic()
        reaped: list[str] = []
        for slug, entry in list(self._active.items()):
            if (now - entry.last_used) >= entry.idle_timeout and not entry.lock.locked():
                logger.info("Reaping idle MCP connector '%s' (idle %.0fs)", slug, now - entry.last_used)
                await self.evict(slug)
                reaped.append(slug)
        return reaped

    async def evict(self, slug: str) -> None:
        entry = self._active.pop(slug, None)
        if entry is not None:
            entry.stop_event.set()
            try:
                await asyncio.wait_for(entry.owner_task, timeout=10.0)
            except asyncio.TimeoutError:
                entry.owner_task.cancel()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Error closing connector '%s': %s", slug, exc)

    def runtime_status(self, slug: str) -> dict[str, Any]:
        entry = self._active.get(slug)
        if entry is not None and not entry.owner_task.done():
            return {
                "active": True,
                "tool_count": entry.tool_count,
                "idle_seconds": int(max(0.0, time.monotonic() - entry.last_used)),
                "error": None,
            }
        return {
            "active": False,
            "tool_count": 0,
            "idle_seconds": None,
            "error": self._last_errors.get(slug),
        }

    async def get_or_connect(self, slug: str) -> ActiveConnector:
        clean_slug = slug.strip().lower()
        srv = self.db.get_connector_by_slug(clean_slug, include_secret=True)
        if not srv:
            raise LookupError(f"Connector '{clean_slug}' not found.")
        if not srv["enabled"]:
            raise PermissionError(f"Connector '{clean_slug}' is disabled.")

        existing = self._active.get(clean_slug)
        if existing is not None and not existing.owner_task.done() and existing.updated_at == srv["updated_at"]:
            existing.last_used = time.monotonic()
            return existing

        lock = self._connect_locks.setdefault(clean_slug, asyncio.Lock())
        async with lock:
            existing = self._active.get(clean_slug)
            if existing is not None and not existing.owner_task.done() and existing.updated_at == srv["updated_at"]:
                existing.last_used = time.monotonic()
                return existing
            if existing is not None:
                await self.evict(clean_slug)

            loop = asyncio.get_running_loop()
            ready: asyncio.Future[tuple[ClientSession, dict[str, Any], str, int]] = loop.create_future()
            stop_event = asyncio.Event()
            timeout = float(srv.get("request_timeout") or 30.0)

            async def _owner_lifecycle() -> None:
                async with AsyncExitStack() as stack:
                    try:
                        if srv["transport"] == "stdio":
                            extra_env = (srv.get("secrets") or {}).get("env")
                            params = StdioServerParameters(
                                command=srv["command"],
                                args=list(srv.get("args") or []),
                                env=_build_safe_stdio_env(extra_env if isinstance(extra_env, dict) else None),
                            )
                            read_stream, write_stream = await stack.enter_async_context(stdio_client(params))
                        else:
                            headers = _build_upstream_http_headers(srv["auth_type"], srv.get("secrets") or {})
                            http_client = httpx2.AsyncClient(
                                headers=headers,
                                follow_redirects=True,
                                timeout=httpx2.Timeout(timeout, read=300.0),
                            )
                            stack.push_async_callback(http_client.aclose)
                            streams = await stack.enter_async_context(
                                streamable_http_client(url=srv["url"], http_client=http_client)
                            )
                            read_stream, write_stream = streams[0], streams[1]

                        session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
                        init_res = await asyncio.wait_for(session.initialize(), timeout=timeout)
                        tools_res = await asyncio.wait_for(session.list_tools(), timeout=timeout)

                        init_dict = (
                            init_res.model_dump(by_alias=True, exclude_none=True)
                            if hasattr(init_res, "model_dump")
                            else {}
                        )
                        server_info = init_dict.get("serverInfo") or {"name": srv["name"], "version": __version__}
                        instructions = str(init_dict.get("instructions") or "")
                        tool_count = len(getattr(tools_res, "tools", []) or [])
                        if not ready.done():
                            ready.set_result((session, server_info, instructions, tool_count))
                        await stop_event.wait()
                    except Exception as exc:  # noqa: BLE001
                        if not ready.done():
                            ready.set_exception(exc)

            owner_task = asyncio.create_task(_owner_lifecycle(), name=f"mcp-conn-{clean_slug}")
            try:
                session, server_info, instructions, tool_count = await asyncio.wait_for(ready, timeout=timeout + 5.0)
            except Exception as exc:
                stop_event.set()
                try:
                    await asyncio.wait_for(owner_task, timeout=5.0)
                except Exception:  # noqa: BLE001
                    owner_task.cancel()
                self._last_errors[clean_slug] = str(exc)
                logger.warning("Failed to connect MCP connector '%s': %s", clean_slug, exc)
                raise

            entry = ActiveConnector(
                slug=clean_slug,
                connector_id=srv["id"],
                updated_at=srv["updated_at"],
                idle_timeout=int(srv.get("idle_timeout") or 900),
                session=session,
                stop_event=stop_event,
                owner_task=owner_task,
                server_info=server_info,
                instructions=instructions,
                tool_count=tool_count,
            )
            self._active[clean_slug] = entry
            self._last_errors.pop(clean_slug, None)
            logger.info(
                "Connected MCP connector '%s' (%s) with %d tools",
                clean_slug,
                srv["transport"],
                entry.tool_count,
            )
            return entry

    async def inspect_tools(self, slug: str) -> dict[str, Any]:
        entry = await self.get_or_connect(slug)
        async with entry.lock:
            entry.last_used = time.monotonic()
            res = await entry.session.list_tools()
            tools = [
                t.model_dump(by_alias=True, exclude_none=True)
                if hasattr(t, "model_dump")
                else {"name": str(getattr(t, "name", ""))}
                for t in (getattr(res, "tools", []) or [])
            ]
            entry.tool_count = len(tools)
        return {
            "slug": entry.slug,
            "server_info": entry.server_info,
            "instructions": entry.instructions,
            "tools": tools,
        }

    async def handle_jsonrpc(self, slug: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single MCP JSON-RPC 2.0 request against connector `slug`."""
        rpc_id = payload.get("id")
        method = str(payload.get("method") or "")
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

        # Notifications have no id and expect HTTP 202 Accepted with no JSON-RPC body
        if method.startswith("notifications/") or rpc_id is None:
            return None

        try:
            entry = await self.get_or_connect(slug)
            async with entry.lock:
                entry.last_used = time.monotonic()
                if method == "initialize":
                    result: Any = {
                        "protocolVersion": str(params.get("protocolVersion") or "2025-11-25"),
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": entry.server_info or {"name": slug, "version": __version__},
                    }
                    if entry.instructions:
                        result["instructions"] = entry.instructions
                elif method == "ping":
                    result = {}
                elif method == "tools/list":
                    res = await entry.session.list_tools()
                    result = res.model_dump(by_alias=True, exclude_none=True)
                    entry.tool_count = len(result.get("tools", []))
                elif method == "tools/call":
                    tool_name = str(params.get("name") or "").strip()
                    arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                    if not tool_name:
                        return {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {"code": -32602, "message": "Missing required parameter 'name'."},
                        }
                    res = await entry.session.call_tool(tool_name, arguments=arguments)
                    result = res.model_dump(by_alias=True, exclude_none=True)
                else:
                    return {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": {"code": -32601, "message": f"Method '{method}' not supported by gateway."},
                    }
            return {"jsonrpc": "2.0", "id": rpc_id, "result": result}
        except LookupError as exc:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32004, "message": str(exc)}}
        except PermissionError as exc:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32003, "message": str(exc)}}
        except Exception as exc:  # noqa: BLE001
            logger.warning("JSON-RPC %s failed for '%s': %s", method, slug, exc)
            await self.evict(slug)
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": str(exc)}}
