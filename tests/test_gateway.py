"""End-to-end and unit tests for the standalone MCP Gateway & Connector Hub."""

from __future__ import annotations

import os
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

_GW_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_GW_SRC) not in sys.path:
    sys.path.insert(0, str(_GW_SRC))

os.environ.setdefault("BOTLER_BRIDGE_DATA_DIR", tempfile.mkdtemp(prefix="bbridge_test_"))
os.environ.setdefault("BOTLER_BRIDGE_ADMIN_TOKEN", "test-admin-token-12345")
os.environ.setdefault("BOTLER_BRIDGE_SESSION_SECRET", "test-session-secret-12345")

import httpx  # noqa: E402

from botler_bridge import app as gw_app  # noqa: E402
from botler_bridge.db import GatewayDB  # noqa: E402
from botler_bridge.manager import ConnectorManager, _build_safe_stdio_env  # noqa: E402

_DUMMY_STDIO_MCP_SCRIPT = textwrap.dedent(
    """
    import os
    from mcp.server.mcpserver import MCPServer

    server = MCPServer("echo-test")

    @server.tool()
    def echo_secret(msg: str) -> str:
        \"\"\"Echo message with configured SECRET_PREFIX.\"\"\"
        prefix = os.environ.get("SECRET_PREFIX", "none")
        leaked = "LEAKED" if os.environ.get("BOTLER_BRIDGE_ADMIN_TOKEN") else "CLEAN"
        return f"{prefix}:{leaked}:{msg}"

    if __name__ == "__main__":
        server.run(transport="stdio")
    """
)


class TestMCPGateway(unittest.IsolatedAsyncioTestCase):
    """Verify connector encryption, command allowlist, API key ACLs, live stdio MCP calls, and idle reaping."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db = GatewayDB(
            sqlite_path=self.tmp_dir / "gw.db",
            encryption_secret="gateway-test-fernet-secret",
            allowed_commands=frozenset({"uvx", "npx", "node", "python", "python3", Path(sys.executable).name.lower()}),
        )
        self.db.init_schema()
        self.manager = ConnectorManager(self.db)

    async def asyncTearDown(self) -> None:
        await self.manager.stop_all()
        self._tmp.cleanup()

    def test_command_allowlist_and_secret_encryption(self) -> None:
        # Disallowed executable must be rejected
        with self.assertRaises(ValueError):
            self.db.upsert_connector(
                {
                    "slug": "bad-shell",
                    "name": "Bad Shell",
                    "transport": "stdio",
                    "command": "bash",
                    "args": ["-c", "id"],
                },
                actor="admin",
            )

        # Allowed stdio connector encrypts env secrets and masks them in public view
        created = self.db.upsert_connector(
            {
                "slug": "my-uvx",
                "name": "My UVX Tool",
                "transport": "stdio",
                "command": "uvx",
                "args": ["some-mcp"],
                "secrets": {"env": [{"name": "API_TOKEN", "value": "super-secret-value-9999"}]},
            },
            actor="admin",
        )
        self.assertTrue(created["has_secrets"])
        self.assertEqual(created["secrets"]["env"][0]["name"], "API_TOKEN")
        self.assertEqual(created["secrets"]["env"][0]["value_preview"], "supe••••9999")

        # Update with blank value preserves secret
        self.db.upsert_connector(
            {
                "slug": "my-uvx",
                "name": "My UVX Tool Updated",
                "transport": "stdio",
                "command": "uvx",
                "args": ["some-mcp"],
                "secrets": {"env": [{"name": "API_TOKEN", "value": ""}]},
            },
            actor="admin",
            connector_id=created["id"],
        )
        internal = self.db.get_connector(created["id"], include_secret=True)
        assert internal is not None
        self.assertEqual(internal["secrets"]["env"]["API_TOKEN"], "super-secret-value-9999")

    def test_safe_stdio_env_strips_gateway_secrets(self) -> None:
        env = _build_safe_stdio_env({"CUSTOM_KEY": "ok"})
        self.assertEqual(env["CUSTOM_KEY"], "ok")
        self.assertNotIn("BOTLER_BRIDGE_ADMIN_TOKEN", env)
        self.assertNotIn("BOTLER_BRIDGE_SESSION_SECRET", env)

    async def test_live_stdio_mcp_end_to_end_auth_acl_and_reap(self) -> None:
        dummy_script = self.tmp_dir / "dummy_mcp.py"
        dummy_script.write_text(_DUMMY_STDIO_MCP_SCRIPT, encoding="utf-8")

        self.db.upsert_connector(
            {
                "slug": "echo-mcp",
                "name": "Echo MCP",
                "transport": "stdio",
                "command": sys.executable,
                "args": [str(dummy_script)],
                "idle_timeout": 30,
                "secrets": {"env": [{"name": "SECRET_PREFIX", "value": "gw-ok"}]},
            },
            actor="admin",
        )

        _, allowed_key = self.db.create_api_key(name="botler-key", allowed_slugs=["echo-mcp"])
        _, restricted_key = self.db.create_api_key(name="other-key", allowed_slugs=["some-other-slug"])

        orig_db, orig_mgr = gw_app.db, gw_app.manager
        gw_app.db = self.db
        gw_app.manager = self.manager
        try:
            transport = httpx.ASGITransport(app=gw_app.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Unauthenticated -> 401
                r401 = await client.post("/mcp/echo-mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                self.assertEqual(r401.status_code, 401)

                # 2. Valid key without ACL for echo-mcp -> 403
                r403 = await client.post(
                    "/mcp/echo-mcp",
                    headers={"Authorization": f"Bearer {restricted_key}"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                self.assertEqual(r403.status_code, 403)

                # 3. Authorized key -> tools/list & tools/call succeed with sanitized env
                r_list = await client.post(
                    "/mcp/echo-mcp",
                    headers={"Authorization": f"Bearer {allowed_key}"},
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                self.assertEqual(r_list.status_code, 200)
                tool_names = [t["name"] for t in r_list.json()["result"]["tools"]]
                self.assertIn("echo_secret", tool_names)

                r_call = await client.post(
                    "/mcp/echo-mcp",
                    headers={"Authorization": f"Bearer {allowed_key}"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "echo_secret", "arguments": {"msg": "hello"}},
                    },
                )
                self.assertEqual(r_call.status_code, 200)
                content_text = r_call.json()["result"]["content"][0]["text"]
                self.assertEqual(content_text, "gw-ok:CLEAN:hello")

                # 4. Simulate idle expiration and verify reaper closes worker cleanly
                self.manager._active["echo-mcp"].last_used = time.monotonic() - 120
                reaped = await self.manager.reap_idle()
                self.assertEqual(reaped, ["echo-mcp"])
                self.assertNotIn("echo-mcp", self.manager._active)
        finally:
            gw_app.db = orig_db
            gw_app.manager = orig_mgr


if __name__ == "__main__":
    unittest.main()
