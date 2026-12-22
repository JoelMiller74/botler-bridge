# Botler Bridge

**Botler Bridge** is a standalone, authenticated **Streamable HTTP MCP Gateway** for managing and exposing both **local `stdio`** (`uvx`, `npx`, `python`, `node`, including `uvx --from git+...` packages) and **upstream HTTP** MCP servers to **[Botler](https://github.com/JoelMiller74/botler)**, **VS Code**, **Cursor**, **Claude**, and **Antigravity**.

## Key Features
- **Zero Open-Access MCP Ports:** Every connector is exposed at `POST /mcp/<slug>` behind SHA-256 hashed Client API Keys (`Authorization: Bearer bbr_...` or `X-API-Key`) with per-key connector slug ACLs.
- **Admin Web UI:** Register, edit, and live-test `stdio` and `http` connectors, issue or revoke scoped client API keys, and inspect audit logs.
- **Encrypted Secrets at Rest:** All upstream HTTP tokens and `stdio` environment variables are Fernet-encrypted in PostgreSQL 16.
- **Hardened Stdio Execution & Idle Auto-Reap:** Enforces an explicit executable allowlist (`BOTLER_BRIDGE_ALLOWED_COMMANDS`), runs non-root (UID `1000`) with `cap_drop: [ALL]` and `no-new-privileges:true`, strips bridge secrets from child subprocesses, caches `uvx`/`npx` packages in `/cache`, and automatically reaps idle `stdio` workers after `idle_timeout` seconds.

## Quickstart (Docker Compose)

```bash
cp .env.example .env
# Edit .env and set BOTLER_BRIDGE_PG_PASSWORD, BOTLER_BRIDGE_ADMIN_TOKEN, and BOTLER_BRIDGE_SESSION_SECRET
docker compose up -d
```

Open `http://localhost:8300` and sign in with `BOTLER_BRIDGE_ADMIN_TOKEN`.

Pre-built images are published to GitHub Container Registry on every `main` commit and release tag:
```
ghcr.io/joelmiller74/botler-bridge:latest
```

## Connecting Clients

After registering a connector (e.g. slug `my-tool`) and issuing a Client API Key (`bbr_...`) in the Admin UI, connect any Streamable HTTP MCP client:

```json
{
  "mcpServers": {
    "my-tool": {
      "type": "http",
      "url": "http://localhost:8300/mcp/my-tool",
      "headers": {
        "Authorization": "Bearer ${BOTLER_BRIDGE_KEY}"
      }
    }
  }
}
```

## Local Development & Testing

```bash
uv sync
uv run python -m unittest discover -s tests -v
```
