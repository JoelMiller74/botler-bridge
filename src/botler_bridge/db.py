"""PostgreSQL (with SQLite dev/test fallback) repository for MCP Gateway."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:  # pragma: no cover
    Fernet = None  # type: ignore[assignment]
    InvalidToken = Exception  # type: ignore[assignment,misc]

try:
    import psycopg
    from psycopg.rows import dict_row as _pg_dict_row
    from psycopg_pool import ConnectionPool as _PGConnectionPool

    _INTEGRITY_ERRORS: tuple[type[BaseException], ...] = (sqlite3.IntegrityError, psycopg.IntegrityError)
except ImportError:  # pragma: no cover
    psycopg = None  # type: ignore[assignment]
    _pg_dict_row = None  # type: ignore[assignment]
    _PGConnectionPool = None  # type: ignore[assignment,misc]
    _INTEGRITY_ERRORS = (sqlite3.IntegrityError,)

logger = logging.getLogger(__name__)

VALID_TRANSPORTS = frozenset({"stdio", "http"})
VALID_HTTP_AUTH_TYPES = frozenset({"none", "bearer", "api_key", "basic", "custom_headers"})
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_INSERT_OR_IGNORE_RE = re.compile(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _translate_sql(sql: str) -> str:
    out: list[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif not in_single and ch == "?":
            out.append("%s")
        elif ch == "%":
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    translated = "".join(out)
    if _INSERT_OR_IGNORE_RE.search(translated):
        translated = _INSERT_OR_IGNORE_RE.sub("INSERT INTO", translated, count=1).rstrip()
        if translated.endswith(";"):
            translated = translated[:-1].rstrip() + " ON CONFLICT DO NOTHING;"
        else:
            translated = f"{translated} ON CONFLICT DO NOTHING"
    return translated


class _PGAdapter:
    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def execute(self, sql: str, params: Any = None) -> Any:
        pg_sql = _translate_sql(sql)
        if params is None:
            return self._conn.execute(pg_sql)
        return self._conn.execute(pg_sql, tuple(params))

    def executescript(self, script: str) -> None:
        for stmt in script.split(";"):
            clean = stmt.strip()
            if clean:
                self.execute(clean)


class GatewayDB:
    """Thread-safe repository for MCP connectors, hashed client API keys, and audit logs."""

    def __init__(
        self,
        *,
        database_url: str = "",
        sqlite_path: Path | str | None = None,
        encryption_secret: str = "",
        allowed_commands: frozenset[str] | None = None,
    ) -> None:
        url = (database_url or "").strip()
        if url.startswith(("postgres://", "postgresql://")):
            self.backend = "postgresql"
            self.database_url = url
            self.sqlite_path = Path(sqlite_path) if sqlite_path else Path("botler_bridge.db")
        else:
            self.backend = "sqlite"
            self.database_url = url
            self.sqlite_path = Path(sqlite_path) if sqlite_path else Path("/data/botler_bridge.db")
        self._encryption_secret = (encryption_secret or "botler-bridge-dev-secret").strip()
        self.allowed_commands = allowed_commands or frozenset({"uvx", "npx", "node", "python", "python3"})
        self._pg_pool: Any = None
        self._pg_lock = threading.Lock()

    def _get_pg_pool(self) -> Any:
        if self._pg_pool is not None:
            return self._pg_pool
        with self._pg_lock:
            if self._pg_pool is not None:
                return self._pg_pool
            if _PGConnectionPool is None or _pg_dict_row is None:
                raise RuntimeError("PostgreSQL URL configured but psycopg/psycopg-pool is not installed.")
            self._pg_pool = _PGConnectionPool(
                conninfo=self.database_url,
                min_size=1,
                max_size=10,
                kwargs={"row_factory": _pg_dict_row},
                open=True,
            )
            return self._pg_pool

    def close(self) -> None:
        if self._pg_pool is not None:
            self._pg_pool.close()
            self._pg_pool = None

    def ping(self) -> bool:
        try:
            with self.connect() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except Exception:  # noqa: BLE001
            return False

    @contextmanager
    def connect(self) -> Iterator[Any]:
        if self.backend == "postgresql":
            pool = self._get_pg_pool()
            with pool.connection() as raw_conn:
                adapter = _PGAdapter(raw_conn)
                try:
                    yield adapter
                    raw_conn.commit()
                except Exception:
                    raw_conn.rollback()
                    raise
            return

        conn = sqlite3.connect(self.sqlite_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS connectors (
                    id TEXT PRIMARY KEY,
                    slug TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    transport TEXT NOT NULL,
                    url TEXT NOT NULL DEFAULT '',
                    command TEXT NOT NULL DEFAULT '',
                    args_json TEXT NOT NULL DEFAULT '[]',
                    auth_type TEXT NOT NULL DEFAULT 'none',
                    secrets_enc TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    request_timeout REAL NOT NULL DEFAULT 30.0,
                    idle_timeout INTEGER NOT NULL DEFAULT 900,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT UNIQUE NOT NULL,
                    allowed_slugs_json TEXT NOT NULL DEFAULT '["*"]',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    last_used_at TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                """
            )

    # ------------------------------------------------------------------
    # Encryption helpers
    # ------------------------------------------------------------------
    def _fernet(self) -> Any | None:
        if Fernet is None:
            return None
        key = base64.urlsafe_b64encode(hashlib.sha256(self._encryption_secret.encode("utf-8")).digest())
        return Fernet(key)

    def _encrypt_json(self, obj: dict[str, Any]) -> str:
        if not obj:
            return ""
        raw = json.dumps(obj)
        f = self._fernet()
        if f is None:
            return f"plain:{raw}"
        return f"fernet:{f.encrypt(raw.encode('utf-8')).decode('ascii')}"

    def _decrypt_json(self, enc: str) -> dict[str, Any]:
        if not enc:
            return {}
        try:
            if enc.startswith("plain:"):
                data = json.loads(enc[6:])
            elif enc.startswith("fernet:"):
                f = self._fernet()
                if f is None:
                    return {}
                data = json.loads(f.decrypt(enc[7:].encode("ascii")).decode("utf-8"))
            else:
                data = json.loads(enc)
            return data if isinstance(data, dict) else {}
        except (InvalidToken, json.JSONDecodeError):
            logger.warning("Failed to decrypt connector secrets (encryption secret may have changed).")
            return {}

    @staticmethod
    def _mask(val: str) -> str:
        s = val.strip()
        if not s:
            return ""
        if len(s) <= 8:
            return "••••"
        return f"{s[:4]}••••{s[-4:]}"

    # ------------------------------------------------------------------
    # Connectors
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_slug(slug: str) -> str:
        clean = slug.strip().lower()
        if not _SLUG_RE.match(clean):
            raise ValueError(
                "Slug must be lowercase alphanumeric with hyphens/underscores (1-63 chars, e.g. 'proxmox' or 'github-mcp')."
            )
        return clean

    def _sanitize_secrets(self, transport: str, auth_type: str, raw: dict[str, Any]) -> dict[str, Any]:
        if transport == "stdio":
            env = raw.get("env") if isinstance(raw.get("env"), dict) else {}
            return {
                "env": [
                    {"name": str(k), "has_value": bool(str(v)), "value_preview": self._mask(str(v))}
                    for k, v in env.items()
                ]
            }
        if auth_type == "bearer":
            tok = str(raw.get("token") or "")
            return {"has_token": bool(tok), "token_preview": self._mask(tok)}
        if auth_type == "api_key":
            key = str(raw.get("api_key") or "")
            return {
                "header_name": str(raw.get("header_name") or "X-API-Key"),
                "key_prefix": str(raw.get("key_prefix") or ""),
                "has_api_key": bool(key),
                "api_key_preview": self._mask(key),
            }
        if auth_type == "basic":
            pw = str(raw.get("password") or "")
            return {
                "username": str(raw.get("username") or ""),
                "has_password": bool(pw),
                "password_preview": "••••" if pw else "",
            }
        if auth_type == "custom_headers":
            hdrs = raw.get("headers") if isinstance(raw.get("headers"), dict) else {}
            return {
                "headers": [
                    {"name": str(k), "has_value": bool(str(v)), "value_preview": self._mask(str(v))}
                    for k, v in hdrs.items()
                ]
            }
        return {}

    def _hydrate_connector(self, row: Any, *, include_secret: bool = False) -> dict[str, Any]:
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        d["args"] = json.loads(d.pop("args_json", "[]") or "[]")
        raw_secrets = self._decrypt_json(d.pop("secrets_enc", "") or "")
        if include_secret:
            d["secrets"] = raw_secrets
        else:
            d["secrets"] = self._sanitize_secrets(d["transport"], d["auth_type"], raw_secrets)
        d["has_secrets"] = bool(raw_secrets)
        return d

    def list_connectors(self, *, include_secret: bool = False) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM connectors ORDER BY slug ASC").fetchall()
            return [self._hydrate_connector(r, include_secret=include_secret) for r in rows]

    def get_connector(self, connector_id: str, *, include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM connectors WHERE id = ?", (connector_id,)).fetchone()
            return self._hydrate_connector(row, include_secret=include_secret) if row else None

    def get_connector_by_slug(self, slug: str, *, include_secret: bool = False) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM connectors WHERE slug = ?", (slug.strip().lower(),)).fetchone()
            return self._hydrate_connector(row, include_secret=include_secret) if row else None

    def upsert_connector(
        self,
        payload: dict[str, Any],
        actor: str,
        connector_id: str | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        cid = connector_id or str(uuid.uuid4())
        slug = self._validate_slug(str(payload.get("slug") or ""))
        name = str(payload.get("name") or slug).strip()
        description = str(payload.get("description") or "").strip()
        transport = str(payload.get("transport") or "stdio").strip().lower()
        if transport not in VALID_TRANSPORTS:
            raise ValueError(f"Unsupported transport '{transport}'. Use 'stdio' or 'http'.")

        url = str(payload.get("url") or "").strip()
        command = str(payload.get("command") or "").strip()
        args = [str(a) for a in (payload.get("args") or []) if str(a) != ""]
        auth_type = str(payload.get("auth_type") or "none").strip().lower()
        enabled = 1 if payload.get("enabled", True) else 0
        request_timeout = max(5.0, min(float(payload.get("request_timeout", 30.0)), 300.0))
        idle_timeout = max(30, min(int(payload.get("idle_timeout", 900)), 86400))

        existing_raw: dict[str, Any] = {}
        existing_transport = ""
        existing_auth_type = ""
        if connector_id:
            with self.connect() as conn:
                erow = conn.execute("SELECT * FROM connectors WHERE id = ?", (connector_id,)).fetchone()
                if not erow:
                    raise ValueError(f"Connector '{connector_id}' not found.")
                existing_transport = str(erow["transport"])
                existing_auth_type = str(erow["auth_type"])
                existing_raw = self._decrypt_json(str(erow["secrets_enc"] or ""))

        in_secrets = payload.get("secrets") if isinstance(payload.get("secrets"), dict) else {}
        resolved_secrets: dict[str, Any] = {}

        if transport == "stdio":
            auth_type = "none"
            url = ""
            cmd_base = Path(command).name.lower() if command else ""
            if not command or cmd_base not in self.allowed_commands:
                allowed_list = ", ".join(sorted(self.allowed_commands))
                raise ValueError(
                    f"Command '{command}' is not permitted. Allowed stdio commands: {allowed_list}."
                )
            existing_env = (
                existing_raw.get("env")
                if existing_transport == "stdio" and isinstance(existing_raw.get("env"), dict)
                else {}
            )
            raw_env = in_secrets.get("env")
            pairs: list[tuple[str, str]] = []
            if isinstance(raw_env, list):
                for item in raw_env:
                    if isinstance(item, dict):
                        pairs.append((str(item.get("name") or ""), str(item.get("value") or "")))
            elif isinstance(raw_env, dict):
                for k, v in raw_env.items():
                    pairs.append((str(k), str(v or "")))
            clean_env: dict[str, str] = {}
            for rk, rv in pairs:
                k = rk.strip()
                if not k:
                    continue
                v = rv
                if not v and k in existing_env:
                    v = str(existing_env[k])
                if v:
                    clean_env[k] = v
            if clean_env:
                resolved_secrets = {"env": clean_env}
        else:
            command = ""
            args = []
            if not url or not url.lower().startswith(("http://", "https://")):
                raise ValueError("A valid http(s) URL is required for HTTP connectors.")
            if auth_type not in VALID_HTTP_AUTH_TYPES:
                raise ValueError(f"Unsupported HTTP auth_type '{auth_type}'.")
            same = existing_transport == "http" and existing_auth_type == auth_type
            if auth_type == "bearer":
                tok = str(in_secrets.get("token") or "").strip() or (
                    str(existing_raw.get("token") or "").strip() if same else ""
                )
                if not tok:
                    raise ValueError("Bearer token is required.")
                resolved_secrets = {"token": tok}
            elif auth_type == "api_key":
                hname = str(in_secrets.get("header_name") or "X-API-Key").strip() or "X-API-Key"
                prefix = str(in_secrets.get("key_prefix") or "")
                key = str(in_secrets.get("api_key") or "").strip() or (
                    str(existing_raw.get("api_key") or "").strip() if same else ""
                )
                if not key:
                    raise ValueError("API key is required.")
                resolved_secrets = {"header_name": hname, "key_prefix": prefix, "api_key": key}
            elif auth_type == "basic":
                uname = str(in_secrets.get("username") or "").strip()
                pw = str(in_secrets.get("password") or "") or (
                    str(existing_raw.get("password") or "") if same else ""
                )
                if not uname or not pw:
                    raise ValueError("Username and password are required for Basic auth.")
                resolved_secrets = {"username": uname, "password": pw}
            elif auth_type == "custom_headers":
                existing_hdrs = (
                    existing_raw.get("headers")
                    if same and isinstance(existing_raw.get("headers"), dict)
                    else {}
                )
                raw_hdrs = in_secrets.get("headers")
                hpairs: list[tuple[str, str]] = []
                if isinstance(raw_hdrs, list):
                    for item in raw_hdrs:
                        if isinstance(item, dict):
                            hpairs.append((str(item.get("name") or ""), str(item.get("value") or "")))
                elif isinstance(raw_hdrs, dict):
                    for k, v in raw_hdrs.items():
                        hpairs.append((str(k), str(v or "")))
                clean_hdrs: dict[str, str] = {}
                for rk, rv in hpairs:
                    k = rk.strip()
                    if not k:
                        continue
                    v = rv or str(existing_hdrs.get(k, ""))
                    if v:
                        clean_hdrs[k] = v
                if not clean_hdrs:
                    raise ValueError("At least one custom header is required.")
                resolved_secrets = {"headers": clean_hdrs}

        secrets_enc = self._encrypt_json(resolved_secrets)
        try:
            with self.connect() as conn:
                if connector_id:
                    conn.execute(
                        """
                        UPDATE connectors
                        SET slug = ?, name = ?, description = ?, transport = ?, url = ?,
                            command = ?, args_json = ?, auth_type = ?, secrets_enc = ?,
                            enabled = ?, request_timeout = ?, idle_timeout = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            slug,
                            name,
                            description,
                            transport,
                            url,
                            command,
                            json.dumps(args),
                            auth_type,
                            secrets_enc,
                            enabled,
                            request_timeout,
                            idle_timeout,
                            now,
                            cid,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO connectors
                        (id, slug, name, description, transport, url, command, args_json, auth_type,
                         secrets_enc, enabled, request_timeout, idle_timeout, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            cid,
                            slug,
                            name,
                            description,
                            transport,
                            url,
                            command,
                            json.dumps(args),
                            auth_type,
                            secrets_enc,
                            enabled,
                            request_timeout,
                            idle_timeout,
                            now,
                            now,
                        ),
                    )
        except _INTEGRITY_ERRORS as exc:
            raise ValueError(f"A connector with slug '{slug}' already exists.") from exc

        self.log_audit(actor, "connector.upsert", slug, {"id": cid, "transport": transport})
        result = self.get_connector(cid, include_secret=False)
        assert result is not None
        return result

    def delete_connector(self, connector_id: str, actor: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM connectors WHERE id = ?", (connector_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.log_audit(actor, "connector.delete", connector_id, {})
        return deleted

    # ------------------------------------------------------------------
    # Client API Keys (hashed at rest with per-slug ACLs)
    # ------------------------------------------------------------------
    @staticmethod
    def _hash_api_key(plaintext: str) -> str:
        return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()

    @staticmethod
    def _hydrate_api_key(row: Any) -> dict[str, Any]:
        d = dict(row)
        d.pop("key_hash", None)
        d["enabled"] = bool(d["enabled"])
        d["allowed_slugs"] = json.loads(d.pop("allowed_slugs_json", '["*"]') or '["*"]')
        return d

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()
            return [self._hydrate_api_key(r) for r in rows]

    def create_api_key(
        self,
        *,
        name: str,
        description: str = "",
        allowed_slugs: list[str] | None = None,
        actor: str = "admin",
    ) -> tuple[dict[str, Any], str]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("API key name is required.")
        slugs = [s.strip().lower() for s in (allowed_slugs or ["*"]) if s.strip()]
        if not slugs:
            slugs = ["*"]
        plaintext = f"bbr_{secrets.token_urlsafe(32)}"
        key_prefix = plaintext[:10]
        key_hash = self._hash_api_key(plaintext)
        kid = str(uuid.uuid4())
        now = utc_now()
        try:
            with self.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO api_keys
                    (id, name, description, key_prefix, key_hash, allowed_slugs_json, enabled, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (kid, clean_name, description.strip(), key_prefix, key_hash, json.dumps(slugs), now),
                )
                row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (kid,)).fetchone()
        except _INTEGRITY_ERRORS as exc:
            raise ValueError(f"An API key named '{clean_name}' already exists.") from exc
        self.log_audit(actor, "api_key.create", clean_name, {"id": kid, "allowed_slugs": slugs})
        return self._hydrate_api_key(row), plaintext

    def revoke_api_key(self, key_id: str, actor: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.log_audit(actor, "api_key.revoke", key_id, {})
        return deleted

    def verify_api_key(self, plaintext: str) -> dict[str, Any] | None:
        raw = (plaintext or "").strip()
        if not raw:
            return None
        key_hash = self._hash_api_key(raw)
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM api_keys WHERE key_hash = ? AND enabled = 1",
                (key_hash,),
            ).fetchone()
            if not row:
                return None
            conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (utc_now(), row["id"]))
            return self._hydrate_api_key(row)

    # ------------------------------------------------------------------
    # Audit Logs
    # ------------------------------------------------------------------
    def log_audit(self, actor: str, action: str, target: str, details: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (id, actor, action, target, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), actor, action, target, json.dumps(details), utc_now()),
            )

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details"] = json.loads(d.pop("details_json", "{}") or "{}")
                out.append(d)
            return out
