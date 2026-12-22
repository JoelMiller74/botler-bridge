"""Configuration for Botler Bridge."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote_plus

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class BridgeSettings(BaseSettings):
    """Environment configuration for Botler Bridge."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    port: int = Field(default=8300, alias="PORT")
    data_dir: str = Field(default="/data", alias="BOTLER_BRIDGE_DATA_DIR")

    database_url: str = Field(default="", alias="BOTLER_BRIDGE_DATABASE_URL")
    pg_host: str = Field(default="", alias="BOTLER_BRIDGE_PG_HOST")
    pg_port: int = Field(default=5432, alias="BOTLER_BRIDGE_PG_PORT")
    pg_db: str = Field(default="botler_bridge", alias="BOTLER_BRIDGE_PG_DB")
    pg_user: str = Field(default="botler_bridge", alias="BOTLER_BRIDGE_PG_USER")
    pg_password: str = Field(default="", alias="BOTLER_BRIDGE_PG_PASSWORD")

    admin_token: str = Field(default="", alias="BOTLER_BRIDGE_ADMIN_TOKEN")
    session_secret: str = Field(default="", alias="BOTLER_BRIDGE_SESSION_SECRET")
    allowed_commands: str = Field(
        default="uvx,npx,node,python,python3",
        alias="BOTLER_BRIDGE_ALLOWED_COMMANDS",
    )
    default_idle_timeout: int = Field(default=900, alias="BOTLER_BRIDGE_DEFAULT_IDLE_TIMEOUT")
    default_request_timeout: float = Field(default=30.0, alias="BOTLER_BRIDGE_REQUEST_TIMEOUT")

    @property
    def allowed_command_set(self) -> frozenset[str]:
        return frozenset(
            c.strip().lower() for c in self.allowed_commands.split(",") if c.strip()
        )

    @property
    def resolved_database_url(self) -> str:
        explicit = self.database_url.strip()
        if explicit:
            return explicit
        host = self.pg_host.strip()
        if host and self.pg_password:
            user = quote_plus(self.pg_user.strip() or "botler_bridge")
            pw = quote_plus(self.pg_password)
            db = quote_plus(self.pg_db.strip() or "botler_bridge")
            return f"postgresql://{user}:{pw}@{host}:{int(self.pg_port)}/{db}"
        return ""

    @property
    def sqlite_path(self) -> Path:
        p = Path(self.data_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p / "botler_bridge.db"
