"""Application settings, read from environment variables or backend/.env."""
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=BACKEND_DIR / ".env", extra="ignore")

    # Local development uses a SQLite file. For hosting, set a PostgreSQL URL,
    # e.g. postgresql+psycopg://user:pass@host/dbname
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'autobugfix.db').as_posix()}"

    # Signs login tokens. Set a fixed value in .env, otherwise everyone is
    # logged out whenever the server restarts.
    secret_key: str = ""
    token_expire_minutes: int = 60 * 12

    # This email becomes an admin when it registers.
    admin_email: str = ""

    storage_dir: Path = BACKEND_DIR / "storage"
    max_upload_mb: int = 5
    max_files_per_submission: int = 200

    # AI provider: any OpenAI-compatible chat API (Groq, Gemini, Ollama, ...).
    # The AI is skipped when the API key is empty (except for a local Ollama URL).
    llm_base_url: str = "https://api.groq.com/openai/v1"
    llm_api_key: str = ""
    llm_model: str = "llama-3.3-70b-versatile"
    llm_timeout_seconds: int = 60
    llm_max_files: int = 8  # cap on AI calls per scan (free tiers are rate-limited)

    cors_origins: str = "http://localhost:5173"

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_db_url(cls, value):
        value = (value or "").strip()
        if not value:  # "DATABASE_URL=" left empty in .env
            return f"sqlite:///{(BACKEND_DIR / 'autobugfix.db').as_posix()}"
        # Neon/Render give postgres:// or postgresql:// URLs; use the psycopg 3 driver we install.
        for prefix in ("postgres://", "postgresql://"):
            if value.startswith(prefix):
                return "postgresql+psycopg://" + value[len(prefix):]
        return value

    @property
    def llm_enabled(self) -> bool:
        local = "localhost" in self.llm_base_url or "127.0.0.1" in self.llm_base_url
        return bool(self.llm_model) and (bool(self.llm_api_key) or local)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if not settings.secret_key:
        # No SECRET_KEY configured: create one once and keep it in a local file, so
        # users stay logged in across restarts. (On a host, set SECRET_KEY instead.)
        key_file = BACKEND_DIR / ".secret_key"
        if not key_file.exists():
            key_file.write_text(secrets.token_urlsafe(32))
        settings.secret_key = key_file.read_text().strip()
    return settings
