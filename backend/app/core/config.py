"""LYNX AI application configuration loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import List, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_DEV_SECRET_FILE = BACKEND_ROOT / ".dev_secret"


def _load_or_create_dev_secret() -> str:
    """Keep a stable ephemeral dev secret locally so restarts preserve dev sessions."""
    try:
        if _DEFAULT_DEV_SECRET_FILE.exists():
            content = _DEFAULT_DEV_SECRET_FILE.read_text(encoding="utf-8").strip()
            if len(content) >= 32:
                return content
        generated = secrets.token_urlsafe(48)
        _DEFAULT_DEV_SECRET_FILE.write_text(generated, encoding="utf-8")
        return generated
    except OSError:
        return secrets.token_urlsafe(48)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: str = Field(default="development", alias="APP_ENV")
    app_name: str = Field(default="LYNX AI", alias="APP_NAME")
    app_tagline: str = "Detect. Understand. Predict. Defend."
    app_version: str = "1.0.0"

    secret_key: str = Field(default="", alias="SECRET_KEY")
    database_url: str = Field(
        default=f"sqlite:///{(BACKEND_ROOT / 'lynx.db').as_posix()}",
        alias="DATABASE_URL",
    )

    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        alias="CORS_ORIGINS",
    )

    access_token_expire_minutes: int = Field(default=30, alias="ACCESS_TOKEN_EXPIRE_MINUTES")
    refresh_token_expire_days: int = Field(default=7, alias="REFRESH_TOKEN_EXPIRE_DAYS")
    jwt_algorithm: str = "HS256"

    rate_limit_per_minute: int = Field(default=120, alias="RATE_LIMIT_PER_MINUTE")
    auth_rate_limit_per_minute: int = Field(default=20, alias="AUTH_RATE_LIMIT_PER_MINUTE")
    max_upload_size_mb: int = Field(default=5, alias="MAX_UPLOAD_SIZE_MB")
    # Security logs are much bigger than messages.
    max_log_upload_size_mb: int = Field(default=25, alias="MAX_LOG_UPLOAD_SIZE_MB")

    model_dir: str = Field(default=str(BACKEND_ROOT / "app" / "ai"), alias="MODEL_DIR")
    reports_dir: str = Field(default=str(BACKEND_ROOT / "reports" / "generated"), alias="REPORTS_DIR")
    training_reports_dir: str = Field(default=str(BACKEND_ROOT / "reports"))
    enable_ai_models: bool = Field(default=True, alias="ENABLE_AI_MODELS")
    enable_external_intelligence: bool = Field(default=False, alias="ENABLE_EXTERNAL_INTELLIGENCE")
    external_intel_timeout_seconds: float = Field(default=8.0, alias="EXTERNAL_INTEL_TIMEOUT_SECONDS")

    # Risk scoring weights (configurable engineering defaults)
    risk_weight_url: float = Field(default=0.35, alias="RISK_WEIGHT_URL")
    risk_weight_email: float = Field(default=0.30, alias="RISK_WEIGHT_EMAIL")
    risk_weight_threat_intel: float = Field(default=0.20, alias="RISK_WEIGHT_THREAT_INTEL")
    risk_weight_behavior: float = Field(default=0.15, alias="RISK_WEIGHT_BEHAVIOR")

    # Optional external LLM providers (server-side only)
    gemini_api_key: str = Field(default="", alias="GEMINI_API_KEY")
    gemini_model: str = Field(default="gemini-2.0-flash", alias="GEMINI_MODEL")
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")
    local_llm_base_url: str = Field(default="", alias="LOCAL_LLM_BASE_URL")
    local_llm_model: str = Field(default="", alias="LOCAL_LLM_MODEL")

    # Optional external Threat Intelligence providers (server-side only)
    virustotal_api_key: str = Field(default="", alias="VIRUSTOTAL_API_KEY")
    phishtank_api_key: str = Field(default="", alias="PHISHTANK_API_KEY")
    urlhaus_auth_key: str = Field(default="", alias="URLHAUS_AUTH_KEY")

    # Turn on only when the API is reachable solely through your own reverse proxy (as in docker compose).
    trust_proxy_headers: bool = Field(default=False, alias="TRUST_PROXY_HEADERS")

    # Secret for GET /api/v1/defense/feed/*; the feed is off while this is empty.
    blocklist_feed_token: str = Field(default="", alias="BLOCKLIST_FEED_TOKEN")

    # Who may sign up, and with which role. New accounts are viewers until an admin promotes them.
    allow_registration: bool = Field(default=True, alias="ALLOW_REGISTRATION")
    signup_role: Literal["viewer", "analyst"] = Field(default="viewer", alias="SIGNUP_ROLE")
    # Creates the first administrator when no administrator exists yet.
    bootstrap_admin_email: str = Field(default="", alias="BOOTSTRAP_ADMIN_EMAIL")
    bootstrap_admin_password: str = Field(default="", alias="BOOTSTRAP_ADMIN_PASSWORD")

    # Demo records AND the publicly documented demo accounts. Refused when APP_ENV=production.
    seed_demo_data: bool = Field(default=True, alias="SEED_DEMO_DATA")
    demo_admin_email: str = Field(default="admin@lynxai.dev", alias="DEMO_ADMIN_EMAIL")
    demo_admin_password: str = Field(default="LynxAdmin!2026ChangeMe", alias="DEMO_ADMIN_PASSWORD")
    demo_analyst_email: str = Field(default="analyst@lynxai.dev", alias="DEMO_ANALYST_EMAIL")
    demo_analyst_password: str = Field(default="LynxAnalyst!2026ChangeMe", alias="DEMO_ANALYST_PASSWORD")

    @field_validator("secret_key", mode="before")
    @classmethod
    def _clean_secret(cls, value: str | None) -> str:
        return (value or "").strip()

    def model_post_init(self, __context: object) -> None:
        insecure_placeholders = {
            "",
            "replace_with_secure_random_value",
            "replace_with_a_64_char_cryptographically_random_secret_key",
            "changeme",
        }
        if self.secret_key in insecure_placeholders:
            if self.is_production:
                raise ValueError(
                    "SECRET_KEY must be set to a strong random value when APP_ENV=production."
                )
            self.secret_key = _load_or_create_dev_secret()
        elif self.is_production and len(self.secret_key) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters in production.")

        if self.is_production and self.seed_demo_data:
            raise ValueError("SEED_DEMO_DATA must be false when APP_ENV=production: demo passwords are public.")

        # Resolve relative paths against backend root
        model_path = Path(self.model_dir)
        if not model_path.is_absolute():
            self.model_dir = str((BACKEND_ROOT / model_path).resolve())

        reports_path = Path(self.reports_dir)
        if not reports_path.is_absolute():
            self.reports_dir = str((BACKEND_ROOT / reports_path).resolve())

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    def get_risk_weights(self) -> dict[str, float]:
        return {
            "url": max(0.0, self.risk_weight_url),
            "email": max(0.0, self.risk_weight_email),
            "threat_intel": max(0.0, self.risk_weight_threat_intel),
            "behavior": max(0.0, self.risk_weight_behavior),
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
