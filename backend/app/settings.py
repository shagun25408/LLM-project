"""Environment-based application settings.

Only non-secret defaults are used for local development.  Production values
must be provided by the hosting platform as environment variables.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_env: str
    database_url: str
    cors_origins: list[str]
    jwt_secret: str
    jwt_expires_minutes: int
    bootstrap_admin_username: str
    bootstrap_admin_password: str
    ingest_api_key: str
    rate_limit_per_minute: int
    max_upload_bytes: int
    max_rows_per_upload: int
    max_incidents_per_upload: int
    seed_demo_data: bool


def load_settings() -> Settings:
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    is_production = app_env == "production"

    database_url = os.getenv("DATABASE_URL", "")
    jwt_secret = os.getenv("JWT_SECRET", "development-only-change-me")
    ingest_api_key = os.getenv("INGEST_API_KEY", "development-ingest-key")
    admin_password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "ChangeMe123!")

    if is_production:
        required = {
            "DATABASE_URL": database_url,
            "JWT_SECRET": jwt_secret,
            "INGEST_API_KEY": ingest_api_key,
            "BOOTSTRAP_ADMIN_PASSWORD": admin_password,
        }
        missing = [name for name, value in required.items() if not value or "change-me" in value.lower()]
        if missing:
            raise RuntimeError(
                "Production configuration is missing secure values for: "
                + ", ".join(missing)
            )

    origins = [
        origin.strip().rstrip("/")
        for origin in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",")
        if origin.strip()
    ]

    return Settings(
        app_env=app_env,
        database_url=database_url or "sqlite:///./cyberguard.db",
        cors_origins=origins,
        jwt_secret=jwt_secret,
        jwt_expires_minutes=int(os.getenv("JWT_EXPIRES_MINUTES", "480")),
        bootstrap_admin_username=os.getenv("BOOTSTRAP_ADMIN_USERNAME", "admin"),
        bootstrap_admin_password=admin_password,
        ingest_api_key=ingest_api_key,
        rate_limit_per_minute=int(os.getenv("RATE_LIMIT_PER_MINUTE", "120")),
        max_upload_bytes=int(os.getenv("MAX_UPLOAD_BYTES", "10485760")),
        max_rows_per_upload=int(os.getenv("MAX_ROWS_PER_UPLOAD", "500")),
        max_incidents_per_upload=int(os.getenv("MAX_INCIDENTS_PER_UPLOAD", "10")),
        seed_demo_data=_as_bool(os.getenv("SEED_DEMO_DATA"), default=not is_production),
    )


settings = load_settings()
