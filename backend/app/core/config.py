from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    app_name: str = "PhishTrace"
    app_version: str = "0.1.0"
    environment: str = "development"
    max_upload_size_bytes: int = 10 * 1024 * 1024  # 10 MB

    database_url: str | None = None
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_echo: bool = False

    def require_database_url(self) -> str:
        """Return the configured database URL or raise a clear error."""
        if not self.database_url or not self.database_url.strip():
            raise ValueError(
                "PHISHTRACE_DATABASE_URL is not configured. "
                "Set it in your environment or .env file before using database operations."
            )
        return self.database_url.strip()

    model_config = SettingsConfigDict(
        env_prefix="PHISHTRACE_",
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
