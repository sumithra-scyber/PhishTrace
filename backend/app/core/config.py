from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    app_name: str = "PhishTrace"
    app_version: str = "0.1.0"
    environment: str = "development"
    max_upload_size_bytes: int = 10 * 1024 * 1024  # 10 MB

    model_config = SettingsConfigDict(
        env_prefix="PHISHTRACE_",
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
