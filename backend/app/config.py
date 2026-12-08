from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Hourglass"
    database_url: str = "sqlite:////tmp/hourglass.db"
    cors_origins: str = "http://localhost:3020,http://127.0.0.1:3020"
    max_upload_mb: int = 10

    model_config = SettingsConfigDict(env_prefix="HOURGLASS_", extra="ignore")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
