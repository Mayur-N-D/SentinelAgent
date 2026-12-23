from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict

# Hardcoded admin recipient email for incident reports (backend-only; never expose to frontend)
ADMIN_REPORT_RECIPIENT_EMAIL = "mayurdharwadkar39@gmail.com"

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    app_name: str = "SentinelAgent"
    environment: str = "development"
    demo_mode: bool = False
    database_url: str
    operator_credentials: str = "[]"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    resend_api_key: str = ""
    resend_from_email: str = "SentinelAgent <onboarding@resend.dev>"
    nmap_path: str = ""
    nmap_allowed_targets: str = "127.0.0.1,localhost,::1"
    nmap_scan_timeout_seconds: int = 60
    hindsight_enabled: bool = False
    jwt_secret: str = "change-this-secret-before-production"

    def validate_safety(self) -> None:
        if self.demo_mode and self.environment.lower() in {"production", "prod"}:
            raise RuntimeError("DEMO_MODE cannot be enabled in production.")

@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.validate_safety()
    return settings

settings = get_settings()
