import os
from pydantic_settings import BaseSettings

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)

class Settings(BaseSettings):
    # Application Info
    APP_NAME: str = "Agentic Phishing Defense Layer 2.0"
    APP_VERSION: str = "2.0.0"
    DEBUG: bool = True
    
    # Storage Paths
    BASE_DIR: str = BASE_DIR
    PROJECT_ROOT: str = PROJECT_ROOT
    DATABASE_URL: str = f"sqlite:///{os.path.join(PROJECT_ROOT, 'agentic_phishing.db')}"
    
    # Google OAuth 2.0 Credentials (loaded from .env / environment)
    GOOGLE_CLIENT_ID: str = os.environ.get("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET: str = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_REDIRECT_URI: str = os.environ.get("GOOGLE_REDIRECT_URI", "http://localhost:8000/api/v1/auth/google/callback")

    # Google Gmail OAuth Scopes
    GMAIL_SCOPES: list[str] = [
        "https://www.googleapis.com/auth/gmail.readonly",
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile"
    ]

    # JWT Session Configuration
    JWT_SECRET_KEY: str = os.environ.get("JWT_SECRET_KEY", "dev-secret-super-secure-jwt-key-99182319203812039120931")
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7  # 7 days

    # AES-256 Fernet Encryption Key for sensitive OAuth tokens in Database
    ENCRYPTION_KEY: str = os.environ.get("ENCRYPTION_KEY", "vj_8Xy6dEaW6G6Qc78y1x8m4D1rV0L8m7G6Qc78y1x8=")

    # LLM Settings (Local LLM First + Groq High-Availability Fallback)
    USE_LOCAL_LLM: bool = os.environ.get("USE_LOCAL_LLM", "true").lower() in ("true", "1", "yes")
    LOCAL_LLM_URL: str = os.environ.get("LOCAL_LLM_URL", "http://localhost:11434/v1")
    LOCAL_LLM_MODEL: str = os.environ.get("LOCAL_LLM_MODEL", "llama3.2")
    
    OPENAI_API_KEY: str = os.environ.get("OPENAI_API_KEY", "")
    OPENAI_MODEL: str = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
    GROQ_API_KEY: str = os.environ.get("GROQ_API_KEY", "")
    GROQ_MODEL: str = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")
    FALLBACK_MODEL: str = "openai/gpt-oss-20b"
    
    # Pipeline Thresholds & Weights
    CONTENT_RISK_WEIGHT: float = 0.35
    URL_RISK_WEIGHT: float = 0.40
    AUTH_RISK_WEIGHT: float = 0.25
    
    # CORS Configuration
    CORS_ORIGINS: list[str] = [
        "http://localhost:3000",
        "http://localhost:3001",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:3001",
        "http://localhost:8000"
    ]

    class Config:
        env_file = os.path.join(PROJECT_ROOT, ".env")
        extra = "ignore"

settings = Settings()
