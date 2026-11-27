import datetime
import re
import secrets
import threading
from typing import Any, Dict, Optional
import jwt
from cryptography.fernet import Fernet
from backend.config import settings

# Initialize Fernet cipher for token encryption at rest
_fernet = Fernet(settings.ENCRYPTION_KEY.encode())

# Single-use OAuth state replay guard (bounded in-memory TTL store)
_oauth_state_lock = threading.Lock()
_consumed_oauth_states: Dict[str, float] = {}
_LOCAL_ORIGIN_RE = re.compile(r"^https?://(localhost|127\.0\.0\.1)(:\d{1,5})?$")


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def encrypt_token(token: str) -> str:
    """Encrypts plaintext OAuth token using AES-256 Fernet."""
    if not token:
        return ""
    return _fernet.encrypt(token.encode()).decode()


def decrypt_token(encrypted_token: str) -> str:
    """Decrypts ciphertext OAuth token."""
    if not encrypted_token:
        return ""
    return _fernet.decrypt(encrypted_token.encode()).decode()


def create_access_jwt(data: dict, expires_delta: datetime.timedelta = None) -> str:
    """Generates a signed JWT session token."""
    now = _utc_now()
    to_encode = data.copy()
    expire = now + (expires_delta or datetime.timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire, "iat": now})
    return jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_jwt(token: str) -> Optional[dict]:
    """Decodes and verifies signed JWT session token."""
    try:
        return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except Exception:
        return None


def resolve_safe_frontend_origin(frontend_origin: Optional[str], request_host: Optional[str] = None) -> str:
    """Validates a frontend origin against local dev origins or configured CORS origins."""
    if frontend_origin:
        cleaned = frontend_origin.strip().rstrip("/")
        if _LOCAL_ORIGIN_RE.match(cleaned) or cleaned in settings.CORS_ORIGINS:
            return cleaned

    if request_host:
        hostname = request_host.split(":")[0].strip()
        if hostname in ("localhost", "127.0.0.1"):
            return f"http://{hostname}:3000"

    return "http://localhost:3000"


def create_oauth_state_token(frontend_origin: Optional[str] = None) -> str:
    """Creates a signed, short-lived, single-use OAuth CSRF state JWT."""
    now = _utc_now()
    payload: Dict[str, Any] = {
        "purpose": "oauth_state",
        "jti": secrets.token_urlsafe(24),
        "exp": now + datetime.timedelta(minutes=10),
        "iat": now,
    }
    if frontend_origin:
        payload["frontend_origin"] = frontend_origin
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def verify_oauth_state_token(state: Optional[str]) -> Optional[Dict[str, Any]]:
    """Verifies signed OAuth CSRF state token and enforces single-use consumption."""
    if not state:
        return None
    try:
        payload = jwt.decode(state, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except Exception:
        return None

    if payload.get("purpose") != "oauth_state":
        return None

    jti = payload.get("jti")
    if not jti:
        return None

    now_ts = _utc_now().timestamp()
    with _oauth_state_lock:
        expired_keys = [k for k, exp_ts in _consumed_oauth_states.items() if exp_ts <= now_ts]
        for k in expired_keys:
            _consumed_oauth_states.pop(k, None)

        if jti in _consumed_oauth_states:
            return None

        exp_ts = float(payload.get("exp", now_ts + 600))
        _consumed_oauth_states[jti] = exp_ts

    return payload
