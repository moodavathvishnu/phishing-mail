"""
Google OAuth 2.0 Integration Module
Handles authorization URL generation, code token exchange, user profile extraction,
and token refresh using async HTTP client pool.
"""

import urllib.parse
import json
import base64
import httpx
from typing import Dict, Any, Optional
from backend.config import settings
from backend.auth.security import create_oauth_state_token, verify_oauth_state_token

GOOGLE_AUTH_BASE = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"

# Shared high-performance HTTP client for Google OAuth endpoints
_http_client: Optional[httpx.AsyncClient] = None


def get_oauth_http_client() -> httpx.AsyncClient:
    """Returns a shared httpx.AsyncClient with keep-alive connections and standard timeout."""
    global _http_client
    if _http_client is None or _http_client.is_closed:
        limits = httpx.Limits(max_keepalive_connections=10, max_connections=20)
        _http_client = httpx.AsyncClient(limits=limits, timeout=8.0)
    return _http_client


def generate_oauth_state(frontend_origin: Optional[str] = None) -> str:
    """Generates a signed, single-use OAuth CSRF state token."""
    return create_oauth_state_token(frontend_origin=frontend_origin)


def verify_oauth_state(state: Optional[str]) -> Optional[Dict[str, Any]]:
    """Verifies a signed OAuth CSRF state token and prevents replay."""
    return verify_oauth_state_token(state)


def _format_google_error(prefix: str, response: httpx.Response) -> str:
    """Extracts structured Google OAuth error details cleanly."""
    try:
        payload = response.json()
        err = payload.get("error")
        desc = payload.get("error_description")
        if err and desc:
            return f"{prefix} ({response.status_code}): {err} - {desc}"
        if err:
            return f"{prefix} ({response.status_code}): {err}"
    except Exception:
        pass
    return f"{prefix} ({response.status_code}): {response.text}"


def get_google_auth_url(state: str, force_consent: bool = False) -> str:
    """Constructs Google OAuth 2.0 authorization URL with optimized parameters."""
    if not settings.GOOGLE_CLIENT_ID:
        raise ValueError("GOOGLE_CLIENT_ID is not configured.")
    params = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": " ".join(settings.GMAIL_SCOPES),
        "access_type": "offline",
        "include_granted_scopes": "true",
        "prompt": "consent select_account" if force_consent else "select_account",
        "state": state,
    }
    return f"{GOOGLE_AUTH_BASE}?{urllib.parse.urlencode(params)}"


def decode_id_token_payload(id_token: str) -> Dict[str, Any]:
    """Decodes JWT id_token payload without requiring an extra network round-trip."""
    try:
        parts = id_token.split(".")
        if len(parts) >= 2:
            payload = parts[1]
            rem = len(payload) % 4
            if rem > 0:
                payload += "=" * (4 - rem)
            decoded_bytes = base64.urlsafe_b64decode(payload.encode("utf-8"))
            return json.loads(decoded_bytes.decode("utf-8"))
    except Exception:
        pass
    return {}


async def exchange_code_for_tokens(code: str) -> Dict[str, Any]:
    """Exchanges authorization code with Google for access, refresh, and id tokens."""
    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        raise ValueError("Google OAuth client credentials are not configured.")
    data = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "client_secret": settings.GOOGLE_CLIENT_SECRET,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
    }
    client = get_oauth_http_client()
    response = await client.post(GOOGLE_TOKEN_URL, data=data)
    if response.status_code != 200:
        raise RuntimeError(_format_google_error("Google Token Exchange Error", response))
    return response.json()


async def fetch_user_profile(access_token: str) -> Dict[str, Any]:
    """Retrieves authenticated user profile from Google UserInfo endpoint as fallback."""
    headers = {"Authorization": f"Bearer {access_token}"}
    client = get_oauth_http_client()
    response = await client.get(GOOGLE_USERINFO_URL, headers=headers)
    if response.status_code != 200:
        raise RuntimeError(_format_google_error("Google UserInfo Error", response))
    return response.json()


async def refresh_access_token(refresh_token: str) -> Dict[str, Any]:
    """Uses refresh token to generate a new valid access token."""
    if not refresh_token:
        raise ValueError("Missing refresh token.")
    data = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "client_secret": settings.GOOGLE_CLIENT_SECRET,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }
    client = get_oauth_http_client()
    response = await client.post(GOOGLE_TOKEN_URL, data=data)
    if response.status_code != 200:
        raise RuntimeError(_format_google_error("Token Refresh Error", response))
    return response.json()
