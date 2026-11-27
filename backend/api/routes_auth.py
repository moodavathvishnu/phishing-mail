"""
Authentication API Endpoints
Manages Google OAuth 2.0 login, token exchange, session verification, and dev login.
"""

import datetime
import json
import time
import uuid
import asyncio
import urllib.parse
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse, StreamingResponse
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database.db import get_db
from backend.database.models import User, OAuthToken, EmailItem
from backend.auth.oauth import (
    generate_oauth_state,
    verify_oauth_state,
    get_google_auth_url,
    exchange_code_for_tokens,
    fetch_user_profile,
    decode_id_token_payload
)
from backend.auth.security import (
    encrypt_token,
    create_access_jwt,
    decode_access_jwt,
    resolve_safe_frontend_origin
)
from backend.services.gmail_service import (
    sync_user_gmail_inbox,
    background_sync_user_gmail,
    get_valid_user_access_token,
    is_user_sync_running,
    get_user_sync_status,
    subscribe_user_sync,
    unsubscribe_user_sync,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


def _extract_token_from_request(request: Request) -> Optional[str]:
    """Extracts JWT session token from HttpOnly cookie or Bearer Authorization header."""
    token = request.cookies.get("session_token")
    if token:
        return token
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        return auth_header.split(" ", 1)[1].strip()
    return None


def _has_gmail_read_scope(scope: Optional[str]) -> bool:
    """Checks whether the stored OAuth scope grants Gmail read permission."""
    if not scope:
        return False
    return "gmail.readonly" in scope or "mail.google.com" in scope


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Extracts and verifies authenticated user from session cookie or Authorization header."""
    token = _extract_token_from_request(request)
    if token:
        payload = decode_access_jwt(token)
        if payload:
            user_id = payload.get("sub")
            user_email = payload.get("email")
            user = None
            if user_id:
                user = db.query(User).filter(User.id == user_id).first()
            if not user and user_email:
                user = db.query(User).filter(User.email == user_email).first()
            if not user and user_email and "company.com" in user_email:
                user = User(
                    id=user_id or str(uuid.uuid4())[:12],
                    email=user_email,
                    name=payload.get("name", "Security Analyst"),
                    avatar_url="https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150"
                )
                db.add(user)
                db.commit()
            if user:
                return user

    raise HTTPException(status_code=401, detail="Authentication required")


@router.get("/google/url")
def get_auth_url(
    request: Request,
    force_consent: bool = False,
    frontend_origin: Optional[str] = None
):
    """Returns Google OAuth 2.0 authorization URL with a signed single-use CSRF state."""
    safe_origin = resolve_safe_frontend_origin(frontend_origin, request.headers.get("host"))
    state = generate_oauth_state(frontend_origin=safe_origin)
    auth_url = get_google_auth_url(state, force_consent=force_consent)
    return {
        "auth_url": auth_url,
        "state": state,
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
    }


@router.get("/google/login")
@router.get("/google/authorize")
def direct_google_login(
    request: Request,
    force_consent: bool = False,
    frontend_origin: Optional[str] = None
):
    """Directly initiates Google OAuth consent flow via 302 redirect."""
    safe_origin = resolve_safe_frontend_origin(frontend_origin, request.headers.get("host"))
    state = generate_oauth_state(frontend_origin=safe_origin)
    auth_url = get_google_auth_url(state, force_consent=force_consent)
    return RedirectResponse(url=auth_url, status_code=302)


@router.get("/google/callback")
async def google_callback(
    request: Request,
    code: Optional[str] = None,
    state: Optional[str] = None,
    error: Optional[str] = None,
    error_description: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Handles OAuth redirect from Google, verifies CSRF state, exchanges authorization
    code for tokens, persists user session in database, and redirects to frontend.
    """
    state_payload = verify_oauth_state(state)
    requested_origin = state_payload.get("frontend_origin") if state_payload else None
    frontend_base = resolve_safe_frontend_origin(requested_origin, request.headers.get("host"))

    if error:
        err_detail = error_description or error
        redirect_err = f"{frontend_base}/?auth_error={urllib.parse.quote(err_detail)}"
        return RedirectResponse(url=redirect_err, status_code=302)

    if not state_payload:
        redirect_err = f"{frontend_base}/?auth_error={urllib.parse.quote('Invalid or expired OAuth state. Please try connecting Google again.')}"
        return RedirectResponse(url=redirect_err, status_code=302)

    if not code:
        redirect_err = f"{frontend_base}/?auth_error={urllib.parse.quote('Missing authorization code from Google.')}"
        return RedirectResponse(url=redirect_err, status_code=302)

    try:
        token_data = await exchange_code_for_tokens(code)
        access_token = token_data.get("access_token")
        if not access_token:
            raise ValueError("Google token exchange did not return an access_token.")

        refresh_token = token_data.get("refresh_token")
        expires_in = int(token_data.get("expires_in", 3600))
        id_token = token_data.get("id_token")
        granted_scope = token_data.get("scope") or " ".join(settings.GMAIL_SCOPES)

        user_info = decode_id_token_payload(id_token) if id_token else {}
        if not user_info or not user_info.get("email"):
            profile_info = await fetch_user_profile(access_token)
            user_info = {**profile_info, **{k: v for k, v in user_info.items() if v}}

        email = user_info.get("email")
        if not email:
            raise ValueError("Google account profile did not include an email address.")

        google_id = user_info.get("sub") or str(uuid.uuid4())
        name = user_info.get("name") or email.split("@")[0]
        avatar = user_info.get("picture")

        # Find or create User
        user = db.query(User).filter(User.email == email).first()
        if not user:
            user = User(id=google_id, email=email, name=name, avatar_url=avatar)
            db.add(user)
        else:
            user.name = name
            if avatar:
                user.avatar_url = avatar
            user.last_login = datetime.datetime.utcnow()
        db.flush()

        # Update or create Token Record
        token_record = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
        encrypted_acc = encrypt_token(access_token)
        encrypted_ref = (
            encrypt_token(refresh_token)
            if refresh_token
            else (token_record.encrypted_refresh_token if token_record else None)
        )
        expiry = datetime.datetime.utcnow() + datetime.timedelta(seconds=expires_in)

        if not token_record:
            token_record = OAuthToken(
                user_id=user.id,
                encrypted_access_token=encrypted_acc,
                encrypted_refresh_token=encrypted_ref,
                token_expiry=expiry,
                scope=granted_scope
            )
            db.add(token_record)
        else:
            token_record.encrypted_access_token = encrypted_acc
            if encrypted_ref:
                token_record.encrypted_refresh_token = encrypted_ref
            token_record.token_expiry = expiry
            token_record.scope = granted_scope
            token_record.updated_at = datetime.datetime.utcnow()

        db.commit()

        # Launch non-blocking background sync for full inbox when Gmail read scope was granted
        if _has_gmail_read_scope(granted_scope):
            try:
                asyncio.create_task(background_sync_user_gmail(user.id, max_results=250))
            except Exception as e:
                print(f"[!] Background sync spawn warning: {e}")

        # Generate Application Session JWT
        session_jwt = create_access_jwt({"sub": user.id, "email": user.email, "name": user.name})

        redirect_to = f"{frontend_base}/?token={urllib.parse.quote(session_jwt)}"
        response = RedirectResponse(url=redirect_to, status_code=302)
        response.set_cookie(
            key="session_token",
            value=session_jwt,
            httponly=True,
            samesite="lax",
            secure=False
        )
        return response
    except Exception as e:
        db.rollback()
        err_msg = str(e)
        print(f"[!] Google OAuth Callback Error: {err_msg}")
        redirect_err = f"{frontend_base}/?auth_error={urllib.parse.quote(err_msg)}"
        return RedirectResponse(url=redirect_err, status_code=302)


@router.get("/me")
def get_current_user_profile(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Returns authenticated user profile and Gmail connection status."""
    token_rec = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
    has_gmail = bool(
        token_rec
        and token_rec.encrypted_access_token
        and (not token_rec.scope or _has_gmail_read_scope(token_rec.scope))
    )
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "avatar_url": user.avatar_url,
        "is_gmail_connected": has_gmail
    }


@router.post("/sync")
async def trigger_gmail_sync(request: Request, db: Session = Depends(get_db)):
    """Triggers live synchronization with connected Gmail account or synchronizes demo workspace."""
    frontend_origin = request.headers.get("origin")
    safe_origin = resolve_safe_frontend_origin(frontend_origin, request.headers.get("host"))

    try:
        user = None
        try:
            user = get_current_user(request, db)
        except Exception:
            pass

        token_rec = None
        if user:
            token_rec = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()

        has_gmail_token = bool(
            user
            and token_rec
            and token_rec.encrypted_access_token
            and (not token_rec.scope or _has_gmail_read_scope(token_rec.scope))
        )

        if has_gmail_token:
            # Verify access token cleanly (auto-refreshing if needed) before launching background sync
            await get_valid_user_access_token(user.id, db)
            existing_count = db.query(EmailItem).filter(EmailItem.user_id == user.id).count()
            status_snap = get_user_sync_status(user.id)
            if is_user_sync_running(user.id):
                return {
                    "status": "syncing",
                    "message": "Live Gmail inbox sync is running. New messages appear automatically.",
                    "synced_count": status_snap.get("synced_count", 0),
                    "total_scanned": existing_count,
                    "total_in_db": existing_count,
                    "sync_status": status_snap,
                }
            asyncio.create_task(background_sync_user_gmail(user.id, max_results=250))
            return {
                "status": "syncing",
                "message": "Full Gmail inbox sync started in real time.",
                "synced_count": 0,
                "total_scanned": existing_count,
                "total_in_db": existing_count,
                "sync_status": get_user_sync_status(user.id),
            }
        elif user and "company.com" in (user.email or ""):
            count = db.query(EmailItem).filter(
                (EmailItem.user_id == user.id) | (EmailItem.user_id.is_(None))
            ).count()
            return {
                "status": "demo_synced",
                "message": f"Demo workspace synchronized. {count} threat analysis vectors active.",
                "synced_count": 0,
                "total_scanned": count,
                "total_in_db": count
            }
        else:
            state = generate_oauth_state(frontend_origin=safe_origin)
            auth_url = get_google_auth_url(state, force_consent=True)
            return {
                "status": "needs_reauth",
                "auth_url": auth_url,
                "message": "Please connect your Google Account with Gmail read-only permission to sync live messages."
            }
    except Exception as e:
        err_msg = str(e)
        state = generate_oauth_state(frontend_origin=safe_origin)
        auth_url = get_google_auth_url(state, force_consent=True)

        if any(k in err_msg.lower() for k in ("insufficientpermissions", "permission_denied", "expired", "authorization found", "invalid_grant")):
            return {
                "status": "needs_reauth",
                "auth_url": auth_url,
                "error": err_msg,
                "message": "Gmail read permission required or expired. Please reconnect your Google Account."
            }

        count = db.query(EmailItem).count()
        return {"status": "error", "message": err_msg, "synced_count": 0, "total_scanned": count}


@router.post("/dev-login")
def dev_login(response: Response, email: str = "security.analyst@company.com", db: Session = Depends(get_db)):
    """Development login enabling instant inspection of mailbox."""
    user = db.query(User).filter(User.email == email).first()
    if not user:
        user = User(
            id=str(uuid.uuid4())[:12],
            email=email,
            name="Security Analyst",
            avatar_url="https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150"
        )
        db.add(user)
        db.commit()

    jwt_token = create_access_jwt({"sub": user.id, "email": user.email, "name": user.name})
    if response:
        response.set_cookie(
            key="session_token",
            value=jwt_token,
            httponly=True,
            samesite="lax",
            secure=False
        )
    return {
        "status": "authenticated",
        "token": jwt_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "name": user.name,
            "is_gmail_connected": True
        }
    }


@router.get("/sync/status")
def get_sync_status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Returns real-time sync progress and persisted inbox count for the signed-in user."""
    snap = get_user_sync_status(user.id)
    total_in_db = db.query(EmailItem).filter(EmailItem.user_id == user.id).count()
    return {**snap, "total_in_db": total_in_db}


@router.get("/sync/stream")
async def stream_realtime_inbox_sync(
    request: Request,
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """
    Server-Sent Events (SSE) stream pushing live Gmail inbox ingestion events
    and periodically checking Gmail for brand-new messages in real time.
    """
    auth_token = token or _extract_token_from_request(request)
    payload = decode_access_jwt(auth_token) if auth_token else None
    if not payload or not payload.get("sub"):
        raise HTTPException(status_code=401, detail="Authentication required")

    user_id = str(payload["sub"])
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    token_rec = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
    has_live_gmail = bool(
        token_rec
        and token_rec.encrypted_access_token
        and (not token_rec.scope or _has_gmail_read_scope(token_rec.scope))
    )

    queue = subscribe_user_sync(user.id)

    async def event_generator():
        try:
            snap = get_user_sync_status(user.id)
            yield f"event: sync_status\ndata: {json.dumps(snap)}\n\n"

            # Trigger immediate full inbox sync if live Gmail is connected and stale (>12s)
            if has_live_gmail and not is_user_sync_running(user.id):
                if (time.time() - float(snap.get("last_sync_ts") or 0.0)) > 12.0:
                    asyncio.create_task(background_sync_user_gmail(user.id, max_results=250))

            last_poll = time.monotonic()
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"event: {msg['event']}\ndata: {json.dumps(msg['data'])}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"

                # Periodic delta check every 20s so newly received Gmail emails stream automatically
                if has_live_gmail and (time.monotonic() - last_poll) >= 20.0:
                    last_poll = time.monotonic()
                    if not is_user_sync_running(user.id):
                        asyncio.create_task(background_sync_user_gmail(user.id, max_results=100))
        finally:
            unsubscribe_user_sync(user.id, queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/logout")
def logout(response: Response):
    """Logs out user by clearing session cookie without deleting persisted user data."""
    response.delete_cookie(key="session_token", path="/")
    return {"status": "logged_out"}
