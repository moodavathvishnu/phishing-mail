import os
import sys
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient
from backend.main import app
from backend.database.db import init_db, SessionLocal
from backend.database.models import User, OAuthToken
from backend.auth.security import (
    create_oauth_state_token,
    verify_oauth_state_token,
    resolve_safe_frontend_origin,
)


class TestGoogleOAuthAndSessionAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = TestClient(app)

    def test_safe_frontend_origin_validation(self):
        self.assertEqual(
            resolve_safe_frontend_origin("http://localhost:3000/"),
            "http://localhost:3000",
        )
        self.assertEqual(
            resolve_safe_frontend_origin("http://127.0.0.1:3000"),
            "http://127.0.0.1:3000",
        )
        self.assertEqual(
            resolve_safe_frontend_origin("https://evil.example.com", "localhost:8000"),
            "http://localhost:3000",
        )

    def test_oauth_state_single_use_and_replay_rejection(self):
        state = create_oauth_state_token(frontend_origin="http://localhost:3000")
        payload = verify_oauth_state_token(state)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["frontend_origin"], "http://localhost:3000")
        # Replay of the same state token must be rejected
        self.assertIsNone(verify_oauth_state_token(state))
        # Forged state must be rejected
        self.assertIsNone(verify_oauth_state_token("tampered.state.token"))

    def test_google_url_returns_signed_state(self):
        res = self.client.get(
            "/api/v1/auth/google/url",
            params={"force_consent": "true", "frontend_origin": "http://127.0.0.1:3000"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("accounts.google.com/o/oauth2/v2/auth", data["auth_url"])
        self.assertIn("state=", data["auth_url"])
        self.assertIn("consent", data["auth_url"])
        payload = verify_oauth_state_token(data["state"])
        self.assertIsNotNone(payload)
        self.assertEqual(payload["frontend_origin"], "http://127.0.0.1:3000")

    def test_google_callback_rejects_invalid_state(self):
        res = self.client.get(
            "/api/v1/auth/google/callback",
            params={"code": "fake-code", "state": "invalid-state"},
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        self.assertIn("auth_error=", res.headers["location"])

    def test_google_callback_success_me_and_logout_preserves_user(self):
        url_res = self.client.get(
            "/api/v1/auth/google/url",
            params={"frontend_origin": "http://localhost:3000"},
        )
        state = url_res.json()["state"]

        mock_tokens = {
            "access_token": "ya29.mock-access-token",
            "refresh_token": "1//mock-refresh-token",
            "expires_in": 3600,
            "scope": "openid email profile https://www.googleapis.com/auth/gmail.readonly",
        }
        mock_profile = {
            "sub": "google-test-oauth-uid-001",
            "email": "oauth.test.user@gmail.com",
            "name": "OAuth Test User",
            "picture": "https://example.com/avatar.png",
        }

        with (
            patch(
                "backend.api.routes_auth.exchange_code_for_tokens",
                new=AsyncMock(return_value=mock_tokens),
            ),
            patch(
                "backend.api.routes_auth.fetch_user_profile",
                new=AsyncMock(return_value=mock_profile),
            ),
            patch(
                "backend.api.routes_auth.background_sync_user_gmail",
                new=AsyncMock(return_value=None),
            ),
        ):
            cb_res = self.client.get(
                "/api/v1/auth/google/callback",
                params={"code": "mock-auth-code", "state": state},
                follow_redirects=False,
            )

        self.assertEqual(cb_res.status_code, 302)
        location = cb_res.headers["location"]
        self.assertTrue(location.startswith("http://localhost:3000/?token="))
        token = location.split("?token=", 1)[1]

        me_res = self.client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(me_res.status_code, 200)
        me_data = me_res.json()
        self.assertEqual(me_data["email"], "oauth.test.user@gmail.com")
        self.assertTrue(me_data["is_gmail_connected"])

        logout_res = self.client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(logout_res.status_code, 200)

        db = SessionLocal()
        try:
            saved_user = db.query(User).filter(User.email == "oauth.test.user@gmail.com").first()
            self.assertIsNotNone(saved_user)
            db.query(OAuthToken).filter(OAuthToken.user_id == saved_user.id).delete()
            db.delete(saved_user)
            db.commit()
        finally:
            db.close()

    def test_paginated_inbox_fetch_and_sync_status_endpoint(self):
        import asyncio
        from unittest.mock import MagicMock
        from backend.services.gmail_service import _fetch_inbox_message_ids

        page1_resp = MagicMock(status_code=200)
        page1_resp.json.return_value = {
            "messages": [{"id": f"m{i}", "threadId": f"t{i}"} for i in range(100)],
            "nextPageToken": "page-2-token",
            "resultSizeEstimate": 150,
        }
        page2_resp = MagicMock(status_code=200)
        page2_resp.json.return_value = {
            "messages": [{"id": f"m{i}", "threadId": f"t{i}"} for i in range(100, 150)],
        }

        mock_client = MagicMock()
        mock_client.get = AsyncMock(side_effect=[page1_resp, page2_resp])

        msgs, est = asyncio.run(_fetch_inbox_message_ids(mock_client, {"Authorization": "Bearer x"}, max_results=250))
        self.assertEqual(len(msgs), 150)
        self.assertEqual(est, 150)
        first_call_params = mock_client.get.call_args_list[0].kwargs["params"]
        self.assertEqual(first_call_params["labelIds"], "INBOX")

        # Verify sync/status returns live structure cleanly
        login_res = self.client.post("/api/v1/auth/dev-login")
        self.assertEqual(login_res.status_code, 200)
        token = login_res.json()["token"]

        status_res = self.client.get(
            "/api/v1/auth/sync/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(status_res.status_code, 200)
        self.assertIn("running", status_res.json())
        self.assertIn("total_in_db", status_res.json())

        # Verify unauthenticated stream rejects cleanly
        unauth_stream = self.client.get("/api/v1/auth/sync/stream")
        self.assertEqual(unauth_stream.status_code, 401)


if __name__ == "__main__":
    unittest.main()
