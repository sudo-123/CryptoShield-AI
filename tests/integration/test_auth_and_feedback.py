"""Integration and unit tests for Sign Up, Sign In, Forgot Password, Google Auth, and Feedback."""

from __future__ import annotations

import json
import threading
from http.cookiejar import CookieJar
from http.server import ThreadingHTTPServer
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse
from urllib.request import (
    HTTPCookieProcessor,
    HTTPRedirectHandler,
    Request,
    build_opener,
)

from backend.api.server import create_app_handler
from backend.auth import hash_password, verify_password
from backend.db import Database


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _api_call(
    opener,
    base_url: str,
    path: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8")
        return exc.code, json.loads(body) if body else {}


def test_scrypt_password_hashing():
    pw = "CorrectHorseBattery99!"
    encoded = hash_password(pw)
    assert encoded.startswith("scrypt$")
    assert verify_password(pw, encoded) is True
    assert verify_password("WrongPassword!", encoded) is False


def test_auth_signup_login_forgot_reset_and_feedback(tmp_path):
    db = Database(tmp_path / "auth_test.db")
    handler = create_app_handler(db)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))

    try:
        # 1. Initially unauthenticated
        status, me = _api_call(opener, base_url, "/api/auth/me")
        assert status == 200
        assert me["authenticated"] is False

        # 2. Config check (Google optional & unconfigured by default)
        status, cfg = _api_call(opener, base_url, "/api/auth/config")
        assert status == 200
        assert "google_enabled" in cfg

        # 3. Sign up validation error
        status, err = _api_call(
            opener,
            base_url,
            "/api/auth/signup",
            method="POST",
            payload={"name": "Nirav", "email": "nirav@cyberedt.local", "password": "short"},
        )
        assert status == 400

        # 4. Valid Sign Up
        status, created = _api_call(
            opener,
            base_url,
            "/api/auth/signup",
            method="POST",
            payload={
                "name": "Nirav Patel",
                "email": "nirav@cyberedt.local",
                "password": "StrongPassword123!",
            },
        )
        assert status == 201
        assert created["user"]["email"] == "nirav@cyberedt.local"
        assert created["user"]["auth_provider"] == "local"

        # Duplicate email rejected
        status, dup = _api_call(
            opener,
            base_url,
            "/api/auth/signup",
            method="POST",
            payload={
                "name": "Nirav",
                "email": "nirav@cyberedt.local",
                "password": "StrongPassword123!",
            },
        )
        assert status == 409

        # 5. Authenticated via session cookie
        status, me = _api_call(opener, base_url, "/api/auth/me")
        assert status == 200
        assert me["authenticated"] is True
        assert me["user"]["display_name"] == "Nirav Patel"

        # 6. Sign Out
        status, out = _api_call(opener, base_url, "/api/auth/logout", method="POST", payload={})
        assert status == 200
        assert out["ok"] is True

        status, me = _api_call(opener, base_url, "/api/auth/me")
        assert me["authenticated"] is False

        # 7. Sign In with wrong password fails, right password succeeds
        status, bad = _api_call(
            opener,
            base_url,
            "/api/auth/login",
            method="POST",
            payload={"email": "nirav@cyberedt.local", "password": "WrongPassword123!"},
        )
        assert status == 401

        status, ok_login = _api_call(
            opener,
            base_url,
            "/api/auth/login",
            method="POST",
            payload={"email": "nirav@cyberedt.local", "password": "StrongPassword123!"},
        )
        assert status == 200
        assert ok_login["user"]["email"] == "nirav@cyberedt.local"

        # 8. Forgot Password & Reset Password
        status, forgot = _api_call(
            opener,
            base_url,
            "/api/auth/forgot-password",
            method="POST",
            payload={"email": "nirav@cyberedt.local"},
        )
        assert status == 200
        assert forgot["ok"] is True
        reset_token = forgot["local_reset_token"]
        assert reset_token

        # Wrong token rejected
        status, bad_reset = _api_call(
            opener,
            base_url,
            "/api/auth/reset-password",
            method="POST",
            payload={
                "email": "nirav@cyberedt.local",
                "token": "invalid-code",
                "new_password": "NewStrongPassword456!",
            },
        )
        assert status == 400

        # Valid reset succeeds and revokes old session
        status, good_reset = _api_call(
            opener,
            base_url,
            "/api/auth/reset-password",
            method="POST",
            payload={
                "email": "nirav@cyberedt.local",
                "token": reset_token,
                "new_password": "NewStrongPassword456!",
            },
        )
        assert status == 200
        assert good_reset["ok"] is True

        # Reusing reset token fails
        status, reuse = _api_call(
            opener,
            base_url,
            "/api/auth/reset-password",
            method="POST",
            payload={
                "email": "nirav@cyberedt.local",
                "token": reset_token,
                "new_password": "AnotherPassword789!",
            },
        )
        assert status == 400

        # Sign in with new password
        status, relogin = _api_call(
            opener,
            base_url,
            "/api/auth/login",
            method="POST",
            payload={"email": "nirav@cyberedt.local", "password": "NewStrongPassword456!"},
        )
        assert status == 200

        # 9. Feedback submission (authenticated)
        status, fb_created = _api_call(
            opener,
            base_url,
            "/api/feedback",
            method="POST",
            payload={
                "category": "accuracy",
                "rating": 5,
                "subject": "Great PQC detection",
                "message": "ML-KEM and RSA-2048 separation is super clear.",
            },
        )
        assert status == 201
        assert fb_created["feedback"]["name"] == "Nirav Patel"
        assert fb_created["feedback"]["email"] == "nirav@cyberedt.local"
        assert fb_created["feedback"]["rating"] == 5

        # List feedback
        status, fb_list = _api_call(opener, base_url, "/api/feedback")
        assert status == 200
        assert len(fb_list["feedback"]) == 1
        assert fb_list["feedback"][0]["subject"] == "Great PQC detection"
    finally:
        server.shutdown()
        server.server_close()


def test_google_oauth_flow_and_id_token(tmp_path, monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-google-client-id.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-google-client-secret-value")

    class _FakeResp:
        def __init__(self, status_code: int, data: dict[str, Any]):
            self.status_code = status_code
            self._data = data

        def json(self):
            return self._data

    def fake_post(url, data=None, timeout=10):
        assert "oauth2.googleapis.com/token" in url
        assert data["code"] == "mock_auth_code"
        return _FakeResp(200, {"access_token": "mock_google_access_token"})

    def fake_get(url, headers=None, params=None, timeout=10):
        if "userinfo" in url:
            return _FakeResp(
                200,
                {
                    "sub": "google-sub-12345",
                    "email": "google.user@example.com",
                    "email_verified": True,
                    "name": "Google Tester",
                    "picture": "https://example.com/avatar.png",
                },
            )
        if "tokeninfo" in url:
            assert params["id_token"] == "mock_id_token"
            return _FakeResp(
                200,
                {
                    "aud": "test-google-client-id.apps.googleusercontent.com",
                    "sub": "google-sub-67890",
                    "email": "onetap.user@example.com",
                    "email_verified": "true",
                    "name": "OneTap User",
                    "picture": "",
                },
            )
        raise AssertionError(f"Unexpected GET URL: {url}")

    monkeypatch.setattr("backend.auth.requests.post", fake_post)
    monkeypatch.setattr("backend.auth.requests.get", fake_get)

    db = Database(tmp_path / "google_test.db")
    handler = create_app_handler(db)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar), _NoRedirectHandler())

    try:
        status, cfg = _api_call(opener, base_url, "/api/auth/config")
        assert status == 200
        assert cfg["google_enabled"] is True

        # Step 1: /api/auth/google/login redirects to accounts.google.com and sets state cookie
        try:
            opener.open(f"{base_url}/api/auth/google/login", timeout=5)
            raise AssertionError("Expected 302 redirect")
        except HTTPError as exc:
            assert exc.code == 302
            loc = exc.headers["Location"]
            assert loc.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
            state = parse_qs(urlparse(loc).query)["state"][0]

        # Step 2: /api/auth/google/callback exchanges code and signs user in
        try:
            opener.open(f"{base_url}/api/auth/google/callback?code=mock_auth_code&state={state}", timeout=5)
            raise AssertionError("Expected 302 redirect")
        except HTTPError as exc:
            assert exc.code == 302
            assert exc.headers["Location"] == "/dashboard?auth=google_success"

        status, me = _api_call(opener, base_url, "/api/auth/me")
        assert status == 200
        assert me["authenticated"] is True
        assert me["user"]["email"] == "google.user@example.com"
        assert me["user"]["auth_provider"] == "google"

        # Step 3: ID token endpoint works too
        status, id_res = _api_call(
            opener,
            base_url,
            "/api/auth/google",
            method="POST",
            payload={"id_token": "mock_id_token"},
        )
        assert status == 200
        assert id_res["user"]["email"] == "onetap.user@example.com"
    finally:
        server.shutdown()
        server.server_close()


def test_sequential_otp_signup_profile_contact_and_spa_routing(tmp_path):
    db = Database(tmp_path / "spa_test.db")
    handler = create_app_handler(db)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))

    try:
        # 1. Sequential signup: start -> simulated OTP -> verify
        status, start_res = _api_call(
            opener,
            base_url,
            "/api/auth/signup/start",
            method="POST",
            payload={
                "name": "OTP User",
                "email": "otp.user@cyberedt.local",
                "password": "OtpPassword123!",
            },
        )
        assert status == 200
        assert start_res["ok"] is True
        otp_code = start_res["simulated_otp"]
        assert len(otp_code) == 6

        # Wrong OTP fails
        status, bad_otp = _api_call(
            opener,
            base_url,
            "/api/auth/signup/verify",
            method="POST",
            payload={"email": "otp.user@cyberedt.local", "otp": "000000"},
        )
        assert status == 400

        # Valid OTP creates account and sets session cookie
        status, verified = _api_call(
            opener,
            base_url,
            "/api/auth/signup/verify",
            method="POST",
            payload={"email": "otp.user@cyberedt.local", "otp": otp_code},
        )
        assert status == 201
        assert verified["user"]["email"] == "otp.user@cyberedt.local"

        # 2. Update profile display name
        status, prof = _api_call(
            opener,
            base_url,
            "/api/auth/profile",
            method="POST",
            payload={"name": "OTP Updated"},
        )
        assert status == 200
        assert prof["user"]["display_name"] == "OTP Updated"

        # 3. Change password (wrong current rejected, valid accepted)
        status, bad_cp = _api_call(
            opener,
            base_url,
            "/api/auth/change-password",
            method="POST",
            payload={"current_password": "WrongPassword!", "new_password": "NewOtpPassword456!"},
        )
        assert status == 400

        status, good_cp = _api_call(
            opener,
            base_url,
            "/api/auth/change-password",
            method="POST",
            payload={"current_password": "OtpPassword123!", "new_password": "NewOtpPassword456!"},
        )
        assert status == 200
        assert good_cp["ok"] is True

        # 4. Contact form submission
        status, cnt = _api_call(
            opener,
            base_url,
            "/api/contact",
            method="POST",
            payload={
                "name": "OTP Updated",
                "email": "otp.user@cyberedt.local",
                "subject": "Research question",
                "message": "How do I export CycloneDX 1.6 CBOMs?",
            },
        )
        assert status == 201
        assert cnt["contact"]["subject"] == "Research question"

        # 5. SPA routes return HTML shell while missing API/assets return 404
        for route in ["/", "/about", "/contact", "/signup", "/login", "/forgot-password", "/dashboard", "/profile", "/feedback"]:
            with opener.open(f"{base_url}{route}", timeout=5) as resp:
                assert resp.status == 200
                assert b"app-navbar" in resp.read()

        status_api_404, _ = _api_call(opener, base_url, "/api/does-not-exist")
        assert status_api_404 == 404
    finally:
        server.shutdown()
        server.server_close()


def test_google_popup_oauth_account_linking_and_dotenv(tmp_path, monkeypatch):
    from backend.auth import get_google_oauth_config, load_dotenv_file

    env_file = tmp_path / ".env"
    env_file.write_text(
        "GOOGLE_CLIENT_ID=dotenv-client-id.apps.googleusercontent.com\n"
        "GOOGLE_CLIENT_SECRET=dotenv-client-secret\n"
        "REDIRECT_URI=http://localhost:8000/api/auth/google/callback\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("REDIRECT_URI", raising=False)
    monkeypatch.delenv("CRYPTOSHIELD_GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("CRYPTOSHIELD_GOOGLE_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("CRYPTOSHIELD_GOOGLE_REDIRECT_URI", raising=False)
    monkeypatch.delenv("GOOGLE_REDIRECT_URI", raising=False)

    load_dotenv_file(env_file)
    cfg = get_google_oauth_config("localhost:8000")
    assert cfg["google_enabled"] is True
    assert cfg["google_client_id"] == "dotenv-client-id.apps.googleusercontent.com"
    assert cfg["redirect_uri"] == "http://localhost:8000/api/auth/google/callback"

    class _FakeResp:
        def __init__(self, status_code: int, data: dict[str, Any]):
            self.status_code = status_code
            self._data = data

        def json(self):
            return self._data

    def fake_post(url, data=None, timeout=10):
        return _FakeResp(200, {"access_token": "popup_access_tok"})

    def fake_get(url, headers=None, params=None, timeout=10):
        return _FakeResp(
            200,
            {
                "sub": "google-linked-sub-99",
                "email": "linked.user@example.com",
                "email_verified": True,
                "name": "Linked Google User",
                "picture": "https://example.com/linked.png",
            },
        )

    monkeypatch.setattr("backend.auth.requests.post", fake_post)
    monkeypatch.setattr("backend.auth.requests.get", fake_get)

    db = Database(tmp_path / "linked_test.db")
    local_user = db.create_local_user(
        email="linked.user@example.com",
        display_name="Linked Local User",
        password_hash=hash_password("LocalSecret123!"),
    )

    handler = create_app_handler(db)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar), _NoRedirectHandler())

    try:
        try:
            opener.open(f"{base_url}/api/auth/google/login?popup=1", timeout=5)
            raise AssertionError("Expected 302 redirect")
        except HTTPError as exc:
            assert exc.code == 302
            state = parse_qs(urlparse(exc.headers["Location"]).query)["state"][0]

        with opener.open(
            f"{base_url}/api/auth/google/callback?code=popup_code&state={state}",
            timeout=5,
        ) as resp:
            assert resp.status == 200
            html_body = resp.read().decode("utf-8")
            assert "cryptoshield_google_auth" in html_body
            assert "window.opener.postMessage" in html_body

        status, me = _api_call(opener, base_url, "/api/auth/me")
        assert status == 200
        assert me["authenticated"] is True
        assert me["user"]["user_id"] == local_user["user_id"]
        assert me["user"]["auth_provider"] == "local+google"
        assert me["user"]["avatar_url"] == "https://example.com/linked.png"
    finally:
        server.shutdown()
        server.server_close()


def test_google_demo_account_chooser_mode(tmp_path, monkeypatch):
    for key in (
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "CRYPTOSHIELD_GOOGLE_CLIENT_ID",
        "CRYPTOSHIELD_GOOGLE_CLIENT_SECRET",
    ):
        monkeypatch.delenv(key, raising=False)

    db = Database(tmp_path / "demo_google.db")
    handler = create_app_handler(db)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar))

    try:
        status, cfg = _api_call(opener, base_url, "/api/auth/config")
        assert status == 200
        assert cfg["google_enabled"] is False
        assert len(cfg.get("demo_accounts", [])) == 2

        status, res = _api_call(
            opener,
            base_url,
            "/api/auth/google/demo",
            method="POST",
            payload={"account_id": "demo_alex"},
        )
        assert status == 200
        assert res["user"]["email"] == "alex.morgan@organization.com"
        assert res["user"]["auth_provider"] == "google"

        status, me = _api_call(opener, base_url, "/api/auth/me")
        assert status == 200
        assert me["authenticated"] is True
        assert me["user"]["email"] == "alex.morgan@organization.com"

        # Demo mode is blocked once live OAuth credentials are active
        monkeypatch.setenv("GOOGLE_CLIENT_ID", "live-client-id")
        monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "live-client-secret")
        status_blocked, _ = _api_call(
            opener,
            base_url,
            "/api/auth/google/demo",
            method="POST",
            payload={"account_id": "demo_alex"},
        )
        assert status_blocked == 403
    finally:
        server.shutdown()
        server.server_close()
