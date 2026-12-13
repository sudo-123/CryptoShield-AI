"""Local-first HTTP REST API & static dashboard server for CryptoShield AI."""

from __future__ import annotations

import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from backend import __ruleset_version__, __scanner_version__
from backend.auth import (
    OAUTH_POPUP_COOKIE_NAME,
    OAUTH_STATE_COOKIE_NAME,
    OTP_TTL_MINUTES,
    RESET_TTL_MINUTES,
    SESSION_COOKIE_NAME,
    SESSION_REMEMBER_DAYS,
    SESSION_SHORT_DAYS,
    SESSION_TTL_DAYS,
    build_cookie_header,
    build_google_authorization_url,
    exchange_google_code_for_profile,
    generate_numeric_otp,
    generate_token,
    get_google_oauth_config,
    hash_password,
    is_smtp_configured,
    load_dotenv_file,
    parse_cookies,
    public_user_dict,
    send_password_reset_email,
    send_signup_otp_email,
    validate_display_name,
    validate_email,
    validate_password,
    verify_google_id_token,
    verify_password,
)
from backend.db import DEFAULT_DB_PATH, Database
from backend.models import ScanContext
from backend.reports.html_report import render_html_report
from backend.reports.pdf_report import render_pdf_report
from backend.scanner.engine import compare_before_after_scans, run_full_scan

VALID_FEEDBACK_CATEGORIES = {"general", "bug", "suggestion", "feature", "accuracy", "ux"}

DEMO_GOOGLE_ACCOUNTS: dict[str, dict[str, str]] = {
    "demo_alex": {
        "google_sub": "demo-google-alex-001",
        "email": "alex.morgan@organization.com",
        "display_name": "Alex Morgan",
        "avatar_url": "",
    },
    "demo_nirav": {
        "google_sub": "demo-google-nirav-002",
        "email": "nirav.patel@cyberedt.org",
        "display_name": "Nirav Patel",
        "avatar_url": "",
    },
}

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FRONTEND_DIR = REPO_ROOT / "frontend"
SAMPLES_DIR = REPO_ROOT / "samples" / "synthetic-projects"
EVAL_RESULTS_PATH = REPO_ROOT / "evaluation" / "results" / "evaluation_summary.json"


def _parse_optional_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    return float(val)


def create_app_handler(db: Database, frontend_dir: Path = FRONTEND_DIR) -> type[BaseHTTPRequestHandler]:
    """Build a request handler bound to the provided Database and frontend directory."""

    class CryptoShieldHandler(BaseHTTPRequestHandler):
        server_version = f"CryptoShieldAI/{__scanner_version__}"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep server output clean during tests and demos
            return

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_redirect(
            self,
            location: str,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()

        def _session_token_from_request(self) -> str:
            auth_hdr = self.headers.get("Authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                return auth_hdr[7:].strip()
            cookies = parse_cookies(self.headers.get("Cookie"))
            return cookies.get(SESSION_COOKIE_NAME, "")

        def _current_user(self) -> dict[str, Any] | None:
            token = self._session_token_from_request()
            return db.get_user_by_session_token(token) if token else None

        def _issue_session_cookie(self, user_id: str, ttl_days: int = SESSION_TTL_DAYS) -> str:
            raw_token = generate_token(32)
            db.create_session(user_id, raw_token, ttl_days=ttl_days)
            return build_cookie_header(
                SESSION_COOKIE_NAME,
                raw_token,
                max_age=ttl_days * 86400,
                http_only=True,
                same_site="Lax",
            )

        def _send_oauth_result(
            self,
            *,
            is_popup: bool,
            ok: bool,
            redirect_url: str,
            error_msg: str = "",
            user: dict[str, Any] | None = None,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            if not is_popup:
                self._send_redirect(redirect_url, extra_headers=extra_headers)
                return

            payload_json = json.dumps(
                {
                    "type": "cryptoshield_google_auth",
                    "ok": ok,
                    "error": error_msg,
                    "user": user,
                }
            )
            html_doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Google Sign-In</title></head>
<body style="background:#071022;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
  <p>Completing authentication...</p>
  <script>
    (function() {{
      var data = {payload_json};
      if (window.opener && !window.opener.closed) {{
        window.opener.postMessage(data, window.location.origin);
        window.close();
      }} else {{
        window.location.replace({json.dumps(redirect_url)});
      }}
    }})();
  </script>
</body></html>"""
            raw = html_doc.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, status: int, content_type: str, data: bytes, download_name: str | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if download_name:
                self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "scanner_version": __scanner_version__,
                        "ruleset_version": __ruleset_version__,
                        "mode": "local_read_only",
                    },
                )
                return

            if path == "/api/auth/config":
                cfg = get_google_oauth_config(self.headers.get("Host"))
                cfg["local_reset_mode"] = not is_smtp_configured()
                if not cfg["google_enabled"]:
                    cfg["demo_accounts"] = [
                        {
                            "id": k,
                            "email": v["email"],
                            "display_name": v["display_name"],
                        }
                        for k, v in DEMO_GOOGLE_ACCOUNTS.items()
                    ]
                self._send_json(HTTPStatus.OK, cfg)
                return

            if path == "/api/auth/me":
                user = self._current_user()
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": user is not None, "user": user},
                )
                return

            if path == "/api/auth/google/login":
                cfg = get_google_oauth_config(self.headers.get("Host"))
                qs = parse_qs(parsed.query)
                is_popup = qs.get("popup", ["0"])[0] == "1"
                if not cfg["google_enabled"]:
                    msg = "Google OAuth is not configured on this server (optional)."
                    self._send_oauth_result(
                        is_popup=is_popup,
                        ok=False,
                        redirect_url=f"/login?{urlencode({'auth_error': msg})}",
                        error_msg=msg,
                    )
                    return
                state = generate_token(24)
                auth_url = build_google_authorization_url(
                    client_id=cfg["google_client_id"],
                    redirect_uri=cfg["redirect_uri"],
                    state=state,
                )
                state_cookie = build_cookie_header(
                    OAUTH_STATE_COOKIE_NAME,
                    state,
                    max_age=600,
                    http_only=True,
                    same_site="Lax",
                )
                popup_cookie = build_cookie_header(
                    OAUTH_POPUP_COOKIE_NAME,
                    "1" if is_popup else "0",
                    max_age=600,
                    http_only=True,
                    same_site="Lax",
                )
                self._send_redirect(
                    auth_url,
                    extra_headers=[("Set-Cookie", state_cookie), ("Set-Cookie", popup_cookie)],
                )
                return

            if path == "/api/auth/google/callback":
                cfg = get_google_oauth_config(self.headers.get("Host"))
                qs = parse_qs(parsed.query)
                cookies = parse_cookies(self.headers.get("Cookie"))
                is_popup = cookies.get(OAUTH_POPUP_COOKIE_NAME) == "1"
                clear_state = build_cookie_header(OAUTH_STATE_COOKIE_NAME, "", max_age=0)
                clear_popup = build_cookie_header(OAUTH_POPUP_COOKIE_NAME, "", max_age=0)
                clear_headers = [("Set-Cookie", clear_state), ("Set-Cookie", clear_popup)]

                if "error" in qs:
                    err = qs["error"][0]
                    msg = f"Google sign-in cancelled or failed: {err}"
                    self._send_oauth_result(
                        is_popup=is_popup,
                        ok=False,
                        redirect_url=f"/login?{urlencode({'auth_error': msg})}",
                        error_msg=msg,
                        extra_headers=clear_headers,
                    )
                    return

                code = qs.get("code", [""])[0]
                state = qs.get("state", [""])[0]
                expected_state = cookies.get(OAUTH_STATE_COOKIE_NAME, "")
                if not cfg["google_enabled"] or not code or not state or state != expected_state:
                    msg = "Invalid or expired Google OAuth state. Please try again."
                    self._send_oauth_result(
                        is_popup=is_popup,
                        ok=False,
                        redirect_url=f"/login?{urlencode({'auth_error': msg})}",
                        error_msg=msg,
                        extra_headers=clear_headers,
                    )
                    return

                import os

                client_secret = (
                    os.environ.get("CRYPTOSHIELD_GOOGLE_CLIENT_SECRET")
                    or os.environ.get("GOOGLE_CLIENT_SECRET")
                    or ""
                ).strip()
                try:
                    profile = exchange_google_code_for_profile(
                        code=code,
                        client_id=cfg["google_client_id"],
                        client_secret=client_secret,
                        redirect_uri=cfg["redirect_uri"],
                    )
                except Exception as exc:
                    self._send_oauth_result(
                        is_popup=is_popup,
                        ok=False,
                        redirect_url=f"/login?{urlencode({'auth_error': str(exc)})}",
                        error_msg=str(exc),
                        extra_headers=clear_headers,
                    )
                    return

                user = db.upsert_google_user(
                    email=profile["email"],
                    google_sub=profile["google_sub"],
                    display_name=profile["display_name"],
                    avatar_url=profile["avatar_url"],
                )
                session_cookie = self._issue_session_cookie(user["user_id"])
                self._send_oauth_result(
                    is_popup=is_popup,
                    ok=True,
                    redirect_url="/dashboard?auth=google_success",
                    user=public_user_dict(user),
                    extra_headers=[*clear_headers, ("Set-Cookie", session_cookie)],
                )
                return

            if path == "/api/feedback":
                self._send_json(HTTPStatus.OK, {"feedback": db.list_feedback(limit=50)})
                return

            if path == "/api/samples":
                samples = []
                if SAMPLES_DIR.exists():
                    for p in sorted(SAMPLES_DIR.iterdir()):
                        if p.is_dir():
                            samples.append({"name": p.name, "path": str(p)})
                self._send_json(HTTPStatus.OK, {"samples": samples})
                return

            if path == "/api/scans":
                self._send_json(HTTPStatus.OK, {"scans": db.list_scans()})
                return

            if path == "/api/evaluation":
                if EVAL_RESULTS_PATH.exists():
                    data = json.loads(EVAL_RESULTS_PATH.read_text(encoding="utf-8"))
                    self._send_json(HTTPStatus.OK, data)
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Evaluation report not generated yet."})
                return

            m_cbom = re.match(r"^/api/scans/([A-Za-z0-9_\-]+)/cbom$", path)
            if m_cbom:
                scan_dict = db.get_scan_dict(m_cbom.group(1))
                if not scan_dict or not scan_dict.get("cbom"):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "CBOM not found for scan."})
                    return
                cbom_bytes = json.dumps(scan_dict["cbom"], indent=2).encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    "application/vnd.cyclonedx+json; charset=utf-8",
                    cbom_bytes,
                    download_name=f"{m_cbom.group(1)}_cbom.json",
                )
                return

            m_rep = re.match(r"^/api/scans/([A-Za-z0-9_\-]+)/report/(html|pdf|json)$", path)
            if m_rep:
                scan_id, fmt = m_rep.group(1), m_rep.group(2)
                scan_dict = db.get_scan_dict(scan_id)
                if not scan_dict:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Scan not found."})
                    return
                if fmt == "json":
                    self._send_bytes(
                        HTTPStatus.OK,
                        "application/json; charset=utf-8",
                        json.dumps(scan_dict, indent=2).encode("utf-8"),
                        download_name=f"{scan_id}_report.json",
                    )
                elif fmt == "html":
                    html_str = render_html_report(scan_dict)
                    self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html_str.encode("utf-8"))
                elif fmt == "pdf":
                    pdf_bytes = render_pdf_report(scan_dict)
                    self._send_bytes(
                        HTTPStatus.OK,
                        "application/pdf",
                        pdf_bytes,
                        download_name=f"{scan_id}_report.pdf",
                    )
                return

            m_scan = re.match(r"^/api/scans/([A-Za-z0-9_\-]+)$", path)
            if m_scan:
                scan_dict = db.get_scan_dict(m_scan.group(1))
                if not scan_dict:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Scan not found."})
                    return
                self._send_json(HTTPStatus.OK, scan_dict)
                return

            # Static frontend files & SPA client-side routes
            if path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
                return

            rel = "index.html" if path == "/" else path.lstrip("/")
            frontend_root = frontend_dir.resolve()
            candidate = (frontend_dir / rel).resolve()
            is_asset_request = path.startswith("/src/") or "." in Path(path).name
            if not candidate.is_relative_to(frontend_root) or not candidate.is_file():
                if is_asset_request:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Resource not found."})
                    return
                candidate = (frontend_root / "index.html").resolve()

            try:
                if not candidate.is_relative_to(frontend_root) or not candidate.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Resource not found."})
                    return
                data = candidate.read_bytes()
            except PermissionError:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Permission denied reading static asset."})
                return

            suffix = candidate.suffix.lower()
            if suffix in {".js", ".mjs"}:
                ctype = "application/javascript; charset=utf-8"
            elif suffix == ".css":
                ctype = "text/css; charset=utf-8"
            elif suffix == ".html":
                ctype = "text/html; charset=utf-8"
            else:
                ctype, _ = mimetypes.guess_type(str(candidate))
                ctype = ctype or "application/octet-stream"

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except json.JSONDecodeError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body."})
                return

            if path == "/api/auth/signup/start":
                try:
                    email = validate_email(body.get("email", ""))
                    password = validate_password(body.get("password", ""))
                    display_name = validate_display_name(body.get("name", ""), email)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if db.get_user_by_email(email) is not None:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": "An account with that email already exists."},
                    )
                    return

                otp_code = generate_numeric_otp(6)
                db.create_pending_signup_otp(
                    email=email,
                    display_name=display_name,
                    password_hash=hash_password(password),
                    raw_otp=otp_code,
                )
                if is_smtp_configured():
                    try:
                        send_signup_otp_email(email, otp_code)
                    except Exception:
                        self._send_json(
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"error": "Failed to send verification email."},
                        )
                        return
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "delivery": "email",
                            "email": email,
                            "expires_in_minutes": OTP_TTL_MINUTES,
                            "message": f"Verification OTP sent to {email}.",
                        },
                    )
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "delivery": "simulated",
                        "email": email,
                        "simulated_otp": otp_code,
                        "expires_in_minutes": OTP_TTL_MINUTES,
                        "message": (
                            f"Simulated Email Verification (local-first mode): enter the 6-digit OTP below "
                            f"within {OTP_TTL_MINUTES} minutes."
                        ),
                    },
                )
                return

            if path == "/api/auth/signup/verify":
                try:
                    email = validate_email(body.get("email", ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                otp_code = str(body.get("otp", "")).strip()
                if not otp_code:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Verification OTP is required."})
                    return

                user = db.consume_pending_signup_otp(email, otp_code)
                if user is None:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Invalid or expired verification OTP."},
                    )
                    return

                cookie = self._issue_session_cookie(user["user_id"])
                self._send_json(
                    HTTPStatus.CREATED,
                    {"user": public_user_dict(user)},
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if path == "/api/auth/signup":
                try:
                    email = validate_email(body.get("email", ""))
                    password = validate_password(body.get("password", ""))
                    display_name = validate_display_name(body.get("name", ""), email)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if db.get_user_by_email(email) is not None:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": "An account with that email already exists."},
                    )
                    return

                user = db.create_local_user(
                    email=email,
                    display_name=display_name,
                    password_hash=hash_password(password),
                )
                cookie = self._issue_session_cookie(user["user_id"])
                self._send_json(
                    HTTPStatus.CREATED,
                    {"user": public_user_dict(user)},
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if path == "/api/auth/login":
                try:
                    email = validate_email(body.get("email", ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                password = str(body.get("password", ""))
                user = db.get_user_by_email(email)
                if user is None:
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": "Invalid email or password."},
                    )
                    return
                if not user.get("password_hash"):
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {
                            "error": (
                                "This account uses Google Sign-In. Continue with Google "
                                "or use Forgot Password to set a local password."
                            )
                        },
                    )
                    return
                if not verify_password(password, user["password_hash"]):
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": "Invalid email or password."},
                    )
                    return

                db.update_last_login(user["user_id"])
                refreshed = db.get_user_by_id(user["user_id"]) or user
                remember_me = bool(body.get("remember_me", True))
                ttl = SESSION_REMEMBER_DAYS if remember_me else SESSION_SHORT_DAYS
                cookie = self._issue_session_cookie(user["user_id"], ttl_days=ttl)
                self._send_json(
                    HTTPStatus.OK,
                    {"user": public_user_dict(refreshed)},
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if path == "/api/auth/profile":
                current_user = self._current_user()
                if current_user is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required."})
                    return
                try:
                    display_name = validate_display_name(body.get("name", ""), current_user["email"])
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                updated = db.update_user_display_name(current_user["user_id"], display_name)
                self._send_json(HTTPStatus.OK, {"user": updated})
                return

            if path == "/api/auth/change-password":
                current_user = self._current_user()
                if current_user is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required."})
                    return
                db_user = db.get_user_by_id(current_user["user_id"])
                if db_user is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "User not found."})
                    return

                current_pw = str(body.get("current_password", ""))
                if db_user.get("password_hash") and not verify_password(current_pw, db_user["password_hash"]):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Current password is incorrect."})
                    return

                try:
                    new_pw = validate_password(body.get("new_password", ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                db.update_user_password(current_user["user_id"], hash_password(new_pw))
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "Password updated successfully."})
                return

            if path == "/api/contact":
                try:
                    email = validate_email(body.get("email", ""))
                    name = validate_display_name(body.get("name", ""), email)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                subject = " ".join(str(body.get("subject", "")).split()).strip()
                message = str(body.get("message", "")).strip()
                if not subject or len(subject) > 140:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Subject is required (1 to 140 characters)."})
                    return
                if not message or len(message) > 2000:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Message is required (1 to 2000 characters)."})
                    return
                saved = db.create_contact_message(
                    name=name,
                    email=email,
                    subject=subject,
                    message=message,
                )
                self._send_json(HTTPStatus.CREATED, {"contact": saved})
                return

            if path == "/api/auth/logout":
                token = self._session_token_from_request()
                if token:
                    db.delete_session(token)
                clear_cookie = build_cookie_header(SESSION_COOKIE_NAME, "", max_age=0)
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True},
                    extra_headers=[("Set-Cookie", clear_cookie)],
                )
                return

            if path == "/api/auth/forgot-password":
                try:
                    email = validate_email(body.get("email", ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                user = db.get_user_by_email(email)
                if user is None:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "delivery": "none",
                            "message": "If an account exists for that email, reset instructions have been issued.",
                        },
                    )
                    return

                raw_reset = generate_token(12)
                db.create_password_reset(user["user_id"], raw_reset)
                if is_smtp_configured():
                    try:
                        send_password_reset_email(email, raw_reset)
                    except Exception:
                        self._send_json(
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"error": "Failed to send password reset email."},
                        )
                        return
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "delivery": "email",
                            "expires_in_minutes": RESET_TTL_MINUTES,
                            "message": f"Reset code sent to {email}. It expires in {RESET_TTL_MINUTES} minutes.",
                        },
                    )
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "delivery": "local_preview",
                        "local_reset_token": raw_reset,
                        "expires_in_minutes": RESET_TTL_MINUTES,
                        "message": (
                            "Local-first mode (no SMTP server configured): use the reset code below "
                            f"within {RESET_TTL_MINUTES} minutes."
                        ),
                    },
                )
                return

            if path == "/api/auth/reset-password":
                try:
                    email = validate_email(body.get("email", ""))
                    new_password = validate_password(body.get("new_password", ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                reset_token = str(body.get("token", "")).strip()
                if not reset_token:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Password reset code is required."},
                    )
                    return

                ok = db.consume_password_reset(email, reset_token, hash_password(new_password))
                if not ok:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Invalid, expired, or already used reset code."},
                    )
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "Password updated successfully. You can now sign in."},
                )
                return

            if path == "/api/auth/google/demo":
                cfg = get_google_oauth_config(self.headers.get("Host"))
                if cfg["google_enabled"]:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"error": "Demo mode is disabled when live Google OAuth is active."},
                    )
                    return
                account_id = str(body.get("account_id", "demo_alex")).strip()
                profile = DEMO_GOOGLE_ACCOUNTS.get(account_id)
                if profile is None:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Selected demo Google account was not found."},
                    )
                    return

                user = db.upsert_google_user(
                    email=profile["email"],
                    google_sub=profile["google_sub"],
                    display_name=profile["display_name"],
                    avatar_url=profile["avatar_url"],
                )
                cookie = self._issue_session_cookie(user["user_id"])
                self._send_json(
                    HTTPStatus.OK,
                    {"user": public_user_dict(user)},
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if path == "/api/auth/google":
                cfg = get_google_oauth_config(self.headers.get("Host"))
                if not cfg["google_client_id"]:
                    self._send_json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {
                            "error": (
                                "Google authentication is not configured. Set GOOGLE_CLIENT_ID "
                                "and GOOGLE_CLIENT_SECRET to enable it."
                            )
                        },
                    )
                    return
                id_token = str(body.get("id_token", "")).strip()
                try:
                    profile = verify_google_id_token(id_token, cfg["google_client_id"])
                except ValueError as exc:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
                    return

                user = db.upsert_google_user(
                    email=profile["email"],
                    google_sub=profile["google_sub"],
                    display_name=profile["display_name"],
                    avatar_url=profile["avatar_url"],
                )
                cookie = self._issue_session_cookie(user["user_id"])
                self._send_json(
                    HTTPStatus.OK,
                    {"user": public_user_dict(user)},
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if path == "/api/feedback":
                current_user = self._current_user()
                raw_name = str(body.get("name", "")).strip()
                raw_email = str(body.get("email", "")).strip()

                if current_user is not None:
                    name = raw_name or current_user["display_name"]
                    email = raw_email or current_user["email"]
                else:
                    name = raw_name or "Anonymous Reviewer"
                    email = raw_email or "anonymous@local"

                if raw_email:
                    try:
                        email = validate_email(raw_email)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return

                category = str(body.get("category", "general")).strip().lower()
                if category not in VALID_FEEDBACK_CATEGORIES:
                    category = "general"

                try:
                    rating = int(body.get("rating", 5))
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Rating must be a number from 1 to 5."})
                    return
                if rating < 1 or rating > 5:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Rating must be between 1 and 5."})
                    return

                subject = " ".join(str(body.get("subject", "")).split()).strip()
                message = str(body.get("message", "")).strip()
                if not subject or len(subject) > 140:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Subject is required (1 to 140 characters)."},
                    )
                    return
                if not message or len(message) > 2000:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Feedback message is required (1 to 2000 characters)."},
                    )
                    return

                scan_id = str(body.get("scan_id", "")).strip() or None
                fb = db.create_feedback(
                    name=name[:80],
                    email=email[:254],
                    category=category,
                    rating=rating,
                    subject=subject,
                    message=message,
                    user_id=current_user["user_id"] if current_user else None,
                    scan_id=scan_id,
                )
                self._send_json(HTTPStatus.CREATED, {"feedback": fb})
                return

            if path == "/api/scans":
                target_path = str(body.get("path", "")).strip()
                if not target_path:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'path' is required."})
                    return
                current_user = self._current_user()
                default_owner = (
                    f"{current_user['display_name']} ({current_user['email']})"
                    if current_user
                    else "Nirav / CyberEDT"
                )
                ctx = ScanContext(
                    data_sensitivity=_parse_optional_float(body.get("data_sensitivity")),
                    confidentiality_lifetime=_parse_optional_float(body.get("confidentiality_lifetime")),
                    exposure_criticality=_parse_optional_float(body.get("exposure_criticality")),
                    owner=str(body.get("owner") or default_owner),
                    notes=str(body.get("notes", "")),
                )
                try:
                    scan, cbom_doc = run_full_scan(
                        target_dir=target_path,
                        context=ctx,
                        project_name=body.get("project_name"),
                        include_ai_explanations=bool(body.get("include_ai", True)),
                        use_ollama=bool(body.get("use_ollama", False)),
                        ollama_model=str(body.get("ollama_model", "llama3.2")),
                    )
                except (FileNotFoundError, NotADirectoryError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                db.save_scan(scan, cbom_doc=cbom_doc)
                payload = scan.to_dict()
                payload["cbom"] = cbom_doc
                self._send_json(HTTPStatus.CREATED, payload)
                return

            if path == "/api/verify-remediation":
                before_p = str(body.get("before_path", "")).strip()
                after_p = str(body.get("after_path", "")).strip()
                if not before_p or not after_p:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "before_path and after_path are required."})
                    return
                try:
                    diff = compare_before_after_scans(before_p, after_p)
                except (FileNotFoundError, NotADirectoryError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, diff)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    return CryptoShieldHandler


def run_server(host: str = "127.0.0.1", port: int = 8000, db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Start the local CryptoShield AI HTTP server."""
    load_dotenv_file(REPO_ROOT / ".env")
    oauth_cfg = get_google_oauth_config(f"{host}:{port}")
    db = Database(db_path)
    handler = create_app_handler(db)
    httpd = ThreadingHTTPServer((host, port), handler)
    print(f"CyberEDT CryptoShield AI dashboard running at http://{host}:{port}")
    print("Mode: Local-first, read-only static scanning. Press Ctrl+C to stop.")
    if oauth_cfg["google_enabled"]:
        print(f"Google OAuth: Enabled (redirect URI: {oauth_cfg['redirect_uri']})")
    else:
        print(
            "Google OAuth: Demo account chooser active (set GOOGLE_CLIENT_ID & "
            "GOOGLE_CLIENT_SECRET in .env to enable live Google OAuth)."
        )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CryptoShield AI server.")
    finally:
        httpd.server_close()
