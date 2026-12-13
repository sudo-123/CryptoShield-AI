"""Local-first authentication, session, password-reset, and optional Google OAuth helpers.

Security rules:
- Passwords are hashed using hashlib.scrypt with random 16-byte salts.
- Session and password-reset tokens are generated via secrets.token_urlsafe
  and only their SHA-256 digests are persisted in SQLite.
- No hardcoded secrets or fallback credentials are present in source code.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import requests

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SESSION_COOKIE_NAME = "cs_session"
OAUTH_STATE_COOKIE_NAME = "cs_oauth_state"
OAUTH_POPUP_COOKIE_NAME = "cs_oauth_popup"
SESSION_TTL_DAYS = 7
SESSION_REMEMBER_DAYS = 30
SESSION_SHORT_DAYS = 1
RESET_TTL_MINUTES = 15
OTP_TTL_MINUTES = 10

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    target = dt or utc_now()
    return target.isoformat()


def normalize_email(email: str) -> str:
    return str(email or "").strip().lower()


def validate_email(email: str) -> str:
    cleaned = normalize_email(email)
    if not cleaned or len(cleaned) > 254 or not EMAIL_RE.match(cleaned):
        raise ValueError("Please enter a valid email address.")
    return cleaned


def validate_password(password: str) -> str:
    pw = str(password or "")
    if len(pw) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if len(pw) > 128:
        raise ValueError("Password must be 128 characters or fewer.")
    return pw


def validate_display_name(name: str, fallback_email: str = "") -> str:
    cleaned = " ".join(str(name or "").split()).strip()
    if not cleaned and fallback_email:
        cleaned = fallback_email.split("@", 1)[0]
    if not cleaned:
        raise ValueError("Display name is required.")
    if len(cleaned) > 80:
        raise ValueError("Display name must be 80 characters or fewer.")
    return cleaned


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a 16-byte cryptographic random salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dig_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${dig_b64}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    """Verify a plaintext password against a stored scrypt digest."""
    if not stored_hash or not password:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[5].encode("ascii"))
    except (ValueError, TypeError):
        return False

    computed = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=len(expected),
    )
    return hmac.compare_digest(computed, expected)


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def generate_numeric_otp(digits: int = 6) -> str:
    return "".join(str(secrets.randbelow(10)) for _ in range(digits))


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def parse_cookies(cookie_header: str | None) -> dict[str, str]:
    if not cookie_header:
        return {}
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
    except Exception:
        return {}
    return {k: v.value for k, v in cookie.items()}


def build_cookie_header(
    name: str,
    value: str,
    max_age: int | None = None,
    http_only: bool = True,
    same_site: str = "Lax",
    path: str = "/",
) -> str:
    parts = [f"{name}={value}", f"Path={path}", f"SameSite={same_site}"]
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    if http_only:
        parts.append("HttpOnly")
    return "; ".join(parts)


def load_dotenv_file(env_path: str | Path | None = None) -> None:
    """Load key=value pairs from .env if present without overriding existing env vars."""
    target = Path(env_path) if env_path else Path(__file__).resolve().parent.parent / ".env"
    if not target.is_file():
        return
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, val)


def get_google_oauth_config(host_header: str | None = None) -> dict[str, Any]:
    """Read optional Google OAuth 2.0 configuration from environment variables."""
    load_dotenv_file()
    client_id = (
        os.environ.get("CRYPTOSHIELD_GOOGLE_CLIENT_ID")
        or os.environ.get("GOOGLE_CLIENT_ID")
        or ""
    ).strip()
    client_secret = (
        os.environ.get("CRYPTOSHIELD_GOOGLE_CLIENT_SECRET")
        or os.environ.get("GOOGLE_CLIENT_SECRET")
        or ""
    ).strip()
    explicit_redirect = (
        os.environ.get("CRYPTOSHIELD_GOOGLE_REDIRECT_URI")
        or os.environ.get("GOOGLE_REDIRECT_URI")
        or os.environ.get("REDIRECT_URI")
        or ""
    ).strip()

    host = (host_header or "127.0.0.1:8000").strip()
    scheme = "https" if host.startswith("https://") else "http"
    clean_host = host.removeprefix("http://").removeprefix("https://")
    redirect_uri = explicit_redirect or f"{scheme}://{clean_host}/api/auth/google/callback"

    oauth_enabled = bool(client_id and client_secret)
    id_token_enabled = bool(client_id)

    return {
        "google_enabled": oauth_enabled,
        "google_id_token_enabled": id_token_enabled,
        "google_client_id": client_id if id_token_enabled else None,
        "google_client_secret_configured": bool(client_secret),
        "redirect_uri": redirect_uri,
    }


def build_google_authorization_url(client_id: str, redirect_uri: str, state: str) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
        "access_type": "online",
    }
    return f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"


def exchange_google_code_for_profile(
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
) -> dict[str, Any]:
    """Exchange an authorization code for Google userinfo profile."""
    try:
        token_resp = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
            timeout=10,
        )
    except requests.RequestException as exc:
        raise ValueError("Network error while exchanging Google authorization code.") from exc

    if token_resp.status_code != 200:
        raise ValueError("Failed to exchange Google authorization code (invalid or expired code).")

    token_data = token_resp.json()
    access_token = token_data.get("access_token")
    if not access_token:
        raise ValueError("Google token response did not contain an access token.")

    try:
        user_resp = requests.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=10,
        )
    except requests.RequestException as exc:
        raise ValueError("Network error while fetching Google user profile.") from exc

    if user_resp.status_code != 200:
        raise ValueError("Failed to fetch Google user profile.")

    profile = user_resp.json()
    email = validate_email(profile.get("email", ""))
    if not profile.get("email_verified"):
        raise ValueError("Google account email is not verified.")

    sub = str(profile.get("sub") or "").strip()
    if not sub:
        raise ValueError("Google profile missing subject identifier.")

    return {
        "email": email,
        "google_sub": sub,
        "display_name": validate_display_name(profile.get("name", ""), email),
        "avatar_url": str(profile.get("picture") or "").strip(),
    }


def verify_google_id_token(id_token: str, expected_client_id: str) -> dict[str, Any]:
    """Verify a Google Identity Services ID token via Google's tokeninfo endpoint."""
    if not id_token or not expected_client_id:
        raise ValueError("Google ID token and client ID are required.")

    try:
        resp = requests.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"id_token": id_token},
            timeout=10,
        )
    except requests.RequestException as exc:
        raise ValueError("Network error while verifying Google ID token.") from exc
    if resp.status_code != 200:
        raise ValueError("Invalid or expired Google ID token.")

    claims = resp.json()
    if claims.get("aud") != expected_client_id:
        raise ValueError("Google ID token audience mismatch.")
    if str(claims.get("email_verified")).lower() != "true":
        raise ValueError("Google account email is not verified.")

    email = validate_email(claims.get("email", ""))
    sub = str(claims.get("sub") or "").strip()
    if not sub:
        raise ValueError("Google ID token missing subject identifier.")

    return {
        "email": email,
        "google_sub": sub,
        "display_name": validate_display_name(claims.get("name", ""), email),
        "avatar_url": str(claims.get("picture") or "").strip(),
    }


def is_smtp_configured() -> bool:
    return bool(os.environ.get("SMTP_HOST", "").strip())


def send_password_reset_email(to_email: str, reset_token: str) -> bool:
    """Send password reset email via SMTP if configured; returns True if sent."""
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    if not smtp_host:
        return False

    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASSWORD", "").strip()
    sender = os.environ.get("SMTP_FROM", smtp_user or "noreply@cryptoshield.local")

    msg = EmailMessage()
    msg["Subject"] = "CryptoShield AI — Password Reset Code"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        "You requested a password reset for your CryptoShield AI account.\n\n"
        f"Reset Code: {reset_token}\n"
        f"This code expires in {RESET_TTL_MINUTES} minutes.\n\n"
        "If you did not request this, you can safely ignore this email."
    )

    with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
        if os.environ.get("SMTP_USE_TLS", "true").lower() != "false":
            server.starttls()
        if smtp_user and smtp_pass:
            server.login(smtp_user, smtp_pass)
        server.send_message(msg)
    return True


def send_signup_otp_email(to_email: str, otp_code: str) -> bool:
    """Send signup OTP verification code via SMTP if configured; returns True if sent."""
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    if not smtp_host:
        return False

    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASSWORD", "").strip()
    sender = os.environ.get("SMTP_FROM", smtp_user or "noreply@cryptoshield.local")

    msg = EmailMessage()
    msg["Subject"] = "CryptoShield AI — Email Verification Code"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        "Welcome to CryptoShield AI!\n\n"
        f"Your 6-digit verification code is: {otp_code}\n"
        f"This code expires in {OTP_TTL_MINUTES} minutes.\n"
    )

    with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
        if os.environ.get("SMTP_USE_TLS", "true").lower() != "false":
            server.starttls()
        if smtp_user and smtp_pass:
            server.login(smtp_user, smtp_pass)
        server.send_message(msg)
    return True


def public_user_dict(row: dict[str, Any] | Any) -> dict[str, Any]:
    """Strip sensitive fields before returning user data to API clients."""
    return {
        "user_id": row["user_id"],
        "email": row["email"],
        "display_name": row["display_name"],
        "auth_provider": row["auth_provider"],
        "avatar_url": row["avatar_url"] or "",
        "has_local_password": bool(row["password_hash"]) if "password_hash" in row.keys() else False,
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
    }


def session_expiry_iso(days: int = SESSION_TTL_DAYS) -> str:
    return utc_iso(utc_now() + timedelta(days=days))


def reset_expiry_iso(minutes: int = RESET_TTL_MINUTES) -> str:
    return utc_iso(utc_now() + timedelta(minutes=minutes))


def otp_expiry_iso(minutes: int = OTP_TTL_MINUTES) -> str:
    return utc_iso(utc_now() + timedelta(minutes=minutes))
