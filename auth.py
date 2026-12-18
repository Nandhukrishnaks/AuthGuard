"""
JWT-based authentication, replacing Flask's server-side session cookie.

The token is still delivered via an httponly, secure, samesite cookie (so
XSS can't read it, same as before) — the change is that it's now a signed
JWT the app itself issues and verifies, rather than opaque Flask session
state, per the NexusGuard Phase 1 spec.
"""

import os
import datetime
from functools import wraps

import jwt
from flask import request, redirect, g

COOKIE_NAME = "authguard_token"
TOKEN_TTL_HOURS = 12
ALGORITHM = "HS256"


def _secret_key():
    from flask import current_app
    return current_app.secret_key


def issue_token(username):
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + datetime.timedelta(hours=TOKEN_TTL_HOURS),
    }
    return jwt.encode(payload, _secret_key(), algorithm=ALGORITHM)


def decode_token(token):
    try:
        payload = jwt.decode(token, _secret_key(), algorithms=[ALGORITHM])
        return payload.get("sub")
    except jwt.PyJWTError:
        return None


def set_auth_cookie(response, username):
    token = issue_token(username)
    response.set_cookie(
        COOKIE_NAME,
        token,
        httponly=True,
        samesite="Lax",
        secure=os.environ.get("FLASK_ENV") == "production",
        max_age=TOKEN_TTL_HOURS * 3600,
    )
    return response


def clear_auth_cookie(response):
    response.delete_cookie(COOKIE_NAME)
    return response


def current_user():
    """Return the authenticated username for this request, or None."""
    if hasattr(g, "_authguard_user"):
        return g._authguard_user
    token = request.cookies.get(COOKIE_NAME)
    username = decode_token(token) if token else None
    g._authguard_user = username
    return username


def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect("/login")
        return view_func(*args, **kwargs)
    return wrapped
