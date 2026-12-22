"""Lightweight standards-compliant local development OIDC Provider (RS256 + groups claim).

Used ONLY by docker-compose.yml / scripts/dev-stack.sh for local testing with oauth2-proxy,
because Dex's built-in staticPasswords connector does not emit OIDC `groups` claims.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import time
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import Flask, jsonify, redirect, render_template_string, request

app = Flask(__name__)

ISSUER = os.environ.get("DEV_OIDC_ISSUER", "http://localhost:5556/oidc").rstrip("/")
CLIENT_ID = os.environ.get("DEV_OIDC_CLIENT_ID", "corvus-oauth2-proxy")
CLIENT_SECRET = os.environ.get("DEV_OIDC_CLIENT_SECRET", "corvus-dev-oidc-client-secret")
ALLOWED_REDIRECT_URIS = frozenset(
    uri.strip()
    for uri in os.environ.get(
        "DEV_OIDC_ALLOWED_REDIRECT_URIS",
        "http://localhost:4180/oauth2/callback,http://127.0.0.1:4180/oauth2/callback",
    ).split(",")
    if uri.strip()
)

# Ephemeral RSA-2048 signing key for local dev ID tokens
_PRIV_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUB_NUMS = _PRIV_KEY.public_key().public_numbers()
_KID = "corvus-dev-key-1"

DEV_USERS = {
    "admin@corvus.local": {
        "sub": "08a8684b-db88-4b73-90a9-3cd1661f5466",
        "email": "admin@corvus.local",
        "preferred_username": "admin",
        "groups": ["admins", "platform"],
    },
    "dev@corvus.local": {
        "sub": "37e4a0c1-125b-4079-b4a1-289d7cc8ab01",
        "email": "dev@corvus.local",
        "preferred_username": "developer",
        "groups": ["developers"],
    },
    "auditor@corvus.local": {
        "sub": "f48a1bc2-910c-43b5-9c10-2e3f0f15a902",
        "email": "auditor@corvus.local",
        "preferred_username": "auditor",
        "groups": ["auditors"],
    },
}

_CODES: dict[str, dict] = {}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return _b64url(n.to_bytes(length, "big"))


def _sign_jwt(payload: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": _KID}
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode())}."
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode())}"
    )
    sig = _PRIV_KEY.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64url(sig)}"


LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Corvus Local OIDC Login</title>
  <style>
    body { background: #0B0F14; color: #E6EDF3; font-family: Inter, -apple-system, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
    .card { background: #131920; border: 1px solid #27313E; border-radius: 8px; padding: 24px; width: 420px; max-width: 92vw; }
    h1 { font-size: 18px; margin: 0 0 6px; }
    p { font-size: 13px; color: #9FB0C3; margin: 0 0 18px; }
    .btn { display: block; width: 100%; text-align: left; background: #1C242E; border: 1px solid #27313E; color: #E6EDF3; border-radius: 6px; padding: 10px 12px; margin-bottom: 10px; cursor: pointer; }
    .btn:hover { border-color: #1765D8; background: #162233; }
    .email { font-family: monospace; font-size: 13px; font-weight: 600; }
    .groups { font-family: monospace; font-size: 11px; color: #22D3EE; margin-top: 3px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Corvus Local OIDC Provider</h1>
    <p>Choose a development account to sign in via oauth2-proxy with OIDC <code>groups</code> claims:</p>
    {% for email, u in users.items() %}
    <form method="post" action="/oidc/auth">
      <input type="hidden" name="redirect_uri" value="{{ redirect_uri }}" />
      <input type="hidden" name="state" value="{{ state }}" />
      <input type="hidden" name="nonce" value="{{ nonce }}" />
      <input type="hidden" name="email" value="{{ email }}" />
      <button type="submit" class="btn">
        <div class="email">{{ email }}</div>
        <div class="groups">groups: {{ u.groups | join(', ') }}</div>
      </button>
    </form>
    {% endfor %}
  </div>
</body>
</html>
"""


@app.route("/oidc/.well-known/openid-configuration")
def discovery():
    return jsonify(
        {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/auth",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/keys",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "email", "profile", "groups"],
            "claims_supported": ["sub", "email", "email_verified", "preferred_username", "groups"],
        }
    )


@app.route("/oidc/keys")
def jwks():
    return jsonify(
        {
            "keys": [
                {
                    "kty": "RSA",
                    "alg": "RS256",
                    "use": "sig",
                    "kid": _KID,
                    "n": _int_to_b64url(_PUB_NUMS.n),
                    "e": _int_to_b64url(_PUB_NUMS.e),
                }
            ]
        }
    )


def _resolve_redirect_uri(raw: str) -> str | None:
    candidate = raw.strip()
    for allowed in ALLOWED_REDIRECT_URIS:
        if candidate == allowed:
            return allowed
    return None


@app.route("/oidc/auth", methods=["GET", "POST"])
def authorize():
    if request.method == "GET":
        redirect_uri = request.args.get("redirect_uri", "")
        allowed_redirect_uri = _resolve_redirect_uri(redirect_uri)
        if not allowed_redirect_uri:
            return jsonify({"error": "invalid_redirect_uri"}), 400
        return render_template_string(
            LOGIN_HTML,
            users=DEV_USERS,
            redirect_uri=allowed_redirect_uri,
            state=request.args.get("state", ""),
            nonce=request.args.get("nonce", ""),
        )

    email = request.form.get("email", "admin@corvus.local")
    redirect_uri = request.form.get("redirect_uri", "")
    allowed_redirect_uri = _resolve_redirect_uri(redirect_uri)
    if not allowed_redirect_uri:
        return jsonify({"error": "invalid_redirect_uri"}), 400
    state = request.form.get("state", "")
    nonce = request.form.get("nonce", "")
    user = DEV_USERS.get(email, DEV_USERS["admin@corvus.local"])

    code = secrets.token_urlsafe(24)
    _CODES[code] = {"user": user, "nonce": nonce, "exp": time.time() + 120}
    sep = "&" if "?" in allowed_redirect_uri else "?"
    return redirect(f"{allowed_redirect_uri}{sep}{urlencode({'code': code, 'state': state})}")


@app.route("/oidc/token", methods=["POST"])
def token():
    code = request.form.get("code", "")
    entry = _CODES.pop(code, None)
    if not entry or entry["exp"] < time.time():
        return jsonify({"error": "invalid_grant"}), 400

    now = int(time.time())
    user = entry["user"]
    claims = {
        "iss": ISSUER,
        "sub": user["sub"],
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 3600,
        "email": user["email"],
        "email_verified": True,
        "preferred_username": user["preferred_username"],
        "groups": user["groups"],
    }
    if entry.get("nonce"):
        claims["nonce"] = entry["nonce"]

    id_token = _sign_jwt(claims)
    return jsonify(
        {
            "access_token": id_token,
            "id_token": id_token,
            "token_type": "Bearer",
            "expires_in": 3600,
        }
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5556)
