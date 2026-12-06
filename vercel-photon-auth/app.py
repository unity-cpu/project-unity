"""
Photon Custom Authentication endpoint for Unity Tag.

Photon calls this with the client's AuthValues / AuthPostData.
We:
  1) verify the shared PHOTON_SECRET
  2) force Android-only (optional)
  3) validate the PlayFab Photon token with PlayFab
  4) optionally validate Oculus nonce + device integrity attestation
  5) optionally reject banned HWIDs from PlayFab Title Data
  6) log outcomes to Discord (optional)

Deploy as a Flask app on Vercel / Railway / etc.
Env vars: see CONFIG section below.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import time
from contextlib import closing
from typing import Any, Optional, Tuple

import requests
from flask import Flask, jsonify, request

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("photon-auth")


def env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


# ---------------------------------------------------------------------------
# Config (Vercel / host env vars)
# ---------------------------------------------------------------------------
ACCESS_TOKEN = os.environ.get("ACCESS_TOKEN", "")          # Meta / Oculus app access token
PHOTON_SECRET = os.environ.get("PHOTON_SECRET", "")        # must match client PHOTON_SECRET
PLAYFAB_TITLE_ID = os.environ.get("PLAYFAB_TITLE_ID", "")  # e.g. 1C138B
PLAYFAB_SECRET_KEY = os.environ.get("PLAYFAB_SECRET_KEY", "")  # server secret (for bans)
# Must match Vercel TOKEN_SECRET (session tokens from /api/auth)
TOKEN_SECRET = os.environ.get("TOKEN_SECRET") or os.environ.get("VERCEL_CLIENT_KEY") or ""

REQUIRE_ATTESTATION = env_bool("REQUIRE_ATTESTATION", False)
REQUIRE_ANDROID = env_bool("REQUIRE_ANDROID", True)       # default ON — block PC
REQUIRE_SECRET = env_bool("REQUIRE_SECRET", True)
# Client must send sessionToken from Vercel /api/auth (or POST /photon/token)
REQUIRE_SESSION_TOKEN = env_bool("REQUIRE_SESSION_TOKEN", True)

VALID_PACKAGE = os.environ.get("VALID_PACKAGE", "com.UnityTag")
# Accept one or more package cert digests (comma-separated)
CERT_DIGESTS = {
    c.strip().lower()
    for c in os.environ.get(
        "CERT",
        "e67c46c294704e5d3717af08507418a2a9122f57d527ccc351ea863c58ab1e12",
    ).split(",")
    if c.strip()
}

# Discord webhooks (optional)
# Dedicated Photon webhook preferred; falls back to shared logs/alerts
WEBHOOK_PHOTON = os.environ.get("WEBHOOK_PHOTON", "")
WEBHOOK_LOGS = os.environ.get("WEBHOOK_LOGS", "") or WEBHOOK_PHOTON
WEBHOOK_ALERTS = os.environ.get("WEBHOOK_ALERTS", "") or WEBHOOK_PHOTON or WEBHOOK_LOGS

# Optional shared cache (Upstash Redis / Vercel KV). Falls back to /tmp SQLite.
REDIS_URL = os.environ.get("UPSTASH_REDIS_REST_URL") or os.environ.get("KV_REST_API_URL")
REDIS_TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN") or os.environ.get("KV_REST_API_TOKEN")

META_FIELDS = {
    "oculus_id",
    "nonce",
    "attestation",
    "hardwareid",
    "hardware_id",
    "hwid",
    "sessiontoken",
    "session_token",
    "authtoken",
}
CACHE_SECONDS = env_int("ATTESTATION_CACHE_SECONDS", 900)
PLAYFAB_TIMEOUT = env_int("PLAYFAB_TIMEOUT", 10)
META_TIMEOUT = env_int("META_TIMEOUT", 10)

# Simple in-memory rate limit (per-instance; use Redis for multi-instance)
RATE_LIMIT_WINDOW = env_int("RATE_LIMIT_WINDOW", 60)      # seconds
RATE_LIMIT_MAX = env_int("RATE_LIMIT_MAX", 30)            # requests per window per IP
_rate: dict[str, list[float]] = {}

DB_PATH = os.path.join("/tmp", "verified.db")

# PlayFab IDs look like 16 hex chars (sometimes longer with custom)
PLAYFAB_ID_RE = re.compile(r"^[A-F0-9]{10,32}$", re.I)

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Photon response helpers
# ---------------------------------------------------------------------------
def photon_ok(data: dict, detail: Optional[dict] = None) -> Any:
    """Pass through PlayFab's success payload (ResultCode 1)."""
    discord_event(
        "Photon Auth OK",
        "Player authenticated",
        detail or {},
        color=0x00FF00,
        alert=False,
    )
    return jsonify(data)


def photon_fail(message: str, *, alert: bool = False, detail: Optional[dict] = None) -> Any:
    discord_event(
        "Photon Auth Rejected" if alert else "Photon Auth Fail",
        message,
        detail or {},
        color=0xFF0000 if alert else 0xFFA500,
        alert=alert,
    )
    # Generic message to client — don't leak internal reasons to cheaters
    public = message if env_bool("VERBOSE_CLIENT_ERRORS", False) else "Authentication failed"
    return jsonify({"ResultCode": 2, "Message": public})


# ---------------------------------------------------------------------------
# Discord — every auth attempt is logged
# ---------------------------------------------------------------------------
def _code(v: Any) -> str:
    s = str(v if v is not None else "").replace("`", "'")[:1000]
    return f"`{s}`" if s else "`N/A`"


def _discord(url: str, title: str, color: int, fields: list, description: str = "") -> None:
    if not url:
        return
    try:
        embed: dict = {
            "title": title,
            "color": color,
            "fields": fields[:25],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "footer": {"text": "Unity Tag Photon Auth"},
        }
        if description:
            embed["description"] = description[:2000]
        requests.post(
            url,
            json={"embeds": [embed], "username": "Photon Auth"},
            timeout=5,
        )
    except Exception as e:
        log.warning("Discord send failed: %s", e)


def discord_event(
    title: str,
    message: str,
    detail: dict,
    *,
    color: int = 0x00FF00,
    alert: bool = False,
) -> None:
    """Send a structured embed for every auth outcome."""
    # Preferred order for readability
    preferred = [
        "PlayFabId",
        "HardwareId",
        "OculusId",
        "OrgScopedId",
        "Platform",
        "OS",
        "IP",
        "Method",
        "Reason",
        "HasNonce",
        "HasAttestation",
        "HasSecret",
        "UserAgent",
    ]
    fields = [{"name": "Result", "value": _code(message), "inline": False}]
    seen = set()
    for k in preferred:
        if k in detail and detail[k] not in (None, ""):
            fields.append(
                {
                    "name": k,
                    "value": _code(detail[k]),
                    "inline": k in ("Platform", "OS", "Method", "IP", "HasNonce", "HasAttestation", "HasSecret"),
                }
            )
            seen.add(k)
    for k, v in detail.items():
        if k in seen or v in (None, ""):
            continue
        # never log raw secrets / tokens / attestation blobs in full
        lk = str(k).lower()
        if lk in ("secret", "token", "attestation", "ticket", "nonce"):
            fields.append({"name": str(k)[:64], "value": _code("[present]" if v else "[missing]"), "inline": True})
        else:
            fields.append(
                {
                    "name": str(k)[:64],
                    "value": _code(v),
                    "inline": len(str(v)) < 48,
                }
            )

    url = WEBHOOK_ALERTS if alert else WEBHOOK_LOGS
    if not url:
        url = WEBHOOK_PHOTON or WEBHOOK_LOGS or WEBHOOK_ALERTS
    _discord(url, title, color, fields)


def discord_log(title: str, message: str, detail: dict, color: int = 0x00FF00) -> None:
    discord_event(title, message, detail, color=color, alert=False)


def discord_alert(title: str, message: str, detail: dict) -> None:
    discord_event(title, message, detail, color=0xFF0000, alert=True)


# ---------------------------------------------------------------------------
# Session tokens (compatible with Vercel lib/token.ts)
# Format: base64url(json({sub,hwid,iat,exp})).base64url(hmac_sha256)
# ---------------------------------------------------------------------------
def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def verify_session_token(token: str) -> Optional[dict]:
    """Verify HMAC session token. Returns claims dict or None."""
    if not TOKEN_SECRET or not token or "." not in token:
        return None
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected = hmac.new(
            TOKEN_SECRET.encode("utf-8"),
            payload_b64.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        expected_b64 = _b64url_encode(expected)
        if not hmac.compare_digest(sig_b64, expected_b64):
            return None
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if not isinstance(claims, dict) or "exp" not in claims:
            return None
        if int(time.time()) > int(claims["exp"]):
            return None
        return claims
    except Exception:
        return None


def issue_session_token(sub: str, hwid: str = "", ttl: int = 3600) -> Tuple[str, int]:
    """Issue a session token (same shape as Vercel). Returns (token, expiresAt)."""
    if not TOKEN_SECRET:
        raise RuntimeError("TOKEN_SECRET not configured")
    now = int(time.time())
    exp = now + max(60, ttl)
    claims = {
        "sub": str(sub or "")[:120],
        "hwid": str(hwid or "")[:120],
        "iat": now,
        "exp": exp,
    }
    payload_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(
        TOKEN_SECRET.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}", exp


# ---------------------------------------------------------------------------
# Rate limit (best-effort, per instance)
# ---------------------------------------------------------------------------
def rate_limited(ip: str) -> bool:
    if RATE_LIMIT_MAX <= 0:
        return False
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    hits = [t for t in _rate.get(ip, []) if t > window_start]
    hits.append(now)
    _rate[ip] = hits
    # opportunistic prune
    if len(_rate) > 5000:
        for k in list(_rate.keys())[:1000]:
            _rate.pop(k, None)
    return len(hits) > RATE_LIMIT_MAX


def client_ip() -> str:
    # Vercel / proxies
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ---------------------------------------------------------------------------
# Cache (attestation results)
# ---------------------------------------------------------------------------
def cache_init() -> None:
    if REDIS_URL and REDIS_TOKEN:
        return
    try:
        with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS verified (key TEXT PRIMARY KEY, expires REAL)"
            )
            db.commit()
    except Exception as e:
        log.warning("Cache init failed: %s", e)


def cache_key(oculus_id: str, nonce: str, attestation: str) -> str:
    raw = f"{oculus_id}|{nonce}|{attestation}".encode()
    return hashlib.sha256(raw).hexdigest()


def cache_has(key: str) -> bool:
    if REDIS_URL and REDIS_TOKEN:
        try:
            r = requests.get(
                f"{REDIS_URL}/get/verified:{key}",
                headers={"Authorization": f"Bearer {REDIS_TOKEN}"},
                timeout=5,
            )
            return r.json().get("result") is not None
        except Exception:
            return False
    try:
        with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
            row = db.execute(
                "SELECT expires FROM verified WHERE key = ?", (key,)
            ).fetchone()
    except Exception:
        return False
    return bool(row and row[0] > time.time())


def cache_add(key: str) -> None:
    if REDIS_URL and REDIS_TOKEN:
        try:
            # Upstash REST: SET key value EX seconds
            requests.post(
                f"{REDIS_URL}/set/verified:{key}/1?EX={CACHE_SECONDS}",
                headers={"Authorization": f"Bearer {REDIS_TOKEN}"},
                timeout=5,
            )
        except Exception as e:
            log.warning("Cache write failed: %s", e)
        return
    try:
        with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
            now = time.time()
            db.execute(
                "CREATE TABLE IF NOT EXISTS verified (key TEXT PRIMARY KEY, expires REAL)"
            )
            db.execute("DELETE FROM verified WHERE expires < ?", (now,))
            db.execute(
                "INSERT OR REPLACE INTO verified (key, expires) VALUES (?, ?)",
                (key, now + CACHE_SECONDS),
            )
            db.commit()
    except Exception as e:
        log.warning("Cache write failed: %s", e)


cache_init()


# ---------------------------------------------------------------------------
# PlayFab
# ---------------------------------------------------------------------------
def forward_body() -> Any:
    """Strip Meta-only fields before forwarding to PlayFab Photon authenticate."""
    raw = request.get_json(silent=True, force=True)
    if isinstance(raw, dict):
        clean = {
            k: v
            for k, v in raw.items()
            if str(k).lower() not in META_FIELDS and str(k).lower() != "secret"
        }
        return json.dumps(clean)
    return request.get_data()


def validate_playfab(username: str, token: str) -> Tuple[Optional[dict], str]:
    if not PLAYFAB_TITLE_ID:
        return None, "Server misconfigured (PLAYFAB_TITLE_ID)"

    url = f"https://{PLAYFAB_TITLE_ID}.playfabapi.com/photon/authenticate"
    params = request.args.to_dict()
    for drop in ("secret", "platform", "os", "oculus_id", "nonce", "attestation", "hardwareId", "hwid"):
        params.pop(drop, None)
    params.setdefault("username", username)
    params.setdefault("token", token)

    try:
        if request.method == "POST":
            r = requests.post(
                url,
                params=params,
                data=forward_body(),
                headers={"Content-Type": request.content_type or "application/json"},
                timeout=PLAYFAB_TIMEOUT,
            )
        else:
            r = requests.get(url, params=params, timeout=PLAYFAB_TIMEOUT)
        data = r.json()
    except Exception as e:
        log.warning("PlayFab request failed: %s", e)
        return None, "PlayFab unreachable from server"

    code = None
    if isinstance(data, dict):
        code = data.get("ResultCode", data.get("resultCode"))

    if code != 1:
        log.warning("PlayFab rejected (HTTP %s): %s", r.status_code, data)
        return None, "PlayFab rejected the token"

    return data, ""


def hwid_banned(hwid: str) -> bool:
    """Check PlayFab Title Data key BannedHwids. Fail-open on errors."""
    if not hwid or not PLAYFAB_TITLE_ID or not PLAYFAB_SECRET_KEY:
        return False
    try:
        r = requests.post(
            f"https://{PLAYFAB_TITLE_ID}.playfabapi.com/Server/GetTitleData",
            headers={"Content-Type": "application/json", "X-SecretKey": PLAYFAB_SECRET_KEY},
            json={"Keys": ["BannedHwids"]},
            timeout=PLAYFAB_TIMEOUT,
        )
        if not r.ok:
            return False
        raw = (r.json().get("data") or {}).get("Data", {}).get("BannedHwids") or ""
        return any(
            line.strip()
            and not line.strip().startswith("#")
            and line.strip().lower() == hwid.lower()
            for line in re.split(r"[\n\r,;]+", raw)
        )
    except Exception as e:
        log.warning("HWID ban check failed: %s", e)
        return False


# ---------------------------------------------------------------------------
# Meta / Oculus
# ---------------------------------------------------------------------------
def validate_nonce(user_id: str, nonce: str) -> Optional[str]:
    if not ACCESS_TOKEN:
        return None
    try:
        r = requests.post(
            "https://graph.oculus.com/user_nonce_validate",
            data={"access_token": ACCESS_TOKEN, "nonce": nonce, "user_id": user_id},
            timeout=META_TIMEOUT,
        )
        r.raise_for_status()
        if not r.json().get("is_valid"):
            return None

        r = requests.get(
            f"https://graph.oculus.com/{user_id}",
            params={"access_token": ACCESS_TOKEN, "fields": "org_scoped_id"},
            timeout=META_TIMEOUT,
        )
        r.raise_for_status()
        return r.json().get("org_scoped_id")
    except Exception as e:
        log.warning("Nonce validate failed: %s", e)
        return None


def check_attestation(token: str) -> Tuple[bool, str]:
    if not ACCESS_TOKEN:
        return False, "ACCESS_TOKEN not configured"
    try:
        r = requests.get(
            "https://graph.oculus.com/platform_integrity/verify",
            params={"token": token, "access_token": ACCESS_TOKEN},
            timeout=META_TIMEOUT,
        )
        data = r.json()
    except Exception as e:
        log.warning("Attestation request failed: %s", e)
        return False, "Attestation service unreachable"

    if not data.get("data"):
        return False, "Empty attestation response"

    entry = data["data"][0]
    msg = entry.get("message")
    if msg == "invalid signature":
        return False, "Invalid attestation signature"
    if msg == "token expired":
        return False, "Attestation token expired"
    if msg != "success":
        return False, f"Invalid attestation token ({msg})"

    try:
        claims = entry.get("claims", "")
        claims_json = json.loads(
            base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4))
        )
    except Exception:
        return False, "Could not decode attestation claims"

    app_state = claims_json.get("app_state") or {}
    device_state = claims_json.get("device_state") or {}
    device_ban = claims_json.get("device_ban") or {}

    if device_ban.get("is_banned"):
        remaining = device_ban.get("remaining_ban_time", "Unknown")
        return False, f"Device banned. Remaining: {remaining}"

    cert = (app_state.get("package_cert_sha256_digest") or "").lower()
    # cert may be a string or list depending on Meta response shape
    certs = cert if isinstance(cert, list) else [cert]
    certs = [str(c).lower() for c in certs if c]
    if not certs or not any(c in CERT_DIGESTS or any(d in c for d in CERT_DIGESTS) for c in certs):
        # also allow substring match if Meta returns multi-value strings
        joined = " ".join(certs)
        if not any(d in joined for d in CERT_DIGESTS):
            return False, "Unrecognized package certificate"

    pkg = app_state.get("package_id")
    if pkg != VALID_PACKAGE:
        return False, f"Unknown package id ({pkg})"

    if device_state.get("device_integrity_state") != "Advanced":
        return False, "Device integrity not trusted"

    if app_state.get("app_integrity_state") != "StoreRecognized":
        return False, "App not from a recognized store"

    if not device_state.get("unique_id"):
        return False, "Missing device id"

    return True, ""


# ---------------------------------------------------------------------------
# Request helpers
# ---------------------------------------------------------------------------
def get_param(body: Optional[dict], name: str) -> Optional[str]:
    value = request.args.get(name)
    if value is None and isinstance(body, dict):
        # case-insensitive body lookup
        lower = {str(k).lower(): v for k, v in body.items()}
        value = lower.get(name.lower())
    if value is None:
        return None
    return str(value)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/photon/authenticate", methods=["GET", "POST"])
def photon_authenticate():
    ip = client_ip()
    detail_base = {
        "IP": ip,
        "Method": request.method,
        "UserAgent": (request.headers.get("User-Agent") or "")[:120],
    }

    if rate_limited(ip):
        return photon_fail(
            "Rate limited",
            alert=True,
            detail={**detail_base},
        )

    body = None
    if request.method == "POST":
        raw = request.get_json(silent=True, force=True)
        if isinstance(raw, dict):
            body = {str(k).lower(): v for k, v in raw.items()}

    # Snapshot what the client sent (presence only for secrets)
    detail_base["HasSecret"] = "yes" if (get_param(body, "secret") or "") else "no"
    detail_base["HasNonce"] = "yes" if (get_param(body, "nonce") or "") else "no"
    detail_base["HasAttestation"] = "yes" if (get_param(body, "attestation") or "") else "no"

    # 1) Shared secret
    if REQUIRE_SECRET and PHOTON_SECRET:
        supplied = get_param(body, "secret") or ""
        if not hmac.compare_digest(str(supplied), PHOTON_SECRET):
            return photon_fail("Forbidden", alert=True, detail={**detail_base})

    # 1b) Short-lived session token (from Vercel /api/auth or /photon/token)
    session_token = (
        get_param(body, "sessionToken")
        or get_param(body, "session_token")
        or get_param(body, "authToken")
        or ""
    )
    detail_base["HasSessionToken"] = "yes" if session_token else "no"
    if REQUIRE_SESSION_TOKEN:
        claims = verify_session_token(session_token)
        if not claims:
            return photon_fail(
                "Invalid or missing session token",
                alert=True,
                detail={**detail_base},
            )
        detail_base["TokenSub"] = claims.get("sub", "")
        detail_base["TokenHwid"] = claims.get("hwid", "")

    # 2) PlayFab credentials
    username = get_param(body, "username")
    token = get_param(body, "token")
    if not username or not token:
        return photon_fail("Missing username or token", detail={**detail_base})

    detail_base["PlayFabId"] = username

    if not PLAYFAB_ID_RE.match(username):
        return photon_fail(
            "Invalid user id format",
            alert=True,
            detail={**detail_base},
        )

    # 3) Platform lock (Android / Quest only)
    platform = get_param(body, "platform")
    os_name = get_param(body, "os")
    detail_base["Platform"] = platform
    detail_base["OS"] = os_name

    if REQUIRE_ANDROID or platform or os_name:
        if str(platform or "").lower() != "android" or str(os_name or "").lower() != "android":
            return photon_fail(
                "no more pcvr for u",
                alert=True,
                detail={**detail_base},
            )

    # 4) Optional HWID ban (if client sends it)
    hwid = (
        get_param(body, "hardwareId")
        or get_param(body, "hardware_id")
        or get_param(body, "hwid")
        or ""
    )
    if hwid:
        detail_base["HardwareId"] = hwid
        if hwid_banned(hwid):
            return photon_fail(
                "Hardware banned",
                alert=True,
                detail={**detail_base},
            )

    # 5) PlayFab Photon token
    playfab, playfab_error = validate_playfab(username, token)
    if not playfab:
        return photon_fail(
            playfab_error,
            alert=True,
            detail={**detail_base},
        )

    # 6) Meta integrity (nonce + attestation)
    oculus_id = get_param(body, "oculus_id")
    nonce = get_param(body, "nonce")
    attestation = get_param(body, "attestation")
    detail_base["OculusId"] = oculus_id or ""

    if attestation or REQUIRE_ATTESTATION:
        if not (oculus_id and nonce and attestation):
            return photon_fail(
                "Missing Oculus verification data",
                alert=True,
                detail={**detail_base},
            )

        key = cache_key(oculus_id, nonce, attestation)
        if not cache_has(key):
            org = validate_nonce(oculus_id, nonce)
            if not org:
                return photon_fail(
                    "Oculus user verification failed",
                    alert=True,
                    detail={**detail_base},
                )

            ok, reason = check_attestation(attestation)
            if not ok:
                return photon_fail(
                    f"Integrity check failed: {reason}",
                    alert=True,
                    detail={**detail_base, "Reason": reason},
                )

            cache_add(key)
            detail_base["OrgScopedId"] = org

    return photon_ok(playfab, detail=detail_base)


@app.route("/photon/token", methods=["POST"])
def photon_token():
    """
    Issue a short-lived session token for Photon auth.
    Body/query: secret, username (or customId), hardwareId (optional)
    Requires PHOTON_SECRET. Same token format as Vercel /api/auth.
    """
    body = None
    raw = request.get_json(silent=True, force=True)
    if isinstance(raw, dict):
        body = {str(k).lower(): v for k, v in raw.items()}

    if not PHOTON_SECRET or not TOKEN_SECRET:
        return jsonify({"ok": False, "reason": "server misconfigured"}), 500

    supplied = get_param(body, "secret") or ""
    if not hmac.compare_digest(str(supplied), PHOTON_SECRET):
        return jsonify({"ok": False, "reason": "forbidden"}), 401

    sub = get_param(body, "username") or get_param(body, "customId") or get_param(body, "sub") or ""
    hwid = get_param(body, "hardwareId") or get_param(body, "hwid") or ""
    if not sub:
        return jsonify({"ok": False, "reason": "missing username"}), 400

    ttl = env_int("TOKEN_TTL_SECONDS", 3600)
    try:
        token, exp = issue_session_token(sub, hwid, ttl)
    except Exception as e:
        return jsonify({"ok": False, "reason": str(e)}), 500

    discord_log(
        "Photon Token Issued",
        "Session token minted",
        {"Sub": sub, "HardwareId": hwid, "ExpiresAt": exp},
        color=0x00FFFF,
    )
    return jsonify({"ok": True, "token": token, "expiresAt": exp, "tokenExpiresIn": ttl})


@app.route("/", methods=["GET"])
def home():
    return jsonify(
        {
            "status": "online",
            "service": "unity-tag-photon-auth",
            "require_android": REQUIRE_ANDROID,
            "require_attestation": REQUIRE_ATTESTATION,
            "require_session_token": REQUIRE_SESSION_TOKEN,
        }
    )


@app.route("/health", methods=["GET"])
def health():
    missing = [
        name
        for name, val in (
            ("PLAYFAB_TITLE_ID", PLAYFAB_TITLE_ID),
            ("PHOTON_SECRET", PHOTON_SECRET),
        )
        if not val
    ]
    if REQUIRE_ATTESTATION and not ACCESS_TOKEN:
        missing.append("ACCESS_TOKEN")
    return jsonify({"ok": not missing, "missing": missing}), (200 if not missing else 503)


# Local dev only; Vercel imports `app` directly.
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "7080")))
