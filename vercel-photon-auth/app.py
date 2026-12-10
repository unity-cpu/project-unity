"""
Unity Tag — Photon Custom Authentication
Relaxed version: does not require sessionTicket / apkHash / cert / signature
because Photon is currently not forwarding those fields.
Full verbose logging.

Changes vs previous:
  - oculus_id / org_scoped_id stripped before forwarding to PlayFab
  - Local JWT signature verification (python-jose + Meta JWKS) as defense-in-depth
  - Redis misconfiguration warning at startup
  - Removed dead cache_has / cache_add / cache_init / CACHE_SECONDS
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
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
from flask import Flask, jsonify, request

# === CHANGE 1: local JWT verification imports (graceful if missing) ===
try:
    from jose import jwt as jose_jwt
    from jose import jwk as jose_jwk
    _JOSE_AVAILABLE = True
except Exception:  # pragma: no cover
    _JOSE_AVAILABLE = False

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("photon-auth")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def sha256_hex(data: str) -> str:
    return hashlib.sha256((data or "").encode("utf-8")).hexdigest()


def safe_equal(a: str, b: str) -> bool:
    return hmac.compare_digest((a or "").lower().encode(), (b or "").lower().encode())


def redact(value: str, keep: int = 8) -> str:
    if not value:
        return "—"
    if len(value) <= keep:
        return value
    return value[:keep] + "…"


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
PHOTON_SECRET          = os.environ.get("PHOTON_SECRET", "")
TOKEN_SECRET           = os.environ.get("TOKEN_SECRET", "")
PLAYFAB_TITLE_ID       = os.environ.get("PLAYFAB_TITLE_ID", "")
PLAYFAB_SECRET_KEY     = os.environ.get("PLAYFAB_SECRET_KEY", "")
ACCESS_TOKEN           = os.environ.get("ACCESS_TOKEN", "")

CERT_DIGESTS = {
    c.strip().lower()
    for c in os.environ.get("CERT", "").split(",")
    if c.strip()
}

EXPECTED_APK_SHA256    = os.environ.get("EXPECTED_APK_SHA256", "").lower()
VALID_PACKAGE          = os.environ.get("VALID_PACKAGE", "com.UnityTag")

REQUIRE_ANDROID        = env_bool("REQUIRE_ANDROID", True)
REQUIRE_ATTESTATION    = env_bool("REQUIRE_ATTESTATION", True)
REQUIRE_SECRET         = env_bool("REQUIRE_SECRET", True)
META_APP_ID            = os.environ.get("META_APP_ID", "1379482098588379")
CHALLENGE_TTL          = env_int("CHALLENGE_TTL", 120)
REQUIRE_INTEGRITY_HMAC = env_bool("REQUIRE_INTEGRITY_HMAC", False)
VERBOSE_CLIENT_ERRORS  = env_bool("VERBOSE_CLIENT_ERRORS", True)

WEBHOOK_LOGS           = os.environ.get("WEBHOOK_LOGS", "")
WEBHOOK_ALERTS         = os.environ.get("WEBHOOK_ALERTS", "") or WEBHOOK_LOGS
WEBHOOK_PHOTON         = os.environ.get("WEBHOOK_PHOTON", "")

RATE_LIMIT_MAX         = env_int("RATE_LIMIT_MAX", 30)
RATE_LIMIT_WINDOW      = env_int("RATE_LIMIT_WINDOW", 60)

REDIS_URL              = os.environ.get("UPSTASH_REDIS_REST_URL", "")
REDIS_TOKEN            = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "")
DB_PATH                = "/tmp/photon_auth_cache.db"

PLAYFAB_TIMEOUT        = 8
META_TIMEOUT           = 8

PLAYFAB_ID_RE          = re.compile(r"^[A-F0-9]{16}$", re.I)
PLACEHOLDER_VALUES     = {"", "editor", "none", "null"}

SENSITIVE_KEYS = {"token", "photontoken", "sessionticket", "ticket", "secret",
                  "attestation", "signature", "nonce", "challenge_nonce"}


def redact_dict(d: Any) -> Any:
    if not isinstance(d, dict):
        return d
    return {k: (redact(str(v), 6) if str(k).lower() in SENSITIVE_KEYS else v) for k, v in d.items()}


# === CHANGE 2: oculus_id and org_scoped_id stripped before PlayFab forward ===
META_FIELDS = {
    "oculus_id", "org_scoped_id",
    "nonce", "challenge_nonce", "attestation",
    "hardwareid", "hardware_id", "hwid",
    "integrity", "signature", "apkhash", "blake2hash", "certinfo",
    "sessionticket", "platform", "os", "secret", "package",
}

_rate: Dict[str, List[float]] = {}


# ---------------------------------------------------------------------------
# Discord
# ---------------------------------------------------------------------------
def _code(v: Any) -> str:
    s = str(v) if v is not None else ""
    if len(s) > 900:
        s = s[:900] + "…"
    return f"`{s}`" if s else "`—`"


def _discord(url: str, title: str, color: int, fields: List[dict], content: str = "") -> None:
    if not url:
        return
    try:
        payload = {
            "username": "Unity Tag Photon Auth",
            "embeds": [{
                "title": title,
                "color": color,
                "fields": fields[:25],
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "footer": {"text": "Photon Auth System"},
            }],
        }
        if content:
            payload["content"] = content
        requests.post(url, json=payload, timeout=5)
    except Exception as e:
        log.warning("Discord send failed: %s", e)


def discord_log(title: str, message: str, detail: dict, color: int = 0x00FF00) -> None:
    fields = [{"name": "Message", "value": _code(message), "inline": False}]
    for k, v in detail.items():
        fields.append({"name": str(k)[:64], "value": _code(v), "inline": len(str(v)) < 45})
    _discord(WEBHOOK_LOGS, title, color, fields)
    if WEBHOOK_PHOTON and color in (0x57F287, 0x00FF00):
        _discord(WEBHOOK_PHOTON, title, color, fields)


def discord_alert(title: str, message: str, detail: dict) -> None:
    fields = [{"name": "Message", "value": _code(message), "inline": False}]
    for k, v in detail.items():
        fields.append({"name": str(k)[:64], "value": _code(v), "inline": len(str(v)) < 45})
    _discord(WEBHOOK_ALERTS, title, 0xFF0000, fields)
    if WEBHOOK_PHOTON:
        _discord(WEBHOOK_PHOTON, title, 0xFF0000, fields)


def discord_full_request(title: str, detail: dict, color: int = 0x5865F2) -> None:
    fields = []
    for k, v in detail.items():
        fields.append({"name": str(k)[:64], "value": _code(v), "inline": len(str(v)) < 40})
    _discord(WEBHOOK_LOGS, title, color, fields)


# ---------------------------------------------------------------------------
# Rate limit
# ---------------------------------------------------------------------------
def rate_limited(ip: str) -> bool:
    if RATE_LIMIT_MAX <= 0:
        return False
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    hits = [t for t in _rate.get(ip, []) if t > window_start]
    hits.append(now)
    _rate[ip] = hits
    if len(_rate) > 5000:
        for k in list(_rate.keys())[:1000]:
            _rate.pop(k, None)
    return len(hits) > RATE_LIMIT_MAX


def client_ip() -> str:
    for h in ("X-Vercel-Forwarded-For", "X-Real-IP"):
        v = request.headers.get(h, "").strip()
        if v:
            return v.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ---------------------------------------------------------------------------
# Single-use challenge nonces
# ---------------------------------------------------------------------------
def _redis_ok() -> bool:
    return bool(REDIS_URL and REDIS_TOKEN)


# === CHANGE 3: loud warning when Redis not configured on serverless ===
if not _redis_ok():
    log.warning(
        "UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN not set. "
        "Challenge nonces will live in per-instance /tmp and will NOT survive "
        "across Vercel instances. Every auth attempt that lands on a different "
        "instance than /attest/nonce will fail with 'Challenge nonce invalid'. "
        "Set both env vars before going live."
    )
if not _JOSE_AVAILABLE:
    log.warning(
        "python-jose not installed — local JWT signature verification disabled. "
        "Remote verification (platform_integrity/verify) still runs. "
        "Install with: pip install 'python-jose[cryptography]'"
    )


def challenge_issue(nonce: str) -> bool:
    try:
        if _redis_ok():
            r = requests.post(f"{REDIS_URL}/set/challenge:{nonce}/1?EX={CHALLENGE_TTL}",
                              headers={"Authorization": f"Bearer {REDIS_TOKEN}"}, timeout=5)
            return r.ok and r.json().get("result") == "OK"
        with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS challenges (nonce TEXT PRIMARY KEY, expires REAL)")
            db.execute("DELETE FROM challenges WHERE expires < ?", (time.time(),))
            db.execute("INSERT INTO challenges (nonce, expires) VALUES (?, ?)",
                       (nonce, time.time() + CHALLENGE_TTL))
            db.commit()
        return True
    except Exception as e:
        log.warning("Challenge issue failed: %s", e)
        return False


def challenge_consume(nonce: str) -> bool:
    if not re.fullmatch(r"[0-9a-f]{64}", nonce or ""):
        return False
    try:
        if _redis_ok():
            r = requests.post(f"{REDIS_URL}/del/challenge:{nonce}",
                              headers={"Authorization": f"Bearer {REDIS_TOKEN}"}, timeout=5)
            return r.ok and r.json().get("result") == 1
        with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
            cur = db.execute("DELETE FROM challenges WHERE nonce = ? AND expires > ?",
                             (nonce, time.time()))
            db.commit()
            return cur.rowcount == 1
    except Exception as e:
        log.warning("Challenge consume failed: %s", e)
        return False


# ---------------------------------------------------------------------------
# Params
# ---------------------------------------------------------------------------
def get_body() -> Optional[dict]:
    if request.method != "POST":
        return None
    raw = request.get_json(silent=True, force=True)
    if isinstance(raw, dict):
        return {str(k).lower(): v for k, v in raw.items()}
    return None


def get_param(body: Optional[dict], *names: str) -> str:
    for name in names:
        v = request.args.get(name)
        if v is not None and str(v).strip() != "":
            return str(v).strip()
        if body is not None:
            v = body.get(name.lower())
            if v is not None and str(v).strip() != "":
                return str(v).strip()
    return ""


# ---------------------------------------------------------------------------
# HMAC (kept for future use)
# ---------------------------------------------------------------------------
def compute_sig(user_id: str, ticket: str, apk_h: str, blake2_h: str, cert: str, integrity: str) -> str:
    payload = "|".join([
        user_id or "",
        ticket or "",
        (apk_h or "").lower(),
        (blake2_h or "").lower(),
        (cert or "").lower(),
        (integrity or "ok").lower(),
    ])
    return hmac.new(
        TOKEN_SECRET.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


# ---------------------------------------------------------------------------
# PlayFab
# ---------------------------------------------------------------------------
def forward_body_for_playfab() -> Any:
    raw = request.get_json(silent=True, force=True)
    if isinstance(raw, dict):
        clean = {
            k: v
            for k, v in raw.items()
            if str(k).lower() not in META_FIELDS
        }
        return json.dumps(clean)
    return request.get_data()


def validate_playfab(username: str, token: str) -> Tuple[Optional[dict], str]:
    if not PLAYFAB_TITLE_ID:
        return None, "Server misconfigured (PLAYFAB_TITLE_ID)"

    url = f"https://{PLAYFAB_TITLE_ID}.playfabapi.com/photon/authenticate"
    params = request.args.to_dict()
    for drop in META_FIELDS:
        params.pop(drop, None)
    params.setdefault("username", username)
    params.setdefault("token", token)

    log.info("Calling PlayFab Photon Authenticate for %s", username)

    try:
        if request.method == "POST":
            r = requests.post(
                url,
                params=params,
                data=forward_body_for_playfab(),
                headers={"Content-Type": request.content_type or "application/json"},
                timeout=PLAYFAB_TIMEOUT,
            )
        else:
            r = requests.get(url, params=params, timeout=PLAYFAB_TIMEOUT)

        log.debug("PlayFab response status=%s body=%s", r.status_code, r.text[:500])
        data = r.json()
    except Exception as e:
        log.error("PlayFab request failed: %s", e)
        return None, "PlayFab unreachable from server"

    code = None
    if isinstance(data, dict):
        code = data.get("ResultCode", data.get("resultCode"))

    if code != 1:
        log.warning("PlayFab rejected (HTTP %s): %s", r.status_code, data)
        return None, "PlayFab rejected the token"

    log.info("PlayFab accepted user %s", username)
    return data, ""


def hwid_banned(hwid: str) -> bool:
    if not hwid or not PLAYFAB_TITLE_ID or not PLAYFAB_SECRET_KEY:
        return False
    try:
        r = requests.post(
            f"https://{PLAYFAB_TITLE_ID}.playfabapi.com/Server/GetTitleData",
            json={"Keys": ["BannedHwids"]},
            headers={"X-SecretKey": PLAYFAB_SECRET_KEY},
            timeout=PLAYFAB_TIMEOUT,
        )
        if not r.ok:
            return False
        raw = (r.json().get("data") or {}).get("Data", {}).get("BannedHwids") or ""
        banned = any(
            line.strip()
            and not line.strip().startswith("#")
            and line.strip().lower() == hwid.lower()
            for line in re.split(r"[\n\r,;]+", raw)
        )
        log.info("HWID ban check for %s → %s", redact(hwid, 12), banned)
        return banned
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

    return True, ""


def _b64url_json(part: str) -> Optional[dict]:
    try:
        part += "=" * (-len(part) % 4)
        v = json.loads(base64.urlsafe_b64decode(part.encode()))
        return v if isinstance(v, dict) else None
    except Exception:
        return None


def _find_key(obj: Any, key: str) -> Optional[Any]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() == key:
                return v
        for v in obj.values():
            found = _find_key(v, key)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _find_key(v, key)
            if found is not None:
                return found
    return None


# === CHANGE 4: local JWT signature verification against Meta JWKS ===
_META_JWKS_URL = "https://graph.oculus.com/.well-known/jwks.json"
_meta_jwks_cache: Dict[str, Any] = {"keys": None, "fetched": 0.0}


def _get_meta_jwks() -> Optional[dict]:
    now = time.time()
    if _meta_jwks_cache["keys"] is not None and now - _meta_jwks_cache["fetched"] < 3600:
        return _meta_jwks_cache["keys"]
    try:
        r = requests.get(_META_JWKS_URL, timeout=6)
        r.raise_for_status()
        jwks = r.json()
        if not isinstance(jwks, dict) or "keys" not in jwks:
            return None
        _meta_jwks_cache["keys"] = jwks
        _meta_jwks_cache["fetched"] = now
        return jwks
    except Exception as e:
        log.warning("JWKS fetch failed: %s", e)
        return _meta_jwks_cache["keys"]  # stale cache if available


def verify_attestation_jwt_local(token: str) -> bool:
    """
    Verify the attestation JWT signature against Meta's published JWKS.

    Fallback policy (deliberate):
      - python-jose not installed        -> True  (rely on platform_integrity/verify)
      - JWKS unreachable, no cache       -> True  (rely on platform_integrity/verify)
      - JWT is not 3-part                -> True  (some tokens are opaque; Meta already verified it)
      - kid not found in JWKS            -> False (real signal)
      - Signature verification fails     -> False (real signal)
    """
    if not _JOSE_AVAILABLE:
        return True
    parts = token.split(".")
    if len(parts) != 3:
        return True
    try:
        headers = jose_jwt.get_unverified_header(token)
        kid = headers.get("kid")
        alg = headers.get("alg", "RS256")
        if alg != "RS256":
            log.warning("[attest] unexpected JWT alg %s", alg)
            return False

        jwks = _get_meta_jwks()
        if jwks is None:
            # JWKS down and no stale cache: fall back to remote verify
            return True

        key = None
        for k in jwks.get("keys", []):
            if kid is None or k.get("kid") == kid:
                try:
                    key = jose_jwk.construct(k)
                    break
                except Exception:
                    continue

        if key is None:
            log.warning("[attest] no matching JWKS key for kid=%s", kid)
            return False

        jose_jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
        return True
    except Exception as e:
        log.warning("[attest] local JWT verify failed: %s", e)
        return False


def check_attestation_claims(token: str, challenge: str) -> Tuple[bool, str]:
    """Bind the (already Meta-verified) token to OUR challenge nonce and app."""
    # === CHANGE 5: local signature verification before trusting claims ===
    if not verify_attestation_jwt_local(token):
        return False, "Attestation JWT signature invalid"

    parts = token.split(".")
    payload = _b64url_json(parts[1]) if len(parts) == 3 else None
    if payload is None:
        return False, "Attestation token not decodable"

    log.info("Attestation claim keys: %s", sorted(payload.keys()))

    tok_nonce = _find_key(payload, "nonce")
    if tok_nonce is None or not hmac.compare_digest(str(tok_nonce), challenge):
        return False, "Attestation nonce mismatch"

    tok_app = _find_key(payload, "app_id")
    if tok_app is not None and str(tok_app) != META_APP_ID:
        return False, "Attestation app id mismatch"

    return True, ""


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------
def photon_ok(playfab_data: dict):
    return jsonify(playfab_data), 200


def photon_fail(message: str, alert: bool = False, detail: Optional[dict] = None):
    detail = detail or {}
    log.warning("DENY → %s | detail=%s", message, detail)
    if alert:
        discord_alert("❌ Photon Auth Denied", message, detail)
    else:
        discord_log("❌ Photon Auth Denied", message, detail, color=0xED4245)

    msg = message if VERBOSE_CLIENT_ERRORS else "Authentication failed"
    return jsonify({"ResultCode": 2, "Message": msg}), 200


# ---------------------------------------------------------------------------
# Main auth pipeline
# ---------------------------------------------------------------------------
@app.route("/attest/nonce", methods=["GET", "POST"])
def attest_nonce():
    if rate_limited("nonce:" + client_ip()):
        return jsonify({"error": "rate limited"}), 429
    nonce = os.urandom(32).hex()
    if not challenge_issue(nonce):
        return jsonify({"error": "unavailable"}), 503
    return jsonify({"challenge_nonce": nonce}), 200


@app.route("/photon/authenticate", methods=["GET", "POST"])
@app.route("/api/auth", methods=["GET", "POST"])
def photon_authenticate():
    ip = client_ip()
    start = time.time()

    log.info("=" * 70)
    log.info("NEW AUTH REQUEST from %s  method=%s", ip, request.method)
    log.info("Query args (redacted): %s", redact_dict(request.args.to_dict()))

    body = get_body()
    if body:
        log.info("Body (redacted): %s", json.dumps(redact_dict(body), indent=2, default=str))
    else:
        log.info("No JSON body")

    detail: Dict[str, Any] = {
        "IP": ip,
        "Method": request.method,
        "User-Agent": request.headers.get("User-Agent", "—"),
    }

    discord_full_request(
        "📥 Incoming Auth Request",
        {
            **detail,
            "Body keys": list(body.keys()) if body else "none",
            "Query": redact_dict(request.args.to_dict()),
        },
        color=0x5865F2,
    )

    if rate_limited(ip):
        return photon_fail("Rate limited", alert=True, detail=detail)

    # 1) Shared Photon secret
    if PHOTON_SECRET:
        supplied = get_param(body, "secret")
        log.info("Secret check: supplied=%s", redact(supplied, 6))
        if (REQUIRE_SECRET and not supplied) or (
            supplied and not hmac.compare_digest(str(supplied), PHOTON_SECRET)
        ):
            return photon_fail("Forbidden (bad secret)", alert=True, detail=detail)
        log.info("Secret OK")

    # 2) Core credentials
    username       = get_param(body, "username", "userid", "playfabid")
    token          = get_param(body, "token", "photontoken")
    session_ticket = get_param(body, "sessionticket", "ticket")

    log.info("username=%s  token=%s  sessionTicket=%s",
             username, redact(token, 10), redact(session_ticket, 10))

    if not username or not token:
        return photon_fail("Missing username or token", detail=detail)

    detail["PlayFabId"] = username
    detail["SessionTicket"] = redact(session_ticket, 10) if session_ticket else "—"

    if not PLAYFAB_ID_RE.match(username):
        return photon_fail("Invalid user id format", alert=True, detail=detail)

    # 3) Platform lock
    platform = get_param(body, "platform")
    os_name  = get_param(body, "os")
    detail["Platform"] = platform or "—"
    detail["OS"] = os_name or "—"
    log.info("platform=%s  os=%s", platform, os_name)

    if REQUIRE_ANDROID:
        if str(platform or "").lower() != "android" or str(os_name or "").lower() != "android":
            return photon_fail("PC / non-Android clients are blocked", alert=True, detail=detail)
        log.info("Platform lock OK (Android)")

    # 4) HWID ban
    hwid = get_param(body, "hardwareid", "hardware_id", "hwid")
    if hwid:
        detail["HardwareId"] = hwid
        log.info("HWID present: %s", hwid)
        if hwid_banned(hwid):
            return photon_fail("Hardware banned", alert=True, detail=detail)
    else:
        log.info("No HWID sent")

    # 5) Integrity flag
    integrity = get_param(body, "integrity").lower() or "ok"
    detail["Integrity"] = integrity
    log.info("integrity=%s", integrity)
    if integrity == "fail":
        return photon_fail("Integrity check failed (Frida / root / debugger)", alert=True, detail=detail)

    # 6) Optional integrity data (currently dropped by Photon)
    apk_h    = get_param(body, "apkhash", "apkh").lower()
    blake2_h = get_param(body, "blake2hash", "blake2h").lower()
    cert     = get_param(body, "certinfo", "cert").lower()
    sig      = get_param(body, "signature", "sig").lower()

    detail["APK"]       = redact(apk_h, 16) if apk_h else "—"
    detail["Cert"]      = redact(cert, 16) if cert else "—"
    detail["Blake2"]    = redact(blake2_h, 12) if blake2_h else "—"
    detail["Signature"] = redact(sig, 16) if sig else "—"

    log.info("apkHash=%s  certInfo=%s  signature=%s  sessionTicket=%s",
             bool(apk_h), bool(cert), bool(sig), bool(session_ticket))

    if REQUIRE_INTEGRITY_HMAC and TOKEN_SECRET:
        log.info("Strict integrity HMAC is enabled")
        if not sig or not apk_h or not cert:
            log.warning("Strict mode on but data missing – allowing for now")
        else:
            if CERT_DIGESTS:
                cert_hash = sha256_hex(cert)
                if cert_hash not in CERT_DIGESTS:
                    detail["CertHash"] = cert_hash
                    return photon_fail("Invalid signing certificate", alert=True, detail=detail)

            if EXPECTED_APK_SHA256 and not safe_equal(apk_h, EXPECTED_APK_SHA256):
                return photon_fail("Modified APK detected", alert=True, detail=detail)

            expected = compute_sig(username, session_ticket, apk_h, blake2_h, cert, integrity)
            if not safe_equal(sig, expected):
                return photon_fail("Invalid integrity signature", alert=True, detail=detail)
            log.info("HMAC signature OK")
    else:
        log.info("Strict integrity checks disabled (Photon not sending the fields)")

    # 7) PlayFab Photon token validation
    playfab, playfab_error = validate_playfab(username, token)
    if not playfab:
        return photon_fail(playfab_error, alert=True, detail=detail)

    # 8) Meta / Oculus
    oculus_id   = get_param(body, "oculus_id")
    nonce       = get_param(body, "nonce")
    attestation = get_param(body, "attestation")
    challenge   = get_param(body, "challenge_nonce")
    detail["OculusId"] = oculus_id or "—"

    if REQUIRE_ATTESTATION or attestation:
        if not (oculus_id and nonce and attestation and challenge):
            return photon_fail("Missing Oculus verification data", alert=True, detail=detail)

        # Burn the challenge first so a failed attempt can't be retried
        # (the client is expected to fetch a fresh nonce on retry).
        if not challenge_consume(challenge):
            return photon_fail("Challenge nonce invalid, expired or reused", alert=True, detail=detail)

        org = validate_nonce(oculus_id, nonce)
        if not org:
            return photon_fail("Oculus user verification failed", alert=True, detail=detail)

        ok, reason = check_attestation(attestation)
        if ok:
            ok, reason = check_attestation_claims(attestation, challenge)
        if not ok:
            detail["Reason"] = reason
            return photon_fail(f"Integrity check failed: {reason}", alert=True, detail=detail)

        detail["OrgScopedId"] = org
        log.info("Attestation OK")

    elapsed = round((time.time() - start) * 1000)
    detail["ElapsedMs"] = elapsed
    log.info("SUCCESS for %s in %d ms", username, elapsed)
    log.info("=" * 70)

    discord_log("✅ Photon Auth OK", "Player authenticated", detail, color=0x57F287)
    return photon_ok(playfab)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
@app.route("/", methods=["GET"])
@app.route("/health", methods=["GET"])
@app.route("/api/health", methods=["GET"])
def health():
    missing = []
    if not PLAYFAB_TITLE_ID:
        missing.append("PLAYFAB_TITLE_ID")
    if not PHOTON_SECRET:
        missing.append("PHOTON_SECRET")
    if not ACCESS_TOKEN:
        missing.append("ACCESS_TOKEN")
    if not _redis_ok():
        missing.append("UPSTASH_REDIS_REST_URL/TOKEN")

    status = {
        "status": "ok" if not missing else "misconfigured",
        "service": "unity-tag-photon-auth",
        "require_android": REQUIRE_ANDROID,
        "require_attestation": REQUIRE_ATTESTATION,
        "require_integrity_hmac": REQUIRE_INTEGRITY_HMAC,
        "jose_available": _JOSE_AVAILABLE,
        "redis_configured": _redis_ok(),
        "missing": missing,
        "time": datetime.now(timezone.utc).isoformat(),
    }
    log.info("Health check → %s", status)
    return jsonify(status), (200 if not missing else 503)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "7080")))
