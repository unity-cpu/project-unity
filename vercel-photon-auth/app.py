"""
Unity Tag / Milk Tag — Photon Custom Authentication
---------------------------------------------------
Full verbose logging version.
Logs every parameter, every check, and every decision.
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

# ---------------------------------------------------------------------------
# Logging (very verbose)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.DEBUG,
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
    """Show only the first N characters of sensitive values."""
    if not value:
        return "—"
    if len(value) <= keep:
        return value
    return value[:keep] + "…"


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
PHOTON_SECRET          = os.environ.get("PHOTON_SECRET", "")
AUTH_SECRET            = os.environ.get("AUTH_SECRET", "")
PLAYFAB_TITLE_ID       = os.environ.get("PLAYFAB_TITLE_ID", "")
PLAYFAB_SECRET_KEY     = os.environ.get("PLAYFAB_SECRET_KEY", "")
ACCESS_TOKEN           = os.environ.get("ACCESS_TOKEN", "")

EXPECTED_APK_SHA256    = os.environ.get("EXPECTED_APK_SHA256", "").lower()
EXPECTED_CERT_SHA256   = os.environ.get("EXPECTED_CERT_SHA256", "").lower()

REQUIRE_SECRET         = env_bool("REQUIRE_SECRET", True)
REQUIRE_ANDROID        = env_bool("REQUIRE_ANDROID", True)
REQUIRE_ATTESTATION    = env_bool("REQUIRE_ATTESTATION", False)
REQUIRE_INTEGRITY_HMAC = env_bool("REQUIRE_INTEGRITY_HMAC", True)

WEBHOOK_LOGS           = os.environ.get("WEBHOOK_LOGS", "")
WEBHOOK_ALERTS         = os.environ.get("WEBHOOK_ALERTS", "") or WEBHOOK_LOGS

RATE_LIMIT_MAX         = env_int("RATE_LIMIT_MAX", 30)
RATE_LIMIT_WINDOW      = env_int("RATE_LIMIT_WINDOW", 60)

REDIS_URL              = os.environ.get("UPSTASH_REDIS_REST_URL", "")
REDIS_TOKEN            = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "")
DB_PATH                = "/tmp/photon_auth_cache.db"
CACHE_SECONDS          = 3600

PLAYFAB_TIMEOUT        = 8
META_TIMEOUT           = 8

PLAYFAB_ID_RE          = re.compile(r"^[A-F0-9]{16}$", re.I)
PLACEHOLDER_VALUES     = {"", "editor", "none", "null"}

META_FIELDS = {
    "oculus_id", "nonce", "attestation",
    "hardwareid", "hardware_id", "hwid",
    "integrity", "signature", "apkhash", "blake2hash", "certinfo",
    "sessionticket", "platform", "os", "secret",
}

_rate: Dict[str, List[float]] = {}


# ---------------------------------------------------------------------------
# Discord helpers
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
        fields.append({
            "name": str(k)[:64],
            "value": _code(v),
            "inline": len(str(v)) < 45
        })
    _discord(WEBHOOK_LOGS, title, color, fields)


def discord_alert(title: str, message: str, detail: dict) -> None:
    fields = [{"name": "Message", "value": _code(message), "inline": False}]
    for k, v in detail.items():
        fields.append({
            "name": str(k)[:64],
            "value": _code(v),
            "inline": len(str(v)) < 45
        })
    _discord(WEBHOOK_ALERTS, title, 0xFF0000, fields)


def discord_full_request(title: str, detail: dict, color: int = 0x5865F2) -> None:
    """Log every single field we received."""
    fields = []
    for k, v in detail.items():
        fields.append({
            "name": str(k)[:64],
            "value": _code(v),
            "inline": len(str(v)) < 40
        })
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
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ---------------------------------------------------------------------------
# Cache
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
        return bool(row and row[0] > time.time())
    except Exception:
        return False


def cache_add(key: str) -> None:
    if REDIS_URL and REDIS_TOKEN:
        try:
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
# Parameter helpers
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
# HMAC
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
    log.debug("HMAC payload: %s", payload)
    return hmac.new(
        AUTH_SECRET.encode("utf-8"),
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
            log.warning("HWID ban check HTTP %s", r.status_code)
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
            log.warning("Nonce invalid for oculus_id=%s", user_id)
            return None

        r = requests.get(
            f"https://graph.oculus.com/{user_id}",
            params={"access_token": ACCESS_TOKEN, "fields": "org_scoped_id"},
            timeout=META_TIMEOUT,
        )
        r.raise_for_status()
        org = r.json().get("org_scoped_id")
        log.info("Nonce valid, org_scoped_id=%s", org)
        return org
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
        log.debug("Attestation response: %s", str(data)[:400])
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
        device_state = claims_json.get("device_integrity_state") or {}
        app_state = claims_json.get("app_integrity_state") or {}

        if device_state.get("device_integrity_state") != "Advanced":
            return False, "Device integrity not trusted"
        if app_state.get("app_integrity_state") != "StoreRecognized":
            return False, "App not recognized by store"
    except Exception as e:
        log.warning("Attestation claims parse failed: %s", e)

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
    return jsonify({"ResultCode": 2, "Message": message}), 200


# ---------------------------------------------------------------------------
# Main auth pipeline — logs EVERYTHING
# ---------------------------------------------------------------------------
@app.route("/photon/authenticate", methods=["GET", "POST"])
@app.route("/api/auth", methods=["GET", "POST"])
def photon_authenticate():
    ip = client_ip()
    start = time.time()

    log.info("=" * 70)
    log.info("NEW AUTH REQUEST from %s  method=%s", ip, request.method)
    log.info("Headers: %s", dict(request.headers))
    log.info("Query args: %s", dict(request.args))

    body = get_body()
    if body:
        # Log every field, redacting only the most sensitive ones a bit
        safe_body = {}
        for k, v in body.items():
            if k in ("token", "sessionticket", "secret", "attestation", "signature"):
                safe_body[k] = redact(str(v), 12)
            else:
                safe_body[k] = v
        log.info("Body (redacted): %s", json.dumps(safe_body, indent=2, default=str))
    else:
        log.info("No JSON body")

    detail: Dict[str, Any] = {
        "IP": ip,
        "Method": request.method,
        "User-Agent": request.headers.get("User-Agent", "—"),
    }

    # Log full request to Discord as well
    discord_full_request(
        "📥 Incoming Auth Request",
        {
            **detail,
            "Body keys": list(body.keys()) if body else "none",
            "Query": dict(request.args),
        },
        color=0x5865F2,
    )

    if rate_limited(ip):
        return photon_fail("Rate limited", alert=True, detail=detail)

    # 1) Shared Photon secret
    if REQUIRE_SECRET and PHOTON_SECRET:
        supplied = get_param(body, "secret")
        log.info("Secret check: supplied=%s expected_len=%d", redact(supplied, 6), len(PHOTON_SECRET))
        if not hmac.compare_digest(str(supplied), PHOTON_SECRET):
            return photon_fail("Forbidden (bad secret)", alert=True, detail=detail)
        log.info("Secret OK")
    else:
        log.info("Secret check skipped")

    # 2) Core credentials
    username       = get_param(body, "username", "userid", "playfabid")
    token          = get_param(body, "token", "photontoken")
    session_ticket = get_param(body, "sessionticket", "ticket")

    log.info("username=%s  token=%s  sessionTicket=%s",
             username, redact(token, 10), redact(session_ticket, 10))

    if not username or not token:
        return photon_fail("Missing username or token", detail=detail)

    detail["PlayFabId"] = username
    detail["SessionTicket"] = redact(session_ticket, 10)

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

    # 5) Integrity / Frida flag
    integrity = get_param(body, "integrity").lower() or "ok"
    detail["Integrity"] = integrity
    log.info("integrity=%s", integrity)
    if integrity == "fail":
        return photon_fail("Integrity check failed (Frida / root / debugger)", alert=True, detail=detail)

    # 6) APK / cert / HMAC
    apk_h    = get_param(body, "apkhash", "apkh").lower()
    blake2_h = get_param(body, "blake2hash", "blake2h").lower()
    cert     = get_param(body, "certinfo", "cert").lower()
    sig      = get_param(body, "signature", "sig").lower()

    detail["APK"]   = redact(apk_h, 16)
    detail["Cert"]  = redact(cert, 16)
    detail["Blake2"] = redact(blake2_h, 12)
    detail["Signature"] = redact(sig, 16)

    log.info("apkHash=%s", apk_h)
    log.info("blake2Hash=%s", blake2_h)
    log.info("certInfo=%s", cert)
    log.info("signature=%s", sig)

    if REQUIRE_INTEGRITY_HMAC:
        log.info("Integrity HMAC checks enabled")

        if not session_ticket:
            return photon_fail("Missing sessionTicket", alert=True, detail=detail)
        if not sig:
            return photon_fail("Missing integrity signature", alert=True, detail=detail)
        if apk_h in PLACEHOLDER_VALUES or cert in PLACEHOLDER_VALUES:
            return photon_fail("APK/cert data missing or placeholder", alert=True, detail=detail)

        # Cert pinning
        if EXPECTED_CERT_SHA256:
            cert_hash = sha256_hex(cert)
            log.info("Cert SHA256=%s  expected=%s", cert_hash, EXPECTED_CERT_SHA256)
            if not safe_equal(cert_hash, EXPECTED_CERT_SHA256):
                detail["CertHash"] = cert_hash
                return photon_fail("Invalid signing certificate", alert=True, detail=detail)
            log.info("Cert pin OK")
        else:
            log.info("Cert pin disabled")

        # APK pinning
        if EXPECTED_APK_SHA256:
            log.info("APK check: got=%s expected=%s", apk_h, EXPECTED_APK_SHA256)
            if not safe_equal(apk_h, EXPECTED_APK_SHA256):
                detail["GotAPK"] = apk_h
                return photon_fail("Modified APK detected", alert=True, detail=detail)
            log.info("APK pin OK")
        else:
            log.info("APK pin disabled")

        # HMAC
        if not AUTH_SECRET:
            log.error("AUTH_SECRET not set but REQUIRE_INTEGRITY_HMAC=true")
            return photon_fail("Server misconfigured (AUTH_SECRET)", alert=True, detail=detail)

        expected = compute_sig(username, session_ticket, apk_h, blake2_h, cert, integrity)
        log.info("HMAC expected=%s  got=%s", expected, sig)
        if not safe_equal(sig, expected):
            detail["GotSig"] = sig
            detail["ExpectedSig"] = expected
            return photon_fail("Invalid integrity signature", alert=True, detail=detail)
        log.info("HMAC signature OK")
    else:
        log.info("Integrity HMAC checks disabled")

    # 7) PlayFab Photon token
    playfab, playfab_error = validate_playfab(username, token)
    if not playfab:
        return photon_fail(playfab_error, alert=True, detail=detail)

    # 8) Meta / Oculus
    oculus_id   = get_param(body, "oculus_id")
    nonce       = get_param(body, "nonce")
    attestation = get_param(body, "attestation")
    detail["OculusId"] = oculus_id or "—"
    log.info("oculus_id=%s  nonce=%s  attestation=%s",
             oculus_id, redact(nonce, 8), redact(attestation, 12))

    if attestation or REQUIRE_ATTESTATION:
        if not (oculus_id and nonce and attestation):
            return photon_fail("Missing Oculus verification data", alert=True, detail=detail)

        key = cache_key(oculus_id, nonce, attestation)
        if cache_has(key):
            log.info("Attestation cache hit")
        else:
            log.info("Attestation cache miss — validating…")
            org = validate_nonce(oculus_id, nonce)
            if not org:
                return photon_fail("Oculus user verification failed", alert=True, detail=detail)

            ok, reason = check_attestation(attestation)
            if not ok:
                detail["Reason"] = reason
                return photon_fail(f"Integrity check failed: {reason}", alert=True, detail=detail)

            cache_add(key)
            detail["OrgScopedId"] = org
            log.info("Attestation OK, org=%s", org)

    # Success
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
def health():
    missing = []
    if not PLAYFAB_TITLE_ID:
        missing.append("PLAYFAB_TITLE_ID")
    if REQUIRE_SECRET and not PHOTON_SECRET:
        missing.append("PHOTON_SECRET")
    if REQUIRE_INTEGRITY_HMAC and not AUTH_SECRET:
        missing.append("AUTH_SECRET")
    if REQUIRE_ATTESTATION and not ACCESS_TOKEN:
        missing.append("ACCESS_TOKEN")

    status = {
        "status": "ok" if not missing else "misconfigured",
        "service": "unity-tag-photon-auth",
        "require_android": REQUIRE_ANDROID,
        "require_attestation": REQUIRE_ATTESTATION,
        "require_integrity_hmac": REQUIRE_INTEGRITY_HMAC,
        "missing": missing,
        "time": datetime.now(timezone.utc).isoformat(),
    }
    log.info("Health check → %s", status)
    return jsonify(status), (200 if not missing else 503)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "7080")))
