"""
Unity Tag — Photon Custom Authentication
Photon → PlayFab token validation only.
No Meta / Oculus attestation path.
Full verbose logging.

Changes vs previous:
  - Removed all Meta attestation: /attest/nonce endpoint, challenge nonces,
    oculus_id / org_scoped_id validation, platform_integrity/verify call,
    local JWKS signature check, python-jose dependency, Redis challenge store
  - oculus_id / org_scoped_id stripped before forwarding to PlayFab
  - Removed dead cache_has / cache_add / cache_init / CACHE_SECONDS
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
from flask import Flask, jsonify, request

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

CERT_DIGESTS = {
    c.strip().lower()
    for c in os.environ.get("CERT", "").split(",")
    if c.strip()
}

EXPECTED_APK_SHA256    = os.environ.get("EXPECTED_APK_SHA256", "").lower()
VALID_PACKAGE          = os.environ.get("VALID_PACKAGE", "com.UnityTag")

REQUIRE_ANDROID        = env_bool("REQUIRE_ANDROID", True)
REQUIRE_SECRET         = env_bool("REQUIRE_SECRET", True)
REQUIRE_INTEGRITY_HMAC = env_bool("REQUIRE_INTEGRITY_HMAC", False)
VERBOSE_CLIENT_ERRORS  = env_bool("VERBOSE_CLIENT_ERRORS", True)

WEBHOOK_LOGS           = os.environ.get("WEBHOOK_LOGS", "")
WEBHOOK_ALERTS         = os.environ.get("WEBHOOK_ALERTS", "") or WEBHOOK_LOGS
WEBHOOK_PHOTON         = os.environ.get("WEBHOOK_PHOTON", "")

RATE_LIMIT_MAX         = env_int("RATE_LIMIT_MAX", 30)
RATE_LIMIT_WINDOW      = env_int("RATE_LIMIT_WINDOW", 60)

PLAYFAB_TIMEOUT        = 8

PLAYFAB_ID_RE          = re.compile(r"^[A-F0-9]{16}$", re.I)
PLACEHOLDER_VALUES     = {"", "editor", "none", "null"}

SENSITIVE_KEYS = {"token", "photontoken", "sessionticket", "ticket", "secret",
                  "attestation", "signature", "nonce", "challenge_nonce"}


def redact_dict(d: Any) -> Any:
    if not isinstance(d, dict):
        return d
    return {k: (redact(str(v), 6) if str(k).lower() in SENSITIVE_KEYS else v) for k, v in d.items()}


# Fields stripped before forwarding to PlayFab (Meta / device fingerprint data
# should not leak into the PlayFab call).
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

    status = {
        "status": "ok" if not missing else "misconfigured",
        "service": "unity-tag-photon-auth",
        "require_android": REQUIRE_ANDROID,
        "require_integrity_hmac": REQUIRE_INTEGRITY_HMAC,
        "missing": missing,
        "time": datetime.now(timezone.utc).isoformat(),
    }
    log.info("Health check → %s", status)
    return jsonify(status), (200 if not missing else 503)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "7080")))
