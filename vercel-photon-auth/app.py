import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from contextlib import closing

import requests
from flask import Flask, jsonify, request


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


# ---- Config (set these in Vercel > Project > Settings > Environment Variables) ----
ACCESS_TOKEN = os.environ.get("ACCESS_TOKEN", "")
PHOTON_SECRET = os.environ.get("PHOTON_SECRET", "")
PLAYFAB_TITLE_ID = os.environ.get("PLAYFAB_TITLE_ID", "")
REQUIRE_ATTESTATION = env_bool("REQUIRE_ATTESTATION", False)
REQUIRE_ANDROID = env_bool("REQUIRE_ANDROID", False)

VALID_PACKAGE = os.environ.get("VALID_PACKAGE", "com.UnityTag")
CERT = os.environ.get(
    "CERT", "e67c46c294704e5d3717af08507418a2a9122f57d527ccc351ea863c58ab1e12"
)

# Optional shared cache (Upstash Redis / Vercel KV). Falls back to /tmp SQLite.
REDIS_URL = os.environ.get("UPSTASH_REDIS_REST_URL") or os.environ.get("KV_REST_API_URL")
REDIS_TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN") or os.environ.get("KV_REST_API_TOKEN")

META_FIELDS = {"oculus_id", "nonce", "attestation"}
CACHE_SECONDS = 900
# Vercel's filesystem is read-only except /tmp (and /tmp is ephemeral, per-instance).
DB_PATH = os.path.join("/tmp", "verified.db")

app = Flask(__name__)


def photon_fail(message):
    return jsonify({"ResultCode": 2, "Message": message})


# ------------------------------- cache -------------------------------
def cache_init():
    if REDIS_URL and REDIS_TOKEN:
        return
    try:
        with closing(sqlite3.connect(DB_PATH, timeout=5)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS verified (key TEXT PRIMARY KEY, expires REAL)"
            )
            db.commit()
    except Exception as e:
        app.logger.warning("Cache init failed: %s", e)


def cache_key(oculus_id, nonce, attestation):
    raw = f"{oculus_id}|{nonce}|{attestation}".encode()
    return hashlib.sha256(raw).hexdigest()


def cache_has(key):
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


def cache_add(key):
    if REDIS_URL and REDIS_TOKEN:
        try:
            requests.get(
                f"{REDIS_URL}/set/verified:{key}/1/EX/{CACHE_SECONDS}",
                headers={"Authorization": f"Bearer {REDIS_TOKEN}"},
                timeout=5,
            )
        except Exception as e:
            app.logger.warning("Cache write failed: %s", e)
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
        app.logger.warning("Cache write failed: %s", e)


cache_init()


# ------------------------------ helpers ------------------------------
def forward_body():
    raw = request.get_json(silent=True, force=True)
    if isinstance(raw, dict):
        clean = {k: v for k, v in raw.items() if str(k).lower() not in META_FIELDS}
        return json.dumps(clean)
    return request.get_data()


def validate_playfab(username, token):
    url = f"https://{PLAYFAB_TITLE_ID}.playfabapi.com/photon/authenticate"
    params = request.args.to_dict()
    params.pop("secret", None)
    params.pop("platform", None)
    params.pop("os", None)
    params.setdefault("username", username)
    params.setdefault("token", token)

    try:
        if request.method == "POST":
            r = requests.post(
                url,
                params=params,
                data=forward_body(),
                headers={"Content-Type": request.content_type or "application/json"},
                timeout=10,
            )
        else:
            r = requests.get(url, params=params, timeout=10)
        data = r.json()
    except Exception as e:
        app.logger.warning("PlayFab request failed: %s", e)
        return None, "PlayFab unreachable from server"

    code = None
    if isinstance(data, dict):
        code = data.get("ResultCode", data.get("resultCode"))

    if code != 1:
        app.logger.warning("PlayFab rejected (HTTP %s): %s", r.status_code, data)
        return None, "PlayFab rejected the token"

    return data, ""


def validate_nonce(user_id, nonce):
    try:
        r = requests.post(
            "https://graph.oculus.com/user_nonce_validate",
            data={"access_token": ACCESS_TOKEN, "nonce": nonce, "user_id": user_id},
            timeout=10,
        )
        r.raise_for_status()
        if not r.json().get("is_valid"):
            return None

        r = requests.get(
            f"https://graph.oculus.com/{user_id}",
            params={"access_token": ACCESS_TOKEN, "fields": "org_scoped_id"},
            timeout=10,
        )
        r.raise_for_status()
        return r.json().get("org_scoped_id")
    except Exception:
        return None


def check_attestation(token):
    try:
        r = requests.get(
            "https://graph.oculus.com/platform_integrity/verify",
            params={"token": token, "access_token": ACCESS_TOKEN},
            timeout=10,
        )
        data = r.json()
    except Exception:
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
        return False, "Invalid attestation token"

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

    cert = app_state.get("package_cert_sha256_digest")
    if not cert or CERT not in cert:
        return False, "Unrecognized package certificate"

    if app_state.get("package_id") != VALID_PACKAGE:
        return False, "Unknown package id"

    if device_state.get("device_integrity_state") != "Advanced":
        return False, "Device integrity not trusted"

    if app_state.get("app_integrity_state") != "StoreRecognized":
        return False, "App not from a recognized store"

    if not device_state.get("unique_id"):
        return False, "Missing device id"

    return True, ""


def get_param(body, name):
    value = request.args.get(name)
    if value is None and isinstance(body, dict):
        value = body.get(name)
    return value


# ------------------------------- routes -------------------------------
@app.route("/photon/authenticate", methods=["GET", "POST"])
def photon_authenticate():
    body = None
    if request.method == "POST":
        raw = request.get_json(silent=True, force=True)
        if isinstance(raw, dict):
            body = {str(k).lower(): v for k, v in raw.items()}

    if PHOTON_SECRET:
        supplied = get_param(body, "secret") or ""
        if not hmac.compare_digest(str(supplied), PHOTON_SECRET):
            return photon_fail("Forbidden")

    username = get_param(body, "username")
    token = get_param(body, "token")
    if not username or not token:
        return photon_fail("Missing username or token")

    platform = get_param(body, "platform")
    os_name = get_param(body, "os")
    if platform or os_name or REQUIRE_ANDROID:
        if str(platform).lower() != "android" or str(os_name).lower() != "android":
            return photon_fail("no more pcvr for u")

    playfab, playfab_error = validate_playfab(username, token)
    if not playfab:
        return photon_fail(playfab_error)

    oculus_id = get_param(body, "oculus_id")
    nonce = get_param(body, "nonce")
    attestation = get_param(body, "attestation")

    if attestation or REQUIRE_ATTESTATION:
        if not (oculus_id and nonce and attestation):
            return photon_fail("Missing Oculus verification data")

        key = cache_key(oculus_id, nonce, attestation)
        if not cache_has(key):
            if not validate_nonce(oculus_id, nonce):
                return photon_fail("Oculus user verification failed")

            ok, reason = check_attestation(attestation)
            if not ok:
                return photon_fail(f"Integrity check failed: {reason}")

            cache_add(key)

    return jsonify(playfab)


@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "online", "message": "mothership"})


# Local dev only; Vercel imports `app` directly.
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=7080)
